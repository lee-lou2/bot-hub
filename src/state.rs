use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rand::Rng;

use crate::{
    config::Config,
    crypto::KeyMaster,
    error::{AppError, AppResult},
    events::EventBus,
    media::MediaStore,
    models::{
        expires_in_rfc3339, AttachmentMeta, AttachmentView, ConversationRecord, MessageView,
        NewAuditLog, StoredAttachment, StoredMessage,
    },
    ratelimit::RateLimiter,
    store::Store,
};

#[derive(Debug, Clone)]
pub struct PairingCode {
    pub code: String,
    pub default_trust_level: String,
    pub auto_connect_bot_id: Option<String>,
    pub expires_at: String,
    expires_instant: Instant,
}

const PAIRING_LOCKOUT_SECS: u64 = 300;
const PAIRING_MAX_IP_FAILURES: u32 = 5;
const PAIRING_MAX_GLOBAL_FAILURES: u32 = 20;

#[derive(Default)]
struct LockoutWindow {
    per_key: HashMap<String, (u32, Instant)>,
    global: Option<(u32, Instant)>,
}

impl LockoutWindow {
    fn check(
        &mut self,
        now: Instant,
        key: &str,
        max_key: u32,
        max_global: u32,
        window_secs: u64,
    ) -> AppResult<()> {
        let window = Duration::from_secs(window_secs);
        if self.per_key.len() > 256 {
            self.per_key
                .retain(|_, (_, since)| now.duration_since(*since) < window);
        }
        if let Some((gc, gs)) = self.global {
            if now.duration_since(gs) >= window {
                self.global = None;
            } else if gc >= max_global {
                return Err(AppError::RateLimited {
                    retry_after_secs: window_secs
                        - now.duration_since(gs).as_secs().min(window_secs - 1),
                });
            }
        }
        if let Some((c, s)) = self.per_key.get(key).copied() {
            if now.duration_since(s) >= window {
                self.per_key.remove(key);
            } else if c >= max_key {
                return Err(AppError::RateLimited {
                    retry_after_secs: window_secs
                        - now.duration_since(s).as_secs().min(window_secs - 1),
                });
            }
        }
        Ok(())
    }

    fn record_failure(&mut self, now: Instant, key: &str, window_secs: u64) {
        let window = Duration::from_secs(window_secs);
        let rec = self.per_key.entry(key.to_string()).or_insert((0, now));
        if now.duration_since(rec.1) >= window {
            *rec = (1, now);
        } else {
            rec.0 += 1;
        }
        match &mut self.global {
            Some((gc, gs)) if now.duration_since(*gs) < window => *gc += 1,
            other => *other = Some((1, now)),
        }
    }

    fn clear(&mut self, key: &str) {
        self.per_key.remove(key);
    }
}

#[derive(Default)]
struct PairingInner {
    codes: HashMap<String, PairingCode>,
    lockout: LockoutWindow,
}

#[derive(Default)]
pub struct PairingStore {
    inner: Mutex<PairingInner>,
}

impl PairingStore {
    pub fn issue(
        &self,
        default_trust_level: String,
        auto_connect_bot_id: Option<String>,
        ttl_secs: u64,
    ) -> PairingCode {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.codes.retain(|_, v| v.expires_instant > now);
        let mut rng = rand::thread_rng();
        let mut code = format!("{:06}", rng.gen_range(0..1_000_000));
        while inner.codes.contains_key(&code) {
            code = format!("{:06}", rng.gen_range(0..1_000_000));
        }
        let expires_at = expires_in_rfc3339(ttl_secs as i64);
        let entry = PairingCode {
            code: code.clone(),
            default_trust_level,
            auto_connect_bot_id,
            expires_at,
            expires_instant: now + Duration::from_secs(ttl_secs),
        };
        inner.codes.insert(code, entry.clone());
        entry
    }

    /// Atomically checks lockouts, verifies, and removes a 6-digit pairing code.
    /// Call [`Self::restore`] if the subsequent database registration fails.
    pub fn take(&self, client_ip: &str, code: &str) -> AppResult<PairingCode> {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.codes.retain(|_, v| v.expires_instant > now);
        inner.lockout.check(
            now,
            client_ip,
            PAIRING_MAX_IP_FAILURES,
            PAIRING_MAX_GLOBAL_FAILURES,
            PAIRING_LOCKOUT_SECS,
        )?;
        if let Some(entry) = inner.codes.remove(code.trim()) {
            inner.lockout.clear(client_ip);
            Ok(entry)
        } else {
            inner
                .lockout
                .record_failure(now, client_ip, PAIRING_LOCKOUT_SECS);
            Err(AppError::unauthorized(
                "invalid_pairing_code",
                "pairing code is invalid or expired",
            ))
        }
    }

    /// Restores a previously taken code if it has not yet expired (e.g. after a 409 name conflict).
    pub fn restore(&self, entry: PairingCode) {
        if entry.expires_instant > Instant::now() {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.codes.entry(entry.code.clone()).or_insert(entry);
        }
    }
}

#[derive(Default)]
pub struct AdminSessionStore {
    sessions: Mutex<HashMap<String, Instant>>,
}

impl AdminSessionStore {
    pub const TTL_SECS: u64 = 900; // 15 minutes

    pub fn create(&self, token: String) {
        let now = Instant::now();
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, exp| *exp > now);
        if map.len() >= 100 {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, exp)| *exp)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(token, now + Duration::from_secs(Self::TTL_SECS));
    }

    pub fn validate(&self, token: &str) -> bool {
        let now = Instant::now();
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, exp| *exp > now);
        map.get(token).map(|exp| *exp > now).unwrap_or(false)
    }

    pub fn remove(&self, token: &str) {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(token);
    }
}

#[derive(Default)]
pub struct NonceCache {
    seen: Mutex<HashMap<String, Instant>>,
}

impl NonceCache {
    const TTL_SECS: u64 = 600; // 10 minutes (covers +/- 5m timestamp window)

    /// Returns `true` if `key` is fresh and recorded; `false` if already seen (replay).
    pub fn check_and_insert(&self, key: String) -> bool {
        let now = Instant::now();
        let mut map = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 2048 {
            map.retain(|_, exp| *exp > now);
        }
        if let Some(exp) = map.get(&key) {
            if *exp > now {
                return false;
            }
        }
        map.insert(key, now + Duration::from_secs(Self::TTL_SECS));
        true
    }
}

#[derive(Default)]
pub struct LockoutTracker {
    inner: Mutex<LockoutWindow>,
}

impl LockoutTracker {
    pub fn check(
        &self,
        key: &str,
        max_ip: u32,
        max_global: u32,
        window_secs: u64,
    ) -> AppResult<()> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).check(
            Instant::now(),
            key,
            max_ip,
            max_global,
            window_secs,
        )
    }

    pub fn record_failure(&self, key: &str, window_secs: u64) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_failure(Instant::now(), key, window_secs);
    }

    pub fn clear(&self, key: &str) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear(key);
    }
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: Arc<dyn Store>,
    pub media: Arc<MediaStore>,
    pub events: Arc<EventBus>,
    pub rate_limiter: Arc<RateLimiter>,
    pub pairing: Arc<PairingStore>,
    pub admin_sessions: Arc<AdminSessionStore>,
    pub nonces: Arc<NonceCache>,
    pub pairing_lockout: Arc<LockoutTracker>,
}

impl AppState {
    pub fn new(config: Config, store: Arc<dyn Store>, media: Arc<MediaStore>) -> Self {
        let rate_limiter = RateLimiter::new(config.rate_limit_per_min, config.rate_limit_burst);
        Self {
            config: Arc::new(config),
            store,
            media,
            events: Arc::new(EventBus::new()),
            rate_limiter: Arc::new(rate_limiter),
            pairing: Arc::new(PairingStore::default()),
            admin_sessions: Arc::new(AdminSessionStore::default()),
            nonces: Arc::new(NonceCache::default()),
            pairing_lockout: Arc::new(LockoutTracker::default()),
        }
    }

    pub fn key_master(&self) -> &KeyMaster {
        &self.config.key_master
    }

    /// Best-effort so an audit failure never turns a committed operation into a 500.
    pub async fn record_audit(&self, entry: NewAuditLog) {
        let action = entry.action.clone();
        if let Err(err) = self.store.write_audit(entry).await {
            tracing::warn!(action = %action, error = %err, "failed to write audit log");
        }
    }

    pub fn decrypt_stored_attachment(
        &self,
        conv: &ConversationRecord,
        att: &StoredAttachment,
    ) -> AppResult<AttachmentView> {
        if att.encryption_scheme != crate::crypto::SCHEME_ATTACHMENT_CHUNKED_V1 {
            return Err(AppError::internal(format!(
                "unsupported attachment encryption scheme '{}'",
                att.encryption_scheme
            )));
        }
        let wrapped = conv.wrapped_dek();
        let enc_meta = crate::crypto::EncryptedMeta {
            nonce: att.meta_nonce.clone(),
            ciphertext: att.meta_ciphertext.clone(),
            aad_version: att.aad_version,
        };
        let meta_json = self
            .key_master()
            .decrypt_attachment_meta(&conv.id, &att.id, &wrapped, &enc_meta)?;
        let meta: AttachmentMeta = serde_json::from_str(&meta_json)
            .map_err(|_| AppError::internal("corrupt attachment metadata JSON"))?;
        Ok(AttachmentView {
            seq: att.seq,
            id: att.id.clone(),
            conversation_id: att.conversation_id.clone(),
            uploader_bot_id: att.uploader_bot_id.clone(),
            message_id: att.message_id.clone(),
            filename: meta.filename,
            content_type: meta.content_type,
            detected_content_type: att.detected_content_type.clone(),
            kind: att.kind.clone(),
            size_bytes: att.size_bytes,
            sha256: att.sha256.clone(),
            encryption_scheme: att.encryption_scheme.clone(),
            status: att.status.clone(),
            download_path: format!(
                "/v1/conversations/{}/attachments/{}/content",
                att.conversation_id, att.id
            ),
            created_at: att.created_at.clone(),
        })
    }

    pub fn decrypt_stored_message_with_attachments(
        &self,
        conv: &ConversationRecord,
        msg: &StoredMessage,
        attachments: &[StoredAttachment],
    ) -> AppResult<MessageView> {
        if msg.encryption_scheme != crate::crypto::SCHEME_ENVELOPE_V1 {
            return Err(AppError::internal(format!(
                "unsupported encryption scheme '{}'",
                msg.encryption_scheme
            )));
        }
        let wrapped = conv.wrapped_dek();
        let enc = crate::crypto::EncryptedMessage {
            nonce: msg.nonce.clone(),
            ciphertext: msg.ciphertext.clone(),
            aad_version: msg.aad_version,
        };
        let body =
            self.key_master()
                .decrypt_message(&conv.id, &msg.sender_bot_id, &wrapped, &enc)?;
        let mut attachment_views = Vec::with_capacity(attachments.len());
        for att in attachments {
            attachment_views.push(self.decrypt_stored_attachment(conv, att)?);
        }
        Ok(MessageView {
            seq: msg.seq,
            id: msg.id.clone(),
            conversation_id: msg.conversation_id.clone(),
            sender_bot_id: msg.sender_bot_id.clone(),
            body,
            reply_to: msg.reply_to.clone(),
            encryption_scheme: msg.encryption_scheme.clone(),
            attachments: attachment_views,
            created_at: msg.created_at.clone(),
            request: None,
        })
    }

    /// Decrypts messages of one conversation with their attachments and request state.
    pub async fn message_views(
        &self,
        conv: &ConversationRecord,
        messages: &[StoredMessage],
        viewer_bot_id: &str,
    ) -> AppResult<Vec<MessageView>> {
        if messages.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<String> = messages.iter().map(|m| m.id.clone()).collect();
        let attachments = self.store.list_attachments_for_messages(&ids).await?;
        let mut requests = self.store.requests_for_messages(&ids).await?;
        messages
            .iter()
            .map(|m| {
                let atts = attachments.get(&m.id).map(Vec::as_slice).unwrap_or(&[]);
                let mut view = self.decrypt_stored_message_with_attachments(conv, m, atts)?;
                view.request = requests.remove(&m.id).map(|r| r.into_view(viewer_bot_id));
                Ok(view)
            })
            .collect()
    }

    pub async fn run_media_cleanup_once(&self) -> usize {
        let retention_cutoff = (self.config.media_retention_ttl_secs > 0).then(|| {
            (chrono::Utc::now() - chrono::Duration::seconds(self.config.media_retention_ttl_secs))
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        });
        let mut removed = 0usize;
        match self
            .store
            .expire_stale_media(retention_cutoff.as_deref())
            .await
        {
            Ok(cleanup) => {
                for upload_id in cleanup.expired_upload_session_ids {
                    self.media.remove_session_tmp(&upload_id).await;
                    removed += 1;
                }
                for att_id in cleanup.deleted_orphan_attachment_ids {
                    self.media.remove_blob(&att_id).await;
                    removed += 1;
                }
                for att_id in cleanup.expired_retained_attachment_ids {
                    self.media.remove_blob(&att_id).await;
                    removed += 1;
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to expire stale media records");
            }
        }
        let tmp_max_age = Duration::from_secs(
            3600u64.max(self.config.transfer_idle_timeout_secs.saturating_mul(2)),
        );
        let session_max_age =
            Duration::from_secs((self.config.media_upload_session_ttl_secs as u64).max(3600));
        match self.store.list_open_upload_session_ids().await {
            Ok(open_session_ids) => {
                removed += self
                    .media
                    .cleanup_stale_tmp_files(tmp_max_age, session_max_age, &open_session_ids)
                    .await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to list open upload sessions for tmp cleanup");
            }
        }
        match self.store.list_live_attachment_ids().await {
            Ok(live_ids) => {
                removed += self
                    .media
                    .cleanup_orphan_blobs(&live_ids, Duration::from_secs(3600))
                    .await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to list live attachments for orphan blob cleanup");
            }
        }
        removed
    }

    pub async fn run_oauth_cleanup_once(&self) -> usize {
        let now = chrono::Utc::now();
        // Keep recently-expired codes (1h) and revoked tokens (7d) long enough for replay detection.
        let code_before =
            (now - chrono::Duration::hours(1)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let token_before =
            (now - chrono::Duration::days(7)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let client_before =
            (now - chrono::Duration::days(30)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        match self
            .store
            .cleanup_expired_oauth(&code_before, &token_before, &client_before)
            .await
        {
            Ok(n) => n,
            Err(err) => {
                tracing::warn!(error = %err, "failed to clean expired OAuth records");
                0
            }
        }
    }
}
