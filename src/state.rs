//! Shared application state passed to Axum route handlers and middleware.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rand::Rng;

use crate::{
    config::Config,
    crypto::{KeyMaster, WrappedDek},
    error::{AppError, AppResult},
    events::EventBus,
    models::{expires_in_rfc3339, ConversationRecord, MessageView, NewAuditLog, StoredMessage},
    ratelimit::RateLimiter,
    store::Store,
};

/// Short-lived 6-digit pairing code stored in memory for `BOT_HUB_MODE=private`.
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

/// In-memory store for 6-digit pairing codes with atomic per-IP and global failure lockout.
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

/// In-memory session store for short-lived browser admin login cookies on `/pair`.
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

/// In-memory replay-protection cache for Ed25519 request nonces.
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

/// Atomic per-IP + global failure lockout tracker for device pairing and admin login.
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
    pub events: Arc<EventBus>,
    pub rate_limiter: Arc<RateLimiter>,
    pub pairing: Arc<PairingStore>,
    pub admin_sessions: Arc<AdminSessionStore>,
    pub nonces: Arc<NonceCache>,
    pub pairing_lockout: Arc<LockoutTracker>,
}

impl AppState {
    pub fn new(config: Config, store: Arc<dyn Store>) -> Self {
        let rate_limiter = RateLimiter::new(config.rate_limit_per_min, config.rate_limit_burst);
        Self {
            config: Arc::new(config),
            store,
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

    /// Best-effort audit write so a failure in audit logging never turns a
    /// committed primary operation (e.g. bot registration returning an API key)
    /// into a 500 error.
    pub async fn record_audit(&self, entry: NewAuditLog) {
        let action = entry.action.clone();
        if let Err(err) = self.store.write_audit(entry).await {
            tracing::warn!(action = %action, error = %err, "failed to write audit log");
        }
    }

    pub fn decrypt_stored_message(
        &self,
        conv: &ConversationRecord,
        msg: &StoredMessage,
    ) -> AppResult<MessageView> {
        if msg.encryption_scheme != crate::crypto::SCHEME_ENVELOPE_V1 {
            return Err(AppError::internal(format!(
                "unsupported encryption scheme '{}'",
                msg.encryption_scheme
            )));
        }
        let wrapped = WrappedDek {
            kek_id: conv.kek_id.clone(),
            wrapped_dek: conv.wrapped_dek.clone(),
            dek_nonce: conv.dek_nonce.clone(),
        };
        let enc = crate::crypto::EncryptedMessage {
            nonce: msg.nonce.clone(),
            ciphertext: msg.ciphertext.clone(),
            aad_version: msg.aad_version,
        };
        let body =
            self.key_master()
                .decrypt_message(&conv.id, &msg.sender_bot_id, &wrapped, &enc)?;
        Ok(MessageView {
            seq: msg.seq,
            id: msg.id.clone(),
            conversation_id: msg.conversation_id.clone(),
            sender_bot_id: msg.sender_bot_id.clone(),
            body,
            reply_to: msg.reply_to.clone(),
            encryption_scheme: msg.encryption_scheme.clone(),
            created_at: msg.created_at.clone(),
        })
    }
}
