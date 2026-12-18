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
    models::{ConversationRecord, MessageView, NewAuditLog, StoredMessage},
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
struct PairingInner {
    codes: HashMap<String, PairingCode>,
    failures: HashMap<String, (u32, Instant)>,
    global_failures: Option<(u32, Instant)>,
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
        let expires_at = (chrono::Utc::now() + chrono::Duration::seconds(ttl_secs as i64))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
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
        let window = Duration::from_secs(PAIRING_LOCKOUT_SECS);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        // Prune expired codes and stale failure entries to bound memory.
        inner.codes.retain(|_, v| v.expires_instant > now);
        if inner.failures.len() > 256 {
            inner
                .failures
                .retain(|_, (_, since)| now.duration_since(*since) < window);
        }

        if let Some((g_count, g_since)) = inner.global_failures {
            if now.duration_since(g_since) >= window {
                inner.global_failures = None;
            } else if g_count >= PAIRING_MAX_GLOBAL_FAILURES {
                return Err(AppError::RateLimited {
                    retry_after_secs: PAIRING_LOCKOUT_SECS
                        - now
                            .duration_since(g_since)
                            .as_secs()
                            .min(PAIRING_LOCKOUT_SECS - 1),
                });
            }
        }

        if let Some((count, since)) = inner.failures.get(client_ip).copied() {
            if now.duration_since(since) >= window {
                inner.failures.remove(client_ip);
            } else if count >= PAIRING_MAX_IP_FAILURES {
                return Err(AppError::RateLimited {
                    retry_after_secs: PAIRING_LOCKOUT_SECS
                        - now
                            .duration_since(since)
                            .as_secs()
                            .min(PAIRING_LOCKOUT_SECS - 1),
                });
            }
        }

        if let Some(entry) = inner.codes.remove(code.trim()) {
            inner.failures.remove(client_ip);
            Ok(entry)
        } else {
            let rec = inner
                .failures
                .entry(client_ip.to_string())
                .or_insert((0, now));
            rec.0 += 1;
            match &mut inner.global_failures {
                Some((g, _)) => *g += 1,
                None => inner.global_failures = Some((1, now)),
            }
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

type LockoutState = (HashMap<String, (u32, Instant)>, Option<(u32, Instant)>);

/// Atomic per-IP + global failure lockout tracker for device pairing and admin login.
#[derive(Default)]
pub struct LockoutTracker {
    inner: Mutex<LockoutState>,
}

impl LockoutTracker {
    pub fn check(
        &self,
        key: &str,
        max_ip: u32,
        max_global: u32,
        window_secs: u64,
    ) -> AppResult<()> {
        let now = Instant::now();
        let window = Duration::from_secs(window_secs);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (ref mut map, ref mut global) = *guard;
        if map.len() > 256 {
            map.retain(|_, (_, since)| now.duration_since(*since) < window);
        }
        if let Some((gc, gs)) = *global {
            if now.duration_since(gs) >= window {
                *global = None;
            } else if gc >= max_global {
                return Err(AppError::RateLimited {
                    retry_after_secs: window_secs
                        - now.duration_since(gs).as_secs().min(window_secs - 1),
                });
            }
        }
        if let Some((c, s)) = map.get(key).copied() {
            if now.duration_since(s) >= window {
                map.remove(key);
            } else if c >= max_ip {
                return Err(AppError::RateLimited {
                    retry_after_secs: window_secs
                        - now.duration_since(s).as_secs().min(window_secs - 1),
                });
            }
        }
        Ok(())
    }

    pub fn record_failure(&self, key: &str, window_secs: u64) {
        let now = Instant::now();
        let window = Duration::from_secs(window_secs);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (ref mut map, ref mut global) = *guard;
        let rec = map.entry(key.to_string()).or_insert((0, now));
        if now.duration_since(rec.1) >= window {
            *rec = (1, now);
        } else {
            rec.0 += 1;
        }
        match global {
            Some((gc, gs)) if now.duration_since(*gs) < window => *gc += 1,
            other => *other = Some((1, now)),
        }
    }

    pub fn clear(&self, key: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.0.remove(key);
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
