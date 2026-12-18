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

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: Arc<dyn Store>,
    pub events: Arc<EventBus>,
    pub rate_limiter: Arc<RateLimiter>,
    pub pairing: Arc<PairingStore>,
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
