//! Shared application state passed to Axum route handlers and middleware.

use std::sync::Arc;

use crate::{
    config::Config,
    crypto::{KeyMaster, WrappedDek},
    error::{AppError, AppResult},
    events::EventBus,
    models::{ConversationRecord, MessageView, NewAuditLog, StoredMessage},
    ratelimit::RateLimiter,
    store::Store,
};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: Arc<dyn Store>,
    pub events: Arc<EventBus>,
    pub rate_limiter: Arc<RateLimiter>,
}

impl AppState {
    pub fn new(config: Config, store: Arc<dyn Store>) -> Self {
        let rate_limiter = RateLimiter::new(config.rate_limit_per_min, config.rate_limit_burst);
        Self {
            config: Arc::new(config),
            store,
            events: Arc::new(EventBus::new()),
            rate_limiter: Arc::new(rate_limiter),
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
