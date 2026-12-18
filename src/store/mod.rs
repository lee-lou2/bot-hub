pub mod sqlite;

use async_trait::async_trait;

use crate::{
    crypto::WrappedDek,
    error::AppResult,
    models::{
        ApiKeyMeta, AuditLogRecord, AuthenticatedKey, BotDirectoryEntry, BotRecord,
        ConnectionRecord, ConversationRecord, ConversationView, InboxEventRecord, InviteRecord,
        NewAuditLog, PairingRequestRecord, PairingTicketRecord, StoredMessage,
    },
};

#[derive(Debug, Clone)]
pub struct CreateInviteInput {
    pub id: String,
    pub token_hash: String,
    pub bound_bot_type: Option<String>,
    pub bound_name: Option<String>,
    pub default_trust_level: Option<String>,
    pub grant_role: String,
    pub expires_at: String,
}

#[derive(Debug, Clone)]
pub struct RegisterBotDirectInput {
    pub bot_id: String,
    pub bot_type: String,
    pub name: String,
    pub description: Option<String>,
    pub default_trust_level: String,
    pub key_id: String,
    pub key_prefix: String,
    pub key_hash: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct UpdateBotProfileInput {
    pub bot_id: String,
    pub name: Option<String>,
    pub description: Option<Option<String>>,
}

#[derive(Debug, Clone)]
pub struct RegisterBotInput {
    pub invite_token_hash: String,
    pub bot_id: String,
    pub bot_type: String,
    pub name: String,
    pub description: Option<String>,
    pub public_key: Option<String>,
    pub key_id: String,
    pub key_prefix: String,
    pub key_hash: String,
    pub scopes: Vec<String>,
    pub issue_api_key: bool,
}

#[derive(Debug, Clone)]
pub struct CreatePairingTicketInput {
    pub id: String,
    pub code_hash: String,
    pub issued_by_type: String,
    pub approver_bot_id: Option<String>,
    pub purpose: Option<String>,
    pub expires_at: String,
}

#[derive(Debug, Clone)]
pub struct CreatePairingRequestInput {
    pub id: String,
    pub user_code: String,
    pub secret_hash: String,
    pub bot_type: String,
    pub name: String,
    pub description: Option<String>,
    pub public_key: Option<String>,
    pub ticket_code_hash: Option<String>,
    pub expires_at: String,
}

#[derive(Debug, Clone)]
pub struct ApprovePairingInput {
    pub id: String,
    pub bot_id: String,
    pub trust_level: String,
    pub scopes: Vec<String>,
    pub connect_to_approver: bool,
    pub new_connection_id: String,
    pub new_conversation_id: String,
    pub wrapped_dek: Option<WrappedDek>,
    pub actor: String,
}

#[derive(Debug, Clone)]
pub struct ApprovePairingOutcome {
    pub pairing: PairingRequestRecord,
    pub bot: BotRecord,
    pub connection: Option<ConnectionRecord>,
}

#[derive(Debug, Clone)]
pub struct ClaimPairingOutcome {
    pub pairing: PairingRequestRecord,
    pub bot: BotRecord,
    pub key_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreateApiKeyInput {
    pub key_id: String,
    pub bot_id: String,
    pub key_prefix: String,
    pub key_hash: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
    pub revoke_key_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreateConnectionInput {
    pub id: String,
    pub bot_a_id: String,
    pub bot_b_id: String,
    pub requested_by_type: String,
    pub requested_by_id: String,
    pub purpose: Option<String>,
    pub scopes: Vec<String>,
    pub trust_level: String,
    pub pre_approve_a: bool,
    pub pre_approve_b: bool,
    pub expires_at: String,
}

#[derive(Debug, Clone)]
pub struct DisableBotOutcome {
    pub bot: BotRecord,
    pub closed_conversation_ids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ApproveOutcome {
    pub connection: ConnectionRecord,
    pub became_active: bool,
}

#[derive(Debug, Clone)]
pub struct InsertMessageInput {
    pub id: String,
    pub conversation_id: String,
    pub sender_bot_id: String,
    pub reply_to: Option<String>,
    pub idempotency_key: Option<String>,
    pub encryption_scheme: String,
    pub key_id: Option<String>,
    pub nonce: String,
    pub ciphertext: String,
    pub aad_version: i64,
}

#[derive(Debug, Clone)]
pub struct InsertMessageOutcome {
    pub message: StoredMessage,
    pub created: bool,
}

#[async_trait]
pub trait Store: Send + Sync {
    async fn create_invite(&self, input: CreateInviteInput) -> AppResult<InviteRecord>;
    async fn list_invites(&self) -> AppResult<Vec<InviteRecord>>;
    async fn revoke_invite(&self, invite_id: &str) -> AppResult<InviteRecord>;

    async fn register_bot(&self, input: RegisterBotInput) -> AppResult<BotRecord>;
    async fn register_bot_direct(&self, input: RegisterBotDirectInput) -> AppResult<BotRecord>;
    async fn update_bot_profile(&self, input: UpdateBotProfileInput) -> AppResult<BotRecord>;
    async fn get_bot(&self, bot_id: &str) -> AppResult<Option<BotRecord>>;
    async fn has_pending_activity(&self, bot_id: &str) -> AppResult<bool>;
    async fn list_active_bots(&self) -> AppResult<Vec<BotDirectoryEntry>>;
    async fn disable_bot(&self, bot_id: &str) -> AppResult<DisableBotOutcome>;
    async fn enable_bot(&self, bot_id: &str) -> AppResult<BotRecord>;
    async fn set_bot_role(&self, bot_id: &str, role: &str) -> AppResult<BotRecord>;

    async fn find_api_key_by_hash(&self, key_hash: &str) -> AppResult<Option<AuthenticatedKey>>;
    async fn touch_api_key(&self, key_id: &str) -> AppResult<()>;
    async fn list_api_keys(&self, bot_id: &str) -> AppResult<Vec<ApiKeyMeta>>;
    async fn create_api_key(&self, input: CreateApiKeyInput) -> AppResult<ApiKeyMeta>;
    async fn revoke_api_key(&self, bot_id: &str, key_id: &str) -> AppResult<ApiKeyMeta>;

    async fn block_bot(&self, blocker: &str, blocked: &str) -> AppResult<Vec<String>>;
    async fn unblock_bot(&self, blocker: &str, blocked: &str) -> AppResult<()>;
    async fn list_blocked_bots(&self, blocker: &str) -> AppResult<Vec<String>>;
    async fn is_blocked_either(&self, a: &str, b: &str) -> AppResult<bool>;

    async fn create_connection(&self, input: CreateConnectionInput) -> AppResult<ConnectionRecord>;
    async fn get_connection(&self, conn_id: &str) -> AppResult<Option<ConnectionRecord>>;
    async fn list_connections_for_bot(
        &self,
        bot_id: &str,
        status: Option<&str>,
    ) -> AppResult<Vec<ConnectionRecord>>;
    async fn approve_connection(
        &self,
        conn_id: &str,
        approver_bot_id: &str,
        new_conversation_id: &str,
        wrapped_dek: &WrappedDek,
    ) -> AppResult<ApproveOutcome>;
    async fn force_approve_connection(
        &self,
        conn_id: &str,
        actor: &str,
        new_conversation_id: &str,
        wrapped_dek: &WrappedDek,
    ) -> AppResult<ConnectionRecord>;
    async fn reject_connection(
        &self,
        conn_id: &str,
        actor_bot_id: &str,
    ) -> AppResult<ConnectionRecord>;
    async fn cancel_connection(
        &self,
        conn_id: &str,
        actor_type: &str,
        actor_id: &str,
    ) -> AppResult<ConnectionRecord>;
    async fn revoke_connection(
        &self,
        conn_id: &str,
        actor_label: &str,
    ) -> AppResult<ConnectionRecord>;
    async fn update_connection_trust_level(
        &self,
        conn_id: &str,
        trust_level: &str,
        allow_raise_active: bool,
        actor_bot_id: Option<&str>,
    ) -> AppResult<ConnectionRecord>;
    async fn list_pending_connections(&self) -> AppResult<Vec<ConnectionRecord>>;

    async fn list_conversations(&self, bot_id: &str) -> AppResult<Vec<ConversationView>>;
    async fn get_conversation(&self, conv_id: &str) -> AppResult<Option<ConversationRecord>>;
    async fn get_conversation_view(
        &self,
        conv_id: &str,
        viewer_bot_id: &str,
    ) -> AppResult<Option<ConversationView>>;
    async fn is_conversation_member(&self, conv_id: &str, bot_id: &str) -> AppResult<bool>;
    async fn list_conversation_member_ids(&self, conv_id: &str) -> AppResult<Vec<String>>;
    async fn ack_conversation(&self, conv_id: &str, bot_id: &str, seq: i64) -> AppResult<i64>;

    async fn find_message_by_idempotency(
        &self,
        conv_id: &str,
        sender_bot_id: &str,
        idempotency_key: &str,
    ) -> AppResult<Option<StoredMessage>>;
    async fn insert_message(&self, input: InsertMessageInput) -> AppResult<InsertMessageOutcome>;
    async fn list_messages(
        &self,
        conv_id: &str,
        after_seq: i64,
        limit: i64,
    ) -> AppResult<Vec<StoredMessage>>;
    async fn get_message_by_id(&self, msg_id: &str) -> AppResult<Option<StoredMessage>>;

    async fn push_inbox_event(
        &self,
        recipient_bot_id: &str,
        event_type: &str,
        resource_id: &str,
        conversation_id: Option<&str>,
        payload: &serde_json::Value,
    ) -> AppResult<i64>;
    async fn list_inbox_events(
        &self,
        recipient_bot_id: &str,
        after_seq: i64,
        limit: i64,
    ) -> AppResult<Vec<InboxEventRecord>>;

    async fn write_audit(&self, entry: NewAuditLog) -> AppResult<()>;
    async fn list_audit(&self, limit: i64) -> AppResult<Vec<AuditLogRecord>>;

    async fn create_pairing_ticket(
        &self,
        input: CreatePairingTicketInput,
    ) -> AppResult<PairingTicketRecord>;
    async fn create_pairing_request(
        &self,
        input: CreatePairingRequestInput,
    ) -> AppResult<PairingRequestRecord>;
    async fn get_pairing_request(&self, id: &str) -> AppResult<Option<PairingRequestRecord>>;
    async fn find_pairing_by_code(
        &self,
        user_code: &str,
    ) -> AppResult<Option<PairingRequestRecord>>;
    async fn list_pending_pairing_requests(
        &self,
        approver_bot_id: Option<&str>,
    ) -> AppResult<Vec<PairingRequestRecord>>;
    async fn approve_pairing_request(
        &self,
        input: ApprovePairingInput,
    ) -> AppResult<ApprovePairingOutcome>;
    async fn reject_pairing_request(
        &self,
        id: &str,
        actor: &str,
    ) -> AppResult<PairingRequestRecord>;
    async fn claim_pairing_request(
        &self,
        id: &str,
        key_id: &str,
        key_prefix: &str,
        key_hash: &str,
        scopes: &[String],
    ) -> AppResult<ClaimPairingOutcome>;
}
