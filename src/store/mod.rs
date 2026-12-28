pub mod sqlite;

use std::collections::{HashMap, HashSet};

use async_trait::async_trait;

use crate::{
    crypto::WrappedDek,
    error::AppResult,
    models::{
        ApiKeyMeta, AuditLogRecord, AuthenticatedKey, AuthenticatedOAuthToken, BotDirectoryEntry,
        BotRecord, ConnectionRecord, ConversationRecord, ConversationView, InboxEventRecord,
        InviteRecord, NewAuditLog, OAuthClientRecord, OAuthGrantSummary, PairingRequestRecord,
        PairingTicketRecord, RequestRecord, StoredAttachment, StoredMessage, UploadSessionRecord,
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
    pub attachment_ids: Vec<String>,
    pub options_hash: String,
    /// Track this message as a request the other member must answer.
    pub expects_reply: bool,
    pub due_at: Option<String>,
    /// Requests this message answers besides `reply_to`, and the status to give them all.
    pub also_answers: Vec<String>,
    pub answer_status: String,
}

#[derive(Debug, Clone)]
pub struct InsertMessageOutcome {
    pub message: StoredMessage,
    pub attachments: Vec<StoredAttachment>,
    pub created: bool,
    /// Requests this message changed, and those it was about that were already settled.
    pub answered: Vec<RequestRecord>,
    pub already_settled: Vec<RequestRecord>,
}

#[derive(Debug, Clone)]
pub struct ClaimOutcome {
    pub claimed: Vec<RequestRecord>,
    /// Ready but not taken in this call.
    pub remaining: i64,
    /// Already claimed earlier and not answered yet.
    pub held: i64,
    /// Waiting for something the assignee said it needs.
    pub blocked: i64,
}

/// How long a claimed request stays hidden from other runs of the same bot.
pub const REQUEST_LEASE_SECS: i64 = 1800;

#[derive(Debug, Clone)]
pub struct ListRequestsFilter {
    pub bot_id: String,
    pub as_requester: bool,
    /// Known status constants only: they are inlined into SQL.
    pub statuses: Vec<&'static str>,
    pub conversation_id: Option<String>,
    pub after_seq: i64,
    pub limit: i64,
}

#[derive(Debug, Clone)]
pub struct UpdateRequestInput {
    pub message_id: String,
    pub actor_bot_id: String,
    pub status: String,
    pub result_message_id: Option<String>,
    pub lease_secs: i64,
}

#[derive(Debug, Clone)]
pub struct InsertAttachmentInput {
    pub id: String,
    pub conversation_id: String,
    pub uploader_bot_id: String,
    pub message_id: Option<String>,
    pub kind: String,
    pub detected_content_type: Option<String>,
    pub size_bytes: i64,
    pub encrypted_size_bytes: i64,
    pub chunk_size: i64,
    pub chunk_count: i64,
    pub sha256: String,
    pub encryption_scheme: String,
    pub key_id: Option<String>,
    pub wrapped_fek: String,
    pub fek_nonce: String,
    pub nonce_prefix: String,
    pub meta_nonce: String,
    pub meta_ciphertext: String,
    pub aad_version: i64,
    pub status: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreateUploadSessionInput {
    pub id: String,
    pub attachment_id: String,
    pub conversation_id: String,
    pub uploader_bot_id: String,
    pub total_size: i64,
    pub part_size: i64,
    pub total_parts: i64,
    pub expected_sha256: Option<String>,
    pub wrapped_fek: String,
    pub fek_nonce: String,
    pub nonce_prefix: String,
    pub meta_nonce: String,
    pub meta_ciphertext: String,
    pub expires_at: String,
}

#[derive(Debug, Clone)]
pub struct CreateOAuthClientInput {
    pub client_id: String,
    pub client_secret_hash: Option<String>,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
}

#[derive(Debug, Clone)]
pub struct CreateMcpLinkInput {
    pub client_id: String,
    pub token_id: String,
    pub bot_id: String,
    pub access_token_hash: String,
    pub scopes: Vec<String>,
    pub expires_at: String,
}

#[derive(Debug, Clone)]
pub struct CreateOAuthAuthCodeInput {
    pub code_hash: String,
    pub client_id: String,
    pub bot_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    pub expires_at: String,
}

#[derive(Debug, Clone)]
pub struct CreateOAuthTokenInput {
    pub id: String,
    pub client_id: String,
    pub bot_id: String,
    pub auth_code_hash: Option<String>,
    pub access_token_hash: String,
    pub refresh_token_hash: String,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    pub access_expires_at: String,
    pub refresh_expires_at: String,
}

#[derive(Debug, Clone)]
pub struct ExchangeAuthCodeInput {
    pub code_hash: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub expected_resource: Option<String>,
    pub pkce_verifier: String,
    pub new_token_id: String,
    pub new_access_token_hash: String,
    pub new_refresh_token_hash: String,
    pub new_access_expires_at: String,
    pub new_refresh_expires_at: String,
}

#[derive(Debug, Clone)]
pub enum ExchangeAuthCodeOutcome {
    Issued(Box<AuthenticatedOAuthToken>),
    InvalidGrant(&'static str),
    InvalidTarget(&'static str),
}

#[derive(Debug, Clone)]
pub struct RotateOAuthTokenInput {
    pub old_refresh_hash: String,
    pub client_id: Option<String>,
    pub new_id: String,
    pub new_access_token_hash: String,
    pub new_refresh_token_hash: String,
    pub new_access_expires_at: String,
    pub new_refresh_expires_at: String,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MediaStorageUsage {
    pub total_bytes: u64,
    pub conversation_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ExpiredMediaCleanup {
    pub expired_upload_session_ids: Vec<String>,
    pub deleted_orphan_attachment_ids: Vec<String>,
    pub expired_retained_attachment_ids: Vec<String>,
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
    /// `include_seen` also counts what the bot read a moment ago and has not settled yet.
    async fn has_pending_activity(&self, bot_id: &str, include_seen: bool) -> AppResult<bool>;
    async fn mark_seen(&self, bot_id: &str, item_ids: Vec<String>) -> AppResult<()>;
    async fn list_active_bots(&self) -> AppResult<Vec<BotDirectoryEntry>>;
    async fn disable_bot(&self, bot_id: &str) -> AppResult<DisableBotOutcome>;
    async fn enable_bot(&self, bot_id: &str) -> AppResult<BotRecord>;
    async fn set_bot_role(&self, bot_id: &str, role: &str) -> AppResult<BotRecord>;

    async fn find_api_key_by_hash(&self, key_hash: &str) -> AppResult<Option<AuthenticatedKey>>;
    async fn touch_api_key(&self, key_id: &str) -> AppResult<()>;
    async fn touch_bot_seen(&self, bot_id: &str) -> AppResult<()>;
    async fn touch_bot_polled(&self, bot_id: &str) -> AppResult<()>;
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
    /// The newest `limit` messages, oldest first.
    async fn list_latest_messages(
        &self,
        conv_id: &str,
        limit: i64,
    ) -> AppResult<Vec<StoredMessage>>;
    async fn get_message_by_id(&self, msg_id: &str) -> AppResult<Option<StoredMessage>>;

    async fn list_requests(&self, filter: ListRequestsFilter) -> AppResult<Vec<RequestRecord>>;
    async fn get_request(&self, message_id: &str) -> AppResult<Option<RequestRecord>>;
    async fn requests_for_messages(
        &self,
        message_ids: &[String],
    ) -> AppResult<HashMap<String, RequestRecord>>;
    async fn claim_requests(
        &self,
        bot_id: &str,
        conversation_id: Option<&str>,
        limit: i64,
        lease_secs: i64,
    ) -> AppResult<ClaimOutcome>;
    async fn request_thread(&self, message_id: &str) -> AppResult<Vec<StoredMessage>>;
    async fn update_request(&self, input: UpdateRequestInput) -> AppResult<RequestRecord>;

    async fn insert_attachment(
        &self,
        input: InsertAttachmentInput,
        max_total_bytes: u64,
        max_conv_bytes: u64,
    ) -> AppResult<StoredAttachment>;
    async fn get_attachment(&self, attachment_id: &str) -> AppResult<Option<StoredAttachment>>;
    async fn list_attachments_for_conversation(
        &self,
        conv_id: &str,
        viewer_bot_id: &str,
        after_seq: i64,
        limit: i64,
    ) -> AppResult<Vec<StoredAttachment>>;
    async fn list_attachments_for_messages(
        &self,
        message_ids: &[String],
    ) -> AppResult<HashMap<String, Vec<StoredAttachment>>>;
    async fn delete_unattached_attachment(
        &self,
        conv_id: &str,
        attachment_id: &str,
        uploader_bot_id: &str,
    ) -> AppResult<StoredAttachment>;
    async fn media_storage_usage(&self, conv_id: &str) -> AppResult<MediaStorageUsage>;
    async fn list_live_attachment_ids(&self) -> AppResult<HashSet<String>>;
    async fn list_open_upload_session_ids(&self) -> AppResult<HashSet<String>>;
    async fn create_upload_session(
        &self,
        input: CreateUploadSessionInput,
        max_total_bytes: u64,
        max_conv_bytes: u64,
    ) -> AppResult<UploadSessionRecord>;
    async fn get_upload_session(&self, upload_id: &str) -> AppResult<Option<UploadSessionRecord>>;
    async fn mark_upload_part_received(
        &self,
        upload_id: &str,
        part_number: u32,
    ) -> AppResult<UploadSessionRecord>;
    async fn complete_upload_session(
        &self,
        upload_id: &str,
        attachment: InsertAttachmentInput,
        max_total_bytes: u64,
        max_conv_bytes: u64,
    ) -> AppResult<StoredAttachment>;
    async fn abort_upload_session(
        &self,
        conv_id: &str,
        upload_id: &str,
        uploader_bot_id: &str,
    ) -> AppResult<UploadSessionRecord>;
    async fn expire_stale_media(
        &self,
        retention_before_rfc3339: Option<&str>,
    ) -> AppResult<ExpiredMediaCleanup>;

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
    /// Everything still waiting for this bot, regardless of any cursor it kept.
    async fn list_waiting_inbox_events(
        &self,
        recipient_bot_id: &str,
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

    async fn create_oauth_client(
        &self,
        input: CreateOAuthClientInput,
    ) -> AppResult<OAuthClientRecord>;
    async fn get_oauth_client(&self, client_id: &str) -> AppResult<Option<OAuthClientRecord>>;
    async fn create_mcp_link(&self, input: CreateMcpLinkInput) -> AppResult<()>;
    async fn create_oauth_auth_code(&self, input: CreateOAuthAuthCodeInput) -> AppResult<()>;
    async fn exchange_oauth_auth_code(
        &self,
        input: ExchangeAuthCodeInput,
    ) -> AppResult<ExchangeAuthCodeOutcome>;
    async fn find_oauth_token_by_access_hash(
        &self,
        access_token_hash: &str,
    ) -> AppResult<Option<AuthenticatedOAuthToken>>;
    async fn find_oauth_client_id_by_token_hash(
        &self,
        token_hash: &str,
    ) -> AppResult<Option<String>>;
    async fn find_oauth_client_id_by_refresh_hash(
        &self,
        refresh_token_hash: &str,
    ) -> AppResult<Option<String>>;
    async fn rotate_oauth_token(
        &self,
        input: RotateOAuthTokenInput,
    ) -> AppResult<Option<AuthenticatedOAuthToken>>;
    async fn touch_oauth_token(&self, token_id: &str) -> AppResult<()>;
    async fn revoke_oauth_token_by_hash(
        &self,
        token_hash: &str,
        client_id: Option<&str>,
    ) -> AppResult<bool>;
    async fn revoke_oauth_token_by_id(&self, token_id: &str) -> AppResult<bool>;
    async fn list_oauth_tokens(&self) -> AppResult<Vec<OAuthGrantSummary>>;
    async fn cleanup_expired_oauth(
        &self,
        code_before_rfc3339: &str,
        token_before_rfc3339: &str,
        client_before_rfc3339: &str,
    ) -> AppResult<usize>;
}
