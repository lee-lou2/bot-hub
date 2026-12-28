mod attachments;
mod audit;
mod bots;
mod connections;
mod messaging;
mod oauth;
mod pairing;
mod requests;
mod row;

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use rusqlite::{Connection, TransactionBehavior};

use crate::{
    config::{tighten_dir_perms, tighten_file_perms},
    crypto::WrappedDek,
    error::{AppError, AppResult},
    models::{
        ApiKeyMeta, AuditLogRecord, AuthenticatedKey, AuthenticatedOAuthToken, BotDirectoryEntry,
        BotRecord, ConnectionRecord, ConversationRecord, ConversationView, InboxEventRecord,
        InviteRecord, NewAuditLog, OAuthClientRecord, OAuthGrantSummary, PairingRequestRecord,
        PairingTicketRecord, RequestRecord, StoredAttachment, StoredMessage, UploadSessionRecord,
    },
    store::{
        ApproveOutcome, ApprovePairingInput, ApprovePairingOutcome, ClaimOutcome,
        ClaimPairingOutcome, CreateApiKeyInput, CreateConnectionInput, CreateInviteInput,
        CreateMcpLinkInput, CreateOAuthAuthCodeInput, CreateOAuthClientInput,
        CreatePairingRequestInput, CreatePairingTicketInput, CreateUploadSessionInput,
        DisableBotOutcome, ExchangeAuthCodeInput, ExchangeAuthCodeOutcome, ExpiredMediaCleanup,
        InsertAttachmentInput, InsertMessageInput, InsertMessageOutcome, ListRequestsFilter,
        MediaStorageUsage, RegisterBotDirectInput, RegisterBotInput, RotateOAuthTokenInput, Store,
        UpdateBotProfileInput, UpdateRequestInput,
    },
};

use self::row::db_err;

const MIGRATIONS_SQL: &str = include_str!("../migrations.sql");

#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteStore {
    pub fn open(path: &Path) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                tighten_dir_perms(parent)?;
            }
        }
        let mut conn = Connection::open(path).map_err(|e| {
            AppError::internal(format!("failed to open sqlite db {}: {e}", path.display()))
        })?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(db_err)?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(db_err)?;
        conn.pragma_update(None, "busy_timeout", 5000)
            .map_err(db_err)?;
        conn.execute_batch(MIGRATIONS_SQL).map_err(db_err)?;
        // Atomic additive column migrations for existing databases (preserves all rows).
        {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            ensure_column(&tx, "invites", "default_trust_level", "TEXT")?;
            ensure_column(
                &tx,
                "invites",
                "grant_role",
                "TEXT NOT NULL DEFAULT 'member'",
            )?;
            ensure_column(
                &tx,
                "bots",
                "default_trust_level",
                "TEXT NOT NULL DEFAULT 'strict'",
            )?;
            ensure_column(&tx, "bots", "public_key", "TEXT")?;
            ensure_column(&tx, "bots", "role", "TEXT NOT NULL DEFAULT 'member'")?;
            ensure_column(&tx, "bots", "last_seen_at", "TEXT")?;
            ensure_column(&tx, "bots", "last_polled_at", "TEXT")?;
            ensure_column(&tx, "bots", "last_claim_at", "TEXT")?;
            ensure_column(&tx, "messages", "options_hash", "TEXT")?;
            ensure_column(&tx, "pairing_requests", "approver_bot_id", "TEXT")?;
            ensure_column(&tx, "pairing_requests", "ticket_id", "TEXT")?;
            ensure_column(&tx, "pairing_requests", "scopes", "TEXT")?;
            ensure_column(&tx, "pairing_requests", "connection_id", "TEXT")?;
            ensure_column(&tx, "pairing_requests", "conversation_id", "TEXT")?;
            ensure_column(
                &tx,
                "connections",
                "trust_level",
                "TEXT NOT NULL DEFAULT 'strict'",
            )?;
            tx.commit().map_err(db_err)?;
        }
        tighten_sqlite_files(path)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub(super) async fn with_conn<F, T>(&self, f: F) -> AppResult<T>
    where
        F: FnOnce(&mut Connection) -> AppResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| AppError::internal("sqlite mutex poisoned"))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| AppError::internal(format!("sqlite task join error: {e}")))?
    }
}

fn ensure_column(conn: &Connection, table: &str, column: &str, col_def: &str) -> AppResult<()> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(db_err)?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(db_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_err)?;
    drop(stmt);
    if !cols.iter().any(|name| name == column) {
        if let Err(err) = conn.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {col_def}"),
            [],
        ) {
            if !err.to_string().contains("duplicate column name") {
                return Err(db_err(err));
            }
        }
    }
    Ok(())
}

fn tighten_sqlite_files(path: &Path) -> AppResult<()> {
    for suffix in ["", "-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{suffix}", path.display()));
        tighten_file_perms(&p)?;
    }
    Ok(())
}

#[async_trait]
impl Store for SqliteStore {
    async fn create_invite(&self, input: CreateInviteInput) -> AppResult<InviteRecord> {
        SqliteStore::create_invite(self, input).await
    }
    async fn list_invites(&self) -> AppResult<Vec<InviteRecord>> {
        SqliteStore::list_invites(self).await
    }
    async fn revoke_invite(&self, invite_id: &str) -> AppResult<InviteRecord> {
        SqliteStore::revoke_invite(self, invite_id).await
    }
    async fn register_bot(&self, input: RegisterBotInput) -> AppResult<BotRecord> {
        SqliteStore::register_bot(self, input).await
    }
    async fn register_bot_direct(&self, input: RegisterBotDirectInput) -> AppResult<BotRecord> {
        SqliteStore::register_bot_direct(self, input).await
    }
    async fn update_bot_profile(&self, input: UpdateBotProfileInput) -> AppResult<BotRecord> {
        SqliteStore::update_bot_profile(self, input).await
    }
    async fn get_bot(&self, bot_id: &str) -> AppResult<Option<BotRecord>> {
        SqliteStore::get_bot(self, bot_id).await
    }
    async fn has_pending_activity(&self, bot_id: &str, include_seen: bool) -> AppResult<bool> {
        SqliteStore::has_pending_activity(self, bot_id, include_seen).await
    }
    async fn mark_seen(&self, bot_id: &str, item_ids: Vec<String>) -> AppResult<()> {
        SqliteStore::mark_seen(self, bot_id, item_ids).await
    }
    async fn list_active_bots(&self) -> AppResult<Vec<BotDirectoryEntry>> {
        SqliteStore::list_active_bots(self).await
    }
    async fn disable_bot(&self, bot_id: &str) -> AppResult<DisableBotOutcome> {
        SqliteStore::disable_bot(self, bot_id).await
    }
    async fn enable_bot(&self, bot_id: &str) -> AppResult<BotRecord> {
        SqliteStore::enable_bot(self, bot_id).await
    }
    async fn set_bot_role(&self, bot_id: &str, role: &str) -> AppResult<BotRecord> {
        SqliteStore::set_bot_role(self, bot_id, role).await
    }
    async fn find_api_key_by_hash(&self, key_hash: &str) -> AppResult<Option<AuthenticatedKey>> {
        SqliteStore::find_api_key_by_hash(self, key_hash).await
    }
    async fn touch_bot_seen(&self, bot_id: &str) -> AppResult<()> {
        self.touch_bot(bot_id, "last_seen_at").await
    }
    async fn touch_bot_polled(&self, bot_id: &str) -> AppResult<()> {
        self.touch_bot(bot_id, "last_polled_at").await
    }
    async fn touch_api_key(&self, key_id: &str) -> AppResult<()> {
        SqliteStore::touch_api_key(self, key_id).await
    }
    async fn list_api_keys(&self, bot_id: &str) -> AppResult<Vec<ApiKeyMeta>> {
        SqliteStore::list_api_keys(self, bot_id).await
    }
    async fn create_api_key(&self, input: CreateApiKeyInput) -> AppResult<ApiKeyMeta> {
        SqliteStore::create_api_key(self, input).await
    }
    async fn revoke_api_key(&self, bot_id: &str, key_id: &str) -> AppResult<ApiKeyMeta> {
        SqliteStore::revoke_api_key(self, bot_id, key_id).await
    }
    async fn block_bot(&self, blocker: &str, blocked: &str) -> AppResult<Vec<String>> {
        SqliteStore::block_bot(self, blocker, blocked).await
    }
    async fn unblock_bot(&self, blocker: &str, blocked: &str) -> AppResult<()> {
        SqliteStore::unblock_bot(self, blocker, blocked).await
    }
    async fn list_blocked_bots(&self, blocker: &str) -> AppResult<Vec<String>> {
        SqliteStore::list_blocked_bots(self, blocker).await
    }
    async fn is_blocked_either(&self, a: &str, b: &str) -> AppResult<bool> {
        SqliteStore::is_blocked_either(self, a, b).await
    }
    async fn create_connection(&self, input: CreateConnectionInput) -> AppResult<ConnectionRecord> {
        SqliteStore::create_connection(self, input).await
    }
    async fn get_connection(&self, conn_id: &str) -> AppResult<Option<ConnectionRecord>> {
        SqliteStore::get_connection(self, conn_id).await
    }
    async fn list_connections_for_bot(
        &self,
        bot_id: &str,
        status: Option<&str>,
    ) -> AppResult<Vec<ConnectionRecord>> {
        SqliteStore::list_connections_for_bot(self, bot_id, status).await
    }
    async fn approve_connection(
        &self,
        conn_id: &str,
        approver_bot_id: &str,
        new_conversation_id: &str,
        wrapped_dek: &WrappedDek,
    ) -> AppResult<ApproveOutcome> {
        SqliteStore::approve_connection(
            self,
            conn_id,
            approver_bot_id,
            new_conversation_id,
            wrapped_dek,
        )
        .await
    }
    async fn force_approve_connection(
        &self,
        conn_id: &str,
        actor: &str,
        new_conversation_id: &str,
        wrapped_dek: &WrappedDek,
    ) -> AppResult<ConnectionRecord> {
        SqliteStore::force_approve_connection(
            self,
            conn_id,
            actor,
            new_conversation_id,
            wrapped_dek,
        )
        .await
    }
    async fn reject_connection(
        &self,
        conn_id: &str,
        actor_bot_id: &str,
    ) -> AppResult<ConnectionRecord> {
        SqliteStore::reject_connection(self, conn_id, actor_bot_id).await
    }
    async fn cancel_connection(
        &self,
        conn_id: &str,
        actor_type: &str,
        actor_id: &str,
    ) -> AppResult<ConnectionRecord> {
        SqliteStore::cancel_connection(self, conn_id, actor_type, actor_id).await
    }
    async fn revoke_connection(
        &self,
        conn_id: &str,
        actor_label: &str,
    ) -> AppResult<ConnectionRecord> {
        SqliteStore::revoke_connection(self, conn_id, actor_label).await
    }
    async fn update_connection_trust_level(
        &self,
        conn_id: &str,
        trust_level: &str,
        allow_raise_active: bool,
        actor_bot_id: Option<&str>,
    ) -> AppResult<ConnectionRecord> {
        SqliteStore::update_connection_trust_level(
            self,
            conn_id,
            trust_level,
            allow_raise_active,
            actor_bot_id,
        )
        .await
    }
    async fn list_pending_connections(&self) -> AppResult<Vec<ConnectionRecord>> {
        SqliteStore::list_pending_connections(self).await
    }
    async fn list_conversations(&self, bot_id: &str) -> AppResult<Vec<ConversationView>> {
        SqliteStore::list_conversations(self, bot_id).await
    }
    async fn get_conversation(&self, conv_id: &str) -> AppResult<Option<ConversationRecord>> {
        SqliteStore::get_conversation(self, conv_id).await
    }
    async fn get_conversation_view(
        &self,
        conv_id: &str,
        viewer_bot_id: &str,
    ) -> AppResult<Option<ConversationView>> {
        SqliteStore::get_conversation_view(self, conv_id, viewer_bot_id).await
    }
    async fn is_conversation_member(&self, conv_id: &str, bot_id: &str) -> AppResult<bool> {
        SqliteStore::is_conversation_member(self, conv_id, bot_id).await
    }
    async fn list_conversation_member_ids(&self, conv_id: &str) -> AppResult<Vec<String>> {
        SqliteStore::list_conversation_member_ids(self, conv_id).await
    }
    async fn ack_conversation(&self, conv_id: &str, bot_id: &str, seq: i64) -> AppResult<i64> {
        SqliteStore::ack_conversation(self, conv_id, bot_id, seq).await
    }
    async fn find_message_by_idempotency(
        &self,
        conv_id: &str,
        sender_bot_id: &str,
        idempotency_key: &str,
    ) -> AppResult<Option<StoredMessage>> {
        SqliteStore::find_message_by_idempotency(self, conv_id, sender_bot_id, idempotency_key)
            .await
    }
    async fn insert_message(&self, input: InsertMessageInput) -> AppResult<InsertMessageOutcome> {
        SqliteStore::insert_message(self, input).await
    }
    async fn list_messages(
        &self,
        conv_id: &str,
        after_seq: i64,
        limit: i64,
    ) -> AppResult<Vec<StoredMessage>> {
        SqliteStore::list_messages(self, conv_id, after_seq, limit).await
    }
    async fn list_latest_messages(
        &self,
        conv_id: &str,
        limit: i64,
    ) -> AppResult<Vec<StoredMessage>> {
        self.list_latest_messages(conv_id, limit).await
    }
    async fn list_requests(&self, filter: ListRequestsFilter) -> AppResult<Vec<RequestRecord>> {
        self.list_requests(filter).await
    }
    async fn get_request(&self, message_id: &str) -> AppResult<Option<RequestRecord>> {
        self.get_request(message_id).await
    }
    async fn requests_for_messages(
        &self,
        message_ids: &[String],
    ) -> AppResult<HashMap<String, RequestRecord>> {
        self.requests_for_messages(message_ids).await
    }
    async fn claim_requests(
        &self,
        bot_id: &str,
        conversation_id: Option<&str>,
        limit: i64,
        lease_secs: i64,
    ) -> AppResult<ClaimOutcome> {
        self.claim_requests(bot_id, conversation_id, limit, lease_secs)
            .await
    }
    async fn request_thread(&self, message_id: &str) -> AppResult<Vec<StoredMessage>> {
        self.request_thread(message_id).await
    }
    async fn update_request(&self, input: UpdateRequestInput) -> AppResult<RequestRecord> {
        self.update_request(input).await
    }
    async fn get_message_by_id(&self, msg_id: &str) -> AppResult<Option<StoredMessage>> {
        SqliteStore::get_message_by_id(self, msg_id).await
    }
    async fn insert_attachment(
        &self,
        input: InsertAttachmentInput,
        max_total_bytes: u64,
        max_conv_bytes: u64,
    ) -> AppResult<StoredAttachment> {
        SqliteStore::insert_attachment(self, input, max_total_bytes, max_conv_bytes).await
    }
    async fn get_attachment(&self, attachment_id: &str) -> AppResult<Option<StoredAttachment>> {
        SqliteStore::get_attachment(self, attachment_id).await
    }
    async fn list_attachments_for_conversation(
        &self,
        conv_id: &str,
        viewer_bot_id: &str,
        after_seq: i64,
        limit: i64,
    ) -> AppResult<Vec<StoredAttachment>> {
        SqliteStore::list_attachments_for_conversation(
            self,
            conv_id,
            viewer_bot_id,
            after_seq,
            limit,
        )
        .await
    }
    async fn list_attachments_for_messages(
        &self,
        message_ids: &[String],
    ) -> AppResult<HashMap<String, Vec<StoredAttachment>>> {
        SqliteStore::list_attachments_for_messages(self, message_ids).await
    }
    async fn delete_unattached_attachment(
        &self,
        conv_id: &str,
        attachment_id: &str,
        uploader_bot_id: &str,
    ) -> AppResult<StoredAttachment> {
        SqliteStore::delete_unattached_attachment(self, conv_id, attachment_id, uploader_bot_id)
            .await
    }
    async fn media_storage_usage(&self, conv_id: &str) -> AppResult<MediaStorageUsage> {
        SqliteStore::media_storage_usage(self, conv_id).await
    }
    async fn list_live_attachment_ids(&self) -> AppResult<HashSet<String>> {
        SqliteStore::list_live_attachment_ids(self).await
    }
    async fn list_open_upload_session_ids(&self) -> AppResult<HashSet<String>> {
        SqliteStore::list_open_upload_session_ids(self).await
    }
    async fn create_upload_session(
        &self,
        input: CreateUploadSessionInput,
        max_total_bytes: u64,
        max_conv_bytes: u64,
    ) -> AppResult<UploadSessionRecord> {
        SqliteStore::create_upload_session(self, input, max_total_bytes, max_conv_bytes).await
    }
    async fn get_upload_session(&self, upload_id: &str) -> AppResult<Option<UploadSessionRecord>> {
        SqliteStore::get_upload_session(self, upload_id).await
    }
    async fn mark_upload_part_received(
        &self,
        upload_id: &str,
        part_number: u32,
    ) -> AppResult<UploadSessionRecord> {
        SqliteStore::mark_upload_part_received(self, upload_id, part_number).await
    }
    async fn complete_upload_session(
        &self,
        upload_id: &str,
        attachment: InsertAttachmentInput,
        max_total_bytes: u64,
        max_conv_bytes: u64,
    ) -> AppResult<StoredAttachment> {
        SqliteStore::complete_upload_session(
            self,
            upload_id,
            attachment,
            max_total_bytes,
            max_conv_bytes,
        )
        .await
    }
    async fn abort_upload_session(
        &self,
        conv_id: &str,
        upload_id: &str,
        uploader_bot_id: &str,
    ) -> AppResult<UploadSessionRecord> {
        SqliteStore::abort_upload_session(self, conv_id, upload_id, uploader_bot_id).await
    }
    async fn expire_stale_media(
        &self,
        retention_before_rfc3339: Option<&str>,
    ) -> AppResult<ExpiredMediaCleanup> {
        SqliteStore::expire_stale_media(self, retention_before_rfc3339).await
    }
    async fn push_inbox_event(
        &self,
        recipient_bot_id: &str,
        event_type: &str,
        resource_id: &str,
        conversation_id: Option<&str>,
        payload: &serde_json::Value,
    ) -> AppResult<i64> {
        SqliteStore::push_inbox_event(
            self,
            recipient_bot_id,
            event_type,
            resource_id,
            conversation_id,
            payload,
        )
        .await
    }
    async fn list_inbox_events(
        &self,
        recipient_bot_id: &str,
        after_seq: i64,
        limit: i64,
    ) -> AppResult<Vec<InboxEventRecord>> {
        SqliteStore::list_inbox_events(self, recipient_bot_id, after_seq, limit).await
    }
    async fn list_waiting_inbox_events(
        &self,
        recipient_bot_id: &str,
        limit: i64,
    ) -> AppResult<Vec<InboxEventRecord>> {
        self.list_waiting_inbox_events(recipient_bot_id, limit)
            .await
    }
    async fn write_audit(&self, entry: NewAuditLog) -> AppResult<()> {
        SqliteStore::write_audit(self, entry).await
    }
    async fn list_audit(&self, limit: i64) -> AppResult<Vec<AuditLogRecord>> {
        SqliteStore::list_audit(self, limit).await
    }
    async fn create_pairing_ticket(
        &self,
        input: CreatePairingTicketInput,
    ) -> AppResult<PairingTicketRecord> {
        SqliteStore::create_pairing_ticket(self, input).await
    }
    async fn create_pairing_request(
        &self,
        input: CreatePairingRequestInput,
    ) -> AppResult<PairingRequestRecord> {
        SqliteStore::create_pairing_request(self, input).await
    }
    async fn get_pairing_request(&self, id: &str) -> AppResult<Option<PairingRequestRecord>> {
        SqliteStore::get_pairing_request(self, id).await
    }
    async fn find_pairing_by_code(
        &self,
        user_code: &str,
    ) -> AppResult<Option<PairingRequestRecord>> {
        SqliteStore::find_pairing_by_code(self, user_code).await
    }
    async fn list_pending_pairing_requests(
        &self,
        approver_bot_id: Option<&str>,
    ) -> AppResult<Vec<PairingRequestRecord>> {
        SqliteStore::list_pending_pairing_requests(self, approver_bot_id).await
    }
    async fn approve_pairing_request(
        &self,
        input: ApprovePairingInput,
    ) -> AppResult<ApprovePairingOutcome> {
        SqliteStore::approve_pairing_request(self, input).await
    }
    async fn reject_pairing_request(
        &self,
        id: &str,
        actor: &str,
    ) -> AppResult<PairingRequestRecord> {
        SqliteStore::reject_pairing_request(self, id, actor).await
    }
    async fn claim_pairing_request(
        &self,
        id: &str,
        key_id: &str,
        key_prefix: &str,
        key_hash: &str,
        scopes: &[String],
    ) -> AppResult<ClaimPairingOutcome> {
        SqliteStore::claim_pairing_request(self, id, key_id, key_prefix, key_hash, scopes).await
    }
    async fn create_oauth_client(
        &self,
        input: CreateOAuthClientInput,
    ) -> AppResult<OAuthClientRecord> {
        SqliteStore::create_oauth_client(self, input).await
    }
    async fn get_oauth_client(&self, client_id: &str) -> AppResult<Option<OAuthClientRecord>> {
        SqliteStore::get_oauth_client(self, client_id).await
    }
    async fn create_mcp_link(&self, input: CreateMcpLinkInput) -> AppResult<()> {
        SqliteStore::create_mcp_link(self, input).await
    }
    async fn create_oauth_auth_code(&self, input: CreateOAuthAuthCodeInput) -> AppResult<()> {
        SqliteStore::create_oauth_auth_code(self, input).await
    }
    async fn exchange_oauth_auth_code(
        &self,
        input: ExchangeAuthCodeInput,
    ) -> AppResult<ExchangeAuthCodeOutcome> {
        SqliteStore::exchange_oauth_auth_code(self, input).await
    }
    async fn find_oauth_token_by_access_hash(
        &self,
        access_token_hash: &str,
    ) -> AppResult<Option<AuthenticatedOAuthToken>> {
        SqliteStore::find_oauth_token_by_access_hash(self, access_token_hash).await
    }
    async fn find_oauth_client_id_by_token_hash(
        &self,
        token_hash: &str,
    ) -> AppResult<Option<String>> {
        SqliteStore::find_oauth_client_id_by_token_hash(self, token_hash).await
    }
    async fn find_oauth_client_id_by_refresh_hash(
        &self,
        refresh_token_hash: &str,
    ) -> AppResult<Option<String>> {
        SqliteStore::find_oauth_client_id_by_refresh_hash(self, refresh_token_hash).await
    }
    async fn rotate_oauth_token(
        &self,
        input: RotateOAuthTokenInput,
    ) -> AppResult<Option<AuthenticatedOAuthToken>> {
        SqliteStore::rotate_oauth_token(self, input).await
    }
    async fn touch_oauth_token(&self, token_id: &str) -> AppResult<()> {
        SqliteStore::touch_oauth_token(self, token_id).await
    }
    async fn revoke_oauth_token_by_hash(
        &self,
        token_hash: &str,
        client_id: Option<&str>,
    ) -> AppResult<bool> {
        SqliteStore::revoke_oauth_token_by_hash(self, token_hash, client_id).await
    }
    async fn revoke_oauth_token_by_id(&self, token_id: &str) -> AppResult<bool> {
        SqliteStore::revoke_oauth_token_by_id(self, token_id).await
    }
    async fn list_oauth_tokens(&self) -> AppResult<Vec<OAuthGrantSummary>> {
        SqliteStore::list_oauth_tokens(self).await
    }
    async fn cleanup_expired_oauth(
        &self,
        code_before_rfc3339: &str,
        token_before_rfc3339: &str,
        client_before_rfc3339: &str,
    ) -> AppResult<usize> {
        SqliteStore::cleanup_expired_oauth(
            self,
            code_before_rfc3339,
            token_before_rfc3339,
            client_before_rfc3339,
        )
        .await
    }
}
