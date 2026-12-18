use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};

use crate::{
    config::{tighten_dir_perms, tighten_file_perms},
    crypto::{WrappedDek, SCHEME_ENVELOPE_V1},
    error::{AppError, AppResult},
    models::{
        canonical_pair, is_expired, now_rfc3339, trust_rank, ApiKeyMeta, AuditLogRecord,
        AuthenticatedKey, BotDirectoryEntry, BotRecord, ConnectionRecord, ConversationMemberView,
        ConversationRecord, ConversationView, InboxEventRecord, InviteRecord, NewAuditLog,
        PairingRequestRecord, PairingTicketRecord, StoredMessage, TRUST_STRICT,
    },
    store::{
        ApproveOutcome, ApprovePairingInput, ApprovePairingOutcome, ClaimPairingOutcome,
        CreateApiKeyInput, CreateConnectionInput, CreateInviteInput, CreatePairingRequestInput,
        CreatePairingTicketInput, DisableBotOutcome, InsertMessageInput, InsertMessageOutcome,
        RegisterBotDirectInput, RegisterBotInput, Store, UpdateBotProfileInput,
    },
};

const MIGRATIONS_SQL: &str = include_str!("migrations.sql");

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

    async fn with_conn<F, T>(&self, f: F) -> AppResult<T>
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

fn db_err(err: rusqlite::Error) -> AppError {
    AppError::internal(format!("database error: {err}"))
}

fn parse_scopes(raw: &str) -> Vec<String> {
    serde_json::from_str(raw).unwrap_or_default()
}

fn row_invite(row: &Row<'_>) -> rusqlite::Result<InviteRecord> {
    Ok(InviteRecord {
        id: row.get(0)?,
        bound_bot_type: row.get(1)?,
        bound_name: row.get(2)?,
        default_trust_level: row.get(3)?,
        grant_role: row.get(4)?,
        created_by: row.get(5)?,
        expires_at: row.get(6)?,
        used_at: row.get(7)?,
        used_by_bot_id: row.get(8)?,
        revoked_at: row.get(9)?,
        created_at: row.get(10)?,
    })
}

fn row_bot(row: &Row<'_>) -> rusqlite::Result<BotRecord> {
    Ok(BotRecord {
        id: row.get(0)?,
        bot_type: row.get(1)?,
        name: row.get(2)?,
        description: row.get(3)?,
        public_key: row.get(4)?,
        role: row.get(5)?,
        status: row.get(6)?,
        default_trust_level: row.get(7)?,
        created_at: row.get(8)?,
        disabled_at: row.get(9)?,
    })
}

fn row_pairing_ticket(row: &Row<'_>) -> rusqlite::Result<PairingTicketRecord> {
    Ok(PairingTicketRecord {
        id: row.get(0)?,
        issued_by_type: row.get(1)?,
        approver_bot_id: row.get(2)?,
        purpose: row.get(3)?,
        expires_at: row.get(4)?,
        used_at: row.get(5)?,
        used_by_pairing_id: row.get(6)?,
        created_at: row.get(7)?,
    })
}

fn row_pairing(row: &Row<'_>) -> rusqlite::Result<PairingRequestRecord> {
    let scopes_raw: Option<String> = row.get(11)?;
    Ok(PairingRequestRecord {
        id: row.get(0)?,
        user_code: row.get(1)?,
        secret_hash: row.get(2)?,
        bot_type: row.get(3)?,
        name: row.get(4)?,
        description: row.get(5)?,
        public_key: row.get(6)?,
        approver_bot_id: row.get(7)?,
        ticket_id: row.get(8)?,
        status: row.get(9)?,
        trust_level: row.get(10)?,
        scopes: scopes_raw.map(|s| parse_scopes(&s)),
        approved_bot_id: row.get(12)?,
        connection_id: row.get(13)?,
        conversation_id: row.get(14)?,
        expires_at: row.get(15)?,
        resolved_at: row.get(16)?,
        resolved_by: row.get(17)?,
        created_at: row.get(18)?,
    })
}

fn row_connection(row: &Row<'_>) -> rusqlite::Result<ConnectionRecord> {
    let scopes_raw: String = row.get(6)?;
    Ok(ConnectionRecord {
        id: row.get(0)?,
        bot_a_id: row.get(1)?,
        bot_b_id: row.get(2)?,
        requested_by_type: row.get(3)?,
        requested_by_id: row.get(4)?,
        purpose: row.get(5)?,
        scopes: parse_scopes(&scopes_raw),
        trust_level: row.get(7)?,
        status: row.get(8)?,
        approved_a_at: row.get(9)?,
        approved_b_at: row.get(10)?,
        conversation_id: row.get(11)?,
        expires_at: row.get(12)?,
        resolved_at: row.get(13)?,
        resolved_by: row.get(14)?,
        created_at: row.get(15)?,
        updated_at: row.get(16)?,
    })
}

fn row_conversation(row: &Row<'_>) -> rusqlite::Result<ConversationRecord> {
    Ok(ConversationRecord {
        id: row.get(0)?,
        kind: row.get(1)?,
        connection_id: row.get(2)?,
        title: row.get(3)?,
        status: row.get(4)?,
        encryption_scheme: row.get(5)?,
        kek_id: row.get(6)?,
        wrapped_dek: row.get(7)?,
        dek_nonce: row.get(8)?,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
    })
}

fn row_message(row: &Row<'_>) -> rusqlite::Result<StoredMessage> {
    Ok(StoredMessage {
        seq: row.get(0)?,
        id: row.get(1)?,
        conversation_id: row.get(2)?,
        sender_bot_id: row.get(3)?,
        reply_to: row.get(4)?,
        idempotency_key: row.get(5)?,
        encryption_scheme: row.get(6)?,
        key_id: row.get(7)?,
        nonce: row.get(8)?,
        ciphertext: row.get(9)?,
        aad_version: row.get(10)?,
        created_at: row.get(11)?,
    })
}

const SELECT_INVITE: &str = "SELECT id, bound_bot_type, bound_name, default_trust_level, grant_role, created_by, expires_at, used_at, used_by_bot_id, revoked_at, created_at FROM invites";
const SELECT_BOT: &str = "SELECT id, bot_type, name, description, public_key, role, status, default_trust_level, created_at, disabled_at FROM bots";
const SELECT_PAIRING: &str = "SELECT id, user_code, secret_hash, bot_type, name, description, public_key, approver_bot_id, ticket_id, status, trust_level, scopes, approved_bot_id, connection_id, conversation_id, expires_at, resolved_at, resolved_by, created_at FROM pairing_requests";
const SELECT_CONNECTION: &str = "SELECT id, bot_a_id, bot_b_id, requested_by_type, requested_by_id, purpose, scopes, trust_level, status, approved_a_at, approved_b_at, conversation_id, expires_at, resolved_at, resolved_by, created_at, updated_at FROM connections";
const SELECT_CONVERSATION: &str = "SELECT id, kind, connection_id, title, status, encryption_scheme, kek_id, wrapped_dek, dek_nonce, created_at, updated_at FROM conversations";
const SELECT_MESSAGE: &str = "SELECT seq, id, conversation_id, sender_bot_id, reply_to, idempotency_key, encryption_scheme, key_id, nonce, ciphertext, aad_version, created_at FROM messages";

fn fetch_connection_tx(conn: &Connection, id: &str) -> AppResult<Option<ConnectionRecord>> {
    conn.query_row(
        &format!("{SELECT_CONNECTION} WHERE id = ?1"),
        params![id],
        row_connection,
    )
    .optional()
    .map_err(db_err)
}

fn expire_if_needed_tx(
    conn: &Connection,
    mut rec: ConnectionRecord,
) -> AppResult<ConnectionRecord> {
    if rec.status == "pending" && is_expired(&rec.expires_at) {
        let now = now_rfc3339();
        conn.execute(
            "UPDATE connections SET status = 'expired', resolved_at = ?1, resolved_by = 'system', updated_at = ?1 WHERE id = ?2 AND status = 'pending'",
            params![now, rec.id],
        )
        .map_err(db_err)?;
        rec.status = "expired".to_string();
        rec.resolved_at = Some(now.clone());
        rec.resolved_by = Some("system".to_string());
        rec.updated_at = now;
    }
    Ok(rec)
}

fn build_conversation_view(
    conn: &Connection,
    conv: ConversationRecord,
    viewer_bot_id: &str,
) -> AppResult<ConversationView> {
    let mut stmt = conn
        .prepare(
            "SELECT m.bot_id, b.bot_type, b.name, m.role, m.last_read_seq, m.joined_at
             FROM conversation_members m
             JOIN bots b ON b.id = m.bot_id
             WHERE m.conversation_id = ?1 AND m.left_at IS NULL
             ORDER BY m.joined_at ASC, m.bot_id ASC",
        )
        .map_err(db_err)?;
    let members = stmt
        .query_map(params![conv.id], |row| {
            Ok(ConversationMemberView {
                bot_id: row.get(0)?,
                bot_type: row.get(1)?,
                name: row.get(2)?,
                role: row.get(3)?,
                last_read_seq: row.get(4)?,
                joined_at: row.get(5)?,
            })
        })
        .map_err(db_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_err)?;

    let my_last_read_seq = members
        .iter()
        .find(|m| m.bot_id == viewer_bot_id)
        .map(|m| m.last_read_seq)
        .unwrap_or(0);

    let unread_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM messages WHERE conversation_id = ?1 AND seq > ?2 AND sender_bot_id != ?3",
            params![conv.id, my_last_read_seq, viewer_bot_id],
            |row| row.get(0),
        )
        .map_err(db_err)?;

    let trust_level = match &conv.connection_id {
        Some(cid) => conn
            .query_row(
                "SELECT trust_level FROM connections WHERE id = ?1",
                params![cid],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(db_err)?,
        None => None,
    };

    Ok(ConversationView {
        id: conv.id,
        kind: conv.kind,
        connection_id: conv.connection_id,
        trust_level,
        title: conv.title,
        status: conv.status,
        encryption_scheme: conv.encryption_scheme,
        members,
        my_last_read_seq,
        unread_count,
        created_at: conv.created_at,
        updated_at: conv.updated_at,
    })
}

fn is_blocked_tx(conn: &Connection, a: &str, b: &str) -> AppResult<bool> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM blocks WHERE (blocker_bot_id = ?1 AND blocked_bot_id = ?2) OR (blocker_bot_id = ?2 AND blocked_bot_id = ?1)",
            params![a, b],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    Ok(count > 0)
}

#[async_trait]
impl Store for SqliteStore {
    async fn create_invite(&self, input: CreateInviteInput) -> AppResult<InviteRecord> {
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            conn.execute(
                "INSERT INTO invites (id, token_hash, bound_bot_type, bound_name, default_trust_level, grant_role, created_by, expires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'admin', ?7, ?8)",
                params![
                    input.id,
                    input.token_hash,
                    input.bound_bot_type,
                    input.bound_name,
                    input.default_trust_level,
                    input.grant_role,
                    input.expires_at,
                    now
                ],
            )
            .map_err(db_err)?;
            conn.query_row(
                &format!("{SELECT_INVITE} WHERE id = ?1"),
                params![input.id],
                row_invite,
            )
            .map_err(db_err)
        })
        .await
    }

    async fn list_invites(&self) -> AppResult<Vec<InviteRecord>> {
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "{SELECT_INVITE} ORDER BY created_at DESC LIMIT 200"
                ))
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], row_invite)
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    async fn revoke_invite(&self, invite_id: &str) -> AppResult<InviteRecord> {
        let invite_id = invite_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let existing = tx
                .query_row(
                    &format!("{SELECT_INVITE} WHERE id = ?1"),
                    params![invite_id],
                    row_invite,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| AppError::not_found("invite_not_found", "invite not found"))?;
            if existing.used_at.is_some() {
                return Err(AppError::conflict(
                    "invite_already_used",
                    "invite has already been used",
                ));
            }
            if existing.revoked_at.is_some() {
                tx.commit().map_err(db_err)?;
                return Ok(existing);
            }
            let now = now_rfc3339();
            tx.execute(
                "UPDATE invites SET revoked_at = ?1 WHERE id = ?2",
                params![now, invite_id],
            )
            .map_err(db_err)?;
            let updated = tx
                .query_row(
                    &format!("{SELECT_INVITE} WHERE id = ?1"),
                    params![invite_id],
                    row_invite,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(updated)
        })
        .await
    }

    async fn register_bot(&self, input: RegisterBotInput) -> AppResult<BotRecord> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let invite = tx
                .query_row(
                    &format!("{SELECT_INVITE} WHERE token_hash = ?1"),
                    params![input.invite_token_hash],
                    row_invite,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| {
                    AppError::unauthorized("invalid_invite", "invite token is invalid")
                })?;

            if invite.revoked_at.is_some() {
                return Err(AppError::unauthorized(
                    "revoked_invite",
                    "invite token has been revoked",
                ));
            }
            if invite.used_at.is_some() {
                return Err(AppError::conflict(
                    "invite_already_used",
                    "invite token has already been used",
                ));
            }
            if is_expired(&invite.expires_at) {
                return Err(AppError::unauthorized(
                    "expired_invite",
                    "invite token has expired",
                ));
            }
            if let Some(bound_type) = &invite.bound_bot_type {
                if bound_type != &input.bot_type {
                    return Err(AppError::forbidden(
                        "invite_binding_mismatch",
                        "bot_type does not match invite binding",
                    ));
                }
            }
            if let Some(bound_name) = &invite.bound_name {
                if bound_name != &input.name {
                    return Err(AppError::forbidden(
                        "invite_binding_mismatch",
                        "name does not match invite binding",
                    ));
                }
            }

            let dup: Option<String> = tx
                .query_row(
                    "SELECT id FROM bots WHERE bot_type = ?1 AND name = ?2 LIMIT 1",
                    params![input.bot_type, input.name],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if dup.is_some() {
                return Err(AppError::conflict(
                    "bot_already_exists",
                    "a bot with the same bot_type and name already exists",
                ));
            }

            let default_trust = invite
                .default_trust_level
                .as_deref()
                .unwrap_or(TRUST_STRICT);
            let now = now_rfc3339();
            tx.execute(
                "INSERT INTO bots (id, bot_type, name, description, public_key, role, status, default_trust_level, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?8)",
                params![
                    input.bot_id,
                    input.bot_type,
                    input.name,
                    input.description,
                    input.public_key,
                    invite.grant_role,
                    default_trust,
                    now
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(fe, _)
                    if fe.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    AppError::conflict(
                        "bot_already_exists",
                        "a bot with the same bot_type and name already exists",
                    )
                }
                other => db_err(other),
            })?;

            if input.issue_api_key {
                let scopes_json = serde_json::to_string(&input.scopes)
                    .map_err(|e| AppError::internal(format!("failed to serialize scopes: {e}")))?;
                tx.execute(
                    "INSERT INTO api_keys (id, bot_id, key_prefix, key_hash, scopes, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        input.key_id,
                        input.bot_id,
                        input.key_prefix,
                        input.key_hash,
                        scopes_json,
                        now
                    ],
                )
                .map_err(db_err)?;
            }

            let changed = tx
                .execute(
                    "UPDATE invites SET used_at = ?1, used_by_bot_id = ?2
                     WHERE id = ?3 AND used_at IS NULL AND revoked_at IS NULL",
                    params![now, input.bot_id, invite.id],
                )
                .map_err(db_err)?;
            if changed != 1 {
                return Err(AppError::conflict(
                    "invite_already_used",
                    "invite token was consumed concurrently",
                ));
            }

            let bot = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![input.bot_id],
                    row_bot,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(bot)
        })
        .await
    }

    async fn register_bot_direct(&self, input: RegisterBotDirectInput) -> AppResult<BotRecord> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let dup: Option<String> = tx
                .query_row(
                    "SELECT id FROM bots WHERE bot_type = ?1 AND name = ?2 LIMIT 1",
                    params![input.bot_type, input.name],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if dup.is_some() {
                return Err(AppError::conflict(
                    "bot_already_exists",
                    "a bot with the same bot_type and name already exists",
                ));
            }
            let now = now_rfc3339();
            tx.execute(
                "INSERT INTO bots (id, bot_type, name, description, status, default_trust_level, created_at)
                 VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?6)",
                params![
                    input.bot_id,
                    input.bot_type,
                    input.name,
                    input.description,
                    input.default_trust_level,
                    now
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(fe, _)
                    if fe.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    AppError::conflict(
                        "bot_already_exists",
                        "a bot with the same bot_type and name already exists",
                    )
                }
                other => db_err(other),
            })?;
            let scopes_json = serde_json::to_string(&input.scopes)
                .map_err(|e| AppError::internal(format!("failed to serialize scopes: {e}")))?;
            tx.execute(
                "INSERT INTO api_keys (id, bot_id, key_prefix, key_hash, scopes, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    input.key_id,
                    input.bot_id,
                    input.key_prefix,
                    input.key_hash,
                    scopes_json,
                    now
                ],
            )
            .map_err(db_err)?;
            let bot = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![input.bot_id],
                    row_bot,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(bot)
        })
        .await
    }

    async fn update_bot_profile(&self, input: UpdateBotProfileInput) -> AppResult<BotRecord> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let current = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![input.bot_id],
                    row_bot,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| AppError::not_found("bot_not_found", "bot not found"))?;
            let new_name = input.name.unwrap_or_else(|| current.name.clone());
            let new_desc = input
                .description
                .unwrap_or_else(|| current.description.clone());
            if new_name != current.name {
                let dup: Option<String> = tx
                    .query_row(
                        "SELECT id FROM bots WHERE bot_type = ?1 AND name = ?2 AND id != ?3 LIMIT 1",
                        params![current.bot_type, new_name, current.id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(db_err)?;
                if dup.is_some() {
                    return Err(AppError::conflict(
                        "bot_already_exists",
                        "a bot with the same bot_type and name already exists",
                    ));
                }
            }
            tx.execute(
                "UPDATE bots SET name = ?1, description = ?2 WHERE id = ?3",
                params![new_name, new_desc, current.id],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(fe, _)
                    if fe.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    AppError::conflict(
                        "bot_already_exists",
                        "a bot with the same bot_type and name already exists",
                    )
                }
                other => db_err(other),
            })?;
            let updated = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![current.id],
                    row_bot,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(updated)
        })
        .await
    }

    async fn get_bot(&self, bot_id: &str) -> AppResult<Option<BotRecord>> {
        let bot_id = bot_id.to_string();
        self.with_conn(move |conn| {
            conn.query_row(
                &format!("{SELECT_BOT} WHERE id = ?1"),
                params![bot_id],
                row_bot,
            )
            .optional()
            .map_err(db_err)
        })
        .await
    }

    async fn has_pending_activity(&self, bot_id: &str) -> AppResult<bool> {
        let bot_id = bot_id.to_string();
        self.with_conn(move |conn| {
            let active: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM bots WHERE id = ?1 AND status = 'active' LIMIT 1",
                    params![bot_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if active.is_none() {
                return Ok(false);
            }

            let now = now_rfc3339();
            let pending_conn: i64 = conn
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM connections
                        WHERE status = 'pending'
                          AND expires_at > ?2
                          AND ((bot_a_id = ?1 AND approved_a_at IS NULL)
                            OR (bot_b_id = ?1 AND approved_b_at IS NULL))
                    )",
                    params![bot_id, now],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            if pending_conn != 0 {
                return Ok(true);
            }

            let pending_pairing: i64 = conn
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM pairing_requests
                        WHERE status = 'pending'
                          AND expires_at > ?2
                          AND approver_bot_id = ?1
                    )",
                    params![bot_id, now],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            if pending_pairing != 0 {
                return Ok(true);
            }

            let unread_msg: i64 = conn
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1
                        FROM conversation_members cm
                        JOIN messages m ON m.conversation_id = cm.conversation_id
                        WHERE cm.bot_id = ?1
                          AND cm.left_at IS NULL
                          AND m.sender_bot_id != ?1
                          AND m.seq > cm.last_read_seq
                    )",
                    params![bot_id],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            Ok(unread_msg != 0)
        })
        .await
    }

    async fn list_active_bots(&self) -> AppResult<Vec<BotDirectoryEntry>> {
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare("SELECT id, bot_type, name, description FROM bots WHERE status = 'active' ORDER BY created_at ASC")
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(BotDirectoryEntry {
                        id: row.get(0)?,
                        bot_type: row.get(1)?,
                        name: row.get(2)?,
                        description: row.get(3)?,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    async fn disable_bot(&self, bot_id: &str) -> AppResult<DisableBotOutcome> {
        let bot_id = bot_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let exists = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![bot_id],
                    row_bot,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| AppError::not_found("bot_not_found", "bot not found"))?;
            let now = now_rfc3339();
            if exists.status != "disabled" {
                tx.execute(
                    "UPDATE bots SET status = 'disabled', disabled_at = ?1 WHERE id = ?2",
                    params![now, bot_id],
                )
                .map_err(db_err)?;
            }
            let mut stmt = tx
                .prepare(
                    "SELECT id, conversation_id FROM connections
                     WHERE (bot_a_id = ?1 OR bot_b_id = ?1) AND status IN ('pending', 'active')",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![bot_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            drop(stmt);
            let mut closed_conversation_ids = Vec::new();
            for (cid, conv_id) in rows {
                tx.execute(
                    "UPDATE connections SET status = 'revoked', resolved_at = ?1, resolved_by = 'admin', updated_at = ?1 WHERE id = ?2",
                    params![now, cid],
                )
                .map_err(db_err)?;
                if let Some(conv) = conv_id {
                    tx.execute(
                        "UPDATE conversations SET status = 'closed', updated_at = ?1 WHERE id = ?2",
                        params![now, conv],
                    )
                    .map_err(db_err)?;
                    closed_conversation_ids.push(conv);
                }
            }
            let bot = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![bot_id],
                    row_bot,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(DisableBotOutcome {
                bot,
                closed_conversation_ids,
            })
        })
        .await
    }

    async fn enable_bot(&self, bot_id: &str) -> AppResult<BotRecord> {
        let bot_id = bot_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let exists = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![bot_id],
                    row_bot,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| AppError::not_found("bot_not_found", "bot not found"))?;
            if exists.status != "active" {
                tx.execute(
                    "UPDATE bots SET status = 'active', disabled_at = NULL WHERE id = ?1",
                    params![bot_id],
                )
                .map_err(db_err)?;
            }
            let bot = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![bot_id],
                    row_bot,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(bot)
        })
        .await
    }

    async fn set_bot_role(&self, bot_id: &str, role: &str) -> AppResult<BotRecord> {
        let bot_id = bot_id.to_string();
        let role = role.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let changed = tx
                .execute(
                    "UPDATE bots SET role = ?1 WHERE id = ?2",
                    params![role, bot_id],
                )
                .map_err(db_err)?;
            if changed == 0 {
                return Err(AppError::not_found("bot_not_found", "bot not found"));
            }
            let bot = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![bot_id],
                    row_bot,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(bot)
        })
        .await
    }

    async fn find_api_key_by_hash(&self, key_hash: &str) -> AppResult<Option<AuthenticatedKey>> {
        let key_hash = key_hash.to_string();
        self.with_conn(move |conn| {
            conn.query_row(
                "SELECT k.id, k.scopes, k.expires_at, k.revoked_at,
                        b.id, b.bot_type, b.name, b.description, b.public_key, b.role, b.status, b.default_trust_level, b.created_at, b.disabled_at
                 FROM api_keys k
                 JOIN bots b ON b.id = k.bot_id
                 WHERE k.key_hash = ?1",
                params![key_hash],
                |row| {
                    let scopes_raw: String = row.get(1)?;
                    Ok(AuthenticatedKey {
                        key_id: row.get(0)?,
                        scopes: parse_scopes(&scopes_raw),
                        expires_at: row.get(2)?,
                        revoked_at: row.get(3)?,
                        bot: BotRecord {
                            id: row.get(4)?,
                            bot_type: row.get(5)?,
                            name: row.get(6)?,
                            description: row.get(7)?,
                            public_key: row.get(8)?,
                            role: row.get(9)?,
                            status: row.get(10)?,
                            default_trust_level: row.get(11)?,
                            created_at: row.get(12)?,
                            disabled_at: row.get(13)?,
                        },
                    })
                },
            )
            .optional()
            .map_err(db_err)
        })
        .await
    }

    async fn touch_api_key(&self, key_id: &str) -> AppResult<()> {
        let key_id = key_id.to_string();
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            conn.execute(
                "UPDATE api_keys SET last_used_at = ?1 WHERE id = ?2",
                params![now, key_id],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn list_api_keys(&self, bot_id: &str) -> AppResult<Vec<ApiKeyMeta>> {
        let bot_id = bot_id.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare("SELECT id, bot_id, key_prefix, scopes, expires_at, revoked_at, last_used_at, created_at FROM api_keys WHERE bot_id = ?1 ORDER BY created_at DESC")
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![bot_id], |row| {
                    let scopes_raw: String = row.get(3)?;
                    Ok(ApiKeyMeta {
                        id: row.get(0)?,
                        bot_id: row.get(1)?,
                        key_prefix: row.get(2)?,
                        scopes: parse_scopes(&scopes_raw),
                        expires_at: row.get(4)?,
                        revoked_at: row.get(5)?,
                        last_used_at: row.get(6)?,
                        created_at: row.get(7)?,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    async fn create_api_key(&self, input: CreateApiKeyInput) -> AppResult<ApiKeyMeta> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let now = now_rfc3339();
            let scopes_json = serde_json::to_string(&input.scopes).map_err(|e| {
                AppError::internal(format!("failed to serialize scopes: {e}"))
            })?;
            tx.execute(
                "INSERT INTO api_keys (id, bot_id, key_prefix, key_hash, scopes, expires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    input.key_id,
                    input.bot_id,
                    input.key_prefix,
                    input.key_hash,
                    scopes_json,
                    input.expires_at,
                    now
                ],
            )
            .map_err(db_err)?;
            if let Some(old_id) = input.revoke_key_id {
                tx.execute(
                    "UPDATE api_keys SET revoked_at = ?1 WHERE id = ?2 AND bot_id = ?3 AND revoked_at IS NULL",
                    params![now, old_id, input.bot_id],
                )
                .map_err(db_err)?;
            }
            let meta = tx
                .query_row(
                    "SELECT id, bot_id, key_prefix, scopes, expires_at, revoked_at, last_used_at, created_at FROM api_keys WHERE id = ?1",
                    params![input.key_id],
                    |row| {
                        let sr: String = row.get(3)?;
                        Ok(ApiKeyMeta {
                            id: row.get(0)?,
                            bot_id: row.get(1)?,
                            key_prefix: row.get(2)?,
                            scopes: parse_scopes(&sr),
                            expires_at: row.get(4)?,
                            revoked_at: row.get(5)?,
                            last_used_at: row.get(6)?,
                            created_at: row.get(7)?,
                        })
                    },
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(meta)
        })
        .await
    }

    async fn revoke_api_key(&self, bot_id: &str, key_id: &str) -> AppResult<ApiKeyMeta> {
        let bot_id = bot_id.to_string();
        let key_id = key_id.to_string();
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            let changed = conn
                .execute(
                    "UPDATE api_keys SET revoked_at = COALESCE(revoked_at, ?1) WHERE id = ?2 AND bot_id = ?3",
                    params![now, key_id, bot_id],
                )
                .map_err(db_err)?;
            if changed == 0 {
                return Err(AppError::not_found("key_not_found", "API key not found"));
            }
            conn.query_row(
                "SELECT id, bot_id, key_prefix, scopes, expires_at, revoked_at, last_used_at, created_at FROM api_keys WHERE id = ?1",
                params![key_id],
                |row| {
                    let sr: String = row.get(3)?;
                    Ok(ApiKeyMeta {
                        id: row.get(0)?,
                        bot_id: row.get(1)?,
                        key_prefix: row.get(2)?,
                        scopes: parse_scopes(&sr),
                        expires_at: row.get(4)?,
                        revoked_at: row.get(5)?,
                        last_used_at: row.get(6)?,
                        created_at: row.get(7)?,
                    })
                },
            )
            .map_err(db_err)
        })
        .await
    }

    async fn block_bot(&self, blocker: &str, blocked: &str) -> AppResult<Vec<String>> {
        let blocker = blocker.to_string();
        let blocked = blocked.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let now = now_rfc3339();
            tx.execute(
                "INSERT OR IGNORE INTO blocks (blocker_bot_id, blocked_bot_id, created_at) VALUES (?1, ?2, ?3)",
                params![blocker, blocked, now],
            )
            .map_err(db_err)?;
            let (a, b) = canonical_pair(&blocker, &blocked);
            let mut stmt = tx
                .prepare("SELECT id, conversation_id FROM connections WHERE bot_a_id = ?1 AND bot_b_id = ?2 AND status IN ('pending', 'active')")
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![a, b], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            drop(stmt);
            let mut closed_convs = Vec::new();
            for (cid, conv_id) in rows {
                tx.execute(
                    "UPDATE connections SET status = 'revoked', resolved_at = ?1, resolved_by = ?2, updated_at = ?1 WHERE id = ?3",
                    params![now, blocker, cid],
                )
                .map_err(db_err)?;
                if let Some(conv) = conv_id {
                    tx.execute(
                        "UPDATE conversations SET status = 'closed', updated_at = ?1 WHERE id = ?2",
                        params![now, conv],
                    )
                    .map_err(db_err)?;
                    closed_convs.push(conv);
                }
            }
            tx.commit().map_err(db_err)?;
            Ok(closed_convs)
        })
        .await
    }

    async fn unblock_bot(&self, blocker: &str, blocked: &str) -> AppResult<()> {
        let blocker = blocker.to_string();
        let blocked = blocked.to_string();
        self.with_conn(move |conn| {
            conn.execute(
                "DELETE FROM blocks WHERE blocker_bot_id = ?1 AND blocked_bot_id = ?2",
                params![blocker, blocked],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn list_blocked_bots(&self, blocker: &str) -> AppResult<Vec<String>> {
        let blocker = blocker.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare("SELECT blocked_bot_id FROM blocks WHERE blocker_bot_id = ?1 ORDER BY created_at DESC")
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![blocker], |r| r.get(0))
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    async fn is_blocked_either(&self, a: &str, b: &str) -> AppResult<bool> {
        let a = a.to_string();
        let b = b.to_string();
        self.with_conn(move |conn| is_blocked_tx(conn, &a, &b))
            .await
    }

    async fn create_connection(&self, input: CreateConnectionInput) -> AppResult<ConnectionRecord> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            if is_blocked_tx(&tx, &input.bot_a_id, &input.bot_b_id)? {
                return Err(AppError::forbidden(
                    "bot_blocked",
                    "cannot create connection because one bot has blocked the other",
                ));
            }
            // Expire any stale pending connection for the same pair first.
            let existing = tx
                .query_row(
                    &format!("{SELECT_CONNECTION} WHERE bot_a_id = ?1 AND bot_b_id = ?2 AND status IN ('pending', 'active') LIMIT 1"),
                    params![input.bot_a_id, input.bot_b_id],
                    row_connection,
                )
                .optional()
                .map_err(db_err)?;
            if let Some(rec) = existing {
                let rec = expire_if_needed_tx(&tx, rec)?;
                if rec.status == "pending" || rec.status == "active" {
                    return Err(AppError::conflict(
                        "connection_exists",
                        format!("a {} connection already exists between these bots", rec.status),
                    ));
                }
            }

            let now = now_rfc3339();
            let approved_a = input.pre_approve_a.then(|| now.clone());
            let approved_b = input.pre_approve_b.then(|| now.clone());
            let scopes_json = serde_json::to_string(&input.scopes).map_err(|e| {
                AppError::internal(format!("failed to serialize scopes: {e}"))
            })?;
            tx.execute(
                "INSERT INTO connections (id, bot_a_id, bot_b_id, requested_by_type, requested_by_id, purpose, scopes, trust_level, status, approved_a_at, approved_b_at, expires_at, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, ?10, ?11, ?12, ?12)",
                params![
                    input.id,
                    input.bot_a_id,
                    input.bot_b_id,
                    input.requested_by_type,
                    input.requested_by_id,
                    input.purpose,
                    scopes_json,
                    input.trust_level,
                    approved_a,
                    approved_b,
                    input.expires_at,
                    now
                ],
            )
            .map_err(db_err)?;
            let created = fetch_connection_tx(&tx, &input.id)?
                .ok_or_else(|| AppError::internal("created connection missing"))?;
            tx.commit().map_err(db_err)?;
            Ok(created)
        })
        .await
    }

    async fn get_connection(&self, conn_id: &str) -> AppResult<Option<ConnectionRecord>> {
        let conn_id = conn_id.to_string();
        self.with_conn(move |conn| match fetch_connection_tx(conn, &conn_id)? {
            Some(rec) => Ok(Some(expire_if_needed_tx(conn, rec)?)),
            None => Ok(None),
        })
        .await
    }

    async fn list_connections_for_bot(
        &self,
        bot_id: &str,
        status: Option<&str>,
    ) -> AppResult<Vec<ConnectionRecord>> {
        let bot_id = bot_id.to_string();
        let status = status.map(str::to_string);
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "{SELECT_CONNECTION}
                     WHERE bot_a_id = ?1 OR bot_b_id = ?1 OR (requested_by_type = 'bot' AND requested_by_id = ?1)
                     ORDER BY updated_at DESC"
                ))
                .map_err(db_err)?;
            let raw = stmt
                .query_map(params![bot_id], row_connection)
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            drop(stmt);
            let mut out = Vec::with_capacity(raw.len());
            for rec in raw {
                let rec = expire_if_needed_tx(conn, rec)?;
                if let Some(ref st) = status {
                    if &rec.status != st {
                        continue;
                    }
                }
                out.push(rec);
            }
            Ok(out)
        })
        .await
    }

    async fn approve_connection(
        &self,
        conn_id: &str,
        approver_bot_id: &str,
        new_conversation_id: &str,
        wrapped_dek: &WrappedDek,
    ) -> AppResult<ApproveOutcome> {
        let conn_id = conn_id.to_string();
        let approver = approver_bot_id.to_string();
        let new_conv_id = new_conversation_id.to_string();
        let wrapped = wrapped_dek.clone();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let rec = fetch_connection_tx(&tx, &conn_id)?
                .ok_or_else(|| AppError::not_found("connection_not_found", "connection not found"))?;
            let rec = expire_if_needed_tx(&tx, rec)?;

            let is_a = rec.bot_a_id == approver;
            let is_b = rec.bot_b_id == approver;
            if !is_a && !is_b {
                return Err(AppError::forbidden(
                    "not_connection_party",
                    "only participating bots can approve a connection",
                ));
            }
            if rec.status == "expired" {
                tx.commit().map_err(db_err)?;
                return Err(AppError::conflict(
                    "connection_expired",
                    "connection request has expired",
                ));
            }
            if rec.status != "pending" {
                return Err(AppError::conflict(
                    "invalid_connection_state",
                    format!("cannot approve connection in status '{}'", rec.status),
                ));
            }
            if is_blocked_tx(&tx, &rec.bot_a_id, &rec.bot_b_id)? {
                return Err(AppError::forbidden(
                    "bot_blocked",
                    "cannot approve connection because a block is active",
                ));
            }

            let now = now_rfc3339();
            if is_a && rec.approved_a_at.is_none() {
                tx.execute(
                    "UPDATE connections SET approved_a_at = ?1, updated_at = ?1 WHERE id = ?2",
                    params![now, rec.id],
                )
                .map_err(db_err)?;
            } else if is_b && rec.approved_b_at.is_none() {
                tx.execute(
                    "UPDATE connections SET approved_b_at = ?1, updated_at = ?1 WHERE id = ?2",
                    params![now, rec.id],
                )
                .map_err(db_err)?;
            }

            let after = fetch_connection_tx(&tx, &rec.id)?
                .ok_or_else(|| AppError::internal("connection disappeared"))?;
            let mut became_active = false;
            if after.approved_a_at.is_some() && after.approved_b_at.is_some() {
                tx.execute(
                    "INSERT INTO conversations (id, kind, connection_id, status, encryption_scheme, kek_id, wrapped_dek, dek_nonce, created_at, updated_at)
                     VALUES (?1, 'direct', ?2, 'active', ?3, ?4, ?5, ?6, ?7, ?7)",
                    params![
                        new_conv_id,
                        after.id,
                        SCHEME_ENVELOPE_V1,
                        wrapped.kek_id,
                        wrapped.wrapped_dek,
                        wrapped.dek_nonce,
                        now
                    ],
                )
                .map_err(db_err)?;
                tx.execute(
                    "INSERT INTO conversation_members (conversation_id, bot_id, role, last_read_seq, joined_at)
                     VALUES (?1, ?2, 'member', 0, ?3), (?1, ?4, 'member', 0, ?3)",
                    params![new_conv_id, after.bot_a_id, now, after.bot_b_id],
                )
                .map_err(db_err)?;
                tx.execute(
                    "UPDATE connections SET status = 'active', conversation_id = ?1, resolved_at = ?2, resolved_by = ?3, updated_at = ?2 WHERE id = ?4",
                    params![new_conv_id, now, approver, after.id],
                )
                .map_err(db_err)?;
                became_active = true;
            }
            let final_rec = fetch_connection_tx(&tx, &rec.id)?
                .ok_or_else(|| AppError::internal("connection disappeared"))?;
            tx.commit().map_err(db_err)?;
            Ok(ApproveOutcome {
                connection: final_rec,
                became_active,
            })
        })
        .await
    }

    async fn reject_connection(
        &self,
        conn_id: &str,
        actor_bot_id: &str,
    ) -> AppResult<ConnectionRecord> {
        let conn_id = conn_id.to_string();
        let actor = actor_bot_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let rec = fetch_connection_tx(&tx, &conn_id)?
                .ok_or_else(|| AppError::not_found("connection_not_found", "connection not found"))?;
            let rec = expire_if_needed_tx(&tx, rec)?;
            if rec.bot_a_id != actor && rec.bot_b_id != actor {
                return Err(AppError::forbidden(
                    "not_connection_party",
                    "only participating bots can reject a connection",
                ));
            }
            if rec.status != "pending" {
                return Err(AppError::conflict(
                    "invalid_connection_state",
                    format!("cannot reject connection in status '{}'", rec.status),
                ));
            }
            let now = now_rfc3339();
            tx.execute(
                "UPDATE connections SET status = 'rejected', resolved_at = ?1, resolved_by = ?2, updated_at = ?1 WHERE id = ?3",
                params![now, actor, rec.id],
            )
            .map_err(db_err)?;
            let updated = fetch_connection_tx(&tx, &rec.id)?.unwrap();
            tx.commit().map_err(db_err)?;
            Ok(updated)
        })
        .await
    }

    async fn cancel_connection(
        &self,
        conn_id: &str,
        actor_type: &str,
        actor_id: &str,
    ) -> AppResult<ConnectionRecord> {
        let conn_id = conn_id.to_string();
        let actor_type = actor_type.to_string();
        let actor_id = actor_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let rec = fetch_connection_tx(&tx, &conn_id)?
                .ok_or_else(|| AppError::not_found("connection_not_found", "connection not found"))?;
            let rec = expire_if_needed_tx(&tx, rec)?;
            let is_requester =
                rec.requested_by_type == actor_type && rec.requested_by_id == actor_id;
            if !is_requester && actor_type != "admin" {
                return Err(AppError::forbidden(
                    "not_requester",
                    "only the requester can cancel a pending connection",
                ));
            }
            if rec.status != "pending" {
                return Err(AppError::conflict(
                    "invalid_connection_state",
                    format!("cannot cancel connection in status '{}'", rec.status),
                ));
            }
            let now = now_rfc3339();
            tx.execute(
                "UPDATE connections SET status = 'cancelled', resolved_at = ?1, resolved_by = ?2, updated_at = ?1 WHERE id = ?3",
                params![now, actor_id, rec.id],
            )
            .map_err(db_err)?;
            let updated = fetch_connection_tx(&tx, &rec.id)?.unwrap();
            tx.commit().map_err(db_err)?;
            Ok(updated)
        })
        .await
    }

    async fn revoke_connection(
        &self,
        conn_id: &str,
        actor_label: &str,
    ) -> AppResult<ConnectionRecord> {
        let conn_id = conn_id.to_string();
        let actor = actor_label.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let rec = fetch_connection_tx(&tx, &conn_id)?
                .ok_or_else(|| AppError::not_found("connection_not_found", "connection not found"))?;
            if rec.status != "active" && rec.status != "pending" {
                return Err(AppError::conflict(
                    "invalid_connection_state",
                    format!("cannot revoke connection in status '{}'", rec.status),
                ));
            }
            let now = now_rfc3339();
            tx.execute(
                "UPDATE connections SET status = 'revoked', resolved_at = ?1, resolved_by = ?2, updated_at = ?1 WHERE id = ?3",
                params![now, actor, rec.id],
            )
            .map_err(db_err)?;
            if let Some(conv_id) = &rec.conversation_id {
                tx.execute(
                    "UPDATE conversations SET status = 'closed', updated_at = ?1 WHERE id = ?2",
                    params![now, conv_id],
                )
                .map_err(db_err)?;
            }
            let updated = fetch_connection_tx(&tx, &rec.id)?.unwrap();
            tx.commit().map_err(db_err)?;
            Ok(updated)
        })
        .await
    }

    async fn update_connection_trust_level(
        &self,
        conn_id: &str,
        trust_level: &str,
        allow_raise_active: bool,
        actor_bot_id: Option<&str>,
    ) -> AppResult<ConnectionRecord> {
        let conn_id = conn_id.to_string();
        let trust_level = trust_level.to_string();
        let actor_bot = actor_bot_id.map(str::to_string);
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let rec = fetch_connection_tx(&tx, &conn_id)?
                .ok_or_else(|| AppError::not_found("connection_not_found", "connection not found"))?;
            let rec = expire_if_needed_tx(&tx, rec)?;
            if rec.status != "pending" && rec.status != "active" {
                return Err(AppError::conflict(
                    "invalid_connection_state",
                    format!("cannot update trust_level in status '{}'", rec.status),
                ));
            }
            if let Some(ref bot_id) = actor_bot {
                let is_a = rec.bot_a_id == *bot_id;
                let is_b = rec.bot_b_id == *bot_id;
                if !is_a && !is_b {
                    return Err(AppError::forbidden(
                        "not_connection_party",
                        "only participating bots or admin can change trust_level",
                    ));
                }
                let is_raise = trust_rank(&trust_level) > trust_rank(&rec.trust_level);
                if is_raise && !allow_raise_active {
                    return Err(AppError::forbidden(
                        "admin_required_to_raise_trust",
                        "bots may only lower trust_level; ask the admin to raise it or create a new connection",
                    ));
                }
            }
            let now = now_rfc3339();
            tx.execute(
                "UPDATE connections SET trust_level = ?1, updated_at = ?2 WHERE id = ?3",
                params![trust_level, now, rec.id],
            )
            .map_err(db_err)?;
            let updated = fetch_connection_tx(&tx, &rec.id)?.unwrap();
            tx.commit().map_err(db_err)?;
            Ok(updated)
        })
        .await
    }

    async fn list_pending_connections(&self) -> AppResult<Vec<ConnectionRecord>> {
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "{SELECT_CONNECTION} WHERE status = 'pending' ORDER BY created_at DESC LIMIT 100"
                ))
                .map_err(db_err)?;
            let raw = stmt
                .query_map([], row_connection)
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            drop(stmt);
            let mut out = Vec::new();
            for rec in raw {
                let rec = expire_if_needed_tx(conn, rec)?;
                if rec.status == "pending" {
                    out.push(rec);
                }
            }
            Ok(out)
        })
        .await
    }

    async fn list_conversations(&self, bot_id: &str) -> AppResult<Vec<ConversationView>> {
        let bot_id = bot_id.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "{SELECT_CONVERSATION}
                     WHERE id IN (SELECT conversation_id FROM conversation_members WHERE bot_id = ?1 AND left_at IS NULL)
                     ORDER BY updated_at DESC"
                ))
                .map_err(db_err)?;
            let convs = stmt
                .query_map(params![bot_id], row_conversation)
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            drop(stmt);
            let mut out = Vec::with_capacity(convs.len());
            for c in convs {
                out.push(build_conversation_view(conn, c, &bot_id)?);
            }
            Ok(out)
        })
        .await
    }

    async fn get_conversation(&self, conv_id: &str) -> AppResult<Option<ConversationRecord>> {
        let conv_id = conv_id.to_string();
        self.with_conn(move |conn| {
            conn.query_row(
                &format!("{SELECT_CONVERSATION} WHERE id = ?1"),
                params![conv_id],
                row_conversation,
            )
            .optional()
            .map_err(db_err)
        })
        .await
    }

    async fn get_conversation_view(
        &self,
        conv_id: &str,
        viewer_bot_id: &str,
    ) -> AppResult<Option<ConversationView>> {
        let conv_id = conv_id.to_string();
        let viewer = viewer_bot_id.to_string();
        self.with_conn(move |conn| {
            let conv = conn
                .query_row(
                    &format!("{SELECT_CONVERSATION} WHERE id = ?1"),
                    params![conv_id],
                    row_conversation,
                )
                .optional()
                .map_err(db_err)?;
            match conv {
                Some(c) => Ok(Some(build_conversation_view(conn, c, &viewer)?)),
                None => Ok(None),
            }
        })
        .await
    }

    async fn is_conversation_member(&self, conv_id: &str, bot_id: &str) -> AppResult<bool> {
        let conv_id = conv_id.to_string();
        let bot_id = bot_id.to_string();
        self.with_conn(move |conn| {
            let cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM conversation_members WHERE conversation_id = ?1 AND bot_id = ?2 AND left_at IS NULL",
                    params![conv_id, bot_id],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            Ok(cnt > 0)
        })
        .await
    }

    async fn list_conversation_member_ids(&self, conv_id: &str) -> AppResult<Vec<String>> {
        let conv_id = conv_id.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare("SELECT bot_id FROM conversation_members WHERE conversation_id = ?1 AND left_at IS NULL")
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![conv_id], |r| r.get(0))
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    async fn ack_conversation(&self, conv_id: &str, bot_id: &str, seq: i64) -> AppResult<i64> {
        let conv_id = conv_id.to_string();
        let bot_id = bot_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let max_seq: i64 = tx
                .query_row(
                    "SELECT COALESCE(MAX(seq), 0) FROM messages WHERE conversation_id = ?1",
                    params![conv_id],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            let clamped = seq.clamp(0, max_seq);
            let changed = tx
                .execute(
                    "UPDATE conversation_members SET last_read_seq = MAX(last_read_seq, ?1)
                     WHERE conversation_id = ?2 AND bot_id = ?3 AND left_at IS NULL",
                    params![clamped, conv_id, bot_id],
                )
                .map_err(db_err)?;
            if changed == 0 {
                return Err(AppError::forbidden(
                    "not_conversation_member",
                    "not a member of this conversation",
                ));
            }
            let current: i64 = tx
                .query_row(
                    "SELECT last_read_seq FROM conversation_members WHERE conversation_id = ?1 AND bot_id = ?2",
                    params![conv_id, bot_id],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(current)
        })
        .await
    }

    async fn find_message_by_idempotency(
        &self,
        conv_id: &str,
        sender_bot_id: &str,
        idempotency_key: &str,
    ) -> AppResult<Option<StoredMessage>> {
        let conv_id = conv_id.to_string();
        let sender = sender_bot_id.to_string();
        let key = idempotency_key.to_string();
        self.with_conn(move |conn| {
            conn.query_row(
                &format!("{SELECT_MESSAGE} WHERE conversation_id = ?1 AND sender_bot_id = ?2 AND idempotency_key = ?3"),
                params![conv_id, sender, key],
                row_message,
            )
            .optional()
            .map_err(db_err)
        })
        .await
    }

    async fn insert_message(&self, input: InsertMessageInput) -> AppResult<InsertMessageOutcome> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            if let Some(ref idem) = input.idempotency_key {
                if let Some(existing) = tx
                    .query_row(
                        &format!("{SELECT_MESSAGE} WHERE conversation_id = ?1 AND sender_bot_id = ?2 AND idempotency_key = ?3"),
                        params![input.conversation_id, input.sender_bot_id, idem],
                        row_message,
                    )
                    .optional()
                    .map_err(db_err)?
                {
                    tx.commit().map_err(db_err)?;
                    return Ok(InsertMessageOutcome {
                        message: existing,
                        created: false,
                    });
                }
            }
            if let Some(ref reply_to) = input.reply_to {
                let exists: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM messages WHERE id = ?1 AND conversation_id = ?2",
                        params![reply_to, input.conversation_id],
                        |r| r.get(0),
                    )
                    .map_err(db_err)?;
                if exists == 0 {
                    return Err(AppError::bad_request(
                        "invalid_reply_to",
                        "reply_to message not found in this conversation",
                    ));
                }
            }
            let now = now_rfc3339();
            tx.execute(
                "INSERT INTO messages (id, conversation_id, sender_bot_id, reply_to, idempotency_key, encryption_scheme, key_id, nonce, ciphertext, aad_version, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    input.id,
                    input.conversation_id,
                    input.sender_bot_id,
                    input.reply_to,
                    input.idempotency_key,
                    input.encryption_scheme,
                    input.key_id,
                    input.nonce,
                    input.ciphertext,
                    input.aad_version,
                    now
                ],
            )
            .map_err(db_err)?;
            tx.execute(
                "UPDATE conversations SET updated_at = ?1 WHERE id = ?2",
                params![now, input.conversation_id],
            )
            .map_err(db_err)?;
            let msg = tx
                .query_row(
                    &format!("{SELECT_MESSAGE} WHERE id = ?1"),
                    params![input.id],
                    row_message,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(InsertMessageOutcome {
                message: msg,
                created: true,
            })
        })
        .await
    }

    async fn list_messages(
        &self,
        conv_id: &str,
        after_seq: i64,
        limit: i64,
    ) -> AppResult<Vec<StoredMessage>> {
        let conv_id = conv_id.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "{SELECT_MESSAGE} WHERE conversation_id = ?1 AND seq > ?2 ORDER BY seq ASC LIMIT ?3"
                ))
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![conv_id, after_seq, limit], row_message)
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    async fn get_message_by_id(&self, msg_id: &str) -> AppResult<Option<StoredMessage>> {
        let msg_id = msg_id.to_string();
        self.with_conn(move |conn| {
            conn.query_row(
                &format!("{SELECT_MESSAGE} WHERE id = ?1"),
                params![msg_id],
                row_message,
            )
            .optional()
            .map_err(db_err)
        })
        .await
    }

    async fn push_inbox_event(
        &self,
        recipient_bot_id: &str,
        event_type: &str,
        resource_id: &str,
        conversation_id: Option<&str>,
        payload: &serde_json::Value,
    ) -> AppResult<i64> {
        let recipient = recipient_bot_id.to_string();
        let event_type = event_type.to_string();
        let resource_id = resource_id.to_string();
        let conversation_id = conversation_id.map(str::to_string);
        let payload_str = serde_json::to_string(payload)
            .map_err(|e| AppError::internal(format!("failed to serialize inbox payload: {e}")))?;
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            conn.execute(
                "INSERT INTO inbox_events (recipient_bot_id, event_type, resource_id, conversation_id, payload, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![recipient, event_type, resource_id, conversation_id, payload_str, now],
            )
            .map_err(db_err)?;
            Ok(conn.last_insert_rowid())
        })
        .await
    }

    async fn list_inbox_events(
        &self,
        recipient_bot_id: &str,
        after_seq: i64,
        limit: i64,
    ) -> AppResult<Vec<InboxEventRecord>> {
        let recipient = recipient_bot_id.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, recipient_bot_id, event_type, resource_id, conversation_id, payload, created_at
                     FROM inbox_events
                     WHERE recipient_bot_id = ?1 AND seq > ?2
                     ORDER BY seq ASC
                     LIMIT ?3",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![recipient, after_seq, limit], |row| {
                    let payload_raw: String = row.get(5)?;
                    let payload = serde_json::from_str(&payload_raw)
                        .unwrap_or_else(|_| serde_json::json!({}));
                    Ok(InboxEventRecord {
                        seq: row.get(0)?,
                        recipient_bot_id: row.get(1)?,
                        event_type: row.get(2)?,
                        resource_id: row.get(3)?,
                        conversation_id: row.get(4)?,
                        payload,
                        created_at: row.get(6)?,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    async fn write_audit(&self, entry: NewAuditLog) -> AppResult<()> {
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            let detail_str = entry
                .detail
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|e| AppError::internal(format!("failed to serialize audit detail: {e}")))?;
            conn.execute(
                "INSERT INTO audit_logs (actor_type, actor_id, action, target_type, target_id, detail, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    entry.actor_type,
                    entry.actor_id,
                    entry.action,
                    entry.target_type,
                    entry.target_id,
                    detail_str,
                    now
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn list_audit(&self, limit: i64) -> AppResult<Vec<AuditLogRecord>> {
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, actor_type, actor_id, action, target_type, target_id, detail, created_at
                     FROM audit_logs
                     ORDER BY seq DESC
                     LIMIT ?1",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![limit], |row| {
                    let detail_raw: Option<String> = row.get(6)?;
                    let detail = detail_raw.and_then(|s| serde_json::from_str(&s).ok());
                    Ok(AuditLogRecord {
                        seq: row.get(0)?,
                        actor_type: row.get(1)?,
                        actor_id: row.get(2)?,
                        action: row.get(3)?,
                        target_type: row.get(4)?,
                        target_id: row.get(5)?,
                        detail,
                        created_at: row.get(7)?,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    async fn create_pairing_ticket(
        &self,
        input: CreatePairingTicketInput,
    ) -> AppResult<PairingTicketRecord> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let now = now_rfc3339();
            // Prune expired or used tickets so code hashes don't linger.
            tx.execute(
                "DELETE FROM pairing_tickets WHERE expires_at <= ?1 OR used_at IS NOT NULL",
                params![now],
            )
            .map_err(db_err)?;
            tx.execute(
                "INSERT INTO pairing_tickets (id, code_hash, issued_by_type, approver_bot_id, purpose, expires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    input.id,
                    input.code_hash,
                    input.issued_by_type,
                    input.approver_bot_id,
                    input.purpose,
                    input.expires_at,
                    now
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(fe, _)
                    if fe.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    AppError::conflict("code_collision", "ticket code collision; retry")
                }
                other => db_err(other),
            })?;
            let rec = tx
                .query_row(
                    "SELECT id, issued_by_type, approver_bot_id, purpose, expires_at, used_at, used_by_pairing_id, created_at
                     FROM pairing_tickets WHERE id = ?1",
                    params![input.id],
                    row_pairing_ticket,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(rec)
        })
        .await
    }

    async fn create_pairing_request(
        &self,
        input: CreatePairingRequestInput,
    ) -> AppResult<PairingRequestRecord> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let now = now_rfc3339();
            // Prune expired pending requests so user_code can be cleanly reused later.
            tx.execute(
                "UPDATE pairing_requests SET status = 'expired', resolved_at = ?1, resolved_by = 'system'
                 WHERE status = 'pending' AND expires_at <= ?1",
                params![now],
            )
            .map_err(db_err)?;
            let dup: Option<String> = tx
                .query_row(
                    "SELECT id FROM bots WHERE bot_type = ?1 AND name = ?2 LIMIT 1",
                    params![input.bot_type, input.name],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if dup.is_some() {
                return Err(AppError::conflict(
                    "bot_already_exists",
                    "a bot with the same bot_type and name already exists",
                ));
            }

            let (mut approver_bot_id, mut ticket_id) = (None, None);
            if let Some(ref code_hash) = input.ticket_code_hash {
                let found: Option<(String, Option<String>, String, Option<String>)> = tx
                    .query_row(
                        "SELECT id, approver_bot_id, expires_at, used_at FROM pairing_tickets WHERE code_hash = ?1",
                        params![code_hash],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()
                    .map_err(db_err)?;
                let Some((tid, abid, exp, used)) = found else {
                    return Err(AppError::unauthorized(
                        "invalid_pairing_ticket",
                        "pairing code is invalid or expired",
                    ));
                };
                if used.is_some() || is_expired(&exp) {
                    return Err(AppError::unauthorized(
                        "invalid_pairing_ticket",
                        "pairing code is invalid or expired",
                    ));
                }
                approver_bot_id = abid;
                ticket_id = Some(tid);
            }

            tx.execute(
                "DELETE FROM pairing_requests WHERE user_code = ?1 AND status IN ('expired', 'rejected', 'claimed')",
                params![input.user_code],
            )
            .map_err(db_err)?;
            tx.execute(
                "INSERT INTO pairing_requests (id, user_code, secret_hash, bot_type, name, description, public_key, approver_bot_id, ticket_id, status, expires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'pending', ?10, ?11)",
                params![
                    input.id,
                    input.user_code,
                    input.secret_hash,
                    input.bot_type,
                    input.name,
                    input.description,
                    input.public_key,
                    approver_bot_id,
                    ticket_id,
                    input.expires_at,
                    now
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(fe, _)
                    if fe.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    AppError::conflict("code_collision", "pairing code collision; retry")
                }
                other => db_err(other),
            })?;

            if let Some(ref tid) = ticket_id {
                let changed = tx
                    .execute(
                        "UPDATE pairing_tickets SET used_at = ?1, used_by_pairing_id = ?2
                         WHERE id = ?3 AND used_at IS NULL",
                        params![now, input.id, tid],
                    )
                    .map_err(db_err)?;
                if changed != 1 {
                    return Err(AppError::unauthorized(
                        "invalid_pairing_ticket",
                        "pairing code was already used",
                    ));
                }
            }

            let rec = tx
                .query_row(
                    &format!("{SELECT_PAIRING} WHERE id = ?1"),
                    params![input.id],
                    row_pairing,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(rec)
        })
        .await
    }

    async fn get_pairing_request(&self, id: &str) -> AppResult<Option<PairingRequestRecord>> {
        let id = id.to_string();
        self.with_conn(move |conn| {
            let rec = conn
                .query_row(
                    &format!("{SELECT_PAIRING} WHERE id = ?1"),
                    params![id],
                    row_pairing,
                )
                .optional()
                .map_err(db_err)?;
            if let Some(mut r) = rec {
                if r.status == "pending" && is_expired(&r.expires_at) {
                    let now = now_rfc3339();
                    let _ = conn.execute(
                        "UPDATE pairing_requests SET status = 'expired', resolved_at = ?1, resolved_by = 'system' WHERE id = ?2 AND status = 'pending'",
                        params![now, r.id],
                    );
                    r.status = "expired".to_string();
                    r.resolved_at = Some(now);
                    r.resolved_by = Some("system".to_string());
                }
                return Ok(Some(r));
            }
            Ok(None)
        })
        .await
    }

    async fn find_pairing_by_code(
        &self,
        user_code: &str,
    ) -> AppResult<Option<PairingRequestRecord>> {
        let code = user_code.trim().to_string();
        self.with_conn(move |conn| {
            let rec = conn
                .query_row(
                    &format!("{SELECT_PAIRING} WHERE user_code = ?1"),
                    params![code],
                    row_pairing,
                )
                .optional()
                .map_err(db_err)?;
            if let Some(mut r) = rec {
                if r.status == "pending" && is_expired(&r.expires_at) {
                    let now = now_rfc3339();
                    let _ = conn.execute(
                        "UPDATE pairing_requests SET status = 'expired', resolved_at = ?1, resolved_by = 'system' WHERE id = ?2 AND status = 'pending'",
                        params![now, r.id],
                    );
                    r.status = "expired".to_string();
                    r.resolved_at = Some(now);
                    r.resolved_by = Some("system".to_string());
                }
                return Ok(Some(r));
            }
            Ok(None)
        })
        .await
    }

    async fn list_pending_pairing_requests(
        &self,
        approver_bot_id: Option<&str>,
    ) -> AppResult<Vec<PairingRequestRecord>> {
        let approver = approver_bot_id.map(str::to_string);
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            let _ = conn.execute(
                "UPDATE pairing_requests SET status = 'expired', resolved_at = ?1, resolved_by = 'system'
                 WHERE status = 'pending' AND expires_at <= ?1",
                params![now],
            );
            let rows = if let Some(ref abid) = approver {
                let mut stmt = conn
                    .prepare(&format!(
                        "{SELECT_PAIRING} WHERE status = 'pending' AND approver_bot_id = ?1 ORDER BY created_at DESC LIMIT 100"
                    ))
                    .map_err(db_err)?;
                let v = stmt
                    .query_map(params![abid], row_pairing)
                    .map_err(db_err)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(db_err)?;
                v
            } else {
                let mut stmt = conn
                    .prepare(&format!(
                        "{SELECT_PAIRING} WHERE status = 'pending' ORDER BY created_at DESC LIMIT 100"
                    ))
                    .map_err(db_err)?;
                let v = stmt
                    .query_map([], row_pairing)
                    .map_err(db_err)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(db_err)?;
                v
            };
            Ok(rows)
        })
        .await
    }

    async fn approve_pairing_request(
        &self,
        input: ApprovePairingInput,
    ) -> AppResult<ApprovePairingOutcome> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let mut rec = tx
                .query_row(
                    &format!("{SELECT_PAIRING} WHERE id = ?1"),
                    params![input.id],
                    row_pairing,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| {
                    AppError::not_found("pairing_not_found", "pairing request not found")
                })?;
            let now = now_rfc3339();
            if rec.status == "pending" && is_expired(&rec.expires_at) {
                tx.execute(
                    "UPDATE pairing_requests SET status = 'expired', resolved_at = ?1, resolved_by = 'system' WHERE id = ?2",
                    params![now, rec.id],
                )
                .map_err(db_err)?;
                tx.commit().map_err(db_err)?;
                return Err(AppError::conflict(
                    "pairing_expired",
                    "pairing request has expired",
                ));
            }
            if rec.status != "pending" {
                return Err(AppError::conflict(
                    "invalid_pairing_state",
                    format!("cannot approve pairing in status '{}'", rec.status),
                ));
            }
            let dup: Option<String> = tx
                .query_row(
                    "SELECT id FROM bots WHERE bot_type = ?1 AND name = ?2 LIMIT 1",
                    params![rec.bot_type, rec.name],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if dup.is_some() {
                return Err(AppError::conflict(
                    "bot_already_exists",
                    "a bot with the same bot_type and name already exists",
                ));
            }
            // Newly paired bots always receive role='member' (never 'approver').
            tx.execute(
                "INSERT INTO bots (id, bot_type, name, description, public_key, role, status, default_trust_level, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'member', 'active', ?6, ?7)",
                params![
                    input.bot_id,
                    rec.bot_type,
                    rec.name,
                    rec.description,
                    rec.public_key,
                    input.trust_level,
                    now
                ],
            )
            .map_err(db_err)?;

            let scopes_json = serde_json::to_string(&input.scopes)
                .map_err(|e| AppError::internal(format!("failed to serialize scopes: {e}")))?;

            let mut created_conn = None;
            let mut conn_id_opt = None;
            let mut conv_id_opt = None;
            if input.connect_to_approver {
                if let Some(ref main_id) = rec.approver_bot_id {
                    let main_active: Option<i64> = tx
                        .query_row(
                            "SELECT 1 FROM bots WHERE id = ?1 AND status = 'active' LIMIT 1",
                            params![main_id],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(db_err)?;
                    if main_active.is_some() {
                        let wrapped = input.wrapped_dek.as_ref().ok_or_else(|| {
                            AppError::internal("missing wrapped DEK for auto-connect")
                        })?;
                        let (canon_a, canon_b) = canonical_pair(main_id, &input.bot_id);
                        tx.execute(
                            "INSERT INTO conversations (id, kind, connection_id, status, encryption_scheme, kek_id, wrapped_dek, dek_nonce, created_at, updated_at)
                             VALUES (?1, 'direct', ?2, 'active', ?3, ?4, ?5, ?6, ?7, ?7)",
                            params![
                                input.new_conversation_id,
                                input.new_connection_id,
                                SCHEME_ENVELOPE_V1,
                                wrapped.kek_id,
                                wrapped.wrapped_dek,
                                wrapped.dek_nonce,
                                now
                            ],
                        )
                        .map_err(db_err)?;
                        tx.execute(
                            "INSERT INTO conversation_members (conversation_id, bot_id, role, last_read_seq, joined_at)
                             VALUES (?1, ?2, 'member', 0, ?3), (?1, ?4, 'member', 0, ?3)",
                            params![input.new_conversation_id, canon_a, now, canon_b],
                        )
                        .map_err(db_err)?;
                        let (req_type, req_id) = if let Some(bid) = input.actor.strip_prefix("bot:") {
                            ("bot", bid)
                        } else {
                            ("admin", input.actor.as_str())
                        };
                        tx.execute(
                            "INSERT INTO connections (id, bot_a_id, bot_b_id, requested_by_type, requested_by_id, purpose, scopes, trust_level, status, approved_a_at, approved_b_at, conversation_id, expires_at, resolved_at, resolved_by, created_at, updated_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, 'paired via approver', ?6, ?7, 'active', ?8, ?8, ?9, ?8, ?8, ?10, ?8, ?8)",
                            params![
                                input.new_connection_id,
                                canon_a,
                                canon_b,
                                req_type,
                                req_id,
                                scopes_json,
                                input.trust_level,
                                now,
                                input.new_conversation_id,
                                input.actor
                            ],
                        )
                        .map_err(db_err)?;
                        created_conn = fetch_connection_tx(&tx, &input.new_connection_id)?;
                        conn_id_opt = Some(input.new_connection_id.clone());
                        conv_id_opt = Some(input.new_conversation_id.clone());
                    }
                }
            }

            tx.execute(
                "UPDATE pairing_requests
                 SET status = 'approved', trust_level = ?1, scopes = ?2, approved_bot_id = ?3, connection_id = ?4, conversation_id = ?5, resolved_at = ?6, resolved_by = ?7
                 WHERE id = ?8 AND status = 'pending'",
                params![
                    input.trust_level,
                    scopes_json,
                    input.bot_id,
                    conn_id_opt,
                    conv_id_opt,
                    now,
                    input.actor,
                    rec.id
                ],
            )
            .map_err(db_err)?;
            rec.status = "approved".to_string();
            rec.trust_level = Some(input.trust_level);
            rec.scopes = Some(input.scopes);
            rec.approved_bot_id = Some(input.bot_id.clone());
            rec.connection_id = conn_id_opt;
            rec.conversation_id = conv_id_opt;
            rec.resolved_at = Some(now);
            rec.resolved_by = Some(input.actor);
            let bot = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![input.bot_id],
                    row_bot,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(ApprovePairingOutcome {
                pairing: rec,
                bot,
                connection: created_conn,
            })
        })
        .await
    }

    async fn reject_pairing_request(
        &self,
        id: &str,
        actor: &str,
    ) -> AppResult<PairingRequestRecord> {
        let id = id.to_string();
        let actor = actor.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let mut rec = tx
                .query_row(
                    &format!("{SELECT_PAIRING} WHERE id = ?1"),
                    params![id],
                    row_pairing,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| {
                    AppError::not_found("pairing_not_found", "pairing request not found")
                })?;
            let now = now_rfc3339();
            if rec.status == "pending" && is_expired(&rec.expires_at) {
                tx.execute(
                    "UPDATE pairing_requests SET status = 'expired', resolved_at = ?1, resolved_by = 'system' WHERE id = ?2",
                    params![now, rec.id],
                )
                .map_err(db_err)?;
                tx.commit().map_err(db_err)?;
                return Err(AppError::conflict(
                    "pairing_expired",
                    "pairing request has expired",
                ));
            }
            if rec.status != "pending" {
                return Err(AppError::conflict(
                    "invalid_pairing_state",
                    format!("cannot reject pairing in status '{}'", rec.status),
                ));
            }
            tx.execute(
                "UPDATE pairing_requests SET status = 'rejected', resolved_at = ?1, resolved_by = ?2 WHERE id = ?3",
                params![now, actor, rec.id],
            )
            .map_err(db_err)?;
            rec.status = "rejected".to_string();
            rec.resolved_at = Some(now);
            rec.resolved_by = Some(actor);
            tx.commit().map_err(db_err)?;
            Ok(rec)
        })
        .await
    }

    async fn claim_pairing_request(
        &self,
        id: &str,
        key_id: &str,
        key_prefix: &str,
        key_hash: &str,
        scopes: &[String],
    ) -> AppResult<ClaimPairingOutcome> {
        let id = id.to_string();
        let key_id = key_id.to_string();
        let key_prefix = key_prefix.to_string();
        let key_hash = key_hash.to_string();
        let scopes = scopes.to_vec();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let mut rec = tx
                .query_row(
                    &format!("{SELECT_PAIRING} WHERE id = ?1"),
                    params![id],
                    row_pairing,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| {
                    AppError::not_found("pairing_not_found", "pairing request not found")
                })?;
            if rec.status == "claimed" {
                return Err(AppError::Api {
                    status: axum::http::StatusCode::GONE,
                    code: "pairing_already_claimed",
                    message: "pairing credentials were already delivered once".to_string(),
                });
            }
            if rec.status != "approved" {
                return Err(AppError::conflict(
                    "invalid_pairing_state",
                    format!("pairing is in status '{}'", rec.status),
                ));
            }
            let bot_id = rec
                .approved_bot_id
                .clone()
                .ok_or_else(|| AppError::internal("approved pairing missing bot_id"))?;
            let changed = tx
                .execute(
                    "UPDATE pairing_requests SET status = 'claimed' WHERE id = ?1 AND status = 'approved'",
                    params![rec.id],
                )
                .map_err(db_err)?;
            if changed != 1 {
                return Err(AppError::Api {
                    status: axum::http::StatusCode::GONE,
                    code: "pairing_already_claimed",
                    message: "pairing credentials were already delivered once".to_string(),
                });
            }
            let bot = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![bot_id],
                    row_bot,
                )
                .map_err(db_err)?;
            let issued_key_id = if bot.public_key.is_none() {
                let now = now_rfc3339();
                let scopes_json = serde_json::to_string(&scopes)
                    .map_err(|e| AppError::internal(format!("failed to serialize scopes: {e}")))?;
                tx.execute(
                    "INSERT INTO api_keys (id, bot_id, key_prefix, key_hash, scopes, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![key_id, bot.id, key_prefix, key_hash, scopes_json, now],
                )
                .map_err(db_err)?;
                Some(key_id)
            } else {
                None
            };
            rec.status = "claimed".to_string();
            tx.commit().map_err(db_err)?;
            Ok(ClaimPairingOutcome {
                pairing: rec,
                bot,
                key_id: issued_key_id,
            })
        })
        .await
    }
}
