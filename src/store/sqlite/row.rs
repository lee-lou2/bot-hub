use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::{
    crypto::{WrappedDek, SCHEME_ENVELOPE_V1},
    error::{AppError, AppResult},
    models::{
        is_expired, now_rfc3339, ApiKeyMeta, BotRecord, ConnectionRecord, ConversationMemberView,
        ConversationRecord, ConversationView, InviteRecord, PairingRequestRecord,
        PairingTicketRecord, StoredAttachment, StoredMessage, UploadSessionRecord,
    },
};

pub(super) fn db_err(err: rusqlite::Error) -> AppError {
    AppError::internal(format!("database error: {err}"))
}

pub(super) fn parse_scopes(raw: &str) -> Vec<String> {
    serde_json::from_str(raw).unwrap_or_default()
}

pub(super) fn row_invite(row: &Row<'_>) -> rusqlite::Result<InviteRecord> {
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

pub(super) fn row_bot(row: &Row<'_>) -> rusqlite::Result<BotRecord> {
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

pub(super) fn row_pairing_ticket(row: &Row<'_>) -> rusqlite::Result<PairingTicketRecord> {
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

pub(super) fn row_pairing(row: &Row<'_>) -> rusqlite::Result<PairingRequestRecord> {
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

pub(super) fn row_connection(row: &Row<'_>) -> rusqlite::Result<ConnectionRecord> {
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

pub(super) fn row_conversation(row: &Row<'_>) -> rusqlite::Result<ConversationRecord> {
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

pub(super) fn row_message(row: &Row<'_>) -> rusqlite::Result<StoredMessage> {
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
        options_hash: row.get(12)?,
    })
}

pub(super) fn row_attachment(row: &Row<'_>) -> rusqlite::Result<StoredAttachment> {
    Ok(StoredAttachment {
        seq: row.get(0)?,
        id: row.get(1)?,
        conversation_id: row.get(2)?,
        uploader_bot_id: row.get(3)?,
        message_id: row.get(4)?,
        kind: row.get(5)?,
        detected_content_type: row.get(6)?,
        size_bytes: row.get(7)?,
        encrypted_size_bytes: row.get(8)?,
        chunk_size: row.get(9)?,
        chunk_count: row.get(10)?,
        sha256: row.get(11)?,
        encryption_scheme: row.get(12)?,
        key_id: row.get(13)?,
        wrapped_fek: row.get(14)?,
        fek_nonce: row.get(15)?,
        nonce_prefix: row.get(16)?,
        meta_nonce: row.get(17)?,
        meta_ciphertext: row.get(18)?,
        aad_version: row.get(19)?,
        status: row.get(20)?,
        expires_at: row.get(21)?,
        created_at: row.get(22)?,
    })
}

pub(super) fn row_upload_session(row: &Row<'_>) -> rusqlite::Result<UploadSessionRecord> {
    let received_raw: String = row.get(7)?;
    Ok(UploadSessionRecord {
        id: row.get(0)?,
        attachment_id: row.get(1)?,
        conversation_id: row.get(2)?,
        uploader_bot_id: row.get(3)?,
        total_size: row.get(4)?,
        part_size: row.get(5)?,
        total_parts: row.get(6)?,
        received_parts: serde_json::from_str(&received_raw).unwrap_or_default(),
        expected_sha256: row.get(8)?,
        wrapped_fek: row.get(9)?,
        fek_nonce: row.get(10)?,
        nonce_prefix: row.get(11)?,
        meta_nonce: row.get(12)?,
        meta_ciphertext: row.get(13)?,
        status: row.get(14)?,
        expires_at: row.get(15)?,
        created_at: row.get(16)?,
        updated_at: row.get(17)?,
    })
}

pub(super) const SELECT_INVITE: &str = "SELECT id, bound_bot_type, bound_name, default_trust_level, grant_role, created_by, expires_at, used_at, used_by_bot_id, revoked_at, created_at FROM invites";
pub(super) const SELECT_BOT: &str = "SELECT id, bot_type, name, description, public_key, role, status, default_trust_level, created_at, disabled_at FROM bots";
pub(super) const SELECT_PAIRING: &str = "SELECT id, user_code, secret_hash, bot_type, name, description, public_key, approver_bot_id, ticket_id, status, trust_level, scopes, approved_bot_id, connection_id, conversation_id, expires_at, resolved_at, resolved_by, created_at FROM pairing_requests";
pub(super) const SELECT_CONNECTION: &str = "SELECT id, bot_a_id, bot_b_id, requested_by_type, requested_by_id, purpose, scopes, trust_level, status, approved_a_at, approved_b_at, conversation_id, expires_at, resolved_at, resolved_by, created_at, updated_at FROM connections";
pub(super) const SELECT_CONVERSATION: &str = "SELECT id, kind, connection_id, title, status, encryption_scheme, kek_id, wrapped_dek, dek_nonce, created_at, updated_at FROM conversations";
pub(super) const SELECT_MESSAGE: &str = "SELECT seq, id, conversation_id, sender_bot_id, reply_to, idempotency_key, encryption_scheme, key_id, nonce, ciphertext, aad_version, created_at, options_hash FROM messages";
pub(super) const SELECT_ATTACHMENT: &str = "SELECT seq, id, conversation_id, uploader_bot_id, message_id, kind, detected_content_type, size_bytes, encrypted_size_bytes, chunk_size, chunk_count, sha256, encryption_scheme, key_id, wrapped_fek, fek_nonce, nonce_prefix, meta_nonce, meta_ciphertext, aad_version, status, expires_at, created_at FROM attachments";
pub(super) const SELECT_UPLOAD_SESSION: &str = "SELECT id, attachment_id, conversation_id, uploader_bot_id, total_size, part_size, total_parts, received_parts, expected_sha256, wrapped_fek, fek_nonce, nonce_prefix, meta_nonce, meta_ciphertext, status, expires_at, created_at, updated_at FROM upload_sessions";

pub(super) fn fetch_connection_tx(
    conn: &Connection,
    id: &str,
) -> AppResult<Option<ConnectionRecord>> {
    conn.query_row(
        &format!("{SELECT_CONNECTION} WHERE id = ?1"),
        params![id],
        row_connection,
    )
    .optional()
    .map_err(db_err)
}

pub(super) fn expire_if_needed_tx(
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

pub(super) fn build_conversation_view(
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

pub(super) fn is_blocked_tx(conn: &Connection, a: &str, b: &str) -> AppResult<bool> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM blocks WHERE (blocker_bot_id = ?1 AND blocked_bot_id = ?2) OR (blocker_bot_id = ?2 AND blocked_bot_id = ?1)",
            params![a, b],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    Ok(count > 0)
}

pub(super) const SELECT_API_KEY: &str =
    "SELECT id, bot_id, key_prefix, scopes, expires_at, revoked_at, last_used_at, created_at FROM api_keys";

pub(super) fn row_api_key(row: &Row<'_>) -> rusqlite::Result<ApiKeyMeta> {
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
}

pub(super) fn map_bot_unique_err(err: rusqlite::Error) -> AppError {
    match err {
        rusqlite::Error::SqliteFailure(fe, _)
            if fe.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            AppError::conflict(
                "bot_already_exists",
                "a bot with the same bot_type and name already exists",
            )
        }
        other => db_err(other),
    }
}

pub(super) fn ensure_bot_name_available_tx(
    conn: &Connection,
    bot_type: &str,
    name: &str,
) -> AppResult<()> {
    let dup: Option<String> = conn
        .query_row(
            "SELECT id FROM bots WHERE bot_type = ?1 AND name = ?2 LIMIT 1",
            params![bot_type, name],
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
    Ok(())
}

pub(super) fn expire_pending_pairings_tx(conn: &Connection, now: &str) -> AppResult<()> {
    conn.execute(
        "UPDATE pairing_requests SET status = 'expired', resolved_at = ?1, resolved_by = 'system'
         WHERE status = 'pending' AND expires_at <= ?1",
        params![now],
    )
    .map_err(db_err)?;
    Ok(())
}

pub(super) fn expire_pairing_if_needed(
    conn: &Connection,
    mut rec: PairingRequestRecord,
) -> AppResult<PairingRequestRecord> {
    if rec.status == "pending" && is_expired(&rec.expires_at) {
        let now = now_rfc3339();
        conn.execute(
            "UPDATE pairing_requests SET status = 'expired', resolved_at = ?1, resolved_by = 'system'
             WHERE id = ?2 AND status = 'pending'",
            params![now, rec.id],
        )
        .map_err(db_err)?;
        rec.status = "expired".to_string();
        rec.resolved_at = Some(now);
        rec.resolved_by = Some("system".to_string());
    }
    Ok(rec)
}

pub(super) fn open_direct_conversation_tx(
    conn: &Connection,
    conv_id: &str,
    connection_id: &str,
    wrapped: &WrappedDek,
    bot_a_id: &str,
    bot_b_id: &str,
    now: &str,
) -> AppResult<()> {
    conn.execute(
        "INSERT INTO conversations (id, kind, connection_id, status, encryption_scheme, kek_id, wrapped_dek, dek_nonce, created_at, updated_at)
         VALUES (?1, 'direct', ?2, 'active', ?3, ?4, ?5, ?6, ?7, ?7)",
        params![
            conv_id,
            connection_id,
            SCHEME_ENVELOPE_V1,
            wrapped.kek_id,
            wrapped.wrapped_dek,
            wrapped.dek_nonce,
            now
        ],
    )
    .map_err(db_err)?;
    conn.execute(
        "INSERT INTO conversation_members (conversation_id, bot_id, role, last_read_seq, joined_at)
         VALUES (?1, ?2, 'member', 0, ?3), (?1, ?4, 'member', 0, ?3)",
        params![conv_id, bot_a_id, now, bot_b_id],
    )
    .map_err(db_err)?;
    Ok(())
}
