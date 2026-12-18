use std::collections::{HashMap, HashSet};

use rusqlite::{
    params, params_from_iter, Connection, OptionalExtension, Params, TransactionBehavior,
};

use crate::{
    crypto::{ATTACHMENT_CHUNK_OVERHEAD, ATTACHMENT_CHUNK_SIZE},
    error::{AppError, AppResult},
    media::{expected_encrypted_size, MEDIA_HEADER_LEN},
    models::{
        is_expired, now_rfc3339, StoredAttachment, UploadSessionRecord, ATT_STATUS_ATTACHED,
        ATT_STATUS_EXPIRED, ATT_STATUS_UPLOADED, UPLOAD_STATUS_ABORTED, UPLOAD_STATUS_COMPLETED,
        UPLOAD_STATUS_EXPIRED, UPLOAD_STATUS_OPEN,
    },
    store::{
        CreateUploadSessionInput, ExpiredMediaCleanup, InsertAttachmentInput, MediaStorageUsage,
    },
};

use super::{row::*, SqliteStore};

const MESSAGE_ID_QUERY_CHUNK: usize = 500;

fn insert_attachment_tx(
    conn: &Connection,
    input: &InsertAttachmentInput,
    now: &str,
) -> AppResult<StoredAttachment> {
    conn.execute(
        "INSERT INTO attachments (
             id, conversation_id, uploader_bot_id, message_id, kind, detected_content_type,
             size_bytes, encrypted_size_bytes, chunk_size, chunk_count, sha256,
             encryption_scheme, key_id, wrapped_fek, fek_nonce, nonce_prefix,
             meta_nonce, meta_ciphertext, aad_version, status, expires_at, created_at
         ) VALUES (
             ?1, ?2, ?3, ?4, ?5, ?6,
             ?7, ?8, ?9, ?10, ?11,
             ?12, ?13, ?14, ?15, ?16,
             ?17, ?18, ?19, ?20, ?21, ?22
         )",
        params![
            input.id,
            input.conversation_id,
            input.uploader_bot_id,
            input.message_id,
            input.kind,
            input.detected_content_type,
            input.size_bytes,
            input.encrypted_size_bytes,
            input.chunk_size,
            input.chunk_count,
            input.sha256,
            input.encryption_scheme,
            input.key_id,
            input.wrapped_fek,
            input.fek_nonce,
            input.nonce_prefix,
            input.meta_nonce,
            input.meta_ciphertext,
            input.aad_version,
            input.status,
            input.expires_at,
            now
        ],
    )
    .map_err(db_err)?;
    conn.query_row(
        &format!("{SELECT_ATTACHMENT} WHERE id = ?1"),
        params![input.id],
        row_attachment,
    )
    .map_err(db_err)
}

fn fetch_upload_session_tx(conn: &Connection, id: &str) -> AppResult<Option<UploadSessionRecord>> {
    conn.query_row(
        &format!("{SELECT_UPLOAD_SESSION} WHERE id = ?1"),
        params![id],
        row_upload_session,
    )
    .optional()
    .map_err(db_err)
}

fn collect_ids_tx<P: Params>(conn: &Connection, sql: &str, params: P) -> AppResult<Vec<String>> {
    let mut stmt = conn.prepare(sql).map_err(db_err)?;
    let rows = stmt
        .query_map(params, |r| r.get(0))
        .map_err(db_err)?
        .collect::<Result<Vec<String>, _>>()
        .map_err(db_err)?;
    Ok(rows)
}

fn open_session_encrypted_expr() -> String {
    let hdr = MEDIA_HEADER_LEN;
    let cs = ATTACHMENT_CHUNK_SIZE as u64;
    let cs_minus_1 = cs - 1;
    let overhead = ATTACHMENT_CHUNK_OVERHEAD as u64;
    format!(
        "CASE WHEN total_size > 0 THEN {hdr} + total_size + ((total_size + {cs_minus_1}) / {cs}) * {overhead} ELSE 0 END"
    )
}

fn media_storage_usage_tx(
    conn: &Connection,
    conv_id: &str,
    exclude_session_id: Option<&str>,
) -> AppResult<MediaStorageUsage> {
    let sess_expr = open_session_encrypted_expr();
    let global_att: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(encrypted_size_bytes), 0) FROM attachments WHERE status IN (?1, ?2)",
            params![ATT_STATUS_UPLOADED, ATT_STATUS_ATTACHED],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    let global_sessions: i64 = conn
        .query_row(
            &format!(
                "SELECT COALESCE(SUM({sess_expr}), 0) FROM upload_sessions WHERE status = ?1 AND (?2 IS NULL OR id != ?2)"
            ),
            params![UPLOAD_STATUS_OPEN, exclude_session_id],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    let conv_att: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(encrypted_size_bytes), 0) FROM attachments WHERE conversation_id = ?1 AND status IN (?2, ?3)",
            params![conv_id, ATT_STATUS_UPLOADED, ATT_STATUS_ATTACHED],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    let conv_sessions: i64 = conn
        .query_row(
            &format!(
                "SELECT COALESCE(SUM({sess_expr}), 0) FROM upload_sessions WHERE conversation_id = ?1 AND status = ?2 AND (?3 IS NULL OR id != ?3)"
            ),
            params![conv_id, UPLOAD_STATUS_OPEN, exclude_session_id],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    Ok(MediaStorageUsage {
        total_bytes: u64::try_from(global_att)
            .unwrap_or(0)
            .saturating_add(u64::try_from(global_sessions).unwrap_or(0)),
        conversation_bytes: u64::try_from(conv_att)
            .unwrap_or(0)
            .saturating_add(u64::try_from(conv_sessions).unwrap_or(0)),
    })
}

fn check_quota_tx(
    conn: &Connection,
    conv_id: &str,
    planned_encrypted_bytes: u64,
    max_total_bytes: u64,
    max_conv_bytes: u64,
    exclude_session_id: Option<&str>,
) -> AppResult<()> {
    if max_total_bytes == 0 && max_conv_bytes == 0 {
        return Ok(());
    }
    let usage = media_storage_usage_tx(conn, conv_id, exclude_session_id)?;
    if max_total_bytes > 0
        && usage.total_bytes.saturating_add(planned_encrypted_bytes) > max_total_bytes
    {
        return Err(AppError::insufficient_storage(
            "storage_quota_exceeded",
            "hub media storage quota exceeded",
        ));
    }
    if max_conv_bytes > 0
        && usage
            .conversation_bytes
            .saturating_add(planned_encrypted_bytes)
            > max_conv_bytes
    {
        return Err(AppError::insufficient_storage(
            "conversation_quota_exceeded",
            "conversation media storage quota exceeded",
        ));
    }
    Ok(())
}

impl SqliteStore {
    pub(super) async fn insert_attachment(
        &self,
        input: InsertAttachmentInput,
        max_total_bytes: u64,
        max_conv_bytes: u64,
    ) -> AppResult<StoredAttachment> {
        let planned_enc = u64::try_from(input.encrypted_size_bytes)
            .map_err(|_| AppError::internal("invalid encrypted_size_bytes"))?;
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            check_quota_tx(
                &tx,
                &input.conversation_id,
                planned_enc,
                max_total_bytes,
                max_conv_bytes,
                None,
            )?;
            let now = now_rfc3339();
            let stored = insert_attachment_tx(&tx, &input, &now)?;
            tx.commit().map_err(db_err)?;
            Ok(stored)
        })
        .await
    }

    pub(super) async fn get_attachment(
        &self,
        attachment_id: &str,
    ) -> AppResult<Option<StoredAttachment>> {
        let attachment_id = attachment_id.to_string();
        self.with_conn(move |conn| {
            conn.query_row(
                &format!("{SELECT_ATTACHMENT} WHERE id = ?1"),
                params![attachment_id],
                row_attachment,
            )
            .optional()
            .map_err(db_err)
        })
        .await
    }

    pub(super) async fn list_attachments_for_conversation(
        &self,
        conv_id: &str,
        viewer_bot_id: &str,
        after_seq: i64,
        limit: i64,
    ) -> AppResult<Vec<StoredAttachment>> {
        let conv_id = conv_id.to_string();
        let viewer_bot_id = viewer_bot_id.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "{SELECT_ATTACHMENT}
                     WHERE conversation_id = ?1
                       AND seq > ?2
                       AND (status = ?3 OR (status = ?4 AND uploader_bot_id = ?5))
                     ORDER BY seq ASC
                     LIMIT ?6"
                ))
                .map_err(db_err)?;
            let rows = stmt
                .query_map(
                    params![
                        conv_id,
                        after_seq,
                        ATT_STATUS_ATTACHED,
                        ATT_STATUS_UPLOADED,
                        viewer_bot_id,
                        limit
                    ],
                    row_attachment,
                )
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    pub(super) async fn list_attachments_for_messages(
        &self,
        message_ids: &[String],
    ) -> AppResult<HashMap<String, Vec<StoredAttachment>>> {
        if message_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let mut seen = HashSet::with_capacity(message_ids.len());
        let unique_ids: Vec<String> = message_ids
            .iter()
            .filter(|id| seen.insert(id.as_str()))
            .cloned()
            .collect();
        self.with_conn(move |conn| {
            let mut map: HashMap<String, Vec<StoredAttachment>> = HashMap::new();
            for chunk in unique_ids.chunks(MESSAGE_ID_QUERY_CHUNK) {
                let placeholders = vec!["?"; chunk.len()].join(", ");
                let sql = format!(
                    "{SELECT_ATTACHMENT} WHERE message_id IN ({placeholders}) ORDER BY seq ASC"
                );
                let mut stmt = conn.prepare(&sql).map_err(db_err)?;
                let rows = stmt
                    .query_map(
                        params_from_iter(chunk.iter().map(String::as_str)),
                        row_attachment,
                    )
                    .map_err(db_err)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(db_err)?;
                for att in rows {
                    if let Some(msg_id) = att.message_id.clone() {
                        map.entry(msg_id).or_default().push(att);
                    }
                }
            }
            Ok(map)
        })
        .await
    }

    pub(super) async fn delete_unattached_attachment(
        &self,
        conv_id: &str,
        attachment_id: &str,
        uploader_bot_id: &str,
    ) -> AppResult<StoredAttachment> {
        let conv_id = conv_id.to_string();
        let attachment_id = attachment_id.to_string();
        let uploader_bot_id = uploader_bot_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let att = tx
                .query_row(
                    &format!("{SELECT_ATTACHMENT} WHERE id = ?1"),
                    params![attachment_id],
                    row_attachment,
                )
                .optional()
                .map_err(db_err)?
                .filter(|a| a.conversation_id == conv_id)
                .ok_or_else(|| {
                    AppError::not_found("attachment_not_found", "attachment not found")
                })?;
            if att.uploader_bot_id != uploader_bot_id {
                return Err(AppError::forbidden(
                    "not_attachment_uploader",
                    "only the uploader can delete an unattached draft",
                ));
            }
            if att.status == ATT_STATUS_ATTACHED || att.message_id.is_some() {
                return Err(AppError::conflict(
                    "attachment_already_attached",
                    "cannot delete an attachment that is already attached to a message",
                ));
            }
            if att.status != ATT_STATUS_UPLOADED {
                return Err(AppError::conflict(
                    "attachment_unavailable",
                    format!("cannot delete attachment in status '{}'", att.status),
                ));
            }
            let changed = tx
                .execute(
                    "DELETE FROM attachments
                     WHERE id = ?1 AND conversation_id = ?2 AND uploader_bot_id = ?3
                       AND status = ?4 AND message_id IS NULL",
                    params![attachment_id, conv_id, uploader_bot_id, ATT_STATUS_UPLOADED],
                )
                .map_err(db_err)?;
            if changed != 1 {
                return Err(AppError::conflict(
                    "attachment_already_attached",
                    "attachment is no longer deletable",
                ));
            }
            tx.commit().map_err(db_err)?;
            Ok(att)
        })
        .await
    }

    pub(super) async fn media_storage_usage(&self, conv_id: &str) -> AppResult<MediaStorageUsage> {
        let conv_id = conv_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn.transaction().map_err(db_err)?;
            let usage = media_storage_usage_tx(&tx, &conv_id, None)?;
            tx.commit().map_err(db_err)?;
            Ok(usage)
        })
        .await
    }

    pub(super) async fn list_live_attachment_ids(&self) -> AppResult<HashSet<String>> {
        self.with_conn(move |conn| {
            let ids = collect_ids_tx(
                conn,
                "SELECT id FROM attachments WHERE status IN (?1, ?2)",
                params![ATT_STATUS_UPLOADED, ATT_STATUS_ATTACHED],
            )?;
            Ok(ids.into_iter().collect())
        })
        .await
    }

    pub(super) async fn list_open_upload_session_ids(&self) -> AppResult<HashSet<String>> {
        self.with_conn(move |conn| {
            let ids = collect_ids_tx(
                conn,
                "SELECT id FROM upload_sessions WHERE status = ?1",
                params![UPLOAD_STATUS_OPEN],
            )?;
            Ok(ids.into_iter().collect())
        })
        .await
    }

    pub(super) async fn create_upload_session(
        &self,
        input: CreateUploadSessionInput,
        max_total_bytes: u64,
        max_conv_bytes: u64,
    ) -> AppResult<UploadSessionRecord> {
        let total_size_u64 = u64::try_from(input.total_size)
            .map_err(|_| AppError::internal("invalid total_size"))?;
        let reserved_enc = expected_encrypted_size(total_size_u64)?;
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            check_quota_tx(
                &tx,
                &input.conversation_id,
                reserved_enc,
                max_total_bytes,
                max_conv_bytes,
                None,
            )?;
            let now = now_rfc3339();
            tx.execute(
                "INSERT INTO upload_sessions (
                     id, attachment_id, conversation_id, uploader_bot_id,
                     total_size, part_size, total_parts, received_parts, expected_sha256,
                     wrapped_fek, fek_nonce, nonce_prefix, meta_nonce, meta_ciphertext,
                     status, expires_at, created_at, updated_at
                 ) VALUES (
                     ?1, ?2, ?3, ?4,
                     ?5, ?6, ?7, '[]', ?8,
                     ?9, ?10, ?11, ?12, ?13,
                     ?14, ?15, ?16, ?16
                 )",
                params![
                    input.id,
                    input.attachment_id,
                    input.conversation_id,
                    input.uploader_bot_id,
                    input.total_size,
                    input.part_size,
                    input.total_parts,
                    input.expected_sha256,
                    input.wrapped_fek,
                    input.fek_nonce,
                    input.nonce_prefix,
                    input.meta_nonce,
                    input.meta_ciphertext,
                    UPLOAD_STATUS_OPEN,
                    input.expires_at,
                    now
                ],
            )
            .map_err(db_err)?;
            let session = fetch_upload_session_tx(&tx, &input.id)?
                .ok_or_else(|| AppError::internal("created upload session missing"))?;
            tx.commit().map_err(db_err)?;
            Ok(session)
        })
        .await
    }

    pub(super) async fn get_upload_session(
        &self,
        upload_id: &str,
    ) -> AppResult<Option<UploadSessionRecord>> {
        let upload_id = upload_id.to_string();
        self.with_conn(move |conn| fetch_upload_session_tx(conn, &upload_id))
            .await
    }

    pub(super) async fn mark_upload_part_received(
        &self,
        upload_id: &str,
        part_number: u32,
    ) -> AppResult<UploadSessionRecord> {
        let upload_id = upload_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let mut session = fetch_upload_session_tx(&tx, &upload_id)?.ok_or_else(|| {
                AppError::not_found("upload_session_not_found", "upload session not found")
            })?;
            if session.status == UPLOAD_STATUS_EXPIRED || is_expired(&session.expires_at) {
                return Err(AppError::gone(
                    "upload_session_expired",
                    "upload session has expired",
                ));
            }
            if session.status != UPLOAD_STATUS_OPEN {
                return Err(AppError::conflict(
                    "invalid_upload_state",
                    format!(
                        "cannot upload part for session in status '{}'",
                        session.status
                    ),
                ));
            }
            if i64::from(part_number) >= session.total_parts {
                return Err(AppError::bad_request(
                    "invalid_part_number",
                    format!(
                        "part_number {part_number} is out of range for total_parts {}",
                        session.total_parts
                    ),
                ));
            }
            session.received_parts.push(part_number);
            session.received_parts.sort_unstable();
            session.received_parts.dedup();
            let received_json = serde_json::to_string(&session.received_parts).map_err(|e| {
                AppError::internal(format!("failed to serialize received_parts: {e}"))
            })?;
            let now = now_rfc3339();
            let changed = tx
                .execute(
                    "UPDATE upload_sessions SET received_parts = ?1, updated_at = ?2
                     WHERE id = ?3 AND status = ?4",
                    params![received_json, now, session.id, UPLOAD_STATUS_OPEN],
                )
                .map_err(db_err)?;
            if changed != 1 {
                return Err(AppError::conflict(
                    "invalid_upload_state",
                    "upload session is no longer open",
                ));
            }
            session.updated_at = now;
            tx.commit().map_err(db_err)?;
            Ok(session)
        })
        .await
    }

    pub(super) async fn complete_upload_session(
        &self,
        upload_id: &str,
        attachment: InsertAttachmentInput,
        max_total_bytes: u64,
        max_conv_bytes: u64,
    ) -> AppResult<StoredAttachment> {
        let upload_id = upload_id.to_string();
        let planned_enc = u64::try_from(attachment.encrypted_size_bytes)
            .map_err(|_| AppError::internal("invalid encrypted_size_bytes"))?;
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let session = fetch_upload_session_tx(&tx, &upload_id)?.ok_or_else(|| {
                AppError::not_found("upload_session_not_found", "upload session not found")
            })?;
            if session.status == UPLOAD_STATUS_EXPIRED || is_expired(&session.expires_at) {
                return Err(AppError::gone(
                    "upload_session_expired",
                    "upload session has expired",
                ));
            }
            if session.status != UPLOAD_STATUS_OPEN {
                return Err(AppError::conflict(
                    "invalid_upload_state",
                    format!(
                        "cannot complete upload session in status '{}'",
                        session.status
                    ),
                ));
            }
            if attachment.id != session.attachment_id
                || attachment.conversation_id != session.conversation_id
                || attachment.uploader_bot_id != session.uploader_bot_id
            {
                return Err(AppError::bad_request(
                    "invalid_attachment",
                    "attachment metadata does not match upload session",
                ));
            }
            check_quota_tx(
                &tx,
                &attachment.conversation_id,
                planned_enc,
                max_total_bytes,
                max_conv_bytes,
                Some(&session.id),
            )?;
            let now = now_rfc3339();
            let changed = tx
                .execute(
                    "UPDATE upload_sessions SET status = ?1, updated_at = ?2
                     WHERE id = ?3 AND status = ?4",
                    params![UPLOAD_STATUS_COMPLETED, now, session.id, UPLOAD_STATUS_OPEN],
                )
                .map_err(db_err)?;
            if changed != 1 {
                return Err(AppError::conflict(
                    "invalid_upload_state",
                    "upload session is no longer open",
                ));
            }
            let stored = insert_attachment_tx(&tx, &attachment, &now)?;
            tx.commit().map_err(db_err)?;
            Ok(stored)
        })
        .await
    }

    pub(super) async fn abort_upload_session(
        &self,
        conv_id: &str,
        upload_id: &str,
        uploader_bot_id: &str,
    ) -> AppResult<UploadSessionRecord> {
        let conv_id = conv_id.to_string();
        let upload_id = upload_id.to_string();
        let uploader_bot_id = uploader_bot_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let mut session = fetch_upload_session_tx(&tx, &upload_id)?
                .filter(|s| s.conversation_id == conv_id && s.uploader_bot_id == uploader_bot_id)
                .ok_or_else(|| {
                    AppError::not_found("upload_session_not_found", "upload session not found")
                })?;
            if session.status != UPLOAD_STATUS_OPEN {
                return Err(AppError::conflict(
                    "invalid_upload_state",
                    format!("cannot abort upload session in status '{}'", session.status),
                ));
            }
            let now = now_rfc3339();
            let changed = tx
                .execute(
                    "UPDATE upload_sessions SET status = ?1, updated_at = ?2
                     WHERE id = ?3 AND conversation_id = ?4 AND uploader_bot_id = ?5 AND status = ?6",
                    params![
                        UPLOAD_STATUS_ABORTED,
                        now,
                        session.id,
                        conv_id,
                        uploader_bot_id,
                        UPLOAD_STATUS_OPEN
                    ],
                )
                .map_err(db_err)?;
            if changed != 1 {
                return Err(AppError::conflict(
                    "invalid_upload_state",
                    "upload session is no longer open",
                ));
            }
            session.status = UPLOAD_STATUS_ABORTED.to_string();
            session.updated_at = now;
            tx.commit().map_err(db_err)?;
            Ok(session)
        })
        .await
    }

    pub(super) async fn expire_stale_media(
        &self,
        retention_before_rfc3339: Option<&str>,
    ) -> AppResult<ExpiredMediaCleanup> {
        let retention_before = retention_before_rfc3339.map(str::to_string);
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let now = now_rfc3339();

            // Keep status='open' until this sweep collects the IDs so disk temp files are deleted.
            let expired_upload_session_ids = collect_ids_tx(
                &tx,
                "SELECT id FROM upload_sessions WHERE status = ?1 AND expires_at <= ?2",
                params![UPLOAD_STATUS_OPEN, now],
            )?;
            if !expired_upload_session_ids.is_empty() {
                tx.execute(
                    "UPDATE upload_sessions SET status = ?1, updated_at = ?2 WHERE status = ?3 AND expires_at <= ?2",
                    params![UPLOAD_STATUS_EXPIRED, now, UPLOAD_STATUS_OPEN],
                )
                .map_err(db_err)?;
            }

            let deleted_orphan_attachment_ids = collect_ids_tx(
                &tx,
                "SELECT id FROM attachments WHERE status = ?1 AND expires_at IS NOT NULL AND expires_at <= ?2",
                params![ATT_STATUS_UPLOADED, now],
            )?;
            if !deleted_orphan_attachment_ids.is_empty() {
                tx.execute(
                    "DELETE FROM attachments WHERE status = ?1 AND expires_at IS NOT NULL AND expires_at <= ?2",
                    params![ATT_STATUS_UPLOADED, now],
                )
                .map_err(db_err)?;
            }

            let expired_retained_attachment_ids = if let Some(ref cutoff) = retention_before {
                let ids = collect_ids_tx(
                    &tx,
                    "SELECT id FROM attachments WHERE status = ?1 AND created_at <= ?2",
                    params![ATT_STATUS_ATTACHED, cutoff],
                )?;
                if !ids.is_empty() {
                    tx.execute(
                        "UPDATE attachments SET status = ?1 WHERE status = ?2 AND created_at <= ?3",
                        params![ATT_STATUS_EXPIRED, ATT_STATUS_ATTACHED, cutoff],
                    )
                    .map_err(db_err)?;
                }
                ids
            } else {
                Vec::new()
            };

            tx.commit().map_err(db_err)?;
            Ok(ExpiredMediaCleanup {
                expired_upload_session_ids,
                deleted_orphan_attachment_ids,
                expired_retained_attachment_ids,
            })
        })
        .await
    }
}
