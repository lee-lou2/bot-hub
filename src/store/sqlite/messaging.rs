use std::collections::HashSet;

use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};

use crate::{
    error::{AppError, AppResult},
    models::{
        expires_in_rfc3339, is_expired, now_rfc3339, ConversationRecord, ConversationView,
        InboxEventRecord, StoredAttachment, StoredMessage, ATT_STATUS_ATTACHED,
        ATT_STATUS_UPLOADED,
    },
    store::{InsertMessageInput, InsertMessageOutcome},
};

use super::{
    requests::{apply_reply_tx, defer_read_requests_tx, insert_request_tx, takes_claims, READY},
    row::*,
    SqliteStore,
};

/// How long a claiming bot's requests stay out of its inbox before they are listed there too.
const UNCLAIMED_GRACE_SECS: i64 = 600;

/// Unread messages that are not tracked requests (those follow their own status). `?1` is the reader.
pub(super) const UNREAD_UNTRACKED: &str = "SELECT m.id
    FROM conversation_members cm
    JOIN conversations c ON c.id = cm.conversation_id AND c.status = 'active'
    JOIN messages m ON m.conversation_id = cm.conversation_id AND m.seq > cm.last_read_seq
    WHERE cm.bot_id = ?1 AND cm.left_at IS NULL AND m.sender_bot_id != ?1
      AND NOT EXISTS (SELECT 1 FROM requests r WHERE r.message_id = m.id)";

fn row_inbox_event(row: &Row<'_>) -> rusqlite::Result<InboxEventRecord> {
    let payload_raw: String = row.get(5)?;
    Ok(InboxEventRecord {
        seq: row.get(0)?,
        recipient_bot_id: row.get(1)?,
        event_type: row.get(2)?,
        resource_id: row.get(3)?,
        conversation_id: row.get(4)?,
        payload: serde_json::from_str(&payload_raw).unwrap_or_else(|_| serde_json::json!({})),
        created_at: row.get(6)?,
    })
}

fn fetch_message_attachments_tx(
    conn: &Connection,
    message_id: &str,
) -> AppResult<Vec<StoredAttachment>> {
    let mut stmt = conn
        .prepare(&format!(
            "{SELECT_ATTACHMENT} WHERE message_id = ?1 ORDER BY seq ASC"
        ))
        .map_err(db_err)?;
    let rows = stmt
        .query_map(params![message_id], row_attachment)
        .map_err(db_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_err)?;
    Ok(rows)
}

impl SqliteStore {
    pub(super) async fn list_conversations(
        &self,
        bot_id: &str,
    ) -> AppResult<Vec<ConversationView>> {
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

    pub(super) async fn get_conversation(
        &self,
        conv_id: &str,
    ) -> AppResult<Option<ConversationRecord>> {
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

    pub(super) async fn get_conversation_view(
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

    pub(super) async fn is_conversation_member(
        &self,
        conv_id: &str,
        bot_id: &str,
    ) -> AppResult<bool> {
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

    pub(super) async fn list_conversation_member_ids(
        &self,
        conv_id: &str,
    ) -> AppResult<Vec<String>> {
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

    pub(super) async fn ack_conversation(
        &self,
        conv_id: &str,
        bot_id: &str,
        seq: i64,
    ) -> AppResult<i64> {
        let conv_id = conv_id.to_string();
        let bot_id = bot_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let changed = tx
                .execute(
                    "UPDATE conversation_members SET last_read_seq = MAX(last_read_seq, ?1)
                     WHERE conversation_id = ?2 AND bot_id = ?3 AND left_at IS NULL",
                    params![seq, conv_id, bot_id],
                )
                .map_err(db_err)?;
            if changed == 0 {
                return Err(AppError::forbidden(
                    "not_conversation_member",
                    "not a member of this conversation",
                ));
            }
            let known: bool = tx
                .query_row(
                    "SELECT ?2 = 0 OR EXISTS(SELECT 1 FROM messages WHERE conversation_id = ?1 AND seq = ?2)",
                    params![conv_id, seq],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            if !known {
                // Accepting any number would mark messages read that the bot never saw: inbox event
                // numbers look just like message numbers.
                return Err(AppError::bad_request(
                    "unknown_seq",
                    "seq must be the `seq` of a message in this conversation (payload.message.seq in the inbox), not the inbox event's own seq",
                ));
            }
            defer_read_requests_tx(&tx, &conv_id, &bot_id, seq)?;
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

    pub(super) async fn find_message_by_idempotency(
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

    pub(super) async fn insert_message(
        &self,
        input: InsertMessageInput,
    ) -> AppResult<InsertMessageOutcome> {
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
                    let attachments = fetch_message_attachments_tx(&tx, &existing.id)?;
                    tx.commit().map_err(db_err)?;
                    return Ok(InsertMessageOutcome {
                        message: existing,
                        attachments,
                        created: false,
                        answered: Vec::new(),
                        already_settled: Vec::new(),
                    });
                }
            }
            if !input.attachment_ids.is_empty() {
                let mut seen = HashSet::with_capacity(input.attachment_ids.len());
                for att_id in &input.attachment_ids {
                    if !seen.insert(att_id.as_str()) {
                        return Err(AppError::bad_request(
                            "duplicate_attachment",
                            "attachment_ids must not contain duplicates",
                        ));
                    }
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
                "INSERT INTO messages (id, conversation_id, sender_bot_id, reply_to, idempotency_key, encryption_scheme, key_id, nonce, ciphertext, aad_version, created_at, options_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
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
                    now,
                    input.options_hash
                ],
            )
            .map_err(db_err)?;
            let attachments = if input.attachment_ids.is_empty() {
                Vec::new()
            } else {
                for att_id in &input.attachment_ids {
                    let row = tx
                        .query_row(
                            "SELECT conversation_id, uploader_bot_id, status, message_id, expires_at
                             FROM attachments WHERE id = ?1",
                            params![att_id],
                            |r| {
                                Ok((
                                    r.get::<_, String>(0)?,
                                    r.get::<_, String>(1)?,
                                    r.get::<_, String>(2)?,
                                    r.get::<_, Option<String>>(3)?,
                                    r.get::<_, Option<String>>(4)?,
                                ))
                            },
                        )
                        .optional()
                        .map_err(db_err)?;
                    let Some((conv_id, uploader_bot_id, status, message_id, expires_at)) = row
                    else {
                        return Err(AppError::bad_request(
                            "invalid_attachment",
                            "attachment not found in this conversation",
                        ));
                    };
                    if conv_id != input.conversation_id || uploader_bot_id != input.sender_bot_id {
                        return Err(AppError::bad_request(
                            "invalid_attachment",
                            "attachment not found in this conversation",
                        ));
                    }
                    if status != ATT_STATUS_UPLOADED
                        || message_id.is_some()
                        || expires_at.as_deref().map(is_expired).unwrap_or(false)
                    {
                        return Err(AppError::conflict(
                            "attachment_unavailable",
                            "attachment is expired or no longer available",
                        ));
                    }
                    let changed = tx
                        .execute(
                            "UPDATE attachments
                             SET message_id = ?1, status = ?2, expires_at = NULL
                             WHERE id = ?3 AND conversation_id = ?4 AND uploader_bot_id = ?5
                               AND status = ?6 AND message_id IS NULL",
                            params![
                                input.id,
                                ATT_STATUS_ATTACHED,
                                att_id,
                                input.conversation_id,
                                input.sender_bot_id,
                                ATT_STATUS_UPLOADED
                            ],
                        )
                        .map_err(db_err)?;
                    if changed != 1 {
                        return Err(AppError::conflict(
                            "attachment_unavailable",
                            "attachment is expired or no longer available",
                        ));
                    }
                }
                fetch_message_attachments_tx(&tx, &input.id)?
            };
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
            if input.expects_reply {
                insert_request_tx(
                    &tx,
                    &msg.id,
                    msg.seq,
                    &msg.conversation_id,
                    &msg.sender_bot_id,
                    input.due_at.as_deref(),
                    &now,
                )?;
            }
            let (answered, already_settled) =
                apply_reply_tx(&tx, &msg, &input.also_answers, &input.answer_status, &now)?;
            // Same transaction as the message, so a stored message can never lack its inbox event.
            // Metadata only: no plaintext or filenames in inbox_events.
            let payload = serde_json::json!({
                "message_id": msg.id,
                "message_seq": msg.seq,
                "sender_bot_id": msg.sender_bot_id,
                "reply_to": msg.reply_to,
                "attachment_count": attachments.len(),
                "expects_reply": input.expects_reply,
            });
            tx.execute(
                "INSERT INTO inbox_events (recipient_bot_id, event_type, resource_id, conversation_id, payload, created_at)
                 SELECT bot_id, 'message.created', ?1, conversation_id, ?2, ?3 FROM conversation_members
                 WHERE conversation_id = ?4 AND bot_id != ?5 AND left_at IS NULL",
                params![msg.id, payload.to_string(), now, msg.conversation_id, msg.sender_bot_id],
            )
            .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(InsertMessageOutcome {
                message: msg,
                attachments,
                created: true,
                answered,
                already_settled,
            })
        })
        .await
    }

    pub(super) async fn list_messages(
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

    pub(super) async fn list_latest_messages(
        &self,
        conv_id: &str,
        limit: i64,
    ) -> AppResult<Vec<StoredMessage>> {
        let conv_id = conv_id.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "{SELECT_MESSAGE} WHERE conversation_id = ?1 ORDER BY seq DESC LIMIT ?2"
                ))
                .map_err(db_err)?;
            let mut rows = stmt
                .query_map(params![conv_id, limit], row_message)
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            rows.reverse();
            Ok(rows)
        })
        .await
    }

    pub(super) async fn get_message_by_id(&self, msg_id: &str) -> AppResult<Option<StoredMessage>> {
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

    pub(super) async fn push_inbox_event(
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

    pub(super) async fn list_inbox_events(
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
                .query_map(params![recipient, after_seq, limit], row_inbox_event)
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    pub(super) async fn list_waiting_inbox_events(
        &self,
        recipient_bot_id: &str,
        limit: i64,
    ) -> AppResult<Vec<InboxEventRecord>> {
        let recipient = recipient_bot_id.to_string();
        self.with_conn(move |conn| {
            // Mirrors `has_pending_activity`: whatever raises `/pending` must show up here. News that
            // needs nothing (approved, revoked, ...) stays for an hour and sorts after messages.
            // A bot that claims gets fresh requests only that way: also listing them here would let two
            // overlapping runs work on the same one. What it left unclaimed for a while is listed
            // after all: some bots claim once and then go back to reading only the inbox.
            let list_requests = !takes_claims(conn, &recipient)?;
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT e.seq, e.recipient_bot_id, e.event_type, e.resource_id, e.conversation_id, e.payload, e.created_at
                     FROM inbox_events e
                     WHERE e.recipient_bot_id = ?1 AND (
                       (e.event_type != 'message.created' AND e.created_at > ?3)
                       OR (e.event_type = 'connection.requested' AND EXISTS(
                             SELECT 1 FROM connections WHERE id = e.resource_id AND status = 'pending' AND expires_at > ?2))
                       OR (e.event_type = 'pairing.requested' AND EXISTS(
                             SELECT 1 FROM pairing_requests WHERE id = e.resource_id AND status = 'pending' AND expires_at > ?2))
                       OR e.resource_id IN (SELECT message_id FROM requests WHERE assignee_bot_id = ?1 AND {READY}
                             AND (?5 OR MAX(updated_at, COALESCE(hidden_until, updated_at)) <= ?6))
                       OR e.resource_id IN ({UNREAD_UNTRACKED})
                     )
                     ORDER BY e.event_type != 'message.created', e.seq ASC
                     LIMIT ?4"
                ))
                .map_err(db_err)?;
            let rows = stmt
                .query_map(
                    params![
                        recipient,
                        now_rfc3339(),
                        expires_in_rfc3339(-3600),
                        limit,
                        list_requests,
                        expires_in_rfc3339(-UNCLAIMED_GRACE_SECS)
                    ],
                    row_inbox_event,
                )
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }
}
