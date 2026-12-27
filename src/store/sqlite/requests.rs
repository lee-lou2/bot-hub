use std::collections::HashMap;

use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Row, TransactionBehavior};

use crate::{
    error::{AppError, AppResult},
    models::{
        expires_in_rfc3339, is_expired, is_request_active, now_rfc3339, RequestRecord,
        StoredMessage, REQ_BLOCKED, REQ_CANCELLED, REQ_DECLINED, REQ_DONE, REQ_IN_PROGRESS,
        REQ_MAX_ATTEMPTS, REQ_OPEN,
    },
    store::{ClaimOutcome, ListRequestsFilter, UpdateRequestInput, REQUEST_LEASE_SECS},
};

use super::{
    row::{db_err, row_message, SELECT_MESSAGE},
    SqliteStore,
};

const SELECT_REQUEST: &str = "SELECT message_id, message_seq, conversation_id, requester_bot_id, assignee_bot_id, status, due_at, hidden_until, attempts, result_message_id, created_at, updated_at FROM requests";

/// Waiting to be worked on right now: not settled, not blocked, not hidden by a claim or a recent
/// read, and not handed out so often that repeating it is pointless. `?2` is the current time.
pub(super) const READY: &str =
    "status IN ('open', 'in_progress') AND (hidden_until IS NULL OR hidden_until <= ?2) AND attempts < 10";
const _: () = assert!(REQ_MAX_ATTEMPTS == 10, "keep READY in step");

fn row_request(row: &Row<'_>) -> rusqlite::Result<RequestRecord> {
    Ok(RequestRecord {
        message_id: row.get(0)?,
        message_seq: row.get(1)?,
        conversation_id: row.get(2)?,
        requester_bot_id: row.get(3)?,
        assignee_bot_id: row.get(4)?,
        status: row.get(5)?,
        due_at: row.get(6)?,
        hidden_until: row.get(7)?,
        attempts: row.get(8)?,
        result_message_id: row.get(9)?,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
    })
}

/// Grace before a read-but-unanswered request is raised again: 30 min, doubling up to 4 h.
fn reraise_after_secs(attempts: i64) -> i64 {
    1800 << attempts.clamp(0, 3)
}

pub(super) fn fetch_request_tx(
    conn: &Connection,
    message_id: &str,
) -> AppResult<Option<RequestRecord>> {
    conn.query_row(
        &format!("{SELECT_REQUEST} WHERE message_id = ?1"),
        params![message_id],
        row_request,
    )
    .optional()
    .map_err(db_err)
}

pub(super) fn insert_request_tx(
    conn: &Connection,
    message_id: &str,
    message_seq: i64,
    conversation_id: &str,
    requester_bot_id: &str,
    due_at: Option<&str>,
    now: &str,
) -> AppResult<()> {
    let mut stmt = conn
        .prepare(
            "SELECT bot_id FROM conversation_members
             WHERE conversation_id = ?1 AND bot_id != ?2 AND left_at IS NULL",
        )
        .map_err(db_err)?;
    let others = stmt
        .query_map(params![conversation_id, requester_bot_id], |r| {
            r.get::<_, String>(0)
        })
        .map_err(db_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_err)?;
    let [assignee] = others.as_slice() else {
        return Err(AppError::bad_request(
            "request_needs_one_recipient",
            "expects_reply works only in a 1:1 conversation",
        ));
    };
    conn.execute(
        "INSERT INTO requests (message_id, message_seq, conversation_id, requester_bot_id, assignee_bot_id, status, due_at, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'open', ?6, ?7, ?7)",
        params![message_id, message_seq, conversation_id, requester_bot_id, assignee, due_at, now],
    )
    .map_err(db_err)?;
    Ok(())
}

fn set_status_tx(
    conn: &Connection,
    message_id: &str,
    status: &str,
    hidden_until: Option<&str>,
    result_message_id: Option<&str>,
    now: &str,
) -> AppResult<()> {
    conn.execute(
        "UPDATE requests SET status = ?2, hidden_until = ?3,
                result_message_id = COALESCE(?4, result_message_id), updated_at = ?5
         WHERE message_id = ?1",
        params![message_id, status, hidden_until, result_message_id, now],
    )
    .map_err(db_err)?;
    Ok(())
}

/// The requests a message is about, nearest first, found by walking up its reply chain: answering a
/// follow-up counts as answering the request it follows.
fn requests_of_thread_tx(conn: &Connection, message_id: &str) -> AppResult<Vec<RequestRecord>> {
    let mut found = Vec::new();
    let mut next = Some(message_id.to_string());
    for _ in 0..10 {
        let Some(id) = next else { break };
        found.extend(fetch_request_tx(conn, &id)?);
        next = conn
            .query_row(
                "SELECT reply_to FROM messages WHERE id = ?1",
                params![id],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .map_err(db_err)?
            .flatten();
    }
    Ok(found)
}

/// Applies a message to the requests it is about. From the assignee it answers the nearest one.
/// From the requester, replying where a request is blocked supplies what was missing, so that
/// request reopens. Returns the changed requests and those that stayed as they were (already
/// settled, or handed out too often); neither ever stops delivery.
pub(super) fn apply_reply_tx(
    conn: &Connection,
    msg: &StoredMessage,
    also_answers: &[String],
    status: &str,
    now: &str,
) -> AppResult<(Vec<RequestRecord>, Vec<RequestRecord>)> {
    let (mut changed, mut unchanged) = (Vec::new(), Vec::new());
    for id in msg.reply_to.iter().chain(also_answers) {
        let thread: Vec<RequestRecord> = requests_of_thread_tx(conn, id)?
            .into_iter()
            .filter(|r| r.conversation_id == msg.conversation_id && r.message_id != msg.id)
            .collect();
        if thread.is_empty() && also_answers.contains(id) {
            return Err(AppError::bad_request(
                "invalid_also_answers",
                format!("'{id}' is not a request; use the message ids (msg_...) of the requests this answers"),
            ));
        }
        let mut answered = false;
        for req in thread {
            if req.requester_bot_id == msg.sender_bot_id {
                let exhausted = req.attempts >= REQ_MAX_ATTEMPTS;
                let waiting =
                    req.status == REQ_BLOCKED || (exhausted && is_request_active(&req.status));
                // Only a complete reply supplies something: "I passed it on" leaves it blocked.
                if waiting && status == REQ_DONE {
                    if exhausted {
                        // Otherwise two chatty bots could bounce it back and forth forever.
                        unchanged.push(req);
                        break;
                    }
                    reopen_tx(conn, &req.message_id, req.attempts, now)?;
                    changed.extend(fetch_request_tx(conn, &req.message_id)?);
                }
                // The sender's own open question: the message is about that, not about the request
                // the question came from.
                if !answered && is_request_active(&req.status) {
                    break;
                }
                continue;
            }
            if answered {
                continue;
            }
            answered = true;
            if !is_request_active(&req.status) {
                if !changed
                    .iter()
                    .any(|c: &RequestRecord| c.message_id == req.message_id)
                {
                    unchanged.push(req);
                }
                continue;
            }
            if status == REQ_IN_PROGRESS {
                // Never shorten a longer claim the bot already holds.
                let lease = expires_in_rfc3339(REQUEST_LEASE_SECS);
                let held = req
                    .hidden_until
                    .filter(|h| req.status == REQ_IN_PROGRESS && *h > lease);
                let until = held.unwrap_or(lease);
                set_status_tx(conn, &req.message_id, status, Some(&until), None, now)?;
            } else {
                set_status_tx(conn, &req.message_id, status, None, Some(&msg.id), now)?;
            }
            changed.extend(fetch_request_tx(conn, &req.message_id)?);
        }
    }
    Ok((changed, unchanged))
}

fn reopen_tx(conn: &Connection, message_id: &str, attempts: i64, now: &str) -> AppResult<()> {
    conn.execute(
        "UPDATE requests SET status = 'open', hidden_until = NULL, attempts = ?3,
                result_message_id = NULL, updated_at = ?2
         WHERE message_id = ?1",
        params![message_id, now, attempts],
    )
    .map_err(db_err)?;
    // It changed since the bot last read it, so it is news again.
    conn.execute(
        "DELETE FROM seen_items WHERE item_id = ?1",
        params![message_id],
    )
    .map_err(db_err)?;
    Ok(())
}

/// Whether the bot takes its requests with `claim` (as opposed to reading them from the inbox).
pub(super) fn takes_claims(conn: &Connection, bot_id: &str) -> AppResult<bool> {
    conn.query_row(
        "SELECT COALESCE(last_claim_at > ?2, 0) FROM bots WHERE id = ?1",
        params![bot_id, expires_in_rfc3339(-86_400)],
        |r| r.get(0),
    )
    .map_err(db_err)
}

/// Reading is not answering: a request read with `/ack` stays open and is raised again later.
/// Only for bots that never claim. For the others a claim already says what is being worked on, and
/// acking a later message must not hide requests they have not taken yet.
pub(super) fn defer_read_requests_tx(
    conn: &Connection,
    conversation_id: &str,
    bot_id: &str,
    up_to_seq: i64,
) -> AppResult<()> {
    if takes_claims(conn, bot_id)? {
        return Ok(());
    }
    let now = now_rfc3339();
    let mut stmt = conn
        .prepare(&format!(
            "SELECT message_id, attempts FROM requests
             WHERE assignee_bot_id = ?1 AND {READY} AND conversation_id = ?3 AND message_seq <= ?4"
        ))
        .map_err(db_err)?;
    let rows = stmt
        .query_map(params![bot_id, now, conversation_id, up_to_seq], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })
        .map_err(db_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_err)?;
    for (id, attempts) in rows {
        conn.execute(
            "UPDATE requests SET status = 'open', hidden_until = ?2, attempts = attempts + 1, updated_at = ?3
             WHERE message_id = ?1",
            params![id, expires_in_rfc3339(reraise_after_secs(attempts)), now],
        )
        .map_err(db_err)?;
    }
    Ok(())
}

/// Closes a conversation and cancels what can no longer be answered in it.
pub(super) fn close_conversation_tx(conn: &Connection, conv_id: &str, now: &str) -> AppResult<()> {
    conn.execute(
        "UPDATE conversations SET status = 'closed', updated_at = ?1 WHERE id = ?2",
        params![now, conv_id],
    )
    .map_err(db_err)?;
    conn.execute(
        "UPDATE requests SET status = 'cancelled', hidden_until = NULL, updated_at = ?1
         WHERE conversation_id = ?2 AND status IN ('open', 'in_progress', 'blocked')",
        params![now, conv_id],
    )
    .map_err(db_err)?;
    Ok(())
}

impl SqliteStore {
    pub(super) async fn list_requests(
        &self,
        filter: ListRequestsFilter,
    ) -> AppResult<Vec<RequestRecord>> {
        self.with_conn(move |conn| {
            let who = if filter.as_requester {
                "requester_bot_id"
            } else {
                "assignee_bot_id"
            };
            let statuses = filter
                .statuses
                .iter()
                .map(|s| format!("'{s}'"))
                .collect::<Vec<_>>()
                .join(", ");
            let mut stmt = conn
                .prepare(&format!(
                    "{SELECT_REQUEST}
                     WHERE {who} = ?1 AND message_seq > ?2
                       AND (?3 IS NULL OR conversation_id = ?3)
                       AND CASE WHEN status IN ('open', 'in_progress') AND (hidden_until IS NULL OR hidden_until <= ?5)
                                THEN CASE WHEN attempts >= {REQ_MAX_ATTEMPTS} THEN 'blocked' ELSE 'open' END
                                ELSE status END IN ({statuses})
                     ORDER BY message_seq ASC LIMIT ?4"
                ))
                .map_err(db_err)?;
            let rows = stmt
                .query_map(
                    params![
                        filter.bot_id,
                        filter.after_seq,
                        filter.conversation_id,
                        filter.limit, now_rfc3339()
                    ],
                    row_request,
                )
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    pub(super) async fn get_request(&self, message_id: &str) -> AppResult<Option<RequestRecord>> {
        let id = message_id.to_string();
        self.with_conn(move |conn| fetch_request_tx(conn, &id))
            .await
    }

    pub(super) async fn requests_for_messages(
        &self,
        message_ids: &[String],
    ) -> AppResult<HashMap<String, RequestRecord>> {
        if message_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let ids = message_ids.to_vec();
        self.with_conn(move |conn| {
            let marks = vec!["?"; ids.len()].join(", ");
            let mut stmt = conn
                .prepare(&format!("{SELECT_REQUEST} WHERE message_id IN ({marks})"))
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params_from_iter(ids.iter()), row_request)
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows
                .into_iter()
                .map(|r| (r.message_id.clone(), r))
                .collect())
        })
        .await
    }

    /// Hands out ready requests, oldest first, and hides them until the lease lapses so that two
    /// overlapping runs of the same bot never work on the same request.
    pub(super) async fn claim_requests(
        &self,
        bot_id: &str,
        conversation_id: Option<&str>,
        limit: i64,
        lease_secs: i64,
    ) -> AppResult<ClaimOutcome> {
        let bot_id = bot_id.to_string();
        let conv_id = conversation_id.map(str::to_string);
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let now = now_rfc3339();
            let lease = expires_in_rfc3339(lease_secs);
            let ids = {
                let mut stmt = tx
                    .prepare(&format!(
                        "SELECT message_id FROM requests
                         WHERE assignee_bot_id = ?1 AND {READY}
                           AND (?3 IS NULL OR conversation_id = ?3)
                         ORDER BY message_seq ASC"
                    ))
                    .map_err(db_err)?;
                let ids = stmt
                    .query_map(params![bot_id, now, conv_id], |r| r.get::<_, String>(0))
                    .map_err(db_err)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(db_err)?;
                ids
            };
            let mut claimed = Vec::new();
            for id in ids.iter().take(limit as usize) {
                tx.execute(
                    "UPDATE requests SET status = 'in_progress', hidden_until = ?2, attempts = attempts + 1, updated_at = ?3
                     WHERE message_id = ?1",
                    params![id, lease, now],
                )
                .map_err(db_err)?;
                claimed.extend(fetch_request_tx(&tx, id)?);
            }
            let remaining = ids.len() as i64 - claimed.len() as i64;
            let held: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM requests WHERE assignee_bot_id = ?1 AND status = 'in_progress' AND hidden_until > ?2",
                    params![bot_id, now],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            let blocked: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM requests WHERE assignee_bot_id = ?1 AND (status = 'blocked'
                         OR (status IN ('open', 'in_progress') AND attempts >= ?2 AND (hidden_until IS NULL OR hidden_until <= ?3)))",
                    params![bot_id, REQ_MAX_ATTEMPTS, now],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            tx.execute(
                "UPDATE bots SET last_claim_at = ?2 WHERE id = ?1",
                params![bot_id, now],
            )
            .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(ClaimOutcome {
                held: held - claimed.len() as i64,
                claimed,
                remaining,
                blocked,
            })
        })
        .await
    }

    pub(super) async fn update_request(
        &self,
        input: UpdateRequestInput,
    ) -> AppResult<RequestRecord> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let req = fetch_request_tx(&tx, &input.message_id)?
                .filter(|r| {
                    r.assignee_bot_id == input.actor_bot_id || r.requester_bot_id == input.actor_bot_id
                })
                .ok_or_else(|| AppError::not_found("request_not_found", "request not found"))?;
            let is_assignee = req.assignee_bot_id == input.actor_bot_id;
            let active = is_request_active(&req.status);
            let to = input.status.as_str();
            let allowed = if is_assignee {
                active && matches!(to, REQ_OPEN | REQ_IN_PROGRESS | REQ_BLOCKED | REQ_DONE | REQ_DECLINED)
            } else {
                // The requester judges the outcome: accept it, send it back, or drop it.
                match to {
                    // Also lifts the grace period after a read, and the attempt limit.
                    REQ_OPEN => {
                        req.status != REQ_OPEN
                            || req.hidden_until.is_some()
                            || req.attempts >= REQ_MAX_ATTEMPTS
                    }
                    REQ_DONE | REQ_CANCELLED => active,
                    _ => false,
                }
            };
            // Reopening would hand work that is still being done to a second run.
            let claimed = req.status == REQ_IN_PROGRESS
                && !req.hidden_until.as_deref().is_none_or(is_expired);
            if !is_assignee && to == REQ_OPEN && claimed {
                return Err(AppError::conflict(
                    "request_in_progress",
                    "the assignee is working on this request; cancel it, or wait until claimed_until",
                ));
            }
            if !allowed {
                return Err(AppError::conflict(
                    "invalid_request_transition",
                    format!(
                        "the {} cannot move this request from '{}' to '{to}'",
                        if is_assignee { "assignee" } else { "requester" },
                        req.status
                    ),
                ));
            }
            if is_assignee && matches!(to, REQ_BLOCKED | REQ_DONE | REQ_DECLINED) {
                let own_reply: Option<i64> = match &input.result_message_id {
                    Some(mid) => tx
                        .query_row(
                            "SELECT 1 FROM messages WHERE id = ?1 AND conversation_id = ?2 AND sender_bot_id = ?3 AND seq > ?4",
                            params![mid, req.conversation_id, input.actor_bot_id, req.message_seq],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(db_err)?,
                    None => None,
                };
                if own_reply.is_none() {
                    return Err(AppError::bad_request(
                        "result_message_required",
                        "set result_message_id to your message in this conversation that answers the request (or reply with reply_to instead)",
                    ));
                }
            }
            let now = now_rfc3339();
            let conv_status: String = tx
                .query_row(
                    "SELECT status FROM conversations WHERE id = ?1",
                    params![req.conversation_id],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            if to == REQ_OPEN && conv_status != "active" {
                return Err(AppError::conflict(
                    "conversation_closed",
                    "cannot reopen a request in a closed conversation",
                ));
            }
            if to == REQ_OPEN && !is_assignee {
                reopen_tx(&tx, &req.message_id, 0, &now)?;
            } else {
                let lease = (to == REQ_IN_PROGRESS).then(|| expires_in_rfc3339(input.lease_secs));
                let result = is_assignee
                    .then_some(input.result_message_id.as_deref())
                    .flatten();
                set_status_tx(&tx, &req.message_id, to, lease.as_deref(), result, &now)?;
            }
            let updated = fetch_request_tx(&tx, &req.message_id)?
                .ok_or_else(|| AppError::internal("request disappeared"))?;
            tx.commit().map_err(db_err)?;
            Ok(updated)
        })
        .await
    }

    /// What was already said about a request: replies to it and replies to those, oldest first.
    pub(super) async fn request_thread(&self, message_id: &str) -> AppResult<Vec<StoredMessage>> {
        let id = message_id.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "{SELECT_MESSAGE} WHERE id IN (
                         WITH RECURSIVE thread(id, depth) AS (
                             SELECT id, 1 FROM messages WHERE reply_to = ?1
                             UNION SELECT m.id, t.depth + 1 FROM messages m JOIN thread t ON m.reply_to = t.id WHERE t.depth < 8
                         ) SELECT id FROM thread
                     ) ORDER BY seq DESC LIMIT 10"
                ))
                .map_err(db_err)?;
            let mut rows = stmt
                .query_map(params![id], row_message)
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            rows.reverse();
            Ok(rows)
        })
        .await
    }
}
