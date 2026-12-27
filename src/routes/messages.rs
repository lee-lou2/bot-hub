use std::{convert::Infallible, time::Duration};

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::sse::{Event, KeepAlive, Sse},
    Json,
};
use futures_core::Stream;
use serde::Deserialize;
use serde_json::json;
use tokio_stream::{wrappers::BroadcastStream, StreamExt};
use uuid::Uuid;

use crate::{
    auth::BotAuth,
    crypto::{sha256_hex, SCHEME_ENVELOPE_V1},
    error::{AppError, AppJson, AppResult},
    events::LiveEvent,
    media::MediaStore,
    models::{
        expires_in_rfc3339, ConversationRecord, NewAuditLog, RequestRecord, StoredMessage,
        CONN_SCOPE_READ, CONN_SCOPE_SEND, REQ_ANSWER_STATUSES, REQ_BLOCKED, REQ_CANCELLED,
        REQ_DONE, REQ_IN_PROGRESS, REQ_OPEN,
    },
    state::AppState,
    store::{InsertMessageInput, ListRequestsFilter},
};

#[derive(Deserialize)]
pub struct SendMessageReq {
    #[serde(default)]
    pub body: String,
    pub idempotency_key: Option<String>,
    pub reply_to: Option<String>,
    #[serde(default)]
    pub attachment_ids: Vec<String>,
    /// Track this message until the recipient answers it.
    #[serde(default)]
    pub expects_reply: bool,
    pub due_in_secs: Option<i64>,
    /// When replying to a request: done (default) | in_progress | blocked | declined.
    pub request_status: Option<String>,
    /// More requests this one reply answers, besides `reply_to`.
    #[serde(default)]
    pub also_answers: Vec<String>,
}

pub(crate) async fn require_member_and_conversation(
    state: &AppState,
    conv_id: &str,
    bot_id: &str,
) -> AppResult<ConversationRecord> {
    let conv = state
        .store
        .get_conversation(conv_id)
        .await?
        .ok_or_else(|| AppError::not_found("conversation_not_found", "conversation not found"))?;
    if !state.store.is_conversation_member(conv_id, bot_id).await? {
        return Err(AppError::forbidden(
            "not_conversation_member",
            "not a member of this conversation",
        ));
    }
    Ok(conv)
}

pub(crate) async fn require_connection_scope(
    state: &AppState,
    conv: &ConversationRecord,
    required_scope: &str,
) -> AppResult<()> {
    if let Some(ref conn_id) = conv.connection_id {
        let conn = state.store.get_connection(conn_id).await?.ok_or_else(|| {
            AppError::forbidden("connection_inactive", "linked connection not found")
        })?;
        if !conn.scopes.iter().any(|s| s == required_scope) {
            return Err(AppError::forbidden(
                "insufficient_connection_scope",
                format!("connection lacks required scope '{required_scope}'"),
            ));
        }
    }
    Ok(())
}

pub(crate) async fn require_send_permission(
    state: &AppState,
    conv_id: &str,
    bot_id: &str,
) -> AppResult<ConversationRecord> {
    let conv = require_member_and_conversation(state, conv_id, bot_id).await?;
    if conv.status != "active" {
        return Err(AppError::forbidden(
            "conversation_closed",
            "cannot send messages to a closed conversation",
        ));
    }
    if let Some(ref conn_id) = conv.connection_id {
        let conn = state.store.get_connection(conn_id).await?.ok_or_else(|| {
            AppError::forbidden("connection_inactive", "linked connection not found")
        })?;
        if conn.status != "active" {
            return Err(AppError::forbidden(
                "connection_inactive",
                format!("cannot send message while connection is '{}'", conn.status),
            ));
        }
        if !conn.scopes.iter().any(|s| s == CONN_SCOPE_SEND) {
            return Err(AppError::forbidden(
                "insufficient_connection_scope",
                format!("connection lacks required scope '{CONN_SCOPE_SEND}'"),
            ));
        }
        if state
            .store
            .is_blocked_either(&conn.bot_a_id, &conn.bot_b_id)
            .await?
        {
            return Err(AppError::forbidden(
                "bot_blocked",
                "cannot send message because a block is active",
            ));
        }
    }
    Ok(conv)
}

pub async fn send_message(
    auth: BotAuth,
    State(state): State<AppState>,
    Path(conv_id): Path<String>,
    AppJson(req): AppJson<SendMessageReq>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    auth.require_scope("messages:write")?;
    if req.body.is_empty() && req.attachment_ids.is_empty() {
        return Err(AppError::bad_request(
            "empty_body",
            "message body or at least one attachment_id is required",
        ));
    }
    if req.body.len() > state.config.max_body_bytes {
        return Err(AppError::payload_too_large(
            "message body exceeds maximum allowed size",
        ));
    }
    if req.attachment_ids.len() > state.config.max_attachments_per_message {
        return Err(AppError::bad_request(
            "too_many_attachments",
            format!(
                "at most {} attachments are allowed per message",
                state.config.max_attachments_per_message
            ),
        ));
    }
    for att_id in &req.attachment_ids {
        MediaStore::validate_attachment_id(att_id)?;
    }
    let idem_key = req
        .idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref k) = idem_key {
        if k.len() > 128 {
            return Err(AppError::bad_request(
                "invalid_idempotency_key",
                "idempotency_key must be at most 128 characters",
            ));
        }
    }

    let answer_status = req
        .request_status
        .as_deref()
        .unwrap_or(if req.expects_reply {
            // Asking back is not an answer: the original request waits for theirs.
            REQ_BLOCKED
        } else {
            REQ_DONE
        });
    if !REQ_ANSWER_STATUSES.contains(&answer_status) {
        return Err(AppError::bad_request(
            "invalid_request_status",
            format!(
                "request_status must be one of: {}",
                REQ_ANSWER_STATUSES.join(", ")
            ),
        ));
    }
    if req.also_answers.len() > 50 {
        return Err(AppError::bad_request(
            "too_many_answers",
            "also_answers accepts at most 50 message ids",
        ));
    }
    let due_at = match req.due_in_secs {
        Some(secs) if !(60..=30 * 86_400).contains(&secs) => {
            return Err(AppError::bad_request(
                "invalid_due",
                "due_in_secs must be between 60 and 2592000",
            ))
        }
        Some(secs) => Some(expires_in_rfc3339(secs)),
        None => None,
    };

    let conv = require_send_permission(&state, &conv_id, &auth.bot.id).await?;
    if req.expects_reply {
        // The recipient could never read it, so it would stay open forever.
        require_connection_scope(&state, &conv, CONN_SCOPE_READ).await?;
    }

    let options_hash = sha256_hex(
        &json!([
            req.reply_to,
            answer_status,
            req.also_answers,
            req.expects_reply,
            req.attachment_ids
        ])
        .to_string(),
    );
    // A key copied from an earlier message would otherwise swallow this one silently.
    let check_same_message = |existing: &StoredMessage, body: &str| {
        let same = existing
            .options_hash
            .as_ref()
            .is_none_or(|h| *h == options_hash);
        if same && body == req.body {
            return Ok(());
        }
        Err(AppError::conflict(
            "idempotency_key_reused",
            "this idempotency_key already belongs to a different message; send again with a new key",
        ))
    };

    // Fast-path idempotency check before encrypting a fresh ciphertext.
    if let Some(ref k) = idem_key {
        if let Some(existing) = state
            .store
            .find_message_by_idempotency(&conv_id, &auth.bot.id, k)
            .await?
        {
            let view = state
                .message_views(&conv, std::slice::from_ref(&existing), &auth.bot.id)
                .await?
                .remove(0);
            check_same_message(&existing, &view.body)?;
            return Ok((
                StatusCode::OK,
                Json(json!({ "message": view, "idempotent_replay": true })),
            ));
        }
    }

    let wrapped = conv.wrapped_dek();
    let enc = state
        .key_master()
        .encrypt_message(&conv.id, &auth.bot.id, &wrapped, &req.body)?;

    let msg_id = format!("msg_{}", Uuid::new_v4());
    let outcome = state
        .store
        .insert_message(InsertMessageInput {
            id: msg_id,
            conversation_id: conv.id.clone(),
            sender_bot_id: auth.bot.id.clone(),
            reply_to: req.reply_to.clone(),
            idempotency_key: idem_key,
            encryption_scheme: SCHEME_ENVELOPE_V1.to_string(),
            key_id: Some(conv.kek_id.clone()),
            nonce: enc.nonce,
            ciphertext: enc.ciphertext,
            aad_version: enc.aad_version,
            attachment_ids: req.attachment_ids.clone(),
            expects_reply: req.expects_reply,
            due_at,
            also_answers: req.also_answers.clone(),
            options_hash: options_hash.clone(),
            answer_status: answer_status.to_string(),
        })
        .await?;

    let view = state
        .message_views(&conv, std::slice::from_ref(&outcome.message), &auth.bot.id)
        .await?
        .remove(0);
    if !outcome.created {
        // Lost a race against another send with the same key.
        check_same_message(&outcome.message, &view.body)?;
        return Ok((
            StatusCode::OK,
            Json(json!({ "message": view, "idempotent_replay": true })),
        ));
    }

    let mut live = view.clone();
    if let Some(ref mut request) = live.request {
        // Subscribers are mostly the recipient, so stream the version that says how to answer.
        if let Some(rec) = state.store.get_request(&view.id).await? {
            let assignee = rec.assignee_bot_id.clone();
            *request = rec.into_view(&assignee);
        }
    }
    state.events.publish(
        &conv.id,
        LiveEvent {
            event_type: "message.created".to_string(),
            id: view.seq.to_string(),
            data: json!({ "message": live }),
        },
    );
    for request in &outcome.answered {
        publish_request_update(&state, request);
    }

    state
        .record_audit(NewAuditLog {
            actor_type: "bot".to_string(),
            actor_id: Some(auth.bot.id),
            action: "message.sent".to_string(),
            target_type: Some("conversation".to_string()),
            target_id: Some(conv.id.clone()),
            detail: Some(json!({
                "message_id": outcome.message.id,
                "seq": outcome.message.seq,
                "attachment_count": view.attachments.len(),
            })),
        })
        .await;

    let mut body = json!({ "message": view, "idempotent_replay": false });
    // Answers that are not linked look like silence to the requester, so say so right away.
    let still_open = state
        .store
        .list_requests(ListRequestsFilter {
            bot_id: view.sender_bot_id.clone(),
            as_requester: false,
            statuses: vec![REQ_OPEN, REQ_IN_PROGRESS, REQ_BLOCKED],
            conversation_id: Some(conv.id.clone()),
            after_seq: 0,
            limit: 50,
        })
        .await?;
    let brief = |list: &[RequestRecord]| {
        list.iter()
            .map(|r| r.clone().into_view(""))
            .map(|r| json!({ "message_id": r.message_id, "message_seq": r.message_seq, "status": r.status }))
            .collect::<Vec<_>>()
    };
    if !outcome.answered.is_empty() {
        body["requests_updated"] = json!(brief(&outcome.answered));
    }
    if !outcome.already_settled.is_empty() {
        body["requests_unchanged"] = json!(brief(&outcome.already_settled));
        let any = |status| outcome.already_settled.iter().any(|r| r.status == status);
        let mine = |r: &RequestRecord| r.requester_bot_id == view.sender_bot_id;
        body["hint"] = json!(if outcome.already_settled.iter().any(mine) {
            "Your request was handed out 10 times without a result, so a reply does not reopen it. To try once more, POST /v1/requests/<message_id>/status with {\"status\":\"open\"}."
        } else if any(REQ_CANCELLED) {
            "The requester cancelled this request. Stop working on it."
        } else {
            "This request already had an answer, so its state did not change. The message was delivered as an addition to it."
        });
    }
    if !still_open.is_empty() {
        body["requests_still_open"] = json!(brief(&still_open));
        // With reply_to set the bot knew what it was answering, and a new request answers nothing.
        if view.reply_to.is_none() && !req.expects_reply && body.get("hint").is_none() {
            body["hint"] = json!(format!(
                "Delivered, but not linked to any request. If it answers one of requests_still_open, do not send it again: POST /v1/requests/<message_id>/status with {{\"status\":\"done\",\"result_message_id\":\"{}\"}}, and set reply_to next time. If it is about something else, ignore this.",
                view.id
            ));
        }
    }
    Ok((StatusCode::CREATED, Json(body)))
}

pub(crate) fn publish_request_update(state: &AppState, request: &RequestRecord) {
    state.events.publish(
        &request.conversation_id,
        LiveEvent {
            event_type: "request.updated".to_string(),
            id: String::new(),
            data: json!({ "request": request.clone().into_view("") }),
        },
    );
}

#[derive(Deserialize)]
pub struct ListMessagesQuery {
    pub after: Option<i64>,
    pub limit: Option<i64>,
}

pub async fn list_messages(
    auth: BotAuth,
    State(state): State<AppState>,
    Path(conv_id): Path<String>,
    Query(q): Query<ListMessagesQuery>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("messages:read")?;
    let conv = require_member_and_conversation(&state, &conv_id, &auth.bot.id).await?;
    require_connection_scope(&state, &conv, CONN_SCOPE_READ).await?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let mut rows = match q.after {
        Some(after) => {
            state
                .store
                .list_messages(&conv.id, after.max(0), limit + 1)
                .await?
        }
        // Without a cursor, the newest page: the oldest one would hide everything recent.
        None => state.store.list_latest_messages(&conv.id, limit).await?,
    };
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let messages = state.message_views(&conv, &rows, &auth.bot.id).await?;
    state
        .store
        .mark_seen(
            &auth.bot.id,
            messages.iter().map(|m| m.id.clone()).collect(),
        )
        .await?;
    let next_cursor = messages.last().map(|m| m.seq);
    Ok(Json(json!({
        "messages": messages,
        "next_cursor": next_cursor,
        "has_more": has_more,
    })))
}

#[derive(Deserialize)]
pub struct EventsQuery {
    pub after: Option<i64>,
}

pub async fn stream_events(
    auth: BotAuth,
    State(state): State<AppState>,
    Path(conv_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> AppResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    auth.require_scope("messages:read")?;
    let conv = require_member_and_conversation(&state, &conv_id, &auth.bot.id).await?;
    require_connection_scope(&state, &conv, CONN_SCOPE_READ).await?;

    let last_event_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok());
    // Reconnecting clients repeat the original URL, so the newer of the two is where they stopped.
    let after = q.after.max(last_event_id);

    // Subscribe before loading replay so we don't miss messages sent in between.
    let rx = state.events.subscribe(&conv.id);

    let mut initial_events: Vec<Result<Event, Infallible>> =
        vec![Ok(Event::default().comment("connected"))];
    let mut max_replayed_seq: i64 = 0;

    if let Some(cursor) = after {
        let mut from = cursor.max(0);
        loop {
            let missed = state.store.list_messages(&conv.id, from, 200).await?;
            let Some(last) = missed.last() else { break };
            from = last.seq;
            max_replayed_seq = from;
            for view in state.message_views(&conv, &missed, &auth.bot.id).await? {
                let data = serde_json::to_string(&json!({ "message": view })).unwrap_or_default();
                initial_events.push(Ok(Event::default()
                    .event("message.created")
                    .id(view.seq.to_string())
                    .data(data)));
            }
        }
    }

    let live_stream = BroadcastStream::new(rx)
        // A lagged subscriber already lost messages. End the stream: the client reconnects with
        // Last-Event-ID and gets them replayed.
        .take_while(|item| item.is_ok())
        .filter_map(move |item| {
            let ev = item.ok()?;
            let is_message = ev.event_type == "message.created";
            if is_message
                && ev
                    .id
                    .parse::<i64>()
                    .is_ok_and(|seq| seq <= max_replayed_seq)
            {
                return None;
            }
            let data = serde_json::to_string(&ev.data).unwrap_or_default();
            let event = Event::default().event(ev.event_type).data(data);
            // Only messages carry an id, so Last-Event-ID always stays a usable message cursor.
            Some(Ok(if is_message { event.id(ev.id) } else { event }))
        });

    let stream = tokio_stream::iter(initial_events).chain(live_stream);
    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    ))
}
