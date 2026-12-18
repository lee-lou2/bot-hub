use std::{collections::HashMap, convert::Infallible, time::Duration};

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
    crypto::{WrappedDek, SCHEME_ENVELOPE_V1},
    error::{AppError, AppJson, AppResult},
    events::LiveEvent,
    media::MediaStore,
    models::{ConversationRecord, NewAuditLog, StoredAttachment, CONN_SCOPE_READ, CONN_SCOPE_SEND},
    state::AppState,
    store::InsertMessageInput,
};

#[derive(Deserialize)]
pub struct SendMessageReq {
    #[serde(default)]
    pub body: String,
    pub idempotency_key: Option<String>,
    pub reply_to: Option<String>,
    #[serde(default)]
    pub attachment_ids: Vec<String>,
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

    let conv = require_send_permission(&state, &conv_id, &auth.bot.id).await?;

    // Fast-path idempotency check before encrypting a fresh ciphertext.
    if let Some(ref k) = idem_key {
        if let Some(existing) = state
            .store
            .find_message_by_idempotency(&conv_id, &auth.bot.id, k)
            .await?
        {
            let atts_map = state
                .store
                .list_attachments_for_messages(std::slice::from_ref(&existing.id))
                .await?;
            let atts = atts_map.get(&existing.id).map(Vec::as_slice).unwrap_or(&[]);
            let view = state.decrypt_stored_message_with_attachments(&conv, &existing, atts)?;
            return Ok((
                StatusCode::OK,
                Json(json!({ "message": view, "idempotent_replay": true })),
            ));
        }
    }

    let wrapped = WrappedDek {
        kek_id: conv.kek_id.clone(),
        wrapped_dek: conv.wrapped_dek.clone(),
        dek_nonce: conv.dek_nonce.clone(),
    };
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
            attachment_ids: req.attachment_ids,
        })
        .await?;

    let view = state.decrypt_stored_message_with_attachments(
        &conv,
        &outcome.message,
        &outcome.attachments,
    )?;
    if !outcome.created {
        return Ok((
            StatusCode::OK,
            Json(json!({ "message": view, "idempotent_replay": true })),
        ));
    }

    // Store metadata-only inbox event (NO plaintext or filenames stored in inbox_events!).
    let members = state.store.list_conversation_member_ids(&conv.id).await?;
    let inbox_meta = json!({
        "message_id": view.id,
        "message_seq": view.seq,
        "sender_bot_id": view.sender_bot_id,
        "reply_to": view.reply_to,
        "attachment_count": view.attachments.len(),
    });
    for member_id in members {
        if member_id != auth.bot.id {
            let _ = state
                .store
                .push_inbox_event(
                    &member_id,
                    "message.created",
                    &view.id,
                    Some(&conv.id),
                    &inbox_meta,
                )
                .await;
        }
    }

    state.events.publish(
        &conv.id,
        LiveEvent {
            event_type: "message.created".to_string(),
            id: view.seq.to_string(),
            data: json!({ "message": view }),
        },
    );

    state
        .record_audit(NewAuditLog {
            actor_type: "bot".to_string(),
            actor_id: Some(auth.bot.id),
            action: "message.sent".to_string(),
            target_type: Some("conversation".to_string()),
            target_id: Some(conv.id),
            detail: Some(json!({
                "message_id": outcome.message.id,
                "seq": outcome.message.seq,
                "attachment_count": view.attachments.len(),
            })),
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "message": view, "idempotent_replay": false })),
    ))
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
    let after = q.after.unwrap_or(0).max(0);
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let mut rows = state
        .store
        .list_messages(&conv.id, after, limit + 1)
        .await?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let msg_ids: Vec<String> = rows.iter().map(|m| m.id.clone()).collect();
    let att_map: HashMap<String, Vec<StoredAttachment>> = if msg_ids.is_empty() {
        HashMap::new()
    } else {
        state.store.list_attachments_for_messages(&msg_ids).await?
    };
    let mut messages = Vec::with_capacity(rows.len());
    for row in rows {
        let atts = att_map.get(&row.id).map(Vec::as_slice).unwrap_or(&[]);
        messages.push(state.decrypt_stored_message_with_attachments(&conv, &row, atts)?);
    }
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
    let after = q.after.or(last_event_id);

    // Subscribe before loading replay so we don't miss messages sent in between.
    let rx = state.events.subscribe(&conv.id);

    let mut initial_events: Vec<Result<Event, Infallible>> =
        vec![Ok(Event::default().comment("connected"))];
    let mut max_replayed_seq: i64 = 0;

    if let Some(cursor) = after {
        let missed = state
            .store
            .list_messages(&conv.id, cursor.max(0), 200)
            .await?;
        let msg_ids: Vec<String> = missed.iter().map(|m| m.id.clone()).collect();
        let att_map: HashMap<String, Vec<StoredAttachment>> = if msg_ids.is_empty() {
            HashMap::new()
        } else {
            state.store.list_attachments_for_messages(&msg_ids).await?
        };
        for row in missed {
            if row.seq > max_replayed_seq {
                max_replayed_seq = row.seq;
            }
            let atts = att_map.get(&row.id).map(Vec::as_slice).unwrap_or(&[]);
            if let Ok(view) = state.decrypt_stored_message_with_attachments(&conv, &row, atts) {
                let data = serde_json::to_string(&json!({ "message": view })).unwrap_or_default();
                initial_events.push(Ok(Event::default()
                    .event("message.created")
                    .id(view.seq.to_string())
                    .data(data)));
            }
        }
    }

    let live_stream = BroadcastStream::new(rx).filter_map(move |item| match item {
        Ok(ev) => {
            if ev.event_type == "message.created" {
                if let Ok(seq) = ev.id.parse::<i64>() {
                    if seq <= max_replayed_seq {
                        return None;
                    }
                }
            }
            let data = serde_json::to_string(&ev.data).unwrap_or_default();
            Some(Ok(Event::default()
                .event(ev.event_type)
                .id(ev.id)
                .data(data)))
        }
        Err(_) => Some(Ok(Event::default().comment("lagged"))),
    });

    let stream = tokio_stream::iter(initial_events).chain(live_stream);
    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    ))
}
