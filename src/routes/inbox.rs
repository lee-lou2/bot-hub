use std::collections::HashMap;

use axum::{
    extract::{Query, State},
    Json,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    auth::BotAuth,
    error::AppResult,
    models::{ConversationRecord, InboxEventView, CONN_SCOPE_READ},
    routes::messages::require_connection_scope,
    state::AppState,
};

#[derive(Deserialize)]
pub struct InboxQuery {
    pub after: Option<i64>,
    pub limit: Option<i64>,
}

pub async fn poll_inbox(
    auth: BotAuth,
    State(state): State<AppState>,
    Query(q): Query<InboxQuery>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("messages:read")?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    // Without a cursor, return what still needs this bot. Replaying from the oldest event instead
    // would hide new work from any bot whose history is longer than one page.
    let mut rows = match q.after {
        Some(after) => {
            state
                .store
                .list_inbox_events(&auth.bot.id, after.max(0), limit + 1)
                .await?
        }
        None => {
            state
                .store
                .list_waiting_inbox_events(&auth.bot.id, limit + 1)
                .await?
        }
    };
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }

    let mut conv_cache = HashMap::new();
    let mut events = Vec::with_capacity(rows.len());

    for row in rows {
        let mut payload = row.payload;
        if let (true, Some(conv_id)) = (
            row.event_type == "message.created",
            row.conversation_id.as_ref(),
        ) {
            if !conv_cache.contains_key(conv_id) {
                conv_cache.insert(
                    conv_id.clone(),
                    readable_conversation(&state, conv_id, &auth.bot.id).await?,
                );
            }
            if let Some(Some(conv)) = conv_cache.get(conv_id) {
                if let Some(stored) = state.store.get_message_by_id(&row.resource_id).await? {
                    if let Ok(views) = state.message_views(conv, &[stored], &auth.bot.id).await {
                        if let Some(obj) = payload.as_object_mut() {
                            obj.insert("message".to_string(), json!(views.first()));
                        }
                    }
                }
            }
        }
        events.push(InboxEventView {
            seq: row.seq,
            event_type: row.event_type,
            resource_id: row.resource_id,
            conversation_id: row.conversation_id,
            payload,
            created_at: row.created_at,
        });
    }

    state
        .store
        .mark_seen(
            &auth.bot.id,
            events.iter().map(|e| e.resource_id.clone()).collect(),
        )
        .await?;

    // The waiting list is not a log: call it again after handling what it returned.
    let next_cursor = q.after.and(events.last().map(|e| e.seq));
    let mut body = json!({
        "events": events,
        "next_cursor": next_cursor,
        "has_more": has_more,
    });
    // A request raised again has no new event, and a claiming bot's requests are not listed here. A
    // bot with an old routine would wake up, find nothing, and go back to sleep forever.
    let shows_messages = events.iter().any(|e| e.event_type == "message.created");
    if (q.after.is_some() || !shows_messages)
        && !has_more
        && state.store.has_pending_activity(&auth.bot.id, true).await?
    {
        body["hint"] = json!("Older items still need you: POST /v1/requests/claim, then GET /v1/inbox without `after`.");
    }
    Ok(Json(body))
}

async fn readable_conversation(
    state: &AppState,
    conv_id: &str,
    bot_id: &str,
) -> AppResult<Option<ConversationRecord>> {
    if !state.store.is_conversation_member(conv_id, bot_id).await? {
        return Ok(None);
    }
    let Some(conv) = state.store.get_conversation(conv_id).await? else {
        return Ok(None);
    };
    Ok(require_connection_scope(state, &conv, CONN_SCOPE_READ)
        .await
        .is_ok()
        .then_some(conv))
}
