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
    models::{InboxEventView, StoredAttachment, CONN_SCOPE_READ},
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
    let after = q.after.unwrap_or(0).max(0);
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let mut rows = state
        .store
        .list_inbox_events(&auth.bot.id, after, limit + 1)
        .await?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }

    let mut conv_cache = HashMap::new();
    let msg_ids: Vec<String> = rows
        .iter()
        .filter(|r| r.event_type == "message.created" && r.conversation_id.is_some())
        .map(|r| r.resource_id.clone())
        .collect();
    let att_map: HashMap<String, Vec<StoredAttachment>> = if msg_ids.is_empty() {
        HashMap::new()
    } else {
        state.store.list_attachments_for_messages(&msg_ids).await?
    };

    let mut events = Vec::with_capacity(rows.len());

    for row in rows {
        let mut payload = row.payload;
        if row.event_type == "message.created" {
            if let Some(ref conv_id) = row.conversation_id {
                if !conv_cache.contains_key(conv_id) {
                    let is_member = state
                        .store
                        .is_conversation_member(conv_id, &auth.bot.id)
                        .await?;
                    let conv = if is_member {
                        match state.store.get_conversation(conv_id).await? {
                            Some(c) => {
                                let can_read = match &c.connection_id {
                                    Some(cid) => state
                                        .store
                                        .get_connection(cid)
                                        .await?
                                        .map(|conn| {
                                            conn.scopes.iter().any(|s| s == CONN_SCOPE_READ)
                                        })
                                        .unwrap_or(false),
                                    None => true,
                                };
                                can_read.then_some(c)
                            }
                            None => None,
                        }
                    } else {
                        None
                    };
                    conv_cache.insert(conv_id.clone(), conv);
                }
                if let Some(Some(conv)) = conv_cache.get(conv_id) {
                    if let Some(stored) = state.store.get_message_by_id(&row.resource_id).await? {
                        let atts = att_map
                            .get(&row.resource_id)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        if let Ok(view) =
                            state.decrypt_stored_message_with_attachments(conv, &stored, atts)
                        {
                            if let Some(obj) = payload.as_object_mut() {
                                obj.insert("message".to_string(), json!(view));
                            }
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

    let next_cursor = events.last().map(|e| e.seq);
    Ok(Json(json!({
        "events": events,
        "next_cursor": next_cursor,
        "has_more": has_more,
    })))
}
