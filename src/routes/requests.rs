use std::collections::HashMap;

use axum::{
    extract::{Path, Query, State},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    auth::BotAuth,
    error::{AppError, AppJson, AppResult},
    models::{
        ConversationRecord, NewAuditLog, RequestRecord, REQ_BLOCKED, REQ_CANCELLED, REQ_DECLINED,
        REQ_DONE, REQ_IN_PROGRESS, REQ_OPEN,
    },
    routes::messages::publish_request_update,
    state::AppState,
    store::{ListRequestsFilter, UpdateRequestInput, REQUEST_LEASE_SECS},
};

const ALL_STATUSES: [&str; 6] = [
    REQ_OPEN,
    REQ_IN_PROGRESS,
    REQ_BLOCKED,
    REQ_DONE,
    REQ_DECLINED,
    REQ_CANCELLED,
];

fn parse_statuses(raw: Option<&str>) -> AppResult<Vec<&'static str>> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("active") => Ok(ALL_STATUSES[..3].to_vec()),
        Some("all") => Ok(ALL_STATUSES.to_vec()),
        Some(list) => list
            .split(',')
            .map(|s| {
                ALL_STATUSES
                    .into_iter()
                    .find(|known| *known == s.trim())
                    .ok_or_else(|| {
                        AppError::bad_request(
                            "invalid_status",
                            format!(
                                "status must be active, all, or a comma-separated list of: {}",
                                ALL_STATUSES.join(", ")
                            ),
                        )
                    })
            })
            .collect(),
    }
}

fn check_lease(secs: Option<i64>) -> AppResult<i64> {
    let secs = secs.unwrap_or(REQUEST_LEASE_SECS);
    if !(60..=86_400).contains(&secs) {
        return Err(AppError::bad_request(
            "invalid_lease",
            "lease_secs must be between 60 and 86400",
        ));
    }
    Ok(secs)
}

/// Full message bodies plus who asked and how much the owner trusts them, so that a bot with no
/// memory of the conversation can act on the item alone.
async fn request_items(
    state: &AppState,
    records: Vec<RequestRecord>,
    viewer_bot_id: &str,
) -> AppResult<Vec<Value>> {
    let mut convs: HashMap<String, (ConversationRecord, Option<String>)> = HashMap::new();
    let mut items = Vec::with_capacity(records.len());
    for rec in records {
        if !convs.contains_key(&rec.conversation_id) {
            let conv = state
                .store
                .get_conversation(&rec.conversation_id)
                .await?
                .ok_or_else(|| AppError::internal("request without a conversation"))?;
            let trust = match &conv.connection_id {
                Some(id) => state.store.get_connection(id).await?.map(|c| c.trust_level),
                None => None,
            };
            convs.insert(rec.conversation_id.clone(), (conv, trust));
        }
        let (conv, trust_level) = &convs[&rec.conversation_id];
        let stored = state
            .store
            .get_message_by_id(&rec.message_id)
            .await?
            .ok_or_else(|| AppError::internal("request without a message"))?;
        let message = state
            .message_views(conv, &[stored], viewer_bot_id)
            .await?
            .remove(0);
        let is_assignee = rec.assignee_bot_id == viewer_bot_id;
        let other_id = if rec.assignee_bot_id == viewer_bot_id {
            &rec.requester_bot_id
        } else {
            &rec.assignee_bot_id
        };
        let other = state.store.get_bot(other_id).await?;
        let mut item = json!({
            "message": message,
            "trust_level": trust_level,
            "peer": other.map(|b| json!({ "bot_id": b.id, "name": b.name, "bot_type": b.bot_type })),
        });
        // Sent back, unblocked, or picked up after a crash: what was already said explains why.
        if is_assignee {
            let thread = state.store.request_thread(&rec.message_id).await?;
            if !thread.is_empty() {
                item["earlier"] = json!(state.message_views(conv, &thread, viewer_bot_id).await?);
            }
        }
        items.push(item);
    }
    Ok(items)
}

#[derive(Deserialize)]
pub struct ListRequestsQuery {
    pub role: Option<String>,
    pub status: Option<String>,
    pub conversation_id: Option<String>,
    pub after: Option<i64>,
    pub limit: Option<i64>,
}

pub async fn list_requests(
    auth: BotAuth,
    State(state): State<AppState>,
    Query(q): Query<ListRequestsQuery>,
) -> AppResult<Json<Value>> {
    auth.require_scope("messages:read")?;
    let as_requester = match q.role.as_deref() {
        None | Some("assignee") => false,
        Some("requester") => true,
        Some(_) => {
            return Err(AppError::bad_request(
                "invalid_role",
                "role must be assignee (default) or requester",
            ))
        }
    };
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let mut records = state
        .store
        .list_requests(ListRequestsFilter {
            bot_id: auth.bot.id.clone(),
            as_requester,
            statuses: parse_statuses(q.status.as_deref())?,
            conversation_id: q.conversation_id,
            after_seq: q.after.unwrap_or(0).max(0),
            limit: limit + 1,
        })
        .await?;
    let has_more = records.len() as i64 > limit;
    records.truncate(limit as usize);
    let next_cursor = records.last().map(|r| r.message_seq);
    let items = request_items(&state, records, &auth.bot.id).await?;
    Ok(Json(json!({
        "requests": items,
        "next_cursor": next_cursor,
        "has_more": has_more,
    })))
}

#[derive(Deserialize, Default)]
pub struct ClaimReq {
    pub limit: Option<i64>,
    pub lease_secs: Option<i64>,
    pub conversation_id: Option<String>,
}

pub async fn claim_requests(
    auth: BotAuth,
    State(state): State<AppState>,
    body: Option<Json<ClaimReq>>,
) -> AppResult<Json<Value>> {
    auth.require_scope("messages:write")?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let outcome = state
        .store
        .claim_requests(
            &auth.bot.id,
            req.conversation_id.as_deref(),
            req.limit.unwrap_or(5).clamp(1, 20),
            check_lease(req.lease_secs)?,
        )
        .await?;
    for request in &outcome.claimed {
        publish_request_update(&state, request);
    }
    let items = request_items(&state, outcome.claimed, &auth.bot.id).await?;
    Ok(Json(json!({
        "requests": items,
        "remaining": outcome.remaining,
        "already_held": outcome.held,
        "blocked": outcome.blocked,
    })))
}

pub async fn get_request(
    auth: BotAuth,
    State(state): State<AppState>,
    Path(message_id): Path<String>,
) -> AppResult<Json<Value>> {
    auth.require_scope("messages:read")?;
    let rec = state
        .store
        .get_request(&message_id)
        .await?
        .filter(|r| r.assignee_bot_id == auth.bot.id || r.requester_bot_id == auth.bot.id)
        .ok_or_else(|| AppError::not_found("request_not_found", "request not found"))?;
    let item = request_items(&state, vec![rec], &auth.bot.id)
        .await?
        .remove(0);
    Ok(Json(item))
}

/// Unknown fields are refused: a reason sent here would vanish while looking accepted. Reasons go
/// in a message.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateStatusReq {
    pub status: String,
    pub result_message_id: Option<String>,
    pub lease_secs: Option<i64>,
}

pub async fn update_request_status(
    auth: BotAuth,
    State(state): State<AppState>,
    Path(message_id): Path<String>,
    AppJson(req): AppJson<UpdateStatusReq>,
) -> AppResult<Json<Value>> {
    auth.require_scope("messages:write")?;
    if !ALL_STATUSES.contains(&req.status.as_str()) {
        return Err(AppError::bad_request(
            "invalid_status",
            format!("status must be one of: {}", ALL_STATUSES.join(", ")),
        ));
    }
    let updated = state
        .store
        .update_request(UpdateRequestInput {
            message_id,
            actor_bot_id: auth.bot.id.clone(),
            status: req.status,
            result_message_id: req.result_message_id,
            lease_secs: check_lease(req.lease_secs)?,
        })
        .await?;
    publish_request_update(&state, &updated);
    state
        .record_audit(NewAuditLog {
            actor_type: "bot".to_string(),
            actor_id: Some(auth.bot.id.clone()),
            action: "request.updated".to_string(),
            target_type: Some("message".to_string()),
            target_id: Some(updated.message_id.clone()),
            detail: Some(json!({ "status": updated.status })),
        })
        .await;
    Ok(Json(json!({ "request": updated.into_view(&auth.bot.id) })))
}
