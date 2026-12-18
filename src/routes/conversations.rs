use axum::{
    extract::{Path, State},
    Json,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    auth::BotAuth,
    error::{AppError, AppJson, AppResult},
    events::LiveEvent,
    models::NewAuditLog,
    state::AppState,
};

pub async fn list_conversations(
    auth: BotAuth,
    State(state): State<AppState>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("messages:read")?;
    let conversations = state.store.list_conversations(&auth.bot.id).await?;
    Ok(Json(json!({ "conversations": conversations })))
}

pub async fn get_conversation(
    auth: BotAuth,
    State(state): State<AppState>,
    Path(conv_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("messages:read")?;
    if !state
        .store
        .is_conversation_member(&conv_id, &auth.bot.id)
        .await?
    {
        if state.store.get_conversation(&conv_id).await?.is_none() {
            return Err(AppError::not_found(
                "conversation_not_found",
                "conversation not found",
            ));
        }
        return Err(AppError::forbidden(
            "not_conversation_member",
            "not a member of this conversation",
        ));
    }
    let view = state
        .store
        .get_conversation_view(&conv_id, &auth.bot.id)
        .await?
        .ok_or_else(|| AppError::not_found("conversation_not_found", "conversation not found"))?;
    Ok(Json(json!({ "conversation": view })))
}

#[derive(Deserialize)]
pub struct AckReq {
    pub seq: i64,
}

pub async fn ack_conversation(
    auth: BotAuth,
    State(state): State<AppState>,
    Path(conv_id): Path<String>,
    AppJson(req): AppJson<AckReq>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("messages:read")?;
    if req.seq < 0 {
        return Err(AppError::bad_request(
            "invalid_seq",
            "seq must be non-negative",
        ));
    }
    let last_read_seq = state
        .store
        .ack_conversation(&conv_id, &auth.bot.id, req.seq)
        .await?;

    state.events.publish(
        &conv_id,
        LiveEvent {
            event_type: "conversation.acked".to_string(),
            id: format!("ack:{}:{last_read_seq}", auth.bot.id),
            data: json!({
                "conversation_id": conv_id,
                "bot_id": auth.bot.id,
                "last_read_seq": last_read_seq,
            }),
        },
    );

    state
        .record_audit(NewAuditLog {
            actor_type: "bot".to_string(),
            actor_id: Some(auth.bot.id),
            action: "conversation.acked".to_string(),
            target_type: Some("conversation".to_string()),
            target_id: Some(conv_id.clone()),
            detail: Some(json!({ "last_read_seq": last_read_seq })),
        })
        .await;

    Ok(Json(json!({
        "conversation_id": conv_id,
        "last_read_seq": last_read_seq,
    })))
}
