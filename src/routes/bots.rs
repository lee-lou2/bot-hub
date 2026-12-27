use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    auth::BotAuth,
    crypto::{generate_token, key_prefix, sha256_hex},
    error::{AppError, AppJson, AppResult},
    events::LiveEvent,
    models::{
        expires_in_rfc3339, validate_bot_type, validate_description, validate_name,
        validate_scopes, NewAuditLog, DEFAULT_BOT_SCOPE,
    },
    routes::generate_api_key_bundle,
    state::AppState,
    store::{CreateApiKeyInput, RegisterBotInput, UpdateBotProfileInput},
};

#[derive(Deserialize)]
pub struct RegisterBotReq {
    pub invite_token: String,
    pub bot_type: String,
    pub name: String,
    pub description: Option<String>,
    pub public_key: Option<String>,
}

#[derive(Serialize)]
pub struct RegisterBotResp {
    pub bot_id: String,
    pub api_key: Option<String>,
    pub key_id: Option<String>,
    pub key_prefix: Option<String>,
    pub public_key: Option<String>,
    pub auth: &'static str,
    pub bot_type: String,
    pub name: String,
    pub description: Option<String>,
    pub scopes: Vec<String>,
    pub created_at: String,
}

pub async fn register_bot(
    State(state): State<AppState>,
    AppJson(req): AppJson<RegisterBotReq>,
) -> AppResult<(StatusCode, Json<RegisterBotResp>)> {
    let invite_token = req.invite_token.trim();
    if invite_token.is_empty() {
        return Err(AppError::unauthorized(
            "missing_invite",
            "invite_token is required",
        ));
    }
    let bot_type = validate_bot_type(&req.bot_type)?;
    let name = validate_name(&req.name)?;
    let description = validate_description(req.description.as_deref())?;
    let public_key = req
        .public_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(crate::crypto::normalize_ed25519_public_key)
        .transpose()?;
    let issue_api_key = public_key.is_none();

    let bot_id = format!("bot_{}", Uuid::new_v4());
    let (key_id, api_key, prefix, key_hash) = if issue_api_key {
        let (kid, raw, pfx, h) = generate_api_key_bundle();
        (kid, Some(raw), pfx, h)
    } else {
        (String::new(), None, String::new(), String::new())
    };
    let scopes = vec![DEFAULT_BOT_SCOPE.to_string()];

    let bot = state
        .store
        .register_bot(RegisterBotInput {
            invite_token_hash: sha256_hex(invite_token),
            bot_id: bot_id.clone(),
            bot_type,
            name,
            description,
            public_key: public_key.clone(),
            key_id: key_id.clone(),
            key_prefix: prefix.clone(),
            key_hash,
            scopes: scopes.clone(),
            issue_api_key,
        })
        .await?;

    state
        .record_audit(NewAuditLog {
            actor_type: "bot".to_string(),
            actor_id: Some(bot.id.clone()),
            action: "bot.registered".to_string(),
            target_type: Some("bot".to_string()),
            target_id: Some(bot.id.clone()),
            detail: Some(json!({
                "bot_type": bot.bot_type,
                "name": bot.name,
                "key_id": issue_api_key.then_some(&key_id),
                "auth": if issue_api_key { "api_key" } else { "ed25519" },
            })),
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(RegisterBotResp {
            bot_id: bot.id,
            api_key,
            key_id: issue_api_key.then_some(key_id),
            key_prefix: issue_api_key.then_some(prefix),
            public_key: bot.public_key,
            auth: if issue_api_key { "api_key" } else { "ed25519" },
            bot_type: bot.bot_type,
            name: bot.name,
            description: bot.description,
            scopes,
            created_at: bot.created_at,
        }),
    ))
}

pub async fn get_me(auth: BotAuth) -> Json<serde_json::Value> {
    Json(json!({
        "bot": auth.bot,
        "key_id": auth.key_id,
        "scopes": auth.scopes,
    }))
}

fn deserialize_some<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
pub struct UpdateMeReq {
    pub name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_some")]
    pub description: Option<Option<String>>,
}

pub async fn update_me(
    auth: BotAuth,
    State(state): State<AppState>,
    AppJson(req): AppJson<UpdateMeReq>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("bots:write")?;
    if req.name.is_none() && req.description.is_none() {
        return Err(AppError::bad_request(
            "empty_update",
            "provide at least one of name or description",
        ));
    }
    let name = req.name.as_deref().map(validate_name).transpose()?;
    let description = req
        .description
        .map(|inner| validate_description(inner.as_deref()))
        .transpose()?;

    let updated = state
        .store
        .update_bot_profile(UpdateBotProfileInput {
            bot_id: auth.bot.id.clone(),
            name,
            description,
        })
        .await?;

    state
        .record_audit(NewAuditLog {
            actor_type: "bot".to_string(),
            actor_id: Some(auth.bot.id),
            action: "bot.profile_updated".to_string(),
            target_type: Some("bot".to_string()),
            target_id: Some(updated.id.clone()),
            detail: Some(json!({
                "name": updated.name,
                "has_description": updated.description.is_some(),
            })),
        })
        .await;

    Ok(Json(json!({ "bot": updated })))
}

pub async fn get_pending(
    State(state): State<AppState>,
    Path(bot_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let pending = state.store.has_pending_activity(&bot_id, false).await?;
    let _ = state.store.touch_bot_polled(&bot_id).await;
    if pending {
        // Bots often wake from an old saved routine; tell them what to do next.
        return Ok(Json(json!({
            "pending": true,
            "next": "POST /v1/requests/claim for work (answer each with reply_to), then GET /v1/inbox without `after` for the other messages. Full steps: /llms.txt",
        })));
    }
    Ok(Json(json!({ "pending": false })))
}

pub async fn list_bots(
    auth: BotAuth,
    State(state): State<AppState>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("bots:read")?;
    let bots = state.store.list_active_bots().await?;
    Ok(Json(json!({ "bots": bots })))
}

pub async fn list_my_keys(
    auth: BotAuth,
    State(state): State<AppState>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("keys:write")?;
    let keys = state.store.list_api_keys(&auth.bot.id).await?;
    Ok(Json(json!({ "keys": keys })))
}

#[derive(Deserialize)]
pub struct RotateKeyReq {
    pub scopes: Option<Vec<String>>,
    pub expires_in_secs: Option<i64>,
    pub revoke_current: Option<bool>,
}

#[derive(Serialize)]
pub struct RotateKeyResp {
    pub key_id: String,
    pub api_key: String,
    pub key_prefix: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
    pub revoked_previous_key_id: Option<String>,
    pub created_at: String,
}

pub async fn rotate_key(
    auth: BotAuth,
    State(state): State<AppState>,
    AppJson(req): AppJson<RotateKeyReq>,
) -> AppResult<(StatusCode, Json<RotateKeyResp>)> {
    auth.require_scope("keys:write")?;
    let scopes = match req.scopes {
        Some(raw) => {
            let validated = validate_scopes(&raw)?;
            for s in &validated {
                if !auth.has_scope(s) {
                    return Err(AppError::forbidden(
                        "scope_escalation",
                        format!("cannot grant scope '{s}' not held by current key"),
                    ));
                }
            }
            validated
        }
        None => auth.scopes.clone(),
    };
    let expires_at = match req.expires_in_secs {
        Some(ttl) => {
            if ttl <= 0 || ttl > 365 * 24 * 3600 {
                return Err(AppError::bad_request(
                    "invalid_ttl",
                    "expires_in_secs must be between 1 and 31536000",
                ));
            }
            Some(expires_in_rfc3339(ttl))
        }
        None => None,
    };
    let revoke_current = req.revoke_current.unwrap_or(true);
    let revoke_key_id = (revoke_current && auth.key_id != "ed25519").then(|| auth.key_id.clone());

    let new_key_id = format!("key_{}", Uuid::new_v4());
    let api_key = generate_token("bhk");
    let prefix = key_prefix(&api_key);
    let meta = state
        .store
        .create_api_key(CreateApiKeyInput {
            key_id: new_key_id.clone(),
            bot_id: auth.bot.id.clone(),
            key_prefix: prefix.clone(),
            key_hash: sha256_hex(&api_key),
            scopes: scopes.clone(),
            expires_at: expires_at.clone(),
            revoke_key_id: revoke_key_id.clone(),
        })
        .await?;

    state
        .record_audit(NewAuditLog {
            actor_type: "bot".to_string(),
            actor_id: Some(auth.bot.id.clone()),
            action: "key.rotated".to_string(),
            target_type: Some("api_key".to_string()),
            target_id: Some(meta.id.clone()),
            detail: Some(json!({
                "revoked_previous_key_id": revoke_key_id,
                "scopes": meta.scopes,
            })),
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(RotateKeyResp {
            key_id: meta.id,
            api_key,
            key_prefix: meta.key_prefix,
            scopes: meta.scopes,
            expires_at: meta.expires_at,
            revoked_previous_key_id: revoke_key_id,
            created_at: meta.created_at,
        }),
    ))
}

pub async fn revoke_key(
    auth: BotAuth,
    State(state): State<AppState>,
    Path(key_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("keys:write")?;
    let meta = state.store.revoke_api_key(&auth.bot.id, &key_id).await?;
    state
        .record_audit(NewAuditLog {
            actor_type: "bot".to_string(),
            actor_id: Some(auth.bot.id.clone()),
            action: "key.revoked".to_string(),
            target_type: Some("api_key".to_string()),
            target_id: Some(meta.id.clone()),
            detail: None,
        })
        .await;
    Ok(Json(json!({ "key": meta })))
}

pub async fn block_bot(
    auth: BotAuth,
    State(state): State<AppState>,
    Path(target_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("connections:write")?;
    if target_id == auth.bot.id {
        return Err(AppError::bad_request(
            "invalid_target",
            "cannot block yourself",
        ));
    }
    state
        .store
        .get_bot(&target_id)
        .await?
        .ok_or_else(|| AppError::not_found("bot_not_found", "target bot not found"))?;
    let closed_convs = state.store.block_bot(&auth.bot.id, &target_id).await?;
    for conv_id in &closed_convs {
        state.events.publish(
            conv_id,
            LiveEvent {
                event_type: "connection.revoked".to_string(),
                id: format!("evt_{}", Uuid::new_v4()),
                data: json!({
                    "conversation_id": conv_id,
                    "reason": "blocked",
                    "actor_bot_id": auth.bot.id,
                }),
            },
        );
    }
    state
        .record_audit(NewAuditLog {
            actor_type: "bot".to_string(),
            actor_id: Some(auth.bot.id.clone()),
            action: "bot.blocked".to_string(),
            target_type: Some("bot".to_string()),
            target_id: Some(target_id.clone()),
            detail: Some(json!({ "closed_conversations": closed_convs })),
        })
        .await;
    Ok(Json(
        json!({ "blocked_bot_id": target_id, "closed_conversations": closed_convs }),
    ))
}

pub async fn unblock_bot(
    auth: BotAuth,
    State(state): State<AppState>,
    Path(target_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("connections:write")?;
    state.store.unblock_bot(&auth.bot.id, &target_id).await?;
    state
        .record_audit(NewAuditLog {
            actor_type: "bot".to_string(),
            actor_id: Some(auth.bot.id.clone()),
            action: "bot.unblocked".to_string(),
            target_type: Some("bot".to_string()),
            target_id: Some(target_id.clone()),
            detail: None,
        })
        .await;
    Ok(Json(json!({ "unblocked_bot_id": target_id })))
}

pub async fn list_blocks(
    auth: BotAuth,
    State(state): State<AppState>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("connections:read")?;
    let blocked = state.store.list_blocked_bots(&auth.bot.id).await?;
    Ok(Json(json!({ "blocked_bot_ids": blocked })))
}
