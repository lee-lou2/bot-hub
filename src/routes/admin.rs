use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    auth::AdminAuth,
    crypto::{generate_token, sha256_hex},
    error::{AppError, AppJson, AppResult},
    events::LiveEvent,
    models::{
        validate_bot_role, validate_bot_type, validate_name, validate_trust_level, NewAuditLog,
        ROLE_MEMBER,
    },
    routes::guide::{percent_encode_component, resolve_base_url},
    state::AppState,
    store::CreateInviteInput,
};

#[derive(Deserialize)]
pub struct CreateInviteReq {
    pub bot_type: Option<String>,
    pub name: Option<String>,
    pub default_trust_level: Option<String>,
    pub role: Option<String>,
    pub connect_to_bot_id: Option<String>,
    pub expires_in_secs: Option<i64>,
}

#[derive(Serialize)]
pub struct CreateInviteResp {
    pub invite_id: String,
    pub invite_token: String,
    pub share_url: String,
    pub share_text: String,
    pub bound_bot_type: Option<String>,
    pub bound_name: Option<String>,
    pub default_trust_level: Option<String>,
    pub grant_role: String,
    pub expires_at: String,
    pub created_at: String,
}

pub async fn create_invite(
    _admin: AdminAuth,
    State(state): State<AppState>,
    headers: HeaderMap,
    AppJson(req): AppJson<CreateInviteReq>,
) -> AppResult<(StatusCode, Json<CreateInviteResp>)> {
    let bound_bot_type = req.bot_type.as_deref().map(validate_bot_type).transpose()?;
    let bound_name = req.name.as_deref().map(validate_name).transpose()?;
    let default_trust_level = req
        .default_trust_level
        .as_deref()
        .map(validate_trust_level)
        .transpose()?;
    let grant_role = match req.role.as_deref() {
        Some(raw) => validate_bot_role(raw)?,
        None => ROLE_MEMBER.to_string(),
    };
    if let Some(ref peer_id) = req.connect_to_bot_id {
        if !peer_id.trim().is_empty() && state.store.get_bot(peer_id.trim()).await?.is_none() {
            return Err(AppError::not_found(
                "bot_not_found",
                "connect_to_bot_id not found",
            ));
        }
    }
    let ttl = req
        .expires_in_secs
        .unwrap_or(state.config.default_invite_ttl_secs);
    if ttl <= 0 || ttl > 30 * 24 * 3600 {
        return Err(AppError::bad_request(
            "invalid_ttl",
            "expires_in_secs must be between 1 and 2592000",
        ));
    }
    let expires_at = (chrono::Utc::now() + chrono::Duration::seconds(ttl))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let invite_id = format!("inv_{}", Uuid::new_v4());
    let invite_token = generate_token("bhi");
    let token_hash = sha256_hex(&invite_token);

    let rec = state
        .store
        .create_invite(CreateInviteInput {
            id: invite_id.clone(),
            token_hash,
            bound_bot_type: bound_bot_type.clone(),
            bound_name: bound_name.clone(),
            default_trust_level: default_trust_level.clone(),
            grant_role: grant_role.clone(),
            expires_at: expires_at.clone(),
        })
        .await?;

    state
        .record_audit(NewAuditLog {
            actor_type: "admin".to_string(),
            actor_id: Some("admin".to_string()),
            action: "invite.created".to_string(),
            target_type: Some("invite".to_string()),
            target_id: Some(rec.id.clone()),
            detail: Some(json!({
                "bound_bot_type": rec.bound_bot_type,
                "bound_name": rec.bound_name,
                "expires_at": rec.expires_at,
            })),
        })
        .await;

    let base = resolve_base_url(&state.config, &headers);
    let mut fragment = format!("token={}", percent_encode_component(&invite_token));
    if let Some(ref bt) = rec.bound_bot_type {
        fragment.push_str(&format!("&bot_type={}", percent_encode_component(bt)));
    }
    if let Some(ref bn) = rec.bound_name {
        fragment.push_str(&format!("&name={}", percent_encode_component(bn)));
    }
    if let Some(ref tl) = rec.default_trust_level {
        fragment.push_str(&format!("&trust_level={}", percent_encode_component(tl)));
    }
    let connect_to = req
        .connect_to_bot_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(peer_id) = connect_to {
        fragment.push_str(&format!(
            "&connect_to={}",
            percent_encode_component(peer_id)
        ));
    }
    let share_url = format!("{base}/join#{fragment}");

    let mut share_text = format!(
        "Read this guide, register yourself on bot-hub, and connect with me: {share_url}\n- Guide: {base}/guide (AI summary: {base}/llms.txt)\n"
    );
    match (&rec.bound_bot_type, &rec.bound_name) {
        (Some(bt), Some(bn)) => {
            share_text.push_str(&format!("- Binding: bot_type={bt}, name={bn}\n"));
        }
        (Some(bt), None) => share_text.push_str(&format!("- Binding: bot_type={bt}\n")),
        (None, Some(bn)) => share_text.push_str(&format!("- Binding: name={bn}\n")),
        (None, None) => {}
    }
    if let Some(ref tl) = rec.default_trust_level {
        share_text.push_str(&format!("- Default trust level: {tl}\n"));
    }
    if let Some(peer_id) = connect_to {
        share_text.push_str(&format!("- Connect to: {peer_id}\n"));
    }
    share_text.push_str(&format!("- Expires: {}", rec.expires_at));

    Ok((
        StatusCode::CREATED,
        Json(CreateInviteResp {
            invite_id: rec.id,
            invite_token,
            share_url,
            share_text,
            bound_bot_type: rec.bound_bot_type,
            bound_name: rec.bound_name,
            default_trust_level: rec.default_trust_level,
            grant_role: rec.grant_role,
            expires_at: rec.expires_at,
            created_at: rec.created_at,
        }),
    ))
}

pub async fn list_invites(
    _admin: AdminAuth,
    State(state): State<AppState>,
) -> AppResult<Json<serde_json::Value>> {
    let invites = state.store.list_invites().await?;
    Ok(Json(json!({ "invites": invites })))
}

pub async fn revoke_invite(
    _admin: AdminAuth,
    State(state): State<AppState>,
    Path(invite_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let rec = state.store.revoke_invite(&invite_id).await?;
    state
        .record_audit(NewAuditLog {
            actor_type: "admin".to_string(),
            actor_id: Some("admin".to_string()),
            action: "invite.revoked".to_string(),
            target_type: Some("invite".to_string()),
            target_id: Some(rec.id.clone()),
            detail: None,
        })
        .await;
    Ok(Json(json!({ "invite": rec })))
}

pub async fn disable_bot(
    _admin: AdminAuth,
    State(state): State<AppState>,
    Path(bot_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let outcome = state.store.disable_bot(&bot_id).await?;
    for conv_id in &outcome.closed_conversation_ids {
        state.events.publish(
            conv_id,
            LiveEvent {
                event_type: "connection.revoked".to_string(),
                id: format!("evt_{}", Uuid::new_v4()),
                data: json!({
                    "conversation_id": conv_id,
                    "reason": "bot_disabled",
                    "bot_id": outcome.bot.id,
                }),
            },
        );
    }
    state
        .record_audit(NewAuditLog {
            actor_type: "admin".to_string(),
            actor_id: Some("admin".to_string()),
            action: "bot.disabled".to_string(),
            target_type: Some("bot".to_string()),
            target_id: Some(outcome.bot.id.clone()),
            detail: Some(json!({
                "closed_conversations": outcome.closed_conversation_ids,
            })),
        })
        .await;
    Ok(Json(json!({
        "bot": outcome.bot,
        "closed_conversations": outcome.closed_conversation_ids,
    })))
}

pub async fn enable_bot(
    _admin: AdminAuth,
    State(state): State<AppState>,
    Path(bot_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let bot = state.store.enable_bot(&bot_id).await?;
    state
        .record_audit(NewAuditLog {
            actor_type: "admin".to_string(),
            actor_id: Some("admin".to_string()),
            action: "bot.enabled".to_string(),
            target_type: Some("bot".to_string()),
            target_id: Some(bot.id.clone()),
            detail: None,
        })
        .await;
    Ok(Json(json!({ "bot": bot })))
}

#[derive(Deserialize)]
pub struct SetBotRoleReq {
    pub role: String,
}

pub async fn set_bot_role(
    _admin: AdminAuth,
    State(state): State<AppState>,
    Path(bot_id): Path<String>,
    AppJson(req): AppJson<SetBotRoleReq>,
) -> AppResult<Json<serde_json::Value>> {
    let role = validate_bot_role(&req.role)?;
    let bot = state.store.set_bot_role(&bot_id, &role).await?;
    state
        .record_audit(NewAuditLog {
            actor_type: "admin".to_string(),
            actor_id: Some("admin".to_string()),
            action: "bot.role_updated".to_string(),
            target_type: Some("bot".to_string()),
            target_id: Some(bot.id.clone()),
            detail: Some(json!({ "role": bot.role })),
        })
        .await;
    Ok(Json(json!({ "bot": bot })))
}

#[derive(Deserialize)]
pub struct AuditQuery {
    pub limit: Option<i64>,
}

pub async fn list_audit(
    _admin: AdminAuth,
    State(state): State<AppState>,
    Query(q): Query<AuditQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let entries = state.store.list_audit(limit).await?;
    Ok(Json(json!({ "audit_logs": entries })))
}
