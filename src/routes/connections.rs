use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::{
    auth::{BotAuth, CallerAuth},
    error::{AppError, AppJson, AppResult},
    events::LiveEvent,
    models::{
        canonical_pair, stricter_trust, validate_connection_scopes, validate_trust_level,
        NewAuditLog,
    },
    state::AppState,
    store::CreateConnectionInput,
};

#[derive(Deserialize)]
pub struct CreateConnectionReq {
    pub target_bot_id: Option<String>,
    pub bot_a_id: Option<String>,
    pub bot_b_id: Option<String>,
    pub purpose: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub trust_level: Option<String>,
    pub expires_in_secs: Option<i64>,
}

pub async fn create_connection(
    caller: CallerAuth,
    State(state): State<AppState>,
    AppJson(req): AppJson<CreateConnectionReq>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let (raw_a, raw_b, req_type, req_id) = match &caller {
        CallerAuth::Bot(bot) => {
            bot.require_scope("connections:write")?;
            match (&req.target_bot_id, &req.bot_a_id, &req.bot_b_id) {
                (Some(target), None, None) => (
                    bot.bot.id.clone(),
                    target.clone(),
                    "bot".to_string(),
                    bot.bot.id.clone(),
                ),
                (None, Some(a), Some(b)) => {
                    (a.clone(), b.clone(), "bot".to_string(), bot.bot.id.clone())
                }
                _ => {
                    return Err(AppError::bad_request(
                        "invalid_request",
                        "provide either target_bot_id (direct) or both bot_a_id and bot_b_id (third-party)",
                    ));
                }
            }
        }
        CallerAuth::Admin => match (&req.bot_a_id, &req.bot_b_id) {
            (Some(a), Some(b)) => (
                a.clone(),
                b.clone(),
                "admin".to_string(),
                "admin".to_string(),
            ),
            _ => {
                return Err(AppError::bad_request(
                    "invalid_request",
                    "admin connection request requires both bot_a_id and bot_b_id",
                ));
            }
        },
    };

    if raw_a == raw_b {
        return Err(AppError::bad_request(
            "invalid_target",
            "cannot create a connection between a bot and itself",
        ));
    }

    let bot_a =
        state.store.get_bot(&raw_a).await?.ok_or_else(|| {
            AppError::not_found("bot_not_found", format!("bot '{raw_a}' not found"))
        })?;
    let bot_b =
        state.store.get_bot(&raw_b).await?.ok_or_else(|| {
            AppError::not_found("bot_not_found", format!("bot '{raw_b}' not found"))
        })?;
    if bot_a.status != "active" || bot_b.status != "active" {
        return Err(AppError::conflict(
            "bot_disabled",
            "both participating bots must be active",
        ));
    }

    let purpose = req
        .purpose
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(p) = purpose {
        if p.chars().count() > 500 {
            return Err(AppError::bad_request(
                "invalid_purpose",
                "purpose must be at most 500 characters",
            ));
        }
    }
    let scopes = validate_connection_scopes(req.scopes)?;
    let trust_level = match req.trust_level.as_deref() {
        Some(raw) => validate_trust_level(raw)?,
        None => stricter_trust(&bot_a.default_trust_level, &bot_b.default_trust_level).to_string(),
    };

    let ttl = req
        .expires_in_secs
        .unwrap_or(state.config.default_connection_ttl_secs);
    if ttl <= 0 || ttl > 90 * 24 * 3600 {
        return Err(AppError::bad_request(
            "invalid_ttl",
            "expires_in_secs must be between 1 and 7776000",
        ));
    }
    let expires_at = (chrono::Utc::now() + chrono::Duration::seconds(ttl))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    let (canon_a, canon_b) = canonical_pair(&raw_a, &raw_b);
    let pre_approve_a = req_type == "bot" && req_id == canon_a;
    let pre_approve_b = req_type == "bot" && req_id == canon_b;

    let conn_id = format!("conn_{}", Uuid::new_v4());
    let rec = state
        .store
        .create_connection(CreateConnectionInput {
            id: conn_id,
            bot_a_id: canon_a,
            bot_b_id: canon_b,
            requested_by_type: req_type.clone(),
            requested_by_id: req_id.clone(),
            purpose: purpose.map(str::to_string),
            scopes,
            trust_level,
            pre_approve_a,
            pre_approve_b,
            expires_at,
        })
        .await?;

    let event_payload = json!({
        "connection_id": rec.id,
        "bot_a_id": rec.bot_a_id,
        "bot_b_id": rec.bot_b_id,
        "requested_by_type": rec.requested_by_type,
        "requested_by_id": rec.requested_by_id,
        "purpose": rec.purpose,
        "trust_level": rec.trust_level,
    });
    if rec.approved_a_at.is_none() {
        let _ = state
            .store
            .push_inbox_event(
                &rec.bot_a_id,
                "connection.requested",
                &rec.id,
                None,
                &event_payload,
            )
            .await;
    }
    if rec.approved_b_at.is_none() {
        let _ = state
            .store
            .push_inbox_event(
                &rec.bot_b_id,
                "connection.requested",
                &rec.id,
                None,
                &event_payload,
            )
            .await;
    }

    state
        .record_audit(NewAuditLog {
            actor_type: req_type,
            actor_id: Some(req_id),
            action: "connection.created".to_string(),
            target_type: Some("connection".to_string()),
            target_id: Some(rec.id.clone()),
            detail: Some(json!({
                "bot_a_id": rec.bot_a_id,
                "bot_b_id": rec.bot_b_id,
                "third_party": rec.approved_a_at.is_none() && rec.approved_b_at.is_none(),
            })),
        })
        .await;

    Ok((StatusCode::CREATED, Json(json!({ "connection": rec }))))
}

#[derive(Deserialize)]
pub struct ListConnectionsQuery {
    pub status: Option<String>,
}

pub async fn list_connections(
    auth: BotAuth,
    State(state): State<AppState>,
    Query(q): Query<ListConnectionsQuery>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("connections:read")?;
    let records = state
        .store
        .list_connections_for_bot(&auth.bot.id, q.status.as_deref())
        .await?;
    let views: Vec<_> = records
        .into_iter()
        .map(|r| r.into_view(&auth.bot.id))
        .collect();
    let incoming: Vec<_> = views
        .iter()
        .filter(|v| v.direction == "incoming")
        .cloned()
        .collect();
    let outgoing: Vec<_> = views
        .iter()
        .filter(|v| v.direction == "outgoing" || v.direction == "third_party_outgoing")
        .cloned()
        .collect();
    Ok(Json(json!({
        "connections": views,
        "incoming": incoming,
        "outgoing": outgoing,
    })))
}

pub async fn get_connection(
    caller: CallerAuth,
    State(state): State<AppState>,
    Path(conn_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let rec = state
        .store
        .get_connection(&conn_id)
        .await?
        .ok_or_else(|| AppError::not_found("connection_not_found", "connection not found"))?;
    match caller {
        CallerAuth::Admin => Ok(Json(json!({ "connection": rec }))),
        CallerAuth::Bot(bot) => {
            bot.require_scope("connections:read")?;
            let allowed = rec.bot_a_id == bot.bot.id
                || rec.bot_b_id == bot.bot.id
                || (rec.requested_by_type == "bot" && rec.requested_by_id == bot.bot.id);
            if !allowed {
                return Err(AppError::forbidden(
                    "forbidden",
                    "not authorized to view this connection",
                ));
            }
            Ok(Json(json!({ "connection": rec.into_view(&bot.bot.id) })))
        }
    }
}

pub async fn approve_connection(
    auth: BotAuth,
    State(state): State<AppState>,
    Path(conn_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("connections:write")?;
    let new_conv_id = format!("conv_{}", Uuid::new_v4());
    let wrapped_dek = state.key_master().generate_wrapped_dek(&new_conv_id)?;
    let outcome = state
        .store
        .approve_connection(&conn_id, &auth.bot.id, &new_conv_id, &wrapped_dek)
        .await?;
    let rec = outcome.connection;

    if outcome.became_active {
        let payload = json!({
            "connection_id": rec.id,
            "conversation_id": rec.conversation_id,
            "bot_a_id": rec.bot_a_id,
            "bot_b_id": rec.bot_b_id,
        });
        for recipient in [&rec.bot_a_id, &rec.bot_b_id] {
            let _ = state
                .store
                .push_inbox_event(
                    recipient,
                    "connection.approved",
                    &rec.id,
                    rec.conversation_id.as_deref(),
                    &payload,
                )
                .await;
        }
    }

    state
        .record_audit(NewAuditLog {
            actor_type: "bot".to_string(),
            actor_id: Some(auth.bot.id.clone()),
            action: "connection.approved".to_string(),
            target_type: Some("connection".to_string()),
            target_id: Some(rec.id.clone()),
            detail: Some(json!({
                "became_active": outcome.became_active,
                "conversation_id": rec.conversation_id,
            })),
        })
        .await;

    Ok(Json(json!({
        "connection": rec.into_view(&auth.bot.id),
        "became_active": outcome.became_active,
    })))
}

pub async fn reject_connection(
    auth: BotAuth,
    State(state): State<AppState>,
    Path(conn_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("connections:write")?;
    let rec = state
        .store
        .reject_connection(&conn_id, &auth.bot.id)
        .await?;

    let payload = json!({
        "connection_id": rec.id,
        "rejected_by": auth.bot.id,
    });
    for recipient in [&rec.bot_a_id, &rec.bot_b_id] {
        if recipient != &auth.bot.id {
            let _ = state
                .store
                .push_inbox_event(recipient, "connection.rejected", &rec.id, None, &payload)
                .await;
        }
    }

    state
        .record_audit(NewAuditLog {
            actor_type: "bot".to_string(),
            actor_id: Some(auth.bot.id.clone()),
            action: "connection.rejected".to_string(),
            target_type: Some("connection".to_string()),
            target_id: Some(rec.id.clone()),
            detail: None,
        })
        .await;

    Ok(Json(json!({ "connection": rec.into_view(&auth.bot.id) })))
}

pub async fn cancel_connection(
    caller: CallerAuth,
    State(state): State<AppState>,
    Path(conn_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let (actor_type, actor_id) = match &caller {
        CallerAuth::Admin => ("admin".to_string(), "admin".to_string()),
        CallerAuth::Bot(b) => {
            b.require_scope("connections:write")?;
            ("bot".to_string(), b.bot.id.clone())
        }
    };
    let rec = state
        .store
        .cancel_connection(&conn_id, &actor_type, &actor_id)
        .await?;

    let payload = json!({
        "connection_id": rec.id,
        "cancelled_by": actor_id,
    });
    for recipient in [&rec.bot_a_id, &rec.bot_b_id] {
        if !(actor_type == "bot" && recipient == &actor_id) {
            let _ = state
                .store
                .push_inbox_event(recipient, "connection.cancelled", &rec.id, None, &payload)
                .await;
        }
    }

    state
        .record_audit(NewAuditLog {
            actor_type,
            actor_id: Some(actor_id),
            action: "connection.cancelled".to_string(),
            target_type: Some("connection".to_string()),
            target_id: Some(rec.id.clone()),
            detail: None,
        })
        .await;

    Ok(Json(json!({ "connection": rec })))
}

pub async fn revoke_connection(
    caller: CallerAuth,
    State(state): State<AppState>,
    Path(conn_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let existing = state
        .store
        .get_connection(&conn_id)
        .await?
        .ok_or_else(|| AppError::not_found("connection_not_found", "connection not found"))?;
    let (actor_type, actor_id) = match &caller {
        CallerAuth::Admin => ("admin".to_string(), "admin".to_string()),
        CallerAuth::Bot(b) => {
            b.require_scope("connections:write")?;
            if existing.bot_a_id != b.bot.id && existing.bot_b_id != b.bot.id {
                return Err(AppError::forbidden(
                    "not_connection_party",
                    "only participating bots or admin can revoke a connection",
                ));
            }
            ("bot".to_string(), b.bot.id.clone())
        }
    };
    let rec = state.store.revoke_connection(&conn_id, &actor_id).await?;

    let payload = json!({
        "connection_id": rec.id,
        "conversation_id": rec.conversation_id,
        "revoked_by": actor_id,
    });
    for recipient in [&rec.bot_a_id, &rec.bot_b_id] {
        if !(actor_type == "bot" && recipient == &actor_id) {
            let _ = state
                .store
                .push_inbox_event(
                    recipient,
                    "connection.revoked",
                    &rec.id,
                    rec.conversation_id.as_deref(),
                    &payload,
                )
                .await;
        }
    }
    if let Some(ref conv_id) = rec.conversation_id {
        state.events.publish(
            conv_id,
            LiveEvent {
                event_type: "connection.revoked".to_string(),
                id: format!("evt_{}", Uuid::new_v4()),
                data: payload,
            },
        );
    }

    state
        .record_audit(NewAuditLog {
            actor_type,
            actor_id: Some(actor_id),
            action: "connection.revoked".to_string(),
            target_type: Some("connection".to_string()),
            target_id: Some(rec.id.clone()),
            detail: Some(json!({ "conversation_id": rec.conversation_id })),
        })
        .await;

    Ok(Json(json!({ "connection": rec })))
}

#[derive(Deserialize)]
pub struct UpdateTrustLevelReq {
    pub trust_level: String,
}

pub async fn update_trust_level(
    caller: CallerAuth,
    State(state): State<AppState>,
    Path(conn_id): Path<String>,
    AppJson(req): AppJson<UpdateTrustLevelReq>,
) -> AppResult<Json<serde_json::Value>> {
    let trust_level = validate_trust_level(&req.trust_level)?;
    let (actor_type, actor_id, allow_raise_active, actor_bot_id) = match &caller {
        CallerAuth::Admin => ("admin".to_string(), "admin".to_string(), true, None),
        CallerAuth::Bot(b) => {
            b.require_scope("connections:write")?;
            (
                "bot".to_string(),
                b.bot.id.clone(),
                false,
                Some(b.bot.id.as_str()),
            )
        }
    };
    let rec = state
        .store
        .update_connection_trust_level(&conn_id, &trust_level, allow_raise_active, actor_bot_id)
        .await?;

    let payload = json!({
        "connection_id": rec.id,
        "conversation_id": rec.conversation_id,
        "trust_level": rec.trust_level,
        "updated_by": actor_id,
    });
    for recipient in [&rec.bot_a_id, &rec.bot_b_id] {
        let _ = state
            .store
            .push_inbox_event(
                recipient,
                "connection.updated",
                &rec.id,
                rec.conversation_id.as_deref(),
                &payload,
            )
            .await;
    }
    if let Some(ref conv_id) = rec.conversation_id {
        state.events.publish(
            conv_id,
            LiveEvent {
                event_type: "connection.updated".to_string(),
                id: format!("evt_{}", Uuid::new_v4()),
                data: payload,
            },
        );
    }
    state
        .record_audit(NewAuditLog {
            actor_type,
            actor_id: Some(actor_id),
            action: "connection.trust_level_updated".to_string(),
            target_type: Some("connection".to_string()),
            target_id: Some(rec.id.clone()),
            detail: Some(json!({ "trust_level": rec.trust_level })),
        })
        .await;

    Ok(Json(json!({ "connection": rec })))
}
