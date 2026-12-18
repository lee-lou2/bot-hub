//! Private-mode (`BOT_HUB_MODE=private`) local/tailnet-only onboarding routes and `/pair` UI.
//!
//! All routes return `404` when the server runs in `standard` mode. In `private` mode,
//! requests are restricted to loopback (`127.0.0.1`, `::1`) and Tailscale CGNAT/ULA
//! addresses, and optionally require the `Tailscale-User-Login` header. Mutating requests
//! without a pairing code also require the `X-Bot-Hub-Private: 1` header to mitigate
//! cross-origin CSRF from untrusted browser tabs.

use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, Extension, Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::{
    auth::{has_header_eq, is_local_or_tailnet_ip, read_header, resolve_client_ip},
    config::HubMode,
    error::{AppError, AppJson, AppResult},
    models::{
        canonical_pair, expires_in_rfc3339, stricter_trust, validate_bot_type,
        validate_description, validate_name, validate_trust_level, NewAuditLog, CONN_SCOPE_READ,
        CONN_SCOPE_SEND, DEFAULT_BOT_SCOPE, TRUST_TRUSTED,
    },
    routes::{generate_api_key_bundle, guide::resolve_base_url, notify_connection_approved},
    state::AppState,
    store::{CreateConnectionInput, RegisterBotDirectInput},
};

fn is_allowed_private_host(state: &AppState, host_hdr: &str) -> bool {
    let trimmed = host_hdr.trim().to_ascii_lowercase();
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        trimmed.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return false;
    }
    if host == "localhost" || is_local_or_tailnet_ip(host) || host.ends_with(".ts.net") {
        return true;
    }
    if let Some(ref pub_url) = state.config.public_url {
        let stripped = pub_url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .to_ascii_lowercase();
        let pub_host = if let Some(rest) = stripped.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            stripped.split(&[':', '/'][..]).next().unwrap_or("")
        };
        if !pub_host.is_empty() && host == pub_host {
            return true;
        }
    }
    false
}

fn require_private_caller(
    state: &AppState,
    headers: &HeaderMap,
    connect_info: Option<&ConnectInfo<SocketAddr>>,
    require_csrf_header: bool,
) -> AppResult<(String, String)> {
    if state.config.mode != HubMode::Private {
        return Err(AppError::not_found("not_found", "endpoint not found"));
    }
    // Guard against DNS rebinding from untrusted browser origins.
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        if !is_allowed_private_host(state, host) {
            return Err(AppError::forbidden(
                "invalid_host",
                "Host header is not allowed in private mode",
            ));
        }
    }
    let peer_ip = connect_info.map(|ci| ci.0.ip());
    let client_ip = resolve_client_ip(state.config.trust_proxy, headers, peer_ip);
    if !is_local_or_tailnet_ip(&client_ip) {
        return Err(AppError::forbidden(
            "private_mode_local_only",
            "private-mode onboarding is restricted to localhost and Tailscale addresses",
        ));
    }
    let actor = if state.config.trust_tailscale_header {
        if let Some(peer) = peer_ip {
            if !is_local_or_tailnet_ip(&peer.to_string()) {
                return Err(AppError::forbidden(
                    "private_mode_local_only",
                    "Tailscale-User-Login is only accepted from a local or tailnet proxy peer",
                ));
            }
        }
        let login = read_header(headers, "tailscale-user-login").ok_or_else(|| {
            AppError::forbidden(
                "tailscale_header_required",
                "Tailscale-User-Login header is required when BOT_HUB_TRUST_TAILSCALE_HEADER=1",
            )
        })?;
        format!("tailscale:{login}")
    } else {
        format!("private:{client_ip}")
    };
    if require_csrf_header && !has_header_eq(headers, "x-bot-hub-private", "1") {
        return Err(AppError::forbidden(
            "missing_private_header",
            "include header 'X-Bot-Hub-Private: 1' for direct private-mode actions",
        ));
    }
    Ok((client_ip, actor))
}

async fn create_and_activate_connection(
    state: &AppState,
    bot_a_id: &str,
    bot_b_id: &str,
    trust_level: &str,
    purpose: Option<String>,
    actor: &str,
) -> AppResult<serde_json::Value> {
    if bot_a_id == bot_b_id {
        return Err(AppError::bad_request(
            "invalid_target",
            "cannot connect a bot to itself",
        ));
    }
    let a = state
        .store
        .get_bot(bot_a_id)
        .await?
        .ok_or_else(|| AppError::not_found("bot_not_found", "bot_a not found"))?;
    let b = state
        .store
        .get_bot(bot_b_id)
        .await?
        .ok_or_else(|| AppError::not_found("bot_not_found", "bot_b not found"))?;
    if a.status != "active" || b.status != "active" {
        return Err(AppError::conflict(
            "bot_disabled",
            "both bots must be active",
        ));
    }
    let (canon_a, canon_b) = canonical_pair(bot_a_id, bot_b_id);
    let conn_id = format!("conn_{}", Uuid::new_v4());
    let expires_at = expires_in_rfc3339(state.config.default_connection_ttl_secs);
    state
        .store
        .create_connection(CreateConnectionInput {
            id: conn_id.clone(),
            bot_a_id: canon_a.clone(),
            bot_b_id: canon_b.clone(),
            requested_by_type: "admin".to_string(),
            requested_by_id: actor.to_string(),
            purpose,
            scopes: vec![CONN_SCOPE_READ.to_string(), CONN_SCOPE_SEND.to_string()],
            trust_level: trust_level.to_string(),
            pre_approve_a: true,
            pre_approve_b: false,
            expires_at,
        })
        .await?;
    let conv_id = format!("conv_{}", Uuid::new_v4());
    let wrapped = state.key_master().generate_wrapped_dek(&conv_id)?;
    let outcome = state
        .store
        .approve_connection(&conn_id, &canon_b, &conv_id, &wrapped)
        .await?;
    let rec = outcome.connection;
    notify_connection_approved(state, &rec).await;
    Ok(json!(rec))
}

pub async fn get_state(
    State(state): State<AppState>,
    headers: HeaderMap,
    ci: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> AppResult<Json<serde_json::Value>> {
    let conn_info = ci.map(|Extension(c)| c);
    require_private_caller(&state, &headers, conn_info.as_ref(), false)?;
    let bots = state.store.list_active_bots().await?;
    let pending_connections = state.store.list_pending_connections().await?;
    Ok(Json(json!({
        "mode": "private",
        "bots": bots,
        "pending_connections": pending_connections,
    })))
}

#[derive(Deserialize)]
pub struct IssuePairCodeReq {
    pub default_trust_level: Option<String>,
    pub auto_connect_bot_id: Option<String>,
    pub ttl_secs: Option<u64>,
}

pub async fn issue_pair_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    ci: Option<Extension<ConnectInfo<SocketAddr>>>,
    AppJson(req): AppJson<IssuePairCodeReq>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let conn_info = ci.map(|Extension(c)| c);
    let (_ip, actor) = require_private_caller(&state, &headers, conn_info.as_ref(), true)?;
    let trust = match req.default_trust_level.as_deref() {
        Some(raw) => validate_trust_level(raw)?,
        None => TRUST_TRUSTED.to_string(),
    };
    if let Some(ref peer_id) = req.auto_connect_bot_id {
        state
            .store
            .get_bot(peer_id)
            .await?
            .ok_or_else(|| AppError::not_found("bot_not_found", "auto_connect_bot_id not found"))?;
    }
    let ttl = req.ttl_secs.unwrap_or(300).clamp(30, 600);
    let entry = state.pairing.issue(trust, req.auto_connect_bot_id, ttl);
    let base = resolve_base_url(&state.config, &headers);
    let pair_prompt = format!(
        "Read {base}/llms.txt and register yourself on this private bot-hub using POST {base}/v1/private/register with pairing code {} (expires {}).",
        entry.code, entry.expires_at
    );
    state
        .record_audit(NewAuditLog {
            actor_type: "admin".to_string(),
            actor_id: Some(actor),
            action: "private.pair_code_issued".to_string(),
            target_type: Some("pairing_code".to_string()),
            target_id: None,
            detail: Some(json!({
                "default_trust_level": entry.default_trust_level,
                "auto_connect_bot_id": entry.auto_connect_bot_id,
                "expires_at": entry.expires_at,
            })),
        })
        .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "code": entry.code,
            "expires_at": entry.expires_at,
            "default_trust_level": entry.default_trust_level,
            "auto_connect_bot_id": entry.auto_connect_bot_id,
            "pair_prompt": pair_prompt,
        })),
    ))
}

#[derive(Deserialize)]
pub struct PrivateRegisterReq {
    pub code: Option<String>,
    pub bot_type: String,
    pub name: String,
    pub description: Option<String>,
    pub trust_level: Option<String>,
    pub connect_to_bot_id: Option<String>,
}

pub async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    ci: Option<Extension<ConnectInfo<SocketAddr>>>,
    AppJson(req): AppJson<PrivateRegisterReq>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let conn_info = ci.map(|Extension(c)| c);
    let has_code = req
        .code
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let (client_ip, actor) =
        require_private_caller(&state, &headers, conn_info.as_ref(), !has_code)?;

    let bot_type = validate_bot_type(&req.bot_type)?;
    let name = validate_name(&req.name)?;
    let description = validate_description(req.description.as_deref())?;
    let requested_trust = req
        .trust_level
        .as_deref()
        .map(validate_trust_level)
        .transpose()?;

    // Take pairing code atomically after validating request fields; restore if DB insert fails.
    // Request fields may NOT raise trust_level or override auto_connect_bot_id issued on the code.
    let mut taken_code = None;
    let (default_trust, auto_connect) = if has_code {
        let code_str = req.code.as_deref().unwrap_or_default();
        let entry = state.pairing.take(&client_ip, code_str)?;
        let effective_trust = match requested_trust.as_deref() {
            Some(rt) => stricter_trust(rt, &entry.default_trust_level).to_string(),
            None => entry.default_trust_level.clone(),
        };
        let peer = entry.auto_connect_bot_id.clone();
        taken_code = Some(entry);
        (effective_trust, peer)
    } else {
        (
            requested_trust.unwrap_or_else(|| TRUST_TRUSTED.to_string()),
            req.connect_to_bot_id.clone(),
        )
    };

    let bot_id = format!("bot_{}", Uuid::new_v4());
    let (key_id, api_key, prefix, key_hash) = generate_api_key_bundle();
    let scopes = vec![DEFAULT_BOT_SCOPE.to_string()];

    let bot = match state
        .store
        .register_bot_direct(RegisterBotDirectInput {
            bot_id: bot_id.clone(),
            bot_type,
            name,
            description,
            default_trust_level: default_trust.clone(),
            key_id: key_id.clone(),
            key_prefix: prefix.clone(),
            key_hash,
            scopes: scopes.clone(),
        })
        .await
    {
        Ok(b) => b,
        Err(err) => {
            if let Some(entry) = taken_code {
                state.pairing.restore(entry);
            }
            return Err(err);
        }
    };

    let mut connection = None;
    let mut connection_error = None;
    if let Some(peer_id) = auto_connect.filter(|s| !s.trim().is_empty()) {
        match create_and_activate_connection(
            &state,
            &bot.id,
            &peer_id,
            &default_trust,
            Some("private-mode quick pair".to_string()),
            &actor,
        )
        .await
        {
            Ok(conn_val) => connection = Some(conn_val),
            Err(AppError::Internal(_)) => {
                connection_error = Some("internal server error".to_string());
            }
            Err(err) => connection_error = Some(err.to_string()),
        }
    }

    state
        .record_audit(NewAuditLog {
            actor_type: "admin".to_string(),
            actor_id: Some(actor),
            action: "private.bot_registered".to_string(),
            target_type: Some("bot".to_string()),
            target_id: Some(bot.id.clone()),
            detail: Some(json!({
                "bot_type": bot.bot_type,
                "name": bot.name,
                "used_pairing_code": has_code,
                "default_trust_level": bot.default_trust_level,
            })),
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "bot_id": bot.id,
            "api_key": api_key,
            "key_id": key_id,
            "key_prefix": prefix,
            "bot_type": bot.bot_type,
            "name": bot.name,
            "description": bot.description,
            "default_trust_level": bot.default_trust_level,
            "scopes": scopes,
            "connection": connection,
            "connection_error": connection_error,
            "created_at": bot.created_at,
        })),
    ))
}

#[derive(Deserialize)]
pub struct PrivateConnectReq {
    pub bot_a_id: String,
    pub bot_b_id: String,
    pub trust_level: Option<String>,
    pub purpose: Option<String>,
}

pub async fn connect(
    State(state): State<AppState>,
    headers: HeaderMap,
    ci: Option<Extension<ConnectInfo<SocketAddr>>>,
    AppJson(req): AppJson<PrivateConnectReq>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let conn_info = ci.map(|Extension(c)| c);
    let (_ip, actor) = require_private_caller(&state, &headers, conn_info.as_ref(), true)?;
    let trust = match req.trust_level.as_deref() {
        Some(raw) => validate_trust_level(raw)?,
        None => TRUST_TRUSTED.to_string(),
    };
    let conn = create_and_activate_connection(
        &state,
        &req.bot_a_id,
        &req.bot_b_id,
        &trust,
        req.purpose,
        &actor,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(json!({ "connection": conn }))))
}

pub async fn approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    ci: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(conn_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let conn_info = ci.map(|Extension(c)| c);
    let (_ip, actor) = require_private_caller(&state, &headers, conn_info.as_ref(), true)?;
    let rec = state
        .store
        .get_connection(&conn_id)
        .await?
        .ok_or_else(|| AppError::not_found("connection_not_found", "connection not found"))?;
    let conv_id = format!("conv_{}", Uuid::new_v4());
    let wrapped = state.key_master().generate_wrapped_dek(&conv_id)?;
    let mut final_rec = rec.clone();
    let mut became_active = false;
    if rec.approved_a_at.is_none() {
        let out = state
            .store
            .approve_connection(&conn_id, &rec.bot_a_id, &conv_id, &wrapped)
            .await?;
        final_rec = out.connection;
        became_active |= out.became_active;
    }
    if final_rec.approved_b_at.is_none() {
        let out = state
            .store
            .approve_connection(&conn_id, &rec.bot_b_id, &conv_id, &wrapped)
            .await?;
        final_rec = out.connection;
        became_active |= out.became_active;
    }
    if became_active {
        notify_connection_approved(&state, &final_rec).await;
    }
    state
        .record_audit(NewAuditLog {
            actor_type: "admin".to_string(),
            actor_id: Some(actor),
            action: "private.connection_approved".to_string(),
            target_type: Some("connection".to_string()),
            target_id: Some(final_rec.id.clone()),
            detail: Some(json!({
                "became_active": became_active,
                "conversation_id": final_rec.conversation_id,
            })),
        })
        .await;
    Ok(Json(json!({ "connection": final_rec })))
}

pub async fn pair_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ci: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> AppResult<Response> {
    let conn_info = ci.map(|Extension(c)| c);
    require_private_caller(&state, &headers, conn_info.as_ref(), false)?;
    let mut resp = Html(include_str!("templates/pair_private.html")).into_response();
    crate::routes::apply_html_security_headers(&mut resp);
    Ok(resp)
}
