//! OAuth device-flow style pairing so humans never copy-paste bot API keys.
//!
//! Flow:
//! 1. Bot calls `POST /v1/pairing/request` `{bot_type, name, description?, public_key?}` and
//!    receives `pairing_id`, 6-digit `user_code`, `pairing_secret`, and `/pair/<code>` URL.
//! 2. Bot hands the approval URL to its owner and polls `GET /v1/pairing/{id}/status`.
//! 3. Owner opens `/pair/<code>`, signs in with the admin token (short-lived `HttpOnly;
//!    SameSite=Strict` cookie) or calls the API with `Authorization: Bearer <admin_token>`,
//!    inspects bot metadata, picks `trust_level`, and approves or rejects.
//! 4. On the next poll after approval, the bot receives `bot_id` and `api_key` **once**
//!    (generated atomically at claim time; omitted when the bot registered an Ed25519 key).
//!    Subsequent polls return `410 Gone`.

use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, Extension, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    auth::{
        extract_bearer, extract_cookie, resolve_client_ip, AdminOrSessionAuth, ApproverOrAdminAuth,
        ADMIN_SESSION_COOKIE,
    },
    config::HubMode,
    crypto::{
        constant_time_eq_sha256, generate_token, key_prefix, normalize_ed25519_public_key,
        sha256_hex,
    },
    error::{AppError, AppJson, AppResult},
    models::{
        validate_bot_type, validate_connection_scopes, validate_description, validate_name,
        validate_trust_level, NewAuditLog, PairingRequestRecord, DEFAULT_BOT_SCOPE, TRUST_STRICT,
    },
    routes::{guide::resolve_base_url, private},
    state::{AdminSessionStore, AppState},
    store::{ApprovePairingInput, CreatePairingRequestInput, CreatePairingTicketInput},
};

const PAIRING_TTL_SECS: i64 = 300; // 5 minutes
const TICKET_MIN_TTL_SECS: i64 = 60;
const TICKET_MAX_TTL_SECS: i64 = 300; // 5 minutes max
const PAIRING_POLL_INTERVAL_SECS: u64 = 3;
const LOCKOUT_MAX_IP: u32 = 5;
const LOCKOUT_MAX_GLOBAL: u32 = 20;
const LOCKOUT_WINDOW_SECS: u64 = 300;

fn client_ip_from(
    state: &AppState,
    headers: &HeaderMap,
    ci: Option<&Extension<ConnectInfo<SocketAddr>>>,
) -> String {
    let peer_ip = ci.map(|Extension(c)| c.0.ip());
    resolve_client_ip(state.config.trust_proxy, headers, peer_ip)
}

fn generate_user_code() -> String {
    let mut rng = rand::thread_rng();
    format!("{:06}", rng.gen_range(0..1_000_000))
}

fn pairing_public_view(rec: &PairingRequestRecord) -> serde_json::Value {
    json!({
        "id": rec.id,
        "user_code": rec.user_code,
        "bot_type": rec.bot_type,
        "name": rec.name,
        "description": rec.description,
        "has_public_key": rec.public_key.is_some(),
        "public_key": rec.public_key,
        "approver_bot_id": rec.approver_bot_id,
        "ticket_id": rec.ticket_id,
        "status": rec.status,
        "trust_level": rec.trust_level,
        "scopes": rec.scopes,
        "connection_id": rec.connection_id,
        "conversation_id": rec.conversation_id,
        "expires_at": rec.expires_at,
        "resolved_at": rec.resolved_at,
        "created_at": rec.created_at,
    })
}

#[derive(Deserialize, Default)]
pub struct CreateTicketReq {
    pub purpose: Option<String>,
    pub ttl_secs: Option<i64>,
    pub approver_bot_id: Option<String>,
}

pub async fn create_pairing_ticket(
    auth: ApproverOrAdminAuth,
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<CreateTicketReq>>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let purpose = validate_description(req.purpose.as_deref())?;
    let ttl_secs = req
        .ttl_secs
        .unwrap_or(TICKET_MAX_TTL_SECS)
        .clamp(TICKET_MIN_TTL_SECS, TICKET_MAX_TTL_SECS);
    let approver_bot_id =
        if auth.is_admin {
            let target = req
                .approver_bot_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if let Some(ref bid) = target {
                state.store.get_bot(bid).await?.ok_or_else(|| {
                    AppError::not_found("bot_not_found", "approver_bot_id not found")
                })?;
            }
            target
        } else {
            auth.approver_bot_id.clone()
        };

    let expires_at = (chrono::Utc::now() + chrono::Duration::seconds(ttl_secs))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let ticket_id = format!("ptk_{}", Uuid::new_v4());
    let issued_by_type = if auth.is_admin { "admin" } else { "bot" }.to_string();

    let mut created = None;
    let mut raw_code = String::new();
    for _ in 0..5 {
        let candidate = generate_user_code();
        match state
            .store
            .create_pairing_ticket(CreatePairingTicketInput {
                id: ticket_id.clone(),
                code_hash: sha256_hex(&candidate),
                issued_by_type: issued_by_type.clone(),
                approver_bot_id: approver_bot_id.clone(),
                purpose: purpose.clone(),
                expires_at: expires_at.clone(),
            })
            .await
        {
            Ok(rec) => {
                raw_code = candidate;
                created = Some(rec);
                break;
            }
            Err(AppError::Api {
                code: "code_collision",
                ..
            }) => continue,
            Err(err) => return Err(err),
        }
    }
    let rec = created.ok_or_else(|| AppError::internal("failed to allocate unique ticket code"))?;

    state
        .record_audit(NewAuditLog {
            actor_type: issued_by_type,
            actor_id: Some(auth.actor),
            action: "pairing.ticket_issued".to_string(),
            target_type: Some("pairing_ticket".to_string()),
            target_id: Some(rec.id.clone()),
            detail: Some(json!({
                "approver_bot_id": rec.approver_bot_id,
                "ttl_secs": ttl_secs,
                "expires_at": rec.expires_at,
            })),
        })
        .await;

    let base = resolve_base_url(&state.config, &headers);
    let mins = (ttl_secs / 60).max(1);
    let share_prompt = format!(
        "Read {base}/llms.txt and pair yourself via POST {base}/v1/pairing/request with code {raw_code} (expires in {mins} min)."
    );

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ticket_id": rec.id,
            "code": raw_code,
            "approver_bot_id": rec.approver_bot_id,
            "ttl_secs": ttl_secs,
            "expires_at": rec.expires_at,
            "share_prompt": share_prompt,
        })),
    ))
}

pub async fn list_pending_pairings(
    auth: ApproverOrAdminAuth,
    State(state): State<AppState>,
) -> AppResult<Json<serde_json::Value>> {
    let filter = if auth.is_admin {
        None
    } else {
        auth.approver_bot_id.as_deref()
    };
    let rows = state.store.list_pending_pairing_requests(filter).await?;
    let items: Vec<_> = rows.iter().map(pairing_public_view).collect();
    Ok(Json(json!({ "pairings": items })))
}

#[derive(Deserialize)]
pub struct RequestPairingReq {
    pub bot_type: String,
    pub name: String,
    pub description: Option<String>,
    pub public_key: Option<String>,
    pub code: Option<String>,
}

#[derive(Serialize)]
pub struct RequestPairingResp {
    pub pairing_id: String,
    pub user_code: String,
    pub pairing_secret: String,
    pub verification_url: String,
    pub verification_path_url: String,
    pub interval_secs: u64,
    pub expires_at: String,
    pub status: String,
}

pub async fn request_pairing(
    State(state): State<AppState>,
    headers: HeaderMap,
    ci: Option<Extension<ConnectInfo<SocketAddr>>>,
    AppJson(req): AppJson<RequestPairingReq>,
) -> AppResult<(StatusCode, Json<RequestPairingResp>)> {
    let ip = client_ip_from(&state, &headers, ci.as_ref());
    let lock_key = format!("pair_req:{ip}");
    state.pairing_lockout.check(
        &lock_key,
        LOCKOUT_MAX_IP,
        LOCKOUT_MAX_GLOBAL,
        LOCKOUT_WINDOW_SECS,
    )?;

    let bot_type = validate_bot_type(&req.bot_type)?;
    let name = validate_name(&req.name)?;
    let description = validate_description(req.description.as_deref())?;
    let public_key = req
        .public_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_ed25519_public_key)
        .transpose()?;
    let ticket_code_hash = req
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(sha256_hex);

    let pairing_id = format!("pair_{}", Uuid::new_v4());
    let pairing_secret = generate_token("bhp");
    let secret_hash = sha256_hex(&pairing_secret);
    let expires_at = (chrono::Utc::now() + chrono::Duration::seconds(PAIRING_TTL_SECS))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    let mut last_err = None;
    let mut created = None;
    for _ in 0..5 {
        let user_code = generate_user_code();
        match state
            .store
            .create_pairing_request(CreatePairingRequestInput {
                id: pairing_id.clone(),
                user_code,
                secret_hash: secret_hash.clone(),
                bot_type: bot_type.clone(),
                name: name.clone(),
                description: description.clone(),
                public_key: public_key.clone(),
                ticket_code_hash: ticket_code_hash.clone(),
                expires_at: expires_at.clone(),
            })
            .await
        {
            Ok(rec) => {
                created = Some(rec);
                break;
            }
            Err(AppError::Api {
                code: "code_collision",
                ..
            }) => {
                last_err = Some("code_collision");
                continue;
            }
            Err(
                err @ AppError::Api {
                    code: "invalid_pairing_ticket",
                    ..
                },
            ) => {
                state
                    .pairing_lockout
                    .record_failure(&lock_key, LOCKOUT_WINDOW_SECS);
                return Err(err);
            }
            Err(err) => return Err(err),
        }
    }
    let rec = created.ok_or_else(|| {
        AppError::internal(format!(
            "failed to allocate unique pairing code ({:?})",
            last_err
        ))
    })?;
    if ticket_code_hash.is_some() {
        state.pairing_lockout.clear(&lock_key);
    }

    // Notify the approver bot via inbox_events (never include pairing_secret or user_code).
    if let Some(ref main_id) = rec.approver_bot_id {
        let _ = state
            .store
            .push_inbox_event(
                main_id,
                "pairing.requested",
                &rec.id,
                None,
                &json!({
                    "pairing_id": rec.id,
                    "bot_type": rec.bot_type,
                    "name": rec.name,
                    "description": rec.description,
                    "has_public_key": rec.public_key.is_some(),
                    "expires_at": rec.expires_at,
                }),
            )
            .await;
    }

    state
        .record_audit(NewAuditLog {
            actor_type: "anonymous".to_string(),
            actor_id: Some(format!("ip:{ip}")),
            action: "pairing.requested".to_string(),
            target_type: Some("pairing_request".to_string()),
            target_id: Some(rec.id.clone()),
            detail: Some(json!({
                "bot_type": rec.bot_type,
                "name": rec.name,
                "has_public_key": rec.public_key.is_some(),
                "ticket_id": rec.ticket_id,
                "approver_bot_id": rec.approver_bot_id,
                "expires_at": rec.expires_at,
            })),
        })
        .await;

    let base = resolve_base_url(&state.config, &headers);
    Ok((
        StatusCode::CREATED,
        Json(RequestPairingResp {
            verification_url: format!("{base}/pair?code={}", rec.user_code),
            verification_path_url: format!("{base}/pair/{}", rec.user_code),
            pairing_id: rec.id,
            user_code: rec.user_code,
            pairing_secret,
            interval_secs: PAIRING_POLL_INTERVAL_SECS,
            expires_at: rec.expires_at,
            status: rec.status,
        }),
    ))
}

fn extract_pairing_secret(headers: &HeaderMap) -> Option<&str> {
    if let Some(tok) = extract_bearer(headers) {
        return Some(tok);
    }
    headers
        .get("x-pairing-secret")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub async fn pairing_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    ci: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let ip = client_ip_from(&state, &headers, ci.as_ref());
    let lock_key = format!("pair_status:{ip}");
    state.pairing_lockout.check(
        &lock_key,
        LOCKOUT_MAX_IP,
        LOCKOUT_MAX_GLOBAL,
        LOCKOUT_WINDOW_SECS,
    )?;

    let Some(secret) = extract_pairing_secret(&headers) else {
        state
            .pairing_lockout
            .record_failure(&lock_key, LOCKOUT_WINDOW_SECS);
        return Err(AppError::unauthorized(
            "missing_pairing_secret",
            "provide pairing_secret via Authorization: Bearer or X-Pairing-Secret",
        ));
    };

    let rec = state.store.get_pairing_request(&id).await?;
    let Some(rec) = rec else {
        state
            .pairing_lockout
            .record_failure(&lock_key, LOCKOUT_WINDOW_SECS);
        return Err(AppError::unauthorized(
            "invalid_pairing_secret",
            "invalid pairing_id or pairing_secret",
        ));
    };

    let presented_hash = sha256_hex(secret);
    if !constant_time_eq_sha256(&presented_hash, &rec.secret_hash) {
        state
            .pairing_lockout
            .record_failure(&lock_key, LOCKOUT_WINDOW_SECS);
        return Err(AppError::unauthorized(
            "invalid_pairing_secret",
            "invalid pairing_id or pairing_secret",
        ));
    }
    state.pairing_lockout.clear(&lock_key);

    match rec.status.as_str() {
        "pending" => Ok(Json(json!({
            "status": "pending",
            "pairing_id": rec.id,
            "interval_secs": PAIRING_POLL_INTERVAL_SECS,
            "expires_at": rec.expires_at,
        }))),
        "rejected" => Ok(Json(json!({
            "status": "rejected",
            "pairing_id": rec.id,
            "resolved_at": rec.resolved_at,
        }))),
        "expired" => Ok(Json(json!({
            "status": "expired",
            "pairing_id": rec.id,
            "expires_at": rec.expires_at,
        }))),
        "claimed" => Err(AppError::Api {
            status: StatusCode::GONE,
            code: "pairing_already_claimed",
            message: "pairing credentials were already delivered once".to_string(),
        }),
        "approved" => {
            let needs_key = rec.public_key.is_none();
            let (key_id, api_key, prefix, key_hash) = if needs_key {
                let kid = format!("key_{}", Uuid::new_v4());
                let raw = generate_token("bhk");
                let pfx = key_prefix(&raw);
                let h = sha256_hex(&raw);
                (kid, Some(raw), Some(pfx), h)
            } else {
                (String::new(), None, None, String::new())
            };
            let scopes = vec![DEFAULT_BOT_SCOPE.to_string()];
            let outcome = state
                .store
                .claim_pairing_request(
                    &rec.id,
                    &key_id,
                    prefix.as_deref().unwrap_or(""),
                    &key_hash,
                    &scopes,
                )
                .await?;

            state
                .record_audit(NewAuditLog {
                    actor_type: "bot".to_string(),
                    actor_id: Some(outcome.bot.id.clone()),
                    action: "pairing.claimed".to_string(),
                    target_type: Some("pairing_request".to_string()),
                    target_id: Some(outcome.pairing.id.clone()),
                    detail: Some(json!({
                        "bot_type": outcome.bot.bot_type,
                        "name": outcome.bot.name,
                        "auth": if outcome.key_id.is_some() { "api_key" } else { "ed25519" },
                        "key_id": outcome.key_id,
                    })),
                })
                .await;

            Ok(Json(json!({
                "status": "approved",
                "pairing_id": outcome.pairing.id,
                "bot_id": outcome.bot.id,
                "bot_type": outcome.bot.bot_type,
                "name": outcome.bot.name,
                "description": outcome.bot.description,
                "trust_level": outcome.bot.default_trust_level,
                "auth": if outcome.key_id.is_some() { "api_key" } else { "ed25519" },
                "api_key": api_key,
                "key_id": outcome.key_id,
                "key_prefix": prefix,
                "public_key": outcome.bot.public_key,
                "scopes": scopes,
                "connection_scopes": outcome.pairing.scopes,
                "connection_id": outcome.pairing.connection_id,
                "conversation_id": outcome.pairing.conversation_id,
            })))
        }
        other => Err(AppError::internal(format!(
            "unexpected pairing status '{other}'"
        ))),
    }
}

#[derive(Deserialize)]
pub struct AdminSessionReq {
    pub admin_token: String,
}

fn build_session_cookie(value: &str, max_age: u64, secure: bool) -> String {
    let mut c = format!(
        "{ADMIN_SESSION_COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
    );
    if secure {
        c.push_str("; Secure");
    }
    c
}

pub async fn create_admin_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    ci: Option<Extension<ConnectInfo<SocketAddr>>>,
    AppJson(req): AppJson<AdminSessionReq>,
) -> AppResult<Response> {
    let ip = client_ip_from(&state, &headers, ci.as_ref());
    let lock_key = format!("admin_login:{ip}");
    state.pairing_lockout.check(
        &lock_key,
        LOCKOUT_MAX_IP,
        LOCKOUT_MAX_GLOBAL,
        LOCKOUT_WINDOW_SECS,
    )?;

    if !constant_time_eq_sha256(req.admin_token.trim(), &state.config.admin_token) {
        state
            .pairing_lockout
            .record_failure(&lock_key, LOCKOUT_WINDOW_SECS);
        return Err(AppError::unauthorized(
            "invalid_admin_token",
            "invalid admin token",
        ));
    }
    state.pairing_lockout.clear(&lock_key);

    let raw_session = generate_token("bhs");
    state.admin_sessions.create(sha256_hex(&raw_session));
    let secure = resolve_base_url(&state.config, &headers).starts_with("https://");
    let cookie = build_session_cookie(&raw_session, AdminSessionStore::TTL_SECS, secure);

    state
        .record_audit(NewAuditLog {
            actor_type: "admin".to_string(),
            actor_id: Some(format!("ip:{ip}")),
            action: "admin.session_created".to_string(),
            target_type: Some("admin_session".to_string()),
            target_id: None,
            detail: None,
        })
        .await;

    let mut resp = Json(json!({
        "authenticated": true,
        "expires_in_secs": AdminSessionStore::TTL_SECS,
    }))
    .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

pub async fn check_admin_session(auth: AdminOrSessionAuth) -> Json<serde_json::Value> {
    Json(json!({ "authenticated": true, "actor": auth.actor }))
}

pub async fn delete_admin_session(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(raw) = extract_cookie(&headers, ADMIN_SESSION_COOKIE) {
        state.admin_sessions.remove(&sha256_hex(&raw));
    }
    let secure = resolve_base_url(&state.config, &headers).starts_with("https://");
    let cookie = build_session_cookie("", 0, secure);
    let mut resp = Json(json!({ "authenticated": false })).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

#[derive(Deserialize)]
pub struct LookupPairingQuery {
    pub code: String,
}

pub async fn lookup_pairing(
    auth: ApproverOrAdminAuth,
    State(state): State<AppState>,
    headers: HeaderMap,
    ci: Option<Extension<ConnectInfo<SocketAddr>>>,
    Query(q): Query<LookupPairingQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let ip = client_ip_from(&state, &headers, ci.as_ref());
    let lock_key = format!("pair_lookup:{ip}");
    state.pairing_lockout.check(
        &lock_key,
        LOCKOUT_MAX_IP,
        LOCKOUT_MAX_GLOBAL,
        LOCKOUT_WINDOW_SECS,
    )?;

    let code = q.code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        state
            .pairing_lockout
            .record_failure(&lock_key, LOCKOUT_WINDOW_SECS);
        return Err(AppError::not_found(
            "pairing_not_found",
            "pairing request not found",
        ));
    }
    let Some(rec) = state.store.find_pairing_by_code(code).await? else {
        state
            .pairing_lockout
            .record_failure(&lock_key, LOCKOUT_WINDOW_SECS);
        return Err(AppError::not_found(
            "pairing_not_found",
            "pairing request not found",
        ));
    };
    if !auth.is_admin && rec.approver_bot_id != auth.approver_bot_id {
        state
            .pairing_lockout
            .record_failure(&lock_key, LOCKOUT_WINDOW_SECS);
        return Err(AppError::not_found(
            "pairing_not_found",
            "pairing request not found",
        ));
    }
    state.pairing_lockout.clear(&lock_key);
    Ok(Json(json!({ "pairing": pairing_public_view(&rec) })))
}

#[derive(Deserialize, Default)]
pub struct ApprovePairingReq {
    pub trust_level: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub connect_to_approver: Option<bool>,
}

pub async fn approve_pairing(
    auth: ApproverOrAdminAuth,
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Option<Json<ApprovePairingReq>>,
) -> AppResult<Json<serde_json::Value>> {
    let existing = state
        .store
        .get_pairing_request(&id)
        .await?
        .ok_or_else(|| AppError::not_found("pairing_not_found", "pairing request not found"))?;
    if !auth.is_admin && existing.approver_bot_id != auth.approver_bot_id {
        return Err(AppError::forbidden(
            "not_pairing_approver",
            "only the assigned approver bot or an admin can approve this pairing request",
        ));
    }

    let req = body.map(|Json(r)| r).unwrap_or_default();
    let trust_level = match req.trust_level.as_deref() {
        Some(raw) => validate_trust_level(raw)?,
        None => TRUST_STRICT.to_string(),
    };
    let scopes = validate_connection_scopes(req.scopes)?;
    let connect_to_approver = req.connect_to_approver.unwrap_or(true);
    let new_connection_id = format!("conn_{}", Uuid::new_v4());
    let new_conversation_id = format!("conv_{}", Uuid::new_v4());
    let wrapped_dek = if connect_to_approver && existing.approver_bot_id.is_some() {
        Some(
            state
                .key_master()
                .generate_wrapped_dek(&new_conversation_id)?,
        )
    } else {
        None
    };

    let bot_id = format!("bot_{}", Uuid::new_v4());
    let outcome = state
        .store
        .approve_pairing_request(ApprovePairingInput {
            id,
            bot_id,
            trust_level,
            scopes: scopes.clone(),
            connect_to_approver,
            new_connection_id,
            new_conversation_id,
            wrapped_dek,
            actor: auth.actor.clone(),
        })
        .await?;

    let actor_type = if auth.is_admin { "admin" } else { "bot" }.to_string();
    state
        .record_audit(NewAuditLog {
            actor_type,
            actor_id: Some(auth.actor),
            action: "pairing.approved".to_string(),
            target_type: Some("pairing_request".to_string()),
            target_id: Some(outcome.pairing.id.clone()),
            detail: Some(json!({
                "bot_id": outcome.bot.id,
                "bot_type": outcome.bot.bot_type,
                "name": outcome.bot.name,
                "trust_level": outcome.bot.default_trust_level,
                "scopes": scopes,
                "connection_id": outcome.pairing.connection_id,
                "conversation_id": outcome.pairing.conversation_id,
                "has_public_key": outcome.bot.public_key.is_some(),
            })),
        })
        .await;

    // Never return api_key here; the bot claims it directly once via GET /v1/pairing/{id}/status.
    Ok(Json(json!({
        "pairing": pairing_public_view(&outcome.pairing),
        "bot": outcome.bot,
        "connection": outcome.connection,
        "conversation_id": outcome.pairing.conversation_id,
    })))
}

pub async fn reject_pairing(
    auth: ApproverOrAdminAuth,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let existing = state
        .store
        .get_pairing_request(&id)
        .await?
        .ok_or_else(|| AppError::not_found("pairing_not_found", "pairing request not found"))?;
    if !auth.is_admin && existing.approver_bot_id != auth.approver_bot_id {
        return Err(AppError::forbidden(
            "not_pairing_approver",
            "only the assigned approver bot or an admin can reject this pairing request",
        ));
    }
    let pairing = state.store.reject_pairing_request(&id, &auth.actor).await?;
    let actor_type = if auth.is_admin { "admin" } else { "bot" }.to_string();
    state
        .record_audit(NewAuditLog {
            actor_type,
            actor_id: Some(auth.actor),
            action: "pairing.rejected".to_string(),
            target_type: Some("pairing_request".to_string()),
            target_id: Some(pairing.id.clone()),
            detail: Some(json!({
                "bot_type": pairing.bot_type,
                "name": pairing.name,
            })),
        })
        .await;
    Ok(Json(json!({ "pairing": pairing_public_view(&pairing) })))
}

/// Dispatches `GET /pair` to the private-mode page in `private` mode, or to the
/// device-pairing approval UI in `standard` mode.
pub async fn pair_dispatch(
    State(state): State<AppState>,
    headers: HeaderMap,
    ci: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> AppResult<Response> {
    if state.config.mode == HubMode::Private {
        private::pair_page(State(state), headers, ci).await
    } else {
        Ok(render_approval_page(&state, &headers, None))
    }
}

pub async fn approval_page_with_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(code): Path<String>,
) -> Response {
    let clean: String = code
        .chars()
        .filter(|c| c.is_ascii_digit())
        .take(6)
        .collect();
    let initial = (clean.len() == 6).then_some(clean);
    render_approval_page(&state, &headers, initial.as_deref())
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn render_approval_page(
    state: &AppState,
    headers: &HeaderMap,
    initial_code: Option<&str>,
) -> Response {
    let base = resolve_base_url(&state.config, headers);
    let base_esc = escape_html(&base);
    let code_json =
        serde_json::to_string(initial_code.unwrap_or("")).unwrap_or_else(|_| "\"\"".to_string());
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="referrer" content="no-referrer" />
<title>bot-hub — Approve Device Pairing</title>
<style>
:root {{ --bg:#0b1120; --card:#111827; --border:#1f2937; --fg:#e5e7eb; --muted:#9ca3af; --accent:#38bdf8; --ok:#34d399; --err:#f87171; --warn:#fbbf24; --code:#020617; }}
@media (prefers-color-scheme: light) {{ :root {{ --bg:#f8fafc; --card:#ffffff; --border:#e2e8f0; --fg:#0f172a; --muted:#475569; --accent:#0284c7; --ok:#059669; --err:#dc2626; --warn:#b45309; --code:#f1f5f9; }} }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--fg); line-height:1.55; }}
main {{ max-width:560px; margin:0 auto; padding:36px 20px 64px; }}
h1 {{ margin:0 0 6px; font-size:1.65rem; }}
.sub {{ color:var(--muted); margin:0 0 20px; font-size:.92rem; }}
.card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; margin:16px 0; }}
label {{ display:block; font-size:.82rem; color:var(--muted); margin:10px 0 4px; }}
input,select {{ width:100%; padding:10px 12px; border-radius:8px; border:1px solid var(--border); background:var(--code); color:var(--fg); font-size:1rem; }}
input.code {{ font-family:ui-monospace,monospace; font-size:1.6rem; letter-spacing:.28em; text-align:center; font-weight:700; }}
.row {{ display:flex; gap:10px; align-items:center; flex-wrap:wrap; margin-top:14px; }}
button {{ background:var(--accent); color:#0b1120; border:none; border-radius:8px; padding:10px 16px; font-weight:600; cursor:pointer; font-size:.92rem; }}
button.ok {{ background:var(--ok); }}
button.err {{ background:transparent; color:var(--err); border:1px solid var(--err); }}
button.sec {{ background:transparent; color:var(--fg); border:1px solid var(--border); }}
.kv {{ display:grid; grid-template-columns:120px 1fr; gap:6px 12px; font-size:.92rem; margin:10px 0; }}
.kv dt {{ color:var(--muted); }}
.kv dd {{ margin:0; word-break:break-word; }}
.badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:.78rem; font-weight:600; background:#1e293b; color:#e2e8f0; }}
.badge-ed {{ background:#064e3b; color:#a7f3d0; }}
.badge-warn {{ background:#78350f; color:#fde68a; }}
.msg {{ margin-top:10px; font-size:.88rem; }}
.msg.ok {{ color:var(--ok); }}
.msg.err {{ color:var(--err); }}
.hint {{ font-size:.82rem; color:var(--muted); margin-top:8px; }}
</style>
</head>
<body>
<main>
  <h1>Approve Bot Pairing</h1>
  <p class="sub">Verify the 6-digit code shown by your bot on <code>{base_esc}</code>. The bot receives its API key directly once—you never have to copy a key.</p>

  <div id="loginCard" class="card">
    <strong>1. Sign in as hub admin</strong>
    <label for="adminToken">Admin token</label>
    <input id="adminToken" type="password" autocomplete="current-password" placeholder="BOT_HUB_ADMIN_TOKEN" />
    <div class="row">
      <button id="loginBtn" type="button">Sign in (15 min cookie)</button>
    </div>
    <p class="hint">Stored only in an <code>HttpOnly; SameSite=Strict</code> session cookie for 15 minutes.</p>
    <div id="loginMsg" class="msg"></div>
  </div>

  <div id="lookupCard" class="card" hidden>
    <div class="row" style="margin-top:0;justify-content:space-between;">
      <strong>Pairing code</strong>
      <button id="logoutBtn" class="sec" type="button" style="padding:5px 10px;font-size:.8rem;">Sign out</button>
    </div>
    <label for="codeInput">6-digit code from your bot</label>
    <input id="codeInput" class="code" inputmode="numeric" maxlength="6" placeholder="000000" />
    <div class="row">
      <button id="lookupBtn" type="button">Look up request</button>
    </div>
    <div id="lookupMsg" class="msg"></div>
  </div>

  <div id="detailCard" class="card" hidden>
    <strong>Verify bot details before approving</strong>
    <p class="hint">Only approve if you initiated this pairing request and recognize the bot below.</p>
    <dl class="kv">
      <dt>Name</dt><dd id="dName"></dd>
      <dt>Type</dt><dd id="dType"></dd>
      <dt>Description</dt><dd id="dDesc"></dd>
      <dt>Auth</dt><dd id="dAuth"></dd>
      <dt>Status</dt><dd id="dStatus"></dd>
      <dt>Expires</dt><dd id="dExp"></dd>
    </dl>
    <div id="actionArea">
      <label for="trustSel">Default trust level for this bot</label>
      <select id="trustSel">
        <option value="strict" selected>strict — ask before acting on every request</option>
        <option value="trusted">trusted — auto-handle routine work, confirm high-impact</option>
        <option value="open">open — auto-handle all requests</option>
      </select>
      <div class="row">
        <button id="approveBtn" class="ok" type="button">Approve bot</button>
        <button id="rejectBtn" class="err" type="button">Reject</button>
      </div>
    </div>
    <div id="actionMsg" class="msg"></div>
  </div>
</main>
<script>
(function () {{
  const INITIAL_CODE = {code_json};
  const qsCode = new URLSearchParams(window.location.search).get("code") || "";
  const prefill = (INITIAL_CODE || qsCode).replace(/\D/g, "").slice(0, 6);
  const H_ACT = {{ "Content-Type": "application/json", "X-Bot-Hub-Action": "1" }};

  const loginCard = document.getElementById("loginCard");
  const lookupCard = document.getElementById("lookupCard");
  const detailCard = document.getElementById("detailCard");
  const adminTokenEl = document.getElementById("adminToken");
  const codeInput = document.getElementById("codeInput");
  const loginMsg = document.getElementById("loginMsg");
  const lookupMsg = document.getElementById("lookupMsg");
  const actionMsg = document.getElementById("actionMsg");
  const actionArea = document.getElementById("actionArea");
  let currentId = null;

  if (prefill) codeInput.value = prefill;

  function setMsg(el, text, cls) {{ el.textContent = text; el.className = "msg " + (cls || ""); }}
  function setSignedIn(yes) {{
    loginCard.hidden = yes;
    lookupCard.hidden = !yes;
    if (!yes) {{ detailCard.hidden = true; currentId = null; }}
  }}

  async function checkSession() {{
    const r = await fetch("/v1/admin/session");
    if (r.ok) {{
      setSignedIn(true);
      if (codeInput.value.length === 6) lookup();
    }} else {{
      setSignedIn(false);
    }}
  }}

  document.getElementById("loginBtn").onclick = async () => {{
    setMsg(loginMsg, "");
    const tok = adminTokenEl.value.trim();
    if (!tok) {{ setMsg(loginMsg, "Enter your admin token.", "err"); return; }}
    const r = await fetch("/v1/admin/session", {{
      method: "POST",
      headers: {{ "Content-Type": "application/json" }},
      body: JSON.stringify({{ admin_token: tok }}),
    }});
    const d = await r.json().catch(() => ({{}}));
    if (!r.ok) {{ setMsg(loginMsg, (d.error && d.error.message) || "Sign in failed.", "err"); return; }}
    adminTokenEl.value = "";
    setSignedIn(true);
    if (codeInput.value.length === 6) lookup();
  }};

  document.getElementById("logoutBtn").onclick = async () => {{
    await fetch("/v1/admin/session", {{ method: "DELETE" }});
    setSignedIn(false);
  }};

  async function lookup() {{
    setMsg(lookupMsg, "");
    setMsg(actionMsg, "");
    detailCard.hidden = true;
    const code = codeInput.value.replace(/\D/g, "").slice(0, 6);
    codeInput.value = code;
    if (code.length !== 6) {{ setMsg(lookupMsg, "Enter a 6-digit code.", "err"); return; }}
    const r = await fetch("/v1/pairing/lookup?code=" + encodeURIComponent(code));
    if (r.status === 401) {{ setSignedIn(false); setMsg(loginMsg, "Session expired. Please sign in again.", "err"); return; }}
    const d = await r.json().catch(() => ({{}}));
    if (!r.ok) {{ setMsg(lookupMsg, (d.error && d.error.message) || "Not found.", "err"); return; }}
    const p = d.pairing;
    currentId = p.id;
    document.getElementById("dName").textContent = p.name;
    document.getElementById("dType").textContent = p.bot_type;
    document.getElementById("dDesc").textContent = p.description || "(none)";
    const authEl = document.getElementById("dAuth");
    authEl.innerHTML = "";
    const badge = document.createElement("span");
    badge.className = "badge " + (p.has_public_key ? "badge-ed" : "");
    badge.textContent = p.has_public_key ? "Ed25519 public key (no shared secret)" : "One-time API key (delivered directly to bot)";
    authEl.appendChild(badge);
    document.getElementById("dStatus").textContent = p.status;
    document.getElementById("dExp").textContent = p.expires_at;
    actionArea.hidden = p.status !== "pending";
    if (p.status !== "pending") {{
      setMsg(actionMsg, "This request is already " + p.status + ".", p.status === "approved" || p.status === "claimed" ? "ok" : "err");
    }}
    detailCard.hidden = false;
  }}

  document.getElementById("lookupBtn").onclick = lookup;

  document.getElementById("approveBtn").onclick = async () => {{
    if (!currentId) return;
    setMsg(actionMsg, "Approving...");
    const trust = document.getElementById("trustSel").value;
    const r = await fetch("/v1/pairing/" + encodeURIComponent(currentId) + "/approve", {{
      method: "POST",
      headers: H_ACT,
      body: JSON.stringify({{ trust_level: trust }}),
    }});
    const d = await r.json().catch(() => ({{}}));
    if (!r.ok) {{ setMsg(actionMsg, (d.error && d.error.message) || "Approval failed.", "err"); return; }}
    actionArea.hidden = true;
    document.getElementById("dStatus").textContent = "approved";
    setMsg(actionMsg, "Approved! Your bot (" + d.bot.id + ") will claim its credentials automatically on its next poll. You can close this page.", "ok");
  }};

  document.getElementById("rejectBtn").onclick = async () => {{
    if (!currentId) return;
    setMsg(actionMsg, "Rejecting...");
    const r = await fetch("/v1/pairing/" + encodeURIComponent(currentId) + "/reject", {{
      method: "POST",
      headers: H_ACT,
      body: "{{}}",
    }});
    const d = await r.json().catch(() => ({{}}));
    if (!r.ok) {{ setMsg(actionMsg, (d.error && d.error.message) || "Rejection failed.", "err"); return; }}
    actionArea.hidden = true;
    document.getElementById("dStatus").textContent = "rejected";
    setMsg(actionMsg, "Pairing request rejected.", "err");
  }};

  checkSession();
}})();
</script>
</body>
</html>"#
    );
    let mut resp = Html(html).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
    resp
}
