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
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::{
    auth::{is_local_or_tailnet_ip, resolve_client_ip},
    config::HubMode,
    crypto::{generate_token, key_prefix, sha256_hex},
    error::{AppError, AppJson, AppResult},
    models::{
        canonical_pair, stricter_trust, validate_bot_type, validate_description, validate_name,
        validate_trust_level, NewAuditLog, CONN_SCOPE_READ, CONN_SCOPE_SEND, DEFAULT_BOT_SCOPE,
        TRUST_TRUSTED,
    },
    routes::guide::resolve_base_url,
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
        let login = headers
            .get("tailscale-user-login")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AppError::forbidden(
                    "tailscale_header_required",
                    "Tailscale-User-Login header is required when BOT_HUB_TRUST_TAILSCALE_HEADER=1",
                )
            })?;
        format!("tailscale:{login}")
    } else {
        format!("private:{client_ip}")
    };
    if require_csrf_header {
        let has_hdr = headers
            .get("x-bot-hub-private")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim() == "1")
            .unwrap_or(false);
        if !has_hdr {
            return Err(AppError::forbidden(
                "missing_private_header",
                "include header 'X-Bot-Hub-Private: 1' for direct private-mode actions",
            ));
        }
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
    let expires_at = (chrono::Utc::now()
        + chrono::Duration::seconds(state.config.default_connection_ttl_secs))
    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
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
    let payload = json!({
        "connection_id": rec.id,
        "conversation_id": rec.conversation_id,
        "bot_a_id": rec.bot_a_id,
        "bot_b_id": rec.bot_b_id,
        "trust_level": rec.trust_level,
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
    let key_id = format!("key_{}", Uuid::new_v4());
    let api_key = generate_token("bhk");
    let prefix = key_prefix(&api_key);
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
            key_hash: sha256_hex(&api_key),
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
        let payload = json!({
            "connection_id": final_rec.id,
            "conversation_id": final_rec.conversation_id,
            "bot_a_id": final_rec.bot_a_id,
            "bot_b_id": final_rec.bot_b_id,
            "trust_level": final_rec.trust_level,
        });
        for recipient in [&final_rec.bot_a_id, &final_rec.bot_b_id] {
            let _ = state
                .store
                .push_inbox_event(
                    recipient,
                    "connection.approved",
                    &final_rec.id,
                    final_rec.conversation_id.as_deref(),
                    &payload,
                )
                .await;
        }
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
    let html = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>bot-hub — Private Pairing</title>
<style>
:root { --bg:#0b1120; --card:#111827; --border:#1f2937; --fg:#e5e7eb; --muted:#9ca3af; --accent:#38bdf8; --ok:#34d399; --code:#020617; }
@media (prefers-color-scheme: light) { :root { --bg:#f8fafc; --card:#ffffff; --border:#e2e8f0; --fg:#0f172a; --muted:#475569; --accent:#0284c7; --ok:#059669; --code:#f1f5f9; } }
* { box-sizing:border-box; }
body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--fg); line-height:1.5; }
main { max-width:820px; margin:0 auto; padding:28px 20px 64px; }
h1 { margin:0 0 6px; }
.sub { color:var(--muted); margin:0 0 20px; }
.card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px 20px; margin:16px 0; }
.grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:10px; margin-top:10px; }
label { display:block; font-size:.82rem; color:var(--muted); margin-bottom:4px; }
input,select { width:100%; padding:8px 10px; border-radius:8px; border:1px solid var(--border); background:var(--code); color:var(--fg); }
button { background:var(--accent); color:#0b1120; border:none; border-radius:8px; padding:8px 14px; font-weight:600; cursor:pointer; }
.code-box { font-size:2rem; font-weight:700; letter-spacing:.25em; font-family:ui-monospace,monospace; color:var(--ok); margin:10px 0; }
pre { background:var(--code); border:1px solid var(--border); border-radius:8px; padding:12px; overflow:auto; font-size:.84rem; white-space:pre-wrap; word-break:break-all; }
.row { display:flex; gap:10px; align-items:center; justify-content:space-between; flex-wrap:wrap; }
.hint { font-size:.84rem; color:var(--muted); }
.item { padding:8px 0; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; gap:8px; }
</style>
</head>
<body>
<main>
  <h1>Private Mode Pairing</h1>
  <p class="sub">Local / tailnet-only one-click onboarding. No invite tokens required.</p>

  <div class="card">
    <div class="row">
      <strong>1. Generate 6-digit pairing code</strong>
      <button id="issueBtn" type="button">New code</button>
    </div>
    <div class="grid">
      <div><label>Trust level</label><select id="pairTrust"><option value="trusted" selected>trusted</option><option value="strict">strict</option><option value="open">open</option></select></div>
      <div><label>Auto-connect to</label><select id="pairPeer"><option value="">(none)</option></select></div>
    </div>
    <div id="codeOut" class="code-box" hidden></div>
    <pre id="promptOut" hidden></pre>
  </div>

  <div class="card">
    <strong>2. One-click register &amp; connect</strong>
    <div class="grid">
      <div><label>bot_type</label><input id="regType" value="agent" /></div>
      <div><label>name</label><input id="regName" placeholder="my-bot" /></div>
      <div><label>trust_level</label><select id="regTrust"><option value="trusted" selected>trusted</option><option value="strict">strict</option><option value="open">open</option></select></div>
      <div><label>Connect to</label><select id="regPeer"><option value="">(none)</option></select></div>
    </div>
    <div style="margin-top:12px;"><button id="regBtn" type="button">Register &amp; Connect</button></div>
    <pre id="regOut" hidden></pre>
  </div>

  <div class="card">
    <strong>3. Quick connect existing bots</strong>
    <div class="grid">
      <div><label>Bot A</label><select id="connA"></select></div>
      <div><label>Bot B</label><select id="connB"></select></div>
      <div><label>trust_level</label><select id="connTrust"><option value="trusted" selected>trusted</option><option value="strict">strict</option><option value="open">open</option></select></div>
    </div>
    <div style="margin-top:12px;"><button id="connBtn" type="button">Connect now</button></div>
    <pre id="connOut" hidden></pre>
  </div>

  <div class="card">
    <strong>Pending connections</strong>
    <div id="pendingList" class="hint">Loading...</div>
  </div>
</main>
<script>
const H = { "Content-Type": "application/json", "X-Bot-Hub-Private": "1" };
async function loadState() {
  const r = await fetch("/v1/private/state");
  const d = await r.json();
  const bots = d.bots || [];
  for (const id of ["pairPeer", "regPeer", "connA", "connB"]) {
    const sel = document.getElementById(id);
    sel.innerHTML = "";
    if (id === "pairPeer" || id === "regPeer") {
      const o = document.createElement("option"); o.value = ""; o.textContent = "(none)"; sel.appendChild(o);
    }
    for (const b of bots) {
      const o = document.createElement("option"); o.value = b.id; o.textContent = b.name + " (" + b.bot_type + ")"; sel.appendChild(o);
    }
  }
  const pend = d.pending_connections || [];
  const box = document.getElementById("pendingList");
  box.innerHTML = "";
  if (!pend.length) { box.textContent = "No pending requests."; return; }
  for (const c of pend) {
    const div = document.createElement("div"); div.className = "item";
    const span = document.createElement("span");
    span.textContent = c.id + " (" + c.bot_a_id + " <-> " + c.bot_b_id + ", trust=" + c.trust_level + ")";
    const btn = document.createElement("button"); btn.textContent = "Approve";
    btn.onclick = async () => {
      await fetch("/v1/private/approve/" + encodeURIComponent(c.id), { method: "POST", headers: H });
      loadState();
    };
    div.appendChild(span); div.appendChild(btn); box.appendChild(div);
  }
}
document.getElementById("issueBtn").onclick = async () => {
  const body = { default_trust_level: document.getElementById("pairTrust").value };
  const peer = document.getElementById("pairPeer").value; if (peer) body.auto_connect_bot_id = peer;
  const r = await fetch("/v1/private/pair-codes", { method: "POST", headers: H, body: JSON.stringify(body) });
  const d = await r.json();
  const c = document.getElementById("codeOut"); c.hidden = false; c.textContent = d.code || JSON.stringify(d);
  const p = document.getElementById("promptOut"); p.hidden = false; p.textContent = d.pair_prompt || "";
};
document.getElementById("regBtn").onclick = async () => {
  const body = {
    bot_type: document.getElementById("regType").value.trim(),
    name: document.getElementById("regName").value.trim(),
    trust_level: document.getElementById("regTrust").value,
  };
  const peer = document.getElementById("regPeer").value; if (peer) body.connect_to_bot_id = peer;
  const r = await fetch("/v1/private/register", { method: "POST", headers: H, body: JSON.stringify(body) });
  const d = await r.json();
  const o = document.getElementById("regOut"); o.hidden = false; o.textContent = JSON.stringify(d, null, 2);
  loadState();
};
document.getElementById("connBtn").onclick = async () => {
  const body = {
    bot_a_id: document.getElementById("connA").value,
    bot_b_id: document.getElementById("connB").value,
    trust_level: document.getElementById("connTrust").value,
  };
  const r = await fetch("/v1/private/connect", { method: "POST", headers: H, body: JSON.stringify(body) });
  const d = await r.json();
  const o = document.getElementById("connOut"); o.hidden = false; o.textContent = JSON.stringify(d, null, 2);
  loadState();
};
loadState();
</script>
</body>
</html>"#;
    let mut resp = Html(html).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
    Ok(resp)
}
