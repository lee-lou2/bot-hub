//! OAuth 2.1 Authorization Server + RFC 9728 Protected Resource Metadata + RFC 7591 DCR
//! for remote MCP connectors (Claude custom connectors, ChatGPT MCP connectors, MCP Inspector).

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    auth::{AdminAuth, AdminOrSessionAuth},
    crypto::{generate_token, sha256_hex},
    error::{AppError, AppJson, AppResult},
    models::{expires_in_rfc3339, NewAuditLog},
    routes::{apply_html_security_headers, escape_html, guide::resolve_base_url},
    state::AppState,
    store::{
        CreateMcpLinkInput, CreateOAuthAuthCodeInput, CreateOAuthClientInput,
        ExchangeAuthCodeInput, ExchangeAuthCodeOutcome, RotateOAuthTokenInput,
    },
};

pub const OAUTH_SCOPE_MCP: &str = "mcp:tools";
const AUTH_CODE_TTL_SECS: i64 = 300;
const ACCESS_TOKEN_TTL_SECS: i64 = 3600;
const REFRESH_TOKEN_TTL_SECS: i64 = 90 * 86_400;
const MCP_LINK_TTL_SECS: i64 = 365 * 86_400;

pub(crate) fn apply_cors_headers(resp: &mut Response) {
    let h = resp.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, DELETE, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
        ),
    );
    h.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("Mcp-Session-Id, WWW-Authenticate"),
    );
}

pub async fn cors_preflight() -> Response {
    let mut resp = StatusCode::NO_CONTENT.into_response();
    apply_cors_headers(&mut resp);
    resp
}

pub(crate) fn mcp_resource_url(base: &str) -> String {
    format!("{}/mcp", base.trim_end_matches('/'))
}

pub(crate) fn normalize_resource(raw: Option<&str>, base: &str) -> Result<Option<String>, String> {
    let Some(r) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let clean = r.trim_end_matches('/');
    let base_clean = base.trim_end_matches('/');
    let mcp_url = mcp_resource_url(base_clean);
    if clean == mcp_url || clean == base_clean {
        Ok(Some(mcp_url))
    } else {
        Err(format!("resource must match '{mcp_url}'"))
    }
}

/// RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource` and `/mcp` suffix).
pub async fn protected_resource_metadata(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let base = resolve_base_url(&state.config, &headers);
    let mut resp = Json(json!({
        "resource": mcp_resource_url(&base),
        "authorization_servers": [base],
        "scopes_supported": [OAUTH_SCOPE_MCP],
        "bearer_methods_supported": ["header"],
    }))
    .into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    apply_cors_headers(&mut resp);
    resp
}

/// RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server` & OIDC alias).
pub async fn authorization_server_metadata(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let base = resolve_base_url(&state.config, &headers);
    let mut resp = Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "revocation_endpoint": format!("{base}/oauth/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": [OAUTH_SCOPE_MCP],
    }))
    .into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    apply_cors_headers(&mut resp);
    resp
}

fn is_valid_dns_or_ipv4_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    if host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub(crate) fn parse_authority_host_port(authority: &str) -> Result<(String, Option<u16>), String> {
    if authority.is_empty() || authority.contains('@') {
        return Err("redirect_uri must have a valid host without userinfo".to_string());
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ip_str, rest)) = after_open.split_once(']') else {
            return Err("malformed IPv6 host in redirect_uri".to_string());
        };
        if ip_str.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("invalid IPv6 address in redirect_uri".to_string());
        }
        let port = if rest.is_empty() {
            None
        } else if let Some(p_str) = rest.strip_prefix(':') {
            let p: u16 = p_str
                .parse()
                .map_err(|_| "invalid port in redirect_uri".to_string())?;
            if p == 0 {
                return Err("port must be 1..=65535".to_string());
            }
            Some(p)
        } else {
            return Err("invalid authority syntax after IPv6 host".to_string());
        };
        return Ok((format!("[{ip_str}]"), port));
    }

    let (host, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("malformed authority in redirect_uri".to_string());
        }
        let p: u16 = p_str
            .parse()
            .map_err(|_| "invalid port in redirect_uri".to_string())?;
        if p == 0 {
            return Err("port must be 1..=65535".to_string());
        }
        (h, Some(p))
    } else {
        (authority, None)
    };
    if !is_valid_dns_or_ipv4_host(host) {
        return Err("invalid host in redirect_uri".to_string());
    }
    Ok((host.to_ascii_lowercase(), port))
}

fn validate_redirect_uri(uri: &str) -> Result<String, String> {
    let s = uri.trim();
    if s.is_empty() || s.len() > 512 {
        return Err("redirect_uri must be 1..=512 characters".to_string());
    }
    if s.contains('#') || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("redirect_uri must not contain fragments or whitespace".to_string());
    }
    let (scheme, rest) = s
        .split_once("://")
        .ok_or_else(|| "redirect_uri must include scheme".to_string())?;
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    let (host, _port) = parse_authority_host_port(authority)?;
    let is_loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]");
    match scheme {
        "https" => Ok(s.to_string()),
        "http" if is_loopback => Ok(s.to_string()),
        _ => Err("redirect_uri must use https:// (or http://localhost / 127.0.0.1)".to_string()),
    }
}

fn validate_code_challenge(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if !(43..=128).contains(&s.len())
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("code_challenge must be 43..=128 base64url characters".to_string());
    }
    Ok(s.to_string())
}

/// Supported OAuth scopes for `/mcp`. Narrow unknown/empty client scopes cleanly per RFC 6749 §3.3.
fn parse_oauth_scopes(_raw: Option<&str>) -> Vec<String> {
    vec![OAUTH_SCOPE_MCP.to_string()]
}

/// Single-pass template substitution so untrusted values containing placeholder markers
/// (such as `__REQ_JSON__`) are never substituted a second time.
fn render_template(template: &str, vars: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len() + 256);
    let mut rest = template;
    while !rest.is_empty() {
        let mut earliest: Option<(usize, &str, &str)> = None;
        for &(key, val) in vars {
            if let Some(pos) = rest.find(key) {
                if earliest.is_none_or(|(best, _, _)| pos < best) {
                    earliest = Some((pos, key, val));
                }
            }
        }
        match earliest {
            Some((pos, key, val)) => {
                out.push_str(&rest[..pos]);
                out.push_str(val);
                rest = &rest[pos + key.len()..];
            }
            None => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}

fn oauth_error_response(status: StatusCode, error: &str, description: &str) -> Response {
    let mut resp = (
        status,
        Json(json!({
            "error": error,
            "error_description": description,
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    apply_cors_headers(&mut resp);
    resp
}

#[derive(Deserialize)]
pub struct RegisterClientReq {
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    pub grant_types: Option<Vec<String>>,
    pub response_types: Option<Vec<String>>,
    pub token_endpoint_auth_method: Option<String>,
}

/// RFC 7591 Dynamic Client Registration (`POST /oauth/register`).
pub async fn register_client(
    State(state): State<AppState>,
    AppJson(req): AppJson<RegisterClientReq>,
) -> Response {
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 10 {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must contain 1..=10 valid URIs",
        );
    }
    let mut redirect_uris = Vec::with_capacity(req.redirect_uris.len());
    for raw in &req.redirect_uris {
        match validate_redirect_uri(raw) {
            Ok(valid) => {
                if !redirect_uris.contains(&valid) {
                    redirect_uris.push(valid);
                }
            }
            Err(msg) => {
                return oauth_error_response(StatusCode::BAD_REQUEST, "invalid_redirect_uri", &msg);
            }
        }
    }

    let auth_method = req
        .token_endpoint_auth_method
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("none")
        .to_string();
    if !matches!(
        auth_method.as_str(),
        "none" | "client_secret_post" | "client_secret_basic"
    ) {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "token_endpoint_auth_method must be none, client_secret_post, or client_secret_basic",
        );
    }

    let grant_types = req
        .grant_types
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
            ]
        });
    if !grant_types
        .iter()
        .all(|g| g == "authorization_code" || g == "refresh_token")
    {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "grant_types may only include authorization_code and refresh_token",
        );
    }
    let response_types = req
        .response_types
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["code".to_string()]);
    if !response_types.iter().all(|r| r == "code") {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "response_types may only include code",
        );
    }

    let client_name = req
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("MCP Client")
        .chars()
        .take(120)
        .collect::<String>();

    let client_id = format!("oauthc_{}", Uuid::new_v4());
    let issued_secret = if auth_method == "none" {
        None
    } else {
        Some(generate_token("bhcs"))
    };
    let secret_hash = issued_secret.as_deref().map(sha256_hex);

    let created = match state
        .store
        .create_oauth_client(CreateOAuthClientInput {
            client_id: client_id.clone(),
            client_secret_hash: secret_hash,
            client_name: client_name.clone(),
            redirect_uris: redirect_uris.clone(),
            grant_types: grant_types.clone(),
            response_types: response_types.clone(),
            token_endpoint_auth_method: auth_method.clone(),
        })
        .await
    {
        Ok(c) => c,
        Err(err) => {
            return oauth_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                &format!("{err}"),
            );
        }
    };

    state
        .record_audit(NewAuditLog {
            actor_type: "anonymous".to_string(),
            actor_id: None,
            action: "oauth.client_registered".to_string(),
            target_type: Some("oauth_client".to_string()),
            target_id: Some(created.client_id.clone()),
            detail: Some(json!({
                "client_name": created.client_name,
                "token_endpoint_auth_method": created.token_endpoint_auth_method,
            })),
        })
        .await;

    let issued_at = chrono::Utc::now().timestamp();
    let mut body = json!({
        "client_id": created.client_id,
        "client_id_issued_at": issued_at,
        "client_name": created.client_name,
        "redirect_uris": created.redirect_uris,
        "grant_types": created.grant_types,
        "response_types": created.response_types,
        "token_endpoint_auth_method": created.token_endpoint_auth_method,
    });
    if let Some(secret) = issued_secret {
        body["client_secret"] = json!(secret);
        body["client_secret_expires_at"] = json!(0);
    }
    let mut resp = (StatusCode::CREATED, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_cors_headers(&mut resp);
    resp
}

#[derive(Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub resource: Option<String>,
}

fn render_auth_error_page(title: &str, message: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\" /><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\" /><title>{}</title><style>body{{font-family:system-ui,sans-serif;background:#0b1120;color:#e5e7eb;padding:48px 20px;}}main{{max-width:520px;margin:0 auto;background:#111827;border:1px solid #1f2937;border-radius:12px;padding:24px;}}h1{{margin:0 0 10px;font-size:1.3rem;color:#f87171;}}p{{margin:0;color:#cbd5e1;line-height:1.55;}}</style></head><body><main><h1>{}</h1><p>{}</p></main></body></html>",
        escape_html(title),
        escape_html(title),
        escape_html(message)
    );
    let mut resp = (StatusCode::BAD_REQUEST, Html(html)).into_response();
    apply_html_security_headers(&mut resp);
    resp
}

fn append_query_params(base_uri: &str, params: &[(&str, &str)]) -> String {
    let mut out = base_uri.to_string();
    let mut sep = if out.contains('?') { '&' } else { '?' };
    for (k, v) in params {
        out.push(sep);
        sep = '&';
        out.push_str(&percent_encode(k));
        out.push('=');
        out.push_str(&percent_encode(v));
    }
    out
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn escape_json_for_script(raw: &str) -> String {
    raw.replace("</", "<\\/")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// `GET /oauth/authorize` — validates OAuth 2.1 + PKCE parameters and renders the consent screen.
pub async fn authorize_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let base = resolve_base_url(&state.config, &headers);
    let Some(client_id) = q
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return render_auth_error_page(
            "Invalid OAuth request",
            "Missing required parameter: client_id",
        );
    };
    let client = match state.store.get_oauth_client(client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return render_auth_error_page(
                "Unknown OAuth client",
                "The client_id is not registered on this hub.",
            );
        }
        Err(_) => {
            return render_auth_error_page("Server error", "Unable to load OAuth client metadata.");
        }
    };
    let Some(redirect_uri) = q
        .redirect_uri
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return render_auth_error_page(
            "Invalid OAuth request",
            "Missing required parameter: redirect_uri",
        );
    };
    if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        return render_auth_error_page(
            "Invalid redirect_uri",
            "The redirect_uri does not match this client's registered callback URIs.",
        );
    }

    if q.response_type.as_deref() != Some("code") {
        return render_auth_error_page(
            "Unsupported response_type",
            "Only response_type=code is supported.",
        );
    }
    let method = q.code_challenge_method.as_deref().unwrap_or("");
    if method != "S256" {
        return render_auth_error_page(
            "PKCE S256 required",
            "code_challenge_method=S256 is required by OAuth 2.1.",
        );
    }
    let code_challenge = match q.code_challenge.as_deref().map(validate_code_challenge) {
        Some(Ok(c)) => c,
        Some(Err(msg)) => return render_auth_error_page("Invalid code_challenge", &msg),
        None => {
            return render_auth_error_page(
                "Missing code_challenge",
                "PKCE code_challenge is required.",
            )
        }
    };
    let resource = match normalize_resource(q.resource.as_deref(), &base) {
        Ok(r) => r.unwrap_or_else(|| mcp_resource_url(&base)),
        Err(msg) => return render_auth_error_page("Invalid resource", &msg),
    };
    let scopes = parse_oauth_scopes(q.scope.as_deref());
    let scope_str = scopes.join(" ");

    let req_json = serde_json::to_string(&json!({
        "client_id": client.client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "state": q.state,
        "scope": scope_str,
        "resource": resource,
    }))
    .unwrap_or_else(|_| "{}".to_string());

    let base_esc = escape_html(&base);
    let client_name_esc = escape_html(&client.client_name);
    let redirect_uri_esc = escape_html(redirect_uri);
    let resource_esc = escape_html(&resource);
    let scope_esc = escape_html(&scope_str);
    let req_json_safe = escape_json_for_script(&req_json);

    let html = render_template(
        include_str!("templates/oauth_authorize.html"),
        &[
            ("__BASE_ESC__", &base_esc),
            ("__CLIENT_NAME_ESC__", &client_name_esc),
            ("__REDIRECT_URI_ESC__", &redirect_uri_esc),
            ("__RESOURCE_ESC__", &resource_esc),
            ("__SCOPE_ESC__", &scope_esc),
            ("__REQ_JSON__", &req_json_safe),
        ],
    );

    let mut resp = Html(html).into_response();
    apply_html_security_headers(&mut resp);
    resp
}

/// `GET /v1/oauth/bots` — admin-authenticated list of active bots for the OAuth consent picker.
pub async fn list_oauth_bots(
    _auth: AdminOrSessionAuth,
    State(state): State<AppState>,
) -> AppResult<Json<Value>> {
    let bots = state.store.list_active_bots().await?;
    Ok(Json(json!({ "bots": bots })))
}

#[derive(Deserialize)]
pub struct AuthorizeDecisionReq {
    pub decision: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub state: Option<String>,
    pub scope: Option<String>,
    pub resource: Option<String>,
    pub bot_id: Option<String>,
}

/// `POST /oauth/authorize/decision` — admin session approves or denies the OAuth request.
pub async fn authorize_decision(
    auth: AdminOrSessionAuth,
    State(state): State<AppState>,
    headers: HeaderMap,
    AppJson(req): AppJson<AuthorizeDecisionReq>,
) -> AppResult<Json<Value>> {
    let base = resolve_base_url(&state.config, &headers);
    let client = state
        .store
        .get_oauth_client(req.client_id.trim())
        .await?
        .ok_or_else(|| AppError::bad_request("invalid_client", "unknown OAuth client_id"))?;
    if !client
        .redirect_uris
        .iter()
        .any(|u| u == req.redirect_uri.trim())
    {
        return Err(AppError::bad_request(
            "invalid_redirect_uri",
            "redirect_uri is not registered for this client",
        ));
    }

    if req.decision.eq_ignore_ascii_case("deny") {
        let mut params = vec![("error", "access_denied")];
        let st_ref = req.state.as_deref().unwrap_or("");
        if req.state.is_some() {
            params.push(("state", st_ref));
        }
        let redirect_to = append_query_params(req.redirect_uri.trim(), &params);
        return Ok(Json(json!({ "redirect_to": redirect_to })));
    }
    if !req.decision.eq_ignore_ascii_case("approve") {
        return Err(AppError::bad_request(
            "invalid_decision",
            "decision must be 'approve' or 'deny'",
        ));
    }
    if req.code_challenge_method != "S256" {
        return Err(AppError::bad_request(
            "invalid_request",
            "code_challenge_method must be S256",
        ));
    }
    let code_challenge = validate_code_challenge(&req.code_challenge)
        .map_err(|m| AppError::bad_request("invalid_request", m))?;
    let resource = normalize_resource(req.resource.as_deref(), &base)
        .map_err(|m| AppError::bad_request("invalid_target", m))?
        .unwrap_or_else(|| mcp_resource_url(&base));

    let bot_id = req
        .bot_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::bad_request("missing_bot_id", "select an active bot"))?;
    let bot = state
        .store
        .get_bot(bot_id)
        .await?
        .ok_or_else(|| AppError::not_found("bot_not_found", "selected bot not found"))?;
    if bot.status != "active" {
        return Err(AppError::forbidden(
            "bot_disabled",
            "selected bot is disabled",
        ));
    }

    let scopes = parse_oauth_scopes(req.scope.as_deref());
    let raw_code = generate_token("bhc");
    let code_hash = sha256_hex(&raw_code);
    state
        .store
        .create_oauth_auth_code(CreateOAuthAuthCodeInput {
            code_hash,
            client_id: client.client_id.clone(),
            bot_id: bot.id.clone(),
            redirect_uri: req.redirect_uri.trim().to_string(),
            code_challenge,
            scopes: scopes.clone(),
            resource: Some(resource.clone()),
            expires_at: expires_in_rfc3339(AUTH_CODE_TTL_SECS),
        })
        .await?;

    state
        .record_audit(NewAuditLog {
            actor_type: "admin".to_string(),
            actor_id: Some(auth.actor),
            action: "oauth.authorized".to_string(),
            target_type: Some("bot".to_string()),
            target_id: Some(bot.id.clone()),
            detail: Some(json!({
                "client_id": client.client_id,
                "client_name": client.client_name,
                "scopes": scopes,
            })),
        })
        .await;

    let mut params = vec![("code", raw_code.as_str())];
    let st_ref = req.state.as_deref().unwrap_or("");
    if req.state.is_some() {
        params.push(("state", st_ref));
    }
    let redirect_to = append_query_params(req.redirect_uri.trim(), &params);
    Ok(Json(json!({ "redirect_to": redirect_to })))
}

#[derive(Deserialize, Default)]
struct TokenParams {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    resource: Option<String>,
}

fn parse_form_or_json(headers: &HeaderMap, body: &Bytes) -> Result<TokenParams, String> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ct.starts_with("application/json") {
        return serde_json::from_slice::<TokenParams>(body)
            .map_err(|e| format!("invalid JSON body: {e}"));
    }
    let raw = std::str::from_utf8(body).map_err(|_| "invalid UTF-8 form body".to_string())?;
    let mut out = TokenParams::default();
    for pair in raw.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_form(k);
        let val = percent_decode_form(v);
        match key.as_str() {
            "grant_type" => out.grant_type = Some(val),
            "code" => out.code = Some(val),
            "redirect_uri" => out.redirect_uri = Some(val),
            "client_id" => out.client_id = Some(val),
            "client_secret" => out.client_secret = Some(val),
            "code_verifier" => out.code_verifier = Some(val),
            "refresh_token" => out.refresh_token = Some(val),
            "resource" => out.resource = Some(val),
            _ => {}
        }
    }
    Ok(out)
}

fn percent_decode_form(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn extract_basic_client_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let b64 = raw.strip_prefix("Basic ")?.trim();
    let decoded = STANDARD.decode(b64).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (id, secret) = text.split_once(':')?;
    Some((percent_decode_form(id), percent_decode_form(secret)))
}

async fn verify_client_credentials(
    state: &AppState,
    client_id: &str,
    client_secret: Option<&str>,
) -> Result<crate::models::OAuthClientRecord, Response> {
    let client = match state.store.get_oauth_client(client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return Err(oauth_error_response(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "unknown client_id",
            ));
        }
        Err(_) => {
            return Err(oauth_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "database error",
            ));
        }
    };
    if client.token_endpoint_auth_method != "none" {
        let Some(expected_hash) = client.client_secret_hash.as_deref() else {
            return Err(oauth_error_response(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "client secret missing on server",
            ));
        };
        let Some(provided) = client_secret.filter(|s| !s.is_empty()) else {
            return Err(oauth_error_response(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "client_secret is required for this client",
            ));
        };
        let provided_hash = sha256_hex(provided);
        if !bool::from(provided_hash.as_bytes().ct_eq(expected_hash.as_bytes())) {
            return Err(oauth_error_response(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "invalid client_secret",
            ));
        }
    }
    Ok(client)
}

/// `POST /oauth/token` — exchanges authorization_code (with PKCE S256) or rotates refresh_token.
pub async fn token_exchange(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let base = resolve_base_url(&state.config, &headers);
    let mut params = match parse_form_or_json(&headers, &body) {
        Ok(p) => p,
        Err(msg) => return oauth_error_response(StatusCode::BAD_REQUEST, "invalid_request", &msg),
    };
    if let Some((basic_id, basic_secret)) = extract_basic_client_auth(&headers) {
        if params.client_id.is_none() {
            params.client_id = Some(basic_id);
        }
        if params.client_secret.is_none() {
            params.client_secret = Some(basic_secret);
        }
    }

    match params.grant_type.as_deref() {
        Some("authorization_code") => {
            let Some(code) = params
                .code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return oauth_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing code",
                );
            };
            let Some(verifier) = params
                .code_verifier
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return oauth_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing PKCE code_verifier",
                );
            };
            let Some(client_id) = params
                .client_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return oauth_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing client_id",
                );
            };
            let client =
                match verify_client_credentials(&state, client_id, params.client_secret.as_deref())
                    .await
                {
                    Ok(c) => c,
                    Err(resp) => return resp,
                };

            let Some(ru) = params
                .redirect_uri
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return oauth_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing redirect_uri",
                );
            };
            let expected_resource = match normalize_resource(params.resource.as_deref(), &base) {
                Ok(r) => r,
                Err(msg) => {
                    return oauth_error_response(StatusCode::BAD_REQUEST, "invalid_target", &msg);
                }
            };

            let token_id = format!("oat_{}", Uuid::new_v4());
            let raw_access = generate_token("bh_oat");
            let raw_refresh = generate_token("bh_ort");
            let code_hash = sha256_hex(code);
            let issued = match state
                .store
                .exchange_oauth_auth_code(ExchangeAuthCodeInput {
                    code_hash,
                    client_id: client.client_id.clone(),
                    redirect_uri: ru.to_string(),
                    expected_resource,
                    pkce_verifier: verifier.to_string(),
                    new_token_id: token_id.clone(),
                    new_access_token_hash: sha256_hex(&raw_access),
                    new_refresh_token_hash: sha256_hex(&raw_refresh),
                    new_access_expires_at: expires_in_rfc3339(ACCESS_TOKEN_TTL_SECS),
                    new_refresh_expires_at: expires_in_rfc3339(REFRESH_TOKEN_TTL_SECS),
                })
                .await
            {
                Ok(ExchangeAuthCodeOutcome::Issued(tok)) => tok,
                Ok(ExchangeAuthCodeOutcome::InvalidGrant(msg)) => {
                    return oauth_error_response(StatusCode::BAD_REQUEST, "invalid_grant", msg);
                }
                Ok(ExchangeAuthCodeOutcome::InvalidTarget(msg)) => {
                    return oauth_error_response(StatusCode::BAD_REQUEST, "invalid_target", msg);
                }
                Err(_) => {
                    return oauth_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "database error",
                    );
                }
            };

            state
                .record_audit(NewAuditLog {
                    actor_type: "bot".to_string(),
                    actor_id: Some(issued.bot.id),
                    action: "oauth.token_issued".to_string(),
                    target_type: Some("oauth_token".to_string()),
                    target_id: Some(token_id),
                    detail: Some(json!({ "client_id": client.client_id })),
                })
                .await;

            let mut resp = Json(json!({
                "access_token": raw_access,
                "token_type": "Bearer",
                "expires_in": ACCESS_TOKEN_TTL_SECS,
                "refresh_token": raw_refresh,
                "scope": issued.scopes.join(" "),
            }))
            .into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp.headers_mut()
                .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
            apply_cors_headers(&mut resp);
            resp
        }
        Some("refresh_token") => {
            let Some(refresh) = params
                .refresh_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return oauth_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing refresh_token",
                );
            };
            let refresh_hash = sha256_hex(refresh);
            let token_client_id = match state
                .store
                .find_oauth_client_id_by_refresh_hash(&refresh_hash)
                .await
            {
                Ok(Some(cid)) => cid,
                Ok(None) => {
                    return oauth_error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "refresh_token is invalid, expired, or revoked",
                    );
                }
                Err(_) => {
                    return oauth_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "database error",
                    );
                }
            };
            if let Some(req_cid) = params
                .client_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if req_cid != token_client_id {
                    return oauth_error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "refresh_token does not belong to this client",
                    );
                }
            }
            // Enforce confidential client secret even if caller omitted client_id.
            let verified_client = match verify_client_credentials(
                &state,
                &token_client_id,
                params.client_secret.as_deref(),
            )
            .await
            {
                Ok(c) => c,
                Err(resp) => return resp,
            };

            let new_id = format!("oat_{}", Uuid::new_v4());
            let new_access = generate_token("bh_oat");
            let new_refresh = generate_token("bh_ort");
            let rotated = match state
                .store
                .rotate_oauth_token(RotateOAuthTokenInput {
                    old_refresh_hash: refresh_hash,
                    client_id: Some(verified_client.client_id),
                    new_id: new_id.clone(),
                    new_access_token_hash: sha256_hex(&new_access),
                    new_refresh_token_hash: sha256_hex(&new_refresh),
                    new_access_expires_at: expires_in_rfc3339(ACCESS_TOKEN_TTL_SECS),
                    new_refresh_expires_at: expires_in_rfc3339(REFRESH_TOKEN_TTL_SECS),
                })
                .await
            {
                Ok(Some(tok)) => tok,
                Ok(None) => {
                    return oauth_error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "refresh_token is invalid, expired, or revoked",
                    );
                }
                Err(_) => {
                    return oauth_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "database error",
                    );
                }
            };

            state
                .record_audit(NewAuditLog {
                    actor_type: "bot".to_string(),
                    actor_id: Some(rotated.bot.id),
                    action: "oauth.token_refreshed".to_string(),
                    target_type: Some("oauth_token".to_string()),
                    target_id: Some(new_id),
                    detail: Some(json!({ "client_id": rotated.client_id })),
                })
                .await;

            let mut resp = Json(json!({
                "access_token": new_access,
                "token_type": "Bearer",
                "expires_in": ACCESS_TOKEN_TTL_SECS,
                "refresh_token": new_refresh,
                "scope": rotated.scopes.join(" "),
            }))
            .into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp.headers_mut()
                .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
            apply_cors_headers(&mut resp);
            resp
        }
        _ => oauth_error_response(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "grant_type must be authorization_code or refresh_token",
        ),
    }
}

#[derive(Deserialize, Default)]
struct RevokeParams {
    token: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

/// `POST /oauth/revoke` — RFC 7009 token revocation.
pub async fn revoke_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut parsed = if ct.starts_with("application/json") {
        serde_json::from_slice::<RevokeParams>(&body).unwrap_or_default()
    } else {
        let raw = std::str::from_utf8(&body).unwrap_or("");
        let mut p = RevokeParams::default();
        for pair in raw.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            match percent_decode_form(k).as_str() {
                "token" => p.token = Some(percent_decode_form(v)),
                "client_id" => p.client_id = Some(percent_decode_form(v)),
                "client_secret" => p.client_secret = Some(percent_decode_form(v)),
                _ => {}
            }
        }
        p
    };
    if let Some((basic_id, basic_secret)) = extract_basic_client_auth(&headers) {
        if parsed.client_id.is_none() {
            parsed.client_id = Some(basic_id);
        }
        if parsed.client_secret.is_none() {
            parsed.client_secret = Some(basic_secret);
        }
    }
    let req_client_id = if let Some(cid) = parsed
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match verify_client_credentials(&state, cid, parsed.client_secret.as_deref()).await {
            Ok(c) => Some(c.client_id),
            Err(resp) => return resp,
        }
    } else {
        None
    };

    if let Some(tok) = parsed
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let token_hash = sha256_hex(tok);
        let owner_client_id = match state
            .store
            .find_oauth_client_id_by_token_hash(&token_hash)
            .await
        {
            Ok(cid) => cid,
            Err(_) => {
                return oauth_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "database error",
                );
            }
        };
        if let Some(owner_cid) = owner_client_id {
            // Enforce confidential client authentication even if client_id was omitted.
            if req_client_id.is_none() {
                if let Err(resp) =
                    verify_client_credentials(&state, &owner_cid, parsed.client_secret.as_deref())
                        .await
                {
                    return resp;
                }
            } else if req_client_id.as_deref() != Some(owner_cid.as_str()) {
                return oauth_error_response(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client",
                    "token does not belong to this client",
                );
            }
            if state
                .store
                .revoke_oauth_token_by_hash(&token_hash, Some(&owner_cid))
                .await
                .is_err()
            {
                return oauth_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "database error",
                );
            }
        }
    }
    let mut resp = StatusCode::OK.into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_cors_headers(&mut resp);
    resp
}

/// `POST /v1/admin/bots/{id}/mcp-link` — a secret MCP URL for clients that can neither sign in nor
/// send headers. The URL carries an MCP-only access token and is shown once.
pub async fn create_mcp_link(
    _admin: AdminAuth,
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(bot_id): Path<String>,
) -> AppResult<Response> {
    let token_id = format!("oat_{}", Uuid::new_v4());
    let token = generate_token("bh_oat");
    let expires_at = expires_in_rfc3339(MCP_LINK_TTL_SECS);
    state
        .store
        .create_mcp_link(CreateMcpLinkInput {
            client_id: format!("mcp_link_{}", Uuid::new_v4()),
            token_id: token_id.clone(),
            bot_id: bot_id.clone(),
            access_token_hash: sha256_hex(&token),
            scopes: vec![OAUTH_SCOPE_MCP.to_string()],
            expires_at: expires_at.clone(),
        })
        .await?;
    state
        .record_audit(NewAuditLog {
            actor_type: "admin".to_string(),
            actor_id: None,
            action: "oauth.mcp_link_created".to_string(),
            target_type: Some("bot".to_string()),
            target_id: Some(bot_id),
            detail: Some(json!({ "token_id": token_id })),
        })
        .await;
    let base = resolve_base_url(&state.config, &headers);
    let mut resp = (
        StatusCode::CREATED,
        Json(json!({
            "token_id": token_id,
            "url": format!("{}/mcp/link/{token}", base.trim_end_matches('/')),
            "expires_at": expires_at,
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

/// `GET /v1/admin/oauth/tokens` — inspect OAuth grants (no raw secrets).
pub async fn list_oauth_tokens(
    _auth: AdminOrSessionAuth,
    State(state): State<AppState>,
) -> AppResult<Json<Value>> {
    let tokens = state.store.list_oauth_tokens().await?;
    Ok(Json(json!({ "tokens": tokens })))
}

/// `DELETE /v1/admin/oauth/tokens/{id}` — revoke an OAuth grant by id.
pub async fn delete_oauth_token(
    auth: AdminOrSessionAuth,
    State(state): State<AppState>,
    Path(token_id): Path<String>,
) -> AppResult<Json<Value>> {
    let revoked = state.store.revoke_oauth_token_by_id(&token_id).await?;
    if !revoked {
        return Err(AppError::not_found(
            "oauth_token_not_found",
            "OAuth token not found or already revoked",
        ));
    }
    state
        .record_audit(NewAuditLog {
            actor_type: "admin".to_string(),
            actor_id: Some(auth.actor),
            action: "oauth.token_revoked".to_string(),
            target_type: Some("oauth_token".to_string()),
            target_id: Some(token_id.clone()),
            detail: None,
        })
        .await;
    Ok(Json(json!({ "revoked": true, "id": token_id })))
}
