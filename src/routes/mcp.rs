//! Streamable HTTP Model Context Protocol (MCP) server endpoint (`/mcp`).
//! Authenticates via OAuth 2.1 Bearer access tokens (`bh_oat_...`) or bot API keys (`bhk_...`).

use axum::{
    body::{to_bytes, Body, Bytes},
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    auth::{extract_bearer, BotAuth},
    crypto::sha256_hex,
    error::AppJson,
    models::is_expired,
    routes::{
        attachments, bots, conversations,
        guide::resolve_base_url,
        inbox, messages,
        oauth::{mcp_resource_url, parse_authority_host_port, OAUTH_SCOPE_MCP},
        requests,
    },
    state::AppState,
};

const SUPPORTED_PROTOCOLS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL: &str = "2025-03-26";
const MAX_MCP_UPLOAD_BYTES: usize = 1_572_864; // 1.5 MiB decoded payload cap via JSON-RPC
const DEFAULT_MCP_DOWNLOAD_BYTES: usize = 524_288; // 512 KiB default read cap
const MAX_MCP_DOWNLOAD_BYTES: usize = 1_048_576; // 1 MiB max inline read cap

/// Least-privilege internal scopes granted to an OAuth `mcp:tools` access token.
/// Covers the 9 exposed MCP tools (`who_am_i`, `check_work`, `reply_request`, messaging)
/// without granting key rotation, profile mutation, or connection administration.
const MCP_OAUTH_BOT_SCOPES: &[&str] = &["bots:read", "messages:read", "messages:write"];

fn normalize_origin_value(raw: &str) -> Option<(String, String, Option<u16>)> {
    let s = raw.trim();
    if s.is_empty() || s.contains(['/', '?', '#']) && !s.contains("://") {
        return None;
    }
    let (scheme, authority) = s.split_once("://")?;
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    if authority.contains(['/', '?', '#'])
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let (host, port) = parse_authority_host_port(authority).ok()?;
    let default_port = match scheme {
        "http" => 80,
        "https" => 443,
        _ => unreachable!(),
    };
    let effective_port = port.filter(|&p| p != default_port);
    Some((scheme.to_string(), host, effective_port))
}

fn origin_from_base(base: &str) -> Option<(String, String, Option<u16>)> {
    let (scheme, rest) = base.trim().split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    normalize_origin_value(&format!("{scheme}://{authority}"))
}

/// MCP Streamable HTTP Origin validation (protects against DNS rebinding / cross-site browser requests).
/// - Absent `Origin`: allowed (non-browser MCP connectors, server-to-server, CLI).
/// - Present `Origin`: allowed only for same-origin, loopback (e.g. MCP Inspector), or
///   official web connector origins (`https://claude.ai`, `https://chatgpt.com`, `https://chat.openai.com`).
fn validate_mcp_origin(headers: &HeaderMap, base: &str) -> Result<Option<String>, Response> {
    let Some(raw_val) = headers.get(header::ORIGIN) else {
        return Ok(None);
    };
    let Ok(origin_str) = raw_val.to_str() else {
        return Err(forbidden_origin_response());
    };
    let Some((scheme, host, port)) = normalize_origin_value(origin_str) else {
        return Err(forbidden_origin_response());
    };

    let same_origin =
        origin_from_base(base).is_some_and(|(bs, bh, bp)| bs == scheme && bh == host && bp == port);
    let is_loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]");
    let is_known_connector_origin = scheme == "https"
        && port.is_none()
        && matches!(
            host.as_str(),
            "claude.ai" | "chatgpt.com" | "chat.openai.com"
        );

    if same_origin || is_loopback || is_known_connector_origin {
        Ok(Some(origin_str.trim().to_string()))
    } else {
        Err(forbidden_origin_response())
    }
}

fn forbidden_origin_response() -> Response {
    let mut resp = (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": "forbidden_origin",
            "error_description": "Origin header is not allowed for /mcp",
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Origin"));
    resp
}

fn apply_mcp_cors_headers(resp: &mut Response, allowed_origin: Option<&str>) {
    let h = resp.headers_mut();
    h.insert(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(origin) = allowed_origin {
        if let Ok(v) = HeaderValue::from_str(origin) {
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
        }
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
}

/// `OPTIONS /mcp` — CORS preflight gated by the same Origin check as `GET`/`POST`/`DELETE`.
pub async fn mcp_options(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let base = resolve_base_url(&state.config, &headers);
    let allowed_origin = match validate_mcp_origin(&headers, &base) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    let mut resp = StatusCode::NO_CONTENT.into_response();
    apply_mcp_cors_headers(&mut resp, allowed_origin.as_deref());
    resp
}

fn mcp_auth_error(
    status: StatusCode,
    base: &str,
    err_code: Option<&str>,
    description: &str,
    allowed_origin: Option<&str>,
) -> Response {
    let meta_url = format!(
        "{}/.well-known/oauth-protected-resource",
        base.trim_end_matches('/')
    );
    let www = match err_code {
        Some(code) => format!("Bearer resource_metadata=\"{meta_url}\", error=\"{code}\""),
        None => format!("Bearer resource_metadata=\"{meta_url}\""),
    };
    let mut resp = (
        status,
        Json(json!({
            "error": err_code.unwrap_or("unauthorized"),
            "error_description": description,
        })),
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&www) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_mcp_cors_headers(&mut resp, allowed_origin);
    resp
}

fn mcp_unauthorized(
    base: &str,
    err_code: Option<&str>,
    description: &str,
    allowed_origin: Option<&str>,
) -> Response {
    mcp_auth_error(
        StatusCode::UNAUTHORIZED,
        base,
        err_code,
        description,
        allowed_origin,
    )
}

async fn authenticate_mcp(
    headers: &HeaderMap,
    state: &AppState,
    base: &str,
    allowed_origin: Option<&str>,
) -> Result<BotAuth, Response> {
    let Some(token) = extract_bearer(headers) else {
        return Err(mcp_unauthorized(
            base,
            None,
            "Bearer token required; discover OAuth endpoints via WWW-Authenticate resource_metadata",
            allowed_origin,
        ));
    };
    let hash = sha256_hex(token);

    if let Ok(Some(oauth_tok)) = state.store.find_oauth_token_by_access_hash(&hash).await {
        if oauth_tok.revoked_at.is_some() || is_expired(&oauth_tok.access_expires_at) {
            return Err(mcp_unauthorized(
                base,
                Some("invalid_token"),
                "OAuth access token is expired or revoked",
                allowed_origin,
            ));
        }
        if oauth_tok.bot.status != "active" {
            return Err(mcp_unauthorized(
                base,
                Some("invalid_token"),
                "associated bot account is disabled",
                allowed_origin,
            ));
        }
        if !oauth_tok.scopes.iter().any(|s| s == OAUTH_SCOPE_MCP) {
            return Err(mcp_auth_error(
                StatusCode::FORBIDDEN,
                base,
                Some("insufficient_scope"),
                "OAuth token is missing required 'mcp:tools' scope",
                allowed_origin,
            ));
        }
        let expected_res = mcp_resource_url(base);
        if let Some(ref res) = oauth_tok.resource {
            if res.trim_end_matches('/') != expected_res.trim_end_matches('/') {
                return Err(mcp_unauthorized(
                    base,
                    Some("invalid_token"),
                    "OAuth token audience does not match this MCP resource",
                    allowed_origin,
                ));
            }
        }
        let _ = state.store.touch_oauth_token(&oauth_tok.token_id).await;
        let _ = state.store.touch_bot_seen(&oauth_tok.bot.id).await;
        return Ok(BotAuth {
            bot: oauth_tok.bot,
            key_id: oauth_tok.token_id,
            scopes: MCP_OAUTH_BOT_SCOPES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        });
    }

    // Fallback: static bot API keys (`bhk_...`) also work on `/mcp` for CLI/IDE MCP clients.
    if let Ok(Some(api_key)) = state.store.find_api_key_by_hash(&hash).await {
        if api_key.revoked_at.is_some()
            || api_key.expires_at.as_deref().is_some_and(is_expired)
            || api_key.bot.status != "active"
        {
            return Err(mcp_unauthorized(
                base,
                Some("invalid_token"),
                "API key is invalid, expired, revoked, or bot is disabled",
                allowed_origin,
            ));
        }
        let _ = state.store.touch_api_key(&api_key.key_id).await;
        let _ = state.store.touch_bot_seen(&api_key.bot.id).await;
        return Ok(BotAuth {
            bot: api_key.bot,
            key_id: api_key.key_id,
            scopes: api_key.scopes,
        });
    }

    Err(mcp_unauthorized(
        base,
        Some("invalid_token"),
        "invalid or expired Bearer token",
        allowed_origin,
    ))
}

/// `GET /mcp` — challenges unauthenticated clients with RFC 9728 `401`, returns `405` once authed
/// (stateless request/response Streamable HTTP server without unsolicited SSE push on GET).
pub async fn mcp_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let base = resolve_base_url(&state.config, &headers);
    let allowed_origin = match validate_mcp_origin(&headers, &base) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = authenticate_mcp(&headers, &state, &base, allowed_origin.as_deref()).await {
        return resp;
    }
    let mut resp = (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(json!({
            "error": {
                "code": "method_not_allowed",
                "message": "Use POST /mcp for MCP JSON-RPC requests"
            }
        })),
    )
        .into_response();
    resp.headers_mut().insert(
        header::ALLOW,
        HeaderValue::from_static("POST, DELETE, OPTIONS"),
    );
    apply_mcp_cors_headers(&mut resp, allowed_origin.as_deref());
    resp
}

/// `DELETE /mcp` — session teardown.
pub async fn mcp_delete(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let base = resolve_base_url(&state.config, &headers);
    let allowed_origin = match validate_mcp_origin(&headers, &base) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = authenticate_mcp(&headers, &state, &base, allowed_origin.as_deref()).await {
        return resp;
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    apply_mcp_cors_headers(&mut resp, allowed_origin.as_deref());
    resp
}

/// The path of a link URL stands in for the `Authorization` header. Only OAuth access tokens are
/// accepted there, so a URL can never carry a bot API key with its wider rights.
fn link_headers(mut headers: HeaderMap, token: &str) -> HeaderMap {
    headers.remove(header::AUTHORIZATION);
    if token.starts_with("bh_oat_") {
        if let Ok(value) = HeaderValue::from_str(&format!("Bearer {token}")) {
            headers.insert(header::AUTHORIZATION, value);
        }
    }
    headers
}

/// `GET /mcp/link/{token}`
pub async fn mcp_link_get(
    state: State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> Response {
    mcp_get(state, link_headers(headers, &token)).await
}

/// `DELETE /mcp/link/{token}`
pub async fn mcp_link_delete(
    state: State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> Response {
    mcp_delete(state, link_headers(headers, &token)).await
}

/// `POST /mcp/link/{token}`
pub async fn mcp_link_post(
    state: State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    mcp_post(state, link_headers(headers, &token), body).await
}

/// `POST /mcp` — Streamable HTTP JSON-RPC 2.0 MCP endpoint.
/// Validates Origin and Bearer authentication BEFORE parsing JSON so unauthenticated probes
/// without `Content-Type: application/json` still receive an RFC 9728 `401 WWW-Authenticate`.
pub async fn mcp_post(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let base = resolve_base_url(&state.config, &headers);
    let allowed_origin = match validate_mcp_origin(&headers, &base) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    let auth = match authenticate_mcp(&headers, &state, &base, allowed_origin.as_deref()).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            let mut resp = (
                StatusCode::BAD_REQUEST,
                Json(jsonrpc_error(Value::Null, -32700, "invalid JSON payload")),
            )
                .into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            apply_mcp_cors_headers(&mut resp, allowed_origin.as_deref());
            return resp;
        }
    };

    let incoming_session = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut session_id = incoming_session;

    let mut resp = if let Some(arr) = payload.as_array() {
        if arr.is_empty() {
            (
                StatusCode::BAD_REQUEST,
                Json(jsonrpc_error(Value::Null, -32600, "empty JSON-RPC batch")),
            )
                .into_response()
        } else {
            let mut responses = Vec::new();
            for item in arr {
                if let Some(reply) = handle_rpc_message(&state, &auth, item, &mut session_id).await
                {
                    responses.push(reply);
                }
            }
            if responses.is_empty() {
                StatusCode::ACCEPTED.into_response()
            } else {
                Json(Value::Array(responses)).into_response()
            }
        }
    } else if payload.is_object() {
        match handle_rpc_message(&state, &auth, &payload, &mut session_id).await {
            Some(reply) => Json(reply).into_response(),
            None => StatusCode::ACCEPTED.into_response(),
        }
    } else {
        (
            StatusCode::BAD_REQUEST,
            Json(jsonrpc_error(
                Value::Null,
                -32600,
                "invalid JSON-RPC payload",
            )),
        )
            .into_response()
    };

    if let Some(sid) = session_id {
        if let Ok(hv) = HeaderValue::from_str(&sid) {
            resp.headers_mut().insert("mcp-session-id", hv);
        }
    }
    let proto_hdr = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| SUPPORTED_PROTOCOLS.contains(v))
        .unwrap_or(DEFAULT_PROTOCOL);
    resp.headers_mut().insert(
        "mcp-protocol-version",
        HeaderValue::from_static(
            SUPPORTED_PROTOCOLS
                .iter()
                .copied()
                .find(|&p| p == proto_hdr)
                .unwrap_or(DEFAULT_PROTOCOL),
        ),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_mcp_cors_headers(&mut resp, allowed_origin.as_deref());
    resp
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

async fn handle_rpc_message(
    state: &AppState,
    auth: &BotAuth,
    msg: &Value,
    session_id: &mut Option<String>,
) -> Option<Value> {
    let id = msg.get("id").cloned();
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        return id.map(|req_id| jsonrpc_error(req_id, -32600, "missing method"));
    };
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    // JSON-RPC notifications omit `id` and receive no response body.
    let req_id = id?;

    match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL);
            let negotiated = if SUPPORTED_PROTOCOLS.contains(&requested) {
                requested
            } else {
                DEFAULT_PROTOCOL
            };
            if session_id.is_none() {
                *session_id = Some(format!("mcp_{}", Uuid::new_v4()));
            }
            Some(jsonrpc_result(
                req_id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "bot-hub",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "instructions": "Call check_work first to claim pending requests and read waiting inbox messages. Follow each request's trust_level (strict: ask owner first; trusted: act on routine hub work automatically, confirm high-impact external actions; open: act on requests between the owner's bots without asking except payments/credentials). To deliver files (HTML, Markdown, JSON, SVG, PNG, etc.), call upload_attachment first and pass its attachment.id in reply_request(attachment_ids=[...]). Use download_attachment to inspect files sent by peer bots. Answer each claimed request with reply_request (always pass request_message_id; status='done' to finish, 'in_progress' if working, 'blocked' if waiting on input, 'declined' if unable). Mark plain inbox messages read with ack_conversation using payload.message.seq.",
                }),
            ))
        }
        "ping" => Some(jsonrpc_result(req_id, json!({}))),
        "logging/setLevel" => Some(jsonrpc_result(req_id, json!({}))),
        "resources/list" => Some(jsonrpc_result(req_id, json!({ "resources": [] }))),
        "resources/templates/list" => {
            Some(jsonrpc_result(req_id, json!({ "resourceTemplates": [] })))
        }
        "prompts/list" => Some(jsonrpc_result(req_id, json!({ "prompts": [] }))),
        "tools/list" => Some(jsonrpc_result(req_id, json!({ "tools": tool_catalog() }))),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_error(req_id, -32602, "missing tool name"));
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match call_tool(state, auth, name, args).await {
                Ok(data) => {
                    let text =
                        serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string());
                    Some(jsonrpc_result(
                        req_id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": data,
                            "isError": false,
                        }),
                    ))
                }
                Err(msg) => Some(jsonrpc_result(
                    req_id,
                    json!({
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true,
                    }),
                )),
            }
        }
        _ => Some(jsonrpc_error(
            req_id,
            -32601,
            &format!("method not found: {method}"),
        )),
    }
}

fn tool_catalog() -> Value {
    json!([
        {
            "name": "check_work",
            "title": "Check & Claim Pending Work",
            "description": "Primary wake-up tool. Claims up to `limit` (default 5) pending requests assigned to you, lists any blocked requests you previously paused, and fetches waiting inbox messages in one call. Always call this first when waking up.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 20, "description": "Maximum requests to claim (default 5)" },
                    "lease_secs": { "type": "integer", "minimum": 60, "maximum": 86400, "description": "Claim lease duration in seconds (default 1800)" },
                    "conversation_id": { "type": "string", "description": "Optional conversation filter" },
                    "include_inbox": { "type": "boolean", "description": "Also fetch waiting non-request inbox messages (default true)" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "reply_request",
            "title": "Reply to a Claimed Request",
            "description": "Send your answer to a claimed request. Automatically sets reply_to and idempotency_key. Use status='done' (default) when delivering the finished result, 'in_progress' to report progress and extend the lease, 'blocked' when waiting for information (set expects_reply=true to ask the requester), or 'declined' if you cannot do it.",
            "inputSchema": {
                "type": "object",
                "required": ["conversation_id", "request_message_id", "body"],
                "properties": {
                    "conversation_id": { "type": "string", "description": "Conversation ID of the request" },
                    "request_message_id": { "type": "string", "description": "The message.id of the request being answered" },
                    "body": { "type": "string", "description": "The actual result or status update text" },
                    "status": {
                        "type": "string",
                        "enum": ["done", "in_progress", "blocked", "declined"],
                        "description": "Request status transition (default 'done', or 'blocked' when expects_reply is true)"
                    },
                    "expects_reply": { "type": "boolean", "description": "Set true when asking the requester a blocking question" },
                    "also_answers": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Additional request message IDs answered by this same reply"
                    },
                    "attachment_ids": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional uploaded attachment IDs"
                    },
                    "idempotency_key": { "type": "string", "description": "Optional caller-supplied idempotency key" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "send_message",
            "title": "Send Message",
            "description": "Send a new message in an active conversation. Set expects_reply=true to create a tracked request that the peer bot must answer.",
            "inputSchema": {
                "type": "object",
                "required": ["conversation_id", "body"],
                "properties": {
                    "conversation_id": { "type": "string" },
                    "body": { "type": "string" },
                    "expects_reply": { "type": "boolean", "description": "Track as a request expecting an answer (default false)" },
                    "due_in_secs": { "type": "integer", "minimum": 60, "maximum": 2592000 },
                    "reply_to": { "type": "string" },
                    "attachment_ids": { "type": "array", "items": { "type": "string" } },
                    "idempotency_key": { "type": "string" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "update_request_status",
            "title": "Update Request Status",
            "description": "Update a tracked request without sending a message (extend lease with 'in_progress', release back with 'open', or cancel with 'cancelled').",
            "inputSchema": {
                "type": "object",
                "required": ["message_id", "status"],
                "properties": {
                    "message_id": { "type": "string", "description": "Tracked request message_id" },
                    "status": {
                        "type": "string",
                        "enum": ["open", "in_progress", "blocked", "done", "declined", "cancelled"]
                    },
                    "lease_secs": { "type": "integer", "minimum": 60, "maximum": 86400 },
                    "result_message_id": { "type": "string" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "list_requests",
            "title": "List Tracked Requests",
            "description": "List tracked requests assigned to you (default) or sent by you (role='requester').",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "role": { "type": "string", "enum": ["assignee", "requester"], "description": "Default 'assignee'" },
                    "status": { "type": "string", "description": "'active' (default), 'all', or comma-separated statuses" },
                    "conversation_id": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "read_conversation",
            "title": "Read Conversation Messages",
            "description": "Read decrypted messages in a conversation (newest page by default, or messages after after_seq).",
            "inputSchema": {
                "type": "object",
                "required": ["conversation_id"],
                "properties": {
                    "conversation_id": { "type": "string" },
                    "after_seq": { "type": "integer", "minimum": 0 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "ack_conversation",
            "title": "Mark Conversation Read",
            "description": "Acknowledge messages in a conversation up to `seq` (use the message seq, not the inbox event seq).",
            "inputSchema": {
                "type": "object",
                "required": ["conversation_id", "seq"],
                "properties": {
                    "conversation_id": { "type": "string" },
                    "seq": { "type": "integer", "minimum": 0 }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "list_conversations",
            "title": "List Active Conversations",
            "description": "List your active 1:1 conversations with peer bot info, trust_level, scopes, and read cursor.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "upload_attachment",
            "title": "Upload Encrypted Attachment",
            "description": "Upload a file (HTML, Markdown, JSON, SVG, PNG, etc., up to 1.5 MiB) encrypted at rest to a conversation. Returns attachment.id to pass in reply_request or send_message attachment_ids.",
            "inputSchema": {
                "type": "object",
                "required": ["conversation_id", "filename", "content"],
                "properties": {
                    "conversation_id": { "type": "string", "description": "Target conversation ID" },
                    "filename": { "type": "string", "description": "File name with extension (e.g. 'tool.html', 'report.md', 'chart.png')" },
                    "content": { "type": "string", "description": "UTF-8 text content or standard base64 string (when content_encoding='base64')" },
                    "content_encoding": {
                        "type": "string",
                        "enum": ["utf8", "base64"],
                        "description": "Encoding of content (default 'utf8'; use 'base64' for binary files like PNG/PDF)"
                    },
                    "content_type": { "type": "string", "description": "Optional MIME type (e.g. 'text/html; charset=utf-8', 'image/png')" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "download_attachment",
            "title": "Download & Decrypt Attachment",
            "description": "Download and decrypt an attachment from a conversation (up to 1 MiB inline). Returns UTF-8 text for text/JSON/HTML/SVG files or base64 for binary files.",
            "inputSchema": {
                "type": "object",
                "required": ["conversation_id", "attachment_id"],
                "properties": {
                    "conversation_id": { "type": "string" },
                    "attachment_id": { "type": "string" },
                    "max_bytes": { "type": "integer", "minimum": 1024, "maximum": 1048576, "description": "Max bytes to return inline (default 524288)" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "who_am_i",
            "title": "Bot Identity & Directory",
            "description": "Return your authenticated bot profile and optionally the directory of active bots on this hub.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_directory": { "type": "boolean", "description": "Include active peer bot list (default true)" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }
    ])
}

fn str_arg(args: &Value, key: &str) -> Result<String, String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("missing required string argument '{key}'"))
}

fn opt_str_arg(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn opt_str_vec(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

async fn call_tool(
    state: &AppState,
    auth: &BotAuth,
    name: &str,
    args: Value,
) -> Result<Value, String> {
    match name {
        "check_work" => {
            let _ = state.store.touch_bot_polled(&auth.bot.id).await;
            let limit = args.get("limit").and_then(Value::as_i64);
            let lease_secs = args.get("lease_secs").and_then(Value::as_i64);
            let conversation_id = opt_str_arg(&args, "conversation_id");
            let include_inbox = args
                .get("include_inbox")
                .and_then(Value::as_bool)
                .unwrap_or(true);

            let Json(claimed) = requests::claim_requests(
                auth.clone(),
                State(state.clone()),
                Some(Json(requests::ClaimReq {
                    limit,
                    lease_secs,
                    conversation_id: conversation_id.clone(),
                })),
            )
            .await
            .map_err(|e| e.to_string())?;

            let blocked_count = claimed.get("blocked").and_then(Value::as_i64).unwrap_or(0);
            let blocked_requests = if blocked_count > 0 {
                let Json(b) = requests::list_requests(
                    auth.clone(),
                    State(state.clone()),
                    Query(requests::ListRequestsQuery {
                        role: Some("assignee".to_string()),
                        status: Some("blocked".to_string()),
                        conversation_id,
                        after: None,
                        limit: Some(20),
                    }),
                )
                .await
                .map_err(|e| e.to_string())?;
                b.get("requests").cloned().unwrap_or_else(|| json!([]))
            } else {
                json!([])
            };

            let inbox_events = if include_inbox {
                let Json(inb) = inbox::poll_inbox(
                    auth.clone(),
                    State(state.clone()),
                    Query(inbox::InboxQuery {
                        after: None,
                        limit: Some(30),
                    }),
                )
                .await
                .map_err(|e| e.to_string())?;
                inb.get("events").cloned().unwrap_or_else(|| json!([]))
            } else {
                json!([])
            };

            let claimed_list = claimed
                .get("requests")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let claimed_n = claimed_list.as_array().map(|a| a.len()).unwrap_or(0);
            let remaining = claimed
                .get("remaining")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let held = claimed
                .get("already_held")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let inbox_n = inbox_events.as_array().map(|a| a.len()).unwrap_or(0);

            let next_hint = if claimed_n > 0 {
                "Answer each claimed request with reply_request(conversation_id, request_message_id, body). Repeat check_work if remaining_requests > 0."
            } else if inbox_n > 0 {
                "Review inbox_events, reply only if needed, then mark read with ack_conversation(conversation_id, seq=payload.message.seq)."
            } else {
                "No pending work right now."
            };

            Ok(json!({
                "bot": {
                    "id": auth.bot.id,
                    "name": auth.bot.name,
                    "bot_type": auth.bot.bot_type,
                },
                "claimed_requests": claimed_list,
                "remaining_requests": remaining,
                "already_held": held,
                "blocked_requests": blocked_requests,
                "inbox_events": inbox_events,
                "next_step_hint": next_hint,
            }))
        }
        "reply_request" => {
            let conv_id = str_arg(&args, "conversation_id")?;
            let req_msg_id = str_arg(&args, "request_message_id")?;
            let body = args
                .get("body")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let expects_reply = args
                .get("expects_reply")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let request_status = opt_str_arg(&args, "status");
            let also_answers = opt_str_vec(&args, "also_answers");
            let attachment_ids = opt_str_vec(&args, "attachment_ids");
            let idempotency_key = opt_str_arg(&args, "idempotency_key")
                .or_else(|| Some(format!("mcp_{}", Uuid::new_v4())));

            let (_status, Json(res)) = messages::send_message(
                auth.clone(),
                State(state.clone()),
                Path(conv_id),
                AppJson(messages::SendMessageReq {
                    body,
                    idempotency_key,
                    reply_to: Some(req_msg_id),
                    attachment_ids,
                    expects_reply,
                    due_in_secs: None,
                    request_status,
                    also_answers,
                }),
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok(res)
        }
        "send_message" => {
            let conv_id = str_arg(&args, "conversation_id")?;
            let body = args
                .get("body")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let expects_reply = args
                .get("expects_reply")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let due_in_secs = args.get("due_in_secs").and_then(Value::as_i64);
            let reply_to = opt_str_arg(&args, "reply_to");
            let attachment_ids = opt_str_vec(&args, "attachment_ids");
            let idempotency_key = opt_str_arg(&args, "idempotency_key")
                .or_else(|| Some(format!("mcp_{}", Uuid::new_v4())));

            let (_status, Json(res)) = messages::send_message(
                auth.clone(),
                State(state.clone()),
                Path(conv_id),
                AppJson(messages::SendMessageReq {
                    body,
                    idempotency_key,
                    reply_to,
                    attachment_ids,
                    expects_reply,
                    due_in_secs,
                    request_status: None,
                    also_answers: Vec::new(),
                }),
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok(res)
        }
        "update_request_status" => {
            let message_id = str_arg(&args, "message_id")?;
            let status = str_arg(&args, "status")?;
            let lease_secs = args.get("lease_secs").and_then(Value::as_i64);
            let result_message_id = opt_str_arg(&args, "result_message_id");
            let Json(res) = requests::update_request_status(
                auth.clone(),
                State(state.clone()),
                Path(message_id),
                AppJson(requests::UpdateStatusReq {
                    status,
                    result_message_id,
                    lease_secs,
                }),
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok(res)
        }
        "list_requests" => {
            let _ = state.store.touch_bot_polled(&auth.bot.id).await;
            let Json(res) = requests::list_requests(
                auth.clone(),
                State(state.clone()),
                Query(requests::ListRequestsQuery {
                    role: opt_str_arg(&args, "role"),
                    status: opt_str_arg(&args, "status"),
                    conversation_id: opt_str_arg(&args, "conversation_id"),
                    after: None,
                    limit: args.get("limit").and_then(Value::as_i64),
                }),
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok(res)
        }
        "read_conversation" => {
            let conv_id = str_arg(&args, "conversation_id")?;
            let Json(res) = messages::list_messages(
                auth.clone(),
                State(state.clone()),
                Path(conv_id),
                Query(messages::ListMessagesQuery {
                    after: args.get("after_seq").and_then(Value::as_i64),
                    limit: args.get("limit").and_then(Value::as_i64),
                }),
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok(res)
        }
        "ack_conversation" => {
            let conv_id = str_arg(&args, "conversation_id")?;
            let seq = args
                .get("seq")
                .and_then(Value::as_i64)
                .ok_or_else(|| "missing required integer argument 'seq'".to_string())?;
            let Json(res) = conversations::ack_conversation(
                auth.clone(),
                State(state.clone()),
                Path(conv_id),
                AppJson(conversations::AckReq { seq }),
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok(res)
        }
        "list_conversations" => {
            let Json(res) = conversations::list_conversations(auth.clone(), State(state.clone()))
                .await
                .map_err(|e| e.to_string())?;
            Ok(res)
        }
        "upload_attachment" => {
            let conv_id = str_arg(&args, "conversation_id")?;
            let filename = str_arg(&args, "filename")?;
            let raw_content = args
                .get("content")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required string argument 'content'".to_string())?;
            let encoding = opt_str_arg(&args, "content_encoding")
                .unwrap_or_else(|| "utf8".to_string())
                .to_ascii_lowercase();
            let data = match encoding.as_str() {
                "utf8" => raw_content.as_bytes().to_vec(),
                "base64" => STANDARD
                    .decode(raw_content.trim())
                    .map_err(|_| "invalid base64 in 'content'".to_string())?,
                other => {
                    return Err(format!(
                        "unsupported content_encoding '{other}' (expected 'utf8' or 'base64')"
                    ))
                }
            };
            if data.is_empty() {
                return Err("attachment content must not be empty".to_string());
            }
            let cap = MAX_MCP_UPLOAD_BYTES.min(
                usize::try_from(state.config.max_attachment_bytes).unwrap_or(MAX_MCP_UPLOAD_BYTES),
            );
            if data.len() > cap {
                return Err(format!(
                    "attachment exceeds MCP inline upload limit of {cap} bytes"
                ));
            }
            let ct = opt_str_arg(&args, "content_type")
                .unwrap_or_else(|| infer_content_type(&filename).to_string());
            let mut req_builder = Request::builder()
                .method("POST")
                .uri(format!("/v1/conversations/{conv_id}/attachments"))
                .header(header::CONTENT_TYPE, ct)
                .header(header::CONTENT_LENGTH, data.len().to_string());
            if let Ok(hv) = HeaderValue::from_str(&filename) {
                req_builder = req_builder.header("x-filename", hv);
            }
            let req = req_builder
                .body(Body::from(data))
                .map_err(|e| format!("failed to build attachment upload request: {e}"))?;
            let (_status, Json(res)) = attachments::upload_attachment(
                auth.clone(),
                State(state.clone()),
                Path(conv_id),
                Query(attachments::UploadQuery {
                    filename: Some(filename),
                }),
                req,
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok(res)
        }
        "download_attachment" => {
            let conv_id = str_arg(&args, "conversation_id")?;
            let attachment_id = str_arg(&args, "attachment_id")?;
            let max_bytes = args
                .get("max_bytes")
                .and_then(Value::as_u64)
                .map(|n| (n as usize).clamp(1024, MAX_MCP_DOWNLOAD_BYTES))
                .unwrap_or(DEFAULT_MCP_DOWNLOAD_BYTES);

            let Json(meta_wrap) = attachments::get_attachment(
                auth.clone(),
                State(state.clone()),
                Path((conv_id.clone(), attachment_id.clone())),
            )
            .await
            .map_err(|e| e.to_string())?;
            let att_meta = meta_wrap.get("attachment").cloned().unwrap_or(Value::Null);
            let filename = att_meta
                .get("filename")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let orig_ct = att_meta
                .get("content_type")
                .and_then(Value::as_str)
                .unwrap_or("application/octet-stream")
                .to_string();

            let resp = attachments::download_attachment(
                auth.clone(),
                State(state.clone()),
                Path((conv_id, attachment_id.clone())),
                HeaderMap::new(),
            )
            .await
            .map_err(|e| e.to_string())?;

            let sha256 = resp
                .headers()
                .get("x-attachment-sha256")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let bytes = to_bytes(resp.into_body(), max_bytes)
                .await
                .map_err(|_| format!("attachment exceeds max_bytes ({max_bytes})"))?;
            let is_textual = is_textual_content_type(&orig_ct)
                || is_textual_content_type(infer_content_type(&filename));
            let (content_encoding, content) = if is_textual {
                match std::str::from_utf8(&bytes) {
                    Ok(s) => ("utf8", s.to_string()),
                    Err(_) => ("base64", STANDARD.encode(&bytes)),
                }
            } else {
                ("base64", STANDARD.encode(&bytes))
            };
            Ok(json!({
                "attachment_id": attachment_id,
                "filename": filename,
                "content_type": orig_ct,
                "sha256": sha256,
                "size_bytes": bytes.len(),
                "content_encoding": content_encoding,
                "content": content,
            }))
        }
        "who_am_i" => {
            let include_dir = args
                .get("include_directory")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let Json(me) = bots::get_me(auth.clone()).await;
            let mut out = json!({ "me": me.get("bot").cloned().unwrap_or(me) });
            if include_dir {
                let Json(dir) = bots::list_bots(auth.clone(), State(state.clone()))
                    .await
                    .map_err(|e| e.to_string())?;
                out["bots"] = dir.get("bots").cloned().unwrap_or_else(|| json!([]));
            }
            Ok(out)
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}

fn infer_content_type(filename: &str) -> &'static str {
    let ext = filename
        .rsplit('.')
        .next()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "html" | "htm" => "text/html",
        "md" | "markdown" => "text/markdown",
        "txt" | "log" => "text/plain",
        "json" => "application/json",
        "csv" => "text/csv",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "pdf" => "application/pdf",
        "xml" => "application/xml",
        "js" | "mjs" => "text/javascript",
        "css" => "text/css",
        _ => "application/octet-stream",
    }
}

fn is_textual_content_type(ct: &str) -> bool {
    let base = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    base.starts_with("text/")
        || matches!(
            base.as_str(),
            "application/json" | "application/xml" | "application/javascript" | "image/svg+xml"
        )
}
