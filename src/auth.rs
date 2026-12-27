//! Authentication extractors (`AdminAuth`, `AdminOrSessionAuth`, `ApproverOrAdminAuth`,
//! `BotAuth`, `CallerAuth`), Ed25519 request-signature middleware, and rate limiting.

use std::net::{IpAddr, SocketAddr};

use axum::{
    body::{to_bytes, Body},
    extract::{ConnectInfo, FromRequestParts, Request},
    http::{header, request::Parts, HeaderMap, Method},
    middleware::Next,
    response::Response,
};

use crate::{
    crypto::{constant_time_eq_sha256, sha256_bytes_hex, sha256_hex, verify_ed25519_signature},
    error::{AppError, AppResult},
    models::{is_expired, BotRecord, DEFAULT_BOT_SCOPE, ROLE_APPROVER},
    state::AppState,
};

pub const ADMIN_SESSION_COOKIE: &str = "bot_hub_admin_session";
const ED25519_MAX_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone)]
pub struct AdminAuth;

/// Mutating cookie requests require `X-Bot-Hub-Action: 1` for CSRF protection.
#[derive(Debug, Clone)]
pub struct AdminOrSessionAuth {
    pub actor: String,
}

#[derive(Debug, Clone)]
pub struct ApproverOrAdminAuth {
    pub actor: String,
    pub approver_bot_id: Option<String>,
    pub is_admin: bool,
}

#[derive(Debug, Clone)]
pub struct VerifiedBotSignature(pub BotRecord);

#[derive(Debug, Clone)]
pub struct ExpectedContentSha256(pub String);

#[derive(Debug, Clone)]
pub struct BotAuth {
    pub bot: BotRecord,
    pub key_id: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum CallerAuth {
    Admin,
    Bot(Box<BotAuth>),
}

impl BotAuth {
    pub fn has_scope(&self, required: &str) -> bool {
        self.scopes
            .iter()
            .any(|s| s == DEFAULT_BOT_SCOPE || s == required)
    }

    pub fn require_scope(&self, required: &str) -> AppResult<()> {
        if self.has_scope(required) {
            Ok(())
        } else {
            Err(AppError::forbidden(
                "insufficient_scope",
                format!("API key lacks required scope '{required}'"),
            ))
        }
    }
}

pub fn extract_bearer(headers: &axum::http::HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let rest = raw.strip_prefix("Bearer ")?.trim();
    if rest.is_empty() {
        None
    } else {
        Some(rest)
    }
}

impl FromRequestParts<AppState> for AdminAuth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_bearer(&parts.headers)
            .ok_or_else(|| AppError::unauthorized("missing_token", "missing Bearer token"))?;
        if !constant_time_eq_sha256(token, &state.config.admin_token) {
            return Err(AppError::unauthorized(
                "invalid_admin_token",
                "invalid admin token",
            ));
        }
        Ok(AdminAuth)
    }
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for hdr in headers.get_all(header::COOKIE) {
        let Ok(raw) = hdr.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            if k.trim() == name {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

impl FromRequestParts<AppState> for AdminOrSessionAuth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(token) = extract_bearer(&parts.headers) {
            if constant_time_eq_sha256(token, &state.config.admin_token) {
                return Ok(AdminOrSessionAuth {
                    actor: "admin:bearer".to_string(),
                });
            }
            return Err(AppError::unauthorized(
                "invalid_admin_token",
                "invalid admin token",
            ));
        }
        if let Some(raw_session) = extract_cookie(&parts.headers, ADMIN_SESSION_COOKIE) {
            if state.admin_sessions.validate(&sha256_hex(&raw_session)) {
                let is_mutating = matches!(
                    parts.method,
                    Method::POST | Method::PUT | Method::PATCH | Method::DELETE
                );
                if is_mutating && !has_header_eq(&parts.headers, "x-bot-hub-action", "1") {
                    return Err(AppError::forbidden(
                        "missing_csrf_header",
                        "include header 'X-Bot-Hub-Action: 1' for session-authenticated actions",
                    ));
                }
                return Ok(AdminOrSessionAuth {
                    actor: "admin:session".to_string(),
                });
            }
        }
        Err(AppError::unauthorized(
            "missing_admin_auth",
            "admin Bearer token or active admin session cookie is required",
        ))
    }
}

async fn require_approver_bot(parts: &Parts, state: &AppState) -> AppResult<ApproverOrAdminAuth> {
    let bot_auth = authenticate_bot(parts, state).await?;
    if bot_auth.bot.role != ROLE_APPROVER {
        return Err(AppError::forbidden(
            "approver_required",
            "bot does not have the 'approver' role",
        ));
    }
    Ok(ApproverOrAdminAuth {
        actor: format!("bot:{}", bot_auth.bot.id),
        approver_bot_id: Some(bot_auth.bot.id),
        is_admin: false,
    })
}

impl FromRequestParts<AppState> for ApproverOrAdminAuth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(token) = extract_bearer(&parts.headers) {
            if constant_time_eq_sha256(token, &state.config.admin_token) {
                return Ok(ApproverOrAdminAuth {
                    actor: "admin:bearer".to_string(),
                    approver_bot_id: None,
                    is_admin: true,
                });
            }
            return require_approver_bot(parts, state).await;
        }
        if parts.extensions.get::<VerifiedBotSignature>().is_some() {
            return require_approver_bot(parts, state).await;
        }
        match AdminOrSessionAuth::from_request_parts(parts, state).await {
            Ok(admin_sess) => Ok(ApproverOrAdminAuth {
                actor: admin_sess.actor,
                approver_bot_id: None,
                is_admin: true,
            }),
            Err(
                err @ AppError::Api {
                    code: "missing_csrf_header",
                    ..
                },
            ) => Err(err),
            Err(_) => Err(AppError::unauthorized(
                "missing_approver_auth",
                "admin token, admin session cookie, or approver bot credential is required",
            )),
        }
    }
}

async fn authenticate_bot(parts: &Parts, state: &AppState) -> AppResult<BotAuth> {
    if let Some(verified) = parts.extensions.get::<VerifiedBotSignature>() {
        if verified.0.status != "active" {
            return Err(AppError::forbidden(
                "bot_disabled",
                "bot account is disabled",
            ));
        }
        let _ = state.store.touch_bot_seen(&verified.0.id).await;
        return Ok(BotAuth {
            bot: verified.0.clone(),
            key_id: "ed25519".to_string(),
            scopes: vec![DEFAULT_BOT_SCOPE.to_string()],
        });
    }
    let token = extract_bearer(&parts.headers)
        .ok_or_else(|| AppError::unauthorized("missing_token", "missing Bearer token"))?;
    let hash = sha256_hex(token);
    let key = state
        .store
        .find_api_key_by_hash(&hash)
        .await?
        .ok_or_else(|| AppError::unauthorized("invalid_api_key", "invalid API key"))?;
    if key.revoked_at.is_some() {
        return Err(AppError::unauthorized(
            "revoked_api_key",
            "API key has been revoked",
        ));
    }
    if let Some(exp) = &key.expires_at {
        if is_expired(exp) {
            return Err(AppError::unauthorized(
                "expired_api_key",
                "API key has expired",
            ));
        }
    }
    if key.bot.status != "active" {
        return Err(AppError::forbidden(
            "bot_disabled",
            "bot account is disabled",
        ));
    }
    let _ = state.store.touch_api_key(&key.key_id).await;
    let _ = state.store.touch_bot_seen(&key.bot.id).await;
    Ok(BotAuth {
        bot: key.bot,
        key_id: key.key_id,
        scopes: key.scopes,
    })
}

impl FromRequestParts<AppState> for BotAuth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        authenticate_bot(parts, state).await
    }
}

impl FromRequestParts<AppState> for CallerAuth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(token) = extract_bearer(&parts.headers) {
            if constant_time_eq_sha256(token, &state.config.admin_token) {
                return Ok(CallerAuth::Admin);
            }
        }
        Ok(CallerAuth::Bot(Box::new(
            authenticate_bot(parts, state).await?,
        )))
    }
}

/// Uses the rightmost valid `X-Forwarded-For` entry when `trust_proxy` is enabled
/// so clients cannot spoof their IP by prepending a fake leftmost address.
pub fn resolve_client_ip(
    trust_proxy: bool,
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
) -> String {
    if trust_proxy {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(ip) = xff
                .split(',')
                .rev()
                .map(str::trim)
                .find_map(|s| s.parse::<IpAddr>().ok())
            {
                return ip.to_string();
            }
        }
    }
    peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

/// Matches loopback, Tailscale CGNAT (`100.64.0.0/10`), and Tailscale ULA (`fd7a:115c:a1e0::/48`).
pub fn is_local_or_tailnet_ip(ip_str: &str) -> bool {
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return false;
    };
    if ip.is_loopback() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 100 && (64..=127).contains(&b)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0
        }
    }
}

pub async fn rate_limit_middleware(
    axum::extract::State(state): axum::extract::State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, AppError> {
    if req.uri().path() == "/healthz" {
        return Ok(next.run(req).await);
    }

    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let client_ip = resolve_client_ip(state.config.trust_proxy, req.headers(), peer_ip);

    // Always enforce IP bucket so rotating fake Bearer tokens cannot bypass rate limiting.
    state.rate_limiter.check(&format!("ip:{client_ip}"))?;

    if let Some(tok) = extract_bearer(req.headers()) {
        let principal_key = if constant_time_eq_sha256(tok, &state.config.admin_token) {
            "admin".to_string()
        } else {
            format!("key:{}", &sha256_hex(tok)[..16])
        };
        state.rate_limiter.check(&principal_key)?;
    } else if let Some(bot_id) = read_header(req.headers(), "x-bot-id") {
        state
            .rate_limiter
            .check(&format!("sig:{}", &sha256_hex(&bot_id)[..16]))?;
    }

    Ok(next.run(req).await)
}

pub(crate) fn read_header(headers: &HeaderMap, name: &'static str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub(crate) fn has_header_eq(headers: &HeaderMap, name: &'static str, expected: &str) -> bool {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim() == expected)
        .unwrap_or(false)
}

pub(crate) fn is_streaming_media_upload(method: &Method, path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let segments: Vec<&str> = rest.split('/').collect();
    match (method, segments.as_slice()) {
        (&Method::POST, ["v1", "conversations", conv_id, "attachments"]) => !conv_id.is_empty(),
        (
            &Method::PUT,
            ["v1", "conversations", conv_id, "attachments", "uploads", upload_id, "parts", part],
        ) => !conv_id.is_empty() && !upload_id.is_empty() && !part.is_empty(),
        _ => false,
    }
}

fn parse_content_sha256(headers: &HeaderMap) -> AppResult<String> {
    let raw = read_header(headers, "x-bot-content-sha256").ok_or_else(|| {
        AppError::unauthorized(
            "missing_signature_header",
            "streaming media uploads signed with Ed25519 require X-Bot-Content-Sha256",
        )
    })?;
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::unauthorized(
            "invalid_content_sha256",
            "X-Bot-Content-Sha256 must be 64 hexadecimal characters",
        ));
    }
    Ok(raw.to_ascii_lowercase())
}

/// Canonical Ed25519 string: `"{METHOD}\n{PATH_AND_QUERY}\n{TIMESTAMP}\n{NONCE}\n{SHA256_BODY_HEX}"`.
/// Streaming media upload routes bypass body buffering and sign `X-Bot-Content-Sha256` instead.
pub async fn ed25519_auth_middleware(
    axum::extract::State(state): axum::extract::State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, AppError> {
    if req.headers().contains_key(header::AUTHORIZATION) {
        return Ok(next.run(req).await);
    }
    let has_id = req.headers().contains_key("x-bot-id");
    let has_sig = req.headers().contains_key("x-bot-signature");
    if !has_id && !has_sig {
        return Ok(next.run(req).await);
    }
    let (mut parts, body) = req.into_parts();
    let bot_id = read_header(&parts.headers, "x-bot-id")
        .ok_or_else(|| AppError::unauthorized("missing_signature_header", "missing X-Bot-Id"))?;
    let signature = read_header(&parts.headers, "x-bot-signature").ok_or_else(|| {
        AppError::unauthorized("missing_signature_header", "missing X-Bot-Signature")
    })?;
    let ts_raw = read_header(&parts.headers, "x-bot-timestamp").ok_or_else(|| {
        AppError::unauthorized("missing_signature_header", "missing X-Bot-Timestamp")
    })?;
    let nonce = read_header(&parts.headers, "x-bot-nonce")
        .ok_or_else(|| AppError::unauthorized("missing_signature_header", "missing X-Bot-Nonce"))?;

    let ts: i64 = ts_raw.parse().map_err(|_| {
        AppError::unauthorized(
            "invalid_timestamp",
            "X-Bot-Timestamp must be Unix epoch seconds",
        )
    })?;
    let now = chrono::Utc::now().timestamp();
    if (now - ts).abs() > ED25519_MAX_SKEW_SECS {
        return Err(AppError::unauthorized(
            "timestamp_out_of_range",
            "X-Bot-Timestamp is outside the allowed +/- 300s window",
        ));
    }
    if !(16..=128).contains(&nonce.len()) || !nonce.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(AppError::unauthorized(
            "invalid_nonce",
            "X-Bot-Nonce must be 16..=128 printable ASCII characters",
        ));
    }

    let (body_hash, expected_sha256, rebuilt_body) =
        if is_streaming_media_upload(&parts.method, parts.uri.path()) {
            let content_sha256 = parse_content_sha256(&parts.headers)?;
            (content_sha256.clone(), Some(content_sha256), body)
        } else {
            let bytes = to_bytes(body, state.config.max_body_bytes)
                .await
                .map_err(|_| {
                    AppError::payload_too_large("request body exceeds maximum allowed size")
                })?;
            let hash = sha256_bytes_hex(&bytes);
            (hash, None, Body::from(bytes))
        };

    let bot = state
        .store
        .get_bot(&bot_id)
        .await?
        .ok_or_else(|| AppError::unauthorized("invalid_signature", "invalid bot signature"))?;
    let Some(ref public_key) = bot.public_key else {
        return Err(AppError::unauthorized(
            "no_public_key",
            "bot does not have an Ed25519 public key registered",
        ));
    };

    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| parts.uri.path());
    let canonical = format!(
        "{}\n{}\n{}\n{}\n{}",
        parts.method.as_str(),
        path_and_query,
        ts_raw,
        nonce,
        body_hash
    );

    if !verify_ed25519_signature(public_key, canonical.as_bytes(), &signature) {
        return Err(AppError::unauthorized(
            "invalid_signature",
            "invalid Ed25519 request signature",
        ));
    }
    if bot.status != "active" {
        return Err(AppError::forbidden(
            "bot_disabled",
            "bot account is disabled",
        ));
    }
    if !state.nonces.check_and_insert(format!("{bot_id}:{nonce}")) {
        return Err(AppError::unauthorized(
            "replay_detected",
            "X-Bot-Nonce has already been used",
        ));
    }

    parts.extensions.insert(VerifiedBotSignature(bot));
    if let Some(sha) = expected_sha256 {
        parts.extensions.insert(ExpectedContentSha256(sha));
    }
    let rebuilt = Request::from_parts(parts, rebuilt_body);
    Ok(next.run(rebuilt).await)
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn streaming_media_upload_matches_exact_routes() {
        assert!(is_streaming_media_upload(
            &Method::POST,
            "/v1/conversations/c1/attachments"
        ));
        assert!(is_streaming_media_upload(
            &Method::PUT,
            "/v1/conversations/c1/attachments/uploads/u1/parts/1"
        ));
    }

    #[test]
    fn streaming_media_upload_rejects_other_paths_and_methods() {
        let rejected = [
            (Method::POST, "/v1/conversations/c1/messages"),
            (Method::GET, "/v1/conversations/c1/attachments"),
            (Method::PUT, "/v1/conversations/c1/attachments"),
            (Method::DELETE, "/v1/conversations/c1/attachments/att_1"),
            (
                Method::GET,
                "/v1/conversations/c1/attachments/att_1/content",
            ),
            (Method::POST, "/v1/conversations/c1/attachments/uploads"),
            (
                Method::POST,
                "/v1/conversations/c1/attachments/uploads/u1/parts/1",
            ),
            (
                Method::POST,
                "/v1/conversations/c1/attachments/uploads/u1/complete",
            ),
            (
                Method::DELETE,
                "/v1/conversations/c1/attachments/uploads/u1",
            ),
            (Method::POST, "/v1/conversations//attachments"),
            (Method::POST, "/v1/conversations/c1/attachments/"),
            (Method::POST, "/v1/conversations/c1/attachments/extra"),
            (Method::POST, "//v1/conversations/c1/attachments"),
            (Method::POST, "v1/conversations/c1/attachments"),
            (
                Method::PUT,
                "/v1/conversations//attachments/uploads/u1/parts/1",
            ),
            (
                Method::PUT,
                "/v1/conversations/c1/attachments/uploads//parts/1",
            ),
            (
                Method::PUT,
                "/v1/conversations/c1/attachments/uploads/u1/parts/",
            ),
            (
                Method::PUT,
                "/v1/conversations/c1/attachments/uploads/u1/parts/1/",
            ),
            (
                Method::PUT,
                "/v1/conversations/c1/attachments/uploads/u1/parts/1/extra",
            ),
        ];
        for (method, path) in rejected {
            assert!(
                !is_streaming_media_upload(&method, path),
                "expected rejection for {method} {path}"
            );
        }
    }

    #[test]
    fn parse_content_sha256_validates_and_lowercases() {
        let empty = HeaderMap::new();
        assert!(matches!(
            parse_content_sha256(&empty),
            Err(AppError::Api {
                code: "missing_signature_header",
                ..
            })
        ));

        let mut bad = HeaderMap::new();
        bad.insert("x-bot-content-sha256", HeaderValue::from_static("abcd"));
        assert!(matches!(
            parse_content_sha256(&bad),
            Err(AppError::Api {
                code: "invalid_content_sha256",
                ..
            })
        ));

        let mut non_hex = HeaderMap::new();
        non_hex.insert(
            "x-bot-content-sha256",
            HeaderValue::from_static(
                "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            ),
        );
        assert!(matches!(
            parse_content_sha256(&non_hex),
            Err(AppError::Api {
                code: "invalid_content_sha256",
                ..
            })
        ));

        let upper = "A0B1C2D3".repeat(8);
        let mut ok = HeaderMap::new();
        ok.insert(
            "x-bot-content-sha256",
            HeaderValue::from_str(&upper).unwrap(),
        );
        assert_eq!(
            parse_content_sha256(&ok).unwrap(),
            upper.to_ascii_lowercase()
        );
    }
}
