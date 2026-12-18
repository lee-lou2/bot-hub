//! Bearer authentication extractors ([`AdminAuth`], [`BotAuth`], [`CallerAuth`])
//! and dual IP + principal rate-limiting middleware.

use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, FromRequestParts, Request},
    http::{header, request::Parts},
    middleware::Next,
    response::Response,
};

use crate::{
    crypto::{constant_time_eq_sha256, sha256_hex},
    error::{AppError, AppResult},
    models::{is_expired, BotRecord, DEFAULT_BOT_SCOPE},
    state::AppState,
};

/// Authenticated administrator principal validated against `BOT_HUB_ADMIN_TOKEN`.
#[derive(Debug, Clone)]
pub struct AdminAuth;

/// Authenticated bot principal extracted from an active, unexpired API key.
#[derive(Debug, Clone)]
pub struct BotAuth {
    pub bot: BotRecord,
    pub key_id: String,
    pub scopes: Vec<String>,
}

/// Either an administrator or a bot principal for endpoints shared by both.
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

async fn authenticate_bot(parts: &Parts, state: &AppState) -> AppResult<BotAuth> {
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
        let token = extract_bearer(&parts.headers)
            .ok_or_else(|| AppError::unauthorized("missing_token", "missing Bearer token"))?;
        if constant_time_eq_sha256(token, &state.config.admin_token) {
            return Ok(CallerAuth::Admin);
        }
        Ok(CallerAuth::Bot(Box::new(
            authenticate_bot(parts, state).await?,
        )))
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
        .map(|ci| ci.0.ip().to_string());

    let client_ip = if state.config.trust_proxy {
        req.headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(peer_ip)
            .unwrap_or_else(|| "local".to_string())
    } else {
        peer_ip.unwrap_or_else(|| "local".to_string())
    };

    // Always enforce IP bucket so rotating fake Bearer tokens cannot bypass rate limiting.
    state.rate_limiter.check(&format!("ip:{client_ip}"))?;

    if let Some(tok) = extract_bearer(req.headers()) {
        let principal_key = if constant_time_eq_sha256(tok, &state.config.admin_token) {
            "admin".to_string()
        } else {
            format!("key:{}", &sha256_hex(tok)[..16])
        };
        state.rate_limiter.check(&principal_key)?;
    }

    Ok(next.run(req).await)
}
