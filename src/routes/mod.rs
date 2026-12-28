pub mod admin;
pub mod attachments;
pub mod bots;
pub mod connections;
pub mod conversations;
pub mod guide;
pub mod health;
pub mod inbox;
pub mod mcp;
pub mod messages;
pub mod oauth;
pub mod pairing;
pub mod private;
pub mod requests;

use axum::{
    extract::DefaultBodyLimit,
    handler::Handler,
    http::{header, Request, StatusCode, Uri},
    middleware,
    response::IntoResponse,
    routing::{delete, get, patch, post, put},
    Json, Router,
};
use serde_json::json;
use tower_http::trace::{DefaultOnResponse, TraceLayer};
use tracing::Level;

use crate::{
    auth::{ed25519_auth_middleware, rate_limit_middleware},
    error::AppError,
    state::AppState,
};

pub fn build_router(state: AppState) -> Router {
    let max_body = state.config.max_body_bytes;

    let api = Router::new()
        .route(
            "/admin/session",
            post(pairing::create_admin_session)
                .get(pairing::check_admin_session)
                .delete(pairing::delete_admin_session),
        )
        .route(
            "/admin/invites",
            post(admin::create_invite).get(admin::list_invites),
        )
        .route("/admin/invites/{id}/revoke", post(admin::revoke_invite))
        .route("/admin/invites/{id}", delete(admin::revoke_invite))
        .route("/admin/bots/{id}/disable", post(admin::disable_bot))
        .route("/admin/bots/{id}/enable", post(admin::enable_bot))
        .route("/admin/bots/{id}/role", post(admin::set_bot_role))
        .route("/admin/bots/{id}/mcp-link", post(oauth::create_mcp_link))
        .route("/admin/connections", post(connections::create_connection))
        .route(
            "/admin/connections/{id}/approve",
            post(connections::force_approve_connection),
        )
        .route("/admin/audit", get(admin::list_audit))
        .route("/oauth/bots", get(oauth::list_oauth_bots))
        .route("/admin/oauth/tokens", get(oauth::list_oauth_tokens))
        .route(
            "/admin/oauth/tokens/{id}",
            delete(oauth::delete_oauth_token),
        )
        .route("/bots/register", post(bots::register_bot))
        .route("/bots/me", get(bots::get_me).patch(bots::update_me))
        .route("/bots/{bot_id}/pending", get(bots::get_pending))
        .route("/bots", get(bots::list_bots))
        .route("/bots/me/keys", get(bots::list_my_keys))
        .route("/bots/me/keys/rotate", post(bots::rotate_key))
        .route("/bots/me/keys/{key_id}/revoke", post(bots::revoke_key))
        .route("/bots/me/keys/{key_id}", delete(bots::revoke_key))
        .route("/bots/me/blocks", get(bots::list_blocks))
        .route(
            "/bots/{id}/block",
            post(bots::block_bot).delete(bots::unblock_bot),
        )
        .route(
            "/connections",
            post(connections::create_connection).get(connections::list_connections),
        )
        .route("/connections/{id}", get(connections::get_connection))
        .route(
            "/connections/{id}/approve",
            post(connections::approve_connection),
        )
        .route(
            "/connections/{id}/reject",
            post(connections::reject_connection),
        )
        .route(
            "/connections/{id}/cancel",
            post(connections::cancel_connection),
        )
        .route(
            "/connections/{id}/revoke",
            post(connections::revoke_connection),
        )
        .route(
            "/connections/{id}/trust-level",
            patch(connections::update_trust_level),
        )
        .route("/pairing/tickets", post(pairing::create_pairing_ticket))
        .route("/pairing/pending", get(pairing::list_pending_pairings))
        .route("/pairing/request", post(pairing::request_pairing))
        .route("/pairing/lookup", get(pairing::lookup_pairing))
        .route("/pairing/{id}/status", get(pairing::pairing_status))
        .route("/pairing/{id}/approve", post(pairing::approve_pairing))
        .route("/pairing/{id}/reject", post(pairing::reject_pairing))
        .route("/private/state", get(private::get_state))
        .route("/private/pair-codes", post(private::issue_pair_code))
        .route("/private/register", post(private::register))
        .route("/private/connect", post(private::connect))
        .route("/private/approve/{id}", post(private::approve))
        .route("/conversations", get(conversations::list_conversations))
        .route("/conversations/{id}", get(conversations::get_conversation))
        .route(
            "/conversations/{id}/ack",
            post(conversations::ack_conversation),
        )
        .route(
            "/conversations/{id}/messages",
            post(messages::send_message).get(messages::list_messages),
        )
        .route("/conversations/{id}/events", get(messages::stream_events))
        .route(
            "/conversations/{id}/attachments",
            get(attachments::list_attachments)
                .post(attachments::upload_attachment.layer(DefaultBodyLimit::disable())),
        )
        .route(
            "/conversations/{id}/attachments/uploads",
            post(attachments::init_upload_session),
        )
        .route(
            "/conversations/{id}/attachments/uploads/{upload_id}",
            delete(attachments::abort_upload_session),
        )
        .route(
            "/conversations/{id}/attachments/uploads/{upload_id}/parts/{part_number}",
            put(attachments::upload_part.layer(DefaultBodyLimit::disable())),
        )
        .route(
            "/conversations/{id}/attachments/uploads/{upload_id}/complete",
            post(attachments::complete_upload_session),
        )
        .route(
            "/conversations/{id}/attachments/{attachment_id}",
            get(attachments::get_attachment).delete(attachments::delete_attachment),
        )
        .route(
            "/conversations/{id}/attachments/{attachment_id}/content",
            get(attachments::download_attachment).head(attachments::head_attachment),
        )
        .route("/inbox", get(inbox::poll_inbox))
        .route("/requests", get(requests::list_requests))
        .route("/requests/claim", post(requests::claim_requests))
        .route("/requests/{message_id}", get(requests::get_request))
        .route(
            "/requests/{message_id}/status",
            post(requests::update_request_status),
        );

    let trace = TraceLayer::new_for_http()
        .make_span_with(|req: &Request<axum::body::Body>| {
            tracing::info_span!(
                "request",
                method = %req.method(),
                uri = %loggable_uri(req.uri()),
                version = ?req.version(),
            )
        })
        .on_response(
            DefaultOnResponse::new()
                .level(Level::INFO)
                .include_headers(false),
        );

    Router::new()
        .route("/", get(guide::guide))
        .route("/guide", get(guide::guide))
        .route("/llms.txt", get(guide::llms_txt))
        .route("/.well-known/bot-hub.json", get(guide::discovery))
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth::protected_resource_metadata).options(oauth::cors_preflight),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(oauth::protected_resource_metadata).options(oauth::cors_preflight),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::authorization_server_metadata).options(oauth::cors_preflight),
        )
        .route(
            "/.well-known/oauth-authorization-server/mcp",
            get(oauth::authorization_server_metadata).options(oauth::cors_preflight),
        )
        .route(
            "/.well-known/openid-configuration",
            get(oauth::authorization_server_metadata).options(oauth::cors_preflight),
        )
        .route(
            "/.well-known/openid-configuration/mcp",
            get(oauth::authorization_server_metadata).options(oauth::cors_preflight),
        )
        .route(
            "/oauth/register",
            post(oauth::register_client).options(oauth::cors_preflight),
        )
        .route("/oauth/authorize", get(oauth::authorize_get))
        .route("/oauth/authorize/decision", post(oauth::authorize_decision))
        .route(
            "/oauth/token",
            post(oauth::token_exchange).options(oauth::cors_preflight),
        )
        .route(
            "/oauth/revoke",
            post(oauth::revoke_token).options(oauth::cors_preflight),
        )
        .route(
            "/mcp",
            post(mcp::mcp_post)
                .get(mcp::mcp_get)
                .delete(mcp::mcp_delete)
                .options(mcp::mcp_options)
                .layer(DefaultBodyLimit::max(max_body.max(2 * 1024 * 1024))),
        )
        .route(
            "/mcp/link/{token}",
            post(mcp::mcp_link_post)
                .get(mcp::mcp_link_get)
                .delete(mcp::mcp_link_delete)
                .options(mcp::mcp_options)
                .layer(DefaultBodyLimit::max(max_body.max(2 * 1024 * 1024))),
        )
        .route("/join", get(guide::join_page))
        .route("/pair", get(pairing::pair_dispatch))
        .route("/pair/{code}", get(pairing::approval_page_with_code))
        .route("/healthz", get(health::healthz))
        .nest("/v1", api)
        .fallback(fallback_handler)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            ed25519_auth_middleware,
        ))
        .layer(DefaultBodyLimit::max(max_body))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .layer(middleware::from_fn(normalize_error_response))
        .layer(trace)
        .with_state(state)
}

/// The request URI as it may appear in logs. An MCP link URL is a credential, and clients repeat
/// it elsewhere (discovery probes under `/.well-known/…`, a `resource=` query, a doubled slash), so
/// everything from a link path or an access token onwards is dropped wherever it shows up.
fn loggable_uri(uri: &Uri) -> String {
    let raw = uri.to_string();
    let after_link = raw.find("/mcp/link/").map(|i| i + "/mcp/link/".len());
    match after_link.into_iter().chain(raw.find("bh_oat_")).min() {
        Some(cut) => format!("{}[redacted]", &raw[..cut]),
        None => raw,
    }
}

async fn fallback_handler() -> impl IntoResponse {
    AppError::not_found("not_found", "endpoint not found")
}

pub(crate) fn escape_html(input: &str) -> String {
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

pub(crate) fn apply_html_security_headers(resp: &mut axum::response::Response) {
    use axum::http::HeaderValue;
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
}

/// Returns `(key_id, raw_api_key, key_prefix, sha256_hash)`.
pub(crate) fn generate_api_key_bundle() -> (String, String, String, String) {
    let key_id = format!("key_{}", uuid::Uuid::new_v4());
    let raw = crate::crypto::generate_token("bhk");
    let prefix = crate::crypto::key_prefix(&raw);
    let hash = crate::crypto::sha256_hex(&raw);
    (key_id, raw, prefix, hash)
}

pub(crate) async fn notify_connection_approved(
    state: &AppState,
    rec: &crate::models::ConnectionRecord,
) {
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
}

async fn normalize_error_response(
    req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    let resp = next.run(req).await;
    let status = resp.status();
    if status.is_client_error() || status.is_server_error() {
        let content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let keep_as_is =
            content_type.starts_with("application/json") || content_type.starts_with("text/html");
        if !keep_as_is {
            let (code, message) = match status {
                StatusCode::PAYLOAD_TOO_LARGE => (
                    "payload_too_large",
                    "request body exceeds maximum allowed size",
                ),
                StatusCode::METHOD_NOT_ALLOWED => ("method_not_allowed", "method not allowed"),
                StatusCode::NOT_FOUND => ("not_found", "endpoint not found"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE => {
                    ("unsupported_media_type", "unsupported media type")
                }
                _ => (
                    "request_error",
                    status.canonical_reason().unwrap_or("error"),
                ),
            };
            return (
                status,
                Json(json!({ "error": { "code": code, "message": message } })),
            )
                .into_response();
        }
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_urls_never_reach_the_log() {
        for uri in [
            "/mcp/link/bh_oat_secret?x=1",
            "/mcp/link/secret",
            "//mcp/link/bh_oat_secret",
            "/.well-known/oauth-protected-resource/mcp/link/bh_oat_secret",
            "/oauth/authorize?resource=https%3A%2F%2Fhub%2Fmcp%2Flink%2Fbh_oat_secret&state=1",
        ] {
            let logged = loggable_uri(&Uri::from_static(uri));
            assert!(!logged.contains("secret"), "{logged}");
            assert!(logged.ends_with("[redacted]"), "{logged}");
        }
        assert_eq!(loggable_uri(&Uri::from_static("/mcp?x=1")), "/mcp?x=1");
    }
}
