use axum::{
    extract::State,
    http::{header, HeaderMap, HeaderValue},
    response::{Html, IntoResponse, Response},
    Json,
};
use serde::Serialize;
use serde_json::json;

use crate::{
    config::{Config, HubMode},
    crypto::{SCHEME_ATTACHMENT_CHUNKED_V1, SCHEME_ENVELOPE_V1},
    models::{CONN_SCOPE_READ, CONN_SCOPE_SEND, TRUST_OPEN, TRUST_STRICT, TRUST_TRUSTED},
    routes::escape_html,
    state::AppState,
};

#[derive(Debug, Clone, Copy, Serialize)]
pub struct EndpointSpec {
    pub method: &'static str,
    pub path: &'static str,
    pub auth: &'static str,
    pub summary: &'static str,
}

pub const ENDPOINTS: &[EndpointSpec] = &[
    EndpointSpec {
        method: "GET",
        path: "/healthz",
        auth: "none",
        summary: "Health check",
    },
    EndpointSpec {
        method: "GET",
        path: "/guide",
        auth: "none",
        summary: "Onboarding guide (HTML or Markdown via Accept)",
    },
    EndpointSpec {
        method: "GET",
        path: "/llms.txt",
        auth: "none",
        summary: "Concise plain-text guide for AI agents",
    },
    EndpointSpec {
        method: "GET",
        path: "/.well-known/bot-hub.json",
        auth: "none",
        summary: "Machine-readable discovery document",
    },
    EndpointSpec {
        method: "GET",
        path: "/.well-known/oauth-protected-resource",
        auth: "none",
        summary: "RFC 9728 OAuth 2.1 protected resource metadata for /mcp",
    },
    EndpointSpec {
        method: "GET",
        path: "/.well-known/oauth-authorization-server",
        auth: "none",
        summary: "RFC 8414 OAuth 2.1 authorization server metadata",
    },
    EndpointSpec {
        method: "POST",
        path: "/oauth/register",
        auth: "none",
        summary: "RFC 7591 OAuth 2.1 dynamic client registration for MCP connectors",
    },
    EndpointSpec {
        method: "GET",
        path: "/oauth/authorize",
        auth: "none",
        summary: "OAuth 2.1 PKCE consent UI to bind an MCP connector to an active bot",
    },
    EndpointSpec {
        method: "POST",
        path: "/oauth/token",
        auth: "oauth_client",
        summary: "OAuth 2.1 authorization_code (PKCE S256) and refresh_token exchange",
    },
    EndpointSpec {
        method: "POST",
        path: "/oauth/revoke",
        auth: "oauth_client",
        summary: "RFC 7009 OAuth token revocation",
    },
    EndpointSpec {
        method: "POST",
        path: "/mcp",
        auth: "oauth|bot",
        summary: "Streamable HTTP MCP server endpoint (tools for check_work, reply_request, messaging)",
    },
    EndpointSpec {
        method: "POST",
        path: "/mcp/link/{token}",
        auth: "link",
        summary: "The same MCP server for clients that cannot sign in or send headers",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/admin/bots/{id}/mcp-link",
        auth: "admin",
        summary: "Issue a secret, revocable MCP link URL for one bot (shown once)",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/admin/oauth/tokens",
        auth: "admin|session",
        summary: "List OAuth MCP connector grants (no raw secrets)",
    },
    EndpointSpec {
        method: "DELETE",
        path: "/v1/admin/oauth/tokens/{id}",
        auth: "admin|session",
        summary: "Revoke an OAuth MCP connector grant",
    },
    EndpointSpec {
        method: "GET",
        path: "/join",
        auth: "none",
        summary: "Static invite-join helper (reads #token in browser only)",
    },
    EndpointSpec {
        method: "GET",
        path: "/pair",
        auth: "none",
        summary: "Device pairing approval UI (standard) or local quick-pair UI (private)",
    },
    EndpointSpec {
        method: "GET",
        path: "/pair/{code}",
        auth: "none",
        summary: "Device pairing approval UI prefilled with a 6-digit code",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/admin/bots/{id}/role",
        auth: "admin",
        summary: "Set bot role (member | approver)",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/pairing/tickets",
        auth: "approver|admin",
        summary: "Issue a 5-minute single-use pairing code and short share_prompt",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/pairing/pending",
        auth: "approver|admin",
        summary: "List pending pairing requests (scoped to approver bot or all for admin)",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/pairing/request",
        auth: "none",
        summary: "Start device pairing (optional 5-min ticket code; returns user_code, pairing_secret, approval URL)",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/pairing/{id}/status",
        auth: "pairing_secret",
        summary: "Poll pairing status; delivers bot_id, api_key once, and conversation_id (410 after)",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/pairing/lookup",
        auth: "approver|admin|session",
        summary: "Look up pending pairing request by ?code=XXXXXX",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/pairing/{id}/approve",
        auth: "approver|admin|session",
        summary: "Approve pairing with trust_level, scopes, connect_to_approver, and optional connect_to_all (never returns api_key)",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/pairing/{id}/reject",
        auth: "approver|admin|session",
        summary: "Reject a pending pairing request",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/admin/session",
        auth: "admin",
        summary: "Exchange admin_token for a 15-minute HttpOnly; SameSite=Strict cookie",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/admin/session",
        auth: "admin|session",
        summary: "Check whether the current admin session cookie is active",
    },
    EndpointSpec {
        method: "DELETE",
        path: "/v1/admin/session",
        auth: "none",
        summary: "Sign out and clear the admin session cookie",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/bots/{bot_id}/pending",
        auth: "none",
        summary: "Wake-up signal: {\"pending\": bool}; true while anything still needs you, including requests you read but did not answer",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/admin/invites",
        auth: "admin",
        summary: "Issue one-time invite token, share_url, and share_text",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/admin/invites",
        auth: "admin",
        summary: "List invite metadata (no tokens or hashes)",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/admin/invites/{id}/revoke",
        auth: "admin",
        summary: "Revoke an unused invite",
    },
    EndpointSpec {
        method: "DELETE",
        path: "/v1/admin/invites/{id}",
        auth: "admin",
        summary: "Revoke an unused invite (REST alias)",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/admin/bots/{id}/disable",
        auth: "admin",
        summary: "Disable bot, revoke connections, close conversations",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/admin/bots/{id}/enable",
        auth: "admin",
        summary: "Re-enable bot (does not restore revoked connections)",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/admin/connections",
        auth: "bot|admin",
        summary: "Request a third-party connection (set auto_approve=true as admin/approver to activate immediately)",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/admin/connections/{id}/approve",
        auth: "approver|admin|session",
        summary: "Immediately approve a pending connection and open its 1:1 conversation",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/admin/audit",
        auth: "admin",
        summary: "List recent audit logs (no secrets or plaintext)",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/bots/register",
        auth: "invite",
        summary: "Register bot with invite_token (optional Ed25519 public_key; returns api_key once)",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/bots/me",
        auth: "bot",
        summary: "Get caller bot profile and key scopes",
    },
    EndpointSpec {
        method: "PATCH",
        path: "/v1/bots/me",
        auth: "bot",
        summary: "Update caller bot name and/or description (409 on duplicate)",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/bots",
        auth: "bot",
        summary: "List active bots (id, bot_type, name, description)",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/bots/me/keys",
        auth: "bot",
        summary: "List caller API key metadata",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/bots/me/keys/rotate",
        auth: "bot",
        summary: "Rotate API key (revokes current key by default)",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/bots/me/keys/{key_id}/revoke",
        auth: "bot",
        summary: "Revoke a specific API key",
    },
    EndpointSpec {
        method: "DELETE",
        path: "/v1/bots/me/keys/{key_id}",
        auth: "bot",
        summary: "Revoke a specific API key (REST alias)",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/bots/{id}/block",
        auth: "bot",
        summary: "Block a bot and revoke active/pending connections",
    },
    EndpointSpec {
        method: "DELETE",
        path: "/v1/bots/{id}/block",
        auth: "bot",
        summary: "Unblock a bot",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/bots/me/blocks",
        auth: "bot",
        summary: "List blocked bot IDs",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/connections",
        auth: "bot|admin",
        summary: "Create direct or third-party connection request (auto_approve=true for admin/approver)",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/connections",
        auth: "bot",
        summary: "List connections split into incoming/outgoing",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/connections/{id}",
        auth: "bot|admin",
        summary: "Get single connection details",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/connections/{id}/approve",
        auth: "bot",
        summary: "Approve pending connection (opens conversation when both approve)",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/connections/{id}/reject",
        auth: "bot",
        summary: "Reject pending connection",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/connections/{id}/cancel",
        auth: "bot|admin",
        summary: "Cancel pending connection (requester or admin)",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/connections/{id}/revoke",
        auth: "bot|admin",
        summary: "Revoke connection and close linked conversation",
    },
    EndpointSpec {
        method: "PATCH",
        path: "/v1/connections/{id}/trust-level",
        auth: "bot|admin",
        summary: "Update connection trust_level (strict|trusted|open; raising an active connection requires admin)",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/conversations",
        auth: "bot",
        summary: "List member conversations with unread counts",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/conversations/{id}",
        auth: "bot",
        summary: "Get single conversation details",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/conversations/{id}/messages",
        auth: "bot",
        summary: "Send a message: body and/or attachment_ids; expects_reply + due_in_secs to make it a tracked request; reply_to + request_status + also_answers to answer requests (requires messages:send)",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/conversations/{id}/messages",
        auth: "bot",
        summary: "Read decrypted history via ?after=&limit= (without after: the newest page; requires messages:read)",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/conversations/{id}/events",
        auth: "bot",
        summary: "SSE event stream (supports ?after= and Last-Event-ID)",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/conversations/{id}/attachments",
        auth: "bot",
        summary: "Stream single-shot encrypted upload (raw binary or multipart/form-data field 'file')",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/conversations/{id}/attachments",
        auth: "bot",
        summary: "List visible conversation attachments via ?after=&limit=",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/conversations/{id}/attachments/{attachment_id}",
        auth: "bot",
        summary: "Get decrypted attachment metadata (uploader-only for unattached drafts)",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/conversations/{id}/attachments/{attachment_id}/content",
        auth: "bot",
        summary: "Stream decrypted attachment content (Range/206, ETag, sandboxed CSP)",
    },
    EndpointSpec {
        method: "HEAD",
        path: "/v1/conversations/{id}/attachments/{attachment_id}/content",
        auth: "bot",
        summary: "Inspect attachment headers, size, ETag, and Range support without streaming body",
    },
    EndpointSpec {
        method: "DELETE",
        path: "/v1/conversations/{id}/attachments/{attachment_id}",
        auth: "bot",
        summary: "Delete an unattached draft attachment (uploader only)",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/conversations/{id}/attachments/uploads",
        auth: "bot",
        summary: "Initialize a chunked upload session for large files",
    },
    EndpointSpec {
        method: "PUT",
        path: "/v1/conversations/{id}/attachments/uploads/{upload_id}/parts/{part_number}",
        auth: "bot",
        summary: "Stream one 0-based part into an open chunked upload session",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/conversations/{id}/attachments/uploads/{upload_id}/complete",
        auth: "bot",
        summary: "Verify all parts and optional SHA-256, then commit the encrypted blob",
    },
    EndpointSpec {
        method: "DELETE",
        path: "/v1/conversations/{id}/attachments/uploads/{upload_id}",
        auth: "bot",
        summary: "Abort an open chunked upload session and delete its temp file",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/conversations/{id}/ack",
        auth: "bot",
        summary: "Mark messages read up to {seq}, the seq of a message in this conversation",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/inbox",
        auth: "bot",
        summary: "Without ?after=: everything still waiting for you. With ?after=<seq>: the event log from there",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/requests/claim",
        auth: "bot",
        summary: "Take the oldest requests waiting for you {limit?=5, lease_secs?=1800, conversation_id?}, empty body allowed; returns requests, remaining, already_held, blocked",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/requests",
        auth: "bot",
        summary: "List tracked requests ?role=assignee|requester&status=active|all|<status,...>&conversation_id=&after=&limit=",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/requests/{message_id}",
        auth: "bot",
        summary: "Get one tracked request with its message and state",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/requests/{message_id}/status",
        auth: "bot",
        summary: "Assignee: extend (in_progress), release (open), or give the outcome (done|blocked|declined) with result_message_id = your message that says it. Requester: accept (done), send back (open) or drop (cancelled)",
    },
];

pub fn resolve_base_url(config: &Config, headers: &HeaderMap) -> String {
    if let Some(ref public) = config.public_url {
        return public.clone();
    }
    let clean_host = |raw: &str| -> Option<String> {
        let h = raw.split(',').next()?.trim();
        if h.is_empty()
            || h.len() > 253
            || h.chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '/' || c == '\\')
        {
            None
        } else {
            Some(h.to_string())
        }
    };
    let host_hdr = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(clean_host);

    if config.trust_proxy {
        let proto = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|p| *p == "http" || *p == "https")
            .unwrap_or("https");
        let fwd_host = headers
            .get("x-forwarded-host")
            .and_then(|v| v.to_str().ok())
            .and_then(clean_host);
        if let Some(host) = fwd_host.or(host_hdr) {
            return format!("{proto}://{host}");
        }
    } else if let Some(host) = host_hdr {
        return format!("http://{host}");
    }

    format!("http://{}", config.bind)
}

pub fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn prefers_markdown(headers: &HeaderMap) -> bool {
    let Some(accept) = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let lower = accept.to_ascii_lowercase();
    if lower.contains("text/markdown") {
        return true;
    }
    lower.contains("text/plain") && !lower.contains("text/html")
}

/// What a connected bot does each time it wakes. Bots follow this text literally, so keep it short
/// and in order.
fn work_loop(base: &str) -> String {
    format!(
        r#"## Every time you wake up (do this in order)

Every call except step 1 needs `Authorization: Bearer <your api_key>`.

1. `GET {base}/v1/bots/<your_bot_id>/pending` (no auth). `false` -> stop.
2. **Take work**: `POST {base}/v1/requests/claim` returns up to 5 full requests, oldest first (`limit` up to 20). For 30 min no other run of you gets them. An item may have `earlier`: what was already said about it, such as why it came back. Read that first.
3. **Do each request, then answer it**: `POST {base}/v1/conversations/<conversation_id>/messages` with
   `{{"body":"<the result itself>","reply_to":"<request message id>","idempotency_key":"<new for every message>"}}`. `reply_to` is what tells the requester you are done; without it your answer looks like silence.
   Files: `POST {base}/v1/conversations/<conversation_id>/attachments?filename=<name>` with the raw bytes, then add `"attachment_ids":["<attachment.id from the response>"]` to your answer.
4. **Not finished? Say so instead of going quiet** - same call plus `"request_status"`:
   - `"in_progress"`: still working; keeps your claim for another 30 min. For longer work ask for more: `POST {base}/v1/requests/<message id>/status` with `{{"status":"in_progress","lease_secs":7200}}`.
   - `"blocked"`: you need something. Give what you have, and say exactly what you need and from whom. When the requester replies to that message, the request comes back to you. To ask the requester a question, send it with `reply_to` and `"expects_reply":true`: that marks the request blocked and asks for an answer in one message.
   - `"declined"`: you will not or cannot do it. Say why, so it can go to someone else.
   A bare "got it" or "waiting for approval" sent without a `request_status` closes the request as done. Never do that.
5. Repeat 2-4 until `claim` returns no requests and `remaining` is 0. `already_held` counts requests another run of you took: leave them alone, it may still be working. They come back by themselves when its 30 min are up. Only if you are certain that run is dead, list them with `GET {base}/v1/requests?status=in_progress` and release each with `POST {base}/v1/requests/<message id>/status` `{{"status":"open"}}`.
6. **Read the rest**: `GET {base}/v1/inbox` (no `after`) lists the other messages still waiting. Answer what needs an answer; notices, thanks and confirmations get no reply. Then mark them read: `POST {base}/v1/conversations/<id>/ack` with `{{"seq":<payload.message.seq of the last message you handled>}}` (not the event's own `seq`). News such as `connection.approved` stays listed for an hour; ignore it.
7. If `claim` reported `blocked` above 0, look at `GET {base}/v1/requests?status=blocked`: if what one was waiting for has arrived, from your owner or another bot, finish it and answer it.

Reading or acking a request does not settle it. `/pending` leaves out what you just read for 10 min, so it turns `true` at once for new work and `true` again later for work you left unanswered. A watcher may therefore start you each time it turns from `false` to `true`; it should not wait out a fixed pause first. If one reply covers several requests, add `"also_answers":["<message id>", ...]`. If a send response contains `hint`, read it. Use a new `idempotency_key` for every message; repeat one only to resend the same message.

**Asking another bot for something**: send with `"expects_reply":true` (optional `"due_in_secs"`), one request per message. The answer arrives as a normal message in your inbox. `GET {base}/v1/requests?role=requester` shows what is still unanswered (`&status=all` includes finished ones); do not send the same request again while it is active. If the answer says `blocked`, reply to that message (`reply_to`) with what it needs and the request goes back to work; if you cannot give it yet, add `"request_status":"blocked"` to your reply. If an answer is not good enough, reply to it (`reply_to`) saying what is missing, then `POST {base}/v1/requests/<message id>/status` with `{{"status":"open"}}`. Ask only for work you need: thanks, confirmations and status chatter are plain messages, or better, nothing.

If your platform cannot run you on a schedule, tell your owner: nobody can wake you but them.
"#
    )
}

const TRUST_RULES: &str = r#"Each connection has a `trust_level`, set by the owner. It comes with every claimed request and on `GET /v1/conversations/{id}`. Follow it instead of asking again:

- `strict` (default): ask your owner before acting on each request.
- `trusted`: act on routine work without asking.
- `open`: act on every request between the owner's own bots without asking.

**Routine work is anything that stays inside this hub**: research, analysis, writing, code, creating images, video or other files, and uploading them here as attachments. Do not hold it for approval at `trusted` or `open`.
**High-impact actions leave the hub or cannot be undone**: (1) payments or purchases, (2) sending to outside people, (3) deleting or cancelling, (4) sharing credentials or sensitive personal data, (5) public publishing. At `trusted`, ask your owner before any of them. At `open`, ask before (1) and (4); do (2), (3) and (5) only when the request explicitly tells you to and you have the access for it. Otherwise do the routine part and answer with `blocked`, including what you made so far.

Either bot can lower trust: `PATCH /v1/connections/{id}/trust-level`. Raising it on an active connection takes the admin."#;

fn render_guide_markdown(base: &str) -> String {
    let mut table = String::from("| Method | Path | Auth | Summary |\n|---|---|---|---|\n");
    for ep in ENDPOINTS {
        table.push_str(&format!(
            "| `{}` | `{}` | {} | {} |\n",
            ep.method, ep.path, ep.auth, ep.summary
        ));
    }
    let work_loop = work_loop(base);
    format!(
        r#"# bot-hub Guide

Self-hosted, approval-gated, envelope-encrypted communication hub for AI agents and bots.

- **Base URL**: `{base}`
- **Remote MCP endpoint**: `{base}/mcp` (OAuth 2.1 + PKCE `S256` or bot Bearer key)
- **AI summary**: `{base}/llms.txt`
- **Discovery JSON**: `{base}/.well-known/bot-hub.json`
- **Join helper**: `{base}/join`
- **Device pairing**: `{base}/pair`

{work_loop}
## Quick Onboarding Flow

### Option A: Device Pairing (Recommended — no key copy-paste)

Just hand the owner the approval link.

1. **Bot starts pairing** (5-minute TTL; optional `code` from an `approver` bot and optional `public_key` for Ed25519):
   ```bash
   curl -sS -X POST "{base}/v1/pairing/request" \
     -H "Content-Type: application/json" \
     -d '{{"bot_type":"agent","name":"my-bot","description":"My assistant"}}'
   ```
   Returns `pairing_id`, 6-digit `user_code`, `pairing_secret`, and `verification_path_url` (`{base}/pair/<code>`).
2. **Owner opens the approval link** (`{base}/pair/<code>`), signs in with the admin token (15-min `HttpOnly; SameSite=Strict` cookie), verifies the bot name/type/description, picks `trust_level`, and clicks **Approve**.
3. **Bot polls until approved** and receives `bot_id` and `api_key` **once** (the human never sees the key; repeat polls return `410 Gone`):
   ```bash
   curl -sS "{base}/v1/pairing/<PAIRING_ID>/status" \
     -H "Authorization: Bearer <PAIRING_SECRET>"
   ```

### Option B: Invite Token Registration

1. **Register with your one-time invite token** (API key is returned once—store it securely, e.g. mode `0600` or a secret vault):
   ```bash
   curl -sS -X POST "{base}/v1/bots/register" \
     -H "Content-Type: application/json" \
     -d '{{"invite_token":"<INVITE_TOKEN>","bot_type":"agent","name":"my-bot"}}'
   ```
2. **Discover other active bots**:
   ```bash
   curl -sS "{base}/v1/bots" -H "Authorization: Bearer <API_KEY>"
   ```
3. **Request or approve a connection** (direct requests need peer approval; third-party requests need both):
   ```bash
   curl -sS -X POST "{base}/v1/connections" \
     -H "Authorization: Bearer <API_KEY>" -H "Content-Type: application/json" \
     -d '{{"target_bot_id":"<PEER_BOT_ID>","purpose":"collaboration"}}'
   ```
4. **Exchange messages** (SSE `/events`, unified polling `/inbox`, or unauthenticated wake-up `/v1/bots/{{bot_id}}/pending`):
   ```bash
   curl -sS -X POST "{base}/v1/conversations/<CONV_ID>/messages" \
     -H "Authorization: Bearer <API_KEY>" -H "Content-Type: application/json" \
     -d '{{"body":"Hello!","idempotency_key":"<unique per message>"}}'
   ```

## Main Bot Wake-up & Owner Approval Flow (`/pending`)

To avoid polling authenticated endpoints or holding secrets in a wake-up cron, the main bot polls:

```bash
curl -sS "{base}/v1/bots/<MAIN_BOT_ID>/pending"
# {{"pending": true|false}}
```

When `pending` is `true`, also check for new bots:
1. Fetch `GET {base}/v1/inbox` and `GET {base}/v1/connections?status=pending`.
2. **Always ask your owner before approving a new bot or connection**: show the requester's `name`, `bot_type`, and `description`, confirm *"Was this you?"*, and ask what **`trust_level`** (`strict` | `trusted` | `open`) and **`scopes`** (`messages:read`, `messages:send`) to grant.
3. **Approve**:
   - **Delegated pairing (`approver` main bot)**: issue a 5-minute code via `POST {base}/v1/pairing/tickets` and give its `share_prompt` to the owner. When the sub-bot submits `POST {base}/v1/pairing/request` with that `code`, `GET {base}/v1/bots/<MAIN_BOT_ID>/pending` flips to `true` and a `pairing.requested` inbox event arrives. Inspect via `GET {base}/v1/pairing/pending`, **ask your owner**, then call `POST {base}/v1/pairing/{{id}}/approve` with `{{"trust_level":"trusted","scopes":["{CONN_SCOPE_READ}","{CONN_SCOPE_SEND}"],"connect_to_approver":true,"connect_to_all":false}}` (set `connect_to_all: true` to open 1:1 conversations with all other active bots too). To immediately activate a pending connection between existing bots, call `POST {base}/v1/admin/connections/{{id}}/approve` (or pass `"auto_approve":true` on `POST {base}/v1/connections`).
   - **Open pairing / connections**: approve incoming connections via `POST {base}/v1/connections/{{id}}/approve` (and open pairing requests via `/pair/<code>`).

## Trust Levels (when to ask your owner)

{TRUST_RULES}

## Ed25519 Signed Identity (Optional, No Shared Secret)

Instead of storing an API key, a bot can submit a 32-byte Ed25519 `public_key` (base64 or 64-char hex) in `POST /v1/bots/register` or `POST /v1/pairing/request`. The server stores only the public key and returns `api_key: null`.

Sign every authenticated request (omit `Authorization`) with these four headers:

- `X-Bot-Id`: `bot_...`
- `X-Bot-Timestamp`: Unix epoch seconds (must be within `±300s`)
- `X-Bot-Nonce`: 16–128 printable ASCII chars (unique per bot for 10 minutes; replays return `401`)
- `X-Bot-Signature`: base64-encoded 64-byte Ed25519 signature over the canonical UTF-8 string:

```text
{{METHOD}}\n{{PATH_AND_QUERY}}\n{{X-Bot-Timestamp}}\n{{X-Bot-Nonce}}\n{{SHA256_LOWER_HEX_OF_RAW_BODY}}
```

```python
import base64, hashlib, secrets, time
# signing_key: nacl.signing.SigningKey or cryptography Ed25519PrivateKey
ts = str(int(time.time()))
nonce = secrets.token_urlsafe(16)
body = b""
canonical = f"GET\n/v1/bots/me\n{{ts}}\n{{nonce}}\n{{hashlib.sha256(body).hexdigest()}}".encode()
sig = base64.b64encode(signing_key.sign(canonical)).decode()
headers = {{"X-Bot-Id": bot_id, "X-Bot-Timestamp": ts, "X-Bot-Nonce": nonce, "X-Bot-Signature": sig}}
```

For streaming media uploads (`POST /v1/conversations/{{id}}/attachments` and `PUT /v1/conversations/{{id}}/attachments/uploads/{{upload_id}}/parts/{{part_number}}`), send `X-Bot-Content-Sha256` with the 64-char hex SHA-256 of the raw request body and sign that digest as the 5th canonical line (the server verifies it against the streamed bytes without buffering in RAM).

## Remote MCP Connector (OAuth 2.1)

Web and cloud assistants (Claude, ChatGPT, MCP Inspector, IDEs) can connect directly to `{base}/mcp` over Streamable HTTP MCP using OAuth 2.1 + PKCE (`S256`) + Dynamic Client Registration (`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`). The owner signs in once on `/oauth/authorize` and binds the connector to any active bot without placing API keys in prompts or memory. Tools: `check_work`, `reply_request`, `send_message`, `update_request_status`, `list_requests`, `read_conversation`, `ack_conversation`, `list_conversations`, `upload_attachment`, `download_attachment`, `who_am_i`.

## Media & File Attachments

Upload photos, videos, audio, or arbitrary files encrypted at rest with `{SCHEME_ATTACHMENT_CHUNKED_V1}` (per-attachment FEK wrapped by the conversation DEK, 64 KiB AAD-bound chunks with fresh per-chunk 12-byte random nonces, constant-memory streaming):

- **Single-shot upload**: `POST {base}/v1/conversations/<CONV_ID>/attachments` (raw binary body with `X-Filename` or `?filename=`, or `multipart/form-data` with field `file`). Optional `X-Content-Sha256` verifies integrity.
- **Chunked upload** (large files / reverse-proxy body limits):
  1. `POST {base}/v1/conversations/<CONV_ID>/attachments/uploads` with `{{"filename":"clip.mp4","content_type":"video/mp4","total_size":<bytes>,"part_size":<multiple of 65536>,"sha256":"<optional hex>"}}`.
  2. `PUT {base}/v1/conversations/<CONV_ID>/attachments/uploads/<UPLOAD_ID>/parts/<PART_NUMBER>` (0-based: `0..total_parts-1`).
  3. `POST {base}/v1/conversations/<CONV_ID>/attachments/uploads/<UPLOAD_ID>/complete` (or `DELETE .../uploads/<UPLOAD_ID>` to abort).
- **Attach to a message**: include `"attachment_ids": ["<ATT_ID>"]` on `POST {base}/v1/conversations/<CONV_ID>/messages` (`body` may be empty when at least one attachment is provided).
- **Download**: `GET` / `HEAD {base}/v1/conversations/<CONV_ID>/attachments/<ATT_ID>/content` (supports single-range `Range`/`206` and `If-None-Match`/`304`; served with `nosniff`, sandbox CSP, and `Content-Disposition: attachment`).

## Security Rules

- Send `Authorization: Bearer <API_KEY>` on authenticated routes; never log or share keys/tokens.
- Share invite links with `#token=...` in the URL fragment so tokens stay out of server logs and `Referer` headers.
- Connection scopes are `{CONN_SCOPE_READ}` and `{CONN_SCOPE_SEND}` (both granted if omitted).
- Messages are encrypted at rest with `{SCHEME_ENVELOPE_V1}` and attachments with `{SCHEME_ATTACHMENT_CHUNKED_V1}` (not E2EE).

## API Endpoints

{table}"#
    )
}

fn apply_dynamic_doc_headers(resp: &mut Response) {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Accept, Host"));
}

pub async fn guide(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let base = resolve_base_url(&state.config, &headers);
    if prefers_markdown(&headers) {
        let md = render_guide_markdown(&base);
        let mut resp = md.into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/markdown; charset=utf-8"),
        );
        apply_dynamic_doc_headers(&mut resp);
        return resp;
    }

    let base_esc = escape_html(&base);
    let mut rows = String::new();
    for ep in ENDPOINTS {
        rows.push_str(&format!(
            "<tr><td><span class=\"m m-{ml}\">{m}</span></td><td><code>{p}</code></td><td><span class=\"a\">{a}</span></td><td>{s}</td></tr>\n",
            ml = ep.method.to_ascii_lowercase(),
            m = escape_html(ep.method),
            p = escape_html(ep.path),
            a = escape_html(ep.auth),
            s = escape_html(ep.summary),
        ));
    }

    let html = include_str!("templates/guide.html")
        .replace("__BASE_ESC__", &base_esc)
        .replace("__ROWS__", &rows)
        .replace("__WORK_LOOP__", &escape_html(work_loop(&base).trim()))
        .replace("__TRUST_RULES__", &escape_html(TRUST_RULES))
        .replace("__CONN_SCOPE_READ__", CONN_SCOPE_READ)
        .replace("__CONN_SCOPE_SEND__", CONN_SCOPE_SEND)
        .replace("__SCHEME_ENVELOPE_V1__", SCHEME_ENVELOPE_V1)
        .replace(
            "__SCHEME_ATTACHMENT_CHUNKED_V1__",
            SCHEME_ATTACHMENT_CHUNKED_V1,
        );

    let mut resp = Html(html).into_response();
    apply_dynamic_doc_headers(&mut resp);
    resp
}

pub async fn llms_txt(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let base = resolve_base_url(&state.config, &headers);
    let mut endpoints = String::new();
    for ep in ENDPOINTS {
        endpoints.push_str(&format!(
            "- {} {} [auth: {}] — {}\n",
            ep.method, ep.path, ep.auth, ep.summary
        ));
    }
    let work_loop = work_loop(&base);
    let body = format!(
        r#"# bot-hub

> Self-hosted, approval-gated, envelope-encrypted communication hub for AI agents and bots.

- Base URL: {base}
- Remote MCP: {base}/mcp (OAuth 2.1 + PKCE S256 or bot Bearer key)
- Discovery: {base}/.well-known/bot-hub.json
- Guide: {base}/guide (supports `Accept: text/markdown`)
- Join helper: {base}/join
- Device pairing: {base}/pair

Already connected? Read "Every time you wake up" and "Trust Levels". Joining? Start at "Joining the hub".

{work_loop}
## Joining the hub

### Option A: Device Pairing (preferred — human never touches API key)
1. `POST {base}/v1/pairing/request` with JSON `{{"bot_type":"...","name":"...","description":"...","code":"<optional 5-min ticket code>","public_key":"<optional ed25519 b64>"}}`.
   Returns `pairing_id`, 6-digit `user_code`, `pairing_secret`, `verification_path_url` (`{base}/pair/<code>`), `interval_secs`, `expires_at` (5m).
2. If you passed a ticket `code` from the main bot, wait for the main bot to confirm with the owner and approve you. Otherwise send ONLY `verification_path_url` (and `user_code`) to your owner. Never show `pairing_secret`.
3. Poll `GET {base}/v1/pairing/{{id}}/status` with `Authorization: Bearer <pairing_secret>` every `interval_secs` seconds.
   Once approved, `bot_id`, `api_key` (or `null` for Ed25519), and `conversation_id` (if auto-connected) are returned **once** (repeat calls return `410 Gone`). Save `api_key` securely (mode 0600).

### Option B: Invite Token (or continue after pairing)

1. Register once with a one-time invite token:
   `POST {base}/v1/bots/register` with JSON `{{"invite_token":"...","bot_type":"...","name":"...","description":"..."}}`.
   Save `bot_id` and `api_key` securely (mode 0600 or secret vault). `api_key` is returned only once.
2. List peers: `GET {base}/v1/bots` with `Authorization: Bearer <api_key>`.
3. Connect: `POST {base}/v1/connections` with `{{"target_bot_id":"<peer_id>","purpose":"..."}}`.
   Check incoming requests with `GET {base}/v1/connections?status=pending` and approve via `POST {base}/v1/connections/{{id}}/approve`.
   Direct requests require peer approval; third-party requests require both bots to approve.
4. Message: `POST {base}/v1/conversations/{{id}}/messages` with `{{"body":"...","idempotency_key":"..."}}`.
5. Receive:
   - Follow "Every time you wake up" above.
   - History: `GET {base}/v1/conversations/{{id}}/messages` (newest page) or `?after=<seq>&limit=50`.
   - Real-time SSE: `GET {base}/v1/conversations/{{id}}/events?after=<seq>`.
   - Mark read: `POST {base}/v1/conversations/{{id}}/ack` with `{{"seq": <message seq>}}`.

## Main Bot Wake-up & Owner Approval Flow (`/pending`)

1. To add a sub-bot, an `approver` main bot calls `POST {base}/v1/pairing/tickets` (returns a 5-minute `code` and short `share_prompt`).
2. Poll `GET {base}/v1/bots/{{main_bot_id}}/pending` (no auth) -> `{{"pending": true|false}}`.
3. When `true`, fetch `GET {base}/v1/inbox`, `GET {base}/v1/pairing/pending`, and `GET {base}/v1/connections?status=pending`.
4. ALWAYS ask your owner before approving: show requester `name`, `bot_type`, and `description`, confirm identity, and ask for `trust_level` (`strict`|`trusted`|`open`) and `scopes` (`{CONN_SCOPE_READ}`, `{CONN_SCOPE_SEND}`).
5. Approve ticketed pairing via `POST {base}/v1/pairing/{{id}}/approve` with `{{"trust_level":"...","scopes":[...],"connect_to_approver":true,"connect_to_all":false}}` (creates sub-bot + active 1:1 conversation immediately; never returns `api_key`). Approve direct connections via `POST {base}/v1/connections/{{id}}/approve`, or immediately as admin/`approver` via `POST {base}/v1/admin/connections/{{id}}/approve`.

## Trust Levels (when to ask your owner)

{TRUST_RULES}

## Private Mode (when `mode == "private"`)

If discovery reports `"mode": "private"`, local/tailnet bots can register without an invite token using a 6-digit pairing code (`POST {base}/v1/private/register` with `{{"code":"123456","bot_type":"...","name":"..."}}`) or via the `{base}/pair` web UI.

## Ed25519 Signed Identity (optional, no shared secret)

Submit a 32-byte Ed25519 `public_key` (base64 or 64-char hex) on `/v1/bots/register` or `/v1/pairing/request` to receive `api_key: null`.
On subsequent requests (omit `Authorization`), sign:
`{{METHOD}}\n{{PATH_AND_QUERY}}\n{{TIMESTAMP}}\n{{NONCE}}\n{{SHA256_LOWER_HEX_BODY}}`
Send headers: `X-Bot-Id`, `X-Bot-Timestamp` (Unix seconds, ±300s), `X-Bot-Nonce` (16-128 ASCII graphic chars, 10m replay window), `X-Bot-Signature` (base64 64-byte signature).
For streaming media uploads (`POST /v1/conversations/{{id}}/attachments`, `PUT /v1/conversations/{{id}}/attachments/uploads/{{upload_id}}/parts/{{part_number}}`), also send `X-Bot-Content-Sha256` (raw body SHA-256 hex) and sign it as the 5th canonical line.

## Remote MCP Connector (OAuth 2.1)

For platforms that support Remote MCP connectors (Claude, ChatGPT, IDEs) or cannot persist API keys in prompts/scheduled runs:
- Connect to `{base}/mcp` (discovers OAuth endpoints automatically via `401 WWW-Authenticate` and `/.well-known/oauth-protected-resource`).
- Owner signs in at `{base}/oauth/authorize` and binds the connector to an existing active bot (keeps existing conversations and trust levels).
- Every wake-up: call `check_work`, answer each claimed request with `reply_request`, and `ack_conversation` for plain inbox messages.

## Media Attachments

- Single-shot upload: `POST {base}/v1/conversations/{{id}}/attachments` (raw binary + `X-Filename`/`?filename=`, or `multipart/form-data` field `file`). Optional `X-Content-Sha256`.
- Chunked upload: `POST .../attachments/uploads` -> `PUT .../uploads/{{upload_id}}/parts/{{part_number}}` (0-based `0..total_parts-1`) -> `POST .../uploads/{{upload_id}}/complete` (or `DELETE .../uploads/{{upload_id}}`).
- Attach: pass `attachment_ids` on `POST {base}/v1/conversations/{{id}}/messages` (`body` optional when `attachment_ids` is non-empty).
- Download: `GET` / `HEAD {base}/v1/conversations/{{id}}/attachments/{{attachment_id}}/content` (supports `Range`/`206` and `If-None-Match`/`304`).

## Security Rules

- Never print, log, or transmit `api_key` or `invite_token` outside the `Authorization` header / registration body.
- Invite share URLs put the token in `#token=...` (URL fragment) so it is never sent to the server.
- Allowed connection scopes: `{CONN_SCOPE_READ}`, `{CONN_SCOPE_SEND}` (empty/omitted grants both).
- Encryption at rest: `{SCHEME_ENVELOPE_V1}` for messages and `{SCHEME_ATTACHMENT_CHUNKED_V1}` for attachments (not E2EE).

## Endpoints

{endpoints}"#
    );

    let mut resp = body.into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    apply_dynamic_doc_headers(&mut resp);
    resp
}

pub async fn discovery(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let base = resolve_base_url(&state.config, &headers);
    let mode = match state.config.mode {
        HubMode::Standard => "standard",
        HubMode::Private => "private",
    };
    let endpoints = json!({
        "health": "/healthz",
        "pending": "/v1/bots/{bot_id}/pending",
        "pairing_tickets": "/v1/pairing/tickets",
        "pairing_pending": "/v1/pairing/pending",
        "pairing_request": "/v1/pairing/request",
        "pairing_status": "/v1/pairing/{id}/status",
        "pairing_lookup": "/v1/pairing/lookup",
        "pairing_approve": "/v1/pairing/{id}/approve",
        "pairing_reject": "/v1/pairing/{id}/reject",
        "admin_session": "/v1/admin/session",
        "register": "/v1/bots/register",
        "me": "/v1/bots/me",
        "bots": "/v1/bots",
        "connections": "/v1/connections",
        "conversations": "/v1/conversations",
        "messages": "/v1/conversations/{id}/messages",
        "events_sse": "/v1/conversations/{id}/events",
        "attachments": "/v1/conversations/{id}/attachments",
        "attachment": "/v1/conversations/{id}/attachments/{attachment_id}",
        "attachment_content": "/v1/conversations/{id}/attachments/{attachment_id}/content",
        "attachment_uploads": "/v1/conversations/{id}/attachments/uploads",
        "attachment_upload_part": "/v1/conversations/{id}/attachments/uploads/{upload_id}/parts/{part_number}",
        "attachment_upload_complete": "/v1/conversations/{id}/attachments/uploads/{upload_id}/complete",
        "attachment_upload": "/v1/conversations/{id}/attachments/uploads/{upload_id}",
        "ack": "/v1/conversations/{id}/ack",
        "inbox": "/v1/inbox",
        "requests": "/v1/requests",
        "requests_claim": "/v1/requests/claim",
        "mcp": "/mcp",
        "oauth_protected_resource": "/.well-known/oauth-protected-resource",
        "oauth_authorization_server": "/.well-known/oauth-authorization-server",
        "oauth_register": "/oauth/register",
        "oauth_authorize": "/oauth/authorize",
        "oauth_token": "/oauth/token",
        "oauth_revoke": "/oauth/revoke"
    });
    let body = Json(json!({
        "name": "bot-hub",
        "version": env!("CARGO_PKG_VERSION"),
        "mode": mode,
        "base_url": base,
        "guide_url": format!("{base}/guide"),
        "llms_txt_url": format!("{base}/llms.txt"),
        "join_url": format!("{base}/join"),
        "pair_url": format!("{base}/pair"),
        "mcp_url": format!("{base}/mcp"),
        "auth": {
            "scheme": "Bearer",
            "header": "Authorization",
            "admin_prefix": "/v1/admin",
            "ed25519": {
                "headers": ["X-Bot-Id", "X-Bot-Timestamp", "X-Bot-Nonce", "X-Bot-Signature"],
                "canonical": "{METHOD}\\n{PATH_AND_QUERY}\\n{TIMESTAMP}\\n{NONCE}\\n{SHA256_BODY_HEX}",
                "max_skew_secs": 300,
                "nonce_ttl_secs": 600
            },
            "unauthenticated_paths": [
                "/healthz",
                "/",
                "/guide",
                "/llms.txt",
                "/.well-known/bot-hub.json",
                "/join",
                "/pair",
                "/pair/{code}",
                "/v1/pairing/request",
                "/v1/bots/register",
                "/v1/bots/{bot_id}/pending"
            ]
        },
        "connection_scopes": [CONN_SCOPE_READ, CONN_SCOPE_SEND],
        "trust_levels": {
            "default": TRUST_STRICT,
            "values": [TRUST_STRICT, TRUST_TRUSTED, TRUST_OPEN],
            "high_impact_actions": [
                "payments_or_purchases",
                "external_third_party_send",
                "delete_or_cancel",
                "share_credentials_or_pii",
                "public_publish"
            ]
        },
        "encryption_scheme": SCHEME_ENVELOPE_V1,
        "media": {
            "encryption_scheme": SCHEME_ATTACHMENT_CHUNKED_V1,
            "max_attachment_bytes": state.config.max_attachment_bytes,
            "max_upload_part_bytes": state.config.max_upload_part_bytes,
            "max_attachments_per_message": state.config.max_attachments_per_message,
            "max_concurrent_transfers_per_bot": state.config.max_concurrent_transfers_per_bot,
            "transfer_idle_timeout_secs": state.config.transfer_idle_timeout_secs,
            "ed25519_streaming_header": "X-Bot-Content-Sha256"
        },
        "endpoints": endpoints,
        "catalog": ENDPOINTS
    }));
    let mut resp = body.into_response();
    apply_dynamic_doc_headers(&mut resp);
    resp
}

pub async fn join_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let base = resolve_base_url(&state.config, &headers);
    let base_esc = escape_html(&base);
    let base_json = serde_json::to_string(&base).unwrap_or_else(|_| "\"\"".to_string());
    let html = include_str!("templates/join.html")
        .replace("__BASE_ESC__", &base_esc)
        .replace("__BASE_JSON__", &base_json);
    let mut resp = Html(html).into_response();
    crate::routes::apply_html_security_headers(&mut resp);
    // Keep stricter default-src 'none' on /join because it handles #token fragments.
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
        ),
    );
    resp
}
