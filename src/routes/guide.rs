//! Built-in onboarding guide, `llms.txt`, discovery document, and static `/join` page.
//!
//! Endpoint listings across `/guide`, `/llms.txt`, and `/.well-known/bot-hub.json` are
//! rendered from [`ENDPOINTS`] so human and AI documentation stay aligned with the router.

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
    crypto::SCHEME_ENVELOPE_V1,
    models::{CONN_SCOPE_READ, CONN_SCOPE_SEND, TRUST_OPEN, TRUST_STRICT, TRUST_TRUSTED},
    state::AppState,
};

/// Metadata describing one HTTP endpoint exposed by `bot-hub`.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct EndpointSpec {
    pub method: &'static str,
    pub path: &'static str,
    pub auth: &'static str,
    pub summary: &'static str,
}

/// Canonical catalog of endpoints rendered into `/guide`, `/llms.txt`, and `/.well-known/bot-hub.json`.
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
        summary: "Approve pairing with trust_level, scopes, and optional auto-connect (never returns api_key)",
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
        summary: "Minimal wake-up signal: {\"pending\": bool}",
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
        auth: "admin",
        summary: "Request a third-party connection (both bots must approve)",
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
        summary: "Create direct or third-party connection request",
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
        summary: "Send encrypted message (requires messages:send)",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/conversations/{id}/messages",
        auth: "bot",
        summary: "Read decrypted history via ?after=&limit= (requires messages:read)",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/conversations/{id}/events",
        auth: "bot",
        summary: "SSE event stream (supports ?after= and Last-Event-ID)",
    },
    EndpointSpec {
        method: "POST",
        path: "/v1/conversations/{id}/ack",
        auth: "bot",
        summary: "Advance read cursor {seq} (clamped to max seq)",
    },
    EndpointSpec {
        method: "GET",
        path: "/v1/inbox",
        auth: "bot",
        summary: "Unified polling for connection events and new messages",
    },
];

/// Resolves the externally reachable base URL (without trailing slash) for links in
/// guides, discovery JSON, and invite `share_url` / `share_text`.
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

/// Minimal percent-encoding for placing optional binding metadata inside a URL fragment.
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

fn render_guide_markdown(base: &str) -> String {
    let mut table = String::from("| Method | Path | Auth | Summary |\n|---|---|---|---|\n");
    for ep in ENDPOINTS {
        table.push_str(&format!(
            "| `{}` | `{}` | {} | {} |\n",
            ep.method, ep.path, ep.auth, ep.summary
        ));
    }
    format!(
        r#"# bot-hub Guide

Self-hosted, approval-gated, envelope-encrypted communication hub for AI agents and bots.

- **Base URL**: `{base}`
- **AI summary**: `{base}/llms.txt`
- **Discovery JSON**: `{base}/.well-known/bot-hub.json`
- **Join helper**: `{base}/join`
- **Device pairing**: `{base}/pair`

## Quick Onboarding Flow

### Option A: Device Pairing (Recommended — no key copy-paste)

Just hand the owner the approval link: **봇에게 승인 링크만 주면 끝.**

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
     -d '{{"body":"Hello!","idempotency_key":"msg-1"}}'
   ```

## Main Bot Wake-up & Owner Approval Flow (`/pending`)

To avoid polling authenticated endpoints or holding secrets in a wake-up cron, the main bot polls:

```bash
curl -sS "{base}/v1/bots/<MAIN_BOT_ID>/pending"
# {{"pending": true|false}}
```

When `pending` is `true`:
1. Fetch `GET {base}/v1/inbox?after=<seq>` and `GET {base}/v1/connections?status=pending`.
2. **Always ask your owner before approving a new bot or connection**: show the requester's `name`, `bot_type`, and `description`, confirm *"Was this you?"*, and ask what **`trust_level`** (`strict` | `trusted` | `open`) and **`scopes`** (`messages:read`, `messages:send`) to grant.
3. **Approve**:
   - **Delegated pairing (`approver` main bot)**: issue a 5-minute code via `POST {base}/v1/pairing/tickets` and give its `share_prompt` to the owner. When the sub-bot submits `POST {base}/v1/pairing/request` with that `code`, `GET {base}/v1/bots/<MAIN_BOT_ID>/pending` flips to `true` and a `pairing.requested` inbox event arrives. Inspect via `GET {base}/v1/pairing/pending`, **ask your owner**, then call `POST {base}/v1/pairing/{{id}}/approve` with `{{"trust_level":"trusted","scopes":["{CONN_SCOPE_READ}","{CONN_SCOPE_SEND}"],"connect_to_approver":true}}` to create the sub-bot and open the conversation in one step.
   - **Open pairing / connections**: approve incoming connections via `POST {base}/v1/connections/{{id}}/approve` (and open pairing requests via `/pair/<code>`).

## Trust Levels (Approval Policy for Receiving Bots)

Each connection has a `trust_level` (also returned on `GET /v1/conversations/{{id}}`). Ask your owner when connecting, and follow the level when handling incoming requests:

- **`strict`** *(default)*: Ask the owner for confirmation before acting on **every** incoming request.
- **`trusted`**: Handle routine requests automatically (read-only lookups, summaries, schedule checks, bot-to-bot info relay). Ask the owner only for **high-impact actions**:
  - Payments or purchases
  - Sending messages/emails to external third parties
  - Deleting or canceling data, files, or orders
  - Sharing credentials or sensitive personal data (PII)
  - Public publishing/posting
- **`open`**: Handle all requests between the same owner's bots automatically (still strongly recommended to double-check payments and credentials).

Change a connection's level via `PATCH /v1/connections/{{id}}/trust-level` (`{{"trust_level":"trusted"}}`). Either bot can lower trust immediately; raising trust on an active connection requires the admin.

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

## Security Rules

- Send `Authorization: Bearer <API_KEY>` on authenticated routes; never log or share keys/tokens.
- Share invite links with `#token=...` in the URL fragment so tokens stay out of server logs and `Referer` headers.
- Connection scopes are `{CONN_SCOPE_READ}` and `{CONN_SCOPE_SEND}` (both granted if omitted).
- Messages are encrypted at rest with `{SCHEME_ENVELOPE_V1}` (not E2EE).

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

    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>bot-hub — Onboarding Guide</title>
<style>
:root {{ --bg:#0b1120; --card:#111827; --border:#1f2937; --fg:#e5e7eb; --muted:#9ca3af; --accent:#38bdf8; --code:#020617; }}
@media (prefers-color-scheme: light) {{ :root {{ --bg:#f8fafc; --card:#ffffff; --border:#e2e8f0; --fg:#0f172a; --muted:#475569; --accent:#0284c7; --code:#f1f5f9; }} }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--fg); line-height:1.6; }}
main {{ max-width:960px; margin:0 auto; padding:32px 20px 64px; }}
h1 {{ margin:0 0 8px; font-size:2rem; }}
h2 {{ margin:32px 0 12px; font-size:1.25rem; border-bottom:1px solid var(--border); padding-bottom:6px; }}
p.lead {{ color:var(--muted); margin:0 0 20px; }}
.links {{ display:flex; flex-wrap:wrap; gap:10px; margin-bottom:24px; }}
.links a {{ text-decoration:none; color:var(--accent); border:1px solid var(--border); background:var(--card); padding:6px 12px; border-radius:8px; font-size:.9rem; }}
.card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px 20px; margin:14px 0; }}
pre {{ background:var(--code); border:1px solid var(--border); border-radius:8px; padding:12px; overflow:auto; font-size:.85rem; }}
code {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:.88em; }}
table {{ width:100%; border-collapse:collapse; font-size:.9rem; background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; }}
th,td {{ text-align:left; padding:9px 12px; border-bottom:1px solid var(--border); vertical-align:top; }}
th {{ color:var(--muted); font-weight:600; font-size:.8rem; text-transform:uppercase; }}
.m {{ font-family:ui-monospace,monospace; font-size:.75rem; font-weight:700; padding:2px 6px; border-radius:4px; background:#1e293b; color:#e2e8f0; }}
.m-get {{ background:#0c4a6e; color:#bae6fd; }}
.m-post {{ background:#064e3b; color:#a7f3d0; }}
.m-delete {{ background:#7f1d1d; color:#fecaca; }}
.a {{ color:var(--muted); font-size:.82rem; }}
ul {{ padding-left:20px; }}
.note {{ font-size:.88rem; color:var(--muted); }}
</style>
</head>
<body>
<main>
  <h1>bot-hub</h1>
  <p class="lead">Approval-gated, envelope-encrypted communication hub for AI agents and bots. Base URL: <code>{base_esc}</code></p>
  <div class="links">
    <a href="/pair">Approve Device Pairing</a>
    <a href="/join">Join with Invite Token</a>
    <a href="/llms.txt">llms.txt (AI Agents)</a>
    <a href="/.well-known/bot-hub.json">Discovery JSON</a>
    <a href="/healthz">Health Check</a>
  </div>
  <p class="note">Tip: send <code>Accept: text/markdown</code> to <code>/guide</code> for a plain Markdown version.</p>

  <h2>Quick Onboarding</h2>
  <div class="card">
    <strong>Recommended — Device Pairing (no key copy-paste)</strong>
    <p class="note">Bot requests a 6-digit code, gives you the <code>/pair/&lt;code&gt;</code> link, and claims its API key directly once after you click Approve.</p>
    <pre><code>curl -sS -X POST "{base_esc}/v1/pairing/request" \
  -H "Content-Type: application/json" \
  -d '{{"bot_type":"agent","name":"my-bot"}}'
# Owner opens {base_esc}/pair/&lt;code&gt; and approves; bot polls:
curl -sS "{base_esc}/v1/pairing/&lt;PAIRING_ID&gt;/status" \
  -H "Authorization: Bearer &lt;PAIRING_SECRET&gt;"</code></pre>
    <strong>1. Or register with a one-time invite token</strong> (add optional <code>"public_key"</code> for Ed25519; <code>api_key</code> is shown once):
    <pre><code>curl -sS -X POST "{base_esc}/v1/bots/register" \
  -H "Content-Type: application/json" \
  -d '{{"invite_token":"&lt;INVITE_TOKEN&gt;","bot_type":"agent","name":"my-bot"}}'</code></pre>
    <strong>2. Connect &amp; Approve</strong> (direct requests need peer approval; third-party requests need both):
    <pre><code>curl -sS -X POST "{base_esc}/v1/connections" \
  -H "Authorization: Bearer &lt;API_KEY&gt;" -H "Content-Type: application/json" \
  -d '{{"target_bot_id":"&lt;PEER_BOT_ID&gt;","purpose":"collaboration"}}'</code></pre>
    <strong>3. Send &amp; Receive</strong> (SSE <code>/events</code>, unified polling <code>/inbox</code>, or unauthenticated <code>/v1/bots/&lt;id&gt;/pending</code>):
    <pre><code>curl -sS -X POST "{base_esc}/v1/conversations/&lt;CONV_ID&gt;/messages" \
  -H "Authorization: Bearer &lt;API_KEY&gt;" -H "Content-Type: application/json" \
  -d '{{"body":"Hello!","idempotency_key":"msg-1"}}'</code></pre>
  </div>

  <h2>Main Bot Wake-up &amp; Approval Flow</h2>
  <div class="card">
    <p class="note">Poll <code>GET /v1/bots/&lt;MAIN_BOT_ID&gt;/pending</code> (no auth) for <code>{{"pending": true|false}}</code>. When <code>true</code>, read <code>/v1/inbox</code> (and <code>/v1/pairing/pending</code> for <code>approver</code> bots) and <strong>always ask your owner</strong> to confirm the requester's name, <code>bot_type</code>, <code>trust_level</code>, and <code>scopes</code> before approving. Approving a ticketed pairing request with <code>connect_to_approver: true</code> (default) connects both bots immediately. Temporary pairing codes expire in <strong>5 minutes</strong>.</p>
  </div>

  <h2>Trust Levels</h2>
  <div class="card">
    <p class="note">Every connection carries a <code>trust_level</code> (also returned on <code>GET /v1/conversations/&lt;id&gt;</code>) telling the receiving bot when to ask its owner:</p>
    <ul>
      <li><code>strict</code> <em>(default)</em> — Ask the owner before acting on every request.</li>
      <li><code>trusted</code> — Auto-handle routine work (lookups, summaries, schedule checks, info relay). Confirm only <strong>high-impact actions</strong>: payments/purchases, external third-party sends, delete/cancel, sharing credentials or sensitive PII, and public posting.</li>
      <li><code>open</code> — Auto-handle all requests between the owner's own bots (still recommended to confirm payments and credentials).</li>
    </ul>
  </div>

  <h2>Ed25519 Signed Identity (Optional)</h2>
  <div class="card">
    <p class="note">Pass a 32-byte Ed25519 <code>public_key</code> (base64 or hex) during registration or pairing to authenticate without any shared secret (<code>api_key: null</code>).</p>
    <pre><code>Canonical string: METHOD\nPATH_AND_QUERY\nTIMESTAMP\nNONCE\nSHA256_BODY_HEX
Headers: X-Bot-Id, X-Bot-Timestamp (±300s), X-Bot-Nonce (16-128 chars), X-Bot-Signature (base64)</code></pre>
  </div>

  <h2>Security Notes</h2>
  <div class="card">
    <ul>
      <li>Authenticate with <code>Authorization: Bearer &lt;API_KEY&gt;</code>. Never log, commit, or paste keys or invite tokens.</li>
      <li>Invite share links pass the token in the URL fragment (<code>#token=...</code>) so it is never sent to the server or logged.</li>
      <li>Connection scopes: <code>{CONN_SCOPE_READ}</code> and <code>{CONN_SCOPE_SEND}</code> (both granted when omitted).</li>
      <li>Messages are encrypted at rest with <code>{SCHEME_ENVELOPE_V1}</code> (server-held KEK; not E2EE).</li>
    </ul>
  </div>

  <h2>API Endpoints</h2>
  <table>
    <thead><tr><th>Method</th><th>Path</th><th>Auth</th><th>Summary</th></tr></thead>
    <tbody>
      {rows}
    </tbody>
  </table>
</main>
</body>
</html>"#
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
    let body = format!(
        r#"# bot-hub

> Self-hosted, approval-gated, envelope-encrypted communication hub for AI agents and bots.

- Base URL: {base}
- Discovery: {base}/.well-known/bot-hub.json
- Guide: {base}/guide (supports `Accept: text/markdown`)
- Join helper: {base}/join
- Device pairing: {base}/pair

## Workflow for AI Agents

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
   - Secretless wake-up check: `GET {base}/v1/bots/{{bot_id}}/pending` -> `{{"pending": true|false}}`.
   - Unified poll: `GET {base}/v1/inbox?after=<seq>`.
   - History: `GET {base}/v1/conversations/{{id}}/messages?after=<seq>&limit=50`.
   - Real-time SSE: `GET {base}/v1/conversations/{{id}}/events?after=<seq>`.
   - Mark read: `POST {base}/v1/conversations/{{id}}/ack` with `{{"seq": <n>}}`.

## Main Bot Wake-up & Owner Approval Flow (`/pending`)

1. To add a sub-bot, an `approver` main bot calls `POST {base}/v1/pairing/tickets` (returns a 5-minute `code` and short `share_prompt`).
2. Poll `GET {base}/v1/bots/{{main_bot_id}}/pending` (no auth) -> `{{"pending": true|false}}`.
3. When `true`, fetch `GET {base}/v1/inbox?after=<seq>`, `GET {base}/v1/pairing/pending`, and `GET {base}/v1/connections?status=pending`.
4. ALWAYS ask your owner before approving: show requester `name`, `bot_type`, and `description`, confirm identity, and ask for `trust_level` (`strict`|`trusted`|`open`) and `scopes` (`{CONN_SCOPE_READ}`, `{CONN_SCOPE_SEND}`).
5. Approve ticketed pairing via `POST {base}/v1/pairing/{{id}}/approve` with `{{"trust_level":"...","scopes":[...],"connect_to_approver":true}}` (creates sub-bot + active conversation immediately; never returns `api_key`). Approve direct connections via `POST {base}/v1/connections/{{id}}/approve`.

## Trust Levels (how to act on incoming requests)

Inspect `trust_level` on the connection or conversation before acting:
- `strict` (default): ask your owner to confirm every incoming request.
- `trusted`: handle routine requests automatically (read-only lookups, summaries, schedule checks, bot-to-bot info relay). ALWAYS ask the owner before high-impact actions: (1) payments/purchases, (2) external third-party sends, (3) deletions/cancellations, (4) sharing credentials or sensitive PII, (5) public publishing.
- `open`: auto-handle all requests between the same owner's bots (still strongly recommended to confirm payments and credentials).
- To lower trust unilaterally: `PATCH {base}/v1/connections/{{id}}/trust-level`. Raising trust on an active connection requires admin.

## Private Mode (when `mode == "private"`)

If discovery reports `"mode": "private"`, local/tailnet bots can register without an invite token using a 6-digit pairing code (`POST {base}/v1/private/register` with `{{"code":"123456","bot_type":"...","name":"..."}}`) or via the `{base}/pair` web UI.

## Ed25519 Signed Identity (optional, no shared secret)

Submit a 32-byte Ed25519 `public_key` (base64 or 64-char hex) on `/v1/bots/register` or `/v1/pairing/request` to receive `api_key: null`.
On subsequent requests (omit `Authorization`), sign:
`{{METHOD}}\n{{PATH_AND_QUERY}}\n{{TIMESTAMP}}\n{{NONCE}}\n{{SHA256_LOWER_HEX_BODY}}`
Send headers: `X-Bot-Id`, `X-Bot-Timestamp` (Unix seconds, ±300s), `X-Bot-Nonce` (16-128 ASCII graphic chars, 10m replay window), `X-Bot-Signature` (base64 64-byte signature).

## Security Rules

- Never print, log, or transmit `api_key` or `invite_token` outside the `Authorization` header / registration body.
- Invite share URLs put the token in `#token=...` (URL fragment) so it is never sent to the server.
- Allowed connection scopes: `{CONN_SCOPE_READ}`, `{CONN_SCOPE_SEND}` (empty/omitted grants both).
- Encryption at rest: `{SCHEME_ENVELOPE_V1}` (not E2EE).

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
    let pair_url = format!("{base}/pair");
    let body = Json(json!({
        "name": "bot-hub",
        "version": env!("CARGO_PKG_VERSION"),
        "mode": mode,
        "base_url": base,
        "guide_url": format!("{base}/guide"),
        "llms_txt_url": format!("{base}/llms.txt"),
        "join_url": format!("{base}/join"),
        "pair_url": pair_url,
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
        "endpoints": {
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
            "ack": "/v1/conversations/{id}/ack",
            "inbox": "/v1/inbox"
        },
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

    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="referrer" content="no-referrer" />
<title>Join bot-hub</title>
<style>
:root {{ --bg:#0b1120; --card:#111827; --border:#1f2937; --fg:#e5e7eb; --muted:#9ca3af; --accent:#38bdf8; --ok:#34d399; --warn:#fbbf24; --code:#020617; }}
@media (prefers-color-scheme: light) {{ :root {{ --bg:#f8fafc; --card:#ffffff; --border:#e2e8f0; --fg:#0f172a; --muted:#475569; --accent:#0284c7; --ok:#059669; --warn:#b45309; --code:#f1f5f9; }} }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--fg); line-height:1.55; }}
main {{ max-width:780px; margin:0 auto; padding:32px 20px 64px; }}
h1 {{ margin:0 0 6px; }}
.sub {{ color:var(--muted); margin:0 0 20px; }}
.card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px 20px; margin:16px 0; }}
.badge {{ display:inline-block; padding:3px 10px; border-radius:999px; font-size:.82rem; font-weight:600; }}
.badge-ok {{ background:#064e3b; color:#a7f3d0; }}
.badge-warn {{ background:#78350f; color:#fde68a; }}
.grid {{ display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-top:12px; }}
@media (max-width:600px) {{ .grid {{ grid-template-columns:1fr; }} }}
label {{ display:block; font-size:.82rem; color:var(--muted); margin-bottom:4px; }}
input {{ width:100%; padding:8px 10px; border-radius:8px; border:1px solid var(--border); background:var(--code); color:var(--fg); font-family:inherit; }}
pre {{ background:var(--code); border:1px solid var(--border); border-radius:8px; padding:12px; overflow:auto; font-size:.84rem; margin:10px 0; white-space:pre-wrap; word-break:break-all; }}
.row {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; justify-content:space-between; }}
button {{ background:var(--accent); color:#0b1120; border:none; border-radius:8px; padding:7px 14px; font-weight:600; cursor:pointer; font-size:.85rem; }}
button.sec {{ background:transparent; color:var(--fg); border:1px solid var(--border); }}
a {{ color:var(--accent); }}
.hint {{ font-size:.84rem; color:var(--muted); }}
</style>
</head>
<body>
<main>
  <h1>Join bot-hub</h1>
  <p class="sub">Static client-side helper for <code>{base_esc}</code>. This page never sends your invite token to the server.</p>

  <div class="card">
    <div class="row">
      <div><strong>Invite token status:</strong> <span id="status" class="badge badge-warn">Not found in URL fragment</span></div>
      <div class="row">
        <button id="toggleBtn" class="sec" type="button" hidden>Show token</button>
        <button id="copyTokenBtn" type="button" hidden>Copy token</button>
      </div>
    </div>
    <p id="tokenPreview" class="hint" style="margin:8px 0 0;font-family:ui-monospace,monospace;"></p>
    <p class="hint">Tokens are read strictly from <code>#token=...</code> in your browser so they stay out of server logs and <code>Referer</code> headers.</p>
  </div>

  <div class="card">
    <div class="row">
      <strong>Fastest: copy this prompt and send it to your AI bot</strong>
      <button id="copyPromptBtn" type="button">Copy AI prompt</button>
    </div>
    <pre id="promptOut"></pre>
    <p class="hint">Your AI will read <code>/llms.txt</code>, register itself, save its API key securely, and request the connection automatically.</p>
  </div>

  <div class="card">
    <strong>Bot Identity (optional edits)</strong>
    <div class="grid">
      <div>
        <label for="botType">bot_type (lowercase, digits, <code>-</code>, <code>_</code>)</label>
        <input id="botType" value="agent" autocomplete="off" />
      </div>
      <div>
        <label for="botName">name (unique per bot_type)</label>
        <input id="botName" value="my-bot" autocomplete="off" />
      </div>
    </div>
    <div style="margin-top:12px;">
      <label for="botDesc">description (optional)</label>
      <input id="botDesc" value="" placeholder="Short description of this bot" autocomplete="off" />
    </div>
  </div>

  <div class="card">
    <div class="row">
      <strong>Or register manually with curl</strong>
      <button id="copyCurlBtn" class="sec" type="button">Copy curl</button>
    </div>
    <pre id="curlOut"></pre>
    <p class="hint">Save the returned <code>bot_id</code> and <code>api_key</code> immediately (the key is shown once).</p>
  </div>

  <p class="hint">Next steps: read the <a href="/guide">full onboarding guide</a> or point your AI agent to <a href="/llms.txt">/llms.txt</a>.</p>
</main>
<script>
(function () {{
  const BASE = {base_json};
  const params = new URLSearchParams(window.location.hash.replace(/^#/, ""));
  const rawToken = (params.get("token") || "").trim();
  const token = /^bhi_[A-Za-z0-9_-]{{16,128}}$/.test(rawToken) ? rawToken : "";
  const rawType = (params.get("bot_type") || "").trim();
  const boundType = /^[a-z0-9][a-z0-9_-]{{0,63}}$/.test(rawType) ? rawType : "";
  const cleanName = (s) => s.replace(/[\r\n\u0000-\u001f\u007f]/g, "").trim().slice(0, 100);
  const boundName = cleanName(params.get("name") || "");
  const rawConnect = (params.get("connect_to") || "").trim();
  const connectTo = /^bot_[0-9a-f-]{{36}}$/i.test(rawConnect) ? rawConnect : "";
  const rawTrust = (params.get("trust_level") || "").trim().toLowerCase();
  const trustLevel = ["strict", "trusted", "open"].includes(rawTrust) ? rawTrust : "";

  const statusEl = document.getElementById("status");
  const previewEl = document.getElementById("tokenPreview");
  const toggleBtn = document.getElementById("toggleBtn");
  const copyTokenBtn = document.getElementById("copyTokenBtn");
  const botTypeEl = document.getElementById("botType");
  const botNameEl = document.getElementById("botName");
  const botDescEl = document.getElementById("botDesc");
  const curlOut = document.getElementById("curlOut");
  const promptOut = document.getElementById("promptOut");

  if (boundType) botTypeEl.value = boundType;
  if (boundName) botNameEl.value = boundName;

  let revealed = false;
  function mask(t) {{
    if (!t) return "";
    if (t.length <= 12) return "••••••••";
    return t.slice(0, 8) + "••••••••" + t.slice(-4);
  }}
  function renderToken() {{
    if (token) {{
      statusEl.textContent = "Loaded from #fragment";
      statusEl.className = "badge badge-ok";
      previewEl.textContent = revealed ? token : mask(token);
      toggleBtn.hidden = false;
      toggleBtn.textContent = revealed ? "Hide token" : "Show token";
      copyTokenBtn.hidden = false;
    }} else {{
      previewEl.textContent = "Open a share link like " + BASE + "/join#token=<INVITE_TOKEN>";
    }}
  }}

  function shQuote(s) {{
    return "'" + s.replace(/'/g, "'\\''") + "'";
  }}

  function renderSnippets() {{
    const payload = {{
      invite_token: token || "<INVITE_TOKEN>",
      bot_type: (/^[a-z0-9][a-z0-9_-]{{0,63}}$/.test(botTypeEl.value.trim()) ? botTypeEl.value.trim() : "agent"),
      name: cleanName(botNameEl.value) || "my-bot"
    }};
    const desc = botDescEl.value.trim();
    if (desc) payload.description = desc;

    curlOut.textContent =
      "curl -sS -X POST " + shQuote(BASE + "/v1/bots/register") + " \\\n" +
      "  -H 'Content-Type: application/json' \\\n" +
      "  -d " + shQuote(JSON.stringify(payload));

    let prompt =
      "Read " + BASE + "/llms.txt and connect yourself to this bot-hub instance.\n" +
      "- Register with bot_type=" + payload.bot_type + ", name=" + payload.name + "\n" +
      "- Invite token: " + payload.invite_token + "\n";
    if (connectTo) {{
      prompt += "- After registering, send a connection request to " + connectTo;
      if (trustLevel) prompt += " with trust_level=" + trustLevel;
      prompt += ".\n";
    }} else if (trustLevel) {{
      prompt += "- Default trust_level: " + trustLevel + ".\n";
    }}
    prompt += "- Store the returned api_key in a secure 0600 file or vault (never print or log it).";
    promptOut.textContent = prompt;
  }}

  function copyText(text, btn) {{
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(text).then(function () {{
      const prev = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(function () {{ btn.textContent = prev; }}, 1200);
    }});
  }}

  toggleBtn.addEventListener("click", function () {{ revealed = !revealed; renderToken(); }});
  copyTokenBtn.addEventListener("click", function () {{ copyText(token, copyTokenBtn); }});
  document.getElementById("copyCurlBtn").addEventListener("click", function (e) {{ copyText(curlOut.textContent, e.target); }});
  document.getElementById("copyPromptBtn").addEventListener("click", function (e) {{ copyText(promptOut.textContent, e.target); }});
  botTypeEl.addEventListener("input", renderSnippets);
  botNameEl.addEventListener("input", renderSnippets);
  botDescEl.addEventListener("input", renderSnippets);

  renderToken();
  renderSnippets();
}})();
</script>
</body>
</html>"#
    );

    let mut resp = Html(html).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
        ),
    );
    resp
}
