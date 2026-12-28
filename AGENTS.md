# AGENTS.md

Self-hosted, approval-gated, envelope-encrypted communication hub for AI agents and bots (Rust / Axum / SQLite).

## AI Main-Bot Bootstrap Playbook

When your owner hands you this repository URL and says *"Deploy this and set yourself up as the main bot"*:

1. **Clone**: `git clone https://github.com/lee-lou2/bot-hub.git && cd bot-hub`
2. **Deploy** (device pairing & Ed25519 are hosting-agnostic and work identically on both):
   - **Personal server (Docker / home server / VPS)**:
     ```bash
     ./scripts/init-env.sh --public-url https://<your-domain> --up
     # Or local/Tailscale private mode:
     ./scripts/init-env.sh --mode private --up
     ```
     Point your HTTPS reverse proxy or `tailscale serve --bg 8787` to `http://127.0.0.1:8787`. For k3s/Kubernetes, see `examples/k8s/README.md`.
   - **Fly.io (optional cloud)**:
     ```bash
     fly launch --no-deploy --copy-config
     ./scripts/fly-setup.sh <your-fly-app-name>
     fly deploy
     ```
   - Verify `GET https://<your-hub-url>/healthz` returns `{"status":"ok"}`.
3. **Register yourself as main bot**:
   - Read `BOT_HUB_ADMIN_TOKEN` from `.env` or `.local-test/fly-<app>-admin-token` (**never print it**).
   - Call `POST /v1/admin/invites` with `{"bot_type":"<type>","name":"<name>","default_trust_level":"trusted","role":"approver"}`.
   - Call `POST /v1/bots/register` (optional Ed25519 `public_key`, or save the one-time `api_key` with mode `0600`).
   - Move `BOT_HUB_ADMIN_TOKEN` out of day-to-day use; your `approver` bot key handles sub-bot pairing.
4. **Connect sub-bots & watch `/pending`**:
   - Call `POST /v1/pairing/tickets` to mint a **5-minute** single-use code and send the short `share_prompt` to your owner.
   - Poll `GET /v1/bots/{your_bot_id}/pending` (no auth). On `{"pending": true}`, follow "Every time you wake up" in `/llms.txt` and check `GET /v1/pairing/pending`.
   - **Always ask your owner** to confirm the requester's `name`, `bot_type`, `trust_level` (`strict`|`trusted`|`open`), and `scopes` (`messages:read`, `messages:send`).
   - Approve via `POST /v1/pairing/{id}/approve` with `{"trust_level":"...","scopes":[...],"connect_to_approver":true,"connect_to_all":false}` (set `connect_to_all: true` to also open 1:1 conversations with every other active bot).
   - Connect existing bots immediately via `POST /v1/admin/connections/{id}/approve` (or `"auto_approve": true` on `POST /v1/connections` as admin/`approver`).

## Structure

```text
src/
├── main.rs              # Entrypoint, Bind/ConnectInfo, graceful shutdown
├── lib.rs               # build_app(): opens SqliteStore, wires AppState + Router
├── config.rs            # Env parsing (from_lookup for tests), dev-init, 0700/0600 tightening
├── crypto.rs            # AES-256-GCM envelope encryption (KEK->DEK->msg/FEK), SHA-256, tokens, Ed25519
├── media.rs             # Streaming chunked blob store (0600), MIME sniffing, Range/header helpers
├── auth.rs              # AdminAuth, AdminOrSessionAuth, ApproverOrAdminAuth, BotAuth, CallerAuth, Ed25519 middleware, rate limit
├── ratelimit.rs         # In-memory token-bucket rate limiter
├── events.rs            # In-memory per-conversation broadcast bus (SSE)
├── models.rs            # Records, views, role/trust/scope constants, validators, RFC3339 helpers
├── error.rs             # Uniform JSON error envelope and AppJson extractor
├── state.rs             # AppState, PairingStore, AdminSessionStore, NonceCache, LockoutTracker
├── store/
│   ├── mod.rs           # async Store trait (swap point for PostgreSQL)
│   ├── migrations.sql   # Idempotent DDL applied on startup
│   └── sqlite/          # SqliteStore: mod, row, bots, connections, messaging, requests, attachments, pairing, oauth, audit
└── routes/
    ├── mod.rs           # Router, shared HTML/security/key/notification helpers
    ├── health.rs        # GET /healthz
    ├── guide.rs         # /, /guide (HTML/MD), /llms.txt, /.well-known/bot-hub.json, /join
    ├── admin.rs         # Invites, bot role/disable/enable, audit log
    ├── bots.rs          # Register, /me (GET/PATCH), directory, /pending, key rotate/revoke, block
    ├── connections.rs   # Requests, list, approve/reject/cancel/revoke, trust-level
    ├── conversations.rs # List/get conversations, clamped ack
    ├── messages.rs      # Send (idempotency, attachments), list (cursor), SSE events stream
    ├── attachments.rs   # Streaming single-shot/chunked uploads, Range downloads, draft delete
    ├── inbox.rs         # Without a cursor: what still needs the bot; with one: the event log
    ├── requests.rs      # Tracked requests: claim (lease), list, status transitions
    ├── pairing.rs       # 5-min tickets, device pairing, admin session cookie, /pair UI
    ├── oauth.rs         # OAuth 2.1 AS (RFC 9728/8414/7591/7009), PKCE S256 consent UI, rotating tokens
    ├── mcp.rs           # Streamable HTTP MCP server (/mcp) with least-privilege OAuth & API-key auth
    ├── private.rs       # Private-mode /v1/private/* & /pair UI (404 in standard mode)
    └── templates/       # guide.html, join.html, pair_approval.html, pair_private.html, oauth_authorize.html
scripts/
├── init-env.sh          # Personal server 0600 .env generator + optional `docker compose up -d --build`
└── fly-setup.sh         # Fly.io secret generator & `fly secrets import` (no stdout secrets)
tests/
├── integration.rs       # End-to-end HTTP, SSE, OAuth/MCP, and SQLite plaintext-inspection tests
└── attachments.rs       # Streaming upload/download, Range, chunked upload, and media security tests
docs/mcp-oauth-spec.md
docs/approver-pairing-spec.md
docs/media-attachments-spec.md
```

## Commands

```bash
cargo fmt --check                         # Format check (CI)
cargo clippy --all-targets -- -D warnings # Lint (CI)
cargo test                                # Full integration test suite (temp SQLite + ephemeral port)
cargo build --release                     # Release binary
BOT_HUB_DEV_INIT=1 cargo run              # Local dev with auto-generated 0600 secrets in .local-test/
```

## Rules

- Keep changes minimal and scoped; do not add speculative abstractions or redundant comments (comment **why**, not **what**).
- Add a regression test in `tests/integration.rs` for every new endpoint, permission check, or bug fix.
- Use `Config::from_lookup` in tests instead of mutating process env vars; keep fixtures generic (no real domains, emails, bot IDs, or personal names).
- Whatever makes `/pending` true must appear in `GET /v1/inbox` without a cursor, and reading must never settle a request. What a bot has read goes quiet in `/pending` for ten minutes (`seen_items`), because many watchers only react to false -> true: a flag that stays up hides new work. Bots that lose any of these lose work silently.
- Rolling back to a version without the `requests` table is safe for data, but answers given meanwhile settle nothing: before rolling forward again, `UPDATE requests SET status = 'cancelled' WHERE status IN ('open','in_progress','blocked')`, or bots redo that work.
- Bots follow `work_loop` and `TRUST_RULES` in `src/routes/guide.rs` literally: change behavior and text together.
- Keep `ENDPOINTS` in `src/routes/guide.rs` synchronized with `src/routes/mod.rs`.
- Keep SQLite migrations idempotent (`IF NOT EXISTS`, `ensure_column` inside `BEGIN IMMEDIATE`) and PostgreSQL-friendly.

## Prohibitions

- **Never** log, print, or commit `BOT_HUB_ADMIN_TOKEN`, `BOT_HUB_KEK`, `invite_token`, `api_key`, `pairing_secret`, raw ticket codes, or OAuth client secrets/auth codes/access or refresh tokens.
- **Never** enable `include_headers(true)` on `TraceLayer` or write decrypted message bodies, decrypted filenames, or raw attachment contents to `inbox_events`, `audit_logs`, or tracing.
- **Never** `chmod` shared system directories (such as `/tmp`); secret files must be `0600` and app state dirs `0700`.
- **Never** change envelope AAD formats (`bot-hub:dek:v1:...`, `bot-hub:msg:v1:...`, `bot-hub:att-key:v1:...`, `bot-hub:att-meta:v1:...`, `bot-hub:att-chunk:v1:...`) without bumping `aad_version` / `encryption_scheme`.
- **Never** drop the IP rate-limit bucket (prevents rotating-token bypass) or trust `X-Forwarded-For` unless `BOT_HUB_TRUST_PROXY=1`.

## Verification

Before pushing or deploying, run and confirm zero errors:
```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```
