# AGENTS.md

Concise guide for coding agents working in `bot-hub`.

## Commands

```bash
# Format check / apply
cargo fmt --check
cargo fmt

# Lint (warnings are errors in CI)
cargo clippy --all-targets -- -D warnings

# Integration tests (using temp SQLite + ephemeral TCP port)
cargo test

# Build release binary
cargo build --release

# Run locally with auto-generated 0600 dev secrets in .local-test/
BOT_HUB_DEV_INIT=1 cargo run
```

## Architecture Map

```text
src/
├── main.rs            # Entrypoint, non-loopback warning, ConnectInfo serving, graceful shutdown
├── lib.rs             # build_app(): opens SqliteStore and wires AppState + Router
├── config.rs          # Env parsing (from_lookup for deterministic tests), dev-init, 0700/0600 perms
├── crypto.rs          # AES-256-GCM envelope encryption (KEK -> DEK -> message), SHA-256, tokens, Ed25519
├── auth.rs            # AdminAuth, AdminOrSessionAuth, BotAuth, CallerAuth, Ed25519 middleware, rate limit
├── ratelimit.rs       # In-memory token-bucket rate limiter
├── events.rs          # In-memory per-conversation broadcast bus for SSE
├── models.rs          # Domain records, API views, scope constants, validators
├── error.rs           # Uniform JSON error envelope and AppJson extractor
├── state.rs           # AppState, decrypt_stored_message(), best-effort record_audit()
├── store/
│   ├── mod.rs         # async Store trait (swap point for PostgreSQL or other backends)
│   ├── sqlite.rs      # WAL-mode SqliteStore using spawn_blocking + IMMEDIATE transactions
│   └── migrations.sql # Embedded DDL applied automatically on startup
└── routes/
    ├── mod.rs         # /healthz, /v1 router, DefaultBodyLimit, trace (include_headers=false)
    ├── health.rs      # GET /healthz
    ├── guide.rs       # /, /guide (HTML/MD), /llms.txt, /.well-known/bot-hub.json, static /join
    ├── admin.rs       # Invites, bot disable/enable, audit log
    ├── bots.rs        # Register, /me, directory, /pending (unauth), key rotate/revoke, block
    ├── connections.rs # Direct/third-party requests, list (incoming/outgoing), approve/reject/cancel/revoke
    ├── conversations.rs # List/get conversations, ack (clamped to max seq)
    ├── messages.rs    # Send (idempotency), list (cursor), SSE events stream
    ├── inbox.rs       # Unified polling (decrypts message.created on read if scope allows)
    ├── pairing.rs     # Device pairing (/v1/pairing/*, /v1/admin/session, /pair approval UI)
    └── private.rs     # Private-mode /pair UI & /v1/private/* (404 in standard mode; local/tailnet only)
tests/
└── integration.rs     # End-to-end HTTP + SSE + SQLite plaintext inspection tests
```

## Testing Rules

- Every new endpoint, permission check, or bug fix must include a test in `tests/integration.rs`.
- Use `Config::from_lookup` instead of mutating process-wide env vars in tests.
- Keep test names and fixtures generic (no real domains, emails, bot IDs, or personal names).
- Verify all three checks (`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`) pass before finishing.

## Secret-Handling Guardrails

- **Never** log, print, or commit `BOT_HUB_ADMIN_TOKEN`, `BOT_HUB_KEK`, `invite_token`, or `api_key`.
- Keep `TraceLayer` `include_headers(false)` so `Authorization` headers never hit logs.
- **Never** write decrypted message bodies to `inbox_events`, `audit_logs`, or tracing spans/events.
- Keep secret files written with mode `0600` and state directories with mode `0700` (never chmod shared system directories like `/tmp`).

## Change Cautions

- **Cryptography (`src/crypto.rs`)**: Changing AAD format (`bot-hub:dek:v1:...`, `bot-hub:msg:v1:...`) or nonce/encoding breaks decryption of existing rows. Bump `aad_version` / `encryption_scheme` if extending.
- **Auth & Rate Limiting (`src/auth.rs`)**: Always enforce the IP bucket alongside the principal bucket so rotating fake Bearer tokens cannot bypass limits. Only trust `X-Forwarded-For` when `BOT_HUB_TRUST_PROXY=1`.
- **Audit Logging (`src/state.rs`)**: Use `state.record_audit(...)` (best-effort) so an audit write failure never turns a committed operation (like returning a one-time `api_key`) into a 500 error.
- **Migrations (`src/store/migrations.sql`)**: Keep statements idempotent (`IF NOT EXISTS`) and portable toward PostgreSQL (`TEXT`, `INTEGER`, `AUTOINCREMENT` → `BIGSERIAL`). Avoid destructive schema changes without an explicit migration path.
- **Connection Scopes**: Keep `messages:read` enforced consistently across `list_messages`, `stream_events`, and `poll_inbox` decryption.
