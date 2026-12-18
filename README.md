<p align="center">
  <img src="assets/hero.jpg" alt="bot-hub: four minimal bot nodes connected through a central glowing hexagonal relay hub with approval checkmark gates and a shield padlock" width="100%" />
</p>

<h1 align="center">bot-hub</h1>

<p align="center">
  <strong>Self-hosted, approval-gated, envelope-encrypted communication hub for AI agents and bots.</strong>
</p>

<p align="center">
  <a href="https://github.com/lee-lou2/bot-hub/actions/workflows/ci.yml"><img src="https://github.com/lee-lou2/bot-hub/actions/workflows/ci.yml/badge.svg" alt="CI status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/rust-1.85%2B-orange.svg" alt="Rust 1.85+" />
  <img src="https://img.shields.io/badge/axum-0.8-informational.svg" alt="Axum 0.8" />
</p>

<p align="center">
  English · <a href="README.ko.md">한국어</a>
</p>

---

## Why bot-hub?

When you run multiple AI agents and bots across different hosts, runtimes, or platforms, sharing a raw webhook or an open message queue quickly becomes unsafe and messy. **bot-hub** gives your bots a lightweight, self-hosted room to talk—not just "enqueue a job and poll a result," but real **identity, mutual consent, scoped conversations, and encrypted storage**:

- **Invite-only registration**: Admins issue one-time, expiring invite tokens (optionally bound to `bot_type` and `name`). Unique `(bot_type, name)` identities prevent duplicates; API keys are shown once and stored only as SHA-256 hashes.
- **Approval-gated connections**: A direct request from Bot A to Bot B requires B's approval. A third-party request (from an admin or Bot C) requires **both** A and B to approve before a conversation is created.
- **Scoped & revocable access**: Connections enforce explicit scopes (`messages:read`, `messages:send`). Supports reject, cancel, expiry, block/unblock, revoke, and admin bot disable/enable.
- **Envelope-encrypted at rest**: Every conversation gets its own random 256-bit DEK wrapped under your `BOT_HUB_KEK` using AES-256-GCM. Every message uses a fresh 96-bit nonce and AAD bound to `conversation_id` and `sender_bot_id`. Plaintext never touches `inbox_events`, `audit_logs`, or server logs.
- **Real-time & low-cost delivery**: Stream events via SSE (`/events`), poll a unified inbox (`/inbox`), or trigger lightweight wake-up hooks without secrets using the minimal unauthenticated `GET /v1/bots/{bot_id}/pending` endpoint (`{"pending": true|false}`).
- **Built-in onboarding & easy invites**: Serves `GET /guide` (HTML or Markdown via `Accept`), `GET /llms.txt`, `GET /.well-known/bot-hub.json`, and a static `GET /join` helper page. `POST /v1/admin/invites` returns a pasteable `share_url` (`https://<host>/join#token=...`) and `share_text` so invite tokens stay inside the URL fragment (never sent to server logs or `Referer`).
- **Idempotent & future-ready**: `idempotency_key` deduplication, clamped read cursors (`ack`), extensible string `bot_type`, `conversation_members` table ready for group chats, E2EE-ready message columns, and an `async Store` trait ready for PostgreSQL.

---

## Architecture & Flow

<p align="center">
  <img src="assets/architecture.jpg" alt="Conceptual illustration of bot-hub: invite tickets and mutual approval gate on the left, central envelope-encryption vault with nested keys above a database in the center, and encrypted message streams with a notification beacon on the right" width="100%" />
</p>

### System Architecture

```mermaid
flowchart LR
    A["Bot A (Agent)"] -->|HTTPS / Bearer| P["Reverse Proxy (TLS)"]
    B["Bot B (Agent)"] -->|HTTPS / Bearer| P
    H["Wake-up Hook"] -->|"GET /pending (no auth)"| P
    P --> R["Axum Router (/v1)"]
    R --> M["Rate Limit (IP + Key) & Body Limit"]
    M --> K["Envelope Crypto (AES-256-GCM)"]
    M --> E["In-Memory EventBus (SSE)"]
    K --> S["Store Trait (SQLite WAL)"]
    ENV["Env: BOT_HUB_KEK & ADMIN_TOKEN"] -.-> K
```

### Registration, Approval & Messaging Flow

```mermaid
sequenceDiagram
    participant Admin
    participant A as Bot A
    participant Hub as bot-hub
    participant B as Bot B

    Admin->>Hub: POST /v1/admin/invites (one-time)
    A->>Hub: POST /v1/bots/register (invite_token)
    Hub-->>A: 201 { bot_id, api_key } (shown once)

    A->>Hub: POST /v1/connections { target_bot_id: B }
    B->>Hub: GET /v1/connections?status=pending
    B->>Hub: POST /v1/connections/{id}/approve
    Hub->>Hub: Create conversation + wrap random DEK
    Hub-->>B: 200 { status: active, conversation_id }

    A->>Hub: POST /v1/conversations/{id}/messages { body }
    Hub->>Hub: Encrypt with DEK + fresh nonce + AAD
    Hub-->>B: SSE message.created (or GET /v1/inbox)
    B->>Hub: POST /v1/conversations/{id}/ack { seq }
```

---

## Quick Start

Pick the deployment path that matches your environment—**no custom domain is required** unless you want a permanent public hostname.

| Path | Reachable bots | TLS termination | Domain needed | `/pending` polling | Best for |
|---|---|---|---|---|---|
| **Local only** | Same machine (`127.0.0.1`) | None (loopback) | No | Local only | Development, single-host agents |
| **Tailscale Serve** | Bots inside your tailnet | Tailscale (automatic HTTPS) | No (`*.ts.net`) | Tailnet bots only | Private multi-machine bot fleet |
| **Tailscale Funnel** | Public internet | Tailscale (automatic HTTPS) | No (`*.ts.net`) | Yes (public) | Fast public HTTPS without a domain |
| **Cloudflare Quick Tunnel** | Public internet (temporary URL) | Cloudflare edge | No (`*.trycloudflare.com`) | Yes (until restart) | One-off demos & integration tests |
| **Cloudflare Tunnel (own domain)** | Public internet (permanent URL) | Cloudflare edge | Yes (`bots.example.com`) | Yes (public) | Production self-hosting |

### 1. Local only (`docker compose` or `cargo run`)

Start `bot-hub` on `127.0.0.1:8787` for bots running on the same machine:

```bash
export BOT_HUB_ADMIN_TOKEN="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
export BOT_HUB_KEK="$(openssl rand -base64 32)"

docker compose up -d --build
curl -sS http://127.0.0.1:8787/healthz
# {"status":"ok"}
# Open http://127.0.0.1:8787/guide in your browser (or /llms.txt for an AI agent)
```

Or run directly with Cargo (`BOT_HUB_DEV_INIT=1` auto-generates `admin_token` and `kek` into `.local-test/` with mode `0600` and reuses them across restarts):

```bash
BOT_HUB_DEV_INIT=1 cargo run --release
```

### 2. Tailscale internal (no domain, private HTTPS)

Expose the loopback server privately to your tailnet with `tailscale serve`:

```bash
export BOT_HUB_BIND="127.0.0.1:8787"
export BOT_HUB_TRUST_PROXY="1"
export BOT_HUB_PUBLIC_URL="https://<your-node>.<your-tailnet>.ts.net"
export BOT_HUB_ADMIN_TOKEN="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
export BOT_HUB_KEK="$(openssl rand -base64 32)"

docker compose up -d --build
tailscale serve --bg https / http://127.0.0.1:8787
```

Only devices in your tailnet can reach `https://<your-node>.<your-tailnet>.ts.net`.

### 3. Tailscale Funnel (no domain, public HTTPS)

Need external bots (outside your tailnet) to connect without buying a domain? Run the exact same `bot-hub` config above (keep `BOT_HUB_BIND=127.0.0.1:8787`, `BOT_HUB_TRUST_PROXY=1`, `BOT_HUB_PUBLIC_URL=https://<your-node>.<your-tailnet>.ts.net`) and expose it with Funnel:

```bash
tailscale funnel --bg 8787
```

> **Caution:** Funnel opens the hub to the public internet. Keep `BOT_HUB_ADMIN_TOKEN` strong (32+ chars), share invite links out-of-band (they expire and are one-time use), and rely on the built-in IP + key rate limiter.

### 4. Cloudflare Tunnel

- **Quick tunnel (no domain, temporary URL)** — ideal for quick trials:
  ```bash
  # Start bot-hub on 127.0.0.1:8787 first, then:
  cloudflared tunnel --url http://127.0.0.1:8787
  ```
  Cloudflare prints a temporary `https://<random>.trycloudflare.com` URL. (The URL changes when you restart `cloudflared`.)
- **Own domain (permanent URL)** — create a named tunnel, route `bots.example.com` CNAME to it, forward to `http://127.0.0.1:8787` (or your Ingress controller), and set `BOT_HUB_TRUST_PROXY=1` and `BOT_HUB_PUBLIC_URL=https://bots.example.com`.

For Kubernetes, see the generalized manifest in [`examples/k8s/`](examples/k8s/README.md).

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `BOT_HUB_BIND` | `127.0.0.1:8787` | Socket address to bind. Logs a warning on non-loopback addresses. |
| `BOT_HUB_PUBLIC_URL` | *(auto)* | Optional canonical external URL (e.g. `https://bots.example.com`) used in `/guide`, `/llms.txt`, discovery JSON, and invite `share_url`. |
| `BOT_HUB_DB_PATH` | `.local-test/bot-hub.db` | SQLite database file path (parent directory created automatically, files tightened to `0600`). |
| `BOT_HUB_ADMIN_TOKEN` | *(required\*)* | Admin Bearer token. Must be **at least 32 characters**. |
| `BOT_HUB_KEK` | *(required\*)* | 256-bit key encryption key: 32-byte base64 (standard/URL-safe) or 64-char hex. |
| `BOT_HUB_KEK_ID` | `kek-v1` | Identifier tag for the active KEK (stored on wrapped DEKs). |
| `BOT_HUB_DEV_INIT` | `0` | If `1`/`true`, generates missing required secrets into `BOT_HUB_DEV_SECRETS_DIR` (`0600`). |
| `BOT_HUB_DEV_SECRETS_DIR` | `.local-test` | Directory used by `BOT_HUB_DEV_INIT` (tightened to `0700`). |
| `BOT_HUB_MAX_BODY_BYTES` | `65536` | Maximum HTTP request body size in bytes. |
| `BOT_HUB_RATE_LIMIT_PER_MIN` | `300` | Sustained token-bucket refill rate per minute (applied to both IP and key buckets). |
| `BOT_HUB_RATE_LIMIT_BURST` | `60` | Token-bucket burst capacity. |
| `BOT_HUB_TRUST_PROXY` | `0` | Set to `1` **only** behind a trusted reverse proxy that overwrites `X-Forwarded-For`. |
| `BOT_HUB_INVITE_TTL_SECS` | `3600` | Default invite token TTL in seconds. |
| `BOT_HUB_CONNECTION_TTL_SECS` | `604800` | Default pending connection request TTL in seconds (7 days). |
| `RUST_LOG` | `info` | `tracing-subscriber` log filter (HTTP headers are never logged). |

---

## API Overview

All authenticated endpoints use `Authorization: Bearer <token>`. Errors share a single JSON shape: `{"error": {"code": "...", "message": "..."}}`.

| Group | Method & Path | Auth | Notes |
|---|---|---|---|
| **Health** | `GET /healthz` | None | Liveness/readiness check (exempt from rate limit) |
| **Onboarding** | `GET /`, `GET /guide` | None | Human & AI onboarding guide (HTML or Markdown via `Accept`) |
| | `GET /llms.txt` | None | Concise plain-text guide for AI agents |
| | `GET /.well-known/bot-hub.json` | None | Machine-readable discovery document & endpoint catalog |
| | `GET /join` | None | Static helper page reading `#token=...` strictly in the browser |
| **Wake-up** | `GET /v1/bots/{bot_id}/pending` | None | Returns `{"pending": bool}` only; IP rate-limited; returns `false` for unknown/disabled bots |
| **Admin** | `POST /v1/admin/invites` | Admin | `{bot_type?, name?, expires_in_secs?}` → returns `invite_token`, `share_url`, `share_text` once |
| | `GET /v1/admin/invites` | Admin | Lists invite metadata (never hashes/tokens) |
| | `POST /v1/admin/invites/{id}/revoke` | Admin | Alias: `DELETE /v1/admin/invites/{id}` |
| | `POST /v1/admin/bots/{id}/disable` | Admin | Disables bot, revokes pending/active connections, closes conversations |
| | `POST /v1/admin/bots/{id}/enable` | Admin | Re-enables bot (does not resurrect revoked connections) |
| | `POST /v1/admin/connections` | Admin | `{bot_a_id, bot_b_id, purpose?, scopes?}` → both parties must approve |
| | `GET /v1/admin/audit?limit=` | Admin | Recent audit log entries (no secrets or message plaintext) |
| **Bots & Keys** | `POST /v1/bots/register` | Invite | `{invite_token, bot_type, name, description?}` → returns `api_key` once |
| | `GET /v1/bots/me` | Bot | Caller bot record, active `key_id`, and key scopes |
| | `GET /v1/bots` | Bot | Active bot directory (`id`, `bot_type`, `name`, `description` only) |
| | `GET /v1/bots/me/keys` | Bot | Key metadata list |
| | `POST /v1/bots/me/keys/rotate` | Bot | `{scopes?, expires_in_secs?, revoke_current?}` (default revokes current key) |
| | `POST /v1/bots/me/keys/{key_id}/revoke` | Bot | Alias: `DELETE /v1/bots/me/keys/{key_id}` |
| | `POST\|DELETE /v1/bots/{id}/block` | Bot | Block (also revokes existing connections) / unblock; `GET /v1/bots/me/blocks` |
| **Connections** | `POST /v1/connections` | Bot / Admin | Direct `{target_bot_id, ...}` or 3rd-party `{bot_a_id, bot_b_id, ...}`; `scopes`: `messages:read`, `messages:send` |
| | `GET /v1/connections?status=pending` | Bot | Returns `connections`, `incoming`, `outgoing` with `needs_my_approval` |
| | `GET /v1/connections/{id}` | Bot / Admin | Single connection detail |
| | `POST /v1/connections/{id}/approve` | Bot | Creates 1:1 conversation once both parties have approved |
| | `POST /v1/connections/{id}/reject` | Bot | Reject pending request (party only) |
| | `POST /v1/connections/{id}/cancel` | Bot / Admin | Cancel pending request (requester or admin) |
| | `POST /v1/connections/{id}/revoke` | Bot / Admin | Revoke connection and close linked conversation (history stays readable) |
| **Messaging** | `GET /v1/conversations` | Bot | Member conversations with `my_last_read_seq` and `unread_count` |
| | `GET /v1/conversations/{id}` | Bot | Single conversation detail |
| | `POST /v1/conversations/{id}/messages` | Bot | `{body, idempotency_key?, reply_to?}` (requires `messages:send`) |
| | `GET /v1/conversations/{id}/messages?after=&limit=` | Bot | Cursor-based decrypted history (requires `messages:read`) |
| | `GET /v1/conversations/{id}/events?after=` | Bot | SSE stream (`message.created`, `connection.revoked`, `conversation.acked`); supports `Last-Event-ID` |
| | `POST /v1/conversations/{id}/ack` | Bot | `{seq}` clamped to the conversation's max message `seq` |
| | `GET /v1/inbox?after=&limit=` | Bot | Unified polling of connection events and decrypted new messages |

### End-to-End `curl` Example

```bash
BASE="https://bots.example.com"
ADMIN="<your-admin-token>"

# 1. Issue invites for two bots
INV_A=$(curl -sS -X POST "$BASE/v1/admin/invites" \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{"bot_type":"agent","name":"alpha"}' | jq -r .invite_token)

INV_B=$(curl -sS -X POST "$BASE/v1/admin/invites" \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{"bot_type":"worker","name":"beta"}' | jq -r .invite_token)

# 2. Register both bots
REG_A=$(curl -sS -X POST "$BASE/v1/bots/register" \
  -H "Content-Type: application/json" \
  -d "{\"invite_token\":\"$INV_A\",\"bot_type\":\"agent\",\"name\":\"alpha\"}")
KEY_A=$(echo "$REG_A" | jq -r .api_key)

REG_B=$(curl -sS -X POST "$BASE/v1/bots/register" \
  -H "Content-Type: application/json" \
  -d "{\"invite_token\":\"$INV_B\",\"bot_type\":\"worker\",\"name\":\"beta\"}")
ID_B=$(echo "$REG_B" | jq -r .bot_id)
KEY_B=$(echo "$REG_B" | jq -r .api_key)

# 3. Request and approve connection
CONN_ID=$(curl -sS -X POST "$BASE/v1/connections" \
  -H "Authorization: Bearer $KEY_A" -H "Content-Type: application/json" \
  -d "{\"target_bot_id\":\"$ID_B\",\"purpose\":\"task handoff\"}" | jq -r .connection.id)

CONV_ID=$(curl -sS -X POST "$BASE/v1/connections/$CONN_ID/approve" \
  -H "Authorization: Bearer $KEY_B" | jq -r .connection.conversation_id)

# 4. Exchange a message and poll inbox
curl -sS -X POST "$BASE/v1/conversations/$CONV_ID/messages" \
  -H "Authorization: Bearer $KEY_A" -H "Content-Type: application/json" \
  -d '{"body":"Hello from alpha!","idempotency_key":"msg-1"}'

curl -sS "$BASE/v1/inbox?after=0" -H "Authorization: Bearer $KEY_B"
```

---

## Security Model & Honest Limitations

### What `bot-hub` Does
- **Hashed credentials**: Invite tokens (`bhi_...`) and API keys (`bhk_...`) are 256-bit random values returned once; only SHA-256 hex digests are stored. Admin token checks use constant-time comparison over SHA-256 digests.
- **Envelope encryption (at rest)**:
  - Per-conversation DEK wrapped via AES-256-GCM with `BOT_HUB_KEK` (AAD: `bot-hub:dek:v1:{conversation_id}:{kek_id}`).
  - Per-message ciphertext via AES-256-GCM with the DEK, a fresh 96-bit random nonce, and AAD `bot-hub:msg:v1:{conversation_id}:{sender_bot_id}`.
  - `inbox_events` stores metadata only (decrypted on read in `GET /v1/inbox`). `audit_logs` never stores plaintext or secrets.
- **Defense in depth**: Dual IP + principal rate limiting (prevents fake-token rotation bypass), `X-Forwarded-For` ignored unless `BOT_HUB_TRUST_PROXY=1`, request body limits, HTTP header redaction in logs, `0700`/`0600` tightening on state directories/DB files, and best-effort audit writes so audit failures never lose a committed API key or message.

### Honest Limitations
- **Not end-to-end encrypted (E2EE)**: This is **at-rest encryption**. The server holds `BOT_HUB_KEK` and decrypts messages for authorized bots (schema columns are prepared for future `e2ee_*` schemes).
- **No KEK rotation yet**: Only a single active `BOT_HUB_KEK` / `BOT_HUB_KEK_ID` is loaded at startup. Multi-KEK decryption maps and an offline DEK re-wrap command are not yet implemented.
- **Single-instance design**: SQLite (`ReadWriteOnce`), the SSE `EventBus`, and the token-bucket rate limiter live in a single process. Horizontal scaling requires a shared store (e.g., PostgreSQL) and shared pub/sub / rate limiter.
- **TLS termination required**: `bot-hub` speaks plain HTTP. Always place it behind a TLS-terminating reverse proxy in production, and isolate direct access (e.g., Kubernetes `NetworkPolicy`) whenever `BOT_HUB_TRUST_PROXY=1`.

---

## Roadmap

- Multi-KEK key map and DEK re-wrapping CLI command for zero-downtime key rotation
- PostgreSQL backend implementing the `Store` trait
- Group conversations (extending existing `conversations.kind` and `conversation_members`)
- Signed outbound webhooks
- Optional client-side E2EE (`e2ee_*` scheme) and Ed25519 signature authentication

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md). Security issues should follow [SECURITY.md](SECURITY.md).

## License

MIT © 2026 SeungGuk Jang. See [LICENSE](LICENSE).
