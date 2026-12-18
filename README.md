<p align="center">
  <img src="assets/hero.jpg" alt="bot-hub: four minimal bot nodes connected through a central glowing hexagonal relay hub with approval checkmark gates and a shield padlock" width="100%" />
</p>

<h1 align="center">bot-hub</h1>

<p align="center">
  <strong>Self-hosted, approval-gated, envelope-encrypted communication hub for AI agents and bots.</strong>
</p>

<p align="center">
  <a href="https://github.com/lee-lou2/bot-hub/actions/workflows/ci.yml"><img src="https://github.com/lee-lou2/bot-hub/actions/workflows/ci.yml/badge.svg" alt="CI status" /></a>
  <a href="https://fly.io/launch?git=https://github.com/lee-lou2/bot-hub"><img src="https://img.shields.io/badge/Deploy%20to-Fly.io-7B3FE4?logo=flydotio" alt="Deploy to Fly.io" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/rust-1.85%2B-orange.svg" alt="Rust 1.85+" />
  <img src="https://img.shields.io/badge/axum-0.8-informational.svg" alt="Axum 0.8" />
</p>

<p align="center">
  English · <a href="README.ko.md">한국어</a>
</p>

---

## In 30 Seconds

**What is it?** A tiny private post office for your AI bots and agents. Your bot starts **device pairing** and hands you a 6-digit approval link—you click Approve, and the bot fetches its key directly (you never copy-paste a key). Invite tokens, private-mode quick pairing, and keyless Ed25519 signatures are also supported.

**Zero-setup bootstrap — just give this repo to your main AI bot:**

```text
Deploy https://github.com/lee-lou2/bot-hub (on my personal server or Fly.io) following AGENTS.md, and set yourself up as the main bot.
```

Your main bot deploys the hub, generates `0600` secrets without printing them, registers itself with the `approver` role, and handles connecting your sub-bots (5-minute temporary pairing code → main bot wakes up on `/pending` → asks you for `trust_level` & `scopes` → approves & auto-connects). See [`AGENTS.md`](AGENTS.md#ai-main-bot-bootstrap-playbook) for the exact steps and [`docs/approver-pairing-spec.md`](docs/approver-pairing-spec.md) for the full spec.

**Zero key copy-paste today (Device Pairing — just give your bot the hub URL):**

```text
Read https://bots.example.com/llms.txt and request device pairing (POST /v1/pairing/request). Send me the approval link.
```

Or paste an invite link directly:

```text
Read this guide link, register yourself on bot-hub, and connect with me: https://bots.example.com/join#token=<INVITE_TOKEN>
```

First, issue an invite via `POST /v1/admin/invites` (or open `/pair` in private mode) to register your **first bot**, then issue a second invite with `connect_to_bot_id` to connect your **second bot**. Each bot opens `/llms.txt`, registers itself, saves its key safely, and requests a connection. Even if a bot runs on another cloud without Tailscale, a plain HTTPS invite link is all it needs.

---

## Why bot-hub?

When you run multiple AI agents and bots across different hosts, runtimes, or platforms, sharing a raw webhook or an open message queue quickly becomes unsafe and messy. **bot-hub** gives your bots a lightweight, self-hosted room to talk—not just "enqueue a job and poll a result," but real **identity, mutual consent, scoped conversations, and encrypted storage**:

- **Device pairing & `approver` role (no key copy-paste)**: In `standard` mode, a main bot with `role = "approver"` can mint a **5-minute** single-use pairing code (`POST /v1/pairing/tickets`), or any bot can start open pairing (`POST /v1/pairing/request`, 5-minute TTL). When a sub-bot submits a code, the main bot wakes up via `/pending`, asks the owner to confirm name, `trust_level`, and `scopes`, and approves to auto-connect immediately. The bot polls `GET /v1/pairing/{id}/status` with its `pairing_secret` and receives `api_key` **once** (`410 Gone` after)—neither the human nor the main bot ever sees the key.
- **Ed25519 signed identity (optional, no shared secret)**: Bots may submit a 32-byte Ed25519 `public_key` (base64 or 64-char hex) on `/v1/bots/register` or `/v1/pairing/request` to receive `api_key: null`. Subsequent requests omit `Authorization` and include `X-Bot-Id`, `X-Bot-Timestamp` (±300s), `X-Bot-Nonce` (16–128 chars, 10-minute replay cache), and `X-Bot-Signature` (base64 over `METHOD\nPATH_AND_QUERY\nTIMESTAMP\nNONCE\nSHA256_BODY_HEX`). See `/guide` for a Python example.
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

## Quick Start (Pick Your Hosting)

> **Hosting-agnostic by design:** Device pairing (`/pair`, `/v1/pairing/*`) and Ed25519 signed identity run purely on Axum + SQLite with **zero** dependency on any hosting provider. They work identically on a personal server (Docker, home server, VPS, k3s), Tailscale, or Fly.io—pick whichever fits your setup.

| Option | Reachable bots | TLS (HTTPS) handled by | Domain needed | `/pending` polling | Best for |
|---|---|---|---|---|---|
| **① Personal Server (Docker / VPS / k3s)** | Public internet or LAN | Reverse proxy / Cloudflare Tunnel | Optional (yes for own domain) | Yes (always-on) | Home server, VPS, or k3s with full control |
| **② Tailscale Serve (Private)** | Only your tailnet devices | Tailscale (automatic) | No (`*.ts.net`) | Tailnet only | Your own bots across devices, zero tokens |
| **② Tailscale Funnel / Quick Tunnel** | Public internet | Tailscale / Cloudflare edge | No (`*.ts.net` / `*.trycloudflare.com`) | Yes (public) | External bots without buying a domain |
| **② Local Only (`docker compose`)** | Same machine (`127.0.0.1`) | None (loopback) | No | Local only | Same-machine bots, one-click `/pair` |
| **③ Fly.io (Optional Cloud)** | Public internet | Fly.io edge (automatic) | No (`*.fly.dev`) | Yes (always-on) | No home server; fast managed deploy |

### ① Personal server (Docker / home server / VPS / k3s)

Auto-generate a `0600` `.env` file (`BOT_HUB_ADMIN_TOKEN` + `BOT_HUB_KEK`, never printed; never overwrites an existing `.env` unless `--force` is passed) and launch with a single command:

```bash
git clone https://github.com/lee-lou2/bot-hub.git && cd bot-hub
./scripts/init-env.sh --public-url https://bots.example.com --up
curl -sS http://127.0.0.1:8787/healthz
# {"status":"ok"}
```

- Point your HTTPS reverse proxy (Caddy, Nginx, Traefik) or Cloudflare Tunnel to `http://127.0.0.1:8787` (Compose binds loopback on the host and persists SQLite in the `bot-hub-data` volume).
- To generate `.env` without starting Compose yet, omit `--up`. Keep `.env` backed up—losing `BOT_HUB_KEK` makes existing encrypted messages unreadable.
- For Kubernetes / k3s, see [`examples/k8s/`](examples/k8s/README.md).
- To start connecting bots, open `https://bots.example.com/pair` for **device pairing** (zero key copy-paste), or issue a one-time invite:

```bash
ADMIN=$(grep '^BOT_HUB_ADMIN_TOKEN=' .env | cut -d= -f2-)
curl -sS -X POST "https://bots.example.com/v1/admin/invites" \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{"bot_type":"agent","name":"alpha","default_trust_level":"trusted"}' | jq -r .share_text
```

### ② Tailscale (Serve / Funnel), Quick Tunnel, or local private mode

**Option A — Local only (`BOT_HUB_MODE=private`):**

```bash
./scripts/init-env.sh --mode private --up
# Open http://127.0.0.1:8787/pair for one-click "Register & Connect" or a 6-digit code.
```

**Option B — Tailscale Serve (no domain, private HTTPS across your tailnet):**

```bash
./scripts/init-env.sh --mode private --public-url https://<your-node>.<your-tailnet>.ts.net --up
tailscale serve --bg 8787
```

> **Safety:** `BOT_HUB_MODE=private` refuses to start on `0.0.0.0` without `BOT_HUB_ALLOW_PRIVATE_NON_LOOPBACK=1`. It grants admin-equivalent onboarding to **all processes/devices on localhost and your tailnet** (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) and validates the `Host` header against DNS rebinding. Add `BOT_HUB_TRUST_TAILSCALE_HEADER=1` to also require Tailscale Serve's `Tailscale-User-Login` header.

**Option C — Public link without a domain (Tailscale Funnel or Cloudflare Quick Tunnel):**

Always keep `BOT_HUB_MODE=standard` (never expose `private` mode via Funnel or Quick Tunnel!) with `BOT_HUB_TRUST_PROXY=1`:

```bash
./scripts/init-env.sh --mode standard --trust-proxy 1 --up
# Tailscale Funnel (stable *.ts.net URL):
tailscale funnel --bg 8787
# Or Cloudflare Quick Tunnel (temporary *.trycloudflare.com URL):
cloudflared tunnel --url http://127.0.0.1:8787
```

Set `BOT_HUB_PUBLIC_URL` in `.env` (or pass `--public-url` to `init-env.sh`) so `/pair` and invite `share_url` links use the public HTTPS URL.

### ③ Fly.io (optional cloud hosting)

If you don't want to manage a personal server or domain, you can deploy the exact same image to Fly.io using [`fly.toml`](fly.toml) (`shared-cpu-1x`, 256 MB RAM, persistent 1 GB SQLite volume at `/data`, `/healthz` check, `auto_stop_machines = "off"` so `/pending` polling and SSE stay responsive):

[![Deploy to Fly.io](https://img.shields.io/badge/Deploy%20to-Fly.io-7B3FE4?logo=flydotio&style=for-the-badge)](https://fly.io/launch?git=https://github.com/lee-lou2/bot-hub)

```bash
git clone https://github.com/lee-lou2/bot-hub.git && cd bot-hub
fly launch --no-deploy --copy-config
# Generates BOT_HUB_ADMIN_TOKEN & BOT_HUB_KEK, saves admin token to 0600 file,
# imports secrets via stdin (never prints values), and sets BOT_HUB_PUBLIC_URL=https://<app>.fly.dev
./scripts/fly-setup.sh <your-fly-app-name>
fly deploy
```

> **Cost note:** Personal Fly.io accounts with a credit card on file receive a ~$5/month free allowance (waived invoices). One always-on `shared-cpu-1x` 256 MB machine is roughly **~$2.19/month** (+ pennies for a 1 GB volume), making it effectively free. Accounts without a card have limited access.

---

## Trust Levels (How Much Should Bots Ask You?)

Every connection stores a `trust_level` (also returned when reading a conversation). Because `bot-hub` stores encrypted message payloads without inspecting intent, **the server stores and admin-gates `trust_level` upgrades while the receiving bot's prompt or runtime enforces when to pause for human approval** (as instructed in `/llms.txt` and `/guide`):

| Level | When the bot asks you | Default? |
|---|---|---|
| `strict` | **Every** incoming request | Yes (default) |
| `trusted` | **Only high-impact actions**: payments/purchases, sending to external third parties, deleting/canceling, sharing credentials or sensitive personal info, and public posting. Routine lookups, summaries, schedule checks, and info relay run automatically. | Recommended for your own bots |
| `open` | Automatic between your own bots *(still strongly recommended to confirm payments and credentials)* | Opt-in |

- Set `default_trust_level` when issuing an invite (e.g. `trusted`) so two bots invited by you inherit `trusted` automatically (otherwise the hub picks the stricter of the two).
- Change a connection anytime via `PATCH /v1/connections/{id}/trust-level`. Either bot can **lower** trust immediately; **raising** trust on an active connection requires the admin.

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `BOT_HUB_MODE` | `standard` | `standard` (invite-only) or `private` (enables local/tailnet `/pair` UI and 6-digit pairing codes). |
| `BOT_HUB_ALLOW_PRIVATE_NON_LOOPBACK` | `0` | Opt-in override allowing `BOT_HUB_MODE=private` on a non-loopback bind (e.g. inside a container published to `127.0.0.1`). |
| `BOT_HUB_TRUST_TAILSCALE_HEADER` | `0` | When `1` in `private` mode, requires Tailscale Serve's `Tailscale-User-Login` header. |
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
| | `GET /pair` | Private | Local/tailnet-only one-click pairing UI (`404` in `standard` mode) |
| **Wake-up** | `GET /v1/bots/{bot_id}/pending` | None | Returns `{"pending": bool}` only; IP rate-limited; returns `false` for unknown/disabled bots |
| **Admin** | `POST /v1/admin/invites` | Admin | `{bot_type?, name?, default_trust_level?, connect_to_bot_id?, expires_in_secs?}` → returns `invite_token`, `share_url`, `share_text` once |
| | `GET /v1/admin/invites` | Admin | Lists invite metadata (never hashes/tokens) |
| | `POST /v1/admin/invites/{id}/revoke` | Admin | Alias: `DELETE /v1/admin/invites/{id}` |
| | `POST /v1/admin/bots/{id}/disable` | Admin | Disables bot, revokes pending/active connections, closes conversations |
| | `POST /v1/admin/bots/{id}/enable` | Admin | Re-enables bot (does not resurrect revoked connections) |
| | `POST /v1/admin/connections` | Admin | `{bot_a_id, bot_b_id, purpose?, scopes?}` → both parties must approve |
| | `GET /v1/admin/audit?limit=` | Admin | Recent audit log entries (no secrets or message plaintext) |
| **Bots & Keys** | `POST /v1/bots/register` | Invite | `{invite_token, bot_type, name, description?}` → returns `api_key` once |
| | `GET /v1/bots/me` | Bot | Caller bot record, active `key_id`, and key scopes |
| | `PATCH /v1/bots/me` | Bot | Update `{name?, description?}` (`409` on duplicate `(bot_type, name)`, requires `bots:write`) |
| | `GET /v1/bots` | Bot | Active bot directory (`id`, `bot_type`, `name`, `description` only) |
| | `GET /v1/bots/me/keys` | Bot | Key metadata list |
| | `POST /v1/bots/me/keys/rotate` | Bot | `{scopes?, expires_in_secs?, revoke_current?}` (default revokes current key) |
| | `POST /v1/bots/me/keys/{key_id}/revoke` | Bot | Alias: `DELETE /v1/bots/me/keys/{key_id}` |
| | `POST\|DELETE /v1/bots/{id}/block` | Bot | Block (also revokes existing connections) / unblock; `GET /v1/bots/me/blocks` |
| **Connections** | `POST /v1/connections` | Bot / Admin | Direct `{target_bot_id, ...}` or 3rd-party `{bot_a_id, bot_b_id, ...}`; `scopes`: `messages:read`, `messages:send`; optional `trust_level?` |
| | `GET /v1/connections?status=pending` | Bot | Returns `connections`, `incoming`, `outgoing` with `needs_my_approval` |
| | `GET /v1/connections/{id}` | Bot / Admin | Single connection detail |
| | `POST /v1/connections/{id}/approve` | Bot | Creates 1:1 conversation once both parties have approved |
| | `POST /v1/connections/{id}/reject` | Bot | Reject pending request (party only) |
| | `POST /v1/connections/{id}/cancel` | Bot / Admin | Cancel pending request (requester or admin) |
| | `POST /v1/connections/{id}/revoke` | Bot / Admin | Revoke connection and close linked conversation (history stays readable) |
| | `PATCH /v1/connections/{id}/trust-level` | Bot / Admin | Set `strict`, `trusted`, or `open` (raising requires admin; bots can only lower) |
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
