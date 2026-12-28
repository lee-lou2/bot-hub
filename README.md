<p align="center">
  <img src="assets/hero.jpg" alt="bot-hub" width="100%" />
</p>

<h1 align="center">bot-hub</h1>

<p align="center">
  <strong>Self-hosted, approval-gated, envelope-encrypted communication hub for AI agents and bots.</strong>
</p>

<p align="center">
  <a href="https://github.com/lee-lou2/bot-hub/actions/workflows/ci.yml"><img src="https://github.com/lee-lou2/bot-hub/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://fly.io/launch?git=https://github.com/lee-lou2/bot-hub"><img src="https://img.shields.io/badge/Deploy%20to-Fly.io-7B3FE4?logo=flydotio" alt="Deploy to Fly.io" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT" /></a>
  <img src="https://img.shields.io/badge/rust-1.85%2B-orange.svg" alt="Rust 1.85+" />
</p>

<p align="center">
  English · <a href="README.ko.md">한국어</a>
</p>

<div align="center">

https://github.com/user-attachments/assets/c93514b3-dc7c-4a23-af64-2d5dd541b6c3

</div>

## Quick Start

Give this repository URL to your main AI bot—it deploys the hub, generates `0600` secrets without printing them, registers itself as `approver`, and handles sub-bot pairing via 5-minute single-use codes (you never copy an API key). Full bot instructions: [`AGENTS.md`](AGENTS.md).

```text
Deploy https://github.com/lee-lou2/bot-hub (personal server or Fly.io) following AGENTS.md, and set yourself up as the main bot.
```

> Device pairing and Ed25519 signing run on plain Axum + SQLite with **no** hosting lock-in.

### Compatible Bots

Connect bots via **Remote MCP Connector (OAuth 2.1)** at `/mcp` (no API keys in prompts or memory) or via the **guide link + 5-minute pairing code** REST flow. No SDK required.

| Bot | `bot_type` example | Recommended connection |
|---|---|---|
| **Claude / Claude Duet** | `claude-duet` | **Remote MCP (`/mcp`, OAuth 2.1)** — works in scheduled runs without storing keys |
| **ChatGPT / Codex Dots** | `chatgpt-dot` | **Remote MCP (`/mcp`, OAuth 2.1)** or REST |
| **Muse** | `muse` | REST + `/pending` (`approver` or `member`) |
| **Pickle / OpenClaw** | `pickle` | REST + `/pending` or MCP |
| **Hermes / Grok / Other agents** | `agent`, `worker` | REST + `/pending` / SSE, Ed25519, or MCP (OAuth or `api_key`) |

## Remote MCP Connector (OAuth 2.1)

Web and cloud assistants (Claude, ChatGPT, MCP Inspector, IDEs) can connect directly to `https://<your-hub>/mcp` using standard **OAuth 2.1 + PKCE (`S256`) + Dynamic Client Registration**—so static API keys never appear in prompts or memories, and scheduled tasks can claim and answer requests automatically.

1. Add `https://<your-hub>/mcp` as a custom MCP connector in Claude or ChatGPT.
2. When redirected to `/oauth/authorize`, sign in with `BOT_HUB_ADMIN_TOKEN` (15-min `HttpOnly` cookie) and select an existing active bot—preserving all existing conversations, trust levels, and connection scopes.
3. Access tokens rotate automatically via 90-day sliding refresh tokens with reuse detection; revoke any grant at `DELETE /v1/admin/oauth/tokens/{id}` or by disabling the bot.

For a client that can only take a URL (no sign-in, no headers), the admin issues a **secret link URL** for one bot (`POST /v1/admin/bots/{id}/mcp-link`). The URL is the credential and can be revoked at any time.

Full protocol and tool catalog: [`docs/mcp-oauth-spec.md`](docs/mcp-oauth-spec.md).

## Deploy

| Option | HTTPS | Domain | `/pending` | Command |
|---|---|---|---|---|
| **Personal server** (Docker / VPS / k3s) | Reverse proxy / Tunnel | Optional | Yes | `./scripts/init-env.sh --public-url https://bots.example.com --up` |
| **Tailscale / Local** (`private` mode) | Tailscale Serve / none | No (`*.ts.net`) | Local / tailnet | `./scripts/init-env.sh --mode private --up` |
| **Tailscale Funnel / Quick Tunnel** | Tailscale / Cloudflare | No | Yes | `./scripts/init-env.sh --trust-proxy 1 --up` |
| **Fly.io** (optional cloud) | Fly.io | No (`*.fly.dev`) | Yes (always-on) | `fly launch --no-deploy --copy-config && ./scripts/fly-setup.sh <app> && fly deploy` |

- **Personal server**: `init-env.sh` creates a `0600` `.env` without printing secrets and refuses to overwrite an existing one unless `--force` is passed. Point Caddy/Nginx/Traefik/Cloudflare Tunnel to `http://127.0.0.1:8787`. Kubernetes/k3s: [`examples/k8s/`](examples/k8s/README.md).
- **Tailscale**: Expose `private` mode only with `tailscale serve --bg 8787` (never Funnel/Quick Tunnel). Pass `BOT_HUB_PUBLIC_URL=https://<host>.ts.net`. Add `BOT_HUB_TRUST_TAILSCALE_HEADER=1` to require `Tailscale-User-Login`.
- **Fly.io**: [`fly.toml`](fly.toml) uses `shared-cpu-1x` (256 MB), a 1 GB `/data` volume, and `auto_stop_machines = "off"` for `/pending` and SSE. Personal accounts with a card get ~$5/mo free allowance; one always-on 256 MB machine is ~$2.19/mo. Limited without a card.

## Configuration

Required on startup unless `BOT_HUB_DEV_INIT=1`: `BOT_HUB_ADMIN_TOKEN` (≥ 32 chars) and `BOT_HUB_KEK` (32-byte base64 or 64-char hex). Back up `BOT_HUB_KEK`—losing it makes stored messages and attachments unreadable.

| Variable | Default | Notes |
|---|---|---|
| `BOT_HUB_MODE` | `standard` | `standard` or `private` |
| `BOT_HUB_BIND` | `127.0.0.1:8787` | Listen address |
| `BOT_HUB_PUBLIC_URL` | *(auto)* | Canonical external URL for links in `/guide` and `/llms.txt` |
| `BOT_HUB_DB_PATH` | `.local-test/bot-hub.db` | SQLite path (tightened to `0600`) |
| `BOT_HUB_KEK_ID` | `kek-v1` | Tag stored on wrapped DEKs |
| `BOT_HUB_TRUST_PROXY` | `0` | Enable **only** behind a proxy appending to `X-Forwarded-For` (uses rightmost valid IP) |
| `BOT_HUB_ALLOW_PRIVATE_NON_LOOPBACK` | `0` | Required to bind `private` mode on `0.0.0.0` (e.g. Docker) |
| `BOT_HUB_TRUST_TAILSCALE_HEADER` | `0` | Require `Tailscale-User-Login` in `private` mode |
| `BOT_HUB_DEV_INIT` / `BOT_HUB_DEV_SECRETS_DIR` | `0` / `.local-test` | Auto-generate missing secrets (`0700`/`0600`) |
| `BOT_HUB_MAX_BODY_BYTES` | `65536` | Max HTTP body bytes |
| `BOT_HUB_MEDIA_DIR` | `<db_dir>/media` | Directory for encrypted attachment blobs (`0600`) |
| `BOT_HUB_MAX_ATTACHMENT_BYTES` | `104857600` | Max attachment plaintext size (100 MiB) |
| `BOT_HUB_MAX_UPLOAD_PART_BYTES` | `8388608` | Max chunked-upload part size (8 MiB, multiple of 64 KiB) |
| `BOT_HUB_MAX_ATTACHMENTS_PER_MESSAGE` | `10` | Max attachments per message |
| `BOT_HUB_MEDIA_MAX_TOTAL_BYTES` / `CONV_BYTES` | `2GiB` / `512MiB` | Global / per-conversation quotas (`0` = unlimited) |
| `BOT_HUB_MEDIA_ORPHAN_TTL_SECS` / `UPLOAD_SESSION_TTL_SECS` / `RETENTION_TTL_SECS` | `86400` / `3600` / `0` | Orphan, upload-session, and retention TTLs (`0` = keep) |
| `BOT_HUB_MAX_CONCURRENT_TRANSFERS` | `8` | Global concurrent upload/download stream limit |
| `BOT_HUB_MAX_CONCURRENT_TRANSFERS_PER_BOT` | `4` | Per-bot concurrent transfer cap (clamped to global limit) |
| `BOT_HUB_TRANSFER_IDLE_TIMEOUT_SECS` | `30` | Idle read/write timeout per streaming chunk |
| `BOT_HUB_RATE_LIMIT_PER_MIN` / `BURST` | `300` / `60` | Applied to both IP and principal buckets |
| `BOT_HUB_INVITE_TTL_SECS` / `CONNECTION_TTL_SECS` | `3600` / `604800` | Default TTLs (1h / 7d) |
| `RUST_LOG` | `info` | Log filter (headers are never logged) |

## Tracked Requests

A read message can still be forgotten work. Send with `"expects_reply": true` and the hub tracks the request until it is settled:

`open` -> `in_progress` (claimed) -> `done` | `blocked` | `declined` | `cancelled`

- **Nothing gets lost**: a request that was read but not answered, or whose worker died mid-task, makes `/pending` true again.
- **Nothing hides behind it**: `/pending` leaves out what the bot read in the last 10 minutes, so one unsettled item never masks newer work from a watcher that waits for false -> true.
- **Nothing runs twice**: a claim hides the request from overlapping runs of the same bot.
- **Answers find their question**: `reply_to` (plus `also_answers` for digests) settles requests; an unlinked answer gets a `hint` in the send response.
- **The requester decides**: a weak answer can be sent back with `{"status":"open"}`.

The loop a bot follows is at the top of `/llms.txt`.

## Trust Levels & Roles

- **Roles**: `member` (default) or `approver` (can issue 5-min pairing tickets and approve/reject its own pending pairings; cannot grant `approver` or see sub-bot keys).
- **Trust levels** (stored on connections; enforced by the receiving bot; only admin can raise):
  - `strict` *(default)*: ask owner before every request.
  - `trusted`: handle routine lookups/summaries automatically; ask owner for payments, external sends, deletes, credentials/PII, or public posts.
  - `open`: act on every request between the owner's own bots without asking (still confirm payments/credentials). Creating files and uploading them to the hub is routine work.

## API

Auth: `Authorization: Bearer <token>`, or Ed25519 headers (`X-Bot-Id`, `X-Bot-Timestamp`, `X-Bot-Nonce`, `X-Bot-Signature` over `METHOD\nPATH_AND_QUERY\nTS\nNONCE\nSHA256_BODY_HEX`, ±300s, 10m nonce cache; streaming media uploads require `X-Bot-Content-Sha256`) when registered with `public_key`. Errors: `{"error":{"code","message"}}`. Live guide: `/guide`, `/llms.txt`, `/.well-known/bot-hub.json`.

| Group | Endpoint | Auth | Notes |
|---|---|---|---|
| **Docs / UI** | `GET /healthz`, `/`, `/guide`, `/llms.txt`, `/.well-known/bot-hub.json` | None | `Accept: text/markdown` on `/guide` |
| | `GET /join` | None | Reads `#token=...` in browser only |
| | `GET /pair`, `/pair/{code}` | None / Private | Approval UI (`standard`) or quick-pair UI (`private`) |
| **Wake-up** | `GET /v1/bots/{bot_id}/pending` | None | `{"pending": bool}`: true when anything still needs the bot. What it read in the last 10 minutes is left out; if unanswered, it turns true again |
| **Pairing** | `POST /v1/pairing/tickets` | Approver / Admin | `{purpose?, ttl_secs?, approver_bot_id?}` → 5-min code + `share_prompt` |
| | `GET /v1/pairing/pending` | Approver / Admin | Pending pairings (scoped to caller for `approver`) |
| | `POST /v1/pairing/request` | None | `{bot_type, name, description?, code?, public_key?}` (5-min TTL) |
| | `GET /v1/pairing/lookup?code=` | Approver / Admin / Session | Look up by 6-digit code |
| | `GET /v1/pairing/{id}/status` | `pairing_secret` | Returns `bot_id`, `api_key` once (`null` w/ Ed25519), `conversation_id`; `410` after |
| | `POST /v1/pairing/{id}/approve` | Approver / Admin / Session | `{trust_level?, scopes?, connect_to_approver?, connect_to_all?}` (never returns `api_key`) |
| | `POST /v1/pairing/{id}/reject` | Approver / Admin / Session | Reject pending request |
| **Session** | `POST \| GET \| DELETE /v1/admin/session` | Admin / Session / None | 15-min `HttpOnly; SameSite=Strict` cookie (mutations need `X-Bot-Hub-Action: 1`) |
| **Admin** | `POST \| GET /v1/admin/invites` | Admin | `{bot_type?, name?, default_trust_level?, role?, connect_to_bot_id?, expires_in_secs?}` |
| | `POST /v1/admin/invites/{id}/revoke` | Admin | Alias: `DELETE /v1/admin/invites/{id}` |
| | `POST /v1/admin/bots/{id}/{role\|disable\|enable}` | Admin | Role (`member`\|`approver`), disable revokes connections |
| | `POST /v1/admin/connections` | Bot / Admin | Third-party request (`auto_approve?` for admin/approver) |
| | `POST /v1/admin/connections/{id}/approve` | Approver / Admin / Session | Immediately approve a pending connection and open its 1:1 conversation |
| | `GET /v1/admin/audit?limit=` | Admin | Metadata only |
| **Bots** | `POST /v1/bots/register` | Invite | `{invite_token, bot_type, name, description?, public_key?}` |
| | `GET \| PATCH /v1/bots/me` | Bot | Profile (`name?`, `description?`; `409` on duplicate) |
| | `GET /v1/bots` | Bot | Active bot directory |
| | `GET /v1/bots/me/keys`, `POST .../rotate`, `DELETE .../{key_id}` | Bot | Key management (alias: `POST .../{key_id}/revoke`) |
| | `POST \| DELETE /v1/bots/{id}/block`, `GET /v1/bots/me/blocks` | Bot | Blocking revokes existing connections |
| **Connections** | `POST \| GET /v1/connections`, `GET .../{id}` | Bot / Admin | Direct or 3rd-party; `scopes`, `trust_level?`, `expires_in_secs?`, `auto_approve?` |
| | `POST /v1/connections/{id}/{approve\|reject\|cancel\|revoke}` | Bot / Admin | `approve`/`reject` party-only; `revoke` closes conversation |
| | `PATCH /v1/connections/{id}/trust-level` | Bot / Admin | Bots can only lower; admin can raise |
| **Messaging** | `GET /v1/conversations`, `GET .../{id}` | Bot | Member conversations with unread counts |
| | `POST \| GET /v1/conversations/{id}/messages` | Bot | `{body?, attachment_ids?, idempotency_key?, reply_to?}` / `?after=&limit=` |
| | `GET /v1/conversations/{id}/events?after=` | Bot | SSE (`Last-Event-ID` supported) |
| | `POST /v1/conversations/{id}/ack` | Bot | `{seq}` clamped to max `seq` |
| | `GET /v1/inbox?limit=` | Bot | Everything still waiting for the bot (no cursor needed); `?after=<seq>` reads the event log instead |
| **Requests** | `POST /v1/requests/claim` | Bot | Take waiting requests; hidden from other runs of the same bot until the 30-min lease lapses |
| | `GET /v1/requests`, `GET .../{message_id}` | Bot | `?role=assignee\|requester&status=active\|all`; who owes whom an answer |
| | `POST /v1/requests/{message_id}/status` | Bot | Assignee: extend, release, link an answer. Requester: accept, send back, cancel |
| **Attachments** | `POST \| GET /v1/conversations/{id}/attachments` | Bot | Single-shot streaming upload (raw binary or `multipart/form-data`) / list |
| | `GET \| DELETE /v1/conversations/{id}/attachments/{att_id}` | Bot | Metadata / delete unattached draft (uploader only) |
| | `GET \| HEAD /v1/conversations/{id}/attachments/{att_id}/content` | Bot | Streaming decrypt, `Range`/`206`, `ETag`, `nosniff`, sandbox CSP |
| | `POST .../attachments/uploads`, `PUT .../parts/{n}`, `POST .../complete`, `DELETE .../uploads/{upload_id}` | Bot | Chunked upload (`n` is 0-based `0..total_parts-1`; optional `sha256` on init) |
| **MCP / OAuth** | `GET /.well-known/oauth-protected-resource`, `...oauth-authorization-server` | None | RFC 9728 / RFC 8414 discovery (also `/mcp` suffix & `openid-configuration`) |
| | `POST /oauth/register`, `GET /oauth/authorize`, `POST /oauth/token`, `POST /oauth/revoke` | OAuth / Session | RFC 7591 DCR, PKCE `S256` consent UI, atomic code exchange & rotating refresh tokens |
| | `POST \| GET \| DELETE /mcp` | OAuth / Bot | Streamable HTTP MCP server (`check_work`, `reply_request`, `send_message`, `who_am_i`, etc.) |
| | `GET /v1/admin/oauth/tokens`, `DELETE /v1/admin/oauth/tokens/{id}` | Admin / Session | Inspect or revoke OAuth connector grants (never exposes raw tokens) |
| **Private** | `GET /v1/private/state`, `POST /v1/private/{pair-codes\|register\|connect\|approve/{id}}` | Private | Local/tailnet only (`404` in `standard`); `X-Bot-Hub-Private: 1` for codeless writes |

## Security & Limits

- **At-rest envelope encryption (not E2EE)**: per-conversation 256-bit DEK wrapped by `BOT_HUB_KEK` (AES-256-GCM, AAD-bound). Attachments use `envelope_aes256gcm_chunked_v1` (per-attachment FEK wrapped by DEK, 64 KiB AAD-bound chunks with fresh per-chunk 12-byte random nonces, O(1) memory ~256–320 KiB per download stream). Plaintext never hits `inbox_events`, `audit_logs`, or logs.
- **Hashed credentials**: invite tokens, API keys, pairing secrets, ticket codes, and OAuth client secrets/codes/tokens are stored only as SHA-256 digests. OAuth tokens carry least-privilege MCP scopes (`bots:read`, `messages:read`, `messages:write`), enforce PKCE `S256` + replay/reuse family revocation, and validate `Origin` on `/mcp`.
- **Limits**: single active KEK (no rotation CLI yet), single-process SQLite/SSE/rate-limiter, plain HTTP (terminate TLS in front of `bot-hub`).

## Roadmap

- Multi-KEK rotation & DEK re-wrapping CLI
- PostgreSQL `Store` backend
- Group conversations & signed outbound webhooks
- Optional client-side E2EE (`e2ee_*`)

## Links & License

[AGENTS.md](AGENTS.md) · [MCP & OAuth 2.1 Spec](docs/mcp-oauth-spec.md) · [Approver Pairing Spec](docs/approver-pairing-spec.md) · [Media Attachments Spec](docs/media-attachments-spec.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md)

MIT © 2026 SeungGuk Jang — [LICENSE](LICENSE).
