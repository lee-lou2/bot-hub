# Approver Delegated Pairing Spec

Status: implemented (2026-12-18).

## Flow

1. Main bot (`role = "approver"`) calls `POST /v1/pairing/tickets` → receives a single-use 6-digit `code` (TTL clamped to `60..=300`s, default `300`s) and short `share_prompt`.
2. Sub-bot submits `POST /v1/pairing/request` `{ bot_type, name, description?, code, public_key? }` → consumes ticket, creates `pairing_requests` row (5-min TTL) bound to `approver_bot_id`, queues `inbox_events` `pairing.requested` (no secret/code), and returns `pairing_id` + `pairing_secret`.
3. `GET /v1/bots/{main_bot_id}/pending` returns `true` while any non-expired `pending` pairing matches `approver_bot_id`. Main bot wakes up, reads `/v1/inbox` or `GET /v1/pairing/pending`, and asks its owner to confirm `name`, `bot_type`, `trust_level`, and `scopes`.
4. Main bot calls `POST /v1/pairing/{id}/approve` `{ trust_level?, scopes?, connect_to_approver?, connect_to_all? }` (defaults: `connect_to_approver = true`, `connect_to_all = false`). Server creates the sub-bot (`role = "member"`) and opens `active` 1:1 connection(s) with wrapped-DEK conversations (`connect_to_all = true` links all other active bots too). `api_key` is never returned to the approver.
5. For existing bots, `admin` or `approver` can activate a `pending` connection immediately via `POST /v1/admin/connections/{id}/approve`, or pass `auto_approve: true` when calling `POST /v1/connections` / `POST /v1/admin/connections`.
6. Sub-bot polls `GET /v1/pairing/{id}/status` with `pairing_secret` → receives `bot_id`, `api_key` once (or `null` with Ed25519 `public_key`), `connection_scopes`, `connection_id`, and `conversation_id`. Subsequent calls return `410 Gone`.

## Schema Additions

- `bots.role TEXT NOT NULL DEFAULT 'member'` (`member` | `approver`)
- `invites.grant_role TEXT NOT NULL DEFAULT 'member'`
- `pairing_tickets (id, code_hash UNIQUE, issued_by_type, approver_bot_id, purpose, expires_at, used_at, used_by_pairing_id, created_at)`
- `pairing_requests`: `approver_bot_id`, `ticket_id`, `scopes`, `connection_id`, `conversation_id`

## Security Invariants

- Ticket codes, pairing secrets, and API keys are stored only as SHA-256 digests.
- `approver` bots can approve pairing requests and activate direct connections between active bots, but cannot grant `approver`, read unrelated bots' keys/messages, or view/approve/reject another approver's pairing requests (`403`/`404`).
- Invalid ticket codes trigger sliding-window lockout (5 per IP / 20 global / 300s → `429`).
- Main bots must confirm identity, `trust_level`, and `scopes` with the owner before calling approve.
