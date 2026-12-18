# Main-Bot Bootstrap & Approver Delegated Pairing Spec

> **Status:** Design spec (2026-12-18). Defines the target end-to-end UX where a human only gives the GitHub URL to their main AI bot and approves sub-bot requests in chat—never touching API keys or admin tokens manually.
>
> **Current vs. Target:** Open device pairing (`/v1/pairing/request`, `/pair/<code>`, 10-minute TTL, admin Bearer/cookie approval) and Ed25519 signed identity are already implemented. The `approver` role, 5-minute ticket TTL, `pending` wake-up for pairing requests, and atomic auto-connect with per-sub-bot `scopes` below are the next implementation step.

---

## 1. End-to-End Target UX (5 Steps)

1. **Main-bot bootstrap (zero manual setup):** The owner gives `https://github.com/lee-lou2/bot-hub` to their main admin bot and says: *"Deploy this and set yourself up as the main bot."* The main bot deploys `bot-hub` to **Fly.io** (`fly launch` + `scripts/fly-setup.sh`) **or** a **personal server** (`scripts/init-env.sh --up` + reverse proxy / Tailscale / k3s), registers itself as the main bot, and assumes the `approver` role.
2. **Short sub-bot prompt:** When the owner wants to add a sub-bot, the main bot mints a short-lived temporary pairing code (**5-minute TTL**) and produces a single, very short prompt containing the hub's guide link (`/llms.txt`) and the temporary code.
3. **Sub-bot request & main-bot alert:** The owner pastes that short prompt into the sub-bot. The sub-bot calls `POST /v1/pairing/request` with the code, its `bot_type`, and `name`. The hub marks the main bot's `GET /v1/bots/{main_bot_id}/pending` as `true` and queues a `pairing.requested` inbox event. The main bot wakes up and asks the owner: *"Sub-bot `<name>` (`<bot_type>`) requested to register—was this you?"*
4. **Permissioned approval & instant connection:** When confirming, the main bot asks the owner for the sub-bot's **`trust_level`** (`strict` | `trusted` | `open`) and **`scopes`** (`messages:read`, `messages:send`). On approval, the hub creates the sub-bot **and** atomically opens an `active` connection + encrypted conversation between the main bot and the sub-bot. The sub-bot receives `bot_id`, `api_key` (once, or `null` for Ed25519), and `conversation_id` on its next poll.
5. **5-minute TTL for first-auth tokens / pairing codes:** Both approver-issued temporary pairing codes and `POST /v1/pairing/request` first-auth pairing tokens expire after **5 minutes (300 seconds)** by default (and cannot exceed 300s).

```mermaid
sequenceDiagram
    participant Owner
    participant Main as Main Bot (approver)
    participant Hub as bot-hub
    participant Sub as Sub-Bot

    Owner->>Main: "Deploy bot-hub & set yourself as main bot"
    Main->>Hub: Deploy (personal server or Fly.io) + bootstrap as approver
    Owner->>Main: "Give me a prompt for a new sub-bot"
    Main->>Hub: POST /v1/pairing/tickets (ttl=300s)
    Hub-->>Main: { code, expires_at (5m), share_prompt }
    Main-->>Owner: Short prompt (guide link + 6-digit code)

    Owner->>Sub: Paste short prompt
    Sub->>Hub: POST /v1/pairing/request { code, bot_type, name, public_key? }
    Hub->>Hub: Store pairing_request + push inbox_event(pairing.requested)
    Hub-->>Sub: { pairing_id, pairing_secret, interval_secs, expires_at (5m) }

    Main->>Hub: GET /v1/bots/{main_id}/pending (no auth)
    Hub-->>Main: { "pending": true }
    Main->>Hub: GET /v1/inbox (or GET /v1/pairing/pending)
    Main-->>Owner: "‘name’ (bot_type) wants to register. Approve? trust_level & scopes?"
    Owner-->>Main: "Yes, trusted, read+send"

    Main->>Hub: POST /v1/pairing/{id}/approve { trust_level, scopes, connect_to_approver: true }
    Hub->>Hub: Create sub-bot + active connection + wrapped-DEK conversation
    Hub-->>Main: { bot, connection, conversation_id } (NO api_key)

    Sub->>Hub: GET /v1/pairing/{id}/status (Bearer pairing_secret)
    Hub-->>Sub: { bot_id, api_key (once | null), connection_id, conversation_id }
```

---

## 2. Role Design: `approver`

### Why a Separate Role Instead of Keeping `BOT_HUB_ADMIN_TOKEN` Hot?
- `BOT_HUB_ADMIN_TOKEN` is root (can disable any bot, inspect all audit logs, create unrestricted invites, or escalate any connection).
- After initial bootstrap, the main bot stores `BOT_HUB_ADMIN_TOKEN` offline/locked away (or only in the owner's `0600` secret file) and operates day-to-day with its own bot credential carrying `role = "approver"`.
- An `approver` bot **can**:
  - Mint 5-minute temporary pairing tickets (`POST /v1/pairing/tickets`).
  - List/lookup pending pairing requests tied to itself (`GET /v1/pairing/pending`, `GET /v1/pairing/lookup`).
  - Approve or reject pending pairing requests tied to itself (`POST /v1/pairing/{id}/approve`, `POST /v1/pairing/{id}/reject`) with chosen `trust_level` and `scopes`.
- An `approver` bot **cannot**:
  - Issue another `approver` bot (newly paired bots are always `role = "member"`).
  - Disable/enable other bots, read `/v1/admin/audit`, or see any sub-bot's `api_key` or `pairing_secret`.
  - Raise `trust_level` on an already-active connection of another bot (still admin-only).
  - Approve a pairing request that was initiated by a **different** approver's ticket (unless it is an open human-initiated `/pair` request and an `admin` approves it).

### Extractor
- `ApproverOrAdminAuth` (in `src/auth.rs`):
  - Accepts `AdminAuth` (Bearer `BOT_HUB_ADMIN_TOKEN`), `AdminOrSessionAuth` (15m cookie + `X-Bot-Hub-Action: 1`), **or** `BotAuth` where `bot.status == "active" && bot.role == "approver"`.
  - Carries `actor: String` (`admin:bearer`, `admin:session`, or `bot:<bot_id>`) and `approver_bot_id: Option<String>`.

---

## 3. Data Model Changes (`src/store/migrations.sql` & `sqlite.rs`)

All migrations use idempotent `ensure_column` / `CREATE TABLE IF NOT EXISTS` inside `TransactionBehavior::Immediate` so existing databases upgrade without data loss:

1. **`bots` table**:
   - Add column `role TEXT NOT NULL DEFAULT 'member'` (`'member'` | `'approver'`).
2. **`invites` table**:
   - Add column `grant_role TEXT NOT NULL DEFAULT 'member'` (optional; allows bootstrapping the main bot in one step when an admin passes `role: "approver"` to `POST /v1/admin/invites`).
3. **`pairing_tickets` table** (new — short-lived temporary codes issued by an `approver` or `admin`):
   ```sql
   CREATE TABLE IF NOT EXISTS pairing_tickets (
       id TEXT PRIMARY KEY,
       code_hash TEXT NOT NULL UNIQUE,
       issued_by_type TEXT NOT NULL,      -- 'bot' | 'admin'
       approver_bot_id TEXT,              -- NULL if admin-issued without target approver
       purpose TEXT,
       expires_at TEXT NOT NULL,          -- max 300s (5m) from created_at
       used_at TEXT,
       used_by_pairing_id TEXT,
       created_at TEXT NOT NULL
   );
   CREATE INDEX IF NOT EXISTS idx_pairing_tickets_expires ON pairing_tickets(expires_at);
   ```
4. **`pairing_requests` table**:
   - Add column `approver_bot_id TEXT` (set from the matching ticket's `approver_bot_id`).
   - Add column `ticket_id TEXT`.
   - Add column `scopes TEXT` (JSON array of connection scopes chosen on approval).
   - Add column `connection_id TEXT` (populated when `connect_to_approver = true`).
   - Add column `conversation_id TEXT` (populated when `connect_to_approver = true`).
   - Default TTL constant `PAIRING_TTL_SECS` changed from `600` (10m) to **`300` (5m)**.

---

## 4. API Contract

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/v1/admin/bots/{id}/role` | `admin` | Set bot role: `{"role": "member" \| "approver"}` |
| `POST` | `/v1/pairing/tickets` | `approver \| admin` | Issue a 5-minute temporary pairing code + short `share_prompt` |
| `GET` | `/v1/pairing/pending` | `approver \| admin` | List non-expired `pending` pairing requests (filtered to `approver_bot_id` for approver bots; all for admin) |
| `POST` | `/v1/pairing/request` | `none` | Extended: accepts optional `code` (ticket). TTL is **300s (5m)**. If `code` matches a ticket, binds `approver_bot_id`, consumes ticket, and pushes `inbox_event` `pairing.requested` |
| `POST` | `/v1/pairing/{id}/approve` | `approver \| admin \| session` | Extended: accepts `{ trust_level?, scopes?, connect_to_approver? }`. Default `connect_to_approver = true` when `approver_bot_id` is set. Returns `{ pairing, bot, connection?, conversation_id? }` (never `api_key`) |
| `POST` | `/v1/pairing/{id}/reject` | `approver \| admin \| session` | Rejects a pending pairing request (scoped to `approver_bot_id` for approver bots) |
| `GET` | `/v1/pairing/{id}/status` | `pairing_secret` | Extended: on first claim after approval, returns `bot_id`, `api_key` (once or `null`), `trust_level`, `scopes`, `connection_id?`, `conversation_id?`. Subsequent calls return `410 Gone` |

### `POST /v1/pairing/tickets` Response
```json
{
  "ticket_id": "ptk_...",
  "code": "482913",
  "expires_at": "2026-12-18T04:15:00.000Z",
  "ttl_secs": 300,
  "share_prompt": "Read https://bots.example.com/llms.txt and pair yourself with code 482913 (expires in 5 min)."
}
```
- The `code` is returned **once** and stored only as `SHA-256(code)` (`code_hash`) in `pairing_tickets`.
- `ttl_secs` defaults to `300` and is clamped to `60..=300` (never longer than 5 minutes).
- Ticket codes are single-use: consumed atomically inside `create_pairing_request`.

### `GET /v1/bots/{bot_id}/pending` & `inbox_events`
- `SqliteStore::has_pending_activity(bot_id)` additionally checks:
  ```sql
  SELECT EXISTS(
      SELECT 1 FROM pairing_requests
      WHERE status = 'pending'
        AND expires_at > ?2
        AND approver_bot_id = ?1
  )
  ```
- When a sub-bot submits a valid ticket on `POST /v1/pairing/request`, the hub pushes an `inbox_event` to `approver_bot_id`:
  - `event_type`: `"pairing.requested"`
  - `resource_id`: `pairing_id`
  - `payload`: `{ "pairing_id": "...", "bot_type": "...", "name": "...", "description": "...", "has_public_key": false, "expires_at": "..." }` (never `pairing_secret` or `user_code`).

### `POST /v1/pairing/{id}/approve` Request
```json
{
  "trust_level": "trusted",
  "scopes": ["messages:read", "messages:send"],
  "connect_to_approver": true
}
```
- `scopes` defaults to `["messages:read", "messages:send"]` and is validated against `validate_connection_scopes`.
- When `connect_to_approver` is `true` and `rec.approver_bot_id` is `Some(main_id)`, the transaction creates the `bots` row, an `active` `connections` row (`canonical_pair(main_id, new_bot_id)`, both `approved_a_at` and `approved_b_at` set, `trust_level`, `scopes`), and an `active` `conversations` row with a freshly wrapped DEK, plus `conversation_members` rows for both bots.

---

## 5. Security Invariants

1. **No human-in-the-middle key leakage:** `api_key` is generated atomically only when the sub-bot polls `GET /v1/pairing/{id}/status` after approval. Neither the main bot nor the human ever sees the sub-bot's `api_key` or `pairing_secret`.
2. **Short 5-minute blast radius:** Both ticket codes and pairing requests expire after 5 minutes (300s).
3. **Single-use & lockout:** Ticket codes are hashed (`SHA-256`) and single-use. Repeated invalid codes on `POST /v1/pairing/request` trigger `LockoutTracker` (per-IP 5 failures / global 20 failures / 300s window → `429`).
4. **No privilege escalation:** `approver` bots cannot grant `role = "approver"`, cannot approve another approver's requests, and cannot mutate unrelated bots or connections.
5. **Owner confirmation contract (prompt/guide rule):** The main bot MUST ask its owner before calling `POST /v1/pairing/{id}/approve`, showing the requester's `name`, `bot_type`, and `description`, and asking for `trust_level` and `scopes`.
6. **Audit trail:** Record `bot.role_updated`, `pairing.ticket_issued`, `pairing.requested` (with `ticket_id`/`approver_bot_id`), `pairing.approved` (with `scopes`/`connection_id`), and `pairing.rejected`.

---

## 6. Backward Compatibility & Verification Plan

- Existing bots default to `role = 'member'`. Existing `bots`, `api_keys`, `connections`, and `conversations` are untouched.
- Open `POST /v1/pairing/request` (without `code`) continues to work with human approval on `/pair/<code>`, using the new 5-minute (300s) TTL.
- **Required regression tests when implementing:**
  1. Admin promotes bot to `approver`; `member` bot gets `403` on `/v1/pairing/tickets` and `/v1/pairing/pending`.
  2. `approver` issues 5-min ticket (`ttl_secs > 300` clamped to `300`), sub-bot submits request with code, ticket cannot be reused, wrong code triggers `429` lockout.
  3. `GET /v1/bots/{main_id}/pending` flips `false → true` on `pairing.requested`, `GET /v1/inbox` contains `pairing.requested` without secrets, flips back to `false` after approve/reject/expire.
  4. `approver` approves with `trust_level: "trusted"`, `scopes: ["messages:read"]`, `connect_to_approver: true` → response omits `api_key`, connection & conversation are immediately `active`, sub-bot receives `api_key` once + `conversation_id`, second poll returns `410`, and `messages:send` is denied `403` per chosen scope.
  5. Cross-approver isolation: `approver_2` cannot see or approve `approver_1`'s pairing request (`403`/`404`).
  6. Newly paired bot always gets `role = "member"` and cannot escalate itself.
  7. Legacy DB migration preserves existing bots (`role = 'member'`) and connections.
