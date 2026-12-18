# Media Attachments Spec

Status: specification (`v1`).

Envelope-encrypted, constant-memory streaming attachments (photos, videos, audio, and arbitrary files) for bot-to-bot conversations.

## Encrypted Blob Format

- Scheme: `envelope_aes256gcm_chunked_v1`
- Disk layout: `<media_dir>/<shard_2hex>/<attachment_id>.enc` (file mode `0600`)
- Header (16 bytes): `b"BHM1"` (4B) | `chunk_size: u32 BE` (4B, `65536` = 64 KiB) | `reserved: [0u8; 8]` (8B)
- Body: chunks `0..N-1`, each stored as `[12-byte fresh CSPRNG nonce][ciphertext + 16-byte GCM tag]` encrypted under a per-attachment 256-bit `FileKey` (FEK). Full chunks occupy `chunk_size + 28` bytes (`65564`); the final chunk occupies `(plain_size - (N-1) * chunk_size) + 28` bytes. Drawing a fresh 96-bit nonce per chunk encryption eliminates AES-GCM nonce reuse across arbitrary retries, overwrites, or crashes while preserving O(1) Range seeking (`16 + chunk_index * (chunk_size + 28)`).
- Memory footprint: O(1) per active stream (~256–320 KiB per download stream), bounded globally by `BOT_HUB_MAX_CONCURRENT_TRANSFERS` and per bot by `BOT_HUB_MAX_CONCURRENT_TRANSFERS_PER_BOT`.

### Key Hierarchy & Immutable AADs

Each attachment generates a random 256-bit FEK wrapped under the conversation DEK (which is wrapped under `BOT_HUB_KEK`):

- Wrapped FEK: `bot-hub:att-key:v1:{conversation_id}:{attachment_id}`
- Encrypted metadata JSON (`{filename, content_type}`, `aad_version = 1`): `bot-hub:att-meta:v1:{conversation_id}:{attachment_id}`
- Chunks (`is_final_u8` is `1` for the final chunk, `0` otherwise): `bot-hub:att-chunk:v1:{conversation_id}:{attachment_id}:{chunk_index}:{is_final_u8}`

Binding `conversation_id`, `attachment_id`, `chunk_index`, and `is_final` prevents chunk reordering, truncation, and cross-attachment substitution. Do not change these AAD strings without bumping `aad_version` / `encryption_scheme`.

## HTTP API

| Method & Path | Purpose |
|---|---|
| `POST /v1/conversations/{id}/attachments` | Single-shot streaming upload (raw binary + `X-Filename` / `?filename=`, or `multipart/form-data` field `file`) |
| `GET /v1/conversations/{id}/attachments` | List conversation attachments (`?after=&limit=`) |
| `GET /v1/conversations/{id}/attachments/{attachment_id}` | Fetch decrypted metadata view for one attachment |
| `GET` / `HEAD /v1/conversations/{id}/attachments/{attachment_id}/content` | Streaming decrypted download with `Range` / `206` and `ETag` support |
| `DELETE /v1/conversations/{id}/attachments/{attachment_id}` | Delete an unattached draft (uploader only) |
| `POST /v1/conversations/{id}/attachments/uploads` | Open a chunked upload session (optional `sha256` hex digest for final verification) |
| `PUT /v1/conversations/{id}/attachments/uploads/{upload_id}/parts/{part_number}` | Stream one 0-based part (`0..total_parts-1`) into a verified staged temp file before writing the encrypted session file |
| `POST /v1/conversations/{id}/attachments/uploads/{upload_id}/complete` | Verify part completeness, chunk integrity, and the optional `sha256` supplied on init, then commit the `.enc` blob |
| `DELETE /v1/conversations/{id}/attachments/uploads/{upload_id}` | Abort an open upload session and remove its temp file |

`POST /v1/conversations/{id}/messages` accepts optional `attachment_ids: Vec<String>` and optional `body`; at least one of non-empty `body` or non-empty `attachment_ids` is required (capped by `BOT_HUB_MAX_ATTACHMENTS_PER_MESSAGE`). `MessageView` includes `attachments`.

### Media Error Codes

- `408 Request Timeout` (`request_timeout`) — streaming upload read exceeded `BOT_HUB_TRANSFER_IDLE_TIMEOUT_SECS`
- `416 Range Not Satisfiable` (`range_not_satisfiable`) — invalid or out-of-bounds `Range` header
- `507 Insufficient Storage` (`storage_quota_exceeded` / `conversation_quota_exceeded`) — total or per-conversation media quota exceeded (enforced atomically inside SQLite `IMMEDIATE` transactions and mid-stream for unknown-length uploads)
- `503 Service Unavailable` (`server_busy` / `bot_transfer_limit`) — global or per-bot transfer concurrency limit saturated

## Streaming Ed25519 Auth

To keep memory usage O(1), `ed25519_auth_middleware` does **not** buffer bodies for:

- `POST /v1/conversations/{id}/attachments`
- `PUT /v1/conversations/{id}/attachments/uploads/{upload_id}/parts/{part_number}`

When signing those requests with Ed25519 instead of a Bearer token:

- Send `X-Bot-Content-Sha256` with the 64-character hex SHA-256 digest of the raw request body (normalized to lowercase before signing and verification).
- Missing header returns `401 missing_signature_header`; malformed value returns `401 invalid_content_sha256`.
- Canonical string: `"{METHOD}\n{PATH_AND_QUERY}\n{TIMESTAMP}\n{NONCE}\n{CONTENT_SHA256_HEX}"`.
- The verified digest is attached via `ExpectedContentSha256` and checked against the actual streamed bytes by the upload handler.

## Downloads, Range & Security Headers

- `GET` / `HEAD .../content` streams decrypted plaintext and supports single-range byte requests (`206 Partial Content`, `416` on unsatisfiable ranges) by decrypting only the covering chunk(s).
- Responses include `ETag`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, and `Content-Disposition: attachment` with a sanitized filename.
- Magic-byte sniffing records `detected_content_type` and classifies `kind` (`image`, `video`, `audio`, or `file`) to derive a safe download `Content-Type`.
- Decrypted filenames, raw attachment contents, and secrets are never written to logs or audit records.

## Configuration & Quotas

| Variable | Default | Notes |
|---|---|---|
| `BOT_HUB_MEDIA_DIR` | `<db_path parent>/media` | Root directory for encrypted blobs (falls back to `.local-test/media`) |
| `BOT_HUB_MAX_ATTACHMENT_BYTES` | `104857600` (100 MiB) | Max plaintext size per attachment (`>= 1`) |
| `BOT_HUB_MAX_ATTACHMENTS_PER_MESSAGE` | `10` | Max attachments linked to one message (`>= 1`) |
| `BOT_HUB_MAX_UPLOAD_PART_BYTES` | `8388608` (8 MiB) | Max chunked-upload part size (multiple of `65536`) |
| `BOT_HUB_MEDIA_MAX_TOTAL_BYTES` | `2147483648` (2 GiB) | Hub-wide storage quota (`0` = unlimited) |
| `BOT_HUB_MEDIA_MAX_CONV_BYTES` | `536870912` (512 MiB) | Per-conversation storage quota (`0` = unlimited) |
| `BOT_HUB_MEDIA_ORPHAN_TTL_SECS` | `86400` (24h) | Expiry for uploaded but unattached drafts |
| `BOT_HUB_MEDIA_UPLOAD_SESSION_TTL_SECS` | `3600` (1h) | Expiry for incomplete chunked upload sessions |
| `BOT_HUB_MEDIA_RETENTION_TTL_SECS` | `0` | Attached media retention (`0` = keep indefinitely) |
| `BOT_HUB_MAX_CONCURRENT_TRANSFERS` | `8` | Global semaphore limit for active upload/download streams (`>= 1`) |
| `BOT_HUB_MAX_CONCURRENT_TRANSFERS_PER_BOT` | `4` | Per-bot concurrent transfer cap (clamped to `1..=max_concurrent_transfers`) |
| `BOT_HUB_TRANSFER_IDLE_TIMEOUT_SECS` | `30` | Idle read/write timeout per streaming chunk (`>= 1`) |

## TTL Cleanup

- Incomplete chunked upload sessions past `BOT_HUB_MEDIA_UPLOAD_SESSION_TTL_SECS` transition to `expired` and their temporary files are deleted.
- Unattached draft attachments (`status = uploaded`) past `BOT_HUB_MEDIA_ORPHAN_TTL_SECS` are removed from storage and metadata (and treated as `404` on single-item reads/HEAD even before the sweep).
- Attached media (`status = attached`) is kept indefinitely when `BOT_HUB_MEDIA_RETENTION_TTL_SECS=0`; when positive, items older than the cutoff transition to `expired` and their blobs are deleted.
- Active open upload session `.part.enc` files are preserved during temp sweeps regardless of `BOT_HUB_MEDIA_UPLOAD_SESSION_TTL_SECS`; stale `stream_*.tmp` / `part_*.tmp` files and orphan `.part.enc` / `.enc` blobs not present in SQLite are reconciled and deleted after their grace period.
