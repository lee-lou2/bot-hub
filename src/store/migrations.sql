CREATE TABLE IF NOT EXISTS invites (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    bound_bot_type TEXT,
    bound_name TEXT,
    default_trust_level TEXT,
    grant_role TEXT NOT NULL DEFAULT 'member',
    created_by TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    used_by_bot_id TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bots (
    id TEXT PRIMARY KEY,
    bot_type TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    public_key TEXT,
    role TEXT NOT NULL DEFAULT 'member',
    status TEXT NOT NULL,
    default_trust_level TEXT NOT NULL DEFAULT 'strict',
    created_at TEXT NOT NULL,
    disabled_at TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_bots_type_name ON bots(bot_type, name);

CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    bot_id TEXT NOT NULL REFERENCES bots(id),
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    scopes TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT,
    last_used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_api_keys_bot_id ON api_keys(bot_id);

CREATE TABLE IF NOT EXISTS blocks (
    blocker_bot_id TEXT NOT NULL REFERENCES bots(id),
    blocked_bot_id TEXT NOT NULL REFERENCES bots(id),
    created_at TEXT NOT NULL,
    PRIMARY KEY (blocker_bot_id, blocked_bot_id)
);

CREATE TABLE IF NOT EXISTS conversations (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    connection_id TEXT,
    title TEXT,
    status TEXT NOT NULL,
    encryption_scheme TEXT NOT NULL,
    kek_id TEXT NOT NULL,
    wrapped_dek TEXT NOT NULL,
    dek_nonce TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS connections (
    id TEXT PRIMARY KEY,
    bot_a_id TEXT NOT NULL REFERENCES bots(id),
    bot_b_id TEXT NOT NULL REFERENCES bots(id),
    requested_by_type TEXT NOT NULL,
    requested_by_id TEXT NOT NULL,
    purpose TEXT,
    scopes TEXT NOT NULL,
    trust_level TEXT NOT NULL DEFAULT 'strict',
    status TEXT NOT NULL,
    approved_a_at TEXT,
    approved_b_at TEXT,
    conversation_id TEXT REFERENCES conversations(id),
    expires_at TEXT NOT NULL,
    resolved_at TEXT,
    resolved_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_connections_pair ON connections(bot_a_id, bot_b_id);
CREATE INDEX IF NOT EXISTS idx_connections_bot_a ON connections(bot_a_id);
CREATE INDEX IF NOT EXISTS idx_connections_bot_b ON connections(bot_b_id);

CREATE TABLE IF NOT EXISTS conversation_members (
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    bot_id TEXT NOT NULL REFERENCES bots(id),
    role TEXT NOT NULL,
    last_read_seq INTEGER NOT NULL DEFAULT 0,
    joined_at TEXT NOT NULL,
    left_at TEXT,
    PRIMARY KEY (conversation_id, bot_id)
);

CREATE INDEX IF NOT EXISTS idx_conv_members_bot ON conversation_members(bot_id);

CREATE TABLE IF NOT EXISTS messages (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    sender_bot_id TEXT NOT NULL REFERENCES bots(id),
    reply_to TEXT REFERENCES messages(id),
    idempotency_key TEXT,
    encryption_scheme TEXT NOT NULL,
    key_id TEXT,
    nonce TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    aad_version INTEGER NOT NULL DEFAULT 1,
    options_hash TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_conv_seq ON messages(conversation_id, seq);
CREATE INDEX IF NOT EXISTS idx_messages_reply_to ON messages(reply_to) WHERE reply_to IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_idempotency
    ON messages(conversation_id, sender_bot_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

-- A message its sender expects an answer to. Reading it does not settle it; only an answer
-- (or the requester closing it) does. Metadata only: bodies stay encrypted in `messages`.
CREATE TABLE IF NOT EXISTS requests (
    message_id TEXT PRIMARY KEY REFERENCES messages(id),
    message_seq INTEGER NOT NULL,
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    requester_bot_id TEXT NOT NULL REFERENCES bots(id),
    assignee_bot_id TEXT NOT NULL REFERENCES bots(id),
    status TEXT NOT NULL,
    due_at TEXT,
    hidden_until TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    result_message_id TEXT REFERENCES messages(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_requests_assignee ON requests(assignee_bot_id, status);
CREATE INDEX IF NOT EXISTS idx_requests_requester ON requests(requester_bot_id, message_seq);
CREATE INDEX IF NOT EXISTS idx_requests_conversation ON requests(conversation_id, status);

CREATE TABLE IF NOT EXISTS inbox_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient_bot_id TEXT NOT NULL REFERENCES bots(id),
    event_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    conversation_id TEXT,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_inbox_recipient_seq ON inbox_events(recipient_bot_id, seq);

CREATE TABLE IF NOT EXISTS pairing_tickets (
    id TEXT PRIMARY KEY,
    code_hash TEXT NOT NULL UNIQUE,
    issued_by_type TEXT NOT NULL,
    approver_bot_id TEXT,
    purpose TEXT,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    used_by_pairing_id TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pairing_tickets_expires ON pairing_tickets(expires_at);

CREATE TABLE IF NOT EXISTS pairing_requests (
    id TEXT PRIMARY KEY,
    user_code TEXT NOT NULL UNIQUE,
    secret_hash TEXT NOT NULL,
    bot_type TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    public_key TEXT,
    approver_bot_id TEXT,
    ticket_id TEXT,
    status TEXT NOT NULL,
    trust_level TEXT,
    scopes TEXT,
    approved_bot_id TEXT,
    connection_id TEXT,
    conversation_id TEXT,
    expires_at TEXT NOT NULL,
    resolved_at TEXT,
    resolved_by TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pairing_status ON pairing_requests(status);

CREATE TABLE IF NOT EXISTS audit_logs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_type TEXT NOT NULL,
    actor_id TEXT,
    action TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,
    detail TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attachments (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    uploader_bot_id TEXT NOT NULL REFERENCES bots(id),
    message_id TEXT REFERENCES messages(id),
    kind TEXT NOT NULL,
    detected_content_type TEXT,
    size_bytes INTEGER NOT NULL,
    encrypted_size_bytes INTEGER NOT NULL,
    chunk_size INTEGER NOT NULL,
    chunk_count INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    encryption_scheme TEXT NOT NULL,
    key_id TEXT,
    wrapped_fek TEXT NOT NULL,
    fek_nonce TEXT NOT NULL,
    nonce_prefix TEXT NOT NULL,
    meta_nonce TEXT NOT NULL,
    meta_ciphertext TEXT NOT NULL,
    aad_version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    expires_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_attachments_conv_seq ON attachments(conversation_id, seq);
CREATE INDEX IF NOT EXISTS idx_attachments_message ON attachments(message_id) WHERE message_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_attachments_status_expires ON attachments(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_attachments_status_created ON attachments(status, created_at);

CREATE TABLE IF NOT EXISTS upload_sessions (
    id TEXT PRIMARY KEY,
    attachment_id TEXT NOT NULL UNIQUE,
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    uploader_bot_id TEXT NOT NULL REFERENCES bots(id),
    total_size INTEGER NOT NULL,
    part_size INTEGER NOT NULL,
    total_parts INTEGER NOT NULL,
    received_parts TEXT NOT NULL DEFAULT '[]',
    expected_sha256 TEXT,
    wrapped_fek TEXT NOT NULL,
    fek_nonce TEXT NOT NULL,
    nonce_prefix TEXT NOT NULL,
    meta_nonce TEXT NOT NULL,
    meta_ciphertext TEXT NOT NULL,
    status TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- What a bot has read but not settled. `/pending` leaves it out until `quiet_until`.
CREATE TABLE IF NOT EXISTS seen_items (
    bot_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    quiet_until TEXT NOT NULL,
    PRIMARY KEY (bot_id, item_id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_upload_sessions_conv ON upload_sessions(conversation_id);
CREATE INDEX IF NOT EXISTS idx_upload_sessions_status_expires ON upload_sessions(status, expires_at);

CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_secret_hash TEXT,
    client_name TEXT NOT NULL,
    redirect_uris TEXT NOT NULL,
    grant_types TEXT NOT NULL,
    response_types TEXT NOT NULL,
    token_endpoint_auth_method TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_auth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
    bot_id TEXT NOT NULL REFERENCES bots(id),
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    scopes TEXT NOT NULL,
    resource TEXT,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
    bot_id TEXT NOT NULL REFERENCES bots(id),
    auth_code_hash TEXT,
    access_token_hash TEXT NOT NULL UNIQUE,
    refresh_token_hash TEXT UNIQUE,
    scopes TEXT NOT NULL,
    resource TEXT,
    access_expires_at TEXT NOT NULL,
    refresh_expires_at TEXT NOT NULL,
    revoked_at TEXT,
    last_used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_tokens_bot ON oauth_tokens(bot_id);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_client ON oauth_tokens(client_id);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_auth_code ON oauth_tokens(auth_code_hash) WHERE auth_code_hash IS NOT NULL;
