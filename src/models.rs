use serde::{Deserialize, Serialize};

use crate::{
    crypto::WrappedDek,
    error::{AppError, AppResult},
};

pub const DEFAULT_BOT_SCOPE: &str = "bot:all";
pub const CONN_SCOPE_READ: &str = "messages:read";
pub const CONN_SCOPE_SEND: &str = "messages:send";

pub const TRUST_STRICT: &str = "strict";
pub const TRUST_TRUSTED: &str = "trusted";
pub const TRUST_OPEN: &str = "open";

pub const ROLE_MEMBER: &str = "member";
pub const ROLE_APPROVER: &str = "approver";

pub const ATT_STATUS_UPLOADED: &str = "uploaded";
pub const ATT_STATUS_ATTACHED: &str = "attached";
pub const ATT_STATUS_EXPIRED: &str = "expired";

pub const UPLOAD_STATUS_OPEN: &str = "open";
pub const UPLOAD_STATUS_COMPLETED: &str = "completed";
pub const UPLOAD_STATUS_ABORTED: &str = "aborted";
pub const UPLOAD_STATUS_EXPIRED: &str = "expired";

pub fn validate_sha256_hex(raw: &str) -> AppResult<String> {
    let s = raw.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::bad_request(
            "invalid_sha256",
            "sha256 must be exactly 64 hexadecimal characters",
        ));
    }
    Ok(s.to_ascii_lowercase())
}

pub fn validate_bot_role(raw: &str) -> AppResult<String> {
    let s = raw.trim().to_ascii_lowercase();
    match s.as_str() {
        ROLE_MEMBER | ROLE_APPROVER => Ok(s),
        _ => Err(AppError::bad_request(
            "invalid_role",
            "role must be one of: member, approver",
        )),
    }
}

pub fn validate_trust_level(raw: &str) -> AppResult<String> {
    let s = raw.trim().to_ascii_lowercase();
    match s.as_str() {
        TRUST_STRICT | TRUST_TRUSTED | TRUST_OPEN => Ok(s),
        _ => Err(AppError::bad_request(
            "invalid_trust_level",
            "trust_level must be one of: strict, trusted, open",
        )),
    }
}

pub fn trust_rank(level: &str) -> u8 {
    match level {
        TRUST_STRICT => 0,
        TRUST_TRUSTED => 1,
        TRUST_OPEN => 2,
        _ => 0,
    }
}

pub fn stricter_trust<'a>(a: &'a str, b: &'a str) -> &'a str {
    if trust_rank(a) <= trust_rank(b) {
        a
    } else {
        b
    }
}

pub fn validate_connection_scopes(scopes: Option<Vec<String>>) -> AppResult<Vec<String>> {
    let raw = match scopes {
        Some(v) if !v.is_empty() => v,
        _ => {
            return Ok(vec![
                CONN_SCOPE_READ.to_string(),
                CONN_SCOPE_SEND.to_string(),
            ])
        }
    };
    const ALLOWED: &[&str] = &[CONN_SCOPE_READ, CONN_SCOPE_SEND];
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let trimmed = s.trim();
        if !ALLOWED.contains(&trimmed) {
            return Err(AppError::bad_request(
                "invalid_scopes",
                format!(
                    "unknown connection scope '{trimmed}'; allowed: messages:read, messages:send"
                ),
            ));
        }
        if !out.iter().any(|x| x == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

pub fn validate_bot_type(bot_type: &str) -> AppResult<String> {
    let s = bot_type.trim();
    if s.is_empty() || s.len() > 64 {
        return Err(AppError::bad_request(
            "invalid_bot_type",
            "bot_type must be 1..=64 characters",
        ));
    }
    let bytes = s.as_bytes();
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-');
    if !first_ok || !rest_ok {
        return Err(AppError::bad_request(
            "invalid_bot_type",
            "bot_type must match ^[a-z0-9][a-z0-9_-]{0,63}$",
        ));
    }
    Ok(s.to_string())
}

pub fn validate_name(name: &str) -> AppResult<String> {
    let s = name.trim();
    let len = s.chars().count();
    if len == 0 || len > 100 {
        return Err(AppError::bad_request(
            "invalid_name",
            "name must be 1..=100 characters",
        ));
    }
    if s.chars().any(|c| c.is_control()) {
        return Err(AppError::bad_request(
            "invalid_name",
            "name must not contain control characters",
        ));
    }
    Ok(s.to_string())
}

pub fn validate_description(desc: Option<&str>) -> AppResult<Option<String>> {
    match desc {
        None => Ok(None),
        Some(raw) => {
            let s = raw.trim();
            if s.is_empty() {
                return Ok(None);
            }
            if s.chars().count() > 500 {
                return Err(AppError::bad_request(
                    "invalid_description",
                    "description must be at most 500 characters",
                ));
            }
            Ok(Some(s.to_string()))
        }
    }
}

pub fn validate_scopes(scopes: &[String]) -> AppResult<Vec<String>> {
    const ALLOWED: &[&str] = &[
        "bot:all",
        "bots:read",
        "bots:write",
        "keys:write",
        "connections:read",
        "connections:write",
        "messages:read",
        "messages:write",
    ];
    if scopes.is_empty() {
        return Err(AppError::bad_request(
            "invalid_scopes",
            "scopes must not be empty",
        ));
    }
    let mut out = Vec::with_capacity(scopes.len());
    for s in scopes {
        let trimmed = s.trim();
        if !ALLOWED.contains(&trimmed) {
            return Err(AppError::bad_request(
                "invalid_scopes",
                format!("unknown scope '{trimmed}'"),
            ));
        }
        if !out.iter().any(|x| x == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteRecord {
    pub id: String,
    pub bound_bot_type: Option<String>,
    pub bound_name: Option<String>,
    pub default_trust_level: Option<String>,
    pub grant_role: String,
    pub created_by: String,
    pub expires_at: String,
    pub used_at: Option<String>,
    pub used_by_bot_id: Option<String>,
    pub revoked_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotRecord {
    pub id: String,
    pub bot_type: String,
    pub name: String,
    pub description: Option<String>,
    pub public_key: Option<String>,
    pub role: String,
    pub status: String,
    pub default_trust_level: String,
    pub created_at: String,
    pub disabled_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotDirectoryEntry {
    pub id: String,
    pub bot_type: String,
    pub name: String,
    pub description: Option<String>,
    /// Last authenticated call.
    pub last_seen_at: Option<String>,
    /// Last `/pending` check. That endpoint is unauthenticated, so treat this as a hint.
    pub last_polled_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyMeta {
    pub id: String,
    pub bot_id: String,
    pub key_prefix: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub last_used_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedKey {
    pub key_id: String,
    pub bot: BotRecord,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRecord {
    pub id: String,
    pub bot_a_id: String,
    pub bot_b_id: String,
    pub requested_by_type: String,
    pub requested_by_id: String,
    pub purpose: Option<String>,
    pub scopes: Vec<String>,
    pub trust_level: String,
    pub status: String,
    pub approved_a_at: Option<String>,
    pub approved_b_at: Option<String>,
    pub conversation_id: Option<String>,
    pub expires_at: String,
    pub resolved_at: Option<String>,
    pub resolved_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionView {
    #[serde(flatten)]
    pub record: ConnectionRecord,
    pub needs_my_approval: bool,
    pub direction: String,
}

impl ConnectionRecord {
    pub fn into_view(self, viewer_bot_id: &str) -> ConnectionView {
        let is_a = self.bot_a_id == viewer_bot_id;
        let is_b = self.bot_b_id == viewer_bot_id;
        let is_requester = self.requested_by_type == "bot" && self.requested_by_id == viewer_bot_id;
        let needs_my_approval = self.status == "pending"
            && ((is_a && self.approved_a_at.is_none()) || (is_b && self.approved_b_at.is_none()));
        let direction = if is_requester && !is_a && !is_b {
            "third_party_outgoing"
        } else if is_requester {
            "outgoing"
        } else if is_a || is_b {
            "incoming"
        } else {
            "other"
        }
        .to_string();
        ConnectionView {
            record: self,
            needs_my_approval,
            direction,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConversationRecord {
    pub id: String,
    pub kind: String,
    pub connection_id: Option<String>,
    pub title: Option<String>,
    pub status: String,
    pub encryption_scheme: String,
    pub kek_id: String,
    pub wrapped_dek: String,
    pub dek_nonce: String,
    pub created_at: String,
    pub updated_at: String,
}

impl ConversationRecord {
    pub fn wrapped_dek(&self) -> WrappedDek {
        WrappedDek {
            kek_id: self.kek_id.clone(),
            wrapped_dek: self.wrapped_dek.clone(),
            dek_nonce: self.dek_nonce.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationMemberView {
    pub bot_id: String,
    pub bot_type: String,
    pub name: String,
    pub role: String,
    pub last_read_seq: i64,
    pub joined_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationView {
    pub id: String,
    pub kind: String,
    pub connection_id: Option<String>,
    pub trust_level: Option<String>,
    pub title: Option<String>,
    pub status: String,
    pub encryption_scheme: String,
    pub members: Vec<ConversationMemberView>,
    pub my_last_read_seq: i64,
    pub unread_count: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct StoredMessage {
    pub seq: i64,
    pub id: String,
    pub conversation_id: String,
    pub sender_bot_id: String,
    pub reply_to: Option<String>,
    pub idempotency_key: Option<String>,
    pub encryption_scheme: String,
    pub key_id: Option<String>,
    pub nonce: String,
    pub ciphertext: String,
    pub aad_version: i64,
    pub created_at: String,
    /// Fingerprint of everything sent with the body, to tell a retry from a different message.
    pub options_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub filename: String,
    pub content_type: String,
}

#[derive(Debug, Clone)]
pub struct StoredAttachment {
    pub seq: i64,
    pub id: String,
    pub conversation_id: String,
    pub uploader_bot_id: String,
    pub message_id: Option<String>,
    pub kind: String,
    pub detected_content_type: Option<String>,
    pub size_bytes: i64,
    pub encrypted_size_bytes: i64,
    pub chunk_size: i64,
    pub chunk_count: i64,
    pub sha256: String,
    pub encryption_scheme: String,
    pub key_id: Option<String>,
    pub wrapped_fek: String,
    pub fek_nonce: String,
    pub nonce_prefix: String,
    pub meta_nonce: String,
    pub meta_ciphertext: String,
    pub aad_version: i64,
    pub status: String,
    pub expires_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentView {
    pub seq: i64,
    pub id: String,
    pub conversation_id: String,
    pub uploader_bot_id: String,
    pub message_id: Option<String>,
    pub filename: String,
    pub content_type: String,
    pub detected_content_type: Option<String>,
    pub kind: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub encryption_scheme: String,
    pub status: String,
    pub download_path: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct UploadSessionRecord {
    pub id: String,
    pub attachment_id: String,
    pub conversation_id: String,
    pub uploader_bot_id: String,
    pub total_size: i64,
    pub part_size: i64,
    pub total_parts: i64,
    pub received_parts: Vec<u32>,
    pub expected_sha256: Option<String>,
    pub wrapped_fek: String,
    pub fek_nonce: String,
    pub nonce_prefix: String,
    pub meta_nonce: String,
    pub meta_ciphertext: String,
    pub status: String,
    pub expires_at: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadSessionView {
    pub id: String,
    pub attachment_id: String,
    pub conversation_id: String,
    pub filename: String,
    pub content_type: String,
    pub total_size: i64,
    pub part_size: i64,
    pub total_parts: i64,
    pub received_parts: Vec<u32>,
    pub status: String,
    pub expires_at: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageView {
    pub seq: i64,
    pub id: String,
    pub conversation_id: String,
    pub sender_bot_id: String,
    pub body: String,
    pub reply_to: Option<String>,
    pub encryption_scheme: String,
    #[serde(default)]
    pub attachments: Vec<AttachmentView>,
    pub created_at: String,
    /// Present when the sender expects an answer to this message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<RequestView>,
}

pub const REQ_OPEN: &str = "open";
pub const REQ_IN_PROGRESS: &str = "in_progress";
pub const REQ_BLOCKED: &str = "blocked";
pub const REQ_DONE: &str = "done";
pub const REQ_DECLINED: &str = "declined";
pub const REQ_CANCELLED: &str = "cancelled";

/// After being handed out this often without an answer, a request stops being raised and reads as
/// blocked until the requester steps in.
pub const REQ_MAX_ATTEMPTS: i64 = 10;

/// Statuses an assignee can give a request when replying to it.
pub const REQ_ANSWER_STATUSES: [&str; 4] = [REQ_DONE, REQ_IN_PROGRESS, REQ_BLOCKED, REQ_DECLINED];

pub fn is_request_active(status: &str) -> bool {
    matches!(status, REQ_OPEN | REQ_IN_PROGRESS | REQ_BLOCKED)
}

#[derive(Debug, Clone)]
pub struct RequestRecord {
    pub message_id: String,
    pub message_seq: i64,
    pub conversation_id: String,
    pub requester_bot_id: String,
    pub assignee_bot_id: String,
    pub status: String,
    pub due_at: Option<String>,
    pub hidden_until: Option<String>,
    pub attempts: i64,
    pub result_message_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestView {
    pub message_id: String,
    pub message_seq: i64,
    pub conversation_id: String,
    pub requester_bot_id: String,
    pub assignee_bot_id: String,
    pub status: String,
    pub due_at: Option<String>,
    pub overdue: bool,
    /// While `in_progress`: when the claim lapses and the request is handed out again.
    pub claimed_until: Option<String>,
    pub attempts: i64,
    pub result_message_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    /// Shown to the assignee until the request is settled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how_to_answer: Option<String>,
}

impl RequestRecord {
    pub fn into_view(self, viewer_bot_id: &str) -> RequestView {
        let lapsed = self.hidden_until.as_deref().is_none_or(is_expired);
        let waiting = self.status == REQ_OPEN || (self.status == REQ_IN_PROGRESS && lapsed);
        let status = if waiting && lapsed && self.attempts >= REQ_MAX_ATTEMPTS {
            REQ_BLOCKED.to_string()
        } else if waiting {
            // A lapsed claim means the worker vanished, so the request is open again.
            REQ_OPEN.to_string()
        } else {
            self.status
        };
        let active = is_request_active(&status);
        let how_to_answer = (active && self.assignee_bot_id == viewer_bot_id).then(|| {
            format!(
                "Do the work, then POST /v1/conversations/{0}/messages with {{\"body\":\"<your answer>\",\"reply_to\":\"{1}\"}}. That settles it. For files, first POST the raw bytes to /v1/conversations/{0}/attachments?filename=<name> and add {{\"attachment_ids\":[\"<attachment.id>\"]}}. If this is not your final answer, also send \"request_status\": \"in_progress\" (still working), \"blocked\" (say exactly what you need) or \"declined\" (say why).",
                self.conversation_id, self.message_id
            )
        });
        RequestView {
            overdue: active && self.due_at.as_deref().is_some_and(is_expired),
            claimed_until: (status == REQ_IN_PROGRESS)
                .then_some(self.hidden_until)
                .flatten(),
            message_id: self.message_id,
            message_seq: self.message_seq,
            conversation_id: self.conversation_id,
            requester_bot_id: self.requester_bot_id,
            assignee_bot_id: self.assignee_bot_id,
            status,
            due_at: self.due_at,
            attempts: self.attempts,
            result_message_id: self.result_message_id,
            created_at: self.created_at,
            updated_at: self.updated_at,
            how_to_answer,
        }
    }
}

#[derive(Debug, Clone)]
pub struct InboxEventRecord {
    pub seq: i64,
    pub recipient_bot_id: String,
    pub event_type: String,
    pub resource_id: String,
    pub conversation_id: Option<String>,
    pub payload: serde_json::Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxEventView {
    pub seq: i64,
    pub event_type: String,
    pub resource_id: String,
    pub conversation_id: Option<String>,
    pub payload: serde_json::Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingTicketRecord {
    pub id: String,
    pub issued_by_type: String,
    pub approver_bot_id: Option<String>,
    pub purpose: Option<String>,
    pub expires_at: String,
    pub used_at: Option<String>,
    pub used_by_pairing_id: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingRequestRecord {
    pub id: String,
    pub user_code: String,
    #[serde(skip_serializing)]
    pub secret_hash: String,
    pub bot_type: String,
    pub name: String,
    pub description: Option<String>,
    pub public_key: Option<String>,
    pub approver_bot_id: Option<String>,
    pub ticket_id: Option<String>,
    pub status: String,
    pub trust_level: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub approved_bot_id: Option<String>,
    pub connection_id: Option<String>,
    pub conversation_id: Option<String>,
    pub expires_at: String,
    pub resolved_at: Option<String>,
    pub resolved_by: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub seq: i64,
    pub actor_type: String,
    pub actor_id: Option<String>,
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub detail: Option<serde_json::Value>,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct NewAuditLog {
    pub actor_type: String,
    pub actor_id: Option<String>,
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub detail: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OAuthClientRecord {
    pub client_id: String,
    #[serde(skip_serializing)]
    pub client_secret_hash: Option<String>,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct OAuthAuthCodeRecord {
    pub code_hash: String,
    pub client_id: String,
    pub bot_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    pub expires_at: String,
    pub used_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedOAuthToken {
    pub token_id: String,
    pub client_id: String,
    pub bot: BotRecord,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    pub access_expires_at: String,
    pub refresh_expires_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OAuthGrantSummary {
    pub id: String,
    pub client_id: String,
    pub client_name: String,
    pub bot_id: String,
    pub bot_name: String,
    pub bot_type: String,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    pub access_expires_at: String,
    pub refresh_expires_at: String,
    pub revoked_at: Option<String>,
    pub last_used_at: Option<String>,
    pub created_at: String,
}

pub fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn expires_in_rfc3339(secs: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::seconds(secs))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn is_expired(rfc3339_ts: &str) -> bool {
    match chrono::DateTime::parse_from_rfc3339(rfc3339_ts) {
        Ok(dt) => dt.with_timezone(&chrono::Utc) <= chrono::Utc::now(),
        Err(_) => true,
    }
}

pub fn canonical_pair(a: &str, b: &str) -> (String, String) {
    if a <= b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversation_record_wrapped_dek_copies_key_fields() {
        let conv = ConversationRecord {
            id: "conv_1".to_string(),
            kind: "dm".to_string(),
            connection_id: None,
            title: None,
            status: "active".to_string(),
            encryption_scheme: "envelope-aes-256-gcm-v1".to_string(),
            kek_id: "kek_1".to_string(),
            wrapped_dek: "wrapped_bytes".to_string(),
            dek_nonce: "nonce_bytes".to_string(),
            created_at: "2026-01-01T00:00:00.000Z".to_string(),
            updated_at: "2026-01-01T00:00:00.000Z".to_string(),
        };
        let wrapped = conv.wrapped_dek();
        assert_eq!(wrapped.kek_id, "kek_1");
        assert_eq!(wrapped.wrapped_dek, "wrapped_bytes");
        assert_eq!(wrapped.dek_nonce, "nonce_bytes");
    }
}
