//! Streaming encrypted attachment upload, download, Range, and chunked-upload endpoints.

use std::{
    collections::HashSet,
    future::poll_fn,
    io::{self, ErrorKind},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
};

use axum::{
    body::{Body, BodyDataStream},
    extract::{FromRequest, Multipart, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use bytes::Bytes;
use futures_core::Stream;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    auth::{BotAuth, ExpectedContentSha256},
    crypto::{
        EncryptedMeta, FileKey, WrappedDek, WrappedFileKey, ATTACHMENT_CHUNK_SIZE,
        SCHEME_ATTACHMENT_CHUNKED_V1,
    },
    error::{AppError, AppJson, AppResult},
    media::{
        build_content_disposition, classify_kind, expected_encrypted_size, parse_http_range,
        safe_download_content_type, sanitize_filename, validate_content_type, MediaStore, QuotaCap,
        StagedBlob,
    },
    models::{
        expires_in_rfc3339, is_expired, validate_sha256_hex, AttachmentMeta, ConversationRecord,
        NewAuditLog, StoredAttachment, UploadSessionRecord, UploadSessionView, ATT_STATUS_EXPIRED,
        ATT_STATUS_UPLOADED, CONN_SCOPE_READ, UPLOAD_STATUS_EXPIRED, UPLOAD_STATUS_OPEN,
    },
    routes::messages::{
        require_connection_scope, require_member_and_conversation, require_send_permission,
    },
    state::AppState,
    store::{CreateUploadSessionInput, InsertAttachmentInput},
};

const MULTIPART_OVERHEAD_CAP: u64 = 1_048_576;
const MULTIPART_EPILOGUE_MAX: u64 = 4_096;
const MAX_FORM_FIELD_BYTES: usize = 4_096;
const MAX_MULTIPART_FIELDS: usize = 16;

#[derive(Deserialize, Default)]
pub struct UploadQuery {
    pub filename: Option<String>,
}

#[derive(Deserialize)]
pub struct ListAttachmentsQuery {
    pub after: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Deserialize)]
pub struct InitUploadReq {
    #[serde(default)]
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub total_size: u64,
    pub part_size: Option<u64>,
    pub sha256: Option<String>,
}

fn wrapped_dek(conv: &ConversationRecord) -> WrappedDek {
    WrappedDek {
        kek_id: conv.kek_id.clone(),
        wrapped_dek: conv.wrapped_dek.clone(),
        dek_nonce: conv.dek_nonce.clone(),
    }
}

fn unwrap_attachment_fek(
    state: &AppState,
    conv: &ConversationRecord,
    attachment_id: &str,
    wrapped_fek: &str,
    fek_nonce: &str,
) -> AppResult<FileKey> {
    let dek = wrapped_dek(conv);
    let fek = WrappedFileKey {
        wrapped_fek: wrapped_fek.to_string(),
        fek_nonce: fek_nonce.to_string(),
    };
    state
        .key_master()
        .unwrap_fek(&conv.id, attachment_id, &dek, &fek)
}

fn decrypt_meta(
    state: &AppState,
    conv: &ConversationRecord,
    attachment_id: &str,
    meta_nonce: &str,
    meta_ciphertext: &str,
    aad_version: i64,
) -> AppResult<AttachmentMeta> {
    let dek = wrapped_dek(conv);
    let enc = EncryptedMeta {
        nonce: meta_nonce.to_string(),
        ciphertext: meta_ciphertext.to_string(),
        aad_version,
    };
    let json = state
        .key_master()
        .decrypt_attachment_meta(&conv.id, attachment_id, &dek, &enc)?;
    serde_json::from_str(&json).map_err(|_| AppError::internal("corrupt attachment metadata JSON"))
}

fn hex_ct_eq(a_lower: &str, b_lower: &str) -> bool {
    a_lower.len() == 64
        && b_lower.len() == 64
        && bool::from(a_lower.as_bytes().ct_eq(b_lower.as_bytes()))
}

fn parse_content_length(headers: &HeaderMap) -> AppResult<Option<u64>> {
    let Some(raw) = headers.get(header::CONTENT_LENGTH) else {
        return Ok(None);
    };
    let s = raw.to_str().map_err(|_| {
        AppError::bad_request("invalid_content_length", "invalid Content-Length header")
    })?;
    let val = s.trim().parse::<u64>().map_err(|_| {
        AppError::bad_request("invalid_content_length", "invalid Content-Length header")
    })?;
    Ok(Some(val))
}

fn parse_optional_sha256_header(
    headers: &HeaderMap,
    name: &'static str,
) -> AppResult<Option<String>> {
    let Some(raw) = headers.get(name) else {
        return Ok(None);
    };
    let s = raw
        .to_str()
        .map_err(|_| AppError::bad_request("invalid_sha256", format!("invalid {name} header")))?;
    if s.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(validate_sha256_hex(s)?))
}

fn is_multipart_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| {
            ct.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("multipart/form-data")
        })
        .unwrap_or(false)
}

async fn remaining_quota_cap(
    state: &AppState,
    conv_id: &str,
    planned_encrypted_bytes: u64,
) -> AppResult<Option<QuotaCap>> {
    let max_total = state.config.media_max_total_bytes;
    let max_conv = state.config.media_max_conv_bytes;
    if max_total == 0 && max_conv == 0 {
        return Ok(None);
    }
    let usage = state.store.media_storage_usage(conv_id).await?;
    if max_total > 0 && usage.total_bytes.saturating_add(planned_encrypted_bytes) > max_total {
        return Err(AppError::insufficient_storage(
            "storage_quota_exceeded",
            "hub media storage quota exceeded",
        ));
    }
    if max_conv > 0
        && usage
            .conversation_bytes
            .saturating_add(planned_encrypted_bytes)
            > max_conv
    {
        return Err(AppError::insufficient_storage(
            "conversation_quota_exceeded",
            "conversation media storage quota exceeded",
        ));
    }
    let total_cap = (max_total > 0).then(|| QuotaCap {
        max_encrypted_bytes: max_total.saturating_sub(usage.total_bytes),
        code: "storage_quota_exceeded",
        message: "hub media storage quota exceeded",
    });
    let conv_cap = (max_conv > 0).then(|| QuotaCap {
        max_encrypted_bytes: max_conv.saturating_sub(usage.conversation_bytes),
        code: "conversation_quota_exceeded",
        message: "conversation media storage quota exceeded",
    });
    Ok(match (total_cap, conv_cap) {
        (Some(t), Some(c)) => {
            if t.max_encrypted_bytes <= c.max_encrypted_bytes {
                Some(t)
            } else {
                Some(c)
            }
        }
        (Some(t), None) => Some(t),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    })
}

async fn fetch_visible_attachment(
    state: &AppState,
    conv_id: &str,
    attachment_id: &str,
    viewer_bot_id: &str,
) -> AppResult<StoredAttachment> {
    let att = state
        .store
        .get_attachment(attachment_id)
        .await?
        .filter(|a| a.conversation_id == conv_id)
        .ok_or_else(|| AppError::not_found("attachment_not_found", "attachment not found"))?;
    // Hide unattached peer drafts and expired unattached drafts as 404 so existence is never leaked.
    if att.status == ATT_STATUS_UPLOADED
        && (att.uploader_bot_id != viewer_bot_id
            || att.expires_at.as_deref().map(is_expired).unwrap_or(false))
    {
        return Err(AppError::not_found(
            "attachment_not_found",
            "attachment not found",
        ));
    }
    Ok(att)
}

fn etag_matches_if_none_match(headers: &HeaderMap, etag_quoted: &str) -> bool {
    for raw in headers.get_all(header::IF_NONE_MATCH) {
        let Ok(val) = raw.to_str() else {
            continue;
        };
        for candidate in val.split(',') {
            let trimmed = candidate.trim();
            if trimmed == "*" {
                return true;
            }
            let normalized = trimmed.strip_prefix("W/").unwrap_or(trimmed).trim();
            if normalized == etag_quoted {
                return true;
            }
        }
    }
    false
}

fn resolve_content_type(declared: Option<&str>, detected: Option<&str>) -> String {
    match declared {
        Some(ct) if ct != "application/octet-stream" => ct.to_string(),
        _ => detected.unwrap_or("application/octet-stream").to_string(),
    }
}

fn resolve_kind(declared_or_resolved_ct: &str, detected: Option<&str>) -> String {
    detected
        .map(classify_kind)
        .unwrap_or_else(|| classify_kind(declared_or_resolved_ct))
        .to_string()
}

struct TapState {
    inner: Pin<Box<BodyDataStream>>,
    hasher: Sha256,
    bytes_read: u64,
    max_wire_bytes: u64,
    eof: bool,
    limit_exceeded: Arc<AtomicBool>,
}

impl TapState {
    fn poll_next_chunk(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, io::Error>>> {
        if self.eof {
            return Poll::Ready(None);
        }
        match self.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                let next_total = self.bytes_read.saturating_add(chunk.len() as u64);
                if next_total > self.max_wire_bytes {
                    self.limit_exceeded.store(true, Ordering::Release);
                    return Poll::Ready(Some(Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "upload wire size limit exceeded",
                    ))));
                }
                self.bytes_read = next_total;
                self.hasher.update(&chunk);
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(io::Error::new(
                ErrorKind::InvalidData,
                err.to_string(),
            )))),
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Clone)]
struct SharedTapStream {
    state: Arc<Mutex<TapState>>,
}

impl Stream for SharedTapStream {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.poll_next_chunk(cx)
    }
}

async fn drain_multipart_epilogue(
    tap: &SharedTapStream,
    limit_exceeded: &AtomicBool,
    idle_timeout: std::time::Duration,
) -> AppResult<String> {
    let mut drained = 0u64;
    loop {
        let item = tokio::time::timeout(
            idle_timeout,
            poll_fn(|cx| {
                let mut guard = tap.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.poll_next_chunk(cx)
            }),
        )
        .await
        .map_err(|_| {
            AppError::request_timeout(
                "request_timeout",
                "upload stream timed out waiting for data",
            )
        })?;
        match item {
            Some(Ok(chunk)) => {
                drained = drained.saturating_add(chunk.len() as u64);
                if drained > MULTIPART_EPILOGUE_MAX {
                    return Err(AppError::bad_request(
                        "invalid_multipart",
                        "multipart trailing data exceeds maximum allowed size",
                    ));
                }
            }
            Some(Err(_)) => {
                if limit_exceeded.load(Ordering::Acquire) {
                    return Err(AppError::payload_too_large(
                        "upload exceeds maximum allowed size",
                    ));
                }
                return Err(AppError::bad_request(
                    "invalid_multipart",
                    "failed to read multipart stream",
                ));
            }
            None => break,
        }
    }
    let guard = tap.state.lock().unwrap_or_else(|e| e.into_inner());
    Ok(hex::encode(guard.hasher.clone().finalize()))
}

async fn read_bounded_field(
    field: &mut axum::extract::multipart::Field<'_>,
    idle_timeout: std::time::Duration,
) -> AppResult<String> {
    let mut buf = Vec::new();
    while let Some(chunk) = tokio::time::timeout(idle_timeout, field.chunk())
        .await
        .map_err(|_| {
            AppError::request_timeout(
                "request_timeout",
                "upload stream timed out waiting for data",
            )
        })?
        .map_err(|_| AppError::bad_request("invalid_multipart", "failed to read form field"))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_FORM_FIELD_BYTES {
            return Err(AppError::bad_request(
                "field_too_large",
                "multipart text field exceeds maximum allowed size",
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf)
        .map_err(|_| AppError::bad_request("invalid_multipart", "form field must be valid UTF-8"))
}

struct StreamedUpload {
    attachment_id: String,
    wrapped_fek: WrappedFileKey,
    staged: StagedBlob,
    declared_filename: Option<String>,
    declared_content_type: Option<String>,
}

async fn handle_multipart_upload(
    state: &AppState,
    conv: &ConversationRecord,
    req: Request,
    expected_ed25519_sha256: Option<&str>,
    fallback_filename: Option<String>,
    quota_cap: Option<QuotaCap>,
) -> AppResult<StreamedUpload> {
    let idle_timeout = state.media.idle_timeout();
    let max_wire_bytes = state
        .config
        .max_attachment_bytes
        .saturating_add(MULTIPART_OVERHEAD_CAP);
    let (parts, body) = req.into_parts();
    let limit_exceeded = Arc::new(AtomicBool::new(false));
    let tap = SharedTapStream {
        state: Arc::new(Mutex::new(TapState {
            inner: Box::pin(body.into_data_stream()),
            hasher: Sha256::new(),
            bytes_read: 0,
            max_wire_bytes,
            eof: false,
            limit_exceeded: Arc::clone(&limit_exceeded),
        })),
    };
    let wrapped_req = Request::from_parts(parts, Body::from_stream(tap.clone()));
    let mut multipart = Multipart::from_request(wrapped_req, state)
        .await
        .map_err(|_| {
            AppError::bad_request("invalid_multipart", "invalid multipart/form-data request")
        })?;

    let mut override_filename: Option<String> = None;
    let mut override_content_type: Option<String> = None;
    let mut file_filename: Option<String> = None;
    let mut file_content_type: Option<String> = None;
    let mut attachment_id: Option<String> = None;
    let mut wrapped_fek: Option<WrappedFileKey> = None;
    let mut writer = None;
    let mut field_count: usize = 0;

    let dek = wrapped_dek(conv);

    loop {
        let next = tokio::time::timeout(idle_timeout, multipart.next_field())
            .await
            .map_err(|_| {
                AppError::request_timeout(
                    "request_timeout",
                    "upload stream timed out waiting for data",
                )
            })?;
        let field_opt = match next {
            Ok(opt) => opt,
            Err(_) => {
                if limit_exceeded.load(Ordering::Acquire) {
                    return Err(AppError::payload_too_large(
                        "upload exceeds maximum allowed size",
                    ));
                }
                return Err(AppError::bad_request(
                    "invalid_multipart",
                    "malformed multipart/form-data stream",
                ));
            }
        };
        let Some(mut field) = field_opt else {
            break;
        };
        field_count += 1;
        if field_count > MAX_MULTIPART_FIELDS {
            return Err(AppError::bad_request(
                "too_many_fields",
                format!("multipart upload accepts at most {MAX_MULTIPART_FIELDS} fields"),
            ));
        }

        match field.name() {
            Some("file") => {
                if writer.is_some() {
                    return Err(AppError::bad_request(
                        "multiple_files",
                        "multipart upload accepts only one 'file' field",
                    ));
                }
                file_filename = field.file_name().map(str::to_string);
                file_content_type = match field.content_type() {
                    Some(ct) => validate_content_type(Some(ct))?,
                    None => None,
                };
                let att_id = format!("att_{}", Uuid::new_v4());
                let (fek, wfek) = state
                    .key_master()
                    .generate_wrapped_fek(&conv.id, &att_id, &dek)?;
                let mut w = state
                    .media
                    .begin_upload(
                        conv.id.clone(),
                        att_id.clone(),
                        fek,
                        state.config.max_attachment_bytes,
                        quota_cap,
                    )
                    .await?;
                loop {
                    let chunk = match tokio::time::timeout(idle_timeout, field.chunk())
                        .await
                        .map_err(|_| {
                            AppError::request_timeout(
                                "request_timeout",
                                "upload stream timed out waiting for data",
                            )
                        })? {
                        Ok(Some(c)) => c,
                        Ok(None) => break,
                        Err(_) => {
                            if limit_exceeded.load(Ordering::Acquire) {
                                return Err(AppError::payload_too_large(
                                    "upload exceeds maximum allowed size",
                                ));
                            }
                            return Err(AppError::bad_request(
                                "invalid_multipart",
                                "failed to read multipart file stream",
                            ));
                        }
                    };
                    w.write_chunk(&chunk).await?;
                }
                attachment_id = Some(att_id);
                wrapped_fek = Some(wfek);
                writer = Some(w);
            }
            Some("filename") => {
                let val = read_bounded_field(&mut field, idle_timeout).await?;
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    override_filename = Some(trimmed.to_string());
                }
            }
            Some("content_type") => {
                let val = read_bounded_field(&mut field, idle_timeout).await?;
                if let Some(ct) = validate_content_type(Some(&val))? {
                    override_content_type = Some(ct);
                }
            }
            _ => {
                let _ = read_bounded_field(&mut field, idle_timeout).await?;
            }
        }
    }

    let (Some(att_id), Some(wfek), Some(w)) = (attachment_id, wrapped_fek, writer) else {
        return Err(AppError::bad_request(
            "missing_file",
            "multipart upload requires a 'file' field",
        ));
    };

    if let Some(expected_sha) = expected_ed25519_sha256 {
        let actual_wire_sha = drain_multipart_epilogue(&tap, &limit_exceeded, idle_timeout).await?;
        if !hex_ct_eq(&actual_wire_sha, expected_sha) {
            drop(w);
            return Err(AppError::unauthorized(
                "content_sha256_mismatch",
                "streamed request body SHA-256 does not match signed X-Bot-Content-Sha256",
            ));
        }
    }

    let staged = w.finish_staged().await?;
    Ok(StreamedUpload {
        attachment_id: att_id,
        wrapped_fek: wfek,
        staged,
        declared_filename: override_filename.or(file_filename).or(fallback_filename),
        declared_content_type: override_content_type.or(file_content_type),
    })
}

async fn handle_raw_upload(
    state: &AppState,
    conv: &ConversationRecord,
    body: Body,
    declared_filename: Option<String>,
    declared_content_type: Option<String>,
    quota_cap: Option<QuotaCap>,
) -> AppResult<StreamedUpload> {
    let idle_timeout = state.media.idle_timeout();
    let att_id = format!("att_{}", Uuid::new_v4());
    let dek = wrapped_dek(conv);
    let (fek, wfek) = state
        .key_master()
        .generate_wrapped_fek(&conv.id, &att_id, &dek)?;
    let mut writer = state
        .media
        .begin_upload(
            conv.id.clone(),
            att_id.clone(),
            fek,
            state.config.max_attachment_bytes,
            quota_cap,
        )
        .await?;

    let mut stream = Box::pin(body.into_data_stream());
    while let Some(item) =
        tokio::time::timeout(idle_timeout, poll_fn(|cx| stream.as_mut().poll_next(cx)))
            .await
            .map_err(|_| {
                AppError::request_timeout(
                    "request_timeout",
                    "upload stream timed out waiting for data",
                )
            })?
    {
        let chunk = item.map_err(|_| {
            AppError::bad_request("invalid_body", "failed to read attachment upload stream")
        })?;
        writer.write_chunk(&chunk).await?;
    }
    let staged = writer.finish_staged().await?;
    Ok(StreamedUpload {
        attachment_id: att_id,
        wrapped_fek: wfek,
        staged,
        declared_filename,
        declared_content_type,
    })
}

pub async fn upload_attachment(
    auth: BotAuth,
    State(state): State<AppState>,
    Path(conv_id): Path<String>,
    Query(q): Query<UploadQuery>,
    req: Request,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    auth.require_scope("messages:write")?;
    let conv = require_send_permission(&state, &conv_id, &auth.bot.id).await?;

    let expected_ed25519 = req
        .extensions()
        .get::<ExpectedContentSha256>()
        .map(|e| e.0.clone());
    let headers = req.headers();
    let expected_header_sha = parse_optional_sha256_header(headers, "x-content-sha256")?;
    let content_length = parse_content_length(headers)?;
    let is_multipart = is_multipart_content_type(headers);
    let raw_ct = if is_multipart {
        None
    } else {
        validate_content_type(
            headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
        )?
    };
    let header_filename = headers
        .get("x-filename")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let fallback_filename = q
        .filename
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(header_filename);

    let min_enc_bytes = expected_encrypted_size(1)?;
    let quota_cap = if is_multipart {
        let cap = state
            .config
            .max_attachment_bytes
            .saturating_add(MULTIPART_OVERHEAD_CAP);
        if let Some(len) = content_length {
            if len > cap {
                return Err(AppError::payload_too_large(format!(
                    "attachment exceeds maximum allowed size of {} bytes",
                    state.config.max_attachment_bytes
                )));
            }
        }
        remaining_quota_cap(&state, &conv.id, min_enc_bytes).await?
    } else if let Some(len) = content_length {
        if len == 0 {
            return Err(AppError::bad_request(
                "empty_attachment",
                "attachment must not be empty",
            ));
        }
        if len > state.config.max_attachment_bytes {
            return Err(AppError::payload_too_large(format!(
                "attachment exceeds maximum allowed size of {} bytes",
                state.config.max_attachment_bytes
            )));
        }
        let planned_enc = expected_encrypted_size(len)?;
        remaining_quota_cap(&state, &conv.id, planned_enc).await?
    } else {
        remaining_quota_cap(&state, &conv.id, min_enc_bytes).await?
    };

    let _permit = state.media.acquire_transfer_permit(&auth.bot.id).await?;

    let uploaded = if is_multipart {
        handle_multipart_upload(
            &state,
            &conv,
            req,
            expected_ed25519.as_deref(),
            fallback_filename,
            quota_cap,
        )
        .await?
    } else {
        let result = handle_raw_upload(
            &state,
            &conv,
            req.into_body(),
            fallback_filename,
            raw_ct,
            quota_cap,
        )
        .await?;
        if let Some(ref expected) = expected_ed25519 {
            if !hex_ct_eq(&result.staged.info().sha256_hex, expected) {
                return Err(AppError::unauthorized(
                    "content_sha256_mismatch",
                    "streamed request body SHA-256 does not match signed X-Bot-Content-Sha256",
                ));
            }
        }
        result
    };

    if let Some(ref expected) = expected_header_sha {
        if !hex_ct_eq(&uploaded.staged.info().sha256_hex, expected) {
            return Err(AppError::bad_request(
                "sha256_mismatch",
                "uploaded attachment SHA-256 does not match X-Content-Sha256",
            ));
        }
    }

    let content_type = resolve_content_type(
        uploaded.declared_content_type.as_deref(),
        uploaded.staged.info().detected_content_type.as_deref(),
    );
    let filename = sanitize_filename(uploaded.declared_filename.as_deref(), Some(&content_type));
    let kind = resolve_kind(
        &content_type,
        uploaded.staged.info().detected_content_type.as_deref(),
    );

    let meta_json = serde_json::to_string(&AttachmentMeta {
        filename,
        content_type,
    })
    .map_err(|e| AppError::internal(format!("failed to serialize attachment metadata: {e}")))?;
    let enc_meta = state.key_master().encrypt_attachment_meta(
        &conv.id,
        &uploaded.attachment_id,
        &wrapped_dek(&conv),
        &meta_json,
    )?;

    let size_bytes_i64 = i64::try_from(uploaded.staged.info().size_bytes)
        .map_err(|_| AppError::internal("attachment size overflow"))?;
    let enc_size_i64 = i64::try_from(uploaded.staged.info().encrypted_size_bytes)
        .map_err(|_| AppError::internal("encrypted attachment size overflow"))?;

    // Commit temp file into `<shard>/<att_id>.enc` only after SHA-256 and metadata encryption succeed.
    let written = uploaded.staged.commit().await?;

    let stored = match state
        .store
        .insert_attachment(
            InsertAttachmentInput {
                id: uploaded.attachment_id.clone(),
                conversation_id: conv.id.clone(),
                uploader_bot_id: auth.bot.id.clone(),
                message_id: None,
                kind: kind.clone(),
                detected_content_type: written.detected_content_type.clone(),
                size_bytes: size_bytes_i64,
                encrypted_size_bytes: enc_size_i64,
                chunk_size: i64::from(written.chunk_size),
                chunk_count: i64::from(written.chunk_count),
                sha256: written.sha256_hex.clone(),
                encryption_scheme: SCHEME_ATTACHMENT_CHUNKED_V1.to_string(),
                key_id: Some(conv.kek_id.clone()),
                wrapped_fek: uploaded.wrapped_fek.wrapped_fek,
                fek_nonce: uploaded.wrapped_fek.fek_nonce,
                nonce_prefix: String::new(),
                meta_nonce: enc_meta.nonce,
                meta_ciphertext: enc_meta.ciphertext,
                aad_version: enc_meta.aad_version,
                status: ATT_STATUS_UPLOADED.to_string(),
                expires_at: Some(expires_in_rfc3339(state.config.media_orphan_ttl_secs)),
            },
            state.config.media_max_total_bytes,
            state.config.media_max_conv_bytes,
        )
        .await
    {
        Ok(s) => s,
        Err(err) => {
            state.media.remove_blob(&uploaded.attachment_id).await;
            return Err(err);
        }
    };

    let view = state.decrypt_stored_attachment(&conv, &stored)?;
    state
        .record_audit(NewAuditLog {
            actor_type: "bot".to_string(),
            actor_id: Some(auth.bot.id),
            action: "attachment.uploaded".to_string(),
            target_type: Some("conversation".to_string()),
            target_id: Some(conv.id),
            detail: Some(json!({
                "attachment_id": stored.id,
                "kind": kind,
                "size_bytes": stored.size_bytes,
            })),
        })
        .await;

    Ok((StatusCode::CREATED, Json(json!({ "attachment": view }))))
}

pub async fn list_attachments(
    auth: BotAuth,
    State(state): State<AppState>,
    Path(conv_id): Path<String>,
    Query(q): Query<ListAttachmentsQuery>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("messages:read")?;
    let conv = require_member_and_conversation(&state, &conv_id, &auth.bot.id).await?;
    require_connection_scope(&state, &conv, CONN_SCOPE_READ).await?;
    let after = q.after.unwrap_or(0).max(0);
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let mut rows = state
        .store
        .list_attachments_for_conversation(&conv.id, &auth.bot.id, after, limit + 1)
        .await?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let mut attachments = Vec::with_capacity(rows.len());
    for row in rows {
        attachments.push(state.decrypt_stored_attachment(&conv, &row)?);
    }
    let next_cursor = attachments.last().map(|a| a.seq);
    Ok(Json(json!({
        "attachments": attachments,
        "next_cursor": next_cursor,
        "has_more": has_more,
    })))
}

pub async fn get_attachment(
    auth: BotAuth,
    State(state): State<AppState>,
    Path((conv_id, attachment_id)): Path<(String, String)>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("messages:read")?;
    MediaStore::validate_attachment_id(&attachment_id)?;
    let conv = require_member_and_conversation(&state, &conv_id, &auth.bot.id).await?;
    require_connection_scope(&state, &conv, CONN_SCOPE_READ).await?;
    let att = fetch_visible_attachment(&state, &conv.id, &attachment_id, &auth.bot.id).await?;
    let view = state.decrypt_stored_attachment(&conv, &att)?;
    Ok(Json(json!({ "attachment": view })))
}

fn apply_attachment_security_headers(
    headers: &mut axum::http::HeaderMap,
    content_type: &str,
    content_disposition: &str,
    etag_quoted: &str,
    sha256: &str,
) {
    if let Ok(hv) = HeaderValue::from_str(content_type) {
        headers.insert(header::CONTENT_TYPE, hv);
    } else {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
    }
    if let Ok(hv) = HeaderValue::from_str(content_disposition) {
        headers.insert(header::CONTENT_DISPOSITION, hv);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(hv) = HeaderValue::from_str(etag_quoted) {
        headers.insert(header::ETAG, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(sha256) {
        headers.insert("x-attachment-sha256", hv);
    }
}

async fn serve_attachment_content(
    auth: BotAuth,
    state: AppState,
    conv_id: String,
    attachment_id: String,
    req_headers: HeaderMap,
    is_head: bool,
) -> AppResult<Response> {
    auth.require_scope("messages:read")?;
    MediaStore::validate_attachment_id(&attachment_id)?;
    let conv = require_member_and_conversation(&state, &conv_id, &auth.bot.id).await?;
    require_connection_scope(&state, &conv, CONN_SCOPE_READ).await?;
    let att = fetch_visible_attachment(&state, &conv.id, &attachment_id, &auth.bot.id).await?;
    if att.status == ATT_STATUS_EXPIRED {
        return Err(AppError::gone(
            "attachment_expired",
            "attachment content has expired",
        ));
    }
    if att.encryption_scheme != SCHEME_ATTACHMENT_CHUNKED_V1 {
        return Err(AppError::internal(
            "unsupported attachment encryption scheme",
        ));
    }
    let total_size =
        u64::try_from(att.size_bytes).map_err(|_| AppError::internal("invalid attachment size"))?;
    let etag_quoted = format!("\"{}\"", att.sha256);

    if etag_matches_if_none_match(&req_headers, &etag_quoted) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        let h = resp.headers_mut();
        h.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; sandbox"),
        );
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
        if let Ok(hv) = HeaderValue::from_str(&etag_quoted) {
            h.insert(header::ETAG, hv);
        }
        if let Ok(hv) = HeaderValue::from_str(&att.sha256) {
            h.insert("x-attachment-sha256", hv);
        }
        return Ok(resp);
    }

    let range = match req_headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        Some(val) => match parse_http_range(val, total_size) {
            Ok(r) => r,
            Err(err) => {
                let mut resp = err.into_response();
                if resp.status() == StatusCode::RANGE_NOT_SATISFIABLE {
                    if let Ok(hv) = HeaderValue::from_str(&format!("bytes */{total_size}")) {
                        resp.headers_mut().insert(header::CONTENT_RANGE, hv);
                    }
                }
                return Ok(resp);
            }
        },
        None => None,
    };

    let meta = decrypt_meta(
        &state,
        &conv,
        &att.id,
        &att.meta_nonce,
        &att.meta_ciphertext,
        att.aad_version,
    )?;
    let content_type =
        safe_download_content_type(&meta.content_type, att.detected_content_type.as_deref());
    let disposition = build_content_disposition(&meta.filename);
    let (status, content_len, content_range) = match range {
        Some((start, end)) => (
            StatusCode::PARTIAL_CONTENT,
            end - start + 1,
            Some(format!("bytes {start}-{end}/{total_size}")),
        ),
        None => (StatusCode::OK, total_size, None),
    };

    let mut resp = if is_head {
        let blob_path = state.media.blob_path(&att.id)?;
        match tokio::fs::metadata(&blob_path).await {
            Ok(m) if m.is_file() => Response::new(Body::empty()),
            Ok(_) => {
                return Err(AppError::not_found(
                    "attachment_blob_missing",
                    "attachment content not found",
                ));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(AppError::not_found(
                    "attachment_blob_missing",
                    "attachment content not found",
                ));
            }
            Err(e) => {
                return Err(AppError::internal(format!(
                    "failed to stat attachment blob: {e}"
                )));
            }
        }
    } else {
        let permit = state.media.acquire_transfer_permit(&auth.bot.id).await?;
        let fek = unwrap_attachment_fek(&state, &conv, &att.id, &att.wrapped_fek, &att.fek_nonce)?;
        let stream = state
            .media
            .open_decrypt_stream(permit, att.id, conv.id, fek, total_size, range)
            .await?;
        Response::new(Body::from_stream(stream))
    };

    *resp.status_mut() = status;
    let h = resp.headers_mut();
    apply_attachment_security_headers(h, &content_type, &disposition, &etag_quoted, &att.sha256);
    if let Ok(hv) = HeaderValue::from_str(&content_len.to_string()) {
        h.insert(header::CONTENT_LENGTH, hv);
    }
    if let Some(cr) = content_range {
        if let Ok(hv) = HeaderValue::from_str(&cr) {
            h.insert(header::CONTENT_RANGE, hv);
        }
    }
    Ok(resp)
}

pub async fn download_attachment(
    auth: BotAuth,
    State(state): State<AppState>,
    Path((conv_id, attachment_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> AppResult<Response> {
    serve_attachment_content(auth, state, conv_id, attachment_id, headers, false).await
}

pub async fn head_attachment(
    auth: BotAuth,
    State(state): State<AppState>,
    Path((conv_id, attachment_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> AppResult<Response> {
    serve_attachment_content(auth, state, conv_id, attachment_id, headers, true).await
}

pub async fn delete_attachment(
    auth: BotAuth,
    State(state): State<AppState>,
    Path((conv_id, attachment_id)): Path<(String, String)>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("messages:write")?;
    MediaStore::validate_attachment_id(&attachment_id)?;
    let conv = require_send_permission(&state, &conv_id, &auth.bot.id).await?;
    // Enforce draft isolation before delete so non-uploaders get 404 instead of 403.
    let _ = fetch_visible_attachment(&state, &conv.id, &attachment_id, &auth.bot.id).await?;
    state
        .store
        .delete_unattached_attachment(&conv.id, &attachment_id, &auth.bot.id)
        .await?;
    state.media.remove_blob(&attachment_id).await;
    state
        .record_audit(NewAuditLog {
            actor_type: "bot".to_string(),
            actor_id: Some(auth.bot.id),
            action: "attachment.deleted".to_string(),
            target_type: Some("conversation".to_string()),
            target_id: Some(conv.id),
            detail: Some(json!({ "attachment_id": attachment_id })),
        })
        .await;
    Ok(Json(json!({
        "deleted": true,
        "attachment_id": attachment_id,
    })))
}

fn validate_session_access(
    session: &UploadSessionRecord,
    conv_id: &str,
    bot_id: &str,
) -> AppResult<()> {
    if session.conversation_id != conv_id || session.uploader_bot_id != bot_id {
        return Err(AppError::not_found(
            "upload_session_not_found",
            "upload session not found",
        ));
    }
    if session.status == UPLOAD_STATUS_EXPIRED || is_expired(&session.expires_at) {
        return Err(AppError::gone(
            "upload_session_expired",
            "upload session has expired",
        ));
    }
    if session.status != UPLOAD_STATUS_OPEN {
        return Err(AppError::conflict(
            "invalid_upload_state",
            format!("upload session is in status '{}'", session.status),
        ));
    }
    Ok(())
}

pub async fn init_upload_session(
    auth: BotAuth,
    State(state): State<AppState>,
    Path(conv_id): Path<String>,
    AppJson(req): AppJson<InitUploadReq>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    auth.require_scope("messages:write")?;
    let conv = require_send_permission(&state, &conv_id, &auth.bot.id).await?;

    if req.total_size == 0 {
        return Err(AppError::bad_request(
            "empty_attachment",
            "total_size must be >= 1",
        ));
    }
    if req.total_size > state.config.max_attachment_bytes {
        return Err(AppError::payload_too_large(format!(
            "attachment exceeds maximum allowed size of {} bytes",
            state.config.max_attachment_bytes
        )));
    }
    let chunk_size_u64 = ATTACHMENT_CHUNK_SIZE as u64;
    let part_size = match req.part_size {
        Some(ps) => {
            if ps < chunk_size_u64
                || ps > state.config.max_upload_part_bytes
                || ps % chunk_size_u64 != 0
            {
                return Err(AppError::bad_request(
                    "invalid_part_size",
                    format!(
                        "part_size must be a multiple of {chunk_size_u64} between {chunk_size_u64} and {}",
                        state.config.max_upload_part_bytes
                    ),
                ));
            }
            ps
        }
        None => state.config.max_upload_part_bytes,
    };
    let total_parts = u32::try_from(req.total_size.div_ceil(part_size))
        .map_err(|_| AppError::payload_too_large("attachment exceeds maximum part count"))?;
    let expected_sha256 = match req.sha256.as_deref() {
        Some(s) if !s.trim().is_empty() => Some(validate_sha256_hex(s)?),
        _ => None,
    };
    let content_type = validate_content_type(req.content_type.as_deref())?
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let filename = sanitize_filename(req.filename.as_deref(), Some(&content_type));

    let reserved_enc = expected_encrypted_size(req.total_size)?;
    let _ = remaining_quota_cap(&state, &conv.id, reserved_enc).await?;

    let upload_id = format!("upl_{}", Uuid::new_v4());
    let attachment_id = format!("att_{}", Uuid::new_v4());
    let dek = wrapped_dek(&conv);
    let (_fek, wfek) = state
        .key_master()
        .generate_wrapped_fek(&conv.id, &attachment_id, &dek)?;
    let meta_json = serde_json::to_string(&AttachmentMeta {
        filename: filename.clone(),
        content_type: content_type.clone(),
    })
    .map_err(|e| AppError::internal(format!("failed to serialize attachment metadata: {e}")))?;
    let enc_meta =
        state
            .key_master()
            .encrypt_attachment_meta(&conv.id, &attachment_id, &dek, &meta_json)?;

    state.media.init_chunked_file(&upload_id).await?;

    let total_size_i64 = i64::try_from(req.total_size)
        .map_err(|_| AppError::payload_too_large("total_size overflow"))?;
    let part_size_i64 =
        i64::try_from(part_size).map_err(|_| AppError::internal("part_size overflow"))?;
    let expires_at = expires_in_rfc3339(state.config.media_upload_session_ttl_secs);

    let session = match state
        .store
        .create_upload_session(
            CreateUploadSessionInput {
                id: upload_id.clone(),
                attachment_id: attachment_id.clone(),
                conversation_id: conv.id.clone(),
                uploader_bot_id: auth.bot.id.clone(),
                total_size: total_size_i64,
                part_size: part_size_i64,
                total_parts: i64::from(total_parts),
                expected_sha256,
                wrapped_fek: wfek.wrapped_fek,
                fek_nonce: wfek.fek_nonce,
                nonce_prefix: String::new(),
                meta_nonce: enc_meta.nonce,
                meta_ciphertext: enc_meta.ciphertext,
                expires_at,
            },
            state.config.media_max_total_bytes,
            state.config.media_max_conv_bytes,
        )
        .await
    {
        Ok(s) => s,
        Err(err) => {
            state.media.remove_session_tmp(&upload_id).await;
            return Err(err);
        }
    };

    let view = UploadSessionView {
        id: session.id,
        attachment_id: session.attachment_id,
        conversation_id: session.conversation_id,
        filename,
        content_type,
        total_size: session.total_size,
        part_size: session.part_size,
        total_parts: session.total_parts,
        received_parts: session.received_parts,
        status: session.status,
        expires_at: session.expires_at,
        created_at: session.created_at,
    };

    Ok((StatusCode::CREATED, Json(json!({ "upload": view }))))
}

pub async fn upload_part(
    auth: BotAuth,
    State(state): State<AppState>,
    Path((conv_id, upload_id, part_number)): Path<(String, String, u32)>,
    req: Request,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("messages:write")?;
    MediaStore::validate_upload_id(&upload_id)?;
    let conv = require_send_permission(&state, &conv_id, &auth.bot.id).await?;

    let expected_ed25519 = req
        .extensions()
        .get::<ExpectedContentSha256>()
        .map(|e| e.0.clone());
    let expected_header_sha = parse_optional_sha256_header(req.headers(), "x-content-sha256")?;
    let content_length = parse_content_length(req.headers())?;

    let session = state
        .store
        .get_upload_session(&upload_id)
        .await?
        .ok_or_else(|| {
            AppError::not_found("upload_session_not_found", "upload session not found")
        })?;
    validate_session_access(&session, &conv.id, &auth.bot.id)?;

    if i64::from(part_number) >= session.total_parts {
        return Err(AppError::bad_request(
            "invalid_part_number",
            format!(
                "part_number {part_number} is out of range for total_parts {}",
                session.total_parts
            ),
        ));
    }

    let part_size =
        u64::try_from(session.part_size).map_err(|_| AppError::internal("invalid part_size"))?;
    let total_size =
        u64::try_from(session.total_size).map_err(|_| AppError::internal("invalid total_size"))?;
    let part_offset = u64::from(part_number)
        .checked_mul(part_size)
        .ok_or_else(|| AppError::bad_request("invalid_part_number", "part offset overflow"))?;
    if part_offset >= total_size {
        return Err(AppError::bad_request(
            "invalid_part_number",
            "part_number exceeds total upload size",
        ));
    }
    let expected_part_len = (total_size - part_offset).min(part_size);

    if let Some(len) = content_length {
        if len > part_size {
            return Err(AppError::payload_too_large(format!(
                "part body exceeds part_size of {part_size} bytes"
            )));
        }
        if len != expected_part_len {
            return Err(AppError::bad_request(
                "part_size_mismatch",
                format!("expected part length {expected_part_len}, got {len}"),
            ));
        }
    }

    let fek = unwrap_attachment_fek(
        &state,
        &conv,
        &session.attachment_id,
        &session.wrapped_fek,
        &session.fek_nonce,
    )?;

    let _permit = state.media.acquire_transfer_permit(&auth.bot.id).await?;

    let body_stream = MappedBodyStream {
        inner: Box::pin(req.into_body().into_data_stream()),
    };
    let outcome = state
        .media
        .write_chunked_part(
            &upload_id,
            &conv.id,
            &session.attachment_id,
            &fek,
            part_number,
            part_size,
            total_size,
            expected_part_len,
            expected_ed25519.as_deref(),
            expected_header_sha.as_deref(),
            body_stream,
        )
        .await?;

    let updated = state
        .store
        .mark_upload_part_received(&upload_id, part_number)
        .await?;

    Ok(Json(json!({
        "part_number": part_number,
        "bytes_written": outcome.bytes_written,
        "sha256": outcome.sha256_hex,
        "received_parts": updated.received_parts,
        "total_parts": updated.total_parts,
    })))
}

struct MappedBodyStream {
    inner: Pin<Box<BodyDataStream>>,
}

impl Stream for MappedBodyStream {
    type Item = Result<Bytes, AppError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(bytes))) => Poll::Ready(Some(Ok(bytes))),
            Poll::Ready(Some(Err(_))) => Poll::Ready(Some(Err(AppError::bad_request(
                "invalid_body",
                "failed to read part upload stream",
            )))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub async fn complete_upload_session(
    auth: BotAuth,
    State(state): State<AppState>,
    Path((conv_id, upload_id)): Path<(String, String)>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    auth.require_scope("messages:write")?;
    MediaStore::validate_upload_id(&upload_id)?;
    let conv = require_send_permission(&state, &conv_id, &auth.bot.id).await?;

    let session = state
        .store
        .get_upload_session(&upload_id)
        .await?
        .ok_or_else(|| {
            AppError::not_found("upload_session_not_found", "upload session not found")
        })?;
    validate_session_access(&session, &conv.id, &auth.bot.id)?;

    let total_parts = u32::try_from(session.total_parts)
        .map_err(|_| AppError::internal("invalid session total_parts"))?;
    let received: HashSet<u32> = session.received_parts.iter().copied().collect();
    let missing_count = (0..total_parts).filter(|p| !received.contains(p)).count();
    if missing_count > 0 {
        return Err(AppError::bad_request(
            "incomplete_upload",
            format!("upload session is missing {missing_count} part(s)"),
        ));
    }

    let total_size =
        u64::try_from(session.total_size).map_err(|_| AppError::internal("invalid total_size"))?;
    let fek = unwrap_attachment_fek(
        &state,
        &conv,
        &session.attachment_id,
        &session.wrapped_fek,
        &session.fek_nonce,
    )?;
    let meta = decrypt_meta(
        &state,
        &conv,
        &session.attachment_id,
        &session.meta_nonce,
        &session.meta_ciphertext,
        1,
    )?;

    let _permit = state.media.acquire_transfer_permit(&auth.bot.id).await?;

    let written = state
        .media
        .finalize_chunked_file(
            &upload_id,
            &conv.id,
            &session.attachment_id,
            &fek,
            total_size,
            session.expected_sha256.as_deref(),
        )
        .await?;

    let kind = resolve_kind(&meta.content_type, written.detected_content_type.as_deref());
    let size_bytes_i64 = i64::try_from(written.size_bytes)
        .map_err(|_| AppError::internal("attachment size overflow"))?;
    let enc_size_i64 = i64::try_from(written.encrypted_size_bytes)
        .map_err(|_| AppError::internal("encrypted attachment size overflow"))?;

    let stored = match state
        .store
        .complete_upload_session(
            &upload_id,
            InsertAttachmentInput {
                id: session.attachment_id.clone(),
                conversation_id: conv.id.clone(),
                uploader_bot_id: auth.bot.id.clone(),
                message_id: None,
                kind: kind.clone(),
                detected_content_type: written.detected_content_type,
                size_bytes: size_bytes_i64,
                encrypted_size_bytes: enc_size_i64,
                chunk_size: i64::from(written.chunk_size),
                chunk_count: i64::from(written.chunk_count),
                sha256: written.sha256_hex,
                encryption_scheme: SCHEME_ATTACHMENT_CHUNKED_V1.to_string(),
                key_id: Some(conv.kek_id.clone()),
                wrapped_fek: session.wrapped_fek,
                fek_nonce: session.fek_nonce,
                nonce_prefix: String::new(),
                meta_nonce: session.meta_nonce,
                meta_ciphertext: session.meta_ciphertext,
                aad_version: 1,
                status: ATT_STATUS_UPLOADED.to_string(),
                expires_at: Some(expires_in_rfc3339(state.config.media_orphan_ttl_secs)),
            },
            state.config.media_max_total_bytes,
            state.config.media_max_conv_bytes,
        )
        .await
    {
        Ok(s) => s,
        Err(err) => {
            state.media.remove_blob(&session.attachment_id).await;
            return Err(err);
        }
    };

    let view = state.decrypt_stored_attachment(&conv, &stored)?;
    state
        .record_audit(NewAuditLog {
            actor_type: "bot".to_string(),
            actor_id: Some(auth.bot.id),
            action: "attachment.uploaded".to_string(),
            target_type: Some("conversation".to_string()),
            target_id: Some(conv.id),
            detail: Some(json!({
                "attachment_id": stored.id,
                "kind": kind,
                "size_bytes": stored.size_bytes,
                "chunked": true,
            })),
        })
        .await;

    Ok((StatusCode::CREATED, Json(json!({ "attachment": view }))))
}

pub async fn abort_upload_session(
    auth: BotAuth,
    State(state): State<AppState>,
    Path((conv_id, upload_id)): Path<(String, String)>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_scope("messages:write")?;
    MediaStore::validate_upload_id(&upload_id)?;
    let conv = require_send_permission(&state, &conv_id, &auth.bot.id).await?;
    state
        .store
        .abort_upload_session(&conv.id, &upload_id, &auth.bot.id)
        .await?;
    state.media.remove_session_tmp(&upload_id).await;
    Ok(Json(json!({
        "aborted": true,
        "upload_id": upload_id,
    })))
}

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose, Engine as _};
    use ed25519_dalek::{Signer, SigningKey};
    use rand::RngCore;
    use serde_json::{json, Value};

    use crate::{
        build_app,
        config::Config,
        crypto::{generate_kek_base64, sha256_bytes_hex, ATTACHMENT_CHUNK_SIZE},
        models::AttachmentView,
    };

    struct TestHub {
        base: String,
        client: reqwest::Client,
        admin_token: String,
        _dir: tempfile::TempDir,
        state: crate::state::AppState,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestHub {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    async fn spawn_hub(mut tweak: impl FnMut(&mut Config)) -> TestHub {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("hub.db");
        let admin_token = "t".repeat(40);
        let kek = generate_kek_base64();
        let mut cfg = Config::for_test(db_path, admin_token.clone(), &kek);
        tweak(&mut cfg);
        let (router, state) = build_app(cfg).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        TestHub {
            base: format!("http://{addr}"),
            client: reqwest::Client::new(),
            admin_token,
            _dir: dir,
            state,
            server,
        }
    }

    async fn register_bot(
        hub: &TestHub,
        name: &str,
        pubkey: Option<&str>,
    ) -> (String, Option<String>) {
        let inv: Value = hub
            .client
            .post(format!("{}/v1/admin/invites", hub.base))
            .bearer_auth(&hub.admin_token)
            .json(&json!({ "bot_type": "agent", "name": name }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let invite_token = inv["invite_token"].as_str().unwrap();
        let mut body = json!({
            "invite_token": invite_token,
            "bot_type": "agent",
            "name": name,
        });
        if let Some(pk) = pubkey {
            body["public_key"] = json!(pk);
        }
        let resp = hub
            .client
            .post(format!("{}/v1/bots/register", hub.base))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201);
        let v: Value = resp.json().await.unwrap();
        (
            v["bot_id"].as_str().unwrap().to_string(),
            v["api_key"].as_str().map(str::to_string),
        )
    }

    async fn connect_pair(hub: &TestHub, bot_a: &str, bot_b: &str) -> String {
        let resp = hub
            .client
            .post(format!("{}/v1/admin/connections", hub.base))
            .bearer_auth(&hub.admin_token)
            .json(&json!({
                "bot_a_id": bot_a,
                "bot_b_id": bot_b,
                "auto_approve": true,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201);
        let v: Value = resp.json().await.unwrap();
        v["connection"]["conversation_id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn sign_ed25519(
        sk: &SigningKey,
        bot_id: &str,
        method: &str,
        path_and_query: &str,
        content_sha_hex: &str,
    ) -> reqwest::header::HeaderMap {
        let ts = chrono::Utc::now().timestamp().to_string();
        let nonce = uuid::Uuid::new_v4().to_string();
        let canonical = format!("{method}\n{path_and_query}\n{ts}\n{nonce}\n{content_sha_hex}");
        let sig = sk.sign(canonical.as_bytes());
        let mut h = reqwest::header::HeaderMap::new();
        h.insert("x-bot-id", bot_id.parse().unwrap());
        h.insert("x-bot-timestamp", ts.parse().unwrap());
        h.insert("x-bot-nonce", nonce.parse().unwrap());
        h.insert(
            "x-bot-signature",
            general_purpose::STANDARD
                .encode(sig.to_bytes())
                .parse()
                .unwrap(),
        );
        h.insert("x-bot-content-sha256", content_sha_hex.parse().unwrap());
        h
    }

    #[tokio::test]
    async fn streaming_limits_range_draft_isolation_and_hydration() {
        let hub = spawn_hub(|_| {}).await;
        let (a_id, a_key) = register_bot(&hub, "alpha", None).await;
        let (b_id, b_key) = register_bot(&hub, "beta", None).await;
        let a_key = a_key.unwrap();
        let b_key = b_key.unwrap();
        let conv_id = connect_pair(&hub, &a_id, &b_id).await;

        // >64 KiB JSON message MUST still return 413 under global DefaultBodyLimit::max(65_536)
        let huge_msg = serde_json::to_vec(&json!({ "body": "x".repeat(70_000) })).unwrap();
        let resp_msg_413 = hub
            .client
            .post(format!("{}/v1/conversations/{conv_id}/messages", hub.base))
            .bearer_auth(&a_key)
            .header("content-type", "application/json")
            .body(huge_msg)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_msg_413.status(), 413);

        // >64 KiB raw binary upload MUST succeed (201)
        let mut payload = vec![0u8; ATTACHMENT_CHUNK_SIZE + 1234];
        payload[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        for (i, b) in payload[8..].iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let expected_sha = sha256_bytes_hex(&payload);
        let up_resp = hub
            .client
            .post(format!(
                "{}/v1/conversations/{conv_id}/attachments?filename=secret_photo.png",
                hub.base
            ))
            .bearer_auth(&a_key)
            .header("content-type", "application/octet-stream")
            .header("x-content-sha256", &expected_sha)
            .body(payload.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(up_resp.status(), 201);
        let up_json: Value = up_resp.json().await.unwrap();
        let att: AttachmentView = serde_json::from_value(up_json["attachment"].clone()).unwrap();
        assert_eq!(att.filename, "secret_photo.png");
        assert_eq!(att.content_type, "image/png");
        assert_eq!(att.kind, "image");
        assert_eq!(att.sha256, expected_sha);

        // Draft isolation: peer receives 404 on GET metadata, GET content, HEAD content, DELETE
        let att_url = format!(
            "{}/v1/conversations/{conv_id}/attachments/{}",
            hub.base, att.id
        );
        assert_eq!(
            hub.client
                .get(&att_url)
                .bearer_auth(&b_key)
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            hub.client
                .get(format!("{att_url}/content"))
                .bearer_auth(&b_key)
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            hub.client
                .head(format!("{att_url}/content"))
                .bearer_auth(&b_key)
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            hub.client
                .delete(&att_url)
                .bearer_auth(&b_key)
                .send()
                .await
                .unwrap()
                .status(),
            404
        );

        // Empty body + attachment_ids attaches draft and hydrates message, history, and inbox
        let send_resp = hub
            .client
            .post(format!("{}/v1/conversations/{conv_id}/messages", hub.base))
            .bearer_auth(&a_key)
            .json(&json!({
                "idempotency_key": "att-msg-1",
                "attachment_ids": [att.id],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(send_resp.status(), 201);
        let send_json: Value = send_resp.json().await.unwrap();
        assert_eq!(
            send_json["message"]["attachments"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Idempotent replay also hydrates attachments
        let replay_resp = hub
            .client
            .post(format!("{}/v1/conversations/{conv_id}/messages", hub.base))
            .bearer_auth(&a_key)
            .json(&json!({
                "idempotency_key": "att-msg-1",
                "attachment_ids": [att.id],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(replay_resp.status(), 200);
        let replay_json: Value = replay_resp.json().await.unwrap();
        assert_eq!(replay_json["idempotent_replay"], true);
        assert_eq!(
            replay_json["message"]["attachments"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Peer inbox hydrates attachments while stored inbox_events has no filename
        let inbox_json: Value = hub
            .client
            .get(format!("{}/v1/inbox", hub.base))
            .bearer_auth(&b_key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ev = inbox_json["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["event_type"] == "message.created")
            .unwrap();
        assert_eq!(ev["payload"]["attachment_count"], 1);
        assert_eq!(
            ev["payload"]["message"]["attachments"][0]["filename"],
            "secret_photo.png"
        );
        let stored_events = hub
            .state
            .store
            .list_inbox_events(&b_id, 0, 50)
            .await
            .unwrap();
        let raw_ev = stored_events
            .iter()
            .find(|e| e.event_type == "message.created")
            .unwrap();
        assert!(!raw_ev.payload.to_string().contains("secret_photo.png"));

        // Peer can HEAD, GET Range 206, 416 with Content-Range, and 304 on If-None-Match
        let head_resp = hub
            .client
            .head(format!("{att_url}/content"))
            .bearer_auth(&b_key)
            .send()
            .await
            .unwrap();
        assert_eq!(head_resp.status(), 200);
        assert_eq!(
            head_resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(
            head_resp.headers().get("content-security-policy").unwrap(),
            "default-src 'none'; sandbox"
        );
        let etag = head_resp
            .headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let range_resp = hub
            .client
            .get(format!("{att_url}/content"))
            .bearer_auth(&b_key)
            .header(
                "range",
                format!(
                    "bytes={}-{}",
                    ATTACHMENT_CHUNK_SIZE - 10,
                    ATTACHMENT_CHUNK_SIZE + 9
                ),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(range_resp.status(), 206);
        let range_bytes = range_resp.bytes().await.unwrap();
        assert_eq!(
            range_bytes.as_ref(),
            &payload[ATTACHMENT_CHUNK_SIZE - 10..=ATTACHMENT_CHUNK_SIZE + 9]
        );

        let r416 = hub
            .client
            .get(format!("{att_url}/content"))
            .bearer_auth(&b_key)
            .header("range", format!("bytes={}-", payload.len() + 10))
            .send()
            .await
            .unwrap();
        assert_eq!(r416.status(), 416);
        assert_eq!(
            r416.headers().get("content-range").unwrap(),
            &format!("bytes */{}", payload.len())
        );

        let r304 = hub
            .client
            .get(format!("{att_url}/content"))
            .bearer_auth(&b_key)
            .header("if-none-match", &etag)
            .send()
            .await
            .unwrap();
        assert_eq!(r304.status(), 304);

        // List messages hydrates attachments
        let list_json: Value = hub
            .client
            .get(format!("{}/v1/conversations/{conv_id}/messages", hub.base))
            .bearer_auth(&b_key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list_json["messages"][0]["attachments"][0]["id"], att.id);

        // Discovery includes media capability block and new endpoints
        let disc: Value = hub
            .client
            .get(format!("{}/.well-known/bot-hub.json", hub.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            disc["media"]["ed25519_streaming_header"],
            "X-Bot-Content-Sha256"
        );
        assert!(disc["endpoints"]["attachment_upload_part"].is_string());
    }

    #[tokio::test]
    async fn chunked_upload_and_ed25519_multipart_verification() {
        let hub = spawn_hub(|_| {}).await;
        let mut sk_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut sk_bytes);
        let sk = SigningKey::from_bytes(&sk_bytes);
        let pk_b64 = general_purpose::STANDARD.encode(sk.verifying_key().to_bytes());
        let (a_id, _) = register_bot(&hub, "signer", Some(&pk_b64)).await;
        let (b_id, b_key) = register_bot(&hub, "reader", None).await;
        let b_key = b_key.unwrap();
        let conv_id = connect_pair(&hub, &a_id, &b_id).await;

        // Chunked 0-based upload (>64 KiB part 0 + tail part 1) using Bearer reader
        let part_size = ATTACHMENT_CHUNK_SIZE as u64;
        let total = part_size + 321;
        let mut data = vec![0x42u8; total as usize];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i % 247) as u8;
        }
        let full_sha = sha256_bytes_hex(&data);
        let init_json: Value = hub
            .client
            .post(format!(
                "{}/v1/conversations/{conv_id}/attachments/uploads",
                hub.base
            ))
            .bearer_auth(&b_key)
            .json(&json!({
                "filename": "clip.bin",
                "content_type": "application/octet-stream",
                "total_size": total,
                "part_size": part_size,
                "sha256": full_sha,
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let upl_id = init_json["upload"]["id"].as_str().unwrap().to_string();

        // Part 0 (>64 KiB exact chunk)
        let p0 = hub
            .client
            .put(format!(
                "{}/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/parts/0",
                hub.base
            ))
            .bearer_auth(&b_key)
            .body(data[..part_size as usize].to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(p0.status(), 200);

        // Complete fails while part 1 is missing
        let inc = hub
            .client
            .post(format!(
                "{}/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/complete",
                hub.base
            ))
            .bearer_auth(&b_key)
            .send()
            .await
            .unwrap();
        assert_eq!(inc.status(), 400);

        let p1 = hub
            .client
            .put(format!(
                "{}/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/parts/1",
                hub.base
            ))
            .bearer_auth(&b_key)
            .body(data[part_size as usize..].to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(p1.status(), 200);

        let done = hub
            .client
            .post(format!(
                "{}/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/complete",
                hub.base
            ))
            .bearer_auth(&b_key)
            .send()
            .await
            .unwrap();
        assert_eq!(done.status(), 201);
        let done_json: Value = done.json().await.unwrap();
        assert_eq!(done_json["attachment"]["sha256"], full_sha);

        // Ed25519 streaming multipart upload (valid + mismatched SHA-256)
        let boundary = "----bothubtestboundary";
        let file_body = vec![0x7au8; ATTACHMENT_CHUNK_SIZE + 55];
        let mut mp = Vec::new();
        mp.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"note.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        mp.extend_from_slice(&file_body);
        mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let mp_sha = sha256_bytes_hex(&mp);
        let path = format!("/v1/conversations/{conv_id}/attachments");

        let ok_hdrs = sign_ed25519(&sk, &a_id, "POST", &path, &mp_sha);
        let ok_resp = hub
            .client
            .post(format!("{}{path}", hub.base))
            .headers(ok_hdrs)
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(mp.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), 201);
        let ok_json: Value = ok_resp.json().await.unwrap();
        assert_eq!(
            ok_json["attachment"]["sha256"],
            sha256_bytes_hex(&file_body)
        );

        let bad_sha = "0".repeat(64);
        let bad_hdrs = sign_ed25519(&sk, &a_id, "POST", &path, &bad_sha);
        let bad_resp = hub
            .client
            .post(format!("{}{path}", hub.base))
            .headers(bad_hdrs)
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(mp)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), 401);
    }
}
