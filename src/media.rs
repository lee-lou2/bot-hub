//! Constant-memory streaming AES-256-GCM chunked media storage and content security helpers.

use std::{
    collections::{HashMap, HashSet},
    fs::{self, OpenOptions},
    future::poll_fn,
    io::{ErrorKind, SeekFrom},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Weak},
    task::{Context, Poll},
    time::{Duration, SystemTime},
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use bytes::Bytes;
use futures_core::Stream;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
    sync::{mpsc, Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore},
};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::{
    config::tighten_dir_perms,
    crypto::{
        decrypt_attachment_chunk, encrypt_attachment_chunk, sha256_hex, FileKey,
        ATTACHMENT_CHUNK_OVERHEAD, ATTACHMENT_CHUNK_SIZE,
    },
    error::{AppError, AppResult},
};

pub const MEDIA_HEADER_LEN: u64 = 16;
const MEDIA_MAGIC: &[u8; 4] = b"BHM1";
const MAGIC_SNIFF_LIMIT: usize = 512;
const STREAM_CHANNEL_CAPACITY: usize = 2;
const ORPHAN_PART_GRACE_SECS: u64 = 60;

#[derive(Debug, Clone, Copy)]
pub struct QuotaCap {
    pub max_encrypted_bytes: u64,
    pub code: &'static str,
    pub message: &'static str,
}

#[derive(Debug, Clone)]
pub struct WrittenBlob {
    pub size_bytes: u64,
    pub encrypted_size_bytes: u64,
    pub chunk_size: u32,
    pub chunk_count: u32,
    pub sha256_hex: String,
    pub detected_content_type: Option<String>,
    pub kind: String,
}

pub struct StagedBlob {
    tmp_path: PathBuf,
    final_path: PathBuf,
    info: WrittenBlob,
    committed: bool,
}

impl StagedBlob {
    pub fn info(&self) -> &WrittenBlob {
        &self.info
    }

    pub async fn commit(mut self) -> AppResult<WrittenBlob> {
        set_mode_0600(&self.tmp_path)?;
        if let Some(shard_dir) = self.final_path.parent() {
            tighten_dir_perms(shard_dir)?;
        }
        tokio::fs::rename(&self.tmp_path, &self.final_path)
            .await
            .map_err(|e| AppError::internal(format!("failed to commit attachment blob: {e}")))?;
        self.committed = true;
        Ok(self.info.clone())
    }
}

impl Drop for StagedBlob {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

#[derive(Debug, Clone)]
pub struct PartWriteOutcome {
    pub bytes_written: u64,
    pub sha256_hex: String,
}

struct PerBotCounts {
    counts: std::sync::Mutex<HashMap<String, usize>>,
    max_per_bot: usize,
}

pub struct TransferPermit {
    _global: OwnedSemaphorePermit,
    per_bot: Arc<PerBotCounts>,
    bot_id: String,
}

impl Drop for TransferPermit {
    fn drop(&mut self) {
        let mut map = self
            .per_bot
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&self.bot_id) {
            if *count <= 1 {
                map.remove(&self.bot_id);
            } else {
                *count -= 1;
            }
        }
    }
}

struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[derive(Clone)]
pub struct MediaStore {
    root: PathBuf,
    semaphore: Arc<Semaphore>,
    per_bot: Arc<PerBotCounts>,
    idle_timeout: Duration,
    upload_locks: Arc<std::sync::Mutex<HashMap<String, Weak<AsyncMutex<()>>>>>,
}

impl MediaStore {
    pub fn new(
        root: PathBuf,
        max_concurrent_transfers: usize,
        max_concurrent_transfers_per_bot: usize,
        idle_timeout: Duration,
    ) -> AppResult<Self> {
        if max_concurrent_transfers < 1 {
            return Err(AppError::internal("max_concurrent_transfers must be >= 1"));
        }
        if max_concurrent_transfers_per_bot < 1 {
            return Err(AppError::internal(
                "max_concurrent_transfers_per_bot must be >= 1",
            ));
        }
        if idle_timeout.is_zero() {
            return Err(AppError::internal("transfer idle_timeout must be > 0"));
        }
        tighten_dir_perms(&root)?;
        tighten_dir_perms(&root.join("tmp"))?;
        Ok(Self {
            root,
            semaphore: Arc::new(Semaphore::new(max_concurrent_transfers)),
            per_bot: Arc::new(PerBotCounts {
                counts: std::sync::Mutex::new(HashMap::new()),
                max_per_bot: max_concurrent_transfers_per_bot.min(max_concurrent_transfers),
            }),
            idle_timeout,
            upload_locks: Arc::new(std::sync::Mutex::new(HashMap::new())),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    pub fn upload_lock(&self, upload_id: &str) -> Arc<AsyncMutex<()>> {
        let mut map = self.upload_locks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(weak) = map.get(upload_id) {
            if let Some(existing) = weak.upgrade() {
                return existing;
            }
        }
        if map.len() > 128 {
            map.retain(|_, w| w.strong_count() > 0);
        }
        let lock = Arc::new(AsyncMutex::new(()));
        map.insert(upload_id.to_string(), Arc::downgrade(&lock));
        lock
    }

    pub async fn acquire_transfer_permit(&self, bot_id: &str) -> AppResult<TransferPermit> {
        let global = self.semaphore.clone().try_acquire_owned().map_err(|_| {
            AppError::service_unavailable(
                "server_busy",
                "too many concurrent media transfers; please retry later",
            )
        })?;
        {
            let mut map = self
                .per_bot
                .counts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let current = map.get(bot_id).copied().unwrap_or(0);
            if current >= self.per_bot.max_per_bot {
                return Err(AppError::service_unavailable(
                    "bot_transfer_limit",
                    "too many concurrent media transfers for this bot; please retry later",
                ));
            }
            *map.entry(bot_id.to_string()).or_insert(0) += 1;
        }
        Ok(TransferPermit {
            _global: global,
            per_bot: Arc::clone(&self.per_bot),
            bot_id: bot_id.to_string(),
        })
    }

    pub fn validate_attachment_id(id: &str) -> AppResult<()> {
        validate_safe_id(id, "invalid_attachment_id", "attachment_id")
    }

    pub fn validate_upload_id(id: &str) -> AppResult<()> {
        validate_safe_id(id, "invalid_upload_id", "upload_id")
    }

    pub fn blob_path(&self, attachment_id: &str) -> AppResult<PathBuf> {
        Self::validate_attachment_id(attachment_id)?;
        let digest = sha256_hex(attachment_id);
        let shard = &digest[..2];
        Ok(self.root.join(shard).join(format!("{attachment_id}.enc")))
    }

    pub fn session_tmp_path(&self, upload_id: &str) -> AppResult<PathBuf> {
        Self::validate_upload_id(upload_id)?;
        Ok(self.root.join("tmp").join(format!("{upload_id}.part.enc")))
    }

    pub async fn begin_upload(
        &self,
        conversation_id: String,
        attachment_id: String,
        fek: FileKey,
        max_bytes: u64,
        quota_cap: Option<QuotaCap>,
    ) -> AppResult<StreamingEncryptWriter> {
        let final_path = self.blob_path(&attachment_id)?;
        let tmp_dir = self.root.join("tmp");
        tighten_dir_perms(&tmp_dir)?;
        let tmp_path = tmp_dir.join(format!("stream_{attachment_id}_{}.tmp", Uuid::new_v4()));
        let header = encode_header(ATTACHMENT_CHUNK_SIZE as u32);

        let std_file = open_new_private_file(&tmp_path, true)?;
        let mut file = tokio::fs::File::from_std(std_file);
        let mut writer = StreamingEncryptWriter {
            file: None,
            tmp_path,
            final_path,
            conversation_id,
            attachment_id,
            fek,
            max_bytes,
            quota_cap,
            bytes_written: 0,
            chunk_index: 0,
            buf: Vec::with_capacity(ATTACHMENT_CHUNK_SIZE),
            hasher: Sha256::new(),
            magic: Vec::with_capacity(MAGIC_SNIFF_LIMIT),
            disarmed: false,
        };
        if let Err(e) = file.write_all(&header).await {
            return Err(AppError::internal(format!(
                "failed to write media header: {e}"
            )));
        }
        writer.file = Some(file);
        Ok(writer)
    }

    pub async fn init_chunked_file(&self, upload_id: &str) -> AppResult<()> {
        let tmp_path = self.session_tmp_path(upload_id)?;
        if let Some(parent) = tmp_path.parent() {
            tighten_dir_perms(parent)?;
        }
        let header = encode_header(ATTACHMENT_CHUNK_SIZE as u32);
        let std_file = open_new_private_file(&tmp_path, false)?;
        let mut file = tokio::fs::File::from_std(std_file);
        let res = async {
            file.write_all(&header).await?;
            file.flush().await?;
            file.sync_data().await
        }
        .await;
        if let Err(e) = res {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(AppError::internal(format!(
                "failed to initialize chunked upload file: {e}"
            )));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn write_chunked_part(
        &self,
        upload_id: &str,
        conversation_id: &str,
        attachment_id: &str,
        fek: &FileKey,
        part_number: u32,
        part_size: u64,
        total_size: u64,
        expected_part_len: u64,
        expected_ed25519_sha256: Option<&str>,
        expected_header_sha256: Option<&str>,
        mut stream: impl Stream<Item = Result<Bytes, AppError>> + Unpin,
    ) -> AppResult<PartWriteOutcome> {
        let tmp_path = self.session_tmp_path(upload_id)?;
        Self::validate_attachment_id(attachment_id)?;

        let chunk_size_u64 = ATTACHMENT_CHUNK_SIZE as u64;
        if total_size == 0 {
            return Err(AppError::bad_request(
                "empty_attachment",
                "attachment must not be empty",
            ));
        }
        if part_size < chunk_size_u64 || part_size % chunk_size_u64 != 0 {
            return Err(AppError::bad_request(
                "invalid_part_size",
                "part_size must be a positive multiple of chunk size",
            ));
        }
        let part_offset = u64::from(part_number)
            .checked_mul(part_size)
            .ok_or_else(|| AppError::bad_request("invalid_part_number", "part offset overflow"))?;
        if part_offset >= total_size {
            return Err(AppError::bad_request(
                "invalid_part_number",
                "part_number exceeds total upload size",
            ));
        }
        let max_for_part = (total_size - part_offset).min(part_size);
        if expected_part_len == 0 || expected_part_len != max_for_part {
            return Err(AppError::bad_request(
                "part_size_mismatch",
                format!("expected part length {max_for_part}, got {expected_part_len}"),
            ));
        }

        let start_chunk_u64 = part_offset / chunk_size_u64;
        let mut chunk_index = u32::try_from(start_chunk_u64)
            .map_err(|_| AppError::payload_too_large("attachment exceeds maximum chunk count"))?;
        let enc_stride = chunk_size_u64 + ATTACHMENT_CHUNK_OVERHEAD as u64;
        let seek_pos = MEDIA_HEADER_LEN
            .checked_add(
                start_chunk_u64
                    .checked_mul(enc_stride)
                    .ok_or_else(|| AppError::internal("chunk offset overflow"))?,
            )
            .ok_or_else(|| AppError::internal("chunk offset overflow"))?;
        let expected_stage_chunks = expected_part_len.div_ceil(chunk_size_u64);
        let expected_stage_len = expected_part_len
            .checked_add(
                expected_stage_chunks
                    .checked_mul(ATTACHMENT_CHUNK_OVERHEAD as u64)
                    .ok_or_else(|| AppError::internal("part encrypted size overflow"))?,
            )
            .ok_or_else(|| AppError::internal("part encrypted size overflow"))?;

        // Stage and verify each attempt in a private temp file so tampered or truncated
        // retries never modify `.part.enc` or reuse an AES-GCM nonce.
        let tmp_dir = self.root.join("tmp");
        tighten_dir_perms(&tmp_dir)?;
        let stage_path = tmp_dir.join(format!(
            "part_{upload_id}_{part_number}_{}.tmp",
            Uuid::new_v4()
        ));
        let mut stage_guard = TempFileGuard::new(stage_path.clone());
        let mut stage_file = tokio::fs::File::from_std(open_new_private_file(&stage_path, true)?);

        let mut buf = Vec::with_capacity(ATTACHMENT_CHUNK_SIZE);
        let mut hasher = Sha256::new();
        let mut bytes_read = 0u64;
        let mut flushed_bytes = 0u64;
        let mut stage_bytes = 0u64;

        let stream_res: AppResult<()> = async {
            while let Some(item) = tokio::time::timeout(
                self.idle_timeout,
                poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)),
            )
            .await
            .map_err(|_| {
                AppError::request_timeout(
                    "request_timeout",
                    "upload stream timed out waiting for data",
                )
            })? {
                let data = item?;
                let new_total = bytes_read.checked_add(data.len() as u64).ok_or_else(|| {
                    AppError::bad_request("part_size_mismatch", "part size overflow")
                })?;
                if new_total > expected_part_len {
                    return Err(AppError::bad_request(
                        "part_size_mismatch",
                        "part body exceeds expected part length",
                    ));
                }
                let mut slice = data.as_ref();
                while !slice.is_empty() {
                    let take = (ATTACHMENT_CHUNK_SIZE - buf.len()).min(slice.len());
                    buf.extend_from_slice(&slice[..take]);
                    hasher.update(&slice[..take]);
                    bytes_read += take as u64;
                    slice = &slice[take..];

                    if buf.len() == ATTACHMENT_CHUNK_SIZE {
                        let chunk_plain_end = part_offset + flushed_bytes + buf.len() as u64;
                        let is_final = chunk_plain_end == total_size;
                        let frame_res = encrypt_attachment_chunk(
                            fek,
                            conversation_id,
                            attachment_id,
                            chunk_index,
                            is_final,
                            &buf,
                        );
                        let plain_len = buf.len() as u64;
                        buf.zeroize();
                        let frame = frame_res?;
                        stage_file.write_all(&frame).await.map_err(|e| {
                            AppError::internal(format!("failed to write staged part chunk: {e}"))
                        })?;
                        stage_bytes += frame.len() as u64;
                        flushed_bytes += plain_len;
                        if !is_final {
                            chunk_index = chunk_index.checked_add(1).ok_or_else(|| {
                                AppError::payload_too_large(
                                    "attachment exceeds maximum chunk count",
                                )
                            })?;
                        }
                    }
                }
            }

            if bytes_read != expected_part_len {
                return Err(AppError::bad_request(
                    "part_size_mismatch",
                    format!("expected {expected_part_len} bytes for part, received {bytes_read}"),
                ));
            }

            if !buf.is_empty() {
                let chunk_plain_end = part_offset + flushed_bytes + buf.len() as u64;
                let is_final = chunk_plain_end == total_size;
                let frame_res = encrypt_attachment_chunk(
                    fek,
                    conversation_id,
                    attachment_id,
                    chunk_index,
                    is_final,
                    &buf,
                );
                buf.zeroize();
                let frame = frame_res?;
                stage_file.write_all(&frame).await.map_err(|e| {
                    AppError::internal(format!("failed to write staged part tail: {e}"))
                })?;
                stage_bytes += frame.len() as u64;
            }

            if stage_bytes != expected_stage_len {
                return Err(AppError::internal("staged part length mismatch"));
            }

            stage_file
                .flush()
                .await
                .map_err(|e| AppError::internal(format!("failed to flush staged part: {e}")))?;
            stage_file
                .sync_data()
                .await
                .map_err(|e| AppError::internal(format!("failed to sync staged part: {e}")))?;
            Ok(())
        }
        .await;
        buf.zeroize();
        stream_res?;

        let digest_hex = hex::encode(hasher.finalize());
        if let Some(expected) = expected_ed25519_sha256 {
            if !sha256_ct_eq(&digest_hex, expected) {
                return Err(AppError::unauthorized(
                    "content_sha256_mismatch",
                    "streamed part body SHA-256 does not match signed X-Bot-Content-Sha256",
                ));
            }
        }
        if let Some(expected) = expected_header_sha256 {
            if !sha256_ct_eq(&digest_hex, expected) {
                return Err(AppError::bad_request(
                    "sha256_mismatch",
                    "uploaded part SHA-256 does not match X-Content-Sha256",
                ));
            }
        }

        // Only acquire the per-upload lock and touch `.part.enc` after length & SHA-256 pass.
        let lock = self.upload_lock(upload_id);
        let _lock_guard = lock.lock().await;

        let mut target_file = tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&tmp_path)
            .await
            .map_err(|e| {
                if e.kind() == ErrorKind::NotFound {
                    AppError::not_found("upload_not_found", "upload session file not found")
                } else {
                    AppError::internal(format!("failed to open chunked upload file: {e}"))
                }
            })?;

        let hdr_chunk_size = read_and_verify_header(&mut target_file).await?;
        if hdr_chunk_size != ATTACHMENT_CHUNK_SIZE as u32 {
            return Err(AppError::internal("chunked upload header mismatch"));
        }
        target_file
            .seek(SeekFrom::Start(seek_pos))
            .await
            .map_err(|e| AppError::internal(format!("failed to seek chunked upload file: {e}")))?;
        stage_file
            .seek(SeekFrom::Start(0))
            .await
            .map_err(|e| AppError::internal(format!("failed to rewind staged part file: {e}")))?;

        let mut copy_buf = vec![0u8; ATTACHMENT_CHUNK_SIZE];
        let mut copied = 0u64;
        loop {
            let n = stage_file
                .read(&mut copy_buf)
                .await
                .map_err(|e| AppError::internal(format!("failed to read staged part file: {e}")))?;
            if n == 0 {
                break;
            }
            target_file.write_all(&copy_buf[..n]).await.map_err(|e| {
                AppError::internal(format!("failed to copy verified part chunk: {e}"))
            })?;
            copied += n as u64;
        }
        if copied != expected_stage_len {
            return Err(AppError::internal("verified part copy length mismatch"));
        }

        target_file
            .flush()
            .await
            .map_err(|e| AppError::internal(format!("failed to flush chunked part: {e}")))?;
        target_file
            .sync_data()
            .await
            .map_err(|e| AppError::internal(format!("failed to sync chunked part: {e}")))?;

        drop(target_file);
        drop(stage_file);
        drop(_lock_guard);
        remove_ignore_not_found(&stage_path).await;
        stage_guard.disarm();

        Ok(PartWriteOutcome {
            bytes_written: bytes_read,
            sha256_hex: digest_hex,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn finalize_chunked_file(
        &self,
        upload_id: &str,
        conversation_id: &str,
        attachment_id: &str,
        fek: &FileKey,
        total_size: u64,
        expected_sha256: Option<&str>,
    ) -> AppResult<WrittenBlob> {
        let tmp_path = self.session_tmp_path(upload_id)?;
        let final_path = self.blob_path(attachment_id)?;

        if total_size == 0 {
            return Err(AppError::bad_request(
                "empty_attachment",
                "attachment must not be empty",
            ));
        }
        let chunk_size_u64 = ATTACHMENT_CHUNK_SIZE as u64;
        let chunk_count_u64 = total_size.div_ceil(chunk_size_u64);
        let chunk_count = u32::try_from(chunk_count_u64)
            .map_err(|_| AppError::payload_too_large("attachment exceeds maximum chunk count"))?;
        let expected_enc_size = expected_encrypted_size(total_size)?;

        let lock = self.upload_lock(upload_id);
        let _lock_guard = lock.lock().await;

        let mut file = tokio::fs::File::open(&tmp_path).await.map_err(|e| {
            if e.kind() == ErrorKind::NotFound {
                AppError::not_found("upload_not_found", "upload session file not found")
            } else {
                AppError::internal(format!("failed to open upload session file: {e}"))
            }
        })?;
        let actual_len = file
            .metadata()
            .await
            .map_err(|e| AppError::internal(format!("failed to stat upload session file: {e}")))?
            .len();
        if actual_len != expected_enc_size {
            return Err(AppError::bad_request(
                "incomplete_upload",
                "upload file length does not match expected size",
            ));
        }

        let hdr_chunk_size = read_and_verify_header(&mut file).await?;
        if hdr_chunk_size != ATTACHMENT_CHUNK_SIZE as u32 {
            return Err(AppError::internal("upload session header mismatch"));
        }

        let mut ct_buf = vec![0u8; ATTACHMENT_CHUNK_SIZE + ATTACHMENT_CHUNK_OVERHEAD];
        let mut hasher = Sha256::new();
        let mut magic = Vec::with_capacity(MAGIC_SNIFF_LIMIT);

        for idx in 0..chunk_count {
            let is_final = idx + 1 == chunk_count;
            let chunk_plain_start = (idx as u64) * chunk_size_u64;
            let plain_len = if is_final {
                (total_size - chunk_plain_start) as usize
            } else {
                ATTACHMENT_CHUNK_SIZE
            };
            let ct_len = plain_len + ATTACHMENT_CHUNK_OVERHEAD;
            file.read_exact(&mut ct_buf[..ct_len]).await.map_err(|_| {
                AppError::bad_request("incomplete_upload", "upload file is truncated")
            })?;
            let mut pt = decrypt_attachment_chunk(
                fek,
                conversation_id,
                attachment_id,
                idx,
                is_final,
                &ct_buf[..ct_len],
            )
            .map_err(|_| {
                AppError::bad_request("upload_corrupt", "attachment integrity verification failed")
            })?;
            hasher.update(&pt);
            append_magic(&mut magic, &pt);
            pt.zeroize();
        }

        let digest_hex = hex::encode(hasher.finalize());
        if let Some(expected) = expected_sha256 {
            let normalized = expected.trim().to_ascii_lowercase();
            let valid_match = normalized.len() == 64
                && normalized.bytes().all(|b| b.is_ascii_hexdigit())
                && bool::from(digest_hex.as_bytes().ct_eq(normalized.as_bytes()));
            if !valid_match {
                magic.zeroize();
                return Err(AppError::bad_request(
                    "sha256_mismatch",
                    "uploaded attachment SHA-256 does not match expected value",
                ));
            }
        }

        let detected_content_type = sniff_mime_from_magic(&magic).map(str::to_string);
        magic.zeroize();
        let kind = detected_content_type
            .as_deref()
            .map(classify_kind)
            .unwrap_or("file")
            .to_string();

        file.sync_data()
            .await
            .map_err(|e| AppError::internal(format!("failed to sync finalized blob: {e}")))?;
        drop(file);
        set_mode_0600(&tmp_path)?;

        if let Some(shard_dir) = final_path.parent() {
            tighten_dir_perms(shard_dir)?;
        }
        tokio::fs::rename(&tmp_path, &final_path)
            .await
            .map_err(|e| AppError::internal(format!("failed to commit attachment blob: {e}")))?;

        Ok(WrittenBlob {
            size_bytes: total_size,
            encrypted_size_bytes: expected_enc_size,
            chunk_size: ATTACHMENT_CHUNK_SIZE as u32,
            chunk_count,
            sha256_hex: digest_hex,
            detected_content_type,
            kind,
        })
    }

    pub async fn open_decrypt_stream(
        &self,
        permit: TransferPermit,
        attachment_id: String,
        conversation_id: String,
        fek: FileKey,
        total_plain_size: u64,
        range: Option<(u64, u64)>,
    ) -> AppResult<DecryptByteStream> {
        let path = self.blob_path(&attachment_id)?;
        if total_plain_size == 0 {
            return Err(AppError::range_not_satisfiable(
                "requested byte range is not satisfiable for size 0",
            ));
        }
        let (start_byte, end_byte) = match range {
            Some((s, e)) if s <= e && e < total_plain_size => (s, e),
            Some(_) => {
                return Err(AppError::range_not_satisfiable(format!(
                    "requested byte range is not satisfiable for size {total_plain_size}"
                )));
            }
            None => (0, total_plain_size - 1),
        };

        let mut file = tokio::fs::File::open(&path).await.map_err(|e| {
            if e.kind() == ErrorKind::NotFound {
                AppError::not_found("attachment_blob_missing", "attachment content not found")
            } else {
                AppError::internal(format!("failed to open attachment blob: {e}"))
            }
        })?;
        let chunk_size = read_and_verify_header(&mut file).await?;
        if chunk_size != ATTACHMENT_CHUNK_SIZE as u32 {
            return Err(AppError::internal("unsupported attachment chunk size"));
        }
        let chunk_size_u64 = chunk_size as u64;
        let expected_enc_size = expected_encrypted_size(total_plain_size)?;
        let actual_len = file
            .metadata()
            .await
            .map_err(|e| AppError::internal(format!("failed to stat attachment blob: {e}")))?
            .len();
        if actual_len != expected_enc_size {
            return Err(AppError::internal("attachment blob length mismatch"));
        }

        let total_chunks = total_plain_size.div_ceil(chunk_size_u64);
        let start_chunk = start_byte / chunk_size_u64;
        let end_chunk = end_byte / chunk_size_u64;
        let enc_stride = chunk_size_u64 + ATTACHMENT_CHUNK_OVERHEAD as u64;
        let seek_pos = MEDIA_HEADER_LEN + start_chunk * enc_stride;
        file.seek(SeekFrom::Start(seek_pos))
            .await
            .map_err(|e| AppError::internal(format!("failed to seek attachment blob: {e}")))?;

        let idle_timeout = self.idle_timeout;
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        tokio::spawn(async move {
            let _permit = permit;
            let mut ct_buf = vec![0u8; chunk_size as usize + ATTACHMENT_CHUNK_OVERHEAD];
            for idx_u64 in start_chunk..=end_chunk {
                let idx = idx_u64 as u32;
                let is_final = idx_u64 + 1 == total_chunks;
                let chunk_plain_start = idx_u64 * chunk_size_u64;
                let chunk_plain_len = if is_final {
                    (total_plain_size - chunk_plain_start) as usize
                } else {
                    chunk_size as usize
                };
                let ct_len = chunk_plain_len + ATTACHMENT_CHUNK_OVERHEAD;
                if let Err(e) = file.read_exact(&mut ct_buf[..ct_len]).await {
                    let _ = tokio::time::timeout(
                        idle_timeout,
                        tx.send(Err(std::io::Error::new(
                            e.kind(),
                            "failed to read encrypted attachment chunk",
                        ))),
                    )
                    .await;
                    break;
                }
                let mut pt = match decrypt_attachment_chunk(
                    &fek,
                    &conversation_id,
                    &attachment_id,
                    idx,
                    is_final,
                    &ct_buf[..ct_len],
                ) {
                    Ok(pt) => pt,
                    Err(_) => {
                        let _ = tokio::time::timeout(
                            idle_timeout,
                            tx.send(Err(std::io::Error::new(
                                ErrorKind::InvalidData,
                                "attachment integrity check failed",
                            ))),
                        )
                        .await;
                        break;
                    }
                };
                let slice_start = if idx_u64 == start_chunk {
                    (start_byte - chunk_plain_start) as usize
                } else {
                    0
                };
                let slice_end = if idx_u64 == end_chunk {
                    (end_byte - chunk_plain_start + 1) as usize
                } else {
                    chunk_plain_len
                };
                let out = if slice_start == 0 && slice_end == pt.len() {
                    Bytes::from(pt)
                } else {
                    let sliced = Bytes::copy_from_slice(&pt[slice_start..slice_end]);
                    pt.zeroize();
                    sliced
                };
                match tokio::time::timeout(idle_timeout, tx.send(Ok(out))).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => break,
                    Err(_) => {
                        tracing::warn!("download stream timed out waiting for stalled client");
                        break;
                    }
                }
            }
        });

        Ok(DecryptByteStream { rx })
    }

    pub async fn remove_blob(&self, attachment_id: &str) {
        let Ok(path) = self.blob_path(attachment_id) else {
            return;
        };
        remove_ignore_not_found(&path).await;
    }

    pub async fn remove_session_tmp(&self, upload_id: &str) {
        let Ok(path) = self.session_tmp_path(upload_id) else {
            return;
        };
        let lock = self.upload_lock(upload_id);
        let _lock_guard = lock.lock().await;
        remove_ignore_not_found(&path).await;
    }

    pub async fn cleanup_stale_tmp_files(
        &self,
        tmp_max_age: Duration,
        session_max_age: Duration,
        open_session_ids: &HashSet<String>,
    ) -> usize {
        let tmp_dir = self.root.join("tmp");
        let mut entries = match tokio::fs::read_dir(&tmp_dir).await {
            Ok(e) => e,
            Err(_) => return 0,
        };
        let orphan_part_cutoff = session_max_age.min(Duration::from_secs(ORPHAN_PART_GRACE_SECS));
        let now = SystemTime::now();
        let mut removed = 0usize;
        while let Ok(Some(entry)) = entries.next_entry().await {
            let Ok(ft) = entry.file_type().await else {
                continue;
            };
            if !ft.is_file() {
                continue;
            }
            let Ok(meta) = entry.metadata().await else {
                continue;
            };
            let Ok(modified) = meta.modified() else {
                continue;
            };
            let age = now.duration_since(modified).unwrap_or(Duration::ZERO);
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };

            if let Some(upload_id) = name.strip_suffix(".part.enc") {
                if open_session_ids.contains(upload_id) {
                    continue;
                }
                if age < orphan_part_cutoff {
                    continue;
                }
                let lock = self.upload_lock(upload_id);
                let Ok(_guard) = lock.try_lock() else {
                    continue;
                };
                if tokio::fs::remove_file(entry.path()).await.is_ok() {
                    removed += 1;
                }
            } else if age >= tmp_max_age && tokio::fs::remove_file(entry.path()).await.is_ok() {
                removed += 1;
            }
        }
        removed
    }

    pub async fn cleanup_orphan_blobs(
        &self,
        live_ids: &HashSet<String>,
        min_age: Duration,
    ) -> usize {
        let mut shards = match tokio::fs::read_dir(&self.root).await {
            Ok(e) => e,
            Err(_) => return 0,
        };
        let now = SystemTime::now();
        let mut removed = 0usize;
        while let Ok(Some(shard_entry)) = shards.next_entry().await {
            let Ok(ft) = shard_entry.file_type().await else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let shard_name = shard_entry.file_name();
            let Some(shard_str) = shard_name.to_str() else {
                continue;
            };
            if !is_hex_shard(shard_str) {
                continue;
            }
            let mut blobs = match tokio::fs::read_dir(shard_entry.path()).await {
                Ok(e) => e,
                Err(_) => continue,
            };
            while let Ok(Some(blob_entry)) = blobs.next_entry().await {
                let Ok(bft) = blob_entry.file_type().await else {
                    continue;
                };
                if !bft.is_file() {
                    continue;
                }
                let bname = blob_entry.file_name();
                let Some(att_id) = bname.to_str().and_then(|n| n.strip_suffix(".enc")) else {
                    continue;
                };
                if live_ids.contains(att_id) {
                    continue;
                }
                let Ok(meta) = blob_entry.metadata().await else {
                    continue;
                };
                let Ok(modified) = meta.modified() else {
                    continue;
                };
                let age = now.duration_since(modified).unwrap_or(Duration::ZERO);
                if age >= min_age && tokio::fs::remove_file(blob_entry.path()).await.is_ok() {
                    removed += 1;
                }
            }
        }
        removed
    }
}

pub struct DecryptByteStream {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl Stream for DecryptByteStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

pub struct StreamingEncryptWriter {
    file: Option<tokio::fs::File>,
    tmp_path: PathBuf,
    final_path: PathBuf,
    conversation_id: String,
    attachment_id: String,
    fek: FileKey,
    max_bytes: u64,
    quota_cap: Option<QuotaCap>,
    bytes_written: u64,
    chunk_index: u32,
    buf: Vec<u8>,
    hasher: Sha256,
    magic: Vec<u8>,
    disarmed: bool,
}

impl StreamingEncryptWriter {
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    pub async fn write_chunk(&mut self, mut data: &[u8]) -> AppResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        let projected = self
            .bytes_written
            .checked_add(data.len() as u64)
            .ok_or_else(|| {
                AppError::payload_too_large("attachment exceeds maximum allowed size")
            })?;
        if projected > self.max_bytes {
            return Err(AppError::payload_too_large(format!(
                "attachment exceeds maximum allowed size of {} bytes",
                self.max_bytes
            )));
        }
        if let Some(cap) = self.quota_cap {
            let projected_enc = expected_encrypted_size(projected)?;
            if projected_enc > cap.max_encrypted_bytes {
                return Err(AppError::insufficient_storage(cap.code, cap.message));
            }
        }

        while !data.is_empty() {
            // Hold a full chunk until at least one more byte arrives so the true final chunk
            // can always be tagged with is_final = true without writing an empty trailing chunk.
            if self.buf.len() == ATTACHMENT_CHUNK_SIZE {
                let frame_res = encrypt_attachment_chunk(
                    &self.fek,
                    &self.conversation_id,
                    &self.attachment_id,
                    self.chunk_index,
                    false,
                    &self.buf,
                );
                self.buf.zeroize();
                let frame = frame_res?;
                let file = self
                    .file
                    .as_mut()
                    .ok_or_else(|| AppError::internal("upload writer already closed"))?;
                file.write_all(&frame).await.map_err(|e| {
                    AppError::internal(format!("failed to write encrypted chunk: {e}"))
                })?;
                self.chunk_index = self.chunk_index.checked_add(1).ok_or_else(|| {
                    AppError::payload_too_large("attachment exceeds maximum chunk count")
                })?;
            }

            let take = (ATTACHMENT_CHUNK_SIZE - self.buf.len()).min(data.len());
            let slice = &data[..take];
            self.buf.extend_from_slice(slice);
            self.hasher.update(slice);
            append_magic(&mut self.magic, slice);
            self.bytes_written += take as u64;
            data = &data[take..];
        }
        Ok(())
    }

    pub async fn finish_staged(mut self) -> AppResult<StagedBlob> {
        if self.bytes_written == 0 {
            return Err(AppError::bad_request(
                "empty_attachment",
                "attachment must not be empty",
            ));
        }

        let frame_res = encrypt_attachment_chunk(
            &self.fek,
            &self.conversation_id,
            &self.attachment_id,
            self.chunk_index,
            true,
            &self.buf,
        );
        self.buf.zeroize();
        let frame = frame_res?;

        let mut file = self
            .file
            .take()
            .ok_or_else(|| AppError::internal("upload writer already closed"))?;
        file.write_all(&frame)
            .await
            .map_err(|e| AppError::internal(format!("failed to write final chunk: {e}")))?;
        file.flush()
            .await
            .map_err(|e| AppError::internal(format!("failed to flush attachment file: {e}")))?;
        file.sync_data()
            .await
            .map_err(|e| AppError::internal(format!("failed to sync attachment file: {e}")))?;
        drop(file);
        set_mode_0600(&self.tmp_path)?;

        let chunk_count = self
            .chunk_index
            .checked_add(1)
            .ok_or_else(|| AppError::internal("chunk count overflow"))?;
        let encrypted_size_bytes = expected_encrypted_size(self.bytes_written)?;
        let detected_content_type = sniff_mime_from_magic(&self.magic).map(str::to_string);
        self.magic.zeroize();
        let kind = detected_content_type
            .as_deref()
            .map(classify_kind)
            .unwrap_or("file")
            .to_string();

        let info = WrittenBlob {
            size_bytes: self.bytes_written,
            encrypted_size_bytes,
            chunk_size: ATTACHMENT_CHUNK_SIZE as u32,
            chunk_count,
            sha256_hex: hex::encode(self.hasher.clone().finalize()),
            detected_content_type,
            kind,
        };
        let tmp_path = self.tmp_path.clone();
        let final_path = self.final_path.clone();
        self.disarmed = true;

        Ok(StagedBlob {
            tmp_path,
            final_path,
            info,
            committed: false,
        })
    }
}

impl Drop for StreamingEncryptWriter {
    fn drop(&mut self) {
        self.buf.zeroize();
        self.magic.zeroize();
        self.file.take();
        if !self.disarmed {
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

fn validate_safe_id(id: &str, code: &'static str, label: &str) -> AppResult<()> {
    let bytes = id.as_bytes();
    let valid_len = (1..=128).contains(&bytes.len());
    let first_ok = valid_len && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit());
    let rest_ok = valid_len
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_');
    if !first_ok || !rest_ok {
        return Err(AppError::bad_request(
            code,
            format!("{label} must match ^[a-z0-9][a-z0-9_-]{{0,127}}$"),
        ));
    }
    Ok(())
}

fn is_hex_shard(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 2
        && bytes
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

fn sha256_ct_eq(a_lower: &str, expected: &str) -> bool {
    let normalized = expected.trim().to_ascii_lowercase();
    a_lower.len() == 64
        && normalized.len() == 64
        && normalized.bytes().all(|b| b.is_ascii_hexdigit())
        && bool::from(a_lower.as_bytes().ct_eq(normalized.as_bytes()))
}

fn encode_header(chunk_size: u32) -> [u8; 16] {
    let mut header = [0u8; 16];
    header[..4].copy_from_slice(MEDIA_MAGIC);
    header[4..8].copy_from_slice(&chunk_size.to_be_bytes());
    // Bytes 8..16 are reserved zero bytes; each chunk carries its own fresh 12-byte nonce.
    header
}

async fn read_and_verify_header(file: &mut tokio::fs::File) -> AppResult<u32> {
    let mut header = [0u8; MEDIA_HEADER_LEN as usize];
    file.read_exact(&mut header)
        .await
        .map_err(|_| AppError::internal("corrupt or truncated media header"))?;
    if &header[..4] != MEDIA_MAGIC {
        return Err(AppError::internal("invalid media header magic"));
    }
    if header[8..16] != [0u8; 8] {
        return Err(AppError::internal("invalid media header reserved bytes"));
    }
    let chunk_size = u32::from_be_bytes(header[4..8].try_into().unwrap());
    Ok(chunk_size)
}

pub fn expected_encrypted_size(total_plain_size: u64) -> AppResult<u64> {
    let chunk_size_u64 = ATTACHMENT_CHUNK_SIZE as u64;
    let chunk_count = total_plain_size.div_ceil(chunk_size_u64);
    let _ = u32::try_from(chunk_count)
        .map_err(|_| AppError::payload_too_large("attachment exceeds maximum chunk count"))?;
    MEDIA_HEADER_LEN
        .checked_add(total_plain_size)
        .and_then(|s| s.checked_add(chunk_count.checked_mul(ATTACHMENT_CHUNK_OVERHEAD as u64)?))
        .ok_or_else(|| AppError::internal("encrypted size overflow"))
}

fn open_new_private_file(path: &Path, read: bool) -> AppResult<std::fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true).read(read);
    #[cfg(unix)]
    opts.mode(0o600);
    let file = opts
        .open(path)
        .map_err(|e| AppError::internal(format!("failed to create temp media file: {e}")))?;
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| AppError::internal(format!("failed to chmod temp media file: {e}")))?;
    Ok(file)
}

fn set_mode_0600(path: &Path) -> AppResult<()> {
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| AppError::internal(format!("failed to chmod media file: {e}")))?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

async fn remove_ignore_not_found(path: &Path) {
    if let Err(e) = tokio::fs::remove_file(path).await {
        if e.kind() != ErrorKind::NotFound {
            tracing::warn!(error = %e.kind(), "failed to remove media file");
        }
    }
}

fn append_magic(magic: &mut Vec<u8>, slice: &[u8]) {
    if magic.len() < MAGIC_SNIFF_LIMIT {
        let take = (MAGIC_SNIFF_LIMIT - magic.len()).min(slice.len());
        magic.extend_from_slice(&slice[..take]);
    }
}

fn is_bidi_char(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn fallback_filename(fallback_mime: Option<&str>) -> String {
    let ext = match fallback_mime
        .map(|m| {
            m.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .as_deref()
    {
        Some("image/png") => "png",
        Some("image/jpeg") => "jpg",
        Some("image/gif") => "gif",
        Some("image/webp") => "webp",
        Some("image/avif") => "avif",
        Some("image/heic") => "heic",
        Some("image/heif") => "heif",
        Some("video/mp4") => "mp4",
        Some("video/quicktime") => "mov",
        Some("video/webm") => "webm",
        Some("video/x-matroska") => "mkv",
        Some("audio/mpeg") => "mp3",
        Some("audio/ogg") => "ogg",
        Some("audio/wav") => "wav",
        Some("audio/flac") => "flac",
        Some("audio/mp4") => "m4a",
        Some("application/pdf") => "pdf",
        Some("application/zip") => "zip",
        Some("application/gzip") => "gz",
        Some("text/plain") => "txt",
        Some("application/json") => "json",
        _ => "bin",
    };
    format!("attachment.{ext}")
}

pub fn sanitize_filename(raw: Option<&str>, fallback_mime: Option<&str>) -> String {
    let Some(raw) = raw else {
        return fallback_filename(fallback_mime);
    };
    let last_segment = raw
        .split(['/', '\\'])
        .rfind(|s| !s.is_empty())
        .unwrap_or("");
    let mut cleaned = String::with_capacity(last_segment.len());
    for c in last_segment.chars() {
        if c.is_control() || is_bidi_char(c) {
            continue;
        }
        if matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|' | ';') {
            cleaned.push('_');
        } else {
            cleaned.push(c);
        }
    }
    let trimmed = cleaned.trim().trim_start_matches('.').trim();
    if trimmed.is_empty() || trimmed.chars().all(|c| c == '.' || c == '_') {
        return fallback_filename(fallback_mime);
    }
    const MAX_CHARS: usize = 200;
    if trimmed.chars().count() <= MAX_CHARS {
        return trimmed.to_string();
    }
    if let Some((stem, ext)) = trimmed.rsplit_once('.') {
        let ext_len = ext.chars().count();
        if !stem.is_empty() && ext_len > 0 && ext_len <= 16 {
            let keep = MAX_CHARS - ext_len - 1;
            let short_stem: String = stem.chars().take(keep).collect();
            if !short_stem.is_empty() {
                return format!("{short_stem}.{ext}");
            }
        }
    }
    trimmed.chars().take(MAX_CHARS).collect()
}

fn is_mime_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'&' | b'-' | b'^' | b'_' | b'.' | b'+'
        )
}

fn is_valid_mime_part(part: &str) -> bool {
    let bytes = part.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..].iter().all(|b| is_mime_token_char(*b))
}

pub fn validate_content_type(raw: Option<&str>) -> AppResult<Option<String>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.chars().any(|c| c.is_control()) {
        return Err(AppError::bad_request(
            "invalid_content_type",
            "content_type must not contain control characters",
        ));
    }
    let base = raw.split(';').next().unwrap_or("").trim();
    if base.is_empty() {
        return Ok(None);
    }
    let normalized = base.to_ascii_lowercase();
    let Some((typ, sub)) = normalized.split_once('/') else {
        return Err(AppError::bad_request(
            "invalid_content_type",
            "content_type must be in type/subtype format",
        ));
    };
    if sub.contains('/') || !is_valid_mime_part(typ) || !is_valid_mime_part(sub) {
        return Err(AppError::bad_request(
            "invalid_content_type",
            "content_type contains invalid MIME type characters",
        ));
    }
    Ok(Some(format!("{typ}/{sub}")))
}

pub fn sniff_mime_from_magic(header: &[u8]) -> Option<&'static str> {
    if header.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if header.starts_with(b"\xFF\xD8\xFF") {
        return Some("image/jpeg");
    }
    if header.starts_with(b"GIF87a") || header.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if header.len() >= 12 && &header[0..4] == b"RIFF" {
        if &header[8..12] == b"WEBP" {
            return Some("image/webp");
        }
        if &header[8..12] == b"WAVE" {
            return Some("audio/wav");
        }
    }
    if header.len() >= 12 && &header[4..8] == b"ftyp" {
        let major = &header[8..12];
        match major {
            b"avif" | b"avis" => return Some("image/avif"),
            b"heic" | b"heix" | b"hevc" | b"hevx" => return Some("image/heic"),
            b"heif" | b"heim" | b"heis" | b"hevm" | b"hevs" => return Some("image/heif"),
            b"mif1" | b"msf1" => {
                for brand in header[16.min(header.len())..].chunks_exact(4) {
                    if matches!(brand, b"avif" | b"avis") {
                        return Some("image/avif");
                    }
                    if matches!(brand, b"heic" | b"heix" | b"hevc" | b"hevx") {
                        return Some("image/heic");
                    }
                }
                return Some("image/heif");
            }
            b"qt  " => return Some("video/quicktime"),
            b"M4A " => return Some("audio/mp4"),
            b"isom" | b"iso2" | b"iso3" | b"iso4" | b"iso5" | b"iso6" | b"avc1" | b"mp41"
            | b"mp42" | b"M4V " | b"f4v " | b"dash" => return Some("video/mp4"),
            _ => {}
        }
    }
    if header.starts_with(b"\x1A\x45\xDF\xA3") {
        let window = &header[..header.len().min(64)];
        if contains_subslice(window, b"webm") {
            return Some("video/webm");
        }
        if contains_subslice(window, b"matroska") {
            return Some("video/x-matroska");
        }
    }
    if header.starts_with(b"OggS") {
        return Some("audio/ogg");
    }
    if header.starts_with(b"fLaC") {
        return Some("audio/flac");
    }
    if header.starts_with(b"ID3")
        || (header.len() >= 2
            && header[0] == 0xFF
            && (header[1] & 0xE0) == 0xE0
            && (header[1] & 0x06) != 0
            && (header[1] & 0x18) != 0x08)
    {
        return Some("audio/mpeg");
    }
    if header.starts_with(b"%PDF-") {
        return Some("application/pdf");
    }
    if header.starts_with(b"PK\x03\x04")
        || header.starts_with(b"PK\x05\x06")
        || header.starts_with(b"PK\x07\x08")
    {
        return Some("application/zip");
    }
    if header.starts_with(b"\x1F\x8B") {
        return Some("application/gzip");
    }

    sniff_active_markup(header)
}

fn sniff_active_markup(header: &[u8]) -> Option<&'static str> {
    let mut s = header;
    if s.starts_with(b"\xEF\xBB\xBF") {
        s = &s[3..];
    }
    let start = s
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(s.len());
    let s = &s[start..s.len().min(start + MAGIC_SNIFF_LIMIT)];
    if s.is_empty() {
        return None;
    }
    let lower: Vec<u8> = s.iter().map(|b| b.to_ascii_lowercase()).collect();

    if lower.starts_with(b"<!--") {
        return Some("text/html");
    }
    for prefix in [
        &b"<!doctype html"[..],
        b"<html",
        b"<script",
        b"<head",
        b"<body",
        b"<iframe",
        b"<object",
        b"<embed",
    ] {
        if starts_with_tag(&lower, prefix) {
            return Some("text/html");
        }
    }
    if starts_with_tag(&lower, b"<svg") {
        return Some("image/svg+xml");
    }
    if lower.starts_with(b"<?xml") {
        if contains_subslice(&lower, b"<svg") {
            return Some("image/svg+xml");
        }
        if contains_subslice(&lower, b"<!doctype html") || contains_subslice(&lower, b"<html") {
            return Some("text/html");
        }
        return Some("application/xml");
    }
    None
}

fn starts_with_tag(haystack: &[u8], tag: &[u8]) -> bool {
    if !haystack.starts_with(tag) {
        return false;
    }
    match haystack.get(tag.len()) {
        None => true,
        Some(b) => b.is_ascii_whitespace() || *b == b'>' || *b == b'/',
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

pub fn classify_kind(mime: &str) -> &'static str {
    let base = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if base == "image/svg+xml" {
        return "file";
    }
    if base.starts_with("image/") {
        "image"
    } else if base.starts_with("video/") {
        "video"
    } else if base.starts_with("audio/") {
        "audio"
    } else {
        "file"
    }
}

fn is_dangerous_mime(mime: &str) -> bool {
    matches!(
        mime,
        "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
            | "text/ecmascript"
            | "application/ecmascript"
            | "text/jscript"
            | "text/vbscript"
            | "application/wasm"
            | "text/xml"
            | "application/xml"
            | "application/rss+xml"
            | "application/atom+xml"
            | "text/xsl"
            | "application/xslt+xml"
            | "multipart/x-mixed-replace"
            | "text/event-stream"
            | "text/css"
    ) || mime.ends_with("+xml")
}

pub fn safe_download_content_type(declared: &str, detected: Option<&str>) -> String {
    let declared_clean = validate_content_type(Some(declared))
        .ok()
        .flatten()
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let detected_clean = detected.and_then(|d| validate_content_type(Some(d)).ok().flatten());

    if is_dangerous_mime(&declared_clean) {
        return "application/octet-stream".to_string();
    }
    if let Some(d) = detected_clean {
        if is_dangerous_mime(&d) {
            return "application/octet-stream".to_string();
        }
        if declared_clean == "application/octet-stream" {
            return d;
        }
        if d == "application/zip" && declared_clean.starts_with("application/") {
            return declared_clean;
        }
        return d;
    }
    declared_clean
}

pub fn build_content_disposition(filename: &str) -> String {
    let safe = sanitize_filename(Some(filename), None);
    let mut ascii = String::with_capacity(safe.len());
    for c in safe.chars() {
        if c.is_ascii() && (' '..='~').contains(&c) && !matches!(c, '"' | '\\' | ';') {
            ascii.push(c);
        } else {
            ascii.push('_');
        }
    }
    let ascii = if ascii.trim().is_empty() {
        "attachment".to_string()
    } else {
        ascii
    };
    let mut encoded = String::with_capacity(safe.len() * 2);
    for &b in safe.as_bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            )
        {
            encoded.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(encoded, "%{b:02X}");
        }
    }
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
}

pub fn parse_http_range(header_val: &str, total_size: u64) -> AppResult<Option<(u64, u64)>> {
    let trimmed = header_val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let Some((unit, spec)) = trimmed.split_once('=') else {
        return Ok(None);
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return Ok(None);
    }
    let spec = spec.trim();
    // Ignore multi-range requests per RFC 9110 and fall back to the full body.
    if spec.contains(',') {
        return Ok(None);
    }
    let Some((start_str, end_str)) = spec.split_once('-') else {
        return Err(range_err(total_size));
    };
    if total_size == 0 {
        return Err(range_err(0));
    }
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    if start_str.is_empty() && end_str.is_empty() {
        return Err(range_err(total_size));
    }
    if start_str.is_empty() {
        let suffix = parse_range_u64(end_str, total_size)?;
        if suffix == 0 {
            return Err(range_err(total_size));
        }
        let len = suffix.min(total_size);
        return Ok(Some((total_size - len, total_size - 1)));
    }
    let start = parse_range_u64(start_str, total_size)?;
    if start >= total_size {
        return Err(range_err(total_size));
    }
    if end_str.is_empty() {
        return Ok(Some((start, total_size - 1)));
    }
    let end = parse_range_u64(end_str, total_size)?;
    if start > end {
        return Err(range_err(total_size));
    }
    Ok(Some((start, end.min(total_size - 1))))
}

fn range_err(total_size: u64) -> AppError {
    AppError::range_not_satisfiable(format!(
        "requested byte range is not satisfiable for size {total_size}"
    ))
}

fn parse_range_u64(s: &str, total_size: u64) -> AppResult<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(range_err(total_size));
    }
    s.parse::<u64>().map_err(|_| range_err(total_size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_kek_base64, KeyMaster, ATTACHMENT_CHUNK_NONCE_LEN};
    use axum::http::StatusCode;

    fn test_fek(conversation_id: &str, attachment_id: &str) -> FileKey {
        let km = KeyMaster::from_encoded("kek-test", &generate_kek_base64()).unwrap();
        let dek = km.generate_wrapped_dek(conversation_id).unwrap();
        km.generate_wrapped_fek(conversation_id, attachment_id, &dek)
            .unwrap()
            .0
    }

    async fn collect_stream(mut s: DecryptByteStream) -> Result<Vec<u8>, std::io::Error> {
        let mut out = Vec::new();
        while let Some(item) = poll_fn(|cx| Pin::new(&mut s).poll_next(cx)).await {
            out.extend_from_slice(&item?);
        }
        Ok(out)
    }

    struct VecStream {
        chunks: Vec<Bytes>,
    }

    impl Stream for VecStream {
        type Item = Result<Bytes, AppError>;

        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            if self.chunks.is_empty() {
                Poll::Ready(None)
            } else {
                Poll::Ready(Some(Ok(self.chunks.remove(0))))
            }
        }
    }

    #[tokio::test]
    async fn streaming_upload_and_ranged_decrypt_across_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            MediaStore::new(dir.path().join("media"), 2, 2, Duration::from_secs(5)).unwrap();
        let fek = test_fek("conv_1", "att_stream1");

        let mut payload = Vec::with_capacity(ATTACHMENT_CHUNK_SIZE * 2 + 123);
        for i in 0..(ATTACHMENT_CHUNK_SIZE * 2 + 123) {
            payload.push((i % 251) as u8);
        }

        let mut writer = store
            .begin_upload(
                "conv_1".to_string(),
                "att_stream1".to_string(),
                fek.clone(),
                payload.len() as u64,
                None,
            )
            .await
            .unwrap();
        writer
            .write_chunk(&payload[..ATTACHMENT_CHUNK_SIZE])
            .await
            .unwrap();
        writer
            .write_chunk(&payload[ATTACHMENT_CHUNK_SIZE..])
            .await
            .unwrap();
        assert_eq!(writer.bytes_written(), payload.len() as u64);
        let blob = writer
            .finish_staged()
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        assert_eq!(blob.size_bytes, payload.len() as u64);
        assert_eq!(blob.chunk_count, 3);
        assert_eq!(blob.sha256_hex, sha256_hex_bytes(&payload));
        assert_eq!(
            blob.encrypted_size_bytes,
            MEDIA_HEADER_LEN + payload.len() as u64 + 3 * ATTACHMENT_CHUNK_OVERHEAD as u64
        );

        #[cfg(unix)]
        {
            let mode = fs::metadata(store.blob_path("att_stream1").unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Full read
        let permit = store.acquire_transfer_permit("bot_a").await.unwrap();
        let full = collect_stream(
            store
                .open_decrypt_stream(
                    permit,
                    "att_stream1".to_string(),
                    "conv_1".to_string(),
                    fek.clone(),
                    blob.size_bytes,
                    None,
                )
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(full, payload);

        // Cross-boundary range read (spans chunks 0, 1, 2)
        let s = ATTACHMENT_CHUNK_SIZE as u64 - 17;
        let e = (ATTACHMENT_CHUNK_SIZE * 2 + 5) as u64;
        let permit = store.acquire_transfer_permit("bot_a").await.unwrap();
        let ranged = collect_stream(
            store
                .open_decrypt_stream(
                    permit,
                    "att_stream1".to_string(),
                    "conv_1".to_string(),
                    fek.clone(),
                    blob.size_bytes,
                    Some((s, e)),
                )
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ranged, payload[s as usize..=e as usize]);

        // Exact chunk boundary start/end
        let s2 = ATTACHMENT_CHUNK_SIZE as u64;
        let e2 = (ATTACHMENT_CHUNK_SIZE * 2 - 1) as u64;
        let permit = store.acquire_transfer_permit("bot_a").await.unwrap();
        let mid = collect_stream(
            store
                .open_decrypt_stream(
                    permit,
                    "att_stream1".to_string(),
                    "conv_1".to_string(),
                    fek,
                    blob.size_bytes,
                    Some((s2, e2)),
                )
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(mid, payload[s2 as usize..=e2 as usize]);
    }

    #[tokio::test]
    async fn exact_chunk_multiple_and_one_byte_file() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            MediaStore::new(dir.path().join("media"), 2, 2, Duration::from_secs(5)).unwrap();

        let fek_exact = test_fek("conv_1", "att_exact");
        let exact = vec![0x5Au8; ATTACHMENT_CHUNK_SIZE];
        let mut w = store
            .begin_upload(
                "conv_1".to_string(),
                "att_exact".to_string(),
                fek_exact.clone(),
                exact.len() as u64,
                None,
            )
            .await
            .unwrap();
        w.write_chunk(&exact).await.unwrap();
        let b = w.finish_staged().await.unwrap().commit().await.unwrap();
        assert_eq!(b.chunk_count, 1);
        let p = store.acquire_transfer_permit("bot_a").await.unwrap();
        let got = collect_stream(
            store
                .open_decrypt_stream(
                    p,
                    "att_exact".to_string(),
                    "conv_1".to_string(),
                    fek_exact,
                    b.size_bytes,
                    None,
                )
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(got, exact);

        let fek_one = test_fek("conv_1", "att_one");
        let mut w = store
            .begin_upload(
                "conv_1".to_string(),
                "att_one".to_string(),
                fek_one.clone(),
                10,
                None,
            )
            .await
            .unwrap();
        w.write_chunk(b"x").await.unwrap();
        let b = w.finish_staged().await.unwrap().commit().await.unwrap();
        assert_eq!(b.chunk_count, 1);
        let p = store.acquire_transfer_permit("bot_a").await.unwrap();
        let got = collect_stream(
            store
                .open_decrypt_stream(
                    p,
                    "att_one".to_string(),
                    "conv_1".to_string(),
                    fek_one,
                    1,
                    Some((0, 0)),
                )
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(got, b"x");
    }

    #[tokio::test]
    async fn tampered_ciphertext_empty_and_overflow_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            MediaStore::new(dir.path().join("media"), 1, 1, Duration::from_secs(5)).unwrap();
        let fek = test_fek("conv_1", "att_tamp");

        // 0-byte rejected and temp file removed
        let w_empty = store
            .begin_upload(
                "conv_1".to_string(),
                "att_empty".to_string(),
                fek.clone(),
                100,
                None,
            )
            .await
            .unwrap();
        assert!(w_empty.finish_staged().await.is_err());
        assert_eq!(fs::read_dir(store.root().join("tmp")).unwrap().count(), 0);

        // max_bytes overflow deletes temp file on Drop
        let mut w_over = store
            .begin_upload(
                "conv_1".to_string(),
                "att_over".to_string(),
                fek.clone(),
                10,
                None,
            )
            .await
            .unwrap();
        w_over.write_chunk(b"12345").await.unwrap();
        assert!(w_over.write_chunk(b"678901").await.is_err());
        drop(w_over);
        assert_eq!(fs::read_dir(store.root().join("tmp")).unwrap().count(), 0);

        // Uncommitted StagedBlob removes temp file on Drop without creating shard blob
        let mut w_uncommitted = store
            .begin_upload(
                "conv_1".to_string(),
                "att_uncom".to_string(),
                fek.clone(),
                100,
                None,
            )
            .await
            .unwrap();
        w_uncommitted.write_chunk(b"staged").await.unwrap();
        let staged = w_uncommitted.finish_staged().await.unwrap();
        assert!(!store.blob_path("att_uncom").unwrap().exists());
        drop(staged);
        assert_eq!(fs::read_dir(store.root().join("tmp")).unwrap().count(), 0);
        assert!(!store.blob_path("att_uncom").unwrap().exists());

        // Tampered ciphertext rejected on decrypt
        let mut w = store
            .begin_upload(
                "conv_1".to_string(),
                "att_tamp".to_string(),
                fek.clone(),
                100,
                None,
            )
            .await
            .unwrap();
        w.write_chunk(b"hello world").await.unwrap();
        let b = w.finish_staged().await.unwrap().commit().await.unwrap();
        let path = store.blob_path("att_tamp").unwrap();
        let mut disk = fs::read(&path).unwrap();
        disk[MEDIA_HEADER_LEN as usize + ATTACHMENT_CHUNK_NONCE_LEN] ^= 0xFF;
        fs::write(&path, disk).unwrap();

        let permit = store.acquire_transfer_permit("bot_a").await.unwrap();
        let stream = store
            .open_decrypt_stream(
                permit,
                "att_tamp".to_string(),
                "conv_1".to_string(),
                fek,
                b.size_bytes,
                None,
            )
            .await
            .unwrap();
        assert!(collect_stream(stream).await.is_err());
    }

    #[tokio::test]
    async fn transfer_permit_returns_busy_when_exhausted() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            MediaStore::new(dir.path().join("media"), 2, 1, Duration::from_secs(5)).unwrap();
        let p_a = store.acquire_transfer_permit("bot_a").await.unwrap();
        let err_a = store.acquire_transfer_permit("bot_a").await.err().unwrap();
        match err_a {
            AppError::Api { status, code, .. } => {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(code, "bot_transfer_limit");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        let p_b = store.acquire_transfer_permit("bot_b").await.unwrap();
        let err_global = store.acquire_transfer_permit("bot_c").await.err().unwrap();
        match err_global {
            AppError::Api { status, code, .. } => {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(code, "server_busy");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        drop(p_a);
        assert!(store.acquire_transfer_permit("bot_a").await.is_ok());
        drop(p_b);
    }

    #[tokio::test]
    async fn chunked_multipart_upload_finalize_and_decrypt() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            MediaStore::new(dir.path().join("media"), 2, 2, Duration::from_secs(5)).unwrap();
        let fek = test_fek("conv_1", "att_mp1");
        let part_size = ATTACHMENT_CHUNK_SIZE as u64 * 2;
        let total_size = part_size + 500;
        let mut payload = vec![0u8; total_size as usize];
        payload[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        for (i, byte) in payload[8..].iter_mut().enumerate() {
            *byte = (i % 253) as u8;
        }
        let expected_sha = sha256_hex_bytes(&payload);

        store.init_chunked_file("upl_1").await.unwrap();

        // Upload part 1 (0-based) first to verify random-access seek ordering
        let p1_data = &payload[part_size as usize..];
        let p1_out = store
            .write_chunked_part(
                "upl_1",
                "conv_1",
                "att_mp1",
                &fek,
                1,
                part_size,
                total_size,
                p1_data.len() as u64,
                None,
                None,
                VecStream {
                    chunks: vec![Bytes::copy_from_slice(p1_data)],
                },
            )
            .await
            .unwrap();
        assert_eq!(p1_out.bytes_written, p1_data.len() as u64);
        assert_eq!(p1_out.sha256_hex, sha256_hex_bytes(p1_data));

        let p0_data = &payload[..part_size as usize];
        let p0_out = store
            .write_chunked_part(
                "upl_1",
                "conv_1",
                "att_mp1",
                &fek,
                0,
                part_size,
                total_size,
                p0_data.len() as u64,
                None,
                None,
                VecStream {
                    chunks: vec![
                        Bytes::copy_from_slice(&p0_data[..1000]),
                        Bytes::copy_from_slice(&p0_data[1000..]),
                    ],
                },
            )
            .await
            .unwrap();
        assert_eq!(p0_out.bytes_written, p0_data.len() as u64);

        // Wrong expected SHA rejected before commit
        assert!(store
            .finalize_chunked_file(
                "upl_1",
                "conv_1",
                "att_mp1",
                &fek,
                total_size,
                Some(&"0".repeat(64)),
            )
            .await
            .is_err());

        let blob = store
            .finalize_chunked_file(
                "upl_1",
                "conv_1",
                "att_mp1",
                &fek,
                total_size,
                Some(&expected_sha),
            )
            .await
            .unwrap();
        assert_eq!(blob.size_bytes, total_size);
        assert_eq!(blob.chunk_count, 3);
        assert_eq!(blob.sha256_hex, expected_sha);
        assert_eq!(blob.detected_content_type.as_deref(), Some("image/png"));
        assert_eq!(blob.kind, "image");
        assert!(!store.session_tmp_path("upl_1").unwrap().exists());

        let permit = store.acquire_transfer_permit("bot_a").await.unwrap();
        let decrypted = collect_stream(
            store
                .open_decrypt_stream(
                    permit,
                    "att_mp1".to_string(),
                    "conv_1".to_string(),
                    fek,
                    total_size,
                    None,
                )
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn sanitize_filename_and_content_disposition() {
        assert_eq!(sanitize_filename(Some("../../etc/passwd"), None), "passwd");
        assert_eq!(
            sanitize_filename(Some(r"C:\tmp\evil.exe"), None),
            "evil.exe"
        );
        assert_eq!(
            sanitize_filename(Some("a\r\nb\0c\u{202E}.txt"), None),
            "abc.txt"
        );
        assert_eq!(
            sanitize_filename(Some(".."), Some("image/png")),
            "attachment.png"
        );
        assert_eq!(sanitize_filename(None, None), "attachment.bin");

        let cd = build_content_disposition("report; \"v1\".pdf");
        assert!(cd.starts_with("attachment; "));
        assert!(!cd.contains('\r'));
        assert!(!cd.contains('\n'));
        assert!(cd.contains("filename*=UTF-8''"));
    }

    #[test]
    fn mime_sniffing_and_dangerous_neutralization() {
        assert_eq!(
            sniff_mime_from_magic(b"\x89PNG\r\n\x1a\nrest"),
            Some("image/png")
        );
        assert_eq!(
            sniff_mime_from_magic(b"\xFF\xD8\xFF\xE0"),
            Some("image/jpeg")
        );
        assert_eq!(sniff_mime_from_magic(b"GIF89a"), Some("image/gif"));
        assert_eq!(
            sniff_mime_from_magic(b"RIFF\x00\x00\x00\x00WEBP"),
            Some("image/webp")
        );
        assert_eq!(
            sniff_mime_from_magic(b"RIFF\x00\x00\x00\x00WAVE"),
            Some("audio/wav")
        );
        assert_eq!(
            sniff_mime_from_magic(b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00"),
            Some("video/mp4")
        );
        assert_eq!(
            sniff_mime_from_magic(b"\x00\x00\x00\x18ftypqt  \x00\x00\x00\x00"),
            Some("video/quicktime")
        );
        assert_eq!(
            sniff_mime_from_magic(b"\x00\x00\x00\x18ftypavif\x00\x00\x00\x00"),
            Some("image/avif")
        );
        assert_eq!(
            sniff_mime_from_magic(b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00"),
            Some("image/heic")
        );
        assert_eq!(
            sniff_mime_from_magic(b"\x1A\x45\xDF\xA3xxxxwebm"),
            Some("video/webm")
        );
        assert_eq!(sniff_mime_from_magic(b"ID3\x03\x00"), Some("audio/mpeg"));
        assert_eq!(sniff_mime_from_magic(b"OggS"), Some("audio/ogg"));
        assert_eq!(sniff_mime_from_magic(b"fLaC"), Some("audio/flac"));
        assert_eq!(sniff_mime_from_magic(b"%PDF-1.7"), Some("application/pdf"));
        assert_eq!(
            sniff_mime_from_magic(b"PK\x03\x04"),
            Some("application/zip")
        );
        assert_eq!(
            sniff_mime_from_magic(b"\x1F\x8B\x08"),
            Some("application/gzip")
        );
        assert_eq!(
            sniff_mime_from_magic(b"  <!DOCTYPE html><html>"),
            Some("text/html")
        );
        assert_eq!(
            sniff_mime_from_magic(b"\xEF\xBB\xBF<?xml version=\"1.0\"?><svg xmlns=\"x\">"),
            Some("image/svg+xml")
        );
        assert_eq!(
            sniff_mime_from_magic(b"<!-- comment --><script>alert(1)</script>"),
            Some("text/html")
        );
        assert_eq!(
            sniff_mime_from_magic(b"<?xml version=\"1.0\"?><root/>"),
            Some("application/xml")
        );
        assert_eq!(
            sniff_mime_from_magic(b"<?xml version=\"1.0\"?><!DOCTYPE html><html/>"),
            Some("text/html")
        );

        assert_eq!(classify_kind("image/png"), "image");
        assert_eq!(classify_kind("image/svg+xml"), "file");
        assert_eq!(classify_kind("video/mp4"), "video");
        assert_eq!(classify_kind("audio/mpeg"), "audio");
        assert_eq!(classify_kind("application/pdf"), "file");

        for dangerous in [
            "text/html",
            "application/xhtml+xml",
            "image/svg+xml",
            "application/javascript",
            "text/javascript",
            "text/ecmascript",
            "application/ecmascript",
            "text/jscript",
            "text/vbscript",
            "application/wasm",
            "application/xml",
            "text/xml",
            "application/atom+xml",
        ] {
            assert_eq!(
                safe_download_content_type(dangerous, None),
                "application/octet-stream"
            );
        }
        assert_eq!(
            safe_download_content_type("image/png", Some("text/html")),
            "application/octet-stream"
        );
        assert_eq!(
            safe_download_content_type("image/png", Some("image/svg+xml")),
            "application/octet-stream"
        );
        assert_eq!(
            safe_download_content_type("application/octet-stream", Some("image/png")),
            "image/png"
        );
        assert_eq!(
            safe_download_content_type("application/vnd.custom-archive", Some("application/zip")),
            "application/vnd.custom-archive"
        );
    }

    #[test]
    fn parse_http_range_edge_cases() {
        assert_eq!(parse_http_range("bytes=0-9", 100).unwrap(), Some((0, 9)));
        assert_eq!(parse_http_range("bytes=0-999", 100).unwrap(), Some((0, 99)));
        assert_eq!(parse_http_range("bytes=50-", 100).unwrap(), Some((50, 99)));
        assert_eq!(parse_http_range("bytes=-10", 100).unwrap(), Some((90, 99)));
        assert_eq!(parse_http_range("bytes=-999", 100).unwrap(), Some((0, 99)));
        assert_eq!(parse_http_range("bytes=0-0", 1).unwrap(), Some((0, 0)));
        assert_eq!(parse_http_range("items=0-5", 100).unwrap(), None);
        assert_eq!(parse_http_range("bytes=0-1, 4-5", 100).unwrap(), None);
        assert_eq!(parse_http_range("", 100).unwrap(), None);

        for bad in [
            "bytes=100-",
            "bytes=50-10",
            "bytes=-0",
            "bytes=-",
            "bytes=abc-10",
            "bytes=+1-5",
            "bytes=0-0",
        ] {
            let total = if bad == "bytes=0-0" { 0 } else { 100 };
            let err = parse_http_range(bad, total).unwrap_err();
            match err {
                AppError::Api { status, code, .. } => {
                    assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
                    assert_eq!(code, "range_not_satisfiable");
                }
                other => panic!("unexpected error for {bad}: {other:?}"),
            }
        }
    }

    #[test]
    fn validate_ids_rejects_traversal() {
        assert!(MediaStore::validate_attachment_id("att_0123-abcd_9").is_ok());
        assert!(MediaStore::validate_upload_id("upl_0123-abcd_9").is_ok());
        for bad in [
            "",
            ".",
            "..",
            "../att_1",
            "att_1/../../x",
            "att_1\\x",
            "att_1.enc",
            "ATT_1",
            "_att",
            "-att",
            "att 1",
        ] {
            assert!(
                MediaStore::validate_attachment_id(bad).is_err(),
                "should reject {bad:?}"
            );
            assert!(
                MediaStore::validate_upload_id(bad).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn chunked_part_retry_mismatch_and_missing_part() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            MediaStore::new(dir.path().join("media"), 2, 2, Duration::from_secs(5)).unwrap();
        let fek = test_fek("conv_1", "att_mp2");
        let part_size = ATTACHMENT_CHUNK_SIZE as u64;
        let total_size = part_size + 100;
        let payload = vec![0x33u8; total_size as usize];

        store.init_chunked_file("upl_2").await.unwrap();

        // Missing part 0 causes sparse zero hole -> GCM verification failure on finalize
        let p1 = &payload[part_size as usize..];
        store
            .write_chunked_part(
                "upl_2",
                "conv_1",
                "att_mp2",
                &fek,
                1,
                part_size,
                total_size,
                p1.len() as u64,
                None,
                None,
                VecStream {
                    chunks: vec![Bytes::copy_from_slice(p1)],
                },
            )
            .await
            .unwrap();
        assert!(store
            .finalize_chunked_file("upl_2", "conv_1", "att_mp2", &fek, total_size, None)
            .await
            .is_err());

        // Short part stream rejected
        assert!(store
            .write_chunked_part(
                "upl_2",
                "conv_1",
                "att_mp2",
                &fek,
                0,
                part_size,
                total_size,
                part_size,
                None,
                None,
                VecStream {
                    chunks: vec![Bytes::from_static(b"short")],
                },
            )
            .await
            .is_err());

        // Overlong part stream rejected
        assert!(store
            .write_chunked_part(
                "upl_2",
                "conv_1",
                "att_mp2",
                &fek,
                0,
                part_size,
                total_size,
                part_size,
                None,
                None,
                VecStream {
                    chunks: vec![Bytes::from(vec![0x33u8; part_size as usize + 1])],
                },
            )
            .await
            .is_err());

        // Retrying part 0 with valid bytes succeeds; a subsequent tampered SHA retry leaves valid part 0 intact
        let p0 = &payload[..part_size as usize];
        let p0_sha = sha256_hex_bytes(p0);
        store
            .write_chunked_part(
                "upl_2",
                "conv_1",
                "att_mp2",
                &fek,
                0,
                part_size,
                total_size,
                part_size,
                Some(&p0_sha),
                None,
                VecStream {
                    chunks: vec![Bytes::copy_from_slice(p0)],
                },
            )
            .await
            .unwrap();
        let err = store
            .write_chunked_part(
                "upl_2",
                "conv_1",
                "att_mp2",
                &fek,
                0,
                part_size,
                total_size,
                part_size,
                Some(&p0_sha),
                None,
                VecStream {
                    chunks: vec![Bytes::from(vec![0x99u8; part_size as usize])],
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AppError::Api {
                status: StatusCode::UNAUTHORIZED,
                code: "content_sha256_mismatch",
                ..
            }
        ));
        let blob = store
            .finalize_chunked_file("upl_2", "conv_1", "att_mp2", &fek, total_size, None)
            .await
            .unwrap();
        assert_eq!(blob.sha256_hex, sha256_hex_bytes(&payload));
    }

    #[tokio::test]
    async fn cleanup_remove_and_content_type_validation() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            MediaStore::new(dir.path().join("media"), 1, 1, Duration::from_secs(5)).unwrap();
        let fek = test_fek("conv_1", "att_rm");

        let mut w = store
            .begin_upload("conv_1".to_string(), "att_rm".to_string(), fek, 100, None)
            .await
            .unwrap();
        w.write_chunk(b"data").await.unwrap();
        w.finish_staged().await.unwrap().commit().await.unwrap();
        assert!(store.blob_path("att_rm").unwrap().exists());
        store.remove_blob("att_rm").await;
        assert!(!store.blob_path("att_rm").unwrap().exists());
        store.remove_blob("../bad").await;

        store.init_chunked_file("upl_rm").await.unwrap();
        assert!(store.session_tmp_path("upl_rm").unwrap().exists());
        let empty = HashSet::new();
        assert_eq!(
            store
                .cleanup_stale_tmp_files(
                    Duration::from_secs(3600),
                    Duration::from_secs(3600),
                    &empty
                )
                .await,
            0
        );
        store.remove_session_tmp("upl_rm").await;
        assert!(!store.session_tmp_path("upl_rm").unwrap().exists());

        store.init_chunked_file("upl_open").await.unwrap();
        let mut open_ids = HashSet::new();
        open_ids.insert("upl_open".to_string());
        assert_eq!(
            store
                .cleanup_stale_tmp_files(Duration::ZERO, Duration::ZERO, &open_ids)
                .await,
            0
        );
        assert!(store.session_tmp_path("upl_open").unwrap().exists());

        store.init_chunked_file("upl_stale").await.unwrap();
        assert_eq!(
            store
                .cleanup_stale_tmp_files(Duration::ZERO, Duration::ZERO, &open_ids)
                .await,
            1
        );
        assert!(!store.session_tmp_path("upl_stale").unwrap().exists());
        assert!(store.session_tmp_path("upl_open").unwrap().exists());

        assert_eq!(validate_content_type(None).unwrap(), None);
        assert_eq!(validate_content_type(Some("  ")).unwrap(), None);
        assert_eq!(
            validate_content_type(Some("Text/Plain; charset=utf-8")).unwrap(),
            Some("text/plain".to_string())
        );
        assert!(validate_content_type(Some("text/plain\r\nX-Test: 1")).is_err());
        assert!(validate_content_type(Some("not-a-mime")).is_err());
        assert!(validate_content_type(Some("a/b/c")).is_err());
    }

    fn sha256_hex_bytes(data: &[u8]) -> String {
        hex::encode(Sha256::digest(data))
    }
}
