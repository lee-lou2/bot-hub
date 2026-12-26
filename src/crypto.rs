//! AES-256-GCM envelope encryption (KEK -> per-conversation DEK -> message), hashing, and Ed25519.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose, Engine as _};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::{AppError, AppResult};

pub const SCHEME_ENVELOPE_V1: &str = "envelope_aes256gcm_v1";
pub const SCHEME_ATTACHMENT_CHUNKED_V1: &str = "envelope_aes256gcm_chunked_v1";
pub const ATTACHMENT_CHUNK_SIZE: usize = 65_536;
pub const ATTACHMENT_TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
pub const ATTACHMENT_CHUNK_NONCE_LEN: usize = NONCE_LEN;
pub const ATTACHMENT_CHUNK_OVERHEAD: usize = ATTACHMENT_CHUNK_NONCE_LEN + ATTACHMENT_TAG_LEN;

/// Raw KEK bytes are redacted in `Debug`.
#[derive(Clone)]
pub struct KeyMaster {
    kek_id: String,
    kek: [u8; KEY_LEN],
}

#[derive(Debug, Clone)]
pub struct WrappedDek {
    pub kek_id: String,
    pub wrapped_dek: String,
    pub dek_nonce: String,
}

#[derive(Debug, Clone)]
pub struct EncryptedMessage {
    pub nonce: String,
    pub ciphertext: String,
    pub aad_version: i64,
}

#[derive(Debug, Clone)]
pub struct WrappedFileKey {
    pub wrapped_fek: String,
    pub fek_nonce: String,
}

#[derive(Debug, Clone)]
pub struct EncryptedMeta {
    pub nonce: String,
    pub ciphertext: String,
    pub aad_version: i64,
}

/// Raw FEK bytes are redacted in `Debug` and zeroized on `Drop`.
#[derive(Clone)]
pub struct FileKey {
    key: [u8; KEY_LEN],
}

impl FileKey {
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.key
    }
}

impl Drop for FileKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl std::fmt::Debug for FileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileKey")
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for KeyMaster {
    fn drop(&mut self) {
        self.kek.zeroize();
    }
}

impl std::fmt::Debug for KeyMaster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyMaster")
            .field("kek_id", &self.kek_id)
            .field("kek", &"[REDACTED]")
            .finish()
    }
}

impl KeyMaster {
    pub fn new(kek_id: impl Into<String>, kek: [u8; KEY_LEN]) -> Self {
        Self {
            kek_id: kek_id.into(),
            kek,
        }
    }

    pub fn from_encoded(kek_id: impl Into<String>, encoded: &str) -> AppResult<Self> {
        let kek = decode_key32(encoded)
            .map_err(|_| AppError::internal("BOT_HUB_KEK must be 32-byte base64 or 64-char hex"))?;
        Ok(Self::new(kek_id, kek))
    }

    pub fn generate_wrapped_dek(&self, conversation_id: &str) -> AppResult<WrappedDek> {
        let mut dek = [0u8; KEY_LEN];
        rand::thread_rng().fill_bytes(&mut dek);
        let nonce_bytes = random_nonce();
        let aad = dek_aad(conversation_id, &self.kek_id);
        let cipher = Aes256Gcm::new_from_slice(&self.kek)
            .map_err(|_| AppError::internal("invalid KEK length"))?;
        let wrapped = cipher.encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &dek,
                aad: aad.as_bytes(),
            },
        );
        dek.zeroize();
        let wrapped = wrapped.map_err(|_| AppError::internal("failed to wrap DEK"))?;
        Ok(WrappedDek {
            kek_id: self.kek_id.clone(),
            wrapped_dek: general_purpose::STANDARD.encode(wrapped),
            dek_nonce: general_purpose::STANDARD.encode(nonce_bytes),
        })
    }

    pub fn unwrap_dek(
        &self,
        conversation_id: &str,
        wrapped: &WrappedDek,
    ) -> AppResult<[u8; KEY_LEN]> {
        if wrapped.kek_id != self.kek_id {
            return Err(AppError::internal(
                "conversation KEK id does not match active KEK",
            ));
        }
        let ct = general_purpose::STANDARD
            .decode(&wrapped.wrapped_dek)
            .map_err(|_| AppError::internal("corrupt wrapped DEK"))?;
        let nonce_bytes = general_purpose::STANDARD
            .decode(&wrapped.dek_nonce)
            .map_err(|_| AppError::internal("corrupt DEK nonce"))?;
        if nonce_bytes.len() != NONCE_LEN {
            return Err(AppError::internal("invalid DEK nonce length"));
        }
        let aad = dek_aad(conversation_id, &wrapped.kek_id);
        let cipher = Aes256Gcm::new_from_slice(&self.kek)
            .map_err(|_| AppError::internal("invalid KEK length"))?;
        let mut dek_vec = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| AppError::internal("failed to unwrap DEK"))?;
        if dek_vec.len() != KEY_LEN {
            dek_vec.zeroize();
            return Err(AppError::internal("unwrapped DEK has invalid length"));
        }
        let mut dek = [0u8; KEY_LEN];
        dek.copy_from_slice(&dek_vec);
        dek_vec.zeroize();
        Ok(dek)
    }

    pub fn encrypt_message(
        &self,
        conversation_id: &str,
        sender_bot_id: &str,
        wrapped_dek: &WrappedDek,
        plaintext: &str,
    ) -> AppResult<EncryptedMessage> {
        let mut dek = self.unwrap_dek(conversation_id, wrapped_dek)?;
        let nonce_bytes = random_nonce();
        let aad = message_aad(conversation_id, sender_bot_id, 1);
        let cipher_res = Aes256Gcm::new_from_slice(&dek);
        let ct_res = cipher_res
            .map_err(|_| AppError::internal("invalid DEK length"))
            .and_then(|cipher| {
                cipher
                    .encrypt(
                        Nonce::from_slice(&nonce_bytes),
                        Payload {
                            msg: plaintext.as_bytes(),
                            aad: aad.as_bytes(),
                        },
                    )
                    .map_err(|_| AppError::internal("failed to encrypt message"))
            });
        dek.zeroize();
        let ct = ct_res?;
        Ok(EncryptedMessage {
            nonce: general_purpose::STANDARD.encode(nonce_bytes),
            ciphertext: general_purpose::STANDARD.encode(ct),
            aad_version: 1,
        })
    }

    pub fn decrypt_message(
        &self,
        conversation_id: &str,
        sender_bot_id: &str,
        wrapped_dek: &WrappedDek,
        enc: &EncryptedMessage,
    ) -> AppResult<String> {
        let mut dek = self.unwrap_dek(conversation_id, wrapped_dek)?;
        let pt_res = (|| {
            let nonce_bytes = general_purpose::STANDARD
                .decode(&enc.nonce)
                .map_err(|_| AppError::internal("corrupt message nonce"))?;
            if nonce_bytes.len() != NONCE_LEN {
                return Err(AppError::internal("invalid message nonce length"));
            }
            let ct = general_purpose::STANDARD
                .decode(&enc.ciphertext)
                .map_err(|_| AppError::internal("corrupt message ciphertext"))?;
            let aad = message_aad(conversation_id, sender_bot_id, enc.aad_version);
            let cipher = Aes256Gcm::new_from_slice(&dek)
                .map_err(|_| AppError::internal("invalid DEK length"))?;
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &ct,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| AppError::internal("failed to decrypt message"))
        })();
        dek.zeroize();
        let pt = pt_res?;
        String::from_utf8(pt).map_err(|_| AppError::internal("decrypted message is not UTF-8"))
    }

    pub fn generate_wrapped_fek(
        &self,
        conversation_id: &str,
        attachment_id: &str,
        wrapped_dek: &WrappedDek,
    ) -> AppResult<(FileKey, WrappedFileKey)> {
        let mut dek = self.unwrap_dek(conversation_id, wrapped_dek)?;
        let mut fek = [0u8; KEY_LEN];
        rand::thread_rng().fill_bytes(&mut fek);
        let nonce_bytes = random_nonce();
        let aad = attachment_key_aad(conversation_id, attachment_id);
        let wrapped_res = Aes256Gcm::new_from_slice(&dek)
            .map_err(|_| AppError::internal("invalid DEK length"))
            .and_then(|cipher| {
                cipher
                    .encrypt(
                        Nonce::from_slice(&nonce_bytes),
                        Payload {
                            msg: &fek,
                            aad: aad.as_bytes(),
                        },
                    )
                    .map_err(|_| AppError::internal("failed to wrap FEK"))
            });
        dek.zeroize();
        let wrapped = match wrapped_res {
            Ok(w) => w,
            Err(err) => {
                fek.zeroize();
                return Err(err);
            }
        };
        let file_key = FileKey { key: fek };
        fek.zeroize();
        Ok((
            file_key,
            WrappedFileKey {
                wrapped_fek: general_purpose::STANDARD.encode(wrapped),
                fek_nonce: general_purpose::STANDARD.encode(nonce_bytes),
            },
        ))
    }

    pub fn unwrap_fek(
        &self,
        conversation_id: &str,
        attachment_id: &str,
        wrapped_dek: &WrappedDek,
        wrapped_fek: &WrappedFileKey,
    ) -> AppResult<FileKey> {
        let mut dek = self.unwrap_dek(conversation_id, wrapped_dek)?;
        let fek_vec_res = (|| {
            let ct = general_purpose::STANDARD
                .decode(&wrapped_fek.wrapped_fek)
                .map_err(|_| AppError::internal("corrupt wrapped FEK"))?;
            let nonce_bytes = general_purpose::STANDARD
                .decode(&wrapped_fek.fek_nonce)
                .map_err(|_| AppError::internal("corrupt FEK nonce"))?;
            if nonce_bytes.len() != NONCE_LEN {
                return Err(AppError::internal("invalid FEK nonce length"));
            }
            let aad = attachment_key_aad(conversation_id, attachment_id);
            let cipher = Aes256Gcm::new_from_slice(&dek)
                .map_err(|_| AppError::internal("invalid DEK length"))?;
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &ct,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| AppError::internal("failed to unwrap FEK"))
        })();
        dek.zeroize();
        let mut fek_vec = fek_vec_res?;
        if fek_vec.len() != KEY_LEN {
            fek_vec.zeroize();
            return Err(AppError::internal("unwrapped FEK has invalid length"));
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&fek_vec);
        fek_vec.zeroize();
        Ok(FileKey { key })
    }

    pub fn encrypt_attachment_meta(
        &self,
        conversation_id: &str,
        attachment_id: &str,
        wrapped_dek: &WrappedDek,
        meta_json: &str,
    ) -> AppResult<EncryptedMeta> {
        let mut dek = self.unwrap_dek(conversation_id, wrapped_dek)?;
        let nonce_bytes = random_nonce();
        let aad = attachment_meta_aad(conversation_id, attachment_id, 1);
        let ct_res = Aes256Gcm::new_from_slice(&dek)
            .map_err(|_| AppError::internal("invalid DEK length"))
            .and_then(|cipher| {
                cipher
                    .encrypt(
                        Nonce::from_slice(&nonce_bytes),
                        Payload {
                            msg: meta_json.as_bytes(),
                            aad: aad.as_bytes(),
                        },
                    )
                    .map_err(|_| AppError::internal("failed to encrypt attachment metadata"))
            });
        dek.zeroize();
        let ct = ct_res?;
        Ok(EncryptedMeta {
            nonce: general_purpose::STANDARD.encode(nonce_bytes),
            ciphertext: general_purpose::STANDARD.encode(ct),
            aad_version: 1,
        })
    }

    pub fn decrypt_attachment_meta(
        &self,
        conversation_id: &str,
        attachment_id: &str,
        wrapped_dek: &WrappedDek,
        enc: &EncryptedMeta,
    ) -> AppResult<String> {
        let mut dek = self.unwrap_dek(conversation_id, wrapped_dek)?;
        let pt_res = (|| {
            let nonce_bytes = general_purpose::STANDARD
                .decode(&enc.nonce)
                .map_err(|_| AppError::internal("corrupt attachment metadata nonce"))?;
            if nonce_bytes.len() != NONCE_LEN {
                return Err(AppError::internal(
                    "invalid attachment metadata nonce length",
                ));
            }
            let ct = general_purpose::STANDARD
                .decode(&enc.ciphertext)
                .map_err(|_| AppError::internal("corrupt attachment metadata ciphertext"))?;
            let aad = attachment_meta_aad(conversation_id, attachment_id, enc.aad_version);
            let cipher = Aes256Gcm::new_from_slice(&dek)
                .map_err(|_| AppError::internal("invalid DEK length"))?;
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &ct,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| AppError::internal("failed to decrypt attachment metadata"))
        })();
        dek.zeroize();
        let pt = pt_res?;
        String::from_utf8(pt)
            .map_err(|_| AppError::internal("decrypted attachment metadata is not UTF-8"))
    }
}

fn dek_aad(conversation_id: &str, kek_id: &str) -> String {
    format!("bot-hub:dek:v1:{conversation_id}:{kek_id}")
}

fn message_aad(conversation_id: &str, sender_bot_id: &str, aad_version: i64) -> String {
    format!("bot-hub:msg:v{aad_version}:{conversation_id}:{sender_bot_id}")
}

fn attachment_key_aad(conversation_id: &str, attachment_id: &str) -> String {
    format!("bot-hub:att-key:v1:{conversation_id}:{attachment_id}")
}

fn attachment_meta_aad(conversation_id: &str, attachment_id: &str, aad_version: i64) -> String {
    format!("bot-hub:att-meta:v{aad_version}:{conversation_id}:{attachment_id}")
}

fn attachment_chunk_aad(
    conversation_id: &str,
    attachment_id: &str,
    chunk_index: u32,
    is_final: bool,
) -> String {
    let is_final_u8 = u8::from(is_final);
    format!("bot-hub:att-chunk:v1:{conversation_id}:{attachment_id}:{chunk_index}:{is_final_u8}")
}

pub fn encrypt_attachment_chunk(
    fek: &FileKey,
    conversation_id: &str,
    attachment_id: &str,
    chunk_index: u32,
    is_final: bool,
    plaintext: &[u8],
) -> AppResult<Vec<u8>> {
    let nonce_bytes = random_nonce();
    let aad = attachment_chunk_aad(conversation_id, attachment_id, chunk_index, is_final);
    let cipher = Aes256Gcm::new_from_slice(fek.as_bytes())
        .map_err(|_| AppError::internal("invalid FEK length"))?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| AppError::internal("failed to encrypt attachment chunk"))?;
    debug_assert_eq!(ct.len(), plaintext.len() + ATTACHMENT_TAG_LEN);
    let mut frame = Vec::with_capacity(ATTACHMENT_CHUNK_NONCE_LEN + ct.len());
    frame.extend_from_slice(&nonce_bytes);
    frame.extend_from_slice(&ct);
    debug_assert_eq!(frame.len(), plaintext.len() + ATTACHMENT_CHUNK_OVERHEAD);
    Ok(frame)
}

pub fn decrypt_attachment_chunk(
    fek: &FileKey,
    conversation_id: &str,
    attachment_id: &str,
    chunk_index: u32,
    is_final: bool,
    frame: &[u8],
) -> AppResult<Vec<u8>> {
    if frame.len() < ATTACHMENT_CHUNK_OVERHEAD {
        return Err(AppError::internal(
            "attachment chunk shorter than nonce + GCM tag",
        ));
    }
    let (nonce_bytes, ciphertext) = frame.split_at(ATTACHMENT_CHUNK_NONCE_LEN);
    let aad = attachment_chunk_aad(conversation_id, attachment_id, chunk_index, is_final);
    let cipher = Aes256Gcm::new_from_slice(fek.as_bytes())
        .map_err(|_| AppError::internal("invalid FEK length"))?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| AppError::internal("failed to decrypt attachment chunk"))
}

fn random_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    nonce
}

pub fn generate_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let body = general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    format!("{prefix}_{body}")
}

pub fn generate_kek_base64() -> String {
    let mut bytes = [0u8; KEY_LEN];
    rand::thread_rng().fill_bytes(&mut bytes);
    general_purpose::STANDARD.encode(bytes)
}

pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(digest)
}

pub fn constant_time_eq_sha256(a: &str, b: &str) -> bool {
    let da = Sha256::digest(a.as_bytes());
    let db = Sha256::digest(b.as_bytes());
    da.ct_eq(&db).into()
}

pub(crate) fn constant_time_eq_sha256_hex(actual_hex: &str, expected_hex: &str) -> bool {
    let a = actual_hex.trim().to_ascii_lowercase();
    let b = expected_hex.trim().to_ascii_lowercase();
    a.len() == 64
        && b.len() == 64
        && a.bytes().all(|c| c.is_ascii_hexdigit())
        && b.bytes().all(|c| c.is_ascii_hexdigit())
        && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn key_prefix(api_key: &str) -> String {
    api_key.chars().take(10).collect()
}

pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

fn decode_b64_any(trimmed: &str) -> Option<Vec<u8>> {
    general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .ok()
}

fn decode_key32(encoded: &str) -> Result<[u8; KEY_LEN], ()> {
    let trimmed = encoded.trim();
    // Check 64-char hex first because it is also valid 48-byte base64.
    let bytes = if trimmed.len() == KEY_LEN * 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(trimmed).map_err(|_| ())?
    } else {
        decode_b64_any(trimmed).ok_or(())?
    };
    bytes.try_into().map_err(|_| ())
}

pub fn normalize_ed25519_public_key(encoded: &str) -> AppResult<String> {
    let arr = decode_key32(encoded).map_err(|_| {
        AppError::bad_request(
            "invalid_public_key",
            "public_key must be a 32-byte Ed25519 key (base64 or 64-char hex)",
        )
    })?;
    ed25519_dalek::VerifyingKey::from_bytes(&arr).map_err(|_| {
        AppError::bad_request("invalid_public_key", "invalid Ed25519 public key bytes")
    })?;
    Ok(general_purpose::STANDARD.encode(arr))
}

pub fn verify_ed25519_signature(public_key_b64: &str, message: &[u8], signature_b64: &str) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let Ok(pk_bytes) = general_purpose::STANDARD.decode(public_key_b64.trim()) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let Some(sig_bytes) = decode_b64_any(signature_b64.trim()) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return false;
    };
    vk.verify(message, &Signature::from_bytes(&sig_arr)).is_ok()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn test_master() -> KeyMaster {
        KeyMaster::from_encoded("kek-test", &generate_kek_base64()).unwrap()
    }

    #[test]
    fn fek_wrap_unwrap_and_debug_redaction() {
        let km = test_master();
        let dek = km.generate_wrapped_dek("conv_1").unwrap();
        let (fek, wrapped_fek) = km.generate_wrapped_fek("conv_1", "att_1", &dek).unwrap();
        let unwrapped = km
            .unwrap_fek("conv_1", "att_1", &dek, &wrapped_fek)
            .unwrap();
        assert_eq!(fek.as_bytes(), unwrapped.as_bytes());

        let dbg = format!("{fek:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&hex::encode(fek.as_bytes())));
        assert!(!dbg.contains(&general_purpose::STANDARD.encode(fek.as_bytes())));
    }

    #[test]
    fn fek_cross_context_aad_fails() {
        let km = test_master();
        let dek1 = km.generate_wrapped_dek("conv_1").unwrap();
        let dek2 = km.generate_wrapped_dek("conv_2").unwrap();
        let (_, wrapped_fek) = km.generate_wrapped_fek("conv_1", "att_1", &dek1).unwrap();

        assert!(km
            .unwrap_fek("conv_2", "att_1", &dek2, &wrapped_fek)
            .is_err());
        assert!(km
            .unwrap_fek("conv_1", "att_2", &dek1, &wrapped_fek)
            .is_err());
    }

    #[test]
    fn attachment_meta_roundtrip_and_aad_binding() {
        let km = test_master();
        let dek1 = km.generate_wrapped_dek("conv_1").unwrap();
        let dek2 = km.generate_wrapped_dek("conv_2").unwrap();
        let meta = r#"{"filename":"report.pdf","content_type":"application/pdf"}"#;
        let enc = km
            .encrypt_attachment_meta("conv_1", "att_1", &dek1, meta)
            .unwrap();
        assert_eq!(enc.aad_version, 1);
        assert_eq!(
            km.decrypt_attachment_meta("conv_1", "att_1", &dek1, &enc)
                .unwrap(),
            meta
        );
        assert!(km
            .decrypt_attachment_meta("conv_2", "att_1", &dek2, &enc)
            .is_err());
        assert!(km
            .decrypt_attachment_meta("conv_1", "att_2", &dek1, &enc)
            .is_err());
        let mut wrong_ver = enc.clone();
        wrong_ver.aad_version = 2;
        assert!(km
            .decrypt_attachment_meta("conv_1", "att_1", &dek1, &wrong_ver)
            .is_err());
    }

    #[test]
    fn chunk_roundtrip_reorder_truncation_and_aad() {
        let km = test_master();
        let dek = km.generate_wrapped_dek("conv_1").unwrap();
        let (fek, _) = km.generate_wrapped_fek("conv_1", "att_1", &dek).unwrap();

        let p0 = vec![0x41u8; ATTACHMENT_CHUNK_SIZE];
        let p1 = b"final tail bytes".to_vec();
        let c0 = encrypt_attachment_chunk(&fek, "conv_1", "att_1", 0, false, &p0).unwrap();
        let c1 = encrypt_attachment_chunk(&fek, "conv_1", "att_1", 1, true, &p1).unwrap();
        assert_eq!(c0.len(), p0.len() + ATTACHMENT_CHUNK_OVERHEAD);
        assert_eq!(c1.len(), p1.len() + ATTACHMENT_CHUNK_OVERHEAD);

        assert_eq!(
            decrypt_attachment_chunk(&fek, "conv_1", "att_1", 0, false, &c0).unwrap(),
            p0
        );
        assert_eq!(
            decrypt_attachment_chunk(&fek, "conv_1", "att_1", 1, true, &c1).unwrap(),
            p1
        );

        // Short frame (< 12B nonce + 16B tag)
        assert!(decrypt_attachment_chunk(
            &fek,
            "conv_1",
            "att_1",
            0,
            true,
            &[0u8; ATTACHMENT_CHUNK_OVERHEAD - 1]
        )
        .is_err());

        // Chunk reorder / swap
        assert!(decrypt_attachment_chunk(&fek, "conv_1", "att_1", 1, false, &c0).is_err());
        assert!(decrypt_attachment_chunk(&fek, "conv_1", "att_1", 0, true, &c1).is_err());
        // Truncation / is_final flip
        assert!(decrypt_attachment_chunk(&fek, "conv_1", "att_1", 0, true, &c0).is_err());
        assert!(decrypt_attachment_chunk(&fek, "conv_1", "att_1", 1, false, &c1).is_err());
        // Cross-conversation and cross-attachment
        assert!(decrypt_attachment_chunk(&fek, "conv_2", "att_1", 0, false, &c0).is_err());
        assert!(decrypt_attachment_chunk(&fek, "conv_1", "att_2", 0, false, &c0).is_err());
    }

    #[test]
    fn chunk_nonces_are_fresh_on_every_encryption() {
        let km = test_master();
        let dek = km.generate_wrapped_dek("conv_1").unwrap();
        let (fek, _) = km.generate_wrapped_fek("conv_1", "att_1", &dek).unwrap();
        let mut seen = HashSet::new();
        for _ in 0..32 {
            let frame =
                encrypt_attachment_chunk(&fek, "conv_1", "att_1", 0, true, b"same plaintext")
                    .unwrap();
            let nonce: [u8; ATTACHMENT_CHUNK_NONCE_LEN] =
                frame[..ATTACHMENT_CHUNK_NONCE_LEN].try_into().unwrap();
            assert!(seen.insert(nonce), "duplicate random chunk nonce generated");
            assert_eq!(
                decrypt_attachment_chunk(&fek, "conv_1", "att_1", 0, true, &frame).unwrap(),
                b"same plaintext"
            );
        }
    }

    #[test]
    fn existing_message_envelope_unchanged() {
        let km = test_master();
        let dek = km.generate_wrapped_dek("conv_1").unwrap();
        let enc = km
            .encrypt_message("conv_1", "bot_1", &dek, "hello")
            .unwrap();
        assert_eq!(enc.aad_version, 1);
        assert_eq!(
            km.decrypt_message("conv_1", "bot_1", &dek, &enc).unwrap(),
            "hello"
        );
        assert!(km.decrypt_message("conv_1", "bot_2", &dek, &enc).is_err());
    }

    #[test]
    fn constant_time_eq_sha256_hex_normalizes_and_rejects_invalid() {
        let digest = sha256_hex("bot-hub attachment payload");
        let upper_padded = format!("  {}  ", digest.to_ascii_uppercase());
        assert!(constant_time_eq_sha256_hex(&digest, &digest));
        assert!(constant_time_eq_sha256_hex(&digest, &upper_padded));
        assert!(constant_time_eq_sha256_hex(&upper_padded, &digest));

        let mut flipped = digest.clone();
        let last = if flipped.ends_with('0') { '1' } else { '0' };
        flipped.pop();
        flipped.push(last);
        assert!(!constant_time_eq_sha256_hex(&digest, &flipped));
        assert!(!constant_time_eq_sha256_hex(&digest, "short"));
        let non_hex = "z".repeat(64);
        assert!(!constant_time_eq_sha256_hex(&non_hex, &non_hex));
    }
}
