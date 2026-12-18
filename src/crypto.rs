//! Envelope encryption (`AES-256-GCM`), token generation, and constant-time hashing.
//!
//! Each conversation has a random 256-bit data encryption key (DEK) wrapped by the
//! server's key encryption key (KEK). Messages are encrypted with the conversation DEK,
//! a fresh 96-bit random nonce per message, and AAD binding `conversation_id` and
//! `sender_bot_id`.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose, Engine as _};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{AppError, AppResult};

pub const SCHEME_ENVELOPE_V1: &str = "envelope_aes256gcm_v1";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// Holds the active key encryption key (KEK) used to wrap/unwrap conversation DEKs.
///
/// The raw key material is redacted in [`std::fmt::Debug`].
#[derive(Clone)]
pub struct KeyMaster {
    kek_id: String,
    kek: [u8; KEY_LEN],
}

/// A per-conversation DEK encrypted under a [`KeyMaster`] KEK.
#[derive(Debug, Clone)]
pub struct WrappedDek {
    pub kek_id: String,
    pub wrapped_dek: String,
    pub dek_nonce: String,
}

/// Base64-encoded ciphertext and nonce produced for a single message.
#[derive(Debug, Clone)]
pub struct EncryptedMessage {
    pub nonce: String,
    pub ciphertext: String,
    pub aad_version: i64,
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
        let trimmed = encoded.trim();
        let bytes =
            if trimmed.len() == KEY_LEN * 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                hex::decode(trimmed).map_err(|_| {
                    AppError::internal("BOT_HUB_KEK must be 32-byte base64 or 64-char hex")
                })?
            } else {
                general_purpose::STANDARD
                    .decode(trimmed)
                    .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
                    .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(trimmed))
                    .map_err(|_| {
                        AppError::internal("BOT_HUB_KEK must be 32-byte base64 or 64-char hex")
                    })?
            };
        let kek: [u8; KEY_LEN] = bytes
            .try_into()
            .map_err(|_| AppError::internal("BOT_HUB_KEK must decode to exactly 32 bytes"))?;
        Ok(Self::new(kek_id, kek))
    }

    /// Generates a fresh 256-bit DEK for `conversation_id` and wraps it under the KEK.
    pub fn generate_wrapped_dek(&self, conversation_id: &str) -> AppResult<WrappedDek> {
        let mut dek = [0u8; KEY_LEN];
        rand::thread_rng().fill_bytes(&mut dek);
        let nonce_bytes = random_nonce();
        let aad = dek_aad(conversation_id, &self.kek_id);
        let cipher = Aes256Gcm::new_from_slice(&self.kek)
            .map_err(|_| AppError::internal("invalid KEK length"))?;
        let wrapped = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &dek,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| AppError::internal("failed to wrap DEK"))?;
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
        let dek_vec = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| AppError::internal("failed to unwrap DEK"))?;
        dek_vec
            .try_into()
            .map_err(|_| AppError::internal("unwrapped DEK has invalid length"))
    }

    pub fn encrypt_message(
        &self,
        conversation_id: &str,
        sender_bot_id: &str,
        wrapped_dek: &WrappedDek,
        plaintext: &str,
    ) -> AppResult<EncryptedMessage> {
        let dek = self.unwrap_dek(conversation_id, wrapped_dek)?;
        let nonce_bytes = random_nonce();
        let aad = message_aad(conversation_id, sender_bot_id, 1);
        let cipher = Aes256Gcm::new_from_slice(&dek)
            .map_err(|_| AppError::internal("invalid DEK length"))?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| AppError::internal("failed to encrypt message"))?;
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
        let dek = self.unwrap_dek(conversation_id, wrapped_dek)?;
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
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| AppError::internal("failed to decrypt message"))?;
        String::from_utf8(pt).map_err(|_| AppError::internal("decrypted message is not UTF-8"))
    }
}

fn dek_aad(conversation_id: &str, kek_id: &str) -> String {
    format!("bot-hub:dek:v1:{conversation_id}:{kek_id}")
}

fn message_aad(conversation_id: &str, sender_bot_id: &str, aad_version: i64) -> String {
    format!("bot-hub:msg:v{aad_version}:{conversation_id}:{sender_bot_id}")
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

pub fn key_prefix(api_key: &str) -> String {
    api_key.chars().take(10).collect()
}

/// Computes lowercase hex SHA-256 over arbitrary raw bytes.
pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Parses and validates an Ed25519 public key encoded as 32-byte base64 (standard/URL-safe)
/// or 64-char hex, returning its normalized standard-base64 form.
pub fn normalize_ed25519_public_key(encoded: &str) -> AppResult<String> {
    let trimmed = encoded.trim();
    let bytes = if trimmed.len() == KEY_LEN * 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(trimmed).map_err(|_| {
            AppError::bad_request(
                "invalid_public_key",
                "public_key must be a 32-byte Ed25519 key (base64 or 64-char hex)",
            )
        })?
    } else {
        general_purpose::STANDARD
            .decode(trimmed)
            .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
            .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(trimmed))
            .map_err(|_| {
                AppError::bad_request(
                    "invalid_public_key",
                    "public_key must be a 32-byte Ed25519 key (base64 or 64-char hex)",
                )
            })?
    };
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        AppError::bad_request(
            "invalid_public_key",
            "Ed25519 public_key must decode to exactly 32 bytes",
        )
    })?;
    ed25519_dalek::VerifyingKey::from_bytes(&arr).map_err(|_| {
        AppError::bad_request("invalid_public_key", "invalid Ed25519 public key bytes")
    })?;
    Ok(general_purpose::STANDARD.encode(arr))
}

/// Verifies a base64-encoded 64-byte Ed25519 signature against a normalized base64 public key.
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
    let sig_trimmed = signature_b64.trim();
    let Ok(sig_bytes) = general_purpose::STANDARD
        .decode(sig_trimmed)
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(sig_trimmed))
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(sig_trimmed))
    else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(message, &sig).is_ok()
}
