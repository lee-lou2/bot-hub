use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rusqlite::{params, OptionalExtension, Row, TransactionBehavior};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{
    error::{AppError, AppResult},
    models::{
        is_expired, now_rfc3339, AuthenticatedOAuthToken, OAuthAuthCodeRecord, OAuthClientRecord,
        OAuthGrantSummary,
    },
    store::{
        CreateMcpLinkInput, CreateOAuthAuthCodeInput, CreateOAuthClientInput,
        ExchangeAuthCodeInput, ExchangeAuthCodeOutcome, RotateOAuthTokenInput,
    },
};

use super::{
    row::{db_err, parse_scopes, row_bot, SELECT_BOT},
    SqliteStore,
};

struct AccessTokenRow {
    token_id: String,
    client_id: String,
    bot_id: String,
    scopes_raw: String,
    resource: Option<String>,
    access_expires_at: String,
    refresh_expires_at: String,
    revoked_at: Option<String>,
}

struct RefreshTokenRow {
    old_id: String,
    client_id: String,
    bot_id: String,
    auth_code_hash: Option<String>,
    scopes_raw: String,
    resource: Option<String>,
    refresh_expires_at: String,
    revoked_at: Option<String>,
}

fn verify_pkce_s256(code_verifier: &str, expected_challenge: &str) -> bool {
    let v = code_verifier.trim();
    if !(43..=128).contains(&v.len()) {
        return false;
    }
    let digest = Sha256::digest(v.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(digest);
    computed
        .as_bytes()
        .ct_eq(expected_challenge.as_bytes())
        .into()
}

fn row_oauth_client(row: &Row<'_>) -> rusqlite::Result<OAuthClientRecord> {
    let redirect_uris: String = row.get(3)?;
    let grant_types: String = row.get(4)?;
    let response_types: String = row.get(5)?;
    Ok(OAuthClientRecord {
        client_id: row.get(0)?,
        client_secret_hash: row.get(1)?,
        client_name: row.get(2)?,
        redirect_uris: parse_scopes(&redirect_uris),
        grant_types: parse_scopes(&grant_types),
        response_types: parse_scopes(&response_types),
        token_endpoint_auth_method: row.get(6)?,
        created_at: row.get(7)?,
    })
}

fn row_oauth_auth_code(row: &Row<'_>) -> rusqlite::Result<OAuthAuthCodeRecord> {
    let scopes_raw: String = row.get(5)?;
    Ok(OAuthAuthCodeRecord {
        code_hash: row.get(0)?,
        client_id: row.get(1)?,
        bot_id: row.get(2)?,
        redirect_uri: row.get(3)?,
        code_challenge: row.get(4)?,
        scopes: parse_scopes(&scopes_raw),
        resource: row.get(6)?,
        expires_at: row.get(7)?,
        used_at: row.get(8)?,
        created_at: row.get(9)?,
    })
}

impl SqliteStore {
    pub(super) async fn create_oauth_client(
        &self,
        input: CreateOAuthClientInput,
    ) -> AppResult<OAuthClientRecord> {
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            let redirect_json = serde_json::to_string(&input.redirect_uris).map_err(|e| {
                AppError::internal(format!("failed to serialize redirect_uris: {e}"))
            })?;
            let grant_json = serde_json::to_string(&input.grant_types)
                .map_err(|e| AppError::internal(format!("failed to serialize grant_types: {e}")))?;
            let resp_json = serde_json::to_string(&input.response_types).map_err(|e| {
                AppError::internal(format!("failed to serialize response_types: {e}"))
            })?;
            conn.execute(
                "INSERT INTO oauth_clients (
                    client_id, client_secret_hash, client_name, redirect_uris,
                    grant_types, response_types, token_endpoint_auth_method, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    input.client_id,
                    input.client_secret_hash,
                    input.client_name,
                    redirect_json,
                    grant_json,
                    resp_json,
                    input.token_endpoint_auth_method,
                    now
                ],
            )
            .map_err(db_err)?;
            Ok(OAuthClientRecord {
                client_id: input.client_id,
                client_secret_hash: input.client_secret_hash,
                client_name: input.client_name,
                redirect_uris: input.redirect_uris,
                grant_types: input.grant_types,
                response_types: input.response_types,
                token_endpoint_auth_method: input.token_endpoint_auth_method,
                created_at: now,
            })
        })
        .await
    }

    pub(super) async fn get_oauth_client(
        &self,
        client_id: &str,
    ) -> AppResult<Option<OAuthClientRecord>> {
        let client_id = client_id.to_string();
        self.with_conn(move |conn| {
            conn.query_row(
                "SELECT client_id, client_secret_hash, client_name, redirect_uris,
                        grant_types, response_types, token_endpoint_auth_method, created_at
                 FROM oauth_clients WHERE client_id = ?1",
                params![client_id],
                row_oauth_client,
            )
            .optional()
            .map_err(db_err)
        })
        .await
    }

    /// An MCP link is a grant without a sign-in: no auth code and no refresh token, so it ends at
    /// `expires_at` or when revoked. Its own client row names it in the grant list.
    pub(super) async fn create_mcp_link(&self, input: CreateMcpLinkInput) -> AppResult<()> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let bot = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![input.bot_id],
                    row_bot,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| AppError::not_found("bot_not_found", "bot not found"))?;
            if bot.status != "active" {
                return Err(AppError::forbidden(
                    "bot_disabled",
                    "bot account is disabled",
                ));
            }
            let scopes = serde_json::to_string(&input.scopes)
                .map_err(|e| AppError::internal(format!("failed to serialize scopes: {e}")))?;
            let now = now_rfc3339();
            tx.execute(
                "INSERT INTO oauth_clients (
                    client_id, client_secret_hash, client_name, redirect_uris,
                    grant_types, response_types, token_endpoint_auth_method, created_at
                 ) VALUES (?1, NULL, ?2, '[]', '[]', '[]', 'none', ?3)",
                params![input.client_id, format!("MCP link: {}", bot.name), now],
            )
            .map_err(db_err)?;
            tx.execute(
                "INSERT INTO oauth_tokens (
                    id, client_id, bot_id, access_token_hash, scopes,
                    access_expires_at, refresh_expires_at, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7)",
                params![
                    input.token_id,
                    input.client_id,
                    input.bot_id,
                    input.access_token_hash,
                    scopes,
                    input.expires_at,
                    now
                ],
            )
            .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(())
        })
        .await
    }

    pub(super) async fn create_oauth_auth_code(
        &self,
        input: CreateOAuthAuthCodeInput,
    ) -> AppResult<()> {
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            let scopes_json = serde_json::to_string(&input.scopes)
                .map_err(|e| AppError::internal(format!("failed to serialize scopes: {e}")))?;
            let _ = conn.execute(
                "DELETE FROM oauth_auth_codes WHERE expires_at <= ?1 AND used_at IS NULL",
                params![now],
            );
            conn.execute(
                "INSERT INTO oauth_auth_codes (
                    code_hash, client_id, bot_id, redirect_uri, code_challenge,
                    scopes, resource, expires_at, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    input.code_hash,
                    input.client_id,
                    input.bot_id,
                    input.redirect_uri,
                    input.code_challenge,
                    scopes_json,
                    input.resource,
                    input.expires_at,
                    now
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    /// Atomically validates client/redirect/resource/PKCE, consumes the single-use authorization
    /// code, and inserts the new token pair inside a single `BEGIN IMMEDIATE` transaction so
    /// concurrent replay attacks can never race ahead of token insertion.
    pub(super) async fn exchange_oauth_auth_code(
        &self,
        input: ExchangeAuthCodeInput,
    ) -> AppResult<ExchangeAuthCodeOutcome> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let Some(rec) = tx
                .query_row(
                    "SELECT code_hash, client_id, bot_id, redirect_uri, code_challenge,
                            scopes, resource, expires_at, used_at, created_at
                     FROM oauth_auth_codes WHERE code_hash = ?1",
                    params![input.code_hash],
                    row_oauth_auth_code,
                )
                .optional()
                .map_err(db_err)?
            else {
                return Ok(ExchangeAuthCodeOutcome::InvalidGrant(
                    "invalid authorization code",
                ));
            };
            let now = now_rfc3339();
            if rec.used_at.is_some() {
                // OAuth 2.1 §4.1.2 replay protection: revoke all tokens issued from this code.
                tx.execute(
                    "UPDATE oauth_tokens SET revoked_at = ?1 WHERE auth_code_hash = ?2 AND revoked_at IS NULL",
                    params![now, input.code_hash],
                )
                .map_err(db_err)?;
                tx.commit().map_err(db_err)?;
                return Ok(ExchangeAuthCodeOutcome::InvalidGrant(
                    "authorization code was already used",
                ));
            }
            if is_expired(&rec.expires_at) {
                return Ok(ExchangeAuthCodeOutcome::InvalidGrant(
                    "authorization code has expired",
                ));
            }
            if rec.client_id != input.client_id {
                return Ok(ExchangeAuthCodeOutcome::InvalidGrant(
                    "authorization code was not issued to this client",
                ));
            }
            if rec.redirect_uri != input.redirect_uri {
                return Ok(ExchangeAuthCodeOutcome::InvalidGrant(
                    "redirect_uri mismatch",
                ));
            }
            if let Some(ref req_res) = input.expected_resource {
                if rec.resource.as_deref() != Some(req_res.as_str()) {
                    return Ok(ExchangeAuthCodeOutcome::InvalidTarget(
                        "resource does not match authorized resource",
                    ));
                }
            }
            // Burn the single-use code on PKCE check (prevents online brute-force attempts).
            let changed = tx
                .execute(
                    "UPDATE oauth_auth_codes SET used_at = ?1 WHERE code_hash = ?2 AND used_at IS NULL",
                    params![now, input.code_hash],
                )
                .map_err(db_err)?;
            if changed != 1 {
                return Ok(ExchangeAuthCodeOutcome::InvalidGrant(
                    "authorization code was already used",
                ));
            }
            if !verify_pkce_s256(&input.pkce_verifier, &rec.code_challenge) {
                tx.commit().map_err(db_err)?;
                return Ok(ExchangeAuthCodeOutcome::InvalidGrant(
                    "PKCE code_verifier check failed",
                ));
            }
            let Some(bot) = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![rec.bot_id],
                    row_bot,
                )
                .optional()
                .map_err(db_err)?
            else {
                tx.commit().map_err(db_err)?;
                return Ok(ExchangeAuthCodeOutcome::InvalidGrant(
                    "associated bot not found",
                ));
            };
            if bot.status != "active" {
                tx.commit().map_err(db_err)?;
                return Ok(ExchangeAuthCodeOutcome::InvalidGrant(
                    "associated bot is no longer active",
                ));
            }

            let scopes_json = serde_json::to_string(&rec.scopes)
                .map_err(|e| AppError::internal(format!("failed to serialize scopes: {e}")))?;
            tx.execute(
                "INSERT INTO oauth_tokens (
                    id, client_id, bot_id, auth_code_hash, access_token_hash, refresh_token_hash,
                    scopes, resource, access_expires_at, refresh_expires_at, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    input.new_token_id,
                    rec.client_id,
                    bot.id,
                    input.code_hash,
                    input.new_access_token_hash,
                    input.new_refresh_token_hash,
                    scopes_json,
                    rec.resource,
                    input.new_access_expires_at,
                    input.new_refresh_expires_at,
                    now
                ],
            )
            .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(ExchangeAuthCodeOutcome::Issued(Box::new(
                AuthenticatedOAuthToken {
                    token_id: input.new_token_id,
                    client_id: rec.client_id,
                    bot,
                    scopes: rec.scopes,
                    resource: rec.resource,
                    access_expires_at: input.new_access_expires_at,
                    refresh_expires_at: input.new_refresh_expires_at,
                    revoked_at: None,
                },
            )))
        })
        .await
    }

    pub(super) async fn find_oauth_token_by_access_hash(
        &self,
        access_token_hash: &str,
    ) -> AppResult<Option<AuthenticatedOAuthToken>> {
        let access_token_hash = access_token_hash.to_string();
        self.with_conn(move |conn| {
            let row: Option<AccessTokenRow> = conn
                .query_row(
                    "SELECT id, client_id, bot_id, scopes, resource, access_expires_at, refresh_expires_at, revoked_at
                     FROM oauth_tokens WHERE access_token_hash = ?1",
                    params![access_token_hash],
                    |r| {
                        Ok(AccessTokenRow {
                            token_id: r.get(0)?,
                            client_id: r.get(1)?,
                            bot_id: r.get(2)?,
                            scopes_raw: r.get(3)?,
                            resource: r.get(4)?,
                            access_expires_at: r.get(5)?,
                            refresh_expires_at: r.get(6)?,
                            revoked_at: r.get(7)?,
                        })
                    },
                )
                .optional()
                .map_err(db_err)?;
            let Some(row) = row else {
                return Ok(None);
            };
            let Some(bot) = conn
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![row.bot_id],
                    row_bot,
                )
                .optional()
                .map_err(db_err)?
            else {
                return Ok(None);
            };
            Ok(Some(AuthenticatedOAuthToken {
                token_id: row.token_id,
                client_id: row.client_id,
                bot,
                scopes: parse_scopes(&row.scopes_raw),
                resource: row.resource,
                access_expires_at: row.access_expires_at,
                refresh_expires_at: row.refresh_expires_at,
                revoked_at: row.revoked_at,
            }))
        })
        .await
    }

    pub(super) async fn find_oauth_client_id_by_token_hash(
        &self,
        token_hash: &str,
    ) -> AppResult<Option<String>> {
        let token_hash = token_hash.to_string();
        self.with_conn(move |conn| {
            conn.query_row(
                "SELECT client_id FROM oauth_tokens
                 WHERE access_token_hash = ?1 OR refresh_token_hash = ?1",
                params![token_hash],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)
        })
        .await
    }

    pub(super) async fn find_oauth_client_id_by_refresh_hash(
        &self,
        refresh_token_hash: &str,
    ) -> AppResult<Option<String>> {
        let refresh_token_hash = refresh_token_hash.to_string();
        self.with_conn(move |conn| {
            conn.query_row(
                "SELECT client_id FROM oauth_tokens WHERE refresh_token_hash = ?1",
                params![refresh_token_hash],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)
        })
        .await
    }

    pub(super) async fn rotate_oauth_token(
        &self,
        input: RotateOAuthTokenInput,
    ) -> AppResult<Option<AuthenticatedOAuthToken>> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let row: Option<RefreshTokenRow> = tx
                .query_row(
                    "SELECT id, client_id, bot_id, auth_code_hash, scopes, resource, refresh_expires_at, revoked_at
                     FROM oauth_tokens WHERE refresh_token_hash = ?1",
                    params![input.old_refresh_hash],
                    |r| {
                        Ok(RefreshTokenRow {
                            old_id: r.get(0)?,
                            client_id: r.get(1)?,
                            bot_id: r.get(2)?,
                            auth_code_hash: r.get(3)?,
                            scopes_raw: r.get(4)?,
                            resource: r.get(5)?,
                            refresh_expires_at: r.get(6)?,
                            revoked_at: r.get(7)?,
                        })
                    },
                )
                .optional()
                .map_err(db_err)?;
            let Some(row) = row else {
                return Ok(None);
            };
            if let Some(ref req_client) = input.client_id {
                if req_client != &row.client_id {
                    return Ok(None);
                }
            }
            let now = now_rfc3339();
            if row.revoked_at.is_some() {
                // OAuth 2.1 §4.3.1 refresh-token replay detection: revoke the entire grant family.
                if let Some(ref family) = row.auth_code_hash {
                    tx.execute(
                        "UPDATE oauth_tokens SET revoked_at = ?1 WHERE auth_code_hash = ?2 AND revoked_at IS NULL",
                        params![now, family],
                    )
                    .map_err(db_err)?;
                    tx.commit().map_err(db_err)?;
                }
                return Ok(None);
            }
            if is_expired(&row.refresh_expires_at) {
                return Ok(None);
            }
            let Some(bot) = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![row.bot_id],
                    row_bot,
                )
                .optional()
                .map_err(db_err)?
            else {
                return Ok(None);
            };
            if bot.status != "active" {
                return Ok(None);
            }
            let changed = tx
                .execute(
                    "UPDATE oauth_tokens SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
                    params![now, row.old_id],
                )
                .map_err(db_err)?;
            if changed != 1 {
                return Ok(None);
            }
            tx.execute(
                "INSERT INTO oauth_tokens (
                    id, client_id, bot_id, auth_code_hash, access_token_hash, refresh_token_hash,
                    scopes, resource, access_expires_at, refresh_expires_at, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    input.new_id,
                    row.client_id,
                    bot.id,
                    row.auth_code_hash,
                    input.new_access_token_hash,
                    input.new_refresh_token_hash,
                    row.scopes_raw,
                    row.resource,
                    input.new_access_expires_at,
                    input.new_refresh_expires_at,
                    now
                ],
            )
            .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(Some(AuthenticatedOAuthToken {
                token_id: input.new_id,
                client_id: row.client_id,
                bot,
                scopes: parse_scopes(&row.scopes_raw),
                resource: row.resource,
                access_expires_at: input.new_access_expires_at,
                refresh_expires_at: input.new_refresh_expires_at,
                revoked_at: None,
            }))
        })
        .await
    }

    pub(super) async fn touch_oauth_token(&self, token_id: &str) -> AppResult<()> {
        let token_id = token_id.to_string();
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            conn.execute(
                "UPDATE oauth_tokens SET last_used_at = ?1 WHERE id = ?2",
                params![now, token_id],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    pub(super) async fn revoke_oauth_token_by_hash(
        &self,
        token_hash: &str,
        client_id: Option<&str>,
    ) -> AppResult<bool> {
        let token_hash = token_hash.to_string();
        let client_id = client_id.map(str::to_string);
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            let changed = if let Some(cid) = client_id {
                conn.execute(
                    "UPDATE oauth_tokens SET revoked_at = ?1
                     WHERE (access_token_hash = ?2 OR refresh_token_hash = ?2)
                       AND client_id = ?3 AND revoked_at IS NULL",
                    params![now, token_hash, cid],
                )
                .map_err(db_err)?
            } else {
                conn.execute(
                    "UPDATE oauth_tokens SET revoked_at = ?1
                     WHERE (access_token_hash = ?2 OR refresh_token_hash = ?2)
                       AND revoked_at IS NULL",
                    params![now, token_hash],
                )
                .map_err(db_err)?
            };
            Ok(changed > 0)
        })
        .await
    }

    pub(super) async fn revoke_oauth_token_by_id(&self, token_id: &str) -> AppResult<bool> {
        let token_id = token_id.to_string();
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            let changed = conn
                .execute(
                    "UPDATE oauth_tokens SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
                    params![now, token_id],
                )
                .map_err(db_err)?;
            Ok(changed > 0)
        })
        .await
    }

    pub(super) async fn list_oauth_tokens(&self) -> AppResult<Vec<OAuthGrantSummary>> {
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT t.id, t.client_id, COALESCE(c.client_name, t.client_id),
                            t.bot_id, COALESCE(b.name, t.bot_id), COALESCE(b.bot_type, ''),
                            t.scopes, t.resource, t.access_expires_at, t.refresh_expires_at,
                            t.revoked_at, t.last_used_at, t.created_at
                     FROM oauth_tokens t
                     LEFT JOIN oauth_clients c ON c.client_id = t.client_id
                     LEFT JOIN bots b ON b.id = t.bot_id
                     ORDER BY t.created_at DESC
                     LIMIT 200",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], |r| {
                    let scopes_raw: String = r.get(6)?;
                    Ok(OAuthGrantSummary {
                        id: r.get(0)?,
                        client_id: r.get(1)?,
                        client_name: r.get(2)?,
                        bot_id: r.get(3)?,
                        bot_name: r.get(4)?,
                        bot_type: r.get(5)?,
                        scopes: parse_scopes(&scopes_raw),
                        resource: r.get(7)?,
                        access_expires_at: r.get(8)?,
                        refresh_expires_at: r.get(9)?,
                        revoked_at: r.get(10)?,
                        last_used_at: r.get(11)?,
                        created_at: r.get(12)?,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    /// Prunes long-expired auth codes, stale revoked/expired tokens (preserving a replay-detection
    /// window), and abandoned DCR clients with no remaining codes or tokens.
    pub(super) async fn cleanup_expired_oauth(
        &self,
        code_before_rfc3339: &str,
        token_before_rfc3339: &str,
        client_before_rfc3339: &str,
    ) -> AppResult<usize> {
        let code_before = code_before_rfc3339.to_string();
        let token_before = token_before_rfc3339.to_string();
        let client_before = client_before_rfc3339.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let mut removed = 0usize;
            removed += tx
                .execute(
                    "DELETE FROM oauth_auth_codes WHERE expires_at < ?1",
                    params![code_before],
                )
                .map_err(db_err)?;
            removed += tx
                .execute(
                    "DELETE FROM oauth_tokens
                     WHERE refresh_expires_at < ?1
                        OR (revoked_at IS NOT NULL AND revoked_at < ?1)",
                    params![token_before],
                )
                .map_err(db_err)?;
            removed += tx
                .execute(
                    "DELETE FROM oauth_clients
                     WHERE created_at < ?1
                       AND NOT EXISTS (SELECT 1 FROM oauth_tokens t WHERE t.client_id = oauth_clients.client_id)
                       AND NOT EXISTS (SELECT 1 FROM oauth_auth_codes c WHERE c.client_id = oauth_clients.client_id)",
                    params![client_before],
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(removed)
        })
        .await
    }
}
