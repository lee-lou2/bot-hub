use rusqlite::{params, OptionalExtension, TransactionBehavior};

use crate::{
    error::{AppError, AppResult},
    models::{
        canonical_pair, expires_in_rfc3339, is_expired, now_rfc3339, ApiKeyMeta, AuthenticatedKey,
        BotDirectoryEntry, BotRecord, InviteRecord, TRUST_STRICT,
    },
    store::{
        CreateApiKeyInput, CreateInviteInput, DisableBotOutcome, RegisterBotDirectInput,
        RegisterBotInput, UpdateBotProfileInput,
    },
};

use super::{
    messaging::UNREAD_UNTRACKED,
    requests::{close_conversation_tx, READY},
    row::*,
    SqliteStore,
};

/// How long `/pending` leaves out what the bot has just read. Short, because a run may die after
/// reading; long enough that one item it cannot settle does not keep the flag up.
const SEEN_QUIET_SECS: i64 = 600;

impl SqliteStore {
    pub(super) async fn create_invite(&self, input: CreateInviteInput) -> AppResult<InviteRecord> {
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            conn.execute(
                "INSERT INTO invites (id, token_hash, bound_bot_type, bound_name, default_trust_level, grant_role, created_by, expires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'admin', ?7, ?8)",
                params![
                    input.id,
                    input.token_hash,
                    input.bound_bot_type,
                    input.bound_name,
                    input.default_trust_level,
                    input.grant_role,
                    input.expires_at,
                    now
                ],
            )
            .map_err(db_err)?;
            conn.query_row(
                &format!("{SELECT_INVITE} WHERE id = ?1"),
                params![input.id],
                row_invite,
            )
            .map_err(db_err)
        })
        .await
    }

    pub(super) async fn list_invites(&self) -> AppResult<Vec<InviteRecord>> {
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "{SELECT_INVITE} ORDER BY created_at DESC LIMIT 200"
                ))
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], row_invite)
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    pub(super) async fn revoke_invite(&self, invite_id: &str) -> AppResult<InviteRecord> {
        let invite_id = invite_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let existing = tx
                .query_row(
                    &format!("{SELECT_INVITE} WHERE id = ?1"),
                    params![invite_id],
                    row_invite,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| AppError::not_found("invite_not_found", "invite not found"))?;
            if existing.used_at.is_some() {
                return Err(AppError::conflict(
                    "invite_already_used",
                    "invite has already been used",
                ));
            }
            if existing.revoked_at.is_some() {
                tx.commit().map_err(db_err)?;
                return Ok(existing);
            }
            let now = now_rfc3339();
            tx.execute(
                "UPDATE invites SET revoked_at = ?1 WHERE id = ?2",
                params![now, invite_id],
            )
            .map_err(db_err)?;
            let updated = tx
                .query_row(
                    &format!("{SELECT_INVITE} WHERE id = ?1"),
                    params![invite_id],
                    row_invite,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(updated)
        })
        .await
    }

    pub(super) async fn register_bot(&self, input: RegisterBotInput) -> AppResult<BotRecord> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let invite = tx
                .query_row(
                    &format!("{SELECT_INVITE} WHERE token_hash = ?1"),
                    params![input.invite_token_hash],
                    row_invite,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| {
                    AppError::unauthorized("invalid_invite", "invite token is invalid")
                })?;

            if invite.revoked_at.is_some() {
                return Err(AppError::unauthorized(
                    "revoked_invite",
                    "invite token has been revoked",
                ));
            }
            if invite.used_at.is_some() {
                return Err(AppError::conflict(
                    "invite_already_used",
                    "invite token has already been used",
                ));
            }
            if is_expired(&invite.expires_at) {
                return Err(AppError::unauthorized(
                    "expired_invite",
                    "invite token has expired",
                ));
            }
            if let Some(bound_type) = &invite.bound_bot_type {
                if bound_type != &input.bot_type {
                    return Err(AppError::forbidden(
                        "invite_binding_mismatch",
                        "bot_type does not match invite binding",
                    ));
                }
            }
            if let Some(bound_name) = &invite.bound_name {
                if bound_name != &input.name {
                    return Err(AppError::forbidden(
                        "invite_binding_mismatch",
                        "name does not match invite binding",
                    ));
                }
            }

            ensure_bot_name_available_tx(&tx, &input.bot_type, &input.name)?;

            let default_trust = invite
                .default_trust_level
                .as_deref()
                .unwrap_or(TRUST_STRICT);
            let now = now_rfc3339();
            tx.execute(
                "INSERT INTO bots (id, bot_type, name, description, public_key, role, status, default_trust_level, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?8)",
                params![
                    input.bot_id,
                    input.bot_type,
                    input.name,
                    input.description,
                    input.public_key,
                    invite.grant_role,
                    default_trust,
                    now
                ],
            )
            .map_err(map_bot_unique_err)?;

            if input.issue_api_key {
                let scopes_json = serde_json::to_string(&input.scopes)
                    .map_err(|e| AppError::internal(format!("failed to serialize scopes: {e}")))?;
                tx.execute(
                    "INSERT INTO api_keys (id, bot_id, key_prefix, key_hash, scopes, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        input.key_id,
                        input.bot_id,
                        input.key_prefix,
                        input.key_hash,
                        scopes_json,
                        now
                    ],
                )
                .map_err(db_err)?;
            }

            let changed = tx
                .execute(
                    "UPDATE invites SET used_at = ?1, used_by_bot_id = ?2
                     WHERE id = ?3 AND used_at IS NULL AND revoked_at IS NULL",
                    params![now, input.bot_id, invite.id],
                )
                .map_err(db_err)?;
            if changed != 1 {
                return Err(AppError::conflict(
                    "invite_already_used",
                    "invite token was consumed concurrently",
                ));
            }

            let bot = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![input.bot_id],
                    row_bot,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(bot)
        })
        .await
    }

    pub(super) async fn register_bot_direct(
        &self,
        input: RegisterBotDirectInput,
    ) -> AppResult<BotRecord> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            ensure_bot_name_available_tx(&tx, &input.bot_type, &input.name)?;
            let now = now_rfc3339();
            tx.execute(
                "INSERT INTO bots (id, bot_type, name, description, status, default_trust_level, created_at)
                 VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?6)",
                params![
                    input.bot_id,
                    input.bot_type,
                    input.name,
                    input.description,
                    input.default_trust_level,
                    now
                ],
            )
            .map_err(map_bot_unique_err)?;
            let scopes_json = serde_json::to_string(&input.scopes)
                .map_err(|e| AppError::internal(format!("failed to serialize scopes: {e}")))?;
            tx.execute(
                "INSERT INTO api_keys (id, bot_id, key_prefix, key_hash, scopes, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    input.key_id,
                    input.bot_id,
                    input.key_prefix,
                    input.key_hash,
                    scopes_json,
                    now
                ],
            )
            .map_err(db_err)?;
            let bot = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![input.bot_id],
                    row_bot,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(bot)
        })
        .await
    }

    pub(super) async fn update_bot_profile(
        &self,
        input: UpdateBotProfileInput,
    ) -> AppResult<BotRecord> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let current = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![input.bot_id],
                    row_bot,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| AppError::not_found("bot_not_found", "bot not found"))?;
            let new_name = input.name.unwrap_or_else(|| current.name.clone());
            let new_desc = input
                .description
                .unwrap_or_else(|| current.description.clone());
            if new_name != current.name {
                let dup: Option<String> = tx
                    .query_row(
                        "SELECT id FROM bots WHERE bot_type = ?1 AND name = ?2 AND id != ?3 LIMIT 1",
                        params![current.bot_type, new_name, current.id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(db_err)?;
                if dup.is_some() {
                    return Err(AppError::conflict(
                        "bot_already_exists",
                        "a bot with the same bot_type and name already exists",
                    ));
                }
            }
            tx.execute(
                "UPDATE bots SET name = ?1, description = ?2 WHERE id = ?3",
                params![new_name, new_desc, current.id],
            )
            .map_err(map_bot_unique_err)?;
            let updated = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![current.id],
                    row_bot,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(updated)
        })
        .await
    }

    pub(super) async fn get_bot(&self, bot_id: &str) -> AppResult<Option<BotRecord>> {
        let bot_id = bot_id.to_string();
        self.with_conn(move |conn| {
            conn.query_row(
                &format!("{SELECT_BOT} WHERE id = ?1"),
                params![bot_id],
                row_bot,
            )
            .optional()
            .map_err(db_err)
        })
        .await
    }

    /// Many watchers start their bot only when `/pending` turns from false to true. If one item the bot
    /// cannot settle kept it true, everything sent later would go unnoticed. So what a bot reads goes
    /// quiet for a while: new work raises the flag at once, and unsettled work raises it again later.
    pub(super) async fn mark_seen(&self, bot_id: &str, item_ids: Vec<String>) -> AppResult<()> {
        if item_ids.is_empty() {
            return Ok(());
        }
        let bot_id = bot_id.to_string();
        let ids = serde_json::json!(item_ids).to_string();
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            conn.execute(
                "DELETE FROM seen_items WHERE quiet_until <= ?1",
                params![now],
            )
            .map_err(db_err)?;
            // Only what still waits for this bot. Reading it again does not extend the quiet time.
            conn.execute(
                &format!(
                    "INSERT OR IGNORE INTO seen_items (bot_id, item_id, quiet_until)
                     SELECT ?1, value, ?3 FROM json_each(?4)
                     WHERE value IN (SELECT message_id FROM requests WHERE assignee_bot_id = ?1 AND {READY})
                        OR value IN ({UNREAD_UNTRACKED})
                        OR value IN (SELECT id FROM connections WHERE status = 'pending')"
                ),
                params![bot_id, now, expires_in_rfc3339(SEEN_QUIET_SECS), ids],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    pub(super) async fn has_pending_activity(
        &self,
        bot_id: &str,
        include_seen: bool,
    ) -> AppResult<bool> {
        let bot_id = bot_id.to_string();
        self.with_conn(move |conn| {
            let active: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM bots WHERE id = ?1 AND status = 'active' LIMIT 1",
                    params![bot_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if active.is_none() {
                return Ok(false);
            }

            let now = now_rfc3339();
            let pending_conn: i64 = conn
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM connections
                        WHERE status = 'pending'
                          AND expires_at > ?2
                          AND ((bot_a_id = ?1 AND approved_a_at IS NULL)
                            OR (bot_b_id = ?1 AND approved_b_at IS NULL))
                          AND (?3 OR id NOT IN (SELECT item_id FROM seen_items WHERE bot_id = ?1 AND quiet_until > ?2))
                    )",
                    params![bot_id, now, include_seen],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            if pending_conn != 0 {
                return Ok(true);
            }

            let pending_pairing: i64 = conn
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM pairing_requests
                        WHERE status = 'pending'
                          AND expires_at > ?2
                          AND approver_bot_id = ?1
                    )",
                    params![bot_id, now],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            if pending_pairing != 0 {
                return Ok(true);
            }

            let waiting: bool = conn
                .query_row(
                    &format!(
                        "SELECT EXISTS(
                             SELECT id FROM (
                                 SELECT message_id AS id FROM requests WHERE assignee_bot_id = ?1 AND {READY}
                                 UNION ALL {UNREAD_UNTRACKED}
                             )
                             WHERE ?3 OR id NOT IN (SELECT item_id FROM seen_items WHERE bot_id = ?1 AND quiet_until > ?2))"
                    ),
                    params![bot_id, now, include_seen],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            Ok(waiting)
        })
        .await
    }

    pub(super) async fn list_active_bots(&self) -> AppResult<Vec<BotDirectoryEntry>> {
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare("SELECT id, bot_type, name, description, last_seen_at, last_polled_at FROM bots WHERE status = 'active' ORDER BY created_at ASC")
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(BotDirectoryEntry {
                        id: row.get(0)?,
                        bot_type: row.get(1)?,
                        name: row.get(2)?,
                        description: row.get(3)?,
                        last_seen_at: row.get(4)?,
                        last_polled_at: row.get(5)?,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    pub(super) async fn disable_bot(&self, bot_id: &str) -> AppResult<DisableBotOutcome> {
        let bot_id = bot_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let exists = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![bot_id],
                    row_bot,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| AppError::not_found("bot_not_found", "bot not found"))?;
            let now = now_rfc3339();
            if exists.status != "disabled" {
                tx.execute(
                    "UPDATE bots SET status = 'disabled', disabled_at = ?1 WHERE id = ?2",
                    params![now, bot_id],
                )
                .map_err(db_err)?;
            }
            // Revoke active OAuth tokens immediately when disabling a bot.
            let _ = tx.execute(
                "UPDATE oauth_tokens SET revoked_at = ?1 WHERE bot_id = ?2 AND revoked_at IS NULL",
                params![now, bot_id],
            );
            let mut stmt = tx
                .prepare(
                    "SELECT id, conversation_id FROM connections
                     WHERE (bot_a_id = ?1 OR bot_b_id = ?1) AND status IN ('pending', 'active')",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![bot_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            drop(stmt);
            let mut closed_conversation_ids = Vec::new();
            for (cid, conv_id) in rows {
                tx.execute(
                    "UPDATE connections SET status = 'revoked', resolved_at = ?1, resolved_by = 'admin', updated_at = ?1 WHERE id = ?2",
                    params![now, cid],
                )
                .map_err(db_err)?;
                if let Some(conv) = conv_id {
                    close_conversation_tx(&tx, &conv, &now)?;
                    closed_conversation_ids.push(conv);
                }
            }
            let bot = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![bot_id],
                    row_bot,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(DisableBotOutcome {
                bot,
                closed_conversation_ids,
            })
        })
        .await
    }

    pub(super) async fn enable_bot(&self, bot_id: &str) -> AppResult<BotRecord> {
        let bot_id = bot_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let exists = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![bot_id],
                    row_bot,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| AppError::not_found("bot_not_found", "bot not found"))?;
            if exists.status != "active" {
                tx.execute(
                    "UPDATE bots SET status = 'active', disabled_at = NULL WHERE id = ?1",
                    params![bot_id],
                )
                .map_err(db_err)?;
            }
            let bot = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![bot_id],
                    row_bot,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(bot)
        })
        .await
    }

    pub(super) async fn set_bot_role(&self, bot_id: &str, role: &str) -> AppResult<BotRecord> {
        let bot_id = bot_id.to_string();
        let role = role.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let changed = tx
                .execute(
                    "UPDATE bots SET role = ?1 WHERE id = ?2",
                    params![role, bot_id],
                )
                .map_err(db_err)?;
            if changed == 0 {
                return Err(AppError::not_found("bot_not_found", "bot not found"));
            }
            let bot = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![bot_id],
                    row_bot,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(bot)
        })
        .await
    }

    pub(super) async fn find_api_key_by_hash(
        &self,
        key_hash: &str,
    ) -> AppResult<Option<AuthenticatedKey>> {
        let key_hash = key_hash.to_string();
        self.with_conn(move |conn| {
            conn.query_row(
                "SELECT k.id, k.scopes, k.expires_at, k.revoked_at,
                        b.id, b.bot_type, b.name, b.description, b.public_key, b.role, b.status, b.default_trust_level, b.created_at, b.disabled_at
                 FROM api_keys k
                 JOIN bots b ON b.id = k.bot_id
                 WHERE k.key_hash = ?1",
                params![key_hash],
                |row| {
                    let scopes_raw: String = row.get(1)?;
                    Ok(AuthenticatedKey {
                        key_id: row.get(0)?,
                        scopes: parse_scopes(&scopes_raw),
                        expires_at: row.get(2)?,
                        revoked_at: row.get(3)?,
                        bot: BotRecord {
                            id: row.get(4)?,
                            bot_type: row.get(5)?,
                            name: row.get(6)?,
                            description: row.get(7)?,
                            public_key: row.get(8)?,
                            role: row.get(9)?,
                            status: row.get(10)?,
                            default_trust_level: row.get(11)?,
                            created_at: row.get(12)?,
                            disabled_at: row.get(13)?,
                        },
                    })
                },
            )
            .optional()
            .map_err(db_err)
        })
        .await
    }

    /// `column` is a fixed name. Writes at most once per 30 s per bot.
    pub(super) async fn touch_bot(&self, bot_id: &str, column: &'static str) -> AppResult<()> {
        let bot_id = bot_id.to_string();
        self.with_conn(move |conn| {
            conn.execute(
                &format!(
                    "UPDATE bots SET {column} = ?1 WHERE id = ?2 AND ({column} IS NULL OR {column} < ?3)"
                ),
                params![now_rfc3339(), bot_id, expires_in_rfc3339(-30)],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    pub(super) async fn touch_api_key(&self, key_id: &str) -> AppResult<()> {
        let key_id = key_id.to_string();
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            conn.execute(
                "UPDATE api_keys SET last_used_at = ?1 WHERE id = ?2",
                params![now, key_id],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    pub(super) async fn list_api_keys(&self, bot_id: &str) -> AppResult<Vec<ApiKeyMeta>> {
        let bot_id = bot_id.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "{SELECT_API_KEY} WHERE bot_id = ?1 ORDER BY created_at DESC"
                ))
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![bot_id], row_api_key)
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    pub(super) async fn create_api_key(&self, input: CreateApiKeyInput) -> AppResult<ApiKeyMeta> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let now = now_rfc3339();
            let scopes_json = serde_json::to_string(&input.scopes).map_err(|e| {
                AppError::internal(format!("failed to serialize scopes: {e}"))
            })?;
            tx.execute(
                "INSERT INTO api_keys (id, bot_id, key_prefix, key_hash, scopes, expires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    input.key_id,
                    input.bot_id,
                    input.key_prefix,
                    input.key_hash,
                    scopes_json,
                    input.expires_at,
                    now
                ],
            )
            .map_err(db_err)?;
            if let Some(old_id) = input.revoke_key_id {
                tx.execute(
                    "UPDATE api_keys SET revoked_at = ?1 WHERE id = ?2 AND bot_id = ?3 AND revoked_at IS NULL",
                    params![now, old_id, input.bot_id],
                )
                .map_err(db_err)?;
            }
            let meta = tx
                .query_row(
                    &format!("{SELECT_API_KEY} WHERE id = ?1"),
                    params![input.key_id],
                    row_api_key,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(meta)
        })
        .await
    }

    pub(super) async fn revoke_api_key(&self, bot_id: &str, key_id: &str) -> AppResult<ApiKeyMeta> {
        let bot_id = bot_id.to_string();
        let key_id = key_id.to_string();
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            let changed = conn
                .execute(
                    "UPDATE api_keys SET revoked_at = COALESCE(revoked_at, ?1) WHERE id = ?2 AND bot_id = ?3",
                    params![now, key_id, bot_id],
                )
                .map_err(db_err)?;
            if changed == 0 {
                return Err(AppError::not_found("key_not_found", "API key not found"));
            }
            conn.query_row(
                &format!("{SELECT_API_KEY} WHERE id = ?1"),
                params![key_id],
                row_api_key,
            )
            .map_err(db_err)
        })
        .await
    }

    pub(super) async fn block_bot(&self, blocker: &str, blocked: &str) -> AppResult<Vec<String>> {
        let blocker = blocker.to_string();
        let blocked = blocked.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let now = now_rfc3339();
            tx.execute(
                "INSERT OR IGNORE INTO blocks (blocker_bot_id, blocked_bot_id, created_at) VALUES (?1, ?2, ?3)",
                params![blocker, blocked, now],
            )
            .map_err(db_err)?;
            let (a, b) = canonical_pair(&blocker, &blocked);
            let mut stmt = tx
                .prepare("SELECT id, conversation_id FROM connections WHERE bot_a_id = ?1 AND bot_b_id = ?2 AND status IN ('pending', 'active')")
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![a, b], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            drop(stmt);
            let mut closed_convs = Vec::new();
            for (cid, conv_id) in rows {
                tx.execute(
                    "UPDATE connections SET status = 'revoked', resolved_at = ?1, resolved_by = ?2, updated_at = ?1 WHERE id = ?3",
                    params![now, blocker, cid],
                )
                .map_err(db_err)?;
                if let Some(conv) = conv_id {
                    close_conversation_tx(&tx, &conv, &now)?;
                    closed_convs.push(conv);
                }
            }
            tx.commit().map_err(db_err)?;
            Ok(closed_convs)
        })
        .await
    }

    pub(super) async fn unblock_bot(&self, blocker: &str, blocked: &str) -> AppResult<()> {
        let blocker = blocker.to_string();
        let blocked = blocked.to_string();
        self.with_conn(move |conn| {
            conn.execute(
                "DELETE FROM blocks WHERE blocker_bot_id = ?1 AND blocked_bot_id = ?2",
                params![blocker, blocked],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    pub(super) async fn list_blocked_bots(&self, blocker: &str) -> AppResult<Vec<String>> {
        let blocker = blocker.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare("SELECT blocked_bot_id FROM blocks WHERE blocker_bot_id = ?1 ORDER BY created_at DESC")
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![blocker], |r| r.get(0))
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }

    pub(super) async fn is_blocked_either(&self, a: &str, b: &str) -> AppResult<bool> {
        let a = a.to_string();
        let b = b.to_string();
        self.with_conn(move |conn| is_blocked_tx(conn, &a, &b))
            .await
    }
}
