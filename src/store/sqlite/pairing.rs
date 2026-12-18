use rusqlite::{params, OptionalExtension, TransactionBehavior};

use crate::{
    error::{AppError, AppResult},
    models::{canonical_pair, is_expired, now_rfc3339, PairingRequestRecord, PairingTicketRecord},
    store::{
        ApprovePairingInput, ApprovePairingOutcome, ClaimPairingOutcome, CreatePairingRequestInput,
        CreatePairingTicketInput,
    },
};

use super::{row::*, SqliteStore};

impl SqliteStore {
    pub(super) async fn create_pairing_ticket(
        &self,
        input: CreatePairingTicketInput,
    ) -> AppResult<PairingTicketRecord> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let now = now_rfc3339();
            // Prune expired or used tickets so code hashes don't linger.
            tx.execute(
                "DELETE FROM pairing_tickets WHERE expires_at <= ?1 OR used_at IS NOT NULL",
                params![now],
            )
            .map_err(db_err)?;
            tx.execute(
                "INSERT INTO pairing_tickets (id, code_hash, issued_by_type, approver_bot_id, purpose, expires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    input.id,
                    input.code_hash,
                    input.issued_by_type,
                    input.approver_bot_id,
                    input.purpose,
                    input.expires_at,
                    now
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(fe, _)
                    if fe.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    AppError::conflict("code_collision", "ticket code collision; retry")
                }
                other => db_err(other),
            })?;
            let rec = tx
                .query_row(
                    "SELECT id, issued_by_type, approver_bot_id, purpose, expires_at, used_at, used_by_pairing_id, created_at
                     FROM pairing_tickets WHERE id = ?1",
                    params![input.id],
                    row_pairing_ticket,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(rec)
        })
        .await
    }

    pub(super) async fn create_pairing_request(
        &self,
        input: CreatePairingRequestInput,
    ) -> AppResult<PairingRequestRecord> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let now = now_rfc3339();
            // Prune expired pending requests so user_code can be cleanly reused later.
            expire_pending_pairings_tx(&tx, &now)?;
            ensure_bot_name_available_tx(&tx, &input.bot_type, &input.name)?;

            let (mut approver_bot_id, mut ticket_id) = (None, None);
            if let Some(ref code_hash) = input.ticket_code_hash {
                let found: Option<(String, Option<String>, String, Option<String>)> = tx
                    .query_row(
                        "SELECT id, approver_bot_id, expires_at, used_at FROM pairing_tickets WHERE code_hash = ?1",
                        params![code_hash],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()
                    .map_err(db_err)?;
                let Some((tid, abid, exp, used)) = found else {
                    return Err(AppError::unauthorized(
                        "invalid_pairing_ticket",
                        "pairing code is invalid or expired",
                    ));
                };
                if used.is_some() || is_expired(&exp) {
                    return Err(AppError::unauthorized(
                        "invalid_pairing_ticket",
                        "pairing code is invalid or expired",
                    ));
                }
                approver_bot_id = abid;
                ticket_id = Some(tid);
            }

            tx.execute(
                "DELETE FROM pairing_requests WHERE user_code = ?1 AND status IN ('expired', 'rejected', 'claimed')",
                params![input.user_code],
            )
            .map_err(db_err)?;
            tx.execute(
                "INSERT INTO pairing_requests (id, user_code, secret_hash, bot_type, name, description, public_key, approver_bot_id, ticket_id, status, expires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'pending', ?10, ?11)",
                params![
                    input.id,
                    input.user_code,
                    input.secret_hash,
                    input.bot_type,
                    input.name,
                    input.description,
                    input.public_key,
                    approver_bot_id,
                    ticket_id,
                    input.expires_at,
                    now
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(fe, _)
                    if fe.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    AppError::conflict("code_collision", "pairing code collision; retry")
                }
                other => db_err(other),
            })?;

            if let Some(ref tid) = ticket_id {
                let changed = tx
                    .execute(
                        "UPDATE pairing_tickets SET used_at = ?1, used_by_pairing_id = ?2
                         WHERE id = ?3 AND used_at IS NULL",
                        params![now, input.id, tid],
                    )
                    .map_err(db_err)?;
                if changed != 1 {
                    return Err(AppError::unauthorized(
                        "invalid_pairing_ticket",
                        "pairing code was already used",
                    ));
                }
            }

            let rec = tx
                .query_row(
                    &format!("{SELECT_PAIRING} WHERE id = ?1"),
                    params![input.id],
                    row_pairing,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(rec)
        })
        .await
    }

    pub(super) async fn get_pairing_request(
        &self,
        id: &str,
    ) -> AppResult<Option<PairingRequestRecord>> {
        let id = id.to_string();
        self.with_conn(move |conn| {
            let rec = conn
                .query_row(
                    &format!("{SELECT_PAIRING} WHERE id = ?1"),
                    params![id],
                    row_pairing,
                )
                .optional()
                .map_err(db_err)?;
            if let Some(r) = rec {
                return Ok(Some(expire_pairing_if_needed(conn, r)?));
            }
            Ok(None)
        })
        .await
    }

    pub(super) async fn find_pairing_by_code(
        &self,
        user_code: &str,
    ) -> AppResult<Option<PairingRequestRecord>> {
        let code = user_code.trim().to_string();
        self.with_conn(move |conn| {
            let rec = conn
                .query_row(
                    &format!("{SELECT_PAIRING} WHERE user_code = ?1"),
                    params![code],
                    row_pairing,
                )
                .optional()
                .map_err(db_err)?;
            if let Some(r) = rec {
                return Ok(Some(expire_pairing_if_needed(conn, r)?));
            }
            Ok(None)
        })
        .await
    }

    pub(super) async fn list_pending_pairing_requests(
        &self,
        approver_bot_id: Option<&str>,
    ) -> AppResult<Vec<PairingRequestRecord>> {
        let approver = approver_bot_id.map(str::to_string);
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            expire_pending_pairings_tx(conn, &now)?;
            let rows = if let Some(ref abid) = approver {
                let mut stmt = conn
                    .prepare(&format!(
                        "{SELECT_PAIRING} WHERE status = 'pending' AND approver_bot_id = ?1 ORDER BY created_at DESC LIMIT 100"
                    ))
                    .map_err(db_err)?;
                let v = stmt
                    .query_map(params![abid], row_pairing)
                    .map_err(db_err)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(db_err)?;
                v
            } else {
                let mut stmt = conn
                    .prepare(&format!(
                        "{SELECT_PAIRING} WHERE status = 'pending' ORDER BY created_at DESC LIMIT 100"
                    ))
                    .map_err(db_err)?;
                let v = stmt
                    .query_map([], row_pairing)
                    .map_err(db_err)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(db_err)?;
                v
            };
            Ok(rows)
        })
        .await
    }

    pub(super) async fn approve_pairing_request(
        &self,
        input: ApprovePairingInput,
    ) -> AppResult<ApprovePairingOutcome> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let mut rec = tx
                .query_row(
                    &format!("{SELECT_PAIRING} WHERE id = ?1"),
                    params![input.id],
                    row_pairing,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| {
                    AppError::not_found("pairing_not_found", "pairing request not found")
                })?;
            let now = now_rfc3339();
            if rec.status == "pending" && is_expired(&rec.expires_at) {
                tx.execute(
                    "UPDATE pairing_requests SET status = 'expired', resolved_at = ?1, resolved_by = 'system' WHERE id = ?2",
                    params![now, rec.id],
                )
                .map_err(db_err)?;
                tx.commit().map_err(db_err)?;
                return Err(AppError::conflict(
                    "pairing_expired",
                    "pairing request has expired",
                ));
            }
            if rec.status != "pending" {
                return Err(AppError::conflict(
                    "invalid_pairing_state",
                    format!("cannot approve pairing in status '{}'", rec.status),
                ));
            }
            ensure_bot_name_available_tx(&tx, &rec.bot_type, &rec.name)?;
            // Newly paired bots always receive role='member' (never 'approver').
            tx.execute(
                "INSERT INTO bots (id, bot_type, name, description, public_key, role, status, default_trust_level, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'member', 'active', ?6, ?7)",
                params![
                    input.bot_id,
                    rec.bot_type,
                    rec.name,
                    rec.description,
                    rec.public_key,
                    input.trust_level,
                    now
                ],
            )
            .map_err(db_err)?;

            let scopes_json = serde_json::to_string(&input.scopes)
                .map_err(|e| AppError::internal(format!("failed to serialize scopes: {e}")))?;

            let mut created_conn = None;
            let mut conn_id_opt = None;
            let mut conv_id_opt = None;
            if input.connect_to_approver {
                if let Some(ref main_id) = rec.approver_bot_id {
                    let main_active: Option<i64> = tx
                        .query_row(
                            "SELECT 1 FROM bots WHERE id = ?1 AND status = 'active' LIMIT 1",
                            params![main_id],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(db_err)?;
                    if main_active.is_some() {
                        let wrapped = input.wrapped_dek.as_ref().ok_or_else(|| {
                            AppError::internal("missing wrapped DEK for auto-connect")
                        })?;
                        let (canon_a, canon_b) = canonical_pair(main_id, &input.bot_id);
                        open_direct_conversation_tx(&tx, &input.new_conversation_id, &input.new_connection_id, wrapped, &canon_a, &canon_b, &now)?;
                        let (req_type, req_id) = if let Some(bid) = input.actor.strip_prefix("bot:") {
                            ("bot", bid)
                        } else {
                            ("admin", input.actor.as_str())
                        };
                        tx.execute(
                            "INSERT INTO connections (id, bot_a_id, bot_b_id, requested_by_type, requested_by_id, purpose, scopes, trust_level, status, approved_a_at, approved_b_at, conversation_id, expires_at, resolved_at, resolved_by, created_at, updated_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, 'paired via approver', ?6, ?7, 'active', ?8, ?8, ?9, ?8, ?8, ?10, ?8, ?8)",
                            params![
                                input.new_connection_id,
                                canon_a,
                                canon_b,
                                req_type,
                                req_id,
                                scopes_json,
                                input.trust_level,
                                now,
                                input.new_conversation_id,
                                input.actor
                            ],
                        )
                        .map_err(db_err)?;
                        created_conn = fetch_connection_tx(&tx, &input.new_connection_id)?;
                        conn_id_opt = Some(input.new_connection_id.clone());
                        conv_id_opt = Some(input.new_conversation_id.clone());
                    }
                }
            }

            tx.execute(
                "UPDATE pairing_requests
                 SET status = 'approved', trust_level = ?1, scopes = ?2, approved_bot_id = ?3, connection_id = ?4, conversation_id = ?5, resolved_at = ?6, resolved_by = ?7
                 WHERE id = ?8 AND status = 'pending'",
                params![
                    input.trust_level,
                    scopes_json,
                    input.bot_id,
                    conn_id_opt,
                    conv_id_opt,
                    now,
                    input.actor,
                    rec.id
                ],
            )
            .map_err(db_err)?;
            rec.status = "approved".to_string();
            rec.trust_level = Some(input.trust_level);
            rec.scopes = Some(input.scopes);
            rec.approved_bot_id = Some(input.bot_id.clone());
            rec.connection_id = conn_id_opt;
            rec.conversation_id = conv_id_opt;
            rec.resolved_at = Some(now);
            rec.resolved_by = Some(input.actor);
            let bot = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![input.bot_id],
                    row_bot,
                )
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(ApprovePairingOutcome {
                pairing: rec,
                bot,
                connection: created_conn,
            })
        })
        .await
    }

    pub(super) async fn reject_pairing_request(
        &self,
        id: &str,
        actor: &str,
    ) -> AppResult<PairingRequestRecord> {
        let id = id.to_string();
        let actor = actor.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let mut rec = tx
                .query_row(
                    &format!("{SELECT_PAIRING} WHERE id = ?1"),
                    params![id],
                    row_pairing,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| {
                    AppError::not_found("pairing_not_found", "pairing request not found")
                })?;
            let now = now_rfc3339();
            if rec.status == "pending" && is_expired(&rec.expires_at) {
                tx.execute(
                    "UPDATE pairing_requests SET status = 'expired', resolved_at = ?1, resolved_by = 'system' WHERE id = ?2",
                    params![now, rec.id],
                )
                .map_err(db_err)?;
                tx.commit().map_err(db_err)?;
                return Err(AppError::conflict(
                    "pairing_expired",
                    "pairing request has expired",
                ));
            }
            if rec.status != "pending" {
                return Err(AppError::conflict(
                    "invalid_pairing_state",
                    format!("cannot reject pairing in status '{}'", rec.status),
                ));
            }
            tx.execute(
                "UPDATE pairing_requests SET status = 'rejected', resolved_at = ?1, resolved_by = ?2 WHERE id = ?3",
                params![now, actor, rec.id],
            )
            .map_err(db_err)?;
            rec.status = "rejected".to_string();
            rec.resolved_at = Some(now);
            rec.resolved_by = Some(actor);
            tx.commit().map_err(db_err)?;
            Ok(rec)
        })
        .await
    }

    pub(super) async fn claim_pairing_request(
        &self,
        id: &str,
        key_id: &str,
        key_prefix: &str,
        key_hash: &str,
        scopes: &[String],
    ) -> AppResult<ClaimPairingOutcome> {
        let id = id.to_string();
        let key_id = key_id.to_string();
        let key_prefix = key_prefix.to_string();
        let key_hash = key_hash.to_string();
        let scopes = scopes.to_vec();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let mut rec = tx
                .query_row(
                    &format!("{SELECT_PAIRING} WHERE id = ?1"),
                    params![id],
                    row_pairing,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| {
                    AppError::not_found("pairing_not_found", "pairing request not found")
                })?;
            if rec.status == "claimed" {
                return Err(AppError::gone("pairing_already_claimed", "pairing credentials were already delivered once"));
            }
            if rec.status != "approved" {
                return Err(AppError::conflict(
                    "invalid_pairing_state",
                    format!("pairing is in status '{}'", rec.status),
                ));
            }
            let bot_id = rec
                .approved_bot_id
                .clone()
                .ok_or_else(|| AppError::internal("approved pairing missing bot_id"))?;
            let changed = tx
                .execute(
                    "UPDATE pairing_requests SET status = 'claimed' WHERE id = ?1 AND status = 'approved'",
                    params![rec.id],
                )
                .map_err(db_err)?;
            if changed != 1 {
                return Err(AppError::gone("pairing_already_claimed", "pairing credentials were already delivered once"));
            }
            let bot = tx
                .query_row(
                    &format!("{SELECT_BOT} WHERE id = ?1"),
                    params![bot_id],
                    row_bot,
                )
                .map_err(db_err)?;
            let issued_key_id = if bot.public_key.is_none() {
                let now = now_rfc3339();
                let scopes_json = serde_json::to_string(&scopes)
                    .map_err(|e| AppError::internal(format!("failed to serialize scopes: {e}")))?;
                tx.execute(
                    "INSERT INTO api_keys (id, bot_id, key_prefix, key_hash, scopes, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![key_id, bot.id, key_prefix, key_hash, scopes_json, now],
                )
                .map_err(db_err)?;
                Some(key_id)
            } else {
                None
            };
            rec.status = "claimed".to_string();
            tx.commit().map_err(db_err)?;
            Ok(ClaimPairingOutcome {
                pairing: rec,
                bot,
                key_id: issued_key_id,
            })
        })
        .await
    }
}
