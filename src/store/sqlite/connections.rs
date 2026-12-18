use rusqlite::{params, OptionalExtension, TransactionBehavior};

use crate::{
    crypto::WrappedDek,
    error::{AppError, AppResult},
    models::{now_rfc3339, trust_rank, ConnectionRecord},
    store::{ApproveOutcome, CreateConnectionInput},
};

use super::{row::*, SqliteStore};

impl SqliteStore {
    pub(super) async fn create_connection(
        &self,
        input: CreateConnectionInput,
    ) -> AppResult<ConnectionRecord> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            if is_blocked_tx(&tx, &input.bot_a_id, &input.bot_b_id)? {
                return Err(AppError::forbidden(
                    "bot_blocked",
                    "cannot create connection because one bot has blocked the other",
                ));
            }
            // Expire any stale pending connection for the same pair first.
            let existing = tx
                .query_row(
                    &format!("{SELECT_CONNECTION} WHERE bot_a_id = ?1 AND bot_b_id = ?2 AND status IN ('pending', 'active') LIMIT 1"),
                    params![input.bot_a_id, input.bot_b_id],
                    row_connection,
                )
                .optional()
                .map_err(db_err)?;
            if let Some(rec) = existing {
                let rec = expire_if_needed_tx(&tx, rec)?;
                if rec.status == "pending" || rec.status == "active" {
                    return Err(AppError::conflict(
                        "connection_exists",
                        format!("a {} connection already exists between these bots", rec.status),
                    ));
                }
            }

            let now = now_rfc3339();
            let approved_a = input.pre_approve_a.then(|| now.clone());
            let approved_b = input.pre_approve_b.then(|| now.clone());
            let scopes_json = serde_json::to_string(&input.scopes).map_err(|e| {
                AppError::internal(format!("failed to serialize scopes: {e}"))
            })?;
            tx.execute(
                "INSERT INTO connections (id, bot_a_id, bot_b_id, requested_by_type, requested_by_id, purpose, scopes, trust_level, status, approved_a_at, approved_b_at, expires_at, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, ?10, ?11, ?12, ?12)",
                params![
                    input.id,
                    input.bot_a_id,
                    input.bot_b_id,
                    input.requested_by_type,
                    input.requested_by_id,
                    input.purpose,
                    scopes_json,
                    input.trust_level,
                    approved_a,
                    approved_b,
                    input.expires_at,
                    now
                ],
            )
            .map_err(db_err)?;
            let created = fetch_connection_tx(&tx, &input.id)?
                .ok_or_else(|| AppError::internal("created connection missing"))?;
            tx.commit().map_err(db_err)?;
            Ok(created)
        })
        .await
    }

    pub(super) async fn get_connection(
        &self,
        conn_id: &str,
    ) -> AppResult<Option<ConnectionRecord>> {
        let conn_id = conn_id.to_string();
        self.with_conn(move |conn| match fetch_connection_tx(conn, &conn_id)? {
            Some(rec) => Ok(Some(expire_if_needed_tx(conn, rec)?)),
            None => Ok(None),
        })
        .await
    }

    pub(super) async fn list_connections_for_bot(
        &self,
        bot_id: &str,
        status: Option<&str>,
    ) -> AppResult<Vec<ConnectionRecord>> {
        let bot_id = bot_id.to_string();
        let status = status.map(str::to_string);
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "{SELECT_CONNECTION}
                     WHERE bot_a_id = ?1 OR bot_b_id = ?1 OR (requested_by_type = 'bot' AND requested_by_id = ?1)
                     ORDER BY updated_at DESC"
                ))
                .map_err(db_err)?;
            let raw = stmt
                .query_map(params![bot_id], row_connection)
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            drop(stmt);
            let mut out = Vec::with_capacity(raw.len());
            for rec in raw {
                let rec = expire_if_needed_tx(conn, rec)?;
                if let Some(ref st) = status {
                    if &rec.status != st {
                        continue;
                    }
                }
                out.push(rec);
            }
            Ok(out)
        })
        .await
    }

    pub(super) async fn approve_connection(
        &self,
        conn_id: &str,
        approver_bot_id: &str,
        new_conversation_id: &str,
        wrapped_dek: &WrappedDek,
    ) -> AppResult<ApproveOutcome> {
        let conn_id = conn_id.to_string();
        let approver = approver_bot_id.to_string();
        let new_conv_id = new_conversation_id.to_string();
        let wrapped = wrapped_dek.clone();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let rec = fetch_connection_tx(&tx, &conn_id)?
                .ok_or_else(|| AppError::not_found("connection_not_found", "connection not found"))?;
            let rec = expire_if_needed_tx(&tx, rec)?;

            let is_a = rec.bot_a_id == approver;
            let is_b = rec.bot_b_id == approver;
            if !is_a && !is_b {
                return Err(AppError::forbidden(
                    "not_connection_party",
                    "only participating bots can approve a connection",
                ));
            }
            if rec.status == "expired" {
                tx.commit().map_err(db_err)?;
                return Err(AppError::conflict(
                    "connection_expired",
                    "connection request has expired",
                ));
            }
            if rec.status != "pending" {
                return Err(AppError::conflict(
                    "invalid_connection_state",
                    format!("cannot approve connection in status '{}'", rec.status),
                ));
            }
            if is_blocked_tx(&tx, &rec.bot_a_id, &rec.bot_b_id)? {
                return Err(AppError::forbidden(
                    "bot_blocked",
                    "cannot approve connection because a block is active",
                ));
            }

            let now = now_rfc3339();
            if is_a && rec.approved_a_at.is_none() {
                tx.execute(
                    "UPDATE connections SET approved_a_at = ?1, updated_at = ?1 WHERE id = ?2",
                    params![now, rec.id],
                )
                .map_err(db_err)?;
            } else if is_b && rec.approved_b_at.is_none() {
                tx.execute(
                    "UPDATE connections SET approved_b_at = ?1, updated_at = ?1 WHERE id = ?2",
                    params![now, rec.id],
                )
                .map_err(db_err)?;
            }

            let after = fetch_connection_tx(&tx, &rec.id)?
                .ok_or_else(|| AppError::internal("connection disappeared"))?;
            let mut became_active = false;
            if after.approved_a_at.is_some() && after.approved_b_at.is_some() {
                open_direct_conversation_tx(&tx, &new_conv_id, &after.id, &wrapped, &after.bot_a_id, &after.bot_b_id, &now)?;
                tx.execute(
                    "UPDATE connections SET status = 'active', conversation_id = ?1, resolved_at = ?2, resolved_by = ?3, updated_at = ?2 WHERE id = ?4",
                    params![new_conv_id, now, approver, after.id],
                )
                .map_err(db_err)?;
                became_active = true;
            }
            let final_rec = fetch_connection_tx(&tx, &rec.id)?
                .ok_or_else(|| AppError::internal("connection disappeared"))?;
            tx.commit().map_err(db_err)?;
            Ok(ApproveOutcome {
                connection: final_rec,
                became_active,
            })
        })
        .await
    }

    pub(super) async fn force_approve_connection(
        &self,
        conn_id: &str,
        actor: &str,
        new_conversation_id: &str,
        wrapped_dek: &WrappedDek,
    ) -> AppResult<ConnectionRecord> {
        let conn_id = conn_id.to_string();
        let actor = actor.to_string();
        let new_conv_id = new_conversation_id.to_string();
        let wrapped = wrapped_dek.clone();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let rec = fetch_connection_tx(&tx, &conn_id)?.ok_or_else(|| {
                AppError::not_found("connection_not_found", "connection not found")
            })?;
            let rec = expire_if_needed_tx(&tx, rec)?;
            if rec.status == "expired" {
                tx.commit().map_err(db_err)?;
                return Err(AppError::conflict(
                    "connection_expired",
                    "connection request has expired",
                ));
            }
            if rec.status != "pending" {
                return Err(AppError::conflict(
                    "invalid_connection_state",
                    format!("cannot approve connection in status '{}'", rec.status),
                ));
            }
            for bid in [&rec.bot_a_id, &rec.bot_b_id] {
                let status: Option<String> = tx
                    .query_row("SELECT status FROM bots WHERE id = ?1", params![bid], |r| {
                        r.get(0)
                    })
                    .optional()
                    .map_err(db_err)?;
                if status.as_deref() != Some("active") {
                    return Err(AppError::conflict(
                        "bot_disabled",
                        "both participating bots must be active",
                    ));
                }
            }
            if is_blocked_tx(&tx, &rec.bot_a_id, &rec.bot_b_id)? {
                return Err(AppError::forbidden(
                    "bot_blocked",
                    "cannot approve connection because a block is active",
                ));
            }

            let now = now_rfc3339();
            open_direct_conversation_tx(
                &tx,
                &new_conv_id,
                &rec.id,
                &wrapped,
                &rec.bot_a_id,
                &rec.bot_b_id,
                &now,
            )?;
            tx.execute(
                "UPDATE connections
                 SET approved_a_at = COALESCE(approved_a_at, ?1),
                     approved_b_at = COALESCE(approved_b_at, ?1),
                     status = 'active',
                     conversation_id = ?2,
                     resolved_at = ?1,
                     resolved_by = ?3,
                     updated_at = ?1
                 WHERE id = ?4",
                params![now, new_conv_id, actor, rec.id],
            )
            .map_err(db_err)?;
            let final_rec = fetch_connection_tx(&tx, &rec.id)?
                .ok_or_else(|| AppError::internal("connection disappeared"))?;
            tx.commit().map_err(db_err)?;
            Ok(final_rec)
        })
        .await
    }

    pub(super) async fn reject_connection(
        &self,
        conn_id: &str,
        actor_bot_id: &str,
    ) -> AppResult<ConnectionRecord> {
        let conn_id = conn_id.to_string();
        let actor = actor_bot_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let rec = fetch_connection_tx(&tx, &conn_id)?
                .ok_or_else(|| AppError::not_found("connection_not_found", "connection not found"))?;
            let rec = expire_if_needed_tx(&tx, rec)?;
            if rec.bot_a_id != actor && rec.bot_b_id != actor {
                return Err(AppError::forbidden(
                    "not_connection_party",
                    "only participating bots can reject a connection",
                ));
            }
            if rec.status != "pending" {
                return Err(AppError::conflict(
                    "invalid_connection_state",
                    format!("cannot reject connection in status '{}'", rec.status),
                ));
            }
            let now = now_rfc3339();
            tx.execute(
                "UPDATE connections SET status = 'rejected', resolved_at = ?1, resolved_by = ?2, updated_at = ?1 WHERE id = ?3",
                params![now, actor, rec.id],
            )
            .map_err(db_err)?;
            let updated = fetch_connection_tx(&tx, &rec.id)?
                .ok_or_else(|| AppError::internal("connection disappeared"))?;
            tx.commit().map_err(db_err)?;
            Ok(updated)
        })
        .await
    }

    pub(super) async fn cancel_connection(
        &self,
        conn_id: &str,
        actor_type: &str,
        actor_id: &str,
    ) -> AppResult<ConnectionRecord> {
        let conn_id = conn_id.to_string();
        let actor_type = actor_type.to_string();
        let actor_id = actor_id.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let rec = fetch_connection_tx(&tx, &conn_id)?
                .ok_or_else(|| AppError::not_found("connection_not_found", "connection not found"))?;
            let rec = expire_if_needed_tx(&tx, rec)?;
            let is_requester =
                rec.requested_by_type == actor_type && rec.requested_by_id == actor_id;
            if !is_requester && actor_type != "admin" {
                return Err(AppError::forbidden(
                    "not_requester",
                    "only the requester can cancel a pending connection",
                ));
            }
            if rec.status != "pending" {
                return Err(AppError::conflict(
                    "invalid_connection_state",
                    format!("cannot cancel connection in status '{}'", rec.status),
                ));
            }
            let now = now_rfc3339();
            tx.execute(
                "UPDATE connections SET status = 'cancelled', resolved_at = ?1, resolved_by = ?2, updated_at = ?1 WHERE id = ?3",
                params![now, actor_id, rec.id],
            )
            .map_err(db_err)?;
            let updated = fetch_connection_tx(&tx, &rec.id)?
                .ok_or_else(|| AppError::internal("connection disappeared"))?;
            tx.commit().map_err(db_err)?;
            Ok(updated)
        })
        .await
    }

    pub(super) async fn revoke_connection(
        &self,
        conn_id: &str,
        actor_label: &str,
    ) -> AppResult<ConnectionRecord> {
        let conn_id = conn_id.to_string();
        let actor = actor_label.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let rec = fetch_connection_tx(&tx, &conn_id)?
                .ok_or_else(|| AppError::not_found("connection_not_found", "connection not found"))?;
            if rec.status != "active" && rec.status != "pending" {
                return Err(AppError::conflict(
                    "invalid_connection_state",
                    format!("cannot revoke connection in status '{}'", rec.status),
                ));
            }
            let now = now_rfc3339();
            tx.execute(
                "UPDATE connections SET status = 'revoked', resolved_at = ?1, resolved_by = ?2, updated_at = ?1 WHERE id = ?3",
                params![now, actor, rec.id],
            )
            .map_err(db_err)?;
            if let Some(conv_id) = &rec.conversation_id {
                tx.execute(
                    "UPDATE conversations SET status = 'closed', updated_at = ?1 WHERE id = ?2",
                    params![now, conv_id],
                )
                .map_err(db_err)?;
            }
            let updated = fetch_connection_tx(&tx, &rec.id)?
                .ok_or_else(|| AppError::internal("connection disappeared"))?;
            tx.commit().map_err(db_err)?;
            Ok(updated)
        })
        .await
    }

    pub(super) async fn update_connection_trust_level(
        &self,
        conn_id: &str,
        trust_level: &str,
        allow_raise_active: bool,
        actor_bot_id: Option<&str>,
    ) -> AppResult<ConnectionRecord> {
        let conn_id = conn_id.to_string();
        let trust_level = trust_level.to_string();
        let actor_bot = actor_bot_id.map(str::to_string);
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let rec = fetch_connection_tx(&tx, &conn_id)?
                .ok_or_else(|| AppError::not_found("connection_not_found", "connection not found"))?;
            let rec = expire_if_needed_tx(&tx, rec)?;
            if rec.status != "pending" && rec.status != "active" {
                return Err(AppError::conflict(
                    "invalid_connection_state",
                    format!("cannot update trust_level in status '{}'", rec.status),
                ));
            }
            if let Some(ref bot_id) = actor_bot {
                let is_a = rec.bot_a_id == *bot_id;
                let is_b = rec.bot_b_id == *bot_id;
                if !is_a && !is_b {
                    return Err(AppError::forbidden(
                        "not_connection_party",
                        "only participating bots or admin can change trust_level",
                    ));
                }
                let is_raise = trust_rank(&trust_level) > trust_rank(&rec.trust_level);
                if is_raise && !allow_raise_active {
                    return Err(AppError::forbidden(
                        "admin_required_to_raise_trust",
                        "bots may only lower trust_level; ask the admin to raise it or create a new connection",
                    ));
                }
            }
            let now = now_rfc3339();
            tx.execute(
                "UPDATE connections SET trust_level = ?1, updated_at = ?2 WHERE id = ?3",
                params![trust_level, now, rec.id],
            )
            .map_err(db_err)?;
            let updated = fetch_connection_tx(&tx, &rec.id)?
                .ok_or_else(|| AppError::internal("connection disappeared"))?;
            tx.commit().map_err(db_err)?;
            Ok(updated)
        })
        .await
    }

    pub(super) async fn list_pending_connections(&self) -> AppResult<Vec<ConnectionRecord>> {
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "{SELECT_CONNECTION} WHERE status = 'pending' ORDER BY created_at DESC LIMIT 100"
                ))
                .map_err(db_err)?;
            let raw = stmt
                .query_map([], row_connection)
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            drop(stmt);
            let mut out = Vec::new();
            for rec in raw {
                let rec = expire_if_needed_tx(conn, rec)?;
                if rec.status == "pending" {
                    out.push(rec);
                }
            }
            Ok(out)
        })
        .await
    }
}
