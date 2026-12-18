use rusqlite::params;

use crate::{
    error::{AppError, AppResult},
    models::{now_rfc3339, AuditLogRecord, NewAuditLog},
};

use super::{row::*, SqliteStore};

impl SqliteStore {
    pub(super) async fn write_audit(&self, entry: NewAuditLog) -> AppResult<()> {
        self.with_conn(move |conn| {
            let now = now_rfc3339();
            let detail_str = entry
                .detail
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|e| AppError::internal(format!("failed to serialize audit detail: {e}")))?;
            conn.execute(
                "INSERT INTO audit_logs (actor_type, actor_id, action, target_type, target_id, detail, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    entry.actor_type,
                    entry.actor_id,
                    entry.action,
                    entry.target_type,
                    entry.target_id,
                    detail_str,
                    now
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    pub(super) async fn list_audit(&self, limit: i64) -> AppResult<Vec<AuditLogRecord>> {
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, actor_type, actor_id, action, target_type, target_id, detail, created_at
                     FROM audit_logs
                     ORDER BY seq DESC
                     LIMIT ?1",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![limit], |row| {
                    let detail_raw: Option<String> = row.get(6)?;
                    let detail = detail_raw.and_then(|s| serde_json::from_str(&s).ok());
                    Ok(AuditLogRecord {
                        seq: row.get(0)?,
                        actor_type: row.get(1)?,
                        actor_id: row.get(2)?,
                        action: row.get(3)?,
                        target_type: row.get(4)?,
                        target_id: row.get(5)?,
                        detail,
                        created_at: row.get(7)?,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows)
        })
        .await
    }
}
