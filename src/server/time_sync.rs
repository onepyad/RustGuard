//! One outstanding Windows Time request per agent. Only the server clock sets expiry.
use crate::{crypto, db::ServerDb};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

const TTL: u64 = 15 * 60;

pub fn migrate(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS time_sync (
            agent_id INTEGER PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
            receipt TEXT, requested_at INTEGER, requested_by TEXT,
            phase TEXT NOT NULL DEFAULT 'idle', finished_at INTEGER, code INTEGER
        ) STRICT;",
    )?;
    Ok(())
}

/// A row exists only after the installed service explicitly advertised support.
/// Acknowledgements are bound to both the authenticated agent and its last job.
pub fn exchange(db: &ServerDb, id: i64, report: &Value, now: u64) -> Result<Option<String>> {
    if !report.is_object() {
        db.conn
            .execute("DELETE FROM time_sync WHERE agent_id=?1", [id])?;
        return Ok(None);
    }
    let tx = db.conn.unchecked_transaction()?;
    tx.execute("INSERT OR IGNORE INTO time_sync(agent_id) VALUES(?1)", [id])?;
    if let Some(job) = report["job"].as_str() {
        let code = report["code"].as_u64().and_then(|v| u32::try_from(v).ok());
        let phase = match (report["phase"].as_str(), code) {
            (Some("running"), None) => Some("running"),
            (Some("done"), Some(0)) => Some("done"),
            (Some("failed"), Some(1..)) => Some("failed"),
            _ => None,
        };
        if let Some(phase) = phase {
            tx.execute(
                "UPDATE time_sync SET phase=?3,code=?4,finished_at=?5
                 WHERE agent_id=?1 AND receipt=?2 AND phase IN ('sent','running')",
                params![id, job, phase, code, code.map(|_| now)],
            )?;
        }
    }
    // Redelivery recovers a dropped response. The service persists the receipt
    // before running the operation, including across service restarts.
    let job = tx
        .query_row(
            "UPDATE time_sync SET phase=CASE WHEN phase='queued' THEN 'sent' ELSE phase END
         WHERE agent_id=?1 AND requested_at+?2>?3 AND phase IN ('queued','sent','running')
         RETURNING receipt",
            params![id, TTL, now],
            |row| row.get(0),
        )
        .optional()?;
    tx.commit()?;
    Ok(job)
}

pub fn queue(db: &ServerDb, target: Option<i64>, user: &str, now: u64) -> Result<Value> {
    let tx = db.conn.unchecked_transaction()?;
    let (mut queued, mut pending, mut unsupported) = (0, 0, 0);
    let targets = tx
        .prepare(
            "SELECT a.id, t.agent_id IS NOT NULL FROM agents a
         LEFT JOIN time_sync t ON a.id=t.agent_id WHERE ?1 IS NULL OR a.id=?1",
        )?
        .query_map([target], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    anyhow::ensure!(
        target.is_none() || !targets.is_empty(),
        "Устройство не найдено"
    );
    for (id, capable) in targets {
        if !capable {
            unsupported += 1;
            continue;
        }
        let changed = tx.execute(
            "UPDATE time_sync SET phase='queued',receipt=?2,requested_at=?3,requested_by=?4,
             finished_at=NULL,code=NULL WHERE agent_id=?1 AND
             (phase NOT IN ('queued','sent','running') OR requested_at+?5<=?3)",
            params![id, crypto::random_hex(16), now, user, TTL],
        )?;
        if changed == 1 {
            queued += 1;
        } else {
            pending += 1;
        }
    }
    tx.commit()?;
    Ok(json!({"queued":queued,"pending":pending,"unsupported":unsupported}))
}

pub fn status(db: &ServerDb, id: i64, now: u64) -> Result<Value> {
    let mut stmt = db.conn.prepare_cached(
        "SELECT phase, requested_at, finished_at, code, requested_by FROM time_sync WHERE agent_id=?1",
    )?;
    Ok(stmt
        .query_row([id], |r| {
            let phase = r.get::<_, String>(0)?;
            let requested = r.get::<_, Option<u64>>(1)?;
            let expired = matches!(phase.as_str(), "queued" | "sent" | "running")
                && requested.is_some_and(|at| now >= at.saturating_add(TTL));
            Ok(json!({
                "phase": if expired { "expired" } else { &phase },
                "requested_at":requested,
                "finished_at":r.get::<_,Option<u64>>(2)?,
                "code":r.get::<_,Option<u32>>(3)?,
                "requested_by":r.get::<_,Option<String>>(4)?
            }))
        })
        .optional()?
        .unwrap_or(Value::Null))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targeting_replay_receipts_and_expiry() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let a = db.create_agent("a", "g", None, 0)?.0.id;
        let b = db.create_agent("b", "g", None, 0)?.0.id;
        let legacy = db.create_agent("old", "g", None, 0)?.0.id;
        assert!(queue(&db, Some(1234), "test", 10).is_err());
        for id in [a, b] {
            assert!(exchange(&db, id, &json!({}), 5)?.is_none());
        }
        assert!(status(&db, legacy, 5)?.is_null());
        assert_eq!(queue(&db, Some(a), "test", 10)?["queued"], 1);
        assert!(exchange(&db, b, &json!({}), 11)?.is_none());
        let ja = exchange(&db, a, &json!({}), 11)?.unwrap();
        assert_eq!(
            queue(&db, None, "all", 12)?,
            json!({"queued":1,"pending":1,"unsupported":1})
        );
        assert_eq!(exchange(&db, a, &json!({}), 13)?.unwrap(), ja);
        let jb = exchange(&db, b, &json!({}), 13)?.unwrap();
        assert_ne!(ja, jb);
        let ok = json!({"job":ja,"phase":"done","code":0});
        assert_eq!(exchange(&db, b, &ok, 14)?.unwrap(), jb);
        assert_eq!(status(&db, b, 14)?["phase"], "sent");
        assert!(exchange(&db, a, &ok, 15)?.is_none());
        assert_eq!(status(&db, a, 15)?["requested_by"], "test");
        assert_eq!(status(&db, a, 15)?["phase"], "done");
        assert!(exchange(&db, a, &ok, 16)?.is_none());
        assert_eq!(status(&db, a, 16)?["finished_at"], 15);
        assert_eq!(status(&db, b, 12 + TTL)?["phase"], "expired");
        assert!(exchange(&db, b, &json!({}), 12 + TTL)?.is_none());
        assert_eq!(queue(&db, Some(b), "test", 13 + TTL)?["queued"], 1);
        let next = exchange(&db, b, &json!({"phase":"done","job":jb,"code":0}), 14 + TTL)?.unwrap();
        assert_ne!(next, jb);
        exchange(&db, b, &json!({"phase":"running","job":next}), 15 + TTL)?;
        assert_eq!(status(&db, b, 15 + TTL)?["phase"], "running");
        exchange(
            &db,
            b,
            &json!({"phase":"failed","job":next,"code":1058}),
            16 + TTL,
        )?;
        assert_eq!(status(&db, b, 16 + TTL)?["code"], 1058);
        db.rotate_agent_token(b, 17 + TTL)?;
        assert!(status(&db, b, 17 + TTL)?.is_null());
        db.delete_agent(a)?;
        assert!(status(&db, a, 17 + TTL)?.is_null());
        Ok(())
    }
}
