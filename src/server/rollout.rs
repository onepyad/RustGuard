//! Staged, durable delivery of the existing opaque update receipts. No download
//! location or command is supplied to Windows. Only running agents can confirm.
use crate::{
    bg, crypto,
    db::{AgentView, ServerDb},
};
use anyhow::{Context, Result, ensure};
use guard_core::{UpdatePhase, sync_lists::Backend};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

pub fn migrate(conn: &Connection) -> Result<()> {
    conn.execute_batch("CREATE TABLE IF NOT EXISTS rollout(
        slot INTEGER PRIMARY KEY CHECK(slot=1), target TEXT NOT NULL, pilot INTEGER NOT NULL,
        started INTEGER NOT NULL, changed INTEGER NOT NULL, phase TEXT NOT NULL) STRICT;
        CREATE TABLE IF NOT EXISTS rollout_targets(
        agent_id INTEGER PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
        state TEXT NOT NULL, receipt TEXT, sent INTEGER, checked INTEGER,
        confirmations INTEGER NOT NULL DEFAULT 0, note TEXT) STRICT;
        CREATE TRIGGER IF NOT EXISTS cancel_stage_on_rotation AFTER UPDATE OF token_hash ON agents
        WHEN OLD.token_hash IS NOT NEW.token_hash BEGIN
           UPDATE rollout_targets SET state='failed',note='Ключ заменён' WHERE agent_id=NEW.id AND state IN ('waiting','sent');
        END;")?;
    Ok(())
}

pub fn active(db: &ServerDb) -> Result<bool> {
    Ok(db.conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM rollout WHERE phase IN ('pilot','rest'))",
        [],
        |r| r.get(0),
    )?)
}
pub fn hold(tx: &Connection, id: i64, now: u64) -> Result<bool> {
    Ok(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM rollout r JOIN rollout_targets t WHERE t.agent_id=?1
        AND t.state='waiting' AND r.phase='pilot' AND r.started>=?2)",
        params![id, now.saturating_sub(1800)],
        |r| r.get(0),
    )?)
}
fn queue(tx: &Connection, id: i64, now: u64) -> Result<()> {
    let key = crypto::random_hex(16);
    tx.execute(
        "INSERT INTO pending_updates(agent_id,receipt,requested_at) VALUES(?1,?2,?3)",
        params![id, key, now],
    )?;
    tx.execute(
        "UPDATE rollout_targets SET state='sent',receipt=?1,sent=?2 WHERE agent_id=?3",
        params![key, now, id],
    )?;
    Ok(())
}
pub fn begin(db: &ServerDb, pilot: i64, target: &str, now: u64) -> Result<Value> {
    let target = target.strip_prefix('v').unwrap_or(target);
    ensure!(
        target.len() <= 32
            && target.split('.').count() == 3
            && target.split('.').all(|v| v.parse::<u32>().is_ok()),
        "Укажите версию x.y.z"
    );
    let tx = db.conn.unchecked_transaction()?;
    ensure!(!active(db)?, "Дождитесь окончания предыдущего обновления");
    let all = db.list_agents(now)?;
    let first = all
        .iter()
        .find(|a| a.id == pilot)
        .context("Пилотный сервер не найден")?;
    ensure!(
        first.online
            && first.updater.is_some()
            && !bg::is_newer_version(target, &first.agent_version),
        "Выберите доступный агент с поддержкой обновлений"
    );
    ensure!(
        all.iter().all(|a| a.update_requested_at.is_none()),
        "Есть незавершённые команды обновления"
    );
    tx.execute("DELETE FROM rollout_targets", [])?;
    tx.execute(
        "INSERT OR REPLACE INTO rollout VALUES(1,?1,?2,?3,?3,'pilot')",
        params![target, pilot, now],
    )?;
    for a in &all {
        let state = if a.updater.is_none() {
            "legacy"
        } else if a.id != pilot
            && (a.agent_version == target || bg::is_newer_version(target, &a.agent_version))
        {
            "current"
        } else {
            "waiting"
        };
        tx.execute(
            "INSERT INTO rollout_targets(agent_id,state) VALUES(?1,?2)",
            params![a.id, state],
        )?;
    }
    queue(&tx, pilot, now)?;
    tx.commit()?;
    status(db)
}

fn ready(a: &AgentView) -> bool {
    a.online
        && a.mode == "enforce"
        && a.firewall_enabled != Some(false)
        && a.enforcement.as_ref().is_some_and(|r| {
            matches!(r.backend, Backend::Wfp | Backend::Firewall)
                && r.applied == a.desired_count
                && r.errors == 0
        })
        && (a.profile_id.is_none() || a.profile_confirmed)
        && a.protocols.as_array().is_some_and(|modules| {
            let mut enabled = modules.iter().filter(|v| v["enabled"] == true).peekable();
            enabled.peek().is_some()
                && enabled.all(|v| {
                    v["running"] != false
                        && ["error", "capture_error"]
                            .iter()
                            .all(|k| v[*k].as_str().is_none_or(str::is_empty))
                        && v["log_checks"]
                            .as_array()
                            .is_none_or(|checks| checks.iter().all(|c| c["status"] != "error"))
                })
        })
}

pub fn tick(db: &ServerDb, now: u64) -> Result<()> {
    if !active(db)? {
        return Ok(());
    }
    let tx = db.conn.unchecked_transaction()?;
    let (version, pilot, phase, changed): (String, i64, String, u64) = tx.query_row(
        "SELECT target,pilot,phase,changed FROM rollout WHERE slot=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let agents = db.list_agents(now)?;
    for a in &agents {
        let row=tx.query_row("SELECT receipt,sent,checked,confirmations FROM rollout_targets WHERE agent_id=?1 AND state='sent'",[a.id],
            |r|Ok((r.get::<_,String>(0)?,r.get::<_,u64>(1)?,r.get::<_,Option<u64>>(2)?,r.get::<_,u32>(3)?))).optional()?;
        let Some((receipt, sent, last, count)) = row else {
            continue;
        };
        let report = a
            .updater
            .as_ref()
            .filter(|u| u.job.as_ref() == Some(&receipt));
        let failure = report.filter(|r| r.phase == UpdatePhase::Failed);
        if now.saturating_sub(sent) > 1800 || failure.is_some() {
            let note = failure
                .map(|r| r.error.as_deref().unwrap_or("Сбой установки"))
                .unwrap_or("Нет двух подтверждений за 30 минут");
            tx.execute(
                "UPDATE rollout_targets SET state='failed',note=?1 WHERE agent_id=?2",
                params![note, a.id],
            )?;
            tx.execute(
                "DELETE FROM pending_updates WHERE agent_id=?1 AND receipt=?2",
                params![a.id, receipt],
            )?;
            continue;
        }
        let Some(seen) = a
            .last_seen_at
            .filter(|&t| t > sent && last.is_none_or(|l| t >= l + 5))
        else {
            continue;
        };
        let running = a.agent_version == version
            && report
                .is_some_and(|r| matches!(r.phase, UpdatePhase::Updated | UpdatePhase::Current));
        let healthy = running && ready(a);
        let n = if healthy { count + 1 } else { 0 };
        let note = if !running {
            "Ожидаем запуск нужной версии"
        } else if !healthy {
            "Проверка службы, профиля и фильтров"
        } else if n < 2 {
            "Ожидаем второй отчёт"
        } else {
            "Защита подтверждена"
        };
        tx.execute("UPDATE rollout_targets SET checked=?1,confirmations=?2,state=?3,note=?4 WHERE agent_id=?5",
            params![seen,n,if n>=2{"confirmed"}else{"sent"},note,a.id])?;
    }
    if phase == "pilot" {
        let state = tx
            .query_row(
                "SELECT state FROM rollout_targets WHERE agent_id=?1",
                [pilot],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        if state.as_deref() == Some("confirmed") {
            for a in &agents {
                let pending:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM rollout_targets WHERE state='waiting' AND agent_id=?1)",[a.id],|r|r.get(0))?;
                if !pending {
                    continue;
                }
                if a.agent_version == version || bg::is_newer_version(&version, &a.agent_version) {
                    tx.execute(
                        "UPDATE rollout_targets SET state='current' WHERE agent_id=?1",
                        [a.id],
                    )?;
                } else {
                    queue(&tx, a.id, now)?;
                }
            }
            tx.execute("UPDATE rollout SET phase='rest',changed=?1", [now])?;
            db.record_admin(
                "system",
                "rollout/approved",
                200,
                "Пилот подтвердил защиту дважды",
                now,
            )?;
        } else if state.as_deref() != Some("sent") || now.saturating_sub(changed) > 1800 {
            tx.execute("UPDATE rollout SET phase='stopped',changed=?1", [now])?;
            tx.execute(
                "UPDATE rollout_targets SET state='cancelled' WHERE state='waiting'",
                [],
            )?;
        }
    }
    tx.execute("UPDATE rollout SET phase=CASE WHEN EXISTS(SELECT 1 FROM rollout_targets WHERE state='failed')
       THEN 'partial' ELSE 'done' END,changed=?1 WHERE phase='rest' AND NOT EXISTS(SELECT 1 FROM rollout_targets WHERE state IN ('sent','waiting'))",[now])?;
    tx.commit()?;
    Ok(())
}

pub fn cancel(db: &ServerDb, now: u64) -> Result<Value> {
    let tx = db.conn.unchecked_transaction()?;
    ensure!(active(db)?, "Нет активного обновления");
    tx.execute("DELETE FROM pending_updates WHERE receipt IN (SELECT receipt FROM rollout_targets WHERE state='sent')",[])?;
    tx.execute("UPDATE rollout SET phase='cancelled',changed=?1", [now])?;
    tx.execute(
        "UPDATE rollout_targets SET state='cancelled' WHERE state IN ('waiting','sent')",
        [],
    )?;
    tx.commit()?;
    status(db)
}

pub fn status(db: &ServerDb) -> Result<Value> {
    let mut data=db.conn.query_row("SELECT target,pilot,started,changed,phase FROM rollout",[],|r|Ok(json!({
        "target":r.get::<_,String>(0)?,"pilot":r.get::<_,i64>(1)?,"started":r.get::<_,u64>(2)?,"changed":r.get::<_,u64>(3)?,"phase":r.get::<_,String>(4)?
    }))).optional()?.unwrap_or_else(||json!({"phase":"idle"}));
    let mut s=db.conn.prepare("SELECT t.agent_id,a.name,a.hostname,a.agent_version,t.state,t.confirmations,t.note FROM rollout_targets t JOIN agents a ON a.id=t.agent_id ORDER BY t.agent_id")?;
    let targets=s.query_map([],|r|Ok(json!({"id":r.get::<_,i64>(0)?,"name":r.get::<_,String>(1)?,"hostname":r.get::<_,String>(2)?,
        "version":r.get::<_,String>(3)?,"state":r.get::<_,String>(4)?,"confirmations":r.get::<_,u64>(5)?,"note":r.get::<_,Option<String>>(6)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
    data["targets"] = json!(targets);
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn seed() -> Result<ServerDb> {
        let db = ServerDb::open_in_memory()?;
        for name in ["pilot", "peer"] {
            let (a, _) = db.create_agent(name, "default", None, 1)?;
            db.conn.execute("UPDATE agents SET last_seen_at=90,agent_version='0.5.11',mode='enforce',status_json=?1 WHERE id=?2",
                params![json!({"updater":guard_core::UpdateReport::default()}).to_string(),a.id])?;
        }
        begin(&db, 1, "0.5.12", 100)?;
        assert!(hold(&db.conn, 2, 100)?);
        assert!(db.get_agent(2, 100)?.unwrap().update_requested_at.is_none());
        Ok(db)
    }
    fn report(db: &ServerDb, now: u64, applied: u64, failed: bool) -> Result<()> {
        let job: String = db.conn.query_row(
            "SELECT receipt FROM rollout_targets WHERE agent_id=1",
            [],
            |r| r.get(0),
        )?;
        let u = guard_core::UpdateReport {
            job: Some(job),
            phase: if failed {
                UpdatePhase::Failed
            } else {
                UpdatePhase::Updated
            },
            target: Some("0.5.12".into()),
            ..Default::default()
        };
        let status = json!({"updater":u,"enforcement":{"backend":"wfp","applied":applied,"errors":0},"protocols":[{"enabled":true,"running":true}]});
        db.conn.execute("UPDATE agents SET agent_version='0.5.12',desired_count=2,last_seen_at=?1,status_json=?2 WHERE id=1",params![now,status.to_string()])?;
        db.conn
            .execute("DELETE FROM pending_updates WHERE agent_id=1", [])?;
        tick(db, now)
    }
    #[test]
    fn rollout_requires_two_distinct_healthy_reports_and_stops_on_fault() -> Result<()> {
        let db = seed()?;
        report(&db, 101, 2, false)?;
        tick(&db, 110)?;
        assert_eq!(status(&db)?["phase"], "pilot");
        report(&db, 131, 1, false)?;
        report(&db, 161, 2, false)?;
        assert!(hold(&db.conn, 2, 161)?);
        report(&db, 191, 2, false)?;
        assert_eq!(status(&db)?["phase"], "rest");
        assert_eq!(
            db.get_agent(2, 195)?.unwrap().update_requested_at,
            Some(191)
        );
        cancel(&db, 200)?;
        assert!(db.get_agent(2, 201)?.unwrap().update_requested_at.is_none());
        let db = seed()?;
        report(&db, 130, 0, true)?;
        assert_eq!(status(&db)?["phase"], "stopped");
        assert!(db.get_agent(2, 131)?.unwrap().update_requested_at.is_none());
        let db = seed()?;
        tick(&db, 1901)?;
        assert_eq!(status(&db)?["phase"], "stopped");
        Ok(())
    }
}
