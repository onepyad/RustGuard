//! Sliding health window. Only the centre's receive time sets freshness and retention.
use crate::db::{AgentView, ONLINE_WINDOW_SECS, ServerDb};
use anyhow::Result;
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};

const DAY: u64 = 86_400;

pub fn is_online(last: Option<u64>, interval: Option<u64>, now: u64) -> bool {
    last.is_some_and(|ts| {
        now.saturating_sub(ts) <= ONLINE_WINDOW_SECS.max(3 * interval.unwrap_or_default().min(3600))
    })
}

pub fn migrate(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS health_samples (
            agent_id INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
            at INTEGER NOT NULL,
            offset_ms INTEGER,
            rtt_ms INTEGER,
            network_ms INTEGER,
            successes INTEGER NOT NULL,
            failures INTEGER NOT NULL,
            consecutive INTEGER NOT NULL,
            sync_secs INTEGER NOT NULL,
            PRIMARY KEY(agent_id,at)
        ) STRICT, WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS health_by_time ON health_samples(at);",
    )?;
    Ok(())
}

#[derive(Default, Deserialize)]
struct Sample {
    clock_offset_ms: Option<i64>,
    rtt_ms: Option<u64>,
    network_ms: Option<u64>,
    successes: u64,
    failures: u64,
    consecutive_failures: u64,
    sync_secs: u64,
}

pub fn record(db: &ServerDb, agent_id: i64, received_ms: u64, health: &Value) -> Result<()> {
    if health.is_null() {
        return Ok(());
    }
    let sample = Sample::deserialize(health)?;
    anyhow::ensure!(
        (5..=3600).contains(&sample.sync_secs)
            && sample.consecutive_failures <= sample.failures
            && sample.successes <= i64::MAX as u64
            && sample.failures <= i64::MAX as u64,
        "invalid health counters"
    );
    let at = received_ms / 1000;
    // The sample describes a previous exchange. Do not interpret invalid timing as zero skew.
    let rtt = sample.rtt_ms.filter(|&n| n <= 300_000);
    let net = sample.network_ms.filter(|n| Some(*n) <= rtt);
    let offset = sample
        .clock_offset_ms
        .filter(|n| rtt.is_some() && n.unsigned_abs() <= 8_640_000_000_000_000);
    let tx = db.conn.unchecked_transaction()?;
    tx.execute(
        "DELETE FROM health_samples WHERE at < ?1",
        [at.saturating_sub(DAY)],
    )?;
    tx.execute(
        "INSERT INTO health_samples
        (agent_id,at,offset_ms,rtt_ms,network_ms,successes,failures,consecutive,sync_secs)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) ON CONFLICT(agent_id,at) DO UPDATE SET
        offset_ms=excluded.offset_ms,rtt_ms=excluded.rtt_ms,network_ms=excluded.network_ms,
        successes=excluded.successes,failures=excluded.failures,consecutive=excluded.consecutive,
        sync_secs=excluded.sync_secs",
        params![
            agent_id,
            at,
            offset,
            rtt,
            net,
            sample.successes,
            sample.failures,
            sample.consecutive_failures,
            sample.sync_secs
        ],
    )?;
    tx.commit()?;
    Ok(())
}

#[derive(Default)]
struct Window {
    last: Option<u64>,
    measured: Option<u64>,
    clock_at: Option<u64>,
    offset: Option<i64>,
    rtt: Option<u64>,
    network: Option<u64>,
    p95: Option<u64>,
    max_gap: Option<u64>,
    successes: Option<u64>,
    failures: Option<u64>,
    consecutive: Option<u64>,
    interval: Option<u64>,
    count: usize,
}

impl Window {
    fn read(db: &ServerDb, id: i64, now: u64) -> Result<Self> {
        let mut stmt = db.conn.prepare_cached(
            "SELECT at,offset_ms,rtt_ms,network_ms,successes,failures,consecutive,sync_secs
            FROM health_samples WHERE agent_id=?1 AND at BETWEEN ?2 AND ?3 ORDER BY at",
        )?;
        let mut rows = stmt.query(params![id, now.saturating_sub(DAY), now])?;
        let mut w = Window::default();
        let mut rtts = Vec::<u64>::new();
        while let Some(row) = rows.next()? {
            let at: u64 = row.get(0)?;
            if let Some(last) = w.last {
                w.max_gap = Some(w.max_gap.unwrap_or_default().max(at - last));
            }
            w.last = Some(at);
            if let Some(offset) = row.get::<_, Option<i64>>(1)? {
                w.offset = Some(offset);
                w.clock_at = Some(at);
            }
            if let Some(rtt) = row.get::<_, Option<u64>>(2)? {
                w.rtt = Some(rtt);
                w.network = row.get(3)?;
                w.measured = Some(at);
                rtts.push(rtt);
            }
            w.successes = row.get(4)?;
            w.failures = row.get(5)?;
            w.consecutive = row.get(6)?;
            w.interval = row.get(7)?;
        }
        w.count = rtts.len();
        if !rtts.is_empty() {
            let rank = (95 * rtts.len()).div_ceil(100) - 1;
            w.p95 = Some(*rtts.select_nth_unstable(rank).1);
        }
        Ok(w)
    }

    fn view(self, a: AgentView, now: u64) -> Value {
        let ttl = ONLINE_WINDOW_SECS.max(3 * self.interval.unwrap_or_default());
        let stale = |t: Option<u64>| t.is_none_or(|t| now.saturating_sub(t) > ttl);
        let online = a.online;
        let mut reasons = Vec::<String>::new();
        let mut critical = false;
        if !online {
            reasons.push(
                if a.last_seen_at.is_some() {
                    "Нет связи с агентом"
                } else {
                    "Агент ещё не подключался"
                }
                .into(),
            );
        }
        if self.last.is_none() {
            reasons.push(if crate::bg::is_newer_version(&a.agent_version, "0.5.9") {
                "Для замеров часов и задержки обновите агент до 0.5.9 или новее".into()
            } else {
                "Нет данных диагностики за сутки".into()
            });
        } else {
            if stale(self.measured) {
                reasons.push(
                    if self.measured.is_some() {
                        "Измерения задержки устарели"
                    } else {
                        "Ожидается измерение задержки"
                    }
                    .into(),
                );
            }
            if stale(self.clock_at) {
                reasons.push(
                    if self.clock_at.is_some() {
                        "Измерение времени устарело"
                    } else {
                        "Нет измерения сдвига часов"
                    }
                    .into(),
                );
            } else if let Some(ms) = self.offset.filter(|v| v.unsigned_abs() >= 30_000) {
                critical |= ms.unsigned_abs() >= 300_000;
                reasons.push(format!(
                    "Часы {} на {} с",
                    if ms > 0 {
                        "спешат"
                    } else {
                        "отстают"
                    },
                    ms.unsigned_abs() / 1000
                ));
            }
            if let Some(p) = self.p95.filter(|p| *p >= 2_000) {
                critical |= p >= 10_000;
                reasons.push(format!("Высокая задержка p95 за сутки ({p} мс)"));
            }
            if let Some(n) = self.consecutive.filter(|n| *n > 0) {
                reasons.push(format!(
                    "Связь восстановлена после ошибок — {n}. Ждём контрольный отчёт"
                ));
            }
        }
        if let Some(report) = &a.enforcement {
            if a.mode == "enforce" && report.applied < a.desired_count {
                critical = true;
                reasons.push(format!(
                    "Применено {} из {}",
                    report.applied, a.desired_count
                ));
            }
            if report.errors > 0 {
                reasons.push(format!("Ошибки применения — {}", report.errors));
            }
        }
        if a.firewall_enabled == Some(false) {
            critical = true;
            reasons.push("Блокировка трафика отключена".into());
        }
        if a.last_seen_at.is_some() && a.mode != "enforce" {
            reasons.push("Режим применения правил выключен".into());
        }
        if let Some(modules) = a.protocols.as_array() {
            let errors = modules
                .iter()
                .filter(|p| {
                    p["enabled"] == true
                        && (["error", "capture_error"]
                            .iter()
                            .any(|k| p[*k].as_str().is_some_and(|s| !s.trim().is_empty()))
                            || p["log_checks"]
                                .as_array()
                                .is_some_and(|v| v.iter().any(|c| c["status"] == "error")))
                })
                .count();
            if errors > 0 {
                reasons.push(format!("Ошибки активных источников — {errors}"));
            }
        }
        if a.updater
            .as_ref()
            .is_some_and(|u| u.phase == guard_core::UpdatePhase::Failed)
        {
            reasons.push("Сбой обновления службы".into());
        }
        if let Some(items) = a.fleet.as_ref().and_then(|v| v["drift"].as_array())
            && !items.is_empty()
            && a.profile_confirmed
        {
            reasons.push(format!("Расхождения с профилем — {}", items.len()));
        }
        if a.profile_id.is_some() && !a.profile_confirmed && a.last_seen_at.is_some() {
            reasons.push("Профиль ожидает подтверждения".into());
        }
        if a.mode == "enforce"
            && a.enforcement
                .as_ref()
                .is_some_and(|e| e.backend == guard_core::sync_lists::Backend::Unavailable)
        {
            critical = true;
            reasons.push("Механизм блокировки недоступен".into());
        }
        let priority = if !online
            || a.firewall_enabled == Some(false)
            || a.mode != "enforce"
            || a.enforcement
                .as_ref()
                .is_some_and(|e| e.backend == guard_core::sync_lists::Backend::Unavailable)
        {
            0
        } else if a
            .enforcement
            .as_ref()
            .is_some_and(|e| e.applied < a.desired_count || e.errors > 0)
        {
            1
        } else if a
            .updater
            .as_ref()
            .is_some_and(|u| u.phase == guard_core::UpdatePhase::Failed)
        {
            2
        } else if reasons.iter().any(|r| r.contains("источников")) {
            3
        } else {
            4
        };
        let status = if a.last_seen_at.is_none() {
            "unknown"
        } else if !online {
            "offline"
        } else if critical {
            "critical"
        } else if self.last.is_none() && reasons.len() == 1 {
            "unknown"
        } else if !reasons.is_empty() {
            "warning"
        } else {
            "ok"
        };
        json!({"id":a.id,"name":a.name,"hostname":a.hostname,"agent_version":a.agent_version,
            "group_name":a.group_name,"online":online,"last_seen_at":a.last_seen_at,"status":status,
            "priority":priority,"fleet":a.fleet,"enforcement":a.enforcement,"desired_count":a.desired_count,"mode":a.mode,
            "reasons":reasons,"measured_at":self.measured,"clock_measured_at":self.clock_at,
            "clock_offset_ms":self.offset,"rtt_ms":self.rtt,"network_ms":self.network,
            "p95_rtt_ms":self.p95,"max_gap_secs":self.max_gap,"samples_24h":self.count,
            "successes":self.successes,"failures":self.failures,"consecutive_failures":self.consecutive,
            "sync_secs":self.interval})
    }
}

pub fn snapshot(db: &ServerDb, now: u64) -> Result<Value> {
    let agents = db
        .list_agents(now)?
        .into_iter()
        .map(|a| {
            let id = a.id;
            let mut view = Window::read(db, id, now)?.view(a, now);
            view["time_sync"] = crate::time_sync::status(db, id, now)?;
            let task=&mut view["time_sync"];
            if let Some(start)=task["requested_at"].as_u64(){
                use rusqlite::OptionalExtension;
                let before:Option<i64>=db.conn.query_row("SELECT offset_ms FROM health_samples WHERE agent_id=?1 AND at<=?2 AND offset_ms IS NOT NULL ORDER BY at DESC LIMIT 1",params![id,start],|r|r.get(0)).optional()?;
                task["before_ms"]=json!(before);
                if task["phase"]=="done" && let Some(end)=task["finished_at"].as_u64(){
                    let mut stmt=db.conn.prepare("SELECT offset_ms FROM health_samples WHERE agent_id=?1 AND at>?2 AND offset_ms IS NOT NULL ORDER BY at ASC LIMIT 2")?;
                    let after=stmt.query_map(params![id,end],|r|r.get::<_,i64>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
                    task["verification"]=json!(if after.len()<2{if now.saturating_sub(end)>86400{"expired"}else{"measuring"}}
                        else if after.iter().all(|v|v.unsigned_abs()<=5000){"verified"}else{"remaining"});
                    task["after_ms"]=json!(after);
                }
            }
            Ok(view)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({"now":now,"agents":agents}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Result<(ServerDb, i64)> {
        let db = ServerDb::open_in_memory()?;
        let (a, _) = db.create_agent("test", "office", None, 0)?;
        db.conn.execute(
            "UPDATE agents SET last_seen_at=500, mode='enforce', firewall_enabled=1",
            [],
        )?;
        Ok((db, a.id))
    }
    fn sample(offset: i64, rtt: u64) -> Value {
        json!({"clock_offset_ms":offset,"sent_ms":u64::MAX,"rtt_ms":rtt,"network_ms":1,
            "successes":11,"failures":1,"consecutive_failures":0,"sync_secs":30})
    }
    #[test]
    fn percentile_gap_thresholds_and_staleness() -> Result<()> {
        let (db, id) = fixture()?;
        assert_eq!(snapshot(&db, 500)?["agents"][0]["status"], "unknown");
        for i in 1..=20 {
            record(&db, id, (200 + i * 10) * 1000, &sample(0, i * 10))?;
        }
        let a = &snapshot(&db, 500)?["agents"][0];
        assert_eq!(a["p95_rtt_ms"], 190);
        assert_eq!(a["max_gap_secs"], 10);
        assert_eq!(a["samples_24h"], 20);
        assert_eq!(a["status"], "ok");
        record(&db, id, 500_000, &sample(30_000, 20))?;
        let a = &snapshot(&db, 500)?["agents"][0];
        assert_eq!(a["status"], "warning");
        assert_eq!(a["max_gap_secs"], 100);
        assert_eq!(a["clock_measured_at"], 500);
        record(&db, id, 500_005, &sample(-610_000, 30))?;
        let a = &snapshot(&db, 500)?["agents"][0];
        assert_eq!(a["status"], "critical");
        assert_eq!(a["clock_offset_ms"], -610_000);
        assert_eq!(a["samples_24h"], 21);
        assert_eq!(snapshot(&db, 621)?["agents"][0]["status"], "offline");
        db.conn.execute("UPDATE agents SET last_seen_at=621", [])?;
        let a = &snapshot(&db, 621)?["agents"][0];
        assert_eq!(a["status"], "warning");
        assert_eq!(a["clock_measured_at"], 500);
        Ok(())
    }
    #[test]
    fn ignores_invalid_measurements_and_prunes_old_or_deleted_agents() -> Result<()> {
        let (db, id) = fixture()?;
        record(&db, id, 500_000, &sample(15, 100))?;
        let mut bad = sample(i64::MIN, u64::MAX);
        bad["consecutive_failures"] = 1.into();
        record(&db, id, 510_000, &bad)?;
        let a = &snapshot(&db, 510)?["agents"][0];
        assert_eq!(a["clock_measured_at"], 500);
        assert_eq!(a["rtt_ms"], 100);
        assert_eq!(a["status"], "warning");
        let count = || {
            db.conn
                .query_row("SELECT COUNT(*) FROM health_samples", [], |r| {
                    r.get::<_, usize>(0)
                })
        };
        assert_eq!(count()?, 2);
        record(&db, id, (DAY + 511) * 1000, &sample(0, 10_000))?;
        assert_eq!(count()?, 1);
        db.conn.execute("DELETE FROM agents", [])?;
        assert_eq!(count()?, 0);
        Ok(())
    }
    #[test]
    fn long_interval_and_protection_warnings() -> Result<()> {
        let (db, id) = fixture()?;
        let mut v = sample(0, 2_000);
        v["sync_secs"] = 3600.into();
        record(&db, id, 500_000, &v)?;
        let a = &snapshot(&db, 4000)?["agents"][0];
        assert_eq!(a["status"], "warning");
        assert_eq!(a["online"], true);
        let modules =
            json!([{"enabled":true,"capture_error":"offline"},{"enabled":false,"error":"ignored"}]);
        db.conn.execute(
            "UPDATE agents SET firewall_enabled=0, status_json=?1",
            [modules.to_string()],
        )?;
        record(&db, id, 500_000, &sample(0, 10))?;
        let a = &snapshot(&db, 500)?["agents"][0];
        assert_eq!(a["status"], "critical");
        assert_eq!(a["reasons"].as_array().unwrap().len(), 2);
        Ok(())
    }
}

#[test]
fn time_command_is_distinct_from_two_healthy_samples() -> Result<()> {
    for (after, expected) in [([-609000, -609100], "remaining"), ([0, 5], "verified")] {
        let db = ServerDb::open_in_memory()?;
        let a = db.create_agent("clock", "default", None, 0)?.0;
        let sample = |t, offset| {
            record(
                &db,
                a.id,
                t,
                &json!({"clock_offset_ms":offset,"rtt_ms":20,"sync_secs":30,"failures":0,"successes":10,"consecutive_failures":0}),
            )
        };
        sample(100000, -610000)?;
        crate::time_sync::exchange(&db, a.id, &json!({}), 101)?;
        crate::time_sync::queue(&db, Some(a.id), "tester", 110)?;
        let key = crate::time_sync::exchange(&db, a.id, &json!({}), 120)?.unwrap();
        crate::time_sync::exchange(&db, a.id, &json!({"job":key,"code":0,"phase":"done"}), 130)?;
        sample(160000, after[0])?;
        assert_eq!(
            snapshot(&db, 160)?["agents"][0]["time_sync"]["verification"],
            "measuring"
        );
        sample(190000, after[1])?;
        let t = &snapshot(&db, 190)?["agents"][0]["time_sync"];
        assert_eq!(t["before_ms"], -610000);
        assert_eq!(t["verification"], expected);
    }
    Ok(())
}
