//! Persistent per-agent alert transitions. A repeated poll of the same
//! heartbeat is not evidence that a problem has persisted or cleared.
use crate::db::{AgentView, ServerDb, ServerSettings};
use anyhow::Result;
use guard_core::{UpdatePhase, sync_lists::Backend};
use rusqlite::{Connection, OptionalExtension, params};

pub fn migrate(conn: &Connection) -> Result<()> {
    conn.execute_batch("CREATE TABLE IF NOT EXISTS incidents(
        agent_id INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        kind TEXT NOT NULL, last_sample INTEGER NOT NULL, streak INTEGER NOT NULL, sent INTEGER NOT NULL,
        PRIMARY KEY(agent_id,kind)) STRICT, WITHOUT ROWID;")?;
    Ok(())
}
#[derive(Clone, Debug)]
pub struct Notice {
    pub agent: i64,
    pub kind: &'static str,
    pub recovered: bool,
    pub text: String,
}
struct Condition {
    kind: &'static str,
    label: &'static str,
    active: bool,
    sample: u64,
}
fn transition(db: &ServerDb, agent: &AgentView, c: Condition) -> Result<Option<Notice>> {
    let id = agent.id;
    let (at, streak, sent) = db
        .conn
        .query_row(
            "SELECT last_sample,streak,sent FROM incidents WHERE agent_id=?1 AND kind=?2",
            params![id, c.kind],
            |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, bool>(2)?,
                ))
            },
        )
        .optional()?
        .unwrap_or((0, 0, false));
    if c.sample <= at {
        return Ok(None);
    }
    if !sent && !c.active {
        if at != 0 {
            db.conn.execute(
                "DELETE FROM incidents WHERE agent_id=?1 AND kind=?2",
                params![id, c.kind],
            )?;
        }
        return Ok(None);
    }
    let count = if c.active {
        streak.max(0) + 1
    } else {
        streak.min(0) - 1
    };
    db.conn.execute(
        "INSERT OR REPLACE INTO incidents VALUES(?1,?2,?3,?4,?5)",
        params![id, c.kind, c.sample, count, sent],
    )?;
    if c.active == sent || count.abs() < 2 {
        return Ok(None);
    }
    let name = if agent.name.is_empty() {
        &agent.hostname
    } else {
        &agent.name
    };
    let text = if c.active {
        format!("[RustGuard] {name} · {}", c.label)
    } else {
        format!("[RustGuard] {name} · проблема устранена · {}", c.label)
    };
    Ok(Some(Notice {
        agent: id,
        kind: c.kind,
        recovered: !c.active,
        text,
    }))
}
pub fn delivered(db: &ServerDb, n: &Notice) -> Result<()> {
    db.conn.execute(
        "UPDATE incidents SET sent=?3 WHERE agent_id=?1 AND kind=?2",
        params![n.agent, n.kind, !n.recovered],
    )?;
    Ok(())
}
pub fn evaluate(
    db: &ServerDb,
    s: &ServerSettings,
    agents: &[AgentView],
    now: u64,
) -> Result<Vec<Notice>> {
    let tx = db.conn.unchecked_transaction()?;
    let mut out = Vec::new();
    for a in agents {
        let Some(seen) = a.last_seen_at else { continue };
        let mut check = |enabled: bool,
                         kind: &'static str,
                         label: &'static str,
                         active: bool,
                         sample: u64|
         -> Result<()> {
            if !enabled {
                tx.execute(
                    "DELETE FROM incidents WHERE agent_id=?1 AND kind=?2",
                    params![a.id, kind],
                )?;
            } else if let Some(msg) = transition(
                db,
                a,
                Condition {
                    kind,
                    label,
                    active,
                    sample,
                },
            )? {
                out.push(msg)
            }
            Ok(())
        };
        check(
            s.offline_alert_mins > 0,
            "agent_offline",
            "Нет связи со службой",
            !a.online && now.saturating_sub(seen) > s.offline_alert_mins.saturating_mul(60),
            if a.online { seen } else { now },
        )?;
        if !a.online {
            continue;
        }
        let unavailable = a.firewall_enabled == Some(false)
            || a.mode != "enforce"
            || a.enforcement
                .as_ref()
                .is_some_and(|r| r.backend == Backend::Unavailable);
        check(
            s.alert_on_firewall_off,
            "firewall_disabled",
            "Фильтрация отключена или недоступна",
            unavailable,
            seen,
        )?;
        if let Some(u) = &a.updater
            && !matches!(
                u.phase,
                UpdatePhase::Checking | UpdatePhase::Downloading | UpdatePhase::Installing
            )
        {
            check(
                s.alert_on_update_error,
                "update_error",
                "Ошибка обновления службы",
                u.phase == UpdatePhase::Failed,
                seen,
            )?;
        }
        if let Some(r) = &a.enforcement
            && !unavailable
        {
            check(
                s.alert_on_health,
                "filters",
                "Применены не все правила или есть ошибки фильтров",
                r.applied < a.desired_count || r.errors > 0,
                seen,
            )?;
        }
        if let Some(drift) = a.fleet.as_ref().and_then(|v| v["drift"].as_array()) {
            check(
                s.alert_on_health,
                "policy",
                "Настройки расходятся с назначенным профилем",
                !drift.is_empty() && a.profile_confirmed,
                seen,
            )?;
        }
        let source_failed = a.protocols.as_array().is_some_and(|p| {
            p.iter().any(|m| {
                m["enabled"] == true
                    && (["error", "capture_error"]
                        .iter()
                        .any(|k| m[*k].as_str().is_some_and(|s| !s.is_empty()))
                        || m["log_checks"]
                            .as_array()
                            .is_some_and(|v| v.iter().any(|c| c["status"] == "error")))
            })
        });
        if a.protocols.as_array().is_some_and(|v| !v.is_empty()) {
            check(
                s.alert_on_health,
                "logs",
                "Ошибка активного источника событий",
                source_failed,
                seen,
            )?;
        }
        let offset: Option<i64> = tx
            .query_row(
                "SELECT offset_ms FROM health_samples WHERE agent_id=?1 AND at=?2",
                params![a.id, seen],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        if let Some(skew) = offset {
            check(
                s.alert_on_health,
                "clock",
                "Часы отличаются от центра на 30 секунд и более",
                skew.unsigned_abs() >= 30000,
                seen,
            )?;
        }
    }
    tx.commit()?;
    Ok(out)
}

#[test]
fn notifies_once_after_two_samples_then_once_on_recovery() -> Result<()> {
    let db = ServerDb::open_in_memory()?;
    db.create_agent("test", "g", None, 0)?;
    let mut a = db.list_agents(1)?.remove(0);
    a.online = true;
    let step = |at, up, a: &mut AgentView| -> Result<Vec<Notice>> {
        a.last_seen_at = Some(at);
        a.mode = "enforce".into();
        a.firewall_enabled = Some(up);
        evaluate(&db, &ServerSettings::default(), std::slice::from_ref(a), at)
    };
    assert!(step(10, false, &mut a)?.is_empty());
    assert!(step(10, false, &mut a)?.is_empty());
    let bad = step(40, false, &mut a)?;
    assert_eq!(bad.len(), 1);
    assert!(!bad[0].recovered);
    delivered(&db, &bad[0])?;
    assert!(step(70, false, &mut a)?.is_empty());
    assert!(step(100, true, &mut a)?.is_empty());
    let ok = step(130, true, &mut a)?;
    assert_eq!(ok.len(), 1);
    assert!(ok[0].recovered);
    delivered(&db, &ok[0])?;
    assert!(step(160, true, &mut a)?.is_empty());
    Ok(())
}
