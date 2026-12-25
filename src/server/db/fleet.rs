//! Targeted IP checks. The reporting device never receives the sender or the other answers.
use super::*;
use guard_core::sync_lists::Probe;
use serde_json::{Value, json};

pub(super) fn migrate(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS ip_checks(
        agent_id INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        job TEXT NOT NULL, address TEXT NOT NULL, requested INTEGER NOT NULL,
        received INTEGER, state TEXT, via TEXT, revision INTEGER, PRIMARY KEY(agent_id,job)
    ) WITHOUT ROWID, STRICT;
    CREATE INDEX IF NOT EXISTS check_jobs ON ip_checks(job);
    CREATE INDEX IF NOT EXISTS check_request ON ip_checks(requested);",
    )?;
    Ok(())
}

pub(super) fn record_report(
    tx: &Connection,
    agent: &AgentAuthRow,
    req: &AgentSyncRequest,
    now: u64,
) -> Result<Value> {
    let Some(f) = &req.fleet else {
        return Ok(Value::Null);
    };
    if let Some(p) = &f.probe
        && matches!(
            p.state.as_str(),
            "applied" | "trusted" | "absent" | "observe" | "error" | "paused" | "disabled"
        )
    {
        tx.execute(
            "UPDATE ip_checks SET received=?1,state=?2,via=?3,revision=?4
            WHERE agent_id=?5 AND job=?6 AND address=?7 AND received IS NULL AND requested>=?8",
            params![
                now,
                p.state,
                p.via.as_deref().map(|s| truncate(s, 70)),
                p.revision,
                agent.id,
                p.id,
                p.ip.to_string(),
                now.saturating_sub(300)
            ],
        )?;
    }
    let drift = match agent.profile_id {
        Some(id) => history::effective(tx, id, agent.id)?
            .map(|p| deviations(&p, &req.mode, &req.protocols, &f.effective)),
        None => None,
    };
    Ok(json!({
        "drift":drift,"revision":req.lists_revision,"last_change":f.last_change,
        "filter_latency":f.filter_latency,
        "start_times":f.start_times,
        "transfer_bytes":f.transfer_bytes,"transfer_kind":truncate(&f.transfer_kind,24),
        "time_source":f.time_source.as_deref().map(|s|truncate(s,160)),
        "last_time_sync":f.last_time_sync.as_deref().map(|s|truncate(s,96)),
        "downloading":f.page.is_some()
    }))
}

pub(super) fn reply(tx: &Connection, agent: &AgentAuthRow, now: u64) -> Result<FleetReply> {
    let probe = tx
        .query_row(
            "SELECT job,address FROM ip_checks WHERE agent_id=?1 AND received IS NULL
        AND requested>=?2 ORDER BY requested LIMIT 1",
            params![agent.id, now.saturating_sub(300)],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?
        .and_then(|(id, addr)| {
            Some(Probe {
                id,
                ip: addr.parse().ok()?,
            })
        });
    let mut stmt = tx.prepare(
        "SELECT address,MAX(expires) FROM global_lists WHERE reason='pause'
        AND scope IN ('global',?1) AND expires>?2 GROUP BY address",
    )?;
    let mut pauses = BTreeMap::new();
    for row in stmt.query_map(params![agent.group_name, now], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, u64>(1)?))
    })? {
        let (addr, end) = row?;
        pauses.insert(addr.parse()?, end);
    }
    Ok(FleetReply {
        pauses,
        probe,
        ..Default::default()
    })
}

impl ServerDb {
    pub fn start_check(&self, ip: IpAddr, now: u64) -> Result<Value> {
        let ip = normalize(ip);
        ensure!(
            !ip.is_unspecified() && !ip.is_multicast(),
            "Укажите адрес узла"
        );
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM ip_checks WHERE requested<?1",
            [now.saturating_sub(86400)],
        )?;
        let previous=tx.query_row("SELECT job FROM ip_checks WHERE address=?1 AND requested>=?2 ORDER BY requested DESC LIMIT 1",
             params![ip.to_string(),now.saturating_sub(10)],|r|r.get::<_,String>(0)).optional()?;
        let job = if let Some(id) = previous {
            id
        } else {
            let active:i64=tx.query_row("SELECT COUNT(DISTINCT job) FROM ip_checks i JOIN agents a ON a.id=i.agent_id WHERE received IS NULL AND requested>=?1 AND json_type(a.status_json,'$.fleet')='object'",[now.saturating_sub(300)],|r|r.get(0))?;
            ensure!(active < 10, "Дождитесь завершения активных проверок");
            let id = crypto::random_hex(16);
            tx.execute("INSERT INTO ip_checks(agent_id,job,address,requested) SELECT id,?1,?2,?3 FROM agents",params![id,ip.to_string(),now])?;
            id
        };
        tx.commit()?;
        self.check_results(&job, now)
    }
    pub fn check_results(&self, job: &str, now: u64) -> Result<Value> {
        let (ip, at): (String, u64) = self
            .conn
            .query_row(
                "SELECT address,requested FROM ip_checks WHERE job=?1 LIMIT 1",
                [job],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .context("Проверка не найдена")?;
        let sources = self.list_sources(&ip, now)?;
        let mut grants = self.conn.prepare(
            "SELECT id,allow,address,scope,expires,source,comment,created_at FROM global_lists
                WHERE allow=1 AND rg_covers(address,?1) AND (expires IS NULL OR expires>?2)",
        )?;
        let allow = grants
            .query_map(params![ip, now], map_list_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut rows = Vec::new();
        let mut waiting = false;
        for a in self.list_agents(now)? {
            let r=self.conn.query_row("SELECT received,state,via,revision FROM ip_checks WHERE agent_id=?1 AND job=?2",params![a.id,job],
                |r|Ok((r.get::<_,Option<u64>>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<u64>>(3)?))).optional()?;
            let Some((at_recv, state, via, rev)) = r else {
                continue;
            };
            let state = state.as_deref().unwrap_or_else(|| {
                if a.fleet.is_none() {
                    "legacy"
                } else if now > at + 300 {
                    "expired"
                } else {
                    waiting = true;
                    if a.online { "waiting" } else { "offline" }
                }
            });
            let previous = if at_recv.is_none() {
                self.conn.query_row("SELECT received,state FROM ip_checks WHERE agent_id=?1 AND address=?2 AND received IS NOT NULL AND received<?3
                    ORDER BY received DESC LIMIT 1",params![a.id,ip,at],|r|Ok(json!({"at":r.get::<_,u64>(0)?,"state":r.get::<_,String>(1)?}))).optional()?
            } else {
                None
            };
            let in_group = |r: &&GlobalListItem| r.scope == "global" || r.scope == a.group_name;
            let expected = if allow.iter().filter(in_group).any(|r| r.expires.is_none()) {
                "trusted"
            } else if allow.iter().filter(in_group).any(|r| r.expires.is_some())
                && a.fleet.is_some()
            {
                "paused"
            } else if sources
                .iter()
                .any(|r| r.scope.starts_with("@agent:") || in_group(&r))
            {
                "deny"
            } else {
                "absent"
            };
            rows.push(
                json!({"id":a.id,"name":a.name,"hostname":a.hostname,"state":state,
                "group":a.group_name,"expected":expected,"previous":previous,"received":at_recv,"last_seen":a.last_seen_at,"via":via,"revision":rev}),
            );
        }
        Ok(
            json!({"job":job,"ip":ip,"requested":at,"agents":rows,"waiting":waiting,"allow":allow,
            "sources":sources,"revision":self.lists_revision()?}),
        )
    }
}

fn deviations(p: &PolicyProfileView, mode: &str, actual: &Value, settings: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let mut field = |key: String, want: &Value, got: &Value| {
        if !want.is_null() && want != got && out.len() < 128 {
            out.push(json!({"key":key,"expected":want,"actual":got}));
        }
    };
    field("mode".into(), &json!(p.mode), &json!(mode));
    for (key, want) in [
        ("poll_secs", json!(p.poll_secs)),
        ("retention_secs", json!(p.retention_secs)),
    ] {
        field(key.into(), &want, &settings[key]);
    }
    if let Some(expected) = json!(p.protection).as_object() {
        for (key, want) in expected {
            field(
                format!("protection.{key}"),
                want,
                &settings["protection"][key],
            );
        }
    }
    for proto in &p.protocols {
        let expected = json!(proto);
        let got = &actual[proto.index];
        for key in [
            "enabled",
            "threshold",
            "window",
            "duration",
            "path",
            "pattern",
            "paths",
            "ports",
            "monitor_mode",
            "traffic_method",
            "exclusions",
            "server_type",
        ] {
            field(
                format!("{}.{}", proto.index, key),
                &expected[key],
                &got[key],
            );
        }
    }
    out
}

#[test]
fn profile_drift_reports_only_managed_fields_and_distinguishes_unavailable_values() -> Result<()> {
    let db = ServerDb::open_in_memory()?;
    let mut profile = db.get_profile(1)?.unwrap();
    profile.protection = None;
    let mut config = json!({"poll_secs":profile.poll_secs, "retention_secs":profile.retention_secs,
        "protection":{"geo_mode":"ignored_by_profile"}});
    let mut actual = json!(vec![Value::Null; 64]);
    for p in &profile.protocols {
        actual[p.index] = json!(p);
    }
    assert!(deviations(&profile, &profile.mode, &actual, &config).is_empty());
    let p = &profile.protocols[0];
    actual[p.index]["threshold"] = json!(p.threshold + 1);
    config.as_object_mut().unwrap().remove("poll_secs");
    let changes = deviations(
        &profile,
        if profile.mode == "enforce" {
            "observe"
        } else {
            "enforce"
        },
        &actual,
        &config,
    );
    assert_eq!(changes.len(), 3);
    assert_eq!(changes[0]["key"], "mode");
    assert_eq!(changes[1]["key"], "poll_secs");
    assert!(changes[1]["actual"].is_null());
    assert_eq!(changes[2]["key"], format!("{}.threshold", p.index));
    Ok(())
}
