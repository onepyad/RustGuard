use super::*;
use serde_json::json;
const NOW: u64 = 1780000000;
const IP: &str = "198.51.100.17";
fn feed(db: &ServerDb, label: &str) -> Result<ThreatFeed> {
    db.create_feed(&ThreatFeedInput {
        name: label.into(),
        url: format!("https://example.org/{label}.txt"),
        enabled: true,
        refresh_mins: 360,
    })
}
fn agent(db: &ServerDb, label: &str) -> Result<AgentAuthRow> {
    let (_, t) = db.create_agent(label, "default", None, NOW)?;
    Ok(db.find_agent_by_token(&t)?.unwrap())
}
fn report(rev: u64, bans: serde_json::Value) -> AgentSyncRequest {
    serde_json::from_value(json!({"mode":"enforce","hostname":"test","agent_version":"0.5.11","list_cursor":"","lists_revision":rev,"ban_page":{"manual":{}},"shared_bans":bans})).unwrap()
}
#[test]
fn renewal_reaches_agent_after_original_expiry() -> Result<()> {
    let db = ServerDb::open_in_memory()?;
    let source = feed(&db, "source")?;
    let recipient = agent(&db, "recipient")?;
    db.apply_feed_ips(source.id, &[IP.into()], NOW)?;
    let first = db.process_agent_sync(&recipient, &report(0, json!([])), NOW)?;
    let expiry = first.lists.unwrap().deny[IP].unwrap();
    for n in 1..=4 {
        db.apply_feed_ips(source.id, &[IP.into()], NOW + n * 21600)?;
    }
    let mut next = report(first.lists_revision, json!([]));
    next.list_cursor = first.list_cursor;
    let second = db.process_agent_sync(&recipient, &next, expiry + 1)?;
    let (_, live) = db.list_global_lists(expiry + 1)?;
    let renewed = live[0].expires.unwrap();
    eprintln!(
        "TTL old rev {}, new rev {}, expiry {} -> {}",
        first.lists_revision, second.lists_revision, expiry, renewed
    );
    assert!(second.lists_revision > first.lists_revision);
    assert!(renewed > expiry);
    assert_eq!(second.list_delta.unwrap().set.deny[IP], Some(renewed));
    Ok(())
}
#[test]
fn overlap_survives_first_feed_removal() -> Result<()> {
    let db = ServerDb::open_in_memory()?;
    let a = feed(&db, "first")?;
    let b = feed(&db, "second")?;
    db.apply_feed_ips(a.id, &[IP.into()], NOW)?;
    db.apply_feed_ips(b.id, &[IP.into()], NOW + 10)?;
    db.delete_feed(a.id)?;
    let recipient = agent(&db, "recipient")?;
    let res = db.process_agent_sync(&recipient, &report(0, json!([])), NOW + 11)?;
    assert!(res.lists.unwrap().deny.contains_key(IP));
    Ok(())
}
#[test]
fn escalation_survives_original_duration() -> Result<()> {
    let db = ServerDb::open_in_memory()?;
    let a = agent(&db, "first")?;
    let b = agent(&db, "second")?;
    let c = agent(&db, "third")?;
    let bans = json!([{"ip":IP,"protocol":"rdp","until":NOW+3600}]);
    let x = db.process_agent_sync(&a, &report(0, bans.clone()), NOW)?;
    let y = db.process_agent_sync(&b, &report(x.lists_revision, bans.clone()), NOW)?;
    let before = db.process_agent_sync(&c, &report(0, json!([])), NOW + 1)?;
    assert_eq!(before.lists.unwrap().deny[IP], Some(NOW + 2592000));
    let z = db.process_agent_sync(&a, &report(y.lists_revision, bans), NOW + 30)?;
    db.process_agent_sync(&a, &report(0, json!([])), NOW + 3601)?;
    db.process_agent_sync(&b, &report(0, json!([])), NOW + 3602)?;
    let after = db.process_agent_sync(&c, &report(0, json!([])), NOW + 3603)?;
    eprintln!(
        "escalation rev {} -> {}, third after 1 h {:?}",
        y.lists_revision,
        z.lists_revision,
        after.lists.as_ref().unwrap().deny.get(IP)
    );
    assert!(after.lists.unwrap().deny.contains_key(IP));
    Ok(())
}
#[test]
fn year_bans_do_not_republish_on_same_snapshot() -> Result<()> {
    let db = ServerDb::open_in_memory()?;
    let a = agent(&db, "first")?;
    let b = agent(&db, "second")?;
    let bans = json!([{"ip":IP,"protocol":"rdp","until":NOW+31536000}]);
    let x = db.process_agent_sync(&a, &report(0, bans.clone()), NOW)?;
    let y = db.process_agent_sync(&b, &report(x.lists_revision, bans.clone()), NOW)?;
    let z = db.process_agent_sync(&a, &report(y.lists_revision, bans), NOW + 30)?;
    assert_eq!(y.lists_revision, z.lists_revision);
    Ok(())
}
#[test]
fn short_ban_from_slow_clock_reaches_peer() -> Result<()> {
    let db = ServerDb::open_in_memory()?;
    let a = agent(&db, "first")?;
    let b = agent(&db, "second")?;
    let bans = json!([{"ip":IP,"protocol":"rdp","until":NOW-609+300}]);
    let mut req = report(0, bans);
    req.health =
        json!({"clock_offset_ms":-609000,"sync_secs":30,"rtt_ms":90,"sent_ms":(NOW-609)*1000});
    db.process_agent_sync(&a, &req, NOW)?;
    let res = db.process_agent_sync(&b, &report(0, json!([])), NOW + 1)?;
    assert!(res.lists.unwrap().deny.contains_key(IP));
    Ok(())
}
#[test]
fn unavailable_feed_body_does_not_clear_last_good_list() -> Result<()> {
    let db = ServerDb::open_in_memory()?;
    let source = feed(&db, "example")?;
    db.apply_feed_ips(source.id, &[IP.into()], NOW)?;
    let parsed = parse_feed_ips("<html>Temporarily unavailable</html>", DEFAULT_FEED_MAX_IPS);
    let _ = db.apply_feed_ips(source.id, &parsed, NOW + 3600);
    let recipient = agent(&db, "recipient")?;
    let res = db.process_agent_sync(&recipient, &report(0, json!([])), NOW + 3601)?;
    assert!(res.lists.unwrap().deny.contains_key(IP));
    Ok(())
}
#[test]
fn health_and_inventory_agree_on_slow_clients() -> Result<()> {
    let db = ServerDb::open_in_memory()?;
    let a = agent(&db, "first")?;
    db.process_agent_sync(&a, &report(0, json!([])), NOW)?;
    crate::health::record(
        &db,
        a.id,
        NOW * 1000,
        &json!({
            "clock_offset_ms":10,"sync_secs":300,"rtt_ms":90,"successes":1,
            "failures":0,"consecutive_failures":0
        }),
    )?;
    let at = NOW + 180;
    let health = crate::health::snapshot(&db, at)?;
    let online = health["agents"][0]["online"].as_bool().unwrap();
    assert_eq!(db.list_agents(at)?[0].online, online);
    Ok(())
}

#[test]
fn short_manual_entry_does_not_replace_a_longer_feed_reason() -> Result<()> {
    let db = ServerDb::open_in_memory()?;
    let source = feed(&db, "example")?;
    db.apply_feed_ips(source.id, &[IP.into()], NOW)?;
    db.add_global_list(false, IP, Some(300), "global", "manual", "test", NOW + 1)?;
    let recipient = agent(&db, "recipient")?;
    let after = db.process_agent_sync(&recipient, &report(0, json!([])), NOW + 305)?;
    eprintln!(
        "after 300 s manual rule expired, 24 h feed entry present: {}",
        after.lists.as_ref().unwrap().deny.contains_key(IP)
    );
    assert!(after.lists.unwrap().deny.contains_key(IP));
    Ok(())
}

#[test]
fn resolves_ip_lookup_inside_a_denied_network() -> Result<()> {
    let db = ServerDb::open_in_memory()?;
    let source = feed(&db, "example")?;
    let subnet = "203.0.113.0/24";
    let ip = "203.0.113.42";
    db.apply_feed_ips(source.id, &[subnet.into()], NOW)?;
    let a = agent(&db, "test")?;
    let reply = db.process_agent_sync(&a, &report(0, json!([])), NOW)?;
    let nets = reply.lists.unwrap().deny_networks;
    let covered = nets.keys().any(|net| {
        net.parse::<Network>()
            .unwrap()
            .contains(ip.parse().unwrap())
    });
    assert!(covered);
    let sources = db.list_sources(ip, NOW)?;
    let rows = db.list_page(NOW, false, ip, 1, 25)?.total;
    assert_eq!((sources.len(), rows), (1, 1));
    eprintln!(
        "synthetic IP in /24: covered={covered} sources={} search_rows={rows}",
        sources.len()
    );
    Ok(())
}

#[test]
fn rejects_broken_feeds_and_requires_single_use_approval_for_shrinkage() -> Result<()> {
    let db = ServerDb::open_in_memory()?;
    let f = feed(&db, "guarded")?;
    let initial = (1..=12)
        .map(|i| format!("198.51.100.{i}"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(db.accept_feed(&f, &initial, NOW)?, 12);
    let extreme = (0..=DEFAULT_FEED_MAX_IPS)
        .map(|i| format!("198.18.{}.{}", i / 256, i % 256))
        .collect::<Vec<_>>()
        .join("\n");
    for (n, broken) in ["", "<html>\n198.51.100.2\n</html>", "bad data", &extreme]
        .iter()
        .enumerate()
    {
        let current = db.get_feed(f.id)?.unwrap();
        assert!(
            db.accept_feed(&current, broken, NOW + 1 + n as u64)
                .is_err()
        );
        let meta = db.get_feed(f.id)?.unwrap();
        assert_eq!(
            (meta.last_count, meta.last_good_at, meta.review_token),
            (12, Some(NOW), None)
        );
        assert_eq!(
            db.list_sources("198.51.100.2", NOW + 5)?[0].expires,
            Some(NOW + 86400)
        );
    }
    let shrink = db.get_feed(f.id)?.unwrap();
    assert!(db.accept_feed(&shrink, "198.51.100.1\n", NOW + 9).is_err());
    let saved = db.get_feed(f.id)?.unwrap();
    assert_eq!(saved.review_count, Some(1));
    let token = saved.review_token.unwrap();
    assert!(db.approve_feed(f.id, "wrong", NOW + 10).is_err());
    assert_eq!(db.approve_feed(f.id, &token, NOW + 11)?, 1);
    assert!(db.approve_feed(f.id, &token, NOW + 12).is_err());
    let meta = db.get_feed(f.id)?.unwrap();
    assert_eq!(meta.removed, 11);
    assert_eq!(db.accept_feed(&meta, &initial, NOW + 13)?, 12);
    assert_eq!(db.get_feed(f.id)?.unwrap().last_error, None);
    Ok(())
}
#[test]
fn ip_probe_is_private_and_replies_can_only_be_attributed_to_authenticated_sender() -> Result<()> {
    let db = ServerDb::open_in_memory()?;
    let alice = agent(&db, "SECRET-SENDER")?;
    let bob = agent(&db, "peer")?;
    let mut req = report(0, json!([]));
    req.fleet = Some(Default::default());
    db.process_agent_sync(&alice, &req, NOW)?;
    db.process_agent_sync(&bob, &req, NOW)?;
    let address = "2001:db8:40::77";
    let cidr = "2001:db8:40::/64";
    let f = feed(&db, "ip6")?;
    db.apply_feed_ips(f.id, &[cidr.into()], NOW)?;
    assert_eq!(db.list_page(NOW, false, address, 1, 25)?.total, 1);
    let result = db.start_check(address.parse()?, NOW)?;
    let job = result["job"].as_str().unwrap();
    assert_eq!(result["sources"][0]["address"], cidr);
    let reply = db.process_agent_sync(&bob, &req, NOW + 5)?;
    let wire = serde_json::to_string(&reply)?;
    assert!(
        !wire.contains("SECRET-SENDER") && !wire.contains("feed:") && !wire.contains("origins")
    );
    req.fleet.as_mut().unwrap().probe = Some(guard_core::sync_lists::ProbeResult {
        id: job.to_owned(),
        ip: address.parse()?,
        state: "applied".into(),
        via: Some(cidr.into()),
        revision: reply.lists_revision,
    });
    db.process_agent_sync(&bob, &req, NOW + 10)?;
    let state = db.check_results(job, NOW + 11)?;
    assert_eq!(state["agents"][0]["state"], "waiting");
    assert_eq!(state["agents"][1]["expected"], "deny");
    let later = db.start_check(address.parse()?, NOW + 160)?;
    assert_eq!(later["agents"][1]["previous"]["state"], "applied");
    assert_eq!(later["agents"][1]["state"], "offline");
    assert_eq!(state["agents"][1]["state"], "applied");
    assert_eq!(
        db.check_results(job, NOW + 301)?["agents"][0]["state"],
        "expired"
    );
    Ok(())
}
#[test]
fn offset_deadline_survives_repeat_clock_correction_and_reopen() -> Result<()> {
    for skew in [-610i64, 610] {
        let dir = std::env::temp_dir().join(format!("rg-ttl-{}", crypto::random_hex(16)));
        let file = dir.join("ttl.db");
        let (sender, peer, mut req);
        {
            let db = ServerDb::open(&file)?;
            sender = agent(&db, "sending")?;
            peer = agent(&db, "receiving")?;
            let local = NOW.saturating_add_signed(skew);
            req = report(0, json!([{"ip":IP,"protocol":"rdp","until":local+300}]));
            req.health = json!({"sent_ms":local*1000});
            req.fleet = Some(FleetReport {
                leases: BTreeMap::from([(IP.to_owned(), 300)]),
                ..Default::default()
            });
            db.process_agent_sync(&sender, &req, NOW)?;
        }
        {
            let db = ServerDb::open(&file)?;
            req.health = json!({"sent_ms":(NOW+150)*1000});
            db.process_agent_sync(&sender, &req, NOW + 150)?;
            let view = db.process_agent_sync(&peer, &report(0, json!([])), NOW + 299)?;
            assert_eq!(view.lists.unwrap().deny[IP], Some(NOW + 300));
            db.process_agent_sync(&sender, &req, NOW + 310)?;
            assert!(db.list_sources(IP, NOW + 310)?.is_empty());
        }
        std::fs::remove_dir_all(dir)?;
    }
    Ok(())
}
