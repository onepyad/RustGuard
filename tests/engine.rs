use guard_core::{
    BanInfo, BlockingRules,
    Decision::*,
    Engine, Error, Policy,
    Protocol::{self, *},
    Rule,
};
use std::net::IpAddr;

fn setup() -> (Engine, IpAddr) {
    let mut policy = Policy::default();
    for p in [Rdp, OpenSsh] {
        policy.enable(p, Rule::new(3, 10, 5).unwrap());
    }
    (
        Engine::new(policy, vec!["192.0.2.0/24".parse().unwrap()]),
        "203.0.113.1".parse().unwrap(),
    )
}

#[test]
fn sliding_window_and_release() {
    let (mut e, ip) = setup();
    for (t, result) in [
        (0, Counted(1)),
        (5, Counted(2)),
        (10, Counted(2)),
        (11, BlockUntil(16)),
        (15, AlreadyBlocked),
    ] {
        assert_eq!(e.failure(t, Rdp, ip), Ok(result));
    }
    assert!(e.blocked().contains(&ip));
    e.advance(16).unwrap();
    assert!(e.blocked().is_empty());
    assert_eq!(e.failure(16, Rdp, ip), Ok(Counted(1)));
}

#[test]
fn independent_counts_global_ban() {
    let (mut e, ip) = setup();
    let mapped = "::ffff:203.0.113.1".parse().unwrap();
    assert_eq!(e.failure(1, Rdp, ip), Ok(Counted(1)));
    assert_eq!(e.failure(1, OpenSsh, ip), Ok(Counted(1)));
    assert_eq!(e.failure(1, Rdp, mapped), Ok(Counted(2)));
    assert_eq!(e.failure(1, Rdp, ip), Ok(BlockUntil(6)));
    assert_eq!(e.failure(2, OpenSsh, ip), Ok(AlreadyBlocked));
    assert_eq!(e.failure(6, OpenSsh, ip), Ok(Counted(1)));
}

#[test]
fn exemptions_and_bad_clocks() {
    let (mut e, ip) = setup();
    for addr in [
        "127.0.0.1",
        "::1",
        "::ffff:192.0.2.32",
        "192.0.2.128",
        "::",
        "ff02::1",
    ] {
        assert_eq!(e.failure(3, Rdp, addr.parse().unwrap()), Ok(Exempt));
    }
    assert_eq!(e.failure(3, Ftp, ip), Ok(Disabled));
    assert_eq!(e.failure(2, Rdp, ip), Err(Error::ClockReversed));
    assert_eq!(e.failure(u64::MAX, Rdp, ip), Err(Error::TimeOverflow));
    assert_eq!(e.failure(4, Rdp, ip), Ok(Counted(1)));
}

#[test]
fn all_modules_ipv6() {
    let mut p = Policy::default();
    for module in Protocol::ALL {
        p.enable(module, Rule::new(1, 60, 30).unwrap());
    }
    let mut e = Engine::new(p, vec![]);
    for (i, module) in Protocol::ALL.into_iter().enumerate() {
        let ip = format!("2001:db8::{i}").parse().unwrap();
        assert_eq!(e.failure(0, module, ip), Ok(BlockUntil(30)));
    }
    assert_eq!(e.blocked().len(), 14);
    e.advance(30).unwrap();
    assert!(e.blocked().is_empty());
}

#[test]
fn ban_details_and_cleanup_on_advance_and_clear() {
    let (mut e, ip1) = setup();
    let ip2: IpAddr = "203.0.113.2".parse().unwrap();

    for _ in 0..2 {
        assert!(matches!(e.failure(10, Rdp, ip1), Ok(Counted(_))));
    }
    assert_eq!(e.failure(10, Rdp, ip1), Ok(BlockUntil(15)));
    assert_eq!(
        e.ban_details().get(&ip1),
        Some(&BanInfo {
            until: 15,
            protocol: Some(Rdp),
        })
    );

    for _ in 0..2 {
        assert!(matches!(e.failure(12, OpenSsh, ip2), Ok(Counted(_))));
    }
    assert_eq!(e.failure(12, OpenSsh, ip2), Ok(BlockUntil(17)));
    assert_eq!(e.ban_details().len(), 2);
    assert_eq!(
        e.ban_details().get(&ip2),
        Some(&BanInfo {
            until: 17,
            protocol: Some(OpenSsh),
        })
    );

    // clear() removes both blocked entry and ban_details for ip2 only
    e.clear(ip2);
    assert!(!e.blocked().contains(&ip2));
    assert!(!e.ban_details().contains_key(&ip2));
    assert!(e.ban_details().contains_key(&ip1));

    // advance() before expiry retains ip1, at expiry clears both blocked and ban_details
    e.advance(14).unwrap();
    assert!(e.ban_details().contains_key(&ip1));
    e.advance(15).unwrap();
    assert!(e.blocked().is_empty());
    assert!(e.ban_details().is_empty());
}

#[test]
fn restore_ban_with_protocol_and_exemptions() {
    let (mut e, ip) = setup();
    e.advance(10).unwrap();

    e.restore_ban_with_protocol(ip, 50, Some(OpenSsh));
    assert!(e.blocked().contains(&ip));
    assert_eq!(
        e.ban_details().get(&ip),
        Some(&BanInfo {
            until: 50,
            protocol: Some(OpenSsh),
        })
    );

    // IPv4-mapped IPv6 address is normalized
    let mapped: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
    let norm: IpAddr = "203.0.113.9".parse().unwrap();
    e.restore_ban_with_protocol(mapped, 60, Some(Rdp));
    assert_eq!(
        e.ban_details().get(&norm),
        Some(&BanInfo {
            until: 60,
            protocol: Some(Rdp),
        })
    );

    // Expired ban is ignored
    let old_ip: IpAddr = "203.0.113.10".parse().unwrap();
    e.restore_ban_with_protocol(old_ip, 10, Some(Rdp));
    assert!(!e.blocked().contains(&old_ip));
    assert!(!e.ban_details().contains_key(&old_ip));

    // Trusted network IP is ignored
    let trusted_ip: IpAddr = "192.0.2.50".parse().unwrap();
    e.restore_ban_with_protocol(trusted_ip, 100, Some(Rdp));
    assert!(!e.blocked().contains(&trusted_ip));
    assert!(!e.ban_details().contains_key(&trusted_ip));

    // restore_ban (legacy) stores protocol: None
    let legacy_ip: IpAddr = "203.0.113.11".parse().unwrap();
    e.restore_ban(legacy_ip, 55);
    assert_eq!(
        e.ban_details().get(&legacy_ip),
        Some(&BanInfo {
            until: 55,
            protocol: None,
        })
    );

    e.advance(60).unwrap();
    assert!(e.blocked().is_empty());
    assert!(e.ban_details().is_empty());
}

#[test]
fn active_attempts_tracking_and_expiration() {
    let (mut e, ip1) = setup();
    let ip2: IpAddr = "203.0.113.3".parse().unwrap();

    assert_eq!(e.active_attempts(Rdp), 0);
    assert_eq!(e.active_attempts(OpenSsh), 0);

    assert_eq!(e.failure(0, Rdp, ip1), Ok(Counted(1)));
    assert_eq!(e.failure(0, Rdp, ip1), Ok(Counted(2)));
    assert_eq!(e.failure(2, OpenSsh, ip1), Ok(Counted(1)));
    assert_eq!(e.failure(5, Rdp, ip2), Ok(Counted(1)));

    assert_eq!(e.active_attempts(Rdp), 3);
    assert_eq!(e.active_attempts(OpenSsh), 1);
    assert_eq!(e.active_attempts(Ftp), 0);

    // Window is 10s: at t=10, ip1's two Rdp attempts expire; ip2's Rdp and ip1's OpenSsh remain.
    e.advance(10).unwrap();
    assert_eq!(e.active_attempts(Rdp), 1);
    assert_eq!(e.active_attempts(OpenSsh), 1);

    // Banning ip1 via OpenSsh clears its active attempts
    assert_eq!(e.failure(11, OpenSsh, ip1), Ok(Counted(2)));
    assert_eq!(e.active_attempts(OpenSsh), 2);
    assert_eq!(e.failure(11, OpenSsh, ip1), Ok(BlockUntil(16)));
    assert_eq!(e.active_attempts(OpenSsh), 0);
    assert_eq!(e.active_attempts(Rdp), 1);

    // Clearing ip2 removes remaining active attempt
    e.clear(ip2);
    assert_eq!(e.active_attempts(Rdp), 0);
}

#[test]
fn reset_attempts_clears_single_protocol_and_keeps_active_bans() {
    let (mut e, ip1) = setup();
    let ip2: IpAddr = "203.0.113.2".parse().unwrap();
    let mapped_ip1: IpAddr = "::ffff:203.0.113.1".parse().unwrap();

    assert_eq!(e.failure(1, Rdp, ip1), Ok(Counted(1)));
    assert_eq!(e.failure(2, Rdp, ip1), Ok(Counted(2)));
    assert_eq!(e.failure(2, OpenSsh, ip1), Ok(Counted(1)));
    assert_eq!(e.failure(2, Rdp, ip2), Ok(Counted(1)));
    assert_eq!(e.active_attempts(Rdp), 3);
    assert_eq!(e.active_attempts(OpenSsh), 1);

    // Resetting Rdp for ip1 (via IPv4-mapped IPv6) clears only (ip1, Rdp).
    e.reset_attempts(mapped_ip1, Rdp);
    assert_eq!(e.active_attempts(Rdp), 1);
    assert_eq!(e.active_attempts(OpenSsh), 1);

    // Next Rdp failure for ip1 starts fresh at Counted(1), while OpenSsh continues at Counted(2).
    assert_eq!(e.failure(3, Rdp, ip1), Ok(Counted(1)));
    assert_eq!(e.failure(3, OpenSsh, ip1), Ok(Counted(2)));

    // Trigger a ban on ip1 via OpenSsh, then call reset_attempts — ban must remain active!
    assert_eq!(e.failure(4, OpenSsh, ip1), Ok(BlockUntil(9)));
    e.reset_attempts(ip1, OpenSsh);
    e.reset_attempts(ip1, Rdp);
    assert!(e.blocked().contains(&ip1));
    assert_eq!(
        e.ban_details().get(&ip1),
        Some(&BanInfo {
            until: 9,
            protocol: Some(OpenSsh),
        })
    );
    assert_eq!(e.failure(5, OpenSsh, ip1), Ok(AlreadyBlocked));

    // Advancing past old expiration schedules works cleanly with no stale `next` entries.
    e.advance(20).unwrap();
    assert!(e.blocked().is_empty());
    assert_eq!(e.active_attempts(Rdp), 0);
    assert_eq!(e.active_attempts(OpenSsh), 0);
}

#[test]
fn clear_all_wipes_bans_details_and_attempts() {
    let (mut e, ip1) = setup();
    let ip2: IpAddr = "203.0.113.2".parse().unwrap();
    let ip3: IpAddr = "203.0.113.3".parse().unwrap();

    // Ban ip1 on Rdp and ip2 on OpenSsh; leave pending attempts on ip3.
    for _ in 0..2 {
        assert!(matches!(e.failure(10, Rdp, ip1), Ok(Counted(_))));
        assert!(matches!(e.failure(10, OpenSsh, ip2), Ok(Counted(_))));
    }
    assert_eq!(e.failure(10, Rdp, ip1), Ok(BlockUntil(15)));
    assert_eq!(e.failure(10, OpenSsh, ip2), Ok(BlockUntil(15)));
    assert_eq!(e.failure(11, Rdp, ip3), Ok(Counted(1)));
    assert_eq!(e.failure(11, OpenSsh, ip3), Ok(Counted(1)));

    assert_eq!(e.blocked().len(), 2);
    assert_eq!(e.ban_details().len(), 2);
    assert_eq!(e.active_attempts(Rdp), 1);
    assert_eq!(e.active_attempts(OpenSsh), 1);

    e.clear_all();

    assert!(e.blocked().is_empty());
    assert!(e.ban_details().is_empty());
    assert_eq!(e.active_attempts(Rdp), 0);
    assert_eq!(e.active_attempts(OpenSsh), 0);

    // Advancing past old deadlines and recording new failures works cleanly.
    e.advance(25).unwrap();
    assert_eq!(e.failure(25, Rdp, ip1), Ok(Counted(1)));
    assert_eq!(e.failure(25, OpenSsh, ip2), Ok(Counted(1)));
    assert_eq!(e.failure(25, Rdp, ip3), Ok(Counted(1)));
}

#[test]
fn per_protocol_trusted_exempts_single_protocol_only() {
    let mut policy = Policy::default();
    policy.enable(Rdp, Rule::new(2, 60, 30).unwrap());
    policy.enable(Ftp, Rule::new(2, 60, 30).unwrap());
    let mut e = Engine::new(policy, vec![]);

    let ip: IpAddr = "198.51.100.50".parse().unwrap();
    let mapped_ip: IpAddr = "::ffff:198.51.100.50".parse().unwrap();

    // Exempt 198.51.100.0/24 on RDP only
    e.set_protocol_trusted(Rdp, vec!["198.51.100.0/24".parse().unwrap()]);

    assert_eq!(e.failure(10, Rdp, ip), Ok(Exempt));
    assert_eq!(e.failure(11, Rdp, mapped_ip), Ok(Exempt));
    assert_eq!(e.active_attempts(Rdp), 0);
    assert!(!e.blocked().contains(&ip));

    // Same IP is NOT exempt on FTP -> counts and blocks!
    assert_eq!(e.failure(12, Ftp, ip), Ok(Counted(1)));
    assert_eq!(e.failure(13, Ftp, ip), Ok(BlockUntil(43)));
    assert!(e.blocked().contains(&ip));
    assert_eq!(
        e.ban_details().get(&ip),
        Some(&BanInfo {
            until: 43,
            protocol: Some(Ftp),
        })
    );

    // After ban expires, clearing RDP exclusions causes RDP failures to count again
    e.advance(45).unwrap();
    assert!(e.blocked().is_empty());
    e.set_protocol_trusted(Rdp, vec![]);
    assert_eq!(e.failure(45, Rdp, ip), Ok(Counted(1)));
    assert_eq!(e.failure(46, Rdp, ip), Ok(BlockUntil(76)));
    assert!(e.blocked().contains(&ip));
}

#[test]
fn instant_ban_on_forbidden_username_case_insensitive() {
    let (mut e, ip1) = setup();
    let ip2: IpAddr = "203.0.113.2".parse().unwrap();
    let ip3: IpAddr = "203.0.113.3".parse().unwrap();

    e.set_blocking_rules(BlockingRules {
        instant_ban_users: vec![
            "administrator".into(),
            "admin".into(),
            "root".into(),
            "sa".into(),
            "guest".into(),
        ],
        escalate_bans: false,
        subnet_threshold: 0,
    });
    assert_eq!(e.blocking_rules().instant_ban_users.len(), 5);

    // Normal username still follows threshold=3
    assert_eq!(e.failure_with_user(10, Rdp, ip1, Some("alice")), Ok(Counted(1)));
    assert!(!e.blocked().contains(&ip1));

    // Case-insensitive & whitespace-trimmed match triggers immediate ban on 1st failure
    assert_eq!(
        e.failure_with_user(11, Rdp, ip2, Some("  AdMiNiStRaToR  ")),
        Ok(BlockUntil(16))
    );
    assert!(e.blocked().contains(&ip2));
    assert_eq!(
        e.ban_details().get(&ip2),
        Some(&BanInfo {
            until: 16,
            protocol: Some(Rdp),
        })
    );

    // Another forbidden username
    assert_eq!(
        e.failure_with_user(12, OpenSsh, ip3, Some("ROOT")),
        Ok(BlockUntil(17))
    );
    assert!(e.blocked().contains(&ip3));
}

#[test]
fn exempt_ip_not_banned_even_on_forbidden_username() {
    let (mut e, _) = setup();
    e.set_blocking_rules(BlockingRules {
        instant_ban_users: vec!["administrator".into(), "root".into()],
        escalate_bans: true,
        subnet_threshold: 2,
    });

    // Trusted CIDR (192.0.2.0/24) and loopback are never banned
    let trusted_ip: IpAddr = "192.0.2.42".parse().unwrap();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    assert_eq!(
        e.failure_with_user(10, Rdp, trusted_ip, Some("Administrator")),
        Ok(Exempt)
    );
    assert_eq!(
        e.failure_with_user(11, Rdp, loopback, Some("root")),
        Ok(Exempt)
    );
    assert!(e.blocked().is_empty());

    // Per-protocol exemption also protects against instant-ban usernames
    let proto_exempt: IpAddr = "198.51.100.7".parse().unwrap();
    e.set_protocol_trusted(Rdp, vec!["198.51.100.0/24".parse().unwrap()]);
    assert_eq!(
        e.failure_with_user(12, Rdp, proto_exempt, Some("Administrator")),
        Ok(Exempt)
    );
    assert!(e.blocked().is_empty());
}

#[test]
fn recidivism_escalation_1x_4x_24x_and_cap() {
    // 1x = 10s, 4x = 40s, 24x = 240s, 4th ban stays 24x = 240s
    let mut policy = Policy::default();
    policy.enable(Rdp, Rule::new(1, 60, 10).unwrap());
    let mut e = Engine::new(policy, vec![]);
    e.set_blocking_rules(BlockingRules {
        instant_ban_users: vec![],
        escalate_bans: true,
        subnet_threshold: 0,
    });
    let ip: IpAddr = "203.0.113.55".parse().unwrap();

    // 1st ban: 1x (10s)
    assert_eq!(e.failure(100, Rdp, ip), Ok(BlockUntil(110)));
    e.advance(110).unwrap();
    assert!(e.blocked().is_empty());

    // 2nd ban: 4x (40s)
    assert_eq!(e.failure(200, Rdp, ip), Ok(BlockUntil(240)));
    e.advance(240).unwrap();
    assert!(e.blocked().is_empty());

    // 3rd ban: 24x (240s)
    assert_eq!(e.failure(300, Rdp, ip), Ok(BlockUntil(540)));
    e.advance(540).unwrap();
    assert!(e.blocked().is_empty());

    // 4th ban: stays 24x (240s)
    assert_eq!(e.failure(600, Rdp, ip), Ok(BlockUntil(840)));

    // Verify 1-year cap (31_536_000 seconds)
    let mut cap_policy = Policy::default();
    cap_policy.enable(Rdp, Rule::new(1, 60, 2_000_000).unwrap());
    let mut cap_e = Engine::new(cap_policy, vec![]);
    cap_e.set_blocking_rules(BlockingRules {
        instant_ban_users: vec![],
        escalate_bans: true,
        subnet_threshold: 0,
    });
    // 1st ban: 1x = 2_000_000
    assert_eq!(cap_e.failure(0, Rdp, ip), Ok(BlockUntil(2_000_000)));
    cap_e.advance(2_000_000).unwrap();
    // 2nd ban: 4x = 8_000_000
    assert_eq!(
        cap_e.failure(2_000_000, Rdp, ip),
        Ok(BlockUntil(10_000_000))
    );
    cap_e.advance(10_000_000).unwrap();
    // 3rd ban: 24x = 48_000_000 -> capped at 31_536_000
    assert_eq!(
        cap_e.failure(10_000_000, Rdp, ip),
        Ok(BlockUntil(10_000_000 + 31_536_000))
    );

    // Escalation must not cut an explicitly configured two-year ban in half.
    let mut long_policy = Policy::default();
    long_policy.enable(Rdp, Rule::new(1, 60, 63_072_000).unwrap());
    let mut long = Engine::new(long_policy, vec![]);
    long.set_blocking_rules(BlockingRules {
        escalate_bans: true,
        ..Default::default()
    });
    assert_eq!(long.failure(0, Rdp, ip), Ok(BlockUntil(63_072_000)));
    assert_eq!(long.failure(63_072_000, Rdp, ip), Ok(BlockUntil(126_144_000)));
}

#[test]
fn distributed_subnet_threshold_requires_two_distinct_ips() {
    let mut policy = Policy::default();
    policy.enable(Rdp, Rule::new(5, 10, 30).unwrap());
    let mut e = Engine::new(policy, vec![]);
    e.set_blocking_rules(BlockingRules {
        instant_ban_users: vec![],
        escalate_bans: false,
        subnet_threshold: 3,
    });

    let ip1: IpAddr = "198.51.100.1".parse().unwrap();
    let ip2: IpAddr = "198.51.100.2".parse().unwrap();
    let other_subnet: IpAddr = "198.51.101.1".parse().unwrap();

    // 3 failures from a SINGLE IP does NOT trigger subnet_threshold (only 1 distinct IP)
    assert_eq!(e.failure(0, Rdp, ip1), Ok(Counted(1)));
    assert_eq!(e.failure(1, Rdp, ip1), Ok(Counted(2)));
    assert_eq!(e.failure(2, Rdp, ip1), Ok(Counted(3)));
    assert!(!e.blocked().contains(&ip1));

    // Failure from a different /24 does not trigger
    assert_eq!(e.failure(3, Rdp, other_subnet), Ok(Counted(1)));

    // 1st failure from a 2nd distinct IP in 198.51.100.0/24 -> 4 >= 3 failures across 2 distinct IPs -> instant ban!
    assert_eq!(e.failure(4, Rdp, ip2), Ok(BlockUntil(34)));
    assert!(e.blocked().contains(&ip2));

    // After sliding window expires (t=15 > 4+10), subnet counter is clean again
    e.advance(15).unwrap();
    let ip3: IpAddr = "198.51.100.3".parse().unwrap();
    assert_eq!(e.failure(15, Rdp, ip3), Ok(Counted(1)));
    assert!(!e.blocked().contains(&ip3));
}

#[test]
fn force_ban_respects_state_and_escalates() {
    let mut policy = Policy::default();
    policy.enable(Rdp, Rule::new(5, 60, 20).unwrap());
    let mut e = Engine::new(policy, vec!["192.0.2.0/24".parse().unwrap()]);
    e.set_blocking_rules(BlockingRules {
        instant_ban_users: vec![],
        escalate_bans: true,
        subnet_threshold: 0,
    });

    let ip: IpAddr = "203.0.113.77".parse().unwrap();
    let trusted: IpAddr = "192.0.2.9".parse().unwrap();

    // Disabled protocol -> Disabled
    assert_eq!(e.force_ban(10, Ftp, ip), Ok(Disabled));
    // Trusted IP -> Exempt
    assert_eq!(e.force_ban(10, Rdp, trusted), Ok(Exempt));
    // Normal IP -> 1st ban (1x = 20s)
    assert_eq!(e.force_ban(10, Rdp, ip), Ok(BlockUntil(30)));
    // Already blocked -> AlreadyBlocked
    assert_eq!(e.force_ban(15, Rdp, ip), Ok(AlreadyBlocked));
    // After expiry -> 2nd ban escalates (4x = 80s)
    e.advance(30).unwrap();
    assert_eq!(e.force_ban(30, Rdp, ip), Ok(BlockUntil(110)));
    // Clock reversed -> Error::ClockReversed
    assert_eq!(e.force_ban(25, Rdp, ip), Err(Error::ClockReversed));
}
