use guard_core::{
    BanInfo,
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
    assert_eq!(e.blocked().len(), 13);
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
