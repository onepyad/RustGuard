use guard_core::{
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
