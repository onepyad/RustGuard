use std::collections::BTreeSet;
use std::net::IpAddr;

/// Implementations must scope changes to rules owned by this application.
pub trait Firewall {
    type Error;

    /// Ensure the address is blocked. Repeated calls must be harmless.
    fn block(&mut self, ip: IpAddr) -> Result<(), Self::Error>;

    /// Ensure the address is no longer blocked by this application.
    /// Removing an absent entry must succeed.
    fn unblock(&mut self, ip: IpAddr) -> Result<(), Self::Error>;
}

/// Tracks acknowledged changes for one firewall. The default assumes no
/// managed rules exist. Seed with the adapter's inventory after a restart.
#[derive(Debug, Default)]
pub struct Reconciler {
    applied: BTreeSet<IpAddr>,
}

impl Reconciler {
    pub fn from_applied(applied: BTreeSet<IpAddr>) -> Self {
        Self { applied }
    }

    pub fn is_applied(&self, ip: &IpAddr) -> bool {
        self.applied.contains(ip)
    }

    /// Apply additions before removals. Each failure leaves the corresponding
    /// cached entry unchanged, so pending differences retry on the next sync.
    pub fn sync<F: Firewall>(
        &mut self,
        desired: &BTreeSet<IpAddr>,
        firewall: &mut F,
    ) -> Vec<(IpAddr, F::Error)> {
        let mut errors = Vec::new();
        let additions: Vec<_> = desired.difference(&self.applied).copied().collect();
        let removals: Vec<_> = self.applied.difference(desired).copied().collect();
        for ip in additions {
            match firewall.block(ip) {
                Ok(()) => {
                    self.applied.insert(ip);
                }
                Err(error) => errors.push((ip, error)),
            }
        }
        for ip in removals {
            match firewall.unblock(ip) {
                Ok(()) => {
                    self.applied.remove(&ip);
                }
                Err(error) => errors.push((ip, error)),
            }
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        calls: Vec<(IpAddr, bool)>,
        fail_once: BTreeSet<IpAddr>,
    }

    impl Firewall for Fake {
        type Error = &'static str;

        fn block(&mut self, ip: IpAddr) -> Result<(), Self::Error> {
            self.calls.push((ip, true));
            if self.fail_once.remove(&ip) {
                return Err("block");
            }
            Ok(())
        }

        fn unblock(&mut self, ip: IpAddr) -> Result<(), Self::Error> {
            self.calls.push((ip, false));
            if self.fail_once.remove(&ip) {
                return Err("unblock");
            }
            Ok(())
        }
    }

    #[test]
    fn unchanged_sets_do_not_touch_firewall() {
        let ip = IpAddr::from([192, 0, 2, 1]);
        let desired = BTreeSet::from([ip]);
        let mut firewall = Fake::default();
        let mut sync = Reconciler::default();
        for target in [&desired, &desired, &BTreeSet::new(), &BTreeSet::new()] {
            assert!(sync.sync(target, &mut firewall).is_empty());
        }
        assert_eq!(firewall.calls, [(ip, true), (ip, false)]);
    }

    #[test]
    fn partial_failures_retry_only_pending_changes() {
        let old = IpAddr::from([192, 0, 2, 1]);
        let new = IpAddr::from([192, 0, 2, 2]);
        let other = "2001:db8::1".parse::<IpAddr>().unwrap();
        let mut sync = Reconciler::from_applied(BTreeSet::from([old]));
        let desired = BTreeSet::from([new, other]);
        let mut firewall = Fake {
            fail_once: BTreeSet::from([old, new]),
            ..Fake::default()
        };
        assert_eq!(
            sync.sync(&desired, &mut firewall),
            [(new, "block"), (old, "unblock")]
        );
        firewall.calls.clear();
        assert!(sync.sync(&desired, &mut firewall).is_empty());
        assert_eq!(firewall.calls, [(new, true), (old, false)]);
        assert_eq!(sync.applied, desired);
    }
}
