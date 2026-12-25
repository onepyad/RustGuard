//! Backend selection lives on the service thread (Windows Firewall uses COM).
use super::*;
use guard_core::sync_lists::{Backend, Enforcement};

#[derive(Default)]
pub(super) struct Retry {
    next: Option<Instant>,
    delay: u64,
    pub(super) error: Option<String>,
}

impl Retry {
    fn due(&self, now: Instant) -> bool {
        self.next.is_none_or(|t| now >= t)
    }

    fn fail(&mut self, now: Instant, message: String) {
        self.delay = (self.delay * 2).clamp(5, 60);
        self.next = Some(now + Duration::from_secs(self.delay));
        self.error = Some(message);
    }

    fn attempt<T>(&mut self, now: Instant, f: impl FnOnce() -> Result<T>) -> Option<T> {
        if !self.due(now) {
            return None;
        }
        match f() {
            Ok(value) => {
                *self = Self::default();
                Some(value)
            }
            Err(err) => {
                self.fail(now, format!("{err:#}"));
                None
            }
        }
    }
}

type Applied = (BTreeSet<IpAddr>, BTreeSet<Network>);
trait FilterDriver {
    fn apply_wfp(
        &mut self,
        ips: &BTreeSet<IpAddr>,
        nets: &BTreeSet<Network>,
        rescan: bool,
    ) -> Result<Applied>;
    fn retire_wfp(&mut self);
    fn has_firewall(&self) -> bool;
    fn open_firewall(&mut self) -> Result<()>;
    fn close_firewall(&mut self);
    fn firewall(
        &mut self,
        ips: &BTreeSet<IpAddr>,
        nets: &BTreeSet<Network>,
        applied: &mut BTreeSet<IpAddr>,
        networks: &mut BTreeSet<Network>,
        rescan: bool,
    ) -> Vec<String>;
    fn terminate_tcp(&self, ips: impl Iterator<Item = IpAddr>);
}

#[cfg_attr(test, allow(dead_code))]
struct WindowsDriver {
    wfp: Option<crate::wfp::WfpBlocker>,
    firewall: Option<WindowsFirewall>,
    // Drop the failed session only after installing the fallback.
    retiring: Option<crate::wfp::WfpBlocker>,
}
impl FilterDriver for WindowsDriver {
    fn apply_wfp(
        &mut self,
        ips: &BTreeSet<IpAddr>,
        nets: &BTreeSet<Network>,
        rescan: bool,
    ) -> Result<Applied> {
        if self.wfp.is_none() {
            self.wfp = Some(crate::wfp::WfpBlocker::new().context("WFP")?);
        }
        let session = self.wfp.as_mut().context("WFP unavailable")?;
        if rescan {
            session.check_session()?;
        }
        session.sync(ips, nets).context("WFP")?;
        Ok((
            ips.iter()
                .copied()
                .filter(|&ip| session.contains(Network::from_ip(ip)))
                .collect(),
            nets.iter()
                .copied()
                .filter(|&n| session.contains(n))
                .collect(),
        ))
    }
    fn retire_wfp(&mut self) {
        self.retiring = self.wfp.take()
    }
    fn has_firewall(&self) -> bool {
        self.firewall.is_some()
    }
    fn open_firewall(&mut self) -> Result<()> {
        self.firewall = Some(WindowsFirewall::new()?);
        Ok(())
    }
    fn close_firewall(&mut self) {
        self.firewall = None;
    }
    fn firewall(
        &mut self,
        ips: &BTreeSet<IpAddr>,
        nets: &BTreeSet<Network>,
        applied: &mut BTreeSet<IpAddr>,
        networks: &mut BTreeSet<Network>,
        rescan: bool,
    ) -> Vec<String> {
        let Some(fw) = self.firewall.as_mut() else {
            return vec!["Windows Firewall unavailable".into()];
        };
        if rescan {
            fw.invalidate_batch_cache();
        }
        fw.sync_batched(ips, nets, applied, networks)
            .into_iter()
            .map(|(entry, e)| format!("{entry} · {e}"))
            .collect()
    }
    fn terminate_tcp(&self, ips: impl Iterator<Item = IpAddr>) {
        crate::firewall::drop_active_tcp_batch(ips);
    }
}

#[cfg(test)]
#[derive(Default)]
struct Sandbox {
    fail_wfp: bool,
    fail_open: bool,
    fail_fw: bool,
    partial: bool,
    opened: bool,
    trace: Vec<&'static str>,
}
#[cfg(test)]
impl FilterDriver for Sandbox {
    fn apply_wfp(
        &mut self,
        ips: &BTreeSet<IpAddr>,
        nets: &BTreeSet<Network>,
        _: bool,
    ) -> Result<Applied> {
        self.trace.push("wfp");
        ensure!(!self.fail_wfp, "WFP open or transaction");
        Ok(if self.partial {
            Default::default()
        } else {
            (ips.clone(), nets.clone())
        })
    }
    fn retire_wfp(&mut self) {
        self.trace.push("retire");
    }
    fn has_firewall(&self) -> bool {
        self.opened
    }
    fn open_firewall(&mut self) -> Result<()> {
        self.trace.push("open");
        ensure!(!self.fail_open, "COM");
        self.opened = true;
        Ok(())
    }
    fn close_firewall(&mut self) {
        self.opened = false
    }
    fn firewall(
        &mut self,
        ips: &BTreeSet<IpAddr>,
        nets: &BTreeSet<Network>,
        applied: &mut BTreeSet<IpAddr>,
        networks: &mut BTreeSet<Network>,
        _: bool,
    ) -> Vec<String> {
        self.trace.push(if ips.is_empty() && nets.is_empty() {
            "cleanup"
        } else {
            "firewall"
        });
        if self.fail_fw {
            return vec!["COM transaction".into()];
        }
        applied.clone_from(ips);
        networks.clone_from(nets);
        vec![]
    }
    fn terminate_tcp(&self, _: impl Iterator<Item = IpAddr>) {}
}

impl Control {
    /// A long log polling interval must not postpone backend recovery.
    pub(crate) fn backend_retry_due(&self) -> bool {
        let now = Instant::now();
        self.update_error.is_none()
            && [&self.wfp_retry, &self.fw_retry]
                .iter()
                .any(|r| r.next.is_some() && r.due(now))
    }

    pub(crate) fn service_error(&mut self, msg: &str) {
        let safe = self.public_error(msg);
        self.last_service_error = Some((crate::sync_health::wall_ms() / 1000, safe));
    }

    fn public_error(&self, msg: &str) -> String {
        let secret = self.central.token.trim();
        let text = if secret.is_empty() {
            msg.to_owned()
        } else {
            msg.replace(secret, "[скрыто]")
        };
        text.chars().take(400).collect()
    }

    pub(super) fn enforcement(&self) -> Enforcement {
        let backend = match self.mode {
            Mode::Observe => Backend::Observe,
            Mode::Cleanup => Backend::Cleanup,
            Mode::Enforce if self.wfp_active => Backend::Wfp,
            Mode::Enforce if self.fallback_active => Backend::Firewall,
            Mode::Enforce => Backend::Unavailable,
        };
        let applied = if self.mode == Mode::Enforce {
            self.desired.intersection(&self.applied_ips).count()
                + self
                    .desired_networks
                    .intersection(&self.applied_networks)
                    .count()
        } else {
            0
        };
        let current = self
            .update_error
            .as_ref()
            .or(self.errors.first())
            .or(self.wfp_retry.error.as_ref());
        Enforcement {
            backend,
            applied: applied as u64,
            errors: (self.errors.len()
                + usize::from(self.wfp_retry.error.is_some())
                + usize::from(self.update_error.is_some())) as u64,
            current_error: current.map(|s| self.public_error(s)),
            last_error: self.last_service_error.as_ref().map(|(_, msg)| msg.clone()),
            last_error_at: self.last_service_error.as_ref().map(|(at, _)| *at),
        }
    }

    pub(super) fn reconcile_filters(&mut self, rescan: bool) {
        if self.mode == Mode::Observe {
            return;
        }
        #[cfg(test)]
        if cfg!(test) {
            // Unit tests never touch live Windows filters.
            self.reconcile_with(rescan, Instant::now(), &mut Sandbox::default());
            return;
        }
        {
            let mut driver = WindowsDriver {
                wfp: self.wfp.take(),
                firewall: self.firewall.take(),
                retiring: None,
            };
            self.reconcile_with(rescan, Instant::now(), &mut driver);
            self.wfp = driver.wfp;
            self.firewall = driver.firewall;
        }
    }

    fn reconcile_with(&mut self, rescan: bool, now: Instant, driver: &mut impl FilterDriver) {
        let start = Instant::now();
        let was_active = self.wfp_active;
        let old_ips = self.applied_ips.clone();
        self.wfp_active = false;
        self.fallback_active = false;
        self.errors.clear();
        if self.mode == Mode::Enforce && self.wfp_retry.due(now) {
            let previous = self.wfp_retry.error.clone();
            let desired = &self.desired;
            let nets = &self.desired_networks;
            if let Some((ips, networks)) = self.wfp_retry.attempt(now, || {
                let got = driver.apply_wfp(desired, nets, rescan)?;
                ensure!(
                    got.0 == *desired && got.1 == *nets,
                    "WFP подтвердил не все назначенные правила"
                );
                Ok(got)
            }) {
                self.wfp_active = true;
                if !was_active {
                    self.audit("wfp_active");
                }
                self.applied_ips = ips;
                self.applied_networks = networks;
            } else {
                driver.retire_wfp();
                if self.wfp_retry.error != previous {
                    let msg = self.wfp_retry.error.clone().unwrap_or_default();
                    self.audit(&format!("wfp_error {msg}"));
                    self.service_error(&msg);
                }
            }
        }
        if !self.wfp_active {
            self.fw_cleaned_for_wfp = false;
            if was_active || !driver.has_firewall() {
                self.applied_ips.clear();
                self.applied_networks.clear();
            }
        }
        if !driver.has_firewall() {
            self.fw_retry.attempt(now, || driver.open_firewall());
        }
        if driver.has_firewall() {
            if self.wfp_active {
                if !self.fw_cleaned_for_wfp {
                    self.errors = driver
                        .firewall(
                            &Default::default(),
                            &Default::default(),
                            &mut Default::default(),
                            &mut Default::default(),
                            true,
                        )
                        .into_iter()
                        .map(|e| format!("Очистка Windows Firewall · {e}"))
                        .collect();
                    self.fw_cleaned_for_wfp = self.errors.is_empty();
                }
            } else {
                let empty_ips = BTreeSet::new();
                let empty_nets = BTreeSet::new();
                let (ips, nets) = if self.mode == Mode::Cleanup {
                    (&empty_ips, &empty_nets)
                } else {
                    (&self.desired, &self.desired_networks)
                };
                self.errors = driver.firewall(
                    ips,
                    nets,
                    &mut self.applied_ips,
                    &mut self.applied_networks,
                    rescan || was_active,
                );
                self.fallback_active = true;
            }
            let no_ack = self.applied_ips.is_empty() && self.applied_networks.is_empty();
            if !self.errors.is_empty() && (self.wfp_active || no_ack) {
                self.fw_retry.fail(now, self.errors[0].clone());
                driver.close_firewall();
                self.fallback_active = false;
                self.fw_profiles_cache = None;
            }
        } else if let Some(err) = &self.fw_retry.error {
            self.errors.push(format!("Windows Firewall · {err}"));
        }
        let filter_time = start.elapsed();
        let tcp_start = Instant::now();
        if self.mode == Mode::Enforce {
            let added = self.applied_ips.difference(&old_ips).copied();
            driver.terminate_tcp(added);
        }
        let tcp_time = tcp_start.elapsed();
        if self.mode == Mode::Enforce
            && self.start_times.is_none()
            && (self.wfp_active || self.fallback_active)
            && self.applied_ips == self.desired
            && self.applied_networks == self.desired_networks
        {
            self.start_times = Some([
                filter_time.as_millis() as u64,
                tcp_time.as_millis() as u64,
                self.started_at.elapsed().as_millis() as u64,
            ]);
            self.audit(&format!(
                "filters_ready filters_ms={} tcp_ms={} ready_ms={}",
                filter_time.as_millis(),
                tcp_time.as_millis(),
                self.started_at.elapsed().as_millis()
            ));
        }
        self.reconciler = Reconciler::from_applied(self.applied_ips.clone());
        if self.last_firewall_errors != self.errors {
            if let Some(err) = self.errors.first().cloned() {
                self.service_error(&err);
                self.audit(&format!(
                    "firewall_sync_error errors={}",
                    self.errors.join("; ")
                ));
            } else {
                self.audit("firewall_sync_error_cleared");
            }
            self.last_firewall_errors = self.errors.clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fallback_recovery_and_failed_cleanup_use_actual_receipts() -> Result<()> {
        let mut c = Control::new(&super::super::tests::observer_config()?)?;
        c.mode = Mode::Enforce;
        c.desired.insert("203.0.113.1".parse()?);
        c.desired_networks
            .insert("198.51.100.0/24".parse().unwrap());
        let mut d = Sandbox {
            fail_wfp: true,
            ..Default::default()
        };
        let mut t = Instant::now();
        c.reconcile_with(true, t, &mut d);
        assert_eq!(d.trace, ["wfp", "retire", "open", "firewall"]);
        assert_eq!(c.enforcement().backend, Backend::Firewall);
        assert_eq!(c.enforcement().applied, 2);
        d.trace.clear();
        d.fail_wfp = false;
        c.reconcile_with(false, t + Duration::from_secs(3), &mut d);
        assert_eq!(d.trace, ["firewall"]);
        t += Duration::from_secs(5);
        d.trace.clear();
        d.partial = true;
        c.reconcile_with(true, t, &mut d);
        assert_eq!(d.trace, ["wfp", "retire", "firewall"]);
        assert_eq!(c.enforcement().backend, Backend::Firewall);
        t += Duration::from_secs(10);
        d.trace.clear();
        d.partial = false;
        d.fail_fw = true;
        c.reconcile_with(false, t, &mut d);
        assert_eq!(d.trace, ["wfp", "cleanup"]);
        assert_eq!(c.enforcement().backend, Backend::Wfp);
        assert_eq!(c.enforcement().applied, 2);
        assert!(c.enforcement().errors > 0);
        t += Duration::from_secs(5);
        d.fail_fw = false;
        d.trace.clear();
        c.reconcile_with(false, t, &mut d);
        assert_eq!(d.trace, ["wfp", "open", "cleanup"]);
        assert_eq!(c.enforcement().errors, 0);
        assert!(c.fw_cleaned_for_wfp);
        d.fail_wfp = true;
        d.fail_fw = true;
        c.reconcile_with(true, t, &mut d);
        assert_eq!(c.enforcement().backend, Backend::Unavailable);
        assert_eq!(c.enforcement().applied, 0);
        assert!(c.enforcement().errors >= 2);
        d.fail_open = true;
        c.reconcile_with(true, t + Duration::from_secs(6), &mut d);
        assert_eq!(c.enforcement().backend, Backend::Unavailable);
        Ok(())
    }

    #[test]
    fn opening_retries_on_monotonic_time_and_recovers() {
        let mut r = Retry::default();
        let mut t = Instant::now();
        for delay in [5, 10, 20, 40, 60, 60] {
            assert!(
                r.attempt::<()>(t, || anyhow::bail!("unavailable"))
                    .is_none()
            );
            t += Duration::from_secs(delay);
            assert!(!r.due(t - Duration::from_millis(1)));
            assert!(r.due(t));
        }
        assert_eq!(r.attempt(t, || Ok(42)), Some(42));
        assert!(r.error.is_none());
        assert_eq!(r.delay, 0);
    }
}
