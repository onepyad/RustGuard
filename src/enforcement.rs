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
            Mode::Enforce if self.firewall.is_some() => Backend::Firewall,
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
        if self.mode == Mode::Observe || cfg!(test) {
            return;
        }
        let now = Instant::now();
        let was_active = self.wfp_active;
        self.wfp_active = false;
        self.errors.clear();
        // Keep the old dynamic session alive until the fallback has had a
        // chance to install its own filters. A failed handle is never reused.
        let mut retiring = None;
        if self.mode == Mode::Enforce && self.wfp_retry.due(now) {
            let previous = self.wfp_retry.error.clone();
            let desired = &self.desired;
            let nets = &self.desired_networks;
            let wfp = &mut self.wfp;
            let ok = self.wfp_retry.attempt(now, || {
                if wfp.is_none() {
                    *wfp = Some(crate::wfp::WfpBlocker::new().context("WFP")?);
                }
                let session = wfp.as_mut().context("WFP unavailable")?;
                if rescan {
                    session.check_session()?;
                }
                session.sync(desired, nets).context("WFP")
            });
            if ok.is_some() {
                self.wfp_active = true;
                if !was_active {
                    self.audit("wfp_active");
                }
                let session = self.wfp.as_ref().expect("committed WFP session");
                let ips: BTreeSet<_> = desired
                    .iter()
                    .copied()
                    .filter(|&ip| session.contains(Network::from_ip(ip)))
                    .collect();
                for &ip in ips.difference(&self.applied_ips) {
                    let _ = crate::firewall::drop_active_tcp_connections(ip);
                }
                self.applied_ips = ips;
                self.applied_networks = nets
                    .iter()
                    .copied()
                    .filter(|&n| session.contains(n))
                    .collect();
                let missing = desired.len() + nets.len()
                    - self.applied_ips.len()
                    - self.applied_networks.len();
                if missing != 0 {
                    self.errors
                        .push(format!("WFP пропустил записей — {missing}"));
                }
            } else {
                retiring = self.wfp.take();
                if self.wfp_retry.error != previous {
                    let msg = self.wfp_retry.error.clone().unwrap_or_default();
                    self.audit(&format!("wfp_error {msg}"));
                    self.service_error(&msg);
                }
            }
        }

        if !self.wfp_active {
            self.fw_cleaned_for_wfp = false;
            if was_active || self.firewall.is_none() {
                self.applied_ips.clear();
                self.applied_networks.clear();
            }
        }

        if self.firewall.is_none() {
            self.firewall = self.fw_retry.attempt(now, WindowsFirewall::new);
        }
        if let Some(fw) = self.firewall.as_mut() {
            let mut cleanup_failed = false;
            if self.wfp_active {
                // Remove fallback rules only after a successful WFP transaction.
                if !self.fw_cleaned_for_wfp && self.errors.is_empty() {
                    fw.invalidate_batch_cache();
                    let errs = fw.sync_batched(
                        &BTreeSet::new(),
                        &BTreeSet::new(),
                        &mut BTreeSet::new(),
                        &mut BTreeSet::new(),
                    );
                    cleanup_failed = !errs.is_empty();
                    self.fw_cleaned_for_wfp = !cleanup_failed;
                    self.errors.extend(
                        errs.into_iter()
                            .map(|(_, e)| format!("Очистка Windows Firewall · {e}")),
                    );
                }
            } else {
                if rescan || was_active {
                    fw.invalidate_batch_cache();
                }
                let empty_ips = BTreeSet::new();
                let empty_nets = BTreeSet::new();
                let (ips, nets) = if self.mode == Mode::Cleanup {
                    (&empty_ips, &empty_nets)
                } else {
                    (&self.desired, &self.desired_networks)
                };
                let errs =
                    fw.sync_batched(ips, nets, &mut self.applied_ips, &mut self.applied_networks);
                self.errors
                    .extend(errs.into_iter().map(|(entry, e)| format!("{entry} · {e}")));
            }
            let no_ack = self.applied_ips.is_empty() && self.applied_networks.is_empty();
            if !self.errors.is_empty() && ((!self.wfp_active && no_ack) || cleanup_failed) {
                // Recreate a broken COM proxy on a subsequent pass.
                self.fw_retry.fail(now, self.errors[0].clone());
                self.firewall = None;
                self.fw_profiles_cache = None;
            }
        } else if let Some(err) = self.fw_retry.error.as_ref() {
            self.errors.push(format!("Windows Firewall · {err}"));
        }
        drop(retiring);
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
