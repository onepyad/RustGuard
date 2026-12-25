//! Only the SCM service runs the scheduler. The short-lived installer survives
//! a service restart. SQLite contains the receipt before the process is launched.
use crate::Store;
use anyhow::{Context, Result, ensure};
use guard_core::{UpdatePhase as Phase, UpdateReport};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

const PERIOD: u64 = 6 * 3600;
const RETRY: u64 = 15 * 60;
const VERSION: &str = env!("CARGO_PKG_VERSION");
const WORKER: &str = include_str!("../scripts/update-service.ps1");

#[derive(Default, Serialize, Deserialize)]
struct Record {
    report: UpdateReport,
    // A random directory name, never a path supplied by the central server.
    run: Option<String>,
    started: u64,
    next: u64,
}

pub struct Updater {
    record: Record,
    root: PathBuf,
    child: Option<Child>,
    hold_until: Option<std::time::Instant>,
    manual: bool,
    job: Option<String>,
    poll: u64,
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Record {
    fn save(&self, db: &Store) -> Result<()> {
        db.0.execute(
            "INSERT INTO meta(key,value) VALUES('service_updates',?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [serde_json::to_string(self)?],
        )?;
        Ok(())
    }

    fn finish(&mut self, phase: Phase, error: Option<&str>, now: u64) {
        self.run = None;
        let d = &mut self.report.details;
        if phase == Phase::Failed {
            let same = d.stage.as_deref() == error && d.expected == self.report.target;
            d.attempts = if same {
                d.attempts.saturating_add(1)
            } else {
                1
            };
            d.stage = error.map(str::to_owned);
            d.expected = self.report.target.clone();
            d.failed_at = Some(now);
            d.file = None;
            d.windows_code = None;
            d.actual = None;
            let delay = RETRY.saturating_mul(1u64 << d.attempts.saturating_sub(1).min(5));
            self.next = now.saturating_add(delay.min(PERIOD));
        } else {
            if phase == Phase::Updated {
                d.succeeded_at = Some(now);
            }
            d.attempts = 0;
            self.next = now.saturating_add(PERIOD);
        }
        d.next_check = Some(self.next);
        self.report.phase = phase;
        self.report.error = error.map(str::to_owned);
        self.report.checked_at = Some(now);
    }

    fn progress(&mut self, text: &str, now: u64) {
        let Some(line) = text.lines().last() else {
            return;
        };
        let mut fields = line.split('|');
        let (Some(phase), Some(target), Some(reason)) =
            (fields.next(), fields.next(), fields.next())
        else {
            return;
        };
        self.report.target = (!target.is_empty()
            && target.len() <= 48
            && target.bytes().all(|c| c.is_ascii_digit() || c == b'.'))
        .then(|| target.to_owned());
        match phase {
            "downloading" => self.report.phase = Phase::Downloading,
            "installing" => self.report.phase = Phase::Installing,
            "current" => self.finish(Phase::Current, None, now),
            "available" => self.finish(Phase::Available, None, now),
            "updated" if target == VERSION => self.finish(Phase::Updated, None, now),
            "updated" => self.finish(Phase::Failed, Some("version"), now),
            "failed" => {
                let safe = |s: &str| {
                    !s.is_empty()
                        && s.len() <= 64
                        && s.bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                };
                self.finish(
                    Phase::Failed,
                    Some(if safe(reason) { reason } else { "worker" }),
                    now,
                );
                let d = &mut self.report.details;
                d.file = fields.next().filter(|s| safe(s)).map(str::to_owned);
                d.windows_code = fields.next().filter(|s| safe(s)).map(str::to_owned);
                d.actual = fields.next().filter(|s| safe(s)).map(str::to_owned);
            }
            _ => {}
        }
    }
}

impl Updater {
    pub fn open(db: &Store, now: u64) -> Result<Self> {
        let root = std::env::current_exe()?
            .parent()
            .context("missing service directory")?
            .to_owned();
        Self::load(db, root, now)
    }

    fn load(db: &Store, root: PathBuf, now: u64) -> Result<Self> {
        let json =
            db.0.query_row(
                "SELECT value FROM meta WHERE key='service_updates'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        let mut record: Record = match json {
            Some(data) => serde_json::from_str(&data)?,
            None => Record::default(),
        };
        ensure!(
            record.run.as_deref().is_none_or(valid_id),
            "invalid update state"
        );
        if record.next == 0 || record.next > now.saturating_add(PERIOD) {
            record.next = now.saturating_add(15);
        }
        Ok(Self {
            record,
            root,
            child: None,
            hold_until: None,
            manual: false,
            job: None,
            poll: 0,
        })
    }

    pub fn report(&self) -> &UpdateReport {
        &self.record.report
    }

    pub fn configure(&mut self, db: &Store, check: bool, install: bool, now: u64) -> Result<()> {
        let report = &mut self.record.report;
        if check && (!report.auto_check || (install && !report.auto_install)) {
            self.record.next = now.saturating_add(15);
        }
        report.auto_check = check;
        report.auto_install = install;
        self.record.save(db)
    }

    pub fn request(&mut self) -> Result<()> {
        ensure!(self.record.run.is_none(), "Обновление уже выполняется");
        self.manual = true;
        Ok(())
    }

    pub fn hold_schedule(&mut self, hold: bool) {
        // Loss of contact must never disable autonomous updates indefinitely.
        self.hold_until =
            hold.then(|| std::time::Instant::now() + std::time::Duration::from_secs(1800));
    }

    pub fn receive(&mut self, receipt: Option<&str>) {
        self.job = receipt
            .filter(|id| valid_id(id) && self.report().job.as_deref() != Some(*id))
            .map(str::to_owned);
    }

    fn spawn(&self, dir: &Path, install: bool) -> Result<Child> {
        fs::create_dir(dir)?;
        let script = dir.join("update-service.ps1");
        fs::write(&script, WORKER)?;
        let shell = PathBuf::from(std::env::var_os("SystemRoot").context("SystemRoot")?)
            .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        let mut cmd = Command::new(shell);
        cmd.current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "RemoteSigned",
                "-File",
            ])
            .arg(script)
            .args([
                "-Current",
                VERSION,
                "-ServicePid",
                &std::process::id().to_string(),
            ]);
        if !install {
            cmd.arg("-CheckOnly");
        }
        Ok(cmd.spawn()?)
    }

    fn due(&self, now: u64) -> bool {
        self.record.run.is_none()
            && (self.manual
                || self.job.is_some()
                || (self.report().auto_check
                    && now >= self.record.next
                    && self
                        .hold_until
                        .is_none_or(|t| std::time::Instant::now() >= t)))
    }

    pub fn tick(&mut self, db: &Store, now: u64) -> Result<bool> {
        if self.poll > now && self.poll <= now.saturating_add(2) {
            return Ok(false);
        }
        self.poll = now.saturating_add(1);
        if let Some(id) = self.record.run.as_ref() {
            let dir = self.root.join(format!(".guard-update-{id}"));
            let previous = self.record.report.clone();
            let exited = match &mut self.child {
                Some(child) => child.try_wait()?.is_some(),
                None => false, // The replacement service did not spawn the installer.
            };
            if let Ok(progress) = fs::read_to_string(dir.join("progress")) {
                self.record.progress(&progress, now);
            }
            if self.record.run.is_some()
                && (exited
                    || now.saturating_sub(self.record.started) > 1200
                    || self.record.started > now.saturating_add(1200))
            {
                self.record.finish(Phase::Failed, Some("interrupted"), now);
            }
            if self.record.report != previous {
                self.record.save(db)?;
                if self.record.run.is_none() {
                    self.child = None;
                    if !matches!(
                        self.report().error.as_deref(),
                        Some("rollback" | "interrupted")
                    ) {
                        clean_stage(&dir);
                    }
                }
                return Ok(true);
            }
        } else if self.due(now) {
            let id: String =
                db.0.query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))?;
            let dir = self.root.join(format!(".guard-update-{id}"));
            let install = self.manual || self.job.is_some() || self.report().auto_install;
            self.manual = false;
            let report = &mut self.record.report;
            if let Some(job) = self.job.take() {
                report.job = Some(job);
            }
            report.phase = Phase::Checking;
            report.error = None;
            report.target = None;
            self.record.started = now;
            self.record.run = Some(id);
            if let Err(e) = self.record.save(db) {
                self.record.finish(Phase::Failed, Some("state"), now);
                return Err(e);
            }
            match self.spawn(&dir, install) {
                Ok(child) => self.child = Some(child),
                Err(e) => {
                    self.record.finish(Phase::Failed, Some("start"), now);
                    self.record.save(db)?;
                    return Err(e);
                }
            }
            return Ok(true);
        }
        Ok(false)
    }
}

// Delete only our own named files. An old GUI may still have its executable
// mapped in a logged-in user's session. Never terminate it just to remove a file.
fn clean_stage(dir: &Path) {
    for name in [
        "progress",
        "release.json",
        "SHA256SUMS.txt",
        "RustGuard-win-x64.zip",
        "RustGuard-win7-x64.zip",
        "update-service.ps1",
        "guard-core.exe",
        "RustGuard.exe",
        "install-online.ps1",
        "uninstall.ps1",
        "guard-core.exe.old",
        "RustGuard.exe.old",
        "install-online.ps1.old",
        "uninstall.ps1.old",
    ] {
        let _ = fs::remove_file(dir.join(name));
    }
    let _ = fs::remove_dir(dir);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archived_failure_is_bounded_and_backoff_resets_on_success() {
        let mut r = Record::default();
        for delay in [900, 1800, 3600, 7200, 14400, 21600, 21600] {
            r.progress(
                "failed|0.6.1|zip_version|guard-core.exe|0x80070005|0.6.0",
                10,
            );
            assert_eq!(r.next, 10 + delay);
            assert_eq!(r.report.details.file.as_deref(), Some("guard-core.exe"));
            assert_eq!(r.report.details.actual.as_deref(), Some("0.6.0"));
        }
        r.progress("failed|0.6.1|zip_launch|C:/private/file|5|", 20);
        assert!(r.report.details.file.is_none());
        assert_eq!(r.next, 20 + RETRY);
        r.progress(&format!("updated|{VERSION}|"), 30);
        assert_eq!(r.report.details.attempts, 0);
        assert_eq!(r.report.details.succeeded_at, Some(30));
        assert_eq!(r.report.details.stage.as_deref(), Some("zip_launch"));
    }

    #[test]
    fn schedule_is_machine_wide_and_admin_request_ignores_the_timer() -> Result<()> {
        let db = Store::open(Path::new(":memory:"))?;
        let mut u = Updater::load(&db, PathBuf::new(), 100)?;
        assert!(!u.due(114));
        assert!(u.due(115));
        u.configure(&db, false, false, 115)?;
        let mut u = Updater::load(&db, PathBuf::new(), 500)?;
        assert!(!u.due(9999));
        u.receive(Some("https://example.invalid/anything"));
        assert!(!u.due(9999));
        let job = "ab".repeat(16);
        u.receive(Some(&job));
        assert!(u.due(501));
        u.record.report.job = u.job.take();
        u.record.run = Some("cd".repeat(16));
        u.record.started = 502;
        u.record.save(&db)?;
        let mut resumed = Updater::load(&db, PathBuf::new(), 503)?;
        resumed.receive(Some(&job));
        assert!(!resumed.due(504));
        assert!(resumed.request().is_err());
        resumed.record.progress(
            &format!("installing|{VERSION}|\r\nupdated|{VERSION}|\r\n"),
            505,
        );
        assert!(resumed.report().finished(VERSION));
        resumed.record.save(&db)?;
        let mut finished = Updater::load(&db, PathBuf::new(), 506)?;
        finished.receive(Some(&job));
        assert!(!finished.due(9999));
        finished.request()?;
        assert!(finished.due(507));
        Ok(())
    }

    #[test]
    fn progress_and_failures_never_claim_a_wrong_version() {
        let mut r = Record::default();
        r.progress("downloading|1.2.3|", 1);
        assert_eq!(r.report.phase, Phase::Downloading);
        r.progress("updated|1.2.3|", 2);
        assert_eq!(r.report.phase, Phase::Failed);
        assert_eq!(r.next, 2 + RETRY);
        r.progress("failed|1.2.3|checksum", 3);
        assert_eq!(r.report.error.as_deref(), Some("checksum"));
        r.progress("current|0.4.10|", 4);
        assert_eq!(r.next, 4 + PERIOD);
        assert_eq!(r.report.error, None);
    }
}
