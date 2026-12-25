//! Windows SCM service only. The centre supplies an opaque receipt, never
//! a command, a clock value, a server address or NTP settings.
use crate::Store;
use anyhow::Result;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    ffi::{OsStr, OsString},
    io,
    os::windows::{ffi::OsStringExt, process::CommandExt},
    path::PathBuf,
    process::{Command, Stdio},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use windows_service::{
    service::{ServiceAccess, ServiceState},
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::{ERROR_CANCELLED, ERROR_GEN_FAILURE, ERROR_TIMEOUT},
    System::{SystemInformation::GetSystemDirectoryW, Threading::CREATE_NO_WINDOW},
};

fn os_error(e: io::Error) -> u32 {
    e.raw_os_error()
        .map_or(ERROR_GEN_FAILURE, |code| code as u32)
}

fn service_error(e: windows_service::Error) -> u32 {
    match e {
        windows_service::Error::Winapi(e) => os_error(e),
        _ => ERROR_GEN_FAILURE,
    }
}

fn ensure_time_service() -> Result<(), u32> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(service_error)?;
    let service = manager
        .open_service(
            "W32Time",
            ServiceAccess::QUERY_STATUS | ServiceAccess::START,
        )
        .map_err(service_error)?;
    let state = service.query_status().map_err(service_error)?.current_state;
    if state == ServiceState::Running {
        return Ok(());
    }
    if state == ServiceState::Stopped {
        service.start(&[] as &[&OsStr]).map_err(service_error)?;
    }
    if crate::service::wait_for_state(&service, ServiceState::Running, Duration::from_secs(10)) {
        Ok(())
    } else {
        Err(ERROR_TIMEOUT)
    }
}

fn time_command(args: &[&str]) -> io::Result<Command> {
    let mut buffer = [0u16; 32768];
    // SAFETY: the length in UTF-16 code units matches the writable buffer.
    let n = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if n == 0 || n >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    let system = PathBuf::from(OsString::from_wide(&buffer[..n]));
    let mut cmd = Command::new(system.join("w32tm.exe"));
    cmd.current_dir(system)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(cmd)
}

fn command() -> io::Result<Command> {
    time_command(&["/resync", "/rediscover"])
}

// Runs solely on the sync worker. Never change time settings during inventory.
pub(crate) fn query_status() -> Option<(String, Option<String>)> {
    use std::io::Read;
    let mut child = time_command(&["/query", "/status"])
        .ok()?
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => break,
            Ok(None) if start.elapsed() < Duration::from_secs(3) => {
                thread::sleep(Duration::from_millis(40))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut bytes = Vec::new();
    child
        .stdout
        .take()?
        .take(4096)
        .read_to_end(&mut bytes)
        .ok()?;
    let mut wide = [0u16; 4096];
    // SAFETY: the two provided regions are disjoint and length-bounded.
    let n = unsafe {
        windows_sys::Win32::Globalization::MultiByteToWideChar(
            windows_sys::Win32::Globalization::CP_OEMCP,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            wide.as_mut_ptr(),
            wide.len() as i32,
        )
    };
    parse_status(&String::from_utf16_lossy(&wide[..n as usize]))
}

fn parse_status(text: &str) -> Option<(String, Option<String>)> {
    // The basic w32tm report has nine labelled fields. Labels are localized.
    let fields: Vec<_> = text
        .lines()
        .filter_map(|line| line.split_once(':').map(|(_, v)| v.trim()))
        .collect();
    if fields.len() != 9 || fields[7].is_empty() {
        return None;
    }
    let when = fields[6];
    let last = (when.contains(':') && when.bytes().any(|b| b.is_ascii_digit()))
        .then(|| when.chars().take(80).collect());
    Some((fields[7].chars().take(140).collect(), last))
}

#[test]
fn read_time_source_and_last_success_with_localized_labels() {
    let report = "1: 0\n2: 1\n3: 2\n4: 0\n5: 1\n6: 0\nУспех: 20.12.2026 10:11:12\nИсточник: dc.example\n9: 10";
    assert_eq!(
        parse_status(report),
        Some(("dc.example".into(), Some("20.12.2026 10:11:12".into())))
    );
    assert!(parse_status("No data").is_none());
}

fn resync() -> Result<(), u32> {
    ensure_time_service()?;
    let mut child = command().map_err(os_error)?.spawn().map_err(os_error)?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => return Err(status.code().map_or(ERROR_GEN_FAILURE, |n| n as u32)),
            Ok(None) if start.elapsed() < Duration::from_secs(45) => {
                thread::sleep(Duration::from_millis(100))
            }
            other => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(other.err().map_or(ERROR_TIMEOUT, os_error));
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Receipt {
    job: String,
    phase: String,
    code: Option<u32>,
}

impl Receipt {
    fn save(&self, db: &Store) -> Result<()> {
        db.0.execute(
            "INSERT INTO meta(key,value) VALUES('time_sync',?1)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [serde_json::to_string(self)?],
        )?;
        Ok(())
    }
    fn finish(&mut self, code: u32) {
        self.phase = if code == 0 { "done" } else { "failed" }.into();
        self.code = Some(code);
    }
}

#[derive(Default)]
pub struct TimeSync {
    receipt: Option<Receipt>,
    worker: Option<JoinHandle<Result<(), u32>>>,
}

impl TimeSync {
    pub fn report(&self) -> Value {
        self.receipt
            .as_ref()
            .map_or_else(|| json!({}), |r| json!(r))
    }

    pub fn finished(&self) -> bool {
        self.worker.as_ref().is_some_and(JoinHandle::is_finished)
    }

    pub fn poll(&mut self, db: &Store) -> Result<Option<u32>> {
        if !self.finished() {
            return Ok(None);
        }
        let code = self
            .worker
            .take()
            .unwrap()
            .join()
            .unwrap_or(Err(ERROR_GEN_FAILURE))
            .err()
            .unwrap_or(0);
        let r = self.receipt.as_mut().unwrap();
        r.finish(code);
        r.save(db)?;
        Ok(Some(code))
    }

    pub fn receive(&mut self, db: &Store, job: Option<&str>) -> Result<bool> {
        self.accept(db, job, resync)
    }

    fn accept(
        &mut self,
        db: &Store,
        job: Option<&str>,
        run: fn() -> Result<(), u32>,
    ) -> Result<bool> {
        if self.worker.is_some() {
            return Ok(false);
        }
        let Some(id) = job else {
            // After acknowledgement, send one more fresh clock sample.
            return Ok(self.receipt.take().is_some());
        };
        if id.len() != 32
            || !id.bytes().all(|b| b.is_ascii_hexdigit())
            || self.receipt.as_ref().is_some_and(|r| r.job == id)
        {
            return Ok(false);
        }
        let saved: Option<String> =
            db.0.query_row("SELECT value FROM meta WHERE key='time_sync'", [], |row| {
                row.get(0)
            })
            .optional()?;
        if let Some(raw) = saved
            && let mut r = serde_json::from_str::<Receipt>(&raw)?
            && r.job == id
        {
            if r.code.is_none() {
                // The service was restarted before persisting a result. Do not retry.
                r.finish(ERROR_CANCELLED);
                r.save(db)?;
            }
            self.receipt = Some(r);
            return Ok(true);
        }
        let mut r = Receipt {
            job: id.to_owned(),
            phase: "running".into(),
            code: None,
        };
        r.save(db)?;
        match thread::Builder::new()
            .name("rustguard-time-sync".into())
            .spawn(run)
        {
            Ok(worker) => self.worker = Some(worker),
            Err(e) => {
                r.finish(os_error(e));
                r.save(db)?;
            }
        }
        self.receipt = Some(r);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn wait(task: &mut TimeSync, db: &Store) -> Result<u32> {
        let start = Instant::now();
        loop {
            if let Some(code) = task.poll(db)? {
                return Ok(code);
            }
            assert!(start.elapsed() < Duration::from_secs(3));
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn command_is_fixed_without_running_it() -> Result<()> {
        let cmd = command()?;
        let path = Path::new(cmd.get_program());
        assert!(path.is_absolute());
        assert_eq!(path.file_name().unwrap(), "w32tm.exe");
        assert_eq!(
            cmd.get_args().collect::<Vec<_>>(),
            ["/resync", "/rediscover"]
        );
        Ok(())
    }

    #[test]
    fn receipt_survives_restart_and_duplicate_delivery() -> Result<()> {
        let db = Store::open(Path::new(":memory:"))?;
        let mut task = TimeSync::default();
        let id = "1".repeat(32);
        assert!(!task.accept(&db, Some("invalid"), || panic!())?);
        assert_eq!(task.report(), json!({}));
        assert!(task.accept(&db, Some(&id), || Ok(()))?);
        assert_eq!(task.report()["phase"], "running");
        assert!(!task.accept(&db, Some(&id), || panic!())?);
        assert_eq!(wait(&mut task, &db)?, 0);
        assert_eq!(task.report()["phase"], "done");
        assert!(!task.accept(&db, Some(&id), || panic!())?);
        let mut restarted = TimeSync::default();
        assert!(restarted.accept(&db, Some(&id), || panic!())?);
        assert_eq!(restarted.report(), task.report());
        assert!(restarted.accept(&db, None, || panic!())?);
        assert_eq!(restarted.report(), json!({}));
        assert!(restarted.accept(&db, Some(&"2".repeat(32)), || Err(1058))?);
        assert_eq!(wait(&mut restarted, &db)?, 1058);
        assert_eq!(restarted.report()["phase"], "failed");
        assert_eq!(restarted.report()["code"], 1058);
        Ok(())
    }

    #[test]
    fn incomplete_request_is_not_run_again() -> Result<()> {
        let db = Store::open(Path::new(":memory:"))?;
        let id = "a".repeat(32);
        Receipt {
            job: id.clone(),
            phase: "running".into(),
            code: None,
        }
        .save(&db)?;
        let mut task = TimeSync::default();
        assert!(task.accept(&db, Some(&id), || panic!())?);
        assert_eq!(task.report()["code"], ERROR_CANCELLED);
        assert!(task.worker.is_none());
        Ok(())
    }
}
