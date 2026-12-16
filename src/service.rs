use super::*;
use std::{
    ffi::OsString,
    path::PathBuf,
    sync::{
        OnceLock,
        mpsc::{self, Receiver, RecvTimeoutError},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

const NAME: &str = "GuardObserver";
static CONFIG: OnceLock<PathBuf> = OnceLock::new();
define_windows_service!(entry, service_main);

pub fn dispatch(path: PathBuf) -> Result<()> {
    CONFIG
        .set(path)
        .map_err(|_| anyhow::anyhow!("already initialized"))?;
    service_dispatcher::start(NAME, entry)?;
    Ok(())
}
fn service_main(_: Vec<OsString>) {
    let (tx, rx) = mpsc::channel();
    let Ok(handle) = service_control_handler::register(NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) else {
        return;
    };
    let status = |state, code| {
        handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: if state == ServiceState::StartPending {
                1
            } else {
                0
            },
            wait_hint: if state == ServiceState::StartPending {
                Duration::from_secs(60)
            } else {
                Duration::ZERO
            },
            process_id: None,
        })
    };
    let Some(path) = CONFIG.get() else { return };
    let result = (|| -> Result<()> {
        status(ServiceState::StartPending, 0)?;
        run(path, rx, || {
            status(ServiceState::Running, 0)?;
            Ok(())
        })
    })();
    if let Err(e) = &result {
        let _ = std::fs::write(path.with_extension("last-error.txt"), format!("{e:#}"));
    }
    let _ = status(
        ServiceState::Stopped,
        if result.is_err() { 1064 } else { 0 },
    );
}

pub fn console(path: &Path) -> Result<()> {
    let (_tx, rx) = mpsc::channel();
    run(path, rx, || {
        println!("GuardObserver: started");
        Ok(())
    })
}
fn clock() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn run(path: &Path, rx: Receiver<()>, ready: impl FnOnce() -> Result<()>) -> Result<()> {
    let mut cfg = load(path)?;
    let interval = Duration::from_secs(cfg.poll_secs);
    let db = Store::open(&path.with_file_name(&cfg.database))?;
    cfg.overlays(&db)?;
    let cleanup = cfg.firewall == config::Mode::Cleanup;
    let mut server = ipc::Server::new()?;
    let mut control = control::Control::new(&cfg)?;
    let mut m = Monitor::restore(db, cfg, clock()?)?;
    let mut first = true;
    ready()?;
    let mut maintenance = clock()?.saturating_add(60);
    loop {
        let now = clock()?;

        let rescan = now >= maintenance;
        if rescan {
            m.db.prune(now.saturating_sub(m.retention))?;
            maintenance = now.saturating_add(60);
        }
        let full = !cleanup && control.sources.poll(&mut m, now, rescan)?;
        if !full {
            m.idle(now)?;
        }
        if full {
            if rx.try_recv().is_ok() {
                return Ok(());
            }
            first |= rescan;
            server.pump(|q| match q {
                cli::Request::Status | cli::Request::History { .. } | cli::Request::Lists => {
                    control.handle(&mut m, now, q)
                }
                _ => anyhow::bail!("processing backlog, try again shortly"),
            })?;
            continue;
        }
        control.update(&mut m, now, first || rescan)?;
        first = false;
        let start = std::time::Instant::now();
        loop {
            let mut configured = false;
            server.pump(|q| {
                configured = matches!(q, cli::Request::Configure { .. });
                control.handle(&mut m, clock()?, q)
            })?;
            if configured {
                break;
            }
            let Some(left) = interval.checked_sub(start.elapsed()) else {
                break;
            };
            match rx.recv_timeout(left.min(Duration::from_millis(40))) {
                Err(RecvTimeoutError::Timeout) => {}
                _ => return Ok(()),
            }
        }
    }
}
