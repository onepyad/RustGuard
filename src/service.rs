use super::*;
use anyhow::ensure;
use serde_json::{Value, json};
use std::{
    ffi::{OsStr, OsString},
    fs::OpenOptions,
    io::Write,
    path::{Component, Path, PathBuf},
    ptr::{null, null_mut},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_service::{
    Error as WinSvcError, define_windows_service,
    service::{
        Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl,
        ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceFailureActions,
        ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, LocalFree},
    Security::{
        ACL,
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
            SetNamedSecurityInfoW,
        },
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    },
    System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_SHUTDOWN_EVENT,
        SetConsoleCtrlHandler,
    },
};

const NAME: &str = "GuardObserver";
const DISPLAY_NAME: &str = "RustGuard Observer Service";
const DESCRIPTION: &str =
    "Monitors authentication logs and enforces RustGuard IP blocking rules";
const ERROR_SERVICE_DOES_NOT_EXIST_CODE: i32 = 1060;
const ERROR_ACCESS_DENIED_CODE: i32 = 5;
const DATA_DIR_SDDL: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const AUDIT_LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;
const AUDIT_LOG_TAIL_MAX: usize = 1000;

static CONSOLE_DEBUG: AtomicBool = AtomicBool::new(false);

struct ConsoleDebugGuard(bool);

impl ConsoleDebugGuard {
    fn activate(enabled: bool) -> Self {
        if enabled {
            CONSOLE_DEBUG.store(true, Ordering::Relaxed);
        }
        Self(enabled)
    }
}

impl Drop for ConsoleDebugGuard {
    fn drop(&mut self) {
        if self.0 {
            CONSOLE_DEBUG.store(false, Ordering::Relaxed);
        }
    }
}

fn format_utc_timestamp() -> String {
    let dt = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

fn rotated_audit_log_path(log_path: &Path) -> PathBuf {
    let mut rotated = log_path.as_os_str().to_os_string();
    rotated.push(".1");
    PathBuf::from(rotated)
}

fn append_audit_log_with_limit(log_path: &Path, event: &str, max_bytes: u64) {
    if max_bytes > 0
        && let Ok(meta) = std::fs::metadata(log_path)
        && meta.len() >= max_bytes
    {
        let backup = rotated_audit_log_path(log_path);
        let _ = std::fs::remove_file(&backup);
        let _ = std::fs::rename(log_path, &backup);
    }
    let sanitized: String = event
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    let line = format!("{} {}", format_utc_timestamp(), sanitized.trim());
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(file, "{line}");
    }
    if CONSOLE_DEBUG.load(Ordering::Relaxed) {
        eprintln!("{line}");
    }
}

pub fn append_audit_log(log_path: &Path, event: &str) {
    append_audit_log_with_limit(log_path, event, AUDIT_LOG_MAX_BYTES);
}

pub fn read_audit_log_tail(log_path: &Path, limit: usize) -> Vec<String> {
    let cap = limit.min(AUDIT_LOG_TAIL_MAX);
    if cap == 0 {
        return Vec::new();
    }
    let read_lines = |path: &Path| -> Vec<String> {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Vec::new();
        };
        raw.lines().map(str::to_owned).collect()
    };

    let current = read_lines(log_path);
    if current.len() >= cap {
        return current[current.len() - cap..].to_vec();
    }

    let needed = cap - current.len();
    let backup = read_lines(&rotated_audit_log_path(log_path));
    if backup.is_empty() {
        return current;
    }

    let backup_start = backup.len().saturating_sub(needed);
    let mut combined = Vec::with_capacity(backup.len() - backup_start + current.len());
    combined.extend_from_slice(&backup[backup_start..]);
    combined.extend(current);
    combined
}

fn is_safe_to_harden_dir(dir: &Path) -> bool {
    if !dir.is_absolute() || dir.parent().is_none() {
        return false;
    }
    let normals: Vec<String> = dir
        .components()
        .filter_map(|c| match c {
            Component::Normal(part) => Some(part.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    if normals.is_empty() {
        return false;
    }
    if normals[0] == "windows" {
        return false;
    }
    if normals.len() == 1
        && matches!(
            normals[0].as_str(),
            "users"
                | "program files"
                | "program files (x86)"
                | "programdata"
                | "perflogs"
                | "recovery"
                | "system volume information"
                | "$recycle.bin"
                | "inetpub"
                | "temp"
                | "tmp"
        )
    {
        return false;
    }
    if normals.len() == 2 && normals[0] == "users" {
        return false;
    }
    true
}

pub fn harden_data_directory(dir: &Path) -> Result<()> {
    ensure!(dir.exists() && dir.is_dir(), "directory does not exist: {}", dir.display());
    ensure!(
        is_safe_to_harden_dir(dir),
        "refusing to modify ACL on non-dedicated directory: {}",
        dir.display()
    );
    let sddl_wide: Vec<u16> = DATA_DIR_SDDL.encode_utf16().chain([0]).collect();
    let mut path_wide: Vec<u16> = dir
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain([0])
        .collect();
    let mut sd = null_mut();
    // SAFETY: sddl_wide is NUL-terminated for the duration of the call; sd is freed via LocalFree below.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error())
            .context("convert data directory SDDL security descriptor");
    }

    let result = (|| -> Result<()> {
        let mut dacl_present: i32 = 0;
        let mut dacl: *mut ACL = null_mut();
        let mut dacl_defaulted: i32 = 0;
        // SAFETY: sd is a valid self-relative security descriptor allocated by Windows above.
        if unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        } == 0
        {
            return Err(std::io::Error::last_os_error())
                .context("extract DACL from data directory security descriptor");
        }
        ensure!(
            dacl_present != 0 && !dacl.is_null(),
            "converted security descriptor missing DACL"
        );
        // SAFETY: path_wide is NUL-terminated and dacl points into the live security descriptor sd.
        let status = unsafe {
            SetNamedSecurityInfoW(
                path_wide.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(std::io::Error::from_raw_os_error(status as i32))
                .with_context(|| format!("apply strict NTFS ACL to {}", dir.display()));
        }
        Ok(())
    })();

    // SAFETY: sd was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe {
        LocalFree(sd);
    }
    result
}

static CONFIG: OnceLock<PathBuf> = OnceLock::new();
static CONSOLE_STOP: Mutex<Option<Sender<()>>> = Mutex::new(None);
define_windows_service!(entry, service_main);

unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
    if matches!(
        ctrl_type,
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT
    ) {
        if let Ok(guard) = CONSOLE_STOP.lock()
            && let Some(tx) = guard.as_ref()
        {
            let _ = tx.send(());
        }
        return 1;
    }
    0
}

struct ConsoleCtrlGuard;

impl ConsoleCtrlGuard {
    fn install(tx: Sender<()>) -> Result<Self> {
        {
            let mut slot = CONSOLE_STOP
                .lock()
                .map_err(|_| anyhow::anyhow!("console stop lock poisoned"))?;
            *slot = Some(tx);
        }
        // SAFETY: console_ctrl_handler has the exact extern "system" PHANDLER_ROUTINE ABI
        // and only touches a Mutex-protected channel sender.
        if unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) } == 0 {
            if let Ok(mut slot) = CONSOLE_STOP.lock() {
                *slot = None;
            }
            return Err(std::io::Error::last_os_error())
                .context("register console Ctrl+C handler");
        }
        Ok(Self)
    }
}

impl Drop for ConsoleCtrlGuard {
    fn drop(&mut self) {
        // SAFETY: unregisters the previously registered static handler function.
        unsafe {
            SetConsoleCtrlHandler(Some(console_ctrl_handler), 0);
        }
        if let Ok(mut slot) = CONSOLE_STOP.lock() {
            *slot = None;
        }
    }
}

fn state_label(state: ServiceState) -> &'static str {
    match state {
        ServiceState::Running => "running",
        ServiceState::Stopped => "stopped",
        ServiceState::StartPending => "start_pending",
        ServiceState::StopPending => "stop_pending",
        ServiceState::ContinuePending => "continue_pending",
        ServiceState::PausePending => "pause_pending",
        ServiceState::Paused => "paused",
    }
}

fn start_type_label(start_type: ServiceStartType) -> &'static str {
    match start_type {
        ServiceStartType::AutoStart => "auto",
        ServiceStartType::OnDemand => "manual",
        ServiceStartType::Disabled => "disabled",
        ServiceStartType::BootStart => "boot",
        ServiceStartType::SystemStart => "system",
    }
}

pub(crate) fn wait_for_state(service: &Service, target: ServiceState, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Ok(st) = service.query_status()
            && st.current_state == target
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    false
}

fn format_toml_string(s: &str) -> String {
    toml::Value::String(s.to_owned()).to_string()
}

pub fn upsert_central_in_toml(
    raw: &str,
    url: &str,
    token: &str,
    agent_name: Option<&str>,
) -> Result<(String, config::CentralConfig)> {
    let existing = config::Config::parse(raw).map_err(anyhow::Error::msg)?;
    let mut central = existing.central;
    central.enabled = true;
    central.url = url.trim().to_owned();
    central.token = token.trim().to_owned();
    if let Some(name) = agent_name.map(str::trim).filter(|s| !s.is_empty()) {
        central.agent_name = Some(name.to_owned());
    }
    central.validate().map_err(anyhow::Error::msg)?;

    // Remove any existing uncommented [central] table section while preserving other comments/sections.
    let mut out_lines: Vec<&str> = Vec::new();
    let mut skipping_central = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && !trimmed.starts_with("[[") {
            if trimmed == "[central]" {
                skipping_central = true;
                continue;
            }
            skipping_central = false;
        }
        if !skipping_central {
            out_lines.push(line);
        }
    }
    while out_lines.last().is_some_and(|l| l.trim().is_empty()) {
        out_lines.pop();
    }

    let mut section = String::new();
    section.push_str("\n\n[central]\n");
    section.push_str("enabled = true\n");
    section.push_str(&format!("url = {}\n", format_toml_string(&central.url)));
    section.push_str(&format!("token = {}\n", format_toml_string(&central.token)));
    if let Some(name) = &central.agent_name {
        section.push_str(&format!("agent_name = {}\n", format_toml_string(name)));
    }
    section.push_str(&format!("sync_secs = {}\n", central.sync_secs));
    section.push_str(&format!("pull_settings = {}\n", central.pull_settings));
    section.push_str(&format!("pull_lists = {}\n", central.pull_lists));
    section.push_str(&format!("push_events = {}\n", central.push_events));
    section.push_str(&format!("share_bans = {}\n", central.share_bans));

    let updated = format!("{}{}", out_lines.join("\n"), section);
    config::Config::parse(&updated).map_err(anyhow::Error::msg)?;
    Ok((updated, central))
}

fn ensure_config_ready(config_path: &Path) -> Result<()> {
    ensure!(
        config_path.is_absolute(),
        "absolute configuration path required"
    );
    if !config_path.exists() {
        if let Some(parent) = config_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create config directory {}", parent.display()))?;
        }
        std::fs::write(config_path, config::default_toml())
            .with_context(|| format!("write default config {}", config_path.display()))?;
    }
    load(config_path)?;
    Ok(())
}

pub fn install_or_reinstall(
    config_path: &Path,
    start_mode: &str,
    reinstall: bool,
    auto_start: bool,
    server_url: Option<&str>,
    server_token: Option<&str>,
    agent_name: Option<&str>,
) -> Result<()> {
    let server_url = server_url.map(str::trim).filter(|s| !s.is_empty());
    let server_token = server_token.map(str::trim).filter(|s| !s.is_empty());
    let agent_name = agent_name.map(str::trim).filter(|s| !s.is_empty());
    ensure!(
        server_url.is_some() == server_token.is_some(),
        "--server-url and --server-token must be provided together"
    );
    ensure_config_ready(config_path)?;
    let configured_central = if let (Some(url), Some(token)) = (server_url, server_token) {
        let raw = std::fs::read_to_string(config_path)
            .with_context(|| format!("read config {}", config_path.display()))?;
        let (updated, central) = upsert_central_in_toml(&raw, url, token, agent_name)?;
        std::fs::write(config_path, updated)
            .with_context(|| format!("update central config in {}", config_path.display()))?;
        Some(central)
    } else {
        None
    };
    let cfg_loaded = load(config_path)?;
    if let Some(parent) = config_path.parent()
        && parent.exists()
        && is_safe_to_harden_dir(parent)
    {
        harden_data_directory(parent)?;
    }
    let start_type = match start_mode.trim().to_ascii_lowercase().as_str() {
        "auto" | "automatic" => ServiceStartType::AutoStart,
        "manual" | "demand" | "on-demand" => ServiceStartType::OnDemand,
        other => anyhow::bail!("invalid start mode '{other}': expected auto or manual"),
    };
    let executable_path = std::env::current_exe().context("resolve current executable path")?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .context("open Windows Service Control Manager (administrator privileges required)")?;
    let info = ServiceInfo {
        name: OsString::from(NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type,
        error_control: ServiceErrorControl::Normal,
        executable_path,
        launch_arguments: vec![
            OsString::from("service"),
            config_path.as_os_str().to_os_string(),
        ],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let service = if reinstall {
        match manager.open_service(
            NAME,
            ServiceAccess::QUERY_STATUS
                | ServiceAccess::STOP
                | ServiceAccess::CHANGE_CONFIG
                | ServiceAccess::START,
        ) {
            Ok(existing) => {
                if let Ok(st) = existing.query_status()
                    && st.current_state != ServiceState::Stopped
                {
                    let _ = existing.stop();
                    ensure!(
                        wait_for_state(&existing, ServiceState::Stopped, Duration::from_secs(10)),
                        "timed out waiting for GuardObserver service to stop before reinstall"
                    );
                }
                existing
                    .change_config(&info)
                    .context("update GuardObserver Windows service configuration")?;
                existing
            }
            Err(WinSvcError::Winapi(io))
                if io.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST_CODE) =>
            {
                manager
                    .create_service(
                        &info,
                        ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS,
                    )
                    .context("create GuardObserver Windows service")?
            }
            Err(e) => return Err(e).context("open GuardObserver Windows service for reinstall"),
        }
    } else {
        manager
            .create_service(
                &info,
                ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS,
            )
            .context("create GuardObserver Windows service")?
    };
    service
        .set_description(DESCRIPTION)
        .context("set GuardObserver service description")?;
    let failure_actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(10),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(30),
            },
        ]),
    };
    let _ = service.update_failure_actions(failure_actions);
    let _ = service.set_failure_actions_on_non_crash_failures(true);
    if let Some(central) = configured_central {
        let db_path = config_path.with_file_name(&cfg_loaded.database);
        if db_path.exists() {
            let db = Store::open(&db_path)?;
            db.set_central_override(&central)?;
        }
    }
    if auto_start {
        service
            .start(&[] as &[&OsStr])
            .context("start GuardObserver Windows service")?;
        anyhow::ensure!(
            wait_for_state(&service, ServiceState::Running, Duration::from_secs(30)),
            "GuardObserver did not reach Running. Check guard.last-error.txt"
        );
    }
    Ok(())
}

pub fn uninstall() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("open Windows Service Control Manager (administrator privileges required)")?;
    let service = manager
        .open_service(
            NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        )
        .context("open GuardObserver Windows service")?;
    if let Ok(st) = service.query_status()
        && st.current_state != ServiceState::Stopped
    {
        let _ = service.stop();
        ensure!(
            wait_for_state(&service, ServiceState::Stopped, Duration::from_secs(10)),
            "timed out waiting for GuardObserver service to stop before uninstall"
        );
    }
    service
        .delete()
        .context("delete GuardObserver Windows service")?;
    Ok(())
}

pub fn start_service() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("open Windows Service Control Manager (administrator privileges required)")?;
    let service = manager
        .open_service(NAME, ServiceAccess::START | ServiceAccess::QUERY_STATUS)
        .context("open GuardObserver Windows service")?;
    if let Ok(st) = service.query_status()
        && st.current_state == ServiceState::Running
    {
        return Ok(());
    }
    service
        .start(&[] as &[&OsStr])
        .context("start GuardObserver Windows service")?;
    let _ = wait_for_state(&service, ServiceState::Running, Duration::from_secs(6));
    Ok(())
}

pub fn stop_service() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("open Windows Service Control Manager (administrator privileges required)")?;
    let service = manager
        .open_service(NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)
        .context("open GuardObserver Windows service")?;
    if let Ok(st) = service.query_status()
        && st.current_state == ServiceState::Stopped
    {
        return Ok(());
    }
    service
        .stop()
        .context("stop GuardObserver Windows service")?;
    ensure!(
        wait_for_state(&service, ServiceState::Stopped, Duration::from_secs(10)),
        "timed out waiting for GuardObserver service to stop"
    );
    Ok(())
}

pub fn restart_service() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("open Windows Service Control Manager (administrator privileges required)")?;
    let service = manager
        .open_service(
            NAME,
            ServiceAccess::STOP | ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        )
        .context("open GuardObserver Windows service")?;
    if let Ok(st) = service.query_status()
        && st.current_state != ServiceState::Stopped
    {
        service
            .stop()
            .context("stop GuardObserver Windows service")?;
        ensure!(
            wait_for_state(&service, ServiceState::Stopped, Duration::from_secs(10)),
            "timed out waiting for GuardObserver service to stop"
        );
    }
    service
        .start(&[] as &[&OsStr])
        .context("start GuardObserver Windows service")?;
    let _ = wait_for_state(&service, ServiceState::Running, Duration::from_secs(6));
    Ok(())
}

pub fn query_service_status() -> Result<Value> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("open Windows Service Control Manager")?;
    let service = match manager.open_service(
        NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
    ) {
        Ok(s) => s,
        Err(WinSvcError::Winapi(io))
            if io.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST_CODE) =>
        {
            return Ok(json!({
                "installed": false,
                "name": NAME,
                "state": "not_installed",
                "binary_path": Value::Null,
                "start_type": Value::Null,
            }));
        }
        Err(WinSvcError::Winapi(io)) if io.raw_os_error() == Some(ERROR_ACCESS_DENIED_CODE) => {
            manager
                .open_service(NAME, ServiceAccess::QUERY_STATUS)
                .context("open GuardObserver Windows service")?
        }
        Err(e) => return Err(e).context("open GuardObserver Windows service"),
    };
    let st = service
        .query_status()
        .context("query GuardObserver service status")?;
    let cfg = service.query_config().ok();
    let binary_path = cfg
        .as_ref()
        .map(|c| c.executable_path.to_string_lossy().into_owned());
    let start_type = cfg.as_ref().map(|c| start_type_label(c.start_type));
    Ok(json!({
        "installed": true,
        "name": NAME,
        "state": state_label(st.current_state),
        "binary_path": binary_path,
        "start_type": start_type,
    }))
}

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
        run(path, rx, false, true, || {
            status(ServiceState::Running, 0)?;
            Ok(())
        })
    })();
    if let Err(e) = &result {
        let _ = std::fs::write(path.with_extension("last-error.txt"), format!("{e:#}"));
        append_audit_log(
            &path.with_file_name("guard.log"),
            &format!("service_error error={e:#}"),
        );
    }
    let _ = status(
        ServiceState::Stopped,
        if result.is_err() { 1064 } else { 0 },
    );
}

pub fn console(path: &Path, debug: bool) -> Result<()> {
    let (tx, rx) = mpsc::channel();
    let _guard = ConsoleCtrlGuard::install(tx)?;
    let _debug_guard = ConsoleDebugGuard::activate(debug);
    let res = run(path, rx, debug, false, || {
        println!(
            "GuardObserver: started{}",
            if debug { " (debug echo enabled)" } else { "" }
        );
        Ok(())
    });
    if let Err(e) = &res {
        append_audit_log(
            &path.with_file_name("guard.log"),
            &format!("console_error error={e:#}"),
        );
    } else {
        println!("GuardObserver: stopped");
    }
    res
}
fn clock() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

// Do not advance the event-time clock past unprocessed records. Enforcement
// uses wall time independently and always runs between bounded source batches.
fn reconciliation_due(backlog: bool, elapsed: Duration, rescan: bool, sync_due: bool) -> bool {
    !backlog || rescan || sync_due || elapsed >= Duration::from_millis(250)
}

fn run(
    path: &Path,
    rx: Receiver<()>,
    force_debug: bool,
    scm: bool,
    ready: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let mut cfg = load(path)?;
    let db_path = path.with_file_name(&cfg.database);
    let log_path = path.with_file_name("guard.log");
    let db = Store::open(&db_path)?;
    let (ov_poll, ov_ret) = db.get_general_overrides()?;
    if let Some(r) = ov_ret
        && r > cfg.retention_secs
        && r <= i64::MAX as u64
    {
        cfg.retention_secs = r;
    }
    cfg.overlays(&db)?;
    cfg.apply_general_overrides(ov_poll, ov_ret)
        .map_err(anyhow::Error::msg)?;
    let mut server = ipc::Server::new()?;
    let mut control = control::Control::from_config_and_store(&mut cfg, &db)?.with_paths(
        path.to_path_buf(),
        db_path.clone(),
        log_path.clone(),
    );
    if scm {
        control.time_sync = Some(crate::time_sync::TimeSync::default());
        // A broken updater must not interrupt firewall protection.
        match crate::service_update::Updater::open(&db, clock()?) {
            Ok(updater) => control.updater = Some(updater),
            Err(e) => append_audit_log(&log_path, &format!("updater_disabled error={e:#}")),
        }
    }
    if force_debug {
        control.enable_runtime_debug();
    }
    let mut m = Monitor::restore(db, cfg, clock()?)?;
    if let Ok(added) = m.db.seed_default_local_networks(control.trusted_config())
        && added > 0
    {
        append_audit_log(&log_path, &format!("seed_local_allowlist count={added}"));
    }
    control.start_external_ip_discovery();
    if !m.db.is_autodiscovery_done()? {
        let _ = control.discover_services(&mut m, true, true);
        let _ = m.db.mark_autodiscovery_done();
    }
    // Restore dynamic filters before touching a potentially long event backlog.
    if let Err(e) = control.update(&mut m, clock()?, true) {
        append_audit_log(&log_path, &format!("initial_apply_error {e:#}"));
    }
    let mut last_apply = Instant::now();
    ready()?;
    append_audit_log(
        &log_path,
        &format!(
            "service_start mode={} debug={} config={} db={}",
            control.mode_str(),
            control.is_debug(),
            path.display(),
            db_path.display()
        ),
    );
    control.flush_diagnostics();
    let mut maintenance = clock()?.saturating_add(60);
    let mut last_loop_err: Option<(String, Instant)> = None;
    let mut log_transient = |control: &mut control::Control, context: &str, err: &anyhow::Error| {
        let msg = format!("{context}: {err:#}");
        let should_log = !matches!(
            &last_loop_err,
            Some((prev, at)) if prev == &msg && at.elapsed() < Duration::from_secs(60)
        );
        if should_log {
            control.service_error(&msg);
            append_audit_log(&log_path, &format!("service_loop_error {msg}"));
            last_loop_err = Some((msg, Instant::now()));
        }
    };
    loop {
        let now = match clock() {
            Ok(t) => t,
            Err(e) => {
                log_transient(&mut control, "clock", &e);
                if rx.recv_timeout(Duration::from_secs(2)).is_ok() {
                    append_audit_log(&log_path, "service_stop reason=shutdown");
                    return Ok(());
                }
                continue;
            }
        };

        control.tick_updates(&m.db, now);
        let rescan = now >= maintenance;
        if rescan {
            let keep = m
                .retention
                .saturating_add(control.sources.config.max_window_secs());
            if let Err(e) = m.db.prune(now.saturating_sub(keep), now) {
                log_transient(&mut control, "prune", &e.into());
            }
            maintenance = now.saturating_add(60);
        }
        let full = if control.is_cleanup() {
            false
        } else {
            match control.sources.poll(&mut m, now, rescan) {
                Ok(v) => v,
                Err(e) => {
                    log_transient(&mut control, "poll", &e);
                    false
                }
            }
        };
        if !full
            && let Err(e) = m.idle(now)
        {
            log_transient(&mut control, "idle", &e);
        }
        if reconciliation_due(
            full,
            last_apply.elapsed(),
            rescan,
            control.central_sync_due(),
        ) {
            let at = clock().unwrap_or(now);
            if let Err(e) = control.update(&mut m, at, rescan) {
                log_transient(&mut control, "update", &e);
            }
            last_apply = Instant::now();
            control.maybe_sync_central(&mut m, at);
        }
        if full {
            control.flush_diagnostics();
            if rx.try_recv().is_ok() {
                append_audit_log(&log_path, "service_stop reason=shutdown");
                return Ok(());
            }
            for _ in 0..16 {
                match server.pump_activity(|q| match q {
                    cli::Request::Status
                    | cli::Request::CentralSyncResult { .. }
                    | cli::Request::Snapshot { .. }
                    | cli::Request::Blocked
                    | cli::Request::History { .. }
                    | cli::Request::Lists
                    | cli::Request::TrafficInfo
                    | cli::Request::ServiceLog { .. } => control.handle(&mut m, now, q),
                    _ => anyhow::bail!("processing backlog, try again shortly"),
                }) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        log_transient(&mut control, "ipc_backlog", &e);
                        break;
                    }
                }
            }
            continue;
        }
        let start = Instant::now();
        loop {
            let mut wake = false;
            for _ in 0..16 {
                let mut handled_wake = false;
                let res = server.pump_activity(|q| {
                    handled_wake = matches!(
                        q,
                        cli::Request::Configure { .. }
                            | cli::Request::ResetProtocol { .. }
                            | cli::Request::SetMode { .. }
                            | cli::Request::ObserveAfterCleanup
                            | cli::Request::EnforceWithTrustedIp { .. }
                            | cli::Request::UpdateGeneral { .. }
                            | cli::Request::InstallLatest
                            | cli::Request::ConfigureUpdates { .. }
                            | cli::Request::ConfigureCentral { .. }
                            | cli::Request::CentralSyncNow
                    );
                    control.handle(&mut m, clock()?, q)
                });
                wake |= handled_wake;
                match res {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        log_transient(&mut control, "ipc", &e);
                        break;
                    }
                }
            }
            if wake || control.central_sync_due() || control.backend_retry_due() {
                break;
            }
            let interval = Duration::from_secs(control.poll_secs());
            let Some(left) = interval.checked_sub(start.elapsed()) else {
                break;
            };
            let quantum = if server.is_connected() {
                Duration::from_millis(2)
            } else {
                Duration::from_millis(25)
            };
            match rx.recv_timeout(left.min(quantum)) {
                Err(RecvTimeoutError::Timeout) => {}
                _ => {
                    append_audit_log(&log_path, "service_stop reason=shutdown");
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sustained_backlog_cannot_starve_reconciliation_or_sync() {
        let mut elapsed = Duration::ZERO;
        let mut applied = Vec::new();
        for batch in 1..=100 {
            elapsed += Duration::from_millis(50);
            if reconciliation_due(true, elapsed, false, false) {
                applied.push(batch);
                elapsed = Duration::ZERO;
            }
        }
        assert_eq!(applied, (5..=100).step_by(5).collect::<Vec<_>>());
        assert!(reconciliation_due(true, Duration::ZERO, false, true));
        assert!(reconciliation_due(true, Duration::ZERO, true, false));
        assert!(reconciliation_due(false, Duration::ZERO, false, false));
    }

    #[test]
    fn continuous_queue_decisions_reach_the_sandbox_filter_between_batches() -> Result<()> {
        // The unit-test driver is isolated from live Windows filters.
        let cfg = crate::load(Path::new("guard.example.toml"))?;
        let mut c = crate::control::Control::new(&cfg)?;
        let mut m = Monitor::restore(Store::open(Path::new(":memory:"))?, cfg, 100)?;
        let mut elapsed = Duration::ZERO;
        let mut record = 0;
        for batch in 0..20u32 {
            for i in 0..50 {
                let ip = std::net::Ipv4Addr::from(0xc612_0001 + batch * 50 + i);
                for _ in 0..3 {
                    record += 1;
                    m.process(
                        crate::events::Event {
                            ip: Some(ip.into()),
                            at: 100,
                            record,
                            username: None,
                        },
                        100,
                    )?;
                }
            }
            elapsed += Duration::from_millis(50);
            if reconciliation_due(true, elapsed, false, false) {
                assert_eq!(m.pending_filters.len(), 250);
                c.update(&mut m, 100, false)?;
                let status = c.handle(&mut m, 100, crate::cli::Request::Status)?;
                let expected = 50 * (batch + 1);
                assert_eq!(status["filter_latency"][0], expected);
                assert_eq!(status["enforcement"]["applied"], expected);
                assert!(m.pending_filters.is_empty());
                elapsed = Duration::ZERO;
            }
        }
        assert_eq!(record, 3_000);
        Ok(())
    }

    #[test]
    fn safe_data_dir_guard_rejects_system_roots() {
        for unsafe_dir in [
            r"C:\",
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:\Users",
            r"C:\Users\Administrator",
            r"C:\Program Files",
            r"C:\ProgramData",
            r"C:\Temp",
            "relative\\dir",
        ] {
            assert!(
                !is_safe_to_harden_dir(Path::new(unsafe_dir)),
                "expected unsafe: {unsafe_dir}"
            );
        }
        for safe_dir in [
            r"C:\ProgramData\RustGuard",
            r"C:\Guard",
            r"C:\Users\Admin\AppData\Local\Temp\rustguard-test",
        ] {
            assert!(
                is_safe_to_harden_dir(Path::new(safe_dir)),
                "expected safe: {safe_dir}"
            );
        }
    }

    #[test]
    fn audit_log_appends_and_rotates() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "rustguard-audit-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir)?;
        let log_path = dir.join("guard.log");
        let backup_path = dir.join("guard.log.1");

        append_audit_log_with_limit(&log_path, "event_one\nwith_newline", 80);
        let first = std::fs::read_to_string(&log_path)?;
        assert!(first.contains("event_one with_newline"));
        assert!(!backup_path.exists());

        // Write enough data to trigger rotation on the next call.
        append_audit_log_with_limit(&log_path, "event_two_padding_payload_0123456789abcdef", 80);
        append_audit_log_with_limit(&log_path, "event_three_after_rotate", 80);

        assert!(backup_path.exists());
        let backup_text = std::fs::read_to_string(&backup_path)?;
        let current_text = std::fs::read_to_string(&log_path)?;
        assert!(backup_text.contains("event_one with_newline"));
        assert!(current_text.contains("event_three_after_rotate"));
        assert!(!current_text.contains("event_one"));

        // Tail reading combines rotated backup + current file cleanly.
        let tail_all = read_audit_log_tail(&log_path, 10);
        assert_eq!(tail_all.len(), 3);
        assert!(tail_all[0].contains("event_one with_newline"));
        assert!(tail_all[1].contains("event_two_padding_payload"));
        assert!(tail_all[2].contains("event_three_after_rotate"));

        let tail_two = read_audit_log_tail(&log_path, 2);
        assert_eq!(tail_two.len(), 2);
        assert!(tail_two[0].contains("event_two_padding_payload"));
        assert!(tail_two[1].contains("event_three_after_rotate"));

        let tail_one = read_audit_log_tail(&log_path, 1);
        assert_eq!(tail_one.len(), 1);
        assert!(tail_one[0].contains("event_three_after_rotate"));

        // Missing file returns empty Vec cleanly.
        let missing = read_audit_log_tail(&dir.join("does-not-exist.log"), 100);
        assert!(missing.is_empty());

        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn read_audit_log_tail_clamps_to_max_1000() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "rustguard-audit-clamp-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir)?;
        let log_path = dir.join("guard.log");
        let content: String = (1..=1200).map(|i| format!("line-{i}\n")).collect();
        std::fs::write(&log_path, content)?;

        let lines = read_audit_log_tail(&log_path, 5000);
        assert_eq!(lines.len(), 1000);
        assert_eq!(lines.first().map(String::as_str), Some("line-201"));
        assert_eq!(lines.last().map(String::as_str), Some("line-1200"));
        assert!(read_audit_log_tail(&log_path, 0).is_empty());

        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn upsert_central_in_toml_adds_and_replaces_cleanly() -> Result<()> {
        let base = config::default_toml();
        let (first, cfg1) = upsert_central_in_toml(
            base,
            "https://central.example.com:8443",
            "tok-alpha",
            Some("win-srv-01"),
        )?;
        assert!(cfg1.enabled);
        assert_eq!(cfg1.url, "https://central.example.com:8443");
        assert_eq!(cfg1.token, "tok-alpha");
        assert_eq!(cfg1.agent_name.as_deref(), Some("win-srv-01"));

        let parsed1 = config::Config::parse(&first).map_err(anyhow::Error::msg)?;
        assert_eq!(parsed1.central, cfg1);

        // Second upsert replaces the existing [central] section cleanly without duplicating headers.
        let (second, cfg2) = upsert_central_in_toml(
            &first,
            "https://central2.example.com/rg",
            "tok-beta",
            None,
        )?;
        assert_eq!(second.matches("[central]").count(), 2); // 1 commented in example + 1 active
        let parsed2 = config::Config::parse(&second).map_err(anyhow::Error::msg)?;
        assert_eq!(parsed2.central, cfg2);
        assert_eq!(parsed2.central.url, "https://central2.example.com/rg");
        assert_eq!(parsed2.central.token, "tok-beta");
        assert_eq!(parsed2.central.agent_name.as_deref(), Some("win-srv-01"));
        Ok(())
    }
}
