use super::{
    client::{self, Snapshot},
    dpi,
};
use crate::request::Request;
use serde_json::Value;
use std::{
    cell::RefCell,
    ffi::{OsStr, OsString},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_service::{
    Error as WinSvcError,
    service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl,
        ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType,
        ServiceState, ServiceType,
    },
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
        System::{
            LibraryLoader::GetModuleHandleW,
            Registry::{
                HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, REG_DWORD, RegCloseKey, RegOpenKeyExW,
                RegQueryValueExW,
            },
            RemoteDesktop::{
                WTS_CLIENT_ADDRESS, WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
                WTSClientAddress, WTSFreeMemory, WTSQuerySessionInformationW,
            },
            Threading::{
                GetCurrentProcess, GetExitCodeProcess, INFINITE, OpenProcessToken,
                WaitForSingleObject,
            },
        },
        UI::{
            Controls::Dialogs::*,
            Input::KeyboardAndMouse::EnableWindow,
            Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW, ShellExecuteW},
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

const SERVICE_NAME: &str = "GuardObserver";
const SERVICE_DISPLAY_NAME: &str = "RustGuard Observer Service";
const SERVICE_DESCRIPTION: &str =
    "Monitors authentication logs and enforces RustGuard IP blocking rules";
const DEFAULT_CONFIG_TOML: &str = include_str!("../../guard.example.toml");

const ERROR_ACCESS_DENIED_CODE: i32 = 5;
const ERROR_SERVICE_DOES_NOT_EXIST_CODE: i32 = 1060;
const ERROR_CANCELLED_CODE: i32 = 1223;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Returns `true` if the current desktop process is running with an elevated (Administrator) token.
pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Launches a new elevated copy of the current executable via UAC (`runas`).
/// Returns `true` if Windows accepted the launch so the caller can exit the non-elevated instance.
pub fn restart_as_admin(parent: HWND) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe_w = wide(&exe.to_string_lossy());
    let dir_w = exe.parent().map(|p| wide(&p.to_string_lossy()));
    // SAFETY: UTF-16 strings remain valid for the synchronous ShellExecuteW call.
    let res = unsafe {
        ShellExecuteW(
            parent,
            w!("runas"),
            exe_w.as_ptr(),
            null(),
            dir_w.as_ref().map_or(null(), |v| v.as_ptr()),
            SW_SHOWNORMAL,
        )
    };
    (res as isize) > 32
}

pub fn is_ipc_access_denied(error: &str) -> bool {
    let lower = error.to_lowercase();
    lower.contains("os error 5")
        || lower.contains("отказано в доступе")
        || lower.contains("access is denied")
        || lower.contains("access denied")
}

pub(crate) fn parse_wts_client_address(family: u32, address: &[u8; 20]) -> Option<IpAddr> {
    let ip = match family {
        // AF_INET
        2 => IpAddr::V4(Ipv4Addr::new(
            address[2], address[3], address[4], address[5],
        )),
        // AF_INET6
        23 => {
            let octets: [u8; 16] = address[2..18].try_into().ok()?;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return None,
    };
    let ip = guard_core::normalize(ip);
    if ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    Some(ip)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcpRowOwnerPid {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
    dw_owning_pid: u32,
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedTcpTable(
        p_tcp_table: *mut u8,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
}

const MIB_TCP_STATE_ESTAB: u32 = 5;
const AF_INET_U32: u32 = 2;
const TCP_TABLE_OWNER_PID_CONNECTIONS: u32 = 4;

fn detect_local_rdp_port() -> u16 {
    let subkey_w = wide(r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp");
    let value_w = wide("PortNumber");
    let mut key: HKEY = null_mut();
    // SAFETY: reading HKLM DWORD with KEY_QUERY_VALUE and closing key handle.
    unsafe {
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut key,
        ) != ERROR_SUCCESS
        {
            return 3389;
        }
        let mut ty: u32 = 0;
        let mut data: u32 = 0;
        let mut len: u32 = std::mem::size_of::<u32>() as u32;
        let status = RegQueryValueExW(
            key,
            value_w.as_ptr(),
            null_mut(),
            &mut ty,
            (&mut data as *mut u32).cast(),
            &mut len,
        );
        RegCloseKey(key);
        if status == ERROR_SUCCESS && ty == REG_DWORD && len == 4 && (1..=65535).contains(&data) {
            data as u16
        } else {
            3389
        }
    }
}

fn active_rdp_tcp_peers(rdp_port: u16) -> Vec<IpAddr> {
    let mut size: u32 = 0;
    let mut buf: Vec<u8> = Vec::new();
    // SAFETY: GetExtendedTcpTable writes up to `size` bytes into `buf` after sizing query.
    unsafe {
        let mut status = GetExtendedTcpTable(
            null_mut(),
            &mut size,
            0,
            AF_INET_U32,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        );
        for _ in 0..3 {
            if status != ERROR_INSUFFICIENT_BUFFER || size < 4 {
                break;
            }
            buf.resize(size as usize, 0);
            status = GetExtendedTcpTable(
                buf.as_mut_ptr(),
                &mut size,
                0,
                AF_INET_U32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            );
            if status == NO_ERROR {
                break;
            }
        }
        if status != NO_ERROR || buf.len() < 4 {
            return Vec::new();
        }
        let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
        let max_rows = (buf.len() - 4) / row_size;
        let n = count.min(max_rows);
        let mut peers = Vec::new();
        for i in 0..n {
            let offset = 4 + i * row_size;
            let row = std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const MibTcpRowOwnerPid);
            if row.dw_state != MIB_TCP_STATE_ESTAB {
                continue;
            }
            let local_port = u16::from_be(row.dw_local_port as u16);
            if local_port != rdp_port {
                continue;
            }
            let ip = guard_core::normalize(IpAddr::V4(Ipv4Addr::from(
                row.dw_remote_addr.to_ne_bytes(),
            )));
            if ip.is_unspecified() || ip.is_loopback() {
                continue;
            }
            if !peers.contains(&ip) {
                peers.push(ip);
            }
        }
        peers
    }
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !is_cgnat
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_unique_local
                && !is_link_local
        }
    }
}

pub(crate) fn select_best_rdp_peer_ip(tcp_peers: &[IpAddr], wts_ip: Option<IpAddr>) -> Option<IpAddr> {
    let valid_peers: Vec<IpAddr> = tcp_peers
        .iter()
        .map(|&ip| guard_core::normalize(ip))
        .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
        .collect();
    if let Some(&pub_ip) = valid_peers.iter().find(|&&ip| is_public_ip(ip)) {
        return Some(pub_ip);
    }
    if let Some(&lan_ip) = valid_peers.first() {
        return Some(lan_ip);
    }
    wts_ip
        .map(guard_core::normalize)
        .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
}

fn query_wts_client_ip() -> Option<IpAddr> {
    unsafe {
        let mut buf: *mut u16 = null_mut();
        let mut bytes: u32 = 0;
        let ok = WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSClientAddress,
            &mut buf,
            &mut bytes,
        );
        if ok == 0 || buf.is_null() {
            return None;
        }
        let parsed = if (bytes as usize) >= std::mem::size_of::<WTS_CLIENT_ADDRESS>() {
            let addr = &*(buf as *const WTS_CLIENT_ADDRESS);
            parse_wts_client_address(addr.AddressFamily, &addr.Address)
        } else {
            None
        };
        WTSFreeMemory(buf.cast());
        parsed
    }
}

/// Detects the remote client IP if the current Windows session is an active RDP session.
/// Prefers the real external TCP peer IP seen by Windows Firewall over WTSClientAddress (which
/// behind NAT/VPN often reports the client's internal LAN IP).
pub fn current_rdp_client_ip() -> Option<IpAddr> {
    let wts_ip = query_wts_client_ip();
    let is_remote = wts_ip.is_some() || unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 };
    if !is_remote {
        return None;
    }
    let rdp_port = detect_local_rdp_port();
    let tcp_peers = active_rdp_tcp_peers(rdp_port);
    select_best_rdp_peer_ip(&tcp_peers, wts_ip)
}

/// Returns `true` if `ip` is covered by `lists["allow"]`, `lists["trusted_config"]`, or `lists["central_allow"]`.
pub fn is_ip_trusted(ip: IpAddr, snap: &Snapshot) -> bool {
    for key in ["allow", "trusted_config", "central_allow"] {
        if let Some(arr) = snap.lists[key].as_array() {
            for entry in arr.iter().filter_map(Value::as_str) {
                if let Ok(net) = entry.trim().parse::<guard_core::Network>()
                    && net.contains(ip)
                {
                    return true;
                }
            }
        }
    }
    false
}

pub(crate) fn mode_label(mode: Option<&str>) -> &'static str {
    match mode {
        Some("observe") => "Наблюдение",
        Some("enforce") => "Применение",
        Some("cleanup") => "Очистка",
        _ => "Неизвестно",
    }
}

pub(crate) fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let rem = secs % 60;
    if days > 0 {
        format!("{days}д {hours}ч {mins:02}м")
    } else if hours > 0 {
        format!("{hours}ч {mins:02}м")
    } else if mins > 0 {
        format!("{mins}м {rem:02}с")
    } else {
        format!("{rem}с")
    }
}

pub(crate) fn default_config_path() -> PathBuf {
    if let Some(program_data) = std::env::var_os("ProgramData")
        && !program_data.is_empty()
    {
        return PathBuf::from(program_data)
            .join("RustGuard")
            .join("guard.toml");
    }
    std::env::current_exe()
        .ok()
        .map(|p| p.with_file_name("guard.toml"))
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\RustGuard\guard.toml"))
}

pub(crate) fn find_guard_core_exe() -> Result<PathBuf, String> {
    let current = std::env::current_exe()
        .map_err(|e| format!("Не удалось определить путь к RustGuard.exe: {e}"))?;
    let sibling = current.with_file_name("guard-core.exe");
    if sibling.is_file() {
        return Ok(sibling);
    }
    Err(format!(
        "Не найден исполняемый файл службы guard-core.exe рядом с RustGuard.exe:\n{}",
        sibling.display()
    ))
}

pub(crate) fn extract_config_path_from_command(cmd: &str) -> Option<String> {
    let tokens = split_windows_args(cmd);
    let idx = tokens
        .iter()
        .position(|t| t.eq_ignore_ascii_case("service"))?;
    let cfg = tokens.get(idx + 1)?.trim();
    if cfg.is_empty() {
        None
    } else {
        Some(cfg.to_owned())
    }
}

fn split_windows_args(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in cmd.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub(crate) fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c.is_whitespace() || c == '"') {
        return arg.to_owned();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            c => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(c);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn is_access_denied(err: &WinSvcError) -> bool {
    matches!(err, WinSvcError::Winapi(io) if io.raw_os_error() == Some(ERROR_ACCESS_DENIED_CODE))
}

fn scm_error_text(err: &WinSvcError) -> String {
    if let WinSvcError::Winapi(io) = err {
        return match io.raw_os_error() {
            Some(ERROR_ACCESS_DENIED_CODE) => {
                "Нет прав доступа (требуется запуск от имени администратора).".into()
            }
            Some(ERROR_SERVICE_DOES_NOT_EXIST_CODE) => {
                "Служба GuardObserver не установлена.".into()
            }
            _ => format!("Ошибка SCM: {io}"),
        };
    }
    format!("Ошибка SCM: {err}")
}

#[derive(Debug, Clone)]
pub(crate) struct ScmInfo {
    pub installed: bool,
    pub label: String,
    pub configured_path: Option<String>,
}

pub(crate) fn query_scm_info() -> ScmInfo {
    let manager = match ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    {
        Ok(m) => m,
        Err(e) => {
            return ScmInfo {
                installed: false,
                label: scm_error_text(&e),
                configured_path: None,
            };
        }
    };
    let service = match manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
    ) {
        Ok(s) => s,
        Err(WinSvcError::Winapi(io))
            if io.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST_CODE) =>
        {
            return ScmInfo {
                installed: false,
                label: "Не установлена".into(),
                configured_path: None,
            };
        }
        Err(WinSvcError::Winapi(io)) if io.raw_os_error() == Some(ERROR_ACCESS_DENIED_CODE) => {
            match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
                Ok(s) => s,
                Err(_) => {
                    return ScmInfo {
                        installed: false,
                        label: "Нет прав доступа".into(),
                        configured_path: None,
                    };
                }
            }
        }
        Err(e) => {
            return ScmInfo {
                installed: false,
                label: scm_error_text(&e),
                configured_path: None,
            };
        }
    };
    let configured_path = service.query_config().ok().and_then(|cfg| {
        let cmd = cfg.executable_path.to_string_lossy();
        extract_config_path_from_command(&cmd)
    });
    let label = match service.query_status() {
        Ok(st) => match st.current_state {
            ServiceState::Running => "Запущена".into(),
            ServiceState::Stopped => "Остановлена".into(),
            ServiceState::StartPending => "Запуск…".into(),
            ServiceState::StopPending => "Остановка…".into(),
            ServiceState::ContinuePending => "Возобновление…".into(),
            ServiceState::PausePending => "Приостановка…".into(),
            ServiceState::Paused => "Приостановлена".into(),
        },
        Err(e) => scm_error_text(&e),
    };
    ScmInfo {
        installed: true,
        label,
        configured_path,
    }
}

fn wait_for_state(
    service: &windows_service::service::Service,
    target: ServiceState,
    timeout: Duration,
) -> bool {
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

fn confirm_uac_elevation(parent: HWND, action_desc: &str) -> bool {
    let msg = format!(
        "Для операции «{action_desc}» требуются права администратора.\n\nВыполнить операцию от имени администратора (UAC)?"
    );
    unsafe {
        MessageBoxW(
            parent,
            wide(&msg).as_ptr(),
            w!("Требуются права администратора"),
            MB_YESNO | MB_ICONWARNING,
        ) == IDYES
    }
}

fn run_elevated_guard_core(parent: HWND, args: &[String]) -> Result<(), String> {
    let exe = find_guard_core_exe()?;
    let exe_w = wide(&exe.to_string_lossy());
    let params_str = args
        .iter()
        .map(|a| quote_win_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    let params_w = wide(&params_str);
    let verb_w = wide("runas");
    let dir_w = exe.parent().map(|p| wide(&p.to_string_lossy()));

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: parent,
        lpVerb: verb_w.as_ptr(),
        lpFile: exe_w.as_ptr(),
        lpParameters: params_w.as_ptr(),
        lpDirectory: dir_w.as_ref().map_or(null(), |v| v.as_ptr()),
        nShow: SW_HIDE,
        ..Default::default()
    };

    // SAFETY: All UTF-16 buffers outlive ShellExecuteExW, and hProcess is closed on exit.
    unsafe {
        if ShellExecuteExW(&mut sei) == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_CANCELLED_CODE) {
                return Err("Операция отменена пользователем в запросе UAC.".into());
            }
            return Err(format!("Не удалось запустить guard-core.exe с правами администратора: {err}"));
        }
        if !sei.hProcess.is_null() {
            WaitForSingleObject(sei.hProcess, INFINITE);
            let mut exit_code: u32 = 1;
            let got = GetExitCodeProcess(sei.hProcess, &mut exit_code);
            CloseHandle(sei.hProcess);
            if got == 0 {
                return Err("Не удалось получить код завершения guard-core.exe.".into());
            }
            if exit_code != 0 {
                return Err(format!(
                    "Команда guard-core.exe завершилась с кодом {exit_code}. Проверьте путь к конфигурации и права доступа."
                ));
            }
        }
    }
    Ok(())
}

enum ScmOpError {
    AccessDenied,
    Message(String),
}

impl From<WinSvcError> for ScmOpError {
    fn from(err: WinSvcError) -> Self {
        if is_access_denied(&err) {
            Self::AccessDenied
        } else {
            Self::Message(scm_error_text(&err))
        }
    }
}

fn validate_config_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Укажите путь к файлу конфигурации guard.toml.".into());
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err("Сетевой путь не поддерживается. Укажите локальный путь к guard.toml.".into());
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err("Укажите абсолютный путь к файлу конфигурации (например, C:\\ProgramData\\RustGuard\\guard.toml).".into());
    }
    Ok(path)
}

fn ensure_config_file(path: &Path) -> Result<(), ScmOpError> {
    if path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        if e.raw_os_error() == Some(ERROR_ACCESS_DENIED_CODE) {
            return Err(ScmOpError::AccessDenied);
        }
        return Err(ScmOpError::Message(format!(
            "Не удалось создать каталог {}: {e}",
            parent.display()
        )));
    }
    if let Err(e) = std::fs::write(path, DEFAULT_CONFIG_TOML) {
        if e.raw_os_error() == Some(ERROR_ACCESS_DENIED_CODE) {
            return Err(ScmOpError::AccessDenied);
        }
        return Err(ScmOpError::Message(format!(
            "Не удалось создать файл конфигурации {}: {e}",
            path.display()
        )));
    }
    Ok(())
}

fn install_or_reinstall_direct(
    config_path: &Path,
    auto_boot: bool,
    start_now: bool,
    reinstall: bool,
) -> Result<String, ScmOpError> {
    let exe = find_guard_core_exe().map_err(ScmOpError::Message)?;
    ensure_config_file(config_path)?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let start_type = if auto_boot {
        ServiceStartType::AutoStart
    } else {
        ServiceStartType::OnDemand
    };
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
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
            SERVICE_NAME,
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
                    if !wait_for_state(&existing, ServiceState::Stopped, Duration::from_secs(10)) {
                        return Err(ScmOpError::Message(
                            "Не удалось дождаться остановки службы перед переустановкой.".into(),
                        ));
                    }
                }
                existing.change_config(&info)?;
                existing
            }
            Err(WinSvcError::Winapi(io))
                if io.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST_CODE) =>
            {
                manager.create_service(
                    &info,
                    ServiceAccess::CHANGE_CONFIG
                        | ServiceAccess::START
                        | ServiceAccess::QUERY_STATUS,
                )?
            }
            Err(e) => return Err(e.into()),
        }
    } else {
        manager.create_service(
            &info,
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        )?
    };

    let _ = service.set_description(SERVICE_DESCRIPTION);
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

    let mut note = if reinstall {
        format!(
            "Служба GuardObserver успешно переустановлена.\r\nКонфигурация: {}",
            config_path.display()
        )
    } else {
        format!(
            "Служба GuardObserver успешно установлена.\r\nКонфигурация: {}",
            config_path.display()
        )
    };
    if start_now {
        service.start(&[] as &[&OsStr])?;
        if wait_for_state(&service, ServiceState::Running, Duration::from_secs(6)) {
            note.push_str("\r\nСостояние: Запущена.");
        } else {
            note.push_str("\r\nКоманда запуска отправлена (служба запускается).");
        }
    }
    Ok(note)
}

fn install_or_reinstall_service(
    parent: HWND,
    config_path: &Path,
    auto_boot: bool,
    start_now: bool,
    reinstall: bool,
) -> Result<String, String> {
    match install_or_reinstall_direct(config_path, auto_boot, start_now, reinstall) {
        Ok(msg) => Ok(msg),
        Err(ScmOpError::Message(e)) => Err(e),
        Err(ScmOpError::AccessDenied) => {
            let desc = if reinstall {
                "Переустановка службы GuardObserver"
            } else {
                "Установка службы GuardObserver"
            };
            if !confirm_uac_elevation(parent, desc) {
                return Err("Операция отменена.".into());
            }
            let mut args = vec![
                "svc".to_owned(),
                if reinstall { "reinstall" } else { "install" }.to_owned(),
                config_path.to_string_lossy().into_owned(),
            ];
            if !auto_boot {
                args.push("--manual".to_owned());
            }
            if !start_now {
                args.push("--no-start".to_owned());
            }
            run_elevated_guard_core(parent, &args)?;
            let status = query_scm_info();
            Ok(format!(
                "{}.\r\nКонфигурация: {}\r\nСостояние: {}",
                if reinstall {
                    "Служба GuardObserver переустановлена"
                } else {
                    "Служба GuardObserver установлена"
                },
                config_path.display(),
                status.label
            ))
        }
    }
}

fn uninstall_service_direct() -> Result<String, ScmOpError> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    )?;
    if let Ok(st) = service.query_status()
        && st.current_state != ServiceState::Stopped
    {
        let _ = service.stop();
        if !wait_for_state(&service, ServiceState::Stopped, Duration::from_secs(10)) {
            return Err(ScmOpError::Message(
                "Не удалось дождаться остановки службы перед удалением.".into(),
            ));
        }
    }
    service.delete()?;
    Ok("Служба GuardObserver удалена из диспетчера служб Windows.".into())
}

fn uninstall_service(parent: HWND) -> Result<String, String> {
    match uninstall_service_direct() {
        Ok(msg) => Ok(msg),
        Err(ScmOpError::Message(e)) => Err(e),
        Err(ScmOpError::AccessDenied) => {
            if !confirm_uac_elevation(parent, "Удаление службы GuardObserver") {
                return Err("Операция отменена.".into());
            }
            run_elevated_guard_core(parent, &["svc".into(), "uninstall".into()])?;
            Ok("Служба GuardObserver удалена из диспетчера служб Windows.".into())
        }
    }
}

fn start_service_direct() -> Result<String, ScmOpError> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::START | ServiceAccess::QUERY_STATUS,
    )?;
    if let Ok(st) = service.query_status()
        && st.current_state == ServiceState::Running
    {
        return Ok("Служба GuardObserver уже запущена.".into());
    }
    service.start(&[] as &[&OsStr])?;
    if wait_for_state(&service, ServiceState::Running, Duration::from_secs(6)) {
        Ok("Служба GuardObserver успешно запущена.".into())
    } else {
        Ok("Команда запуска отправлена (служба запускается).".into())
    }
}

fn start_service(parent: HWND) -> Result<String, String> {
    match start_service_direct() {
        Ok(msg) => Ok(msg),
        Err(ScmOpError::Message(e)) => Err(e),
        Err(ScmOpError::AccessDenied) => {
            if !confirm_uac_elevation(parent, "Запуск службы GuardObserver") {
                return Err("Операция отменена.".into());
            }
            run_elevated_guard_core(parent, &["svc".into(), "start".into()])?;
            Ok("Служба GuardObserver запущена.".into())
        }
    }
}

fn stop_service_direct() -> Result<String, ScmOpError> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
    )?;
    if let Ok(st) = service.query_status()
        && st.current_state == ServiceState::Stopped
    {
        return Ok("Служба GuardObserver уже остановлена.".into());
    }
    service.stop()?;
    if wait_for_state(&service, ServiceState::Stopped, Duration::from_secs(6)) {
        Ok("Служба GuardObserver остановлена.".into())
    } else {
        Ok("Команда остановки отправлена (служба останавливается).".into())
    }
}

fn stop_service(parent: HWND) -> Result<String, String> {
    match stop_service_direct() {
        Ok(msg) => Ok(msg),
        Err(ScmOpError::Message(e)) => Err(e),
        Err(ScmOpError::AccessDenied) => {
            if !confirm_uac_elevation(parent, "Остановка службы GuardObserver") {
                return Err("Операция отменена.".into());
            }
            run_elevated_guard_core(parent, &["svc".into(), "stop".into()])?;
            Ok("Служба GuardObserver остановлена.".into())
        }
    }
}

fn restart_service_direct() -> Result<String, ScmOpError> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
    )?;
    if let Ok(st) = service.query_status()
        && st.current_state != ServiceState::Stopped
    {
        service.stop()?;
        if !wait_for_state(&service, ServiceState::Stopped, Duration::from_secs(8)) {
            return Err(ScmOpError::Message(
                "Не удалось дождаться остановки службы для перезапуска.".into(),
            ));
        }
    }
    service.start(&[] as &[&OsStr])?;
    if wait_for_state(&service, ServiceState::Running, Duration::from_secs(6)) {
        Ok("Служба GuardObserver перезапущена.".into())
    } else {
        Ok("Команда перезапуска отправлена (служба запускается).".into())
    }
}

fn restart_service(parent: HWND) -> Result<String, String> {
    match restart_service_direct() {
        Ok(msg) => Ok(msg),
        Err(ScmOpError::Message(e)) => Err(e),
        Err(ScmOpError::AccessDenied) => {
            if !confirm_uac_elevation(parent, "Перезапуск службы GuardObserver") {
                return Err("Операция отменена.".into());
            }
            run_elevated_guard_core(parent, &["svc".into(), "restart".into()])?;
            Ok("Служба GuardObserver перезапущена.".into())
        }
    }
}

/// First-run prompt when the GUI starts and `GuardObserver` is not yet installed.
/// Installs and starts the service with default settings if confirmed.
pub fn offer_default_install_if_missing(parent: HWND) -> Vec<Request> {
    let scm = query_scm_info();
    if scm.installed {
        return Vec::new();
    }
    let default_cfg = default_config_path();
    let msg = format!(
        "Служба Windows «{SERVICE_NAME}» не установлена.\n\nУстановить и запустить службу по умолчанию сейчас?\nКонфигурация: {}\n\n• Да — установить и запустить по умолчанию\n• Нет — открыть окно настройки службы\n• Отмена — продолжить без установки",
        default_cfg.display()
    );
    let choice = unsafe {
        MessageBoxW(
            parent,
            wide(&msg).as_ptr(),
            w!("RustGuard — Установка службы"),
            MB_YESNOCANCEL | MB_ICONQUESTION,
        )
    };
    match choice {
        IDYES => match install_or_reinstall_service(parent, &default_cfg, true, true, false) {
            Ok(ok_msg) => {
                unsafe {
                    MessageBoxW(
                        parent,
                        wide(&ok_msg).as_ptr(),
                        w!("RustGuard — Служба установлена"),
                        MB_OK | MB_ICONINFORMATION,
                    );
                }
                vec![Request::Status]
            }
            Err(err_msg) => {
                unsafe {
                    MessageBoxW(
                        parent,
                        wide(&err_msg).as_ptr(),
                        w!("RustGuard — Установка службы"),
                        MB_OK | MB_ICONWARNING,
                    );
                }
                Vec::new()
            }
        },
        IDNO => show(parent, None, "Служба не установлена."),
        _ => Vec::new(),
    }
}

pub(crate) fn format_telemetry(snap: Option<&Snapshot>, error: &str) -> String {
    let Some(s) = snap else {
        let detail = if error.trim().is_empty() {
            "Проверьте запуск GuardObserver и права администратора."
        } else {
            error.trim()
        };
        return format!(
            "Подключение IPC: отсутствует\r\nПричина: {detail}\r\n\r\nВы можете установить или запустить службу кнопками выше."
        );
    };
    let st = &s.status;
    let version = st["version"].as_str().unwrap_or("—");
    let uptime = st["uptime_secs"]
        .as_u64()
        .map(format_uptime)
        .unwrap_or_else(|| "—".into());
    let mode = mode_label(st["mode"].as_str());
    let mode_suffix = if st["mode_overridden"].as_bool().unwrap_or(false) {
        " (переопределён вручную)"
    } else {
        ""
    };
    let poll = st["poll_secs"]
        .as_u64()
        .map(|n| format!("{n} с"))
        .unwrap_or_else(|| "—".into());
    let retention = st["retention_secs"]
        .as_u64()
        .map(format_uptime)
        .unwrap_or_else(|| "—".into());
    let desired = st["desired_count"]
        .as_u64()
        .map(|n| n.to_string())
        .unwrap_or_else(|| "0".into());
    let cursor = st["cursor"]
        .as_u64()
        .map(|n| n.to_string())
        .unwrap_or_else(|| "—".into());
    let fw_errors: Vec<&str> = st["firewall_errors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let errors_block = if fw_errors.is_empty() {
        "Ошибки Firewall: нет".to_owned()
    } else {
        format!(
            "Ошибки Firewall ({}):\r\n  - {}",
            fw_errors.len(),
            fw_errors.join("\r\n  - ")
        )
    };
    format!(
        "Подключение IPC: активно\r\nВерсия службы: {version}\r\nВремя работы: {uptime}\r\nРежим Firewall: {mode}{mode_suffix}\r\nИнтервал опроса: {poll}   |   Хранение журнала: {retention}\r\nАктивных блокировок (desired): {desired}   |   Курсор Event Log: {cursor}\r\n{errors_block}"
    )
}

pub(crate) fn format_firewall_audit(v: &Value) -> String {
    let rules = v["managed_rules"].as_u64().unwrap_or(0);
    let addrs: Vec<&str> = v["addresses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let mut out = format!(
        "Аудит Windows Firewall (правила RustGuard):\r\nУправляемых правил: {rules}\r\nАдресов в правилах: {}",
        addrs.len()
    );
    if addrs.is_empty() {
        out.push_str("\r\n\r\nАктивные управляемые правила блокировки отсутствуют.");
    } else {
        out.push_str("\r\n\r\nСписок адресов:\r\n");
        for ip in addrs.iter().take(60) {
            out.push_str("  • ");
            out.push_str(ip);
            out.push_str("\r\n");
        }
        if addrs.len() > 60 {
            out.push_str(&format!("  … и ещё {} адресов", addrs.len() - 60));
        }
    }
    out
}

pub fn confirm_mode_change(parent: HWND, mode: &str) -> bool {
    let (msg, icon) = match mode {
        "enforce" => (
            "Переключить Windows Firewall в режим «Применение»?\n\nПроверьте доверенные адреса и резервный доступ перед включением блокировок!",
            MB_ICONWARNING,
        ),
        "cleanup" => (
            "Переключить Windows Firewall в режим «Очистка»?\n\nВсе управляемые правила блокировки RustGuard будут удалены из Windows Firewall.",
            MB_ICONWARNING,
        ),
        _ => (
            "Переключить Windows Firewall в режим «Наблюдение»?\n\nСобытия продолжат регистрироваться без создания новых правил блокировки.",
            MB_ICONQUESTION,
        ),
    };
    unsafe {
        MessageBoxW(
            parent,
            wide(msg).as_ptr(),
            w!("Режим Windows Firewall"),
            MB_YESNO | MB_DEFBUTTON2 | icon,
        ) == IDYES
    }
}

/// Confirms switching Firewall mode and guards against RDP self-lockout when enabling `enforce`.
/// Returns the ordered list of IPC requests to send (empty if cancelled).
pub fn confirm_mode_switch(parent: HWND, mode: &str, snap: Option<&Snapshot>) -> Vec<Request> {
    if mode == "enforce"
        && let Some(s) = snap
        && let Some(my_ip) = current_rdp_client_ip()
        && !is_ip_trusted(my_ip, s)
    {
        let msg = format!(
            "Внимание! Вы подключены по RDP с адреса {my_ip}, которого нет в белом списке.\n\nДобавить {my_ip} в белый список перед включением режима «Применение»?\n\n• Да — добавить {my_ip} в белый список и включить Применение\n• Нет — включить Применение без добавления (риск потери доступа!)\n• Отмена — не менять режим"
        );
        let choice = unsafe {
            MessageBoxW(
                parent,
                wide(&msg).as_ptr(),
                w!("Защита от блокировки RDP"),
                MB_YESNOCANCEL | MB_ICONWARNING,
            )
        };
        return match choice {
            IDYES => vec![
                Request::Change {
                    allow: true,
                    add: true,
                    value: my_ip.to_string(),
                    seconds: None,
                },
                Request::SetMode {
                    mode: "enforce".into(),
                },
            ],
            IDNO => vec![Request::SetMode {
                mode: "enforce".into(),
            }],
            _ => Vec::new(),
        };
    }

    if confirm_mode_change(parent, mode) {
        vec![Request::SetMode {
            mode: mode.to_owned(),
        }]
    } else {
        Vec::new()
    }
}

pub fn run_firewall_audit(parent: HWND) {
    let (text, icon) = match client::call_sync(&Request::FirewallAudit) {
        Ok(v) => (format_firewall_audit(&v), MB_ICONINFORMATION),
        Err(e) => (
            format!("Не удалось выполнить аудит Windows Firewall.\n\n{e:#}"),
            MB_ICONWARNING,
        ),
    };
    unsafe {
        MessageBoxW(
            parent,
            wide(&text).as_ptr(),
            w!("Аудит Windows Firewall"),
            MB_OK | icon,
        );
    }
}

struct Context<'a> {
    snap: Option<&'a Snapshot>,
    error: &'a str,
    font: HFONT,
    result: RefCell<Vec<Request>>,
    service_touched: RefCell<bool>,
    installed: RefCell<bool>,
}

fn read_dlg_text(h: HWND, id: i32) -> String {
    unsafe {
        let edit = GetDlgItem(h, id);
        let len = GetWindowTextLengthW(edit).max(0) as usize;
        let mut buf = vec![0u16; len + 1];
        let n = GetWindowTextW(edit, buf.as_mut_ptr(), buf.len() as i32);
        String::from_utf16_lossy(&buf[..n.max(0) as usize])
    }
}

fn update_scm_controls(h: HWND, c: &Context<'_>) -> ScmInfo {
    let info = query_scm_info();
    *c.installed.borrow_mut() = info.installed;
    let status = format!("Служба Windows ({SERVICE_NAME}): {}", info.label);
    let install_label = if info.installed {
        "Переустановить службу"
    } else {
        "Установить службу"
    };
    unsafe {
        SetDlgItemTextW(h, 200, wide(&status).as_ptr());
        SetDlgItemTextW(h, 225, wide(install_label).as_ptr());
        EnableWindow(GetDlgItem(h, 226), info.installed as i32);
        EnableWindow(GetDlgItem(h, 201), info.installed as i32);
        EnableWindow(GetDlgItem(h, 202), info.installed as i32);
        EnableWindow(GetDlgItem(h, 203), info.installed as i32);
    }
    info
}

fn init(h: HWND, c: &Context<'_>) {
    unsafe {
        let px = |n: i32| (n * dpi::window_dpi(h) as i32 + 48) / 96;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: px(600),
            bottom: px(574),
        };
        AdjustWindowRectEx(
            &mut rect,
            GetWindowLongW(h, GWL_STYLE) as u32,
            0,
            GetWindowLongW(h, GWL_EXSTYLE) as u32,
        );
        let mut owner = RECT::default();
        GetWindowRect(GetParent(h), &mut owner);
        let width = rect.right - rect.left;
        let height = rect.bottom - rect.top;
        SetWindowPos(
            h,
            null_mut(),
            (owner.left + owner.right - width) / 2,
            (owner.top + owner.bottom - height) / 2,
            width,
            height,
            SWP_NOZORDER,
        );
        SetWindowTextW(h, w!("RustGuard — Управление службой и диагностика"));

        let control = |id: i32, class: *const u16, label: &str, x, y, w, ht, ex: u32, style: u32| {
            let child = CreateWindowExW(
                ex,
                class,
                wide(label).as_ptr(),
                WS_CHILD | WS_VISIBLE | style,
                px(x),
                px(y),
                px(w),
                px(ht),
                h,
                id as HMENU,
                null_mut(),
                null(),
            );
            SendMessageW(child, WM_SETFONT, c.font as usize, 1);
            child
        };

        control(200, w!("STATIC"), "", 18, 12, 564, 22, 0, 0);

        control(
            0,
            w!("STATIC"),
            "Файл конфигурации службы (создаётся автоматически при отсутствии):",
            18,
            38,
            564,
            20,
            0,
            0,
        );
        control(
            221,
            w!("EDIT"),
            "",
            18,
            60,
            462,
            26,
            WS_EX_CLIENTEDGE,
            ES_AUTOHSCROLL as u32 | WS_TABSTOP,
        );
        control(222, w!("BUTTON"), "Обзор…", 488, 59, 94, 28, 0, WS_TABSTOP);

        control(
            223,
            w!("BUTTON"),
            "Автозапуск при старте Windows",
            18,
            92,
            260,
            22,
            0,
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
        );
        SendDlgItemMessageW(h, 223, BM_SETCHECK, 1, 0);
        control(
            224,
            w!("BUTTON"),
            "Запустить сразу после установки",
            288,
            92,
            280,
            22,
            0,
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
        );
        SendDlgItemMessageW(h, 224, BM_SETCHECK, 1, 0);

        control(
            225,
            w!("BUTTON"),
            "Установить службу",
            18,
            122,
            190,
            28,
            0,
            WS_TABSTOP,
        );
        control(
            226,
            w!("BUTTON"),
            "Удалить службу",
            216,
            122,
            150,
            28,
            0,
            WS_TABSTOP,
        );
        let audit_btn = control(
            204,
            w!("BUTTON"),
            "Аудит Firewall",
            374,
            122,
            208,
            28,
            0,
            WS_TABSTOP,
        );

        control(201, w!("BUTTON"), "Запустить", 18, 158, 180, 28, 0, WS_TABSTOP);
        control(202, w!("BUTTON"), "Остановить", 206, 158, 180, 28, 0, WS_TABSTOP);
        control(
            203,
            w!("BUTTON"),
            "Перезапустить",
            394,
            158,
            188,
            28,
            0,
            WS_TABSTOP,
        );

        let scm = update_scm_controls(h, c);
        let initial_cfg = scm
            .configured_path
            .unwrap_or_else(|| default_config_path().to_string_lossy().into_owned());
        SetDlgItemTextW(h, 221, wide(&initial_cfg).as_ptr());

        control(
            0,
            w!("STATIC"),
            "Телеметрия и диагностика службы:",
            18,
            198,
            564,
            20,
            0,
            0,
        );
        control(
            205,
            w!("EDIT"),
            &format_telemetry(c.snap, c.error),
            18,
            220,
            564,
            182,
            WS_EX_CLIENTEDGE,
            (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32 | WS_VSCROLL | WS_TABSTOP,
        );

        control(
            0,
            w!("STATIC"),
            "Режим работы Windows Firewall (переключается без перезапуска службы):",
            18,
            414,
            564,
            20,
            0,
            0,
        );
        control(
            210,
            w!("BUTTON"),
            "Наблюдение",
            18,
            438,
            150,
            24,
            0,
            BS_AUTORADIOBUTTON as u32 | WS_GROUP | WS_TABSTOP,
        );
        control(
            211,
            w!("BUTTON"),
            "Применение",
            184,
            438,
            150,
            24,
            0,
            BS_AUTORADIOBUTTON as u32 | WS_TABSTOP,
        );
        control(
            212,
            w!("BUTTON"),
            "Очистка",
            350,
            438,
            150,
            24,
            0,
            BS_AUTORADIOBUTTON as u32 | WS_TABSTOP,
        );
        let current_mode = c.snap.and_then(|s| s.status["mode"].as_str());
        let active_radio = match current_mode {
            Some("enforce") => 211,
            Some("cleanup") => 212,
            _ => 210,
        };
        SendDlgItemMessageW(h, active_radio, BM_SETCHECK, 1, 0);

        control(
            0,
            w!("STATIC"),
            "Перед включением режима «Применение» убедитесь, что ваши доверенные адреса добавлены в белый список.",
            18,
            468,
            564,
            34,
            0,
            0,
        );

        let apply_btn = control(
            213,
            w!("BUTTON"),
            "Применить режим",
            18,
            522,
            165,
            30,
            0,
            WS_TABSTOP,
        );
        control(
            IDCANCEL,
            w!("BUTTON"),
            "Закрыть",
            462,
            522,
            120,
            30,
            0,
            BS_DEFPUSHBUTTON as u32 | WS_TABSTOP,
        );

        let connected = c.snap.is_some();
        EnableWindow(audit_btn, connected as i32);
        EnableWindow(apply_btn, connected as i32);
        for id in [210, 211, 212] {
            EnableWindow(GetDlgItem(h, id), connected as i32);
        }
    }
}

fn selected_mode(h: HWND) -> &'static str {
    unsafe {
        if SendDlgItemMessageW(h, 211, BM_GETCHECK, 0, 0) == 1 {
            "enforce"
        } else if SendDlgItemMessageW(h, 212, BM_GETCHECK, 0, 0) == 1 {
            "cleanup"
        } else {
            "observe"
        }
    }
}

extern "system" fn dialog(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    // SAFETY: Context lives on the caller's stack for the entire modal dialog lifetime.
    unsafe {
        if msg == WM_INITDIALOG {
            SetWindowLongPtrW(h, GWLP_USERDATA, lp);
            init(h, &*(lp as *const Context<'_>));
            return 1;
        }
        if msg == WM_CLOSE {
            EndDialog(h, 0);
            return 1;
        }
        if msg != WM_COMMAND {
            return 0;
        }
        let ptr = GetWindowLongPtrW(h, GWLP_USERDATA) as *const Context<'_>;
        if ptr.is_null() {
            return 0;
        }
        let c = &*ptr;
        match (wp & 0xffff) as i32 {
            IDCANCEL => {
                EndDialog(h, 0);
            }
            222 => {
                let mut buf = vec![0u16; 32768];
                let current = read_dlg_text(h, 221);
                let init_w: Vec<u16> = current.encode_utf16().collect();
                if init_w.len() < buf.len() {
                    buf[..init_w.len()].copy_from_slice(&init_w);
                }
                let filter: Vec<u16> = "TOML конфигурация (*.toml)\0*.toml\0Все файлы\0*.*\0\0"
                    .encode_utf16()
                    .collect();
                let def_ext = wide("toml");
                let mut ofn = OPENFILENAMEW {
                    lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
                    hwndOwner: h,
                    lpstrFilter: filter.as_ptr(),
                    lpstrFile: buf.as_mut_ptr(),
                    nMaxFile: buf.len() as u32,
                    lpstrDefExt: def_ext.as_ptr(),
                    Flags: OFN_NOCHANGEDIR,
                    ..Default::default()
                };
                if GetSaveFileNameW(&mut ofn) != 0 {
                    SetDlgItemTextW(h, 221, buf.as_ptr());
                }
            }
            225 => {
                let cfg_path = match validate_config_path(&read_dlg_text(h, 221)) {
                    Ok(p) => p,
                    Err(err) => {
                        MessageBoxW(
                            h,
                            wide(&err).as_ptr(),
                            w!("Проверьте путь"),
                            MB_OK | MB_ICONWARNING,
                        );
                        return 1;
                    }
                };
                let reinstall = *c.installed.borrow();
                let auto_boot = SendDlgItemMessageW(h, 223, BM_GETCHECK, 0, 0) == 1;
                let start_now = SendDlgItemMessageW(h, 224, BM_GETCHECK, 0, 0) == 1;
                let prompt = format!(
                    "{} службу Windows «{SERVICE_NAME}»?\n\nКонфигурация: {}\nАвтозапуск: {}\nЗапуск после установки: {}",
                    if reinstall {
                        "Переустановить"
                    } else {
                        "Установить"
                    },
                    cfg_path.display(),
                    if auto_boot { "Да" } else { "Нет (вручную)" },
                    if start_now { "Да" } else { "Нет" }
                );
                if MessageBoxW(
                    h,
                    wide(&prompt).as_ptr(),
                    w!("Установка службы"),
                    MB_YESNO | MB_ICONQUESTION,
                ) != IDYES
                {
                    return 1;
                }
                let res = install_or_reinstall_service(h, &cfg_path, auto_boot, start_now, reinstall);
                update_scm_controls(h, c);
                match res {
                    Ok(ok_msg) => {
                        *c.service_touched.borrow_mut() = true;
                        SetDlgItemTextW(h, 205, wide(&ok_msg).as_ptr());
                    }
                    Err(err_msg) => {
                        MessageBoxW(
                            h,
                            wide(&err_msg).as_ptr(),
                            w!("Установка службы"),
                            MB_OK | MB_ICONWARNING,
                        );
                    }
                }
            }
            226 => {
                if MessageBoxW(
                    h,
                    w!("Остановить и удалить службу Windows «GuardObserver»?\n\nФайл конфигурации и база SQLite сохранятся на диске."),
                    w!("Удаление службы"),
                    MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING,
                ) != IDYES
                {
                    return 1;
                }
                let res = uninstall_service(h);
                update_scm_controls(h, c);
                match res {
                    Ok(ok_msg) => {
                        *c.service_touched.borrow_mut() = true;
                        SetDlgItemTextW(h, 205, wide(&ok_msg).as_ptr());
                    }
                    Err(err_msg) => {
                        MessageBoxW(
                            h,
                            wide(&err_msg).as_ptr(),
                            w!("Удаление службы"),
                            MB_OK | MB_ICONWARNING,
                        );
                    }
                }
            }
            201..=203 => {
                let cmd = (wp & 0xffff) as i32;
                let prompt = match cmd {
                    201 => "Запустить службу Windows «GuardObserver»?",
                    202 => "Остановить службу Windows «GuardObserver»?",
                    _ => "Перезапустить службу Windows «GuardObserver»?",
                };
                if MessageBoxW(
                    h,
                    wide(prompt).as_ptr(),
                    w!("Управление службой"),
                    MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION,
                ) != IDYES
                {
                    return 1;
                }
                let res = match cmd {
                    201 => start_service(h),
                    202 => stop_service(h),
                    _ => restart_service(h),
                };
                update_scm_controls(h, c);
                match res {
                    Ok(ok_msg) => {
                        *c.service_touched.borrow_mut() = true;
                        SetDlgItemTextW(h, 205, wide(&ok_msg).as_ptr());
                    }
                    Err(err_msg) => {
                        MessageBoxW(
                            h,
                            wide(&err_msg).as_ptr(),
                            w!("Управление службой"),
                            MB_OK | MB_ICONWARNING,
                        );
                    }
                }
            }
            204 => match client::call_sync(&Request::FirewallAudit) {
                Ok(v) => {
                    let report = format_firewall_audit(&v);
                    SetDlgItemTextW(h, 205, wide(&report).as_ptr());
                }
                Err(e) => {
                    let msg = format!("Ошибка аудита Windows Firewall:\r\n{e:#}");
                    SetDlgItemTextW(h, 205, wide(&msg).as_ptr());
                }
            },
            213 => {
                let mode = selected_mode(h);
                let reqs = confirm_mode_switch(h, mode, c.snap);
                if !reqs.is_empty() {
                    c.result.replace(reqs);
                    EndDialog(h, 1);
                }
            }
            _ => return 0,
        }
        1
    }
}

/// Shows the modal Service & Diagnostics dialog.
/// Returns queued IPC requests for the main window (`Change`/`SetMode` or `Status` refresh).
pub fn show(parent: HWND, snap: Option<&Snapshot>, error: &str) -> Vec<Request> {
    let mut template = [0u32; 8];
    template[0] = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32;
    unsafe {
        let font = CreateFontW(
            -(((14 * dpi::window_dpi(parent) + 48) / 96) as i32),
            0,
            0,
            0,
            400,
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            w!("Segoe UI"),
        );
        let ctx = Context {
            snap,
            error,
            font,
            result: RefCell::new(Vec::new()),
            service_touched: RefCell::new(false),
            installed: RefCell::new(false),
        };
        let code = DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            template.as_ptr().cast(),
            parent,
            Some(dialog),
            &ctx as *const _ as isize,
        );
        DeleteObject(font);
        if code == -1 {
            MessageBoxW(
                parent,
                w!("Не удалось открыть окно управления службой."),
                w!("RustGuard"),
                MB_ICONERROR,
            );
        }
        let touched = *ctx.service_touched.borrow();
        let mut reqs = ctx.result.into_inner();
        if reqs.is_empty() && touched {
            reqs.push(Request::Status);
        }
        reqs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn formats_uptime_readably() {
        assert_eq!(format_uptime(0), "0с");
        assert_eq!(format_uptime(45), "45с");
        assert_eq!(format_uptime(125), "2м 05с");
        assert_eq!(format_uptime(3665), "1ч 01м");
        assert_eq!(format_uptime(90_061), "1д 1ч 01м");
    }

    #[test]
    fn formats_telemetry_and_audit() {
        let snap = Snapshot {
            status: json!({
                "version": "0.1.0",
                "uptime_secs": 3720,
                "mode": "enforce",
                "mode_overridden": true,
                "poll_secs": 5,
                "retention_secs": 86400,
                "desired_count": 3,
                "cursor": 42,
                "firewall_errors": []
            }),
            blocked: json!({}),
            lists: json!({}),
            history: json!([]),
            service_log: json!([]),
        };
        let text = format_telemetry(Some(&snap), "");
        assert!(text.contains("0.1.0"));
        assert!(text.contains("1ч 02м"));
        assert!(text.contains("Применение (переопределён вручную)"));
        assert!(text.contains("5 с"));
        assert!(text.contains("Ошибки Firewall: нет"));

        let offline = format_telemetry(None, "pipe not found");
        assert!(offline.contains("отсутствует"));
        assert!(offline.contains("pipe not found"));

        let audit = format_firewall_audit(&json!({
            "managed_rules": 2,
            "addresses": ["192.0.2.1", "2001:db8::5"]
        }));
        assert!(audit.contains("Управляемых правил: 2"));
        assert!(audit.contains("192.0.2.1"));
        assert!(audit.contains("2001:db8::5"));
    }

    #[test]
    fn maps_mode_labels() {
        assert_eq!(mode_label(Some("observe")), "Наблюдение");
        assert_eq!(mode_label(Some("enforce")), "Применение");
        assert_eq!(mode_label(Some("cleanup")), "Очистка");
        assert_eq!(mode_label(None), "Неизвестно");
    }

    #[test]
    fn parses_service_config_path_and_quotes_args() {
        assert_eq!(
            extract_config_path_from_command(
                r#""C:\Program Files\RustGuard\guard-core.exe" service "C:\Program Data\RustGuard\guard.toml""#
            ),
            Some(r"C:\Program Data\RustGuard\guard.toml".into())
        );
        assert_eq!(
            extract_config_path_from_command(r"C:\Guard\guard-core.exe service C:\Guard\guard.toml"),
            Some(r"C:\Guard\guard.toml".into())
        );
        assert_eq!(extract_config_path_from_command(r"C:\Guard\guard-core.exe"), None);

        assert_eq!(quote_win_arg("svc"), "svc");
        assert_eq!(
            quote_win_arg(r"C:\Program Files\RustGuard\guard.toml"),
            r#""C:\Program Files\RustGuard\guard.toml""#
        );
    }

    #[test]
    fn validates_config_paths_and_default_path() {
        assert!(validate_config_path(r"C:\ProgramData\RustGuard\guard.toml").is_ok());
        assert!(validate_config_path("").is_err());
        assert!(validate_config_path("guard.toml").is_err());
        assert!(validate_config_path(r"\\server\share\guard.toml").is_err());
        assert!(default_config_path().is_absolute());
    }

    #[test]
    fn parses_wts_client_addresses() {
        // IPv4 (AF_INET = 2) at bytes 2..6
        let mut v4 = [0u8; 20];
        v4[2..6].copy_from_slice(&[203, 0, 113, 42]);
        assert_eq!(
            parse_wts_client_address(2, &v4),
            Some("203.0.113.42".parse().unwrap())
        );

        // IPv6 (AF_INET6 = 23) at bytes 2..18
        let mut v6 = [0u8; 20];
        let v6_addr: Ipv6Addr = "2001:db8::cafe".parse().unwrap();
        v6[2..18].copy_from_slice(&v6_addr.octets());
        assert_eq!(parse_wts_client_address(23, &v6), Some(IpAddr::V6(v6_addr)));

        // Loopback and unspecified are ignored
        let mut lo4 = [0u8; 20];
        lo4[2..6].copy_from_slice(&[127, 0, 0, 1]);
        assert_eq!(parse_wts_client_address(2, &lo4), None);

        let mut lo6 = [0u8; 20];
        lo6[2..18].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        assert_eq!(parse_wts_client_address(23, &lo6), None);

        let unspec = [0u8; 20];
        assert_eq!(parse_wts_client_address(2, &unspec), None);
        assert_eq!(parse_wts_client_address(23, &unspec), None);
        assert_eq!(parse_wts_client_address(0, &v4), None);
    }

    #[test]
    fn checks_trusted_ip_against_allow_and_config() {
        let snap = Snapshot {
            status: json!({}),
            blocked: json!({}),
            lists: json!({
                "allow": ["198.51.100.10", "2001:db8:1::/48"],
                "trusted_config": ["10.20.0.0/16"]
            }),
            history: json!([]),
            service_log: json!([]),
        };
        assert!(is_ip_trusted("198.51.100.10".parse().unwrap(), &snap));
        assert!(is_ip_trusted("2001:db8:1::99".parse().unwrap(), &snap));
        assert!(is_ip_trusted("10.20.5.7".parse().unwrap(), &snap));
        assert!(!is_ip_trusted("198.51.100.11".parse().unwrap(), &snap));
        assert!(!is_ip_trusted("203.0.113.1".parse().unwrap(), &snap));
    }

    #[test]
    fn detects_ipc_access_denied_messages() {
        assert!(is_ipc_access_denied("pipe failed: Access is denied. (os error 5)"));
        assert!(is_ipc_access_denied("Отказано в доступе. (os error 5)"));
        assert!(is_ipc_access_denied("IPC error: access denied"));
        assert!(!is_ipc_access_denied("The system cannot find the file specified. (os error 2)"));
    }

    #[test]
    fn selects_external_tcp_peer_over_internal_wts_ip() {
        let external: IpAddr = "85.10.20.30".parse().unwrap();
        let internal_wts: IpAddr = "192.168.50.12".parse().unwrap();
        let lan_tcp: IpAddr = "10.0.0.5".parse().unwrap();
        let cgnat: IpAddr = "100.64.1.2".parse().unwrap();

        // Public TCP peer wins over internal WTS IP and private/CGNAT TCP peers
        assert_eq!(
            select_best_rdp_peer_ip(&[lan_tcp, cgnat, external], Some(internal_wts)),
            Some(external)
        );
        assert_eq!(
            select_best_rdp_peer_ip(&[external], Some(internal_wts)),
            Some(external)
        );

        // LAN-only RDP: non-loopback TCP peer wins over WTS IP
        assert_eq!(
            select_best_rdp_peer_ip(&[lan_tcp], Some(internal_wts)),
            Some(lan_tcp)
        );

        // Empty TCP peers: falls back to WTS IP
        assert_eq!(select_best_rdp_peer_ip(&[], Some(internal_wts)), Some(internal_wts));

        // Loopback TCP peer ignored, falls back to WTS IP
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(select_best_rdp_peer_ip(&[lo], Some(internal_wts)), Some(internal_wts));
        assert_eq!(select_best_rdp_peer_ip(&[lo], None), None);
    }
}
