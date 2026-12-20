//! Read-only Windows service auto-discovery for RustGuard monitoring modules.
//!
//! Probes Windows Service Control Manager (SCM), local registry keys, and standard
//! log directories without mutating host state. Compatible with Windows 7 / Server
//! 2008 R2 through Windows 11 / Server 2025.

use crate::storage::label;
use guard_core::Protocol;
use std::{
    collections::BTreeMap,
    path::Path,
    ptr::{null, null_mut},
};
use windows_service::{
    Error as WinSvcError,
    service::{ServiceAccess, ServiceStartType, ServiceState},
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS},
    System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW,
        RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
    },
};

const ERROR_SERVICE_DOES_NOT_EXIST_CODE: i32 = 1060;
const SERVICES_REG_PATH: &str = r"SYSTEM\CurrentControlSet\Services";
const TERMINAL_SERVER_REG_PATH: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
const MSSQL_INSTANCES_REG_PATH: &str = r"SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL";
const MSSQL_INSTANCES_WOW64_REG_PATH: &str =
    r"SOFTWARE\WOW6432Node\Microsoft\Microsoft SQL Server\Instance Names\SQL";
const IIS_LOGFILES_ROOT: &str = r"C:\inetpub\logs\LogFiles";
const RDWEB_DIR: &str = r"C:\Windows\Web\RDWeb";
const EXCHANGE_SMTP_LOG_DIR: &str = r"C:\Program Files\Microsoft\Exchange Server\V15\TransportRoles\Logs\FrontEnd\ProtocolLog\SmtpReceive";
const ASTERISK_LOG_FILE: &str = r"C:\Logs\asterisk-security.log";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DetectedService {
    pub protocol: &'static str,
    pub index: usize,
    pub reason: String,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServiceProbeInfo {
    pub installed: bool,
    pub running: bool,
    pub auto_start: bool,
    pub disabled: bool,
}

impl ServiceProbeInfo {
    fn is_active(self) -> bool {
        self.running || (self.installed && !self.disabled)
    }
}

pub trait SystemProbe {
    fn query_service(&self, name: &str) -> ServiceProbeInfo;
    fn service_registry_names(&self) -> Vec<String>;
    fn reg_dword(&self, subkey: &str, value_name: &str) -> Option<u32>;
    fn reg_key_has_values(&self, subkey: &str) -> bool;
    fn dir_exists(&self, path: &str) -> bool;
    fn file_exists(&self, path: &str) -> bool;
    fn list_subdirs(&self, dir: &str) -> Vec<String>;
    fn list_files(&self, dir: &str) -> Vec<String>;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 is a live registry handle opened by RegOpenKeyExW.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn open_hklm(subkey: &str) -> Option<RegKey> {
    let subkey_w = wide(subkey);
    let mut hkey: HKEY = null_mut();
    // SAFETY: subkey_w is NUL-terminated for the duration of the synchronous call.
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc == ERROR_SUCCESS && !hkey.is_null() {
        Some(RegKey(hkey))
    } else {
        None
    }
}

fn read_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let key = open_hklm(subkey)?;
    let name_w = wide(value_name);
    let mut reg_type: REG_VALUE_TYPE = 0;
    let mut value: u32 = 0;
    let mut byte_len: u32 = std::mem::size_of::<u32>() as u32;
    // SAFETY: key.0 is valid, name_w is NUL-terminated, and value has room for 4 bytes.
    let rc = unsafe {
        RegQueryValueExW(
            key.0,
            name_w.as_ptr(),
            null(),
            &mut reg_type,
            (&mut value as *mut u32).cast::<u8>(),
            &mut byte_len,
        )
    };
    if rc == ERROR_SUCCESS && reg_type == REG_DWORD && byte_len == 4 {
        Some(value)
    } else {
        None
    }
}

fn enumerate_hklm_subkeys(subkey: &str) -> Vec<String> {
    let Some(key) = open_hklm(subkey) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut buf = [0u16; 260];
    for index in 0u32..8192 {
        let mut len = buf.len() as u32;
        // SAFETY: key.0 is a live registry key; buf holds at least len UTF-16 code units.
        let rc = unsafe {
            RegEnumKeyExW(
                key.0,
                index,
                buf.as_mut_ptr(),
                &mut len,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc == ERROR_SUCCESS {
            let n = (len as usize).min(buf.len());
            out.push(String::from_utf16_lossy(&buf[..n]));
        } else if rc == ERROR_MORE_DATA {
            continue;
        } else {
            break;
        }
    }
    out
}

fn hklm_key_has_values(subkey: &str) -> bool {
    let Some(key) = open_hklm(subkey) else {
        return false;
    };
    let mut name_buf = [0u16; 260];
    let mut name_len = name_buf.len() as u32;
    // SAFETY: key.0 is a valid open registry key; querying value at index 0 is read-only.
    let rc = unsafe {
        RegEnumValueW(
            key.0,
            0,
            name_buf.as_mut_ptr(),
            &mut name_len,
            null(),
            null_mut(),
            null_mut(),
            null_mut(),
        )
    };
    rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA
}

struct WindowsProbe {
    scm: Option<ServiceManager>,
}

impl WindowsProbe {
    fn new() -> Self {
        let scm = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok();
        Self { scm }
    }

    fn query_service_start_from_reg(name: &str) -> Option<u32> {
        read_hklm_dword(&format!(r"{SERVICES_REG_PATH}\{name}"), "Start")
    }
}

impl SystemProbe for WindowsProbe {
    fn query_service(&self, name: &str) -> ServiceProbeInfo {
        if let Some(manager) = &self.scm {
            let opened = match manager
                .open_service(name, ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG)
            {
                Ok(svc) => Some(svc),
                Err(WinSvcError::Winapi(io))
                    if io.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST_CODE) =>
                {
                    return ServiceProbeInfo::default();
                }
                Err(_) => manager.open_service(name, ServiceAccess::QUERY_STATUS).ok(),
            };
            if let Some(service) = opened {
                let running = service.query_status().is_ok_and(|st| {
                    matches!(
                        st.current_state,
                        ServiceState::Running
                            | ServiceState::StartPending
                            | ServiceState::ContinuePending
                    )
                });
                let (auto_start, disabled) = match service.query_config() {
                    Ok(cfg) => (
                        matches!(
                            cfg.start_type,
                            ServiceStartType::AutoStart
                                | ServiceStartType::BootStart
                                | ServiceStartType::SystemStart
                        ),
                        cfg.start_type == ServiceStartType::Disabled,
                    ),
                    Err(_) => match Self::query_service_start_from_reg(name) {
                        Some(start) => (start <= 2, start == 4),
                        None => (false, false),
                    },
                };
                return ServiceProbeInfo {
                    installed: true,
                    running,
                    auto_start,
                    disabled,
                };
            }
        }
        // Fallback for restricted non-elevated tokens when SCM denies access.
        if let Some(start) = Self::query_service_start_from_reg(name) {
            return ServiceProbeInfo {
                installed: true,
                running: false,
                auto_start: start <= 2,
                disabled: start == 4,
            };
        }
        ServiceProbeInfo::default()
    }

    fn service_registry_names(&self) -> Vec<String> {
        enumerate_hklm_subkeys(SERVICES_REG_PATH)
    }

    fn reg_dword(&self, subkey: &str, value_name: &str) -> Option<u32> {
        read_hklm_dword(subkey, value_name)
    }

    fn reg_key_has_values(&self, subkey: &str) -> bool {
        hklm_key_has_values(subkey)
    }

    fn dir_exists(&self, path: &str) -> bool {
        Path::new(path).is_dir()
    }

    fn file_exists(&self, path: &str) -> bool {
        Path::new(path).is_file()
    }

    fn list_subdirs(&self, dir: &str) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|ft| ft.is_dir()))
            .filter_map(|e| e.file_name().into_string().ok())
            .collect()
    }

    fn list_files(&self, dir: &str) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|ft| ft.is_file()))
            .filter_map(|e| e.file_name().into_string().ok())
            .collect()
    }
}

fn protocol_index(p: Protocol) -> usize {
    Protocol::ALL
        .iter()
        .position(|&candidate| candidate == p)
        .expect("protocol must exist in Protocol::ALL")
}

fn natural_prefix_dirs(subdirs: &[String], prefix: &str) -> Vec<String> {
    let prefix_len = prefix.len();
    let mut matched: Vec<String> = subdirs
        .iter()
        .filter(|name| {
            name.get(..prefix_len)
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        })
        .cloned()
        .collect();
    matched.sort_by(|a, b| {
        let num_a = a.get(prefix_len..).and_then(|s| s.parse::<u64>().ok());
        let num_b = b.get(prefix_len..).and_then(|s| s.parse::<u64>().ok());
        match (num_a, num_b) {
            (Some(na), Some(nb)) => na
                .cmp(&nb)
                .then_with(|| a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase())),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()),
        }
    });
    matched
}

fn push_if_absent(
    found: &mut BTreeMap<usize, DetectedService>,
    protocol: Protocol,
    reason: impl Into<String>,
    path: Option<String>,
) {
    let index = protocol_index(protocol);
    found.entry(index).or_insert_with(|| DetectedService {
        protocol: label(protocol),
        index,
        reason: reason.into(),
        path,
    });
}

/// Runs pure service-matching rules against a `SystemProbe` implementation.
pub fn detect_from_probe(probe: &impl SystemProbe) -> Vec<DetectedService> {
    let mut found: BTreeMap<usize, DetectedService> = BTreeMap::new();
    let service_names = probe.service_registry_names();
    let iis_subdirs = probe.list_subdirs(IIS_LOGFILES_ROOT);

    // 1. RDP (index 0)
    let term = probe.query_service("TermService");
    let rdp_enabled_in_reg =
        probe.reg_dword(TERMINAL_SERVER_REG_PATH, "fDenyTSConnections") == Some(0);
    if term.running || rdp_enabled_in_reg {
        push_if_absent(
            &mut found,
            Protocol::Rdp,
            "Служба удалённых рабочих столов (TermService / RDP)",
            None,
        );
    }

    // 2. OpenSSH (index 9)
    if probe.query_service("sshd").is_active() {
        push_if_absent(
            &mut found,
            Protocol::OpenSsh,
            "Служба OpenSSH Server (sshd)",
            None,
        );
    }

    // 3. MS-SQL (index 7)
    let mssql_default = probe.query_service("MSSQLSERVER").is_active();
    let mssql_named = !mssql_default
        && service_names.iter().any(|name| {
            name.get(..6)
                .is_some_and(|head| head.eq_ignore_ascii_case("MSSQL$"))
                && probe.query_service(name).is_active()
        });
    let mssql_registry = !mssql_default
        && !mssql_named
        && (probe.reg_key_has_values(MSSQL_INSTANCES_REG_PATH)
            || probe.reg_key_has_values(MSSQL_INSTANCES_WOW64_REG_PATH));
    if mssql_default || mssql_named || mssql_registry {
        push_if_absent(
            &mut found,
            Protocol::MsSql,
            "Microsoft SQL Server (EventID 18456)",
            None,
        );
    }

    // 4. MySQL / MariaDB (index 6)
    let mysql_active = service_names.iter().any(|name| {
        let lower = name.to_ascii_lowercase();
        (lower.starts_with("mysql") || lower.starts_with("mariadb"))
            && probe.query_service(name).is_active()
    });
    if mysql_active {
        push_if_absent(
            &mut found,
            Protocol::MySql,
            "MySQL / MariaDB Server (Application log)",
            None,
        );
    }

    // 5. MS VPN / RRAS (index 12)
    let rras = probe.query_service("RemoteAccess");
    if rras.running || (rras.installed && rras.auto_start && !rras.disabled) {
        push_if_absent(
            &mut found,
            Protocol::MsVpn,
            "Служба маршрутизации и удалённого доступа (RRAS)",
            None,
        );
    }

    // 6. IIS HTTP (index 2) & RD Web Access (index 11)
    if probe.query_service("W3SVC").is_active() {
        let w3svc_dirs = natural_prefix_dirs(&iis_subdirs, "W3SVC");
        if !w3svc_dirs.is_empty() {
            if probe.dir_exists(RDWEB_DIR) {
                push_if_absent(
                    &mut found,
                    Protocol::RdWebAccess,
                    "IIS Remote Desktop Web Access (RDWeb)",
                    Some(format!(r"{IIS_LOGFILES_ROOT}\{}\u_ex{{yyMMdd}}.log", w3svc_dirs[0])),
                );
                if w3svc_dirs.len() >= 2 {
                    push_if_absent(
                        &mut found,
                        Protocol::Http,
                        "IIS Web Server (W3SVC)",
                        Some(format!(
                            r"{IIS_LOGFILES_ROOT}\{}\u_ex{{yyMMdd}}.log",
                            w3svc_dirs[1]
                        )),
                    );
                }
            } else {
                push_if_absent(
                    &mut found,
                    Protocol::Http,
                    "IIS Web Server (W3SVC)",
                    Some(format!(r"{IIS_LOGFILES_ROOT}\{}\u_ex{{yyMMdd}}.log", w3svc_dirs[0])),
                );
            }
        }
    }

    // 7. FTP (index 1): IIS FTPSVC or FileZilla Server
    let ftpsvc_dirs = natural_prefix_dirs(&iis_subdirs, "FTPSVC");
    if probe.query_service("FTPSVC").is_active() && !ftpsvc_dirs.is_empty() {
        push_if_absent(
            &mut found,
            Protocol::Ftp,
            "IIS FTP Server (FTPSVC)",
            Some(format!(r"{IIS_LOGFILES_ROOT}\{}\u_ex{{yyMMdd}}.log", ftpsvc_dirs[0])),
        );
    } else if probe.query_service("filezilla-server").is_active()
        || probe.query_service("FileZilla Server").is_active()
    {
        let fz_dir = [
            r"C:\Program Files\FileZilla Server\Logs",
            r"C:\Program Files (x86)\FileZilla Server\Logs",
        ]
        .into_iter()
        .find(|dir| probe.dir_exists(dir));
        if let Some(dir) = fz_dir {
            let files = probe.list_files(dir);
            let has_modern = files
                .iter()
                .any(|f| f.eq_ignore_ascii_case("filezilla-server.log"));
            let has_legacy = files.iter().any(|f| {
                let lower = f.to_ascii_lowercase();
                lower.starts_with("fzs-") && lower.ends_with(".log")
            });
            let log_name = if !has_modern && has_legacy {
                "fzs-{yyyyMMdd}.log"
            } else {
                "filezilla-server.log"
            };
            push_if_absent(
                &mut found,
                Protocol::Ftp,
                "FileZilla Server FTP",
                Some(format!(r"{dir}\{log_name}")),
            );
        }
    }

    // 8. SMTP (5), IMAP (3), POP3 (4)
    // 8a. hMailServer
    if probe.query_service("hMailServer").is_active() {
        let hmail_dir = [
            r"C:\Program Files (x86)\hMailServer\Logs",
            r"C:\Program Files\hMailServer\Logs",
        ]
        .into_iter()
        .find(|dir| probe.dir_exists(dir));
        if let Some(dir) = hmail_dir {
            let log_path = format!(r"{dir}\hmailserver_{{yyyyMMdd}}.log");
            push_if_absent(
                &mut found,
                Protocol::Smtp,
                "hMailServer (SMTP)",
                Some(log_path.clone()),
            );
            push_if_absent(
                &mut found,
                Protocol::Imap,
                "hMailServer (IMAP)",
                Some(log_path.clone()),
            );
            push_if_absent(
                &mut found,
                Protocol::Pop3,
                "hMailServer (POP3)",
                Some(log_path),
            );
        }
    }

    // 8b. MailEnable
    for base in [
        r"C:\Program Files (x86)\Mail Enable\Logging",
        r"C:\Program Files\Mail Enable\Logging",
    ] {
        if !probe.dir_exists(base) {
            continue;
        }
        let smtp_dir = format!(r"{base}\SMTP");
        if probe.query_service("MESMTPCS").is_active() && probe.dir_exists(&smtp_dir) {
            push_if_absent(
                &mut found,
                Protocol::Smtp,
                "MailEnable SMTP (MESMTPCS)",
                Some(format!(r"{smtp_dir}\SMTP-Activity-{{yyMMdd}}.log")),
            );
        }
        let imap_dir = format!(r"{base}\IMAP");
        if probe.query_service("MEIMAPS").is_active() && probe.dir_exists(&imap_dir) {
            push_if_absent(
                &mut found,
                Protocol::Imap,
                "MailEnable IMAP (MEIMAPS)",
                Some(format!(r"{imap_dir}\IMAP-Activity-{{yyMMdd}}.log")),
            );
        }
        let pop_dir = format!(r"{base}\POP");
        if probe.query_service("MEPOPS").is_active() && probe.dir_exists(&pop_dir) {
            push_if_absent(
                &mut found,
                Protocol::Pop3,
                "MailEnable POP3 (MEPOPS)",
                Some(format!(r"{pop_dir}\POP-Activity-{{yyMMdd}}.log")),
            );
        }
    }

    // 8c. IIS SMTP (if SMTP not already detected)
    if !found.contains_key(&protocol_index(Protocol::Smtp))
        && probe.query_service("SMTPSVC").is_active()
    {
        let smtpsvc1 = format!(r"{IIS_LOGFILES_ROOT}\SMTPSVC1");
        if probe.dir_exists(&smtpsvc1) {
            push_if_absent(
                &mut found,
                Protocol::Smtp,
                "IIS SMTP Server (SMTPSVC)",
                Some(format!(r"{smtpsvc1}\u_ex{{yyMMdd}}.log")),
            );
        } else {
            let smtp_dirs = natural_prefix_dirs(&iis_subdirs, "SMTPSVC");
            if let Some(first_dir) = smtp_dirs.first() {
                push_if_absent(
                    &mut found,
                    Protocol::Smtp,
                    "IIS SMTP Server (SMTPSVC)",
                    Some(format!(r"{IIS_LOGFILES_ROOT}\{first_dir}\u_ex{{yyMMdd}}.log")),
                );
            }
        }
    }

    // 8d. Microsoft Exchange (if SMTP not already detected)
    if !found.contains_key(&protocol_index(Protocol::Smtp))
        && probe.query_service("MSExchangeTransport").is_active()
        && probe.dir_exists(EXCHANGE_SMTP_LOG_DIR)
    {
        push_if_absent(
            &mut found,
            Protocol::Smtp,
            "Microsoft Exchange Server (MSExchangeTransport)",
            Some(format!(r"{EXCHANGE_SMTP_LOG_DIR}\RECV{{yyyyMMdd}}-1.LOG")),
        );
    }

    // 9. VoIP / SIP (index 8)
    if probe.file_exists(ASTERISK_LOG_FILE) {
        push_if_absent(
            &mut found,
            Protocol::Sip,
            "Asterisk / VoIP SIP (asterisk-security.log)",
            Some(ASTERISK_LOG_FILE.to_owned()),
        );
    }

    // 10. SMB / LanmanServer (index 13)
    if probe.query_service("LanmanServer").running {
        push_if_absent(
            &mut found,
            Protocol::Smb,
            "Служба сервера Windows (LanmanServer / SMB 445)",
            None,
        );
    }

    found.into_values().collect()
}

/// Probes the local Windows host (read-only) and returns all detected supported services.
pub fn detect_system_services() -> Vec<DetectedService> {
    let probe = WindowsProbe::new();
    detect_from_probe(&probe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Default)]
    struct MockProbe {
        services: BTreeMap<String, (String, ServiceProbeInfo)>,
        reg_dwords: BTreeMap<(String, String), u32>,
        reg_nonempty_keys: BTreeSet<String>,
        dirs: BTreeSet<String>,
        files: BTreeSet<String>,
        subdirs: BTreeMap<String, Vec<String>>,
        dir_files: BTreeMap<String, Vec<String>>,
    }

    impl MockProbe {
        fn add_service(&mut self, name: &str, info: ServiceProbeInfo) {
            self.services
                .insert(name.to_ascii_lowercase(), (name.to_owned(), info));
        }
        fn add_running(&mut self, name: &str) {
            self.add_service(
                name,
                ServiceProbeInfo {
                    installed: true,
                    running: true,
                    auto_start: true,
                    disabled: false,
                },
            );
        }
        fn add_stopped_manual(&mut self, name: &str) {
            self.add_service(
                name,
                ServiceProbeInfo {
                    installed: true,
                    running: false,
                    auto_start: false,
                    disabled: false,
                },
            );
        }
        fn add_stopped_auto(&mut self, name: &str) {
            self.add_service(
                name,
                ServiceProbeInfo {
                    installed: true,
                    running: false,
                    auto_start: true,
                    disabled: false,
                },
            );
        }
        fn add_disabled(&mut self, name: &str) {
            self.add_service(
                name,
                ServiceProbeInfo {
                    installed: true,
                    running: false,
                    auto_start: false,
                    disabled: true,
                },
            );
        }
        fn add_dword(&mut self, subkey: &str, name: &str, val: u32) {
            self.reg_dwords
                .insert((subkey.to_ascii_lowercase(), name.to_ascii_lowercase()), val);
        }
        fn add_nonempty_key(&mut self, subkey: &str) {
            self.reg_nonempty_keys.insert(subkey.to_ascii_lowercase());
        }
        fn add_dir(&mut self, path: &str) {
            self.dirs.insert(path.to_ascii_lowercase());
        }
        fn add_file(&mut self, path: &str) {
            self.files.insert(path.to_ascii_lowercase());
        }
        fn set_subdirs(&mut self, dir: &str, children: &[&str]) {
            self.add_dir(dir);
            self.subdirs.insert(
                dir.to_ascii_lowercase(),
                children.iter().map(|s| (*s).to_owned()).collect(),
            );
        }
        fn set_dir_files(&mut self, dir: &str, children: &[&str]) {
            self.add_dir(dir);
            self.dir_files.insert(
                dir.to_ascii_lowercase(),
                children.iter().map(|s| (*s).to_owned()).collect(),
            );
        }
    }

    impl SystemProbe for MockProbe {
        fn query_service(&self, name: &str) -> ServiceProbeInfo {
            self.services
                .get(&name.to_ascii_lowercase())
                .map(|(_, info)| *info)
                .unwrap_or_default()
        }
        fn service_registry_names(&self) -> Vec<String> {
            self.services
                .values()
                .map(|(orig, _)| orig.clone())
                .collect()
        }
        fn reg_dword(&self, subkey: &str, value_name: &str) -> Option<u32> {
            self.reg_dwords
                .get(&(subkey.to_ascii_lowercase(), value_name.to_ascii_lowercase()))
                .copied()
        }
        fn reg_key_has_values(&self, subkey: &str) -> bool {
            self.reg_nonempty_keys.contains(&subkey.to_ascii_lowercase())
        }
        fn dir_exists(&self, path: &str) -> bool {
            self.dirs.contains(&path.to_ascii_lowercase())
        }
        fn file_exists(&self, path: &str) -> bool {
            self.files.contains(&path.to_ascii_lowercase())
        }
        fn list_subdirs(&self, dir: &str) -> Vec<String> {
            self.subdirs
                .get(&dir.to_ascii_lowercase())
                .cloned()
                .unwrap_or_default()
        }
        fn list_files(&self, dir: &str) -> Vec<String> {
            self.dir_files
                .get(&dir.to_ascii_lowercase())
                .cloned()
                .unwrap_or_default()
        }
    }

    #[test]
    fn empty_host_detects_nothing() {
        let probe = MockProbe::default();
        assert!(detect_from_probe(&probe).is_empty());
    }

    #[test]
    fn detects_rdp_openssh_mssql_mysql_and_rras_event_log_services() {
        let mut probe = MockProbe::default();
        // RDP via fDenyTSConnections == 0 even when TermService is stopped
        probe.add_dword(TERMINAL_SERVER_REG_PATH, "fDenyTSConnections", 0);
        // OpenSSH installed & manual (not disabled)
        probe.add_stopped_manual("sshd");
        // Named MS-SQL instance
        probe.add_running("MSSQL$SQLEXPRESS");
        // MariaDB
        probe.add_running("MariaDB");
        // RRAS AutoStart (stopped)
        probe.add_stopped_auto("RemoteAccess");

        let found = detect_from_probe(&probe);
        let protos: Vec<(&str, usize, Option<&str>)> = found
            .iter()
            .map(|d| (d.protocol, d.index, d.path.as_deref()))
            .collect();
        assert_eq!(
            protos,
            vec![
                ("rdp", 0, None),
                ("mysql", 6, None),
                ("mssql", 7, None),
                ("openssh", 9, None),
                ("msvpn", 12, None),
            ]
        );
    }

    #[test]
    fn disabled_services_and_manual_stopped_rras_are_ignored() {
        let mut probe = MockProbe::default();
        probe.add_dword(TERMINAL_SERVER_REG_PATH, "fDenyTSConnections", 1);
        probe.add_disabled("sshd");
        probe.add_disabled("MSSQLSERVER");
        probe.add_disabled("MSSQL$DEV");
        probe.add_disabled("MySQL80");
        probe.add_stopped_manual("RemoteAccess");
        probe.add_disabled("W3SVC");
        probe.set_subdirs(IIS_LOGFILES_ROOT, &["W3SVC1", "FTPSVC1"]);
        probe.add_disabled("FTPSVC");

        assert!(detect_from_probe(&probe).is_empty());
    }

    #[test]
    fn mssql_detected_via_registry_instance_names_and_mysql80() {
        let mut probe = MockProbe::default();
        probe.add_nonempty_key(MSSQL_INSTANCES_REG_PATH);
        probe.add_stopped_manual("MySQL80");
        probe.add_running("TermService");

        let found = detect_from_probe(&probe);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].protocol, "rdp");
        assert_eq!(found[1].protocol, "mysql");
        assert_eq!(found[2].protocol, "mssql");
    }

    #[test]
    fn iis_http_without_rdweb_and_rdweb_without_double_counting() {
        // Case 1: IIS with W3SVC1, no RDWeb -> Http only
        let mut p1 = MockProbe::default();
        p1.add_running("W3SVC");
        p1.set_subdirs(IIS_LOGFILES_ROOT, &["W3SVC10", "W3SVC2", "W3SVC1"]);
        let r1 = detect_from_probe(&p1);
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].protocol, "http");
        assert_eq!(r1[0].index, 2);
        assert_eq!(
            r1[0].path.as_deref(),
            Some(r"C:\inetpub\logs\LogFiles\W3SVC1\u_ex{yyMMdd}.log")
        );

        // Case 2: IIS with single W3SVC1 + RDWeb dir -> RdWebAccess ONLY (no Http overlap!)
        let mut p2 = MockProbe::default();
        p2.add_running("W3SVC");
        p2.set_subdirs(IIS_LOGFILES_ROOT, &["W3SVC1"]);
        p2.add_dir(RDWEB_DIR);
        let r2 = detect_from_probe(&p2);
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].protocol, "rdweb");
        assert_eq!(r2[0].index, 11);
        assert_eq!(
            r2[0].path.as_deref(),
            Some(r"C:\inetpub\logs\LogFiles\W3SVC1\u_ex{yyMMdd}.log")
        );

        // Case 3: IIS with TWO W3SVC dirs + RDWeb dir -> RdWebAccess gets W3SVC1, Http gets W3SVC2
        let mut p3 = MockProbe::default();
        p3.add_running("W3SVC");
        p3.set_subdirs(IIS_LOGFILES_ROOT, &["W3SVC2", "W3SVC1"]);
        p3.add_dir(RDWEB_DIR);
        let r3 = detect_from_probe(&p3);
        assert_eq!(r3.len(), 2);
        assert_eq!(r3[0].protocol, "http");
        assert_eq!(
            r3[0].path.as_deref(),
            Some(r"C:\inetpub\logs\LogFiles\W3SVC2\u_ex{yyMMdd}.log")
        );
        assert_eq!(r3[1].protocol, "rdweb");
        assert_eq!(
            r3[1].path.as_deref(),
            Some(r"C:\inetpub\logs\LogFiles\W3SVC1\u_ex{yyMMdd}.log")
        );
    }

    #[test]
    fn ftp_detects_iis_ftpsvc_and_filezilla_modern_and_legacy() {
        // IIS FTP
        let mut p1 = MockProbe::default();
        p1.add_running("FTPSVC");
        p1.set_subdirs(IIS_LOGFILES_ROOT, &["FTPSVC2", "FTPSVC1"]);
        let r1 = detect_from_probe(&p1);
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].protocol, "ftp");
        assert_eq!(
            r1[0].path.as_deref(),
            Some(r"C:\inetpub\logs\LogFiles\FTPSVC1\u_ex{yyMMdd}.log")
        );

        // FileZilla modern
        let mut p2 = MockProbe::default();
        p2.add_running("filezilla-server");
        p2.set_dir_files(
            r"C:\Program Files\FileZilla Server\Logs",
            &["filezilla-server.log"],
        );
        let r2 = detect_from_probe(&p2);
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].protocol, "ftp");
        assert_eq!(
            r2[0].path.as_deref(),
            Some(r"C:\Program Files\FileZilla Server\Logs\filezilla-server.log")
        );

        // FileZilla legacy
        let mut p3 = MockProbe::default();
        p3.add_running("FileZilla Server");
        p3.set_dir_files(
            r"C:\Program Files (x86)\FileZilla Server\Logs",
            &["fzs-20260401.log"],
        );
        let r3 = detect_from_probe(&p3);
        assert_eq!(r3.len(), 1);
        assert_eq!(r3[0].protocol, "ftp");
        assert_eq!(
            r3[0].path.as_deref(),
            Some(r"C:\Program Files (x86)\FileZilla Server\Logs\fzs-{yyyyMMdd}.log")
        );
    }

    #[test]
    fn mail_servers_and_sip_detection_and_precedence() {
        // hMailServer activates IMAP, POP3, SMTP
        let mut p1 = MockProbe::default();
        p1.add_running("hMailServer");
        p1.add_dir(r"C:\Program Files (x86)\hMailServer\Logs");
        // Even if IIS SMTP is also installed, hMailServer takes precedence without duplicating SMTP
        p1.add_running("SMTPSVC");
        p1.add_dir(r"C:\inetpub\logs\LogFiles\SMTPSVC1");
        let r1 = detect_from_probe(&p1);
        assert_eq!(r1.len(), 3);
        assert_eq!(r1[0].protocol, "imap");
        assert_eq!(r1[1].protocol, "pop3");
        assert_eq!(r1[2].protocol, "smtp");
        for item in &r1 {
            assert_eq!(
                item.path.as_deref(),
                Some(r"C:\Program Files (x86)\hMailServer\Logs\hmailserver_{yyyyMMdd}.log")
            );
        }

        // MailEnable activates matching protocols
        let mut p2 = MockProbe::default();
        p2.add_running("MESMTPCS");
        p2.add_running("MEIMAPS");
        p2.add_running("MEPOPS");
        p2.add_dir(r"C:\Program Files (x86)\Mail Enable\Logging");
        p2.add_dir(r"C:\Program Files (x86)\Mail Enable\Logging\SMTP");
        p2.add_dir(r"C:\Program Files (x86)\Mail Enable\Logging\IMAP");
        p2.add_dir(r"C:\Program Files (x86)\Mail Enable\Logging\POP");
        let r2 = detect_from_probe(&p2);
        assert_eq!(r2.len(), 3);
        assert_eq!(r2[0].protocol, "imap");
        assert_eq!(
            r2[0].path.as_deref(),
            Some(r"C:\Program Files (x86)\Mail Enable\Logging\IMAP\IMAP-Activity-{yyMMdd}.log")
        );
        assert_eq!(r2[1].protocol, "pop3");
        assert_eq!(
            r2[1].path.as_deref(),
            Some(r"C:\Program Files (x86)\Mail Enable\Logging\POP\POP-Activity-{yyMMdd}.log")
        );
        assert_eq!(r2[2].protocol, "smtp");
        assert_eq!(
            r2[2].path.as_deref(),
            Some(r"C:\Program Files (x86)\Mail Enable\Logging\SMTP\SMTP-Activity-{yyMMdd}.log")
        );

        // IIS SMTP standalone
        let mut p3 = MockProbe::default();
        p3.add_running("SMTPSVC");
        p3.add_dir(r"C:\inetpub\logs\LogFiles\SMTPSVC1");
        let r3 = detect_from_probe(&p3);
        assert_eq!(r3.len(), 1);
        assert_eq!(r3[0].protocol, "smtp");
        assert_eq!(
            r3[0].path.as_deref(),
            Some(r"C:\inetpub\logs\LogFiles\SMTPSVC1\u_ex{yyMMdd}.log")
        );

        // Microsoft Exchange + Asterisk SIP
        let mut p4 = MockProbe::default();
        p4.add_running("MSExchangeTransport");
        p4.add_dir(EXCHANGE_SMTP_LOG_DIR);
        p4.add_file(ASTERISK_LOG_FILE);
        let r4 = detect_from_probe(&p4);
        assert_eq!(r4.len(), 2);
        assert_eq!(r4[0].protocol, "smtp");
        assert_eq!(
            r4[0].path.as_deref(),
            Some(r"C:\Program Files\Microsoft\Exchange Server\V15\TransportRoles\Logs\FrontEnd\ProtocolLog\SmtpReceive\RECV{yyyyMMdd}-1.LOG")
        );
        assert_eq!(r4[1].protocol, "sip");
        assert_eq!(r4[1].index, 8);
        assert_eq!(r4[1].path.as_deref(), Some(ASTERISK_LOG_FILE));
    }

    #[test]
    fn detects_smb_only_when_lanmanserver_is_running() {
        let mut stopped = MockProbe::default();
        stopped.add_stopped_auto("LanmanServer");
        assert!(detect_from_probe(&stopped).is_empty());

        let mut disabled = MockProbe::default();
        disabled.add_disabled("LanmanServer");
        assert!(detect_from_probe(&disabled).is_empty());

        let mut running = MockProbe::default();
        running.add_running("LanmanServer");
        let found = detect_from_probe(&running);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].protocol, "smb");
        assert_eq!(found[0].index, 13);
        assert_eq!(found[0].path, None);
    }

    #[test]
    fn host_smoke_test_is_readonly_and_does_not_panic() {
        let detected = detect_system_services();
        for item in &detected {
            assert!(item.index < Protocol::ALL.len());
            assert_eq!(item.protocol, label(Protocol::ALL[item.index]));
            assert!(!item.reason.is_empty());
        }
    }
}
