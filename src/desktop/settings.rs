use super::{client, dpi, duration, sidebar::LABELS};
use crate::request::Request;
use serde_json::Value;
use std::{
    cell::RefCell,
    net::IpAddr,
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        System::{
            Com::COINIT_APARTMENTTHREADED,
            LibraryLoader::GetModuleHandleW,
        },
        UI::{
            Controls::{Dialogs::*, EM_SETCUEBANNER},
            Input::KeyboardAndMouse::EnableWindow,
            Shell::{BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS},
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

#[repr(C)]
struct BrowseInfoW {
    hwnd_owner: HWND,
    pidl_root: *const std::ffi::c_void,
    psz_display_name: *mut u16,
    lpsz_title: *const u16,
    ul_flags: u32,
    lpfn: Option<unsafe extern "system" fn(HWND, u32, LPARAM, LPARAM) -> i32>,
    l_param: LPARAM,
    i_image: i32,
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHBrowseForFolderW(lpbi: *mut BrowseInfoW) -> *mut std::ffi::c_void;
    fn SHGetPathFromIDListW(pidl: *const std::ffi::c_void, psz_path: *mut u16) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoInitializeEx(pv_reserved: *const std::ffi::c_void, dw_coinit: u32) -> i32;
    fn CoUninitialize();
    fn CoTaskMemFree(pv: *const std::ffi::c_void);
}

const ID_ENABLE: i32 = 10;
const ID_THRESHOLD: i32 = 11;
const ID_WINDOW: i32 = 12;
const ID_DURATION: i32 = 13;
const ID_PATH: i32 = 14;
const ID_PATTERN: i32 = 15;
const ID_BROWSE_FILE: i32 = 16;
const ID_SAMPLE: i32 = 17;
const ID_TEST: i32 = 18;
const ID_RESET: i32 = 19;
const ID_TEST_RESULT: i32 = 20;

const ID_RDP_TRAFFIC: i32 = 21;
const ID_MODE_LOGS: i32 = 22;
const ID_MODE_TRAFFIC: i32 = 23;
const ID_METHOD_NPCAP: i32 = 24;
const ID_METHOD_RAW: i32 = 25;
const ID_TRAFFIC_TEST: i32 = 26;
const ID_PORTS: i32 = 27;
const ID_SERVER_TYPE: i32 = 28;
const ID_BROWSE_FOLDER: i32 = 29;
const ID_EXTRA_PATHS: i32 = 30;
const ID_ADD_FOLDER: i32 = 31;
const ID_ADD_FILE: i32 = 32;
const ID_REMOVE_PATH: i32 = 33;
const ID_EXCLUSIONS: i32 = 34;
const ID_WINDOW_UNIT: i32 = 35;
const ID_DURATION_UNIT: i32 = 36;

const PAGE_RULES: i32 = 41;
const PAGE_LOGS: i32 = 42;
const PAGE_TRAFFIC: i32 = 43;

const MAX_PORTS: usize = 16;
const MAX_EXCLUSIONS: usize = 128;

#[derive(Debug, PartialEq, Eq)]
pub enum SettingsAction {
    Save(Box<Request>),
    Reset(usize),
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn events(index: usize) -> bool {
    matches!(index, 0 | 6 | 7 | 9 | 12 | 13)
}

fn traffic_capable(index: usize) -> bool {
    matches!(index, 0 | 1 | 2 | 3 | 4 | 5 | 8 | 11)
}

fn server_type_options(index: usize) -> &'static [(&'static str, Option<&'static str>)] {
    match index {
        1 => &[
            ("Автоопределение", None),
            ("Microsoft IIS", Some("iis")),
            ("FileZilla Server", Some("filezilla")),
            ("vsftpd", Some("vsftpd")),
        ],
        2 | 11 => &[
            ("Автоопределение", None),
            ("Microsoft IIS", Some("iis")),
            ("Apache / Nginx", Some("apache_nginx")),
        ],
        5 => &[
            ("Автоопределение", None),
            ("hMailServer", Some("hmailserver")),
            ("MailEnable", Some("mailenable")),
            ("Microsoft Exchange", Some("exchange")),
            ("IIS SMTP", Some("iis_smtp")),
            ("Postfix", Some("postfix")),
        ],
        3 | 4 => &[
            ("Автоопределение", None),
            ("hMailServer", Some("hmailserver")),
            ("MailEnable", Some("mailenable")),
            ("Dovecot", Some("dovecot")),
        ],
        _ => &[("Автоопределение", None)],
    }
}

pub(crate) fn parse_ports_csv(raw: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for token in raw.split([',', ';', ' ', '\t', '\r', '\n']) {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        let port = t
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| {
                format!("Некорректный порт «{t}». Укажите числа от 1 до 65535 через запятую.")
            })?;
        if !out.contains(&port) {
            if out.len() >= MAX_PORTS {
                return Err(format!("Можно указать не более {MAX_PORTS} портов."));
            }
            out.push(port);
        }
    }
    Ok(out)
}

pub(crate) fn parse_exclusions_csv(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for token in raw.split([',', ';', ' ', '\t', '\r', '\n']) {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        t.parse::<guard_core::Network>().map_err(|_| {
            format!("Некорректное исключение «{t}». Укажите IP-адрес или сеть CIDR.")
        })?;
        if !out.iter().any(|existing: &String| existing.eq_ignore_ascii_case(t)) {
            if out.len() >= MAX_EXCLUSIONS {
                return Err(format!(
                    "Можно указать не более {MAX_EXCLUSIONS} исключений для протокола."
                ));
            }
            out.push(t.to_owned());
        }
    }
    Ok(out)
}

fn validate_local_path(p: &str) -> Result<(), String> {
    if !Path::new(p).is_absolute() || p.starts_with(r"\\") || p.starts_with("//") {
        return Err("Нужен абсолютный путь к локальному файлу или папке.".into());
    }
    Ok(())
}

pub(crate) fn telemetry_summary(index: usize, module: &Value) -> String {
    let seen = module["events_seen"].as_u64().unwrap_or(0);
    let blocks = module["blocks_triggered"].as_u64().unwrap_or(0);
    let source = if module["overridden"].as_bool().unwrap_or(false) {
        "переопределено (БД)"
    } else {
        "по умолчанию (TOML)"
    };
    let mut line = format!("Событий: {seen}   |   Блокировок: {blocks}   |   Профиль: {source}");
    if index == 0 {
        let nla = if module["nla_active"].as_bool().unwrap_or(false) {
            "активен"
        } else {
            "поддерживается"
        };
        line.push_str(&format!(
            "\nEvent Log: Security 4625 + RdpCoreTS/Operational 140 (NLA — {nla})"
        ));
    } else if index == 13 {
        line.push_str("\nEvent Log: Security 4625 (LogonType 3 / NTLM)");
    }
    line
}

pub(crate) fn test_pattern_locally(pattern: &str, sample: &str) -> Result<Option<String>, String> {
    let expr = pattern.trim();
    if expr.is_empty() {
        return Err(
            "Для встроенного парсера нужна связь со службой GuardObserver (или задайте своё выражение)."
                .into(),
        );
    }
    let re = regex::Regex::new(expr).map_err(|e| format!("Ошибка регулярного выражения: {e}"))?;
    if !re.capture_names().any(|name| name == Some("ip")) {
        return Err("Добавьте именованную группу (?P<ip>…) для адреса.".into());
    }
    let line = sample.trim();
    if line.is_empty() {
        return Err("Введите строку журнала для локальной проверки выражения.".into());
    }
    let Some(caps) = re.captures(line) else {
        return Ok(None);
    };
    let raw = caps
        .name("ip")
        .map(|m| m.as_str().trim())
        .unwrap_or_default();
    if raw.parse::<IpAddr>().is_err() {
        return Err(format!("Группа ip совпала с «{raw}», но это не IP-адрес."));
    }
    Ok(Some(raw.to_owned()))
}

pub(crate) fn format_ipc_test_result(v: &Value) -> String {
    let mut parts = Vec::new();
    match v["matched_ip"].as_str() {
        Some(ip) => parts.push(format!("Совпадение: извлечён IP {ip}")),
        None if v["sample_used"].as_str().is_some() => {
            parts.push("Совпадение не найдено (IP не извлечён)".into())
        }
        None if v["file_readable"].as_bool() == Some(true) => {
            parts.push("Файл пуст — введите строку журнала для проверки.".into())
        }
        None if v["file_readable"].is_null() => {
            parts.push("Введите строку журнала или путь к файлу для проверки.".into())
        }
        None => {}
    }
    if let Some(readable) = v["file_readable"].as_bool() {
        if readable {
            parts.push("Файл журнала доступен для чтения.".into());
        } else {
            let err = v["file_error"].as_str().unwrap_or("нет доступа");
            parts.push(format!("Файл недоступен: {err}"));
        }
    }
    parts.join("   |   ")
}

pub(crate) fn format_traffic_info(v: &Value) -> String {
    let npcap_available = v["npcap_available"].as_bool().unwrap_or(false);
    let npcap_line = if npcap_available {
        match v["npcap_path"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(path) => format!("Npcap / WinPcap: Установлен: {path}"),
            None => "Npcap / WinPcap: Установлен".into(),
        }
    } else {
        "Npcap / WinPcap: Не установлен — https://npcap.com".into()
    };

    let rdp_port = v["rdp_detected_port"].as_u64().unwrap_or(3389);
    let active_capture = v["active_capture"].as_bool().unwrap_or(false);
    let method_label = match v["active_method"].as_str() {
        Some("npcap") => "Npcap / WinPcap",
        Some("raw_sockets") => "Raw Sockets",
        Some(other) if !other.trim().is_empty() => other,
        _ => "не выбран",
    };
    let capture_line = if active_capture {
        format!("Захват трафика: активен (метод: {method_label})")
    } else {
        format!("Захват трафика: не активен (метод: {method_label})")
    };

    let packets = v["packets_seen"].as_u64().unwrap_or(0);
    let mut lines = vec![
        npcap_line,
        format!("Обнаруженный порт RDP: {rdp_port}"),
        capture_line,
        format!("Обработано пакетов: {packets}"),
    ];

    let interfaces: Vec<&str> = v["interfaces"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if interfaces.is_empty() {
        lines.push("Сетевые интерфейсы: не обнаружены".into());
    } else {
        lines.push(format!("Сетевые интерфейсы ({}):", interfaces.len()));
        for iface in interfaces.iter().take(10) {
            lines.push(format!("  • {iface}"));
        }
        if interfaces.len() > 10 {
            lines.push(format!("  … и ещё {}", interfaces.len() - 10));
        }
    }

    if let Some(err) = v["capture_error"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        lines.push(String::new());
        lines.push(format!("Ошибка захвата: {err}"));
    }

    lines.join("\n")
}

pub fn show_traffic_info(owner: HWND) {
    let (msg, icon) = match client::call_sync(&Request::TrafficInfo) {
        Ok(v) => {
            let has_err = v["capture_error"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty());
            let icon = if has_err {
                MB_ICONWARNING
            } else {
                MB_ICONINFORMATION
            };
            (format_traffic_info(&v), icon)
        }
        Err(e) => (
            format!(
                "Не удалось получить диагностику захвата трафика от службы GuardObserver:\n\n{e:#}"
            ),
            MB_ICONWARNING,
        ),
    };
    unsafe {
        MessageBoxW(
            owner,
            wide(&msg).as_ptr(),
            w!("Диагностика захвата трафика (Npcap / Raw Sockets)"),
            MB_OK | icon,
        );
    }
}

struct Form {
    index: usize,
    enabled: bool,
    threshold: String,
    window: String,
    window_unit: duration::DurationUnit,
    duration: String,
    duration_unit: duration::DurationUnit,
    path: String,
    paths: Vec<String>,
    pattern: String,
    revision: u64,
    monitor_mode: String,
    traffic_method: String,
    ports: String,
    exclusions: String,
    server_type: Option<String>,
}

impl Form {
    fn validate(self) -> Result<Request, String> {
        let threshold = self
            .threshold
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or("Укажите положительный порог.")?;
        let window = duration::combine_duration(&self.window, self.window_unit)?;
        let duration = duration::combine_duration(&self.duration, self.duration_unit)?;
        window
            .checked_add(duration)
            .ok_or("Слишком большой интервал.")?;

        let monitor_mode = if !traffic_capable(self.index) {
            "logs".to_owned()
        } else if self.index == 0 {
            if matches!(self.monitor_mode.as_str(), "both" | "traffic") {
                "both".to_owned()
            } else {
                "logs".to_owned()
            }
        } else if self.monitor_mode == "traffic" {
            "traffic".to_owned()
        } else {
            "logs".to_owned()
        };
        let is_traffic_only = monitor_mode == "traffic";

        let traffic_method = if self.traffic_method == "raw_sockets" {
            "raw_sockets".to_owned()
        } else {
            "npcap".to_owned()
        };

        let path = (!self.path.trim().is_empty()).then(|| self.path.trim().to_owned());
        let mut paths = Vec::new();
        for raw in self.paths {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if path
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(trimmed))
            {
                continue;
            }
            if !paths
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
            {
                paths.push(trimmed.to_owned());
            }
        }
        let has_log_source = path.is_some() || !paths.is_empty();

        if let Some(p) = &path {
            validate_local_path(p)?;
        }
        for p in &paths {
            validate_local_path(p)?;
        }

        let pattern = (!self.pattern.trim().is_empty()).then_some(self.pattern);
        if self.enabled && !is_traffic_only && !has_log_source && !events(self.index) {
            return Err("Выберите журнал или папку логов на компьютере службы.".into());
        }
        if self.enabled && matches!(self.index, 0 | 12 | 13) && has_log_source && pattern.is_none() {
            return Err(
                "Для чтения RDP, VPN или SMB из файла задайте шаблон с группой (?P<ip>…).".into(),
            );
        }
        if self.enabled && self.index == 10 && pattern.is_none() {
            return Err("Web Forms требует выражение с группой (?P<ip>…).".into());
        }
        if let Some(expr) = &pattern {
            if !has_log_source && !is_traffic_only {
                return Err("Для своего выражения выберите файл или папку журнала.".into());
            }
            let re = regex::Regex::new(expr).map_err(|e| e.to_string())?;
            if !re.capture_names().any(|name| name == Some("ip")) {
                return Err("Добавьте именованную группу (?P<ip>…) для адреса.".into());
            }
        }

        let ports = parse_ports_csv(&self.ports)?;
        let exclusions = parse_exclusions_csv(&self.exclusions)?;

        Ok(Request::Configure {
            index: self.index,
            enabled: self.enabled,
            threshold,
            window,
            duration,
            path,
            pattern,
            revision: self.revision,
            paths,
            monitor_mode: Some(monitor_mode),
            traffic_method: Some(traffic_method),
            ports,
            exclusions,
            server_type: self.server_type,
        })
    }
}

struct Context<'a> {
    index: usize,
    module: &'a Value,
    pages: RefCell<Vec<(i32, HWND)>>,
    result: RefCell<Option<SettingsAction>>,
    font: HFONT,
}

fn text(h: HWND, id: i32) -> String {
    unsafe {
        let edit = GetDlgItem(h, id);
        if edit.is_null() {
            return String::new();
        }
        let len = GetWindowTextLengthW(edit).max(0) as usize;
        let mut b = vec![0; len + 1];
        let n = GetWindowTextW(edit, b.as_mut_ptr(), b.len() as i32);
        String::from_utf16_lossy(&b[..n.max(0) as usize])
    }
}

fn read_listbox_items(h: HWND, id: i32) -> Vec<String> {
    unsafe {
        let count = SendDlgItemMessageW(h, id, LB_GETCOUNT, 0, 0);
        if count <= 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            let len = SendDlgItemMessageW(h, id, LB_GETTEXTLEN, i, 0);
            if len < 0 {
                continue;
            }
            let mut buf = vec![0u16; len as usize + 1];
            let written = SendDlgItemMessageW(h, id, LB_GETTEXT, i, buf.as_mut_ptr() as isize);
            if written >= 0 {
                let s = String::from_utf16_lossy(&buf[..written as usize]);
                if !s.trim().is_empty() {
                    out.push(s);
                }
            }
        }
        out
    }
}

fn add_listbox_unique(h: HWND, id: i32, entry: &str) {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return;
    }
    let existing = read_listbox_items(h, id);
    if existing.iter().any(|e| e.eq_ignore_ascii_case(trimmed)) {
        return;
    }
    unsafe {
        SendDlgItemMessageW(h, id, LB_ADDSTRING, 0, wide(trimmed).as_ptr() as isize);
    }
}

fn browse_file(owner: HWND) -> Option<String> {
    unsafe {
        let mut buf = vec![0u16; 32768];
        let mut ofn = OPENFILENAMEW {
            lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: owner,
            lpstrFile: buf.as_mut_ptr(),
            nMaxFile: buf.len() as u32,
            Flags: OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST,
            ..Default::default()
        };
        if GetOpenFileNameW(&mut ofn) != 0 {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(String::from_utf16_lossy(&buf[..len]))
        } else {
            None
        }
    }
}

fn browse_folder(owner: HWND, title: &str) -> Option<String> {
    unsafe {
        let hr = CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
        let com_inited = hr == S_OK || hr == S_FALSE;
        let title_w = wide(title);
        let mut display = [0u16; MAX_PATH as usize];
        let mut bi = BrowseInfoW {
            hwnd_owner: owner,
            pidl_root: null(),
            psz_display_name: display.as_mut_ptr(),
            lpsz_title: title_w.as_ptr(),
            ul_flags: BIF_RETURNONLYFSDIRS | if com_inited { BIF_NEWDIALOGSTYLE } else { 0 },
            lpfn: None,
            l_param: 0,
            i_image: 0,
        };
        let pidl = SHBrowseForFolderW(&mut bi);
        let result = if !pidl.is_null() {
            let mut path_buf = [0u16; MAX_PATH as usize];
            let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr()) != 0;
            CoTaskMemFree(pidl.cast());
            if ok {
                let len = path_buf
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(path_buf.len());
                Some(String::from_utf16_lossy(&path_buf[..len]))
            } else {
                None
            }
        } else {
            None
        };
        if com_inited {
            CoUninitialize();
        }
        result
    }
}

fn update_control_states(h: HWND, index: usize) {
    if !traffic_capable(index) {
        return;
    }
    unsafe {
        let (traffic_active, logs_active) = if index == 0 {
            let checked = SendDlgItemMessageW(h, ID_RDP_TRAFFIC, BM_GETCHECK, 0, 0) == 1;
            (checked, true)
        } else {
            let is_traffic = SendDlgItemMessageW(h, ID_MODE_TRAFFIC, BM_GETCHECK, 0, 0) == 1;
            (is_traffic, !is_traffic)
        };
        for id in [ID_METHOD_NPCAP, ID_METHOD_RAW, ID_PORTS] {
            let ctrl = GetDlgItem(h, id);
            if !ctrl.is_null() {
                EnableWindow(ctrl, traffic_active as i32);
            }
        }
        for id in [
            ID_PATH,
            ID_BROWSE_FILE,
            ID_BROWSE_FOLDER,
            ID_EXTRA_PATHS,
            ID_ADD_FOLDER,
            ID_ADD_FILE,
            ID_REMOVE_PATH,
        ] {
            let ctrl = GetDlgItem(h, id);
            if !ctrl.is_null() {
                EnableWindow(ctrl, logs_active as i32);
            }
        }
    }
}

fn select_page(h: HWND, c: &Context<'_>, page: i32) {
    // All pages live for the lifetime of the dialog, including unsaved edits.
    unsafe {
        for id in PAGE_RULES..=PAGE_TRAFFIC {
            SendDlgItemMessageW(h, id, BM_SETCHECK, (page == id) as usize, 0);
        }
        for &(owner, child) in c.pages.borrow().iter() {
            ShowWindow(child, if owner == page { SW_SHOWNA } else { SW_HIDE });
        }
    }
}

fn init(h: HWND, c: &Context<'_>) {
    let page = std::cell::Cell::new(0);
    unsafe {
        let px = |n: i32| (n * dpi::window_dpi(h) as i32 + 48) / 96;
        let create =
            |class: *const u16, ex: u32, id: i32, label: &str, x, y, width, height, style: u32| {
                let child = CreateWindowExW(
                    ex,
                    class,
                    wide(label).as_ptr(),
                    WS_CHILD | WS_VISIBLE | style,
                    px(x),
                    px(y),
                    px(width),
                    px(height),
                    h,
                    id as HMENU,
                    null_mut(),
                    null(),
                );
                if page.get() != 0 {
                    c.pages.borrow_mut().push((page.get(), child));
                }
                SendMessageW(child, WM_SETFONT, c.font as usize, 1);
                child
            };
        let label = |id: i32, text_s: &str, x, y, width, height| {
            create(w!("STATIC"), 0, id, text_s, x, y, width, height, 0)
        };
        let edit = |id: i32, text_s: &str, x, y, width, height, style: u32| {
            create(
                w!("EDIT"),
                WS_EX_CLIENTEDGE,
                id,
                text_s,
                x,
                y,
                width,
                height,
                WS_TABSTOP | style,
            )
        };
        let button = |id: i32, text_s: &str, x, y, width, height, style: u32| {
            create(
                w!("BUTTON"),
                0,
                id,
                text_s,
                x,
                y,
                width,
                height,
                WS_TABSTOP | style,
            )
        };

        let m = c.module;
        SetWindowTextW(
            h,
            wide(&format!("RustGuard — {}", LABELS[c.index])).as_ptr(),
        );

        // Header: Enable checkbox & telemetry summary
        button(
            ID_ENABLE,
            &format!("Включить мониторинг {}", LABELS[c.index]),
            18,
            8,
            604,
            20,
            BS_AUTOCHECKBOX as u32,
        );
        SendDlgItemMessageW(
            h,
            ID_ENABLE,
            BM_SETCHECK,
            m["enabled"].as_bool().unwrap_or(false) as usize,
            0,
        );
        let page_style = (BS_PUSHLIKE | BS_RADIOBUTTON) as u32;
        button(
            PAGE_RULES,
            "Правила защиты",
            18,
            38,
            158,
            30,
            WS_GROUP | page_style,
        );
        button(
            PAGE_LOGS,
            "Журналы и проверка",
            182,
            38,
            184,
            30,
            page_style,
        );
        if traffic_capable(c.index) {
            button(PAGE_TRAFFIC, "Метод и трафик", 372, 38, 158, 30, page_style);
        }

        page.set(PAGE_RULES);
        // Threshold / Window / Duration / Server Type
        let (win_val, win_unit) =
            duration::split_duration_in(m["window"].as_u64().unwrap_or(300), &duration::BAN_UNITS);
        let (dur_val, dur_unit) =
            duration::split_duration_in(m["duration"].as_u64().unwrap_or(3600), &duration::BAN_UNITS);

        label(0, "Неудачных попыток с одного IP", 18, 90, 365, 21);
        edit(
            ID_THRESHOLD,
            &m["threshold"].as_u64().unwrap_or(3).to_string(),
            406,
            86,
            216,
            26,
            (ES_NUMBER | ES_AUTOHSCROLL) as u32,
        );
        label(0, "Период подсчёта попыток", 18, 132, 365, 21);
        label(0, "Срок блокировки IP", 18, 174, 365, 21);
        for (field, unit, y, value, selected, units) in [
            (
                ID_WINDOW,
                ID_WINDOW_UNIT,
                128,
                win_val,
                win_unit,
                &duration::BAN_UNITS[..],
            ),
            (
                ID_DURATION,
                ID_DURATION_UNIT,
                170,
                dur_val,
                dur_unit,
                &duration::BAN_UNITS[..],
            ),
        ] {
            edit(
                field,
                &value.to_string(),
                406,
                y,
                108,
                26,
                (ES_NUMBER | ES_AUTOHSCROLL) as u32,
            );
            let combo = create(
                w!("COMBOBOX"),
                0,
                unit,
                "",
                522,
                y,
                100,
                160,
                WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
            );
            duration::populate_unit_combo(combo, units, selected);
        }
        label(
            0,
            "Блокировка действует на все протоколы. Месяц — 30 дней, год — 365 дней.",
            18,
            207,
            604,
            22,
        );
        let server_label = label(0, "Тип сервера", 18, 243, 365, 21);
        let combo = create(
            w!("COMBOBOX"),
            0,
            ID_SERVER_TYPE,
            "",
            406,
            239,
            216,
            160,
            WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
        );
        let server_opts = server_type_options(c.index);
        let current_server_type = m["server_type"].as_str().map(str::trim);
        let mut selected_server = 0usize;
        for (idx, (display, key)) in server_opts.iter().enumerate() {
            SendMessageW(combo, CB_ADDSTRING, 0, wide(display).as_ptr() as isize);
            if let Some(cur) = current_server_type
                && (key.is_some_and(|k| k.eq_ignore_ascii_case(cur))
                    || display.eq_ignore_ascii_case(cur))
            {
                selected_server = idx;
            }
        }
        SendMessageW(combo, CB_SETCURSEL, selected_server, 0);
        if server_opts.len() <= 1 {
            c.pages
                .borrow_mut()
                .retain(|&(_, child)| child != combo && child != server_label);
            ShowWindow(combo, SW_HIDE);
            ShowWindow(server_label, SW_HIDE);
        }

        page.set(PAGE_TRAFFIC);
        let mut cur_y = 84;
        // Monitoring Method & Traffic Capture section
        if traffic_capable(c.index) {
            let is_rdp = c.index == 0;
            let group_h = if is_rdp { 104 } else { 123 };
            create(
                w!("BUTTON"),
                0,
                0,
                "Метод мониторинга и захват трафика",
                18,
                cur_y,
                604,
                group_h,
                BS_GROUPBOX as u32,
            );

            let mode_str = m["monitor_mode"].as_str().unwrap_or("logs");
            let mut inner_y = cur_y + 16;
            if is_rdp {
                button(
                    ID_RDP_TRAFFIC,
                    "Включить мониторинг трафика (нужно для Server 2008 / RDP over TLS)",
                    30,
                    inner_y,
                    580,
                    18,
                    BS_AUTOCHECKBOX as u32,
                );
                let checked = matches!(mode_str, "both" | "traffic");
                SendDlgItemMessageW(h, ID_RDP_TRAFFIC, BM_SETCHECK, checked as usize, 0);
                inner_y += 20;
            } else {
                button(
                    ID_MODE_LOGS,
                    "Журналы (Logs) — поддерживает SSL/TLS",
                    30,
                    inner_y,
                    580,
                    18,
                    WS_GROUP | BS_AUTORADIOBUTTON as u32,
                );
                inner_y += 19;
                button(
                    ID_MODE_TRAFFIC,
                    "Трафик (Traffic) — работает с любым сервером",
                    30,
                    inner_y,
                    580,
                    18,
                    BS_AUTORADIOBUTTON as u32,
                );
                let is_traffic = mode_str == "traffic";
                SendDlgItemMessageW(h, ID_MODE_LOGS, BM_SETCHECK, (!is_traffic) as usize, 0);
                SendDlgItemMessageW(h, ID_MODE_TRAFFIC, BM_SETCHECK, is_traffic as usize, 0);
                inner_y += 20;
            }

            // Traffic capture method sub-group: keep both radio buttons contiguous
            // in Z-order and terminate the group with WS_GROUP on the test button.
            let method_y = inner_y;
            button(
                ID_METHOD_NPCAP,
                "Авто — Npcap, при недоступности Raw Sockets (IPv4)",
                30,
                method_y,
                428,
                18,
                WS_GROUP | BS_AUTORADIOBUTTON as u32,
            );
            button(
                ID_METHOD_RAW,
                "Raw Sockets (без драйверов, может влиять на нагрузку)",
                30,
                method_y + 19,
                428,
                18,
                BS_AUTORADIOBUTTON as u32,
            );
            button(
                ID_TRAFFIC_TEST,
                "Проверить захват…",
                466,
                method_y + 5,
                144,
                24,
                WS_GROUP,
            );
            let is_raw = m["traffic_method"].as_str() == Some("raw_sockets");
            SendDlgItemMessageW(h, ID_METHOD_NPCAP, BM_SETCHECK, (!is_raw) as usize, 0);
            SendDlgItemMessageW(h, ID_METHOD_RAW, BM_SETCHECK, is_raw as usize, 0);

            inner_y = method_y + 40;
            let ports_caption = if is_rdp {
                "Порты RDP (пусто = авто, напр. 3389, 3390):"
            } else if c.index == 8 {
                "Порты SIP (напр. 5060, 5070):"
            } else {
                "Порты трафика (через запятую):"
            };
            label(0, ports_caption, 30, inner_y + 2, 380, 18);
            let ports_text = m["ports"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_u64)
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            edit(
                ID_PORTS,
                &ports_text,
                416,
                inner_y,
                194,
                22,
                WS_GROUP | ES_AUTOHSCROLL as u32,
            );

            label(
                0,
                &telemetry_summary(c.index, m),
                18,
                cur_y + group_h + 20,
                604,
                48,
            );
        }

        page.set(PAGE_LOGS);
        cur_y = 81;
        // Primary log path + File/Folder pickers
        label(0, "Источник событий / основной журнал:", 18, cur_y, 604, 16);
        cur_y += 17;
        edit(
            ID_PATH,
            m["path"].as_str().unwrap_or(""),
            18,
            cur_y,
            424,
            22,
            ES_AUTOHSCROLL as u32,
        );
        button(ID_BROWSE_FILE, "Файл…", 448, cur_y - 1, 84, 24, 0);
        button(ID_BROWSE_FOLDER, "Папка…", 538, cur_y - 1, 84, 24, 0);
        cur_y += 24;
        label(
            0,
            if c.index == 0 {
                "Пусто = Windows Event Log (Security 4625 + RdpCoreTS 140), либо файл/папка."
            } else if c.index == 13 {
                "Пусто = Windows Event Log (Security 4625, LogonType 3 / NTLM), либо файл/папка."
            } else if events(c.index) {
                "Оставьте пустым для журнала событий Windows или выберите файл/папку."
            } else {
                "Выберите файл, папку журналов или маску с датой {yyMMdd}."
            },
            18,
            cur_y,
            604,
            16,
        );
        cur_y += 19;

        // Additional log directories / files ListBox
        label(0, "Дополнительные папки и файлы журналов:", 18, cur_y, 604, 16);
        cur_y += 17;
        let listbox = create(
            w!("LISTBOX"),
            WS_EX_CLIENTEDGE,
            ID_EXTRA_PATHS,
            "",
            18,
            cur_y,
            434,
            52,
            WS_TABSTOP | WS_VSCROLL | (LBS_NOINTEGRALHEIGHT | LBS_NOTIFY) as u32,
        );
        if let Some(arr) = m["paths"].as_array() {
            for item in arr.iter().filter_map(Value::as_str) {
                let trimmed = item.trim();
                if !trimmed.is_empty() {
                    SendMessageW(listbox, LB_ADDSTRING, 0, wide(trimmed).as_ptr() as isize);
                }
            }
        }
        button(ID_ADD_FOLDER, "+ Папка", 458, cur_y, 80, 24, 0);
        button(ID_ADD_FILE, "+ Файл", 542, cur_y, 80, 24, 0);
        button(ID_REMOVE_PATH, "Удалить", 458, cur_y + 28, 164, 24, 0);
        cur_y += 56;

        // Custom regex pattern + Test sample
        label(
            0,
            if c.index == 10 {
                "Выражение для поиска отказов с группой (?P<ip>…) (обязательно):"
            } else {
                "Своё выражение с группой (?P<ip>…) (необязательно):"
            },
            18,
            cur_y,
            604,
            16,
        );
        cur_y += 17;
        edit(
            ID_PATTERN,
            m["pattern"].as_str().unwrap_or(""),
            18,
            cur_y,
            604,
            22,
            ES_AUTOHSCROLL as u32,
        );
        cur_y += 26;

        label(
            0,
            "Тест строки (проверка шаблона или встроенного парсера):",
            18,
            cur_y,
            604,
            16,
        );
        cur_y += 17;
        let sample_edit = edit(ID_SAMPLE, "", 18, cur_y, 498, 22, ES_AUTOHSCROLL as u32);
        SendMessageW(
            sample_edit,
            EM_SETCUEBANNER,
            0,
            wide("Вставьте пример строки из журнала для проверки…").as_ptr() as isize,
        );
        button(ID_TEST, "Проверить", 522, cur_y - 1, 100, 24, 0);
        cur_y += 24;
        label(
            ID_TEST_RESULT,
            "Введите строку журнала, чтобы проверить извлечение IP-адреса.",
            18,
            cur_y,
            604,
            22,
        );
        page.set(PAGE_RULES);
        cur_y = if server_opts.len() > 1 { 284 } else { 243 };
        // Per-protocol exclusions
        label(
            0,
            "Исключения протокола (IP или сети CIDR через запятую):",
            18,
            cur_y,
            604,
            16,
        );
        cur_y += 17;
        let exclusions_text = m["exclusions"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        let excl_edit = edit(
            ID_EXCLUSIONS,
            &exclusions_text,
            18,
            cur_y,
            604,
            22,
            ES_AUTOHSCROLL as u32,
        );
        SendMessageW(
            excl_edit,
            EM_SETCUEBANNER,
            0,
            wide("Например: 192.168.1.0/24, 10.0.0.5").as_ptr() as isize,
        );
        if !traffic_capable(c.index) {
            label(0, &telemetry_summary(c.index, m), 18, cur_y + 44, 604, 24);
        }
        page.set(0);
        cur_y = 350;
        // Note / error banner
        label(
            0,
            m["error"]
                .as_str()
                .or_else(|| m["note"].as_str())
                .unwrap_or("Настройки применяются к службе после сохранения."),
            18,
            cur_y,
            604,
            38,
        );
        cur_y += 44;

        // Action buttons
        button(ID_RESET, "Вернуть из TOML", 18, cur_y, 166, 28, 0);
        button(
            IDOK,
            "Сохранить",
            374,
            cur_y,
            120,
            26,
            BS_DEFPUSHBUTTON as u32,
        );
        button(IDCANCEL, "Отмена", 502, cur_y, 120, 26, 0);

        let client_h = cur_y + 34;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: px(640),
            bottom: px(client_h),
        };
        AdjustWindowRectEx(
            &mut rect,
            GetWindowLongW(h, GWL_STYLE) as u32,
            0,
            GetWindowLongW(h, GWL_EXSTYLE) as u32,
        );
        let width = rect.right - rect.left;
        let height = rect.bottom - rect.top;
        let mut work = RECT::default();
        let has_work = SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            (&mut work as *mut RECT).cast(),
            0,
        ) != 0;
        let parent = GetParent(h);
        let (mut left, mut top) = if !parent.is_null() {
            let mut owner = RECT::default();
            GetWindowRect(parent, &mut owner);
            (
                (owner.left + owner.right - width) / 2,
                (owner.top + owner.bottom - height) / 2,
            )
        } else if has_work {
            (
                (work.left + work.right - width) / 2,
                (work.top + work.bottom - height) / 2,
            )
        } else {
            (0, 0)
        };
        if has_work {
            left = left.min(work.right - width).max(work.left);
            top = top.min(work.bottom - height).max(work.top);
        } else {
            left = left.max(0);
            top = top.max(0);
        }
        SetWindowPos(h, null_mut(), left, top, width, height, SWP_NOZORDER);

        select_page(h, c, PAGE_RULES);
        update_control_states(h, c.index);
    }
}

fn run_pattern_test(h: HWND, c: &Context<'_>) {
    let path_raw = text(h, ID_PATH);
    let pattern_raw = text(h, ID_PATTERN);
    let sample_raw = text(h, ID_SAMPLE);
    let path = (!path_raw.trim().is_empty()).then(|| path_raw.trim().to_owned());
    let pattern = (!pattern_raw.trim().is_empty()).then(|| pattern_raw.clone());
    let sample = (!sample_raw.trim().is_empty()).then(|| sample_raw.clone());

    let req = Request::TestPattern {
        index: c.index,
        path,
        pattern,
        sample,
    };
    let output = match client::call_sync(&req) {
        Ok(v) => format_ipc_test_result(&v),
        Err(_) => match test_pattern_locally(&pattern_raw, &sample_raw) {
            Ok(Some(ip)) => format!("Локальная проверка: совпадение, извлечён IP {ip}"),
            Ok(None) => "Локальная проверка: совпадение не найдено".into(),
            Err(err) => err,
        },
    };
    unsafe {
        SetDlgItemTextW(h, ID_TEST_RESULT, wide(&output).as_ptr());
    }
}

fn collect_form(h: HWND, c: &Context<'_>) -> Form {
    unsafe {
        let monitor_mode = if !traffic_capable(c.index) {
            "logs".to_owned()
        } else if c.index == 0 {
            if SendDlgItemMessageW(h, ID_RDP_TRAFFIC, BM_GETCHECK, 0, 0) == 1 {
                "both".to_owned()
            } else {
                "logs".to_owned()
            }
        } else if SendDlgItemMessageW(h, ID_MODE_TRAFFIC, BM_GETCHECK, 0, 0) == 1 {
            "traffic".to_owned()
        } else {
            "logs".to_owned()
        };

        let traffic_method = if traffic_capable(c.index)
            && SendDlgItemMessageW(h, ID_METHOD_RAW, BM_GETCHECK, 0, 0) == 1
        {
            "raw_sockets".to_owned()
        } else {
            "npcap".to_owned()
        };

        let server_opts = server_type_options(c.index);
        let sel = SendDlgItemMessageW(h, ID_SERVER_TYPE, CB_GETCURSEL, 0, 0);
        let server_type = (sel >= 0)
            .then(|| server_opts.get(sel as usize).and_then(|o| o.1))
            .flatten()
            .map(ToOwned::to_owned);

        Form {
            index: c.index,
            enabled: SendDlgItemMessageW(h, ID_ENABLE, BM_GETCHECK, 0, 0) == 1,
            threshold: text(h, ID_THRESHOLD),
            window: text(h, ID_WINDOW),
            window_unit: duration::selected_unit_from_combo(
                GetDlgItem(h, ID_WINDOW_UNIT),
                &duration::BAN_UNITS,
                duration::DurationUnit::Minutes,
            ),
            duration: text(h, ID_DURATION),
            duration_unit: duration::selected_unit_from_combo(
                GetDlgItem(h, ID_DURATION_UNIT),
                &duration::BAN_UNITS,
                duration::DurationUnit::Hours,
            ),
            path: text(h, ID_PATH),
            paths: read_listbox_items(h, ID_EXTRA_PATHS),
            pattern: text(h, ID_PATTERN),
            revision: c.module["revision"].as_u64().unwrap_or(0),
            monitor_mode,
            traffic_method,
            ports: if traffic_capable(c.index) {
                text(h, ID_PORTS)
            } else {
                String::new()
            },
            exclusions: text(h, ID_EXCLUSIONS),
            server_type,
        }
    }
}

extern "system" fn dialog(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    // SAFETY: the modal call owns Context until EndDialog returns. Only result
    // uses interior mutability, with no mutable borrow across Win32 calls.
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
        let id = (wp & 0xffff) as i32;
        let notify = (wp >> 16) as u32;
        match id {
            PAGE_RULES..=PAGE_TRAFFIC if notify == BN_CLICKED => {
                let ptr = GetWindowLongPtrW(h, GWLP_USERDATA) as *const Context<'_>;
                if !ptr.is_null() {
                    select_page(h, &*ptr, id);
                }
            }
            IDCANCEL => {
                EndDialog(h, 0);
            }
            IDOK => {
                let ptr = GetWindowLongPtrW(h, GWLP_USERDATA) as *const Context<'_>;
                if ptr.is_null() {
                    return 0;
                }
                let c = &*ptr;
                let f = collect_form(h, c);
                match f.validate() {
                    Ok(q) => {
                        c.result.replace(Some(SettingsAction::Save(Box::new(q))));
                        EndDialog(h, 1);
                    }
                    Err(err) => {
                        MessageBoxW(
                            h,
                            wide(&err).as_ptr(),
                            w!("Проверьте параметры"),
                            MB_ICONWARNING | MB_OK,
                        );
                    }
                }
            }
            ID_RDP_TRAFFIC | ID_MODE_LOGS | ID_MODE_TRAFFIC if notify == BN_CLICKED => {
                if id == ID_MODE_LOGS || id == ID_MODE_TRAFFIC {
                    SendDlgItemMessageW(h, ID_MODE_LOGS, BM_SETCHECK, (id == ID_MODE_LOGS) as usize, 0);
                    SendDlgItemMessageW(
                        h,
                        ID_MODE_TRAFFIC,
                        BM_SETCHECK,
                        (id == ID_MODE_TRAFFIC) as usize,
                        0,
                    );
                }
                let ptr = GetWindowLongPtrW(h, GWLP_USERDATA) as *const Context<'_>;
                if !ptr.is_null() {
                    update_control_states(h, (*ptr).index);
                }
            }
            ID_METHOD_NPCAP | ID_METHOD_RAW if notify == BN_CLICKED => {
                SendDlgItemMessageW(
                    h,
                    ID_METHOD_NPCAP,
                    BM_SETCHECK,
                    (id == ID_METHOD_NPCAP) as usize,
                    0,
                );
                SendDlgItemMessageW(
                    h,
                    ID_METHOD_RAW,
                    BM_SETCHECK,
                    (id == ID_METHOD_RAW) as usize,
                    0,
                );
            }
            ID_TRAFFIC_TEST if notify == BN_CLICKED => {
                show_traffic_info(h);
            }
            ID_BROWSE_FILE if notify == BN_CLICKED => {
                if let Some(file) = browse_file(h) {
                    SetDlgItemTextW(h, ID_PATH, wide(&file).as_ptr());
                }
            }
            ID_BROWSE_FOLDER if notify == BN_CLICKED => {
                if let Some(dir) = browse_folder(h, "Выберите папку журналов") {
                    SetDlgItemTextW(h, ID_PATH, wide(&dir).as_ptr());
                }
            }
            ID_ADD_FOLDER if notify == BN_CLICKED => {
                if let Some(dir) = browse_folder(h, "Выберите дополнительную папку журналов") {
                    add_listbox_unique(h, ID_EXTRA_PATHS, &dir);
                }
            }
            ID_ADD_FILE if notify == BN_CLICKED => {
                if let Some(file) = browse_file(h) {
                    add_listbox_unique(h, ID_EXTRA_PATHS, &file);
                }
            }
            ID_REMOVE_PATH if notify == BN_CLICKED => {
                let sel = SendDlgItemMessageW(h, ID_EXTRA_PATHS, LB_GETCURSEL, 0, 0);
                if sel >= 0 {
                    SendDlgItemMessageW(h, ID_EXTRA_PATHS, LB_DELETESTRING, sel as usize, 0);
                }
            }
            ID_TEST if notify == BN_CLICKED => {
                let ptr = GetWindowLongPtrW(h, GWLP_USERDATA) as *const Context<'_>;
                if !ptr.is_null() {
                    run_pattern_test(h, &*ptr);
                }
            }
            ID_RESET if notify == BN_CLICKED => {
                let ptr = GetWindowLongPtrW(h, GWLP_USERDATA) as *const Context<'_>;
                if ptr.is_null() {
                    return 0;
                }
                let c = &*ptr;
                let msg = format!(
                    "Сбросить настройки протокола «{}» к значениям по умолчанию из TOML?",
                    LABELS[c.index]
                );
                if MessageBoxW(
                    h,
                    wide(&msg).as_ptr(),
                    w!("Сброс настроек"),
                    MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION,
                ) == IDYES
                {
                    c.result.replace(Some(SettingsAction::Reset(c.index)));
                    EndDialog(h, 1);
                }
            }
            _ => return 0,
        }
        1
    }
}

pub fn edit(parent: HWND, index: usize, module: &Value) -> Option<SettingsAction> {
    LABELS.get(index)?;
    // The DWORD-aligned template has an empty menu, default class and empty
    // title. All controls are created synchronously in WM_INITDIALOG.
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
            index,
            module,
            pages: RefCell::new(Vec::new()),
            result: RefCell::new(None),
            font,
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
                w!("Не удалось открыть окно настроек."),
                w!("RustGuard"),
                MB_ICONERROR,
            );
        }
        ctx.result.into_inner()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn form(index: usize) -> Form {
        Form {
            index,
            enabled: true,
            threshold: "3".into(),
            window: "60".into(),
            window_unit: duration::DurationUnit::Seconds,
            duration: "900".into(),
            duration_unit: duration::DurationUnit::Seconds,
            path: String::new(),
            paths: Vec::new(),
            pattern: String::new(),
            revision: 42,
            monitor_mode: "logs".into(),
            traffic_method: "npcap".into(),
            ports: String::new(),
            exclusions: String::new(),
            server_type: None,
        }
    }

    #[test]
    fn defaults_for_each_source() {
        for i in 0..14 {
            assert_eq!(form(i).validate().is_ok(), [0, 6, 7, 9, 12, 13].contains(&i));
        }
    }

    #[test]
    fn native_editors_are_populated() {
        let config = json!({
            "enabled": true,
            "threshold": 19,
            "window": 47,
            "duration": 570,
            "path": "sample.log",
            "paths": [r"C:\inetpub\logs\LogFiles\FTPSVC1"],
            "monitor_mode": "both",
            "traffic_method": "raw_sockets",
            "ports": [3389, 3390],
            "exclusions": ["192.168.1.0/24", "10.0.0.5"],
            "server_type": "iis",
            "revision": 2
        });
        // Modeless hidden instances use the same initialization as the modal editor.
        unsafe {
            for index in 0..LABELS.len() {
                let mut template = [0u32; 8];
                template[0] = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32;
                let ctx = Context {
                    index,
                    module: &config,
                    pages: RefCell::new(Vec::new()),
                    result: RefCell::new(None),
                    font: null_mut(),
                };
                let h = CreateDialogIndirectParamW(
                    GetModuleHandleW(null()),
                    template.as_ptr().cast(),
                    null_mut(),
                    Some(dialog),
                    &ctx as *const _ as isize,
                );
                assert!(!h.is_null());
                let visible =
                    |id| GetWindowLongW(GetDlgItem(h, id), GWL_STYLE) as u32 & WS_VISIBLE != 0;
                assert!(visible(ID_THRESHOLD));
                assert!(!visible(ID_PATH));
                SendMessageW(h, WM_COMMAND, PAGE_LOGS as usize, 0);
                assert!(visible(ID_PATH));
                assert!(!visible(ID_THRESHOLD));
                if traffic_capable(index) {
                    SendMessageW(h, WM_COMMAND, PAGE_TRAFFIC as usize, 0);
                    assert!(visible(ID_PORTS));
                    assert!(!visible(ID_PATH));
                }
                SendMessageW(h, WM_COMMAND, PAGE_RULES as usize, 0);
                assert!(visible(ID_THRESHOLD));
                assert_eq!(text(h, 11), "19");
                assert_eq!(text(h, 12), "47");
                assert_eq!(
                    duration::selected_unit_from_combo(
                        GetDlgItem(h, ID_WINDOW_UNIT),
                        &duration::BAN_UNITS,
                        duration::DurationUnit::Minutes
                    ),
                    duration::DurationUnit::Seconds
                );
                assert_eq!(text(h, 13), "570");
                let collected = collect_form(h, &ctx);
                assert_eq!(
                    duration::combine_duration(&collected.duration, collected.duration_unit),
                    Ok(570)
                );
                assert_eq!(
                    duration::selected_unit_from_combo(
                        GetDlgItem(h, ID_DURATION_UNIT),
                        &duration::BAN_UNITS,
                        duration::DurationUnit::Hours
                    ),
                    duration::DurationUnit::Seconds
                );
                assert_eq!(text(h, 14), "sample.log");
                assert_eq!(SendDlgItemMessageW(h, 10, BM_GETCHECK, 0, 0), 1);
                assert!(!GetDlgItem(h, 17).is_null());
                assert!(!GetDlgItem(h, 18).is_null());
                assert!(!GetDlgItem(h, 19).is_null());
                assert!(!GetDlgItem(h, 28).is_null());
                assert!(!GetDlgItem(h, 29).is_null());
                assert_eq!(
                    read_listbox_items(h, 30),
                    vec![r"C:\inetpub\logs\LogFiles\FTPSVC1"]
                );
                assert_eq!(text(h, 34), "192.168.1.0/24, 10.0.0.5");
                if traffic_capable(index) {
                    assert_eq!(text(h, 27), "3389, 3390");
                    assert_eq!(SendDlgItemMessageW(h, 25, BM_GETCHECK, 0, 0), 1);
                    if index == 0 {
                        assert_eq!(SendDlgItemMessageW(h, 21, BM_GETCHECK, 0, 0), 1);
                    } else {
                        assert!(!GetDlgItem(h, 22).is_null());
                        assert!(!GetDlgItem(h, 23).is_null());
                    }
                }
                DestroyWindow(h);
            }
        }
    }

    #[test]
    fn custom_rule() {
        let mut f = form(10);
        f.path = r"C:\Logs\web.log".into();
        assert!(f.validate().is_err());
        let mut f = form(10);
        f.path = r"C:\Logs\web.log".into();
        f.pattern = r"failed (?P<ip>\S+)".into();
        assert!(matches!(
            f.validate(),
            Ok(Request::Configure { revision: 42, .. })
        ));
    }

    #[test]
    fn telemetry_summary_mentions_rdp_nla_and_override() {
        let m = json!({
            "events_seen": 120,
            "blocks_triggered": 4,
            "overridden": true,
            "nla_active": true
        });
        let rdp = telemetry_summary(0, &m);
        assert!(rdp.contains("120"));
        assert!(rdp.contains("4"));
        assert!(rdp.contains("переопределено"));
        assert!(rdp.contains("Security 4625"));
        assert!(rdp.contains("140 (NLA"));

        let ssh = telemetry_summary(9, &json!({"events_seen": 1, "blocks_triggered": 0}));
        assert!(ssh.contains("по умолчанию"));
        assert!(!ssh.contains("4625"));
    }

    #[test]
    fn local_pattern_test_extracts_ip_and_rejects_errors() {
        assert_eq!(
            test_pattern_locally(
                r"from (?P<ip>\S+) port",
                "Failed password from 203.0.113.9 port 22"
            ),
            Ok(Some("203.0.113.9".into()))
        );
        assert_eq!(
            test_pattern_locally(r"from (?P<ip>\S+) port", "unrelated log line"),
            Ok(None)
        );
        assert!(test_pattern_locally(r"from (\S+)", "from 1.2.3.4").is_err());
        assert!(test_pattern_locally(r"from (?P<ip>\S+)", "from not-an-ip").is_err());
        assert!(test_pattern_locally(r"[unclosed", "line").is_err());
    }

    #[test]
    fn formats_ipc_test_response() {
        let out = format_ipc_test_result(&json!({
            "matched_ip": "198.51.100.7",
            "sample_used": "FAIL 198.51.100.7",
            "file_readable": true,
            "file_error": null
        }));
        assert!(out.contains("198.51.100.7"));
        assert!(out.contains("доступен"));

        let unreadable = format_ipc_test_result(&json!({
            "matched_ip": null,
            "sample_used": null,
            "file_readable": false,
            "file_error": "Cannot open local log"
        }));
        assert!(unreadable.contains("Файл недоступен"));
        assert!(!unreadable.contains("Совпадение не найдено"));

        let no_match = format_ipc_test_result(&json!({
            "matched_ip": null,
            "sample_used": "normal info line",
            "file_readable": null,
            "file_error": null
        }));
        assert!(no_match.contains("Совпадение не найдено"));
    }

    #[test]
    fn parses_ports_csv_and_rejects_invalid() {
        assert_eq!(parse_ports_csv(""), Ok(Vec::<u16>::new()));
        assert_eq!(parse_ports_csv("   "), Ok(Vec::<u16>::new()));
        assert_eq!(parse_ports_csv("3389"), Ok(vec![3389]));
        assert_eq!(parse_ports_csv("3389, 3390, 3389"), Ok(vec![3389, 3390]));
        assert_eq!(parse_ports_csv("5060;5070 5080"), Ok(vec![5060, 5070, 5080]));
        assert!(parse_ports_csv("0").is_err());
        assert!(parse_ports_csv("70000").is_err());
        assert!(parse_ports_csv("abc").is_err());
        assert!(parse_ports_csv("3389, -1").is_err());
    }

    #[test]
    fn parses_exclusions_csv_and_rejects_invalid() {
        assert_eq!(parse_exclusions_csv(""), Ok(Vec::<String>::new()));
        assert_eq!(
            parse_exclusions_csv("192.168.1.5, 10.0.0.0/8; 2001:db8::/32"),
            Ok(vec![
                "192.168.1.5".to_owned(),
                "10.0.0.0/8".to_owned(),
                "2001:db8::/32".to_owned(),
            ])
        );
        assert!(parse_exclusions_csv("not-an-ip").is_err());
        assert!(parse_exclusions_csv("192.168.1.0/99").is_err());
    }

    #[test]
    fn sip_and_ftp_traffic_mode_validates_without_log_path() {
        for idx in [1usize, 8usize] {
            let mut logs_form = form(idx);
            logs_form.monitor_mode = "logs".into();
            assert!(logs_form.validate().is_err());

            let mut traffic_form = form(idx);
            traffic_form.monitor_mode = "traffic".into();
            traffic_form.traffic_method = "raw_sockets".into();
            traffic_form.ports = if idx == 8 { "5060, 5070".into() } else { "21".into() };
            let req = traffic_form.validate().expect("traffic mode should pass without path");
            match req {
                Request::Configure {
                    index,
                    path,
                    monitor_mode,
                    traffic_method,
                    ports,
                    ..
                } => {
                    assert_eq!(index, idx);
                    assert_eq!(path, None);
                    assert_eq!(monitor_mode.as_deref(), Some("traffic"));
                    assert_eq!(traffic_method.as_deref(), Some("raw_sockets"));
                    assert_eq!(ports, if idx == 8 { vec![5060, 5070] } else { vec![21] });
                }
                other => panic!("unexpected request: {other:?}"),
            }
        }
    }

    #[test]
    fn rdp_both_mode_with_ports_and_exclusions() {
        let mut f = form(0);
        f.monitor_mode = "both".into();
        f.traffic_method = "npcap".into();
        f.ports = "3389, 3390".into();
        f.exclusions = "192.168.10.0/24, 10.0.0.1".into();
        f.paths = vec![r"C:\Logs\rdp1.log".into(), r"C:\Logs\rdp2.log".into()];
        f.pattern = r"from (?P<ip>\S+)".into();
        f.server_type = Some("iis".into());

        let req = f.validate().expect("rdp both mode should validate");
        match req {
            Request::Configure {
                index,
                monitor_mode,
                traffic_method,
                ports,
                exclusions,
                paths,
                server_type,
                ..
            } => {
                assert_eq!(index, 0);
                assert_eq!(monitor_mode.as_deref(), Some("both"));
                assert_eq!(traffic_method.as_deref(), Some("npcap"));
                assert_eq!(ports, vec![3389, 3390]);
                assert_eq!(
                    exclusions,
                    vec!["192.168.10.0/24".to_owned(), "10.0.0.1".to_owned()]
                );
                assert_eq!(
                    paths,
                    vec![r"C:\Logs\rdp1.log".to_owned(), r"C:\Logs\rdp2.log".to_owned()]
                );
                assert_eq!(server_type.as_deref(), Some("iis"));
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }

    #[test]
    fn formats_traffic_info_summary() {
        let installed = format_traffic_info(&json!({
            "npcap_available": true,
            "npcap_path": r"C:\Windows\System32\Npcap\wpcap.dll",
            "rdp_detected_port": 3390,
            "active_capture": true,
            "active_method": "npcap",
            "interfaces": ["Ethernet0", "Loopback"],
            "capture_error": null,
            "packets_seen": 420
        }));
        assert!(installed.contains("Установлен: C:\\Windows\\System32\\Npcap\\wpcap.dll"));
        assert!(installed.contains("3390"));
        assert!(installed.contains("Npcap / WinPcap"));
        assert!(installed.contains("420"));
        assert!(installed.contains("Ethernet0"));

        let missing = format_traffic_info(&json!({
            "npcap_available": false,
            "npcap_path": null,
            "rdp_detected_port": 3389,
            "active_capture": false,
            "active_method": null,
            "interfaces": [],
            "capture_error": "Access denied",
            "packets_seen": 0
        }));
        assert!(missing.contains("https://npcap.com"));
        assert!(missing.contains("Access denied"));
    }

    #[test]
    fn toggling_monitor_mode_updates_control_enabled_states() {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;

        unsafe {
            // FTP (index 1): starts in logs mode -> traffic controls disabled, log controls enabled
            let ftp_cfg = json!({
                "enabled": true,
                "threshold": 5,
                "window": 300,
                "duration": 3600,
                "path": r"C:\inetpub\logs\LogFiles\FTPSVC1",
                "monitor_mode": "logs",
                "traffic_method": "npcap",
                "ports": [21],
                "server_type": "iis",
                "revision": 7
            });
            let mut template = [0u32; 8];
            template[0] = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32;
            let ctx = Context {
                index: 1,
                module: &ftp_cfg,
                pages: RefCell::new(Vec::new()),
                result: RefCell::new(None),
                font: null_mut(),
            };
            let h = CreateDialogIndirectParamW(
                GetModuleHandleW(null()),
                template.as_ptr().cast(),
                null_mut(),
                Some(dialog),
                &ctx as *const _ as isize,
            );
            assert!(!h.is_null());
            assert_eq!(IsWindowEnabled(GetDlgItem(h, ID_METHOD_NPCAP)), 0);
            assert_eq!(IsWindowEnabled(GetDlgItem(h, ID_METHOD_RAW)), 0);
            assert_eq!(IsWindowEnabled(GetDlgItem(h, ID_PORTS)), 0);
            // Npcap test button stays enabled even in logs mode so users can test before enabling traffic.
            assert_ne!(IsWindowEnabled(GetDlgItem(h, ID_TRAFFIC_TEST)), 0);
            assert_ne!(IsWindowEnabled(GetDlgItem(h, ID_PATH)), 0);
            assert_ne!(IsWindowEnabled(GetDlgItem(h, ID_EXTRA_PATHS)), 0);

            // Switch to Traffic mode (radio 23)
            SendMessageW(h, WM_COMMAND, ID_MODE_TRAFFIC as usize, 0);
            assert_ne!(IsWindowEnabled(GetDlgItem(h, ID_METHOD_NPCAP)), 0);
            assert_ne!(IsWindowEnabled(GetDlgItem(h, ID_METHOD_RAW)), 0);
            assert_ne!(IsWindowEnabled(GetDlgItem(h, ID_TRAFFIC_TEST)), 0);
            assert_ne!(IsWindowEnabled(GetDlgItem(h, ID_PORTS)), 0);
            assert_eq!(IsWindowEnabled(GetDlgItem(h, ID_PATH)), 0);
            assert_eq!(IsWindowEnabled(GetDlgItem(h, ID_EXTRA_PATHS)), 0);

            // Verify capture method radio group toggles mutually exclusively
            SendMessageW(h, WM_COMMAND, ID_METHOD_RAW as usize, 0);
            assert_eq!(SendDlgItemMessageW(h, ID_METHOD_NPCAP, BM_GETCHECK, 0, 0), 0);
            assert_eq!(SendDlgItemMessageW(h, ID_METHOD_RAW, BM_GETCHECK, 0, 0), 1);

            let collected = collect_form(h, &ctx);
            assert_eq!(collected.monitor_mode, "traffic");
            assert_eq!(collected.traffic_method, "raw_sockets");
            assert_eq!(collected.server_type.as_deref(), Some("iis"));

            // Verify compact dialog fits comfortably (client height <= 600 at 96 DPI)
            let mut client_rect = RECT::default();
            GetClientRect(h, &mut client_rect);
            let dpi_val = dpi::window_dpi(h) as i32;
            let logical_h = (client_rect.bottom * 96 + dpi_val / 2) / dpi_val;
            assert!(
                logical_h <= 610,
                "settings dialog client height should be compact (<=610px at 96 DPI), got {logical_h}"
            );
            DestroyWindow(h);
        }
    }

    #[test]
    fn validates_human_durations_in_form() {
        let mut f = form(0);
        f.window = "5".into();
        f.window_unit = duration::DurationUnit::Minutes;
        f.duration = "1".into();
        f.duration_unit = duration::DurationUnit::Months;
        match f.validate().expect("unit durations should validate") {
            Request::Configure {
                window, duration, ..
            } => {
                assert_eq!(window, 300);
                assert_eq!(duration, 2_592_000);
            }
            other => panic!("unexpected request: {other:?}"),
        }

        let mut f2 = form(0);
        f2.window = "47".into();
        f2.window_unit = duration::DurationUnit::Seconds;
        f2.duration = "1".into();
        f2.duration_unit = duration::DurationUnit::Years;
        match f2.validate().expect("year duration should validate") {
            Request::Configure {
                window, duration, ..
            } => {
                assert_eq!(window, 47);
                assert_eq!(duration, 31_536_000);
            }
            other => panic!("unexpected request: {other:?}"),
        }

        let mut bad = form(0);
        bad.duration = "0".into();
        bad.duration_unit = duration::DurationUnit::Hours;
        assert!(bad.validate().is_err());
    }
}
