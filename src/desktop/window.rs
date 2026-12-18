use super::{
    advanced_dlg,
    central_dlg::{self, CentralAction},
    client::{Client, DEFAULT_HISTORY_LIMIT, Snapshot},
    deploy_dlg,
    dpi,
    duration,
    general_dlg::{self, Prefs},
    request::Request,
    service_dlg,
    settings::{self, SettingsAction},
    sidebar,
    table::{SOURCE_CENTRAL, Tab, Table},
    updater::{self, UpdateStatus},
};
use serde_json::Value;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    net::IpAddr,
    ptr::{null, null_mut},
    sync::mpsc,
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        System::{
            DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
            LibraryLoader::GetModuleHandleW,
            Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock},
            Threading::CreateMutexW,
        },
        UI::{
            Controls::{
                Dialogs::{
                    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
                    OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
                },
                EM_SETCUEBANNER, EM_SETSEL, EMF_CENTERED, LVN_COLUMNCLICK, LVN_GETEMPTYMARKUP,
                LVN_ITEMCHANGED, NMHDR, NMLISTVIEW, NMLVEMPTYMARKUP, WM_MOUSELEAVE,
            },
            Input::KeyboardAndMouse::{
                EnableWindow, GetFocus, GetKeyState, SetFocus, TME_LEAVE, TRACKMOUSEEVENT,
                TrackMouseEvent, VK_CONTROL, VK_SHIFT,
            },
            Shell::*,
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

// Commands 10..=15 are shared by the menu and the main window.
const VIEWS: [Tab; 6] = [
    Tab::Blocked,
    Tab::Allow,
    Tab::Deny,
    Tab::History,
    Tab::ServiceLog,
    Tab::Cloud,
];
const MAIN_TABS: [(i32, &str, i32); 4] = [
    (10, "Мои IP", 128),
    (15, "Облачные IP", 166),
    (13, "Журнал", 148),
    (14, "Лог службы", 124),
];
const LIST_MENU: [(i32, &str); 2] = [(11, "Белый список"), (12, "Чёрный список")];
const TRAY: u32 = WM_APP + 10;
const CF_UNICODETEXT_FMT: u32 = 13;

const CMD_EXPORT_CSV: usize = 26;
const CMD_MODE_OBSERVE: usize = 27;
const CMD_MODE_ENFORCE: usize = 28;
const CMD_MODE_CLEANUP: usize = 29;
const CMD_AUDIT_FW: usize = 35;
const CMD_IMPORT_LIST: usize = 37;
const CMD_UNBLOCK_ALL: usize = 38;
const CMD_CLEAR_HISTORY: usize = 39;
const CMD_GENERAL_SETTINGS: usize = 41;
const CMD_LOCAL_TIME: usize = 42;
const CMD_HISTORY_250: usize = 43;
const CMD_HISTORY_500: usize = 44;
const CMD_HISTORY_1000: usize = 45;
const CMD_RESTART_ADMIN: usize = 46;
const CMD_CENTRAL: usize = 47;
const CMD_DISCOVER: usize = 48;
const CMD_TRAFFIC_INFO: usize = 49;
const CMD_TOGGLE_DEBUG: usize = 50;
const CMD_COPY_ALL: usize = 51;
const CMD_COPY_SELECTED: usize = 52;
const CMD_CHECK_UPDATES: usize = 53;
const CMD_ADVANCED: usize = 54;
const CMD_ENABLE_FIREWALL: usize = 55;
const CMD_DEPLOY_LINUX: usize = 56;
const CMD_MODE_MENU: usize = 57;
const CMD_ADD_IP: usize = 58;
const CMD_SYNC_NOW: usize = 59;
const GRID_X: i32 = 22;
const GRID_Y: i32 = 88;

const CTX_COPY: u32 = 301;
const CTX_UNBLOCK: u32 = 302;
const CTX_ALLOW: u32 = 303;
const CTX_BLOCK_1H: u32 = 304;
const CTX_BLOCK_PERM: u32 = 305;
const CTX_DELETE: u32 = 306;
const CTX_COPY_ALL: u32 = 307;

const TRAY_OPEN: u32 = 401;
const TRAY_SYNC: u32 = 402;
const TRAY_EXIT: u32 = 403;

const APP_ICON_ID: usize = 1;

fn load_app_icon(small: bool) -> HICON {
    unsafe {
        let module = GetModuleHandleW(null());
        let cx = GetSystemMetrics(if small { SM_CXSMICON } else { SM_CXICON });
        let cy = GetSystemMetrics(if small { SM_CYSMICON } else { SM_CYICON });
        let icon = LoadImageW(
            module,
            APP_ICON_ID as *const u16,
            IMAGE_ICON,
            cx,
            cy,
            LR_DEFAULTCOLOR,
        );
        if !icon.is_null() {
            icon as HICON
        } else {
            LoadIconW(null_mut(), IDI_SHIELD)
        }
    }
}

fn wide(v: &str) -> Vec<u16> {
    v.encode_utf16().chain([0]).collect()
}

fn read(h: HWND) -> String {
    let mut b = [0u16; 512];
    let len = unsafe { GetWindowTextW(h, b.as_mut_ptr(), 512) };
    String::from_utf16_lossy(&b[..len as usize])
}

fn put(h: HWND, text: &str) {
    unsafe {
        SetWindowTextW(h, wide(text).as_ptr());
    }
}

fn info(h: HWND, text: &str) {
    unsafe {
        MessageBoxW(
            h,
            wide(text).as_ptr(),
            w!("RustGuard"),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

fn mode_from_command(id: usize) -> Option<&'static str> {
    match id {
        CMD_MODE_OBSERVE => Some("observe"),
        CMD_MODE_ENFORCE => Some("enforce"),
        CMD_MODE_CLEANUP => Some("cleanup"),
        _ => None,
    }
}

fn default_csv_filename(tab: Tab) -> &'static str {
    match tab {
        Tab::Blocked => "rustguard-blocked.csv",
        Tab::Cloud => "rustguard-cloud.csv",
        Tab::Allow => "rustguard-allow.csv",
        Tab::Deny => "rustguard-deny.csv",
        Tab::History => "rustguard-history.csv",
        Tab::ServiceLog => "rustguard-service-log.csv",
    }
}

fn history_limit_from_command(id: usize) -> Option<u32> {
    match id {
        CMD_HISTORY_250 => Some(DEFAULT_HISTORY_LIMIT),
        CMD_HISTORY_500 => Some(500),
        CMD_HISTORY_1000 => Some(1000),
        _ => None,
    }
}

pub(crate) fn format_discovery_summary(resp: &Value) -> (String, usize) {
    let Some(items) = resp["detected"].as_array() else {
        return ("Поддерживаемые сервисы Windows не обнаружены.".to_owned(), 0);
    };
    if items.is_empty() {
        return ("Поддерживаемые сервисы Windows не обнаружены.".to_owned(), 0);
    }
    let mut lines = Vec::with_capacity(items.len());
    let mut new_count = 0usize;
    for item in items {
        let name = item["index"]
            .as_u64()
            .and_then(|i| sidebar::LABELS.get(i as usize).copied())
            .or_else(|| item["protocol"].as_str())
            .unwrap_or("?");
        let reason = item["reason"].as_str().unwrap_or("");
        let enabled = item["already_enabled"].as_bool().unwrap_or(false);
        let status = if enabled {
            "уже включён"
        } else {
            new_count += 1;
            "можно включить"
        };
        lines.push(format!("• {name} — {reason} [{status}]"));
    }
    let body = lines.join("\n");
    if new_count > 0 {
        (
            format!(
                "Найдены сервисы в системе:\n\n{body}\n\nАктивировать мониторинг для новых сервисов?"
            ),
            new_count,
        )
    } else {
        (
            format!(
                "Найдены сервисы в системе:\n\n{body}\n\nВсе обнаруженные сервисы уже активированы."
            ),
            0,
        )
    }
}

pub(crate) fn central_status_badge(status: &Value) -> String {
    let central = &status["central"];
    if !central["enabled"].as_bool().unwrap_or(false) {
        return String::new();
    }
    if central["last_error"]
        .as_str()
        .is_some_and(|e| !e.trim().is_empty())
    {
        "     |     Сервер: ошибка".to_owned()
    } else if central["pull_lists"] == false {
        "     |     Получение списков отключено".to_owned()
    } else if central["share_bans"] == false {
        "     |     Отправка IP отключена".to_owned()
    } else if central["server_sharing"] == false {
        "     |     Профиль сервера запрещает отправку IP".to_owned()
    } else if status["mode"] == "observe" || status["mode"] == "cleanup" {
        "     |     Для обмена блокировками включите «Применение»".to_owned()
    } else if let Some(count) = central["published_bans"].as_u64() {
        format!("     |     Сервер принял IP: {count}")
    } else if central["last_sync_at"].is_i64() {
        "     |     Сервер: OK".to_owned()
    } else {
        "     |     Сервер: ожидание".to_owned()
    }
}

pub(crate) fn debug_status_badge(status: &Value) -> &'static str {
    if status["debug"].as_bool().unwrap_or(false) {
        "     |     [DEBUG]"
    } else {
        ""
    }
}

fn copy_utf16_truncated(dst: &mut [u16], text: &str) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let max_units = dst.len() - 1;
    let mut written = 0usize;
    for ch in text.chars() {
        let mut buf = [0u16; 2];
        let encoded = ch.encode_utf16(&mut buf);
        if written + encoded.len() > max_units {
            break;
        }
        dst[written..written + encoded.len()].copy_from_slice(encoded);
        written += encoded.len();
    }
    dst[written] = 0;
}

pub(crate) fn parse_import_entries(content: &str) -> Vec<String> {
    let text = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut first_data_line = true;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let no_comment = trimmed.split('#').next().unwrap_or("").trim();
        if no_comment.is_empty() {
            continue;
        }
        let first_col = no_comment
            .split([',', ';', '\t'])
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"')
            .trim();
        if first_col.is_empty() {
            continue;
        }
        if first_data_line {
            first_data_line = false;
            let lower = first_col.to_lowercase();
            if matches!(
                lower.as_str(),
                "ip" | "ip-адрес"
                    | "ip-адрес или сеть"
                    | "ip_address"
                    | "address"
                    | "host"
                    | "network"
                    | "cidr"
            ) {
                continue;
            }
        }
        if seen.insert(first_col.to_owned()) {
            out.push(first_col.to_owned());
        }
    }
    out
}

fn extract_blocked_ips(snap: &Snapshot) -> BTreeSet<String> {
    snap.blocked["desired"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect()
}

pub(crate) fn format_block_notification(new_ips: &[String], snap: &Snapshot) -> String {
    let mode = service_dlg::mode_label(snap.status["mode"].as_str());
    let detail_proto = |ip: &str| -> Option<String> {
        snap.blocked["details"]
            .as_array()?
            .iter()
            .find(|item| item["ip"].as_str() == Some(ip))
            .and_then(|item| item["protocol"].as_str())
            .filter(|p| !p.trim().is_empty())
            .map(str::to_uppercase)
    };
    if new_ips.len() == 1 {
        let ip = &new_ips[0];
        let suffix = detail_proto(ip)
            .map(|p| format!(" ({p})"))
            .unwrap_or_default();
        format!("Заблокирован адрес: {ip}{suffix}\nРежим: {mode}")
    } else {
        let shown: Vec<&str> = new_ips.iter().take(3).map(String::as_str).collect();
        let rest = new_ips.len().saturating_sub(shown.len());
        let list = if rest > 0 {
            format!("{} и ещё {rest}", shown.join(", "))
        } else {
            shown.join(", ")
        };
        format!("Новых блокировок: {} ({list})\nРежим: {mode}", new_ips.len())
    }
}

fn copy_to_clipboard(owner: HWND, text: &str) -> bool {
    let utf16 = wide(text);
    let bytes = utf16.len() * std::mem::size_of::<u16>();
    // SAFETY: Standard Win32 clipboard ownership transfer via GMEM_MOVEABLE.
    unsafe {
        if OpenClipboard(owner) == 0 {
            return false;
        }
        if EmptyClipboard() == 0 {
            CloseClipboard();
            return false;
        }
        let mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if mem.is_null() {
            CloseClipboard();
            return false;
        }
        let ptr = GlobalLock(mem) as *mut u16;
        if ptr.is_null() {
            GlobalFree(mem);
            CloseClipboard();
            return false;
        }
        std::ptr::copy_nonoverlapping(utf16.as_ptr(), ptr, utf16.len());
        GlobalUnlock(mem);
        let ok = !SetClipboardData(CF_UNICODETEXT_FMT, mem).is_null();
        if !ok {
            GlobalFree(mem);
        }
        CloseClipboard();
        ok
    }
}

fn build_context_request(action: u32, raw: &str) -> anyhow::Result<(Request, String)> {
    let value = raw.trim();
    match action {
        CTX_UNBLOCK => {
            let ip: IpAddr = value
                .parse()
                .map_err(|_| anyhow::anyhow!("Укажите один IPv4 или IPv6 адрес."))?;
            Ok((
                Request::Unblock { ip },
                format!("Снять запрет и сбросить счётчики для {ip}?"),
            ))
        }
        CTX_ALLOW => {
            value
                .parse::<guard_core::Network>()
                .map_err(anyhow::Error::msg)?;
            Ok((
                Request::Change {
                    allow: true,
                    add: true,
                    value: value.to_owned(),
                    seconds: None,
                },
                format!("Добавить {value} в белый список?"),
            ))
        }
        CTX_BLOCK_1H => {
            let ip: IpAddr = value
                .parse()
                .map_err(|_| anyhow::anyhow!("Укажите один IPv4 или IPv6 адрес."))?;
            Ok((
                Request::Change {
                    allow: false,
                    add: true,
                    value: ip.to_string(),
                    seconds: Some(3600),
                },
                format!("Заблокировать {ip} на 1 час (3600 с)?"),
            ))
        }
        CTX_BLOCK_PERM => {
            let ip: IpAddr = value
                .parse()
                .map_err(|_| anyhow::anyhow!("Укажите один IPv4 или IPv6 адрес."))?;
            Ok((
                Request::Change {
                    allow: false,
                    add: true,
                    value: ip.to_string(),
                    seconds: None,
                },
                format!("Заблокировать {ip} бессрочно?"),
            ))
        }
        _ => anyhow::bail!("Неизвестное действие контекстного меню."),
    }
}

fn mode_menu() -> HMENU {
    unsafe {
        let popup = CreatePopupMenu();
        for (id, label) in [
            (
                CMD_MODE_OBSERVE,
                "Наблюдение — только регистрировать события",
            ),
            (CMD_MODE_ENFORCE, "Применение — блокировать IP"),
            (CMD_MODE_CLEANUP, "Очистка — снять правила RustGuard"),
        ] {
            AppendMenuW(popup, MF_STRING, id, wide(label).as_ptr());
        }
        popup
    }
}

fn menu(elevated: bool) -> HMENU {
    unsafe {
        let bar = CreateMenu();

        // &Файл
        let file = CreatePopupMenu();
        AppendMenuW(file, MF_STRING, 20, wide("Обновить\tF5").as_ptr());
        AppendMenuW(
            file,
            MF_STRING,
            21,
            wide("Сверить правила брандмауэра").as_ptr(),
        );
        AppendMenuW(
            file,
            MF_STRING,
            CMD_COPY_ALL,
            wide("Копировать таблицу в буфер\tCtrl+Shift+C").as_ptr(),
        );
        AppendMenuW(
            file,
            MF_STRING,
            CMD_EXPORT_CSV,
            wide("Экспорт таблицы в CSV…").as_ptr(),
        );
        AppendMenuW(
            file,
            MF_STRING,
            CMD_IMPORT_LIST,
            wide("Импорт списка (TXT/CSV)…").as_ptr(),
        );
        AppendMenuW(file, MF_SEPARATOR, 0, null());
        AppendMenuW(
            file,
            MF_STRING,
            CMD_UNBLOCK_ALL,
            wide("Снять мои блокировки…").as_ptr(),
        );
        AppendMenuW(
            file,
            MF_STRING,
            CMD_CLEAR_HISTORY,
            wide("Очистить журнал…").as_ptr(),
        );
        AppendMenuW(file, MF_SEPARATOR, 0, null());

        AppendMenuW(file, MF_STRING, 23, wide("Свернуть в трей").as_ptr());
        AppendMenuW(file, MF_STRING, 24, wide("Выход").as_ptr());
        AppendMenuW(bar, MF_POPUP, file as usize, wide("&Файл").as_ptr());

        // &Вид
        let view = CreatePopupMenu();
        for (id, label, _) in MAIN_TABS {
            AppendMenuW(view, MF_STRING, id as usize, wide(label).as_ptr());
        }
        AppendMenuW(view, MF_SEPARATOR, 0, null());
        AppendMenuW(
            view,
            MF_STRING,
            CMD_LOCAL_TIME,
            wide("Локальное время").as_ptr(),
        );

        let history_menu = CreatePopupMenu();
        AppendMenuW(history_menu, MF_STRING, CMD_HISTORY_250, wide("250").as_ptr());
        AppendMenuW(history_menu, MF_STRING, CMD_HISTORY_500, wide("500").as_ptr());
        AppendMenuW(
            history_menu,
            MF_STRING,
            CMD_HISTORY_1000,
            wide("1000").as_ptr(),
        );
        AppendMenuW(
            view,
            MF_POPUP,
            history_menu as usize,
            wide("Записей в журнале").as_ptr(),
        );
        AppendMenuW(bar, MF_POPUP, view as usize, wide("&Вид").as_ptr());

        let lists = CreatePopupMenu();
        for (id, label) in LIST_MENU {
            AppendMenuW(lists, MF_STRING, id as usize, wide(label).as_ptr());
        }
        AppendMenuW(bar, MF_POPUP, lists as usize, wide("С&писки").as_ptr());

        // &Мониторинг
        let monitoring = CreatePopupMenu();
        for (i, &label) in sidebar::LABELS.iter().enumerate() {
            AppendMenuW(monitoring, MF_STRING, 100 + i, wide(label).as_ptr());
        }
        AppendMenuW(monitoring, MF_SEPARATOR, 0, null());
        AppendMenuW(
            monitoring,
            MF_STRING,
            CMD_DISCOVER,
            wide("Автопоиск сервисов Windows…").as_ptr(),
        );
        AppendMenuW(
            bar,
            MF_POPUP,
            monitoring as usize,
            wide("&Мониторинг").as_ptr(),
        );

        let options = CreatePopupMenu();
        AppendMenuW(
            options,
            MF_STRING,
            CMD_GENERAL_SETTINGS,
            wide("Общие настройки…").as_ptr(),
        );
        AppendMenuW(
            options,
            MF_POPUP,
            mode_menu() as usize,
            wide("Режим защиты").as_ptr(),
        );
        AppendMenuW(
            options,
            MF_STRING,
            CMD_ADVANCED,
            wide("Правила блокировки, GeoIP и действия…").as_ptr(),
        );
        AppendMenuW(
            options,
            MF_STRING,
            CMD_CENTRAL,
            wide("Центральный сервер…").as_ptr(),
        );
        AppendMenuW(bar, MF_POPUP, options as usize, wide("&Настройки").as_ptr());

        // &Служба
        let service = CreatePopupMenu();
        AppendMenuW(service, MF_STRING, 22, wide("Диагностика службы…").as_ptr());
        AppendMenuW(
            service,
            MF_STRING,
            CMD_DEPLOY_LINUX,
            wide("Развернуть сервер на Linux (SSH)…").as_ptr(),
        );
        AppendMenuW(
            service,
            MF_STRING,
            CMD_AUDIT_FW,
            wide("Аудит Windows Firewall").as_ptr(),
        );
        AppendMenuW(
            service,
            MF_STRING,
            CMD_ENABLE_FIREWALL,
            wide("Включить брандмауэр Windows…").as_ptr(),
        );
        AppendMenuW(
            service,
            MF_STRING,
            CMD_TRAFFIC_INFO,
            wide("Диагностика захвата трафика (Npcap / Raw Sockets)").as_ptr(),
        );
        AppendMenuW(
            service,
            MF_STRING,
            CMD_TOGGLE_DEBUG,
            wide("Режим отладки (Debug)").as_ptr(),
        );
        AppendMenuW(
            service,
            if elevated {
                MF_STRING | MF_GRAYED
            } else {
                MF_STRING
            },
            CMD_RESTART_ADMIN,
            wide("Перезапустить от имени администратора (UAC)").as_ptr(),
        );
        AppendMenuW(
            service,
            MF_STRING,
            CMD_CHECK_UPDATES,
            wide("Проверить обновления (GitHub)…").as_ptr(),
        );
        AppendMenuW(service, MF_SEPARATOR, 0, null());
        AppendMenuW(service, MF_STRING, 25, wide("О программе").as_ptr());
        AppendMenuW(bar, MF_POPUP, service as usize, wide("&Служба").as_ptr());

        bar
    }
}

struct App {
    hwnd: HWND,
    scale: f32,
    font: HFONT,
    table: Table,
    tab: Tab,
    client: Client,
    snap: Option<Snapshot>,
    hovered: Option<usize>,
    error: String,
    client_w: i32,
    prefs: Prefs,
    elevated: bool,
    interactive: bool,
    uac_prompted: bool,
    tray_active: bool,
    force_exit: bool,
    known_blocked: Option<BTreeSet<String>>,
    update_rx: Option<mpsc::Receiver<(bool, Result<UpdateStatus, String>)>>,
    next_update_check: Instant,
    update_started: bool,
}
thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
    static INSTANCE_MUTEX: Cell<HANDLE> = const { Cell::new(null_mut()) };
}

fn release_single_instance_mutex() {
    INSTANCE_MUTEX.with(|cell| {
        let h = cell.replace(null_mut());
        if !h.is_null() {
            unsafe {
                CloseHandle(h);
            }
        }
    });
}

fn reacquire_single_instance_mutex() {
    INSTANCE_MUTEX.with(|cell| {
        if cell.get().is_null() {
            let h = unsafe { CreateMutexW(null(), 0, w!(r"Local\RustGuardDesktop.SingleInstance")) };
            if !h.is_null() {
                cell.set(h);
            }
        }
    });
}

struct MutexGuard;
impl Drop for MutexGuard {
    fn drop(&mut self) {
        release_single_instance_mutex();
    }
}
impl App {
    fn px(&self, n: i32) -> i32 {
        (n as f32 * self.scale).round() as i32
    }
    fn child(&self, id: i32) -> HWND {
        unsafe { GetDlgItem(self.hwnd, id) }
    }
    fn protocols_rect(&self) -> RECT {
        RECT {
            left: 0,
            top: self.px(73),
            right: self.client_w,
            bottom: self.px(211),
        }
    }
    fn new(h: HWND, scale: f32, client: Client, interactive: bool, elevated: bool) -> Self {
        let prefs = if interactive {
            Prefs::load()
        } else {
            Prefs {
                tray_notifications: false,
                local_time: false,
                auto_check_updates: false,
                auto_install_updates: false,
            }
        };
        // All HWNDs and GDI resources below belong to this window thread.
        unsafe {
            let font = CreateFontW(
                -(14. * scale) as i32,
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
            let mut table = Table::new(h, scale);
            table.set_local_time(prefs.local_time);
            SendMessageW(table.hwnd(), WM_SETFONT, font as usize, 1);
            let app = Self {
                hwnd: h,
                scale,
                font,
                table,
                tab: Tab::Blocked,
                client,
                snap: None,
                hovered: None,
                error: "Подключение к службе…".into(),
                client_w: 0,
                prefs,
                elevated,
                interactive,
                uac_prompted: false,
                tray_active: false,
                force_exit: false,
                known_blocked: None,
                update_rx: None,
                next_update_check: Instant::now() + Duration::from_secs(15),
                update_started: false,
            };
            let tabs = MAIN_TABS.into_iter().map(|(id, label, _)| (id, label));
            for (id, text) in tabs.chain([
                (CMD_MODE_MENU as i32, ""),
                (CMD_ADD_IP as i32, "Добавить IP…"),
                (CMD_CENTRAL as i32, "Настройки сервера…"),
                (CMD_SYNC_NOW as i32, "Синхронизировать"),
                (22, "Диагностика службы…"),
                (55, "Включить Firewall…"),
                (30, ""),
                (31, ""),
                (32, ""),
                (36, ""),
                (33, "Блокировать"),
                (34, "Снять блокировку"),
                (40, "Подключение к службе…"),
            ]) {
                let edit = (30..=32).contains(&id);
                let combo = id == 36;
                let class = if edit {
                    w!("EDIT")
                } else if combo {
                    w!("COMBOBOX")
                } else if id == 40 {
                    w!("STATIC")
                } else {
                    w!("BUTTON")
                };
                let extra = if id == 32 {
                    (ES_NUMBER | ES_AUTOHSCROLL) as u32
                } else if edit {
                    ES_AUTOHSCROLL as u32
                } else if combo {
                    WS_VSCROLL | CBS_DROPDOWNLIST as u32
                } else if id == 40 {
                    0x4000 // SS_ENDELLIPSIS
                } else if id < 20 {
                    (BS_PUSHLIKE | BS_RADIOBUTTON) as u32
                } else {
                    0
                };
                let control = CreateWindowExW(
                    if edit { WS_EX_CLIENTEDGE } else { 0 },
                    class,
                    wide(text).as_ptr(),
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | extra,
                    0,
                    0,
                    1,
                    1,
                    h,
                    id as HMENU,
                    null_mut(),
                    null(),
                );
                SendMessageW(control, WM_SETFONT, font as usize, 1);
                if combo {
                    duration::populate_unit_combo(
                        control,
                        &duration::BAN_UNITS,
                        duration::DurationUnit::Hours,
                    );
                }
            }
            for (id, msg) in [
                (30, "Поиск  (Ctrl+F)"),
                (31, "IP-адрес или сеть CIDR"),
                (32, "Срок"),
            ] {
                SendMessageW(
                    app.child(id),
                    EM_SETCUEBANNER,
                    0,
                    wide(msg).as_ptr() as isize,
                );
            }
            SetTimer(h, 1, 150, None);
            app
        }
    }
    fn ensure_tray_icon(&mut self) -> bool {
        if self.tray_active {
            return true;
        }
        unsafe {
            let mut n: NOTIFYICONDATAW = std::mem::zeroed();
            n.cbSize = std::mem::size_of_val(&n) as u32;
            n.hWnd = self.hwnd;
            n.uID = 1;
            n.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
            n.uCallbackMessage = TRAY;
            n.hIcon = load_app_icon(true);
            copy_utf16_truncated(&mut n.szTip, "RustGuard");
            let ok = Shell_NotifyIconW(NIM_ADD, &n) != 0;
            if ok {
                self.tray_active = true;
            }
            ok
        }
    }
    fn remove_tray_icon(&mut self) {
        if !self.tray_active {
            return;
        }
        unsafe {
            let mut n: NOTIFYICONDATAW = std::mem::zeroed();
            n.cbSize = std::mem::size_of_val(&n) as u32;
            n.hWnd = self.hwnd;
            n.uID = 1;
            Shell_NotifyIconW(NIM_DELETE, &n);
        }
        self.tray_active = false;
    }
    fn show_tray_balloon(&mut self, title: &str, body: &str) {
        if !self.ensure_tray_icon() {
            return;
        }
        unsafe {
            let mut n: NOTIFYICONDATAW = std::mem::zeroed();
            n.cbSize = std::mem::size_of_val(&n) as u32;
            n.hWnd = self.hwnd;
            n.uID = 1;
            n.uFlags = NIF_INFO;
            n.dwInfoFlags = NIIF_WARNING;
            copy_utf16_truncated(&mut n.szInfoTitle, title);
            copy_utf16_truncated(&mut n.szInfo, body);
            Shell_NotifyIconW(NIM_MODIFY, &n);
        }
    }
    fn notify_new_blocks(&mut self, snap: &Snapshot) {
        let current = extract_blocked_ips(snap);
        let new_ips: Vec<String> = match &self.known_blocked {
            None => {
                self.known_blocked = Some(current);
                return;
            }
            Some(prev) => current.difference(prev).cloned().collect(),
        };
        self.known_blocked = Some(current);
        if !new_ips.is_empty()
            && self.interactive
            && self.prefs.tray_notifications
            && snap.status["mode"] == "enforce"
            && snap.status["firewall_errors"]
                .as_array()
                .is_none_or(Vec::is_empty)
            && snap.status["firewall_profiles"]["any_disabled"] != true
        {
            let body = format_block_notification(&new_ips, snap);
            self.show_tray_balloon("RustGuard — Новая блокировка", &body);
        }
    }
    fn start_update_check(&mut self, manual: bool) {
        if self.update_rx.is_some() || self.update_started {
            if manual {
                info(self.hwnd, "Проверка обновлений уже выполняется…");
            }
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.update_rx = Some(rx);
        std::thread::spawn(move || {
            let res = updater::check_for_updates();
            let _ = tx.send((manual, res));
        });
    }
    fn restart_elevated(&mut self) {
        release_single_instance_mutex();
        if service_dlg::restart_as_admin(self.hwnd) {
            self.force_exit = true;
            unsafe {
                PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
            }
        } else {
            reacquire_single_instance_mutex();
        }
    }
    fn layout(&mut self) {
        unsafe {
            let mut r = RECT::default();
            GetClientRect(self.hwnd, &mut r);
            let p = |n: i32| (n as f32 * self.scale).round() as i32;
            let w = (r.right as f32 / self.scale).round() as i32;
            let h = (r.bottom as f32 / self.scale).round() as i32;
            self.client_w = r.right;
            let mv = |id, x, y, width, height| {
                MoveWindow(self.child(id), p(x), p(y), p(width), p(height), 1);
            };
            mv(CMD_MODE_MENU as i32, w - 188, 20, 166, 32);
            mv(22, w - 221, 20, 199, 32);
            mv(55, w - 469, 20, 149, 32);

            let blocked = self.tab == Tab::Blocked;
            let list = matches!(self.tab, Tab::Allow | Tab::Deny);
            let deny = self.tab == Tab::Deny;
            let visible = |id, show| {
                ShowWindow(self.child(id), if show { SW_SHOWNA } else { SW_HIDE });
            };
            visible(CMD_CENTRAL as i32, self.tab == Tab::Cloud);
            visible(CMD_SYNC_NOW as i32, self.tab == Tab::Cloud);
            mv(CMD_CENTRAL as i32, w - 363, 221, 169, 29);
            mv(CMD_SYNC_NOW as i32, w - 188, 221, 166, 29);
            visible(CMD_ADD_IP as i32, blocked);
            mv(CMD_ADD_IP as i32, w - 318, 221, 124, 29);
            let mut x = 22;
            for (id, _, width) in MAIN_TABS {
                mv(id, x, 262, width, 31);
                x += width + 6;
            }
            let search_w = (w - 22 - x - 10).clamp(1, 270);
            mv(30, w - 22 - search_w, 264, search_w, 27);
            self.table.resize(
                p(22),
                p(303),
                p(w - 44),
                p(h - if list { 392 } else { 350 }),
            );
            for id in [31, 33] {
                visible(id, list);
            }
            for id in [32, 36] {
                visible(id, deny);
            }
            visible(34, blocked || list);
            mv(31, 22, h - 78, w - if deny { 581 } else { 374 }, 28);
            mv(32, w - 551, h - 78, 110, 28);
            mv(36, w - 433, h - 78, 73, 180);
            mv(33, w - 352, h - 79, 156, 30);
            mv(34, w - 188, if blocked { 221 } else { h - 79 }, 166, 29);
            mv(40, 22, h - 31, w - 44, 22);
            InvalidateRect(self.hwnd, null(), 1);
        }
    }
    fn update_mode_menu(&self) {
        unsafe {
            let bar = GetMenu(self.hwnd);
            if bar.is_null() {
                return;
            }
            for (id, _) in LIST_MENU {
                let active = self.tab == VIEWS[id as usize - 10];
                CheckMenuItem(
                    bar,
                    id as u32,
                    MF_BYCOMMAND | if active { MF_CHECKED } else { MF_UNCHECKED },
                );
            }
            if let Some(mode) = self.snap.as_ref().and_then(|s| s.status["mode"].as_str()) {
                let checked = match mode {
                    "observe" => Some(CMD_MODE_OBSERVE as u32),
                    "enforce" => Some(CMD_MODE_ENFORCE as u32),
                    "cleanup" => Some(CMD_MODE_CLEANUP as u32),
                    _ => None,
                };
                if let Some(id) = checked {
                    CheckMenuRadioItem(
                        bar,
                        CMD_MODE_OBSERVE as u32,
                        CMD_MODE_CLEANUP as u32,
                        id,
                        MF_BYCOMMAND,
                    );
                }
            }
            CheckMenuItem(
                bar,
                CMD_LOCAL_TIME as u32,
                MF_BYCOMMAND
                    | if self.prefs.local_time {
                        MF_CHECKED
                    } else {
                        MF_UNCHECKED
                    },
            );
            let hist_checked = match self.client.history_limit() {
                500 => CMD_HISTORY_500 as u32,
                1000 => CMD_HISTORY_1000 as u32,
                _ => CMD_HISTORY_250 as u32,
            };
            CheckMenuRadioItem(
                bar,
                CMD_HISTORY_250 as u32,
                CMD_HISTORY_1000 as u32,
                hist_checked,
                MF_BYCOMMAND,
            );
            let debug_enabled = self
                .snap
                .as_ref()
                .and_then(|s| s.status["debug"].as_bool())
                .unwrap_or(false);
            CheckMenuItem(
                bar,
                CMD_TOGGLE_DEBUG as u32,
                MF_BYCOMMAND
                    | if debug_enabled {
                        MF_CHECKED
                    } else {
                        MF_UNCHECKED
                    },
            );
        }
    }
    fn refresh(&mut self) {
        let live = self.snap.is_some();
        let allow = self.tab == Tab::Allow;
        let log = matches!(self.tab, Tab::ServiceLog | Tab::History | Tab::Cloud);
        unsafe {
            for (id, _, _) in MAIN_TABS {
                SendMessageW(
                    self.child(id),
                    BM_SETCHECK,
                    (self.tab == VIEWS[id as usize - 10]) as usize,
                    0,
                );
            }
            for id in [31, 32, 36, 33, CMD_ADD_IP as i32] {
                let active = live && !log && !((id == 32 || id == 36) && allow);
                EnableWindow(self.child(id), active as i32);
            }
            EnableWindow(self.child(CMD_CENTRAL as i32), live as i32);
            let connected = self
                .snap
                .as_ref()
                .is_some_and(|s| s.status["central"]["enabled"] == true);
            EnableWindow(self.child(CMD_SYNC_NOW as i32), connected as i32);
            ShowWindow(self.child(22), if live { SW_HIDE } else { SW_SHOWNA });
            ShowWindow(
                self.child(CMD_MODE_MENU as i32),
                if live { SW_SHOWNA } else { SW_HIDE },
            );
            let mode = self.snap.as_ref().and_then(|s| s.status["mode"].as_str());
            put(
                self.child(CMD_MODE_MENU as i32),
                &format!("{}   ▾", service_dlg::mode_label(mode)),
            );
        }
        let fw_disabled = self
            .snap
            .as_ref()
            .and_then(|s| s.status["firewall_profiles"]["any_disabled"].as_bool())
            .unwrap_or(false);
        unsafe {
            ShowWindow(self.child(55), if fw_disabled { SW_SHOW } else { SW_HIDE });
        }
        if let Some(s) = &self.snap {
            let (own, cloud) = super::table::block_counts(s);
            put(self.child(10), &format!("Мои IP ({own})"));
            put(self.child(15), &format!("Облачные IP ({cloud})"));
            if let Some(total) = s.status["history_total"].as_u64() {
                put(self.child(13), &format!("Журнал ({total})"));
            } else {
                put(self.child(13), "Журнал");
            }
        } else {
            put(self.child(10), "Мои IP");
            put(self.child(15), "Облачные IP");
            put(self.child(13), "Журнал");
        }
        put(
            self.child(33),
            if allow {
                "Доверять"
            } else {
                "Блокировать"
            },
        );
        put(
            self.child(34),
            if matches!(self.tab, Tab::Allow | Tab::Deny) {
                "Удалить из списка"
            } else {
                "Снять блокировку"
            },
        );
        let status = if let Some(s) = &self.snap {
            let banner = if let Some(notice) = s.status["command_notice"].as_str() {
                notice
            } else if s.status["saved"] == true {
                "Настройки сохранены"
            } else {
                "Служба подключена"
            };
            let errors = s.status["firewall_errors"].as_array().map_or(0, Vec::len);
            let fw_note = if errors > 0 {
                format!("     |     Ошибки Firewall: {errors}")
            } else {
                String::new()
            };
            let debug_note = debug_status_badge(&s.status);
            let central_note = central_status_badge(&s.status);
            let history_note = if self.tab == Tab::History
                && let Some(total) = s.status["history_total"].as_u64()
            {
                let shown = s.history.as_array().map_or(0, Vec::len);
                format!("     |     Журнал: {shown} / {total}")
            } else {
                String::new()
            };
            format!("{banner}{fw_note}{central_note}{history_note}{debug_note}")
        } else if service_dlg::is_ipc_access_denied(&self.error) && !self.elevated {
            "Служба не подключена     |     Требуются права администратора     |     Повтор через 4 с"
                .to_owned()
        } else {
            format!(
                "Служба не подключена     |     {}     |     Повтор через 4 с",
                self.error.lines().next().unwrap_or_default()
            )
        };
        put(self.child(40), &status);
        self.update_mode_menu();
        self.filter();
        unsafe {
            InvalidateRect(self.hwnd, null(), 0);
        }
    }
    fn update_remove_button(&self) {
        let editable = self.snap.is_some()
            && matches!(self.tab, Tab::Blocked | Tab::Deny | Tab::Allow)
            && self.table.selected().is_some()
            && !matches!(
                self.table.selected_source(),
                Some(SOURCE_CENTRAL | "Настройки TOML")
            );
        unsafe {
            EnableWindow(self.child(34), editable as i32);
        }
    }

    fn filter(&mut self) {
        let filter = read(self.child(30));
        self.table.update(self.tab, self.snap.as_ref(), &filter);
        self.update_remove_button();
        if self.table.is_empty() {
            unsafe {
                InvalidateRect(self.table.hwnd(), null(), 1);
            }
        }
    }
    fn paint(&self) {
        unsafe {
            let mut ps = PAINTSTRUCT::default();
            let dc = BeginPaint(self.hwnd, &mut ps);
            self.draw(dc);
            EndPaint(self.hwnd, &ps);
        }
    }
    fn draw(&self, dc: HDC) {
        let modules = self
            .snap
            .as_ref()
            .and_then(|s| s.status["protocols"].as_array())
            .filter(|a| a.len() == 13);
        let enabled = std::array::from_fn(|i| {
            modules
                .and_then(|m| {
                    m[i]["running"]
                        .as_bool()
                        .or_else(|| m[i]["enabled"].as_bool())
                })
                .unwrap_or(false)
        });
        let errors = std::array::from_fn(|i| modules.is_some_and(|m| m[i]["error"].is_string()));
        let counts = std::array::from_fn(|i| {
            modules
                .map(|m| {
                    (
                        m[i]["events_seen"].as_u64().unwrap_or(0),
                        m[i]["blocks_triggered"].as_u64().unwrap_or(0),
                    )
                })
                .unwrap_or((0, 0))
        });
        let mode = self.snap.as_ref().and_then(|s| s.status["mode"].as_str());
        let fw_disabled = self
            .snap
            .as_ref()
            .is_some_and(|s| s.status["firewall_profiles"]["any_disabled"] == true);
        let errors_fw = self.snap.as_ref().is_some_and(|s| {
            s.status["firewall_errors"]
                .as_array()
                .is_some_and(|e| !e.is_empty())
        });
        let subtitle = match mode {
            _ if self.snap.is_none() => "Нет связи со службой",
            _ if fw_disabled => "Работает · Часть профилей Firewall отключена",
            _ if errors_fw => "Работает · Ошибка применения правил",
            Some("observe") => "Работает · Новые блокировки не применяются",
            Some("cleanup") => "Работает · Очистка правил RustGuard",
            Some("enforce") => "Работает · Блокировка IP включена",
            _ => "Работает",
        };
        let section = match self.tab {
            Tab::Cloud if mode == Some("enforce") => "Блокировки (облачные IP)",
            Tab::Cloud => "Облачные IP по правилам",
            Tab::Blocked if mode == Some("enforce") => "Блокировки (мои IP)",
            Tab::Blocked => "IP-адреса по правилам",
            Tab::Allow => "Белый список",
            Tab::Deny => "Чёрный список",
            Tab::History => "Журнал событий",
            Tab::ServiceLog => "Журнал службы",
        };
        sidebar::draw_header(
            dc,
            self.client_w,
            self.scale,
            self.snap.is_some(),
            subtitle,
            fw_disabled || errors_fw || self.snap.is_none(),
            section,
        );
        sidebar::draw_protocols(
            dc,
            self.px(GRID_X),
            self.px(GRID_Y),
            self.client_w - self.px(GRID_X * 2),
            self.scale,
            &enabled,
            &errors,
            &counts,
            modules.is_some(),
            self.hovered,
        );
    }
    fn update_hover(&mut self, next: Option<usize>) {
        if self.hovered == next {
            return;
        }
        self.hovered = next;
        if next.is_some() {
            let mut tme = TRACKMOUSEEVENT {
                cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                dwFlags: TME_LEAVE,
                hwndTrack: self.hwnd,
                dwHoverTime: 0,
            };
            unsafe {
                TrackMouseEvent(&mut tme);
            }
        }
        let rect = self.protocols_rect();
        unsafe {
            InvalidateRect(self.hwnd, &rect, 0);
        }
    }
    fn module(&mut self, i: usize) {
        self.hovered = None;
        let rect = self.protocols_rect();
        unsafe {
            InvalidateRect(self.hwnd, &rect, 0);
        }
        let Some(s) = self.snap.as_ref() else {
            info(
                self.hwnd,
                "Настройки доступны при подключении к GuardObserver.",
            );
            return;
        };
        let module = &s.status["protocols"][i];
        if !module["revision"].is_u64() {
            info(self.hwnd, "Обновите службу GuardObserver.");
            return;
        }
        let req = match settings::edit(self.hwnd, i, module) {
            Some(SettingsAction::Save(q)) => *q,
            Some(SettingsAction::Reset(index)) => Request::ResetProtocol { index },
            None => return,
        };
        self.send_or_warn(req);
    }
    fn discover_services(&self) {
        if self.snap.is_none() {
            info(
                self.hwnd,
                "Автопоиск сервисов доступен при подключении к GuardObserver.",
            );
            return;
        }
        let resp = match super::client::call_sync(&Request::DiscoverServices { apply: false }) {
            Ok(v) => v,
            Err(e) => {
                info(
                    self.hwnd,
                    &format!("Не удалось выполнить автопоиск сервисов:\n{e:#}"),
                );
                return;
            }
        };
        let (msg, new_count) = format_discovery_summary(&resp);
        if new_count > 0 {
            if unsafe {
                MessageBoxW(
                    self.hwnd,
                    wide(&msg).as_ptr(),
                    w!("Автопоиск сервисов Windows"),
                    MB_YESNO | MB_ICONQUESTION,
                )
            } == IDYES
            {
                self.send_or_warn(Request::DiscoverServices { apply: true });
            }
        } else {
            unsafe {
                MessageBoxW(
                    self.hwnd,
                    wide(&msg).as_ptr(),
                    w!("Автопоиск сервисов Windows"),
                    MB_OK | MB_ICONINFORMATION,
                );
            }
        }
    }
    fn send_or_warn(&self, req: Request) {
        if !self.client.send(req) {
            info(
                self.hwnd,
                "Очередь занята. Проверьте соединение со службой.",
            );
        }
    }
    fn export_csv(&self) {
        let default_name = default_csv_filename(self.tab);
        let mut buf = vec![0u16; 32768];
        let initial: Vec<u16> = default_name.encode_utf16().collect();
        buf[..initial.len()].copy_from_slice(&initial);
        let filter: Vec<u16> = "CSV (UTF-8)\0*.csv\0Все файлы\0*.*\0\0"
            .encode_utf16()
            .collect();
        let def_ext = wide("csv");
        let mut ofn = OPENFILENAMEW {
            lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: self.hwnd,
            lpstrFilter: filter.as_ptr(),
            lpstrFile: buf.as_mut_ptr(),
            nMaxFile: buf.len() as u32,
            lpstrDefExt: def_ext.as_ptr(),
            Flags: OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
            ..Default::default()
        };
        if unsafe { GetSaveFileNameW(&mut ofn) } == 0 {
            return;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let path = String::from_utf16_lossy(&buf[..len]);
        let csv = self.table.export_csv();
        match std::fs::write(&path, csv.as_bytes()) {
            Ok(()) => info(self.hwnd, &format!("Таблица экспортирована:\n{path}")),
            Err(e) => info(self.hwnd, &format!("Ошибка сохранения CSV:\n{e}")),
        }
    }
    fn import_list(&self) {
        if self.snap.is_none() {
            info(
                self.hwnd,
                "Импорт списка доступен при подключении к GuardObserver.",
            );
            return;
        }
        let mut buf = vec![0u16; 32768];
        let filter: Vec<u16> = "Текстовые и CSV файлы (*.txt;*.csv)\0*.txt;*.csv\0Все файлы\0*.*\0\0"
            .encode_utf16()
            .collect();
        let mut ofn = OPENFILENAMEW {
            lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: self.hwnd,
            lpstrFilter: filter.as_ptr(),
            lpstrFile: buf.as_mut_ptr(),
            nMaxFile: buf.len() as u32,
            Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
            ..Default::default()
        };
        if unsafe { GetOpenFileNameW(&mut ofn) } == 0 {
            return;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let path = String::from_utf16_lossy(&buf[..len]);
        let content = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                info(self.hwnd, &format!("Ошибка чтения файла:\n{e}"));
                return;
            }
        };
        let entries = parse_import_entries(&content);
        if entries.is_empty() {
            info(self.hwnd, "Файл не содержит адресов для импорта.");
            return;
        }
        if entries.len() > super::client::MAX_IMPORT_ENTRIES {
            info(
                self.hwnd,
                &format!(
                    "Файл содержит {} записей (максимум за один импорт: {}). Разделите файл на части.",
                    entries.len(),
                    super::client::MAX_IMPORT_ENTRIES
                ),
            );
            return;
        }
        let allow = match self.tab {
            Tab::Allow => {
                let prompt = format!(
                    "Импортировать {} записей из файла в БЕЛЫЙ список (доверенные)?",
                    entries.len()
                );
                if unsafe {
                    MessageBoxW(
                        self.hwnd,
                        wide(&prompt).as_ptr(),
                        w!("Импорт списка"),
                        MB_YESNO | MB_ICONQUESTION,
                    )
                } != IDYES
                {
                    return;
                }
                true
            }
            Tab::Deny => {
                let prompt = format!(
                    "Импортировать {} записей из файла в ЧЁРНЫЙ список (бессрочная блокировка)?",
                    entries.len()
                );
                if unsafe {
                    MessageBoxW(
                        self.hwnd,
                        wide(&prompt).as_ptr(),
                        w!("Импорт списка"),
                        MB_YESNO | MB_ICONQUESTION,
                    )
                } != IDYES
                {
                    return;
                }
                false
            }
            Tab::Blocked | Tab::Cloud | Tab::History | Tab::ServiceLog => {
                let prompt = format!(
                    "Найдено записей: {}.\n\nКуда импортировать адреса?\n\n• Да — в Белый список (доверенные)\n• Нет — в Чёрный список (бессрочная блокировка)\n• Отмена — отменить импорт",
                    entries.len()
                );
                match unsafe {
                    MessageBoxW(
                        self.hwnd,
                        wide(&prompt).as_ptr(),
                        w!("Импорт списка"),
                        MB_YESNOCANCEL | MB_ICONQUESTION,
                    )
                } {
                    IDYES => true,
                    IDNO => false,
                    _ => return,
                }
            }
        };
        self.send_or_warn(Request::ImportList {
            allow,
            entries,
            seconds: None,
        });
    }
    fn change(&self, add: bool) -> anyhow::Result<Request> {
        let allow = self.tab == Tab::Allow;
        let value = if add {
            read(self.child(31)).trim().to_owned()
        } else {
            let selected = self
                .table
                .selected()
                .ok_or_else(|| anyhow::anyhow!("Выберите строку в таблице."))?;
            if self.table.selected_source() == Some(SOURCE_CENTRAL) {
                anyhow::bail!("Снимите запрет у источника или добавьте IP в местный белый список.");
            }
            selected
        };
        if allow {
            value
                .parse::<guard_core::Network>()
                .map_err(anyhow::Error::msg)?;
            if !add
                && self
                    .snap
                    .as_ref()
                    .and_then(|s| s.lists["trusted_config"].as_array())
                    .is_some_and(|a| a.iter().any(|v| v == &value))
            {
                anyhow::bail!("Адрес задан в TOML. Измените настройки службы.");
            }
        } else {
            let ip = value
                .parse()
                .map_err(|_| anyhow::anyhow!("Укажите один IPv4 или IPv6 адрес."))?;
            if !add && self.tab == Tab::Blocked {
                return Ok(Request::Unblock { ip });
            }
        }
        let duration_num = read(self.child(32));
        let seconds = if add && !allow && !duration_num.trim().is_empty() {
            let unit = unsafe {
                duration::selected_unit_from_combo(
                    self.child(36),
                    &duration::BAN_UNITS,
                    duration::DurationUnit::Hours,
                )
            };
            let t = duration::combine_duration(&duration_num, unit).map_err(anyhow::Error::msg)?;
            anyhow::ensure!(
                (1..=315_360_000).contains(&t),
                "Допустимый срок блокировки: от 1 сек. до 10 лет."
            );
            Some(t)
        } else {
            None
        };
        Ok(Request::Change {
            allow,
            add,
            value,
            seconds,
        })
    }
    fn copy_selected(&self) {
        let text = if self.tab == Tab::ServiceLog {
            self.table.selected_log_line()
        } else {
            self.table.selected_ip()
        };
        let Some(text) = text else {
            return;
        };
        if !copy_to_clipboard(self.hwnd, &text) {
            info(self.hwnd, "Не удалось скопировать в буфер обмена.");
        }
    }
    fn copy_all_visible(&self) {
        let text = self.table.export_text();
        if text.is_empty() {
            info(self.hwnd, "Таблица пуста — нечего копировать.");
            return;
        }
        if !copy_to_clipboard(self.hwnd, &text) {
            info(self.hwnd, "Не удалось скопировать таблицу в буфер обмена.");
        }
    }
    fn execute_context_action(&mut self, action: u32, ip: Option<&str>) {
        if action == CTX_COPY_ALL {
            self.copy_all_visible();
            return;
        }
        let Some(ip) = ip else {
            return;
        };
        if action == CTX_COPY {
            if !copy_to_clipboard(self.hwnd, ip) {
                info(self.hwnd, "Не удалось скопировать в буфер обмена.");
            }
            return;
        }
        if self.snap.is_none() {
            info(self.hwnd, "Нет подключения к службе GuardObserver.");
            return;
        }
        if action == CTX_DELETE {
            self.command(34);
            return;
        }
        if action == CTX_UNBLOCK && self.tab == Tab::Cloud {
            info(
                self.hwnd,
                "Снимите запрет у источника или добавьте IP в местный белый список.",
            );
            return;
        }
        let (req, prompt) = match build_context_request(action, ip) {
            Ok(pair) => pair,
            Err(e) => {
                info(self.hwnd, &e.to_string());
                return;
            }
        };
        if unsafe {
            MessageBoxW(
                self.hwnd,
                wide(&prompt).as_ptr(),
                w!("RustGuard"),
                MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION,
            )
        } == IDYES
        {
            self.send_or_warn(req);
        }
    }
    fn command(&mut self, id: usize) {
        let req = match id {
            10..=15 => {
                if self.tab != VIEWS[id - 10] {
                    self.tab = VIEWS[id - 10];
                    for field in [30, 31, 32] {
                        put(self.child(field), "");
                    }
                    unsafe {
                        let hint = if self.tab == Tab::Allow {
                            "IP-адрес или сеть CIDR"
                        } else {
                            "IPv4 или IPv6"
                        };
                        SendMessageW(
                            self.child(31),
                            EM_SETCUEBANNER,
                            0,
                            wide(hint).as_ptr() as isize,
                        );
                        SendMessageW(
                            self.child(32),
                            EM_SETCUEBANNER,
                            0,
                            wide("Бессрочно").as_ptr() as isize,
                        );
                    }
                    self.layout();
                }
                self.refresh();
                if matches!(self.tab, Tab::Allow | Tab::Deny) && self.snap.is_some() {
                    unsafe {
                        SetFocus(self.child(31));
                    }
                }
                return;
            }
            100..=112 => {
                self.module(id - 100);
                return;
            }
            CMD_ADD_IP => {
                self.command(12);
                return;
            }
            CMD_MODE_MENU => {
                unsafe {
                    let popup = mode_menu();
                    let mut r = RECT::default();
                    GetWindowRect(self.child(CMD_MODE_MENU as i32), &mut r);
                    let mode = self.snap.as_ref().and_then(|s| s.status["mode"].as_str());
                    for cmd in CMD_MODE_OBSERVE..=CMD_MODE_CLEANUP {
                        if mode_from_command(cmd) == mode {
                            CheckMenuItem(popup, cmd as u32, MF_BYCOMMAND | MF_CHECKED);
                        }
                    }
                    let selection = TrackPopupMenu(
                        popup,
                        TPM_RIGHTALIGN | TPM_RETURNCMD | TPM_NONOTIFY,
                        r.right,
                        r.bottom,
                        0,
                        self.hwnd,
                        null(),
                    );
                    DestroyMenu(popup);
                    if selection != 0 {
                        self.command(selection as usize);
                    }
                }
                return;
            }
            20 => Request::Status,
            21 if self.snap.is_some() => Request::Sync,
            22 => {
                for q in service_dlg::show(self.hwnd, self.snap.as_ref(), &self.error) {
                    self.send_or_warn(q);
                }
                return;
            }
            CMD_AUDIT_FW => {
                service_dlg::run_firewall_audit(self.hwnd);
                return;
            }
            CMD_TRAFFIC_INFO => {
                settings::show_traffic_info(self.hwnd);
                return;
            }
            CMD_TOGGLE_DEBUG => {
                let Some(snap) = self.snap.as_ref() else {
                    info(
                        self.hwnd,
                        "Режим отладки доступен при подключении к GuardObserver.",
                    );
                    return;
                };
                let current_debug = snap.status["debug"].as_bool().unwrap_or(false);
                Request::SetDebug {
                    enabled: !current_debug,
                }
            }
            CMD_ENABLE_FIREWALL => {
                if self.snap.is_none() {
                    info(
                        self.hwnd,
                        "Управление Брандмауэром Windows доступно при подключении к GuardObserver.",
                    );
                    return;
                }
                if unsafe {
                    MessageBoxW(
                        self.hwnd,
                        w!(
                            "Включить все профили брандмауэра Windows с текущими правилами?\n\nЕсли входящие подключения запрещены, вы можете потерять доступ по RDP. Сначала проверьте разрешающие правила и резервный доступ."
                        ),
                        w!("Включение брандмауэра Windows"),
                        MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING,
                    )
                } == IDYES
                {
                    Request::EnableFirewallPreservePolicy
                } else {
                    return;
                }
            }
            CMD_DEPLOY_LINUX => {
                if let Some(_outcome) = deploy_dlg::show(self.hwnd)
                    && self.snap.is_some()
                {
                    match central_dlg::show(self.hwnd, self.snap.as_ref(), self.prefs.local_time) {
                        Some(CentralAction::Save(q)) => self.send_or_warn(*q),
                        Some(CentralAction::SyncNow) => self.send_or_warn(Request::CentralSyncNow),
                        None => {}
                    }
                }
                return;
            }
            CMD_ADVANCED => {
                if self.snap.is_none() {
                    info(
                        self.hwnd,
                        "Расширенные правила доступны при подключении к GuardObserver.",
                    );
                    return;
                }
                if let Some(q) = advanced_dlg::show(self.hwnd, self.snap.as_ref()) {
                    self.send_or_warn(q);
                }
                return;
            }
            CMD_CHECK_UPDATES => {
                self.start_update_check(true);
                return;
            }
            CMD_DISCOVER => {
                self.discover_services();
                return;
            }
            CMD_RESTART_ADMIN => {
                if !self.elevated {
                    self.restart_elevated();
                }
                return;
            }
            CMD_SYNC_NOW => Request::CentralSyncNow,
            CMD_CENTRAL => {
                if self.snap.is_none() {
                    info(
                        self.hwnd,
                        "Настройка центрального сервера доступна при подключении к GuardObserver.",
                    );
                    return;
                }
                match central_dlg::show(self.hwnd, self.snap.as_ref(), self.prefs.local_time) {
                    Some(CentralAction::Save(q)) => self.send_or_warn(*q),
                    Some(CentralAction::SyncNow) => self.send_or_warn(Request::CentralSyncNow),
                    None => {}
                }
                return;
            }
            CMD_GENERAL_SETTINGS => {
                if let Some(outcome) =
                    general_dlg::show(self.hwnd, self.snap.as_ref(), self.prefs)
                {
                    self.prefs = outcome.prefs;
                    self.table.set_local_time(self.prefs.local_time);
                    if self.interactive {
                        if self.prefs.tray_notifications {
                            self.ensure_tray_icon();
                        } else if unsafe { IsWindowVisible(self.hwnd) } != 0 {
                            self.remove_tray_icon();
                        }
                    }
                    if let Some(q) = outcome.service_req {
                        self.send_or_warn(q);
                    }
                    self.refresh();
                }
                return;
            }
            CMD_LOCAL_TIME => {
                self.prefs.local_time = !self.prefs.local_time;
                if self.interactive {
                    self.prefs.save();
                }
                self.table.set_local_time(self.prefs.local_time);
                self.refresh();
                return;
            }
            CMD_HISTORY_250 | CMD_HISTORY_500 | CMD_HISTORY_1000 => {
                if let Some(limit) = history_limit_from_command(id) {
                    if !self.client.set_history_limit(limit) {
                        info(
                            self.hwnd,
                            "Очередь занята. Проверьте соединение со службой.",
                        );
                    }
                    self.update_mode_menu();
                }
                return;
            }
            CMD_COPY_ALL => {
                self.copy_all_visible();
                return;
            }
            CMD_COPY_SELECTED => {
                self.copy_selected();
                return;
            }
            CMD_EXPORT_CSV => {
                self.export_csv();
                return;
            }
            CMD_IMPORT_LIST => {
                self.import_list();
                return;
            }
            CMD_UNBLOCK_ALL => {
                if self.snap.is_none() {
                    info(
                        self.hwnd,
                        "Снятие блокировок доступно при подключении к GuardObserver.",
                    );
                    return;
                }
                if unsafe {
                    MessageBoxW(
                        self.hwnd,
                        w!(
                            "Снять местные блокировки и очистить местный чёрный список?\n\nОблачные блокировки сохранятся."
                        ),
                        w!("Снять мои блокировки"),
                        MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING,
                    )
                } == IDYES
                {
                    Request::UnblockAll
                } else {
                    return;
                }
            }
            CMD_CLEAR_HISTORY => {
                if self.snap.is_none() {
                    info(
                        self.hwnd,
                        "Очистка журнала доступна при подключении к GuardObserver.",
                    );
                    return;
                }
                if unsafe {
                    MessageBoxW(
                        self.hwnd,
                        w!("Очистить весь журнал событий аутентификации?\n\nЭто действие необратимо."),
                        w!("Очистить журнал"),
                        MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING,
                    )
                } == IDYES
                {
                    Request::ClearHistory
                } else {
                    return;
                }
            }
            CMD_MODE_OBSERVE..=CMD_MODE_CLEANUP => {
                if self.snap.is_none() {
                    info(
                        self.hwnd,
                        "Переключение режима доступно при подключении к GuardObserver.",
                    );
                    return;
                }
                if let Some(mode) = mode_from_command(id) {
                    for q in service_dlg::confirm_mode_switch(self.hwnd, mode, self.snap.as_ref()) {
                        self.send_or_warn(q);
                    }
                }
                return;
            }
            23 => {
                if self.ensure_tray_icon() {
                    unsafe {
                        ShowWindow(self.hwnd, SW_HIDE);
                    }
                }
                return;
            }
            24 => {
                self.force_exit = true;
                unsafe {
                    PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
                }
                return;
            }
            25 => {
                info(
                    self.hwnd,
                    "RustGuard Desktop · Windows\nЛокальное управление GuardObserver через IPC.\n\nГорячие клавиши: F5 — обновить, Ctrl+F — поиск в таблице, Ctrl+C — копировать строку, Ctrl+Shift+C — копировать всю таблицу.\nДля срока блокировки введите число и выберите единицу измерения; пустое поле означает бессрочный запрет.",
                );
                return;
            }
            33 | 34 if self.snap.is_some() => {
                let q = match self.change(id == 33) {
                    Ok(q) => q,
                    Err(e) => {
                        info(self.hwnd, &e.to_string());
                        return;
                    }
                };
                let msg = match &q {
                    Request::Unblock { ip } => {
                        format!("Снять запрет и сбросить счётчики для {ip}?")
                    }
                    Request::Change {
                        allow,
                        add,
                        value,
                        seconds,
                    } => format!(
                        "{} {} {}?{}",
                        if *add {
                            "Добавить"
                        } else {
                            "Удалить"
                        },
                        value,
                        match (allow, add) {
                            (true, true) => "в белый список",
                            (true, false) => "из белого списка",
                            (false, true) => "в чёрный список",
                            _ => "из чёрного списка",
                        },
                        if *add && !allow {
                            seconds
                                .map(|s| format!("\nСрок: {}", duration::format_human_duration(s)))
                                .unwrap_or_else(|| "\nСрок: бессрочно".into())
                        } else {
                            String::new()
                        }
                    ),
                    _ => return,
                };
                if unsafe {
                    MessageBoxW(
                        self.hwnd,
                        wide(&msg).as_ptr(),
                        w!("RustGuard"),
                        MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION,
                    )
                } != IDYES
                {
                    return;
                }
                q
            }
            _ => return,
        };
        self.send_or_warn(req);
    }
}

fn show_table_context_menu(
    h: HWND,
    tab: Tab,
    live: bool,
    has_selection: bool,
    mut x: i32,
    mut y: i32,
) -> u32 {
    unsafe {
        if x == -1 && y == -1 {
            let mut pt = POINT::default();
            GetCursorPos(&mut pt);
            x = pt.x;
            y = pt.y;
        }
        let popup = CreatePopupMenu();
        let sel_flag = if has_selection {
            MF_STRING
        } else {
            MF_STRING | MF_GRAYED
        };
        let net_flag = if live && has_selection {
            MF_STRING
        } else {
            MF_STRING | MF_GRAYED
        };
        if tab == Tab::ServiceLog {
            AppendMenuW(
                popup,
                sel_flag,
                CTX_COPY as usize,
                wide("Копировать строку\tCtrl+C").as_ptr(),
            );
            AppendMenuW(
                popup,
                MF_STRING,
                CTX_COPY_ALL as usize,
                wide("Копировать все видимые строки\tCtrl+Shift+C").as_ptr(),
            );
        } else {
            AppendMenuW(
                popup,
                sel_flag,
                CTX_COPY as usize,
                wide("Копировать IP / сеть\tCtrl+C").as_ptr(),
            );
            AppendMenuW(
                popup,
                MF_STRING,
                CTX_COPY_ALL as usize,
                wide("Копировать всю таблицу\tCtrl+Shift+C").as_ptr(),
            );
            AppendMenuW(popup, MF_SEPARATOR, 0, null());
            match tab {
                Tab::Cloud => {
                    AppendMenuW(
                        popup,
                        net_flag,
                        CTX_ALLOW as usize,
                        wide("Добавить в местный белый список").as_ptr(),
                    );
                }
                Tab::Blocked => {
                    AppendMenuW(
                        popup,
                        net_flag,
                        CTX_UNBLOCK as usize,
                        wide("Снять блокировку").as_ptr(),
                    );
                    AppendMenuW(
                        popup,
                        net_flag,
                        CTX_ALLOW as usize,
                        wide("Добавить в белый список").as_ptr(),
                    );
                }
                Tab::History => {
                    AppendMenuW(
                        popup,
                        net_flag,
                        CTX_BLOCK_1H as usize,
                        wide("Заблокировать IP (1 час)").as_ptr(),
                    );
                    AppendMenuW(
                        popup,
                        net_flag,
                        CTX_BLOCK_PERM as usize,
                        wide("Заблокировать IP (бессрочно)").as_ptr(),
                    );
                    AppendMenuW(
                        popup,
                        net_flag,
                        CTX_ALLOW as usize,
                        wide("Добавить в белый список").as_ptr(),
                    );
                    AppendMenuW(
                        popup,
                        net_flag,
                        CTX_UNBLOCK as usize,
                        wide("Снять блокировку").as_ptr(),
                    );
                }
                Tab::Allow | Tab::Deny => {
                    AppendMenuW(
                        popup,
                        net_flag,
                        CTX_DELETE as usize,
                        wide("Удалить из списка").as_ptr(),
                    );
                }
                Tab::ServiceLog => {}
            }
        }
        let picked = TrackPopupMenu(
            popup,
            TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
            x,
            y,
            0,
            h,
            null(),
        ) as u32;
        DestroyMenu(popup);
        picked
    }
}

fn show_tray_context_menu(h: HWND) -> u32 {
    unsafe {
        let mut pt = POINT::default();
        GetCursorPos(&mut pt);
        SetForegroundWindow(h);
        let popup = CreatePopupMenu();
        AppendMenuW(
            popup,
            MF_STRING,
            TRAY_OPEN as usize,
            wide("Открыть RustGuard").as_ptr(),
        );
        AppendMenuW(
            popup,
            MF_STRING,
            TRAY_SYNC as usize,
            wide("Сверить правила брандмауэра").as_ptr(),
        );
        AppendMenuW(popup, MF_SEPARATOR, 0, null());
        AppendMenuW(popup, MF_STRING, TRAY_EXIT as usize, wide("Выход").as_ptr());
        let picked = TrackPopupMenu(
            popup,
            TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            h,
            null(),
        ) as u32;
        PostMessageW(h, WM_NULL, 0, 0);
        DestroyMenu(popup);
        picked
    }
}

// Refuse nested state borrows when controls synchronously notify the owner.
extern "system" fn procedure(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        if msg == WM_CTLCOLORSTATIC {
            SetTextColor(wp as HDC, 0x695f57);
            SetBkMode(wp as HDC, TRANSPARENT as i32);
            return GetSysColorBrush(COLOR_WINDOW) as isize;
        }
        if msg == WM_GETMINMAXINFO {
            let scale = dpi::system_dpi() as f32 / 96.;
            let limits = &mut *(lp as *mut MINMAXINFO);
            limits.ptMinTrackSize = POINT {
                x: (875. * scale) as i32,
                y: (565. * scale) as i32,
            };
            return 0;
        }
        if msg == WM_CLOSE {
            let hide_to_tray = APP.with(|cell| {
                let Ok(mut state) = cell.try_borrow_mut() else {
                    return false;
                };
                let Some(a) = state.as_mut() else {
                    return false;
                };
                if !a.force_exit && a.interactive {
                    a.ensure_tray_icon()
                } else {
                    false
                }
            });
            if hide_to_tray {
                ShowWindow(h, SW_HIDE);
                return 0;
            }
            return DefWindowProcW(h, msg, wp, lp);
        }
        if msg == WM_DESTROY {
            APP.with(|cell| {
                if let Some(mut app) = cell.borrow_mut().take() {
                    app.remove_tray_icon();
                    DeleteObject(app.font);
                }
            });
            PostQuitMessage(0);
            return 0;
        }
        if msg == WM_CONTEXTMENU {
            let ctx = APP.with(|cell| {
                let state = cell.try_borrow().ok()?;
                let a = state.as_ref()?;
                if wp as HWND != a.table.hwnd() || a.table.is_empty() {
                    return None;
                }
                let value = if a.tab == Tab::ServiceLog {
                    a.table.selected_log_line()
                } else {
                    a.table.selected_ip()
                };
                Some((a.tab, a.snap.is_some(), value))
            });
            if let Some((tab, live, ip)) = ctx {
                let x = lp as i16 as i32;
                let y = (lp >> 16) as i16 as i32;
                let picked = show_table_context_menu(h, tab, live, ip.is_some(), x, y);
                if picked != 0 {
                    APP.with(|cell| {
                        if let Ok(mut state) = cell.try_borrow_mut()
                            && let Some(a) = state.as_mut()
                        {
                            a.execute_context_action(picked, ip.as_deref());
                        }
                    });
                }
                return 0;
            }
        }
        if msg == TRAY && lp as u32 == WM_RBUTTONUP {
            let picked = show_tray_context_menu(h);
            APP.with(|cell| {
                if let Ok(mut state) = cell.try_borrow_mut()
                    && let Some(a) = state.as_mut()
                {
                    match picked {
                        TRAY_OPEN => {
                            if !a.prefs.tray_notifications {
                                a.remove_tray_icon();
                            }
                            ShowWindow(h, SW_RESTORE);
                            SetForegroundWindow(h);
                        }
                        TRAY_SYNC => {
                            a.send_or_warn(Request::Sync);
                        }
                        TRAY_EXIT => {
                            a.force_exit = true;
                            PostMessageW(h, WM_CLOSE, 0, 0);
                        }
                        _ => {}
                    }
                }
            });
            return 0;
        }
        if msg == WM_TIMER {
            let mut cmd_err: Option<String> = None;
            let mut prompt_uac = false;
            let mut update_event: Option<(bool, Result<UpdateStatus, String>, bool, bool)> = None;
            APP.with(|cell| {
                if let Ok(mut state) = cell.try_borrow_mut()
                    && let Some(a) = state.as_mut()
                {
                    if let Some(response) = a.client.poll() {
                        match response {
                            Ok(s) => {
                                if let Some(message) = s.status["command_error"].as_str() {
                                    cmd_err = Some(message.to_owned());
                                }
                                a.notify_new_blocks(&s);
                                a.snap = Some(s);
                                a.error.clear();
                            }
                            Err(e) => {
                                a.snap = None;
                                a.error = format!("{e:#}");
                                if a.interactive
                                    && !a.elevated
                                    && !a.uac_prompted
                                    && service_dlg::is_ipc_access_denied(&a.error)
                                {
                                    a.uac_prompted = true;
                                    prompt_uac = true;
                                }
                            }
                        }
                        a.refresh();
                    }

                    // Periodic background check for GitHub updates (first at 15s, then every 6 hours).
                    if a.interactive
                        && !a.update_started
                        && a.update_rx.is_none()
                        && a.prefs.auto_check_updates
                        && Instant::now() >= a.next_update_check
                    {
                        a.start_update_check(false);
                    }

                    if let Some(rx) = &a.update_rx {
                        match rx.try_recv() {
                            Ok((manual, res)) => {
                                a.update_rx = None;
                                let interval = if res.is_err() { 15 * 60 } else { 6 * 3600 };
                                a.next_update_check =
                                    Instant::now() + Duration::from_secs(interval);
                                update_event =
                                    Some((manual, res, a.prefs.auto_install_updates, a.elevated));
                            }
                            Err(mpsc::TryRecvError::Disconnected) => {
                                a.update_rx = None;
                                a.next_update_check = Instant::now() + Duration::from_secs(15 * 60);
                            }
                            Err(mpsc::TryRecvError::Empty) => {}
                        }
                    }
                }
            });
            if let Some(message) = cmd_err {
                info(
                    h,
                    &format!("Ошибка команды. Проверьте текущее состояние.\n\n{message}"),
                );
            }
            if let Some((manual, res, auto_install, elevated)) = update_event {
                match res {
                    Ok(UpdateStatus::Available { current, release }) => {
                        let should_auto = !manual && auto_install && elevated;
                        let proceed = if should_auto {
                            APP.with(|cell| {
                                if let Ok(mut state) = cell.try_borrow_mut()
                                    && let Some(a) = state.as_mut()
                                {
                                    a.show_tray_balloon(
                                        "RustGuard — Автообновление",
                                        &format!(
                                            "Найдена версия {} — выполняется автоматическая установка…",
                                            release.tag
                                        ),
                                    );
                                }
                            });
                            true
                        } else {
                            let prompt = format!(
                                "Доступна новая версия RustGuard {} (установлена v{current}).\n\nСкачать и установить обновление с GitHub сейчас?\n\nСтраница релиза: {}",
                                release.tag, release.html_url
                            );
                            MessageBoxW(
                                h,
                                wide(&prompt).as_ptr(),
                                w!("Обновление RustGuard"),
                                MB_YESNO | MB_ICONINFORMATION,
                            ) == IDYES
                        };
                        if proceed {
                            match updater::launch_update_installer(
                                &release.tag,
                                elevated,
                                should_auto,
                            ) {
                                Ok(()) => {
                                    APP.with(|cell| {
                                        if let Ok(mut state) = cell.try_borrow_mut()
                                            && let Some(a) = state.as_mut()
                                        {
                                            a.update_started = true;
                                            a.force_exit = true;
                                        }
                                    });
                                    PostMessageW(h, WM_CLOSE, 0, 0);
                                }
                                Err(err) => {
                                    info(h, &format!("Ошибка запуска обновления:\n\n{err}"));
                                }
                            }
                        }
                    }
                    Ok(UpdateStatus::UpToDate { current, latest }) if manual => {
                        info(
                            h,
                            &format!(
                                "У вас установлена актуальная версия RustGuard (v{current}).\nПоследний релиз на GitHub: {latest}."
                            ),
                        );
                    }
                    Err(err) if manual => {
                        info(
                            h,
                            &format!("Не удалось проверить обновления с GitHub:\n\n{err}"),
                        );
                    }
                    Err(err) => APP.with(|cell| {
                        if let Ok(mut state) = cell.try_borrow_mut()
                            && let Some(a) = state.as_mut()
                            && a.prefs.tray_notifications
                        {
                            a.show_tray_balloon(
                                "RustGuard — проверка обновлений",
                                &format!("{err} Повтор через 15 минут."),
                            );
                        }
                    }),
                    _ => {}
                }
            }
            if prompt_uac
                && MessageBoxW(
                    h,
                    w!("Нет прав доступа к службе GuardObserver (требуются права администратора).\n\nПерезапустить RustGuard от имени администратора (UAC)?"),
                    w!("Требуются права администратора"),
                    MB_YESNO | MB_ICONWARNING,
                ) == IDYES
            {
                APP.with(|cell| {
                    if let Ok(mut state) = cell.try_borrow_mut()
                        && let Some(a) = state.as_mut()
                    {
                        a.restart_elevated();
                    }
                });
            }
            return 0;
        }
        let handled = APP.with(|cell| {
            let Ok(mut state) = cell.try_borrow_mut() else {
                return None;
            };
            let a = state.as_mut()?;
            match msg {
                WM_SIZE if wp != SIZE_MINIMIZED as usize => a.layout(),
                WM_PAINT => a.paint(),
                WM_PRINTCLIENT => a.draw(wp as HDC),
                WM_NOTIFY if lp != 0 => {
                    let hdr = &*(lp as *const NMHDR);
                    if hdr.hwndFrom == a.table.hwnd() && hdr.code == LVN_ITEMCHANGED {
                        a.update_remove_button();
                        return Some(0);
                    }
                    if hdr.hwndFrom == a.table.hwnd() && hdr.code == LVN_GETEMPTYMARKUP {
                        let empty = &mut *(lp as *mut NMLVEMPTYMARKUP);
                        empty.dwFlags = EMF_CENTERED;
                        let hint = if a.snap.is_none() {
                            "Нет данных от службы GuardObserver"
                        } else if !read(a.child(30)).trim().is_empty() {
                            "По вашему запросу ничего не найдено"
                        } else {
                            match a.tab {
                                Tab::Blocked => "Нет местных блокировок",
                                Tab::Cloud => {
                                    let central = &a.snap.as_ref().unwrap().status["central"];
                                    if central["enabled"] != true {
                                        "Подключите центральный сервер в настройках"
                                    } else if central["pull_lists"] == false {
                                        "В настройках сервера отключено получение списков"
                                    } else if central["last_error"].is_string() {
                                        "Ошибка обмена. Подробности в настройках сервера"
                                    } else if central["last_sync_at"].is_null() {
                                        "Ожидание первой синхронизации"
                                    } else {
                                        "Нет облачных IP для блокировки"
                                    }
                                }
                                Tab::Allow => "Введите доверенный IP-адрес или сеть в поле ниже",
                                Tab::Deny => {
                                    "Введите IP-адрес ниже. Пустой срок означает бессрочный запрет."
                                }
                                Tab::History => "Событий пока нет",
                                Tab::ServiceLog => "Журнал службы пуст",
                            }
                        };
                        copy_utf16_truncated(&mut empty.szMarkup, hint);
                        return Some(1);
                    }
                    if hdr.hwndFrom == a.table.hwnd() && hdr.code == LVN_COLUMNCLICK {
                        let nmlv = &*(lp as *const NMLISTVIEW);
                        if nmlv.iSubItem >= 0 {
                            a.table.toggle_sort(nmlv.iSubItem as usize);
                            a.filter();
                        }
                    } else {
                        return None;
                    }
                }
                WM_COMMAND => {
                    let cmd = wp & 0xffff;
                    if cmd == 30 && wp >> 16 == EN_CHANGE as usize {
                        a.filter()
                    } else if wp >> 16 == 0 {
                        a.command(cmd)
                    }
                }
                WM_MOUSEMOVE => {
                    let x = lp as i16 as i32;
                    let y = (lp >> 16) as i16 as i32;
                    let hover = sidebar::hit_grid(
                        x,
                        y,
                        a.px(GRID_X),
                        a.px(GRID_Y),
                        a.client_w - a.px(GRID_X * 2),
                        a.scale,
                    );
                    a.update_hover(hover);
                }
                WM_MOUSELEAVE => {
                    a.update_hover(None);
                }
                WM_LBUTTONUP => {
                    let x = lp as i16 as i32;
                    let y = (lp >> 16) as i16 as i32;
                    if let Some(i) = sidebar::hit_grid(
                        x,
                        y,
                        a.px(GRID_X),
                        a.px(GRID_Y),
                        a.client_w - a.px(GRID_X * 2),
                        a.scale,
                    ) {
                        a.module(i);
                    }
                }
                TRAY if matches!(lp as u32, WM_LBUTTONUP | WM_LBUTTONDBLCLK) => {
                    if !a.prefs.tray_notifications {
                        a.remove_tray_icon();
                    }
                    ShowWindow(h, SW_RESTORE);
                    SetForegroundWindow(h);
                }
                _ => return None,
            }
            Some(0)
        });
        handled.unwrap_or_else(|| DefWindowProcW(h, msg, wp, lp))
    }
}

pub fn run() {
    unsafe {
        let mutex = CreateMutexW(null(), 0, w!(r"Local\RustGuardDesktop.SingleInstance"));
        if !mutex.is_null() && GetLastError() == ERROR_ALREADY_EXISTS {
            let existing = FindWindowW(w!("RustGuardDesktop"), null());
            if !existing.is_null() {
                ShowWindow(existing, SW_RESTORE);
                SetForegroundWindow(existing);
            }
            CloseHandle(mutex);
            return;
        }
        if !mutex.is_null() {
            INSTANCE_MUTEX.with(|cell| cell.set(mutex));
        }
    }
    let _mutex_guard = MutexGuard;
    let start_in_tray = std::env::args().any(|a| a.eq_ignore_ascii_case("--tray"));
    launch_with_options(Client::new(), start_in_tray, true, |_| true);
}

#[cfg(test)]
fn launch(client: Client, inspect: impl FnOnce(HWND) -> bool) {
    launch_with_options(client, false, false, inspect);
}

fn launch_with_options(
    client: Client,
    start_in_tray: bool,
    interactive: bool,
    inspect: impl FnOnce(HWND) -> bool,
) {
    let elevated = service_dlg::is_process_elevated();
    // SAFETY: class, child controls and message dispatch stay on this thread.
    unsafe {
        dpi::enable_dpi_awareness();
        let scale = dpi::system_dpi() as f32 / 96.;
        let module = GetModuleHandleW(null());
        let class = WNDCLASSW {
            lpfnWndProc: Some(procedure),
            hInstance: module,
            hIcon: load_app_icon(false),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: GetSysColorBrush(COLOR_WINDOW),
            lpszClassName: w!("RustGuardDesktop"),
            ..Default::default()
        };
        RegisterClassW(&class);
        let h = CreateWindowExW(
            0,
            class.lpszClassName,
            w!("RustGuard — Панель управления"),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            (966. * scale) as i32,
            (700. * scale) as i32,
            null_mut(),
            menu(elevated),
            module,
            null(),
        );
        if h.is_null() {
            info(h, &std::io::Error::last_os_error().to_string());
            return;
        }
        SendMessageW(h, WM_SETICON, ICON_BIG as usize, load_app_icon(false) as isize);
        SendMessageW(h, WM_SETICON, ICON_SMALL as usize, load_app_icon(true) as isize);
        let mut app = App::new(h, scale, client, interactive, elevated);
        app.layout();
        app.refresh();
        let tray_hidden = if start_in_tray {
            app.ensure_tray_icon()
        } else {
            if interactive && app.prefs.tray_notifications {
                app.ensure_tray_icon();
            }
            false
        };
        APP.with(|cell| *cell.borrow_mut() = Some(app));
        if !inspect(h) {
            DestroyWindow(h);
            return;
        }
        if !tray_hidden {
            ShowWindow(h, SW_SHOW);
            UpdateWindow(h);
        }
        if interactive {
            match service_dlg::ensure_default_service(h) {
                Ok(true) => {
                    PostMessageW(h, WM_COMMAND, 20, 0);
                }
                Ok(false) => {}
                Err(err) => {
                    ShowWindow(h, SW_SHOW);
                    info(h, &format!("Не удалось запустить защиту.\n{err}"));
                }
            }
        }
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if msg.message == WM_KEYDOWN && msg.wParam == 0x74 {
                PostMessageW(h, WM_COMMAND, 20, 0);
                continue;
            }
            if msg.message == WM_KEYDOWN
                && msg.wParam == 0x46
                && (GetKeyState(VK_CONTROL as i32) as u16 & 0x8000) != 0
            {
                let search = GetDlgItem(h, 30);
                if !search.is_null() {
                    SetFocus(search);
                    SendMessageW(search, EM_SETSEL, 0, -1);
                }
                continue;
            }
            if msg.message == WM_KEYDOWN
                && msg.wParam == 0x43
                && (GetKeyState(VK_CONTROL as i32) as u16 & 0x8000) != 0
            {
                let shift = (GetKeyState(VK_SHIFT as i32) as u16 & 0x8000) != 0;
                if shift {
                    PostMessageW(h, WM_COMMAND, CMD_COPY_ALL, 0);
                    continue;
                }
                let on_table = APP.with(|cell| {
                    cell.try_borrow()
                        .ok()
                        .and_then(|s| s.as_ref().map(|a| a.table.hwnd()))
                        .is_some_and(|th| GetFocus() == th)
                });
                if on_table {
                    PostMessageW(h, WM_COMMAND, CMD_COPY_SELECTED, 0);
                    continue;
                }
            }
            if IsDialogMessageW(h, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::pipe;
    use serde_json::json;
    use std::time::{Duration, Instant};

    #[test]
    fn desktop_roundtrip() {
        let name = format!(r"\\.\pipe\RustGuard.ui.test.{}", std::process::id());
        let mut pipe =
            pipe::Server::bind(&name, "D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)").unwrap();
        let client = Client::spawn(move |req| pipe::call(&name, req), Duration::from_secs(60));
        let mut created = false;
        launch(client, |h| {
            created = true;
            let start = Instant::now();
            loop {
                assert!(start.elapsed() < Duration::from_secs(6));
                pipe.pump(|q| {
                    Ok(match q {
                        Request::Snapshot { .. } => json!({
                            "status": {
                                "protocols": (0..13).map(|i| json!({"enabled": i == 0, "available": true, "events_seen": i, "blocks_triggered": 0})).collect::<Vec<_>>(),
                                "mode": "observe",
                                "desired_count": 1
                            },
                            "blocked": {
                                "desired": ["192.0.2.3"],
                                "details": [{"ip": "192.0.2.3", "source": "auto", "protocol": "rdp", "until": 3600}]
                            },
                            "lists": {
                                "allow": ["192.0.2.0/28"],
                                "deny": {"198.51.100.15": null},
                                "trusted_config": []
                            },
                            "history": []
                        }),
                        _ => panic!("unexpected call: {q:?}"),
                    })
                })
                .unwrap();
                unsafe {
                    SendMessageW(h, WM_TIMER, 1, 0);
                }
                if APP.with(|a| a.borrow().as_ref().unwrap().snap.is_some()) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            unsafe {
                let lists = GetSubMenu(GetMenu(h), 2);
                assert_eq!(GetMenuItemCount(lists), 2);
                assert_eq!(GetMenuItemID(lists, 0), 11);
                assert_eq!(GetMenuItemID(lists, 1), 12);
                assert!(GetDlgItem(h, 11).is_null());
                assert!(GetDlgItem(h, 12).is_null());
                SendMessageW(h, WM_COMMAND, CMD_ADD_IP, 0);
                assert_ne!(
                    GetWindowLongW(GetDlgItem(h, 32), GWL_STYLE) as u32 & WS_VISIBLE,
                    0
                );
            }
            for i in [15, 11, 12, 13, 14, 10] {
                unsafe {
                    SendMessageW(h, WM_COMMAND, i, 0);
                }
                APP.with(|a| {
                    let app = a.borrow();
                    let app = app.as_ref().unwrap();
                    assert_eq!(app.tab, VIEWS[i - 10]);
                    let visible = |id| unsafe {
                        GetWindowLongW(app.child(id), GWL_STYLE) as u32 & WS_VISIBLE != 0
                    };
                    for id in [10, 15, 13, 14] {
                        assert!(visible(id));
                        let checked = unsafe { SendMessageW(app.child(id), BM_GETCHECK, 0, 0) };
                        assert_eq!(checked != 0, id as usize == i);
                    }
                    for id in [11, 12] {
                        let state =
                            unsafe { GetMenuState(GetSubMenu(GetMenu(h), 2), id, MF_BYCOMMAND) };
                        assert_eq!(state & MF_CHECKED != 0, id as usize == i);
                    }
                    if matches!(i, 11 | 12) {
                        use windows_sys::Win32::UI::Controls::{
                            LVIS_SELECTED, LVITEMW, LVM_SETITEMSTATE,
                        };
                        let allow = i == 11;
                        let ip = if allow {
                            "192.0.2.0/28"
                        } else {
                            "198.51.100.15"
                        };
                        put(app.child(31), ip);
                        let row = LVITEMW {
                            state: LVIS_SELECTED,
                            stateMask: LVIS_SELECTED,
                            ..Default::default()
                        };
                        unsafe {
                            SendMessageW(
                                app.table.hwnd(),
                                LVM_SETITEMSTATE,
                                0,
                                &row as *const _ as isize,
                            );
                        }
                        for add in [true, false] {
                            assert_eq!(
                                app.change(add).unwrap(),
                                Request::Change {
                                    allow,
                                    add,
                                    value: ip.into(),
                                    seconds: None,
                                }
                            );
                        }
                    }
                    assert_eq!(visible(31), matches!(i, 11 | 12));
                    assert_eq!(visible(36), i == 12);
                    assert_eq!(visible(CMD_ADD_IP as i32), i == 10);
                    assert_eq!(visible(CMD_SYNC_NOW as i32), i == 15);
                    assert_eq!(visible(CMD_CENTRAL as i32), i == 15);
                    assert!(read(app.child(CMD_MODE_MENU as i32)).contains("Наблюдение"));
                    assert!(read(app.child(40)).contains("Служба подключена"));
                    assert_eq!(
                        app.snap.as_ref().unwrap().status["protocols"]
                            .as_array()
                            .unwrap()
                            .len(),
                        13
                    );
                    if i == 14 {
                        use windows_sys::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
                        unsafe {
                            for cid in [31, 32, 36, 33, 34] {
                                assert_eq!(IsWindowEnabled(app.child(cid)), 0);
                            }
                            assert_ne!(IsWindowEnabled(app.child(CMD_MODE_MENU as i32)), 0);
                        }
                    }
                });
            }
            false
        });
        assert!(created);
    }

    #[test]
    fn maps_menu_modes_and_csv_filenames() {
        assert_eq!(mode_from_command(CMD_MODE_OBSERVE), Some("observe"));
        assert_eq!(mode_from_command(CMD_MODE_ENFORCE), Some("enforce"));
        assert_eq!(mode_from_command(CMD_MODE_CLEANUP), Some("cleanup"));
        assert_eq!(mode_from_command(999), None);

        assert_eq!(default_csv_filename(Tab::Blocked), "rustguard-blocked.csv");
        assert_eq!(default_csv_filename(Tab::Cloud), "rustguard-cloud.csv");
        assert_eq!(default_csv_filename(Tab::Allow), "rustguard-allow.csv");
        assert_eq!(default_csv_filename(Tab::Deny), "rustguard-deny.csv");
        assert_eq!(default_csv_filename(Tab::History), "rustguard-history.csv");
        assert_eq!(
            default_csv_filename(Tab::ServiceLog),
            "rustguard-service-log.csv"
        );
    }

    #[test]
    fn builds_context_menu_requests() {
        let (req, _) = build_context_request(CTX_UNBLOCK, "198.51.100.7").unwrap();
        assert_eq!(
            req,
            Request::Unblock {
                ip: "198.51.100.7".parse().unwrap()
            }
        );

        let (req, _) = build_context_request(CTX_ALLOW, "198.51.100.0/24").unwrap();
        assert_eq!(
            req,
            Request::Change {
                allow: true,
                add: true,
                value: "198.51.100.0/24".into(),
                seconds: None,
            }
        );

        let (req, _) = build_context_request(CTX_BLOCK_1H, "203.0.113.10").unwrap();
        assert_eq!(
            req,
            Request::Change {
                allow: false,
                add: true,
                value: "203.0.113.10".into(),
                seconds: Some(3600),
            }
        );

        let (req, _) = build_context_request(CTX_BLOCK_PERM, "2001:db8::1").unwrap();
        assert_eq!(
            req,
            Request::Change {
                allow: false,
                add: true,
                value: "2001:db8::1".into(),
                seconds: None,
            }
        );

        assert!(build_context_request(CTX_BLOCK_1H, "not-an-ip").is_err());
        assert!(build_context_request(CTX_UNBLOCK, "10.0.0.0/8").is_err());
    }

    #[test]
    fn parses_import_entries_from_txt_and_csv() {
        let sample = "\u{FEFF}IP-адрес,Источник,Примечание\r\n\
            # comment line\r\n\
            ; semicolon comment\r\n\
            192.0.2.10,Автоматически (RDP),note\r\n\
            \"198.51.100.0/24\",Белый список\r\n\
            2001:db8::5 # office\r\n\
            192.0.2.10\r\n\
            \r\n";
        let entries = parse_import_entries(sample);
        assert_eq!(
            entries,
            vec!["192.0.2.10", "198.51.100.0/24", "2001:db8::5"]
        );
    }

    #[test]
    fn formats_tray_block_notifications_and_history_limit_commands() {
        let snap = Snapshot {
            status: json!({"mode": "enforce"}),
            blocked: json!({
                "desired": ["203.0.113.5", "203.0.113.6", "203.0.113.7", "203.0.113.8"],
                "details": [
                    {"ip": "203.0.113.5", "source": "auto", "protocol": "rdp", "until": 3600}
                ]
            }),
            lists: json!({}),
            history: json!([]),
            service_log: json!([]),
        };
        let single = format_block_notification(&["203.0.113.5".into()], &snap);
        assert!(single.contains("203.0.113.5 (RDP)"));
        assert!(single.contains("Применение"));

        let multi = format_block_notification(
            &[
                "203.0.113.5".into(),
                "203.0.113.6".into(),
                "203.0.113.7".into(),
                "203.0.113.8".into(),
            ],
            &snap,
        );
        assert!(multi.contains("Новых блокировок: 4"));
        assert!(multi.contains("и ещё 1"));

        assert_eq!(history_limit_from_command(CMD_HISTORY_250), Some(DEFAULT_HISTORY_LIMIT));
        assert_eq!(history_limit_from_command(CMD_HISTORY_500), Some(500));
        assert_eq!(history_limit_from_command(CMD_HISTORY_1000), Some(1000));
        assert_eq!(history_limit_from_command(999), None);
    }

    #[test]
    fn formats_central_status_bar_badge() {
        assert_eq!(central_status_badge(&json!({})), "");
        assert_eq!(
            central_status_badge(&json!({"central": {"enabled": false}})),
            ""
        );
        assert_eq!(
            central_status_badge(&json!({"central": {"enabled": true, "last_sync_at": 1_700_000_000, "last_error": null}})),
            "     |     Сервер: OK"
        );
        assert_eq!(
            central_status_badge(&json!({"central": {"enabled": true, "last_sync_at": 1_700_000_000, "last_error": "HTTP 502"}})),
            "     |     Сервер: ошибка"
        );
        assert_eq!(
            central_status_badge(&json!({"central": {"enabled": true, "last_sync_at": null, "last_error": null}})),
            "     |     Сервер: ожидание"
        );
        assert_eq!(debug_status_badge(&json!({})), "");
        assert_eq!(debug_status_badge(&json!({"debug": false})), "");
        assert_eq!(debug_status_badge(&json!({"debug": true})), "     |     [DEBUG]");
    }

    #[test]
    fn formats_discovery_summary_for_new_existing_and_empty() {
        let (empty_msg, empty_cnt) = format_discovery_summary(&json!({"detected": []}));
        assert_eq!(empty_cnt, 0);
        assert!(empty_msg.contains("не обнаружены"));

        let (all_enabled_msg, all_cnt) = format_discovery_summary(&json!({
            "detected": [
                {"index": 0, "protocol": "rdp", "reason": "TermService", "already_enabled": true}
            ]
        }));
        assert_eq!(all_cnt, 0);
        assert!(all_enabled_msg.contains("RDP"));
        assert!(all_enabled_msg.contains("уже включён"));
        assert!(all_enabled_msg.contains("уже активированы"));

        let (mixed_msg, new_cnt) = format_discovery_summary(&json!({
            "detected": [
                {"index": 0, "protocol": "rdp", "reason": "TermService", "already_enabled": true},
                {"index": 7, "protocol": "mssql", "reason": "SQL Server", "already_enabled": false}
            ]
        }));
        assert_eq!(new_cnt, 1);
        assert!(mixed_msg.contains("MS-SQL"));
        assert!(mixed_msg.contains("можно включить"));
        assert!(mixed_msg.contains("Активировать мониторинг для новых сервисов?"));
    }
}
