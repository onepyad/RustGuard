use super::{client::Snapshot, dpi, duration, service_dlg};
use crate::request::Request;
use std::{
    cell::RefCell,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        System::{
            LibraryLoader::GetModuleHandleW,
            Registry::{
                HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD,
                REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteValueW,
                RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
            },
        },
        UI::{
            Input::KeyboardAndMouse::EnableWindow, Shell::ShellExecuteW, WindowsAndMessaging::*,
        },
    },
    core::w,
};

const PREFS_SUBKEY: &str = r"Software\RustGuard";
const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE_NAME: &str = "RustGuard";
const AUTOSTART_TASK_NAME: &str = "RustGuardTray";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const ID_POLL: i32 = 301;
const ID_RETENTION: i32 = 302;
const ID_RETENTION_UNIT: i32 = 303;
const ID_CHK_MINIMIZE: i32 = 310;
const ID_CHK_NOTIFICATIONS: i32 = 311;
const ID_CHK_LOCAL_TIME: i32 = 312;
const ID_CHK_AUTOSTART: i32 = 313;
const ID_CHK_AUTO_CHECK_UPDATES: i32 = 314;
const ID_CHK_AUTO_INSTALL_UPDATES: i32 = 315;
const ID_OPEN_CONFIG: i32 = 320;
const ID_OPEN_DATA_DIR: i32 = 321;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefs {
    pub minimize_to_tray_on_close: bool,
    pub tray_notifications: bool,
    pub local_time: bool,
    pub auto_check_updates: bool,
    pub auto_install_updates: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            minimize_to_tray_on_close: false,
            tray_notifications: true,
            local_time: true,
            auto_check_updates: true,
            auto_install_updates: true,
        }
    }
}

fn read_reg_bool(key: HKEY, name: &str, default: bool) -> bool {
    let name_w = wide(name);
    let mut ty: u32 = 0;
    let mut data: u32 = 0;
    let mut len: u32 = std::mem::size_of::<u32>() as u32;
    // SAFETY: valid registry handle and properly sized DWORD output buffer.
    let status = unsafe {
        RegQueryValueExW(
            key,
            name_w.as_ptr(),
            null_mut(),
            &mut ty,
            (&mut data as *mut u32).cast(),
            &mut len,
        )
    };
    if status == ERROR_SUCCESS && ty == REG_DWORD && len == 4 {
        data != 0
    } else {
        default
    }
}

fn write_reg_bool(key: HKEY, name: &str, value: bool) {
    let name_w = wide(name);
    let data: u32 = u32::from(value);
    // SAFETY: valid registry handle and 4-byte DWORD value.
    unsafe {
        RegSetValueExW(
            key,
            name_w.as_ptr(),
            0,
            REG_DWORD,
            (&data as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
    }
}

impl Prefs {
    pub fn load() -> Self {
        Self::load_from_subkey(PREFS_SUBKEY)
    }

    pub fn save(&self) {
        self.save_to_subkey(PREFS_SUBKEY);
    }

    pub(crate) fn load_from_subkey(subkey: &str) -> Self {
        let mut prefs = Self::default();
        let subkey_w = wide(subkey);
        let mut key: HKEY = null_mut();
        // SAFETY: reading from HKCU with KEY_QUERY_VALUE and closing key afterwards.
        unsafe {
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut key,
            ) == ERROR_SUCCESS
            {
                prefs.minimize_to_tray_on_close = read_reg_bool(
                    key,
                    "MinimizeToTrayOnClose",
                    prefs.minimize_to_tray_on_close,
                );
                prefs.tray_notifications =
                    read_reg_bool(key, "TrayNotifications", prefs.tray_notifications);
                prefs.local_time = read_reg_bool(key, "LocalTime", prefs.local_time);
                prefs.auto_check_updates =
                    read_reg_bool(key, "AutoCheckUpdates", prefs.auto_check_updates);
                prefs.auto_install_updates =
                    read_reg_bool(key, "AutoInstallUpdates", prefs.auto_install_updates);
                RegCloseKey(key);
            }
        }
        prefs
    }

    pub(crate) fn save_to_subkey(&self, subkey: &str) {
        let subkey_w = wide(subkey);
        let mut key: HKEY = null_mut();
        // SAFETY: creating/opening HKCU subkey and writing DWORD values.
        unsafe {
            if RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                null(),
                &mut key,
                null_mut(),
            ) == ERROR_SUCCESS
            {
                write_reg_bool(key, "MinimizeToTrayOnClose", self.minimize_to_tray_on_close);
                write_reg_bool(key, "TrayNotifications", self.tray_notifications);
                write_reg_bool(key, "LocalTime", self.local_time);
                write_reg_bool(key, "AutoCheckUpdates", self.auto_check_updates);
                write_reg_bool(key, "AutoInstallUpdates", self.auto_install_updates);
                RegCloseKey(key);
            }
        }
    }
}

pub(crate) fn format_autostart_command(exe: &Path) -> String {
    format!("\"{}\" --tray", exe.display())
}

fn run_schtasks(args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("schtasks.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
}

fn has_autostart_task() -> bool {
    run_schtasks(&["/Query", "/TN", AUTOSTART_TASK_NAME])
        .is_ok_and(|o| o.status.success())
}

fn remove_legacy_run_entry() {
    let subkey_w = wide(RUN_SUBKEY);
    let value_w = wide(RUN_VALUE_NAME);
    let mut key: HKEY = null_mut();
    unsafe {
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut key,
        ) == ERROR_SUCCESS
        {
            let _ = RegDeleteValueW(key, value_w.as_ptr());
            RegCloseKey(key);
        }
    }
}

fn has_legacy_run_entry() -> bool {
    let subkey_w = wide(RUN_SUBKEY);
    let value_w = wide(RUN_VALUE_NAME);
    let mut key: HKEY = null_mut();
    unsafe {
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut key,
        ) != ERROR_SUCCESS
        {
            return false;
        }
        let mut ty: u32 = 0;
        let mut len: u32 = 0;
        let status = RegQueryValueExW(
            key,
            value_w.as_ptr(),
            null_mut(),
            &mut ty,
            null_mut(),
            &mut len,
        );
        RegCloseKey(key);
        status == ERROR_SUCCESS && ty == REG_SZ && len > 2
    }
}

pub fn is_autostart_enabled() -> bool {
    has_autostart_task() || has_legacy_run_entry()
}

pub fn set_autostart_enabled(enable: bool) -> Result<(), String> {
    remove_legacy_run_entry();
    if enable {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Не удалось определить путь к RustGuard.exe: {e}"))?;
        let tr = format_autostart_command(&exe);
        let out = run_schtasks(&[
            "/Create",
            "/TN",
            AUTOSTART_TASK_NAME,
            "/TR",
            &tr,
            "/SC",
            "ONLOGON",
            "/RL",
            "HIGHEST",
            "/F",
        ])
        .map_err(|e| format!("Не удалось запустить Планировщик заданий (schtasks): {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err("Не удалось создать задачу автозапуска с наивысшими правами. Запустите RustGuard от имени администратора.".to_owned())
        }
    } else {
        if has_autostart_task() {
            let out = run_schtasks(&["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])
                .map_err(|e| format!("Не удалось удалить задачу автозапуска: {e}"))?;
            if !out.status.success() {
                return Err("Не удалось удалить задачу автозапуска из Планировщика заданий. Запустите RustGuard от имени администратора.".to_owned());
            }
        }
        Ok(())
    }
}

pub(crate) fn validate_general_fields(
    poll_raw: &str,
    retention_raw: &str,
    retention_unit: duration::DurationUnit,
) -> Result<(u64, u64), String> {
    let poll_secs = poll_raw
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|n| (1..=60).contains(n))
        .ok_or_else(|| "Интервал опроса должен быть числом от 1 до 60 секунд.".to_owned())?;
    let retention_secs = duration::combine_duration(retention_raw, retention_unit)?;
    if retention_secs > i64::MAX as u64 {
        return Err("Слишком большой срок хранения журнала.".to_owned());
    }
    Ok((poll_secs, retention_secs))
}

pub(crate) fn resolve_quick_paths(
    snap: Option<&Snapshot>,
    fallback_cfg: PathBuf,
) -> (PathBuf, PathBuf) {
    let cfg_path = snap
        .and_then(|s| s.status["config_path"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or(fallback_cfg);

    let data_dir = snap
        .and_then(|s| s.status["database_path"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .or_else(|| cfg_path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\RustGuard"));

    (cfg_path, data_dir)
}

fn shell_open(parent: HWND, path: &Path, not_found_msg: &str) {
    if !path.exists() {
        let msg = format!("{not_found_msg}\n\n{}", path.display());
        unsafe {
            MessageBoxW(
                parent,
                wide(&msg).as_ptr(),
                w!("RustGuard"),
                MB_OK | MB_ICONWARNING,
            );
        }
        return;
    }
    let path_w = wide(&path.to_string_lossy());
    let res = unsafe {
        ShellExecuteW(
            parent,
            w!("open"),
            path_w.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if (res as isize) <= 32 {
        let msg = format!("Не удалось открыть:\n{}", path.display());
        unsafe {
            MessageBoxW(
                parent,
                wide(&msg).as_ptr(),
                w!("RustGuard"),
                MB_OK | MB_ICONWARNING,
            );
        }
    }
}

pub struct GeneralOutcome {
    pub prefs: Prefs,
    pub service_req: Option<Request>,
}

struct Context<'a> {
    snap: Option<&'a Snapshot>,
    initial_prefs: Prefs,
    initial_autostart: bool,
    initial_poll: u64,
    initial_retention: u64,
    font: HFONT,
    outcome: RefCell<Option<GeneralOutcome>>,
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

fn init(h: HWND, c: &Context<'_>) {
    unsafe {
        let px = |n: i32| (n * dpi::window_dpi(h) as i32 + 48) / 96;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: px(520),
            bottom: px(474),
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
        SetWindowTextW(h, w!("RustGuard — Общие настройки"));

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

        let connected = c.snap.is_some();

        control(
            0,
            w!("STATIC"),
            "Параметры службы GuardObserver:",
            18,
            14,
            484,
            20,
            0,
            0,
        );
        control(
            0,
            w!("STATIC"),
            "Интервал опроса (1–60 с):",
            18,
            42,
            292,
            22,
            0,
            0,
        );
        let poll_edit = control(
            ID_POLL,
            w!("EDIT"),
            &c.initial_poll.to_string(),
            316,
            39,
            120,
            26,
            WS_EX_CLIENTEDGE,
            (ES_NUMBER | ES_AUTOHSCROLL) as u32 | WS_TABSTOP,
        );
        control(
            0,
            w!("STATIC"),
            "Срок хранения журнала:",
            18,
            76,
            292,
            22,
            0,
            0,
        );
        let (ret_val, ret_unit) =
            duration::split_duration_in(c.initial_retention, &duration::BAN_UNITS);
        let ret_edit = control(
            ID_RETENTION,
            w!("EDIT"),
            &ret_val.to_string(),
            316,
            73,
            88,
            26,
            WS_EX_CLIENTEDGE,
            (ES_NUMBER | ES_AUTOHSCROLL) as u32 | WS_TABSTOP,
        );
        let ret_combo = control(
            ID_RETENTION_UNIT,
            w!("COMBOBOX"),
            "",
            410,
            73,
            92,
            160,
            0,
            WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
        );
        duration::populate_unit_combo(ret_combo, &duration::BAN_UNITS, ret_unit);
        EnableWindow(poll_edit, connected as i32);
        EnableWindow(ret_edit, connected as i32);
        EnableWindow(ret_combo, connected as i32);

        control(
            0,
            w!("STATIC"),
            if connected {
                "Введите число и выберите единицу измерения (час, мес, год)."
            } else {
                "Параметры службы доступны при подключении к GuardObserver."
            },
            18,
            106,
            484,
            20,
            0,
            0,
        );

        control(
            0,
            w!("STATIC"),
            "Интерфейс и автозапуск:",
            18,
            142,
            484,
            20,
            0,
            0,
        );
        control(
            ID_CHK_MINIMIZE,
            w!("BUTTON"),
            "Сворачивать в трей при закрытии окна (×)",
            18,
            168,
            484,
            22,
            0,
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
        );
        SendDlgItemMessageW(
            h,
            ID_CHK_MINIMIZE,
            BM_SETCHECK,
            usize::from(c.initial_prefs.minimize_to_tray_on_close),
            0,
        );

        control(
            ID_CHK_NOTIFICATIONS,
            w!("BUTTON"),
            "Показывать уведомления в трее о новых блокировках",
            18,
            196,
            484,
            22,
            0,
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
        );
        SendDlgItemMessageW(
            h,
            ID_CHK_NOTIFICATIONS,
            BM_SETCHECK,
            usize::from(c.initial_prefs.tray_notifications),
            0,
        );

        control(
            ID_CHK_LOCAL_TIME,
            w!("BUTTON"),
            "Отображать время в локальном часовом поясе",
            18,
            224,
            484,
            22,
            0,
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
        );
        SendDlgItemMessageW(
            h,
            ID_CHK_LOCAL_TIME,
            BM_SETCHECK,
            usize::from(c.initial_prefs.local_time),
            0,
        );

        control(
            ID_CHK_AUTOSTART,
            w!("BUTTON"),
            "Запускать RustGuard при входе в Windows (в трее, с наивысшими правами без UAC)",
            18,
            252,
            484,
            22,
            0,
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
        );
        SendDlgItemMessageW(
            h,
            ID_CHK_AUTOSTART,
            BM_SETCHECK,
            usize::from(c.initial_autostart),
            0,
        );

        control(
            ID_CHK_AUTO_CHECK_UPDATES,
            w!("BUTTON"),
            "Автоматически проверять обновления с GitHub",
            18,
            280,
            484,
            22,
            0,
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
        );
        SendDlgItemMessageW(
            h,
            ID_CHK_AUTO_CHECK_UPDATES,
            BM_SETCHECK,
            usize::from(c.initial_prefs.auto_check_updates),
            0,
        );

        control(
            ID_CHK_AUTO_INSTALL_UPDATES,
            w!("BUTTON"),
            "Автоматически устанавливать найденные обновления с GitHub",
            18,
            308,
            484,
            22,
            0,
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
        );
        SendDlgItemMessageW(
            h,
            ID_CHK_AUTO_INSTALL_UPDATES,
            BM_SETCHECK,
            usize::from(c.initial_prefs.auto_install_updates),
            0,
        );

        control(
            0,
            w!("STATIC"),
            "Быстрый доступ:",
            18,
            346,
            484,
            20,
            0,
            0,
        );
        control(
            ID_OPEN_CONFIG,
            w!("BUTTON"),
            "Открыть guard.toml",
            18,
            372,
            234,
            28,
            0,
            WS_TABSTOP,
        );
        control(
            ID_OPEN_DATA_DIR,
            w!("BUTTON"),
            "Открыть папку данных",
            268,
            372,
            234,
            28,
            0,
            WS_TABSTOP,
        );

        control(
            IDOK,
            w!("BUTTON"),
            "Сохранить",
            254,
            424,
            120,
            30,
            0,
            BS_DEFPUSHBUTTON as u32 | WS_TABSTOP,
        );
        control(
            IDCANCEL,
            w!("BUTTON"),
            "Отмена",
            382,
            424,
            120,
            30,
            0,
            WS_TABSTOP,
        );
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
            ID_OPEN_CONFIG => {
                let fallback = service_dlg::query_scm_info()
                    .configured_path
                    .map(PathBuf::from)
                    .unwrap_or_else(service_dlg::default_config_path);
                let (cfg_path, _) = resolve_quick_paths(c.snap, fallback);
                shell_open(h, &cfg_path, "Файл конфигурации guard.toml не найден.");
            }
            ID_OPEN_DATA_DIR => {
                let fallback = service_dlg::query_scm_info()
                    .configured_path
                    .map(PathBuf::from)
                    .unwrap_or_else(service_dlg::default_config_path);
                let (_, data_dir) = resolve_quick_paths(c.snap, fallback);
                shell_open(h, &data_dir, "Папка данных не найдена.");
            }
            IDOK => {
                let service_req = if c.snap.is_some() {
                    let ret_unit = duration::selected_unit_from_combo(
                        GetDlgItem(h, ID_RETENTION_UNIT),
                        &duration::BAN_UNITS,
                        duration::DurationUnit::Hours,
                    );
                    let (poll_secs, retention_secs) = match validate_general_fields(
                        &read_dlg_text(h, ID_POLL),
                        &read_dlg_text(h, ID_RETENTION),
                        ret_unit,
                    ) {
                        Ok(pair) => pair,
                        Err(err) => {
                            MessageBoxW(
                                h,
                                wide(&err).as_ptr(),
                                w!("Проверьте параметры"),
                                MB_OK | MB_ICONWARNING,
                            );
                            return 1;
                        }
                    };
                    if poll_secs != c.initial_poll || retention_secs != c.initial_retention {
                        Some(Request::UpdateGeneral {
                            poll_secs,
                            retention_secs,
                        })
                    } else {
                        None
                    }
                } else {
                    None
                };

                let autostart = SendDlgItemMessageW(h, ID_CHK_AUTOSTART, BM_GETCHECK, 0, 0) == 1;
                let needs_migrate = autostart && !has_autostart_task();
                if (autostart != c.initial_autostart || needs_migrate)
                    && let Err(err) = set_autostart_enabled(autostart)
                {
                    MessageBoxW(
                        h,
                        wide(&err).as_ptr(),
                        w!("Автозапуск"),
                        MB_OK | MB_ICONWARNING,
                    );
                }

                let prefs = Prefs {
                    minimize_to_tray_on_close: SendDlgItemMessageW(
                        h,
                        ID_CHK_MINIMIZE,
                        BM_GETCHECK,
                        0,
                        0,
                    ) == 1,
                    tray_notifications: SendDlgItemMessageW(
                        h,
                        ID_CHK_NOTIFICATIONS,
                        BM_GETCHECK,
                        0,
                        0,
                    ) == 1,
                    local_time: SendDlgItemMessageW(h, ID_CHK_LOCAL_TIME, BM_GETCHECK, 0, 0) == 1,
                    auto_check_updates: SendDlgItemMessageW(
                        h,
                        ID_CHK_AUTO_CHECK_UPDATES,
                        BM_GETCHECK,
                        0,
                        0,
                    ) == 1,
                    auto_install_updates: SendDlgItemMessageW(
                        h,
                        ID_CHK_AUTO_INSTALL_UPDATES,
                        BM_GETCHECK,
                        0,
                        0,
                    ) == 1,
                };
                prefs.save();
                c.outcome.replace(Some(GeneralOutcome { prefs, service_req }));
                EndDialog(h, 1);
            }
            _ => return 0,
        }
        1
    }
}

pub fn show(parent: HWND, snap: Option<&Snapshot>, prefs: Prefs) -> Option<GeneralOutcome> {
    let mut template = [0u32; 8];
    template[0] = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32;
    let initial_poll = snap
        .and_then(|s| s.status["poll_secs"].as_u64())
        .unwrap_or(5);
    let initial_retention = snap
        .and_then(|s| s.status["retention_secs"].as_u64())
        .unwrap_or(86_400);
    let initial_autostart = is_autostart_enabled();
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
            initial_prefs: prefs,
            initial_autostart,
            initial_poll,
            initial_retention,
            font,
            outcome: RefCell::new(None),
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
                w!("Не удалось открыть окно общих настроек."),
                w!("RustGuard"),
                MB_ICONERROR,
            );
        }
        ctx.outcome.into_inner()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_general_service_fields() {
        use duration::DurationUnit;
        assert_eq!(validate_general_fields("1", "3900", DurationUnit::Seconds), Ok((1, 3900)));
        assert_eq!(validate_general_fields("60", "86400", DurationUnit::Seconds), Ok((60, 86400)));
        assert_eq!(validate_general_fields("5", "24", DurationUnit::Hours), Ok((5, 86_400)));
        assert_eq!(validate_general_fields("5", "1", DurationUnit::Months), Ok((5, 2_592_000)));
        assert_eq!(validate_general_fields("5", "1", DurationUnit::Years), Ok((5, 31_536_000)));
        assert!(validate_general_fields("0", "86400", DurationUnit::Seconds).is_err());
        assert!(validate_general_fields("61", "86400", DurationUnit::Seconds).is_err());
        assert!(validate_general_fields("abc", "86400", DurationUnit::Seconds).is_err());
        assert!(validate_general_fields("5", "0", DurationUnit::Hours).is_err());
        assert!(validate_general_fields("5", "bad", DurationUnit::Hours).is_err());
    }

    #[test]
    fn formats_autostart_command_with_tray_flag() {
        let cmd = format_autostart_command(Path::new(r"C:\Program Files\RustGuard\RustGuard.exe"));
        assert_eq!(cmd, r#""C:\Program Files\RustGuard\RustGuard.exe" --tray"#);
    }

    #[test]
    fn resolves_config_and_data_paths_from_snapshot_or_fallback() {
        let snap = Snapshot {
            status: json!({
                "config_path": r"D:\Sec\guard.toml",
                "database_path": r"D:\Sec\data\guard.db"
            }),
            blocked: json!({}),
            lists: json!({}),
            history: json!([]),
            service_log: json!([]),
        };
        let (cfg, dir) =
            resolve_quick_paths(Some(&snap), PathBuf::from(r"C:\ProgramData\RustGuard\guard.toml"));
        assert_eq!(cfg, PathBuf::from(r"D:\Sec\guard.toml"));
        assert_eq!(dir, PathBuf::from(r"D:\Sec\data"));

        let (cfg2, dir2) =
            resolve_quick_paths(None, PathBuf::from(r"C:\ProgramData\RustGuard\guard.toml"));
        assert_eq!(cfg2, PathBuf::from(r"C:\ProgramData\RustGuard\guard.toml"));
        assert_eq!(dir2, PathBuf::from(r"C:\ProgramData\RustGuard"));
    }

    #[test]
    fn populates_native_general_dialog_controls() {
        let snap = Snapshot {
            status: json!({"poll_secs": 7, "retention_secs": 172800}),
            blocked: json!({}),
            lists: json!({}),
            history: json!([]),
            service_log: json!([]),
        };
        let prefs = Prefs {
            minimize_to_tray_on_close: true,
            tray_notifications: false,
            local_time: true,
            auto_check_updates: true,
            auto_install_updates: false,
        };
        unsafe {
            let mut template = [0u32; 8];
            template[0] = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32;
            let ctx = Context {
                snap: Some(&snap),
                initial_prefs: prefs,
                initial_autostart: true,
                initial_poll: 7,
                initial_retention: 172800,
                font: null_mut(),
                outcome: RefCell::new(None),
            };
            let h = CreateDialogIndirectParamW(
                GetModuleHandleW(null()),
                template.as_ptr().cast(),
                null_mut(),
                Some(dialog),
                &ctx as *const _ as isize,
            );
            assert!(!h.is_null());
            assert_eq!(read_dlg_text(h, ID_POLL), "7");
            assert_eq!(read_dlg_text(h, ID_RETENTION), "48");
            assert_eq!(
                duration::selected_unit_from_combo(
                    GetDlgItem(h, ID_RETENTION_UNIT),
                    &duration::BAN_UNITS,
                    duration::DurationUnit::Months
                ),
                duration::DurationUnit::Hours
            );
            assert_eq!(SendDlgItemMessageW(h, ID_CHK_MINIMIZE, BM_GETCHECK, 0, 0), 1);
            assert_eq!(
                SendDlgItemMessageW(h, ID_CHK_NOTIFICATIONS, BM_GETCHECK, 0, 0),
                0
            );
            assert_eq!(SendDlgItemMessageW(h, ID_CHK_LOCAL_TIME, BM_GETCHECK, 0, 0), 1);
            assert_eq!(SendDlgItemMessageW(h, ID_CHK_AUTOSTART, BM_GETCHECK, 0, 0), 1);
            assert!(!GetDlgItem(h, ID_OPEN_CONFIG).is_null());
            assert!(!GetDlgItem(h, ID_OPEN_DATA_DIR).is_null());
            DestroyWindow(h);
        }
    }
}
