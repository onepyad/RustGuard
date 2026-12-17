use super::{client, dpi, sidebar::LABELS};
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
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Controls::{Dialogs::*, EM_SETCUEBANNER},
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

#[derive(Debug, PartialEq, Eq)]
pub enum SettingsAction {
    Save(Request),
    Reset(usize),
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn events(index: usize) -> bool {
    matches!(index, 0 | 6 | 7 | 9 | 12)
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

struct Form {
    index: usize,
    enabled: bool,
    threshold: String,
    window: String,
    duration: String,
    path: String,
    pattern: String,
    revision: u64,
}
impl Form {
    fn validate(self) -> Result<Request, String> {
        let threshold = self
            .threshold
            .parse::<u32>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or("Укажите положительный порог.")?;
        let seconds = |v: &str| {
            v.parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or("Укажите положительное число секунд.")
        };
        let window = seconds(&self.window)?;
        let duration = seconds(&self.duration)?;
        window
            .checked_add(duration)
            .ok_or("Слишком большой интервал.")?;
        let path = (!self.path.trim().is_empty()).then(|| self.path.trim().to_owned());
        let pattern = (!self.pattern.trim().is_empty()).then_some(self.pattern);
        if self.enabled && path.is_none() && !events(self.index) {
            return Err("Выберите журнал на компьютере службы.".into());
        }
        if let Some(p) = &path
            && (!Path::new(p).is_absolute() || p.starts_with(r"\\") || p.starts_with("//"))
        {
            return Err("Нужен абсолютный путь к локальному файлу.".into());
        }
        if self.enabled && matches!(self.index, 0 | 12) && path.is_some() && pattern.is_none() {
            return Err(
                "Для чтения RDP или VPN из файла задайте шаблон с группой (?P<ip>…).".into(),
            );
        }
        if self.enabled && self.index == 10 && pattern.is_none() {
            return Err("Web Forms требует выражение с группой (?P<ip>…).".into());
        }
        if let Some(expr) = &pattern {
            if path.is_none() {
                return Err("Для своего выражения выберите файл журнала.".into());
            }
            let re = regex::Regex::new(expr).map_err(|e| e.to_string())?;
            if !re.capture_names().any(|name| name == Some("ip")) {
                return Err("Добавьте именованную группу (?P<ip>…) для адреса.".into());
            }
        }
        Ok(Request::Configure {
            index: self.index,
            enabled: self.enabled,
            threshold,
            window,
            duration,
            path,
            pattern,
            revision: self.revision,
        })
    }
}

struct Context<'a> {
    index: usize,
    module: &'a Value,
    result: RefCell<Option<SettingsAction>>,
    font: HFONT,
}

fn text(h: HWND, id: i32) -> String {
    unsafe {
        let edit = GetDlgItem(h, id);
        let mut b = vec![0; GetWindowTextLengthW(edit) as usize + 1];
        let n = GetWindowTextW(edit, b.as_mut_ptr(), b.len() as i32);
        String::from_utf16_lossy(&b[..n as usize])
    }
}

fn init(h: HWND, c: &Context<'_>) {
    unsafe {
        let px = |n: i32| (n * dpi::window_dpi(h) as i32 + 48) / 96;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: px(600),
            bottom: px(522),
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
        SetWindowTextW(
            h,
            wide(&format!("RustGuard — {}", LABELS[c.index])).as_ptr(),
        );
        let control = |id: i32, label: &str, x, y, width, height, style: u32| {
            let edit = matches!(id, 11..=15 | 17);
            let is_static = id == 0 || id == 20;
            let class = if edit {
                w!("EDIT")
            } else if is_static {
                w!("STATIC")
            } else {
                w!("BUTTON")
            };
            let child = CreateWindowExW(
                if edit { WS_EX_CLIENTEDGE } else { 0 },
                class,
                wide(label).as_ptr(),
                WS_CHILD | WS_VISIBLE | style | if is_static { 0 } else { WS_TABSTOP },
                px(x),
                px(y),
                px(width),
                px(height),
                h,
                id as HMENU,
                null_mut(),
                null(),
            );
            SendMessageW(child, WM_SETFONT, c.font as usize, 1);
            child
        };
        let m = c.module;
        control(
            10,
            &format!("Включить мониторинг {}", LABELS[c.index]),
            20,
            12,
            560,
            24,
            BS_AUTOCHECKBOX as u32,
        );
        SendDlgItemMessageW(
            h,
            10,
            BM_SETCHECK,
            m["enabled"].as_bool().unwrap_or(false) as usize,
            0,
        );
        control(0, &telemetry_summary(c.index, m), 20, 40, 560, 36, 0);

        for (i, (caption, key, default)) in [
            ("Порог ошибок", "threshold", 3),
            ("Окно, с", "window", 300),
            ("Блокировка, с", "duration", 3600),
        ]
        .iter()
        .enumerate()
        {
            let x = 20 + i as i32 * 192;
            control(0, caption, x, 82, 176, 20, 0);
            control(
                11 + i as i32,
                &m[*key].as_u64().unwrap_or(*default).to_string(),
                x,
                104,
                176,
                26,
                (ES_NUMBER | ES_AUTOHSCROLL) as u32,
            );
        }
        control(0, "Источник событий", 20, 142, 560, 20, 0);
        control(
            14,
            m["path"].as_str().unwrap_or(""),
            20,
            164,
            456,
            26,
            ES_AUTOHSCROLL as u32,
        );
        control(16, "Обзор…", 484, 163, 96, 28, 0);
        control(
            0,
            if c.index == 0 {
                "Оставьте путь пустым для журнала Windows (Security 4625 + RdpCoreTS/Operational 140)."
            } else if events(c.index) {
                "Оставьте путь пустым для журнала событий Windows."
            } else {
                "Локальный журнал. В имени IIS можно указать {yyMMdd}."
            },
            20,
            195,
            560,
            22,
            0,
        );
        control(
            0,
            if c.index == 10 {
                "Выражение для поиска отказов (обязательно)"
            } else {
                "Своё выражение для поиска отказов (необязательно)"
            },
            20,
            224,
            560,
            20,
            0,
        );
        control(
            15,
            m["pattern"].as_str().unwrap_or(""),
            20,
            246,
            560,
            26,
            ES_AUTOHSCROLL as u32,
        );
        control(
            0,
            "Группа (?P<ip>…) должна выделять IP-адрес источника.",
            20,
            276,
            560,
            20,
            0,
        );
        control(
            0,
            "Тест строки (проверка шаблона или встроенного парсера)",
            20,
            304,
            560,
            20,
            0,
        );
        let sample_edit = control(17, "", 20, 326, 456, 26, ES_AUTOHSCROLL as u32);
        SendMessageW(
            sample_edit,
            EM_SETCUEBANNER,
            0,
            wide("Вставьте пример строки из журнала для проверки…").as_ptr() as isize,
        );
        control(18, "Проверить", 484, 325, 96, 28, 0);
        control(
            20,
            "Нажмите «Проверить», чтобы проверить извлечение IP-адреса.",
            20,
            358,
            560,
            40,
            0,
        );
        control(
            0,
            m["error"]
                .as_str()
                .or_else(|| m["note"].as_str())
                .unwrap_or("Настройки применяются к службе после сохранения."),
            20,
            406,
            560,
            56,
            0,
        );
        control(19, "Сбросить", 20, 474, 120, 30, 0);
        control(
            IDOK,
            "Сохранить",
            332,
            474,
            120,
            30,
            BS_DEFPUSHBUTTON as u32,
        );
        control(IDCANCEL, "Отмена", 460, 474, 120, 30, 0);
    }
}

fn run_pattern_test(h: HWND, c: &Context<'_>) {
    let path_raw = text(h, 14);
    let pattern_raw = text(h, 15);
    let sample_raw = text(h, 17);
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
        SetDlgItemTextW(h, 20, wide(&output).as_ptr());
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
        match (wp & 0xffff) as i32 {
            IDCANCEL => {
                EndDialog(h, 0);
            }
            IDOK => {
                let ptr = GetWindowLongPtrW(h, GWLP_USERDATA) as *const Context<'_>;
                if ptr.is_null() {
                    return 0;
                }
                let c = &*ptr;
                let f = Form {
                    index: c.index,
                    enabled: SendDlgItemMessageW(h, 10, BM_GETCHECK, 0, 0) == 1,
                    threshold: text(h, 11),
                    window: text(h, 12),
                    duration: text(h, 13),
                    path: text(h, 14),
                    pattern: text(h, 15),
                    revision: c.module["revision"].as_u64().unwrap_or(0),
                };
                match f.validate() {
                    Ok(q) => {
                        c.result.replace(Some(SettingsAction::Save(q)));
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
            16 => {
                let mut buf = vec![0u16; 32768];
                let mut ofn = OPENFILENAMEW {
                    lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
                    hwndOwner: h,
                    lpstrFile: buf.as_mut_ptr(),
                    nMaxFile: buf.len() as u32,
                    Flags: OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST,
                    ..Default::default()
                };
                if GetOpenFileNameW(&mut ofn) != 0 {
                    SetDlgItemTextW(h, 14, buf.as_ptr());
                }
            }
            18 => {
                let ptr = GetWindowLongPtrW(h, GWLP_USERDATA) as *const Context<'_>;
                if !ptr.is_null() {
                    run_pattern_test(h, &*ptr);
                }
            }
            19 => {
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
            duration: "900".into(),
            path: String::new(),
            pattern: String::new(),
            revision: 42,
        }
    }

    #[test]
    fn defaults_for_each_source() {
        for i in 0..13 {
            assert_eq!(form(i).validate().is_ok(), [0, 6, 7, 9, 12].contains(&i));
        }
    }

    #[test]
    fn native_editors_are_populated() {
        let config = json!({"enabled":true,"threshold":19,"window":47,"duration":570,"path":"sample.log","revision":2});
        // Modeless hidden instances use the same initialization as the modal editor.
        unsafe {
            for index in 0..LABELS.len() {
                let mut template = [0u32; 8];
                template[0] = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32;
                let ctx = Context {
                    index,
                    module: &config,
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
                assert_eq!(text(h, 11), "19");
                assert_eq!(text(h, 12), "47");
                assert_eq!(text(h, 13), "570");
                assert_eq!(text(h, 14), "sample.log");
                assert_eq!(SendDlgItemMessageW(h, 10, BM_GETCHECK, 0, 0), 1);
                assert!(!GetDlgItem(h, 17).is_null());
                assert!(!GetDlgItem(h, 18).is_null());
                assert!(!GetDlgItem(h, 19).is_null());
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
            test_pattern_locally(r"from (?P<ip>\S+) port", "Failed password from 203.0.113.9 port 22"),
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
}
