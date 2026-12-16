use super::sidebar::LABELS;
use crate::request::Request;
use serde_json::Value;
use std::{
    cell::RefCell,
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        System::LibraryLoader::GetModuleHandleW,
        UI::{Controls::Dialogs::*, HiDpi::GetDpiForWindow, WindowsAndMessaging::*},
    },
    core::w,
};

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}
fn events(index: usize) -> bool {
    matches!(index, 0 | 6 | 7 | 9 | 12)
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
    result: RefCell<Option<Request>>,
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
        let px = |n: i32| (n * GetDpiForWindow(h) as i32 + 48) / 96;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: px(580),
            bottom: px(452),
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
            let edit = matches!(id, 11..=15);
            let class = if edit {
                w!("EDIT")
            } else if id == 0 {
                w!("STATIC")
            } else {
                w!("BUTTON")
            };
            let child = CreateWindowExW(
                if edit { WS_EX_CLIENTEDGE } else { 0 },
                class,
                wide(label).as_ptr(),
                WS_CHILD | WS_VISIBLE | style | if id == 0 { 0 } else { WS_TABSTOP },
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
        };
        let m = c.module;
        control(
            10,
            &format!("Включить мониторинг {}", LABELS[c.index]),
            20,
            14,
            540,
            26,
            BS_AUTOCHECKBOX as u32,
        );
        SendDlgItemMessageW(
            h,
            10,
            BM_SETCHECK,
            m["enabled"].as_bool().unwrap_or(false) as usize,
            0,
        );
        for (i, (caption, key, default)) in [
            ("Порог ошибок", "threshold", 3),
            ("Окно, с", "window", 300),
            ("Блокировка, с", "duration", 3600),
        ]
        .iter()
        .enumerate()
        {
            let x = 20 + i as i32 * 184;
            control(0, caption, x, 54, 170, 22, 0);
            control(
                11 + i as i32,
                &m[*key].as_u64().unwrap_or(*default).to_string(),
                x,
                78,
                168,
                28,
                (ES_NUMBER | ES_AUTOHSCROLL) as u32,
            );
        }
        control(0, "Источник событий", 20, 123, 540, 21, 0);
        control(
            14,
            m["path"].as_str().unwrap_or(""),
            20,
            146,
            438,
            28,
            ES_AUTOHSCROLL as u32,
        );
        control(16, "Обзор…", 466, 145, 94, 30, 0);
        control(
            0,
            if events(c.index) {
                "Оставьте путь пустым для журнала событий Windows."
            } else {
                "Локальный журнал. В имени IIS можно указать {yyMMdd}."
            },
            20,
            179,
            540,
            24,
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
            216,
            540,
            22,
            0,
        );
        control(
            15,
            m["pattern"].as_str().unwrap_or(""),
            20,
            241,
            540,
            28,
            ES_AUTOHSCROLL as u32,
        );
        control(
            0,
            "Группа (?P<ip>…) должна выделять IP-адрес источника.",
            20,
            275,
            540,
            26,
            0,
        );
        control(
            0,
            m["error"]
                .as_str()
                .unwrap_or("Настройки применяются к службе после сохранения."),
            20,
            317,
            540,
            75,
            0,
        );
        control(
            IDOK,
            "Сохранить",
            314,
            404,
            120,
            31,
            BS_DEFPUSHBUTTON as u32,
        );
        control(IDCANCEL, "Отмена", 442, 404, 118, 31, 0);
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
                        c.result.replace(Some(q));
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
            _ => return 0,
        }
        1
    }
}

pub fn edit(parent: HWND, index: usize, module: &Value) -> Option<Request> {
    LABELS.get(index)?;
    // The DWORD-aligned template has an empty menu, default class and empty
    // title. All controls are created synchronously in WM_INITDIALOG.
    let mut template = [0u32; 8];
    template[0] = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32;
    unsafe {
        let font = CreateFontW(
            -(((15 * GetDpiForWindow(parent) + 48) / 96) as i32),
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
        let config = serde_json::json!({"enabled":true,"threshold":19,"window":47,"duration":570,"path":"sample.log","revision":2});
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
}
