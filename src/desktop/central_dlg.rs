use super::{client::Snapshot, dpi, duration, table};
use crate::request::Request;
use serde_json::Value;
use std::{
    cell::RefCell,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Controls::EM_SETCUEBANNER, Input::KeyboardAndMouse::EnableWindow,
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

const ID_PASTE: i32 = 312;
const ID_ENABLED: i32 = 300;
const ID_URL: i32 = 301;
const ID_TOKEN: i32 = 302;
const ID_AGENT_NAME: i32 = 303;
const ID_SYNC_SECS: i32 = 304;
const ID_SYNC_UNIT: i32 = 311;
const ID_PULL_SETTINGS: i32 = 305;
const ID_PULL_LISTS: i32 = 306;
const ID_PUSH_EVENTS: i32 = 307;
const ID_SHARE_BANS: i32 = 308;
const ID_STATUS: i32 = 309;
const ID_SYNC_NOW: i32 = 310;

#[derive(Debug, PartialEq, Eq)]
pub enum CentralAction {
    Save(Box<Request>),
    SyncNow,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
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

/// Only read the clipboard after an explicit button press. The connection
/// string is data, never a command. Saving still requires user confirmation.
fn connection_from_text(text: &str) -> Option<(String, String)> {
    let payload: Value = serde_json::from_str(text.trim().strip_prefix("RustGuard:")?).ok()?;
    let token = payload["token"].as_str()?;
    let url = validate_url(payload["url"].as_str()?).ok()?;
    if token.len() != 64 || !token.bytes().all(|c| c.is_ascii_hexdigit())
        || url.len() > 2048 || url.contains(['@', '?', '#', '\\'])
        || url.chars().any(|c| c.is_control())
    {
        return None;
    }
    Some((url, token.to_owned()))
}

fn paste_connection(h: HWND) -> Option<(String, String)> {
    use windows_sys::Win32::System::{
        DataExchange::{OpenClipboard, CloseClipboard, GetClipboardData},
        Memory::{GlobalLock, GlobalSize, GlobalUnlock},
    };
    // SAFETY: bound the CF_UNICODETEXT read by the size of the locked global
    // memory block and release both handles before returning to the dialog.
    unsafe {
        if OpenClipboard(h) == 0 { return None; }
        let block = GetClipboardData(13);
        let mut result = None;
        if !block.is_null() {
            let count = GlobalSize(block) / 2;
            if (1..=8192).contains(&count) {
                let ptr = GlobalLock(block).cast::<u16>();
                if !ptr.is_null() {
                    let buf = std::slice::from_raw_parts(ptr, count);
                    if let Some(n) = buf.iter().position(|&c| c == 0)
                        && let Ok(text) = String::from_utf16(&buf[..n])
                    {
                        result = connection_from_text(&text);
                    }
                    GlobalUnlock(block);
                }
            }
        }
        CloseClipboard();
        result
    }
}

fn validate_url(raw: &str) -> Result<String, String> {
    let url = raw.trim();
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| "URL сервера должен начинаться с http:// или https://.".to_owned())?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.chars().any(char::is_whitespace) {
        return Err(
            "Укажите корректный URL сервера (например, https://guard.example.com).".into(),
        );
    }
    if url.chars().any(char::is_whitespace) {
        return Err("URL сервера не должен содержать пробелы.".into());
    }
    Ok(url.to_owned())
}

#[derive(Debug, Clone)]
pub(crate) struct Form {
    pub enabled: bool,
    pub url: String,
    pub token: String,
    pub has_token: bool,
    pub agent_name: String,
    pub sync_secs: String,
    pub sync_unit: duration::DurationUnit,
    pub pull_settings: bool,
    pub pull_lists: bool,
    pub push_events: bool,
    pub share_bans: bool,
}

impl Form {
    pub(crate) fn validate(self) -> Result<Request, String> {
        let url_trimmed = self.url.trim();
        let url = if self.enabled || !url_trimmed.is_empty() {
            validate_url(url_trimmed)?
        } else {
            String::new()
        };

        let sync_secs = duration::combine_duration(&self.sync_secs, self.sync_unit)
            .ok()
            .filter(|n| (5..=3600).contains(n))
            .ok_or_else(|| "Интервал синхронизации должен быть от 5 сек. до 1 ч. (3600 с).".to_owned())?;

        let token = (!self.token.trim().is_empty()).then(|| self.token.trim().to_owned());
        if self.enabled && token.is_none() && !self.has_token {
            return Err(
                "Укажите токен агента для подключения к центральному серверу.".to_owned(),
            );
        }

        let agent_name =
            (!self.agent_name.trim().is_empty()).then(|| self.agent_name.trim().to_owned());

        Ok(Request::ConfigureCentral {
            enabled: self.enabled,
            url,
            token,
            agent_name,
            sync_secs,
            pull_settings: self.pull_settings,
            pull_lists: self.pull_lists,
            push_events: self.push_events,
            share_bans: self.share_bans,
        })
    }
}

pub(crate) fn format_central_status(central: &Value, local_time: bool) -> String {
    if !central.is_object() {
        return "Центральный сервер не настроен (данные от службы недоступны).".into();
    }
    let enabled = central["enabled"].as_bool().unwrap_or(false);
    let last_sync = match central["last_sync_at"].as_i64() {
        Some(ts) => {
            let tz = if local_time { "местное время" } else { "UTC" };
            format!("{} ({tz})", table::format_timestamp(ts, local_time))
        }
        None => "не выполнялась".into(),
    };
    let lists_rev = central["lists_revision"].as_u64().unwrap_or(0);
    let policy_rev = central["policy_revision"].as_u64().unwrap_or(0);
    let allow_cnt = central["central_allow_count"].as_u64().unwrap_or(0);
    let deny_cnt = central["central_deny_count"].as_u64().unwrap_or(0);
    let state_label = if !enabled {
        "отключена"
    } else if central["last_error"]
        .as_str()
        .is_some_and(|e| !e.trim().is_empty())
    {
        "ошибка синхронизации"
    } else if central["last_sync_at"].is_i64() {
        "подключена (OK)"
    } else {
        "ожидание первой синхронизации"
    };
    let mut lines = vec![
        format!("Состояние: {state_label}"),
        format!("Последняя синхронизация: {last_sync}"),
        format!("Ревизии: списки #{lists_rev}   |   политика #{policy_rev}"),
        format!("Централизованные списки: Allow {allow_cnt}   |   Deny {deny_cnt}"),
    ];
    if enabled && central["server_sharing"] == false {
        lines.push("Сервер запретил публикацию IP в профиле этого клиента.".into());
    } else if let Some(count) = central["published_bans"].as_u64() {
        lines.push(format!("На сервере активны мои блокировки: {count}"));
    } else if enabled && central["last_sync_at"].is_i64() && !central["last_error"].is_string() {
        lines.push("Обновите сервер для обмена ручными блокировками.".into());
    }
    if let Some(err) = central["last_error"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        lines.push(format!("Последняя ошибка: {err}"));
    }
    lines.join("\r\n")
}

struct Context<'a> {
    connected: bool,
    central: &'a Value,
    local_time: bool,
    font: HFONT,
    result: RefCell<Option<CentralAction>>,
}

fn init(h: HWND, c: &Context<'_>) {
    unsafe {
        let px = |n: i32| (n * dpi::window_dpi(h) as i32 + 48) / 96;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: px(580),
            bottom: px(562),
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
        SetWindowTextW(h, w!("RustGuard — Центральный сервер управления"));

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

        let enabled = c.central["enabled"].as_bool().unwrap_or(false);
        let url = c.central["url"].as_str().unwrap_or("");
        let has_token = c.central["has_token"].as_bool().unwrap_or(false);
        let agent_name = c.central["agent_name"].as_str().unwrap_or("");
        let sync_secs = c.central["sync_secs"].as_u64().unwrap_or(30);
        let pull_settings = c.central["pull_settings"].as_bool().unwrap_or(true);
        let pull_lists = c.central["pull_lists"].as_bool().unwrap_or(true);
        let push_events = c.central["push_events"].as_bool().unwrap_or(true);
        let share_bans = c.central["share_bans"].as_bool().unwrap_or(true);

        control(
            ID_ENABLED,
            w!("BUTTON"),
            "Включить синхронизацию с сервером",
            18,
            14,
            338,
            22,
            0,
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
        );
        SendDlgItemMessageW(h, ID_ENABLED, BM_SETCHECK, usize::from(enabled), 0);
        control(
            ID_PASTE, w!("BUTTON"), "Вставить подключение",
            366, 9, 196, 30, 0, WS_TABSTOP,
        );

        control(
            0,
            w!("STATIC"),
            "URL сервера (например, https://guard.example.com):",
            18,
            44,
            544,
            20,
            0,
            0,
        );
        let url_edit = control(
            ID_URL,
            w!("EDIT"),
            url,
            18,
            66,
            544,
            26,
            WS_EX_CLIENTEDGE,
            ES_AUTOHSCROLL as u32 | WS_TABSTOP,
        );
        SendMessageW(
            url_edit,
            EM_SETCUEBANNER,
            0,
            wide("https://guard.example.com").as_ptr() as isize,
        );

        let token_label = if has_token {
            "Токен сохранён. При изменении URL введите новый токен."
        } else {
            "Токен агента:"
        };
        control(0, w!("STATIC"), token_label, 18, 100, 544, 20, 0, 0);
        let token_edit = control(
            ID_TOKEN,
            w!("EDIT"),
            "",
            18,
            122,
            544,
            26,
            WS_EX_CLIENTEDGE,
            (ES_PASSWORD | ES_AUTOHSCROLL) as u32 | WS_TABSTOP,
        );
        let token_cue = if has_token {
            "(токен сохранён)"
        } else {
            "Введите токен агента"
        };
        SendMessageW(
            token_edit,
            EM_SETCUEBANNER,
            0,
            wide(token_cue).as_ptr() as isize,
        );

        control(
            0,
            w!("STATIC"),
            "Имя сервера / агента (по умолчанию имя компьютера):",
            18,
            156,
            342,
            20,
            0,
            0,
        );
        control(
            0,
            w!("STATIC"),
            "Интервал синхронизации (5с – 1ч):",
            372,
            156,
            190,
            20,
            0,
            0,
        );
        let name_edit = control(
            ID_AGENT_NAME,
            w!("EDIT"),
            agent_name,
            18,
            178,
            342,
            26,
            WS_EX_CLIENTEDGE,
            ES_AUTOHSCROLL as u32 | WS_TABSTOP,
        );
        SendMessageW(
            name_edit,
            EM_SETCUEBANNER,
            0,
            wide("По умолчанию имя компьютера").as_ptr() as isize,
        );
        let (sync_val, sync_unit) =
            duration::split_duration_in(sync_secs, &duration::SHORT_UNITS);
        control(
            ID_SYNC_SECS,
            w!("EDIT"),
            &sync_val.to_string(),
            372,
            178,
            96,
            26,
            WS_EX_CLIENTEDGE,
            (ES_NUMBER | ES_AUTOHSCROLL) as u32 | WS_TABSTOP,
        );
        let sync_combo = control(
            ID_SYNC_UNIT,
            w!("COMBOBOX"),
            "",
            474,
            178,
            88,
            160,
            0,
            WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
        );
        duration::populate_unit_combo(sync_combo, &duration::SHORT_UNITS, sync_unit);

        control(
            0,
            w!("STATIC"),
            "Параметры синхронизации:",
            18,
            214,
            544,
            20,
            0,
            0,
        );
        for (id, y, label, checked) in [
            (
                ID_PULL_SETTINGS,
                238,
                "Получать настройки и режим Firewall с сервера",
                pull_settings,
            ),
            (
                ID_PULL_LISTS,
                264,
                "Получать базу ИП и белый список",
                pull_lists,
            ),
            (
                ID_PUSH_EVENTS,
                290,
                "Отправлять события и статус на сервер",
                push_events,
            ),
            (
                ID_SHARE_BANS,
                316,
                "Отправлять автоматические и ручные блокировки",
                share_bans,
            ),
        ] {
            control(
                id,
                w!("BUTTON"),
                label,
                18,
                y,
                544,
                22,
                0,
                BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
            );
            SendDlgItemMessageW(h, id, BM_SETCHECK, usize::from(checked), 0);
        }

        control(
            0,
            w!("STATIC"),
            "Состояние синхронизации:",
            18,
            348,
            544,
            20,
            0,
            0,
        );
        control(
            ID_STATUS,
            w!("EDIT"),
            &format_central_status(c.central, c.local_time),
            18,
            370,
            544,
            128,
            WS_EX_CLIENTEDGE,
            (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32 | WS_VSCROLL | WS_TABSTOP,
        );

        let sync_btn = control(
            ID_SYNC_NOW,
            w!("BUTTON"),
            "Синхронизировать сейчас",
            18,
            514,
            210,
            30,
            0,
            WS_TABSTOP,
        );
        EnableWindow(sync_btn, c.connected as i32);

        control(
            IDOK,
            w!("BUTTON"),
            "Сохранить",
            314,
            514,
            120,
            30,
            0,
            BS_DEFPUSHBUTTON as u32 | WS_TABSTOP,
        );
        control(
            IDCANCEL,
            w!("BUTTON"),
            "Отмена",
            442,
            514,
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
            ID_PASTE => {
                let Some((url, token)) = paste_connection(h) else {
                    MessageBoxW(h, w!("В админке выберите «Уже установлен» и нажмите «Скопировать подключение»."),
                        w!("Нет данных подключения"), MB_OK | MB_ICONINFORMATION);
                    return 1;
                };
                SetDlgItemTextW(h, ID_URL, wide(&url).as_ptr());
                SetDlgItemTextW(h, ID_TOKEN, wide(&token).as_ptr());
                SendDlgItemMessageW(h, ID_ENABLED, BM_SETCHECK, 1, 0);
                SetDlgItemTextW(h, ID_STATUS, w!("Адрес и токен заполнены. Проверьте адрес сервера и нажмите «Сохранить»."));
                EnableWindow(GetDlgItem(h, ID_SYNC_NOW), 0);
            }
            ID_SYNC_NOW => {
                if !c.central["enabled"].as_bool().unwrap_or(false) {
                    MessageBoxW(
                        h,
                        w!("Сначала включите синхронизацию и сохраните настройки центрального сервера."),
                        w!("Центральный сервер"),
                        MB_OK | MB_ICONINFORMATION,
                    );
                    return 1;
                }
                c.result.replace(Some(CentralAction::SyncNow));
                EndDialog(h, 1);
            }
            IDOK => {
                let form = Form {
                    enabled: SendDlgItemMessageW(h, ID_ENABLED, BM_GETCHECK, 0, 0) == 1,
                    url: read_dlg_text(h, ID_URL),
                    token: read_dlg_text(h, ID_TOKEN),
                    has_token: c.central["has_token"].as_bool().unwrap_or(false)
                        && c.central["url"].as_str() == Some(read_dlg_text(h, ID_URL).trim()),
                    agent_name: read_dlg_text(h, ID_AGENT_NAME),
                    sync_secs: read_dlg_text(h, ID_SYNC_SECS),
                    sync_unit: duration::selected_unit_from_combo(
                        GetDlgItem(h, ID_SYNC_UNIT),
                        &duration::SHORT_UNITS,
                        duration::DurationUnit::Seconds,
                    ),
                    pull_settings: SendDlgItemMessageW(h, ID_PULL_SETTINGS, BM_GETCHECK, 0, 0) == 1,
                    pull_lists: SendDlgItemMessageW(h, ID_PULL_LISTS, BM_GETCHECK, 0, 0) == 1,
                    push_events: SendDlgItemMessageW(h, ID_PUSH_EVENTS, BM_GETCHECK, 0, 0) == 1,
                    share_bans: SendDlgItemMessageW(h, ID_SHARE_BANS, BM_GETCHECK, 0, 0) == 1,
                };
                match form.validate() {
                    Ok(req) => {
                        c.result.replace(Some(CentralAction::Save(Box::new(req))));
                        EndDialog(h, 1);
                    }
                    Err(err) => {
                        MessageBoxW(
                            h,
                            wide(&err).as_ptr(),
                            w!("Проверьте параметры"),
                            MB_OK | MB_ICONWARNING,
                        );
                    }
                }
            }
            _ => return 0,
        }
        1
    }
}

pub fn show(parent: HWND, snap: Option<&Snapshot>, local_time: bool) -> Option<CentralAction> {
    let mut template = [0u32; 8];
    template[0] = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32;
    let fallback = Value::Null;
    let central = snap.map(|s| &s.status["central"]).unwrap_or(&fallback);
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
            connected: snap.is_some(),
            central,
            local_time,
            font,
            result: RefCell::new(None),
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
                w!("Не удалось открыть окно настроек центрального сервера."),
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

    #[test]
    fn connection_clipboard_accepts_only_the_expected_credential_format() {
        let token = "ab".repeat(32);
        let valid = format!("RustGuard:{}", serde_json::json!({
            "url":"https://guard.example:8443", "token":token
        }));
        assert_eq!(connection_from_text(&valid), Some(("https://guard.example:8443".into(), token.clone())));
        assert!(connection_from_text(&valid.replace(&token, "short")).is_none());
        assert!(connection_from_text(&valid.replace("https://", "file://")).is_none());
        assert!(connection_from_text(&valid.replace("guard.example", "login@other")).is_none());
        assert!(connection_from_text("unrelated clipboard data").is_none());
    }

    use serde_json::json;

    fn base_form() -> Form {
        Form {
            enabled: true,
            url: "https://guard.example.com".into(),
            token: "secret-token".into(),
            has_token: false,
            agent_name: "win-srv-01".into(),
            sync_secs: "30".into(),
            sync_unit: duration::DurationUnit::Seconds,
            pull_settings: true,
            pull_lists: true,
            push_events: true,
            share_bans: false,
        }
    }

    #[test]
    fn validates_url_token_and_sync_interval() {
        let req = base_form().validate().unwrap();
        assert_eq!(
            req,
            Request::ConfigureCentral {
                enabled: true,
                url: "https://guard.example.com".into(),
                token: Some("secret-token".into()),
                agent_name: Some("win-srv-01".into()),
                sync_secs: 30,
                pull_settings: true,
                pull_lists: true,
                push_events: true,
                share_bans: false,
            }
        );

        // Existing saved token allows empty token field on subsequent saves.
        let mut keep_token = base_form();
        keep_token.url = "http://10.0.0.5:8080".into();
        keep_token.token.clear();
        keep_token.has_token = true;
        keep_token.agent_name = "   ".into();
        assert_eq!(
            keep_token.validate().unwrap(),
            Request::ConfigureCentral {
                enabled: true,
                url: "http://10.0.0.5:8080".into(),
                token: None,
                agent_name: None,
                sync_secs: 30,
                pull_settings: true,
                pull_lists: true,
                push_events: true,
                share_bans: false,
            }
        );

        // Missing token on first enable is rejected.
        let mut no_token = base_form();
        no_token.token.clear();
        no_token.has_token = false;
        assert!(no_token.validate().is_err());

        // Invalid URLs rejected.
        for bad_url in ["", "ftp://guard.example.com", "guard.example.com", "https://", "https://bad host"] {
            let mut f = base_form();
            f.url = bad_url.into();
            assert!(f.validate().is_err(), "expected error for url={bad_url:?}");
        }

        // Sync interval bounds [5, 3600].
        for bad_secs in ["0", "4", "3601", "abc", ""] {
            let mut f = base_form();
            f.sync_secs = bad_secs.into();
            assert!(f.validate().is_err(), "expected error for sync_secs={bad_secs:?}");
        }
        for ok_secs in ["5", "3600"] {
            let mut f = base_form();
            f.sync_secs = ok_secs.into();
            assert!(f.validate().is_ok(), "expected ok for sync_secs={ok_secs:?}");
        }

        // Disabled mode allows empty URL and no token.
        let mut disabled = base_form();
        disabled.enabled = false;
        disabled.url.clear();
        disabled.token.clear();
        disabled.has_token = false;
        assert!(matches!(
            disabled.validate(),
            Ok(Request::ConfigureCentral { enabled: false, url, token: None, .. }) if url.is_empty()
        ));
    }

    #[test]
    fn formats_central_status_summary() {
        let ok = json!({
            "enabled": true,
            "last_sync_at": 1_700_000_000,
            "last_error": null,
            "lists_revision": 7,
            "policy_revision": 3,
            "central_allow_count": 4,
            "central_deny_count": 12
        });
        let text = format_central_status(&ok, false);
        assert!(text.contains("подключена (OK)"));
        assert!(text.contains("14.11.2023 22:13:20 (UTC)"));
        assert!(text.contains("списки #7"));
        assert!(text.contains("политика #3"));
        assert!(text.contains("Allow 4"));
        assert!(text.contains("Deny 12"));

        let err = json!({
            "enabled": true,
            "last_sync_at": null,
            "last_error": "connection refused",
            "lists_revision": 0,
            "policy_revision": 0,
            "central_allow_count": 0,
            "central_deny_count": 0
        });
        let err_text = format_central_status(&err, false);
        assert!(err_text.contains("ошибка синхронизации"));
        assert!(err_text.contains("connection refused"));
    }

    #[test]
    fn native_central_dialog_creates_and_populates_controls() {
        let central = json!({
            "enabled": true,
            "url": "https://guard.example.com",
            "has_token": true,
            "agent_name": "srv-alpha",
            "sync_secs": 45,
            "pull_settings": true,
            "pull_lists": false,
            "push_events": true,
            "share_bans": false,
            "last_sync_at": 1_700_000_000,
            "last_error": null,
            "lists_revision": 2,
            "policy_revision": 5,
            "central_allow_count": 3,
            "central_deny_count": 9
        });
        unsafe {
            let mut template = [0u32; 8];
            template[0] = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32;
            let ctx = Context {
                connected: true,
                central: &central,
                local_time: false,
                font: null_mut(),
                result: RefCell::new(None),
            };
            let h = CreateDialogIndirectParamW(
                GetModuleHandleW(null()),
                template.as_ptr().cast(),
                null_mut(),
                Some(dialog),
                &ctx as *const _ as isize,
            );
            assert!(!h.is_null());
            assert_eq!(SendDlgItemMessageW(h, ID_ENABLED, BM_GETCHECK, 0, 0), 1);
            assert_eq!(read_dlg_text(h, ID_URL), "https://guard.example.com");
            assert_eq!(read_dlg_text(h, ID_TOKEN), "");
            assert_eq!(read_dlg_text(h, ID_AGENT_NAME), "srv-alpha");
            assert_eq!(read_dlg_text(h, ID_SYNC_SECS), "45");
            assert_eq!(
                duration::selected_unit_from_combo(
                    GetDlgItem(h, ID_SYNC_UNIT),
                    &duration::SHORT_UNITS,
                    duration::DurationUnit::Minutes
                ),
                duration::DurationUnit::Seconds
            );
            assert_eq!(SendDlgItemMessageW(h, ID_PULL_SETTINGS, BM_GETCHECK, 0, 0), 1);
            assert_eq!(SendDlgItemMessageW(h, ID_PULL_LISTS, BM_GETCHECK, 0, 0), 0);
            assert_eq!(SendDlgItemMessageW(h, ID_PUSH_EVENTS, BM_GETCHECK, 0, 0), 1);
            assert_eq!(SendDlgItemMessageW(h, ID_SHARE_BANS, BM_GETCHECK, 0, 0), 0);
            let summary = read_dlg_text(h, ID_STATUS);
            assert!(summary.contains("Allow 3"));
            assert!(summary.contains("Deny 9"));
            assert!(!GetDlgItem(h, ID_SYNC_NOW).is_null());
            assert!(!GetDlgItem(h, IDOK).is_null());
            assert!(!GetDlgItem(h, IDCANCEL).is_null());
            DestroyWindow(h);
        }
    }
}
