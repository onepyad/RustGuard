use super::{client::Snapshot, dpi};
use crate::request::Request;
use serde_json::{Value, json};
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

const ID_INSTANT_USERS: i32 = 401;
const ID_ESCALATE: i32 = 402;
const ID_SUBNET_THRESH: i32 = 403;
const ID_GEOIP_MODE: i32 = 404;
const ID_GEOIP_COUNTRIES: i32 = 405;
const ID_GEOIP_ONLINE: i32 = 406;
const ID_GEOIP_DB: i32 = 407;
const ID_ACTIONS_ENABLED: i32 = 408;
const ID_WEBHOOK_URL: i32 = 409;
const ID_ON_BLOCK_CMD: i32 = 410;
const ID_ACTION_TIMEOUT: i32 = 411;
const ID_GEOIP_DOWNLOAD: i32 = 412;

const GEOIP_MODES: [(&str, &str); 3] = [
    ("Выключено (только [XX] в списке)", "off"),
    ("Блокировать указанные страны", "block"),
    ("Разрешить только указанные страны", "allow"),
];

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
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

pub(crate) fn parse_csv_tokens(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in raw.split([',', ';', ' ', '\t', '\r', '\n']) {
        let t = tok.trim();
        if !t.is_empty() && !out.iter().any(|e: &String| e.eq_ignore_ascii_case(t)) {
            out.push(t.to_owned());
        }
    }
    out
}

pub(crate) fn parse_country_codes(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for tok in raw.split([',', ';', ' ', '\t', '\r', '\n']) {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        if t.len() != 2 || !t.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(format!(
                "Некорректный код страны «{t}». Укажите 2-буквенный ISO-код (например: US, DE, CN, RU)."
            ));
        }
        let up = t.to_ascii_uppercase();
        if !out.contains(&up) {
            out.push(up);
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub(crate) struct Form {
    pub instant_users: String,
    pub escalate_bans: bool,
    pub subnet_threshold: String,
    pub geoip_mode: String,
    pub geoip_countries: String,
    pub geoip_online: bool,
    pub geoip_db_path: String,
    pub actions_enabled: bool,
    pub webhook_url: String,
    pub on_block_cmd: String,
    pub timeout_secs: String,
}

impl Form {
    pub(crate) fn validate(self) -> Result<Request, String> {
        let instant_ban_users = parse_csv_tokens(&self.instant_users);
        let subnet_threshold = self
            .subnet_threshold
            .trim()
            .parse::<u32>()
            .map_err(|_| "Порог подсети /24 должен быть целым числом (0 = выключено).".to_owned())?;

        let countries = parse_country_codes(&self.geoip_countries)?;
        let mode = match self.geoip_mode.as_str() {
            "block" => "block",
            "allow" => "allow",
            _ => "off",
        };
        if mode != "off" && countries.is_empty() {
            return Err("Для режима GeoIP укажите хотя бы один код страны (например, RU или CN).".to_owned());
        }
        let db_path = (!self.geoip_db_path.trim().is_empty())
            .then(|| self.geoip_db_path.trim().to_owned());

        let timeout_secs = self
            .timeout_secs
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=60).contains(n))
            .ok_or_else(|| "Таймаут действия должен быть от 1 до 60 секунд.".to_owned())?;

        let webhook_url = (!self.webhook_url.trim().is_empty())
            .then(|| self.webhook_url.trim().to_owned());
        if let Some(ref url) = webhook_url
            && !url.starts_with("https://")
            && !url.starts_with("http://")
        {
            return Err("Webhook URL должен начинаться с http:// или https://.".to_owned());
        }
        let on_block_cmd = (!self.on_block_cmd.trim().is_empty())
            .then(|| self.on_block_cmd.trim().to_owned());

        Ok(Request::ConfigureAdvanced {
            blocking_rules: json!({
                "instant_ban_users": instant_ban_users,
                "escalate_bans": self.escalate_bans,
                "subnet_threshold": subnet_threshold,
            }),
            geoip: json!({
                "mode": mode,
                "countries": countries,
                "db_path": db_path,
                "online_lookup": self.geoip_online,
            }),
            actions: json!({
                "enabled": self.actions_enabled,
                "on_block_cmd": on_block_cmd,
                "timeout_secs": timeout_secs,
                "webhook_url": webhook_url,
            }),
        })
    }
}

struct Context<'a> {
    connected: bool,
    advanced: &'a Value,
    font: HFONT,
    result: RefCell<Option<Request>>,
}

fn init(h: HWND, c: &Context<'_>) {
    unsafe {
        let px = |n: i32| (n * dpi::window_dpi(h) as i32 + 48) / 96;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: px(590),
            bottom: px(548),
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
        SetWindowTextW(h, w!("RustGuard — Правила блокировки, GeoIP и действия"));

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

        let br = &c.advanced["blocking_rules"];
        let geo = &c.advanced["geoip"];
        let act = &c.advanced["actions"];

        let instant_str = br["instant_ban_users"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        let escalate = br["escalate_bans"].as_bool().unwrap_or(true);
        let subnet_thr = br["subnet_threshold"].as_u64().unwrap_or(0);

        let geo_mode = geo["mode"].as_str().unwrap_or("off");
        let geo_countries = geo["countries"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        let geo_online = geo["online_lookup"].as_bool().unwrap_or(true);
        let geo_db = geo["db_path"].as_str().unwrap_or("");

        let act_enabled = act["enabled"].as_bool().unwrap_or(false);
        let act_webhook = act["webhook_url"].as_str().unwrap_or("");
        let act_cmd = act["on_block_cmd"].as_str().unwrap_or("");
        let act_timeout = act["timeout_secs"].as_u64().unwrap_or(15);

        // Section 1: Blocking Rules
        control(
            0,
            w!("BUTTON"),
            "Умные правила блокировки",
            14,
            10,
            562,
            138,
            0,
            BS_GROUPBOX as u32,
        );
        control(
            0,
            w!("STATIC"),
            "Мгновенный бан с 1-й попытки по логинам (через запятую):",
            26,
            30,
            538,
            18,
            0,
            0,
        );
        let e_users = control(
            ID_INSTANT_USERS,
            w!("EDIT"),
            &instant_str,
            26,
            50,
            538,
            24,
            WS_EX_CLIENTEDGE,
            ES_AUTOHSCROLL as u32 | WS_TABSTOP,
        );
        SendMessageW(
            e_users,
            EM_SETCUEBANNER,
            0,
            wide("Например: administrator, admin, root, sa, guest").as_ptr() as isize,
        );
        control(
            ID_ESCALATE,
            w!("BUTTON"),
            "Авто-эскалация срока повторных банов (1x → 4x → 24x, макс. 1 год)",
            26,
            82,
            538,
            22,
            0,
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
        );
        SendDlgItemMessageW(h, ID_ESCALATE, BM_SETCHECK, usize::from(escalate), 0);

        control(
            0,
            w!("STATIC"),
            "Защита подсети /24 (порог попыток с разных IP, 0 = выкл.):",
            26,
            114,
            406,
            20,
            0,
            0,
        );
        control(
            ID_SUBNET_THRESH,
            w!("EDIT"),
            &subnet_thr.to_string(),
            440,
            111,
            124,
            24,
            WS_EX_CLIENTEDGE,
            (ES_NUMBER | ES_AUTOHSCROLL) as u32 | WS_TABSTOP,
        );

        // Section 2: GeoIP
        control(
            0,
            w!("BUTTON"),
            "GeoIP — определение страны [US] и фильтрация",
            14,
            158,
            562,
            162,
            0,
            BS_GROUPBOX as u32,
        );
        control(0, w!("STATIC"), "Режим GeoIP:", 26, 180, 120, 20, 0, 0);
        let combo = control(
            ID_GEOIP_MODE,
            w!("COMBOBOX"),
            "",
            150,
            177,
            414,
            140,
            0,
            WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
        );
        let mut sel_mode = 0usize;
        for (i, (label, key)) in GEOIP_MODES.iter().enumerate() {
            SendMessageW(combo, CB_ADDSTRING, 0, wide(label).as_ptr() as isize);
            if *key == geo_mode {
                sel_mode = i;
            }
        }
        SendMessageW(combo, CB_SETCURSEL, sel_mode, 0);

        control(
            0,
            w!("STATIC"),
            "Страны (ISO-коды):",
            26,
            212,
            120,
            20,
            0,
            0,
        );
        let e_cc = control(
            ID_GEOIP_COUNTRIES,
            w!("EDIT"),
            &geo_countries,
            150,
            209,
            414,
            24,
            WS_EX_CLIENTEDGE,
            ES_AUTOHSCROLL as u32 | WS_TABSTOP,
        );
        SendMessageW(
            e_cc,
            EM_SETCUEBANNER,
            0,
            wide("Например: RU, BY, KZ (для Allow) или CN, KP (для Block)").as_ptr() as isize,
        );

        control(
            ID_GEOIP_ONLINE,
            w!("BUTTON"),
            "Определять страну [XX] у забаненных IP онлайн (кэшируется в памяти)",
            26,
            242,
            538,
            22,
            0,
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
        );
        SendDlgItemMessageW(h, ID_GEOIP_ONLINE, BM_SETCHECK, usize::from(geo_online), 0);

        control(
            0,
            w!("STATIC"),
            "CSV-база (опц.):",
            26,
            274,
            120,
            20,
            0,
            0,
        );
        let e_db = control(
            ID_GEOIP_DB,
            w!("EDIT"),
            geo_db,
            150,
            271,
            286,
            24,
            WS_EX_CLIENTEDGE,
            ES_AUTOHSCROLL as u32 | WS_TABSTOP,
        );
        SendMessageW(
            e_db,
            EM_SETCUEBANNER,
            0,
            wide(r"C:\ProgramData\RustGuard\geoip-country.csv").as_ptr() as isize,
        );
        let dl_btn = control(
            ID_GEOIP_DOWNLOAD,
            w!("BUTTON"),
            "Загрузить базу…",
            442,
            270,
            122,
            26,
            0,
            WS_TABSTOP,
        );
        EnableWindow(dl_btn, c.connected as i32);

        // Section 3: Custom Actions & Webhooks
        control(
            0,
            w!("BUTTON"),
            "Пользовательские действия и уведомления при блокировке",
            14,
            330,
            562,
            162,
            0,
            BS_GROUPBOX as u32,
        );
        control(
            ID_ACTIONS_ENABLED,
            w!("BUTTON"),
            "Включить запуск скрипта / отправку Webhook при блокировке IP",
            26,
            350,
            538,
            22,
            0,
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
        );
        SendDlgItemMessageW(
            h,
            ID_ACTIONS_ENABLED,
            BM_SETCHECK,
            usize::from(act_enabled),
            0,
        );

        control(0, w!("STATIC"), "Webhook / URL:", 26, 382, 120, 20, 0, 0);
        let e_wh = control(
            ID_WEBHOOK_URL,
            w!("EDIT"),
            act_webhook,
            150,
            379,
            414,
            24,
            WS_EX_CLIENTEDGE,
            ES_AUTOHSCROLL as u32 | WS_TABSTOP,
        );
        SendMessageW(
            e_wh,
            EM_SETCUEBANNER,
            0,
            wide("https://api.telegram.org/bot.../sendMessage?chat_id=...&text={ip}").as_ptr()
                as isize,
        );

        control(0, w!("STATIC"), "Команда / скрипт:", 26, 414, 120, 20, 0, 0);
        let e_cmd = control(
            ID_ON_BLOCK_CMD,
            w!("EDIT"),
            act_cmd,
            150,
            411,
            414,
            24,
            WS_EX_CLIENTEDGE,
            ES_AUTOHSCROLL as u32 | WS_TABSTOP,
        );
        SendMessageW(
            e_cmd,
            EM_SETCUEBANNER,
            0,
            wide(r"powershell -File C:\Scripts\notify.ps1 {ip} {country} {protocol}").as_ptr()
                as isize,
        );

        control(
            0,
            w!("STATIC"),
            "Переменные: {ip} {country} {protocol} {username} {until} {timestamp}   |   Таймаут, с:",
            26,
            448,
            458,
            20,
            0,
            0,
        );
        control(
            ID_ACTION_TIMEOUT,
            w!("EDIT"),
            &act_timeout.to_string(),
            490,
            445,
            74,
            24,
            WS_EX_CLIENTEDGE,
            (ES_NUMBER | ES_AUTOHSCROLL) as u32 | WS_TABSTOP,
        );

        let save_btn = control(
            IDOK,
            w!("BUTTON"),
            "Сохранить",
            328,
            504,
            120,
            30,
            0,
            BS_DEFPUSHBUTTON as u32 | WS_TABSTOP,
        );
        EnableWindow(save_btn, c.connected as i32);
        control(
            IDCANCEL,
            w!("BUTTON"),
            "Отмена",
            456,
            504,
            120,
            30,
            0,
            WS_TABSTOP,
        );
    }
}

extern "system" fn dialog(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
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
            ID_GEOIP_DOWNLOAD => {
                EnableWindow(GetDlgItem(h, ID_GEOIP_DOWNLOAD), 0);
                let res = super::client::call_sync(&Request::DownloadGeoIpDb);
                EnableWindow(GetDlgItem(h, ID_GEOIP_DOWNLOAD), 1);
                match res {
                    Ok(v) => {
                        let ranges = v["ranges"].as_u64().unwrap_or(0);
                        let path = v["path"].as_str().unwrap_or("");
                        if !path.is_empty() {
                            SetDlgItemTextW(h, ID_GEOIP_DB, wide(path).as_ptr());
                        }
                        let msg = format!(
                            "Офлайн-база GeoIP успешно загружена и активирована!\n\nДиапазонов IPv4: {ranges}\nФайл: {path}"
                        );
                        MessageBoxW(
                            h,
                            wide(&msg).as_ptr(),
                            w!("Офлайн-база GeoIP"),
                            MB_OK | MB_ICONINFORMATION,
                        );
                    }
                    Err(e) => {
                        let msg = format!("Не удалось загрузить офлайн-базу GeoIP:\n\n{e:#}");
                        MessageBoxW(
                            h,
                            wide(&msg).as_ptr(),
                            w!("Ошибка загрузки GeoIP"),
                            MB_OK | MB_ICONWARNING,
                        );
                    }
                }
            }
            IDOK => {
                let mode_idx = SendDlgItemMessageW(h, ID_GEOIP_MODE, CB_GETCURSEL, 0, 0);
                let geoip_mode = GEOIP_MODES
                    .get(mode_idx.max(0) as usize)
                    .map(|m| m.1)
                    .unwrap_or("off")
                    .to_owned();
                let form = Form {
                    instant_users: read_dlg_text(h, ID_INSTANT_USERS),
                    escalate_bans: SendDlgItemMessageW(h, ID_ESCALATE, BM_GETCHECK, 0, 0) == 1,
                    subnet_threshold: read_dlg_text(h, ID_SUBNET_THRESH),
                    geoip_mode,
                    geoip_countries: read_dlg_text(h, ID_GEOIP_COUNTRIES),
                    geoip_online: SendDlgItemMessageW(h, ID_GEOIP_ONLINE, BM_GETCHECK, 0, 0) == 1,
                    geoip_db_path: read_dlg_text(h, ID_GEOIP_DB),
                    actions_enabled: SendDlgItemMessageW(h, ID_ACTIONS_ENABLED, BM_GETCHECK, 0, 0)
                        == 1,
                    webhook_url: read_dlg_text(h, ID_WEBHOOK_URL),
                    on_block_cmd: read_dlg_text(h, ID_ON_BLOCK_CMD),
                    timeout_secs: read_dlg_text(h, ID_ACTION_TIMEOUT),
                };
                match form.validate() {
                    Ok(req) => {
                        c.result.replace(Some(req));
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

pub fn show(parent: HWND, snap: Option<&Snapshot>) -> Option<Request> {
    let mut template = [0u32; 8];
    template[0] = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32;
    let fallback = Value::Null;
    let advanced = snap.map(|s| &s.status["advanced"]).unwrap_or(&fallback);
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
            advanced,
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
                w!("Не удалось открыть окно расширенных правил."),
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
    fn validates_blocking_rules_geoip_and_actions() {
        let ok = Form {
            instant_users: "Administrator, root, sa".into(),
            escalate_bans: true,
            subnet_threshold: "8".into(),
            geoip_mode: "allow".into(),
            geoip_countries: "ru, by".into(),
            geoip_online: true,
            geoip_db_path: String::new(),
            actions_enabled: true,
            webhook_url: "https://example.com/hook".into(),
            on_block_cmd: "echo {ip}".into(),
            timeout_secs: "15".into(),
        }
        .validate()
        .unwrap();
        match ok {
            Request::ConfigureAdvanced {
                blocking_rules,
                geoip,
                actions,
            } => {
                assert_eq!(blocking_rules["subnet_threshold"], 8);
                assert_eq!(geoip["mode"], "allow");
                assert_eq!(geoip["countries"], json!(["RU", "BY"]));
                assert_eq!(actions["timeout_secs"], 15);
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Invalid country code rejected
        assert!(parse_country_codes("USA").is_err());
        assert!(parse_country_codes("12").is_err());
    }
}
