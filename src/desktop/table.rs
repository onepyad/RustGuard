use super::client::Snapshot;
use serde_json::Value;
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::HWND,
    Graphics::Gdi::{DEFAULT_GUI_FONT, GetStockObject, InvalidateRect},
    UI::{Controls::*, WindowsAndMessaging::*},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tab {
    Blocked,
    Allow,
    Deny,
    History,
}

fn columns(tab: Tab) -> &'static [(&'static str, i32)] {
    match tab {
        Tab::Blocked => &[
            ("IP-адрес", 220),
            ("Источник", 160),
            ("До (UTC)", 158),
            ("Режим", 130),
        ],
        Tab::Allow => &[("IP-адрес или сеть", 270), ("Источник", 220)],
        Tab::Deny => &[("IP-адрес", 245), ("До (UTC)", 185)],
        Tab::History => &[
            ("IP-адрес", 175),
            ("Дата (UTC)", 155),
            ("Протокол", 85),
            ("Решение", 145),
            ("До (UTC)", 155),
            ("Запись", 95),
        ],
    }
}
fn date(v: &Value) -> String {
    let Some(t) = v
        .as_i64()
        .and_then(|n| time::OffsetDateTime::from_unix_timestamp(n).ok())
    else {
        return "—".into();
    };
    format!(
        "{:02}.{:02}.{} {:02}:{:02}:{:02}",
        t.day(),
        u8::from(t.month()),
        t.year(),
        t.hour(),
        t.minute(),
        t.second()
    )
}
fn expiry(v: &Value) -> String {
    if v.is_null() {
        "Бессрочно".into()
    } else {
        date(v)
    }
}
fn rows(tab: Tab, s: &Snapshot, filter: &str) -> Vec<Vec<String>> {
    let mut out = vec![];
    let deny = &s.lists["deny"];
    match tab {
        Tab::Blocked => {
            let mode = match s.status["mode"].as_str() {
                Some("observe") => "Наблюдение",
                Some("enforce") => "Применение",
                Some("cleanup") => "Очистка",
                _ => "—",
            };
            for ip in s.blocked["desired"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                let (source, until) = match deny.get(ip) {
                    Some(t) => ("Чёрный список", expiry(t)),
                    None => ("Автоматически", "—".into()),
                };
                out.push(vec![ip.into(), source.into(), until, mode.into()]);
            }
        }
        Tab::Allow => {
            for (k, label) in [
                ("allow", "Белый список"),
                ("trusted_config", "Настройки TOML"),
            ] {
                for ip in s.lists[k]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    out.push(vec![ip.into(), label.into()]);
                }
            }
        }
        Tab::Deny => {
            if let Some(map) = deny.as_object() {
                for (ip, t) in map {
                    out.push(vec![ip.clone(), expiry(t)])
                }
            }
        }
        Tab::History => {
            for entry in s.history.as_array().into_iter().flatten() {
                let decision = match entry["decision"].as_str().unwrap_or("—") {
                    "would_block" => "Порог достигнут",
                    "already_blocked" => "Повтор",
                    "counted" => "Учтено",
                    "exempt" => "Исключение",
                    "disabled" => "Отключено",
                    other => other,
                };
                out.push(vec![
                    entry["ip"].as_str().unwrap_or("—").into(),
                    date(&entry["at"]),
                    entry["protocol"].as_str().unwrap_or("—").to_uppercase(),
                    decision.into(),
                    date(&entry["until"]),
                    entry["record"].to_string(),
                ])
            }
        }
    }
    let needle = filter.trim().to_lowercase();
    if !needle.is_empty() {
        out.retain(|row| row.iter().any(|cell| cell.to_lowercase().contains(&needle)))
    }
    out
}

pub struct Table {
    hwnd: HWND,
    scale: f32,
    tab: Option<Tab>,
    rows: Vec<Vec<String>>,
}
impl Table {
    pub fn new(parent: HWND, scale: f32) -> Self {
        // SAFETY: parent is owned by this UI thread, which also owns the child.
        unsafe {
            let init = INITCOMMONCONTROLSEX {
                dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: ICC_LISTVIEW_CLASSES,
            };
            InitCommonControlsEx(&init);
            let hwnd = CreateWindowExW(
                WS_EX_CLIENTEDGE,
                WC_LISTVIEWW,
                null(),
                WS_CHILD
                    | WS_VISIBLE
                    | WS_TABSTOP
                    | LVS_REPORT
                    | LVS_SINGLESEL
                    | LVS_SHOWSELALWAYS
                    | LVS_NOSORTHEADER,
                0,
                0,
                1,
                1,
                parent,
                null_mut(),
                null_mut(),
                null(),
            );
            let font = SendMessageW(parent, WM_GETFONT, 0, 0);
            SendMessageW(
                hwnd,
                WM_SETFONT,
                if font == 0 {
                    GetStockObject(DEFAULT_GUI_FONT) as usize
                } else {
                    font as usize
                },
                0,
            );
            SendMessageW(
                hwnd,
                LVM_SETEXTENDEDLISTVIEWSTYLE,
                0,
                (LVS_EX_DOUBLEBUFFER | LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES) as isize,
            );
            Self {
                hwnd,
                scale,
                tab: None,
                rows: vec![],
            }
        }
    }
    pub fn resize(&self, x: i32, y: i32, w: i32, h: i32) {
        unsafe {
            MoveWindow(self.hwnd, x, y, w.max(1), h.max(1), 1);
        }
    }
    fn selected_row(&self) -> Option<&Vec<String>> {
        let i = unsafe {
            SendMessageW(
                self.hwnd,
                LVM_GETNEXTITEM,
                usize::MAX,
                LVNI_SELECTED as isize,
            )
        };
        self.rows.get(i as usize)
    }
    pub fn selected(&self) -> Option<String> {
        self.selected_row().map(|r| r[0].clone())
    }
    pub fn update(&mut self, tab: Tab, snapshot: Option<&Snapshot>, filter: &str) {
        let next = snapshot.map(|s| rows(tab, s, filter)).unwrap_or_default();
        let changed = self.tab != Some(tab);
        if !changed && self.rows == next {
            return;
        }
        let restore = if changed {
            None
        } else {
            self.selected_row().and_then(|old| {
                next.iter().position(|r| {
                    r == old || (matches!(tab, Tab::Blocked | Tab::Deny) && r[0] == old[0])
                })
            })
        };
        let h = self.hwnd;
        // SAFETY: synchronous ListView messages copy all text before buffers expire.
        unsafe {
            SendMessageW(h, WM_SETREDRAW, 0, 0);
            if changed {
                SendMessageW(h, LVM_DELETEALLITEMS, 0, 0);
                if let Some(old) = self.tab {
                    for _ in columns(old) {
                        SendMessageW(h, LVM_DELETECOLUMN, 0, 0);
                    }
                }
                for (i, (label, width)) in columns(tab).iter().enumerate() {
                    let mut text: Vec<u16> = label.encode_utf16().chain([0]).collect();
                    let col = LVCOLUMNW {
                        mask: LVCF_TEXT | LVCF_WIDTH,
                        cx: (*width as f32 * self.scale).round() as i32,
                        pszText: text.as_mut_ptr(),
                        ..Default::default()
                    };
                    SendMessageW(h, LVM_INSERTCOLUMNW, i, &col as *const _ as isize);
                }
                self.rows.clear();
            }
            for i in (next.len()..self.rows.len()).rev() {
                SendMessageW(h, LVM_DELETEITEM, i, 0);
            }
            for (i, row) in next.iter().enumerate() {
                if self.rows.get(i) == Some(row) {
                    continue;
                }
                for (j, cell) in row.iter().enumerate() {
                    let mut text: Vec<u16> = cell.encode_utf16().chain([0]).collect();
                    let item = LVITEMW {
                        mask: LVIF_TEXT,
                        iItem: i as i32,
                        iSubItem: j as i32,
                        pszText: text.as_mut_ptr(),
                        ..Default::default()
                    };
                    let msg = if j == 0 && i >= self.rows.len() {
                        LVM_INSERTITEMW
                    } else {
                        LVM_SETITEMTEXTW
                    };
                    SendMessageW(h, msg, i, &item as *const _ as isize);
                }
            }
            let mut item = LVITEMW {
                stateMask: LVIS_SELECTED | LVIS_FOCUSED,
                ..Default::default()
            };
            SendMessageW(h, LVM_SETITEMSTATE, usize::MAX, &item as *const _ as isize);
            if let Some(i) = restore {
                item.state = item.stateMask;
                SendMessageW(h, LVM_SETITEMSTATE, i, &item as *const _ as isize);
            }
            SendMessageW(h, WM_SETREDRAW, 1, 0);
            InvalidateRect(h, null(), 1);
        }
        self.tab = Some(tab);
        self.rows = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn displays_effective_sources_and_filters() {
        let s = Snapshot {
            status: json!({"mode":"observe"}),
            blocked: json!({"desired":["192.0.2.1","2001:db8::1"]}),
            lists: json!({"deny":{"192.0.2.1":null},"allow":["192.0.2.4"],"trusted_config":["192.0.2.5/32"]}),
            history: json!([{"ip":"2001:db8::1","at":0,"protocol":"rdp","decision":"counted","record":1}]),
        };
        assert_eq!(rows(Tab::Blocked, &s, "Авто")[0][0], "2001:db8::1");
        assert_eq!(rows(Tab::Deny, &s, "")[0][1], "Бессрочно");
        assert_eq!(rows(Tab::Allow, &s, "toml")[0][0], "192.0.2.5/32");
        assert_eq!(rows(Tab::History, &s, "rdp")[0][1], "01.01.1970 00:00:00");
    }
}
