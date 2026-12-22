use super::client::Snapshot;
use serde_json::Value;
use std::{
    cmp::Ordering,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{FILETIME, HWND, SYSTEMTIME},
    Graphics::Gdi::{DEFAULT_GUI_FONT, GetStockObject, InvalidateRect},
    System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime},
    UI::{Controls::*, WindowsAndMessaging::*},
};

pub const SOURCE_CENTRAL: &str = "Центральный сервер";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tab {
    Blocked,
    Cloud,
    Allow,
    Deny,
    History,
    ServiceLog,
}

fn columns(tab: Tab, local: bool) -> &'static [(&'static str, i32)] {
    match (tab, local) {
        (Tab::Blocked, false) => &[
            ("IP-адрес", 165),
            ("Страна", 82),
            ("Источник", 175),
            ("Дата истечения (UTC)", 188),
            ("Протокол", 98),
            ("Правило Firewall", 128),
        ],
        (Tab::Blocked, true) => &[
            ("IP-адрес", 165),
            ("Страна", 82),
            ("Источник", 175),
            ("Дата истечения", 188),
            ("Протокол", 98),
            ("Правило Firewall", 128),
        ],
        (Tab::Cloud, false) => &[
            ("IP-адрес", 196),
            ("Страна", 92),
            ("Дата истечения (UTC)", 188),
            ("Правило Firewall", 136),
        ],
        (Tab::Cloud, true) => &[
            ("IP-адрес", 196),
            ("Страна", 92),
            ("Дата истечения", 188),
            ("Правило Firewall", 136),
        ],
        (Tab::Allow, _) => &[("IP-адрес или сеть", 270), ("Источник", 220)],
        (Tab::Deny, false) => &[
            ("IP-адрес", 225),
            ("Дата истечения (UTC)", 188),
            ("Источник", 170),
        ],
        (Tab::Deny, true) => &[
            ("IP-адрес", 225),
            ("Дата истечения", 188),
            ("Источник", 170),
        ],
        (Tab::History, false) => &[
            ("№", 64),
            ("IP-адрес", 145),
            ("Страна / сеть", 128),
            ("Пользователь", 120),
            ("Дата (UTC)", 150),
            ("Протокол", 78),
            ("Решение", 130),
            ("Дата истечения (UTC)", 188),
        ],
        (Tab::History, true) => &[
            ("№", 64),
            ("IP-адрес", 145),
            ("Страна / сеть", 128),
            ("Пользователь", 120),
            ("Дата (местн.)", 150),
            ("Протокол", 78),
            ("Решение", 130),
            ("Дата истечения", 188),
        ],
        (Tab::ServiceLog, false) => &[("Время (UTC)", 155), ("Событие службы / Отладка", 580)],
        (Tab::ServiceLog, true) => &[("Время (местн.)", 155), ("Событие службы / Отладка", 580)],
    }
}

fn format_utc_timestamp(unix_secs: i64) -> String {
    let Some(t) = time::OffsetDateTime::from_unix_timestamp(unix_secs).ok() else {
        return "—".into();
    };
    format!(
        "{:02}.{:02}.{:04} {:02}:{:02}:{:02}",
        t.day(),
        u8::from(t.month()),
        t.year(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

pub(crate) fn format_timestamp(unix_secs: i64, local: bool) -> String {
    if !local {
        return format_utc_timestamp(unix_secs);
    }
    const UNIX_TO_WIN_EPOCH_SECS: i64 = 11_644_473_600;
    let Some(ticks) = unix_secs
        .checked_add(UNIX_TO_WIN_EPOCH_SECS)
        .filter(|&s| s >= 0)
        .and_then(|s| (s as u64).checked_mul(10_000_000))
    else {
        return format_utc_timestamp(unix_secs);
    };
    let ft = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc_st = SYSTEMTIME::default();
    let mut local_st = SYSTEMTIME::default();
    // SAFETY: valid pointers to stack-allocated FILETIME and SYSTEMTIME structs.
    let ok = unsafe {
        FileTimeToSystemTime(&ft, &mut utc_st) != 0
            && SystemTimeToTzSpecificLocalTime(null(), &utc_st, &mut local_st) != 0
    };
    if !ok {
        return format_utc_timestamp(unix_secs);
    }
    format!(
        "{:02}.{:02}.{:04} {:02}:{:02}:{:02}",
        local_st.wDay,
        local_st.wMonth,
        local_st.wYear,
        local_st.wHour,
        local_st.wMinute,
        local_st.wSecond
    )
}

fn date(v: &Value, local: bool) -> String {
    match v.as_i64() {
        Some(n) => format_timestamp(n, local),
        None => "—".into(),
    }
}

fn expiry(v: &Value, local: bool) -> String {
    if v.is_null() {
        "Бессрочно".into()
    } else {
        date(v, local)
    }
}

fn parse_display_date(s: &str) -> Option<(u32, u32, u32, u32, u32, u32)> {
    let (d, t) = s.split_once(' ')?;
    let mut dp = d.split('.');
    let day = dp.next()?.parse::<u32>().ok()?;
    let month = dp.next()?.parse::<u32>().ok()?;
    let year = dp.next()?.parse::<u32>().ok()?;
    if dp.next().is_some() {
        return None;
    }
    let mut tp = t.split(':');
    let hour = tp.next()?.parse::<u32>().ok()?;
    let min = tp.next()?.parse::<u32>().ok()?;
    let sec = tp.next()?.parse::<u32>().ok()?;
    if tp.next().is_some() {
        return None;
    }
    Some((year, month, day, hour, min, sec))
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum DateSortKey {
    Empty,
    Timestamp((u32, u32, u32, u32, u32, u32)),
    Forever,
    Other,
}

fn date_sort_key(s: &str) -> DateSortKey {
    if s == "—" || s.is_empty() {
        DateSortKey::Empty
    } else if s == "Бессрочно" {
        DateSortKey::Forever
    } else if let Some(ts) = parse_display_date(s) {
        DateSortKey::Timestamp(ts)
    } else {
        DateSortKey::Other
    }
}

pub(crate) fn sort_rows(tab: Tab, rows: &mut [Vec<String>], col: usize, asc: bool) {
    let is_numeric = matches!((tab, col), (Tab::History, 0));
    let is_date = matches!(
        (tab, col),
        (Tab::Blocked, 3) | (Tab::Cloud, 2)
            | (Tab::Deny, 1)
            | (Tab::History, 4 | 7)
            | (Tab::ServiceLog, 0)
    );
    rows.sort_by(|a, b| {
        let ca = a.get(col).map(String::as_str).unwrap_or("");
        let cb = b.get(col).map(String::as_str).unwrap_or("");
        let ord = if is_numeric {
            match (ca.parse::<u64>(), cb.parse::<u64>()) {
                (Ok(na), Ok(nb)) => na.cmp(&nb),
                (Ok(_), Err(_)) => Ordering::Less,
                (Err(_), Ok(_)) => Ordering::Greater,
                (Err(_), Err(_)) => ca.cmp(cb),
            }
        } else if is_date {
            date_sort_key(ca)
                .cmp(&date_sort_key(cb))
                .then_with(|| ca.cmp(cb))
        } else {
            ca.to_lowercase()
                .cmp(&cb.to_lowercase())
                .then_with(|| ca.cmp(cb))
        };
        if asc { ord } else { ord.reverse() }
    });
}

fn header_text(label: &str, col: usize, sort_col: Option<usize>, sort_asc: bool) -> String {
    if sort_col == Some(col) {
        format!("{label} {}", if sort_asc { "▲" } else { "▼" })
    } else {
        label.to_owned()
    }
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_owned()
    }
}

pub(crate) fn format_csv(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = String::from("\u{FEFF}");
    for (i, h) in headers.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&csv_escape(h));
    }
    out.push_str("\r\n");
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&csv_escape(cell));
        }
        out.push_str("\r\n");
    }
    out
}

fn parse_service_log_line(line: &str, local: bool) -> (String, String) {
    let trimmed = line.trim();
    if let Some((first, rest)) = trimmed.split_once(char::is_whitespace)
        && let Ok(dt) =
            time::OffsetDateTime::parse(first, &time::format_description::well_known::Rfc3339)
    {
        return (
            format_timestamp(dt.unix_timestamp(), local),
            rest.trim_start().to_owned(),
        );
    }
    ("—".into(), trimmed.to_owned())
}

#[cfg(test)]
fn rows(tab: Tab, s: &Snapshot, filter: &str) -> Vec<Vec<String>> {
    rows_with_tz(tab, s, filter, false, None)
}

fn history_network(ip: &str, country: Option<&str>) -> String {
    use std::net::IpAddr;
    let local = match ip.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V4(ip)) => ip.is_private() || ip.is_link_local() || ip.is_loopback(),
        Ok(IpAddr::V6(ip)) => ip.is_unique_local() || ip.is_unicast_link_local() || ip.is_loopback(),
        Err(_) => false,
    };
    if local {
        "Локальная сеть".into()
    } else {
        country_cell(country)
    }
}

fn country_cell(country: Option<&str>) -> String {
    match country.map(str::trim).filter(|c| !c.is_empty()) {
        Some(cc) => cc.to_ascii_uppercase(),
        None => "—".to_owned(),
    }
}

pub fn block_counts(s: &Snapshot) -> (usize, usize) {
    if let Some(items) = s.blocked["details"].as_array() {
        let local = items
            .iter()
            .filter(|v| v["source"] != "central_deny")
            .count();
        let cloud = items
            .iter()
            .filter(|v| v["cloud"] == true || v["source"] == "central_deny")
            .count();
        (local, cloud)
    } else {
        let ips = s.blocked["desired"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str);
        let mut counts = (0, 0);
        for ip in ips {
            let cloud = s.lists["central_deny"].get(ip).is_some();
            counts.0 += usize::from(!cloud || s.lists["deny"].get(ip).is_some());
            counts.1 += usize::from(cloud);
        }
        counts
    }
}

fn expiry_column(tab: Tab) -> Option<usize> {
    match tab {
        Tab::Blocked => Some(3),
        Tab::Cloud => Some(2),
        _ => None,
    }
}

// Compare the original instants before converting them to local wall time.
// Rows without a deadline stay below dated rows in either direction.
fn expiry_key(value: Option<&Value>, ascending: bool) -> (u8, u64) {
    match value {
        Some(Value::Null) => (1, 0),
        Some(v) => v.as_u64().map_or((2, 0), |ts| {
            (0, if ascending { ts } else { u64::MAX - ts })
        }),
        None => (2, 0),
    }
}

fn rows_with_tz(
    tab: Tab, s: &Snapshot, filter: &str, local: bool, by_expiry: Option<bool>,
) -> Vec<Vec<String>> {
    let mut out = vec![];
    let deny = &s.lists["deny"];
    match tab {
        Tab::Blocked | Tab::Cloud => {
            let cloud = tab == Tab::Cloud;
            if let Some(details) = s.blocked["details"].as_array() {
                let mut entries: Vec<_> = details.iter().filter_map(|item| {
                    let remote = item["source"] == "central_deny";
                    if (cloud && !remote && item["cloud"] != true) || (!cloud && remote) {
                        return None;
                    }
                    let ip = item["ip"].as_str().unwrap_or("—");
                    let deadline = if cloud {
                        s.lists["central_deny"].get(ip).or_else(|| item.get("until"))
                    } else if item["source"] == "deny" || !item["until"].is_null() {
                        item.get("until")
                    } else {
                        None
                    };
                    Some((item, ip, deadline))
                }).collect();
                if let Some(asc) = by_expiry {
                    entries.sort_by_key(|(_, _, deadline)| expiry_key(*deadline, asc));
                }
                for (item, ip, deadline) in entries {
                    let ip = ip.to_owned();
                    let state = match (s.status["mode"].as_str(), item["applied"].as_bool()) {
                        (Some("observe"), _) => "Наблюдение",
                        (Some("cleanup"), _) => "Очистка",
                        (_, Some(true)) => "Применено",
                        (_, Some(false)) => "Не применено",
                        _ => "—",
                    };
                    let country = country_cell(item["country"].as_str());
                    let until = deadline.map_or_else(|| "—".into(), |v| expiry(v, local));
                    if cloud {
                        out.push(vec![
                            ip,
                            country,
                            until,
                            state.into(),
                        ]);
                        continue;
                    }
                    let proto = item["protocol"]
                        .as_str()
                        .filter(|p| !p.trim().is_empty())
                        .map(str::to_uppercase);
                    let src_kind = item["source"].as_str();
                    let source = match src_kind {
                        Some("deny") => "Чёрный список".to_owned(),
                        Some("central_deny") => SOURCE_CENTRAL.to_owned(),
                        Some("auto") | None => "Автоматически".to_owned(),
                        Some(other) => other.to_owned(),
                    };
                    out.push(vec![
                        ip,
                        country,
                        source,
                        until,
                        proto.unwrap_or_else(|| "—".into()),
                        state.into(),
                    ]);
                }
            } else {
                let central_deny = &s.lists["central_deny"];
                let mut ips: Vec<_> = s.blocked["desired"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect();
                if let Some(asc) = by_expiry {
                    let list = if cloud { central_deny } else { deny };
                    ips.sort_by_key(|ip| expiry_key(list.get(*ip), asc));
                }
                for ip in ips {
                    let (source, until) = if cloud {
                        let Some(t) = central_deny.get(ip) else {
                            continue;
                        };
                        out.push(vec![
                            ip.into(),
                            "—".into(),
                            expiry(t, local),
                            "—".into(),
                        ]);
                        continue;
                    } else if let Some(t) = deny.get(ip) {
                        ("Чёрный список", expiry(t, local))
                    } else if central_deny.get(ip).is_some() {
                        continue;
                    } else {
                        ("Автоматически", "—".into())
                    };
                    out.push(vec![
                        ip.into(),
                        "—".into(),
                        source.into(),
                        until,
                        "—".into(),
                        "—".into(),
                    ]);
                }
            }
        }
        Tab::Allow => {
            for (k, label) in [
                ("allow", "Белый список"),
                ("trusted_config", "Настройки TOML"),
                ("central_allow", SOURCE_CENTRAL),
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
                    out.push(vec![ip.clone(), expiry(t, local), "Локальный".into()])
                }
            }
            if let Some(map) = s.lists["central_deny"].as_object() {
                for (ip, t) in map {
                    out.push(vec![ip.clone(), expiry(t, local), SOURCE_CENTRAL.into()])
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
                    "unblocked" => "Разблокирован",
                    "expired" => "Срок истёк",
                    other => other,
                };
                let username = entry["username"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("—");
                let seq_str = entry["seq"]
                    .as_u64()
                    .or_else(|| entry["record"].as_u64())
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "—".into());
                out.push(vec![
                    seq_str,
                    entry["ip"].as_str().unwrap_or("—").into(),
                    history_network(entry["ip"].as_str().unwrap_or(""), entry["country"].as_str()),
                    username.into(),
                    date(&entry["at"], local),
                    entry["protocol"].as_str().unwrap_or("—").to_uppercase(),
                    decision.into(),
                    date(&entry["until"], local),
                ])
            }
        }
        Tab::ServiceLog => {
            for line in s
                .service_log
                .as_array()
                .into_iter()
                .flatten()
                .rev()
                .filter_map(Value::as_str)
            {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let (ts, msg) = parse_service_log_line(trimmed, local);
                out.push(vec![ts, msg]);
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
    sort_col: Option<usize>,
    sort_asc: bool,
    use_local_time: bool,
    headers_dirty: bool,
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
                    | LVS_SHOWSELALWAYS,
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
                sort_col: None,
                sort_asc: true,
                use_local_time: false,
                headers_dirty: false,
            }
        }
    }
    pub fn set_local_time(&mut self, local: bool) {
        if self.use_local_time != local {
            self.use_local_time = local;
            self.headers_dirty = true;
        }
    }
    pub fn toggle_sort(&mut self, col: usize) {
        let Some(tab) = self.tab else {
            return;
        };
        if col >= columns(tab, self.use_local_time).len() {
            return;
        }
        if self.sort_col == Some(col) {
            self.sort_asc = !self.sort_asc;
        } else {
            self.sort_col = Some(col);
            self.sort_asc = true;
        }
        self.headers_dirty = true;
    }
    pub fn hwnd(&self) -> HWND {
        self.hwnd
    }
    pub fn resize(&self, x: i32, y: i32, w: i32, h: i32) {
        unsafe {
            MoveWindow(self.hwnd, x, y, w.max(1), h.max(1), 1);
            self.fit_columns();
        }
    }
    fn fit_columns(&self) {
        let Some(tab) = self.tab else { return };
        let cols = columns(tab, self.use_local_time);
        let mut area = windows_sys::Win32::Foundation::RECT::default();
        unsafe {
            GetClientRect(self.hwnd, &mut area);
            let total: i32 = cols.iter().map(|(_, width)| width).sum();
            let available = (area.right - GetSystemMetrics(SM_CXVSCROLL))
                .max((total as f32 * self.scale).round() as i32);
            let mut used = 0;
            let mut acc = 0;
            for (i, (_, width)) in cols.iter().enumerate() {
                acc += width;
                let end = available * acc / total;
                SendMessageW(self.hwnd, LVM_SETCOLUMNWIDTH, i, (end - used) as isize);
                used = end;
            }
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
        if i < 0 {
            return None;
        }
        self.rows.get(i as usize)
    }
    pub fn selected_ip(&self) -> Option<String> {
        let row = self.selected_row()?;
        let col = if self.tab == Some(Tab::History) { 1 } else { 0 };
        row.get(col).cloned()
    }
    pub fn selected_log_line(&self) -> Option<String> {
        let row = self.selected_row()?;
        match (
            row.first().map(String::as_str),
            row.get(1).map(String::as_str),
        ) {
            (Some("—"), Some(msg)) => Some(msg.to_owned()),
            (Some(ts), Some(msg)) => Some(format!("{ts} {msg}")),
            (Some(first), None) => Some(first.to_owned()),
            _ => None,
        }
    }
    pub fn selected(&self) -> Option<String> {
        self.selected_ip()
    }
    pub fn selected_source(&self) -> Option<&str> {
        let row = self.selected_row()?;
        match self.tab? {
            Tab::Blocked | Tab::Deny => row.get(2).map(String::as_str),
            Tab::Cloud => Some(SOURCE_CENTRAL),
            Tab::Allow => row.get(1).map(String::as_str),
            Tab::History | Tab::ServiceLog => None,
        }
    }
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
    pub fn export_csv(&self) -> String {
        let tab = self.tab.unwrap_or(Tab::Blocked);
        let headers: Vec<&str> = columns(tab, self.use_local_time)
            .iter()
            .map(|(label, _)| *label)
            .collect();
        format_csv(&headers, &self.rows)
    }
    pub fn export_text(&self) -> String {
        format_table_text(self.tab.unwrap_or(Tab::Blocked), &self.rows)
    }
    pub fn update(&mut self, tab: Tab, snapshot: Option<&Snapshot>, filter: &str) {
        let changed = self.tab != Some(tab);
        if changed {
            self.sort_col = expiry_column(tab);
            self.sort_asc = true;
        }
        let by_expiry = expiry_column(tab)
            .filter(|col| Some(*col) == self.sort_col)
            .map(|_| self.sort_asc);
        let mut next = snapshot
            .map(|s| rows_with_tz(tab, s, filter, self.use_local_time, by_expiry))
            .unwrap_or_default();
        if let Some(col) = self.sort_col && by_expiry.is_none() {
            sort_rows(tab, &mut next, col, self.sort_asc);
        }
        if !changed && !self.headers_dirty && self.rows == next {
            return;
        }
        let restore = if changed {
            None
        } else {
            self.selected_row().and_then(|old| {
                next.iter().position(|r| {
                    r == old
                        || (matches!(tab, Tab::Blocked | Tab::Cloud) && r[0] == old[0])
                        || (tab == Tab::Deny && r[0] == old[0] && r.get(2) == old.get(2))
                })
            })
        };
        let h = self.hwnd;
        let cols = columns(tab, self.use_local_time);
        // SAFETY: synchronous ListView messages copy all text before buffers expire.
        unsafe {
            SendMessageW(h, WM_SETREDRAW, 0, 0);
            if changed {
                SendMessageW(h, LVM_DELETEALLITEMS, 0, 0);
                if let Some(old) = self.tab {
                    for _ in columns(old, self.use_local_time) {
                        SendMessageW(h, LVM_DELETECOLUMN, 0, 0);
                    }
                }
                for (i, (label, width)) in cols.iter().enumerate() {
                    let title = header_text(label, i, self.sort_col, self.sort_asc);
                    let mut text: Vec<u16> = title.encode_utf16().chain([0]).collect();
                    let col = LVCOLUMNW {
                        mask: LVCF_TEXT | LVCF_WIDTH,
                        cx: (*width as f32 * self.scale).round() as i32,
                        pszText: text.as_mut_ptr(),
                        ..Default::default()
                    };
                    SendMessageW(h, LVM_INSERTCOLUMNW, i, &col as *const _ as isize);
                }
                self.rows.clear();
            } else if self.headers_dirty {
                for (i, (label, _)) in cols.iter().enumerate() {
                    let title = header_text(label, i, self.sort_col, self.sort_asc);
                    let mut text: Vec<u16> = title.encode_utf16().chain([0]).collect();
                    let col = LVCOLUMNW {
                        mask: LVCF_TEXT,
                        pszText: text.as_mut_ptr(),
                        ..Default::default()
                    };
                    SendMessageW(h, LVM_SETCOLUMNW, i, &col as *const _ as isize);
                }
            }
            self.headers_dirty = false;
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
        if changed {
            self.fit_columns();
        }
        self.rows = next;
    }
}

pub fn format_table_text(tab: Tab, rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    for (idx, row) in rows.iter().enumerate() {
        if idx > 0 {
            out.push_str("\r\n");
        }
        if tab == Tab::ServiceLog {
            match (
                row.first().map(String::as_str),
                row.get(1).map(String::as_str),
            ) {
                (Some("—"), Some(msg)) => out.push_str(msg),
                (Some(ts), Some(msg)) => {
                    out.push_str(ts);
                    out.push('\t');
                    out.push_str(msg);
                }
                (Some(first), None) => out.push_str(first),
                _ => {}
            }
        } else {
            for (c, cell) in row.iter().enumerate() {
                if c > 0 {
                    out.push('\t');
                }
                out.push_str(cell);
            }
        }
    }
    out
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
            history: json!([
                {"ip":"2001:db8::1","username":"Administrator","at":0,"protocol":"rdp","decision":"counted","seq":42,"record":13716124},
                {"ip":"192.0.2.9","username":"","at":60,"protocol":"ssh","decision":"counted","record":2},
                {"ip":"192.0.2.10","at":120,"protocol":"ftp","decision":"counted","record":3},
                {"ip":"192.168.90.1","at":125,"protocol":"rdp","decision":"exempt","record":4}
            ]),
            service_log: json!([]),
        };
        assert_eq!(rows(Tab::Blocked, &s, "Авто")[0][0], "2001:db8::1");
        assert_eq!(rows(Tab::Deny, &s, "")[0][1], "Бессрочно");
        assert_eq!(rows(Tab::Allow, &s, "toml")[0][0], "192.0.2.5/32");
        let rdp_row = &rows(Tab::History, &s, "rdp")[0];
        assert_eq!(rdp_row[0], "42");
        assert_eq!(rdp_row[1], "2001:db8::1");
        assert_eq!(rdp_row[2], "—");
        assert_eq!(rdp_row[3], "Administrator");
        assert_eq!(rdp_row[4], "01.01.1970 00:00:00");
        assert_eq!(rows(Tab::History, &s, "admin").len(), 1);
        let ssh_row = &rows(Tab::History, &s, "ssh")[0];
        assert_eq!(ssh_row[0], "2");
        assert_eq!(ssh_row[3], "—");
        assert_eq!(rows(Tab::History, &s, "ftp")[0][3], "—");
        assert_eq!(rows(Tab::History, &s, "локальная сеть")[0][6], "Исключение");
        assert_eq!(history_network("::ffff:192.168.90.194", None), "Локальная сеть");
        assert_eq!(history_network("fd12::1", None), "Локальная сеть");
    }

    #[test]
    fn displays_blocked_details_with_protocol_and_expiry() {
        let s = Snapshot {
            status: json!({"mode": "enforce"}),
            blocked: json!({
                "desired": ["198.51.100.10", "203.0.113.5", "203.0.113.6"],
                "details": [
                    {"ip": "198.51.100.10", "country": "US", "source": "auto", "protocol": "rdp", "until": 3600},
                    {"ip": "203.0.113.5", "source": "deny", "protocol": null, "until": null},
                    {"ip": "203.0.113.6", "source": "deny", "protocol": null, "until": 7200}
                ]
            }),
            lists: json!({"deny": {}, "allow": [], "trusted_config": []}),
            history: json!([]),
            service_log: json!([]),
        };
        let all = rows(Tab::Blocked, &s, "");
        assert_eq!(all.len(), 3);
        assert_eq!(
            all[0],
            vec![
                "198.51.100.10",
                "US",
                "Автоматически",
                "01.01.1970 01:00:00",
                "RDP",
                "—"
            ]
        );
        assert_eq!(
            all[1],
            vec!["203.0.113.5", "—", "Чёрный список", "Бессрочно", "—", "—"]
        );
        assert_eq!(
            all[2],
            vec![
                "203.0.113.6",
                "—",
                "Чёрный список",
                "01.01.1970 02:00:00",
                "—",
                "—"
            ]
        );
        assert_eq!(rows(Tab::Blocked, &s, "rdp").len(), 1);
    }

    #[test]
    fn exports_rfc4180_csv_with_bom() {
        let headers = ["IP-адрес", "Источник", "Примечание"];
        let data = vec![
            vec![
                "192.0.2.1".into(),
                "Автоматически (RDP)".into(),
                "plain".into(),
            ],
            vec![
                "198.51.100.9".into(),
                "Чёрный, \"ручной\"".into(),
                "line1\nline2".into(),
            ],
        ];
        let csv = format_csv(&headers, &data);
        assert!(csv.starts_with('\u{FEFF}'));
        assert_eq!(
            csv,
            "\u{FEFF}IP-адрес,Источник,Примечание\r\n192.0.2.1,Автоматически (RDP),plain\r\n198.51.100.9,\"Чёрный, \"\"ручной\"\"\",\"line1\nline2\"\r\n"
        );
    }

    #[test]
    fn sorts_numeric_chronological_and_text_columns() {
        let mut hist = vec![
            vec![
                "100".into(),
                "192.0.2.2".into(),
                "US".into(),
                "root".into(),
                "02.01.2025 10:00:00".into(),
                "SSH".into(),
                "Учтено".into(),
                "—".into(),
            ],
            vec![
                "9".into(),
                "192.0.2.1".into(),
                "DE".into(),
                "Administrator".into(),
                "01.12.2024 09:00:00".into(),
                "RDP".into(),
                "Порог достигнут".into(),
                "01.12.2024 10:00:00".into(),
            ],
            vec![
                "20".into(),
                "192.0.2.3".into(),
                "—".into(),
                "—".into(),
                "01.02.2025 08:00:00".into(),
                "FTP".into(),
                "Разблокирован".into(),
                "Бессрочно".into(),
            ],
        ];

        // Numeric column (№): 9 < 20 < 100 (not lexicographical "100" < "20" < "9")
        sort_rows(Tab::History, &mut hist, 0, true);
        let records_asc: Vec<&str> = hist.iter().map(|r| r[0].as_str()).collect();
        assert_eq!(records_asc, vec!["9", "20", "100"]);

        sort_rows(Tab::History, &mut hist, 0, false);
        let records_desc: Vec<&str> = hist.iter().map(|r| r[0].as_str()).collect();
        assert_eq!(records_desc, vec!["100", "20", "9"]);

        // Chronological date column (Дата): 01.12.2024 < 02.01.2025 < 01.02.2025
        sort_rows(Tab::History, &mut hist, 4, true);
        let dates_asc: Vec<&str> = hist.iter().map(|r| r[4].as_str()).collect();
        assert_eq!(
            dates_asc,
            vec![
                "01.12.2024 09:00:00",
                "02.01.2025 10:00:00",
                "01.02.2025 08:00:00"
            ]
        );

        // Expiry column (До): "—" < timestamp < "Бессрочно"
        sort_rows(Tab::History, &mut hist, 7, true);
        let until_asc: Vec<&str> = hist.iter().map(|r| r[7].as_str()).collect();
        assert_eq!(until_asc, vec!["—", "01.12.2024 10:00:00", "Бессрочно"]);

        // Header sort indicator
        assert_eq!(header_text("IP-адрес", 0, Some(0), true), "IP-адрес ▲");
        assert_eq!(header_text("IP-адрес", 0, Some(0), false), "IP-адрес ▼");
        assert_eq!(header_text("IP-адрес", 0, Some(1), true), "IP-адрес");
    }

    #[test]
    fn formats_utc_and_local_timestamps_and_headers() {
        assert_eq!(format_timestamp(0, false), "01.01.1970 00:00:00");
        assert_eq!(format_timestamp(1_700_000_000, false), "14.11.2023 22:13:20");
        let local = format_timestamp(1_700_000_000, true);
        assert!(parse_display_date(&local).is_some(), "local={local}");
        assert_eq!(columns(Tab::Blocked, false)[1].0, "Страна");
        assert_eq!(columns(Tab::Blocked, false)[3].0, "Дата истечения (UTC)");
        assert_eq!(columns(Tab::Blocked, true)[3].0, "Дата истечения");
        assert_eq!(columns(Tab::History, false)[0].0, "№");
        assert_eq!(columns(Tab::History, true)[0].0, "№");
        assert_eq!(columns(Tab::History, false)[1].0, "IP-адрес");
        assert_eq!(columns(Tab::History, false)[2].0, "Страна / сеть");
        assert_eq!(columns(Tab::History, false)[3].0, "Пользователь");
        assert_eq!(columns(Tab::History, false)[4].0, "Дата (UTC)");
        assert_eq!(columns(Tab::History, true)[4].0, "Дата (местн.)");
        assert_eq!(columns(Tab::History, false)[7].0, "Дата истечения (UTC)");
        assert_eq!(columns(Tab::History, true)[7].0, "Дата истечения");
        assert_eq!(columns(Tab::ServiceLog, false)[0].0, "Время (UTC)");
        assert_eq!(columns(Tab::ServiceLog, true)[0].0, "Время (местн.)");
    }

    #[test]
    fn native_list_applies_expiry_sort_on_entry_and_respects_header_clicks() {
        let snapshot = Snapshot {
            status: json!({"mode":"enforce"}),
            blocked: json!({"details":[
                {"ip":"192.0.2.1","source":"deny","cloud":true,"until":null},
                {"ip":"192.0.2.2","source":"auto","cloud":true,"until":7200},
                {"ip":"192.0.2.3","source":"auto","cloud":true,"until":3600}
            ]}),
            lists: json!({"central_deny":{
                "192.0.2.1":3600,"192.0.2.2":7200,"192.0.2.3":null
            }}),
            history: json!([]), service_log: json!([]),
        };
        // SAFETY: the hidden parent and child are owned by this test thread.
        unsafe {
            let parent = CreateWindowExW(
                0, windows_sys::w!("STATIC"), null(), WS_POPUP, 0, 0, 900, 400,
                null_mut(), null_mut(), null_mut(), null(),
            );
            assert!(!parent.is_null());
            let mut table = Table::new(parent, 1.0);
            assert!(!table.hwnd().is_null());
            table.set_local_time(true);
            table.update(Tab::Blocked, Some(&snapshot), "");
            assert_eq!(table.rows[0][0], "192.0.2.3");
            assert!(table.export_csv().lines().next().unwrap().contains("Дата истечения"));
            table.toggle_sort(3);
            table.update(Tab::Blocked, Some(&snapshot), "");
            assert_eq!(table.rows[0][0], "192.0.2.2");
            assert_eq!(table.rows[2][3], "Бессрочно");
            table.toggle_sort(0);
            table.update(Tab::Blocked, Some(&snapshot), "");
            assert_eq!(table.rows[0][0], "192.0.2.1");
            table.update(Tab::Cloud, Some(&snapshot), "");
            assert_eq!(table.sort_col, Some(2));
            assert_eq!(table.rows[0][0], "192.0.2.1");
            assert_eq!(table.rows[2][2], "Бессрочно");
            let mut text = [0u16; 64];
            let mut column = LVCOLUMNW {
                mask: LVCF_TEXT, pszText: text.as_mut_ptr(),
                cchTextMax: text.len() as i32, ..Default::default()
            };
            assert_ne!(SendMessageW(table.hwnd(), LVM_GETCOLUMNW, 2, &mut column as *mut _ as isize), 0);
            assert_eq!(String::from_utf16_lossy(&text).trim_end_matches('\0'), "Дата истечения ▲");
            table.update(Tab::Blocked, Some(&snapshot), "");
            assert_eq!(table.rows[0][0], "192.0.2.3");
            assert_ne!(DestroyWindow(parent), 0);
        }
    }

    #[test]
    fn block_tabs_sort_by_their_own_deadlines_across_years_and_time_zones() {
        let s = Snapshot {
            status: json!({"mode":"enforce"}),
            blocked: json!({"details":[
                {"ip":"192.0.2.1","source":"deny","cloud":true,"until":null},
                {"ip":"192.0.2.2","source":"auto","cloud":true,"until":1735689600},
                {"ip":"192.0.2.3","source":"auto","cloud":true,"until":1735689599},
                {"ip":"192.0.2.4","source":"auto","until":null}
            ]}),
            lists: json!({"central_deny":{
                "192.0.2.1":1735689600,"192.0.2.2":1735689599,"192.0.2.3":null
            }}),
            history: json!([]), service_log: json!([]),
        };
        assert_eq!(expiry_column(Tab::Blocked), Some(3));
        assert_eq!(expiry_column(Tab::Cloud), Some(2));
        assert_eq!(expiry_column(Tab::History), None);
        for local in [true, false] {
            let ids = |tab, asc| rows_with_tz(tab, &s, "", local, Some(asc))
                .iter().map(|r| r[0].clone()).collect::<Vec<_>>();
            assert_eq!(ids(Tab::Blocked, true), ["192.0.2.3", "192.0.2.2", "192.0.2.1", "192.0.2.4"]);
            assert_eq!(ids(Tab::Cloud, true), ["192.0.2.2", "192.0.2.1", "192.0.2.3"]);
            assert_eq!(ids(Tab::Cloud, false), ["192.0.2.1", "192.0.2.2", "192.0.2.3"]);
        }
    }

    #[test]
    fn overlapping_sources_keep_separate_expiry_and_rule_status() {
        let s = Snapshot {
            status: json!({"mode":"enforce"}),
            blocked: json!({"details":[
                {"ip":"198.51.100.5","source":"deny","until":null,"cloud":true,"applied":true,"origins":[2,3]},
                {"ip":"198.51.100.6","source":"central_deny","until":null,"cloud":true,"applied":false}
            ]}),
            lists: json!({"central_deny":{"198.51.100.5":3600,"198.51.100.6":null}}),
            history: json!([]),
            service_log: json!([]),
        };
        assert_eq!(block_counts(&s), (1, 2));
        let local = rows(Tab::Blocked, &s, "");
        let cloud = rows(Tab::Cloud, &s, "");
        assert_eq!(local[0][3], "Бессрочно");
        assert_eq!(cloud[0][2], "01.01.1970 01:00:00");
        assert_eq!(cloud[0].len(), 4);
        assert!(!cloud[0].join(" ").contains("Клиент"));
        assert_eq!(cloud[0][3], "Применено");
        assert_eq!(cloud[1][3], "Не применено");
        assert_eq!(rows(Tab::Cloud, &s, "100.6").len(), 1);
    }

    #[test]
    fn displays_central_allow_deny_and_blocked_entries() {
        let s = Snapshot {
            status: json!({"mode": "enforce"}),
            blocked: json!({
                "desired": ["198.51.100.77"],
                "details": [
                    {"ip": "198.51.100.77", "source": "central_deny", "protocol": null, "until": null}
                ]
            }),
            lists: json!({
                "allow": ["192.0.2.1"],
                "trusted_config": [],
                "central_allow": ["10.10.0.0/16"],
                "deny": {"203.0.113.1": null},
                "central_deny": {"198.51.100.77": 3600}
            }),
            history: json!([]),
            service_log: json!([]),
        };
        assert!(rows(Tab::Blocked, &s, "").is_empty());
        assert_eq!(block_counts(&s), (0, 1));
        assert_eq!(
            rows(Tab::Cloud, &s, ""),
            vec![vec![
                "198.51.100.77",
                "—",
                "01.01.1970 01:00:00",
                "—"
            ]]
        );
        let allow = rows(Tab::Allow, &s, "");
        assert_eq!(
            allow,
            vec![
                vec!["192.0.2.1", "Белый список"],
                vec!["10.10.0.0/16", SOURCE_CENTRAL],
            ]
        );
        let deny = rows(Tab::Deny, &s, "");
        assert_eq!(
            deny,
            vec![
                vec!["203.0.113.1", "Бессрочно", "Локальный"],
                vec!["198.51.100.77", "01.01.1970 01:00:00", SOURCE_CENTRAL],
            ]
        );
    }

    #[test]
    fn displays_service_log_newest_first_and_parses_timestamps() {
        let s = Snapshot {
            status: json!({"mode": "enforce", "debug": true}),
            blocked: json!({}),
            lists: json!({}),
            history: json!([]),
            service_log: json!([
                "2026-12-17T07:00:00Z service_started mode=enforce",
                "plain line without timestamp",
                "   ",
                "2026-12-17T07:35:42Z [DEBUG] rdp capture started"
            ]),
        };
        let all = rows(Tab::ServiceLog, &s, "");
        assert_eq!(
            all,
            vec![
                vec!["17.12.2026 07:35:42", "[DEBUG] rdp capture started"],
                vec!["—", "plain line without timestamp"],
                vec!["17.12.2026 07:00:00", "service_started mode=enforce"],
            ]
        );

        // Live text search filtering works case-insensitively
        let filtered = rows(Tab::ServiceLog, &s, "debug");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0][1], "[DEBUG] rdp capture started");

        // Local time conversion yields valid display date
        let local_rows = rows_with_tz(Tab::ServiceLog, &s, "", true, None);
        assert!(parse_display_date(&local_rows[0][0]).is_some());
        assert_eq!(local_rows[1][0], "—");

        // Columns and CSV export
        assert_eq!(
            columns(Tab::ServiceLog, false),
            &[("Время (UTC)", 155), ("Событие службы / Отладка", 580)]
        );
        assert_eq!(
            columns(Tab::ServiceLog, true),
            &[("Время (местн.)", 155), ("Событие службы / Отладка", 580)]
        );
        assert_eq!(country_cell(Some("us")), "US");
        assert_eq!(country_cell(None), "—");
    }
}
