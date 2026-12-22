use super::{table, updater};
use serde_json::Value;
use std::ptr::{null, null_mut};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        UI::{
            Controls::{
                TASKDIALOGCONFIG, TDCBF_OK_BUTTON, TDF_ENABLE_HYPERLINKS,
                TDF_POSITION_RELATIVE_TO_WINDOW, TDN_HYPERLINK_CLICKED, TaskDialogIndirect,
            },
            Shell::ShellExecuteW,
            WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK, MessageBoxW, SW_SHOWNORMAL},
        },
    },
    core::w,
};

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn repository() -> String {
    format!("https://github.com/{}", updater::GITHUB_REPO)
}

fn server_info(c: &Value, now: u64, local: bool) -> Option<String> {
    if c["enabled"] != true
        || c["last_error"]
            .as_str()
            .is_some_and(|e| !e.trim().is_empty())
    {
        return None;
    }
    let last = c["last_sync_at"].as_u64()?;
    let ttl = c["sync_secs"]
        .as_u64()
        .unwrap_or(30)
        .saturating_mul(3)
        .max(120);
    if last == 0 || now.checked_sub(last)? > ttl {
        return None;
    }
    let (scheme, rest) = c["url"].as_str()?.trim().split_once("://")?;
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    if !matches!(scheme, "http" | "https")
        || host.is_empty()
        || host
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || "<>&".contains(ch))
    {
        return None;
    }
    let time = table::format_timestamp(last as i64, local);
    let zone = if local {
        "местное время"
    } else {
        "UTC"
    };
    Some(format!(
        "Сервер  {host}\nПоследняя синхронизация  {time} ({zone})"
    ))
}

unsafe extern "system" fn on_notify(hwnd: HWND, msg: u32, _: WPARAM, _: LPARAM, _: isize) -> i32 {
    if msg == TDN_HYPERLINK_CLICKED as u32 {
        // Never open a target supplied by the service.
        unsafe {
            ShellExecuteW(
                hwnd,
                w!("open"),
                wide(&repository()).as_ptr(),
                null(),
                null(),
                SW_SHOWNORMAL,
            );
        }
    }
    0
}

pub(super) fn show(parent: HWND, central: Option<&Value>, local: bool) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let title = format!("RustGuard {}", updater::CURRENT_VERSION);
    let url = repository();
    let server = central
        .and_then(|c| server_info(c, now, local))
        .map(|s| format!("\n\n{s}"))
        .unwrap_or_default();
    let heading = wide(&title);
    let body = wide(&format!(r#"<a href="{url}">{url}</a>{server}"#));
    let config = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: parent,
        dwFlags: TDF_ENABLE_HYPERLINKS | TDF_POSITION_RELATIVE_TO_WINDOW,
        dwCommonButtons: TDCBF_OK_BUTTON,
        pszWindowTitle: w!("О программе"),
        pszMainInstruction: heading.as_ptr(),
        pszContent: body.as_ptr(),
        pfCallback: Some(on_notify),
        cxWidth: 260,
        ..Default::default()
    };
    // The modal dialog borrows both UTF-16 buffers until it returns.
    unsafe {
        if TaskDialogIndirect(&config, null_mut(), null_mut(), null_mut()) < 0 {
            MessageBoxW(
                parent,
                wide(&format!("{title}\n{url}{server}")).as_ptr(),
                w!("О программе"),
                MB_OK | MB_ICONINFORMATION,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_recent_success_shows_server() {
        let now = 1_800_000_000;
        let mut c = json!({"enabled":true, "url":"https://user:secret@host:8443/path?key=hidden",
            "last_sync_at":now-120, "sync_secs":30});
        let text = server_info(&c, now, false).unwrap();
        assert!(text.contains("host:8443") && text.contains("UTC"));
        assert!(!text.contains("secret") && !text.contains("hidden") && !text.contains("/path"));
        assert!(server_info(&c, now + 1, false).is_none());
        c["sync_secs"] = json!(300);
        assert!(server_info(&c, now + 1, false).is_some());
        c["last_error"] = json!("timeout");
        assert!(server_info(&c, now, false).is_none());
        c["last_error"] = Value::Null;
        c["enabled"] = json!(false);
        assert!(server_info(&c, now, false).is_none());
        assert!(server_info(&Value::Null, now, false).is_none());
    }
}
