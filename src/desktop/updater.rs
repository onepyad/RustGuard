use serde_json::Value;
use std::{
    ffi::c_void,
    os::windows::process::CommandExt,
    process::Command,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Networking::WinHttp::*,
    UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_HIDE},
};

pub const GITHUB_REPO: &str = "onepyad/RustGuard";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag: String,
    pub html_url: String,
    pub has_bundle: bool,
    pub has_checksums: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateStatus {
    UpToDate { current: String, latest: String },
    Available { current: String, release: ReleaseInfo },
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Parses `"v0.2.1"`, `"0.2.1"`, or `"v1.0.0-rc1"` into `(major, minor, patch)`.
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let clean = raw
        .trim()
        .trim_start_matches(['v', 'V'])
        .split(['-', '+'])
        .next()?;
    let mut parts = clean.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

/// Returns `true` when `latest_tag` is strictly newer than `current`.
pub fn is_newer_version(current: &str, latest_tag: &str) -> bool {
    match (parse_semver(current), parse_semver(latest_tag)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

/// Parses GitHub `/releases/latest` JSON payload into `ReleaseInfo`.
pub fn parse_release_json(body: &str) -> Result<ReleaseInfo, String> {
    let v: Value =
        serde_json::from_str(body).map_err(|e| format!("Некорректный JSON от GitHub: {e}"))?;
    let tag = v["tag_name"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "В ответе GitHub отсутствует tag_name.".to_owned())?
        .to_owned();
    let html_url = v["html_url"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("https://github.com/{GITHUB_REPO}/releases/tag/{tag}"));
    let has_asset = |name| {
        v["assets"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|a| a["name"].as_str() == Some(name)))
    };
    Ok(ReleaseInfo {
        tag,
        html_url,
        has_bundle: has_asset("RustGuard-win-x64.zip"),
        has_checksums: has_asset("SHA256SUMS.txt"),
    })
}

struct WinHttpHandle(*mut c_void);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn winhttp_get_https(host: &str, path: &str) -> Result<String, String> {
    let ua = wide(&format!("RustGuard-Updater/{CURRENT_VERSION}"));
    let host_w = wide(host);
    let path_w = wide(path);
    let method_w = wide("GET");
    let headers_w = wide("Accept: application/vnd.github+json\r\n");

    unsafe {
        let session = WinHttpOpen(
            ua.as_ptr(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            null(),
            null(),
            0,
        );
        if session.is_null() {
            return Err(format!(
                "WinHttpOpen error: {}",
                std::io::Error::last_os_error()
            ));
        }
        let _session_guard = WinHttpHandle(session);

        // Enforce TLS 1.2 (0x0800) with TLS 1.3 fallback when supported (Win7-11 compatible).
        let mut proto_flags: u32 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        let _ = WinHttpSetOption(
            session,
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            (&mut proto_flags as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );

        let _ = WinHttpSetTimeouts(session, 5_000, 8_000, 8_000, 12_000);

        let connect = WinHttpConnect(session, host_w.as_ptr(), INTERNET_DEFAULT_HTTPS_PORT, 0);
        if connect.is_null() {
            return Err(format!(
                "WinHttpConnect error: {}",
                std::io::Error::last_os_error()
            ));
        }
        let _connect_guard = WinHttpHandle(connect);

        let req = WinHttpOpenRequest(
            connect,
            method_w.as_ptr(),
            path_w.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        );
        if req.is_null() {
            return Err(format!(
                "WinHttpOpenRequest error: {}",
                std::io::Error::last_os_error()
            ));
        }
        let _req_guard = WinHttpHandle(req);

        if WinHttpSendRequest(
            req,
            headers_w.as_ptr(),
            u32::MAX,
            null(),
            0,
            0,
            0,
        ) == 0
        {
            return Err(format!(
                "Не удалось подключиться к GitHub: {}",
                std::io::Error::last_os_error()
            ));
        }

        if WinHttpReceiveResponse(req, null_mut()) == 0 {
            return Err(format!(
                "Нет ответа от GitHub: {}",
                std::io::Error::last_os_error()
            ));
        }

        let mut status_code: u32 = 0;
        let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
        if WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status_code as *mut u32).cast(),
            &mut status_len,
            null_mut(),
        ) == 0
        {
            return Err("Не удалось прочитать HTTP-статус ответа GitHub.".to_owned());
        }
        if status_code != 200 {
            return Err(format!("GitHub API вернул HTTP {status_code}."));
        }

        let mut body = Vec::new();
        loop {
            let mut avail: u32 = 0;
            if WinHttpQueryDataAvailable(req, &mut avail) == 0 {
                return Err(format!(
                    "Ошибка чтения ответа GitHub: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if avail == 0 {
                break;
            }
            let to_read = (avail as usize).min(MAX_RESPONSE_BYTES.saturating_sub(body.len()));
            if to_read == 0 {
                return Err("Ответ GitHub превысил допустимый размер.".to_owned());
            }
            let start = body.len();
            body.resize(start + to_read, 0);
            let mut read: u32 = 0;
            if WinHttpReadData(req, body[start..].as_mut_ptr().cast(), to_read as u32, &mut read)
                == 0
            {
                return Err(format!(
                    "Ошибка загрузки ответа GitHub: {}",
                    std::io::Error::last_os_error()
                ));
            }
            body.truncate(start + read as usize);
            if read == 0 {
                break;
            }
        }
        String::from_utf8(body).map_err(|_| "Ответ GitHub не является корректным UTF-8.".to_owned())
    }
}

/// Checks GitHub Releases (`latest`) for a newer version of RustGuard.
pub fn check_for_updates(current: &str) -> Result<UpdateStatus, String> {
    let path = format!("/repos/{GITHUB_REPO}/releases/latest");
    let raw = winhttp_get_https("api.github.com", &path)?;
    update_status(current, parse_release_json(&raw)?)
}

fn update_status(current: &str, release: ReleaseInfo) -> Result<UpdateStatus, String> {
    let tag = &release.tag;
    if parse_semver(tag).is_none() {
        return Err(format!("Не удалось распознать версию релиза GitHub {tag}."));
    }
    if is_newer_version(current, tag) {
        if !release.has_bundle || !release.has_checksums {
            let missing = if !release.has_bundle {
                "RustGuard-win-x64.zip"
            } else {
                "SHA256SUMS.txt"
            };
            return Err(format!(
                "В релизе {tag} нет файла {missing}. Повторите проверку позже."
            ));
        }
        Ok(UpdateStatus::Available {
            current: current.to_owned(),
            release,
        })
    } else {
        Ok(UpdateStatus::UpToDate {
            current: current.to_owned(),
            latest: release.tag,
        })
    }
}

/// Use the installer delivered with this application. The selected tag stays
/// fixed even if another release appears between the check and the download.
fn installer_args(script: &std::path::Path, tag: &str, tray: bool) -> Result<Vec<String>, String> {
    if tag.len() > 128
        || parse_semver(tag).is_none()
        || !tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
    {
        return Err("Недопустимый тег релиза GitHub.".into());
    }
    let mut args = vec![
        "-NoProfile".into(),
        "-ExecutionPolicy".into(),
        "RemoteSigned".into(),
        "-File".into(),
        script.to_string_lossy().into_owned(),
        "-Repo".into(),
        GITHUB_REPO.into(),
        "-Version".into(),
        tag.into(),
        "-Relaunch".into(),
    ];
    if tray {
        args.push("-Tray".into());
    }
    Ok(args)
}

pub fn launch_update_installer(tag: &str, elevated: bool, silent_tray: bool) -> Result<(), String> {
    let script = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("install-online.ps1");
    if !script.is_file() {
        return Err(
            "Рядом с RustGuard.exe нет install-online.ps1. Распакуйте весь архив обновления."
                .into(),
        );
    }
    let args = installer_args(&script, tag, silent_tray)?;
    let shell = std::path::PathBuf::from(
        std::env::var_os("SystemRoot").ok_or("Не найден системный каталог Windows.")?,
    )
    .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    if elevated {
        let mut cmd = Command::new(&shell);
        cmd.args(&args);
        if silent_tray {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        cmd.spawn()
            .map_err(|e| format!("Не удалось запустить установщик обновления: {e}"))?;
        Ok(())
    } else {
        let verb = wide("runas");
        let file = wide(&shell.to_string_lossy());
        let args_str = args
            .iter()
            .map(|arg| super::service_dlg::quote_win_arg(arg))
            .collect::<Vec<_>>()
            .join(" ");
        let params = wide(&args_str);
        let res = unsafe {
            ShellExecuteW(
                null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                null(),
                if silent_tray { SW_HIDE } else { 1 },
            )
        };
        if (res as isize) > 32 {
            Ok(())
        } else {
            Err("Не удалось запустить обновление от имени администратора (UAC отменён).".to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_compares_semver_tags() {
        assert_eq!(parse_semver("0.1.0"), Some((0, 1, 0)));
        assert_eq!(parse_semver("v0.2.0"), Some((0, 2, 0)));
        assert_eq!(parse_semver("V1.10.3-beta.1"), Some((1, 10, 3)));
        assert_eq!(parse_semver("invalid"), None);

        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(is_newer_version("0.1.0", "v0.1.1"));
        assert!(is_newer_version("0.9.9", "v1.0.0"));
        assert!(!is_newer_version("0.2.0", "v0.2.0"));
        assert!(!is_newer_version("0.2.0", "v0.1.9"));
        assert!(!is_newer_version("0.1.0", "not-a-tag"));
    }

    #[test]
    fn parses_github_release_json_and_bundle_presence() {
        let body = r#"{
            "tag_name": "v0.2.0",
            "html_url": "https://github.com/onepyad/RustGuard/releases/tag/v0.2.0",
            "assets": [
                {"name": "RustGuard-win-x64.zip"},
                {"name": "SHA256SUMS.txt"}
            ]
        }"#;
        let info = parse_release_json(body).unwrap();
        assert_eq!(info.tag, "v0.2.0");
        assert!(info.has_bundle);

        let no_zip = r#"{"tag_name": "v0.2.0", "assets": []}"#;
        let info2 = parse_release_json(no_zip).unwrap();
        assert!(!info2.has_bundle);
    }

    #[test]
    fn missing_assets_are_not_reported_as_up_to_date() {
        let mut info = parse_release_json(r#"{"tag_name":"v0.4.8","assets":[]}"#).unwrap();
        assert!(
            update_status("0.4.7", info.clone())
                .unwrap_err()
                .contains(".zip")
        );
        info.has_bundle = true;
        assert!(
            update_status("0.4.7", info.clone())
                .unwrap_err()
                .contains("SHA256SUMS")
        );
        info.has_checksums = true;
        for version in ["0.4.5", "0.4.7"] {
            assert!(matches!(
                update_status(version, info.clone()),
                Ok(UpdateStatus::Available { .. })
            ));
        }
        assert!(matches!(
            update_status("0.4.8", info),
            Ok(UpdateStatus::UpToDate { .. })
        ));
    }

    #[test]
    fn installed_script_uses_selected_version_and_correct_relaunch_mode() {
        let script = std::path::Path::new(r"C:\Program Files\RustGuard\install-online.ps1");
        assert!(installer_args(script, "v0.2.0; evil", true).is_err());
        let args = installer_args(script, "v0.4.8", true).unwrap();
        assert!(
            args.windows(2)
                .any(|p| p == ["-File", script.to_str().unwrap()])
        );
        assert!(args.windows(2).any(|p| p == ["-Version", "v0.4.8"]));
        assert!(args.iter().any(|a| a == "-Tray"));
        let manual = installer_args(script, "v0.4.8", false).unwrap();
        assert!(manual.iter().any(|a| a == "-Relaunch"));
        assert!(!manual.iter().any(|a| a.is_empty() || a == "-Tray"));
    }
}
