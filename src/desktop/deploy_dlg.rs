use super::dpi;
use std::{
    cell::RefCell,
    ffi::OsString,
    fs,
    io::{BufRead, BufReader, Read},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Controls::{
                Dialogs::{
                    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST,
                    OPENFILENAMEW,
                },
                EM_REPLACESEL, EM_SCROLLCARET, EM_SETCUEBANNER, EM_SETLIMITTEXT, EM_SETSEL,
            },
            Input::KeyboardAndMouse::EnableWindow,
            Shell::ShellExecuteW,
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

const ID_HOST: i32 = 501;
const ID_SSH_PORT: i32 = 502;
const ID_USER: i32 = 503;
const ID_AUTH_PASS: i32 = 504;
const ID_AUTH_KEY: i32 = 505;
const ID_PASSWORD: i32 = 506;
const ID_KEY_PATH: i32 = 507;
const ID_BROWSE_KEY: i32 = 508;
const ID_DEPLOY_DOCKER: i32 = 509;
const ID_DEPLOY_SYSTEMD: i32 = 510;
const ID_WEB_PORT: i32 = 511;
const ID_CONSOLE: i32 = 512;
const ID_START: i32 = 513;
const ID_OPEN_WEB: i32 = 514;
const ID_CONNECT: i32 = 515;

const TIMER_POLL: usize = 1;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const REPO_URL: &str = "https://github.com/onepyad/RustGuard.git";

static ASKPASS_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployOutcome {
    pub server_url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthMode {
    Password,
    KeyFile,
}

#[derive(Debug, Clone)]
pub(crate) struct Form {
    pub host: String,
    pub ssh_port: String,
    pub username: String,
    pub auth_mode: AuthMode,
    pub password: String,
    pub key_path: String,
    pub use_docker: bool,
    pub web_port: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeployConfig {
    pub host: String,
    pub ssh_port: u16,
    pub username: String,
    pub auth_mode: AuthMode,
    pub password: String,
    pub key_path: String,
    pub use_docker: bool,
    pub web_port: u16,
}

impl DeployConfig {
    pub(crate) fn server_url(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("http://[{}]:{}", self.host, self.web_port)
        } else {
            format!("http://{}:{}", self.host, self.web_port)
        }
    }
}

impl Form {
    pub(crate) fn validate(self) -> Result<DeployConfig, String> {
        let host = self.host.trim();
        if host.is_empty()
            || host.len() > 253
            || host.starts_with('-')
            || !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
        {
            return Err(
                "Укажите корректный IP-адрес или хост Linux-сервера (без пробелов и спецсимволов)."
                    .into(),
            );
        }

        let ssh_port = self
            .ssh_port
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p >= 1)
            .ok_or_else(|| "SSH-порт должен быть числом от 1 до 65535.".to_owned())?;

        let web_port = self
            .web_port
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p >= 1)
            .ok_or_else(|| "Порт веб-панели должен быть числом от 1 до 65535.".to_owned())?;

        let username = self.username.trim();
        if username.is_empty()
            || username.len() > 64
            || username.starts_with('-')
            || !username
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(
                "Укажите корректный логин SSH (латинские буквы, цифры и символы . _ -).".into(),
            );
        }

        match self.auth_mode {
            AuthMode::Password => {
                if self.password.is_empty() {
                    return Err("Введите пароль для подключения по SSH.".into());
                }
                if self.password.contains('\r') || self.password.contains('\n') {
                    return Err("Пароль не должен содержать переносы строк.".into());
                }
            }
            AuthMode::KeyFile => {
                let key = self.key_path.trim();
                if key.is_empty() {
                    return Err("Укажите путь к файлу SSH-ключа (.pem / id_ed25519).".into());
                }
                if !Path::new(key).is_file() {
                    return Err(format!("Файл SSH-ключа не найден: {key}"));
                }
            }
        }

        Ok(DeployConfig {
            host: host.to_owned(),
            ssh_port,
            username: username.to_owned(),
            auth_mode: self.auth_mode,
            password: self.password,
            key_path: self.key_path.trim().to_owned(),
            use_docker: self.use_docker,
            web_port,
        })
    }
}

pub(crate) fn build_remote_deploy_script(
    use_docker: bool,
    web_port: u16,
    sudo_password: Option<&str>,
) -> String {
    let mut script = String::new();
    script.push_str("set -euo pipefail\n");
    if let Some(pw) = sudo_password
        && !pw.is_empty()
    {
        let pw_b64 = base64_encode(pw.as_bytes());
        script.push_str(&format!("RG_SUDO_PASS_B64='{pw_b64}'\n"));
    } else {
        script.push_str("RG_SUDO_PASS_B64=''\n");
    }
    script.push_str(
        "run_root() {\n\
         \x20 if [ \"$(id -u)\" -eq 0 ]; then\n\
         \x20   \"$@\"\n\
         \x20 elif ! command -v sudo >/dev/null 2>&1; then\n\
         \x20   echo \"Ошибка: требуются права root, но sudo не установлен.\" >&2\n\
         \x20   return 1\n\
         \x20 elif sudo -n true 2>/dev/null; then\n\
         \x20   sudo \"$@\"\n\
         \x20 elif [ -n \"$RG_SUDO_PASS_B64\" ]; then\n\
         \x20   printf '%s\\n' \"$(printf '%s' \"$RG_SUDO_PASS_B64\" | base64 -d)\" | sudo -S -p '' \"$@\"\n\
         \x20 else\n\
         \x20   echo \"Ошибка: пользователю $(whoami) требуются права root (войдите под root, по паролю или настройте NOPASSWD в sudoers).\" >&2\n\
         \x20   return 1\n\
         \x20 fi\n\
         }\n",
    );
    script.push_str(
        "if [ \"$(id -u)\" -ne 0 ]; then\n\
         \x20 run_root true || { echo \"Ошибка: не удалось получить права sudo.\" >&2; exit 1; }\n\
         fi\n",
    );
    script.push_str("echo \"=== [1/4] Проверка зависимостей (git, curl) ===\"\n");
    script.push_str(
        "if ! command -v git >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then\n\
         \x20 if command -v apt-get >/dev/null 2>&1; then\n\
         \x20   run_root apt-get update -y && run_root apt-get install -y git curl ca-certificates\n\
         \x20 elif command -v dnf >/dev/null 2>&1; then\n\
         \x20   run_root dnf install -y git curl ca-certificates\n\
         \x20 elif command -v yum >/dev/null 2>&1; then\n\
         \x20   run_root yum install -y git curl ca-certificates\n\
         \x20 elif command -v apk >/dev/null 2>&1; then\n\
         \x20   run_root apk add --no-cache git curl ca-certificates bash\n\
         \x20 else\n\
         \x20   echo \"Ошибка: не найден поддерживаемый пакетный менеджер для установки git/curl.\" >&2\n\
         \x20   exit 1\n\
         \x20 fi\n\
         fi\n",
    );
    script.push_str("echo \"=== [2/4] Загрузка репозитория RustGuard в /opt/rustguard ===\"\n");
    script.push_str(&format!(
        "if [ -d /opt/rustguard/.git ]; then\n\
         \x20 run_root git -C /opt/rustguard checkout -- server/deploy/docker-compose.yml 2>/dev/null || true\n\
         \x20 run_root git -C /opt/rustguard pull --ff-only\n\
         else\n\
         \x20 run_root rm -rf /opt/rustguard\n\
         \x20 run_root git clone {REPO_URL} /opt/rustguard\n\
         fi\n"
    ));

    if use_docker {
        script.push_str("echo \"=== [3/4] Установка Docker и запуск Docker Compose ===\"\n");
        script.push_str(
            "if ! command -v docker >/dev/null 2>&1; then\n\
             \x20 curl -fsSL https://get.docker.com -o /tmp/get-docker.sh\n\
             \x20 run_root sh /tmp/get-docker.sh\n\
             \x20 rm -f /tmp/get-docker.sh\n\
             \x20 if command -v systemctl >/dev/null 2>&1; then run_root systemctl enable --now docker || true; fi\n\
             fi\n",
        );
        script.push_str(&format!(
            "COMPOSE_FILE=/opt/rustguard/server/deploy/docker-compose.yml\n\
             run_root sed -i -E 's#\"[0-9a-zA-Z.:]*:[0-9]+:(8080|8443)\"#\"{web_port}:8080\"#g' \"$COMPOSE_FILE\"\n\
             run_root sed -i -E 's#\"[0-9]+:(8080|8443)\"#\"{web_port}:8080\"#g' \"$COMPOSE_FILE\"\n\
             run_root sed -i -E 's#RUSTGUARD_LISTEN:[[:space:]]*\"[^\"]+\"#RUSTGUARD_LISTEN: \"0.0.0.0:8080\"#g' \"$COMPOSE_FILE\"\n\
             cd /opt/rustguard/server/deploy && run_root docker compose up -d --build\n\
             echo \"=== [4/4] Проверка состояния контейнеров и логов входа ===\"\n\
             run_root docker compose ps\n\
             sleep 2\n\
             run_root docker compose logs --tail=20 rustguard-server || true\n\
             SERVER_IP=\"$(hostname -I 2>/dev/null | awk '{{print $1}}' || echo localhost)\"\n\
             echo \"Веб-панель RustGuard: http://${{SERVER_IP}}:{web_port}\"\n"
        ));
    } else {
        script.push_str("echo \"=== [3/4] Установка службы systemd (install-linux.sh) ===\"\n");
        script.push_str(&format!(
            "run_root env RUSTGUARD_LISTEN=\"0.0.0.0:{web_port}\" bash /opt/rustguard/server/deploy/install-linux.sh\n\
             if [ -f /etc/rustguard/server.env ]; then\n\
             \x20 run_root sed -i -E 's|^#?[[:space:]]*RUSTGUARD_LISTEN=.*|RUSTGUARD_LISTEN=0.0.0.0:{web_port}|' /etc/rustguard/server.env\n\
             \x20 run_root systemctl restart rustguard-server\n\
             fi\n\
             echo \"=== [4/4] Проверка состояния службы systemd и логов входа ===\"\n\
             run_root systemctl status rustguard-server --no-pager || true\n\
             run_root journalctl -u rustguard-server -n 20 --no-pager || true\n\
             SERVER_IP=\"$(hostname -I 2>/dev/null | awk '{{print $1}}' || echo localhost)\"\n\
             echo \"Веб-панель RustGuard: http://${{SERVER_IP}}:{web_port}\"\n"
        ));
    }

    script
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn find_on_path(exe_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    // Also check standard Windows OpenSSH location when PATH is trimmed.
    if exe_name.eq_ignore_ascii_case("ssh.exe")
        && let Some(sys_root) = std::env::var_os("SystemRoot")
    {
        let fallback = PathBuf::from(sys_root)
            .join("System32")
            .join("OpenSSH")
            .join("ssh.exe");
        if fallback.is_file() {
            return Some(fallback);
        }
    }
    None
}

fn escape_cmd_echo(secret: &str) -> String {
    let mut out = String::with_capacity(secret.len() * 2);
    for ch in secret.chars() {
        match ch {
            '%' => out.push_str("%%"),
            '^' | '&' | '|' | '<' | '>' | '(' | ')' | '!' => {
                out.push('^');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn create_askpass_script(password: &str) -> Result<TempFileGuard, String> {
    let pid = std::process::id();
    let seq = ASKPASS_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("rg-askpass-{pid}-{seq}.cmd"));
    let escaped = escape_cmd_echo(password);
    let content = format!("@echo off\r\necho({escaped}\r\n");
    fs::write(&path, content)
        .map_err(|e| format!("Не удалось создать временный скрипт askpass: {e}"))?;
    Ok(TempFileGuard(path))
}

enum DeployEvent {
    Line(String),
    Finished { ok: bool, server_url: String },
}

fn stream_pipe<R: Read + Send + 'static>(
    reader: R,
    prefix: &'static str,
    tx: mpsc::Sender<DeployEvent>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut buf = BufReader::new(reader);
        let mut raw = Vec::new();
        loop {
            raw.clear();
            match buf.read_until(b'\n', &mut raw) {
                Ok(0) => break,
                Ok(_) => {
                    let line = String::from_utf8_lossy(&raw)
                        .trim_end_matches(['\r', '\n'])
                        .to_owned();
                    let msg = if prefix.is_empty() {
                        line
                    } else {
                        format!("{prefix}{line}")
                    };
                    if tx.send(DeployEvent::Line(msg)).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    })
}

fn run_ssh_deploy(cfg: DeployConfig, tx: mpsc::Sender<DeployEvent>) {
    let server_url = cfg.server_url();
    let send_line = |s: String| {
        let _ = tx.send(DeployEvent::Line(s));
    };

    let ssh_exe = find_on_path("ssh.exe");
    let plink_exe = find_on_path("plink.exe");

    let sudo_pw = (cfg.auth_mode == AuthMode::Password && !cfg.password.is_empty())
        .then_some(cfg.password.as_str());
    let script = build_remote_deploy_script(cfg.use_docker, cfg.web_port, sudo_pw);
    let encoded = base64_encode(script.as_bytes());
    let remote_cmd = format!("printf '%s' '{encoded}' | base64 -d | bash");
    let target = format!("{}@{}", cfg.username, cfg.host);

    let mut _askpass_guard: Option<TempFileGuard> = None;
    let mut cmd: Command;

    match cfg.auth_mode {
        AuthMode::KeyFile => {
            if let Some(ssh) = ssh_exe {
                send_line(format!(
                    "Используется OpenSSH ({}) с ключом: {}",
                    ssh.display(),
                    cfg.key_path
                ));
                cmd = Command::new(ssh);
                cmd.args([
                    "-tt",
                    "-o",
                    "StrictHostKeyChecking=accept-new",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "ConnectTimeout=15",
                    "-p",
                    &cfg.ssh_port.to_string(),
                    "-i",
                    &cfg.key_path,
                    &target,
                    &remote_cmd,
                ]);
            } else if let Some(plink) = plink_exe {
                send_line(format!(
                    "Используется PuTTY plink ({}) с ключом: {}",
                    plink.display(),
                    cfg.key_path
                ));
                cmd = Command::new(plink);
                cmd.args([
                    "-ssh",
                    "-batch",
                    "-P",
                    &cfg.ssh_port.to_string(),
                    "-i",
                    &cfg.key_path,
                    &target,
                    &remote_cmd,
                ]);
            } else {
                send_line(
                    "Ошибка: не найден клиент ssh.exe (OpenSSH) или plink.exe (PuTTY) в PATH."
                        .into(),
                );
                let _ = tx.send(DeployEvent::Finished {
                    ok: false,
                    server_url,
                });
                return;
            }
        }
        AuthMode::Password => {
            if let Some(plink) = plink_exe {
                send_line(format!(
                    "Используется PuTTY plink ({}) (аутентификация по паролю).",
                    plink.display()
                ));
                cmd = Command::new(plink);
                cmd.args([
                    "-ssh",
                    "-batch",
                    "-P",
                    &cfg.ssh_port.to_string(),
                    "-pw",
                    &cfg.password,
                    &target,
                    &remote_cmd,
                ]);
            } else if let Some(ssh) = ssh_exe {
                send_line(format!(
                    "Используется OpenSSH ({}) с SSH_ASKPASS (аутентификация по паролю).",
                    ssh.display()
                ));
                match create_askpass_script(&cfg.password) {
                    Ok(guard) => {
                        let askpass_path: OsString = guard.0.as_os_str().to_owned();
                        _askpass_guard = Some(guard);
                        cmd = Command::new(ssh);
                        cmd.args([
                            "-tt",
                            "-o",
                            "StrictHostKeyChecking=accept-new",
                            "-o",
                            "ConnectTimeout=15",
                            "-o",
                            "PreferredAuthentications=password,keyboard-interactive",
                            "-o",
                            "PubkeyAuthentication=no",
                            "-p",
                            &cfg.ssh_port.to_string(),
                            &target,
                            &remote_cmd,
                        ]);
                        cmd.env("SSH_ASKPASS", askpass_path);
                        cmd.env("SSH_ASKPASS_REQUIRE", "force");
                        cmd.env("DISPLAY", "1");
                    }
                    Err(err) => {
                        send_line(format!("Ошибка: {err}"));
                        let _ = tx.send(DeployEvent::Finished {
                            ok: false,
                            server_url,
                        });
                        return;
                    }
                }
            } else {
                send_line(
                    "Ошибка: не найден клиент ssh.exe (OpenSSH) или plink.exe (PuTTY) в PATH."
                        .into(),
                );
                let _ = tx.send(DeployEvent::Finished {
                    ok: false,
                    server_url,
                });
                return;
            }
        }
    }

    cmd.creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    send_line(format!(
        "Подключение к {}@{}:{} (режим: {}, веб-порт: {})...",
        cfg.username,
        cfg.host,
        cfg.ssh_port,
        if cfg.use_docker {
            "Docker Compose"
        } else {
            "systemd"
        },
        cfg.web_port
    ));

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            drop(_askpass_guard);
            send_line(format!("Ошибка запуска SSH-клиента: {e}"));
            let _ = tx.send(DeployEvent::Finished {
                ok: false,
                server_url,
            });
            return;
        }
    };

    let out_handle = child
        .stdout
        .take()
        .map(|out| stream_pipe(out, "", tx.clone()));
    let err_handle = child
        .stderr
        .take()
        .map(|err| stream_pipe(err, "", tx.clone()));

    let status = child.wait();
    drop(_askpass_guard);

    if let Some(h) = out_handle {
        let _ = h.join();
    }
    if let Some(h) = err_handle {
        let _ = h.join();
    }

    match status {
        Ok(st) if st.success() => {
            send_line(String::new());
            send_line(format!(
                "=== Развёртывание успешно завершено! Веб-панель: {server_url} ==="
            ));
            let _ = tx.send(DeployEvent::Finished {
                ok: true,
                server_url,
            });
        }
        Ok(st) => {
            let code = st
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "неизвестен".into());
            send_line(String::new());
            send_line(format!("=== Ошибка развёртывания (код выхода SSH: {code}) ==="));
            let _ = tx.send(DeployEvent::Finished {
                ok: false,
                server_url,
            });
        }
        Err(e) => {
            send_line(format!("Ошибка ожидания процесса SSH: {e}"));
            let _ = tx.send(DeployEvent::Finished {
                ok: false,
                server_url,
            });
        }
    }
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

fn append_console(h: HWND, text: &str) {
    if text.is_empty() {
        return;
    }
    unsafe {
        let edit = GetDlgItem(h, ID_CONSOLE);
        if edit.is_null() {
            return;
        }
        let len = GetWindowTextLengthW(edit).max(0) as usize;
        SendMessageW(edit, EM_SETSEL, len, len as isize);
        let wtext = wide(text);
        SendMessageW(edit, EM_REPLACESEL, 0, wtext.as_ptr() as isize);
        SendMessageW(edit, EM_SCROLLCARET, 0, 0);
    }
}

fn sync_auth_controls(h: HWND, running: bool) {
    unsafe {
        let pass_mode = SendDlgItemMessageW(h, ID_AUTH_PASS, BM_GETCHECK, 0, 0) == 1;
        EnableWindow(GetDlgItem(h, ID_PASSWORD), i32::from(!running && pass_mode));
        EnableWindow(
            GetDlgItem(h, ID_KEY_PATH),
            i32::from(!running && !pass_mode),
        );
        EnableWindow(
            GetDlgItem(h, ID_BROWSE_KEY),
            i32::from(!running && !pass_mode),
        );
    }
}

fn set_inputs_enabled(h: HWND, enabled: bool) {
    unsafe {
        for id in [
            ID_HOST,
            ID_SSH_PORT,
            ID_USER,
            ID_AUTH_PASS,
            ID_AUTH_KEY,
            ID_DEPLOY_DOCKER,
            ID_DEPLOY_SYSTEMD,
            ID_WEB_PORT,
            ID_START,
        ] {
            EnableWindow(GetDlgItem(h, id), i32::from(enabled));
        }
        sync_auth_controls(h, !enabled);
    }
}

fn browse_key_file(h: HWND) {
    unsafe {
        let mut file_buf = vec![0u16; 1024];
        let filter: Vec<u16> =
            "SSH-ключи (*.pem;*.key;*.ppk;id_*)\0*.pem;*.key;*.ppk;id_*\0Все файлы (*.*)\0*.*\0\0"
                .encode_utf16()
                .collect();
        let title = wide("Выберите файл SSH-ключа");
        let mut ofn: OPENFILENAMEW = std::mem::zeroed();
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = h;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = file_buf.as_mut_ptr();
        ofn.nMaxFile = file_buf.len() as u32;
        ofn.lpstrTitle = title.as_ptr();
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if GetOpenFileNameW(&mut ofn) != 0 {
            let end = file_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(file_buf.len());
            let selected = String::from_utf16_lossy(&file_buf[..end]);
            SetDlgItemTextW(h, ID_KEY_PATH, wide(&selected).as_ptr());
        }
    }
}

struct DialogState {
    running: bool,
    rx: Option<mpsc::Receiver<DeployEvent>>,
    server_url: Option<String>,
    outcome: Option<DeployOutcome>,
}

struct Context {
    font: HFONT,
    mono_font: HFONT,
    state: RefCell<DialogState>,
}

fn init(h: HWND, c: &Context) {
    unsafe {
        let px = |n: i32| (n * dpi::window_dpi(h) as i32 + 48) / 96;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: px(680),
            bottom: px(606),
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
        SetWindowTextW(h, w!("RustGuard — Развёртывание центрального сервера на Linux"));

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

        // Section 1: SSH Connection
        control(
            0,
            w!("BUTTON"),
            "Подключение к Linux-серверу по SSH",
            14,
            10,
            652,
            174,
            0,
            BS_GROUPBOX as u32,
        );

        control(
            0,
            w!("STATIC"),
            "IP / хост Linux-сервера:",
            26,
            30,
            320,
            18,
            0,
            0,
        );
        control(0, w!("STATIC"), "SSH-порт:", 358, 30, 96, 18, 0, 0);
        control(0, w!("STATIC"), "Логин:", 466, 30, 186, 18, 0, 0);

        let host_edit = control(
            ID_HOST,
            w!("EDIT"),
            "",
            26,
            50,
            320,
            24,
            WS_EX_CLIENTEDGE,
            ES_AUTOHSCROLL as u32 | WS_TABSTOP,
        );
        SendMessageW(
            host_edit,
            EM_SETCUEBANNER,
            0,
            wide("Например: 203.0.113.10 или guard.example.com").as_ptr() as isize,
        );
        control(
            ID_SSH_PORT,
            w!("EDIT"),
            "22",
            358,
            50,
            96,
            24,
            WS_EX_CLIENTEDGE,
            (ES_NUMBER | ES_AUTOHSCROLL) as u32 | WS_TABSTOP,
        );
        control(
            ID_USER,
            w!("EDIT"),
            "root",
            466,
            50,
            186,
            24,
            WS_EX_CLIENTEDGE,
            ES_AUTOHSCROLL as u32 | WS_TABSTOP,
        );

        control(0, w!("STATIC"), "Аутентификация:", 26, 86, 120, 20, 0, 0);
        control(
            ID_AUTH_PASS,
            w!("BUTTON"),
            "Пароль",
            152,
            84,
            110,
            22,
            0,
            BS_AUTORADIOBUTTON as u32 | WS_GROUP | WS_TABSTOP,
        );
        control(
            ID_AUTH_KEY,
            w!("BUTTON"),
            "SSH-ключ / сертификат",
            270,
            84,
            220,
            22,
            0,
            BS_AUTORADIOBUTTON as u32 | WS_TABSTOP,
        );
        SendDlgItemMessageW(h, ID_AUTH_PASS, BM_SETCHECK, 1, 0);

        control(0, w!("STATIC"), "Пароль:", 26, 117, 120, 20, 0, 0);
        let pass_edit = control(
            ID_PASSWORD,
            w!("EDIT"),
            "",
            152,
            114,
            500,
            24,
            WS_EX_CLIENTEDGE,
            (ES_PASSWORD | ES_AUTOHSCROLL) as u32 | WS_TABSTOP,
        );
        SendMessageW(
            pass_edit,
            EM_SETCUEBANNER,
            0,
            wide("Пароль пользователя SSH").as_ptr() as isize,
        );

        control(
            0,
            w!("STATIC"),
            "Файл ключа (.pem / id_ed25519):",
            26,
            149,
            210,
            20,
            0,
            0,
        );
        let key_edit = control(
            ID_KEY_PATH,
            w!("EDIT"),
            "",
            240,
            146,
            318,
            24,
            WS_EX_CLIENTEDGE,
            ES_AUTOHSCROLL as u32 | WS_TABSTOP,
        );
        SendMessageW(
            key_edit,
            EM_SETCUEBANNER,
            0,
            wide(r"C:\Users\Admin\.ssh\id_ed25519").as_ptr() as isize,
        );
        control(
            ID_BROWSE_KEY,
            w!("BUTTON"),
            "Обзор…",
            566,
            145,
            86,
            26,
            0,
            WS_TABSTOP,
        );

        // Section 2: Deployment Method
        control(
            0,
            w!("BUTTON"),
            "Способ развёртывания",
            14,
            192,
            652,
            84,
            0,
            BS_GROUPBOX as u32,
        );
        control(
            ID_DEPLOY_DOCKER,
            w!("BUTTON"),
            "Docker Compose (рекомендуется)",
            26,
            214,
            270,
            22,
            0,
            BS_AUTORADIOBUTTON as u32 | WS_GROUP | WS_TABSTOP,
        );
        control(
            ID_DEPLOY_SYSTEMD,
            w!("BUTTON"),
            "Служба systemd (install-linux.sh)",
            310,
            214,
            320,
            22,
            0,
            BS_AUTORADIOBUTTON as u32 | WS_TABSTOP,
        );
        SendDlgItemMessageW(h, ID_DEPLOY_DOCKER, BM_SETCHECK, 1, 0);

        control(0, w!("STATIC"), "Порт веб-панели:", 26, 246, 124, 20, 0, 0);
        control(
            ID_WEB_PORT,
            w!("EDIT"),
            "8443",
            152,
            243,
            96,
            24,
            WS_EX_CLIENTEDGE,
            (ES_NUMBER | ES_AUTOHSCROLL) as u32 | WS_TABSTOP,
        );
        control(
            0,
            w!("STATIC"),
            "Веб-панель будет доступна по адресу http://<хост>:<порт>",
            262,
            246,
            390,
            20,
            0,
            0,
        );

        // Section 3: Live Console
        control(
            0,
            w!("STATIC"),
            "Консоль развёртывания:",
            16,
            286,
            648,
            18,
            0,
            0,
        );
        let console = control(
            ID_CONSOLE,
            w!("EDIT"),
            "Готово к развёртыванию. Заполните параметры SSH и нажмите «Развернуть сервер».\r\n",
            16,
            308,
            648,
            242,
            WS_EX_CLIENTEDGE,
            (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32 | WS_VSCROLL | WS_TABSTOP,
        );
        if !c.mono_font.is_null() {
            SendMessageW(console, WM_SETFONT, c.mono_font as usize, 1);
        }
        SendMessageW(console, EM_SETLIMITTEXT, 512 * 1024, 0);

        // Bottom Buttons
        control(
            ID_START,
            w!("BUTTON"),
            "Развернуть сервер",
            16,
            562,
            164,
            30,
            0,
            BS_DEFPUSHBUTTON as u32 | WS_TABSTOP,
        );
        let open_btn = control(
            ID_OPEN_WEB,
            w!("BUTTON"),
            "Открыть веб-панель",
            188,
            562,
            164,
            30,
            0,
            WS_TABSTOP,
        );
        EnableWindow(open_btn, 0);

        let connect_btn = control(
            ID_CONNECT,
            w!("BUTTON"),
            "Подключить к серверу",
            360,
            562,
            180,
            30,
            0,
            WS_TABSTOP,
        );
        EnableWindow(connect_btn, 0);

        control(
            IDCANCEL,
            w!("BUTTON"),
            "Закрыть",
            548,
            562,
            116,
            30,
            0,
            WS_TABSTOP,
        );

        sync_auth_controls(h, false);
    }
}

fn poll_console(h: HWND, c: &Context) {
    let mut batch = String::new();
    let mut finished: Option<(bool, String)> = None;
    let mut disconnected = false;

    {
        let state = c.state.borrow();
        if let Some(ref rx) = state.rx {
            loop {
                match rx.try_recv() {
                    Ok(DeployEvent::Line(line)) => {
                        batch.push_str(&line);
                        batch.push_str("\r\n");
                    }
                    Ok(DeployEvent::Finished { ok, server_url }) => {
                        finished = Some((ok, server_url));
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
    }

    if !batch.is_empty() {
        append_console(h, &batch);
    }

    if finished.is_some() || disconnected {
        unsafe {
            KillTimer(h, TIMER_POLL);
        }
        let mut state = c.state.borrow_mut();
        state.running = false;
        state.rx = None;
        if let Some((ok, server_url)) = finished
            && ok
        {
            state.server_url = Some(server_url);
            unsafe {
                EnableWindow(GetDlgItem(h, ID_OPEN_WEB), 1);
                EnableWindow(GetDlgItem(h, ID_CONNECT), 1);
            }
        }
        drop(state);
        set_inputs_enabled(h, true);
    }
}

fn try_close(h: HWND, c: &Context) {
    let running = c.state.borrow().running;
    if running {
        let answer = unsafe {
            MessageBoxW(
                h,
                w!("Развёртывание ещё выполняется. Закрыть окно?"),
                w!("RustGuard — Развёртывание"),
                MB_YESNO | MB_ICONQUESTION,
            )
        };
        if answer != IDYES {
            return;
        }
    }
    unsafe {
        KillTimer(h, TIMER_POLL);
        EndDialog(h, 0);
    }
}

extern "system" fn dialog(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    // SAFETY: Context lives on the caller's stack for the entire modal dialog lifetime.
    unsafe {
        if msg == WM_INITDIALOG {
            SetWindowLongPtrW(h, GWLP_USERDATA, lp);
            init(h, &*(lp as *const Context));
            return 1;
        }
        let ptr = GetWindowLongPtrW(h, GWLP_USERDATA) as *const Context;
        if ptr.is_null() {
            return 0;
        }
        let c = &*ptr;

        if msg == WM_TIMER && wp == TIMER_POLL {
            poll_console(h, c);
            return 1;
        }
        if msg == WM_CLOSE {
            try_close(h, c);
            return 1;
        }
        if msg == WM_DESTROY {
            KillTimer(h, TIMER_POLL);
            return 0;
        }
        if msg != WM_COMMAND {
            return 0;
        }

        match (wp & 0xffff) as i32 {
            IDCANCEL => {
                try_close(h, c);
            }
            ID_AUTH_PASS | ID_AUTH_KEY => {
                let running = c.state.borrow().running;
                sync_auth_controls(h, running);
            }
            ID_BROWSE_KEY => {
                browse_key_file(h);
            }
            ID_START => {
                if c.state.borrow().running {
                    return 1;
                }
                let auth_mode =
                    if SendDlgItemMessageW(h, ID_AUTH_KEY, BM_GETCHECK, 0, 0) == 1 {
                        AuthMode::KeyFile
                    } else {
                        AuthMode::Password
                    };
                let form = Form {
                    host: read_dlg_text(h, ID_HOST),
                    ssh_port: read_dlg_text(h, ID_SSH_PORT),
                    username: read_dlg_text(h, ID_USER),
                    auth_mode,
                    password: read_dlg_text(h, ID_PASSWORD),
                    key_path: read_dlg_text(h, ID_KEY_PATH),
                    use_docker: SendDlgItemMessageW(h, ID_DEPLOY_DOCKER, BM_GETCHECK, 0, 0) == 1,
                    web_port: read_dlg_text(h, ID_WEB_PORT),
                };
                match form.validate() {
                    Ok(cfg) => {
                        SetDlgItemTextW(h, ID_CONSOLE, w!(""));
                        EnableWindow(GetDlgItem(h, ID_OPEN_WEB), 0);
                        EnableWindow(GetDlgItem(h, ID_CONNECT), 0);
                        set_inputs_enabled(h, false);

                        let (tx, rx) = mpsc::channel();
                        {
                            let mut state = c.state.borrow_mut();
                            state.running = true;
                            state.rx = Some(rx);
                            state.server_url = None;
                        }
                        thread::spawn(move || run_ssh_deploy(cfg, tx));
                        SetTimer(h, TIMER_POLL, 100, None);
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
            ID_OPEN_WEB => {
                if let Some(url) = c.state.borrow().server_url.clone() {
                    ShellExecuteW(
                        h,
                        w!("open"),
                        wide(&url).as_ptr(),
                        null(),
                        null(),
                        SW_SHOWNORMAL,
                    );
                }
            }
            ID_CONNECT => {
                if let Some(url) = c.state.borrow().server_url.clone() {
                    c.state.borrow_mut().outcome = Some(DeployOutcome { server_url: url });
                    KillTimer(h, TIMER_POLL);
                    EndDialog(h, 1);
                }
            }
            _ => return 0,
        }
        1
    }
}

pub fn show(parent: HWND) -> Option<DeployOutcome> {
    let mut template = [0u32; 8];
    template[0] = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32;
    unsafe {
        let dpi = dpi::window_dpi(parent);
        let font = CreateFontW(
            -(((14 * dpi + 48) / 96) as i32),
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
        let mono_font = CreateFontW(
            -(((13 * dpi + 48) / 96) as i32),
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
            (FIXED_PITCH as u32) | (FF_MODERN as u32),
            w!("Consolas"),
        );
        let ctx = Context {
            font,
            mono_font,
            state: RefCell::new(DialogState {
                running: false,
                rx: None,
                server_url: None,
                outcome: None,
            }),
        };
        let code = DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            template.as_ptr().cast(),
            parent,
            Some(dialog),
            &ctx as *const _ as isize,
        );
        DeleteObject(font);
        DeleteObject(mono_font);
        if code == -1 {
            MessageBoxW(
                parent,
                w!("Не удалось открыть окно развёртывания сервера."),
                w!("RustGuard"),
                MB_ICONERROR,
            );
        }
        ctx.state.into_inner().outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_password_form() -> Form {
        Form {
            host: "192.168.10.50".into(),
            ssh_port: "22".into(),
            username: "root".into(),
            auth_mode: AuthMode::Password,
            password: "s3cr3t-password!".into(),
            key_path: String::new(),
            use_docker: true,
            web_port: "8443".into(),
        }
    }

    #[test]
    fn validates_valid_password_and_key_forms() {
        let cfg = valid_password_form().validate().unwrap();
        assert_eq!(cfg.host, "192.168.10.50");
        assert_eq!(cfg.ssh_port, 22);
        assert_eq!(cfg.username, "root");
        assert_eq!(cfg.auth_mode, AuthMode::Password);
        assert_eq!(cfg.web_port, 8443);
        assert_eq!(cfg.server_url(), "http://192.168.10.50:8443");

        // Key auth with an existing file succeeds.
        let key_file = std::env::temp_dir().join(format!(
            "rg-test-key-{}.pem",
            std::process::id()
        ));
        fs::write(&key_file, "dummy-key").unwrap();
        let mut key_form = valid_password_form();
        key_form.auth_mode = AuthMode::KeyFile;
        key_form.password.clear();
        key_form.key_path = key_file.to_string_lossy().into_owned();
        let key_cfg = key_form.validate().unwrap();
        assert_eq!(key_cfg.auth_mode, AuthMode::KeyFile);
        let _ = fs::remove_file(&key_file);

        // Missing key file fails.
        let mut missing_key = valid_password_form();
        missing_key.auth_mode = AuthMode::KeyFile;
        missing_key.key_path = r"C:\nonexistent\path\id_ed25519".into();
        assert!(missing_key.validate().is_err());

        // Empty password fails in password mode.
        let mut empty_pass = valid_password_form();
        empty_pass.password.clear();
        assert!(empty_pass.validate().is_err());
    }

    #[test]
    fn rejects_invalid_hosts_ports_and_usernames() {
        for bad_host in [
            "",
            "   ",
            "host name",
            "10.0.0.1;rm -rf /",
            "10.0.0.1|cat",
            "$(whoami)",
            "-oProxyCommand=calc",
            "host/path",
        ] {
            let mut f = valid_password_form();
            f.host = bad_host.into();
            assert!(f.validate().is_err(), "expected error for host={bad_host:?}");
        }

        for bad_port in ["", "0", "65536", "-1", "abc"] {
            let mut f = valid_password_form();
            f.ssh_port = bad_port.into();
            assert!(
                f.validate().is_err(),
                "expected error for ssh_port={bad_port:?}"
            );

            let mut f2 = valid_password_form();
            f2.web_port = bad_port.into();
            assert!(
                f2.validate().is_err(),
                "expected error for web_port={bad_port:?}"
            );
        }

        for bad_user in ["", " ", "root;id", "user name", "-root", "a/b", "root$1"] {
            let mut f = valid_password_form();
            f.username = bad_user.into();
            assert!(
                f.validate().is_err(),
                "expected error for username={bad_user:?}"
            );
        }
    }

    #[test]
    fn builds_docker_and_systemd_deploy_scripts() {
        let docker_script = build_remote_deploy_script(true, 8443, Some("s3cr3t"));
        assert!(docker_script.contains("https://github.com/onepyad/RustGuard.git"));
        assert!(docker_script.contains("/opt/rustguard"));
        assert!(docker_script.contains("https://get.docker.com"));
        assert!(docker_script.contains("8443:8080"));
        assert!(docker_script.contains("docker compose up -d --build"));
        assert!(docker_script.contains("docker compose ps"));
        assert!(docker_script.contains("sudo -S -p ''"));
        assert!(docker_script.contains(&base64_encode(b"s3cr3t")));

        let systemd_script = build_remote_deploy_script(false, 9443, None);
        assert!(systemd_script.contains("https://github.com/onepyad/RustGuard.git"));
        assert!(systemd_script.contains("RUSTGUARD_LISTEN=\"0.0.0.0:9443\""));
        assert!(systemd_script.contains("/opt/rustguard/server/deploy/install-linux.sh"));
        assert!(systemd_script.contains("systemctl status rustguard-server"));
        assert!(!systemd_script.contains("docker compose up"));
    }

    #[test]
    fn escapes_cmd_echo_and_encodes_base64() {
        assert_eq!(escape_cmd_echo("a%b&c|d^e!f"), "a%%b^&c^|d^^e^!f");
        assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
        assert_eq!(base64_encode(b"RustGuard"), "UnVzdEd1YXJk");
    }

    #[test]
    fn native_deploy_dialog_creates_and_initializes_controls() {
        unsafe {
            let mut template = [0u32; 8];
            template[0] = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32;
            let ctx = Context {
                font: null_mut(),
                mono_font: null_mut(),
                state: RefCell::new(DialogState {
                    running: false,
                    rx: None,
                    server_url: None,
                    outcome: None,
                }),
            };
            let h = CreateDialogIndirectParamW(
                GetModuleHandleW(null()),
                template.as_ptr().cast(),
                null_mut(),
                Some(dialog),
                &ctx as *const _ as isize,
            );
            assert!(!h.is_null());
            assert_eq!(read_dlg_text(h, ID_SSH_PORT), "22");
            assert_eq!(read_dlg_text(h, ID_USER), "root");
            assert_eq!(read_dlg_text(h, ID_WEB_PORT), "8443");
            assert_eq!(SendDlgItemMessageW(h, ID_AUTH_PASS, BM_GETCHECK, 0, 0), 1);
            assert_eq!(SendDlgItemMessageW(h, ID_AUTH_KEY, BM_GETCHECK, 0, 0), 0);
            assert_eq!(
                SendDlgItemMessageW(h, ID_DEPLOY_DOCKER, BM_GETCHECK, 0, 0),
                1
            );
            assert_eq!(
                SendDlgItemMessageW(h, ID_DEPLOY_SYSTEMD, BM_GETCHECK, 0, 0),
                0
            );
            assert!(!GetDlgItem(h, ID_CONSOLE).is_null());
            assert!(!GetDlgItem(h, ID_START).is_null());
            assert!(!GetDlgItem(h, ID_OPEN_WEB).is_null());
            assert!(!GetDlgItem(h, ID_CONNECT).is_null());
            assert!(!GetDlgItem(h, IDCANCEL).is_null());
            DestroyWindow(h);
        }
    }
}
