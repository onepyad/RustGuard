use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn replay_sample_log_without_system_access() {
    let output = Command::new(env!("CARGO_BIN_EXE_guard-core"))
        .args([
            "replay",
            "guard.example.toml",
            "tests/fixtures/1.xml",
            "tests/fixtures/2.xml",
            "tests/fixtures/2.xml",
            "tests/fixtures/3.xml",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let result = String::from_utf8(output.stdout).unwrap();
    assert!(result.contains("BlockUntil("), "{result}");
    assert!(result.contains("observed=3 simulated_blocks=1"), "{result}");
}

#[test]
fn init_and_check_roundtrip() {
    let bin = env!("CARGO_BIN_EXE_guard-core");
    let dir = std::env::temp_dir().join(format!(
        "rustguard-e2e-init-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let cfg = dir.join("conf").join("guard.toml");

    // 1. init creates a valid config file (including parent directory)
    let init_ok = Command::new(bin)
        .args(["init", cfg.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(init_ok.status.success(), "{init_ok:?}");
    assert!(cfg.exists());

    // 2. init refuses to overwrite without --force
    let init_refuse = Command::new(bin)
        .args(["init", cfg.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !init_refuse.status.success(),
        "expected init without --force to fail"
    );

    // 3. init overwrites with --force
    let init_force = Command::new(bin)
        .args(["init", cfg.to_str().unwrap(), "--force"])
        .output()
        .unwrap();
    assert!(init_force.status.success(), "{init_force:?}");

    // 4. check validates the generated file
    let check_ok = Command::new(bin)
        .args(["check", cfg.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(check_ok.status.success(), "{check_ok:?}");
    let stdout = String::from_utf8(check_ok.stdout).unwrap();
    assert!(stdout.contains("OK firewall=Enforce"), "{stdout}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn svc_status_json_reports_service_contract() {
    let output = Command::new(env!("CARGO_BIN_EXE_guard-core"))
        .args(["svc", "status", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(v["name"], "GuardObserver");
    assert!(v["installed"].is_boolean(), "unexpected payload: {v}");
    assert!(v["state"].is_string(), "unexpected payload: {v}");
}

#[cfg(windows)]
#[test]
fn probe_all_json_lists_six_channels_including_rdp_nla() {
    let output = Command::new(env!("CARGO_BIN_EXE_guard-core"))
        .args(["probe", "--all", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    let items = v.as_array().expect("probe --all --json must return array");
    assert_eq!(items.len(), 7, "expected 7 channels, got: {v}");
    for item in items {
        assert!(item["channel"].is_string());
        assert!(item["ok"].is_boolean());
    }
    assert!(
        items.iter().any(|item| {
            item["channel"]
                .as_str()
                .is_some_and(|c| c.contains("RdpCoreTS/Operational"))
        }),
        "missing RDP NLA channel in: {v}"
    );
    assert!(
        items.iter().any(|item| {
            item["channel"]
                .as_str()
                .is_some_and(|c| c.contains("SMB"))
        }),
        "missing SMB channel in: {v}"
    );
}

#[test]
fn cli_help_surface_exits_cleanly_for_new_commands() {
    let bin = env!("CARGO_BIN_EXE_guard-core");
    let mut cases: Vec<(&[&str], &[&str])> = vec![
        (
            &["--help"],
            &[
                "unblock-all",
                "clear-history",
                "import-list",
                "set-general",
                "history",
            ],
        ),
        (&["import-list", "--help"], &["allow|deny", "--seconds"]),
        (
            &["set-general", "--help"],
            &["--poll-secs", "--retention-secs"],
        ),
        (
            &["history", "--help"],
            &["--limit", "--offset", "--protocol", "--decision"],
        ),
        (&["unblock-all", "--help"], &["unblock-all"]),
        (&["clear-history", "--help"], &["clear-history"]),
    ];
    #[cfg(windows)]
    cases.push((
        &["svc", "--help"],
        &["install", "reinstall", "uninstall", "start", "stop", "restart", "status"],
    ));

    for (args, expected) in cases {
        let output = Command::new(bin).args(args).output().unwrap();
        assert!(
            output.status.success(),
            "guard-core {:?} failed: {:?}",
            args,
            output
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        for needle in expected {
            assert!(
                stdout.contains(needle),
                "expected `{needle}` in output of `guard-core {:?}`:\n{stdout}",
                args
            );
        }
    }
}

#[cfg(windows)]
#[test]
fn discover_json_emits_valid_detected_array() {
    let output = Command::new(env!("CARGO_BIN_EXE_guard-core"))
        .args(["discover", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let v: Value = serde_json::from_str(stdout.trim()).unwrap();
    let items = v["detected"]
        .as_array()
        .expect("discover --json must emit object with `detected` JSON array");
    for item in items {
        assert!(item["protocol"].is_string(), "unexpected item: {item}");
        assert!(item["index"].is_u64(), "unexpected item: {item}");
        assert!(item["reason"].is_string(), "unexpected item: {item}");
    }
}

struct ChildServerGuard {
    child: Child,
    temp_dir: PathBuf,
}

impl Drop for ChildServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.temp_dir);
    }
}

struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|e| panic!("invalid JSON ({e}): {}", self.body))
    }

    fn cookie_pair(&self, name: &str) -> Option<String> {
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("set-cookie")
                && let Some(first) = v.split(';').next()
                && let Some((cn, _)) = first.split_once('=')
                && cn.trim() == name
            {
                return Some(first.trim().to_owned());
            }
        }
        None
    }
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> std::io::Result<HttpResp> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(25)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes)?;
    }

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "incomplete HTTP response")
    })?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid HTTP status line")
        })?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    Ok(HttpResp {
        status,
        headers,
        body: body_part.to_owned(),
    })
}

#[test]
fn central_server_binary_e2e_login_agent_list_and_sync() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    drop(listener);

    let temp_dir = std::env::temp_dir().join(format!(
        "rustguard-e2e-server-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let db_path = temp_dir.join("server.sqlite3");

    let admin_user = "e2e-admin";
    let admin_pass = "e2e-local-fixture-pass";

    let child = Command::new(env!("CARGO_BIN_EXE_rustguard-server"))
        .args([
            "--listen",
            &addr.to_string(),
            "--db",
            db_path.to_str().unwrap(),
            "--admin-user",
            admin_user,
            "--admin-pass",
            admin_pass,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn rustguard-server binary");

    let _guard = ChildServerGuard { child, temp_dir };

    // 1. Wait for GET /health -> 200 OK {"ok": true}
    let deadline = Instant::now() + Duration::from_secs(30);
    let health = loop {
        match http_request(addr, "GET", "/health", &[], None) {
            Ok(resp) if resp.status == 200 => break resp,
            _ if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
            Ok(resp) => panic!("unexpected /health status {}: {}", resp.status, resp.body),
            Err(e) => panic!("rustguard-server did not become healthy in time: {e}"),
        }
    };
    assert_eq!(health.json()["ok"], true);

    // 2. Login via POST /api/v1/auth/login
    let login = http_request(
        addr,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(&json!({"username": admin_user, "password": admin_pass}).to_string()),
    )
    .expect("login request");
    assert_eq!(login.status, 200, "login failed: {}", login.body);
    let cookie = login
        .cookie_pair("rg_session")
        .expect("rg_session cookie must be present");
    let auth_hdr = [("Cookie", cookie.as_str())];

    // 3. Create a Windows agent via POST /api/v1/admin/agents
    let create_agent = http_request(
        addr,
        "POST",
        "/api/v1/admin/agents",
        &auth_hdr,
        Some(&json!({"name": "WIN-E2E-01", "group_name": "qa"}).to_string()),
    )
    .expect("create agent request");
    assert_eq!(
        create_agent.status, 201,
        "create agent failed: {}",
        create_agent.body
    );
    let agent_token = create_agent.json()["token"]
        .as_str()
        .expect("agent token")
        .to_owned();

    // 4. Add a global Deny IP via POST /api/v1/admin/lists
    let deny_ip = "203.0.113.42";
    let add_deny = http_request(
        addr,
        "POST",
        "/api/v1/admin/lists",
        &auth_hdr,
        Some(
            &json!({
                "allow": false,
                "address": deny_ip,
                "seconds": 3600,
                "scope": "global",
                "comment": "E2E test deny"
            })
            .to_string(),
        ),
    )
    .expect("add deny list request");
    assert_eq!(add_deny.status, 201, "add deny failed: {}", add_deny.body);

    // 5. Call POST /api/v1/agent/sync with Bearer token and assert centralized Deny IP + ok: true
    let bearer = format!("Bearer {agent_token}");
    let sync = http_request(
        addr,
        "POST",
        "/api/v1/agent/sync",
        &[("Authorization", bearer.as_str())],
        Some(
            &json!({
                "agent_name": "WIN-E2E-01",
                "hostname": "WIN-E2E-01",
                "os_version": "Windows 10.0.22631",
                "agent_version": "0.1.0",
                "mode": "observe",
                "lists_revision": 0,
                "policy_revision": 0
            })
            .to_string(),
        ),
    )
    .expect("agent sync request");
    assert_eq!(sync.status, 200, "agent sync failed: {}", sync.body);
    let sync_json = sync.json();
    assert_eq!(sync_json["ok"], true, "unexpected sync body: {sync_json}");
    assert!(
        sync_json["lists"]["deny"].get(deny_ip).is_some(),
        "expected centralized deny IP {deny_ip} in sync response: {sync_json}"
    );
    // Three distinct agents exercise the actual HTTP and SQLite exchange. A
    // publishes both kinds, B independently bans the same IP, C downloads both.
    let new_agent = |name| {
        let response = http_request(
            addr,
            "POST",
            "/api/v1/admin/agents",
            &auth_hdr,
            Some(&json!({"name": name, "group_name": "qa"}).to_string()),
        )
        .unwrap();
        assert_eq!(response.status, 201);
        format!("Bearer {}", response.json()["token"].as_str().unwrap())
    };
    let b = new_agent("WIN-E2E-02");
    let c = new_agent("WIN-E2E-03");
    let post = |token: &str, body: Value| {
        let response = http_request(
            addr,
            "POST",
            "/api/v1/agent/sync",
            &[("Authorization", token)],
            Some(&body.to_string()),
        )
        .unwrap();
        assert_eq!(response.status, 200, "{}", response.body);
        response.json()
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let empty = json!({"mode":"enforce","ban_page":{"manual":{}}});
    let a_payload = json!({
        "mode": "enforce",
        "shared_bans": [{"ip":"198.51.100.1","protocol":"rdp","until":now+120}],
        "ban_page": {"manual":{"198.51.100.2":null,"2001:db8::5":now+300}},
        "ban_status": {"share_bans":true,"pull_lists":true,"local_applied":3,"cloud_applied":0}
    });
    let a = post(&bearer, a_payload.clone());
    assert_eq!(a["published_bans"], 3);
    assert_eq!(a["share_bans"], true);
    assert_eq!(a["lists"]["deny"].as_object().unwrap().len(), 1);
    assert!(a["lists"]["deny"].get(deny_ip).is_some());
    let revision = &a["lists_revision"];
    let mut again = a_payload;
    again["lists_revision"] = revision.clone();
    assert!(post(&bearer, again)["lists"].is_null());
    let peers = http_request(addr, "GET", "/api/v1/admin/agents", &auth_hdr, None)
        .unwrap()
        .json();
    assert_eq!(peers["agents"][0]["published_bans"], 3);
    assert_eq!(peers["agents"][0]["ban_status"]["local_applied"], 3);

    for token in [&b, &c] {
        let received = post(token, empty.clone());
        assert_eq!(received["published_bans"], 0);
        let deny = &received["lists"]["deny"];
        assert_eq!(deny["198.51.100.1"], now + 120);
        assert_eq!(deny.get("198.51.100.2"), Some(&Value::Null));
        assert_eq!(deny["2001:db8::5"], now + 300);
        assert!(deny.get(deny_ip).is_some());
    }
    let overlap = post(
        &b,
        json!({
            "mode":"enforce", "ban_page":{"manual":{"198.51.100.2":now+600}}
        }),
    );
    assert_eq!(overlap["published_bans"], 1);
    assert_eq!(
        post(&c, empty.clone())["lists"]["deny"].get("198.51.100.2"),
        Some(&Value::Null)
    );
    let after_removal = post(&bearer, empty.clone());
    assert_eq!(after_removal["published_bans"], 0);
    assert_eq!(after_removal["lists"]["deny"]["198.51.100.2"], now + 600);
    let remaining = post(&c, empty.clone());
    assert_eq!(remaining["lists"]["deny"]["198.51.100.2"], now + 600);
    assert!(remaining["lists"]["deny"].get("198.51.100.1").is_none());
    post(&b, empty.clone());
    let final_state = post(&c, empty);
    assert_eq!(final_state["lists"]["deny"].as_object().unwrap().len(), 1);
    assert!(final_state["lists"]["deny"].get(deny_ip).is_some());
    // ChildServerGuard drops here, killing rustguard-server and cleaning up temp_dir.
}
