#![forbid(unsafe_code)]

mod api;
mod backups;
mod bg;
mod country;
mod crypto;
mod db;
mod diagnostics;
mod health;
mod http;
mod incidents;
mod list_cache;
mod operations;
mod rollout;
mod time_sync;

use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Parser)]
#[command(
    name = "rustguard-server",
    version,
    about = "RustGuard Central Management Server & Web UI"
)]
struct Cli {
    /// Address and port to listen on (env: RUSTGUARD_LISTEN)
    #[arg(long)]
    listen: Option<String>,

    /// Path to SQLite database file (env: RUSTGUARD_DB)
    #[arg(long)]
    db: Option<PathBuf>,

    /// Ask capable agents to check the latest stable GitHub release and exit.
    #[arg(long, conflicts_with = "apply_profile")]
    queue_updates: bool,

    /// Limit a one-step update to a registered agent.
    #[arg(long, requires = "queue_updates", conflicts_with = "pilot")]
    agent: Option<i64>,

    /// Ask all agents which rule currently covers a single IP address.
    #[arg(long, conflicts_with_all = ["queue_updates", "apply_profile", "rollout_status", "health_report", "check_result"])]
    check_ip: Option<std::net::IpAddr>,

    /// Read the authenticated answers to an earlier IP check.
    #[arg(long, conflicts_with_all = ["queue_updates", "apply_profile", "rollout_status", "health_report"])]
    check_result: Option<String>,

    /// Queue the pilot first. Other devices are released after two healthy reports.
    #[arg(long, requires = "queue_updates", requires = "target_version")]
    pilot: Option<i64>,
    #[arg(long, requires = "pilot")]
    target_version: Option<String>,
    /// Show progress without issuing an update.
    #[arg(long,conflicts_with_all=["apply_profile","queue_updates","health_report"])]
    rollout_status: bool,

    /// Print the same agent health snapshot as the authenticated dashboard and exit.
    #[arg(long, conflicts_with_all = ["apply_profile", "queue_updates"])]
    health_report: bool,

    /// Queue the saved profile for all assigned devices and exit.
    #[arg(long, requires = "revision")]
    apply_profile: Option<i64>,

    /// Refuse to queue a different profile revision from the one reviewed.
    #[arg(long, requires = "apply_profile")]
    revision: Option<u64>,

    /// Initial admin username (env: RUSTGUARD_ADMIN_USER)
    #[arg(long)]
    admin_user: Option<String>,

    /// Initial admin password (env: RUSTGUARD_ADMIN_PASS; auto-generated if unset on first boot)
    #[arg(long)]
    admin_pass: Option<String>,

    /// Public base URL used in Windows onboarding one-liners (env: RUSTGUARD_PUBLIC_URL)
    #[arg(long)]
    public_url: Option<String>,
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let listen = cli
        .listen
        .or_else(|| env_non_empty("RUSTGUARD_LISTEN"))
        .unwrap_or_else(|| "0.0.0.0:8080".to_string());
    let db_path = cli
        .db
        .or_else(|| env_non_empty("RUSTGUARD_DB").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("rustguard-server.sqlite3"));
    let admin_user = cli
        .admin_user
        .or_else(|| env_non_empty("RUSTGUARD_ADMIN_USER"))
        .unwrap_or_else(|| "admin".to_string());
    let admin_pass = cli
        .admin_pass
        .or_else(|| env_non_empty("RUSTGUARD_ADMIN_PASS"));
    let public_url = cli
        .public_url
        .or_else(|| env_non_empty("RUSTGUARD_PUBLIC_URL"));

    if cli.check_ip.is_some() || cli.check_result.is_some() {
        anyhow::ensure!(
            db_path.is_file(),
            "No existing database at the configured path"
        );
        let db = db::ServerDb::open(&db_path)?;
        let now = db::now_secs();
        let result = if let Some(ip) = cli.check_ip {
            let result = db.start_check(ip, now)?;
            db.record_admin("console", "ip/check", 200, &ip.to_string(), now)?;
            result
        } else {
            db.check_results(cli.check_result.as_deref().unwrap_or_default(), now)?
        };
        println!("{result}");
        return Ok(());
    }

    if cli.rollout_status {
        anyhow::ensure!(db_path.is_file(), "No database");
        let db = db::ServerDb::open(&db_path)?;
        println!("{}", crate::rollout::status(&db)?);
        return Ok(());
    }

    if cli.health_report {
        anyhow::ensure!(
            db_path.is_file(),
            "No existing database at the configured path"
        );
        let db = db::ServerDb::open(&db_path)?;
        println!("{}", crate::health::snapshot(&db, db::now_secs())?);
        return Ok(());
    }

    if cli.queue_updates {
        anyhow::ensure!(
            db_path.is_file(),
            "No existing database at the configured path"
        );
        let db = db::ServerDb::open(&db_path)?;
        if let (Some(pilot), Some(target)) = (cli.pilot, cli.target_version) {
            let result = crate::rollout::begin(&db, pilot, &target, db::now_secs())?;
            db.record_admin(
                "console",
                "rollout/start",
                200,
                &format!("pilot={pilot} version={target}"),
                db::now_secs(),
            )?;
            println!("{result}");
            return Ok(());
        }
        let (queued, pending, legacy) = db.queue_updates(cli.agent, db::now_secs())?;
        db.record_admin(
            "console",
            if cli.agent.is_some() {
                "agents/update"
            } else {
                "agents/update-all"
            },
            200,
            &format!(
                "target={} queued={queued} pending={pending} unsupported={legacy}",
                cli.agent
                    .map_or_else(|| "all".to_owned(), |id| id.to_string())
            ),
            db::now_secs(),
        )?;
        println!("queued={queued} pending={pending} unsupported={legacy}");
        return Ok(());
    }

    if let (Some(id), Some(revision)) = (cli.apply_profile, cli.revision) {
        anyhow::ensure!(
            db_path.is_file(),
            "No existing database at the configured path"
        );
        let db = db::ServerDb::open(&db_path)?;
        let n = db.reapply_profile(id, revision, None)?;
        db.record_admin(
            "console",
            "profiles/apply",
            200,
            &format!("profile={id} revision={revision}"),
            db::now_secs(),
        )?;
        println!("Profile {id}, revision {revision}, queued for {n} devices");
        return Ok(());
    }
    let db = db::ServerDb::open(&db_path)?;
    if let Some(generated_pw) = db.ensure_admin_user(&admin_user, admin_pass.as_deref())? {
        println!("============================================================");
        println!("RustGuard Server — первоначальная настройка администратора");
        println!("  Логин:  {admin_user}");
        println!("  Пароль: {generated_pw}");
        println!("Сохраните пароль: он выводится только при первом запуске.");
        println!("============================================================");
    }

    let state = Arc::new(api::AppState::new(db, public_url));
    bg::start_background_worker(Arc::clone(&state));
    let state_handler = Arc::clone(&state);
    let handle = http::start_server(&listen, move |req| api::handle_request(&state_handler, req))?;

    println!(
        "rustguard-server v{} listening on http://{} (db: {})",
        env!("CARGO_PKG_VERSION"),
        handle.addr,
        db_path.display()
    );

    handle.wait();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    struct RawResp {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    }

    impl RawResp {
        fn json(&self) -> Value {
            serde_json::from_str(&self.body)
                .unwrap_or_else(|e| panic!("invalid JSON ({e}): {}", self.body))
        }

        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }

        fn cookie_pair(&self, name: &str) -> Option<String> {
            for (k, v) in &self.headers {
                if k.eq_ignore_ascii_case("set-cookie")
                    && let Some(first) = v.split(';').next()
                    && let Some((cn, _)) = first.split_once('=')
                    && cn.trim() == name
                {
                    return Some(first.trim().to_string());
                }
            }
            None
        }
    }

    fn send_http(
        addr: SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> RawResp {
        send_binary(addr, method, path, extra_headers, body.map(str::as_bytes))
    }

    fn send_binary(
        addr: SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> RawResp {
        let mut stream = TcpStream::connect(addr).expect("connect to test server");
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let body_bytes = body.unwrap_or_default();
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n");
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        req.push_str("Connection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).unwrap();
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes).unwrap();
        }
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, body_part) = text
            .split_once("\r\n\r\n")
            .expect("HTTP response should contain header/body separator");
        let mut lines = head.split("\r\n");
        let status_line = lines.next().expect("status line");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("numeric status");
        let mut headers = Vec::new();
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        RawResp {
            status,
            headers,
            body: body_part.to_string(),
        }
    }

    #[test]
    fn full_http_flow_auth_agents_sync_and_share_bans() -> Result<()> {
        let db = db::ServerDb::open_in_memory()?;
        db.create_user_fast("admin", "test-pass-123")?;
        let state = Arc::new(api::AppState::new(
            db,
            Some("https://guard.example.local".into()),
        ));
        let st = Arc::clone(&state);
        let server = http::start_server("127.0.0.1:0", move |req| api::handle_request(&st, req))?;
        let addr = server.addr;

        // 1. Health & UI check + security headers
        let health = send_http(addr, "GET", "/health", &[], None);
        assert_eq!(health.status, 200);
        assert_eq!(health.json()["ok"], true);
        assert_eq!(health.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(health.header("x-frame-options"), Some("DENY"));

        let ui = send_http(addr, "GET", "/", &[], None);
        assert_eq!(ui.status, 200);
        assert!(ui.body.contains("RustGuard"));

        // 2. Unauthorized rejection (401)
        let unauth_admin = send_http(addr, "GET", "/api/v1/admin/overview", &[], None);
        assert_eq!(unauth_admin.status, 401);

        let unauth_sync = send_http(addr, "POST", "/api/v1/agent/sync", &[], Some("{}"));
        assert_eq!(unauth_sync.status, 401);

        let bad_bearer = send_http(
            addr,
            "POST",
            "/api/v1/agent/sync",
            &[("Authorization", "Bearer nonexistent-token")],
            Some("{}"),
        );
        assert_eq!(bad_bearer.status, 401);

        // 3. Login with wrong password -> 401; correct password -> 200 + session cookie
        let bad_login = send_http(
            addr,
            "POST",
            "/api/v1/auth/login",
            &[],
            Some(&json!({"username":"admin","password":"wrong"}).to_string()),
        );
        assert_eq!(bad_login.status, 401);

        let login = send_http(
            addr,
            "POST",
            "/api/v1/auth/login",
            &[],
            Some(&json!({"username":"admin","password":"test-pass-123"}).to_string()),
        );
        assert_eq!(login.status, 200);
        let cookie = login
            .cookie_pair("rg_session")
            .expect("rg_session cookie must be set");
        let auth_hdr = [("Cookie", cookie.as_str())];

        let me = send_http(addr, "GET", "/api/v1/auth/me", &auth_hdr, None);
        assert_eq!(me.status, 200);
        assert_eq!(me.json()["authenticated"], true);
        assert_eq!(me.json()["username"], "admin");

        // 4. Create profile with share_bans = true
        let prof_body = json!({
            "name": "Production Fleet",
            "mode": "enforce",
            "poll_secs": 3,
            "retention_secs": 604800,
            "share_bans": true,
            "protocols": [
                { "index": 0, "enabled": true, "threshold": 4, "window": 3600, "duration": 31536000, "path": null, "pattern": null }
            ]
        })
        .to_string();
        let prof_resp = send_http(
            addr,
            "POST",
            "/api/v1/admin/profiles",
            &auth_hdr,
            Some(&prof_body),
        );
        assert_eq!(prof_resp.status, 201, "profile create: {}", prof_resp.body);
        let prof_id = prof_resp.json()["profile"]["id"].as_i64().unwrap();

        // 5. Add global Allow CIDR & Deny IP
        let add_allow = send_http(
            addr,
            "POST",
            "/api/v1/admin/lists",
            &auth_hdr,
            Some(&json!({"allow": true, "address": "192.0.2.0/24", "scope": "global", "comment": "Office"}).to_string()),
        );
        assert_eq!(add_allow.status, 201);

        let add_deny = send_http(
            addr,
            "POST",
            "/api/v1/admin/lists",
            &auth_hdr,
            Some(&json!({"allow": false, "address": "198.51.100.7", "seconds": 3600, "scope": "global", "comment": "Manual"}).to_string()),
        );
        assert_eq!(add_deny.status, 201);

        let url = "/api/v1/admin/lists/page?kind=deny&q=manUAL&size=500&page=9";
        assert_eq!(send_http(addr, "GET", url, &[], None).status, 401);
        let page = send_http(addr, "GET", url, &auth_hdr, None).json();
        assert_eq!(page["list"]["page"], 1);
        assert_eq!(page["list"]["size"], 200);
        assert_eq!(page["list"]["allow_count"], 1);
        assert_eq!(page["list"]["deny_count"], 1);
        assert_eq!(page["list"]["items"][0]["address"], "198.51.100.7");
        let sources = send_http(
            addr,
            "GET",
            "/api/v1/admin/lists/sources?ip=198.51.100.7",
            &auth_hdr,
            None,
        );
        assert_eq!(sources.json()["items"][0]["comment"], "Manual");

        // 6. Create Agent A and Agent B
        let create_a = send_http(
            addr,
            "POST",
            "/api/v1/admin/agents",
            &auth_hdr,
            Some(
                &json!({"name": "WIN-SRV-01", "group_name": "prod", "profile_id": prof_id})
                    .to_string(),
            ),
        );
        assert_eq!(create_a.status, 201);
        let create_a_json = create_a.json();
        let token_a = create_a_json["token"].as_str().unwrap().to_string();
        let agent_a_id = create_a_json["agent"]["id"].as_i64().unwrap();
        assert!(
            create_a_json["install_cmd_modern"]
                .as_str()
                .unwrap()
                .contains("https://guard.example.local")
        );
        assert!(
            create_a_json["install_cmd_modern"]
                .as_str()
                .unwrap()
                .contains("onepyad/RustGuard")
        );

        let create_b = send_http(
            addr,
            "POST",
            "/api/v1/admin/agents",
            &auth_hdr,
            Some(
                &json!({"name": "WIN-SRV-02", "group_name": "prod", "profile_id": prof_id})
                    .to_string(),
            ),
        );
        assert_eq!(create_b.status, 201);
        let token_b = create_b.json()["token"].as_str().unwrap().to_string();

        // 7. Agent A syncs: pushes event + shared_bans (one allowed IP, one attacker IP)
        let now = db::now_secs();
        let bearer_a = format!("Bearer {token_a}");
        let health_url = "/api/v1/admin/health";
        assert_eq!(send_http(addr, "GET", health_url, &[], None).status, 401);
        let initial = send_http(addr, "GET", health_url, &auth_hdr, None);
        assert_eq!(initial.status, 200);
        assert_eq!(initial.json()["agents"].as_array().unwrap().len(), 2);
        assert!(!initial.body.contains(&token_a));
        let diag = "/api/v1/admin/diagnostics";
        assert_eq!(send_http(addr, "GET", diag, &[], None).status, 401);
        let action = [
            auth_hdr[0],
            ("X-RustGuard-Action", "diagnostics"),
            ("X-RustGuard-Previous", "none"),
        ];
        let start = |hours| {
            send_http(
                addr,
                "POST",
                diag,
                &action,
                Some(&json!({"hours":hours,"agent_id":agent_a_id}).to_string()),
            )
        };
        assert_eq!(start(169).status, 400);
        let batch = start(24).json();
        assert_eq!(batch["agents"].as_array().unwrap().len(), 1);
        assert_eq!(start(1).status, 409);
        let report_path = format!("{diag}/{}", batch["id"].as_str().unwrap());
        let sync_a_body = json!({
            "agent_name": "WIN-SRV-01",
            "hostname": "WIN-SRV-01",
            "os_version": "Windows 10.0.22631",
            "agent_version": "0.1.0",
            "mode": "enforce",
            "desired_count": 2,
            "uptime_secs": 3600,
            "lists_revision": 0,
            "policy_revision": 0,
            "protocols": [{ "index": 0, "enabled": true }],
            "recent_events": [
                { "seq": 101, "at": now, "ip": "203.0.113.5", "protocol": "rdp", "decision": "block", "until": now + 3600 }
            ],
            "shared_bans": [
                { "ip": "203.0.113.5", "protocol": "rdp", "until": now + 3600 },
                { "ip": "192.0.2.88", "protocol": "rdp", "until": now + 3600 }
            ]
        })
        .to_string();
        let sync_a = send_http(
            addr,
            "POST",
            "/api/v1/agent/sync",
            &[("Authorization", &bearer_a)],
            Some(&sync_a_body),
        );
        assert_eq!(sync_a.status, 200, "sync A: {}", sync_a.body);
        let sa_json = sync_a.json();
        let received_ms = sa_json["received_ms"].as_u64().unwrap();
        assert!(received_ms >= now * 1000);
        assert!(sa_json["sent_ms"].as_u64().unwrap() >= received_ms);
        let job = &sa_json["diagnostic_job"];
        assert_eq!(job["id"], batch["id"]);
        let mut upload: Value = serde_json::from_str(&sync_a_body)?;
        upload["health"] = json!({
            "sent_ms": received_ms - 610_000,
            "clock_offset_ms": -610_000, "rtt_ms": 83, "network_ms": 75,
            "successes": 1, "failures": 0, "consecutive_failures": 0, "sync_secs": 30,
            "time_sync": {}
        });
        upload["diagnostic_report"] = json!({"id":job["id"],"report":{
            "from":job["from"],"to":job["to"],"version":"0.5.6","debug_enabled":true,
            "status":"ok","truncated":false,"lines":["sample"]
        }});
        assert_eq!(job["gzip"], true);
        let compressed = guard_core::diagnostic_wire::gzip_sync(&mut upload)?;
        let headers = [
            ("Authorization", bearer_a.as_str()),
            ("Content-Encoding", "gzip"),
        ];
        assert_eq!(
            send_binary(addr, "POST", "/api/v1/agent/sync", &headers, Some(b"bad")).status,
            400
        );
        let uploaded = send_binary(
            addr,
            "POST",
            "/api/v1/agent/sync",
            &headers,
            Some(&compressed),
        );
        assert_eq!(uploaded.status, 200);
        let snapshot = send_http(addr, "GET", health_url, &auth_hdr, None).json();
        let rows = snapshot["agents"].as_array().unwrap();
        let measured = rows.iter().find(|row| row["id"] == agent_a_id).unwrap();
        assert_eq!(measured["clock_offset_ms"], -610_000);
        assert_eq!(measured["status"], "critical");
        assert_eq!(measured["rtt_ms"], 83);
        assert_eq!(measured["network_ms"], 75);
        assert_eq!(measured["p95_rtt_ms"], 83);
        assert_eq!(measured["time_sync"]["phase"], "idle");
        let resync = format!("{health_url}/{agent_a_id}/resync");
        let resync_all = format!("{health_url}/resync-all");
        let trigger = ("X-RustGuard-Action", "resync-time");
        let allowed = [auth_hdr[0], trigger];
        assert_eq!(
            send_http(addr, "POST", &resync_all, &[trigger], Some("{}")).status,
            401
        );
        assert_eq!(
            send_http(addr, "POST", &resync, &auth_hdr, Some("{}")).status,
            400
        );
        assert_eq!(
            send_http(
                addr,
                "POST",
                &resync,
                &allowed,
                Some(r#"{"server":"outside"}"#)
            )
            .status,
            400
        );
        assert_eq!(
            send_http(addr, "POST", &resync, &allowed, Some("{}")).json()["queued"],
            1
        );
        let group = send_http(addr, "POST", &resync_all, &allowed, Some("{}")).json();
        assert_eq!(group["pending"], 1);
        assert_eq!(group["unsupported"], 1);
        let delivery = send_binary(
            addr,
            "POST",
            "/api/v1/agent/sync",
            &headers,
            Some(&compressed),
        )
        .json();
        let receipt = delivery["time_sync_job"].as_str().unwrap();
        assert_eq!(receipt.len(), 32);
        upload["health"]["time_sync"] = json!({"job":receipt,"phase":"done","code":0});
        let reply = send_http(
            addr,
            "POST",
            "/api/v1/agent/sync",
            &[headers[0]],
            Some(&upload.to_string()),
        )
        .json();
        assert_eq!(reply["ok"], true);
        assert!(reply.get("time_sync_job").is_none());
        let done = send_http(addr, "GET", health_url, &auth_hdr, None);
        assert!(!done.body.contains(receipt));
        let done = done.json();
        let finished = done["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == agent_a_id)
            .unwrap();
        assert_eq!(finished["time_sync"]["phase"], "done");
        assert_eq!(finished["status"], "critical");
        assert!(
            rows.iter()
                .any(|row| row["id"] != agent_a_id && row["rtt_ms"].is_null())
        );
        assert_eq!(
            send_http(addr, "GET", &report_path, &auth_hdr, None).json()["agents"][0]["report"]["gzip_bytes"],
            compressed.len()
        );
        assert!(uploaded.json().get("diagnostic_job").is_none());
        assert_eq!(
            send_http(addr, "GET", &report_path, &auth_hdr, None).json()["agents"][0]["report"]["lines"]
                [0],
            "sample"
        );
        assert_eq!(
            send_http(addr, "DELETE", &report_path, &action, None).status,
            200
        );
        assert_eq!(
            send_http(addr, "GET", &report_path, &auth_hdr, None).status,
            404
        );
        assert_eq!(sa_json["ok"], true);
        assert_eq!(sa_json["agent_id"], agent_a_id);
        assert!(sa_json["lists"].is_object());
        assert!(sa_json["policy"].is_object());
        assert_eq!(sa_json["policy"]["mode"], "enforce");
        assert_eq!(sa_json["policy"]["retention_secs"], 31_536_000);
        assert_eq!(sa_json["policy"]["protocols"][0]["window"], 3_600);
        assert_eq!(sa_json["policy"]["protocols"][0]["duration"], 31_536_000);
        let list_rev = sa_json["lists_revision"].as_u64().unwrap();
        let policy_rev = sa_json["policy_revision"].as_u64().unwrap();

        // 8. Agent A re-syncs with matching revisions -> lists & policy must be null
        let sync_a2 = send_http(
            addr,
            "POST",
            "/api/v1/agent/sync",
            &[("Authorization", &bearer_a)],
            Some(
                &json!({
                    "agent_name": "WIN-SRV-01",
                    "lists_revision": list_rev,
                    "policy_revision": policy_rev
                })
                .to_string(),
            ),
        );
        assert_eq!(sync_a2.status, 200);
        assert!(sync_a2.json()["lists"].is_null());
        assert!(sync_a2.json()["policy"].is_null());

        // 9. Agent B syncs -> receives Agent A's shared ban (203.0.113.5), manual ban (198.51.100.7),
        //    and does NOT receive 192.0.2.88 (protected by Allow 192.0.2.0/24!)
        let bearer_b = format!("Bearer {token_b}");
        let sync_b = send_http(
            addr,
            "POST",
            "/api/v1/agent/sync",
            &[("Authorization", &bearer_b)],
            Some(
                &json!({"agent_name": "WIN-SRV-02", "lists_revision": 0, "policy_revision": 0})
                    .to_string(),
            ),
        );
        assert_eq!(sync_b.status, 200);
        let sb_lists = &sync_b.json()["lists"];
        assert!(sb_lists["deny"].get("203.0.113.5").is_some());
        assert!(sb_lists["deny"].get("198.51.100.7").is_some());
        assert!(sb_lists["deny"].get("192.0.2.88").is_none());

        // 10. Overview & Events reflect the fleet and attack log
        let overview = send_http(addr, "GET", "/api/v1/admin/overview", &auth_hdr, None);
        assert_eq!(overview.status, 200);
        assert_eq!(overview.json()["total_agents"], 2);
        assert_eq!(overview.json()["online_agents"], 2);
        assert_eq!(overview.json()["events_24h"], 1);

        let events = send_http(
            addr,
            "GET",
            "/api/v1/admin/events?limit=50&q=203.0.113.5",
            &auth_hdr,
            None,
        );
        assert_eq!(events.status, 200);
        assert_eq!(events.json()["events"].as_array().unwrap().len(), 1);

        // Refreshing a pending command in a stale browser tab must not
        // invalidate a token that was already used for the first sync.
        let mut reissue_headers = auth_hdr.to_vec();
        reissue_headers.push(("X-RustGuard-Action", "reissue"));
        let stale = send_http(
            addr,
            "POST",
            &format!("/api/v1/admin/agents/{agent_a_id}/reissue"),
            &reissue_headers,
            Some("{}"),
        );
        assert_eq!(stale.status, 409);

        // 11. Rotate Agent A token -> old token rejected, new token accepted
        let rotate = send_http(
            addr,
            "POST",
            &format!("/api/v1/admin/agents/{agent_a_id}/rotate-token"),
            &auth_hdr,
            Some("{}"),
        );
        assert_eq!(rotate.status, 200);
        let new_token_a = rotate.json()["token"].as_str().unwrap().to_string();
        assert_ne!(new_token_a, token_a);

        let old_sync = send_http(
            addr,
            "POST",
            "/api/v1/agent/sync",
            &[("Authorization", &bearer_a)],
            Some("{}"),
        );
        assert_eq!(old_sync.status, 401);

        let new_bearer_a = format!("Bearer {new_token_a}");
        let new_sync = send_http(
            addr,
            "POST",
            "/api/v1/agent/sync",
            &[("Authorization", &new_bearer_a)],
            Some("{}"),
        );
        assert_eq!(new_sync.status, 200);

        // 12. Logout invalidates session
        let logout = send_http(addr, "POST", "/api/v1/auth/logout", &auth_hdr, Some("{}"));
        assert_eq!(logout.status, 200);
        let after_logout = send_http(addr, "GET", "/api/v1/admin/overview", &auth_hdr, None);
        assert_eq!(after_logout.status, 401);

        server.shutdown();
        Ok(())
    }

    #[test]
    fn login_rate_limiter_and_change_password_http_flow() -> Result<()> {
        let db = db::ServerDb::open_in_memory()?;
        db.create_user_fast("admin", "initial-pass-123")?;
        let state = Arc::new(api::AppState::new(db, None));
        let st = Arc::clone(&state);
        let server = http::start_server("127.0.0.1:0", move |req| api::handle_request(&st, req))?;
        let addr = server.addr;

        // 1. Brute-force from IP 198.51.100.10 (via X-Forwarded-For from loopback):
        //    attempts 1..=4 -> 401, attempt 5 -> 429 with Retry-After, attempt 6 -> 429
        let bad_body = json!({"username": "admin", "password": "wrong"}).to_string();
        let xff_attacker = [("X-Forwarded-For", "198.51.100.10, 10.0.0.1")];
        for i in 1..=4 {
            let r = send_http(
                addr,
                "POST",
                "/api/v1/auth/login",
                &xff_attacker,
                Some(&bad_body),
            );
            assert_eq!(r.status, 401, "attempt {i} should be 401");
        }
        let blocked = send_http(
            addr,
            "POST",
            "/api/v1/auth/login",
            &xff_attacker,
            Some(&bad_body),
        );
        assert_eq!(blocked.status, 429, "5th failure should trigger 429");
        assert!(blocked.header("retry-after").is_some());
        assert!(
            blocked.json()["error"]
                .as_str()
                .unwrap()
                .contains("Слишком много")
        );

        // Even with the right password, blocked IP still gets 429
        let good_body = json!({"username": "admin", "password": "initial-pass-123"}).to_string();
        let still_blocked = send_http(
            addr,
            "POST",
            "/api/v1/auth/login",
            &xff_attacker,
            Some(&good_body),
        );
        assert_eq!(still_blocked.status, 429);

        // 2. Different IP fails twice then succeeds -> resets its failure counter
        let xff_admin = [("X-Forwarded-For", "203.0.113.50")];
        for _ in 0..2 {
            let r = send_http(
                addr,
                "POST",
                "/api/v1/auth/login",
                &xff_admin,
                Some(&bad_body),
            );
            assert_eq!(r.status, 401);
        }
        let login1 = send_http(
            addr,
            "POST",
            "/api/v1/auth/login",
            &xff_admin,
            Some(&good_body),
        );
        assert_eq!(login1.status, 200);
        let cookie1 = login1.cookie_pair("rg_session").unwrap();

        // Second session to verify invalidation of other sessions on password change
        let login2 = send_http(
            addr,
            "POST",
            "/api/v1/auth/login",
            &xff_admin,
            Some(&good_body),
        );
        assert_eq!(login2.status, 200);
        let cookie2 = login2.cookie_pair("rg_session").unwrap();

        // 3. Change password validation
        let auth1 = [("Cookie", cookie1.as_str())];
        let auth2 = [("Cookie", cookie2.as_str())];

        let too_short = send_http(
            addr,
            "POST",
            "/api/v1/admin/auth/change-password",
            &auth1,
            Some(
                &json!({"current_password": "initial-pass-123", "new_password": "short"})
                    .to_string(),
            ),
        );
        assert_eq!(too_short.status, 400);

        let wrong_curr = send_http(
            addr,
            "POST",
            "/api/v1/admin/auth/change-password",
            &auth1,
            Some(&json!({"current_password": "wrong-password", "new_password": "new-strong-pass-456"}).to_string()),
        );
        assert_eq!(wrong_curr.status, 400);

        // 4. Successful password change keeps session 1 and invalidates session 2
        let ok_change = send_http(
            addr,
            "POST",
            "/api/v1/admin/auth/change-password",
            &auth1,
            Some(&json!({"current_password": "initial-pass-123", "new_password": "new-strong-pass-456"}).to_string()),
        );
        assert_eq!(ok_change.status, 200, "change-password: {}", ok_change.body);

        let check1 = send_http(addr, "GET", "/api/v1/admin/overview", &auth1, None);
        assert_eq!(check1.status, 200);
        let check2 = send_http(addr, "GET", "/api/v1/admin/overview", &auth2, None);
        assert_eq!(check2.status, 401, "other session must be invalidated");

        // Old password fails, new password works
        let old_login = send_http(
            addr,
            "POST",
            "/api/v1/auth/login",
            &xff_admin,
            Some(&good_body),
        );
        assert_eq!(old_login.status, 401);
        let new_login = send_http(
            addr,
            "POST",
            "/api/v1/auth/login",
            &xff_admin,
            Some(&json!({"username": "admin", "password": "new-strong-pass-456"}).to_string()),
        );
        assert_eq!(new_login.status, 200);

        server.shutdown();
        Ok(())
    }

    #[test]
    fn settings_analytics_feeds_circuit_breaker_and_release_http_flow() -> Result<()> {
        let db = db::ServerDb::open_in_memory()?;
        db.create_user_fast("admin", "test-pass-123")?;
        let state = Arc::new(api::AppState::new(db, None));
        {
            let mut rel = state.latest_release.write().unwrap();
            rel.latest_version = Some("9.9.9".into());
            rel.release_url =
                Some("https://github.com/onepyad/RustGuard/releases/tag/v9.9.9".into());
            rel.checked_at = Some(db::now_secs());
        }
        let st = Arc::clone(&state);
        let server = http::start_server("127.0.0.1:0", move |req| api::handle_request(&st, req))?;
        let addr = server.addr;

        let login = send_http(
            addr,
            "POST",
            "/api/v1/auth/login",
            &[],
            Some(&json!({"username":"admin","password":"test-pass-123"}).to_string()),
        );
        assert_eq!(login.status, 200);
        let cookie = login.cookie_pair("rg_session").unwrap();
        let auth_hdr = [("Cookie", cookie.as_str())];

        // 1. Settings GET/PUT with token preservation & clearing
        let get_s = send_http(addr, "GET", "/api/v1/admin/settings", &auth_hdr, None);
        assert_eq!(get_s.status, 200);
        assert_eq!(get_s.json()["telegram_bot_token_set"], false);

        let put_s = send_http(
            addr,
            "PUT",
            "/api/v1/admin/settings",
            &auth_hdr,
            Some(
                &json!({
                    "telegram_bot_token": "999:secret-token",
                    "telegram_chat_id": "12345",
                    "circuit_breaker_limit_per_min": 2
                })
                .to_string(),
            ),
        );
        assert_eq!(put_s.status, 200, "put settings: {}", put_s.body);
        assert_eq!(put_s.json()["settings"]["telegram_bot_token"], "");
        assert_eq!(put_s.json()["settings"]["telegram_bot_token_set"], true);

        // Updating without token keeps existing token
        let put_s2 = send_http(
            addr,
            "PUT",
            "/api/v1/admin/settings",
            &auth_hdr,
            Some(
                &json!({
                    "telegram_chat_id": "12345",
                    "circuit_breaker_limit_per_min": 2
                })
                .to_string(),
            ),
        );
        assert_eq!(put_s2.status, 200);
        assert_eq!(put_s2.json()["settings"]["telegram_bot_token_set"], true);

        // 2. Feeds CRUD
        let create_f = send_http(
            addr,
            "POST",
            "/api/v1/admin/feeds",
            &auth_hdr,
            Some(&json!({"name": "Test Feed", "url": "https://example.com/list.txt", "refresh_mins": 60}).to_string()),
        );
        assert_eq!(create_f.status, 201);
        let feed_id = create_f.json()["feed"]["id"].as_i64().unwrap();

        let list_f = send_http(addr, "GET", "/api/v1/admin/feeds", &auth_hdr, None);
        assert_eq!(list_f.status, 200);
        assert_eq!(list_f.json()["feeds"].as_array().unwrap().len(), 1);

        let upd_f = send_http(
            addr,
            "PUT",
            &format!("/api/v1/admin/feeds/{feed_id}"),
            &auth_hdr,
            Some(&json!({"name": "Renamed Feed", "url": "https://example.com/list2.txt", "enabled": false, "refresh_mins": 120}).to_string()),
        );
        assert_eq!(upd_f.status, 200);
        assert_eq!(upd_f.json()["feed"]["name"], "Renamed Feed");
        assert_eq!(upd_f.json()["feed"]["enabled"], false);

        let del_f = send_http(
            addr,
            "DELETE",
            &format!("/api/v1/admin/feeds/{feed_id}"),
            &auth_hdr,
            None,
        );
        assert_eq!(del_f.status, 200);

        // 3. Overview includes release check info
        let ov = send_http(addr, "GET", "/api/v1/admin/overview", &auth_hdr, None);
        assert_eq!(ov.status, 200);
        let ov_j = ov.json();
        assert_eq!(ov_j["server_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(ov_j["latest_server_version"], "9.9.9");
        assert_eq!(ov_j["server_update_available"], true);
        assert_eq!(ov_j["circuit_breaker_tripped"], false);

        // 4. Analytics endpoint returns 24 hourly buckets
        let an = send_http(addr, "GET", "/api/v1/admin/analytics", &auth_hdr, None);
        assert_eq!(an.status, 200);
        assert_eq!(an.json()["hourly_24h"].as_array().unwrap().len(), 24);

        // 5. Circuit breaker reset endpoint
        let cb_reset = send_http(
            addr,
            "POST",
            "/api/v1/admin/circuit-breaker/reset",
            &auth_hdr,
            Some("{}"),
        );
        assert_eq!(cb_reset.status, 200);
        assert_eq!(cb_reset.json()["ok"], true);

        server.shutdown();
        Ok(())
    }
}
