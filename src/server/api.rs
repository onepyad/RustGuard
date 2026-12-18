use crate::db::{
    AgentSyncRequest, EventQuery, ProfileInput, SESSION_TTL_SECS, ServerDb, SessionUser, now_secs,
};
use crate::http::{HttpRequest, HttpResponse};
use serde::Deserialize;
use serde_json::json;
use std::sync::Mutex;

const SESSION_COOKIE: &str = "rg_session";
const INSTALL_SCRIPT_URL: &str =
    "https://raw.githubusercontent.com/onepyad/RustGuard/main/scripts/install-online.ps1";

pub struct AppState {
    pub db: Mutex<ServerDb>,
    pub public_url: Option<String>,
    countries: crate::country::Countries,
}

impl AppState {
    pub fn new(db: ServerDb, public_url: Option<String>) -> Self {
        let cleaned = public_url
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());
        Self {
            db: Mutex::new(db),
            countries: crate::country::Countries::load(&std::env::var_os("RUSTGUARD_GEO_DIR")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| "/usr/local/share/rustguard".into())),
            public_url: cleaned,
        }
    }

    fn effective_server_url(&self, req: &HttpRequest) -> String {
        if let Some(ref url) = self.public_url {
            return url.clone();
        }
        let proto = if req.is_https() { "https" } else { "http" };
        let host = req.header("host").unwrap_or("127.0.0.1:8080").trim();
        let clean_host = host
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '[' | ']'))
            .collect::<String>();
        let final_host = if clean_host.is_empty() {
            "127.0.0.1:8080".to_string()
        } else {
            clean_host
        };
        format!("{proto}://{final_host}")
    }
}

pub fn handle_request(state: &AppState, req: &HttpRequest) -> HttpResponse {
    let method = req.method.as_str();
    let path = req.path.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };

    match (method, path) {
        ("GET", "/") => HttpResponse::html(include_str!("ui.html")),
        ("GET", "/health") => HttpResponse::json(
            200,
            &json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
            }),
        ),
        ("POST", "/api/v1/agent/sync") => handle_agent_sync(state, req),
        ("POST", "/api/v1/auth/login") => handle_login(state, req),
        ("POST", "/api/v1/auth/logout") => handle_logout(state, req),
        ("GET", "/api/v1/auth/me") => handle_auth_me(state, req),
        _ if path.starts_with("/api/v1/admin/") => handle_admin(state, req, method, path),
        _ => HttpResponse::error(404, "not found"),
    }
}

// --- Agent Sync ---

fn handle_agent_sync(state: &AppState, req: &HttpRequest) -> HttpResponse {
    let Some(token) = extract_bearer_token(req) else {
        return HttpResponse::error(401, "missing or invalid Authorization Bearer token");
    };
    let payload: AgentSyncRequest = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(e) => return HttpResponse::error(400, format!("invalid JSON payload: {e}")),
    };

    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let agent = match db.find_agent_by_token(token) {
        Ok(Some(a)) => a,
        Ok(None) => return HttpResponse::error(401, "invalid agent token"),
        Err(e) => return HttpResponse::error(500, format!("database error: {e}")),
    };

    match db.process_agent_sync(&agent, &payload, now_secs()) {
        Ok(resp) => HttpResponse::json(200, &resp),
        Err(e) => HttpResponse::error(500, format!("sync failed: {e}")),
    }
}

fn extract_bearer_token(req: &HttpRequest) -> Option<&str> {
    let auth = req.header("authorization")?.trim();
    let (scheme, token) = auth.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() { None } else { Some(token) }
}

// --- Auth ---

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

fn handle_login(state: &AppState, req: &HttpRequest) -> HttpResponse {
    let body: LoginRequest = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(_) => return HttpResponse::error(400, "invalid JSON login payload"),
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.login(&body.username, &body.password, now_secs()) {
        Ok(Some(token)) => {
            let secure_flag = if req.is_https() { "; Secure" } else { "" };
            let cookie = format!(
                "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL_SECS}{secure_flag}"
            );
            HttpResponse::json(
                200,
                &json!({
                    "ok": true,
                    "username": body.username.trim(),
                }),
            )
            .with_header("Set-Cookie", cookie)
        }
        Ok(None) => HttpResponse::error(401, "Неверный логин или пароль"),
        Err(e) => HttpResponse::error(500, format!("login error: {e}")),
    }
}

fn handle_logout(state: &AppState, req: &HttpRequest) -> HttpResponse {
    if let Some(token) = req.cookie(SESSION_COOKIE) {
        let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
        let _ = db.delete_session(token);
    }
    let secure_flag = if req.is_https() { "; Secure" } else { "" };
    let cookie =
        format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure_flag}");
    HttpResponse::json(200, &json!({ "ok": true })).with_header("Set-Cookie", cookie)
}

fn handle_auth_me(state: &AppState, req: &HttpRequest) -> HttpResponse {
    match require_session(state, req) {
        Ok(user) => HttpResponse::json(
            200,
            &json!({
                "authenticated": true,
                "username": user.username,
            }),
        ),
        Err(_) => HttpResponse::json(
            200,
            &json!({
                "authenticated": false,
                "username": null,
            }),
        ),
    }
}

fn require_session(state: &AppState, req: &HttpRequest) -> Result<SessionUser, HttpResponse> {
    let Some(token) = req.cookie(SESSION_COOKIE) else {
        return Err(HttpResponse::error(401, "authentication required"));
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.validate_session(token, now_secs()) {
        Ok(Some(user)) => Ok(user),
        Ok(None) => Err(HttpResponse::error(401, "session expired or invalid")),
        Err(e) => Err(HttpResponse::error(500, format!("session error: {e}"))),
    }
}

// --- Admin Routes ---

fn handle_admin(state: &AppState, req: &HttpRequest, method: &str, path: &str) -> HttpResponse {
    let _user = match require_session(state, req) {
        Ok(u) => u,
        Err(resp) => return resp,
    };

    let sub = &path["/api/v1/admin/".len()..];
    let segments: Vec<&str> = sub.split('/').collect();

    match (method, segments.as_slice()) {
        ("GET", ["overview"]) => admin_overview(state),

        ("POST", ["agents", "update-all"]) => admin_queue_updates(state, req, None),
        ("POST", ["agents", id, "update"]) => match id.parse::<i64>() {
            Ok(id) if id > 0 => admin_queue_updates(state, req, Some(id)),
            _ => HttpResponse::error(400, "invalid agent id"),
        },
        ("GET", ["agents"]) => admin_list_agents(state),
        ("POST", ["agents"]) => admin_create_agent(state, req),
        ("PUT", ["agents", id_str]) => admin_update_agent(state, req, id_str),
        ("POST", ["agents", id_str, "rotate-token"]) => admin_rotate_token(state, req, id_str, false),
        ("POST", ["agents", id_str, "reissue"]) => admin_rotate_token(state, req, id_str, true),
        ("DELETE", ["agents", id_str]) => admin_delete_agent(state, id_str),

        ("GET", ["lists"]) => admin_list_lists(state),
        ("POST", ["lists"]) => admin_add_list(state, req),
        ("DELETE", ["lists", id_str]) => admin_delete_list(state, id_str),

        ("GET", ["profiles"]) => admin_list_profiles(state),
        ("POST", ["profiles"]) => admin_create_profile(state, req),
        ("POST", ["profiles", id_str, "apply"]) => admin_apply_profile(state, req, id_str),
        ("PUT", ["profiles", id_str]) => admin_update_profile(state, req, id_str),
        ("DELETE", ["profiles", id_str]) => admin_delete_profile(state, id_str),

        ("GET", ["events"]) => admin_events(state, req),

        _ => HttpResponse::error(404, "unknown admin endpoint"),
    }
}

fn parse_id(raw: &str) -> Result<i64, HttpResponse> {
    raw.parse::<i64>()
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| HttpResponse::error(400, "invalid numeric id"))
}

fn admin_overview(state: &AppState) -> HttpResponse {
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.overview(now_secs()) {
        Ok(stats) => HttpResponse::json(200, &stats),
        Err(e) => HttpResponse::error(500, format!("overview error: {e}")),
    }
}

fn admin_queue_updates(state: &AppState, req: &HttpRequest, agent: Option<i64>) -> HttpResponse {
    // Explicit, non-simple request. Never accept a command, URL or version.
    if req.header("x-rustguard-action") != Some("update")
        || serde_json::from_slice::<serde_json::Value>(&req.body).ok() != Some(json!({}))
    {
        return HttpResponse::error(400, "invalid update request");
    }
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.queue_updates(agent, now_secs()) {
        Ok((queued, pending, legacy)) => HttpResponse::json(200, &json!({
            "queued":queued, "pending":pending, "legacy":legacy
        })),
        Err(e) => HttpResponse::error(400, e.to_string()),
    }
}

fn admin_list_agents(state: &AppState) -> HttpResponse {
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.list_agents(now_secs()) {
        Ok(agents) => HttpResponse::json(200, &json!({ "agents": agents })),
        Err(e) => HttpResponse::error(500, format!("list agents error: {e}")),
    }
}

#[derive(Deserialize)]
struct AgentUpsertReq {
    #[serde(default)]
    name: String,
    #[serde(default)]
    group_name: String,
    #[serde(default)]
    profile_id: Option<i64>,
}

fn build_onboarding_commands(server_url: &str, token: &str) -> (String, String) {
    let safe_url = server_url.replace('\'', "''");
    let safe_tok = token.replace('\'', "''");
    let modern = format!(
        "& ([scriptblock]::Create((irm '{INSTALL_SCRIPT_URL}'))) -ServerUrl '{safe_url}' -Token '{safe_tok}'"
    );
    let legacy = format!(
        "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; & ([scriptblock]::Create((New-Object Net.WebClient).DownloadString('{INSTALL_SCRIPT_URL}'))) -ServerUrl '{safe_url}' -Token '{safe_tok}'"
    );
    (modern, legacy)
}

fn admin_create_agent(state: &AppState, req: &HttpRequest) -> HttpResponse {
    let body: AgentUpsertReq = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => return HttpResponse::error(400, format!("invalid JSON: {e}")),
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.create_agent(&body.name, &body.group_name, body.profile_id, now_secs()) {
        Ok((agent, token)) => {
            let server_url = state.effective_server_url(req);
            let (install_cmd_modern, install_cmd_legacy) =
                build_onboarding_commands(&server_url, &token);
            HttpResponse::json(
                201,
                &json!({
                    "ok": true,
                    "agent": agent,
                    "token": token,
                    "server_url": server_url,
                    "install_cmd_modern": install_cmd_modern,
                    "install_cmd_legacy": install_cmd_legacy,
                }),
            )
        }
        Err(e) => HttpResponse::error(400, e.to_string()),
    }
}

fn admin_update_agent(state: &AppState, req: &HttpRequest, id_str: &str) -> HttpResponse {
    let id = match parse_id(id_str) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let body: AgentUpsertReq = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => return HttpResponse::error(400, format!("invalid JSON: {e}")),
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.update_agent(id, &body.name, &body.group_name, body.profile_id, now_secs()) {
        Ok(Some(agent)) => HttpResponse::json(200, &json!({ "ok": true, "agent": agent })),
        Ok(None) => HttpResponse::error(404, "agent not found"),
        Err(e) => HttpResponse::error(400, e.to_string()),
    }
}

fn admin_rotate_token(state: &AppState, req: &HttpRequest, id_str: &str, pending_only: bool) -> HttpResponse {
    let id = match parse_id(id_str) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    // The same DB guard also serializes the first successful agent sync.
    // A stale "get new command" action must never revoke a connected agent.
    if pending_only {
        if req.header("x-rustguard-action") != Some("reissue") {
            return HttpResponse::error(400, "invalid onboarding request");
        }
        match db.get_agent(id, now_secs()) {
            Ok(Some(a)) if a.last_seen_at.is_some() => {
                return HttpResponse::error(409, "Сервер уже подключён. Токен сохранён.");
            }
            Ok(Some(_)) => {}
            Ok(None) => return HttpResponse::error(404, "Сервер не найден"),
            Err(e) => return HttpResponse::error(500, e.to_string()),
        }
    }
    match db.rotate_agent_token(id, now_secs()) {
        Ok(Some((agent, token))) => {
            let server_url = state.effective_server_url(req);
            let (install_cmd_modern, install_cmd_legacy) =
                build_onboarding_commands(&server_url, &token);
            HttpResponse::json(
                200,
                &json!({
                    "ok": true,
                    "agent": agent,
                    "token": token,
                    "server_url": server_url,
                    "install_cmd_modern": install_cmd_modern,
                    "install_cmd_legacy": install_cmd_legacy,
                }),
            )
        }
        Ok(None) => HttpResponse::error(404, "agent not found"),
        Err(e) => HttpResponse::error(500, e.to_string()),
    }
}

fn admin_delete_agent(state: &AppState, id_str: &str) -> HttpResponse {
    let id = match parse_id(id_str) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.delete_agent(id) {
        Ok(true) => HttpResponse::json(200, &json!({ "ok": true })),
        Ok(false) => HttpResponse::error(404, "agent not found"),
        Err(e) => HttpResponse::error(500, e.to_string()),
    }
}

fn admin_list_lists(state: &AppState) -> HttpResponse {
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.list_global_lists(now_secs()) {
        Ok((revision, items)) => {
            let countries: std::collections::BTreeMap<_, _> = items.iter()
                .filter_map(|i| state.countries.lookup(&i.address).map(|cc| (&i.address, cc)))
                .collect();
            HttpResponse::json(200, &json!({
                "revision": revision, "items": items, "countries": countries,
            }))
        }
        Err(e) => HttpResponse::error(500, format!("list error: {e}")),
    }
}

#[derive(Deserialize)]
struct AddListReq {
    allow: bool,
    address: String,
    #[serde(default)]
    seconds: Option<u64>,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    comment: String,
}

fn admin_add_list(state: &AppState, req: &HttpRequest) -> HttpResponse {
    let body: AddListReq = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => return HttpResponse::error(400, format!("invalid JSON: {e}")),
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.add_global_list(
        body.allow,
        &body.address,
        body.seconds,
        &body.scope,
        "manual",
        &body.comment,
        now_secs(),
    ) {
        Ok((item, revision)) => HttpResponse::json(
            201,
            &json!({
                "ok": true,
                "revision": revision,
                "item": item,
            }),
        ),
        Err(e) => HttpResponse::error(400, e.to_string()),
    }
}

fn admin_delete_list(state: &AppState, id_str: &str) -> HttpResponse {
    let id = match parse_id(id_str) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.delete_global_list(id) {
        Ok(Some(revision)) => HttpResponse::json(200, &json!({ "ok": true, "revision": revision })),
        Ok(None) => HttpResponse::error(404, "list item not found"),
        Err(e) => HttpResponse::error(500, e.to_string()),
    }
}

fn admin_list_profiles(state: &AppState) -> HttpResponse {
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.list_profiles() {
        Ok(profiles) => HttpResponse::json(200, &json!({ "profiles": profiles })),
        Err(e) => HttpResponse::error(500, e.to_string()),
    }
}

fn admin_create_profile(state: &AppState, req: &HttpRequest) -> HttpResponse {
    let input: ProfileInput = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(e) => return HttpResponse::error(400, format!("invalid profile JSON: {e}")),
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.create_profile(&input, now_secs()) {
        Ok(profile) => HttpResponse::json(201, &json!({ "ok": true, "profile": profile })),
        Err(e) => HttpResponse::error(400, e.to_string()),
    }
}

fn admin_update_profile(state: &AppState, req: &HttpRequest, id_str: &str) -> HttpResponse {
    let id = match parse_id(id_str) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let input: ProfileInput = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(e) => return HttpResponse::error(400, format!("invalid profile JSON: {e}")),
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.update_profile(id, &input, now_secs()) {
        Ok(Some(profile)) => HttpResponse::json(200, &json!({ "ok": true, "profile": profile })),
        Ok(None) => HttpResponse::error(404, "profile not found"),
        Err(e) => HttpResponse::error(400, e.to_string()),
    }
}

fn admin_apply_profile(state: &AppState, req: &HttpRequest, raw: &str) -> HttpResponse {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Apply { revision: u64, agent_id: Option<i64> }
    let id = match parse_id(raw) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Ok(body) = serde_json::from_slice::<Apply>(&req.body) else {
        return HttpResponse::error(400, "Проверьте номер редакции и устройство.");
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.reapply_profile(id, body.revision, body.agent_id) {
        Ok(count) => HttpResponse::json(200, &json!({"ok": true, "queued": count})),
        Err(e) => HttpResponse::error(409, e.to_string()),
    }
}

fn admin_delete_profile(state: &AppState, id_str: &str) -> HttpResponse {
    let id = match parse_id(id_str) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.delete_profile(id) {
        Ok(true) => HttpResponse::json(200, &json!({ "ok": true })),
        Ok(false) => HttpResponse::error(404, "profile not found"),
        Err(e) => HttpResponse::error(500, e.to_string()),
    }
}

fn admin_events(state: &AppState, req: &HttpRequest) -> HttpResponse {
    let limit = req
        .query_param("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100);
    let agent_id = req
        .query_param("agent_id")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&v| v > 0);
    let q = req.query_param("q").map(str::to_string);
    let protocol = req.query_param("protocol").map(str::to_string);

    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.query_events(&EventQuery {
        ip: req.query_param("ip").map(str::to_string),
        limit,
        q,
        agent_id,
        protocol,
    }) {
        Ok(events) => {
            let countries: std::collections::BTreeMap<_, _> = events.iter()
                .filter_map(|e| state.countries.lookup(&e.ip).map(|cc| (&e.ip, cc)))
                .collect();
            HttpResponse::json(200, &json!({ "events": events, "countries": countries }))
        }
        Err(e) => HttpResponse::error(500, e.to_string()),
    }
}
