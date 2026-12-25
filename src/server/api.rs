use crate::bg::LatestReleaseInfo;
use crate::db::{
    AgentSyncRequest, EventQuery, OverviewStats, ProfileInput, SESSION_TTL_SECS, ServerDb,
    ServerSettings, SessionUser, ThreatFeedInput, is_private_or_special, now_secs,
};
use crate::http::{HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, RwLock};

const SESSION_COOKIE: &str = "rg_session";
const INSTALL_SCRIPT_URL: &str =
    "https://raw.githubusercontent.com/onepyad/RustGuard/main/scripts/install-online.ps1";

const LOGIN_WINDOW_SECS: u64 = 300;
const LOGIN_MAX_ATTEMPTS: usize = 5;
const LOGIN_BLOCK_SECS: u64 = 900;
const LOGIN_MAX_ENTRIES: usize = 4096;

#[derive(Default)]
struct LoginAttemptState {
    failures: Vec<u64>,
    blocked_until: Option<u64>,
}

pub struct LoginRateLimiter {
    inner: Mutex<HashMap<String, LoginAttemptState>>,
}

impl LoginRateLimiter {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_blocked(&self, ip: &str, now: u64) -> Option<u64> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = map.get_mut(ip)
            && let Some(until) = state.blocked_until
        {
            if until > now {
                return Some(until - now);
            }
            state.blocked_until = None;
            state.failures.clear();
        }
        None
    }

    pub fn record_failure(&self, ip: &str, now: u64) -> Option<u64> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= LOGIN_MAX_ENTRIES && !map.contains_key(ip) {
            let cutoff = now.saturating_sub(LOGIN_WINDOW_SECS);
            map.retain(|_, st| {
                st.blocked_until.is_some_and(|u| u > now)
                    || st.failures.iter().any(|&ts| ts >= cutoff)
            });
            if map.len() >= LOGIN_MAX_ENTRIES
                && let Some(evict_key) = map.keys().next().cloned()
            {
                map.remove(&evict_key);
            }
        }
        let entry = map.entry(ip.to_string()).or_default();
        let cutoff = now.saturating_sub(LOGIN_WINDOW_SECS);
        entry.failures.retain(|&ts| ts >= cutoff);
        entry.failures.push(now);
        if entry.failures.len() >= LOGIN_MAX_ATTEMPTS {
            entry.blocked_until = Some(now.saturating_add(LOGIN_BLOCK_SECS));
            entry.failures.clear();
            return Some(LOGIN_BLOCK_SECS);
        }
        None
    }

    pub fn record_success(&self, ip: &str) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(ip);
    }
}

fn extract_client_ip(req: &HttpRequest) -> String {
    let peer = req.peer_ip.trim();
    let is_trusted_proxy = peer
        .parse::<IpAddr>()
        .ok()
        .is_some_and(is_private_or_special);
    if is_trusted_proxy {
        if let Some(xff) = req.header("x-forwarded-for")
            && let Some(first) = xff.split(',').next().map(str::trim).filter(|s| !s.is_empty())
        {
            return first.chars().take(64).collect();
        }
        if let Some(real_ip) = req.header("x-real-ip").map(str::trim).filter(|s| !s.is_empty()) {
            return real_ip.chars().take(64).collect();
        }
    }
    if peer.is_empty() {
        "unknown".to_string()
    } else {
        peer.to_string()
    }
}

pub struct AppState {
    pub diagnostics: Mutex<crate::diagnostics::Batch>,
    pub db: Mutex<ServerDb>,
    pub public_url: Option<String>,
    countries: crate::country::Countries,
    pub login_limiter: LoginRateLimiter,
    pub latest_release: RwLock<LatestReleaseInfo>,
}

impl AppState {
    pub fn new(db: ServerDb, public_url: Option<String>) -> Self {
        let cleaned = public_url
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());
        Self {
            db: Mutex::new(db),
            diagnostics: Mutex::default(),
            countries: crate::country::Countries::load(&std::env::var_os("RUSTGUARD_GEO_DIR")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| "/usr/local/share/rustguard".into())),
            public_url: cleaned,
            login_limiter: LoginRateLimiter::new(),
            latest_release: RwLock::new(LatestReleaseInfo::default()),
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

static PAGE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    include_str!("ui.html")
        .replace(
            "/* RUSTGUARD_TOOLS_STYLE */",
            include_str!("ui/operations.css"),
        )
        .replace(
            "/* RUSTGUARD_TOOLS_SCRIPT */",
            concat!(
                include_str!("ui/operations.js"),
                "\n",
                include_str!("ui/profiles.js"),
                "\n",
                include_str!("ui/maintenance.js")
            ),
        )
});

pub fn handle_request(state: &AppState, req: &HttpRequest) -> HttpResponse {
    let method = req.method.as_str();
    let path = req.path.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };

    match (method, path) {
        ("GET", "/") => HttpResponse::html(&PAGE),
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

fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Serialize)]
struct TimedSync {
    #[serde(flatten)]
    response: crate::db::AgentSyncResponse,
    #[serde(skip_serializing_if = "Option::is_none")]
    diagnostic_job: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    time_sync_job: Option<String>,
    received_ms: u64,
    sent_ms: u64,
}

fn handle_agent_sync(state: &AppState, req: &HttpRequest) -> HttpResponse {
    let received_ms = unix_millis();
    let Some(token) = extract_bearer_token(req) else {
        return HttpResponse::error(401, "missing or invalid Authorization Bearer token");
    };
    let decoded;
    let (body, gzip) = match req.header("content-encoding") {
        None => (req.body.as_slice(), false),
        Some(enc) if enc.eq_ignore_ascii_case("identity") => (req.body.as_slice(), false),
        Some(enc) if enc.eq_ignore_ascii_case("gzip") => {
            // Authenticate before inflation. Re-check the token in the normal sync transaction.
            if !matches!(state.db.lock().unwrap_or_else(|e| e.into_inner()).find_agent_by_token(token), Ok(Some(_))) {
                return HttpResponse::error(401, "invalid agent token");
            }
            let Some(data) = guard_core::diagnostic_wire::gunzip_sync(&req.body) else {
                return HttpResponse::error(400, "invalid or oversized gzip");
            };
            decoded = data;
            (decoded.as_slice(), true)
        }
        _ => return HttpResponse::error(415, "unsupported content encoding"),
    };
    let payload: AgentSyncRequest = match serde_json::from_slice(body) {
        Ok(p) => p,
        Err(e) => return HttpResponse::error(400, format!("invalid JSON payload: {e}")),
    };

    let (result, cb_alert, time_sync_job) = {
        let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
        let agent = match db.find_agent_by_token(token) {
            Ok(Some(a)) => a,
            Ok(None) => return HttpResponse::error(401, "invalid agent token"),
            Err(e) => return HttpResponse::error(500, format!("database error: {e}")),
        };
        let was_tripped = db.get_circuit_breaker().map(|c| c.tripped).unwrap_or(false);
        let res = db.process_agent_sync(&agent, &payload, now_secs());
        // A telemetry failure must not invalidate a committed policy or update receipt.
        if res.is_ok() && !payload.health.is_null()
            && let Err(err) = crate::health::record(&db, agent.id, received_ms, &payload.health)
        {
            eprintln!("health sample rejected for agent {}: {err}", agent.id);
        }
        let alert = if !was_tripped
            && let Ok(cb) = db.get_circuit_breaker()
            && cb.tripped
            && let Ok(settings) = db.get_settings()
        {
            Some((
                settings,
                cb.reason
                    .unwrap_or_else(|| "превышен лимит глобальных автобанов".to_string()),
            ))
        } else {
            None
        };
        let time_sync_job = if res.is_ok() {
            crate::time_sync::exchange(&db, agent.id, &payload.health["time_sync"], now_secs())
                .unwrap_or_else(|e| {
                    eprintln!("time sync exchange failed for agent {}: {e}", agent.id);
                    None
                })
        } else { None };
        (res, alert, time_sync_job)
    };

    if let Some((settings, reason)) = cb_alert {
        let _ = std::thread::Builder::new()
            .name("rg-cb-alert".to_string())
            .spawn(move || {
                let text = format!("[RustGuard] Аварийный предохранитель сработал: {reason}");
                let _ = crate::bg::dispatch_alert(&settings, "circuit_breaker", &text);
            });
    }

    match result {
        Ok(resp) => {
            let job = state.diagnostics.lock().unwrap_or_else(|e| e.into_inner())
                .receive(resp.agent_id, body, now_secs(), gzip.then_some(req.body.len()));
            HttpResponse::json(200, &TimedSync {
                response: resp,
                diagnostic_job: job,
                time_sync_job,
                received_ms,
                sent_ms: unix_millis(),
            })
        }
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
    let client_ip = extract_client_ip(req);
    let now = now_secs();
    if let Some(retry_after) = state.login_limiter.check_blocked(&client_ip, now) {
        return HttpResponse::error(
            429,
            format!("Слишком много неудачных попыток входа. Повторите через {retry_after} сек."),
        )
        .with_header("Retry-After", retry_after.to_string());
    }

    let body: LoginRequest = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(_) => return HttpResponse::error(400, "invalid JSON login payload"),
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.login(&body.username, &body.password, now) {
        Ok(Some(token)) => {
            let _ = db.record_admin(&body.username, "auth/login", 200, "", now);
            state.login_limiter.record_success(&client_ip);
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
        Ok(None) => {
            let _ = db.record_admin("anonymous", "auth/login", 401, "", now);
            if let Some(retry_after) = state.login_limiter.record_failure(&client_ip, now) {
                HttpResponse::error(
                    429,
                    format!(
                        "Слишком много неудачных попыток входа. Повторите через {retry_after} сек."
                    ),
                )
                .with_header("Retry-After", retry_after.to_string())
            } else {
                HttpResponse::error(401, "Неверный логин или пароль")
            }
        }
        Err(e) => HttpResponse::error(500, format!("login error: {e}")),
    }
}

fn handle_logout(state: &AppState, req: &HttpRequest) -> HttpResponse {
    if let Some(token) = req.cookie(SESSION_COOKIE) {
        let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(Some(user)) = db.validate_session(token, now_secs()) {
            let _ = db.record_admin(&user.username, "auth/logout", 200, "", now_secs());
        }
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
    let user = match require_session(state, req) {
        Ok(u) => u,
        Err(resp) => return resp,
    };

    let sub = &path["/api/v1/admin/".len()..];
    let segments: Vec<&str> = sub.split('/').collect();

    let response = (|| match (method, segments.as_slice()) {
        (_, ["manage", rest @ ..]) => crate::operations::serve(state, req, rest),
        ("POST", ["auth", "change-password"]) => admin_change_password(state, req, &user),

        ("GET", ["overview"]) => admin_overview(state),
        ("GET", ["analytics"]) => admin_analytics(state),
        ("GET", ["health"]) => {
            let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
            match crate::health::snapshot(&db, now_secs()) {
                Ok(snapshot) => HttpResponse::json(200, &snapshot),
                Err(_) => HttpResponse::error(500, "Не удалось получить состояние агентов"),
            }
        }
        ("POST", ["health", "resync-all"]) => admin_time_sync(state, req, &user, None),
        ("POST", ["health", id, "resync"]) => match id.parse::<i64>() {
            Ok(id) if id > 0 => admin_time_sync(state, req, &user, Some(id)),
            _ => HttpResponse::error(400, "invalid agent id"),
        },
        (_, ["diagnostics"] | ["diagnostics", _]) => {
            let now = now_secs();
            let ids = if method == "POST" {
                match state.db.lock().unwrap_or_else(|e| e.into_inner()).list_agents(now) {
                    Ok(agents) => agents.into_iter().map(|a| a.id).collect::<Vec<_>>(),
                    Err(_) => return HttpResponse::error(500, "agents unavailable"),
                }
            } else { Vec::new() };
            state.diagnostics.lock().unwrap_or_else(|e| e.into_inner())
                .admin(req, segments.get(1).copied(), &ids, now)
        }

        ("GET", ["settings"]) => admin_get_settings(state),
        ("PUT", ["settings"]) => admin_put_settings(state, req),
        ("POST", ["settings", "test-alert"]) => admin_test_alert(state),

        ("POST", ["circuit-breaker", "reset"]) => admin_reset_circuit_breaker(state),

        ("GET", ["feeds"]) => admin_list_feeds(state),
        ("POST", ["feeds"]) => admin_create_feed(state, req),
        ("PUT", ["feeds", id_str]) => admin_update_feed(state, req, id_str),
        ("DELETE", ["feeds", id_str]) => admin_delete_feed(state, id_str),
        ("POST", ["feeds", id_str, "approve"]) => {
            let Ok(id) = id_str.parse::<i64>() else {
                return HttpResponse::error(400, "invalid feed");
            };
            let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
            match db.approve_feed(id, v["token"].as_str().unwrap_or(""), now_secs()) {
                Ok(n) => HttpResponse::json(200, &json!({"ok":true,"count":n})),
                Err(e) => HttpResponse::error(409, e.to_string()),
            }
        }
        ("POST", ["feeds", id_str, "refresh"]) => admin_refresh_feed(state, id_str),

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

        ("GET", ["lists", "page"]) => admin_list_page(state, req),
        ("GET", ["lists", "sources"]) => {
            let Some(ip) = req.query_param("ip") else {
                return HttpResponse::error(400, "missing ip");
            };
            let rows = state.db.lock().unwrap_or_else(|e| e.into_inner()).list_sources(ip, now_secs());
            match rows {
                Ok(items) => HttpResponse::json(200, &json!({"items":items})),
                Err(_) => HttpResponse::error(500, "list sources unavailable"),
            }
        }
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
    })();
    if method != "GET" {
        let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
        crate::operations::audit(&db, &user.username, req, &segments, &response);
    }
    response
}

fn parse_id(raw: &str) -> Result<i64, HttpResponse> {
    raw.parse::<i64>()
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| HttpResponse::error(400, "invalid numeric id"))
}

#[derive(Serialize)]
struct OverviewResponse {
    #[serde(flatten)]
    stats: OverviewStats,
    server_version: &'static str,
    latest_server_version: Option<String>,
    server_update_available: bool,
    server_release_url: Option<String>,
}

fn admin_overview(state: &AppState) -> HttpResponse {
    let stats = {
        let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
        match db.overview(now_secs()) {
            Ok(stats) => stats,
            Err(e) => return HttpResponse::error(500, format!("overview error: {e}")),
        }
    };
    let current = env!("CARGO_PKG_VERSION");
    let release = state
        .latest_release
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    let update_available = release
        .latest_version
        .as_deref()
        .is_some_and(|lat| crate::bg::is_newer_version(current, lat));
    HttpResponse::json(
        200,
        &OverviewResponse {
            stats,
            server_version: current,
            latest_server_version: release.latest_version,
            server_update_available: update_available,
            server_release_url: release.release_url,
        },
    )
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    current_password: String,
    new_password: String,
}

fn admin_change_password(
    state: &AppState,
    req: &HttpRequest,
    user: &SessionUser,
) -> HttpResponse {
    let body: ChangePasswordReq = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => return HttpResponse::error(400, format!("invalid JSON: {e}")),
    };
    let current_token = req.cookie(SESSION_COOKIE);
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.change_password(
        &user.username,
        &body.current_password,
        &body.new_password,
        current_token,
    ) {
        Ok(true) => HttpResponse::json(200, &json!({ "ok": true })),
        Ok(false) => HttpResponse::error(400, "Неверный текущий пароль"),
        Err(e) => HttpResponse::error(400, e.to_string()),
    }
}

fn admin_analytics(state: &AppState) -> HttpResponse {
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.analytics(now_secs(), &state.countries) {
        Ok(data) => HttpResponse::json(200, &data),
        Err(e) => HttpResponse::error(500, format!("analytics error: {e}")),
    }
}

fn admin_get_settings(state: &AppState) -> HttpResponse {
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.get_settings() {
        Ok(s) => HttpResponse::json(200, &s.to_view()),
        Err(e) => HttpResponse::error(500, format!("settings error: {e}")),
    }
}

#[derive(Deserialize)]
#[serde(default)]
struct SettingsUpdateReq {
    telegram_bot_token: String,
    clear_telegram_bot_token: bool,
    telegram_chat_id: String,
    webhook_url: String,
    offline_alert_mins: u64,
    spike_threshold_per_min: u32,
    alert_on_firewall_off: bool,
    alert_on_health: bool,
    alert_on_update_error: bool,
    cloud_escalation_min_agents: u32,
    cloud_escalation_ban_secs: u64,
    circuit_breaker_limit_per_min: u32,
}

impl Default for SettingsUpdateReq {
    fn default() -> Self {
        let d = ServerSettings::default();
        Self {
            telegram_bot_token: d.telegram_bot_token,
            clear_telegram_bot_token: false,
            telegram_chat_id: d.telegram_chat_id,
            webhook_url: d.webhook_url,
            offline_alert_mins: d.offline_alert_mins,
            spike_threshold_per_min: d.spike_threshold_per_min,
            alert_on_firewall_off: d.alert_on_firewall_off,
            alert_on_health: d.alert_on_health,
            alert_on_update_error: d.alert_on_update_error,
            cloud_escalation_min_agents: d.cloud_escalation_min_agents,
            cloud_escalation_ban_secs: d.cloud_escalation_ban_secs,
            circuit_breaker_limit_per_min: d.circuit_breaker_limit_per_min,
        }
    }
}

fn admin_put_settings(state: &AppState, req: &HttpRequest) -> HttpResponse {
    let body: SettingsUpdateReq = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => return HttpResponse::error(400, format!("invalid settings JSON: {e}")),
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let existing = match db.get_settings() {
        Ok(s) => s,
        Err(e) => return HttpResponse::error(500, format!("settings load error: {e}")),
    };
    let token = if body.clear_telegram_bot_token {
        String::new()
    } else if body.telegram_bot_token.trim().is_empty() {
        existing.telegram_bot_token
    } else {
        body.telegram_bot_token.trim().to_string()
    };
    let next = ServerSettings {
        telegram_bot_token: token,
        telegram_chat_id: body.telegram_chat_id.trim().to_string(),
        webhook_url: body.webhook_url.trim().to_string(),
        offline_alert_mins: body.offline_alert_mins,
        spike_threshold_per_min: body.spike_threshold_per_min,
        alert_on_firewall_off: body.alert_on_firewall_off,
        alert_on_health: body.alert_on_health,
        alert_on_update_error: body.alert_on_update_error,
        cloud_escalation_min_agents: body.cloud_escalation_min_agents,
        cloud_escalation_ban_secs: body.cloud_escalation_ban_secs,
        circuit_breaker_limit_per_min: body.circuit_breaker_limit_per_min,
    };
    match db.save_settings(&next) {
        Ok(()) => HttpResponse::json(200, &json!({ "ok": true, "settings": next.to_view() })),
        Err(e) => HttpResponse::error(400, e.to_string()),
    }
}

fn admin_test_alert(state: &AppState) -> HttpResponse {
    let settings = {
        let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
        match db.get_settings() {
            Ok(s) => s,
            Err(e) => return HttpResponse::error(500, format!("settings error: {e}")),
        }
    };
    let has_tg = !settings.telegram_bot_token.trim().is_empty()
        && !settings.telegram_chat_id.trim().is_empty();
    let has_wh = !settings.webhook_url.trim().is_empty();
    if !has_tg && !has_wh {
        return HttpResponse::error(
            400,
            "Не настроен ни Telegram, ни Webhook для отправки уведомлений",
        );
    }
    let (sent, errors) = crate::bg::dispatch_alert(
        &settings,
        "test",
        "[RustGuard] Тестовое уведомление от сервера управления.",
    );
    if sent == 0 && !errors.is_empty() {
        return HttpResponse::error(500, errors.join("; "));
    }
    HttpResponse::json(
        200,
        &json!({
            "ok": true,
            "sent": sent,
            "errors": errors,
        }),
    )
}

fn admin_reset_circuit_breaker(state: &AppState) -> HttpResponse {
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.reset_circuit_breaker() {
        Ok(()) => HttpResponse::json(200, &json!({ "ok": true })),
        Err(e) => HttpResponse::error(500, format!("reset circuit breaker error: {e}")),
    }
}

fn admin_list_feeds(state: &AppState) -> HttpResponse {
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.list_feeds() {
        Ok(feeds) => HttpResponse::json(200, &json!({ "feeds": feeds })),
        Err(e) => HttpResponse::error(500, format!("list feeds error: {e}")),
    }
}

fn admin_create_feed(state: &AppState, req: &HttpRequest) -> HttpResponse {
    let input: ThreatFeedInput = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => return HttpResponse::error(400, format!("invalid feed JSON: {e}")),
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.create_feed(&input) {
        Ok(feed) => HttpResponse::json(201, &json!({ "ok": true, "feed": feed })),
        Err(e) => HttpResponse::error(400, e.to_string()),
    }
}

fn admin_update_feed(state: &AppState, req: &HttpRequest, id_str: &str) -> HttpResponse {
    let id = match parse_id(id_str) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let input: ThreatFeedInput = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => return HttpResponse::error(400, format!("invalid feed JSON: {e}")),
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.update_feed(id, &input) {
        Ok(Some(feed)) => HttpResponse::json(200, &json!({ "ok": true, "feed": feed })),
        Ok(None) => HttpResponse::error(404, "feed not found"),
        Err(e) => HttpResponse::error(400, e.to_string()),
    }
}

fn admin_delete_feed(state: &AppState, id_str: &str) -> HttpResponse {
    let id = match parse_id(id_str) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match db.delete_feed(id) {
        Ok(true) => HttpResponse::json(200, &json!({ "ok": true })),
        Ok(false) => HttpResponse::error(404, "feed not found"),
        Err(e) => HttpResponse::error(500, e.to_string()),
    }
}

fn admin_refresh_feed(state: &AppState, id_str: &str) -> HttpResponse {
    let id = match parse_id(id_str) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match crate::bg::refresh_feed_now(state, id) {
        Ok(Some(feed)) => HttpResponse::json(200, &json!({ "ok": true, "feed": feed })),
        Ok(None) => HttpResponse::error(404, "feed not found"),
        Err(e) => HttpResponse::error(500, e.to_string()),
    }
}

fn admin_time_sync(state: &AppState, req: &HttpRequest, user: &SessionUser, agent: Option<i64>) -> HttpResponse {
    if req.header("x-rustguard-action") != Some("resync-time")
        || serde_json::from_slice::<serde_json::Value>(&req.body).ok() != Some(json!({}))
    {
        return HttpResponse::error(400, "invalid time sync request");
    }
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    match crate::time_sync::queue(&db, agent, &user.username, now_secs()) {
        Ok(result) => HttpResponse::json(200, &result),
        Err(e) => HttpResponse::error(400, e.to_string()),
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

fn admin_list_page(state: &AppState, req: &HttpRequest) -> HttpResponse {
    let allow = match req.query_param("kind") {
        Some("allow") => true,
        Some("deny") => false,
        _ => return HttpResponse::error(400, "invalid list kind"),
    };
    let number = |name| req.query_param(name).and_then(|v| v.parse::<u64>().ok());
    let q = req.query_param("q").unwrap_or("").trim();
    if q.chars().count() > 128 {
        return HttpResponse::error(400, "search too long");
    }
    let result = state.db.lock().unwrap_or_else(|e| e.into_inner())
        .list_page(now_secs(), allow, q, number("page").unwrap_or(1), number("size").unwrap_or(50));
    let Ok(page) = result else {
        return HttpResponse::error(500, "list page unavailable");
    };
    let countries: std::collections::BTreeMap<_, _> = page.items.iter()
        .filter_map(|i| state.countries.lookup(&i.address).map(|cc| (&i.address, cc)))
        .collect();
    HttpResponse::json(200, &json!({"list":page,"countries":countries}))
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
    if let Some(expected) = serde_json::from_slice::<serde_json::Value>(&req.body)
        .ok()
        .and_then(|v| v["expected_revision"].as_u64())
        && !matches!(db.get_profile(id),Ok(Some(p)) if p.revision==expected)
    {
        return HttpResponse::error(409, "Профиль изменён. Загрузите текущую редакцию");
    }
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
        category: req.query_param("category").map(str::to_string),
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
