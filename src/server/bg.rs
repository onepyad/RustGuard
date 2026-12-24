use crate::api::AppState;
use crate::db::{
    DEFAULT_FEED_MAX_IPS, ServerSettings, ThreatFeed, now_secs, parse_feed_ips, validate_http_url,
};
use anyhow::{Context, Result, bail};
use guard_core::UpdatePhase;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const ALERT_COOLDOWN_SECS: u64 = 1800;
const RELEASE_CHECK_INTERVAL_SECS: u64 = 3600;
const TICK_INTERVAL: Duration = Duration::from_secs(30);
const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/onepyad/RustGuard/releases/latest";

#[derive(Debug, Clone, Default, Serialize)]
pub struct LatestReleaseInfo {
    pub latest_version: Option<String>,
    pub release_url: Option<String>,
    pub checked_at: Option<u64>,
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    let core = clean.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

pub fn send_telegram_alert(bot_token: &str, chat_id: &str, text: &str) -> Result<()> {
    let token = bot_token.trim();
    let chat = chat_id.trim();
    if token.is_empty() || chat.is_empty() {
        bail!("Telegram bot token or chat_id is empty");
    }
    if token.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("invalid Telegram bot token");
    }
    let url = format!("https://api.telegram.org/bot{token}/sendMessage");
    validate_http_url(&url)?;
    let body = serde_json::to_string(&json!({
        "chat_id": chat,
        "text": text,
    }))?;
    run_curl_post_json(&url, &body)
}

pub fn send_webhook_alert(
    url: &str,
    event_type: &str,
    text: &str,
    payload: Value,
) -> Result<()> {
    let clean_url = validate_http_url(url)?;
    let body = serde_json::to_string(&json!({
        "event": event_type,
        "text": text,
        "timestamp": now_secs(),
        "payload": payload,
    }))?;
    run_curl_post_json(&clean_url, &body)
}

fn run_curl_post_json(url: &str, body: &str) -> Result<()> {
    let output = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "15",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            body,
            url,
        ])
        .output()
        .context("failed to execute curl")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("curl failed ({}): {}", output.status, stderr.trim());
    }
    Ok(())
}

pub fn dispatch_alert(
    settings: &ServerSettings,
    event_type: &str,
    text: &str,
) -> (usize, Vec<String>) {
    let mut sent = 0usize;
    let mut errors = Vec::new();

    if !settings.telegram_bot_token.trim().is_empty() && !settings.telegram_chat_id.trim().is_empty()
    {
        match send_telegram_alert(&settings.telegram_bot_token, &settings.telegram_chat_id, text) {
            Ok(()) => sent += 1,
            Err(e) => errors.push(format!("Telegram: {e}")),
        }
    }

    if !settings.webhook_url.trim().is_empty() {
        match send_webhook_alert(
            &settings.webhook_url,
            event_type,
            text,
            json!({ "source": "rustguard-server" }),
        ) {
            Ok(()) => sent += 1,
            Err(e) => errors.push(format!("Webhook: {e}")),
        }
    }

    (sent, errors)
}

pub fn fetch_feed_body(url: &str) -> Result<String> {
    let clean_url = validate_http_url(url)?;
    let output = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--max-time",
            "30",
            "--max-filesize",
            "10485760",
            &clean_url,
        ])
        .output()
        .context("failed to execute curl for threat feed")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("feed fetch failed ({}): {}", output.status, stderr.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub fn refresh_feed_now(state: &AppState, feed_id: i64) -> Result<Option<ThreatFeed>> {
    let feed = {
        let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
        db.get_feed(feed_id)?
    };
    let Some(feed) = feed else {
        return Ok(None);
    };
    let now = now_secs();
    match fetch_feed_body(&feed.url) {
        Ok(body) => {
            let ips = parse_feed_ips(&body, DEFAULT_FEED_MAX_IPS);
            let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
            db.apply_feed_ips(feed_id, &ips, now)?;
            db.get_feed(feed_id)
        }
        Err(err) => {
            let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
            let _ = db.record_feed_error(feed_id, &err.to_string(), now);
            Err(err)
        }
    }
}

pub fn check_latest_release() -> Result<LatestReleaseInfo> {
    let output = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "15",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: rustguard-server",
            GITHUB_LATEST_RELEASE_URL,
        ])
        .output()
        .context("failed to execute curl for GitHub release check")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("GitHub release check failed: {}", stderr.trim());
    }
    let val: Value = serde_json::from_slice(&output.stdout)
        .context("invalid JSON from GitHub releases API")?;
    let tag = val
        .get("tag_name")
        .and_then(Value::as_str)
        .map(|s| s.trim().trim_start_matches(['v', 'V']).to_string())
        .filter(|s| !s.is_empty());
    let url = val
        .get("html_url")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Ok(LatestReleaseInfo {
        latest_version: tag,
        release_url: url,
        checked_at: Some(now_secs()),
    })
}

pub fn start_background_worker(state: Arc<AppState>) {
    let _ = thread::Builder::new()
        .name("rg-bg-worker".to_string())
        .spawn(move || {
            let mut alert_cooldowns: HashMap<String, u64> = HashMap::new();
            let mut last_release_check: u64 = 0;

            loop {
                let now = now_secs();
                state.diagnostics.lock().unwrap_or_else(|e| e.into_inner()).expire(now);

                // 1. Fleet monitoring & alerts
                run_monitor_tick(&state, &mut alert_cooldowns, now);

                // 2. Threat feeds refresh
                run_feeds_tick(&state, now);

                // 3. Server latest release check (every 6h)
                if last_release_check == 0
                    || now.saturating_sub(last_release_check) >= RELEASE_CHECK_INTERVAL_SECS
                {
                    last_release_check = now;
                    if let Ok(info) = check_latest_release()
                        && let Ok(mut guard) = state.latest_release.write()
                    {
                        *guard = info;
                    }
                }

                thread::sleep(TICK_INTERVAL);
            }
        });
}

fn run_monitor_tick(
    state: &AppState,
    alert_cooldowns: &mut HashMap<String, u64>,
    now: u64,
) {
    let snapshot = {
        let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(settings) = db.get_settings() else {
            return;
        };
        let Ok(agents) = db.list_agents(now) else {
            return;
        };
        let blocks_last_min = db
            .count_blocks_since(now.saturating_sub(60))
            .unwrap_or(0);
        let cb = db.get_circuit_breaker().unwrap_or_default();
        (settings, agents, blocks_last_min, cb)
    };

    let (settings, agents, blocks_last_min, cb) = snapshot;
    let alerts_configured = (!settings.telegram_bot_token.trim().is_empty()
        && !settings.telegram_chat_id.trim().is_empty())
        || !settings.webhook_url.trim().is_empty();
    if !alerts_configured {
        return;
    }

    let mut pending_alerts: Vec<(String, &'static str, String)> = Vec::new();

    for agent in &agents {
        let display_name = if agent.name.is_empty() {
            if agent.hostname.is_empty() {
                format!("Agent #{}", agent.id)
            } else {
                agent.hostname.clone()
            }
        } else {
            agent.name.clone()
        };

        // Offline check
        let offline_key = format!("offline:{}", agent.id);
        if settings.offline_alert_mins > 0
            && let Some(last_seen) = agent.last_seen_at
        {
            let age = now.saturating_sub(last_seen);
            if age > settings.offline_alert_mins.saturating_mul(60) {
                pending_alerts.push((
                    offline_key,
                    "agent_offline",
                    format!(
                        "[RustGuard] Сервер «{display_name}» не на связи уже {} мин.",
                        age / 60
                    ),
                ));
            } else {
                alert_cooldowns.remove(&offline_key);
            }
        } else {
            alert_cooldowns.remove(&offline_key);
        }

        // Disabled Windows Firewall check
        let fw_key = format!("fw_off:{}", agent.id);
        if settings.alert_on_firewall_off && agent.online && agent.firewall_enabled == Some(false) {
            pending_alerts.push((
                fw_key,
                "firewall_disabled",
                format!("[RustGuard] На сервере «{display_name}» недоступна фильтрация или отключён профиль Windows Firewall."),
            ));
        } else if agent.firewall_enabled == Some(true) || !settings.alert_on_firewall_off {
            alert_cooldowns.remove(&fw_key);
        }

        // Update error check
        let upd_key = format!("upd_err:{}", agent.id);
        if settings.alert_on_update_error
            && let Some(ref upd) = agent.updater
            && upd.phase == UpdatePhase::Failed
        {
            let err_detail = upd.error.as_deref().unwrap_or("неизвестная ошибка");
            pending_alerts.push((
                upd_key,
                "update_error",
                format!(
                    "[RustGuard] Ошибка обновления агента «{display_name}»: {err_detail}"
                ),
            ));
        } else {
            alert_cooldowns.remove(&upd_key);
        }
    }

    // Attack spike check
    let spike_key = "attack_spike".to_string();
    if settings.spike_threshold_per_min > 0
        && blocks_last_min >= i64::from(settings.spike_threshold_per_min)
    {
        pending_alerts.push((
            spike_key,
            "attack_spike",
            format!(
                "[RustGuard] Всплеск атак: {blocks_last_min} блокировок за последнюю минуту (порог: {}).",
                settings.spike_threshold_per_min
            ),
        ));
    } else {
        alert_cooldowns.remove(&spike_key);
    }

    // Circuit breaker check
    let cb_key = "circuit_breaker".to_string();
    if cb.tripped {
        let reason = cb
            .reason
            .as_deref()
            .unwrap_or("превышен лимит глобальных автобанов");
        pending_alerts.push((
            cb_key,
            "circuit_breaker",
            format!("[RustGuard] Аварийный предохранитель сработал: {reason}"),
        ));
    } else {
        alert_cooldowns.remove(&cb_key);
    }

    for (key, event_type, text) in pending_alerts {
        let should_send = alert_cooldowns
            .get(&key)
            .is_none_or(|&last| now.saturating_sub(last) >= ALERT_COOLDOWN_SECS);
        if should_send {
            alert_cooldowns.insert(key, now);
            let _ = dispatch_alert(&settings, event_type, &text);
        }
    }
}

fn run_feeds_tick(state: &AppState, now: u64) {
    let due = {
        let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
        match db.list_due_feeds(now) {
            Ok(list) => list,
            Err(_) => return,
        }
    };
    for feed in due {
        match fetch_feed_body(&feed.url) {
            Ok(body) => {
                let ips = parse_feed_ips(&body, DEFAULT_FEED_MAX_IPS);
                let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
                let _ = db.apply_feed_ips(feed.id, &ips, now_secs());
            }
            Err(err) => {
                let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
                let _ = db.record_feed_error(feed.id, &err.to_string(), now_secs());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_works() {
        assert!(is_newer_version("0.4.12", "0.4.13"));
        assert!(is_newer_version("0.4.12", "v0.5.0"));
        assert!(is_newer_version("0.4.12", "1.0.0"));
        assert!(!is_newer_version("0.4.12", "0.4.12"));
        assert!(!is_newer_version("0.4.12", "0.4.11"));
        assert!(!is_newer_version("0.4.12", "invalid"));
    }
}
