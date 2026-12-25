//! Authenticated administrative operations, including preview and recovery.
use crate::{
    api::AppState,
    db::{ServerDb, now_secs},
    http::{HttpRequest, HttpResponse},
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::net::IpAddr;

pub fn serve(state: &AppState, req: &HttpRequest, parts: &[&str]) -> HttpResponse {
    if req.method != "GET" && req.header("x-rustguard-action") != Some("manage") {
        return HttpResponse::error(403, "Нужно подтверждение операции в панели");
    }
    let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let now = now_secs();
    let action = (|| -> Result<Value> {
        let id = |key: &str| {
            body[key]
                .as_i64()
                .filter(|v| *v > 0)
                .context("Укажите устройство")
        };
        let revision = || {
            body["revision"]
                .as_u64()
                .context("Укажите редакцию профиля")
        };
        match (req.method.as_str(), parts) {
            ("GET", ["audit"]) => {
                db.audit_log(req.query_param("before").and_then(|v| v.parse().ok()))
            }
            ("POST", ["checks"]) => db.start_check(
                body["ip"]
                    .as_str()
                    .context("Укажите IP")?
                    .trim()
                    .parse::<IpAddr>()
                    .context("Проверьте IP-адрес")?,
                now,
            ),
            ("GET", ["checks", job]) => db.check_results(job, now),
            ("GET", ["profiles", pid, "history"]) => db.profile_history(pid.parse()?),
            ("POST", ["profiles", pid, "rollback"]) => db.rollback_profile(
                pid.parse()?,
                revision()?,
                body["to"].as_u64().context("Выберите редакцию")?,
                now,
            ),
            ("POST", ["profiles", pid, "trial"]) => db.trial_profile(
                pid.parse()?,
                revision()?,
                id("agent_id")?,
                &serde_json::from_value(body["profile"].clone())?,
                now,
            ),
            ("POST", ["profiles", pid, action @ ("commit" | "cancel")]) => db.end_trial(
                pid.parse()?,
                revision()?,
                id("agent_id")?,
                *action == "commit",
                now,
            ),
            ("GET", ["rollout"]) => {
                let mut status = crate::rollout::status(&db)?;
                status["latest"] = json!(
                    state
                        .latest_release
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .latest_version
                );
                Ok(status)
            }
            ("POST", ["rollout", "start"]) => {
                let latest = state
                    .latest_release
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .latest_version
                    .clone()
                    .context("Подождите проверки релизов GitHub")?;
                ensure!(
                    body["target"] == latest,
                    "Версия изменилась. Обновите страницу"
                );
                crate::rollout::begin(&db, id("pilot")?, &latest, now)
            }
            ("POST", ["rollout", "cancel"]) => crate::rollout::cancel(&db, now),
            ("GET", ["backups"]) => crate::backups::list(&db),
            ("POST", ["backups"]) => Ok(json!({"id":crate::backups::create(&db,"manual",now)?})),
            ("POST", ["backups", key, "restore"]) => {
                crate::backups::restore(&db, key, body["confirm"].as_str().unwrap_or(""), now)
            }
            _ => bail!("Операция недоступна"),
        }
    })();
    match action {
        Ok(v) => HttpResponse::json(200, &v),
        Err(e) => HttpResponse::error(409, e.to_string()),
    }
}

pub fn audit(
    db: &ServerDb,
    actor: &str,
    req: &HttpRequest,
    route: &[&str],
    response: &HttpResponse,
) {
    // Unknown routes may contain arbitrary text. No raw parameters, cookies, keys,
    // free-form comments, diagnostic reports or passwords ever enter the log.
    if req.method == "GET" {
        return;
    }
    let path = if response.status == 404
        || route.len() > 5
        || route
            .iter()
            .any(|s| s.len() > 32 || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
    {
        "unknown".to_owned()
    } else {
        route.join("/")
    };
    let mut meta = Vec::new();
    if let Ok(v) = serde_json::from_slice::<Value>(&req.body) {
        for key in [
            "agent_id",
            "profile_id",
            "revision",
            "to",
            "pilot",
            "seconds",
        ] {
            if let Some(value) = v[key].as_u64() {
                meta.push(format!("{key}={value}"))
            }
        }
        for key in ["ip", "address"] {
            if let Some(ip) = v[key]
                .as_str()
                .and_then(|s| s.parse::<guard_core::Network>().ok())
            {
                meta.push(ip.to_string())
            }
        }
        if let Some(allow) = v["allow"].as_bool() {
            meta.push(if allow {
                "allow".to_owned()
            } else {
                "deny".to_owned()
            })
        }
    }
    if let Err(e) = db.record_admin(
        actor,
        &format!("{} {path}", req.method),
        response.status,
        &meta.join(" · "),
        now_secs(),
    ) {
        eprintln!("audit write failed: {e}");
    }
}
