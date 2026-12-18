use crate::request::Request;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    },
    thread,
    time::Duration,
};

pub const DEFAULT_HISTORY_LIMIT: u32 = 250;
pub const MAX_HISTORY_LIMIT: u32 = 1_000;
pub const MAX_IMPORT_ENTRIES: usize = 10_000;
const MAX_IMPORT_IPC_PAYLOAD: usize = 3_800;

#[derive(Debug)]
pub struct Snapshot {
    pub status: Value,
    pub blocked: Value,
    pub lists: Value,
    pub history: Value,
    pub service_log: Value,
}

pub struct Client {
    commands: SyncSender<Request>,
    replies: Receiver<Result<Snapshot>>,
    history_limit: Arc<AtomicU32>,
}

/// Performs a single synchronous IPC request to GuardObserver.
/// Intended for interactive modal actions (pattern testing, firewall audit).
pub fn call_sync(req: &Request) -> Result<Value> {
    crate::ipc::request(req)
}

fn is_unsupported_snapshot(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_lowercase();
    msg.contains("unknown variant")
        || msg.contains("not implemented")
        || msg.contains("unsupported")
}

fn unpack_snapshot(value: Value) -> Option<Snapshot> {
    let mut map = match value {
        Value::Object(map) => map,
        _ => return None,
    };
    let status = map.remove("status")?;
    let blocked = map.remove("blocked")?;
    let lists = map.remove("lists")?;
    let history = map.remove("history")?;
    let service_log = map
        .remove("service_log")
        .unwrap_or_else(|| Value::Array(Vec::new()));
    Some(Snapshot {
        status,
        blocked,
        lists,
        history,
        service_log,
    })
}

fn annotate_status(status: &mut Value, action: &Request, outcome: Option<Result<Value>>) {
    if !status.is_object() {
        return;
    }
    match outcome {
        Some(Err(e)) => {
            status["command_error"] = Value::String(format!("{e:#}"));
        }
        Some(Ok(val)) => match action {
            Request::Configure { .. } => {
                status["saved"] = Value::Bool(true);
            }
            Request::ResetProtocol { .. } => {
                status["saved"] = Value::Bool(true);
                status["command_notice"] = Value::String("Настройки сброшены к TOML".into());
            }
            Request::SetMode { .. }
            | Request::ObserveAfterCleanup
            | Request::EnforceWithTrustedIp { .. } => {
                status["command_notice"] = Value::String("Режим Firewall обновлён".into());
            }
            Request::UnblockAll => {
                status["command_notice"] = Value::String("Местные блокировки сняты".into());
            }
            Request::ClearHistory => {
                status["command_notice"] = Value::String("Журнал очищен".into());
            }
            Request::ImportList { .. } => {
                let added = val["added"].as_u64().unwrap_or(0);
                let invalid = val["invalid_count"]
                    .as_u64()
                    .unwrap_or_else(|| val["invalid"].as_array().map_or(0, |a| a.len() as u64));
                let msg = if invalid > 0 {
                    format!("Импортировано адресов: {added} (пропущено: {invalid})")
                } else {
                    format!("Импортировано адресов: {added}")
                };
                status["command_notice"] = Value::String(msg);
            }
            Request::InstallLatest => {
                status["command_notice"] = Value::String("Служба проверяет обновления GitHub".into());
            }
            Request::ConfigureUpdates { .. } | Request::UpdateGeneral { .. } => {
                status["saved"] = Value::Bool(true);
                status["command_notice"] = Value::String("Общие настройки сохранены".into());
            }
            Request::ConfigureCentral { .. } => {
                status["saved"] = Value::Bool(true);
                status["command_notice"] =
                    Value::String("Настройки центрального сервера сохранены".into());
            }
            Request::CentralSyncNow => {
                if val["synced"].as_bool() == Some(false)
                    && let Some(err) = val["last_error"].as_str().filter(|s| !s.trim().is_empty())
                {
                    status["command_error"] = Value::String(err.to_owned());
                } else {
                    status["command_notice"] =
                        Value::String("Синхронизация с центральным сервером выполнена".into());
                }
            }
            Request::DiscoverServices { apply: true } => {
                let applied = val["applied_count"].as_u64().unwrap_or(0);
                let msg = if applied > 0 {
                    format!("Автопоиск: активировано модулей: {applied}")
                } else {
                    "Новых сервисов для активации не найдено".to_owned()
                };
                status["command_notice"] = Value::String(msg);
            }
            Request::SetDebug { enabled } => {
                let msg = if *enabled {
                    "Режим отладки (Debug) включён"
                } else {
                    "Режим отладки (Debug) выключен"
                };
                status["command_notice"] = Value::String(msg.into());
            }
            Request::ConfigureAdvanced { .. } => {
                status["saved"] = Value::Bool(true);
                status["command_notice"] =
                    Value::String("Правила блокировки, GeoIP и действия сохранены".into());
            }
            Request::EnableFirewallPreservePolicy => {
                status["command_notice"] =
                    Value::String("Брандмауэр Windows включён. Политики сохранены.".into());
            }
            Request::DownloadGeoIpDb => {
                let ranges = val["ranges"].as_u64().unwrap_or(0);
                status["command_notice"] =
                    Value::String(format!("Офлайн-база GeoIP загружена ({ranges} диапазонов)"));
            }
            _ => {}
        },
        None => {}
    }
}

fn is_read_only_refresh(req: &Request) -> bool {
    matches!(req, Request::Status | Request::Snapshot { .. })
}

pub(crate) fn chunk_import_list(
    allow: bool,
    entries: &[String],
    seconds: Option<u64>,
) -> Result<(Vec<Request>, Vec<String>)> {
    ensure!(
        seconds.is_none() || !allow,
        "only deny list import supports expiry"
    );
    ensure!(
        entries.len() <= MAX_IMPORT_ENTRIES,
        "too many entries (max {MAX_IMPORT_ENTRIES})"
    );
    if entries.is_empty() {
        return Ok((
            vec![Request::ImportList {
                allow,
                entries: Vec::new(),
                seconds,
            }],
            Vec::new(),
        ));
    }
    let mut chunks = Vec::new();
    let mut oversized = Vec::new();
    let mut batch: Vec<String> = Vec::new();
    for entry in entries {
        let single = Request::ImportList {
            allow,
            entries: vec![entry.clone()],
            seconds,
        };
        if serde_json::to_vec(&single)?.len() > MAX_IMPORT_IPC_PAYLOAD {
            oversized.push(entry.clone());
            continue;
        }
        let mut candidate = batch.clone();
        candidate.push(entry.clone());
        let req = Request::ImportList {
            allow,
            entries: candidate,
            seconds,
        };
        if !batch.is_empty() && serde_json::to_vec(&req)?.len() > MAX_IMPORT_IPC_PAYLOAD {
            chunks.push(Request::ImportList {
                allow,
                entries: std::mem::take(&mut batch),
                seconds,
            });
        }
        batch.push(entry.clone());
    }
    if !batch.is_empty() {
        chunks.push(Request::ImportList {
            allow,
            entries: batch,
            seconds,
        });
    }
    Ok((chunks, oversized))
}

fn execute_action(
    request: &mut impl FnMut(&Request) -> Result<Value>,
    action: &Request,
) -> Result<Value> {
    let Request::ImportList {
        allow,
        entries,
        seconds,
    } = action
    else {
        return request(action);
    };
    let (chunks, oversized) = chunk_import_list(*allow, entries, *seconds)?;
    if chunks.is_empty() {
        return Ok(json!({
            "added": 0,
            "invalid": oversized,
            "invalid_count": oversized.len(),
        }));
    }
    if chunks.len() == 1 && oversized.is_empty() {
        return request(&chunks[0]);
    }
    let mut total_added: u64 = 0;
    let mut total_invalid: Vec<Value> = oversized
        .iter()
        .take(50)
        .map(|s| Value::String(s.clone()))
        .collect();
    let mut total_invalid_count: u64 = oversized.len() as u64;
    let mut last_resp = Value::Null;
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.iter().enumerate() {
        let resp = request(chunk).with_context(|| {
            format!(
                "Импорт прерван на пакете {}/{total_chunks} (уже добавлено: {total_added})",
                idx + 1
            )
        })?;
        total_added += resp["added"].as_u64().unwrap_or(0);
        if let Some(arr) = resp["invalid"].as_array() {
            total_invalid_count += arr.len() as u64;
            for item in arr {
                if total_invalid.len() < 50 {
                    total_invalid.push(item.clone());
                }
            }
        }
        last_resp = resp;
    }
    Ok(json!({
        "added": total_added,
        "invalid": total_invalid,
        "invalid_count": total_invalid_count,
        "mode": last_resp["mode"],
        "desired_count": last_resp["desired_count"],
        "synchronized": last_resp["synchronized"],
    }))
}

impl Client {
    pub fn new() -> Self {
        Self::spawn(crate::ipc::request, Duration::from_secs(4))
    }

    /// True means queued. The service result arrives through poll().
    pub fn send(&self, q: Request) -> bool {
        if let Request::Snapshot { history_limit } = q {
            self.history_limit
                .store(history_limit.clamp(1, MAX_HISTORY_LIMIT), Ordering::Relaxed);
        }
        self.commands.try_send(q).is_ok()
    }

    pub fn set_history_limit(&self, limit: u32) -> bool {
        let clamped = limit.clamp(1, MAX_HISTORY_LIMIT);
        self.history_limit.store(clamped, Ordering::Relaxed);
        self.commands
            .try_send(Request::Snapshot {
                history_limit: clamped,
            })
            .is_ok()
    }

    pub fn history_limit(&self) -> u32 {
        self.history_limit.load(Ordering::Relaxed)
    }

    pub fn poll(&self) -> Option<Result<Snapshot>> {
        self.replies.try_recv().ok()
    }

    pub(super) fn spawn(
        mut request: impl FnMut(&Request) -> Result<Value> + Send + 'static,
        interval: Duration,
    ) -> Self {
        let (commands, incoming) = mpsc::sync_channel(8);
        let (outgoing, replies) = mpsc::sync_channel(2);
        let history_limit = Arc::new(AtomicU32::new(DEFAULT_HISTORY_LIMIT));
        let limit_ref = Arc::clone(&history_limit);
        // Keep all pipe calls off the window thread. Dropping the client closes
        // both channels, including a worker blocked on publishing a snapshot.
        thread::spawn(move || {
            let mut action = Request::Status;
            let mut snapshot_supported = true;
            loop {
                let current_limit = match action {
                    Request::Snapshot { history_limit } => {
                        history_limit.clamp(1, MAX_HISTORY_LIMIT)
                    }
                    _ => limit_ref.load(Ordering::Relaxed).clamp(1, MAX_HISTORY_LIMIT),
                };
                let result = (|| -> Result<Snapshot> {
                    // Automatic refresh always stays read-only. Never replay a
                    // mutation, including after an ambiguous IPC timeout.
                    let outcome = if !is_read_only_refresh(&action) {
                        Some(execute_action(&mut request, &action))
                    } else {
                        None
                    };

                    let mut snap = if snapshot_supported {
                        match request(&Request::Snapshot {
                            history_limit: current_limit,
                        }) {
                            Ok(val) => match unpack_snapshot(val) {
                                Some(s) => s,
                                None => fetch_legacy(&mut request, current_limit)?,
                            },
                            Err(e) if is_unsupported_snapshot(&e) => {
                                snapshot_supported = false;
                                fetch_legacy(&mut request, current_limit)?
                            }
                            Err(e) => return Err(e).context("Service snapshot"),
                        }
                    } else {
                        match fetch_legacy(&mut request, current_limit) {
                            Ok(s) => s,
                            Err(e) => {
                                // Re-probe Snapshot after a reconnect in case the service was upgraded.
                                snapshot_supported = true;
                                return Err(e);
                            }
                        }
                    };

                    annotate_status(&mut snap.status, &action, outcome);
                    Ok(snap)
                })();
                if outgoing.send(result).is_err() {
                    break;
                }
                action = match incoming.recv_timeout(interval) {
                    Ok(q) => q,
                    Err(RecvTimeoutError::Timeout) => Request::Status,
                    Err(RecvTimeoutError::Disconnected) => break,
                };
            }
        });
        Self {
            commands,
            replies,
            history_limit,
        }
    }
}

fn fetch_legacy(
    request: &mut impl FnMut(&Request) -> Result<Value>,
    history_limit: u32,
) -> Result<Snapshot> {
    Ok(Snapshot {
        status: request(&Request::Status).context("Service status")?,
        blocked: request(&Request::Blocked).context("Blocked addresses")?,
        lists: request(&Request::Lists).context("Address lists")?,
        history: request(&Request::History {
            limit: history_limit,
            offset: 0,
            protocol: None,
            decision: None,
        })
        .context("Event log")?,
        service_log: Value::Array(Vec::new()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    fn refresh_is_read_only_and_sync_runs_once() {
        let mut syncs = 0;
        let client = Client::spawn(
            move |q| {
                match q {
                    Request::Sync => syncs += 1,
                    Request::Snapshot { .. } => anyhow::bail!("unsupported"),
                    Request::Status
                    | Request::Blocked
                    | Request::Lists
                    | Request::History { .. } => {}
                    _ => panic!("unsolicited mutation"),
                }
                Ok(json!(syncs))
            },
            Duration::from_secs(60),
        );
        let next = || {
            client
                .replies
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .unwrap()
        };
        assert_eq!(next().status, 0);
        assert!(client.send(Request::Sync));
        assert_eq!(next().blocked, 1);
        assert!(client.send(Request::Status));
        assert_eq!(next().history, 1);
    }

    #[test]
    fn reconnects_automatically_after_read_error() {
        let mut offline = true;
        let client = Client::spawn(
            move |_| {
                if std::mem::take(&mut offline) {
                    anyhow::bail!("offline");
                }
                Ok(json!("online"))
            },
            Duration::from_millis(10),
        );
        let next = || client.replies.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(next().is_err());
        assert_eq!(next().unwrap().lists, "online");
    }

    #[test]
    fn uses_atomic_snapshot_and_reports_mutations() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = calls.clone();
        let client = Client::spawn(
            move |q| {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                match q {
                    Request::Snapshot { history_limit } => {
                        assert_eq!(*history_limit, DEFAULT_HISTORY_LIMIT);
                        Ok(json!({
                            "status": {"mode": "observe", "desired_count": 0},
                            "blocked": {"desired": [], "details": []},
                            "lists": {"allow": [], "deny": {}, "trusted_config": []},
                            "history": []
                        }))
                    }
                    Request::SetMode { mode } => {
                        assert_eq!(mode, "enforce");
                        Ok(json!({"mode": "enforce"}))
                    }
                    Request::ResetProtocol { index } => {
                        assert_eq!(*index, 0);
                        Ok(json!({"reset": true}))
                    }
                    other => panic!("unexpected legacy call: {other:?}"),
                }
            },
            Duration::from_secs(60),
        );
        let next = || {
            client
                .replies
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .unwrap()
        };
        let s1 = next();
        assert_eq!(s1.status["mode"], "observe");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        assert!(client.send(Request::SetMode {
            mode: "enforce".into()
        }));
        let s2 = next();
        assert_eq!(s2.status["command_notice"], "Режим Firewall обновлён");
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        assert!(client.send(Request::ResetProtocol { index: 0 }));
        let s3 = next();
        assert_eq!(s3.status["saved"], true);
        assert_eq!(s3.status["command_notice"], "Настройки сброшены к TOML");
    }

    #[test]
    fn falls_back_to_legacy_and_avoids_retrying_snapshot() {
        let snapshot_attempts = Arc::new(AtomicUsize::new(0));
        let attempts_ref = snapshot_attempts.clone();
        let client = Client::spawn(
            move |q| match q {
                Request::Snapshot { .. } => {
                    attempts_ref.fetch_add(1, Ordering::SeqCst);
                    anyhow::bail!("unknown variant `Snapshot`")
                }
                Request::Status => Ok(json!({"mode": "observe"})),
                Request::Blocked => Ok(json!({"desired": []})),
                Request::Lists => Ok(json!({"allow": [], "deny": {}, "trusted_config": []})),
                Request::History { .. } => Ok(json!([])),
                _ => panic!("unexpected call"),
            },
            Duration::from_secs(60),
        );
        let next = || {
            client
                .replies
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .unwrap()
        };
        assert_eq!(next().status["mode"], "observe");
        assert!(client.send(Request::Status));
        assert_eq!(next().status["mode"], "observe");
        assert_eq!(snapshot_attempts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn annotates_bulk_and_general_actions_and_updates_history_limit() {
        let last_limit = Arc::new(AtomicU32::new(0));
        let limit_ref = Arc::clone(&last_limit);
        let client = Client::spawn(
            move |q| match q {
                Request::Snapshot { history_limit } => {
                    limit_ref.store(*history_limit, Ordering::SeqCst);
                    Ok(json!({
                        "status": {"mode": "observe"},
                        "blocked": {"desired": []},
                        "lists": {"allow": [], "deny": {}, "trusted_config": []},
                        "history": []
                    }))
                }
                Request::UnblockAll => Ok(json!({"cleared_deny": 2})),
                Request::ClearHistory => Ok(json!({"cleared": 10})),
                Request::ImportList { .. } => Ok(json!({"added": 5, "invalid": ["bad"]})),
                Request::UpdateGeneral { .. } => Ok(json!({"poll_secs": 3, "retention_secs": 86400})),
                other => panic!("unexpected call: {other:?}"),
            },
            Duration::from_secs(60),
        );
        let next = || {
            client
                .replies
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .unwrap()
        };
        let _ = next();
        assert_eq!(last_limit.load(Ordering::SeqCst), DEFAULT_HISTORY_LIMIT);

        assert!(client.set_history_limit(1000));
        let _ = next();
        assert_eq!(last_limit.load(Ordering::SeqCst), 1000);
        assert_eq!(client.history_limit(), 1000);

        assert!(client.send(Request::UnblockAll));
        assert_eq!(next().status["command_notice"], "Местные блокировки сняты");

        assert!(client.send(Request::ClearHistory));
        assert_eq!(next().status["command_notice"], "Журнал очищен");

        assert!(client.send(Request::ImportList {
            allow: true,
            entries: vec!["192.0.2.1".into()],
            seconds: None,
        }));
        assert_eq!(
            next().status["command_notice"],
            "Импортировано адресов: 5 (пропущено: 1)"
        );

        assert!(client.send(Request::UpdateGeneral {
            poll_secs: 3,
            retention_secs: 86400,
        }));
        let g = next();
        assert_eq!(g.status["saved"], true);
        assert_eq!(g.status["command_notice"], "Общие настройки сохранены");

        // Clamping respects server-side 1000 max limit.
        assert!(client.set_history_limit(9_999));
        let _ = next();
        assert_eq!(last_limit.load(Ordering::SeqCst), MAX_HISTORY_LIMIT);
        assert_eq!(client.history_limit(), MAX_HISTORY_LIMIT);
    }

    #[test]
    fn chunks_large_import_list_below_ipc_limit_and_aggregates_counts() {
        let chunk_calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&chunk_calls);
        let client = Client::spawn(
            move |q| {
                // Enforce the exact 4096-byte wire limit from src/ipc.rs.
                assert!(
                    serde_json::to_vec(q).unwrap().len() <= 4096,
                    "IPC request exceeded 4096 bytes"
                );
                match q {
                    Request::Snapshot { .. } => Ok(json!({
                        "status": {"mode": "observe"},
                        "blocked": {"desired": []},
                        "lists": {"allow": [], "deny": {}, "trusted_config": []},
                        "history": []
                    })),
                    Request::ImportList { entries, .. } => {
                        calls_ref.fetch_add(1, Ordering::SeqCst);
                        let mut added = 0u64;
                        let mut invalid = Vec::new();
                        for e in entries {
                            if e.starts_with("bad-") {
                                invalid.push(e.clone());
                            } else {
                                added += 1;
                            }
                        }
                        Ok(json!({
                            "added": added,
                            "invalid": invalid,
                            "mode": "observe",
                            "desired_count": added,
                            "synchronized": false
                        }))
                    }
                    other => panic!("unexpected call: {other:?}"),
                }
            },
            Duration::from_secs(60),
        );
        let next = || {
            client
                .replies
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .unwrap()
        };
        let _ = next();

        let mut entries: Vec<String> = (1..=350)
            .map(|i| format!("198.51.{}.{}", (i / 250) + 1, (i % 250) + 1))
            .collect();
        entries.push("bad-entry-1".into());
        entries.push("bad-entry-2".into());
        entries.push("x".repeat(4000)); // oversized single entry handled gracefully

        assert!(client.send(Request::ImportList {
            allow: false,
            entries,
            seconds: None,
        }));
        let snap = next();
        assert!(chunk_calls.load(Ordering::SeqCst) > 1);
        assert_eq!(
            snap.status["command_notice"],
            "Импортировано адресов: 350 (пропущено: 3)"
        );
    }

    #[test]
    fn annotates_central_server_actions() {
        let client = Client::spawn(
            move |q| match q {
                Request::Snapshot { .. } => Ok(json!({
                    "status": {"mode": "observe"},
                    "blocked": {"desired": []},
                    "lists": {"allow": [], "deny": {}, "trusted_config": []},
                    "history": []
                })),
                Request::ConfigureCentral { .. } => Ok(json!({"saved": true})),
                Request::CentralSyncNow => {
                    Ok(json!({"synced": true, "last_sync_at": 1_700_000_000, "last_error": null}))
                }
                other => panic!("unexpected call: {other:?}"),
            },
            Duration::from_secs(60),
        );
        let next = || {
            client
                .replies
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .unwrap()
        };
        let _ = next();

        assert!(client.send(Request::ConfigureCentral {
            enabled: true,
            url: "https://guard.example.com".into(),
            token: Some("tok".into()),
            agent_name: None,
            sync_secs: 30,
            pull_settings: true,
            pull_lists: true,
            push_events: true,
            share_bans: true,
        }));
        let saved = next();
        assert_eq!(saved.status["saved"], true);
        assert_eq!(
            saved.status["command_notice"],
            "Настройки центрального сервера сохранены"
        );

        assert!(client.send(Request::CentralSyncNow));
        let synced = next();
        assert_eq!(
            synced.status["command_notice"],
            "Синхронизация с центральным сервером выполнена"
        );
    }

    #[test]
    fn annotates_discover_services_actions() {
        let mut first = true;
        let client = Client::spawn(
            move |q| match q {
                Request::Snapshot { .. } => Ok(json!({
                    "status": {"mode": "observe"},
                    "blocked": {"desired": []},
                    "lists": {"allow": [], "deny": {}, "trusted_config": []},
                    "history": []
                })),
                Request::DiscoverServices { apply: true } => {
                    let count = if std::mem::take(&mut first) { 2 } else { 0 };
                    Ok(json!({"detected": [], "applied_count": count}))
                }
                other => panic!("unexpected call: {other:?}"),
            },
            Duration::from_secs(60),
        );
        let next = || {
            client
                .replies
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .unwrap()
        };
        let _ = next();

        assert!(client.send(Request::DiscoverServices { apply: true }));
        let applied = next();
        assert_eq!(
            applied.status["command_notice"],
            "Автопоиск: активировано модулей: 2"
        );

        assert!(client.send(Request::DiscoverServices { apply: true }));
        let none = next();
        assert_eq!(
            none.status["command_notice"],
            "Новых сервисов для активации не найдено"
        );
    }

    #[test]
    fn unpacks_service_log_and_annotates_set_debug() {
        let client = Client::spawn(
            move |q| match q {
                Request::Snapshot { .. } => Ok(json!({
                    "status": {"mode": "observe", "debug": true},
                    "blocked": {"desired": []},
                    "lists": {"allow": [], "deny": {}, "trusted_config": []},
                    "history": [],
                    "service_log": ["2026-12-17T07:35:42Z [DEBUG] packet captured"]
                })),
                Request::SetDebug { enabled } => Ok(json!({"debug": enabled})),
                other => panic!("unexpected call: {other:?}"),
            },
            Duration::from_secs(60),
        );
        let next = || {
            client
                .replies
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .unwrap()
        };
        let initial = next();
        assert_eq!(
            initial.service_log,
            json!(["2026-12-17T07:35:42Z [DEBUG] packet captured"])
        );

        assert!(client.send(Request::SetDebug { enabled: true }));
        assert_eq!(
            next().status["command_notice"],
            "Режим отладки (Debug) включён"
        );

        assert!(client.send(Request::SetDebug { enabled: false }));
        assert_eq!(
            next().status["command_notice"],
            "Режим отладки (Debug) выключен"
        );
    }
}
