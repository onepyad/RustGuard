use serde::{Deserialize, Serialize};
use std::net::IpAddr;
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Status,
    Snapshot {
        history_limit: u32,
    },
    Configure {
        index: usize,
        enabled: bool,
        threshold: u32,
        window: u64,
        duration: u64,
        path: Option<String>,
        pattern: Option<String>,
        revision: u64,
        #[serde(default)]
        paths: Vec<String>,
        #[serde(default)]
        monitor_mode: Option<String>,
        #[serde(default)]
        traffic_method: Option<String>,
        #[serde(default)]
        ports: Vec<u16>,
        #[serde(default)]
        exclusions: Vec<String>,
        #[serde(default)]
        server_type: Option<String>,
    },
    ResetProtocol {
        index: usize,
    },
    SetMode {
        mode: String,
    },
    ObserveAfterCleanup,
    EnforceWithTrustedIp {
        ip: IpAddr,
    },
    TestPattern {
        index: usize,
        path: Option<String>,
        pattern: Option<String>,
        sample: Option<String>,
    },
    FirewallAudit,
    Lists,
    Blocked,
    Sync,
    History {
        limit: u32,
        #[serde(default)]
        offset: u32,
        #[serde(default)]
        protocol: Option<String>,
        #[serde(default)]
        decision: Option<String>,
    },
    Change {
        allow: bool,
        add: bool,
        value: String,
        seconds: Option<u64>,
    },
    ImportList {
        allow: bool,
        entries: Vec<String>,
        seconds: Option<u64>,
    },
    Unblock {
        ip: IpAddr,
    },
    UnblockAll,
    ClearHistory,
    ConfigureUpdates {
        check: bool,
        install: bool,
    },
    InstallLatest,
    UpdateGeneral {
        poll_secs: u64,
        retention_secs: u64,
    },
    ConfigureCentral {
        enabled: bool,
        url: String,
        token: Option<String>,
        agent_name: Option<String>,
        sync_secs: u64,
        pull_settings: bool,
        pull_lists: bool,
        push_events: bool,
        share_bans: bool,
    },
    CentralSyncNow,
    CentralSyncResult {
        id: u64,
    },
    DiscoverServices {
        apply: bool,
    },
    TrafficInfo,
    ServiceLog {
        limit: u32,
    },
    SetDebug {
        enabled: bool,
    },
    ConfigureAdvanced {
        blocking_rules: serde_json::Value,
        geoip: serde_json::Value,
        actions: serde_json::Value,
    },
    EnableFirewallPreservePolicy,
    DownloadGeoIpDb,
}
