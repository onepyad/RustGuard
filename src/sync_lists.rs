//! List sync v1. Only effective entries ever cross the wire.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub allow: Vec<String>,
    pub deny: BTreeMap<String, Option<u64>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub deny_networks: BTreeMap<String, Option<u64>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Delta {
    pub base: String,
    pub base_revision: u64,
    pub remove_allow: Vec<String>,
    pub remove_deny: Vec<String>,
    pub set: Snapshot,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    Wfp,
    Firewall,
    Unavailable,
    Observe,
    Cleanup,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Enforcement {
    pub backend: Backend,
    pub applied: u64,
    pub errors: u64,
    pub current_error: Option<String>,
    pub last_error: Option<String>,
    pub last_error_at: Option<u64>,
}

/// A full transfer consists of ordered pieces of one immutable effective list.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Continuation {
    pub key: String,
    pub revision: u64,
    pub offset: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Page {
    pub offset: usize,
    pub total: usize,
    pub items: Snapshot,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Probe {
    pub id: String,
    pub ip: std::net::IpAddr,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeResult {
    pub id: String,
    pub ip: std::net::IpAddr,
    pub state: String,
    pub via: Option<String>,
    pub revision: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FleetReport {
    pub page: Option<Continuation>,
    pub leases: BTreeMap<String, u64>,
    pub probe: Option<ProbeResult>,
    pub effective: serde_json::Value,
    pub time_source: Option<String>,
    pub last_time_sync: Option<String>,
    pub filter_latency: [u64; 3],
    pub start_times: Option<[u64; 3]>,
    pub transfer_bytes: usize,
    pub transfer_kind: String,
    pub last_change: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FleetReply {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<Page>,
    #[serde(default)]
    pub hold_update: bool,
    pub pauses: BTreeMap<std::net::IpAddr, u64>,
    pub probe: Option<Probe>,
    pub reason: String,
}

impl Snapshot {
    pub fn count(&self) -> usize {
        self.allow.len() + self.deny.len() + self.deny_networks.len()
    }
}
