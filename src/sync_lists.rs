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
