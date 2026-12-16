use serde::{Deserialize, Serialize};
use std::net::IpAddr;
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Status,
    Configure {
        index: usize,
        enabled: bool,
        threshold: u32,
        window: u64,
        duration: u64,
        path: Option<String>,
        pattern: Option<String>,
        revision: u64,
    },
    Lists,
    Blocked,
    Sync,
    History {
        limit: u32,
    },
    Change {
        allow: bool,
        add: bool,
        value: String,
        seconds: Option<u64>,
    },
    Unblock {
        ip: IpAddr,
    },
}
