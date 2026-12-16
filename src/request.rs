use serde::{Deserialize, Serialize};
use std::net::IpAddr;
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Status,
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
