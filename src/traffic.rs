//! Native Windows network traffic capture and pure-Rust protocol authentication
//! failure analyzer. Supports runtime-loaded Npcap/WinPcap (`wpcap.dll` via
//! `LoadLibraryW` + `GetProcAddress`, never statically linked) and native
//! WinSock2 raw sockets (`SIO_RCVALL`), remaining 100% compatible with Windows 7 /
//! Server 2008 R2+.

use crate::config::{Config, MonitorMode, TrafficMethod, is_traffic_capable};
use guard_core::Protocol;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::{CStr, c_char, c_int, c_long, c_uchar, c_uint, c_void},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr::{null, null_mut},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread::JoinHandle,
    time::{SystemTime, UNIX_EPOCH},
};

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;

const MAX_FLOW_TABLE: usize = 4096;
const SYN_DEDUP_TTL_SECS: u64 = 30;
const SYN_BURST_WINDOW_SECS: u64 = 30;
const SYN_BURST_TRIGGER: usize = 3;
const RDP_FLOW_TTL_SECS: u64 = 30;
const RDP_FAIL_MAX_SECS: u64 = 15;
const RDP_FAIL_MAX_BYTES: usize = 16_384;
const SIP_CHALLENGE_TTL_SECS: u64 = 60;
const SIP_RAPID_401_SECS: u64 = 15;
const MAX_CAPTURE_INTERFACES: usize = 8;

const NPCAP_MISSING_MSG: &str =
    "Npcap/WinPcap (wpcap.dll) не установлен. Установите Npcap или выберите Raw Sockets.";

/// Default TCP/UDP listening ports used when no custom ports are configured.
pub fn default_ports(p: Protocol) -> Vec<u16> {
    match p {
        Protocol::Rdp => vec![detect_rdp_port()],
        Protocol::Ftp => vec![21],
        Protocol::Http | Protocol::RdWebAccess => vec![80],
        Protocol::Imap => vec![143],
        Protocol::Pop3 => vec![110],
        Protocol::Smtp => vec![25, 587],
        Protocol::Sip => vec![5060],
        _ => Vec::new(),
    }
}

/// Auto-detects the local Windows RDP listening port from the registry
/// (`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\PortNumber`).
/// Falls back to `3389` if unreadable or invalid.
pub fn detect_rdp_port() -> u16 {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
    };

    let subkey: Vec<u16> =
        r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
            .encode_utf16()
            .chain([0])
            .collect();
    let value_name: Vec<u16> = "PortNumber".encode_utf16().chain([0]).collect();

    let mut hkey: HKEY = null_mut();
    // SAFETY: subkey is NUL-terminated UTF-16; hkey is a valid stack out-pointer.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != 0 || hkey.is_null() {
        return 3389;
    }

    let mut reg_type: u32 = 0;
    let mut data: u32 = 0;
    let mut data_len: u32 = std::mem::size_of::<u32>() as u32;
    // SAFETY: hkey is an open registry handle; data has size data_len bytes.
    let qstatus = unsafe {
        RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            null(),
            &mut reg_type,
            (&mut data as *mut u32).cast::<u8>(),
            &mut data_len,
        )
    };
    // SAFETY: hkey was opened by RegOpenKeyExW above.
    unsafe {
        RegCloseKey(hkey);
    }

    if qstatus == 0 && reg_type == REG_DWORD && data_len == 4 {
        u16::try_from(data).ok().filter(|&p| p > 0).unwrap_or(3389)
    } else {
        3389
    }
}

fn wpcap_candidate_paths() -> Vec<String> {
    let root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_owned());
    let root = root.trim_end_matches(['\\', '/']);
    vec![
        format!(r"{root}\System32\Npcap\wpcap.dll"),
        format!(r"{root}\System32\wpcap.dll"),
    ]
}

fn load_wpcap_module(path: &str) -> Result<windows_sys::Win32::Foundation::HMODULE, String> {
    use windows_sys::Win32::System::LibraryLoader::{
        LOAD_WITH_ALTERED_SEARCH_PATH, LoadLibraryExW, LoadLibraryW,
    };

    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    // SAFETY: wide is NUL-terminated UTF-16; returned HMODULE is freed by caller.
    let module =
        unsafe { LoadLibraryExW(wide.as_ptr(), null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH) };
    if !module.is_null() {
        return Ok(module);
    }
    let ex_err = std::io::Error::last_os_error();
    // SAFETY: wide is NUL-terminated UTF-16; returned HMODULE is freed by caller.
    let fallback = unsafe { LoadLibraryW(wide.as_ptr()) };
    if !fallback.is_null() {
        return Ok(fallback);
    }
    let fallback_err = std::io::Error::last_os_error();
    Err(format!(
        "LoadLibraryExW({path}) failed: {ex_err}; LoadLibraryW fallback failed: {fallback_err}"
    ))
}

fn probe_npcap_detailed() -> (bool, Option<String>, Option<String>) {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

    let mut errors = Vec::new();
    for candidate in wpcap_candidate_paths() {
        let module = match load_wpcap_module(&candidate) {
            Ok(m) => m,
            Err(err) => {
                errors.push(err);
                continue;
            }
        };
        // SAFETY: module is a live HMODULE; symbol name is NUL-terminated ASCII.
        let found =
            unsafe { GetProcAddress(module, c"pcap_open_live".as_ptr().cast::<u8>()).is_some() };
        // SAFETY: module was returned by load_wpcap_module above.
        unsafe {
            FreeLibrary(module);
        }
        if found {
            return (true, Some(candidate), None);
        }
        errors.push(format!("{candidate}: missing symbol pcap_open_live"));
    }
    let err = (!errors.is_empty()).then(|| errors.join(" | "));
    (false, None, err)
}

/// Probes dynamically for Npcap or WinPcap (`wpcap.dll`) without static linking.
/// Checks `%SystemRoot%\System32\Npcap\wpcap.dll` first, then `%SystemRoot%\System32\wpcap.dll`.
pub fn probe_npcap() -> (bool, Option<String>) {
    let (avail, path, _) = probe_npcap_detailed();
    (avail, path)
}

/// Local traffic-capture environment probe (safe to run without IPC or a running service).
pub fn probe_summary() -> Value {
    let (npcap_available, npcap_path, load_error) = probe_npcap_detailed();
    let (npcap_interfaces, npcap_error) = if npcap_available
        && let Some(path) = npcap_path.as_deref()
    {
        match npcap::enumerate_interfaces(path) {
            Ok(devs) => {
                let list: Vec<Value> = devs
                    .into_iter()
                    .map(|(name, description)| {
                        json!({
                            "name": name,
                            "description": description,
                        })
                    })
                    .collect();
                (list, None)
            }
            Err(err) => (Vec::new(), Some(err)),
        }
    } else {
        (Vec::new(), load_error)
    };
    json!({
        "npcap_available": npcap_available,
        "npcap_path": npcap_path,
        "rdp_detected_port": detect_rdp_port(),
        "npcap_interfaces": npcap_interfaces,
        "npcap_error": npcap_error,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrafficEvent {
    Failure {
        protocol: Protocol,
        ip: IpAddr,
        at: u64,
        username: Option<String>,
        reason: &'static str,
    },
    DebugLine(String),
}

#[derive(Debug, Clone)]
struct RdpFlow {
    started_at: u64,
    last_at: u64,
    saw_handshake: bool,
    bytes: usize,
    username: Option<String>,
}

/// Pure-Rust network packet decoder and protocol authentication failure analyzer.
/// Contains zero `unsafe` code.
#[derive(Debug, Default)]
pub struct PacketAnalyzer {
    ports_by_proto: BTreeMap<Protocol, Vec<u16>>,
    seen_syns: BTreeMap<(Protocol, IpAddr, u16, u16), u64>,
    syn_bursts: BTreeMap<(Protocol, IpAddr), VecDeque<u64>>,
    rdp_flows: BTreeMap<(IpAddr, u16, u16), RdpFlow>,
    flow_users: BTreeMap<(Protocol, IpAddr, u16, u16), (u64, String)>,
    sip_challenges: BTreeMap<(IpAddr, String), (u64, u32)>,
    sip_recent_401: BTreeMap<IpAddr, (u64, u32)>,
    sip_call_users: BTreeMap<(IpAddr, String), (u64, String)>,
    sip_last_users: BTreeMap<IpAddr, (u64, String)>,
}

impl PacketAnalyzer {
    pub fn new(ports_by_proto: BTreeMap<Protocol, Vec<u16>>) -> Self {
        Self {
            ports_by_proto,
            seen_syns: BTreeMap::new(),
            syn_bursts: BTreeMap::new(),
            rdp_flows: BTreeMap::new(),
            flow_users: BTreeMap::new(),
            sip_challenges: BTreeMap::new(),
            sip_recent_401: BTreeMap::new(),
            sip_call_users: BTreeMap::new(),
            sip_last_users: BTreeMap::new(),
        }
    }

    fn has_port(&self, p: Protocol, port: u16) -> bool {
        self.ports_by_proto
            .get(&p)
            .is_some_and(|ports| ports.contains(&port))
    }

    fn proto_for_port(&self, port: u16) -> Option<Protocol> {
        for (&proto, ports) in &self.ports_by_proto {
            if ports.contains(&port) {
                return Some(proto);
            }
        }
        None
    }

    /// Strips a 14-byte Ethernet II header plus optional 802.1Q / QinQ VLAN tags
    /// and delegates the IPv4/IPv6 payload to [`Self::inspect_ip_packet_filtered`].
    #[allow(dead_code)]
    pub fn inspect_ethernet_frame(
        &mut self,
        data: &[u8],
        now: u64,
        debug: bool,
    ) -> Vec<TrafficEvent> {
        self.inspect_ethernet_frame_filtered(data, now, debug, &BTreeSet::new())
    }

    /// Strips a 14-byte Ethernet II header plus optional 802.1Q / QinQ VLAN tags
    /// and delegates the IPv4/IPv6 payload to [`Self::inspect_ip_packet_filtered`],
    /// immediately dropping traffic involving any IP in `blocked`.
    pub fn inspect_ethernet_frame_filtered(
        &mut self,
        data: &[u8],
        now: u64,
        debug: bool,
        blocked: &BTreeSet<IpAddr>,
    ) -> Vec<TrafficEvent> {
        if data.len() < 14 {
            return Vec::new();
        }
        let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
        let mut offset = 14usize;
        let mut vlan_hops = 0u8;
        while matches!(ethertype, 0x8100 | 0x88A8) && vlan_hops < 4 {
            if offset + 4 > data.len() {
                return Vec::new();
            }
            ethertype = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
            offset += 4;
            vlan_hops += 1;
        }
        if matches!(ethertype, 0x0800 | 0x86DD) {
            self.inspect_ip_packet_filtered(&data[offset..], now, debug, blocked)
        } else {
            Vec::new()
        }
    }

    /// Decodes a raw IPv4 or IPv6 packet (with TCP or UDP transport) and inspects
    /// it for authentication failures and optional debug telemetry on configured protocols.
    #[allow(dead_code)]
    pub fn inspect_ip_packet(&mut self, data: &[u8], now: u64, debug: bool) -> Vec<TrafficEvent> {
        self.inspect_ip_packet_filtered(data, now, debug, &BTreeSet::new())
    }

    /// Decodes a raw IPv4 or IPv6 packet and immediately returns an empty `Vec` if
    /// either normalized endpoint IP is present in `blocked`.
    pub fn inspect_ip_packet_filtered(
        &mut self,
        data: &[u8],
        now: u64,
        debug: bool,
        blocked: &BTreeSet<IpAddr>,
    ) -> Vec<TrafficEvent> {
        if data.is_empty() {
            return Vec::new();
        }
        let version = data[0] >> 4;
        let Some((src_ip, dst_ip, proto, l4)) = (match version {
            4 => decode_ipv4(data),
            6 => decode_ipv6(data),
            _ => None,
        }) else {
            return Vec::new();
        };

        if !blocked.is_empty()
            && (blocked.contains(&guard_core::normalize(src_ip))
                || blocked.contains(&guard_core::normalize(dst_ip)))
        {
            return Vec::new();
        }

        match proto {
            6 => {
                // TCP
                if l4.len() < 20 {
                    return Vec::new();
                }
                let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                let data_offset = ((l4[12] >> 4) as usize) * 4;
                if data_offset < 20 || data_offset > l4.len() {
                    return Vec::new();
                }
                let flags = l4[13];
                let payload = &l4[data_offset..];
                self.inspect_tcp(
                    src_ip, dst_ip, src_port, dst_port, flags, payload, now, debug,
                )
            }
            17 => {
                // UDP
                if l4.len() < 8 {
                    return Vec::new();
                }
                let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
                let end = udp_len.clamp(8, l4.len());
                let payload = &l4[8..end];
                self.inspect_udp(src_ip, dst_ip, src_port, dst_port, payload, now, debug)
            }
            _ => Vec::new(),
        }
    }

    fn record_flow_user(
        &mut self,
        proto: Protocol,
        client_ip: IpAddr,
        client_port: u16,
        server_port: u16,
        user: String,
        now: u64,
    ) {
        if self.flow_users.len() >= MAX_FLOW_TABLE {
            let cutoff = now.saturating_sub(300);
            self.flow_users.retain(|_, (ts, _)| *ts >= cutoff);
            while self.flow_users.len() >= MAX_FLOW_TABLE {
                if let Some(oldest) = self
                    .flow_users
                    .iter()
                    .min_by_key(|(_, (ts, _))| *ts)
                    .map(|(k, _)| *k)
                {
                    self.flow_users.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        self.flow_users
            .insert((proto, client_ip, client_port, server_port), (now, user));
    }

    fn lookup_flow_user(
        &self,
        proto: Protocol,
        client_ip: IpAddr,
        client_port: u16,
        server_port: u16,
    ) -> Option<String> {
        self.flow_users
            .get(&(proto, client_ip, client_port, server_port))
            .map(|(_, u)| u.clone())
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_tcp(
        &mut self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        flags: u8,
        payload: &[u8],
        now: u64,
        debug: bool,
    ) -> Vec<TrafficEvent> {
        let mut events = Vec::new();

        if (flags & TCP_SYN) != 0
            && (flags & TCP_ACK) == 0
            && let Some(proto) = self.proto_for_port(dst_port)
        {
            let syn_key = (proto, src_ip, src_port, dst_port);
            let is_dup = self
                .seen_syns
                .get(&syn_key)
                .is_some_and(|&prev_ts| now.saturating_sub(prev_ts) <= SYN_DEDUP_TTL_SECS);
            if !is_dup {
                self.prune_seen_syns(now);
                self.seen_syns.insert(syn_key, now);
                if self.record_syn_burst(proto, src_ip, now) {
                    push_failure(
                        &mut events,
                        debug,
                        proto,
                        src_ip,
                        now,
                        None,
                        "port_scan_syn",
                    );
                }
            }
        }

        if self.has_port(Protocol::Rdp, dst_port) || self.has_port(Protocol::Rdp, src_port) {
            self.inspect_rdp_tcp(
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                flags,
                payload,
                now,
                debug,
                &mut events,
            );
            if !events.is_empty() || payload.is_empty() {
                return events;
            }
        }

        if payload.is_empty() {
            return events;
        }

        // Client -> Server username extraction (NEVER log or store passwords!).
        if self.has_port(Protocol::Ftp, dst_port)
            && let Some(user) = extract_user_command(payload)
        {
            if debug {
                events.push(TrafficEvent::DebugLine(format!(
                    "[NPCAP] attempt proto=ftp src={src_ip}:{src_port} -> :{dst_port} user=\"{user}\""
                )));
            }
            self.record_flow_user(Protocol::Ftp, src_ip, src_port, dst_port, user, now);
        }

        if self.has_port(Protocol::Imap, dst_port)
            && let Some(user) = extract_imap_login_user(payload)
        {
            if debug {
                events.push(TrafficEvent::DebugLine(format!(
                    "[NPCAP] attempt proto=imap src={src_ip}:{src_port} -> :{dst_port} user=\"{user}\""
                )));
            }
            self.record_flow_user(Protocol::Imap, src_ip, src_port, dst_port, user, now);
        }

        if self.has_port(Protocol::Pop3, dst_port)
            && let Some(user) = extract_user_command(payload)
        {
            if debug {
                events.push(TrafficEvent::DebugLine(format!(
                    "[NPCAP] attempt proto=pop3 src={src_ip}:{src_port} -> :{dst_port} user=\"{user}\""
                )));
            }
            self.record_flow_user(Protocol::Pop3, src_ip, src_port, dst_port, user, now);
        }

        if self.has_port(Protocol::Smtp, dst_port)
            && let Some(user) = extract_smtp_user(payload)
        {
            if debug {
                events.push(TrafficEvent::DebugLine(format!(
                    "[NPCAP] attempt proto=smtp src={src_ip}:{src_port} -> :{dst_port} user=\"{user}\""
                )));
            }
            self.record_flow_user(Protocol::Smtp, src_ip, src_port, dst_port, user, now);
        }

        if (self.has_port(Protocol::Http, dst_port)
            || self.has_port(Protocol::RdWebAccess, dst_port))
            && let Some(user) = extract_http_basic_user(payload)
        {
            let proto = if self.has_port(Protocol::Http, dst_port) {
                Protocol::Http
            } else {
                Protocol::RdWebAccess
            };
            if debug {
                events.push(TrafficEvent::DebugLine(format!(
                    "[NPCAP] attempt proto={} src={src_ip}:{src_port} -> :{dst_port} user=\"{user}\"",
                    crate::storage::label(proto)
                )));
            }
            self.record_flow_user(proto, src_ip, src_port, dst_port, user, now);
        }

        if self.has_port(Protocol::Sip, dst_port) {
            self.inspect_sip_request(src_ip, src_port, dst_port, payload, now, debug, &mut events);
        }

        // Server -> Client protocol response inspection (src_port is the service port,
        // dst_ip is the remote client address).
        if self.has_port(Protocol::Ftp, src_port) && contains_bytes(payload, b"530 ") {
            let user = self.lookup_flow_user(Protocol::Ftp, dst_ip, dst_port, src_port);
            push_failure(&mut events, debug, Protocol::Ftp, dst_ip, now, user, "ftp_530");
            return events;
        }

        if self.has_port(Protocol::Sip, src_port) {
            self.inspect_sip_response(dst_ip, payload, now, debug, &mut events);
            return events;
        }

        if (self.has_port(Protocol::Http, src_port)
            || self.has_port(Protocol::RdWebAccess, src_port))
            && is_http_401(payload)
        {
            let proto = if self.has_port(Protocol::Http, src_port) {
                Protocol::Http
            } else {
                Protocol::RdWebAccess
            };
            let user = self.lookup_flow_user(proto, dst_ip, dst_port, src_port);
            push_failure(&mut events, debug, proto, dst_ip, now, user, "http_401");
            return events;
        }

        if self.has_port(Protocol::Smtp, src_port) && is_smtp_535(payload) {
            let user = self.lookup_flow_user(Protocol::Smtp, dst_ip, dst_port, src_port);
            push_failure(&mut events, debug, Protocol::Smtp, dst_ip, now, user, "smtp_535");
            return events;
        }

        if self.has_port(Protocol::Imap, src_port) && is_imap_auth_no(payload) {
            let user = self.lookup_flow_user(Protocol::Imap, dst_ip, dst_port, src_port);
            push_failure(&mut events, debug, Protocol::Imap, dst_ip, now, user, "imap_no");
            return events;
        }

        if self.has_port(Protocol::Pop3, src_port) && is_pop3_auth_err(payload) {
            let user = self.lookup_flow_user(Protocol::Pop3, dst_ip, dst_port, src_port);
            push_failure(&mut events, debug, Protocol::Pop3, dst_ip, now, user, "pop3_err");
            return events;
        }

        events
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_udp(
        &mut self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
        now: u64,
        debug: bool,
    ) -> Vec<TrafficEvent> {
        let mut events = Vec::new();
        if payload.is_empty() {
            return events;
        }
        if self.has_port(Protocol::Sip, dst_port) {
            self.inspect_sip_request(src_ip, src_port, dst_port, payload, now, debug, &mut events);
        }
        if self.has_port(Protocol::Sip, src_port) {
            self.inspect_sip_response(dst_ip, payload, now, debug, &mut events);
        }
        events
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_rdp_tcp(
        &mut self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        flags: u8,
        payload: &[u8],
        now: u64,
        debug: bool,
        events: &mut Vec<TrafficEvent>,
    ) {
        let client_to_server = self.has_port(Protocol::Rdp, dst_port);
        let server_to_client = self.has_port(Protocol::Rdp, src_port);

        if client_to_server {
            let key = (src_ip, src_port, dst_port);
            if (flags & TCP_SYN) != 0 && (flags & TCP_ACK) == 0 {
                self.prune_rdp_flows(now);
                self.rdp_flows.insert(
                    key,
                    RdpFlow {
                        started_at: now,
                        last_at: now,
                        saw_handshake: false,
                        bytes: 0,
                        username: None,
                    },
                );
                return;
            }
            if !payload.is_empty() {
                let extracted_user = extract_rdp_mstshash(payload);
                if let Some(ref user) = extracted_user
                    && !self.rdp_flows.contains_key(&key)
                {
                    self.prune_rdp_flows(now);
                    self.rdp_flows.insert(
                        key,
                        RdpFlow {
                            started_at: now,
                            last_at: now,
                            saw_handshake: true,
                            bytes: 0,
                            username: None,
                        },
                    );
                    let _ = user;
                }
                if let Some(flow) = self.rdp_flows.get_mut(&key) {
                    flow.last_at = now;
                    flow.bytes = flow.bytes.saturating_add(payload.len());
                    flow.saw_handshake = true;
                    if flow.bytes >= RDP_FAIL_MAX_BYTES {
                        self.syn_bursts.remove(&(Protocol::Rdp, src_ip));
                    }
                    if let Some(user) = extracted_user {
                        let is_new = flow.username.as_deref() != Some(user.as_str());
                        if debug && is_new {
                            events.push(TrafficEvent::DebugLine(format!(
                                "[NPCAP] conn proto=rdp src={src_ip}:{src_port} -> :{dst_port} user=\"{user}\""
                            )));
                        }
                        flow.username = Some(user);
                    }
                    if contains_tls_fatal_alert(payload) {
                        let user = self.rdp_flows.remove(&key).and_then(|f| f.username);
                        push_failure(
                            events,
                            debug,
                            Protocol::Rdp,
                            src_ip,
                            now,
                            user,
                            "tls_fatal_alert",
                        );
                        return;
                    }
                }
            } else if let Some(flow) = self.rdp_flows.get_mut(&key) {
                flow.last_at = now;
            }
            if flags & (TCP_RST | TCP_FIN) != 0 {
                self.close_rdp(key, flags & TCP_RST != 0, now, debug, events);
            }
            return;
        }

        if server_to_client {
            let key = (dst_ip, dst_port, src_port);
            if let Some(flow) = self.rdp_flows.get_mut(&key) {
                flow.last_at = now;
                flow.bytes = flow.bytes.saturating_add(payload.len());
                if flow.bytes >= RDP_FAIL_MAX_BYTES {
                    self.syn_bursts.remove(&(Protocol::Rdp, dst_ip));
                }
                if !payload.is_empty() {
                    flow.saw_handshake = true;
                    if contains_tls_fatal_alert(payload) {
                        let user = self.rdp_flows.remove(&key).and_then(|f| f.username);
                        push_failure(
                            events,
                            debug,
                            Protocol::Rdp,
                            dst_ip,
                            now,
                            user,
                            "tls_fatal_alert",
                        );
                        return;
                    }
                }
                if flags & (TCP_RST | TCP_FIN) != 0 {
                    self.close_rdp(key, false, now, debug, events);
                }
            } else if contains_tls_fatal_alert(payload) {
                push_failure(
                    events,
                    debug,
                    Protocol::Rdp,
                    dst_ip,
                    now,
                    None,
                    "tls_fatal_alert",
                );
            }
        }
    }

    fn close_rdp(
        &mut self,
        key: (IpAddr, u16, u16),
        client_reset: bool,
        now: u64,
        debug: bool,
        events: &mut Vec<TrafficEvent>,
    ) {
        let Some(flow) = self.rdp_flows.remove(&key) else {
            return;
        };
        let (ip, client, server) = key;
        // A short FIN or RST after data transfer can be a session handoff.
        // Leave authentication decisions to Windows and explicit TLS alerts.
        if flow.saw_handshake {
            // Retire this SYN only, preserving parallel half-open probes.
            if let Some(at) = self.seen_syns.remove(&(Protocol::Rdp, ip, client, server))
                && let Some(q) = self.syn_bursts.get_mut(&(Protocol::Rdp, ip))
                && let Some(i) = q.iter().position(|&t| t == at)
            {
                q.remove(i);
            }
            if debug && now.saturating_sub(flow.started_at) <= RDP_FAIL_MAX_SECS
                && flow.bytes < RDP_FAIL_MAX_BYTES
            {
                events.push(TrafficEvent::DebugLine(format!(
                    "[NPCAP] close proto=rdp client={ip}:{client} reason=transport_close"
                )));
            }
        } else if client_reset && now.saturating_sub(flow.started_at) <= RDP_FAIL_MAX_SECS {
            push_failure(events, debug, Protocol::Rdp, ip, now, None, "port_scan_rst");
        }
    }

    fn record_syn_burst(&mut self, proto: Protocol, ip: IpAddr, now: u64) -> bool {
        let cutoff = now.saturating_sub(SYN_BURST_WINDOW_SECS);
        if self.syn_bursts.len() >= MAX_FLOW_TABLE {
            self.syn_bursts.retain(|_, q| {
                while q.front().is_some_and(|&ts| ts < cutoff) {
                    q.pop_front();
                }
                !q.is_empty()
            });
            if self.syn_bursts.len() >= MAX_FLOW_TABLE {
                self.syn_bursts.clear();
            }
        }
        let q = self.syn_bursts.entry((proto, ip)).or_default();
        while q.front().is_some_and(|&ts| ts < cutoff) {
            q.pop_front();
        }
        q.push_back(now);
        q.len() >= SYN_BURST_TRIGGER
    }

    fn prune_seen_syns(&mut self, now: u64) {
        let cutoff = now.saturating_sub(SYN_DEDUP_TTL_SECS);
        if self.seen_syns.len() >= MAX_FLOW_TABLE {
            self.seen_syns.retain(|_, ts| *ts >= cutoff);
        }
        while self.seen_syns.len() >= MAX_FLOW_TABLE {
            if let Some(oldest_key) = self
                .seen_syns
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| *k)
            {
                self.seen_syns.remove(&oldest_key);
            } else {
                break;
            }
        }
    }

    fn prune_rdp_flows(&mut self, now: u64) {
        let cutoff = now.saturating_sub(RDP_FLOW_TTL_SECS);
        if self.rdp_flows.len() >= MAX_FLOW_TABLE {
            self.rdp_flows.retain(|_, f| f.last_at >= cutoff);
        }
        while self.rdp_flows.len() >= MAX_FLOW_TABLE {
            if let Some(oldest_key) = self
                .rdp_flows
                .iter()
                .min_by_key(|(_, f)| f.last_at)
                .map(|(k, _)| *k)
            {
                self.rdp_flows.remove(&oldest_key);
            } else {
                break;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_sip_request(
        &mut self,
        client_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
        now: u64,
        debug: bool,
        events: &mut Vec<TrafficEvent>,
    ) {
        let Ok(text) = std::str::from_utf8(payload) else {
            return;
        };
        let Some(first_line) = text.lines().next().map(|l| l.trim_end_matches('\r')) else {
            return;
        };
        if first_line.starts_with("SIP/2.0 ") {
            return;
        }
        let user = extract_sip_username(text);
        let call_id = extract_sip_call_id(text);
        if let Some(ref u) = user {
            self.prune_sip_tables(now);
            if let Some(cid) = call_id {
                self.sip_call_users
                    .insert((client_ip, cid), (now, u.clone()));
            }
            self.sip_last_users.insert(client_ip, (now, u.clone()));
        }
        if debug && (first_line.starts_with("REGISTER ") || first_line.starts_with("INVITE ")) {
            let u = user.as_deref().unwrap_or("-");
            events.push(TrafficEvent::DebugLine(format!(
                "[NPCAP] attempt proto=sip src={client_ip}:{src_port} -> :{dst_port} user=\"{u}\""
            )));
        }
    }

    fn lookup_sip_user(&self, client_ip: IpAddr, call_id: Option<&str>, text: &str) -> Option<String> {
        if let Some(cid) = call_id
            && let Some((_, u)) = self.sip_call_users.get(&(client_ip, cid.to_owned()))
        {
            return Some(u.clone());
        }
        if let Some((_, u)) = self.sip_last_users.get(&client_ip) {
            return Some(u.clone());
        }
        extract_sip_username(text)
    }

    fn inspect_sip_response(
        &mut self,
        client_ip: IpAddr,
        payload: &[u8],
        now: u64,
        debug: bool,
        events: &mut Vec<TrafficEvent>,
    ) {
        let Ok(text) = std::str::from_utf8(payload) else {
            return;
        };
        let Some(first_line) = text.lines().next().map(|l| l.trim_end_matches('\r')) else {
            return;
        };
        let call_id = extract_sip_call_id(text);

        if first_line.starts_with("SIP/2.0 403 ") {
            let user = self.lookup_sip_user(client_ip, call_id.as_deref(), text);
            push_failure(events, debug, Protocol::Sip, client_ip, now, user, "sip_403");
            return;
        }

        if first_line.starts_with("SIP/2.0 200 ") {
            if let Some(cid) = call_id {
                self.sip_challenges.remove(&(client_ip, cid));
            }
            self.sip_recent_401.remove(&client_ip);
            return;
        }

        if first_line.starts_with("SIP/2.0 401 ") {
            self.prune_sip_tables(now);
            let key = (client_ip, call_id.clone().unwrap_or_default());

            let same_call_repeat = if let Some((ts, count)) = self.sip_challenges.get_mut(&key) {
                if now.saturating_sub(*ts) <= SIP_CHALLENGE_TTL_SECS {
                    *ts = now;
                    *count = count.saturating_add(1);
                    true
                } else {
                    *ts = now;
                    *count = 1;
                    false
                }
            } else {
                self.sip_challenges.insert(key, (now, 1));
                false
            };

            let rapid_retry = if let Some((ts, count)) = self.sip_recent_401.get_mut(&client_ip) {
                if now.saturating_sub(*ts) <= SIP_RAPID_401_SECS {
                    *ts = now;
                    *count = count.saturating_add(1);
                    true
                } else {
                    *ts = now;
                    *count = 1;
                    false
                }
            } else {
                self.sip_recent_401.insert(client_ip, (now, 1));
                false
            };

            if same_call_repeat || rapid_retry {
                let user = self.lookup_sip_user(client_ip, call_id.as_deref(), text);
                push_failure(events, debug, Protocol::Sip, client_ip, now, user, "sip_401");
            }
        }
    }

    fn prune_sip_tables(&mut self, now: u64) {
        if self.sip_challenges.len() >= MAX_FLOW_TABLE {
            let cutoff = now.saturating_sub(SIP_CHALLENGE_TTL_SECS);
            self.sip_challenges.retain(|_, (ts, _)| *ts >= cutoff);
            if self.sip_challenges.len() >= MAX_FLOW_TABLE {
                self.sip_challenges.clear();
            }
        }
        if self.sip_recent_401.len() >= MAX_FLOW_TABLE {
            let cutoff = now.saturating_sub(SIP_RAPID_401_SECS);
            self.sip_recent_401.retain(|_, (ts, _)| *ts >= cutoff);
            if self.sip_recent_401.len() >= MAX_FLOW_TABLE {
                self.sip_recent_401.clear();
            }
        }
        if self.sip_call_users.len() >= MAX_FLOW_TABLE {
            let cutoff = now.saturating_sub(SIP_CHALLENGE_TTL_SECS);
            self.sip_call_users.retain(|_, (ts, _)| *ts >= cutoff);
            if self.sip_call_users.len() >= MAX_FLOW_TABLE {
                self.sip_call_users.clear();
            }
        }
        if self.sip_last_users.len() >= MAX_FLOW_TABLE {
            let cutoff = now.saturating_sub(SIP_CHALLENGE_TTL_SECS);
            self.sip_last_users.retain(|_, (ts, _)| *ts >= cutoff);
            if self.sip_last_users.len() >= MAX_FLOW_TABLE {
                self.sip_last_users.clear();
            }
        }
    }
}

fn push_failure(
    events: &mut Vec<TrafficEvent>,
    debug: bool,
    protocol: Protocol,
    ip: IpAddr,
    at: u64,
    username: Option<String>,
    reason: &'static str,
) {
    if debug {
        let user = username.as_deref().unwrap_or("-");
        events.push(TrafficEvent::DebugLine(format!(
            "[NPCAP] failure proto={} src={ip} user=\"{user}\" reason={reason}",
            crate::storage::label(protocol)
        )));
    }
    events.push(TrafficEvent::Failure {
        protocol,
        ip,
        at,
        username,
        reason,
    });
}

fn decode_ipv4(data: &[u8]) -> Option<(IpAddr, IpAddr, u8, &[u8])> {
    if data.len() < 20 {
        return None;
    }
    let ihl = ((data[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ihl > data.len() {
        return None;
    }
    let total_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let end = if total_len >= ihl && total_len <= data.len() {
        total_len
    } else {
        data.len()
    };
    let proto = data[9];
    let src = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));
    Some((src, dst, proto, &data[ihl..end]))
}

fn decode_ipv6(data: &[u8]) -> Option<(IpAddr, IpAddr, u8, &[u8])> {
    if data.len() < 40 {
        return None;
    }
    let payload_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    let end = (40 + payload_len).min(data.len());
    let mut next_hdr = data[6];
    let src_bytes: [u8; 16] = data[8..24].try_into().ok()?;
    let dst_bytes: [u8; 16] = data[24..40].try_into().ok()?;
    let src = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst = IpAddr::V6(Ipv6Addr::from(dst_bytes));

    let mut offset = 40usize;
    let mut ext_hops = 0u8;
    while matches!(next_hdr, 0 | 43 | 44 | 60) && ext_hops < 8 {
        if next_hdr == 44 {
            if offset + 8 > end {
                return None;
            }
            next_hdr = data[offset];
            offset += 8;
        } else {
            if offset + 2 > end {
                return None;
            }
            let hdr_len = (data[offset + 1] as usize + 1) * 8;
            if offset + hdr_len > end {
                return None;
            }
            next_hdr = data[offset];
            offset += hdr_len;
        }
        ext_hops += 1;
    }
    Some((src, dst, next_hdr, &data[offset..end]))
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn contains_tls_fatal_alert(payload: &[u8]) -> bool {
    payload
        .windows(6)
        .any(|w| w[0] == 0x15 && w[1] == 0x03 && w[2] <= 0x04 && w[5] == 0x02)
}

fn is_http_401(payload: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(payload) else {
        return false;
    };
    let Some(first) = text.lines().next() else {
        return false;
    };
    first.starts_with("HTTP/1.") && first.contains(" 401 ")
}

fn is_smtp_535(payload: &[u8]) -> bool {
    payload.starts_with(b"535 ") || contains_bytes(payload, b"\n535 ")
}

fn is_imap_auth_no(payload: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(payload) else {
        return false;
    };
    if !text.contains(" NO ") {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("auth") || lower.contains("login") || lower.contains("fail")
}

fn is_pop3_auth_err(payload: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(payload) else {
        return false;
    };
    if !text.starts_with("-ERR ") {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("auth")
        || lower.contains("login")
        || lower.contains("pass")
        || lower.contains("fail")
        || lower.contains("invalid")
}

fn extract_sip_call_id(text: &str) -> Option<String> {
    for line in text.lines().skip(1) {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let trimmed = name.trim();
            if trimmed.eq_ignore_ascii_case("call-id") || trimmed.eq_ignore_ascii_case("i") {
                let id = value.trim();
                if !id.is_empty() {
                    return Some(id.to_owned());
                }
            }
        }
    }
    None
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.is_empty() || bytes.len() > 1024 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in bytes {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn extract_rdp_mstshash(payload: &[u8]) -> Option<String> {
    const NEEDLE: &[u8] = b"cookie: mstshash=";
    let pos = payload
        .windows(NEEDLE.len())
        .position(|w| w.eq_ignore_ascii_case(NEEDLE))?;
    let rest = &payload[pos + NEEDLE.len()..];
    let end = rest
        .iter()
        .position(|&b| b == b'\r' || b == b'\n' || b == 0)
        .unwrap_or(rest.len())
        .min(256);
    let raw = std::str::from_utf8(&rest[..end]).ok()?;
    crate::events::sanitize_username(raw)
}

fn extract_user_command(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    for line in text.lines() {
        let line = line.trim_end_matches('\r').trim_start();
        if line.len() >= 5
            && line[..5].eq_ignore_ascii_case("user ")
            && let Some(u) = crate::events::sanitize_username(&line[5..])
        {
            return Some(u);
        }
    }
    None
}

fn extract_imap_login_user(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    for line in text.lines() {
        let line = line.trim_end_matches('\r').trim();
        let Some((_, rest)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let rest = rest.trim_start();
        if rest.len() >= 6 && rest[..6].eq_ignore_ascii_case("login ") {
            let args = rest[6..].trim_start();
            let raw_user = if let Some(after_quote) = args.strip_prefix('"') {
                after_quote.split_once('"').map(|(u, _)| u)?
            } else {
                args.split_whitespace().next()?
            };
            if let Some(u) = crate::events::sanitize_username(raw_user) {
                return Some(u);
            }
        }
    }
    None
}

fn extract_smtp_user(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    for line in text.lines() {
        let line = line.trim_end_matches('\r').trim();
        if line.len() >= 10 && line[..10].eq_ignore_ascii_case("mail from:") {
            let mut rest = line[10..].trim();
            if let Some(inner) = rest.strip_prefix('<') {
                rest = inner.split_once('>').map_or(inner, |(u, _)| u);
            } else {
                rest = rest.split_whitespace().next().unwrap_or("");
            }
            if let Some(u) = crate::events::sanitize_username(rest) {
                return Some(u);
            }
        } else if line.len() >= 11 && line[..11].eq_ignore_ascii_case("auth plain ") {
            let token = line[11..].split_whitespace().next().unwrap_or("");
            if let Some(decoded) = decode_base64(token) {
                let parts: Vec<&[u8]> = decoded.split(|&b| b == 0).collect();
                let raw_bytes = match parts.as_slice() {
                    [authzid, authcid, ..] => {
                        if !authcid.is_empty() {
                            *authcid
                        } else {
                            *authzid
                        }
                    }
                    _ => continue,
                };
                if let Ok(raw) = std::str::from_utf8(raw_bytes)
                    && let Some(u) = crate::events::sanitize_username(raw)
                {
                    return Some(u);
                }
            }
        } else if line.len() >= 11 && line[..11].eq_ignore_ascii_case("auth login ") {
            let token = line[11..].split_whitespace().next().unwrap_or("");
            if let Some(decoded) = decode_base64(token)
                && let Ok(raw) = std::str::from_utf8(&decoded)
                && let Some(u) = crate::events::sanitize_username(raw)
            {
                return Some(u);
            }
        }
    }
    None
}

fn extract_http_basic_user(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    for line in text.lines().skip(1) {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("authorization") {
            continue;
        }
        let val = value.trim();
        if val.len() >= 6 && val[..6].eq_ignore_ascii_case("basic ") {
            let b64 = val[6..].split_whitespace().next()?;
            let decoded = decode_base64(b64)?;
            let decoded_str = std::str::from_utf8(&decoded).ok()?;
            let (user, _) = decoded_str.split_once(':')?;
            return crate::events::sanitize_username(user);
        }
    }
    None
}

fn extract_sip_username(text: &str) -> Option<String> {
    let mut from_fallback: Option<String> = None;
    for line in text.lines().skip(1) {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let hdr = name.trim();
        if hdr.eq_ignore_ascii_case("authorization")
            || hdr.eq_ignore_ascii_case("proxy-authorization")
        {
            let bytes = value.as_bytes();
            const KEY: &[u8] = b"username=";
            if let Some(pos) = bytes
                .windows(KEY.len())
                .position(|w| w.eq_ignore_ascii_case(KEY))
            {
                let rest = value[pos + KEY.len()..].trim_start();
                let raw = if let Some(after_quote) = rest.strip_prefix('"') {
                    after_quote.split_once('"').map(|(u, _)| u)
                } else {
                    rest.split([',', ' ', '\t']).next()
                };
                if let Some(u) = raw.and_then(crate::events::sanitize_username) {
                    return Some(u);
                }
            }
        } else if from_fallback.is_none()
            && (hdr.eq_ignore_ascii_case("from") || hdr.eq_ignore_ascii_case("f"))
        {
            let lower = value.to_ascii_lowercase();
            let start = lower
                .find("sip:")
                .map(|i| i + 4)
                .or_else(|| lower.find("sips:").map(|i| i + 5));
            if let Some(idx) = start {
                let uri = &value[idx..];
                let end = uri
                    .find(['>', ';', ' ', '\t'])
                    .unwrap_or(uri.len());
                let slice = &uri[..end];
                if let Some((user, _host)) = slice.split_once('@')
                    && let Some(u) = crate::events::sanitize_username(user)
                {
                    from_fallback = Some(u);
                }
            }
        }
    }
    from_fallback
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CaptureSpec {
    method: TrafficMethod,
    ports_by_proto: BTreeMap<Protocol, Vec<u16>>,
}

// Only try the built-in IPv4 backend after a failed Npcap startup.
// A successful first choice must never start duplicate workers.
fn start_capture<T>(
    preferred: TrafficMethod,
    mut start: impl FnMut(TrafficMethod) -> Result<T, String>,
) -> Result<(TrafficMethod, T, Option<String>), String> {
    match start(preferred) {
        Ok(v) => Ok((preferred, v, None)),
        Err(reason) if preferred == TrafficMethod::Npcap => {
            start(TrafficMethod::RawSockets)
                .map_err(|e| format!("Npcap: {reason}. Raw Sockets: {e}"))
                .map(|v| (TrafficMethod::RawSockets, v, Some(reason)))
        }
        Err(e) => Err(e),
    }
}

/// Manages optional background packet capture threads for protocols configured
/// with `MonitorMode::Traffic` or `MonitorMode::Both`. Starts completely idle
/// (zero threads) until at least one protocol enables traffic monitoring.
pub struct TrafficMonitor {
    active_spec: Option<CaptureSpec>,
    stop: Option<Arc<AtomicBool>>,
    debug_flag: Arc<AtomicBool>,
    blocked_ips: Arc<RwLock<BTreeSet<IpAddr>>>,
    workers: Vec<JoinHandle<()>>,
    rx: Option<Receiver<TrafficEvent>>,
    packets_seen: Arc<AtomicU64>,
    interfaces: Vec<String>,
    active_method: Option<TrafficMethod>,
    capture_error: Option<String>,
    last_attempt: Option<std::time::Instant>,
    diagnostics: Vec<String>,
}

impl Default for TrafficMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficMonitor {
    pub fn new() -> Self {
        Self {
            active_spec: None,
            stop: None,
            debug_flag: Arc::new(AtomicBool::new(false)),
            blocked_ips: Arc::new(RwLock::new(BTreeSet::new())),
            workers: Vec::new(),
            rx: None,
            packets_seen: Arc::new(AtomicU64::new(0)),
            interfaces: Vec::new(),
            active_method: None,
            capture_error: None,
            last_attempt: None,
            diagnostics: Vec::new(),
        }
    }

    pub fn set_debug(&self, enabled: bool) {
        self.debug_flag.store(enabled, Ordering::Relaxed);
    }

    pub fn set_blocked_ips(&self, ips: &BTreeSet<IpAddr>) {
        if let Ok(guard) = self.blocked_ips.read()
            && *guard == *ips
        {
            return;
        }
        if let Ok(mut guard) = self.blocked_ips.write() {
            *guard = ips.clone();
        }
    }

    fn stop_workers(&mut self) {
        if let Some(flag) = self.stop.take() {
            flag.store(true, Ordering::Relaxed);
        }
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
        self.rx = None;
        self.interfaces.clear();
        self.active_method = None;
    }

    pub fn capture_error(&self) -> Option<&str> {
        self.capture_error.as_deref()
    }

    pub fn is_active(&self) -> bool {
        self.workers.iter().any(|w| !w.is_finished()) && self.capture_error.is_none()
    }

    pub fn active_method(&self) -> Option<TrafficMethod> {
        self.active_method.filter(|_| self.is_active())
    }

    pub fn packets_seen(&self) -> u64 {
        self.packets_seen.load(Ordering::Relaxed)
    }

    pub fn take_diagnostics(&mut self) -> Vec<String> {
        std::mem::take(&mut self.diagnostics)
    }

    /// Reconciles running capture workers with the current `Config`.
    /// Stops all capture threads if no enabled protocol uses traffic monitoring.
    pub fn reconfigure(&mut self, cfg: &Config) {
        let mut ports_by_proto = BTreeMap::new();
        let mut prefer_npcap = false;

        for (&p, s) in &cfg.modules {
            if !s.enabled || s.monitor_mode == MonitorMode::Logs || !is_traffic_capable(p) {
                continue;
            }
            let ports = if s.ports.is_empty() {
                default_ports(p)
            } else {
                s.ports.clone()
            };
            if !ports.is_empty() {
                if s.traffic_method == TrafficMethod::Npcap {
                    prefer_npcap = true;
                }
                ports_by_proto.insert(p, ports);
            }
        }

        if ports_by_proto.is_empty() {
            let was_active = self.active_spec.is_some() || !self.workers.is_empty();
            self.stop_workers();
            self.active_spec = None;
            self.capture_error = None;
            if was_active {
                self.diagnostics
                    .push("traffic_stop reason=no_traffic_protocols".into());
            }
            return;
        }

        let method = if prefer_npcap {
            TrafficMethod::Npcap
        } else {
            TrafficMethod::RawSockets
        };
        let spec = CaptureSpec {
            method,
            ports_by_proto,
        };
        if self.active_spec.as_ref() == Some(&spec)
            && (self.is_active() || self.last_attempt.is_some_and(|t| t.elapsed().as_secs() < 60))
        {
            return;
        }

        self.stop_workers();
        self.capture_error = None;
        self.active_spec = Some(spec.clone());
        self.last_attempt = Some(std::time::Instant::now());

        let (tx, rx) = mpsc::sync_channel(4096);
        let stop = Arc::new(AtomicBool::new(false));

        let result = start_capture(spec.method, |method| match method {
            TrafficMethod::Npcap => self.start_npcap(&spec.ports_by_proto, tx.clone(), Arc::clone(&stop)),
            TrafficMethod::RawSockets => self.start_raw_sockets(&spec.ports_by_proto, tx.clone(), Arc::clone(&stop)),
        });

        match result {
            Ok((actual, (handles, ifaces), fallback)) => {
                if let Some(reason) = fallback {
                    self.diagnostics.push(format!("traffic_fallback method=raw_sockets reason={reason}"));
                }
                let method_label = if actual == TrafficMethod::Npcap { "npcap" } else { "raw_sockets" };
                self.diagnostics.push(format!(
                    "traffic_start method={method_label} interfaces={} active_ifaces=[{}]",
                    ifaces.len(),
                    ifaces.join(", ")
                ));
                self.workers = handles;
                self.interfaces = ifaces;
                self.stop = Some(stop);
                self.rx = Some(rx);
                self.active_method = Some(actual);
            }
            Err(err) => {
                stop.store(true, Ordering::Relaxed);
                self.diagnostics.push(format!(
                    "traffic_error err={err}"
                ));
                self.capture_error = Some(err);
                self.active_method = None;
            }
        }
    }

    /// Drains all authentication failures and debug lines emitted since the previous poll.
    pub fn drain(&mut self) -> Vec<TrafficEvent> {
        let mut out = Vec::new();
        if let Some(rx) = &self.rx {
            while let Ok(item) = rx.try_recv() {
                out.push(item);
            }
        }
        out
    }

    /// Returns diagnostic information matching the `Request::TrafficInfo` JSON contract.
    pub fn info(&self) -> Value {
        let (npcap_available, npcap_path) = probe_npcap();
        let active_method = self.active_method().map(|m| match m {
            TrafficMethod::Npcap => "npcap",
            TrafficMethod::RawSockets => "raw_sockets",
        });
        json!({
            "npcap_available": npcap_available,
            "npcap_path": npcap_path,
            "rdp_detected_port": detect_rdp_port(),
            "active_capture": self.is_active(),
            "active_method": active_method,
            "interfaces": self.interfaces,
            "capture_error": self.capture_error,
            "packets_seen": self.packets_seen.load(Ordering::Relaxed),
        })
    }

    fn start_npcap(
        &mut self,
        ports_by_proto: &BTreeMap<Protocol, Vec<u16>>,
        tx: SyncSender<TrafficEvent>,
        stop: Arc<AtomicBool>,
    ) -> Result<(Vec<JoinHandle<()>>, Vec<String>), String> {
        let (available, opt_path, load_err) = probe_npcap_detailed();
        let Some(dll_path) = opt_path.filter(|_| available) else {
            if let Some(detail) = load_err {
                self.diagnostics
                    .push(format!("traffic_npcap_probe_failed detail={detail}"));
            }
            return Err(NPCAP_MISSING_MSG.into());
        };
        self.diagnostics
            .push(format!("traffic_npcap_dll loaded={dll_path}"));

        let devices = match npcap::enumerate_interfaces(&dll_path) {
            Ok(d) => d,
            Err(err) => {
                self.diagnostics
                    .push(format!("traffic_npcap_enum_error dll={dll_path} err={err}"));
                return Err(err);
            }
        };
        self.diagnostics.push(format!(
            "traffic_npcap_enum found={} dll={dll_path}",
            devices.len()
        ));
        if devices.is_empty() {
            return Err("Npcap не обнаружил активных сетевых интерфейсов".into());
        }

        let mut handles = Vec::new();
        let mut iface_labels = Vec::new();
        let mut last_err = None;

        for (dev_name, dev_desc) in devices.into_iter().take(MAX_CAPTURE_INTERFACES) {
            let dll = dll_path.clone();
            let ports = ports_by_proto.clone();
            let worker_tx = tx.clone();
            let worker_stop = Arc::clone(&stop);
            let worker_debug = Arc::clone(&self.debug_flag);
            let worker_blocked = Arc::clone(&self.blocked_ips);
            let counter = Arc::clone(&self.packets_seen);
            let label = if dev_desc.is_empty() {
                dev_name.clone()
            } else {
                dev_desc.clone()
            };
            match npcap::spawn_capture_thread(
                dll,
                dev_name.clone(),
                ports,
                worker_tx,
                worker_stop,
                worker_debug,
                worker_blocked,
                counter,
            ) {
                Ok((handle, dlt, promisc)) => {
                    self.diagnostics.push(format!(
                        "traffic_npcap_open iface={label} dev={dev_name} dlt={dlt} promisc={promisc}"
                    ));
                    handles.push(handle);
                    iface_labels.push(label);
                }
                Err(e) => {
                    self.diagnostics.push(format!(
                        "traffic_npcap_open_error iface={label} dev={dev_name} err={e}"
                    ));
                    last_err = Some(e);
                }
            }
        }

        if handles.is_empty() {
            return Err(last_err.unwrap_or_else(|| "Не удалось открыть интерфейс Npcap".into()));
        }
        Ok((handles, iface_labels))
    }

    fn start_raw_sockets(
        &mut self,
        ports_by_proto: &BTreeMap<Protocol, Vec<u16>>,
        tx: SyncSender<TrafficEvent>,
        stop: Arc<AtomicBool>,
    ) -> Result<(Vec<JoinHandle<()>>, Vec<String>), String> {
        let addrs = raw_sock::discover_local_ipv4()?;
        self.diagnostics.push(format!(
            "traffic_raw_sockets_enum found={}",
            addrs.len()
        ));
        if addrs.is_empty() {
            return Err("Не найдено локальных IPv4-интерфейсов для Raw Sockets".into());
        }

        let mut handles = Vec::new();
        let mut iface_labels = Vec::new();
        let mut last_err = None;

        for ip in addrs.into_iter().take(MAX_CAPTURE_INTERFACES) {
            let ports = ports_by_proto.clone();
            let worker_tx = tx.clone();
            let worker_stop = Arc::clone(&stop);
            let worker_debug = Arc::clone(&self.debug_flag);
            let worker_blocked = Arc::clone(&self.blocked_ips);
            let counter = Arc::clone(&self.packets_seen);
            match raw_sock::spawn_capture_thread(
                ip,
                ports,
                worker_tx,
                worker_stop,
                worker_debug,
                worker_blocked,
                counter,
            ) {
                Ok(handle) => {
                    self.diagnostics
                        .push(format!("traffic_raw_socket_open ip={ip}"));
                    handles.push(handle);
                    iface_labels.push(ip.to_string());
                }
                Err(e) => {
                    self.diagnostics
                        .push(format!("traffic_raw_socket_error ip={ip} err={e}"));
                    last_err = Some(e);
                }
            }
        }

        if handles.is_empty() {
            return Err(last_err.unwrap_or_else(|| {
                "Не удалось открыть Raw Socket (требуются права администратора)".into()
            }));
        }
        Ok((handles, iface_labels))
    }
}

impl Drop for TrafficMonitor {
    fn drop(&mut self) {
        self.stop_workers();
    }
}

mod npcap {
    use super::*;
    use std::ffi::CString;
    use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

    const PCAP_IF_LOOPBACK: c_uint = 0x0000_0001;
    const DLT_NULL: c_int = 0;
    const DLT_EN10MB: c_int = 1;
    const DLT_RAW_12: c_int = 12;
    const DLT_RAW_101: c_int = 101;

    #[repr(C)]
    struct PcapIf {
        next: *mut PcapIf,
        name: *mut c_char,
        description: *mut c_char,
        addresses: *mut c_void,
        flags: c_uint,
    }

    #[repr(C)]
    struct TimeVal {
        tv_sec: c_long,
        tv_usec: c_long,
    }

    #[repr(C)]
    struct PcapPkthdr {
        ts: TimeVal,
        caplen: c_uint,
        len: c_uint,
    }

    type FnFindAllDevs = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
    type FnFreeAllDevs = unsafe extern "C" fn(*mut PcapIf);
    type FnOpenLive =
        unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut c_void;
    type FnDatalink = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FnNextEx =
        unsafe extern "C" fn(*mut c_void, *mut *const PcapPkthdr, *mut *const c_uchar) -> c_int;
    type FnClose = unsafe extern "C" fn(*mut c_void);

    struct WpcapLib {
        module: HMODULE,
        findalldevs: FnFindAllDevs,
        freealldevs: FnFreeAllDevs,
        open_live: FnOpenLive,
        datalink: FnDatalink,
        next_ex: FnNextEx,
        close: FnClose,
    }

    // SAFETY: Loaded DLL module handle and resolved function pointers are immutable process-wide addresses.
    unsafe impl Send for WpcapLib {}

    impl WpcapLib {
        fn load(path: &str) -> Result<Self, String> {
            let module = load_wpcap_module(path)?;
            let resolve = |sym: &CStr| -> Result<*const c_void, String> {
                // SAFETY: module is valid and sym is NUL-terminated ASCII.
                let proc = unsafe { GetProcAddress(module, sym.as_ptr().cast::<u8>()) };
                match proc {
                    Some(f) => Ok(f as *const c_void),
                    None => Err(format!(
                        "wpcap.dll missing symbol {}",
                        sym.to_string_lossy()
                    )),
                }
            };

            let loaded = (|| -> Result<Self, String> {
                // SAFETY: Each symbol signature matches the documented WinPcap/Npcap C ABI.
                Ok(Self {
                    module,
                    findalldevs: unsafe {
                        std::mem::transmute::<*const c_void, FnFindAllDevs>(resolve(
                            c"pcap_findalldevs",
                        )?)
                    },
                    freealldevs: unsafe {
                        std::mem::transmute::<*const c_void, FnFreeAllDevs>(resolve(
                            c"pcap_freealldevs",
                        )?)
                    },
                    open_live: unsafe {
                        std::mem::transmute::<*const c_void, FnOpenLive>(resolve(
                            c"pcap_open_live",
                        )?)
                    },
                    datalink: unsafe {
                        std::mem::transmute::<*const c_void, FnDatalink>(resolve(
                            c"pcap_datalink",
                        )?)
                    },
                    next_ex: unsafe {
                        std::mem::transmute::<*const c_void, FnNextEx>(resolve(c"pcap_next_ex")?)
                    },
                    close: unsafe {
                        std::mem::transmute::<*const c_void, FnClose>(resolve(c"pcap_close")?)
                    },
                })
            })();

            if loaded.is_err() {
                // SAFETY: module was opened by LoadLibraryW above.
                unsafe {
                    FreeLibrary(module);
                }
            }
            loaded
        }
    }

    impl Drop for WpcapLib {
        fn drop(&mut self) {
            // SAFETY: module was opened by LoadLibraryW in WpcapLib::load.
            unsafe {
                FreeLibrary(self.module);
            }
        }
    }

    pub fn enumerate_interfaces(dll_path: &str) -> Result<Vec<(String, String)>, String> {
        let lib = WpcapLib::load(dll_path)?;
        let mut alldevs: *mut PcapIf = null_mut();
        let mut errbuf = [0 as c_char; 256];
        // SAFETY: alldevs and errbuf are valid writable buffers.
        let rc = unsafe { (lib.findalldevs)(&mut alldevs, errbuf.as_mut_ptr()) };
        if rc != 0 {
            let msg = c_err_to_string(&errbuf);
            return Err(format!("pcap_findalldevs failed: {msg}"));
        }

        let mut preferred = Vec::new();
        let mut fallback = Vec::new();
        let mut cur = alldevs;
        while !cur.is_null() {
            // SAFETY: cur traverses the linked list returned by pcap_findalldevs before pcap_freealldevs.
            let dev = unsafe { &*cur };
            if !dev.name.is_null() {
                // SAFETY: dev.name is a NUL-terminated C string owned by libpcap.
                let name = unsafe { CStr::from_ptr(dev.name) }
                    .to_string_lossy()
                    .into_owned();
                let desc = if dev.description.is_null() {
                    String::new()
                } else {
                    // SAFETY: dev.description is a NUL-terminated C string owned by libpcap.
                    unsafe { CStr::from_ptr(dev.description) }
                        .to_string_lossy()
                        .into_owned()
                };
                let is_loopback = (dev.flags & PCAP_IF_LOOPBACK) != 0
                    || name.to_ascii_lowercase().contains("loopback");
                if !is_loopback {
                    if !dev.addresses.is_null() {
                        preferred.push((name, desc));
                    } else {
                        fallback.push((name, desc));
                    }
                }
            }
            cur = dev.next;
        }
        if !alldevs.is_null() {
            // SAFETY: alldevs was returned by pcap_findalldevs.
            unsafe {
                (lib.freealldevs)(alldevs);
            }
        }
        if !preferred.is_empty() {
            Ok(preferred)
        } else {
            Ok(fallback)
        }
    }

    struct PcapHandle {
        lib: WpcapLib,
        raw: *mut c_void,
    }

    // SAFETY: pcap_t handle is moved once into its dedicated worker thread and never shared concurrently.
    unsafe impl Send for PcapHandle {}

    impl Drop for PcapHandle {
        fn drop(&mut self) {
            if !self.raw.is_null() {
                // SAFETY: self.raw was opened by pcap_open_live from self.lib.
                unsafe {
                    (self.lib.close)(self.raw);
                }
            }
        }
    }

    impl PcapHandle {
        unsafe fn next_ex(
            &self,
            hdr: *mut *const PcapPkthdr,
            data: *mut *const c_uchar,
        ) -> c_int {
            unsafe { (self.lib.next_ex)(self.raw, hdr, data) }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn spawn_capture_thread(
        dll_path: String,
        dev_name: String,
        ports_by_proto: BTreeMap<Protocol, Vec<u16>>,
        tx: SyncSender<TrafficEvent>,
        stop: Arc<AtomicBool>,
        debug_flag: Arc<AtomicBool>,
        blocked_ips: Arc<RwLock<BTreeSet<IpAddr>>>,
        packets_seen: Arc<AtomicU64>,
    ) -> Result<(JoinHandle<()>, c_int, bool), String> {
        let lib = WpcapLib::load(&dll_path)?;
        let c_name = CString::new(dev_name.as_str()).map_err(|_| "invalid Npcap interface name")?;
        let mut errbuf = [0 as c_char; 256];
        // SAFETY: c_name and errbuf are valid C buffers; timeout is 250ms so stop checks stay responsive.
        let mut promisc = false;
        let mut raw =
            unsafe { (lib.open_live)(c_name.as_ptr(), 65535, 0, 250, errbuf.as_mut_ptr()) };
        if raw.is_null() {
            let non_promisc_err = c_err_to_string(&errbuf);
            errbuf.fill(0);
            // SAFETY: Retry with promiscuous mode enabled for adapters/drivers requiring promisc=1.
            raw = unsafe { (lib.open_live)(c_name.as_ptr(), 65535, 1, 250, errbuf.as_mut_ptr()) };
            if raw.is_null() {
                let promisc_err = c_err_to_string(&errbuf);
                return Err(format!(
                    "pcap_open_live({dev_name}) failed: promisc=0 ({non_promisc_err}); promisc=1 ({promisc_err})"
                ));
            }
            promisc = true;
        }
        // SAFETY: raw is a valid pcap_t handle.
        let dlt = unsafe { (lib.datalink)(raw) };
        let handle = PcapHandle { lib, raw };

        let join = std::thread::Builder::new()
            .name("rustguard-npcap".into())
            .spawn(move || {
                let mut analyzer = PacketAnalyzer::new(ports_by_proto);
                let mut hdr: *const PcapPkthdr = null();
                let mut data: *const c_uchar = null();

                while !stop.load(Ordering::Relaxed) {
                    // SAFETY: handle is valid for this thread; hdr and data are out-pointers.
                    let rc = unsafe { handle.next_ex(&mut hdr, &mut data) };
                    if rc == 0 {
                        continue;
                    }
                    if rc < 0 {
                        break;
                    }
                    if hdr.is_null() || data.is_null() {
                        continue;
                    }
                    // SAFETY: pcap_next_ex guarantees hdr points to a valid PcapPkthdr and data has caplen bytes.
                    let caplen = unsafe { (*hdr).caplen as usize };
                    if caplen == 0 || caplen > 65535 {
                        continue;
                    }
                    // SAFETY: data slice is valid until the next pcap_next_ex call.
                    let pkt = unsafe { std::slice::from_raw_parts(data, caplen) };
                    packets_seen.fetch_add(1, Ordering::Relaxed);
                    let now = now_unix_secs();
                    let debug = debug_flag.load(Ordering::Relaxed);
                    let empty = BTreeSet::new();
                    let guard = blocked_ips.read().ok();
                    let blocked = guard.as_deref().unwrap_or(&empty);
                    let events = match dlt {
                        DLT_EN10MB => analyzer.inspect_ethernet_frame_filtered(pkt, now, debug, blocked),
                        DLT_NULL if pkt.len() > 4 => {
                            analyzer.inspect_ip_packet_filtered(&pkt[4..], now, debug, blocked)
                        }
                        DLT_RAW_12 | DLT_RAW_101 => {
                            analyzer.inspect_ip_packet_filtered(pkt, now, debug, blocked)
                        }
                        _ => Vec::new(),
                    };
                    drop(guard);
                    for ev in events {
                        let _ = tx.try_send(ev);
                    }
                }
            })
            .map_err(|e| format!("spawn Npcap thread failed: {e}"))?;
        Ok((join, dlt, promisc))
    }

    fn c_err_to_string(buf: &[c_char; 256]) -> String {
        let bytes: Vec<u8> = buf
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

mod raw_sock {
    use super::*;
    use windows_sys::Win32::Networking::WinSock::{
        ADDRINFOA, AF_INET, IN_ADDR, IN_ADDR_0, INVALID_SOCKET, IPPROTO_IP, SO_RCVTIMEO, SOCK_RAW,
        SOCKADDR, SOCKADDR_IN, SOCKET, SOCKET_ERROR, SOL_SOCKET, WSADATA, WSAGetLastError,
        WSAIoctl, WSAStartup, WSACleanup, bind, closesocket, freeaddrinfo, getaddrinfo,
        gethostname, recv, setsockopt, socket,
    };

    const SIO_RCVALL: u32 = 0x9800_0001;

    struct WsaGuard;

    impl WsaGuard {
        fn init() -> Result<Self, String> {
            let mut wsa: WSADATA = unsafe { std::mem::zeroed() };
            // SAFETY: wsa is a valid out-pointer for Winsock 2.2 initialization.
            let rc = unsafe { WSAStartup(0x0202, &mut wsa) };
            if rc != 0 {
                return Err(format!("WSAStartup failed with code {rc}"));
            }
            Ok(Self)
        }
    }

    impl Drop for WsaGuard {
        fn drop(&mut self) {
            // SAFETY: pairs with successful WSAStartup in WsaGuard::init.
            unsafe {
                WSACleanup();
            }
        }
    }

    struct OwnedSocket {
        raw: SOCKET,
        _wsa: WsaGuard,
    }

    impl Drop for OwnedSocket {
        fn drop(&mut self) {
            if self.raw != INVALID_SOCKET {
                // SAFETY: self.raw is an open WinSock SOCKET owned exclusively by OwnedSocket.
                unsafe {
                    closesocket(self.raw);
                }
            }
        }
    }

    pub fn discover_local_ipv4() -> Result<Vec<Ipv4Addr>, String> {
        let _wsa = WsaGuard::init()?;
        let mut host = [0u8; 256];
        // SAFETY: host is a 256-byte writable buffer.
        if unsafe { gethostname(host.as_mut_ptr(), host.len() as i32) } != 0 {
            // SAFETY: WSAGetLastError is safe after a failed WinSock call.
            let code = unsafe { WSAGetLastError() };
            return Err(format!("gethostname failed (WSA error {code})"));
        }
        host[255] = 0;

        let mut hints: ADDRINFOA = unsafe { std::mem::zeroed() };
        hints.ai_family = AF_INET as i32;

        let mut res: *mut ADDRINFOA = null_mut();
        // SAFETY: host is NUL-terminated; hints and res are valid pointers.
        let rc = unsafe { getaddrinfo(host.as_ptr(), null(), &hints, &mut res) };
        if rc != 0 {
            return Err(format!("getaddrinfo failed (WSA error {rc})"));
        }

        let mut addrs = Vec::new();
        let mut cur = res;
        while !cur.is_null() {
            // SAFETY: cur walks the linked list returned by getaddrinfo until freeaddrinfo.
            let info = unsafe { &*cur };
            if info.ai_family == AF_INET as i32
                && !info.ai_addr.is_null()
                && info.ai_addrlen >= std::mem::size_of::<SOCKADDR_IN>()
            {
                // SAFETY: ai_family == AF_INET and ai_addrlen >= size_of::<SOCKADDR_IN>().
                let sin = unsafe { &*(info.ai_addr as *const SOCKADDR_IN) };
                // SAFETY: S_addr holds the 4 IPv4 octets in network byte order.
                let octets = unsafe { sin.sin_addr.S_un.S_addr.to_ne_bytes() };
                let ip = Ipv4Addr::from(octets);
                if !ip.is_loopback() && !ip.is_unspecified() && !addrs.contains(&ip) {
                    addrs.push(ip);
                }
            }
            cur = info.ai_next;
        }
        if !res.is_null() {
            // SAFETY: res was allocated by getaddrinfo.
            unsafe {
                freeaddrinfo(res);
            }
        }
        Ok(addrs)
    }

    pub fn spawn_capture_thread(
        local_ip: Ipv4Addr,
        ports_by_proto: BTreeMap<Protocol, Vec<u16>>,
        tx: SyncSender<TrafficEvent>,
        stop: Arc<AtomicBool>,
        debug_flag: Arc<AtomicBool>,
        blocked_ips: Arc<RwLock<BTreeSet<IpAddr>>>,
        packets_seen: Arc<AtomicU64>,
    ) -> Result<JoinHandle<()>, String> {
        let wsa = WsaGuard::init()?;
        // SAFETY: WSAStartup succeeded above.
        let raw = unsafe { socket(AF_INET as i32, SOCK_RAW, IPPROTO_IP) };
        if raw == INVALID_SOCKET {
            let code = unsafe { WSAGetLastError() };
            return Err(format!(
                "socket(AF_INET, SOCK_RAW) failed on {local_ip} (WSA error {code})"
            ));
        }
        let owned = OwnedSocket { raw, _wsa: wsa };

        let sin = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(local_ip.octets()),
                },
            },
            sin_zero: [0; 8],
        };
        // SAFETY: sin is a properly initialized SOCKADDR_IN for owned.raw.
        if unsafe {
            bind(
                owned.raw,
                (&sin as *const SOCKADDR_IN).cast::<SOCKADDR>(),
                std::mem::size_of::<SOCKADDR_IN>() as i32,
            )
        } == SOCKET_ERROR
        {
            let code = unsafe { WSAGetLastError() };
            return Err(format!("bind({local_ip}) failed (WSA error {code})"));
        }

        let mut rcvall_on: u32 = 1;
        let mut bytes_returned: u32 = 0;
        // SAFETY: rcvall_on and bytes_returned are valid 4-byte stack variables for SIO_RCVALL.
        if unsafe {
            WSAIoctl(
                owned.raw,
                SIO_RCVALL,
                (&mut rcvall_on as *mut u32).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
                null_mut(),
                0,
                &mut bytes_returned,
                null_mut(),
                None,
            )
        } == SOCKET_ERROR
        {
            let code = unsafe { WSAGetLastError() };
            return Err(format!(
                "WSAIoctl(SIO_RCVALL) failed on {local_ip} (WSA error {code})"
            ));
        }

        let timeout_ms: u32 = 250;
        // SAFETY: Windows SO_RCVTIMEO takes a 32-bit DWORD millisecond timeout.
        let _ = unsafe {
            setsockopt(
                owned.raw,
                SOL_SOCKET,
                SO_RCVTIMEO,
                (&timeout_ms as *const u32).cast::<u8>(),
                std::mem::size_of::<u32>() as i32,
            )
        };

        std::thread::Builder::new()
            .name(format!("rustguard-raw-{local_ip}"))
            .spawn(move || {
                let mut analyzer = PacketAnalyzer::new(ports_by_proto);
                let mut buf = vec![0u8; 65_535];
                while !stop.load(Ordering::Relaxed) {
                    // SAFETY: buf is a valid writable buffer of 65535 bytes; owned.raw stays open.
                    let n = unsafe { recv(owned.raw, buf.as_mut_ptr(), buf.len() as i32, 0) };
                    if n <= 0 {
                        continue;
                    }
                    let pkt = &buf[..n as usize];
                    packets_seen.fetch_add(1, Ordering::Relaxed);
                    let now = now_unix_secs();
                    let debug = debug_flag.load(Ordering::Relaxed);
                    let empty = BTreeSet::new();
                    let guard = blocked_ips.read().ok();
                    let blocked = guard.as_deref().unwrap_or(&empty);
                    let events = analyzer.inspect_ip_packet_filtered(pkt, now, debug, blocked);
                    drop(guard);
                    for ev in events {
                        let _ = tx.try_send(ev);
                    }
                }
            })
            .map_err(|e| format!("spawn Raw Socket thread failed: {e}"))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn unavailable_npcap_tries_raw_once_and_preserves_diagnostics() {
        use super::{TrafficMethod::*, start_capture};
        let mut calls = Vec::new();
        let (actual, _, reason) = start_capture(Npcap, |m| {
            calls.push(m);
            if m == Npcap { Err("driver absent".into()) } else { Ok(()) }
        }).unwrap();
        assert_eq!(calls, [Npcap, RawSockets]);
        assert_eq!(actual, RawSockets);
        assert_eq!(reason.as_deref(), Some("driver absent"));
        assert_eq!(start_capture(Npcap, |_| Ok(1)), Ok((Npcap, 1, None)));
        let failure = start_capture::<()>(Npcap, |_| Err("offline".into())).unwrap_err();
        assert!(failure.contains("Npcap") && failure.contains("Raw Sockets"));
        assert!(start_capture::<()>(RawSockets, |m| {
            assert_eq!(m, RawSockets);
            Err("offline".into())
        }).is_err());
    }

    use super::*;

    fn build_ipv4_tcp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = (20 + 20 + payload.len()) as u16;
        let mut pkt = Vec::with_capacity(total_len as usize);
        // IPv4 header (20 bytes)
        pkt.push(0x45);
        pkt.push(0x00);
        pkt.extend_from_slice(&total_len.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x01, 0x40, 0x00]);
        pkt.push(64);
        pkt.push(6); // TCP
        pkt.extend_from_slice(&[0x00, 0x00]);
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());
        // TCP header (20 bytes)
        pkt.extend_from_slice(&src_port.to_be_bytes());
        pkt.extend_from_slice(&dst_port.to_be_bytes());
        pkt.extend_from_slice(&[0u8; 8]); // seq + ack
        pkt.push(0x50); // data offset = 5 (20 bytes)
        pkt.push(flags);
        pkt.extend_from_slice(&[0x40, 0x00, 0x00, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(payload);
        pkt
    }

    fn build_ipv6_tcp(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let payload_len = (20 + payload.len()) as u16;
        let mut pkt = Vec::with_capacity(40 + payload_len as usize);
        pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(&payload_len.to_be_bytes());
        pkt.push(6); // Next Header: TCP
        pkt.push(64);
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());
        pkt.extend_from_slice(&src_port.to_be_bytes());
        pkt.extend_from_slice(&dst_port.to_be_bytes());
        pkt.extend_from_slice(&[0u8; 8]);
        pkt.push(0x50);
        pkt.push(flags);
        pkt.extend_from_slice(&[0x40, 0x00, 0x00, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(payload);
        pkt
    }

    fn build_ipv4_udp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let total_len = 20 + udp_len;
        let mut pkt = Vec::with_capacity(total_len as usize);
        pkt.push(0x45);
        pkt.push(0x00);
        pkt.extend_from_slice(&total_len.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x02, 0x00, 0x00]);
        pkt.push(64);
        pkt.push(17); // UDP
        pkt.extend_from_slice(&[0x00, 0x00]);
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());
        pkt.extend_from_slice(&src_port.to_be_bytes());
        pkt.extend_from_slice(&dst_port.to_be_bytes());
        pkt.extend_from_slice(&udp_len.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x00]);
        pkt.extend_from_slice(payload);
        pkt
    }

    fn wrap_ethernet(ip_pkt: &[u8], ethertype: u16, vlan: Option<u16>) -> Vec<u8> {
        let mut frame = Vec::with_capacity(18 + ip_pkt.len());
        frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        if let Some(tag) = vlan {
            frame.extend_from_slice(&0x8100u16.to_be_bytes());
            frame.extend_from_slice(&tag.to_be_bytes());
        }
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(ip_pkt);
        frame
    }

    fn full_analyzer() -> PacketAnalyzer {
        let mut ports = BTreeMap::new();
        ports.insert(Protocol::Rdp, vec![3389]);
        ports.insert(Protocol::Ftp, vec![21]);
        ports.insert(Protocol::Http, vec![80]);
        ports.insert(Protocol::Imap, vec![143]);
        ports.insert(Protocol::Pop3, vec![110]);
        ports.insert(Protocol::Smtp, vec![25, 587]);
        ports.insert(Protocol::Sip, vec![5060]);
        PacketAnalyzer::new(ports)
    }

    fn first_failure(events: Vec<TrafficEvent>) -> Option<(Protocol, IpAddr, Option<String>)> {
        events.into_iter().find_map(|ev| match ev {
            TrafficEvent::Failure {
                protocol,
                ip,
                username,
                ..
            } => Some((protocol, ip, username)),
            TrafficEvent::DebugLine(_) => None,
        })
    }

    #[test]
    fn detects_ftp_http_smtp_imap_pop3_over_ipv4_ipv6_and_vlan() {
        let mut a = full_analyzer();
        let srv = Ipv4Addr::new(10, 0, 0, 10);
        let cli = Ipv4Addr::new(203, 0, 113, 44);

        // FTP 530 over Ethernet + 802.1Q VLAN
        let ftp_ip = build_ipv4_tcp(srv, cli, 21, 51234, TCP_ACK, b"530 Login incorrect.\r\n");
        let ftp_frame = wrap_ethernet(&ftp_ip, 0x0800, Some(100));
        assert_eq!(
            first_failure(a.inspect_ethernet_frame(&ftp_frame, 100, false)),
            Some((Protocol::Ftp, IpAddr::V4(cli), None))
        );

        // FTP 230 OK does NOT trigger
        let ftp_ok = build_ipv4_tcp(srv, cli, 21, 51234, TCP_ACK, b"230 User logged in.\r\n");
        assert!(a.inspect_ip_packet(&ftp_ok, 101, false).is_empty());

        // HTTP 401 over IPv6 + Ethernet
        let srv6: Ipv6Addr = "2001:db8::10".parse().unwrap();
        let cli6: Ipv6Addr = "2001:db8::99".parse().unwrap();
        let http_pkt = build_ipv6_tcp(
            srv6,
            cli6,
            80,
            55000,
            TCP_ACK,
            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic\r\n\r\n",
        );
        let http_frame = wrap_ethernet(&http_pkt, 0x86DD, None);
        assert_eq!(
            first_failure(a.inspect_ethernet_frame(&http_frame, 102, false)),
            Some((Protocol::Http, IpAddr::V6(cli6), None))
        );

        // SMTP 535 on submission port 587
        let smtp_pkt = build_ipv4_tcp(
            srv,
            cli,
            587,
            55001,
            TCP_ACK,
            b"535 5.7.8 Authentication credentials invalid\r\n",
        );
        assert_eq!(
            first_failure(a.inspect_ip_packet(&smtp_pkt, 103, false)),
            Some((Protocol::Smtp, IpAddr::V4(cli), None))
        );

        // IMAP NO auth failed
        let imap_pkt = build_ipv4_tcp(
            srv,
            cli,
            143,
            55002,
            TCP_ACK,
            b"a001 NO LOGIN failed.\r\n",
        );
        assert_eq!(
            first_failure(a.inspect_ip_packet(&imap_pkt, 104, false)),
            Some((Protocol::Imap, IpAddr::V4(cli), None))
        );

        // POP3 -ERR authentication failed
        let pop3_pkt = build_ipv4_tcp(
            srv,
            cli,
            110,
            55003,
            TCP_ACK,
            b"-ERR Authentication failed.\r\n",
        );
        assert_eq!(
            first_failure(a.inspect_ip_packet(&pop3_pkt, 105, false)),
            Some((Protocol::Pop3, IpAddr::V4(cli), None))
        );
    }

    #[test]
    fn detects_sip_403_and_tracks_401_vs_200_ok() {
        let mut a = full_analyzer();
        let srv = Ipv4Addr::new(10, 0, 0, 5);
        let legit = Ipv4Addr::new(198, 51, 100, 10);
        let attacker = Ipv4Addr::new(198, 51, 100, 99);

        // Legitimate client: 401 challenge followed by 200 OK -> NO failure
        let c1 = build_ipv4_udp(
            srv,
            legit,
            5060,
            5060,
            b"SIP/2.0 401 Unauthorized\r\nCall-ID: call-legit-1\r\n\r\n",
        );
        assert!(a.inspect_ip_packet(&c1, 200, false).is_empty());
        let ok = build_ipv4_udp(
            srv,
            legit,
            5060,
            5060,
            b"SIP/2.0 200 OK\r\nCall-ID: call-legit-1\r\n\r\n",
        );
        assert!(a.inspect_ip_packet(&ok, 201, false).is_empty());
        // Subsequent fresh 401 challenge after 200 OK -> still no false positive
        let c2 = build_ipv4_udp(
            srv,
            legit,
            5060,
            5060,
            b"SIP/2.0 401 Unauthorized\r\nCall-ID: call-legit-2\r\n\r\n",
        );
        assert!(a.inspect_ip_packet(&c2, 205, false).is_empty());

        // Attacker: 403 Forbidden -> immediate failure
        let forbidden = build_ipv4_udp(
            srv,
            attacker,
            5060,
            5060,
            b"SIP/2.0 403 Forbidden\r\nCall-ID: bad-1\r\n\r\n",
        );
        assert_eq!(
            first_failure(a.inspect_ip_packet(&forbidden, 210, false)),
            Some((Protocol::Sip, IpAddr::V4(attacker), None))
        );

        // Attacker: repeated 401 on same Call-ID -> failure on 2nd 401
        let a1 = build_ipv4_udp(
            srv,
            attacker,
            5060,
            5060,
            b"SIP/2.0 401 Unauthorized\r\nCall-ID: brute-1\r\n\r\n",
        );
        assert!(a.inspect_ip_packet(&a1, 220, false).is_empty());
        assert_eq!(
            first_failure(a.inspect_ip_packet(&a1, 222, false)),
            Some((Protocol::Sip, IpAddr::V4(attacker), None))
        );
    }

    #[test]
    fn detects_rdp_tls_fatal_alert_but_not_quick_rst_or_normal_session() {
        let mut a = full_analyzer();
        let srv = Ipv4Addr::new(10, 0, 0, 20);
        let cli_alert = Ipv4Addr::new(203, 0, 113, 10);
        let cli_rst = Ipv4Addr::new(203, 0, 113, 11);
        let cli_long = Ipv4Addr::new(203, 0, 113, 12);

        // Case 1: RDP TLS Fatal Alert during handshake
        let syn1 = build_ipv4_tcp(cli_alert, srv, 40001, 3389, TCP_SYN, b"");
        assert!(a.inspect_ip_packet(&syn1, 300, false).is_empty());
        let hs1 = build_ipv4_tcp(cli_alert, srv, 40001, 3389, TCP_ACK, &[0x16, 0x03, 0x03, 0, 4, 1, 2, 3, 4]);
        assert!(a.inspect_ip_packet(&hs1, 301, false).is_empty());
        let fatal = build_ipv4_tcp(srv, cli_alert, 3389, 40001, TCP_ACK, &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
        assert_eq!(
            first_failure(a.inspect_ip_packet(&fatal, 302, false)),
            Some((Protocol::Rdp, IpAddr::V4(cli_alert), None))
        );

        // Case 2: RDP handshake followed by quick server RST (<15s, <16 KiB)
        let syn2 = build_ipv4_tcp(cli_rst, srv, 40002, 3389, TCP_SYN, b"");
        assert!(a.inspect_ip_packet(&syn2, 400, false).is_empty());
        let hs2 = build_ipv4_tcp(cli_rst, srv, 40002, 3389, TCP_ACK, &[0x03, 0x00, 0x00, 0x13]);
        assert!(a.inspect_ip_packet(&hs2, 401, false).is_empty());
        let rst2 = build_ipv4_tcp(srv, cli_rst, 3389, 40002, TCP_RST | TCP_ACK, b"");
        assert!(first_failure(a.inspect_ip_packet(&rst2, 405, false)).is_none());

        // Case 3: Normal RDP session (>16 KiB transferred or >15s duration) does NOT trigger
        let syn3 = build_ipv4_tcp(cli_long, srv, 40003, 3389, TCP_SYN, b"");
        assert!(a.inspect_ip_packet(&syn3, 500, false).is_empty());
        let big_chunk = vec![0x41u8; 1024];
        for i in 0..20u64 {
            let data_pkt = build_ipv4_tcp(srv, cli_long, 3389, 40003, TCP_ACK, &big_chunk);
            assert!(a.inspect_ip_packet(&data_pkt, 501 + i, false).is_empty());
        }
        let fin3 = build_ipv4_tcp(srv, cli_long, 3389, 40003, TCP_FIN | TCP_ACK, b"");
        assert!(a.inspect_ip_packet(&fin3, 530, false).is_empty());
    }

    #[test]
    fn extracts_usernames_for_rdp_ftp_sip_imap_pop3_smtp_http_and_never_logs_passwords() {
        let mut a = full_analyzer();
        let srv = Ipv4Addr::new(10, 0, 0, 30);
        let cli = Ipv4Addr::new(203, 0, 113, 77);
        let mut all_debug = Vec::new();

        // 1) RDP X.224 Connection Request with Cookie: mstshash=Administrator + TLS Fatal Alert
        let syn = build_ipv4_tcp(cli, srv, 41001, 3389, TCP_SYN, b"");
        let syn_ev = a.inspect_ip_packet(&syn, 600, true);
        assert!(syn_ev.is_empty());
        all_debug.extend(syn_ev);

        let mut x224 = vec![0x03, 0x00, 0x00, 0x2b, 0x26, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00];
        x224.extend_from_slice(b"Cookie: mstshash=Administrator\r\n");
        let x224_pkt = build_ipv4_tcp(cli, srv, 41001, 3389, TCP_ACK, &x224);
        let conn_ev = a.inspect_ip_packet(&x224_pkt, 601, true);
        assert!(conn_ev.iter().any(|e| matches!(
            e,
            TrafficEvent::DebugLine(s) if s.contains("[NPCAP] conn proto=rdp") && s.contains("user=\"Administrator\"")
        )));
        all_debug.extend(conn_ev);

        let fatal = build_ipv4_tcp(
            srv,
            cli,
            3389,
            41001,
            TCP_ACK,
            &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28],
        );
        let rdp_fail = a.inspect_ip_packet(&fatal, 602, true);
        assert!(rdp_fail.iter().any(|e| matches!(
            e,
            TrafficEvent::Failure {
                protocol: Protocol::Rdp,
                ip,
                username: Some(u),
                reason: "tls_fatal_alert",
                ..
            } if *ip == IpAddr::V4(cli) && u == "Administrator"
        )));
        assert!(rdp_fail.iter().any(|e| matches!(
            e,
            TrafficEvent::DebugLine(s) if s.contains("[NPCAP] failure proto=rdp") && s.contains("user=\"Administrator\"")
        )));
        all_debug.extend(rdp_fail);

        // 2) FTP USER admin + PASS SuperSecretFtpPass + 530 Login incorrect
        let ftp_user = build_ipv4_tcp(cli, srv, 41002, 21, TCP_ACK, b"USER admin\r\n");
        let ftp_u_ev = a.inspect_ip_packet(&ftp_user, 610, true);
        assert!(ftp_u_ev.iter().any(|e| matches!(
            e,
            TrafficEvent::DebugLine(s) if s.contains("[NPCAP] attempt proto=ftp") && s.contains("user=\"admin\"")
        )));
        all_debug.extend(ftp_u_ev);
        let ftp_pass = build_ipv4_tcp(cli, srv, 41002, 21, TCP_ACK, b"PASS SuperSecretFtpPass\r\n");
        all_debug.extend(a.inspect_ip_packet(&ftp_pass, 611, true));
        let ftp_530 = build_ipv4_tcp(srv, cli, 21, 41002, TCP_ACK, b"530 Login incorrect\r\n");
        let ftp_fail = a.inspect_ip_packet(&ftp_530, 612, true);
        assert_eq!(
            first_failure(ftp_fail.clone()),
            Some((Protocol::Ftp, IpAddr::V4(cli), Some("admin".into())))
        );
        all_debug.extend(ftp_fail);

        // 3) SIP REGISTER with Authorization: Digest username="1001" + SIP/2.0 403 Forbidden
        let sip_req = build_ipv4_udp(
            cli,
            srv,
            5060,
            5060,
            b"REGISTER sip:pbx.local SIP/2.0\r\nCall-ID: sip-user-1\r\nAuthorization: Digest username=\"1001\", realm=\"pbx\", response=\"deadbeef\"\r\n\r\n",
        );
        let sip_r_ev = a.inspect_ip_packet(&sip_req, 620, true);
        assert!(sip_r_ev.iter().any(|e| matches!(
            e,
            TrafficEvent::DebugLine(s) if s.contains("[NPCAP] attempt proto=sip") && s.contains("user=\"1001\"")
        )));
        all_debug.extend(sip_r_ev);
        let sip_403 = build_ipv4_udp(
            srv,
            cli,
            5060,
            5060,
            b"SIP/2.0 403 Forbidden\r\nCall-ID: sip-user-1\r\n\r\n",
        );
        let sip_fail = a.inspect_ip_packet(&sip_403, 621, true);
        assert_eq!(
            first_failure(sip_fail.clone()),
            Some((Protocol::Sip, IpAddr::V4(cli), Some("1001".into())))
        );
        all_debug.extend(sip_fail);

        // 4) IMAP LOGIN bob SuperSecretImapPass + NO
        let imap_req = build_ipv4_tcp(cli, srv, 41003, 143, TCP_ACK, b"a001 LOGIN bob SuperSecretImapPass\r\n");
        all_debug.extend(a.inspect_ip_packet(&imap_req, 630, true));
        let imap_no = build_ipv4_tcp(srv, cli, 143, 41003, TCP_ACK, b"a001 NO LOGIN failed\r\n");
        let imap_fail = a.inspect_ip_packet(&imap_no, 631, true);
        assert_eq!(
            first_failure(imap_fail.clone()),
            Some((Protocol::Imap, IpAddr::V4(cli), Some("bob".into())))
        );
        all_debug.extend(imap_fail);

        // 5) HTTP Authorization: Basic YWRtaW46U3VwZXJTZWNyZXRIdHRwUGFzcw== ("admin:SuperSecretHttpPass") + 401
        let http_req = build_ipv4_tcp(
            cli,
            srv,
            41004,
            80,
            TCP_ACK,
            b"GET /admin HTTP/1.1\r\nHost: srv\r\nAuthorization: Basic YWRtaW46U3VwZXJTZWNyZXRIdHRwUGFzcw==\r\n\r\n",
        );
        all_debug.extend(a.inspect_ip_packet(&http_req, 640, true));
        let http_401 = build_ipv4_tcp(srv, cli, 80, 41004, TCP_ACK, b"HTTP/1.1 401 Unauthorized\r\n\r\n");
        let http_fail = a.inspect_ip_packet(&http_401, 641, true);
        assert_eq!(
            first_failure(http_fail.clone()),
            Some((Protocol::Http, IpAddr::V4(cli), Some("admin".into())))
        );
        all_debug.extend(http_fail);

        // Verify NO password ever leaked into any DebugLine!
        for ev in all_debug {
            if let TrafficEvent::DebugLine(line) = ev {
                assert!(!line.contains("SuperSecretFtpPass"), "leaked ftp pass: {line}");
                assert!(!line.contains("SuperSecretImapPass"), "leaked imap pass: {line}");
                assert!(!line.contains("SuperSecretHttpPass"), "leaked http pass: {line}");
            }
        }
    }

    #[test]
    fn detect_rdp_port_and_probe_npcap_smoke() {
        let port = detect_rdp_port();
        assert!(port > 0);
        let (avail, path) = probe_npcap();
        assert_eq!(avail, path.is_some());

        let mut monitor = TrafficMonitor::new();
        assert!(!monitor.is_active());
        assert_eq!(monitor.packets_seen(), 0);
        assert!(monitor.take_diagnostics().is_empty());

        let info = monitor.info();
        assert_eq!(info["rdp_detected_port"], port);
        assert_eq!(info["active_capture"], false);
        assert_eq!(info["packets_seen"], 0);
        assert!(info["npcap_available"].is_boolean());
        assert!(info["interfaces"].is_array());

        let load_err = load_wpcap_module(r"C:\nonexistent-rustguard-dir\missing_wpcap.dll")
            .unwrap_err();
        assert!(load_err.contains("LoadLibraryExW"));
        assert!(load_err.contains("LoadLibraryW"));
    }

    #[test]
    fn skips_packets_for_already_blocked_ips() {
        let mut a = full_analyzer();
        let srv = Ipv4Addr::new(10, 0, 0, 20);
        let banned = Ipv4Addr::new(203, 0, 113, 66);
        let allowed = Ipv4Addr::new(203, 0, 113, 67);

        let mut blocked = BTreeSet::new();
        blocked.insert(IpAddr::V4(banned));

        // SYN + handshake + TLS Fatal Alert from banned IP must emit 0 events (neither DebugLine nor Failure).
        let syn = build_ipv4_tcp(banned, srv, 42001, 3389, TCP_SYN, b"");
        let syn_eth = wrap_ethernet(&syn, 0x0800, None);
        assert!(a.inspect_ethernet_frame_filtered(&syn_eth, 700, true, &blocked).is_empty());

        let hs = build_ipv4_tcp(banned, srv, 42001, 3389, TCP_ACK, &[0x16, 0x03, 0x03, 0, 4, 1, 2, 3, 4]);
        assert!(a.inspect_ip_packet_filtered(&hs, 701, true, &blocked).is_empty());

        let fatal = build_ipv4_tcp(
            srv,
            banned,
            3389,
            42001,
            TCP_ACK,
            &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28],
        );
        assert!(a.inspect_ip_packet_filtered(&fatal, 702, true, &blocked).is_empty());

        // Unblocked IP emits no noisy raw SYN debug line, but emits [NPCAP] conn when mstshash arrives.
        let ok_syn = build_ipv4_tcp(allowed, srv, 42002, 3389, TCP_SYN, b"");
        assert!(a.inspect_ip_packet_filtered(&ok_syn, 703, true, &blocked).is_empty());

        let ok_x224 = build_ipv4_tcp(
            allowed,
            srv,
            42002,
            3389,
            TCP_ACK,
            b"\x03\x00\x00\x2b\x26\xe0\x00\x00\x00\x00\x00Cookie: mstshash=bob\r\n",
        );
        let evs = a.inspect_ip_packet_filtered(&ok_x224, 704, true, &blocked);
        assert_eq!(evs.len(), 1);
        assert!(matches!(&evs[0], TrafficEvent::DebugLine(s) if s.contains("[NPCAP] conn proto=rdp") && s.contains("user=\"bob\"")));
    }

    #[test]
    fn deduplicates_syn_retransmissions_without_debug_spam() {
        let mut a = full_analyzer();
        let srv = Ipv4Addr::new(10, 0, 0, 20);
        let cli = Ipv4Addr::new(203, 0, 113, 88);

        // 3 identical SYN packets from the same (src_ip, src_port) within 5 seconds must NOT
        // spam debug log lines and must NOT trigger port_scan_syn.
        let syn_p1 = build_ipv4_tcp(cli, srv, 43001, 3389, TCP_SYN, b"");
        assert!(a.inspect_ip_packet(&syn_p1, 1000, true).is_empty());
        assert!(a.inspect_ip_packet(&syn_p1, 1001, true).is_empty());
        assert!(a.inspect_ip_packet(&syn_p1, 1005, true).is_empty());

        // 2 more distinct source ports within 30s -> 3rd unique SYN triggers port_scan_syn.
        let syn_p2 = build_ipv4_tcp(cli, srv, 43002, 3389, TCP_SYN, b"");
        assert!(a.inspect_ip_packet(&syn_p2, 1006, true).is_empty());

        let syn_p3 = build_ipv4_tcp(cli, srv, 43003, 3389, TCP_SYN, b"");
        let ev_burst = a.inspect_ip_packet(&syn_p3, 1007, true);
        assert_eq!(
            first_failure(ev_burst.clone()),
            Some((Protocol::Rdp, IpAddr::V4(cli), None))
        );
        assert!(ev_burst.iter().any(|e| matches!(
            e,
            TrafficEvent::DebugLine(s) if s.contains("reason=port_scan_syn")
        )));
    }

    #[test]
    fn short_rdp_reconnects_across_addresses_do_not_accumulate_syn_bursts() {
        let mut a = full_analyzer();
        let srv = Ipv4Addr::new(192, 168, 90, 201);
        for i in 0..8u16 {
            let client = Ipv4Addr::new(192, 168, 90, if i % 2 == 0 { 194 } else { 1 });
            let port = 50000 + i;
            let at = 100 + u64::from(i) * 3;
            let syn = build_ipv4_tcp(client, srv, port, 3389, TCP_SYN, b"");
            let data = build_ipv4_tcp(client, srv, port, 3389, TCP_ACK, b"rdp");
            let flags = if i % 4 < 2 { TCP_FIN } else { TCP_RST };
            let end = if i % 2 == 0 {
                build_ipv4_tcp(client, srv, port, 3389, flags, b"")
            } else {
                build_ipv4_tcp(srv, client, 3389, port, flags, b"")
            };
            for packet in [syn, data, end] {
                assert!(first_failure(a.inspect_ip_packet(&packet, at, true)).is_none());
            }
        }
        assert!(a.rdp_flows.is_empty());
    }

    #[test]
    fn ignores_rdp_client_abort_but_detects_tcp_syn_port_scanners() {
        let mut a = full_analyzer();
        let srv = Ipv4Addr::new(10, 0, 0, 20);
        let scanner1 = Ipv4Addr::new(203, 0, 113, 91);
        let scanner2 = Ipv4Addr::new(203, 0, 113, 92);
        let legit = Ipv4Addr::new(203, 0, 113, 93);

        // 1) A client reset with mstshash alone is not proof of failure.
        let syn = build_ipv4_tcp(scanner1, srv, 51001, 3389, TCP_SYN, b"");
        assert!(first_failure(a.inspect_ip_packet(&syn, 2000, true)).is_none());
        let x224 = build_ipv4_tcp(
            scanner1,
            srv,
            51001,
            3389,
            TCP_ACK,
            b"\x03\x00\x00\x2b\x26\xe0\x00\x00\x00\x00\x00Cookie: mstshash=scanner\r\n",
        );
        assert!(first_failure(a.inspect_ip_packet(&x224, 2001, true)).is_none());
        let cli_rst = build_ipv4_tcp(scanner1, srv, 51001, 3389, TCP_RST, b"");
        assert!(first_failure(a.inspect_ip_packet(&cli_rst, 2002, true)).is_none());

        // 2) Zero-payload SYN + client RST -> port_scan_rst
        let syn2 = build_ipv4_tcp(scanner1, srv, 51002, 3389, TCP_SYN, b"");
        assert!(first_failure(a.inspect_ip_packet(&syn2, 2003, false)).is_none());
        let rst2 = build_ipv4_tcp(scanner1, srv, 51002, 3389, TCP_RST, b"");
        assert_eq!(
            first_failure(a.inspect_ip_packet(&rst2, 2004, false)),
            Some((Protocol::Rdp, IpAddr::V4(scanner1), None))
        );

        // 3) Half-open multi-port SYN burst (3 distinct source ports within 30s) -> port_scan_syn
        assert!(first_failure(a.inspect_ip_packet(&build_ipv4_tcp(scanner2, srv, 52001, 3389, TCP_SYN, b""), 2010, false)).is_none());
        // Duplicate SYN retransmission on same port 52001 must NOT trigger burst.
        assert!(first_failure(a.inspect_ip_packet(&build_ipv4_tcp(scanner2, srv, 52001, 3389, TCP_SYN, b""), 2011, false)).is_none());
        assert!(first_failure(a.inspect_ip_packet(&build_ipv4_tcp(scanner2, srv, 52002, 3389, TCP_SYN, b""), 2012, false)).is_none());
        assert_eq!(
            first_failure(a.inspect_ip_packet(&build_ipv4_tcp(scanner2, srv, 52003, 3389, TCP_SYN, b""), 2013, false)),
            Some((Protocol::Rdp, IpAddr::V4(scanner2), None))
        );

        // 4) Legitimate session transferring >= 16 KiB produces NO failure on close
        assert!(first_failure(a.inspect_ip_packet(&build_ipv4_tcp(legit, srv, 53001, 3389, TCP_SYN, b""), 2020, false)).is_none());
        let big = vec![0x42u8; 20_000];
        assert!(first_failure(a.inspect_ip_packet(&build_ipv4_tcp(srv, legit, 3389, 53001, TCP_ACK, &big), 2021, false)).is_none());
        assert!(first_failure(a.inspect_ip_packet(&build_ipv4_tcp(legit, srv, 53001, 3389, TCP_FIN, b""), 2022, false)).is_none());
    }
}
