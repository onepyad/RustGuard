//! Native Windows network traffic capture and pure-Rust protocol authentication
//! failure analyzer. Supports runtime-loaded Npcap/WinPcap (`wpcap.dll` via
//! `LoadLibraryW` + `GetProcAddress`, never statically linked) and native
//! WinSock2 raw sockets (`SIO_RCVALL`), remaining 100% compatible with Windows 7 /
//! Server 2008 R2+.

use crate::config::{Config, MonitorMode, TrafficMethod, is_traffic_capable};
use guard_core::Protocol;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::{CStr, c_char, c_int, c_long, c_uchar, c_uint, c_void},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr::{null, null_mut},
    sync::{
        Arc,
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

/// Probes dynamically for Npcap or WinPcap (`wpcap.dll`) without static linking.
/// Checks `%SystemRoot%\System32\Npcap\wpcap.dll` first, then `%SystemRoot%\System32\wpcap.dll`.
pub fn probe_npcap() -> (bool, Option<String>) {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    for candidate in wpcap_candidate_paths() {
        let wide: Vec<u16> = candidate.encode_utf16().chain([0]).collect();
        // SAFETY: wide is NUL-terminated UTF-16; handle is freed before returning.
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            continue;
        }
        // SAFETY: module is a live HMODULE; symbol name is NUL-terminated ASCII.
        let found = unsafe { GetProcAddress(module, c"pcap_open_live".as_ptr().cast::<u8>()).is_some() };
        // SAFETY: module was returned by LoadLibraryW above.
        unsafe {
            FreeLibrary(module);
        }
        if found {
            return (true, Some(candidate));
        }
    }
    (false, None)
}

#[derive(Debug, Clone, Copy)]
struct RdpFlow {
    started_at: u64,
    last_at: u64,
    saw_handshake: bool,
    bytes: usize,
}

/// Pure-Rust network packet decoder and protocol authentication failure analyzer.
/// Contains zero `unsafe` code.
#[derive(Debug, Default)]
pub struct PacketAnalyzer {
    ports_by_proto: BTreeMap<Protocol, Vec<u16>>,
    rdp_flows: BTreeMap<(IpAddr, u16, u16), RdpFlow>,
    sip_challenges: BTreeMap<(IpAddr, String), (u64, u32)>,
    sip_recent_401: BTreeMap<IpAddr, (u64, u32)>,
}

impl PacketAnalyzer {
    pub fn new(ports_by_proto: BTreeMap<Protocol, Vec<u16>>) -> Self {
        Self {
            ports_by_proto,
            rdp_flows: BTreeMap::new(),
            sip_challenges: BTreeMap::new(),
            sip_recent_401: BTreeMap::new(),
        }
    }

    fn has_port(&self, p: Protocol, port: u16) -> bool {
        self.ports_by_proto
            .get(&p)
            .is_some_and(|ports| ports.contains(&port))
    }

    /// Strips a 14-byte Ethernet II header plus optional 802.1Q / QinQ VLAN tags
    /// and delegates the IPv4/IPv6 payload to [`Self::inspect_ip_packet`].
    pub fn inspect_ethernet_frame(&mut self, data: &[u8], now: u64) -> Option<(Protocol, IpAddr)> {
        if data.len() < 14 {
            return None;
        }
        let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
        let mut offset = 14usize;
        let mut vlan_hops = 0u8;
        while matches!(ethertype, 0x8100 | 0x88A8) && vlan_hops < 4 {
            if offset + 4 > data.len() {
                return None;
            }
            ethertype = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
            offset += 4;
            vlan_hops += 1;
        }
        if matches!(ethertype, 0x0800 | 0x86DD) {
            self.inspect_ip_packet(&data[offset..], now)
        } else {
            None
        }
    }

    /// Decodes a raw IPv4 or IPv6 packet (with TCP or UDP transport) and inspects
    /// it for authentication failures on configured protocols.
    pub fn inspect_ip_packet(&mut self, data: &[u8], now: u64) -> Option<(Protocol, IpAddr)> {
        if data.is_empty() {
            return None;
        }
        let version = data[0] >> 4;
        let (src_ip, dst_ip, proto, l4) = match version {
            4 => decode_ipv4(data)?,
            6 => decode_ipv6(data)?,
            _ => return None,
        };

        match proto {
            6 => {
                // TCP
                if l4.len() < 20 {
                    return None;
                }
                let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                let data_offset = ((l4[12] >> 4) as usize) * 4;
                if data_offset < 20 || data_offset > l4.len() {
                    return None;
                }
                let flags = l4[13];
                let payload = &l4[data_offset..];
                self.inspect_tcp(src_ip, dst_ip, src_port, dst_port, flags, payload, now)
            }
            17 => {
                // UDP
                if l4.len() < 8 {
                    return None;
                }
                let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
                let end = udp_len.clamp(8, l4.len());
                let payload = &l4[8..end];
                self.inspect_udp(dst_ip, src_port, payload, now)
            }
            _ => None,
        }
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
    ) -> Option<(Protocol, IpAddr)> {
        if (self.has_port(Protocol::Rdp, dst_port) || self.has_port(Protocol::Rdp, src_port))
            && let Some(res) =
                self.inspect_rdp_tcp(src_ip, dst_ip, src_port, dst_port, flags, payload, now)
        {
            return Some(res);
        }

        if payload.is_empty() {
            return None;
        }

        // Server -> Client protocol response inspection (src_port is the service port,
        // dst_ip is the remote client address).
        if self.has_port(Protocol::Ftp, src_port) && contains_bytes(payload, b"530 ") {
            return Some((Protocol::Ftp, dst_ip));
        }

        if self.has_port(Protocol::Sip, src_port)
            && let Some(res) = self.inspect_sip_response(dst_ip, payload, now)
        {
            return Some(res);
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
            return Some((proto, dst_ip));
        }

        if self.has_port(Protocol::Smtp, src_port) && is_smtp_535(payload) {
            return Some((Protocol::Smtp, dst_ip));
        }

        if self.has_port(Protocol::Imap, src_port) && is_imap_auth_no(payload) {
            return Some((Protocol::Imap, dst_ip));
        }

        if self.has_port(Protocol::Pop3, src_port) && is_pop3_auth_err(payload) {
            return Some((Protocol::Pop3, dst_ip));
        }

        None
    }

    fn inspect_udp(
        &mut self,
        dst_ip: IpAddr,
        src_port: u16,
        payload: &[u8],
        now: u64,
    ) -> Option<(Protocol, IpAddr)> {
        if payload.is_empty() {
            return None;
        }
        if self.has_port(Protocol::Sip, src_port) {
            return self.inspect_sip_response(dst_ip, payload, now);
        }
        None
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
    ) -> Option<(Protocol, IpAddr)> {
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
                    },
                );
                return None;
            }
            if let Some(flow) = self.rdp_flows.get_mut(&key) {
                flow.last_at = now;
                flow.bytes = flow.bytes.saturating_add(payload.len());
                if !payload.is_empty() {
                    flow.saw_handshake = true;
                    if contains_tls_fatal_alert(payload) {
                        self.rdp_flows.remove(&key);
                        return Some((Protocol::Rdp, src_ip));
                    }
                }
            }
            return None;
        }

        if server_to_client {
            let key = (dst_ip, dst_port, src_port);
            if let Some(flow) = self.rdp_flows.get_mut(&key) {
                flow.last_at = now;
                flow.bytes = flow.bytes.saturating_add(payload.len());
                if !payload.is_empty() {
                    flow.saw_handshake = true;
                    if contains_tls_fatal_alert(payload) {
                        self.rdp_flows.remove(&key);
                        return Some((Protocol::Rdp, dst_ip));
                    }
                }
                if (flags & (TCP_RST | TCP_FIN)) != 0 {
                    let removed = self.rdp_flows.remove(&key)?;
                    if removed.saw_handshake
                        && now.saturating_sub(removed.started_at) <= RDP_FAIL_MAX_SECS
                        && removed.bytes < RDP_FAIL_MAX_BYTES
                    {
                        return Some((Protocol::Rdp, dst_ip));
                    }
                }
            } else if contains_tls_fatal_alert(payload) {
                return Some((Protocol::Rdp, dst_ip));
            }
        }
        None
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

    fn inspect_sip_response(
        &mut self,
        client_ip: IpAddr,
        payload: &[u8],
        now: u64,
    ) -> Option<(Protocol, IpAddr)> {
        let text = std::str::from_utf8(payload).ok()?;
        let first_line = text.lines().next()?.trim_end_matches('\r');

        if first_line.starts_with("SIP/2.0 403 ") {
            return Some((Protocol::Sip, client_ip));
        }

        if first_line.starts_with("SIP/2.0 200 ") {
            if let Some(call_id) = extract_sip_call_id(text) {
                self.sip_challenges.remove(&(client_ip, call_id));
            }
            self.sip_recent_401.remove(&client_ip);
            return None;
        }

        if first_line.starts_with("SIP/2.0 401 ") {
            self.prune_sip_tables(now);
            let call_id = extract_sip_call_id(text).unwrap_or_default();
            let key = (client_ip, call_id);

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
                return Some((Protocol::Sip, client_ip));
            }
        }
        None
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
    }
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

/// Manages optional background packet capture threads for protocols configured
/// with `MonitorMode::Traffic` or `MonitorMode::Both`. Starts completely idle
/// (zero threads) until at least one protocol enables traffic monitoring.
pub struct TrafficMonitor {
    active_spec: Option<CaptureSpec>,
    stop: Option<Arc<AtomicBool>>,
    workers: Vec<JoinHandle<()>>,
    rx: Option<Receiver<(Protocol, IpAddr, u64)>>,
    packets_seen: Arc<AtomicU64>,
    interfaces: Vec<String>,
    active_method: Option<TrafficMethod>,
    capture_error: Option<String>,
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
            workers: Vec::new(),
            rx: None,
            packets_seen: Arc::new(AtomicU64::new(0)),
            interfaces: Vec::new(),
            active_method: None,
            capture_error: None,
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
            self.stop_workers();
            self.active_spec = None;
            self.capture_error = None;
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
        if self.active_spec.as_ref() == Some(&spec) {
            return;
        }

        self.stop_workers();
        self.capture_error = None;
        self.active_spec = Some(spec.clone());

        let (tx, rx) = mpsc::sync_channel(4096);
        let stop = Arc::new(AtomicBool::new(false));

        let start_result = match spec.method {
            TrafficMethod::Npcap => self.start_npcap(&spec.ports_by_proto, tx, Arc::clone(&stop)),
            TrafficMethod::RawSockets => {
                self.start_raw_sockets(&spec.ports_by_proto, tx, Arc::clone(&stop))
            }
        };

        match start_result {
            Ok((handles, ifaces)) => {
                self.workers = handles;
                self.interfaces = ifaces;
                self.stop = Some(stop);
                self.rx = Some(rx);
                self.active_method = Some(spec.method);
            }
            Err(err) => {
                stop.store(true, Ordering::Relaxed);
                self.capture_error = Some(err);
                self.active_method = None;
            }
        }
    }

    /// Drains all authentication failures detected since the previous poll.
    pub fn drain(&mut self) -> Vec<(Protocol, IpAddr, u64)> {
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
        let active_method = self.active_method.map(|m| match m {
            TrafficMethod::Npcap => "npcap",
            TrafficMethod::RawSockets => "raw_sockets",
        });
        json!({
            "npcap_available": npcap_available,
            "npcap_path": npcap_path,
            "rdp_detected_port": detect_rdp_port(),
            "active_capture": !self.workers.is_empty() && self.capture_error.is_none(),
            "active_method": active_method,
            "interfaces": self.interfaces,
            "capture_error": self.capture_error,
            "packets_seen": self.packets_seen.load(Ordering::Relaxed),
        })
    }

    fn start_npcap(
        &self,
        ports_by_proto: &BTreeMap<Protocol, Vec<u16>>,
        tx: SyncSender<(Protocol, IpAddr, u64)>,
        stop: Arc<AtomicBool>,
    ) -> Result<(Vec<JoinHandle<()>>, Vec<String>), String> {
        let (available, Some(dll_path)) = probe_npcap() else {
            return Err(NPCAP_MISSING_MSG.into());
        };
        if !available {
            return Err(NPCAP_MISSING_MSG.into());
        }

        let devices = npcap::enumerate_interfaces(&dll_path)?;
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
            let counter = Arc::clone(&self.packets_seen);
            let label = if dev_desc.is_empty() {
                dev_name.clone()
            } else {
                dev_desc.clone()
            };
            match npcap::spawn_capture_thread(
                dll,
                dev_name,
                ports,
                worker_tx,
                worker_stop,
                counter,
            ) {
                Ok(handle) => {
                    handles.push(handle);
                    iface_labels.push(label);
                }
                Err(e) => {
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
        &self,
        ports_by_proto: &BTreeMap<Protocol, Vec<u16>>,
        tx: SyncSender<(Protocol, IpAddr, u64)>,
        stop: Arc<AtomicBool>,
    ) -> Result<(Vec<JoinHandle<()>>, Vec<String>), String> {
        let addrs = raw_sock::discover_local_ipv4()?;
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
            let counter = Arc::clone(&self.packets_seen);
            match raw_sock::spawn_capture_thread(ip, ports, worker_tx, worker_stop, counter) {
                Ok(handle) => {
                    handles.push(handle);
                    iface_labels.push(ip.to_string());
                }
                Err(e) => {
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
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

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
            let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
            // SAFETY: wide is NUL-terminated UTF-16; freed in Drop.
            let module = unsafe { LoadLibraryW(wide.as_ptr()) };
            if module.is_null() {
                return Err(format!("LoadLibraryW({path}) failed"));
            }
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

    pub fn spawn_capture_thread(
        dll_path: String,
        dev_name: String,
        ports_by_proto: BTreeMap<Protocol, Vec<u16>>,
        tx: SyncSender<(Protocol, IpAddr, u64)>,
        stop: Arc<AtomicBool>,
        packets_seen: Arc<AtomicU64>,
    ) -> Result<JoinHandle<()>, String> {
        let lib = WpcapLib::load(&dll_path)?;
        let c_name = CString::new(dev_name.as_str()).map_err(|_| "invalid Npcap interface name")?;
        let mut errbuf = [0 as c_char; 256];
        // SAFETY: c_name and errbuf are valid C buffers; timeout is 250ms so stop checks stay responsive.
        let raw = unsafe { (lib.open_live)(c_name.as_ptr(), 65535, 0, 250, errbuf.as_mut_ptr()) };
        if raw.is_null() {
            return Err(format!(
                "pcap_open_live({dev_name}) failed: {}",
                c_err_to_string(&errbuf)
            ));
        }
        // SAFETY: raw is a valid pcap_t handle.
        let dlt = unsafe { (lib.datalink)(raw) };
        let handle = PcapHandle { lib, raw };

        std::thread::Builder::new()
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
                    let detected = match dlt {
                        DLT_EN10MB => analyzer.inspect_ethernet_frame(pkt, now),
                        DLT_NULL if pkt.len() > 4 => analyzer.inspect_ip_packet(&pkt[4..], now),
                        DLT_RAW_12 | DLT_RAW_101 => analyzer.inspect_ip_packet(pkt, now),
                        _ => None,
                    };
                    if let Some((proto, ip)) = detected {
                        let _ = tx.try_send((proto, ip, now));
                    }
                }
            })
            .map_err(|e| format!("spawn Npcap thread failed: {e}"))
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
        tx: SyncSender<(Protocol, IpAddr, u64)>,
        stop: Arc<AtomicBool>,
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
                    if let Some((proto, ip)) = analyzer.inspect_ip_packet(pkt, now) {
                        let _ = tx.try_send((proto, ip, now));
                    }
                }
            })
            .map_err(|e| format!("spawn Raw Socket thread failed: {e}"))
    }
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn detects_ftp_http_smtp_imap_pop3_over_ipv4_ipv6_and_vlan() {
        let mut a = full_analyzer();
        let srv = Ipv4Addr::new(10, 0, 0, 10);
        let cli = Ipv4Addr::new(203, 0, 113, 44);

        // FTP 530 over Ethernet + 802.1Q VLAN
        let ftp_ip = build_ipv4_tcp(srv, cli, 21, 51234, TCP_ACK, b"530 Login incorrect.\r\n");
        let ftp_frame = wrap_ethernet(&ftp_ip, 0x0800, Some(100));
        assert_eq!(
            a.inspect_ethernet_frame(&ftp_frame, 100),
            Some((Protocol::Ftp, IpAddr::V4(cli)))
        );

        // FTP 230 OK does NOT trigger
        let ftp_ok = build_ipv4_tcp(srv, cli, 21, 51234, TCP_ACK, b"230 User logged in.\r\n");
        assert_eq!(a.inspect_ip_packet(&ftp_ok, 101), None);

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
            a.inspect_ethernet_frame(&http_frame, 102),
            Some((Protocol::Http, IpAddr::V6(cli6)))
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
            a.inspect_ip_packet(&smtp_pkt, 103),
            Some((Protocol::Smtp, IpAddr::V4(cli)))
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
            a.inspect_ip_packet(&imap_pkt, 104),
            Some((Protocol::Imap, IpAddr::V4(cli)))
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
            a.inspect_ip_packet(&pop3_pkt, 105),
            Some((Protocol::Pop3, IpAddr::V4(cli)))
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
        assert_eq!(a.inspect_ip_packet(&c1, 200), None);
        let ok = build_ipv4_udp(
            srv,
            legit,
            5060,
            5060,
            b"SIP/2.0 200 OK\r\nCall-ID: call-legit-1\r\n\r\n",
        );
        assert_eq!(a.inspect_ip_packet(&ok, 201), None);
        // Subsequent fresh 401 challenge after 200 OK -> still no false positive
        let c2 = build_ipv4_udp(
            srv,
            legit,
            5060,
            5060,
            b"SIP/2.0 401 Unauthorized\r\nCall-ID: call-legit-2\r\n\r\n",
        );
        assert_eq!(a.inspect_ip_packet(&c2, 205), None);

        // Attacker: 403 Forbidden -> immediate failure
        let forbidden = build_ipv4_udp(
            srv,
            attacker,
            5060,
            5060,
            b"SIP/2.0 403 Forbidden\r\nCall-ID: bad-1\r\n\r\n",
        );
        assert_eq!(
            a.inspect_ip_packet(&forbidden, 210),
            Some((Protocol::Sip, IpAddr::V4(attacker)))
        );

        // Attacker: repeated 401 on same Call-ID -> failure on 2nd 401
        let a1 = build_ipv4_udp(
            srv,
            attacker,
            5060,
            5060,
            b"SIP/2.0 401 Unauthorized\r\nCall-ID: brute-1\r\n\r\n",
        );
        assert_eq!(a.inspect_ip_packet(&a1, 220), None);
        assert_eq!(
            a.inspect_ip_packet(&a1, 222),
            Some((Protocol::Sip, IpAddr::V4(attacker)))
        );
    }

    #[test]
    fn detects_rdp_tls_fatal_alert_and_quick_rst_vs_normal_session() {
        let mut a = full_analyzer();
        let srv = Ipv4Addr::new(10, 0, 0, 20);
        let cli_alert = Ipv4Addr::new(203, 0, 113, 10);
        let cli_rst = Ipv4Addr::new(203, 0, 113, 11);
        let cli_long = Ipv4Addr::new(203, 0, 113, 12);

        // Case 1: RDP TLS Fatal Alert during handshake
        let syn1 = build_ipv4_tcp(cli_alert, srv, 40001, 3389, TCP_SYN, b"");
        assert_eq!(a.inspect_ip_packet(&syn1, 300), None);
        let hs1 = build_ipv4_tcp(cli_alert, srv, 40001, 3389, TCP_ACK, &[0x16, 0x03, 0x03, 0, 4, 1, 2, 3, 4]);
        assert_eq!(a.inspect_ip_packet(&hs1, 301), None);
        let fatal = build_ipv4_tcp(srv, cli_alert, 3389, 40001, TCP_ACK, &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
        assert_eq!(
            a.inspect_ip_packet(&fatal, 302),
            Some((Protocol::Rdp, IpAddr::V4(cli_alert)))
        );

        // Case 2: RDP handshake followed by quick server RST (<15s, <16 KiB)
        let syn2 = build_ipv4_tcp(cli_rst, srv, 40002, 3389, TCP_SYN, b"");
        assert_eq!(a.inspect_ip_packet(&syn2, 400), None);
        let hs2 = build_ipv4_tcp(cli_rst, srv, 40002, 3389, TCP_ACK, &[0x03, 0x00, 0x00, 0x13]);
        assert_eq!(a.inspect_ip_packet(&hs2, 401), None);
        let rst2 = build_ipv4_tcp(srv, cli_rst, 3389, 40002, TCP_RST | TCP_ACK, b"");
        assert_eq!(
            a.inspect_ip_packet(&rst2, 405),
            Some((Protocol::Rdp, IpAddr::V4(cli_rst)))
        );

        // Case 3: Normal RDP session (>16 KiB transferred or >15s duration) does NOT trigger
        let syn3 = build_ipv4_tcp(cli_long, srv, 40003, 3389, TCP_SYN, b"");
        assert_eq!(a.inspect_ip_packet(&syn3, 500), None);
        let big_chunk = vec![0x41u8; 1024];
        for i in 0..20u64 {
            let data_pkt = build_ipv4_tcp(srv, cli_long, 3389, 40003, TCP_ACK, &big_chunk);
            assert_eq!(a.inspect_ip_packet(&data_pkt, 501 + i), None);
        }
        let fin3 = build_ipv4_tcp(srv, cli_long, 3389, 40003, TCP_FIN | TCP_ACK, b"");
        assert_eq!(a.inspect_ip_packet(&fin3, 530), None);
    }

    #[test]
    fn detect_rdp_port_and_probe_npcap_smoke() {
        let port = detect_rdp_port();
        assert!(port > 0);
        let (avail, path) = probe_npcap();
        assert_eq!(avail, path.is_some());

        let monitor = TrafficMonitor::new();
        let info = monitor.info();
        assert_eq!(info["rdp_detected_port"], port);
        assert_eq!(info["active_capture"], false);
        assert_eq!(info["packets_seen"], 0);
        assert!(info["npcap_available"].is_boolean());
        assert!(info["interfaces"].is_array());
    }
}
