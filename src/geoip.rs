//! GeoIP country lookup and allow/block filtering.
//!
//! Supports:
//! - Offline CSV databases (DB-IP Country Lite `start_ip,end_ip,CC` and CIDR `a.b.c.d/len,CC`)
//!   indexed as a sorted `Vec<(u32, u32, [u8; 2])>` for O(log N) binary search.
//! - Bounded in-memory lookup cache (up to 10,000 entries).
//! - Optional bounded-timeout (2s) online fallback via Windows native `winhttp.dll`
//!   (`http://ip-api.com/line/<ip>?fields=countryCode`), compatible with Windows 7 through 11
//!   with zero external dependencies.

use std::{
    collections::{HashMap, HashSet},
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock, mpsc},
};

const MAX_CACHE_ENTRIES: usize = 10_000;
const MAX_LOOKUP_QUEUE: usize = 512;

#[allow(dead_code)]
pub const DEFAULT_GEOIP_CSV_URL_HOST: &str = "raw.githubusercontent.com";
#[allow(dead_code)]
pub const DEFAULT_GEOIP_CSV_URL_PATH: &str =
    "/sapics/ip-location-db/main/dbip-country/dbip-country-ipv4.csv";

#[allow(dead_code)]
pub fn default_db_path(data_dir: &Path) -> PathBuf {
    data_dir.join("geoip-country.csv")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GeoIpMode {
    #[default]
    Off,
    Block,
    Allow,
}

fn default_online_lookup() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct GeoIpConfig {
    pub mode: GeoIpMode,
    pub countries: Vec<String>,
    pub db_path: Option<String>,
    #[serde(default = "default_online_lookup")]
    pub online_lookup: bool,
}

impl Default for GeoIpConfig {
    fn default() -> Self {
        Self {
            mode: GeoIpMode::Off,
            countries: Vec::new(),
            db_path: None,
            online_lookup: true,
        }
    }
}

impl GeoIpConfig {
    /// Validates country codes (2-letter ASCII ISO codes) and optional local `db_path`.
    pub fn validate(&self) -> Result<(), String> {
        for raw in &self.countries {
            let code = raw.trim();
            if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
                return Err(format!(
                    "invalid GeoIP country code '{raw}': expected a 2-letter ASCII ISO code (e.g. US, DE)"
                ));
            }
            if !code.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err(format!(
                    "GeoIP country code '{raw}' must be uppercase (e.g. '{}')",
                    code.to_ascii_uppercase()
                ));
            }
        }
        if let Some(ref raw_path) = self.db_path {
            let path = raw_path.trim();
            if path.is_empty() {
                return Err("GeoIP db_path must not be empty".to_owned());
            }
            if path.len() > 1024 {
                return Err("GeoIP db_path exceeds 1024 bytes".to_owned());
            }
            if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err("GeoIP db_path must not contain control characters".to_owned());
            }
            let lower = path.to_ascii_lowercase();
            if lower.starts_with("http://") || lower.starts_with("https://") {
                return Err("GeoIP db_path must be a local file path, not a URL".to_owned());
            }
        }
        Ok(())
    }
}

/// Returns `true` for private, loopback, link-local, unspecified, or broadcast addresses
/// that should never be looked up or GeoIP-blocked.
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => is_non_public_v6(v6),
    }
}

fn is_non_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || ip.is_unspecified()
        || ip.is_broadcast()
}

fn is_non_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_non_public_v4(v4);
    }
    let s = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
}

type Ipv4RangeTable = Arc<RwLock<Vec<(u32, u32, [u8; 2])>>>;

pub struct GeoIpResolver {
    ipv4_ranges: Ipv4RangeTable,
    cache: Arc<RwLock<HashMap<IpAddr, Option<String>>>>,
    pending: Arc<Mutex<HashSet<IpAddr>>>,
    queue_tx: Option<mpsc::SyncSender<IpAddr>>,
    online_lookup: bool,
}

impl Default for GeoIpResolver {
    fn default() -> Self {
        Self::new(false)
    }
}

impl GeoIpResolver {
    pub fn new(online_lookup: bool) -> Self {
        let cache = Arc::new(RwLock::new(HashMap::new()));
        let pending = Arc::new(Mutex::new(HashSet::new()));
        let queue_tx = if online_lookup {
            let (tx, rx) = mpsc::sync_channel::<IpAddr>(MAX_LOOKUP_QUEUE);
            let cache_bg = Arc::clone(&cache);
            let pending_bg = Arc::clone(&pending);
            let _ = std::thread::Builder::new()
                .name("rustguard-geoip".into())
                .spawn(move || {
                    while let Ok(ip) = rx.recv() {
                        let res = lookup_online(ip);
                        if let Ok(mut map) = cache_bg.write() {
                            if map.len() >= MAX_CACHE_ENTRIES {
                                map.clear();
                            }
                            map.insert(ip, res);
                        }
                        if let Ok(mut p) = pending_bg.lock() {
                            p.remove(&ip);
                        }
                    }
                });
            Some(tx)
        } else {
            None
        };
        Self {
            ipv4_ranges: Arc::new(RwLock::new(Vec::new())),
            cache,
            pending,
            queue_tx,
            online_lookup,
        }
    }

    pub fn from_config(cfg: &GeoIpConfig) -> Self {
        let mut resolver = Self::new(cfg.online_lookup);
        if let Some(ref path) = cfg.db_path {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                let _ = resolver.load_csv_file(Path::new(trimmed));
            }
        }
        resolver
    }

    #[allow(dead_code)]
    pub fn set_online_lookup(&mut self, enabled: bool) {
        self.online_lookup = enabled;
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.ipv4_ranges.read().map(|r| r.len()).unwrap_or(0)
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.ipv4_ranges.read().map(|r| r.is_empty()).unwrap_or(true)
    }

    #[allow(dead_code)]
    pub fn clear_cache(&mut self) {
        if let Ok(mut map) = self.cache.write() {
            map.clear();
        }
    }

    /// Loads an offline GeoIP CSV file into the sorted IPv4 range table.
    /// Returns the number of IPv4 ranges loaded.
    pub fn load_csv_file(&mut self, path: &Path) -> Result<usize, String> {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed to read GeoIP database '{}': {e}", path.display()))?;
        Ok(self.load_csv_str(&content))
    }

    /// Parses offline GeoIP CSV content supporting:
    /// - DB-IP Country Lite range format: `start_ip,end_ip,CC`
    /// - CIDR format: `1.2.3.0/24,CC`
    ///
    /// Replaces any previously loaded ranges and clears the lookup cache.
    pub fn load_csv_str(&mut self, content: &str) -> usize {
        let ranges = parse_csv_ranges(content);
        let count = ranges.len();
        if let Ok(mut guard) = self.ipv4_ranges.write() {
            *guard = ranges;
        }
        if let Ok(mut map) = self.cache.write() {
            map.clear();
        }
        count
    }

    /// Hot-swaps the loaded IPv4 ranges from CSV text and clears the lookup cache.
    #[allow(dead_code)]
    pub fn swap_ranges(&mut self, ranges_from_csv: &str) -> usize {
        self.load_csv_str(ranges_from_csv)
    }

    /// Spawns a background thread to download the default offline GeoIP CSV to `target_path`
    /// and hot-swap the parsed ranges into this resolver without blocking callers or IPC.
    #[allow(dead_code)]
    pub fn spawn_auto_download(&self, target_path: PathBuf) {
        let ranges_bg = Arc::clone(&self.ipv4_ranges);
        let cache_bg = Arc::clone(&self.cache);
        let _ = std::thread::Builder::new()
            .name("rustguard-geoip-dl".into())
            .spawn(move || {
                if download_offline_db(&target_path).is_ok()
                    && let Ok(content) = fs::read_to_string(&target_path)
                {
                    let parsed = parse_csv_ranges(&content);
                    if !parsed.is_empty() {
                        if let Ok(mut guard) = ranges_bg.write() {
                            *guard = parsed;
                        }
                        if let Ok(mut map) = cache_bg.write() {
                            map.clear();
                        }
                    }
                }
            });
    }

    /// Non-blocking lookup of the 2-letter uppercase ISO country code for `ip` (e.g. `"US"`, `"DE"`).
    /// Checks in-memory cache and offline CSV in O(log N). When `online_lookup` is enabled and `ip`
    /// is uncached, queues an asynchronous background WinHTTP lookup and returns `None` immediately
    /// so IPC and service loops NEVER block.
    pub fn lookup(&mut self, ip: IpAddr) -> Option<String> {
        if is_non_public_ip(ip) {
            return None;
        }
        if let Ok(map) = self.cache.read()
            && let Some(cached) = map.get(&ip)
        {
            return cached.clone();
        }

        let v4 = match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(v6) => v6.to_ipv4_mapped(),
        };

        if let Some(found) = v4.and_then(|addr| self.lookup_ipv4_db(addr)) {
            if let Ok(mut map) = self.cache.write() {
                if map.len() >= MAX_CACHE_ENTRIES {
                    map.clear();
                }
                map.insert(ip, Some(found.clone()));
            }
            return Some(found);
        }

        if self.online_lookup && !is_documentation_ip(ip) {
            if let Some(tx) = &self.queue_tx
                && let Ok(mut p) = self.pending.lock()
                && p.insert(ip)
                && tx.try_send(ip).is_err()
            {
                p.remove(&ip);
            }
            return None;
        }

        if let Ok(mut map) = self.cache.write() {
            if map.len() >= MAX_CACHE_ENTRIES {
                map.clear();
            }
            map.insert(ip, None);
        }
        None
    }

    /// Evaluates whether `ip` should be blocked under `cfg`, returning `(should_block, country)`.
    pub fn should_block(&mut self, ip: IpAddr, cfg: &GeoIpConfig) -> (bool, Option<String>) {
        let country = self.lookup(ip);
        let block = match cfg.mode {
            GeoIpMode::Off => false,
            GeoIpMode::Block => country
                .as_deref()
                .is_some_and(|cc| cfg.countries.iter().any(|c| c.eq_ignore_ascii_case(cc))),
            GeoIpMode::Allow => country
                .as_deref()
                .is_some_and(|cc| !cfg.countries.iter().any(|c| c.eq_ignore_ascii_case(cc))),
        };
        (block, country)
    }

    fn lookup_ipv4_db(&self, ip: Ipv4Addr) -> Option<String> {
        let ranges = self.ipv4_ranges.read().ok()?;
        if ranges.is_empty() {
            return None;
        }
        let target = u32::from(ip);
        let idx = ranges.partition_point(|&(start, _, _)| start <= target);
        if idx == 0 {
            return None;
        }
        let (start, end, cc) = ranges[idx - 1];
        if target >= start && target <= end {
            std::str::from_utf8(&cc).ok().map(str::to_owned)
        } else {
            None
        }
    }
}

fn parse_csv_ranges(content: &str) -> Vec<(u32, u32, [u8; 2])> {
    let mut ranges = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(entry) = parse_csv_line(line) {
            ranges.push(entry);
        }
    }
    ranges.sort_unstable_by_key(|&(start, end, _)| (start, end));
    ranges
}

fn unquote(s: &str) -> &str {
    let s = s.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn parse_country_code(raw: &str) -> Option<[u8; 2]> {
    let s = unquote(raw).trim();
    let b = s.as_bytes();
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1].is_ascii_alphabetic() {
        Some([b[0].to_ascii_uppercase(), b[1].to_ascii_uppercase()])
    } else {
        None
    }
}

fn parse_ipv4_cidr(raw: &str) -> Option<(u32, u32)> {
    let (ip_str, prefix_str) = raw.split_once('/')?;
    let ip: Ipv4Addr = ip_str.trim().parse().ok()?;
    let prefix: u32 = prefix_str.trim().parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    let start = u32::from(ip) & mask;
    let end = start | !mask;
    Some((start, end))
}

fn parse_csv_line(line: &str) -> Option<(u32, u32, [u8; 2])> {
    let mut parts = line.split(',');
    let first = unquote(parts.next()?);
    let second = unquote(parts.next()?);

    // Format 1: CIDR (`1.2.3.0/24,US`)
    if first.contains('/') {
        let (start, end) = parse_ipv4_cidr(first)?;
        let cc = parse_country_code(second)?;
        return Some((start, end, cc));
    }

    // Format 2: DB-IP range (`1.2.3.0,1.2.3.255,US`)
    let third = unquote(parts.next()?);
    let start_ip: Ipv4Addr = first.parse().ok()?;
    let end_ip: Ipv4Addr = second.parse().ok()?;
    let start = u32::from(start_ip);
    let end = u32::from(end_ip);
    if start > end {
        return None;
    }
    let cc = parse_country_code(third)?;
    Some((start, end, cc))
}

fn is_documentation_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0x2001 && s[1] == 0x0db8
        }
    }
}

fn parse_online_country_code(body: &str) -> Option<String> {
    let cc = parse_country_code(body)?;
    std::str::from_utf8(&cc).ok().map(str::to_owned)
}

#[cfg(windows)]
fn lookup_online(ip: IpAddr) -> Option<String> {
    use std::{
        ffi::c_void,
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
        WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
        WinHttpSendRequest, WinHttpSetTimeouts,
    };

    const TIMEOUT_MS: i32 = 2_000;
    const MAX_BODY_BYTES: usize = 64;

    struct Handle(*mut c_void);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: self.0 is a live WinHTTP handle owned by this guard.
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    let user_agent = wide("RustGuard-GeoIP/1.0");
    let host = wide("ip-api.com");
    let verb = wide("GET");
    let path = wide(&format!("/line/{ip}?fields=countryCode"));

    // SAFETY: user_agent is NUL-terminated for the duration of WinHttpOpen.
    let session = Handle(unsafe {
        WinHttpOpen(
            user_agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            null(),
            null(),
            0,
        )
    });
    if session.0.is_null() {
        return None;
    }

    // SAFETY: session.0 is a valid WinHTTP session handle.
    if unsafe {
        WinHttpSetTimeouts(
            session.0, TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS,
        )
    } == 0
    {
        return None;
    }

    // SAFETY: session.0 is valid and host is NUL-terminated.
    let connect = Handle(unsafe { WinHttpConnect(session.0, host.as_ptr(), 80, 0) });
    if connect.0.is_null() {
        return None;
    }

    // SAFETY: connect.0 is valid; verb and path are NUL-terminated.
    let request = Handle(unsafe {
        WinHttpOpenRequest(
            connect.0,
            verb.as_ptr(),
            path.as_ptr(),
            null(),
            null(),
            null(),
            0,
        )
    });
    if request.0.is_null() {
        return None;
    }

    // SAFETY: request.0 is valid; no headers or request body are sent.
    if unsafe { WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0) } == 0 {
        return None;
    }

    // SAFETY: request.0 is valid and WinHttpSendRequest succeeded.
    if unsafe { WinHttpReceiveResponse(request.0, null_mut()) } == 0 {
        return None;
    }

    let mut status_code: u32 = 0;
    let mut status_size: u32 = std::mem::size_of::<u32>() as u32;
    // SAFETY: status_code buffer matches status_size for WINHTTP_QUERY_FLAG_NUMBER.
    if unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status_code as *mut u32).cast::<c_void>(),
            &mut status_size,
            null_mut(),
        )
    } == 0
        || status_code != 200
    {
        return None;
    }

    let mut body = Vec::with_capacity(16);
    loop {
        let mut avail: u32 = 0;
        // SAFETY: request.0 is valid and avail is writable.
        if unsafe { WinHttpQueryDataAvailable(request.0, &mut avail) } == 0 {
            return None;
        }
        if avail == 0 {
            break;
        }
        let remaining = MAX_BODY_BYTES.saturating_sub(body.len());
        if remaining == 0 {
            break;
        }
        let to_read = (avail as usize).min(remaining);
        let mut chunk = vec![0u8; to_read];
        let mut read: u32 = 0;
        // SAFETY: chunk has capacity for to_read bytes and lives across WinHttpReadData.
        if unsafe {
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast::<c_void>(),
                to_read as u32,
                &mut read,
            )
        } == 0
        {
            return None;
        }
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read as usize]);
    }

    let text = std::str::from_utf8(&body).ok()?;
    parse_online_country_code(text)
}

#[cfg(not(windows))]
fn lookup_online(_ip: IpAddr) -> Option<String> {
    None
}

/// Downloads the default offline GeoIP IPv4 CSV database via native `winhttp.dll`
/// (TLS 1.2+, Windows 7–11 compatible), validates that it parses at least 1,000 IPv4
/// ranges, and atomically writes it to `target_path`.
#[cfg(windows)]
#[allow(dead_code)]
pub fn download_offline_db(target_path: &Path) -> Result<usize, String> {
    use std::{
        ffi::c_void,
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::Networking::WinHttp::{
        INTERNET_DEFAULT_HTTPS_PORT, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_FLAG_SECURE, WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2, WINHTTP_OPTION_SECURE_PROTOCOLS,
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect,
        WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders,
        WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption,
        WinHttpSetTimeouts,
    };

    const RESOLVE_TIMEOUT_MS: i32 = 10_000;
    const CONNECT_SEND_TIMEOUT_MS: i32 = 15_000;
    const RECEIVE_TIMEOUT_MS: i32 = 30_000;
    const MAX_DOWNLOAD_BYTES: usize = 32 * 1024 * 1024;
    const MIN_VALID_RANGES: usize = 1_000;

    struct Handle(*mut c_void);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: self.0 is a live WinHTTP handle owned by this guard.
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    let user_agent = wide("RustGuard-GeoIP/1.0");
    let host = wide(DEFAULT_GEOIP_CSV_URL_HOST);
    let verb = wide("GET");
    let path = wide(DEFAULT_GEOIP_CSV_URL_PATH);

    // SAFETY: user_agent is NUL-terminated for the duration of WinHttpOpen.
    let session = Handle(unsafe {
        WinHttpOpen(
            user_agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            null(),
            null(),
            0,
        )
    });
    if session.0.is_null() {
        return Err("WinHttpOpen failed".to_owned());
    }

    // Explicitly enable TLS 1.2 for Windows 7 / Server 2008 R2 compatibility.
    let mut tls_flags: u32 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
    // SAFETY: session.0 is a valid WinHTTP session handle and tls_flags is a u32.
    let _ = unsafe {
        WinHttpSetOption(
            session.0,
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            (&mut tls_flags as *mut u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        )
    };

    // SAFETY: session.0 is a valid WinHTTP session handle.
    if unsafe {
        WinHttpSetTimeouts(
            session.0,
            RESOLVE_TIMEOUT_MS,
            CONNECT_SEND_TIMEOUT_MS,
            CONNECT_SEND_TIMEOUT_MS,
            RECEIVE_TIMEOUT_MS,
        )
    } == 0
    {
        return Err("WinHttpSetTimeouts failed".to_owned());
    }

    // SAFETY: session.0 is valid and host is NUL-terminated.
    let connect = Handle(unsafe {
        WinHttpConnect(session.0, host.as_ptr(), INTERNET_DEFAULT_HTTPS_PORT, 0)
    });
    if connect.0.is_null() {
        return Err(format!(
            "WinHttpConnect failed for {DEFAULT_GEOIP_CSV_URL_HOST}"
        ));
    }

    // SAFETY: connect.0 is valid; verb and path are NUL-terminated.
    let request = Handle(unsafe {
        WinHttpOpenRequest(
            connect.0,
            verb.as_ptr(),
            path.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        )
    });
    if request.0.is_null() {
        return Err("WinHttpOpenRequest failed".to_owned());
    }

    // SAFETY: request.0 is valid; no headers or request body are sent.
    if unsafe { WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0) } == 0 {
        return Err("WinHttpSendRequest failed".to_owned());
    }

    // SAFETY: request.0 is valid and WinHttpSendRequest succeeded.
    if unsafe { WinHttpReceiveResponse(request.0, null_mut()) } == 0 {
        return Err("WinHttpReceiveResponse failed".to_owned());
    }

    let mut status_code: u32 = 0;
    let mut status_size: u32 = std::mem::size_of::<u32>() as u32;
    // SAFETY: status_code buffer matches status_size for WINHTTP_QUERY_FLAG_NUMBER.
    if unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status_code as *mut u32).cast::<c_void>(),
            &mut status_size,
            null_mut(),
        )
    } == 0
    {
        return Err("WinHttpQueryHeaders(status) failed".to_owned());
    }
    if status_code != 200 {
        return Err(format!(
            "GeoIP download returned HTTP status {status_code}"
        ));
    }

    let mut body = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let mut avail: u32 = 0;
        // SAFETY: request.0 is valid and avail is writable.
        if unsafe { WinHttpQueryDataAvailable(request.0, &mut avail) } == 0 {
            return Err("WinHttpQueryDataAvailable failed".to_owned());
        }
        if avail == 0 {
            break;
        }
        let to_read = (avail as usize).min(chunk.len());
        if body.len().saturating_add(to_read) > MAX_DOWNLOAD_BYTES {
            return Err(format!(
                "GeoIP download exceeded maximum size of {MAX_DOWNLOAD_BYTES} bytes"
            ));
        }
        let mut read: u32 = 0;
        // SAFETY: chunk has at least to_read bytes and lives across WinHttpReadData.
        if unsafe {
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast::<c_void>(),
                to_read as u32,
                &mut read,
            )
        } == 0
        {
            return Err("WinHttpReadData failed".to_owned());
        }
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read as usize]);
    }

    let text = String::from_utf8(body)
        .map_err(|e| format!("downloaded GeoIP database is not valid UTF-8: {e}"))?;
    let mut validator = GeoIpResolver::new(false);
    let range_count = validator.load_csv_str(&text);
    if range_count < MIN_VALID_RANGES {
        return Err(format!(
            "downloaded GeoIP database contained only {range_count} IPv4 ranges (minimum {MIN_VALID_RANGES})"
        ));
    }

    if let Some(parent) = target_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create GeoIP directory '{}': {e}",
                parent.display()
            )
        })?;
    }

    let tmp_path = target_path.with_extension("csv.tmp");
    fs::write(&tmp_path, text.as_bytes()).map_err(|e| {
        format!(
            "failed to write temporary GeoIP database '{}': {e}",
            tmp_path.display()
        )
    })?;

    if let Err(first_err) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(target_path);
        if let Err(second_err) = fs::rename(&tmp_path, target_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to move GeoIP database into '{}': {first_err}; retry: {second_err}",
                target_path.display()
            ));
        }
    }

    Ok(range_count)
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn download_offline_db(_target_path: &Path) -> Result<usize, String> {
    Err("offline GeoIP download is only supported on Windows".to_owned())
}

fn parse_public_ip_response(body: &str) -> Option<IpAddr> {
    let trimmed = body.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let ip: IpAddr = trimmed.parse().ok()?;
    let ip = guard_core::normalize(ip);
    if is_non_public_ip(ip) {
        None
    } else {
        Some(ip)
    }
}

fn detect_direct_public_interface_ip() -> Option<IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    let ip = guard_core::normalize(sock.local_addr().ok()?.ip());
    let is_cgnat = matches!(ip, IpAddr::V4(v4) if {
        let o = v4.octets();
        o[0] == 100 && (64..=127).contains(&o[1])
    });
    if is_non_public_ip(ip) || is_cgnat {
        None
    } else {
        Some(ip)
    }
}

/// Detects the server's own public (external) IP address.
///
/// First checks whether the default outbound network interface already holds a public IP
/// (instant, zero network traffic); if the host is behind NAT, queries direct HTTPS
/// echo endpoints (`ifconfig.me/ip`, `checkip.amazonaws.com`, fallback `api.ipify.org`)
/// via native WinHTTP with `NO_PROXY` (TLS 1.2+, Windows 7–11 compatible).
#[cfg(windows)]
pub fn detect_public_ip() -> Option<IpAddr> {
    if let Some(ip) = detect_direct_public_interface_ip() {
        return Some(ip);
    }
    for (host, path) in [
        ("ifconfig.me", "/ip"),
        ("checkip.amazonaws.com", "/"),
        ("api.ipify.org", "/"),
    ] {
        if let Some(body) = winhttp_get_small_https(host, path)
            && let Some(ip) = parse_public_ip_response(&body)
        {
            return Some(ip);
        }
    }
    None
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn detect_public_ip() -> Option<IpAddr> {
    detect_direct_public_interface_ip()
}

#[cfg(windows)]
fn winhttp_get_small_https(host_str: &str, path_str: &str) -> Option<String> {
    use std::{
        ffi::c_void,
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::Networking::WinHttp::{
        INTERNET_DEFAULT_HTTPS_PORT, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_FLAG_SECURE,
        WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2, WINHTTP_OPTION_SECURE_PROTOCOLS,
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect,
        WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders,
        WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption,
        WinHttpSetTimeouts,
    };

    struct Handle(*mut c_void);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: self.0 is a live WinHTTP handle owned by this guard.
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    let user_agent = wide("RustGuard-ExtIP/1.0");
    let host = wide(host_str);
    let verb = wide("GET");
    let path = wide(path_str);

    // SAFETY: user_agent is NUL-terminated for the duration of WinHttpOpen.
    let session = Handle(unsafe {
        WinHttpOpen(
            user_agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            null(),
            null(),
            0,
        )
    });
    if session.0.is_null() {
        return None;
    }

    let tls12: u32 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
    // SAFETY: session.0 is valid; tls12 lives for the call.
    unsafe {
        let _ = WinHttpSetOption(
            session.0,
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            (&tls12 as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        );
        let _ = WinHttpSetTimeouts(session.0, 5_000, 5_000, 5_000, 5_000);
    }

    // SAFETY: session.0 is valid and host is NUL-terminated.
    let connect = Handle(unsafe {
        WinHttpConnect(session.0, host.as_ptr(), INTERNET_DEFAULT_HTTPS_PORT, 0)
    });
    if connect.0.is_null() {
        return None;
    }

    // SAFETY: connect.0 is valid; verb and path are NUL-terminated.
    let request = Handle(unsafe {
        WinHttpOpenRequest(
            connect.0,
            verb.as_ptr(),
            path.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        )
    });
    if request.0.is_null() {
        return None;
    }

    // SAFETY: request.0 is a valid WinHTTP request handle.
    let sent = unsafe { WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0) };
    if sent == 0 {
        return None;
    }
    // SAFETY: request.0 is a valid WinHTTP request handle after SendRequest.
    if unsafe { WinHttpReceiveResponse(request.0, null_mut()) } == 0 {
        return None;
    }

    let mut status: u32 = 0;
    let mut status_len = std::mem::size_of::<u32>() as u32;
    // SAFETY: request.0 is valid; status/status_len are valid writable buffers.
    let ok = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status as *mut u32).cast::<c_void>(),
            &mut status_len,
            null_mut(),
        )
    };
    if ok == 0 || status != 200 {
        return None;
    }

    let mut body = Vec::new();
    loop {
        let mut avail: u32 = 0;
        // SAFETY: request.0 is valid; avail is writable.
        if unsafe { WinHttpQueryDataAvailable(request.0, &mut avail) } == 0 || avail == 0 {
            break;
        }
        let to_read = (avail as usize).min(256);
        let mut chunk = vec![0u8; to_read];
        let mut read: u32 = 0;
        // SAFETY: chunk has at least to_read writable bytes.
        if unsafe {
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast::<c_void>(),
                to_read as u32,
                &mut read,
            )
        } == 0
            || read == 0
        {
            break;
        }
        body.extend_from_slice(&chunk[..read as usize]);
        if body.len() >= 256 {
            break;
        }
    }
    String::from_utf8(body).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_public_ip_response_and_rejects_private() {
        assert_eq!(
            parse_public_ip_response("  203.0.113.42 \r\n"),
            Some("203.0.113.42".parse().unwrap())
        );
        assert_eq!(parse_public_ip_response("192.168.1.10\n"), None);
        assert_eq!(parse_public_ip_response("10.0.0.1"), None);
        assert_eq!(parse_public_ip_response("127.0.0.1"), None);
        assert_eq!(parse_public_ip_response("<html>error</html>"), None);
    }

    #[test]
    fn csv_range_and_cidr_parsing_and_binary_search() {
        let csv = "\
# DB-IP & CIDR sample
203.0.113.0,203.0.113.255,us
\"198.51.100.0\",\"198.51.100.127\",\"DE\"
192.0.2.0/24,GB
1.1.1.0/24,AU
2001:db8::,2001:db8::ffff,FR
invalid,line
10.0.0.10,10.0.0.1,XX
";
        let mut resolver = GeoIpResolver::new(false);
        let loaded = resolver.load_csv_str(csv);
        assert_eq!(loaded, 4);
        assert_eq!(resolver.len(), 4);

        // Binary search hits across sorted ranges
        assert_eq!(
            resolver.lookup("1.1.1.1".parse().unwrap()),
            Some("AU".to_owned())
        );
        assert_eq!(
            resolver.lookup("192.0.2.0".parse().unwrap()),
            Some("GB".to_owned())
        );
        assert_eq!(
            resolver.lookup("192.0.2.255".parse().unwrap()),
            Some("GB".to_owned())
        );
        assert_eq!(
            resolver.lookup("198.51.100.64".parse().unwrap()),
            Some("DE".to_owned())
        );
        assert_eq!(
            resolver.lookup("198.51.100.128".parse().unwrap()),
            None
        );
        assert_eq!(
            resolver.lookup("203.0.113.42".parse().unwrap()),
            Some("US".to_owned())
        );
        // Misses before first and after last range
        assert_eq!(resolver.lookup("1.0.0.1".parse().unwrap()), None);
        assert_eq!(resolver.lookup("203.0.114.1".parse().unwrap()), None);

        // IPv4-mapped IPv6 resolves through the IPv4 table
        assert_eq!(
            resolver.lookup("::ffff:203.0.113.42".parse().unwrap()),
            Some("US".to_owned())
        );
    }

    #[test]
    fn private_loopback_and_link_local_ips_are_skipped() {
        let csv = "\
0.0.0.0/0,US
";
        let mut resolver = GeoIpResolver::new(false);
        assert_eq!(resolver.load_csv_str(csv), 1);

        let non_public = [
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.1.100",
            "127.0.0.1",
            "169.254.1.1",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:192.168.1.5",
        ];
        for addr in non_public {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(is_non_public_ip(ip), "expected non-public: {addr}");
            assert_eq!(resolver.lookup(ip), None, "expected None for {addr}");
        }

        // Public IP still resolves
        assert_eq!(
            resolver.lookup("172.32.0.1".parse().unwrap()),
            Some("US".to_owned())
        );
    }

    #[test]
    fn should_block_modes_off_block_allow() {
        let csv = "\
1.1.1.0/24,US
2.2.2.0/24,CN
3.3.3.0/24,DE
";
        let mut resolver = GeoIpResolver::new(false);
        resolver.load_csv_str(csv);

        let us: IpAddr = "1.1.1.5".parse().unwrap();
        let cn: IpAddr = "2.2.2.5".parse().unwrap();
        let de: IpAddr = "3.3.3.5".parse().unwrap();
        let unknown: IpAddr = "4.4.4.5".parse().unwrap();
        let private: IpAddr = "192.168.1.10".parse().unwrap();

        // Off mode: never blocks, still returns country when known
        let off_cfg = GeoIpConfig {
            mode: GeoIpMode::Off,
            countries: vec!["CN".into()],
            db_path: None,
            online_lookup: false,
        };
        assert_eq!(resolver.should_block(cn, &off_cfg), (false, Some("CN".into())));
        assert_eq!(resolver.should_block(unknown, &off_cfg), (false, None));

        // Block mode: blocks listed countries (case-insensitive), allows others & unknown
        let block_cfg = GeoIpConfig {
            mode: GeoIpMode::Block,
            countries: vec!["CN".into(), "RU".into()],
            db_path: None,
            online_lookup: false,
        };
        assert_eq!(resolver.should_block(cn, &block_cfg), (true, Some("CN".into())));
        assert_eq!(resolver.should_block(us, &block_cfg), (false, Some("US".into())));
        assert_eq!(resolver.should_block(unknown, &block_cfg), (false, None));
        assert_eq!(resolver.should_block(private, &block_cfg), (false, None));

        // Allow mode: blocks countries NOT in allowlist; unknown and private IPs are NOT blocked
        let allow_cfg = GeoIpConfig {
            mode: GeoIpMode::Allow,
            countries: vec!["US".into(), "DE".into()],
            db_path: None,
            online_lookup: false,
        };
        assert_eq!(resolver.should_block(us, &allow_cfg), (false, Some("US".into())));
        assert_eq!(resolver.should_block(de, &allow_cfg), (false, Some("DE".into())));
        assert_eq!(resolver.should_block(cn, &allow_cfg), (true, Some("CN".into())));
        assert_eq!(resolver.should_block(unknown, &allow_cfg), (false, None));
        assert_eq!(resolver.should_block(private, &allow_cfg), (false, None));
    }

    #[test]
    fn config_validation_and_serde() {
        let valid = GeoIpConfig {
            mode: GeoIpMode::Block,
            countries: vec!["US".into(), "DE".into(), "CN".into()],
            db_path: Some(r"C:\ProgramData\RustGuard\dbip-country-lite.csv".into()),
            online_lookup: true,
        };
        assert!(valid.validate().is_ok());

        // Round-trip serde check
        let json = serde_json::to_string(&valid).unwrap();
        assert!(json.contains(r#""mode":"block""#));
        let parsed: GeoIpConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, valid);

        // Invalid country codes
        for bad in ["", "U", "USA", "12", "U1", "us"] {
            let cfg = GeoIpConfig {
                countries: vec![bad.into()],
                ..Default::default()
            };
            assert!(cfg.validate().is_err(), "expected error for code '{bad}'");
        }

        // Invalid db_path
        for bad_path in ["", "   ", "https://example.com/db.csv", "bad\npath.csv"] {
            let cfg = GeoIpConfig {
                db_path: Some(bad_path.into()),
                ..Default::default()
            };
            assert!(
                cfg.validate().is_err(),
                "expected error for db_path '{bad_path}'"
            );
        }
    }

    #[test]
    fn online_response_parser() {
        assert_eq!(parse_online_country_code("US\n"), Some("US".into()));
        assert_eq!(parse_online_country_code(" de \r\n"), Some("DE".into()));
        assert_eq!(parse_online_country_code(""), None);
        assert_eq!(parse_online_country_code("fail\n"), None);
    }

    #[test]
    fn default_db_path_and_swap_ranges() {
        let p = default_db_path(Path::new(r"C:\ProgramData\RustGuard"));
        assert_eq!(p, PathBuf::from(r"C:\ProgramData\RustGuard\geoip-country.csv"));

        let mut resolver = GeoIpResolver::new(false);
        assert!(resolver.is_empty());
        assert_eq!(resolver.swap_ranges("1.1.1.0/24,AU\n"), 1);
        assert_eq!(
            resolver.lookup("1.1.1.1".parse().unwrap()),
            Some("AU".to_owned())
        );

        // Hot-swapping ranges replaces old data and clears the cache
        assert_eq!(resolver.swap_ranges("1.1.1.0/24,US\n2.2.2.0/24,DE\n"), 2);
        assert_eq!(resolver.len(), 2);
        assert_eq!(
            resolver.lookup("1.1.1.1".parse().unwrap()),
            Some("US".to_owned())
        );
        assert_eq!(
            resolver.lookup("2.2.2.2".parse().unwrap()),
            Some("DE".to_owned())
        );
    }
}
