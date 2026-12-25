//! Windows Firewall COM adapter using classic `ole32.dll` / `oleaut32.dll` APIs
//! via `windows-sys` (no `combase.dll` or WinRT dependencies, compatible with
//! Windows 7 / Windows Server 2008 R2 through Windows 11 / Server 2025).
use anyhow::{Result, anyhow, bail, ensure};
use guard_core::{Firewall, Network};
#[path = "protected_hosts.rs"]
pub(crate) mod protected_hosts;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::c_void,
    fmt::Write as _,
    marker::PhantomData,
    net::{IpAddr, Ipv4Addr},
    ptr::{self, NonNull},
    rc::Rc,
};
use windows_sys::{
    Win32::{
        Foundation::{
            SysAllocStringLen, SysFreeString, SysStringLen, VARIANT_BOOL, VARIANT_TRUE,
        },
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
                CoUninitialize,
            },
            Registry::{
                HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_VALUE_TYPE, RegCloseKey,
                RegOpenKeyExW, RegQueryValueExW,
            },
            Variant::{VARIANT, VT_DISPATCH, VT_UNKNOWN, VariantClear, VariantInit},
        },
    },
    core::{BSTR, GUID, HRESULT, IUnknown_Vtbl},
};

const INBOUND_PREFIX: &str = "GuardObserver.Inbound.v1.";
const OUTBOUND_PREFIX: &str = "GuardObserver.Outbound.v1.";
const LEGACY_RG_INBOUND_PREFIX: &str = "RustGuard-In-";
const LEGACY_RG_OUTBOUND_PREFIX: &str = "RustGuard-Out-";
const BATCH_INBOUND_PREFIX: &str = "RustGuard-Batch-In-";
const BATCH_OUTBOUND_PREFIX: &str = "RustGuard-Batch-Out-";
const BATCH_CHUNK_SIZE: usize = 500;
const OWNER: &str = "GuardObserver managed rule 91e26ab3-f331-4710-a92d-331558a366fb";

// Windows Firewall COM CLSIDs / IIDs.
const CLSID_NET_FW_POLICY2: GUID = GUID::from_u128(0xe2b3c97f_6ae1_41ac_817a_f6f92166d7dd);
const IID_NET_FW_POLICY2: GUID = GUID::from_u128(0x98325047_c671_4174_8d81_defcd3f03186);
const CLSID_NET_FW_RULE: GUID = GUID::from_u128(0x2c5bc43e_3369_4c33_ab0c_be9469677af4);
const IID_NET_FW_RULE: GUID = GUID::from_u128(0xaf230d27_baba_4e42_aced_f524f22cfce2);
const IID_ENUM_VARIANT: GUID = GUID::from_u128(0x00020404_0000_0000_c000_000000000046);

const NET_FW_ACTION_BLOCK: i32 = 0;
const NET_FW_IP_PROTOCOL_ANY: i32 = 256;
const NET_FW_PROFILE2_DOMAIN: i32 = 1;
const NET_FW_PROFILE2_PRIVATE: i32 = 2;
const NET_FW_PROFILE2_PUBLIC: i32 = 4;
const NET_FW_PROFILE2_ALL: i32 = 0x7fff_ffff;
const NET_FW_RULE_DIR_IN: i32 = 1;
const NET_FW_RULE_DIR_OUT: i32 = 2;
const HRESULT_FILE_NOT_FOUND: HRESULT = 0x8007_0002u32 as HRESULT;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const AF_INET: u32 = 2;
const TCP_TABLE_OWNER_PID_CONNECTIONS: u32 = 4;
const MIB_TCP_STATE_DELETE_TCB: u32 = 12;
const IP_NO_ERROR: u32 = 0;
const IP_ERROR_INSUFFICIENT_BUFFER: u32 = 122;

#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcpRowOwnerPid {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcpRow {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedTcpTable(
        p_tcp_table: *mut c_void,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
    fn SetTcpEntry(p_tcp_row: *const MibTcpRow) -> u32;
}

/// Keep the existing IPv4-only policy. A sizing probe and one snapshot serve
/// all new addresses; a growing OS table may need a bounded resize retry.
pub fn drop_active_tcp_connections(ip: IpAddr) -> usize {
    drop_active_tcp_batch([ip])
}
fn tcp_batch(
    ips: impl IntoIterator<Item = IpAddr>,
    read: impl FnOnce(&std::collections::HashSet<u32>) -> usize,
) -> usize {
    let targets: std::collections::HashSet<_> = ips
        .into_iter()
        .filter_map(|ip| match guard_core::normalize(ip) {
            IpAddr::V4(v4) => Some(u32::from_ne_bytes(v4.octets())),
            _ => None,
        })
        .collect();
    if targets.is_empty() {
        return 0;
    }
    read(&targets)
}

pub fn drop_active_tcp_batch(ips: impl IntoIterator<Item = IpAddr>) -> usize {
    tcp_batch(ips, terminate_matches)
}

fn terminate_matches(targets: &std::collections::HashSet<u32>) -> usize {
    let mut size: u32 = 0;
    // SAFETY: first call with null buffer queries the required byte size.
    let rc = unsafe {
        GetExtendedTcpTable(
            ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        )
    };
    if rc != IP_ERROR_INSUFFICIENT_BUFFER && rc != IP_NO_ERROR {
        return 0;
    }
    if size < 4 {
        return 0;
    }

    let mut buf: Vec<u32> = Vec::new();
    let mut fetched = false;
    for _ in 0..4 {
        buf.resize((size as usize).div_ceil(4), 0);
        // SAFETY: `buf` is 4-byte aligned and at least `size` bytes long.
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if rc == IP_NO_ERROR {
            fetched = true;
            break;
        }
        if rc != IP_ERROR_INSUFFICIENT_BUFFER || size < 4 {
            return 0;
        }
    }
    if !fetched || buf.is_empty() {
        return 0;
    }

    let count = buf[0] as usize;
    let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
    let avail_bytes = (buf.len() * 4).saturating_sub(4);
    let Some(needed_bytes) = count.checked_mul(row_size) else {
        return 0;
    };
    if needed_bytes > avail_bytes {
        return 0;
    }

    // SAFETY: `buf` has at least `4 + count * size_of::<MibTcpRowOwnerPid>()` bytes
    // and is 4-byte aligned, matching `MibTcpRowOwnerPid`'s 4-byte alignment.
    let rows = unsafe {
        let ptr = buf.as_ptr().add(1).cast::<MibTcpRowOwnerPid>();
        std::slice::from_raw_parts(ptr, count)
    };

    let mut dropped = 0usize;
    for row in rows {
        if targets.contains(&row.dw_remote_addr) {
            let kill = MibTcpRow {
                dw_state: MIB_TCP_STATE_DELETE_TCB,
                dw_local_addr: row.dw_local_addr,
                dw_local_port: row.dw_local_port,
                dw_remote_addr: row.dw_remote_addr,
                dw_remote_port: row.dw_remote_port,
            };
            // SAFETY: `kill` is a valid initialized `MIB_TCPROW` struct.
            if unsafe { SetTcpEntry(&kill) } == IP_NO_ERROR {
                dropped += 1;
            }
        }
    }
    dropped
}

#[repr(C)]
struct IDispatchVtbl {
    base: IUnknown_Vtbl,
    _get_type_info_count: usize,
    _get_type_info: usize,
    _get_ids_of_names: usize,
    _invoke: usize,
}

#[repr(C)]
struct INetFwPolicy2Vtbl {
    base: IDispatchVtbl,
    _get_current_profile_types: usize,
    get_firewall_enabled: unsafe extern "system" fn(*mut c_void, i32, *mut VARIANT_BOOL) -> HRESULT,
    _put_firewall_enabled: usize,
    _get_excluded_interfaces: usize,
    _put_excluded_interfaces: usize,
    _get_block_all_inbound_traffic: usize,
    _put_block_all_inbound_traffic: usize,
    _get_notifications_disabled: usize,
    _put_notifications_disabled: usize,
    _get_unicast_responses_disabled: usize,
    _put_unicast_responses_disabled: usize,
    get_rules: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
}

// INetFwRules (IID {9C4C6277-5027-441E-AFAE-CA1F542DA009})
#[repr(C)]
struct INetFwRulesVtbl {
    base: IDispatchVtbl,
    _get_count: usize,
    add: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
    remove: unsafe extern "system" fn(*mut c_void, BSTR) -> HRESULT,
    item: unsafe extern "system" fn(*mut c_void, BSTR, *mut *mut c_void) -> HRESULT,
    get_new_enum: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct INetFwRuleVtbl {
    base: IDispatchVtbl,
    get_name: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT,
    put_name: unsafe extern "system" fn(*mut c_void, BSTR) -> HRESULT,
    get_description: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT,
    put_description: unsafe extern "system" fn(*mut c_void, BSTR) -> HRESULT,
    _get_application_name: usize,
    _put_application_name: usize,
    _get_service_name: usize,
    _put_service_name: usize,
    get_protocol: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
    put_protocol: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
    _get_local_ports: usize,
    _put_local_ports: usize,
    _get_remote_ports: usize,
    _put_remote_ports: usize,
    _get_local_addresses: usize,
    _put_local_addresses: usize,
    get_remote_addresses: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT,
    put_remote_addresses: unsafe extern "system" fn(*mut c_void, BSTR) -> HRESULT,
    _get_icmp_types_and_codes: usize,
    _put_icmp_types_and_codes: usize,
    get_direction: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
    put_direction: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
    _get_interfaces: usize,
    _put_interfaces: usize,
    get_interface_types: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT,
    put_interface_types: unsafe extern "system" fn(*mut c_void, BSTR) -> HRESULT,
    get_enabled: unsafe extern "system" fn(*mut c_void, *mut VARIANT_BOOL) -> HRESULT,
    put_enabled: unsafe extern "system" fn(*mut c_void, VARIANT_BOOL) -> HRESULT,
    _get_grouping: usize,
    _put_grouping: usize,
    get_profiles: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
    put_profiles: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
    _get_edge_traversal: usize,
    _put_edge_traversal: usize,
    get_action: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
    put_action: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
}

#[repr(C)]
struct IEnumVariantVtbl {
    base: IUnknown_Vtbl,
    next: unsafe extern "system" fn(*mut c_void, u32, *mut VARIANT, *mut u32) -> HRESULT,
    _skip: usize,
    _reset: usize,
    _clone: usize,
}

/// # Safety
/// Implementors must be `#[repr(C)]` COM vtable layouts starting with `IUnknown_Vtbl` at offset 0.
unsafe trait ComVtbl {
    fn iunknown(&self) -> &IUnknown_Vtbl;
}

unsafe impl ComVtbl for IUnknown_Vtbl {
    fn iunknown(&self) -> &IUnknown_Vtbl {
        self
    }
}
unsafe impl ComVtbl for INetFwPolicy2Vtbl {
    fn iunknown(&self) -> &IUnknown_Vtbl {
        &self.base.base
    }
}
unsafe impl ComVtbl for INetFwRulesVtbl {
    fn iunknown(&self) -> &IUnknown_Vtbl {
        &self.base.base
    }
}
unsafe impl ComVtbl for INetFwRuleVtbl {
    fn iunknown(&self) -> &IUnknown_Vtbl {
        &self.base.base
    }
}
unsafe impl ComVtbl for IEnumVariantVtbl {
    fn iunknown(&self) -> &IUnknown_Vtbl {
        &self.base
    }
}

struct ComPtr<V: ComVtbl>(NonNull<*const V>);

impl<V: ComVtbl> ComPtr<V> {
    /// # Safety
    /// `raw` must be a valid owned COM interface pointer whose vtable matches `V`, or null.
    unsafe fn from_raw(raw: *mut c_void) -> Result<Self> {
        NonNull::new(raw.cast::<*const V>())
            .map(Self)
            .ok_or_else(|| anyhow!("COM returned null interface pointer"))
    }

    fn as_raw(&self) -> *mut c_void {
        self.0.as_ptr().cast()
    }

    /// # Safety
    /// Caller must ensure the underlying COM object is alive and called on a compatible apartment.
    unsafe fn vtbl(&self) -> &V {
        unsafe { &**self.0.as_ptr() }
    }

    /// # Safety
    /// `iid` must match the vtable type `U`.
    unsafe fn query_interface<U: ComVtbl>(&self, iid: &GUID) -> Result<ComPtr<U>> {
        let mut out = ptr::null_mut();
        let hr = unsafe { (self.vtbl().iunknown().QueryInterface)(self.as_raw(), iid, &mut out) };
        check_hr(hr, "IUnknown::QueryInterface")?;
        unsafe { ComPtr::from_raw(out) }
    }
}

impl<V: ComVtbl> Drop for ComPtr<V> {
    fn drop(&mut self) {
        // SAFETY: ComPtr owns one COM reference count to a live interface.
        unsafe {
            (self.vtbl().iunknown().Release)(self.as_raw());
        }
    }
}

struct BStr(BSTR);

impl BStr {
    fn from_str(s: &str) -> Result<Self> {
        let utf16: Vec<u16> = s.encode_utf16().collect();
        let len = u32::try_from(utf16.len()).map_err(|_| anyhow!("BSTR length overflow"))?;
        // SAFETY: `utf16.as_ptr()` is valid for `len` UTF-16 code units.
        let raw = unsafe { SysAllocStringLen(utf16.as_ptr(), len) };
        ensure!(!raw.is_null(), "SysAllocStringLen failed");
        Ok(Self(raw))
    }

    fn from_raw(raw: BSTR) -> Self {
        Self(raw)
    }

    fn as_raw(&self) -> BSTR {
        self.0
    }

    fn to_string_lossy(&self) -> String {
        if self.0.is_null() {
            return String::new();
        }
        // SAFETY: `self.0` is a valid BSTR allocated by OLE Automation.
        let len = unsafe { SysStringLen(self.0) } as usize;
        if len == 0 {
            return String::new();
        }
        // SAFETY: `self.0` points to at least `len` valid `u16` elements.
        let slice = unsafe { std::slice::from_raw_parts(self.0, len) };
        String::from_utf16_lossy(slice)
    }
}

impl Drop for BStr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned non-null BSTR.
            unsafe { SysFreeString(self.0) };
        }
    }
}

struct VariantGuard(VARIANT);

impl VariantGuard {
    fn new() -> Self {
        let mut v = VARIANT::default();
        // SAFETY: `VariantInit` initializes an empty VARIANT struct.
        unsafe { VariantInit(&mut v) };
        Self(v)
    }
}

impl Drop for VariantGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was initialized by `VariantInit` or a COM out-parameter.
        unsafe {
            let _ = VariantClear(&mut self.0);
        }
    }
}

fn check_hr(hr: HRESULT, op: &str) -> Result<()> {
    if hr >= 0 {
        Ok(())
    } else {
        bail!("{op} failed: HRESULT 0x{:08X}", hr as u32)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RuleDirection {
    Inbound,
    Outbound,
}

impl RuleDirection {
    fn prefix(self) -> &'static str {
        match self {
            Self::Inbound => INBOUND_PREFIX,
            Self::Outbound => OUTBOUND_PREFIX,
        }
    }

    fn legacy_rg_prefix(self) -> &'static str {
        match self {
            Self::Inbound => LEGACY_RG_INBOUND_PREFIX,
            Self::Outbound => LEGACY_RG_OUTBOUND_PREFIX,
        }
    }

    fn batch_prefix(self) -> &'static str {
        match self {
            Self::Inbound => BATCH_INBOUND_PREFIX,
            Self::Outbound => BATCH_OUTBOUND_PREFIX,
        }
    }

    fn fw_dir(self) -> i32 {
        match self {
            Self::Inbound => NET_FW_RULE_DIR_IN,
            Self::Outbound => NET_FW_RULE_DIR_OUT,
        }
    }

    fn rule_name(self, ip: IpAddr) -> String {
        format!("{}{ip}", self.prefix())
    }

    fn batch_rule_name(self, idx: usize) -> String {
        format!("{}{idx:03}", self.batch_prefix())
    }
}

fn identify_rule(value: &str) -> Option<(RuleDirection, IpAddr)> {
    for dir in [RuleDirection::Inbound, RuleDirection::Outbound] {
        for prefix in [dir.prefix(), dir.legacy_rg_prefix()] {
            if let Some(rest) = value.strip_prefix(prefix) {
                let ip: IpAddr = rest.parse().ok()?;
                return (format!("{prefix}{ip}") == value).then_some((dir, ip));
            }
        }
    }
    None
}

fn identify_batch_rule(value: &str) -> Option<(RuleDirection, usize)> {
    for dir in [RuleDirection::Inbound, RuleDirection::Outbound] {
        if let Some(rest) = value.strip_prefix(dir.batch_prefix()) {
            if rest.len() < 3 || !rest.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let idx: usize = rest.parse().ok()?;
            return (dir.batch_rule_name(idx) == value).then_some((dir, idx));
        }
    }
    None
}

#[allow(dead_code)]
fn is_batch_rule_name(value: &str) -> bool {
    identify_batch_rule(value).is_some()
}

fn parse_remote_entry_token(token: &str) -> Option<Network> {
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    let net = if let Some((addr, mask)) = token.split_once('/') {
        let addr = addr.trim();
        let mask = mask.trim();
        if let Ok(mask_v4) = mask.parse::<Ipv4Addr>() {
            let v4 = addr.parse::<Ipv4Addr>().ok()?;
            let m = u32::from(mask_v4);
            let prefix = m.leading_ones() as u8;
            let expected = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            if m != expected {
                return None;
            }
            format!("{v4}/{prefix}").parse::<Network>().ok()?
        } else {
            format!("{addr}/{mask}").parse::<Network>().ok()?
        }
    } else {
        Network::from_ip(token.parse::<IpAddr>().ok()?)
    };
    (net.prefix() > 0).then_some(net)
}

fn parse_remote_entries(remote: &str) -> BTreeSet<Network> {
    let mut out = BTreeSet::new();
    for raw_token in remote.split(',') {
        if let Some(net) = parse_remote_entry_token(raw_token) {
            out.insert(net);
        }
    }
    out
}

#[cfg(test)]
fn parse_remote_addresses(remote: &str) -> BTreeSet<IpAddr> {
    parse_remote_entries(remote)
        .into_iter()
        .filter(Network::is_host)
        .map(|net| net.base())
        .collect()
}

fn plan_batch_chunks(
    desired: &BTreeSet<IpAddr>,
    desired_networks: &BTreeSet<Network>,
) -> Vec<(usize, Vec<Network>)> {
    let mut combined = BTreeSet::new();
    for &ip in desired {
        combined.insert(Network::from_ip(ip));
    }
    for &net in desired_networks {
        combined.insert(net);
    }
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for net in combined {
        if net.is_ipv4() {
            v4.push(net);
        } else {
            v6.push(net);
        }
    }
    let mut chunks = Vec::new();
    for slice in v4.chunks(BATCH_CHUNK_SIZE) {
        let idx = chunks.len();
        chunks.push((idx, slice.to_vec()));
    }
    for slice in v6.chunks(BATCH_CHUNK_SIZE) {
        let idx = chunks.len();
        chunks.push((idx, slice.to_vec()));
    }
    chunks
}

fn format_remote_addresses(entries: &[Network]) -> String {
    let mut out = String::new();
    for (i, entry) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(&mut out, "{entry}");
    }
    out
}

fn is_valid_firewall_ip(ip: IpAddr) -> bool {
    !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_unspecified()
        && guard_core::normalize(ip) == ip
}

fn is_valid_firewall_network(net: Network) -> bool {
    static RESTRICTED_RANGES: std::sync::LazyLock<Vec<Network>> = std::sync::LazyLock::new(|| {
        [
            "0.0.0.0/8",
            "127.0.0.0/8",
            "224.0.0.0/4",
            "::/128",
            "::1/128",
            "ff00::/8",
        ]
        .into_iter()
        .map(|s| s.parse::<Network>().expect("valid static CIDR"))
        .collect()
    });
    net.prefix() > 0 && !RESTRICTED_RANGES.iter().any(|r| net.overlaps(r))
}

struct ManagedRulesSnapshot {
    inbound_ips: BTreeSet<IpAddr>,
    outbound_ips: BTreeSet<IpAddr>,
    inbound_networks: BTreeSet<Network>,
    outbound_networks: BTreeSet<Network>,
    batch_rules: BTreeMap<(RuleDirection, usize), BTreeSet<Network>>,
    corrupt_batch_names: Vec<String>,
    legacy_rule_names: Vec<String>,
}

// COM initialization belongs to the current thread. Release interfaces first.
struct Apartment(PhantomData<Rc<()>>);
impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: exactly one matching successful initialization on this thread.
        unsafe { CoUninitialize() }
    }
}

pub struct WindowsFirewall {
    policy: ComPtr<INetFwPolicy2Vtbl>,
    rules: ComPtr<INetFwRulesVtbl>,
    batch_synced: bool,
    _apartment: Apartment,
}

/// Checks whether Group Policy explicitly disables Windows Firewall for
/// `subkey` (`DomainProfile`, `StandardProfile`, or `PublicProfile`) via
/// `HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\<subkey>\EnableFirewall == 0`.
fn gpo_profile_disabled(subkey: &str) -> bool {
    let path: Vec<u16> = format!("SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\{subkey}")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let value_name: Vec<u16> = "EnableFirewall"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: `path` is null-terminated UTF-16; `hkey` receives the opened handle.
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != 0 || hkey.is_null() {
        return false;
    }

    let mut reg_type: REG_VALUE_TYPE = 0;
    let mut dword: u32 = 1;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    // SAFETY: `hkey` is live; `dword` is valid for `size` bytes.
    let qrc = unsafe {
        RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            ptr::null(),
            &mut reg_type,
            (&mut dword as *mut u32).cast::<u8>(),
            &mut size,
        )
    };
    // SAFETY: `hkey` was opened by `RegOpenKeyExW` above.
    unsafe {
        RegCloseKey(hkey);
    }

    qrc == 0 && reg_type == REG_DWORD && size == 4 && dword == 0
}

impl WindowsFirewall {
    pub fn new() -> Result<Self> {
        // SAFETY: MTA initialization on the worker thread, no reserved argument.
        unsafe {
            check_hr(
                CoInitializeEx(ptr::null(), COINIT_MULTITHREADED as u32),
                "CoInitializeEx",
            )?;
            let apartment = Apartment(PhantomData);
            let mut policy_raw = ptr::null_mut();
            check_hr(
                CoCreateInstance(
                    &CLSID_NET_FW_POLICY2,
                    ptr::null_mut(),
                    CLSCTX_INPROC_SERVER,
                    &IID_NET_FW_POLICY2,
                    &mut policy_raw,
                ),
                "CoCreateInstance(NetFwPolicy2)",
            )?;
            let policy: ComPtr<INetFwPolicy2Vtbl> = ComPtr::from_raw(policy_raw)?;
            let mut rules_raw = ptr::null_mut();
            check_hr(
                (policy.vtbl().get_rules)(policy.as_raw(), &mut rules_raw),
                "INetFwPolicy2::get_Rules",
            )?;
            let rules: ComPtr<INetFwRulesVtbl> = ComPtr::from_raw(rules_raw)?;
            Ok(Self {
                policy,
                rules,
                batch_synced: false,
                _apartment: apartment,
            })
        }
    }

    pub fn invalidate_batch_cache(&mut self) {
        self.batch_synced = false;
    }

    /// Queries Windows Firewall enabled state for each profile, returning
    /// `(domain_enabled, private_enabled, public_enabled)`.
    #[allow(dead_code)]
    pub fn profile_states(&self) -> Result<(bool, bool, bool)> {
        let query = |profile: i32, op: &str| -> Result<bool> {
            let mut enabled: VARIANT_BOOL = 0;
            // SAFETY: `self.policy` is a live `INetFwPolicy2` pointer on the owning thread.
            let hr = unsafe {
                (self.policy.vtbl().get_firewall_enabled)(
                    self.policy.as_raw(),
                    profile,
                    &mut enabled,
                )
            };
            check_hr(hr, op)?;
            Ok(enabled != 0)
        };
        let domain = query(
            NET_FW_PROFILE2_DOMAIN,
            "INetFwPolicy2::get_FirewallEnabled(Domain)",
        )? && !gpo_profile_disabled("DomainProfile");
        let private = query(
            NET_FW_PROFILE2_PRIVATE,
            "INetFwPolicy2::get_FirewallEnabled(Private)",
        )? && !gpo_profile_disabled("StandardProfile");
        let public = query(
            NET_FW_PROFILE2_PUBLIC,
            "INetFwPolicy2::get_FirewallEnabled(Public)",
        )? && !gpo_profile_disabled("PublicProfile");
        Ok((domain, private, public))
    }

    fn scan_managed_rules(&self) -> Result<ManagedRulesSnapshot> {
        // SAFETY: all COM calls stay on the owning thread. Each VARIANT is initialized,
        // scoped to its iteration, and released via VariantClear after querying INetFwRule.
        unsafe {
            let mut enum_raw = ptr::null_mut();
            check_hr(
                (self.rules.vtbl().get_new_enum)(self.rules.as_raw(), &mut enum_raw),
                "INetFwRules::get__NewEnum",
            )?;
            let enum_unk: ComPtr<IUnknown_Vtbl> = ComPtr::from_raw(enum_raw)?;
            let it: ComPtr<IEnumVariantVtbl> = enum_unk.query_interface(&IID_ENUM_VARIANT)?;
            let mut inbound_ips = BTreeSet::new();
            let mut outbound_ips = BTreeSet::new();
            let mut inbound_networks = BTreeSet::new();
            let mut outbound_networks = BTreeSet::new();
            let mut batch_rules = BTreeMap::new();
            let mut corrupt_batch_names = Vec::new();
            let mut legacy_rule_names = Vec::new();
            loop {
                let mut value = VariantGuard::new();
                let mut fetched = 0u32;
                check_hr(
                    (it.vtbl().next)(it.as_raw(), 1, &mut value.0, &mut fetched),
                    "IEnumVARIANT::Next",
                )?;
                if fetched == 0 {
                    break;
                }
                let vt = value.0.Anonymous.Anonymous.vt;
                let raw_unk = if vt == VT_DISPATCH {
                    value.0.Anonymous.Anonymous.Anonymous.pdispVal
                } else if vt == VT_UNKNOWN {
                    value.0.Anonymous.Anonymous.Anonymous.punkVal
                } else {
                    bail!("unexpected firewall rule VARIANT type {vt}");
                };
                ensure!(!raw_unk.is_null(), "null COM object in firewall enumeration");
                let mut rule_raw = ptr::null_mut();
                let unk_vtbl = &**(raw_unk.cast::<*const IUnknown_Vtbl>());
                check_hr(
                    (unk_vtbl.QueryInterface)(raw_unk, &IID_NET_FW_RULE, &mut rule_raw),
                    "INetFwRule QueryInterface",
                )?;
                let rule: ComPtr<INetFwRuleVtbl> = ComPtr::from_raw(rule_raw)?;
                let name = rule_bstr(&rule, |v| v.get_name, "INetFwRule::get_Name")?;
                if let Some((dir, idx)) = identify_batch_rule(&name) {
                    let desc =
                        rule_bstr(&rule, |v| v.get_description, "INetFwRule::get_Description")?;
                    ensure!(desc == OWNER, "refusing foreign batch rule {name}");
                    if verify_batch_properties(&rule, dir)? {
                        let remote = rule_bstr(
                            &rule,
                            |v| v.get_remote_addresses,
                            "INetFwRule::get_RemoteAddresses",
                        )?;
                        let entries = parse_remote_entries(&remote);
                        let (ip_set, net_set) = match dir {
                            RuleDirection::Inbound => (&mut inbound_ips, &mut inbound_networks),
                            RuleDirection::Outbound => (&mut outbound_ips, &mut outbound_networks),
                        };
                        for &entry in &entries {
                            if entry.is_host() {
                                ip_set.insert(entry.base());
                            } else {
                                net_set.insert(entry);
                            }
                        }
                        batch_rules.insert((dir, idx), entries);
                    } else {
                        corrupt_batch_names.push(name);
                    }
                } else if let Some((dir, ip)) = identify_rule(&name) {
                    verify_legacy(&rule, &name, dir, ip)?;
                    let set = match dir {
                        RuleDirection::Inbound => &mut inbound_ips,
                        RuleDirection::Outbound => &mut outbound_ips,
                    };
                    set.insert(ip);
                    legacy_rule_names.push(name);
                }
            }
            Ok(ManagedRulesSnapshot {
                inbound_ips,
                outbound_ips,
                inbound_networks,
                outbound_networks,
                batch_rules,
                corrupt_batch_names,
                legacy_rule_names,
            })
        }
    }

    /// Enumerates all managed firewall rules (both batch and legacy per-IP),
    /// returning `(inbound_ips, outbound_ips)`.
    pub fn audit_details(&self) -> Result<(BTreeSet<IpAddr>, BTreeSet<IpAddr>)> {
        let snap = self.scan_managed_rules()?;
        Ok((snap.inbound_ips, snap.outbound_ips))
    }

    /// Returns IPs that currently have BOTH Inbound and Outbound managed rules.
    /// Legacy Inbound-only rules are omitted so `Reconciler` in enforce mode
    /// automatically upgrades them by calling `block(ip)`.
    #[cfg(test)]
    pub fn inventory(&self) -> Result<BTreeSet<IpAddr>> {
        let (inbound, outbound) = self.audit_details()?;
        Ok(inbound.intersection(&outbound).copied().collect())
    }

    /// Returns the union of all IPs that have any managed rule (Inbound and/or Outbound).
    #[allow(dead_code)]
    pub fn all_managed_ips(&self) -> Result<BTreeSet<IpAddr>> {
        let (inbound, outbound) = self.audit_details()?;
        Ok(inbound.union(&outbound).copied().collect())
    }

    /// Returns `true` if any managed firewall rule (IP, CIDR, batch, or legacy) still exists.
    pub fn has_any_managed_rules(&self) -> Result<bool> {
        let snap = self.scan_managed_rules()?;
        Ok(!snap.inbound_ips.is_empty()
            || !snap.outbound_ips.is_empty()
            || !snap.inbound_networks.is_empty()
            || !snap.outbound_networks.is_empty()
            || !snap.batch_rules.is_empty()
            || !snap.corrupt_batch_names.is_empty()
            || !snap.legacy_rule_names.is_empty())
    }

    fn present_dir(&self, dir: RuleDirection, ip: IpAddr) -> Result<bool> {
        let canonical = BStr::from_str(&dir.rule_name(ip))?;
        let mut rule_raw = ptr::null_mut();
        // SAFETY: `canonical` is a valid BSTR alive for the duration of `Item`.
        let hr = unsafe {
            (self.rules.vtbl().item)(self.rules.as_raw(), canonical.as_raw(), &mut rule_raw)
        };
        if hr == HRESULT_FILE_NOT_FOUND {
            return Ok(false);
        }
        check_hr(hr, "INetFwRules::Item")?;
        // SAFETY: `Item` succeeded and populated `rule_raw` with an owned `INetFwRule`.
        let rule: ComPtr<INetFwRuleVtbl> = unsafe { ComPtr::from_raw(rule_raw)? };
        verify(&rule, dir, ip)?;
        Ok(true)
    }

    fn create_rule_raw(&mut self, name: &str, dir: RuleDirection, remote_addrs: &str) -> Result<()> {
        let rule_name = BStr::from_str(name)?;
        let rule_desc = BStr::from_str(OWNER)?;
        let rule_remote = BStr::from_str(remote_addrs)?;
        let rule_iface_types = BStr::from_str("All")?;
        // SAFETY: initialize a new detached rule entirely before publishing it.
        unsafe {
            let mut rule_raw = ptr::null_mut();
            check_hr(
                CoCreateInstance(
                    &CLSID_NET_FW_RULE,
                    ptr::null_mut(),
                    CLSCTX_INPROC_SERVER,
                    &IID_NET_FW_RULE,
                    &mut rule_raw,
                ),
                "CoCreateInstance(NetFwRule)",
            )?;
            let rule: ComPtr<INetFwRuleVtbl> = ComPtr::from_raw(rule_raw)?;
            check_hr(
                (rule.vtbl().put_name)(rule.as_raw(), rule_name.as_raw()),
                "INetFwRule::put_Name",
            )?;
            check_hr(
                (rule.vtbl().put_description)(rule.as_raw(), rule_desc.as_raw()),
                "INetFwRule::put_Description",
            )?;
            check_hr(
                (rule.vtbl().put_direction)(rule.as_raw(), dir.fw_dir()),
                "INetFwRule::put_Direction",
            )?;
            check_hr(
                (rule.vtbl().put_protocol)(rule.as_raw(), NET_FW_IP_PROTOCOL_ANY),
                "INetFwRule::put_Protocol",
            )?;
            check_hr(
                (rule.vtbl().put_remote_addresses)(rule.as_raw(), rule_remote.as_raw()),
                "INetFwRule::put_RemoteAddresses",
            )?;
            check_hr(
                (rule.vtbl().put_interface_types)(rule.as_raw(), rule_iface_types.as_raw()),
                "INetFwRule::put_InterfaceTypes",
            )?;
            check_hr(
                (rule.vtbl().put_profiles)(rule.as_raw(), NET_FW_PROFILE2_ALL),
                "INetFwRule::put_Profiles",
            )?;
            check_hr(
                (rule.vtbl().put_action)(rule.as_raw(), NET_FW_ACTION_BLOCK),
                "INetFwRule::put_Action",
            )?;
            check_hr(
                (rule.vtbl().put_enabled)(rule.as_raw(), VARIANT_TRUE),
                "INetFwRule::put_Enabled",
            )?;
            check_hr(
                (self.rules.vtbl().add)(self.rules.as_raw(), rule.as_raw()),
                "INetFwRules::Add",
            )?;
        }
        Ok(())
    }

    fn upsert_batch_rule(
        &mut self,
        dir: RuleDirection,
        idx: usize,
        entries: &[Network],
        exists: bool,
    ) -> Result<()> {
        let name = dir.batch_rule_name(idx);
        let remote_str = format_remote_addresses(entries);
        if exists {
            let bname = BStr::from_str(&name)?;
            let mut rule_raw = ptr::null_mut();
            // SAFETY: `bname` is a valid BSTR alive for the duration of `Item`.
            let hr = unsafe {
                (self.rules.vtbl().item)(self.rules.as_raw(), bname.as_raw(), &mut rule_raw)
            };
            if hr != HRESULT_FILE_NOT_FOUND {
                check_hr(hr, "INetFwRules::Item")?;
                // SAFETY: `Item` succeeded and populated `rule_raw` with an owned `INetFwRule`.
                let rule: ComPtr<INetFwRuleVtbl> = unsafe { ComPtr::from_raw(rule_raw)? };
                let remote_bstr = BStr::from_str(&remote_str)?;
                // SAFETY: `rule` is a live `INetFwRule` bound to the firewall store.
                let put_hr = unsafe {
                    (rule.vtbl().put_remote_addresses)(rule.as_raw(), remote_bstr.as_raw())
                };
                check_hr(put_hr, "INetFwRule::put_RemoteAddresses")?;
                return Ok(());
            }
        }
        self.create_rule_raw(&name, dir, &remote_str)
    }

    fn remove_rule_by_name(&mut self, name: &str) -> Result<()> {
        let canonical = BStr::from_str(name)?;
        // SAFETY: `canonical` is a valid BSTR alive for the duration of `Remove`.
        let hr = unsafe { (self.rules.vtbl().remove)(self.rules.as_raw(), canonical.as_raw()) };
        if hr == HRESULT_FILE_NOT_FOUND {
            return Ok(());
        }
        check_hr(hr, "INetFwRules::Remove")
    }

    /// Reconciles Windows Firewall using batched rules (`RustGuard-Batch-In-NNN` /
    /// `RustGuard-Batch-Out-NNN`, up to `BATCH_CHUNK_SIZE` entries per rule separated by IP
    /// family). Supports both single IPs and CIDR subnets. Migrates and removes any legacy
    /// per-IP rules automatically. Does zero COM writes when `desired` and `desired_networks`
    /// already match the applied firewall state.
    pub fn sync_batched(
        &mut self,
        desired: &BTreeSet<IpAddr>,
        desired_networks: &BTreeSet<Network>,
        applied: &mut BTreeSet<IpAddr>,
        applied_networks: &mut BTreeSet<Network>,
    ) -> Vec<(Network, anyhow::Error)> {
        if self.batch_synced && desired == applied && desired_networks == applied_networks {
            return Vec::new();
        }
        let mut errors = Vec::new();
        let mut valid_desired = BTreeSet::new();
        for &ip in desired {
            if is_valid_firewall_ip(ip) {
                valid_desired.insert(ip);
            } else {
                errors.push((Network::from_ip(ip), anyhow!("invalid firewall source")));
            }
        }
        let mut valid_networks = BTreeSet::new();
        for &net in desired_networks {
            if is_valid_firewall_network(net) {
                if net.is_host() {
                    valid_desired.insert(net.base());
                } else {
                    valid_networks.insert(net);
                }
            } else {
                errors.push((net, anyhow!("invalid firewall network")));
            }
        }

        let fallback_entry = || -> Network {
            valid_desired
                .iter()
                .next()
                .map(|&ip| Network::from_ip(ip))
                .or_else(|| valid_networks.iter().next().copied())
                .or_else(|| applied.iter().next().map(|&ip| Network::from_ip(ip)))
                .or_else(|| applied_networks.iter().next().copied())
                .unwrap_or_else(|| Network::from_ip(IpAddr::from([0, 0, 0, 0])))
        };

        let snap = match self.scan_managed_rules() {
            Ok(s) => s,
            Err(e) => {
                self.batch_synced = false;
                errors.push((fallback_entry(), e));
                // No inventory was read. Never report stale acknowledgements.
                applied.clear();
                applied_networks.clear();
                return errors;
            }
        };

        let chunks = plan_batch_chunks(&valid_desired, &valid_networks);
        let exact_batch_match = snap.legacy_rule_names.is_empty()
            && snap.corrupt_batch_names.is_empty()
            && snap.batch_rules.len() == chunks.len() * 2
            && chunks.iter().all(|(idx, entries)| {
                let expected: BTreeSet<Network> = entries.iter().copied().collect();
                snap.batch_rules.get(&(RuleDirection::Inbound, *idx)) == Some(&expected)
                    && snap.batch_rules.get(&(RuleDirection::Outbound, *idx)) == Some(&expected)
            });
        if exact_batch_match {
            *applied = valid_desired;
            *applied_networks = valid_networks;
            self.batch_synced = true;
            return errors;
        }

        let mut all_ok = true;
        for corrupt_name in &snap.corrupt_batch_names {
            if let Err(e) = self.remove_rule_by_name(corrupt_name) {
                all_ok = false;
                errors.push((fallback_entry(), e));
            }
        }

        let mut new_applied = BTreeSet::new();
        let mut new_applied_networks = BTreeSet::new();
        for (idx, chunk_entries) in &chunks {
            let chunk_set: BTreeSet<Network> = chunk_entries.iter().copied().collect();
            let mut chunk_ok = true;
            for dir in [RuleDirection::Inbound, RuleDirection::Outbound] {
                let existing = snap.batch_rules.get(&(dir, *idx));
                if existing == Some(&chunk_set) {
                    continue;
                }
                if let Err(e) = self.upsert_batch_rule(dir, *idx, chunk_entries, existing.is_some())
                {
                    chunk_ok = false;
                    all_ok = false;
                    errors.push((chunk_entries[0], e));
                }
            }
            if chunk_ok {
                for &entry in chunk_entries {
                    if entry.is_host() {
                        new_applied.insert(entry.base());
                    } else {
                        new_applied_networks.insert(entry);
                    }
                }
            }
        }

        for &(dir, idx) in snap.batch_rules.keys() {
            if idx >= chunks.len() {
                let name = dir.batch_rule_name(idx);
                if let Err(e) = self.remove_rule_by_name(&name) {
                    all_ok = false;
                    let rep = snap
                        .batch_rules
                        .get(&(dir, idx))
                        .and_then(|s| s.iter().next().copied())
                        .unwrap_or_else(fallback_entry);
                    errors.push((rep, e));
                }
            }
        }

        for legacy_name in &snap.legacy_rule_names {
            if let Err(e) = self.remove_rule_by_name(legacy_name) {
                all_ok = false;
                let rep = identify_rule(legacy_name)
                    .map(|(_, ip)| Network::from_ip(ip))
                    .unwrap_or_else(fallback_entry);
                errors.push((rep, e));
            }
        }

        *applied = new_applied;
        *applied_networks = new_applied_networks;
        self.batch_synced = all_ok;
        errors
    }

    fn add_rule(&mut self, dir: RuleDirection, ip: IpAddr) -> Result<()> {
        if self.present_dir(dir, ip)? {
            return Ok(());
        }
        self.create_rule_raw(&dir.rule_name(ip), dir, &ip.to_string())
    }

    fn remove_rule(&mut self, dir: RuleDirection, ip: IpAddr) -> Result<()> {
        if self.present_dir(dir, ip)? {
            let canonical = BStr::from_str(&dir.rule_name(ip))?;
            // SAFETY: only remove a verified managed rule using its canonical name.
            unsafe {
                check_hr(
                    (self.rules.vtbl().remove)(self.rules.as_raw(), canonical.as_raw()),
                    "INetFwRules::Remove",
                )?;
            }
        }
        Ok(())
    }
}

fn rule_bstr(
    rule: &ComPtr<INetFwRuleVtbl>,
    getter: fn(&INetFwRuleVtbl) -> unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT,
    op: &str,
) -> Result<String> {
    let mut raw: BSTR = ptr::null();
    // SAFETY: `rule` is a live `INetFwRule` pointer; `getter` returns its BSTR property.
    let hr = unsafe { (getter(rule.vtbl()))(rule.as_raw(), &mut raw) };
    let owned = BStr::from_raw(raw);
    check_hr(hr, op)?;
    Ok(owned.to_string_lossy())
}

fn rule_i32(
    rule: &ComPtr<INetFwRuleVtbl>,
    getter: fn(&INetFwRuleVtbl) -> unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
    op: &str,
) -> Result<i32> {
    let mut val = 0i32;
    // SAFETY: `rule` is a live `INetFwRule` pointer.
    let hr = unsafe { (getter(rule.vtbl()))(rule.as_raw(), &mut val) };
    check_hr(hr, op)?;
    Ok(val)
}

fn rule_enabled(rule: &ComPtr<INetFwRuleVtbl>) -> Result<VARIANT_BOOL> {
    let mut val: VARIANT_BOOL = 0;
    // SAFETY: `rule` is a live `INetFwRule` pointer.
    let hr = unsafe { (rule.vtbl().get_enabled)(rule.as_raw(), &mut val) };
    check_hr(hr, "INetFwRule::get_Enabled")?;
    Ok(val)
}

fn exact(remote: &str, ip: IpAddr) -> bool {
    let (addr, bits) = remote.split_once('/').unwrap_or((remote, ""));
    let valid = match ip {
        IpAddr::V4(_) => matches!(bits, "32" | "255.255.255.255"),
        IpAddr::V6(_) => bits == "128",
    };
    (!remote.contains('/') || valid) && addr.parse::<IpAddr>() == Ok(ip)
}

fn verify_batch_properties(rule: &ComPtr<INetFwRuleVtbl>, dir: RuleDirection) -> Result<bool> {
    let iface = rule_bstr(
        rule,
        |v| v.get_interface_types,
        "INetFwRule::get_InterfaceTypes",
    )?;
    Ok(
        rule_i32(rule, |v| v.get_profiles, "INetFwRule::get_Profiles")? == NET_FW_PROFILE2_ALL
            && rule_i32(rule, |v| v.get_direction, "INetFwRule::get_Direction")? == dir.fw_dir()
            && (iface.is_empty() || iface.eq_ignore_ascii_case("all"))
            && rule_i32(rule, |v| v.get_action, "INetFwRule::get_Action")? == NET_FW_ACTION_BLOCK
            && rule_i32(rule, |v| v.get_protocol, "INetFwRule::get_Protocol")?
                == NET_FW_IP_PROTOCOL_ANY
            && rule_enabled(rule)? == VARIANT_TRUE,
    )
}

fn verify_legacy(
    rule: &ComPtr<INetFwRuleVtbl>,
    expected_name: &str,
    dir: RuleDirection,
    ip: IpAddr,
) -> Result<()> {
    let iface = rule_bstr(
        rule,
        |v| v.get_interface_types,
        "INetFwRule::get_InterfaceTypes",
    )?;
    ensure!(
        rule_bstr(rule, |v| v.get_name, "INetFwRule::get_Name")? == expected_name
            && rule_bstr(rule, |v| v.get_description, "INetFwRule::get_Description")? == OWNER
            && rule_i32(rule, |v| v.get_profiles, "INetFwRule::get_Profiles")?
                == NET_FW_PROFILE2_ALL
            && rule_i32(rule, |v| v.get_direction, "INetFwRule::get_Direction")? == dir.fw_dir()
            && (iface.is_empty() || iface.eq_ignore_ascii_case("all"))
            && rule_i32(rule, |v| v.get_action, "INetFwRule::get_Action")? == NET_FW_ACTION_BLOCK
            && rule_i32(rule, |v| v.get_protocol, "INetFwRule::get_Protocol")?
                == NET_FW_IP_PROTOCOL_ANY
            && rule_enabled(rule)? == VARIANT_TRUE
            && exact(
                &rule_bstr(
                    rule,
                    |v| v.get_remote_addresses,
                    "INetFwRule::get_RemoteAddresses",
                )?,
                ip
            ),
        "refusing foreign or modified rule for {ip}"
    );
    Ok(())
}

fn verify(rule: &ComPtr<INetFwRuleVtbl>, dir: RuleDirection, ip: IpAddr) -> Result<()> {
    verify_legacy(rule, &dir.rule_name(ip), dir, ip)
}

/// Keep the administrator's inbound and outbound policies intact.
pub fn enable_profiles() -> Result<()> {
    use std::os::windows::process::CommandExt;

    let run_netsh = |args: &[&str]| -> Result<()> {
        let output = std::process::Command::new("netsh.exe")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| anyhow!("failed to execute netsh.exe {}: {e}", args.join(" ")))?;
        if !output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            bail!(
                "netsh.exe {} failed (exit {}): stdout='{}' stderr='{}'",
                args.join(" "),
                output.status,
                stdout,
                stderr
            );
        }
        Ok(())
    };

    run_netsh(&["advfirewall", "set", "allprofiles", "state", "on"])?;
    Ok(())
}

impl Firewall for WindowsFirewall {
    type Error = anyhow::Error;
    fn block(&mut self, ip: IpAddr) -> Result<()> {
        ensure!(is_valid_firewall_ip(ip), "invalid firewall source");
        self.batch_synced = false;
        self.add_rule(RuleDirection::Inbound, ip)?;
        self.add_rule(RuleDirection::Outbound, ip)?;
        let _ = drop_active_tcp_connections(ip);
        Ok(())
    }

    fn unblock(&mut self, ip: IpAddr) -> Result<()> {
        self.batch_synced = false;
        self.remove_rule(RuleDirection::Inbound, ip)?;
        self.remove_rule(RuleDirection::Outbound, ip)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn canonical_ownership() {
        for addr in ["192.0.2.1", "2001:db8::1"] {
            let ip: IpAddr = addr.parse().unwrap();
            let in_name = RuleDirection::Inbound.rule_name(ip);
            let out_name = RuleDirection::Outbound.rule_name(ip);
            assert_eq!(identify_rule(&in_name), Some((RuleDirection::Inbound, ip)));
            assert_eq!(identify_rule(&out_name), Some((RuleDirection::Outbound, ip)));
            assert_eq!(identify_rule(addr), None);
            assert_eq!(identify_rule(&format!("{in_name} duplicate")), None);
            assert_eq!(identify_rule(&format!("{out_name} duplicate")), None);
        }
    }

    #[test]
    fn exact_remote_only() {
        let ip = "192.0.2.1".parse().unwrap();
        for addr in ["192.0.2.1", "192.0.2.1/32", "192.0.2.1/255.255.255.255"] {
            assert!(exact(addr, ip));
        }
        for addr in ["*", "192.0.2.1/24", "192.0.2.1/", "192.0.2.1,192.0.2.2"] {
            assert!(!exact(addr, ip));
        }
        assert!(exact("2001:db8::1/128", "2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn com_vtable_slot_offsets() {
        let ptr_sz = size_of::<usize>();
        assert_eq!(
            offset_of!(INetFwPolicy2Vtbl, get_firewall_enabled),
            8 * ptr_sz
        );
        assert_eq!(offset_of!(INetFwPolicy2Vtbl, get_rules), 18 * ptr_sz);
        assert_eq!(offset_of!(INetFwRulesVtbl, add), 8 * ptr_sz);
        assert_eq!(offset_of!(INetFwRulesVtbl, remove), 9 * ptr_sz);
        assert_eq!(offset_of!(INetFwRulesVtbl, item), 10 * ptr_sz);
        assert_eq!(offset_of!(INetFwRulesVtbl, get_new_enum), 11 * ptr_sz);
        assert_eq!(offset_of!(INetFwRuleVtbl, get_name), 7 * ptr_sz);
        assert_eq!(offset_of!(INetFwRuleVtbl, put_name), 8 * ptr_sz);
        assert_eq!(offset_of!(INetFwRuleVtbl, get_description), 9 * ptr_sz);
        assert_eq!(offset_of!(INetFwRuleVtbl, put_description), 10 * ptr_sz);
        assert_eq!(offset_of!(INetFwRuleVtbl, get_protocol), 15 * ptr_sz);
        assert_eq!(offset_of!(INetFwRuleVtbl, put_protocol), 16 * ptr_sz);
        assert_eq!(
            offset_of!(INetFwRuleVtbl, get_remote_addresses),
            23 * ptr_sz
        );
        assert_eq!(
            offset_of!(INetFwRuleVtbl, put_remote_addresses),
            24 * ptr_sz
        );
        assert_eq!(offset_of!(INetFwRuleVtbl, get_direction), 27 * ptr_sz);
        assert_eq!(offset_of!(INetFwRuleVtbl, put_direction), 28 * ptr_sz);
        assert_eq!(offset_of!(INetFwRuleVtbl, get_interface_types), 31 * ptr_sz);
        assert_eq!(offset_of!(INetFwRuleVtbl, put_interface_types), 32 * ptr_sz);
        assert_eq!(offset_of!(INetFwRuleVtbl, get_enabled), 33 * ptr_sz);
        assert_eq!(offset_of!(INetFwRuleVtbl, put_enabled), 34 * ptr_sz);
        assert_eq!(offset_of!(INetFwRuleVtbl, get_profiles), 37 * ptr_sz);
        assert_eq!(offset_of!(INetFwRuleVtbl, put_profiles), 38 * ptr_sz);
        assert_eq!(offset_of!(INetFwRuleVtbl, get_action), 41 * ptr_sz);
        assert_eq!(offset_of!(INetFwRuleVtbl, put_action), 42 * ptr_sz);
        assert_eq!(offset_of!(IEnumVariantVtbl, next), 3 * ptr_sz);
    }

    #[test]
    fn bstr_roundtrip_and_null() {
        let empty = BStr::from_raw(ptr::null());
        assert_eq!(empty.to_string_lossy(), "");
        let owned = BStr::from_str("GuardObserver.Inbound.v1.192.0.2.1").unwrap();
        assert_eq!(owned.to_string_lossy(), "GuardObserver.Inbound.v1.192.0.2.1");
        let blank = BStr::from_str("").unwrap();
        assert_eq!(blank.to_string_lossy(), "");
    }

    #[test]
    fn firewall_com_inventory_readonly_smoke() {
        let fw = WindowsFirewall::new().expect("WindowsFirewall::new via classic ole32 COM");
        let _ips = fw.inventory().expect("WindowsFirewall::inventory");
        let _details = fw.audit_details().expect("WindowsFirewall::audit_details");
        let _all = fw
            .all_managed_ips()
            .expect("WindowsFirewall::all_managed_ips");
    }

    #[test]
    fn firewall_com_profile_states_readonly_smoke() {
        let fw = WindowsFirewall::new().expect("WindowsFirewall::new via classic ole32 COM");
        let (_domain, _private, _public) = fw
            .profile_states()
            .expect("WindowsFirewall::profile_states");
    }

    #[test]
    fn one_tcp_inventory_per_nonempty_ipv4_change_set() {
        for size in [100u32, 2500, 10000] {
            let ips: Vec<_> = (0..size)
                .map(|i| IpAddr::V4((0xc0000200u32 + i).into()))
                .collect();
            let remote = [0xc0000200u32, 0xc0000280, 0xc0001000, 0xcb007109];
            let old = remote
                .iter()
                .filter(|&&v| ips.contains(&IpAddr::V4(v.into())))
                .count();
            let mut scans = 0;
            let start = std::time::Instant::now();
            let count = tcp_batch(ips, |targets| {
                scans += 1;
                remote
                    .iter()
                    .filter(|&&ip| targets.contains(&ip.to_be()))
                    .count()
            });
            assert_eq!((scans, count), (1, old));
            eprintln!(
                "{size} IPs, {scans} TCP snapshot, matched {count}, {:?}",
                start.elapsed()
            );
        }
        assert_eq!(tcp_batch([], |_| panic!("empty set")), 0);
        assert_eq!(
            tcp_batch(["2001:db8::1".parse().unwrap()], |_| panic!("IPv6")),
            0
        );
    }

    #[test]
    fn drop_active_tcp_connections_nonexistent_ip_is_safe() {
        let test_v4: IpAddr = "192.0.2.254".parse().unwrap();
        assert_eq!(drop_active_tcp_connections(test_v4), 0);
        let test_v6: IpAddr = "2001:db8::254".parse().unwrap();
        assert_eq!(drop_active_tcp_connections(test_v6), 0);
    }

    #[test]
    fn parse_remote_addresses_handles_host_formats_and_ignores_wildcards() {
        assert_eq!(
            parse_remote_addresses("192.0.2.1"),
            BTreeSet::from(["192.0.2.1".parse().unwrap()])
        );
        assert_eq!(
            parse_remote_addresses("192.0.2.1/255.255.255.255"),
            BTreeSet::from(["192.0.2.1".parse().unwrap()])
        );
        assert_eq!(
            parse_remote_addresses("192.0.2.1/32"),
            BTreeSet::from(["192.0.2.1".parse().unwrap()])
        );
        assert_eq!(
            parse_remote_addresses("2001:db8::1"),
            BTreeSet::from(["2001:db8::1".parse().unwrap()])
        );
        assert_eq!(
            parse_remote_addresses("2001:db8::1/128"),
            BTreeSet::from(["2001:db8::1".parse().unwrap()])
        );
        let mixed = parse_remote_addresses(
            "192.0.2.1/255.255.255.255, 198.51.100.2/32, 203.0.113.3, 2001:db8::1/128, *, LocalSubnet, 10.0.0.0/24, 2001:db8::/64, , ",
        );
        assert_eq!(
            mixed,
            BTreeSet::from([
                "192.0.2.1".parse().unwrap(),
                "198.51.100.2".parse().unwrap(),
                "203.0.113.3".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            ])
        );
        assert!(parse_remote_addresses("*").is_empty());
        assert!(parse_remote_addresses("LocalSubnet,DNS,DHCP").is_empty());
        assert!(parse_remote_addresses("").is_empty());
    }

    #[test]
    fn plan_batch_chunks_splits_and_separates_families() {
        let empty_nets = BTreeSet::new();
        // 0 IPs
        assert!(plan_batch_chunks(&BTreeSet::new(), &empty_nets).is_empty());

        // 1 IP
        let one = BTreeSet::from(["192.0.2.1".parse::<IpAddr>().unwrap()]);
        let chunks = plan_batch_chunks(&one, &empty_nets);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].0, 0);
        assert_eq!(chunks[0].1.len(), 1);

        // 500 IPv4 -> 1 chunk
        let v4_500: BTreeSet<IpAddr> = (1..=500u32)
            .map(|i| IpAddr::from([198, 18, (i / 256) as u8, (i % 256) as u8]))
            .collect();
        let chunks = plan_batch_chunks(&v4_500, &empty_nets);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].0, 0);
        assert_eq!(chunks[0].1.len(), 500);

        // 501 IPv4 -> 2 chunks (500 + 1)
        let mut v4_501 = v4_500.clone();
        v4_501.insert(IpAddr::from([198, 19, 0, 1]));
        let chunks = plan_batch_chunks(&v4_501, &empty_nets);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].0, 0);
        assert_eq!(chunks[0].1.len(), 500);
        assert_eq!(chunks[1].0, 1);
        assert_eq!(chunks[1].1.len(), 1);

        // Mixed IPv4 + IPv6 -> separated into distinct chunks
        let mut mixed = BTreeSet::new();
        mixed.insert("192.0.2.1".parse().unwrap());
        mixed.insert("192.0.2.2".parse().unwrap());
        mixed.insert("2001:db8::1".parse().unwrap());
        mixed.insert("2001:db8::2".parse().unwrap());
        let chunks = plan_batch_chunks(&mixed, &empty_nets);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].0, 0);
        assert!(chunks[0].1.iter().all(Network::is_ipv4));
        assert_eq!(chunks[0].1.len(), 2);
        assert_eq!(chunks[1].0, 1);
        assert!(chunks[1].1.iter().all(|n| !n.is_ipv4()));
        assert_eq!(chunks[1].1.len(), 2);
    }

    #[test]
    fn parse_remote_entries_and_batch_chunks_support_mixed_ips_and_cidrs() {
        // Windows Firewall returns IPv4 CIDRs as IP/netmask (e.g. 1.10.16.0/255.255.240.0)
        // and IPv6 CIDRs as prefix length (e.g. 2001:db8::/32).
        let parsed = parse_remote_entries(
            "192.0.2.1/255.255.255.255, 1.10.16.0/255.255.240.0, 5.188.86.0/24, 2001:db8::/32, 2001:db8::9/128, *, LocalSubnet, 0.0.0.0/0, 0.0.0.0/0.0.0.0, ::/0, 1.2.3.0/255.0.255.0",
        );
        assert_eq!(
            parsed,
            BTreeSet::from([
                "192.0.2.1".parse::<Network>().unwrap(),
                "1.10.16.0/20".parse::<Network>().unwrap(),
                "5.188.86.0/24".parse::<Network>().unwrap(),
                "2001:db8::/32".parse::<Network>().unwrap(),
                "2001:db8::9".parse::<Network>().unwrap(),
            ])
        );

        let ips = BTreeSet::from([
            "198.51.100.1".parse::<IpAddr>().unwrap(),
            "2001:db8::9".parse::<IpAddr>().unwrap(),
        ]);
        let nets = BTreeSet::from([
            "1.10.16.0/20".parse::<Network>().unwrap(),
            "5.188.86.0/24".parse::<Network>().unwrap(),
            "2001:db8::/32".parse::<Network>().unwrap(),
        ]);
        let chunks = plan_batch_chunks(&ips, &nets);
        assert_eq!(chunks.len(), 2);
        // Chunk 0: IPv4 hosts + IPv4 CIDRs
        assert_eq!(chunks[0].0, 0);
        assert!(chunks[0].1.iter().all(Network::is_ipv4));
        assert_eq!(
            format_remote_addresses(&chunks[0].1),
            "1.10.16.0/20,5.188.86.0/24,198.51.100.1"
        );
        // Chunk 1: IPv6 hosts + IPv6 CIDRs
        assert_eq!(chunks[1].0, 1);
        assert!(chunks[1].1.iter().all(|n| !n.is_ipv4()));
        assert_eq!(
            format_remote_addresses(&chunks[1].1),
            "2001:db8::/32,2001:db8::9"
        );
    }

    #[test]
    fn batch_rule_name_vs_legacy_rule_name() {
        assert!(is_batch_rule_name("RustGuard-Batch-In-000"));
        assert!(is_batch_rule_name("RustGuard-Batch-Out-000"));
        assert!(is_batch_rule_name("RustGuard-Batch-In-042"));
        assert!(is_batch_rule_name("RustGuard-Batch-Out-1000"));
        assert_eq!(
            identify_batch_rule("RustGuard-Batch-In-000"),
            Some((RuleDirection::Inbound, 0))
        );
        assert_eq!(
            identify_batch_rule("RustGuard-Batch-Out-012"),
            Some((RuleDirection::Outbound, 12))
        );

        // Non-canonical batch names rejected
        assert!(!is_batch_rule_name("RustGuard-Batch-In-0"));
        assert!(!is_batch_rule_name("RustGuard-Batch-In-01"));
        assert!(!is_batch_rule_name("RustGuard-Batch-In-0001"));
        assert!(!is_batch_rule_name("RustGuard-Batch-In-000 duplicate"));
        assert!(!is_batch_rule_name("RustGuard-Batch-In-abc"));

        // Legacy per-IP names are NOT batch names, but ARE identified by identify_rule
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(!is_batch_rule_name("GuardObserver.Inbound.v1.192.0.2.1"));
        assert!(!is_batch_rule_name("GuardObserver.Outbound.v1.192.0.2.1"));
        assert!(!is_batch_rule_name("RustGuard-In-192.0.2.1"));
        assert!(!is_batch_rule_name("RustGuard-Out-192.0.2.1"));
        assert_eq!(
            identify_rule("RustGuard-In-192.0.2.1"),
            Some((RuleDirection::Inbound, ip))
        );
        assert_eq!(
            identify_rule("RustGuard-Out-192.0.2.1"),
            Some((RuleDirection::Outbound, ip))
        );
        assert_eq!(identify_rule("RustGuard-Batch-In-000"), None);
    }
}
