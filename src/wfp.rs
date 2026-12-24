//! Native Windows Filtering Platform (WFP) kernel-level IP/CIDR blocker.
//!
//! Enforces inbound and outbound IP/CIDR blocks directly in the Windows Base
//! Filtering Engine (BFE) using a dedicated high-priority sublayer (`0xFFFF`)
//! inside a dynamic WFP session (`FWPM_SESSION_FLAG_DYNAMIC`).
//!
//! - Completely independent of Windows Firewall profiles and Group Policy (GPO).
//! - Dynamic session guarantees the kernel automatically removes all RustGuard
//!   filters and sublayer if the service stops or crashes (zero lockout risk).
//! - Dynamically loads `fwpuclnt.dll` via `LoadLibraryW` + `GetProcAddress`,
//!   adding zero static DLL imports for strict Windows 7 / Server 2008 R2+ PE
//!   compatibility.

use anyhow::{Result, anyhow, bail};
use guard_core::Network;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::c_void,
    net::IpAddr,
    ptr,
    sync::LazyLock,
};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_SUCCESS, FreeLibrary, HANDLE, HMODULE},
        System::LibraryLoader::{GetProcAddress, LoadLibraryW},
    },
    core::{BOOL, GUID, PCSTR, PCWSTR, PWSTR},
};

// ── Exact Microsoft WFP Layer / Condition GUIDs ──────────────────────────────

const FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4: GUID =
    GUID::from_u128(0xe1cd9fe7_f4b5_4273_96c0_592e487b8650);
const FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6: GUID =
    GUID::from_u128(0xa3b42c97_9f04_4672_b87e_cee9c483257f);
const FWPM_LAYER_ALE_AUTH_CONNECT_V4: GUID =
    GUID::from_u128(0xc38d57d1_05a7_4c33_904f_7fbceee60e82);
const FWPM_LAYER_ALE_AUTH_CONNECT_V6: GUID =
    GUID::from_u128(0x4a72393b_319f_44bc_84c3_ba54dcb3b6b4);
const FWPM_CONDITION_IP_REMOTE_ADDRESS: GUID =
    GUID::from_u128(0xb235ae9a_1d64_49b8_a44c_5ff3d9095045);

/// Dedicated RustGuard WFP sublayer GUID (`{7d9b4f21-8c3e-4a15-9e62-3f1a8c4d9e07}`).
const RUSTGUARD_SUBLAYER_KEY: GUID = GUID::from_u128(0x7d9b4f21_8c3e_4a15_9e62_3f1a8c4d9e07);

// ── WFP Constants ────────────────────────────────────────────────────────────

const RPC_C_AUTHN_WINNT: u32 = 10;
const FWPM_SESSION_FLAG_DYNAMIC: u32 = 0x0000_0001;
const FWP_EMPTY: i32 = 0;
const FWP_V4_ADDR_MASK: i32 = 256;
const FWP_V6_ADDR_MASK: i32 = 257;
const FWP_MATCH_EQUAL: i32 = 0;
const FWP_ACTION_BLOCK: u32 = 0x0000_1001;

const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

// ── WFP C ABI Structs (fwptypes.h / fwpmtypes.h) ─────────────────────────────

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpByteBlob {
    size: u32,
    data: *mut u8,
}

impl Default for FwpByteBlob {
    fn default() -> Self {
        Self {
            size: 0,
            data: ptr::null_mut(),
        }
    }
}

/// IPv4 address and subnet mask in **host byte order** (per MSDN `FWP_V4_ADDR_AND_MASK`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FwpV4AddrAndMask {
    addr: u32,
    mask: u32,
}

/// IPv6 address (network byte order) and prefix length.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FwpV6AddrAndMask {
    addr: [u8; 16],
    prefix_length: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
union FwpValue0Union {
    uint8: u8,
    uint64: *mut u64,
    ptr: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpValue0 {
    type_: i32,
    value: FwpValue0Union,
}

impl Default for FwpValue0 {
    fn default() -> Self {
        Self {
            type_: FWP_EMPTY,
            value: FwpValue0Union {
                ptr: ptr::null_mut(),
            },
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
union FwpConditionValue0Union {
    v4_addr_mask: *mut FwpV4AddrAndMask,
    v6_addr_mask: *mut FwpV6AddrAndMask,
    ptr: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpConditionValue0 {
    type_: i32,
    value: FwpConditionValue0Union,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpmDisplayData0 {
    name: PWSTR,
    description: PWSTR,
}

impl Default for FwpmDisplayData0 {
    fn default() -> Self {
        Self {
            name: ptr::null_mut(),
            description: ptr::null_mut(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpmSession0 {
    session_key: GUID,
    display_data: FwpmDisplayData0,
    flags: u32,
    txn_wait_timeout_in_msec: u32,
    process_id: u32,
    sid: *mut c_void,
    username: PWSTR,
    kernel_mode: BOOL,
}

impl Default for FwpmSession0 {
    fn default() -> Self {
        // SAFETY: all-zero is valid for FWPM_SESSION0.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpmSublayer0 {
    sub_layer_key: GUID,
    display_data: FwpmDisplayData0,
    flags: u32,
    provider_key: *mut GUID,
    provider_data: FwpByteBlob,
    weight: u16,
}

impl Default for FwpmSublayer0 {
    fn default() -> Self {
        // SAFETY: all-zero is valid for FWPM_SUBLAYER0.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpmFilterCondition0 {
    field_key: GUID,
    match_type: i32,
    condition_value: FwpConditionValue0,
}

#[repr(C)]
#[derive(Clone, Copy)]
union FwpmAction0Union {
    filter_type: GUID,
    callout_key: GUID,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpmAction0 {
    type_: u32,
    value: FwpmAction0Union,
}

impl Default for FwpmAction0 {
    fn default() -> Self {
        // SAFETY: all-zero is valid for FWPM_ACTION0.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
union FwpmFilter0Context {
    raw_context: u64,
    provider_context_key: GUID,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpmFilter0 {
    filter_key: GUID,
    display_data: FwpmDisplayData0,
    flags: u32,
    provider_key: *mut GUID,
    provider_data: FwpByteBlob,
    layer_key: GUID,
    sub_layer_key: GUID,
    weight: FwpValue0,
    num_filter_conditions: u32,
    filter_condition: *mut FwpmFilterCondition0,
    action: FwpmAction0,
    context: FwpmFilter0Context,
    reserved: *mut GUID,
    filter_id: u64,
    effective_weight: FwpValue0,
}

impl Default for FwpmFilter0 {
    fn default() -> Self {
        // SAFETY: all-zero is valid for FWPM_FILTER0.
        unsafe { std::mem::zeroed() }
    }
}

// ── Dynamic Function Pointer Types ───────────────────────────────────────────

type FnFwpmEngineOpen0 = unsafe extern "system" fn(
    server_name: PCWSTR,
    authn_service: u32,
    auth_identity: *const c_void,
    session: *const FwpmSession0,
    engine_handle: *mut HANDLE,
) -> u32;

type FnFwpmEngineClose0 = unsafe extern "system" fn(engine_handle: HANDLE) -> u32;

type FnFwpmTransactionBegin0 = unsafe extern "system" fn(engine_handle: HANDLE, flags: u32) -> u32;

type FnFwpmTransactionCommit0 = unsafe extern "system" fn(engine_handle: HANDLE) -> u32;

type FnFwpmTransactionAbort0 = unsafe extern "system" fn(engine_handle: HANDLE) -> u32;

type FnFwpmSubLayerAdd0 = unsafe extern "system" fn(
    engine_handle: HANDLE,
    sub_layer: *const FwpmSublayer0,
    sd: *const c_void,
) -> u32;

type FnFwpmFilterAdd0 = unsafe extern "system" fn(
    engine_handle: HANDLE,
    filter: *const FwpmFilter0,
    sd: *const c_void,
    id: *mut u64,
) -> u32;

type FnFwpmFilterDeleteById0 = unsafe extern "system" fn(engine_handle: HANDLE, id: u64) -> u32;

struct FwpApi {
    engine_open: FnFwpmEngineOpen0,
    engine_close: FnFwpmEngineClose0,
    txn_begin: FnFwpmTransactionBegin0,
    txn_commit: FnFwpmTransactionCommit0,
    txn_abort: FnFwpmTransactionAbort0,
    sublayer_add: FnFwpmSubLayerAdd0,
    filter_add: FnFwpmFilterAdd0,
    filter_delete_by_id: FnFwpmFilterDeleteById0,
}

/// # Safety
/// `module` must be a valid loaded DLL handle (`fwpuclnt.dll`). `T` must match
/// the exact `extern "system"` function signature of `symbol`.
unsafe fn resolve_proc<T: Copy>(module: HMODULE, symbol: &[u8]) -> Result<T> {
    debug_assert_eq!(symbol.last(), Some(&0));
    let proc = unsafe { GetProcAddress(module, symbol.as_ptr() as PCSTR) };
    let Some(func) = proc else {
        let name = std::str::from_utf8(&symbol[..symbol.len().saturating_sub(1)]).unwrap_or("?");
        bail!("fwpuclnt.dll missing export {name}");
    };
    // SAFETY: caller guarantees `T` is a matching extern "system" function pointer.
    Ok(unsafe { std::mem::transmute_copy(&func) })
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn prefix_to_v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn is_valid_wfp_network(net: Network) -> bool {
    static RESTRICTED_RANGES: LazyLock<Vec<Network>> = LazyLock::new(|| {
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
    let base = net.base();
    net.prefix() > 0
        && !base.is_loopback()
        && !base.is_unspecified()
        && !base.is_multicast()
        && !RESTRICTED_RANGES.iter().any(|r| net.overlaps(r))
}

fn check_wfp(rc: u32, op: &str) -> Result<()> {
    if rc == ERROR_SUCCESS {
        Ok(())
    } else {
        bail!("{op} failed: 0x{rc:08X}")
    }
}

/// Kernel-level WFP IP/CIDR blocker backed by a dynamic BFE session.
pub struct WfpBlocker {
    module: HMODULE,
    api: FwpApi,
    engine: HANDLE,
    /// Applied network -> `(inbound_filter_id, outbound_filter_id)`.
    applied: BTreeMap<Network, (u64, u64)>,
}

impl WfpBlocker {
    /// Dynamically loads `fwpuclnt.dll`, opens a dynamic WFP engine session,
    /// and registers the high-priority (`0xFFFF`) RustGuard sublayer.
    pub fn new() -> Result<Self> {
        let dll_name = to_wide_null("fwpuclnt.dll");
        // SAFETY: `dll_name` is a valid null-terminated UTF-16 string.
        let module = unsafe { LoadLibraryW(dll_name.as_ptr()) };
        if module.is_null() {
            let err = std::io::Error::last_os_error();
            return Err(anyhow!("LoadLibraryW(fwpuclnt.dll) failed: {err}"));
        }

        let api = match (|| unsafe {
            Ok::<FwpApi, anyhow::Error>(FwpApi {
                engine_open: resolve_proc(module, b"FwpmEngineOpen0\0")?,
                engine_close: resolve_proc(module, b"FwpmEngineClose0\0")?,
                txn_begin: resolve_proc(module, b"FwpmTransactionBegin0\0")?,
                txn_commit: resolve_proc(module, b"FwpmTransactionCommit0\0")?,
                txn_abort: resolve_proc(module, b"FwpmTransactionAbort0\0")?,
                sublayer_add: resolve_proc(module, b"FwpmSubLayerAdd0\0")?,
                filter_add: resolve_proc(module, b"FwpmFilterAdd0\0")?,
                filter_delete_by_id: resolve_proc(module, b"FwpmFilterDeleteById0\0")?,
            })
        })() {
            Ok(api) => api,
            Err(e) => {
                // SAFETY: `module` was returned by `LoadLibraryW` above.
                unsafe {
                    FreeLibrary(module);
                }
                return Err(e);
            }
        };

        let mut sess_name = to_wide_null("RustGuard WFP Session");
        let mut sess_desc = to_wide_null("Kernel-level IP/CIDR blocker");
        let session = FwpmSession0 {
            display_data: FwpmDisplayData0 {
                name: sess_name.as_mut_ptr(),
                description: sess_desc.as_mut_ptr(),
            },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };

        let mut engine: HANDLE = ptr::null_mut();
        // SAFETY: `session` and `engine` are valid pointers; strings stay alive during the call.
        let rc = unsafe {
            (api.engine_open)(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut engine,
            )
        };
        if rc != ERROR_SUCCESS || engine.is_null() {
            // SAFETY: `module` was returned by `LoadLibraryW` above.
            unsafe {
                FreeLibrary(module);
            }
            bail!("FwpmEngineOpen0 failed: 0x{rc:08X}");
        }

        let mut blocker = Self {
            module,
            api,
            engine,
            applied: BTreeMap::new(),
        };

        blocker.register_sublayer()?;
        Ok(blocker)
    }

    fn register_sublayer(&mut self) -> Result<()> {
        let mut name = to_wide_null("RustGuard Block Sublayer");
        let mut desc = to_wide_null("Independent WFP sublayer for RustGuard IP/CIDR blocks");
        let sublayer = FwpmSublayer0 {
            sub_layer_key: RUSTGUARD_SUBLAYER_KEY,
            display_data: FwpmDisplayData0 {
                name: name.as_mut_ptr(),
                description: desc.as_mut_ptr(),
            },
            weight: 0xFFFF,
            ..Default::default()
        };

        // SAFETY: `self.engine` is a live WFP handle; `sublayer` and its strings are valid.
        let rc = unsafe { (self.api.sublayer_add)(self.engine, &sublayer, ptr::null()) };
        if rc == ERROR_SUCCESS || rc == FWP_E_ALREADY_EXISTS {
            Ok(())
        } else {
            bail!("FwpmSubLayerAdd0 failed: 0x{rc:08X}")
        }
    }

    fn add_filter_for_layer(
        &self,
        layer: GUID,
        cond: &mut FwpmFilterCondition0,
        name: &mut [u16],
        desc: &mut [u16],
    ) -> Result<u64> {
        let filter = FwpmFilter0 {
            display_data: FwpmDisplayData0 {
                name: name.as_mut_ptr(),
                description: desc.as_mut_ptr(),
            },
            layer_key: layer,
            sub_layer_key: RUSTGUARD_SUBLAYER_KEY,
            weight: FwpValue0::default(), // FWP_EMPTY -> BFE auto-weights inside our 0xFFFF sublayer
            num_filter_conditions: 1,
            filter_condition: cond as *mut FwpmFilterCondition0,
            action: FwpmAction0 {
                type_: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut filter_id: u64 = 0;
        // SAFETY: `self.engine` is live; `filter`, `cond`, and strings stay valid for the call.
        let rc = unsafe { (self.api.filter_add)(self.engine, &filter, ptr::null(), &mut filter_id) };
        check_wfp(rc, "FwpmFilterAdd0")?;
        Ok(filter_id)
    }

    fn add_network_filters(&self, net: Network) -> Result<(u64, u64)> {
        let mut name = to_wide_null("RustGuard WFP Block");
        let mut desc = to_wide_null(&format!("Blocked by RustGuard: {net}"));

        match net.base() {
            IpAddr::V4(v4) => {
                let mut v4_cond = FwpV4AddrAndMask {
                    addr: u32::from(v4),
                    mask: prefix_to_v4_mask(net.prefix()),
                };
                let mut cond = FwpmFilterCondition0 {
                    field_key: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    match_type: FWP_MATCH_EQUAL,
                    condition_value: FwpConditionValue0 {
                        type_: FWP_V4_ADDR_MASK,
                        value: FwpConditionValue0Union {
                            v4_addr_mask: &mut v4_cond,
                        },
                    },
                };
                let in_id = self.add_filter_for_layer(
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    &mut cond,
                    &mut name,
                    &mut desc,
                )?;
                let out_id = self.add_filter_for_layer(
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    &mut cond,
                    &mut name,
                    &mut desc,
                )?;
                Ok((in_id, out_id))
            }
            IpAddr::V6(v6) => {
                let mut v6_cond = FwpV6AddrAndMask {
                    addr: v6.octets(),
                    prefix_length: net.prefix(),
                };
                let mut cond = FwpmFilterCondition0 {
                    field_key: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    match_type: FWP_MATCH_EQUAL,
                    condition_value: FwpConditionValue0 {
                        type_: FWP_V6_ADDR_MASK,
                        value: FwpConditionValue0Union {
                            v6_addr_mask: &mut v6_cond,
                        },
                    },
                };
                let in_id = self.add_filter_for_layer(
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                    &mut cond,
                    &mut name,
                    &mut desc,
                )?;
                let out_id = self.add_filter_for_layer(
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    &mut cond,
                    &mut name,
                    &mut desc,
                )?;
                Ok((in_id, out_id))
            }
        }
    }

    fn delete_filter(&self, id: u64) -> Result<()> {
        // SAFETY: `self.engine` is a live WFP handle.
        let rc = unsafe { (self.api.filter_delete_by_id)(self.engine, id) };
        if rc == ERROR_SUCCESS || rc == FWP_E_FILTER_NOT_FOUND {
            Ok(())
        } else {
            bail!("FwpmFilterDeleteById0({id}) failed: 0x{rc:08X}")
        }
    }

    /// Reconciles active WFP filters against `desired_ips` and `desired_nets`
    /// inside a single atomic WFP transaction.
    pub fn sync(
        &mut self,
        desired_ips: &BTreeSet<IpAddr>,
        desired_nets: &BTreeSet<Network>,
    ) -> Result<()> {
        let mut target = BTreeSet::new();
        for &ip in desired_ips {
            let net = Network::from_ip(ip);
            if is_valid_wfp_network(net) {
                target.insert(net);
            }
        }
        for &net in desired_nets {
            if is_valid_wfp_network(net) {
                target.insert(net);
            }
        }

        let to_add: Vec<Network> = target
            .iter()
            .copied()
            .filter(|net| !self.applied.contains_key(net))
            .collect();
        let to_remove: Vec<(Network, (u64, u64))> = self
            .applied
            .iter()
            .filter(|(net, _)| !target.contains(net))
            .map(|(&net, &ids)| (net, ids))
            .collect();

        if to_add.is_empty() && to_remove.is_empty() {
            return Ok(());
        }

        // SAFETY: `self.engine` is a live WFP handle.
        check_wfp(unsafe { (self.api.txn_begin)(self.engine, 0) }, "FwpmTransactionBegin0")?;

        let mut newly_added = Vec::with_capacity(to_add.len());
        let tx_res: Result<()> = (|| {
            for &net in &to_add {
                let ids = self.add_network_filters(net)?;
                newly_added.push((net, ids));
            }
            for &(_, (in_id, out_id)) in &to_remove {
                self.delete_filter(in_id)?;
                self.delete_filter(out_id)?;
            }
            Ok(())
        })();

        if let Err(err) = tx_res {
            // SAFETY: transaction was opened above; abort rolls back all changes.
            unsafe {
                let _ = (self.api.txn_abort)(self.engine);
            }
            return Err(err);
        }

        // SAFETY: transaction was opened above.
        if let Err(err) = check_wfp(
            unsafe { (self.api.txn_commit)(self.engine) },
            "FwpmTransactionCommit0",
        ) {
            unsafe {
                let _ = (self.api.txn_abort)(self.engine);
            }
            return Err(err);
        }

        for (net, _) in to_remove {
            self.applied.remove(&net);
        }
        for (net, ids) in newly_added {
            self.applied.insert(net, ids);
        }

        Ok(())
    }

    /// Removes all currently applied RustGuard WFP filters.
    #[allow(dead_code)]
    pub fn clear(&mut self) -> Result<()> {
        if self.applied.is_empty() {
            return Ok(());
        }
        // SAFETY: `self.engine` is a live WFP handle.
        check_wfp(unsafe { (self.api.txn_begin)(self.engine, 0) }, "FwpmTransactionBegin0")?;

        let tx_res: Result<()> = (|| {
            for &(in_id, out_id) in self.applied.values() {
                self.delete_filter(in_id)?;
                self.delete_filter(out_id)?;
            }
            Ok(())
        })();

        if let Err(err) = tx_res {
            unsafe {
                let _ = (self.api.txn_abort)(self.engine);
            }
            return Err(err);
        }

        if let Err(err) = check_wfp(
            unsafe { (self.api.txn_commit)(self.engine) },
            "FwpmTransactionCommit0",
        ) {
            unsafe {
                let _ = (self.api.txn_abort)(self.engine);
            }
            return Err(err);
        }

        self.applied.clear();
        Ok(())
    }

    pub fn contains(&self, network: Network) -> bool {
        self.applied.contains_key(&network)
    }

    /// Probe the dynamic handle even when the desired set has not changed.
    pub fn check_session(&self) -> Result<()> {
        // SAFETY: this service thread owns the handle. No filters are edited.
        unsafe {
            check_wfp(
                (self.api.txn_begin)(self.engine, 0),
                "FwpmTransactionBegin0",
            )?;
            check_wfp((self.api.txn_abort)(self.engine), "FwpmTransactionAbort0")
        }
    }

    /// Number of blocked IP/CIDR entries currently enforced in WFP.
    pub fn rule_count(&self) -> usize {
        self.applied.len()
    }
}

impl Drop for WfpBlocker {
    fn drop(&mut self) {
        if !self.engine.is_null() {
            // SAFETY: `self.engine` was opened by `FwpmEngineOpen0` and is owned by `self`.
            unsafe {
                let _ = (self.api.engine_close)(self.engine);
            }
            self.engine = ptr::null_mut();
        }
        if !self.module.is_null() {
            // SAFETY: `self.module` was loaded by `LoadLibraryW` and is owned by `self`.
            unsafe {
                FreeLibrary(self.module);
            }
            self.module = ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn wfp_c_struct_layouts_match_x86_64_abi() {
        assert_eq!(size_of::<GUID>(), 16);
        assert_eq!(size_of::<FwpByteBlob>(), 16);
        assert_eq!(offset_of!(FwpByteBlob, data), 8);

        assert_eq!(size_of::<FwpV4AddrAndMask>(), 8);
        assert_eq!(offset_of!(FwpV4AddrAndMask, mask), 4);

        assert_eq!(size_of::<FwpV6AddrAndMask>(), 17);
        assert_eq!(offset_of!(FwpV6AddrAndMask, prefix_length), 16);

        assert_eq!(size_of::<FwpValue0>(), 16);
        assert_eq!(offset_of!(FwpValue0, value), 8);

        assert_eq!(size_of::<FwpConditionValue0>(), 16);
        assert_eq!(offset_of!(FwpConditionValue0, value), 8);

        assert_eq!(size_of::<FwpmDisplayData0>(), 16);
        assert_eq!(offset_of!(FwpmDisplayData0, description), 8);

        assert_eq!(size_of::<FwpmSession0>(), 72);
        assert_eq!(offset_of!(FwpmSession0, display_data), 16);
        assert_eq!(offset_of!(FwpmSession0, flags), 32);
        assert_eq!(offset_of!(FwpmSession0, sid), 48);
        assert_eq!(offset_of!(FwpmSession0, kernel_mode), 64);

        assert_eq!(size_of::<FwpmSublayer0>(), 72);
        assert_eq!(offset_of!(FwpmSublayer0, display_data), 16);
        assert_eq!(offset_of!(FwpmSublayer0, flags), 32);
        assert_eq!(offset_of!(FwpmSublayer0, provider_key), 40);
        assert_eq!(offset_of!(FwpmSublayer0, provider_data), 48);
        assert_eq!(offset_of!(FwpmSublayer0, weight), 64);

        assert_eq!(size_of::<FwpmFilterCondition0>(), 40);
        assert_eq!(offset_of!(FwpmFilterCondition0, match_type), 16);
        assert_eq!(offset_of!(FwpmFilterCondition0, condition_value), 24);

        assert_eq!(size_of::<FwpmAction0>(), 20);
        assert_eq!(offset_of!(FwpmAction0, value), 4);

        assert_eq!(size_of::<FwpmFilter0>(), 200);
        assert_eq!(offset_of!(FwpmFilter0, display_data), 16);
        assert_eq!(offset_of!(FwpmFilter0, flags), 32);
        assert_eq!(offset_of!(FwpmFilter0, provider_key), 40);
        assert_eq!(offset_of!(FwpmFilter0, provider_data), 48);
        assert_eq!(offset_of!(FwpmFilter0, layer_key), 64);
        assert_eq!(offset_of!(FwpmFilter0, sub_layer_key), 80);
        assert_eq!(offset_of!(FwpmFilter0, weight), 96);
        assert_eq!(offset_of!(FwpmFilter0, num_filter_conditions), 112);
        assert_eq!(offset_of!(FwpmFilter0, filter_condition), 120);
        assert_eq!(offset_of!(FwpmFilter0, action), 128);
        assert_eq!(offset_of!(FwpmFilter0, context), 152);
        assert_eq!(offset_of!(FwpmFilter0, reserved), 168);
        assert_eq!(offset_of!(FwpmFilter0, filter_id), 176);
        assert_eq!(offset_of!(FwpmFilter0, effective_weight), 184);
    }

    #[test]
    fn prefix_to_v4_mask_values() {
        assert_eq!(prefix_to_v4_mask(32), 0xFFFF_FFFF);
        assert_eq!(prefix_to_v4_mask(24), 0xFFFF_FF00);
        assert_eq!(prefix_to_v4_mask(20), 0xFFFF_F000);
        assert_eq!(prefix_to_v4_mask(8), 0xFF00_0000);
        assert_eq!(prefix_to_v4_mask(0), 0);
    }

    #[test]
    fn valid_wfp_network_filters_restricted_ranges() {
        assert!(is_valid_wfp_network("203.0.113.10".parse().unwrap()));
        assert!(is_valid_wfp_network("198.51.100.0/24".parse().unwrap()));
        assert!(is_valid_wfp_network("2001:db8::1".parse().unwrap()));
        assert!(is_valid_wfp_network("2001:db8::/32".parse().unwrap()));

        assert!(!is_valid_wfp_network("0.0.0.0/0".parse().unwrap()));
        assert!(!is_valid_wfp_network("::/0".parse().unwrap()));
        assert!(!is_valid_wfp_network("127.0.0.1".parse().unwrap()));
        assert!(!is_valid_wfp_network("127.0.0.0/8".parse().unwrap()));
        assert!(!is_valid_wfp_network("0.0.0.0".parse().unwrap()));
        assert!(!is_valid_wfp_network("224.0.0.1".parse().unwrap()));
        assert!(!is_valid_wfp_network("::1".parse().unwrap()));
        assert!(!is_valid_wfp_network("::".parse().unwrap()));
        assert!(!is_valid_wfp_network("ff02::1".parse().unwrap()));
    }

    #[test]
    fn fwpuclnt_dynamic_load_and_open_smoke_test() {
        // Read-only smoke test: dynamically loads fwpuclnt.dll and attempts
        // to open/close a dynamic WFP session. Non-elevated runs gracefully
        // return ACCESS_DENIED (0x00000005) without panicking.
        match WfpBlocker::new() {
            Ok(mut blocker) => {
                assert_eq!(blocker.rule_count(), 0);
                // No-op sync with empty sets must succeed cleanly.
                blocker.sync(&BTreeSet::new(), &BTreeSet::new()).unwrap();
                drop(blocker);
            }
            Err(err) => {
                let msg = format!("{err:#}");
                assert!(
                    msg.contains("FwpmEngineOpen0") || msg.contains("FwpmSubLayerAdd0"),
                    "unexpected WFP smoke test error: {msg}"
                );
            }
        }
    }
}
