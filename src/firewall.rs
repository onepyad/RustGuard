//! Windows Firewall COM adapter using classic `ole32.dll` / `oleaut32.dll` APIs
//! via `windows-sys` (no `combase.dll` or WinRT dependencies, compatible with
//! Windows 7 / Windows Server 2008 R2 through Windows 11 / Server 2025).
use anyhow::{Result, anyhow, bail, ensure};
use guard_core::Firewall;
use std::{
    collections::BTreeSet,
    ffi::c_void,
    marker::PhantomData,
    net::IpAddr,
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
            Variant::{VARIANT, VT_DISPATCH, VT_UNKNOWN, VariantClear, VariantInit},
        },
    },
    core::{BSTR, GUID, HRESULT, IUnknown_Vtbl},
};

const PREFIX: &str = "GuardObserver.Inbound.v1.";
const OWNER: &str = "GuardObserver managed rule 91e26ab3-f331-4710-a92d-331558a366fb";

// Windows Firewall COM CLSIDs / IIDs.
const CLSID_NET_FW_POLICY2: GUID = GUID::from_u128(0xe2b3c97f_6ae1_41ac_817a_f6f92166d7dd);
const IID_NET_FW_POLICY2: GUID = GUID::from_u128(0x98325047_c671_4174_8d81_defcd3f03186);
const CLSID_NET_FW_RULE: GUID = GUID::from_u128(0x2c5bc43e_3369_4c33_ab0c_be9469677af4);
const IID_NET_FW_RULE: GUID = GUID::from_u128(0xaf230d27_baba_4e42_aced_f524f22cfce2);
const IID_ENUM_VARIANT: GUID = GUID::from_u128(0x00020404_0000_0000_c000_000000000046);

const NET_FW_ACTION_BLOCK: i32 = 0;
const NET_FW_IP_PROTOCOL_ANY: i32 = 256;
const NET_FW_PROFILE2_ALL: i32 = 0x7fff_ffff;
const NET_FW_RULE_DIR_IN: i32 = 1;
const HRESULT_FILE_NOT_FOUND: HRESULT = 0x8007_0002u32 as HRESULT;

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
    _get_firewall_enabled: usize,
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
    _get_interface_types: usize,
    _put_interface_types: usize,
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

fn name(ip: IpAddr) -> String {
    format!("{PREFIX}{ip}")
}

fn identify(value: &str) -> Option<IpAddr> {
    let ip = value.strip_prefix(PREFIX)?.parse().ok()?;
    (name(ip) == value).then_some(ip)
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
    rules: ComPtr<INetFwRulesVtbl>,
    _apartment: Apartment,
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
                rules,
                _apartment: apartment,
            })
        }
    }

    pub fn inventory(&self) -> Result<BTreeSet<IpAddr>> {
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
            let mut ips = BTreeSet::new();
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
                if let Some(ip) = identify(&rule_bstr(&rule, |v| v.get_name, "get_Name")?) {
                    verify(&rule, ip)?;
                    ensure!(ips.insert(ip), "ambiguous rule name for {ip}");
                }
            }
            Ok(ips)
        }
    }

    fn present(&self, ip: IpAddr) -> Result<bool> {
        let canonical = BStr::from_str(&name(ip))?;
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
        verify(&rule, ip)?;
        Ok(true)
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

fn verify(rule: &ComPtr<INetFwRuleVtbl>, ip: IpAddr) -> Result<()> {
    ensure!(
        rule_bstr(rule, |v| v.get_name, "INetFwRule::get_Name")? == name(ip)
            && rule_bstr(rule, |v| v.get_description, "INetFwRule::get_Description")? == OWNER
            && rule_i32(rule, |v| v.get_profiles, "INetFwRule::get_Profiles")?
                == NET_FW_PROFILE2_ALL
            && rule_i32(rule, |v| v.get_direction, "INetFwRule::get_Direction")?
                == NET_FW_RULE_DIR_IN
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

impl Firewall for WindowsFirewall {
    type Error = anyhow::Error;
    fn block(&mut self, ip: IpAddr) -> Result<()> {
        ensure!(
            !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_unspecified()
                && guard_core::normalize(ip) == ip,
            "invalid firewall source"
        );
        if self.present(ip)? {
            return Ok(());
        }
        let rule_name = BStr::from_str(&name(ip))?;
        let rule_desc = BStr::from_str(OWNER)?;
        let rule_remote = BStr::from_str(&ip.to_string())?;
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
                (rule.vtbl().put_direction)(rule.as_raw(), NET_FW_RULE_DIR_IN),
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

    fn unblock(&mut self, ip: IpAddr) -> Result<()> {
        if self.present(ip)? {
            let canonical = BStr::from_str(&name(ip))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn canonical_ownership() {
        for addr in ["192.0.2.1", "2001:db8::1"] {
            let ip = addr.parse().unwrap();
            assert_eq!(identify(&name(ip)), Some(ip));
            assert_eq!(identify(addr), None);
            assert_eq!(identify(&format!("{} duplicate", name(ip))), None);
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
    }
}
