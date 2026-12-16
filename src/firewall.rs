use anyhow::{Result, ensure};
use guard_core::Firewall;
use std::{collections::BTreeSet, marker::PhantomData, net::IpAddr, rc::Rc};
use windows::{
    Win32::{
        Foundation::VARIANT_TRUE,
        NetworkManagement::WindowsFirewall::*,
        System::{Com::*, Ole::IEnumVARIANT, Variant::VARIANT},
    },
    core::{BSTR, IUnknown, Interface},
};

const PREFIX: &str = "GuardObserver.Inbound.v1.";
const OWNER: &str = "GuardObserver managed rule 91e26ab3-f331-4710-a92d-331558a366fb";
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
    rules: INetFwRules,
    _apartment: Apartment,
}
impl WindowsFirewall {
    pub fn new() -> Result<Self> {
        // SAFETY: MTA initialization on the worker thread, no reserved argument.
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
            let apartment = Apartment(PhantomData);
            let policy: INetFwPolicy2 =
                CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?;
            Ok(Self {
                rules: policy.Rules()?,
                _apartment: apartment,
            })
        }
    }
    pub fn inventory(&self) -> Result<BTreeSet<IpAddr>> {
        // SAFETY: all COM calls stay on the owning thread. The VARIANT is initialized,
        // scoped to this iteration and released after the typed interface is acquired.
        unsafe {
            let it: IEnumVARIANT = self.rules._NewEnum()?.cast()?;
            let mut ips = BTreeSet::new();
            loop {
                let mut value = VARIANT::default();
                let mut fetched = 0;
                it.Next(std::slice::from_mut(&mut value), &mut fetched)
                    .ok()?;
                if fetched == 0 {
                    break;
                }
                let rule: INetFwRule = match IDispatch::try_from(&value) {
                    Ok(d) => d.cast()?,
                    Err(_) => IUnknown::try_from(&value)?.cast()?,
                };
                if let Some(ip) = identify(&rule.Name()?.to_string()) {
                    verify(&rule, ip)?;
                    ensure!(ips.insert(ip), "ambiguous rule name for {ip}");
                }
            }
            Ok(ips)
        }
    }

    fn present(&self, ip: IpAddr) -> Result<bool> {
        // SAFETY: the name is a temporary BSTR whose lifetime covers Item.
        match unsafe { self.rules.Item(&BSTR::from(name(ip))) } {
            Ok(rule) => {
                verify(&rule, ip)?;
                Ok(true)
            }
            Err(e) if e.code() == windows::core::HRESULT::from_win32(2) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

fn exact(remote: &str, ip: IpAddr) -> bool {
    let (addr, bits) = remote.split_once('/').unwrap_or((remote, ""));
    let valid = match ip {
        IpAddr::V4(_) => matches!(bits, "32" | "255.255.255.255"),
        IpAddr::V6(_) => bits == "128",
    };
    (!remote.contains('/') || valid) && addr.parse::<IpAddr>() == Ok(ip)
}

fn verify(rule: &INetFwRule, ip: IpAddr) -> Result<()> {
    // SAFETY: read properties of a live, typed COM interface.
    unsafe {
        ensure!(
            rule.Name()? == name(ip).as_str()
                && rule.Description()? == OWNER
                && rule.Profiles()? == NET_FW_PROFILE2_ALL.0
                && rule.Direction()? == NET_FW_RULE_DIR_IN
                && rule.Action()? == NET_FW_ACTION_BLOCK
                && rule.Protocol()? == NET_FW_IP_PROTOCOL_ANY.0
                && rule.Enabled()? == VARIANT_TRUE
                && exact(&rule.RemoteAddresses()?.to_string(), ip),
            "refusing foreign or modified rule for {ip}"
        );
    }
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
        // SAFETY: initialize a new detached rule entirely before publishing it.
        unsafe {
            let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
            rule.SetName(&BSTR::from(name(ip)))?;
            rule.SetDescription(&BSTR::from(OWNER))?;
            rule.SetDirection(NET_FW_RULE_DIR_IN)?;
            rule.SetProtocol(NET_FW_IP_PROTOCOL_ANY.0)?;
            rule.SetRemoteAddresses(&BSTR::from(ip.to_string()))?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
            rule.SetAction(NET_FW_ACTION_BLOCK)?;
            rule.SetEnabled(VARIANT_TRUE)?;
            self.rules.Add(&rule)?;
        }
        Ok(())
    }
    fn unblock(&mut self, ip: IpAddr) -> Result<()> {
        if self.present(ip)? {
            // SAFETY: only remove a verified managed rule using its canonical name.
            unsafe {
                self.rules.Remove(&BSTR::from(name(ip)))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
