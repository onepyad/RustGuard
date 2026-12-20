use std::collections::BTreeMap;

/// Independent monitoring modules in dashboard order.
#[derive(Copy, Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub enum Protocol {
    Rdp,
    Ftp,
    Http,
    Imap,
    Pop3,
    Smtp,
    MySql,
    MsSql,
    Sip,
    OpenSsh,
    WebForms,
    RdWebAccess,
    MsVpn,
    Smb,
}

impl Protocol {
    pub const ALL: [Self; 14] = [
        Self::Rdp,
        Self::Ftp,
        Self::Http,
        Self::Imap,
        Self::Pop3,
        Self::Smtp,
        Self::MySql,
        Self::MsSql,
        Self::Sip,
        Self::OpenSsh,
        Self::WebForms,
        Self::RdWebAccess,
        Self::MsVpn,
        Self::Smb,
    ];
}

/// A threshold of failed logins within a sliding window and the resulting ban duration.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Rule {
    threshold: u32,
    window_secs: u64,
    ban_secs: u64,
}

impl Rule {
    /// Returns an error if any parameter is zero.
    pub fn new(threshold: u32, window_secs: u64, ban_secs: u64) -> Result<Self, &'static str> {
        if threshold == 0 {
            return Err("threshold must be positive");
        }
        if window_secs == 0 {
            return Err("window_secs must be positive");
        }
        if ban_secs == 0 {
            return Err("ban_secs must be positive");
        }
        Ok(Self {
            threshold,
            window_secs,
            ban_secs,
        })
    }

    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    pub fn window_secs(&self) -> u64 {
        self.window_secs
    }

    pub fn ban_secs(&self) -> u64 {
        self.ban_secs
    }
}

/// By default all modules are disabled. Each enabled module has exactly one rule.
#[derive(Clone, Debug, Default)]
pub struct Policy {
    rules: BTreeMap<Protocol, Rule>,
}

impl Policy {
    /// Enable a module or replace its current rule.
    pub fn enable(&mut self, protocol: Protocol, rule: Rule) {
        self.rules.insert(protocol, rule);
    }

    pub fn disable(&mut self, protocol: Protocol) {
        self.rules.remove(&protocol);
    }

    pub fn rule(&self, protocol: Protocol) -> Option<Rule> {
        self.rules.get(&protocol).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_zero_parameters() {
        assert!(Rule::new(0, 60, 300).is_err());
        assert!(Rule::new(1, 0, 300).is_err());
        assert!(Rule::new(1, 60, 0).is_err());
        let rule = Rule::new(1, 60, 300).unwrap();
        assert_eq!(rule.threshold(), 1);
        assert_eq!(rule.window_secs(), 60);
        assert_eq!(rule.ban_secs(), 300);
    }

    #[test]
    fn modules_are_independent_and_disabled_by_default() {
        let mut policy = Policy::default();
        let first = Rule::new(3, 60, 300).unwrap();
        let second = Rule::new(4, 120, 600).unwrap();
        for protocol in Protocol::ALL {
            assert_eq!(policy.rule(protocol), None);
            policy.enable(protocol, first);
        }
        policy.enable(Protocol::Rdp, second);
        assert_eq!(policy.rule(Protocol::Rdp), Some(second));
        policy.disable(Protocol::Rdp);
        assert_eq!(policy.rule(Protocol::Rdp), None);
        assert_eq!(policy.rule(Protocol::OpenSsh), Some(first));
    }
}
