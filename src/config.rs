use crate::{Network, Policy, Protocol, Rule};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Observe,
    Enforce,
    Cleanup,
}

#[allow(dead_code)]
pub fn default_toml() -> &'static str {
    include_str!("../guard.example.toml")
}

#[allow(dead_code)]
pub fn parse_mode(s: &str) -> Result<Mode, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "observe" => Ok(Mode::Observe),
        "enforce" => Ok(Mode::Enforce),
        "cleanup" => Ok(Mode::Cleanup),
        other => Err(format!(
            "invalid mode '{other}': expected observe, enforce, or cleanup"
        )),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(default)]
pub struct CentralConfig {
    pub enabled: bool,
    pub url: String,
    pub token: String,
    pub agent_name: Option<String>,
    pub sync_secs: u64,
    pub pull_settings: bool,
    pub pull_lists: bool,
    pub push_events: bool,
    pub share_bans: bool,
}

impl Default for CentralConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            token: String::new(),
            agent_name: None,
            sync_secs: 30,
            pull_settings: true,
            pull_lists: true,
            push_events: true,
            share_bans: false,
        }
    }
}

impl CentralConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(5..=3600).contains(&self.sync_secs) {
            return Err("central.sync_secs must be in 5..=3600".into());
        }
        if let Some(name) = &self.agent_name
            && (name.len() > 128 || name.bytes().any(|b| b < 0x20 || b == 0x7f))
        {
            return Err("central.agent_name must be at most 128 printable bytes".into());
        }
        if self.enabled {
            let url = self.url.trim();
            if url.len() > 512 {
                return Err("central.url must be at most 512 bytes".into());
            }
            if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err("central.url must not contain whitespace or control characters".into());
            }
            let rest = url
                .strip_prefix("https://")
                .or_else(|| url.strip_prefix("http://"))
                .ok_or_else(|| "central.url must start with http:// or https://".to_string())?;
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            if authority.is_empty() || authority.contains('@') {
                return Err("central.url must contain a valid host".into());
            }
            let (host, port_opt) = if let Some(bracketed) = authority.strip_prefix('[') {
                let (h, after) = bracketed
                    .split_once(']')
                    .ok_or_else(|| "central.url has unclosed IPv6 bracket".to_string())?;
                let port_opt = if after.is_empty() {
                    None
                } else if let Some(p) = after.strip_prefix(':') {
                    Some(p)
                } else {
                    return Err("central.url has invalid authority".into());
                };
                (h, port_opt)
            } else if let Some((h, p)) = authority.split_once(':') {
                (h, Some(p))
            } else {
                (authority, None)
            };
            if host.is_empty() {
                return Err("central.url must contain a non-empty host".into());
            }
            if let Some(p) = port_opt
                && p.parse::<u16>().is_err_and(|_| true)
            {
                return Err("central.url has invalid port".into());
            }
            if let Some(p) = port_opt
                && p.parse::<u16>() == Ok(0)
            {
                return Err("central.url port must be non-zero".into());
            }
            if self.token.trim().is_empty()
                || self.token.len() > 512
                || self.token.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(
                    "central.token must be non-empty, printable, and at most 512 bytes".into(),
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub firewall: Mode,
    pub policy: Policy,
    pub modules: BTreeMap<Protocol, Settings>,
    pub defaults: BTreeMap<Protocol, Settings>,
    pub overridden: BTreeSet<Protocol>,
    pub trusted: Vec<Network>,
    pub poll_secs: u64,
    pub retention_secs: u64,
    pub database: PathBuf,
    #[allow(dead_code)]
    pub central: CentralConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    #[serde(default)]
    firewall: Mode,
    database: String,
    poll_secs: u64,
    retention_secs: u64,
    #[serde(default)]
    trusted: Vec<String>,
    #[serde(default)]
    central: CentralConfig,
    protocols: BTreeMap<String, Module>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Module {
    enabled: bool,
    threshold: Option<u32>,
    window_secs: Option<u64>,
    ban_secs: Option<u64>,
    path: Option<String>,
    pattern: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, Deserialize)]
pub struct Settings {
    pub enabled: bool,
    pub threshold: u32,
    pub window: u64,
    pub duration: u64,
    pub path: Option<String>,
    pub pattern: Option<String>,
    pub revision: u64,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold: 3,
            window: 300,
            duration: 3600,
            path: None,
            pattern: None,
            revision: 0,
        }
    }
}
impl Settings {
    pub fn validate(&self, p: Protocol) -> Result<(), String> {
        use Protocol::*;
        Rule::new(self.threshold, self.window, self.duration).map_err(str::to_string)?;
        if let Some(path) = &self.path
            && (!std::path::Path::new(path).is_absolute()
                || path.starts_with(r"\\")
                || path.starts_with("//")
                || path.contains('\0')
                || path.len() > 1024)
        {
            return Err("Specify an absolute local log path".into());
        }
        if let Some(pattern) = &self.pattern {
            if pattern.len() > 1024 || self.path.is_none() {
                return Err("Pattern requires a log file and at most 1024 bytes".into());
            }
            let re = regex::RegexBuilder::new(pattern)
                .size_limit(1024 * 1024)
                .build()
                .map_err(|e| e.to_string())?;
            if !re.capture_names().flatten().any(|name| name == "ip") {
                return Err("Pattern requires a named ip group".into());
            }
        }
        if self.enabled {
            if self.path.is_none() && !matches!(p, Rdp | MsSql | MySql | OpenSsh | MsVpn) {
                return Err("Log path required".into());
            }
            if (p == WebForms || (matches!(p, Rdp | MsVpn) && self.path.is_some()))
                && self.pattern.is_none()
            {
                return Err("Provide a failure regex with (?P<ip>...)".into());
            }
        }
        Ok(())
    }
}
fn valid_filename(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    !stem.is_empty()
        && !name.ends_with('.')
        && name.len() <= 240
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && !matches!(stem.as_str(), "CON" | "NUL" | "PRN" | "AUX")
        && !["COM", "LPT"].iter().any(|prefix| {
            stem.strip_prefix(prefix)
                .is_some_and(|s| s.len() == 1 && s.as_bytes()[0].is_ascii_digit())
        })
}

impl Config {
    pub fn rebuild(&mut self) -> Result<(), String> {
        let mut policy = Policy::default();
        let (mut window, mut ban) = (0u64, 0u64);
        for (&p, s) in &self.modules {
            s.validate(p).map_err(|e| format!("{p:?}: {e}"))?;
            if s.enabled {
                policy.enable(
                    p,
                    Rule::new(s.threshold, s.window, s.duration).map_err(str::to_string)?,
                );
                window = window.max(s.window);
                ban = ban.max(s.duration);
            }
        }
        if self.retention_secs == 0
            || self.retention_secs > i64::MAX as u64
            || self.retention_secs < window.checked_add(ban).ok_or("duration overflow")?
        {
            return Err("retention_secs must cover the largest window plus ban duration".into());
        }
        self.central.validate()?;
        self.policy = policy;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn apply_general_overrides(
        &mut self,
        poll_secs: Option<u64>,
        retention_secs: Option<u64>,
    ) -> Result<(), String> {
        let mut candidate = self.clone();
        if let Some(p) = poll_secs {
            if !(1..=60).contains(&p) {
                return Err("poll_secs must be in 1..=60".into());
            }
            candidate.poll_secs = p;
        }
        if let Some(r) = retention_secs {
            candidate.retention_secs = r;
        }
        candidate.rebuild()?;
        *self = candidate;
        Ok(())
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let c: FileConfig = toml::from_str(text).map_err(|e| e.to_string())?;
        if !valid_filename(&c.database) {
            return Err("database must be a plain ASCII filename".into());
        }
        if !(1..=60).contains(&c.poll_secs) {
            return Err("poll_secs must be in 1..=60".into());
        }
        let trusted = c
            .trusted
            .iter()
            .map(|s| {
                s.parse::<Network>()
                    .map_err(|e| format!("trusted: {s}: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut modules: BTreeMap<_, _> = Protocol::ALL
            .into_iter()
            .map(|p| (p, Settings::default()))
            .collect();
        for (name, m) in c.protocols {
            let p = Protocol::ALL
                .into_iter()
                .find(|p| format!("{p:?}").to_ascii_lowercase() == name)
                .ok_or_else(|| format!("unknown protocol: {name}"))?;
            let mut s = Settings {
                enabled: m.enabled,
                path: m.path,
                pattern: m.pattern,
                ..Settings::default()
            };
            match (m.threshold, m.window_secs, m.ban_secs) {
                (None, None, None) if !s.enabled => {}
                (Some(n), Some(w), Some(b)) => {
                    s.threshold = n;
                    s.window = w;
                    s.duration = b;
                }
                _ => {
                    return Err(format!(
                        "{name}: specify threshold, window_secs and ban_secs together"
                    ));
                }
            }
            modules.insert(p, s);
        }
        let defaults = modules.clone();
        let mut cfg = Self {
            firewall: c.firewall,
            modules,
            defaults,
            overridden: BTreeSet::new(),
            policy: Policy::default(),
            trusted,
            poll_secs: c.poll_secs,
            retention_secs: c.retention_secs,
            database: c.database.into(),
            central: c.central,
        };
        cfg.rebuild()?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const EXAMPLE: &str = include_str!("../guard.example.toml");

    #[test]
    fn firewall_modes() {
        assert_eq!(Config::parse(EXAMPLE).unwrap().firewall, Mode::Observe);
        assert_eq!(
            Config::parse(&EXAMPLE.replace("observe", "enforce"))
                .unwrap()
                .firewall,
            Mode::Enforce
        );
        assert_eq!(
            Config::parse(&EXAMPLE.replace("observe", "cleanup"))
                .unwrap()
                .firewall,
            Mode::Cleanup
        );
        assert!(Config::parse(&EXAMPLE.replace("observe", "enabled")).is_err());
    }
    #[test]
    fn sample_and_boundaries() {
        let c = Config::parse(
            &EXAMPLE
                .replace("604800", "3900")
                .replace("[]", r#"["192.0.2.0/24","::1"]"#),
        )
        .unwrap();
        assert_eq!(c.policy.rule(Protocol::Rdp), Rule::new(3, 300, 3600).ok());
        assert_eq!(c.trusted.len(), 2);
        assert!(c.policy.rule(Protocol::OpenSsh).is_none());
    }

    #[test]
    fn rejects_invalid_settings() {
        for (from, to) in [
            ("604800", "3899"),
            ("threshold = 3", "threshold = 0"),
            ("poll_secs = 2", "poll_secs = 61"),
            ("poll_secs = 2", "poll_secs = 0"),
            ("[]", r#"["::1/129"]"#),
            ("?P<ip>", "?P<wrong>"),
            ("openssh", "typo"),
            ("threshold", "typo"),
            ("trusted", "typo"),
            ("rdp", "ftp"),
        ] {
            assert!(
                Config::parse(&EXAMPLE.replace(from, to)).is_err(),
                "{from} -> {to}"
            );
        }
    }

    #[test]
    fn all_example_modules_validate() {
        let c = Config::parse(&EXAMPLE.replace("false", "true")).unwrap();
        assert!(
            Protocol::ALL
                .into_iter()
                .all(|p| c.policy.rule(p).is_some())
        );
    }
    #[test]
    fn database_stays_local() {
        for name in [
            "",
            ".",
            "..",
            "../db",
            r"..\db",
            "C:db",
            "con.db",
            "LPT1",
            "db:stream",
            ":memory:",
            "db.",
        ] {
            assert!(!valid_filename(name), "{name}");
        }
    }

    #[test]
    fn defaults_and_helpers() {
        let cfg = Config::parse(default_toml()).unwrap();
        assert_eq!(cfg.defaults.len(), Protocol::ALL.len());
        assert!(cfg.defaults[&Protocol::Rdp].enabled);
        assert_eq!(cfg.defaults[&Protocol::Rdp].threshold, 3);
        assert!(!cfg.defaults[&Protocol::OpenSsh].enabled);
        assert_eq!(parse_mode("observe"), Ok(Mode::Observe));
        assert_eq!(parse_mode("ENFORCE"), Ok(Mode::Enforce));
        assert_eq!(parse_mode("  Cleanup "), Ok(Mode::Cleanup));
        assert!(parse_mode("unknown").is_err());
    }

    #[test]
    fn general_overrides_validation_and_atomicity() {
        let mut cfg = Config::parse(EXAMPLE).unwrap();
        let orig_poll = cfg.poll_secs;
        let orig_ret = cfg.retention_secs;

        // Invalid poll_secs boundaries leave config untouched
        assert!(cfg.apply_general_overrides(Some(0), None).is_err());
        assert!(cfg.apply_general_overrides(Some(61), None).is_err());
        assert_eq!(cfg.poll_secs, orig_poll);
        assert_eq!(cfg.retention_secs, orig_ret);

        // Valid poll_secs + invalid retention_secs must not partially mutate poll_secs
        assert!(cfg.apply_general_overrides(Some(10), Some(3899)).is_err());
        assert!(cfg.apply_general_overrides(Some(10), Some(0)).is_err());
        assert!(cfg.apply_general_overrides(Some(10), Some(u64::MAX)).is_err());
        assert_eq!(cfg.poll_secs, orig_poll);
        assert_eq!(cfg.retention_secs, orig_ret);

        // Valid boundaries succeed
        cfg.apply_general_overrides(Some(1), Some(3900)).unwrap();
        assert_eq!(cfg.poll_secs, 1);
        assert_eq!(cfg.retention_secs, 3900);

        cfg.apply_general_overrides(Some(60), None).unwrap();
        assert_eq!(cfg.poll_secs, 60);
        assert_eq!(cfg.retention_secs, 3900);

        cfg.apply_general_overrides(None, Some(86400)).unwrap();
        assert_eq!(cfg.poll_secs, 60);
        assert_eq!(cfg.retention_secs, 86400);
    }

    #[test]
    fn central_config_defaults_toml_and_validation() {
        let base = Config::parse(EXAMPLE).unwrap();
        assert_eq!(base.central, CentralConfig::default());
        assert!(!base.central.enabled);
        assert_eq!(base.central.sync_secs, 30);
        assert!(base.central.pull_settings);
        assert!(base.central.pull_lists);
        assert!(base.central.push_events);
        assert!(!base.central.share_bans);

        // Partial [central] section inherits defaults
        let with_central = format!(
            "{EXAMPLE}\n[central]\nenabled = true\nurl = \"https://central.example.local:8443\"\ntoken = \"agent-secret-token\"\n"
        );
        let parsed = Config::parse(&with_central).unwrap();
        assert!(parsed.central.enabled);
        assert_eq!(parsed.central.url, "https://central.example.local:8443");
        assert_eq!(parsed.central.token, "agent-secret-token");
        assert_eq!(parsed.central.agent_name, None);
        assert_eq!(parsed.central.sync_secs, 30);
        assert!(parsed.central.pull_settings);
        assert!(parsed.central.pull_lists);
        assert!(parsed.central.push_events);
        assert!(!parsed.central.share_bans);

        // IPv6 host URL and sync_secs boundaries
        let mut ok_cfg = CentralConfig {
            enabled: true,
            url: "http://[2001:db8::10]:8080/api".into(),
            token: "tok".into(),
            agent_name: Some("srv-win2008r2".into()),
            sync_secs: 5,
            ..CentralConfig::default()
        };
        assert!(ok_cfg.validate().is_ok());
        ok_cfg.sync_secs = 3600;
        assert!(ok_cfg.validate().is_ok());

        // sync_secs out of bounds (even when disabled)
        let mut bad_sync = CentralConfig {
            sync_secs: 4,
            ..CentralConfig::default()
        };
        assert!(bad_sync.validate().is_err());
        bad_sync.sync_secs = 3601;
        assert!(bad_sync.validate().is_err());

        // Invalid URLs when enabled
        for bad_url in [
            "",
            "ftp://central.example.local",
            "https://",
            "https:///path",
            "http://:8080",
            "http://[]:8080",
            "http://host:0",
            "http://host:99999",
            "https://user@host",
            "https://host name",
            &format!("https://example.com/{}", "a".repeat(500)),
        ] {
            let c = CentralConfig {
                enabled: true,
                url: bad_url.into(),
                token: "valid-token".into(),
                ..CentralConfig::default()
            };
            assert!(c.validate().is_err(), "expected error for url={bad_url}");
        }

        // Invalid tokens when enabled
        for bad_tok in ["", "   ", "bad\ntoken", &"x".repeat(513)] {
            let c = CentralConfig {
                enabled: true,
                url: "https://central.example.local".into(),
                token: bad_tok.into(),
                ..CentralConfig::default()
            };
            assert!(c.validate().is_err(), "expected error for token");
        }
    }
}
