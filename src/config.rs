use crate::{Network, Policy, Protocol, Rule};
use serde::Deserialize;
use std::{collections::BTreeMap, path::PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Observe,
    Enforce,
    Cleanup,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub firewall: Mode,
    pub policy: Policy,
    pub modules: BTreeMap<Protocol, Settings>,
    pub trusted: Vec<Network>,
    pub poll_secs: u64,
    pub retention_secs: u64,
    pub database: PathBuf,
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
        self.policy = policy;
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
        let mut cfg = Self {
            firewall: c.firewall,
            modules,
            policy: Policy::default(),
            trusted,
            poll_secs: c.poll_secs,
            retention_secs: c.retention_secs,
            database: c.database.into(),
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
}
