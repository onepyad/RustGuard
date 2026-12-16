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
        let mut policy = Policy::default();
        let mut window = 0;
        let mut ban = 0;
        for (name, m) in c.protocols {
            let protocol = Protocol::ALL
                .into_iter()
                .find(|p| format!("{p:?}").to_ascii_lowercase() == name)
                .ok_or_else(|| format!("unknown protocol: {name}"))?;
            if m.enabled && protocol != Protocol::Rdp {
                return Err(format!("no collector available for {name}"));
            }
            let rule = match (m.threshold, m.window_secs, m.ban_secs) {
                (None, None, None) if !m.enabled => continue,
                (Some(n), Some(w), Some(b)) => {
                    Rule::new(n, w, b).map_err(|e| format!("{name}: {e}"))?
                }
                _ => {
                    return Err(format!(
                        "{name}: specify threshold, window_secs and ban_secs together"
                    ));
                }
            };
            if m.enabled {
                window = window.max(rule.window_secs());
                ban = ban.max(rule.ban_secs());
                policy.enable(protocol, rule);
            }
        }
        if c.retention_secs > i64::MAX as u64
            || c.retention_secs == 0
            || c.retention_secs < window.checked_add(ban).ok_or("duration overflow")?
        {
            return Err(
                "retention_secs must be positive and cover the window plus ban duration".into(),
            );
        }
        Ok(Self {
            firewall: c.firewall,
            policy,
            trusted,
            poll_secs: c.poll_secs,
            retention_secs: c.retention_secs,
            database: c.database.into(),
        })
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
            ("false", "true"),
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
