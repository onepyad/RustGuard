//! One independent durable stream per protocol. Source failures are isolated
//! from database errors: the latter must stop the worker before enforcement.
use crate::{
    Monitor, Protocol, Store,
    config::{Config, Settings},
    events::{self, Event},
    log_web,
    storage::label,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek, SeekFrom},
};

impl Config {
    pub fn overlays(&mut self, db: &Store) -> Result<()> {
        for p in Protocol::ALL {
            if let Some(raw) =
                db.0.query_row(
                    "SELECT settings FROM overrides WHERE protocol=?1",
                    [label(p)],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
            {
                self.modules.insert(p, serde_json::from_str(&raw)?);
            }
        }
        self.rebuild().map_err(anyhow::Error::msg)
    }
}

pub struct Sources {
    pub config: Config,
    errors: BTreeMap<Protocol, String>,
    patterns: BTreeMap<Protocol, regex::Regex>,
}
impl Sources {
    pub fn new(cfg: &Config) -> Result<Self> {
        let mut s = Self {
            config: cfg.clone(),
            errors: BTreeMap::new(),
            patterns: BTreeMap::new(),
        };
        for (&p, setting) in &cfg.modules {
            if let Some(expr) = &setting.pattern {
                s.patterns.insert(p, regex::Regex::new(expr)?);
            }
        }
        Ok(s)
    }
    pub fn status(&self) -> Value {
        Value::Array(
            Protocol::ALL
                .into_iter()
                .map(|p| {
                    let mut item = json!(self.config.modules[&p]);
                    item["module"] = json!(format!("{p:?}"));
                    item["available"] = json!(true);
                    item["error"] = json!(self.errors.get(&p));
                    item["running"] = json!(
                        self.config.modules[&p].enabled
                            && !self.errors.contains_key(&p)
                            && self.config.firewall != crate::config::Mode::Cleanup
                    );
                    item
                })
                .collect(),
        )
    }

    pub fn configure(
        &mut self,
        m: &mut Monitor,
        index: usize,
        mut setting: Settings,
    ) -> Result<Value> {
        let &p = Protocol::ALL.get(index).context("Unknown protocol")?;
        let old = &self.config.modules[&p];
        ensure!(
            old.revision == setting.revision,
            "Настройки уже изменены. Обновите окно."
        );
        setting.revision = old.revision.checked_add(1).context("revision overflow")?;
        let mut cfg = self.config.clone();
        cfg.modules.insert(p, setting.clone());
        cfg.rebuild().map_err(anyhow::Error::msg)?;
        let mut next = Self::new(&cfg)?;
        next.errors = self.errors.clone();
        next.errors.remove(&p);
        let tx = m.db.0.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO overrides(protocol,settings) VALUES(?1,?2)",
            params![label(p), serde_json::to_string(&setting)?],
        )?;
        tx.execute("INSERT OR REPLACE INTO counter_reset(protocol,through_seq) SELECT protocol,MAX(seq) FROM failures WHERE protocol=?1 GROUP BY protocol",[label(p)])?;
        if old.path != setting.path || old.enabled != setting.enabled {
            tx.execute("DELETE FROM sources WHERE protocol=?1", [label(p)])?;
        }
        tx.commit()?;
        m.engine.configure(p, cfg.policy.rule(p));
        *self = next;
        Ok(json!({"saved":true,"revision":setting.revision}))
    }

    pub fn poll(&mut self, m: &mut Monitor, now: u64, rescan: bool) -> Result<bool> {
        let mut backlog = false;
        for p in Protocol::ALL {
            let s = &self.config.modules[&p];
            if !s.enabled {
                continue;
            }
            let key = label(p);
            let previous =
                m.db.0
                    .query_row(
                        "SELECT source,pos,header FROM sources WHERE protocol=?1",
                        [key],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, Option<u64>>(1)?,
                                r.get::<_, Option<String>>(2)?,
                            ))
                        },
                    )
                    .optional()?;
            let result = if let Some(path) = s.path.as_deref() {
                file_batch(p, path, self.patterns.get(&p), previous.as_ref(), now)
            } else {
                event_batch(p, previous.as_ref(), rescan)
            };
            let batch = match result {
                Err(e) => {
                    self.errors.insert(p, format!("{e:#}"));
                    continue;
                }
                Ok(b) => b,
            };
            self.errors.remove(&p);
            if batch.reset {
                m.db.0.execute("INSERT OR REPLACE INTO sources(protocol,source,pos,header) VALUES(?1,?2,?3,?4)",params![key,batch.source,batch.start,batch.header])?;
            }
            backlog |= batch.more;
            for entry in batch.items {
                match entry {
                    Item::Header(pos, fields) => {
                        m.db.0.execute(
                            "UPDATE sources SET header=?2,pos=?3 WHERE protocol=?1",
                            params![key, fields, pos],
                        )?;
                    }
                    Item::Failure(ev) => {
                        m.receive(p, ev, now)?;
                    }
                }
            }
            if batch.end > batch.start && m.db.cursor_for(p)? != Some(batch.end) {
                m.db.checkpoint_for(p, batch.end)?;
            }
        }
        Ok(backlog)
    }
}

type Saved = (String, Option<u64>, Option<String>);
enum Item {
    Failure(Event),
    Header(u64, String),
}
#[derive(Default)]
struct Batch {
    source: String,
    reset: bool,
    start: u64,
    end: u64,
    header: Option<String>,
    items: Vec<Item>,
    more: bool,
}
#[cfg(windows)]
fn event_batch(p: Protocol, prev: Option<&Saved>, rescan: bool) -> Result<Batch> {
    let pos = prev.filter(|r| r.0 == "event").and_then(|r| r.1);
    let mut b = Batch {
        source: "event".into(),
        start: pos.unwrap_or_default(),
        ..Batch::default()
    };
    if pos.is_none() || rescan {
        let latest = events::poll_module(p, None, 1)
            .map_err(anyhow::Error::msg)?
            .first()
            .map_or(0, |e| e.record);
        if pos.is_none() {
            b.reset = true;
            b.start = latest;
            return Ok(b);
        }
        if latest < b.start {
            b.reset = true;
            b.start = 0;
        }
    }
    let events = events::poll_module(p, Some(b.start), 256).map_err(anyhow::Error::msg)?;
    b.more = events.len() == 256;
    for e in events {
        b.end = e.record;
        if e.ip.is_some() {
            b.items.push(Item::Failure(e));
        }
    }
    Ok(b)
}
#[cfg(not(windows))]
fn event_batch(_: Protocol, _: Option<&Saved>, _: bool) -> Result<Batch> {
    anyhow::bail!("Windows required")
}

#[cfg(windows)]
fn identity(f: &File) -> Result<String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut i = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: f remains open throughout the synchronous metadata query.
    if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut i) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(format!(
        "{}:{}:{}",
        i.dwVolumeSerialNumber, i.nFileIndexHigh, i.nFileIndexLow
    ))
}
#[cfg(unix)]
fn identity(f: &File) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    Ok(f.metadata()?.ino().to_string())
}

fn decode(data: &[u8], utf16: bool) -> String {
    if utf16 {
        String::from_utf16_lossy(
            &data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes([p[0], p[1]]))
                .collect::<Vec<_>>(),
        )
    } else {
        String::from_utf8_lossy(data).into_owned()
    }
}

fn file_batch(
    p: Protocol,
    path: &str,
    pattern: Option<&regex::Regex>,
    prev: Option<&Saved>,
    now: u64,
) -> Result<Batch> {
    // IIS uses UTC names by default. Keep the template as the logical stream ID.
    let date = time::OffsetDateTime::from_unix_timestamp(now.try_into()?)?.date();
    let stamp = format!(
        "{:04}{:02}{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    );
    let resolved = path
        .replace("{yyyyMMdd}", &stamp)
        .replace("{yyMMdd}", &stamp[2..]);
    let mut f = File::open(&resolved).context("Cannot open local log")?;
    let meta = f.metadata()?;
    ensure!(meta.is_file(), "Not a regular file");
    let len = meta.len();
    let source = format!("file:{path}:{resolved}:{}", identity(&f)?);
    let mut bom = [0; 2];
    let utf16 = f.read(&mut bom)? == 2 && bom == [255, 254];
    let step = if utf16 { 2 } else { 1 };
    let same = prev.filter(|s| s.0 == source && s.1.is_some_and(|n| n <= len));
    let baseline = prev.is_none_or(|s| !s.0.starts_with(&format!("file:{path}:")));
    let mut b = Batch {
        source,
        reset: same.is_none(),
        start: same.and_then(|s| s.1).unwrap_or_default(),
        header: same.and_then(|s| s.2.clone()),
        ..Batch::default()
    };
    if baseline {
        f.rewind()?;
        let mut prefix = vec![0; len.min(65536) as usize];
        f.read_exact(&mut prefix)?;
        b.header = decode(&prefix, utf16)
            .trim_start_matches('\u{feff}')
            .lines()
            .rfind(|l| l.starts_with("#Fields:"))
            .map(String::from);
        b.start = len - len % step as u64;
        return Ok(b);
    }
    f.seek(SeekFrom::Start(b.start))?;
    let mut buf = vec![0; (len - b.start).min(512 * 1024) as usize];
    f.read_exact(&mut buf)?;
    let mut parser = log_web::Parser::default();
    if let Some(header) = &b.header {
        parser.parse(p, header, None);
    }
    let mut from = 0;
    for (n, chunk) in buf.chunks_exact(step).enumerate() {
        if chunk[0] != 10 || (utf16 && chunk[1] != 0) {
            continue;
        }
        let to = (n + 1) * step;
        let line = decode(&buf[from..to], utf16);
        let line = line
            .trim_end_matches(['\n', '\r'])
            .trim_start_matches('\u{feff}');
        from = to;
        b.end = b.start + to as u64;
        if line.starts_with("#Fields:") {
            parser.parse(p, line, None);
            b.items.push(Item::Header(b.end, line.to_owned()));
        } else if let Some(ip) = parser.parse(p, line, pattern).or_else(|| {
            if pattern.is_none() {
                events::log_failure(p, line)
            } else {
                None
            }
        }) {
            b.items.push(Item::Failure(Event {
                at: now,
                ip: Some(ip),
                record: b.end,
            }));
        }
        if b.items.len() >= 256 {
            break;
        }
    }
    ensure!(
        from > 0 || buf.len() < 512 * 1024,
        "Log line exceeds 512 KiB"
    );
    b.more = from < buf.len() && (b.items.len() >= 256 || buf.len() == 512 * 1024)
        || b.start + (buf.len() as u64) < len;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::OpenOptions,
        io::Write,
        path::{Path, PathBuf},
    };
    struct Temp(PathBuf);
    impl Temp {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "rustguard-{}-{tag}-{}.log",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            Self(path)
        }
        fn append(&self, bytes: &[u8]) {
            OpenOptions::new()
                .append(true)
                .open(&self.0)
                .unwrap()
                .write_all(bytes)
                .unwrap();
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    fn setup() -> Result<(Config, Monitor, Sources)> {
        let cfg = crate::load(Path::new("guard.example.toml"))?;
        let m = Monitor::restore(Store::open(Path::new(":memory:"))?, cfg.clone(), 10)?;
        let s = Sources::new(&cfg)?;
        Ok((cfg, m, s))
    }
    fn rule(file: &Temp, pattern: bool) -> Settings {
        Settings {
            enabled: true,
            threshold: 2,
            path: Some(file.0.display().to_string()),
            pattern: pattern.then(|| r"^FAIL (?P<ip>\S+)$".into()),
            ..Settings::default()
        }
    }

    #[test]
    fn thirteen_streams_partial_records_restart_and_isolation() -> Result<()> {
        let (mut original, mut m, mut sources) = setup()?;
        let records = [
            "FAIL 192.0.2.1",
            "[FTP Session 8 192.0.2.2 u] 530 Login or password incorrect.",
            r#"192.0.2.3 - u [test] "GET /secure HTTP/1.1" 401 0"#,
            "imap-login: Disconnected (auth failed): user=<u>, rip=192.0.2.4, lip=::1",
            "pop3-login: Disconnected (auth failed): user=<u>, rip=192.0.2.5, lip=::1",
            "postfix/smtpd[1]: warning: unknown[192.0.2.6]: SASL LOGIN authentication failed",
            "Access denied for user 'test'@'192.0.2.7' (using password: YES)",
            "Logon Login failed for user 'test'. [CLIENT: 192.0.2.8]",
            r#"SecurityEvent="InvalidPassword",Service="SIP",RemoteAddress="IPV4/UDP/192.0.2.9/5060""#,
            "sshd: Failed password for test from 192.0.2.10 port 50000 ssh2",
            "FAIL 192.0.2.11",
            "401 192.0.2.12 /RDWeb/login 1",
            "FAIL 192.0.2.13",
        ];
        let files: Vec<_> = (0..13).map(|i| Temp::new(&i.to_string())).collect();
        for (i, f) in files.iter().enumerate() {
            let header = if i == 11 {
                "#Fields: sc-status c-ip cs-uri-stem sc-substatus\n"
            } else {
                "old ignored\n"
            };
            std::fs::write(&f.0, header)?;
            sources.configure(&mut m, i, rule(f, matches!(i, 0 | 10 | 12)))?;
        }
        assert!(sources.configure(&mut m, 0, rule(&files[0], true)).is_err());
        assert!(!sources.poll(&mut m, 20, false)?);
        for (f, line) in files.iter().zip(records) {
            f.append(line.as_bytes());
        }
        sources.poll(&mut m, 21, false)?;
        assert!(m.db.history(0)?.is_empty());
        for f in &files {
            f.append(b"\r\n");
        }
        sources.poll(&mut m, 22, false)?;
        let rows = m.db.history(0)?;
        assert_eq!(rows.len(), 13, "{rows:?}");
        for (i, (_, ip, p)) in rows.into_iter().enumerate() {
            assert_eq!(p, Protocol::ALL[i]);
            assert_eq!(ip.to_string(), format!("192.0.2.{}", i + 1));
        }
        original.overlays(&m.db)?;
        let mut sources = Sources::new(&original)?;
        let mut m = Monitor::restore(m.db, original, 23)?;
        sources.poll(&mut m, 23, false)?;
        assert_eq!(m.db.history(0)?.len(), 13);
        std::fs::remove_file(&files[0].0)?;
        for (f, line) in files.iter().zip(records).skip(1) {
            f.append(format!("{line}\n").as_bytes());
        }
        sources.poll(&mut m, 24, false)?;
        assert!(sources.status()[0]["error"].is_string());
        assert_eq!(m.engine.blocked().len(), 12);
        Ok(())
    }

    #[test]
    fn utf16_log_rename_and_truncation() -> Result<()> {
        let (_, mut m, mut src) = setup()?;
        let f = Temp::new("utf16");
        let encode = |s: &str| {
            s.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        };
        std::fs::write(&f.0, [255, 254])?;
        src.configure(&mut m, 0, rule(&f, true))?;
        src.poll(&mut m, 50, false)?;
        f.append(&encode("FAIL 192.0.2.1\r\n"));
        src.poll(&mut m, 51, false)?;
        std::fs::write(&f.0, "FAIL 192.0.2.2\n")?;
        src.poll(&mut m, 52, false)?;
        let old = Temp::new("rotated");
        std::fs::rename(&f.0, &old.0)?;
        std::fs::write(&f.0, "unrelated data\nFAIL 192.0.2.3\n")?;
        src.poll(&mut m, 53, false)?;
        assert_eq!(m.db.history(0)?.len(), 3);
        Ok(())
    }
}
