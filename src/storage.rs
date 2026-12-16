//! Durable per-protocol cursors and atomic failure journal.
use crate::Protocol;
use rusqlite::{Connection, Error, Result, TransactionBehavior, params, types::Type};
use std::{net::IpAddr, path::Path};

pub struct Store(pub(crate) Connection);
type Recovered = (u64, IpAddr, Protocol, Option<u64>);

// Persist stable names independently of enum order and Debug output.
pub fn label(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Rdp => "rdp",
        Protocol::Ftp => "ftp",
        Protocol::Http => "http",
        Protocol::Imap => "imap",
        Protocol::Pop3 => "pop3",
        Protocol::Smtp => "smtp",
        Protocol::MySql => "mysql",
        Protocol::MsSql => "mssql",
        Protocol::Sip => "sip",
        Protocol::OpenSsh => "openssh",
        Protocol::WebForms => "webforms",
        Protocol::RdWebAccess => "rdweb",
        Protocol::MsVpn => "msvpn",
    }
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             BEGIN IMMEDIATE;
             CREATE TABLE IF NOT EXISTS failures (
                seq INTEGER PRIMARY KEY,
                record INTEGER NOT NULL CHECK(record >= 0),
                at INTEGER NOT NULL CHECK(at >= 0),
                ip TEXT NOT NULL,
                protocol TEXT NOT NULL, decision TEXT NOT NULL, until_at INTEGER
             ) STRICT;
             CREATE INDEX IF NOT EXISTS failures_time ON failures(at);
             CREATE TABLE IF NOT EXISTS reset_log(ip TEXT PRIMARY KEY, through_seq INTEGER NOT NULL) STRICT;
             CREATE TRIGGER IF NOT EXISTS forget_reset AFTER DELETE ON failures
             BEGIN DELETE FROM reset_log WHERE ip=OLD.ip AND through_seq=OLD.seq; END;
             CREATE TABLE IF NOT EXISTS checkpoint (
                id INTEGER PRIMARY KEY CHECK(id=1),
                last_record INTEGER CHECK(last_record >= 0)
             ) STRICT;

             INSERT OR IGNORE INTO checkpoint(id) VALUES(1);
             CREATE TABLE IF NOT EXISTS sources(
                protocol TEXT PRIMARY KEY, source TEXT NOT NULL DEFAULT '', pos INTEGER,
                header TEXT, CHECK(pos IS NULL OR pos>=0)
             ) STRICT;
             INSERT OR IGNORE INTO sources(protocol,source,pos) SELECT 'rdp','event',last_record FROM checkpoint WHERE id=1;
             CREATE TABLE IF NOT EXISTS overrides(
                protocol TEXT PRIMARY KEY, settings TEXT NOT NULL
             ) STRICT;
             CREATE TABLE IF NOT EXISTS counter_reset(protocol TEXT PRIMARY KEY, through_seq INTEGER NOT NULL) STRICT;
             CREATE TRIGGER IF NOT EXISTS forget_module_reset AFTER DELETE ON failures
             BEGIN DELETE FROM counter_reset WHERE protocol=OLD.protocol AND through_seq=OLD.seq; END;
             UPDATE checkpoint SET last_record=NULL;
             COMMIT;",
        )?;
        Ok(Self(db))
    }

    pub fn cursor(&self) -> Result<Option<u64>> {
        self.cursor_for(Protocol::Rdp)
    }
    pub fn cursor_for(&self, p: Protocol) -> Result<Option<u64>> {
        self.0.query_row(
            "SELECT (SELECT pos FROM sources WHERE protocol=?1)",
            [label(p)],
            |r| r.get(0),
        )
    }
    pub fn checkpoint_for(&self, p: Protocol, pos: u64) -> Result<()> {
        self.0.execute(
            "INSERT INTO sources(protocol,pos) VALUES(?1,?2)
        ON CONFLICT(protocol) DO UPDATE SET pos=excluded.pos",
            params![label(p), pos],
        )?;
        Ok(())
    }
    #[cfg(test)]
    pub fn checkpoint(&self, record: u64) -> Result<()> {
        self.checkpoint_for(Protocol::Rdp, record)
    }
    #[cfg(test)]
    fn append(&mut self, record: u64, at: u64, ip: IpAddr, protocol: Protocol) -> Result<bool> {
        self.record(record, at, ip, protocol, crate::Decision::Counted(1))
    }

    /// False for a replay of the acknowledged prefix, even after pruning.
    pub fn record(
        &mut self,
        record: u64,
        at: u64,
        ip: IpAddr,
        protocol: Protocol,
        decision: crate::Decision,
    ) -> Result<bool> {
        use crate::Decision::*;
        let (action, until) = match decision {
            Counted(_) => ("counted", None),
            BlockUntil(t) => ("would_block", Some(t)),
            AlreadyBlocked => ("already_blocked", None),
            Exempt => ("exempt", None),
            Disabled => ("disabled", None),
        };
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "INSERT INTO sources(protocol,pos) VALUES(?1,?2)
             ON CONFLICT(protocol) DO UPDATE SET pos=excluded.pos
             WHERE sources.pos IS NULL OR sources.pos<excluded.pos",
            params![label(protocol), record],
        )?;
        if changed == 0 {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO failures(record, at, ip, protocol,decision,until_at) VALUES(?1, ?2, ?3, ?4,?5,?6)",
            params![record, at, ip.to_string(), label(protocol),action,until],
        )?;
        tx.commit()?;
        Ok(true)
    }

    #[cfg(test)]
    pub fn history(&self, since: u64) -> Result<Vec<(u64, IpAddr, Protocol)>> {
        Ok(self
            .recover(since)?
            .into_iter()
            .map(|(at, ip, p, _)| (at, ip, p))
            .collect())
    }

    pub fn recover(&self, since: u64) -> Result<Vec<Recovered>> {
        let mut stmt = self.0.prepare(
            "SELECT at, ip, protocol, until_at FROM failures WHERE at >= ?1
              AND (decision='would_block' OR NOT EXISTS (SELECT 1 FROM counter_reset c WHERE c.protocol=failures.protocol AND c.through_seq>=failures.seq)) AND NOT EXISTS (SELECT 1 FROM reset_log r WHERE r.ip=failures.ip AND r.through_seq>=failures.seq) AND decision IN ('counted','would_block') ORDER BY seq",
        )?;
        stmt.query_map([since], |row| {
            let ip = row
                .get::<_, String>(1)?
                .parse::<IpAddr>()
                .map_err(|e| Error::FromSqlConversionFailure(1, Type::Text, Box::new(e)))?;
            let name: String = row.get(2)?;
            let protocol = Protocol::ALL
                .into_iter()
                .find(|&p| label(p) == name)
                .ok_or_else(|| {
                    Error::FromSqlConversionFailure(2, Type::Text, "unknown protocol".into())
                })?;
            Ok((row.get(0)?, ip, protocol, row.get(3)?))
        })?
        .collect()
    }

    pub fn prune(&mut self, before: u64) -> Result<()> {
        self.0
            .execute("DELETE FROM failures WHERE at < ?1", [before])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durable_checkpoint_and_retention() -> Result<()> {
        let path = std::env::temp_dir().join(format!(
            "guard-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ip = "2001:db8::1".parse().unwrap();
        let mut db = Store::open(&path)?;
        assert_eq!(db.cursor()?, None);

        db.checkpoint(0)?;
        assert_eq!(db.cursor()?, Some(0));

        assert!(db.append(4, 10, ip, Protocol::OpenSsh)?);
        assert!(db.append(6, 11, ip, Protocol::Rdp)?);
        assert!(!db.append(6, 12, ip, Protocol::Rdp)?);
        drop(db);
        let mut db = Store::open(&path)?;
        assert_eq!(db.cursor()?, Some(6));

        assert_eq!(db.history(11)?, vec![(11, ip, Protocol::Rdp)]);
        db.prune(11)?;
        assert_eq!(db.history(0)?, db.history(11)?);
        db.prune(12)?;
        assert!(!db.append(4, 13, ip, Protocol::Rdp)?);
        assert!(db.history(0)?.is_empty());
        assert_eq!(db.cursor()?, Some(6));
        drop(db);
        std::fs::remove_file(path).unwrap();
        Ok(())
    }

    #[test]
    fn failed_insert_rolls_back_checkpoint_and_preserves_order() -> Result<()> {
        let mut db = Store::open(Path::new(":memory:"))?;
        let ip = "192.0.2.1".parse().unwrap();
        assert!(db.append(1, u64::MAX, ip, Protocol::Rdp).is_err());
        assert_eq!(db.cursor()?, None);
        let mut expected = Vec::new();
        for (i, p) in Protocol::ALL.into_iter().enumerate() {
            assert!(db.append(i as u64, 42, ip, p)?);
            expected.push((42, ip, p));
        }
        assert_eq!(db.history(0)?, expected);
        Ok(())
    }
}
