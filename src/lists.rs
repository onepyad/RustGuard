use crate::storage::Store;
use anyhow::{Result, ensure};
use guard_core::{Network, normalize};
use rusqlite::params;
use std::{collections::BTreeMap, net::IpAddr};

/// Keep both sets intact when overlapping. The policy layer gives allow precedence.
#[derive(Default, Debug, Clone)]
pub struct Lists {
    pub allow: Vec<Network>,
    pub deny: BTreeMap<IpAddr, Option<u64>>,
}

fn network(value: &str) -> Result<Network> {
    value.parse().map_err(anyhow::Error::msg)
}

fn host(value: &str) -> Result<IpAddr> {
    let ip = normalize(value.parse()?);
    ensure!(
        !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast(),
        "invalid deny address: {ip}"
    );
    Ok(ip)
}

impl Store {
    pub fn init_lists(&self) -> Result<()> {
        self.0.execute_batch(
            "CREATE TABLE IF NOT EXISTS address_lists (
                allow INTEGER NOT NULL CHECK(allow IN (0,1)),
                address TEXT NOT NULL,
                expires INTEGER CHECK(expires IS NULL OR (expires > 0 AND allow=0)),
                PRIMARY KEY(allow,address)
             ) STRICT;
             CREATE INDEX IF NOT EXISTS address_expiry ON address_lists(expires)
             WHERE expires IS NOT NULL;",
        )?;
        Ok(())
    }

    /// Expiry is an exclusive Unix timestamp. Re-adding updates the deadline.
    pub fn change(&self, allow: bool, add: bool, value: &str, until: Option<u64>) -> Result<()> {
        ensure!(
            until.is_none() || (!allow && add),
            "only deny add supports expiry"
        );
        let address = if allow {
            network(value)?.to_string()
        } else {
            host(value)?.to_string()
        };
        if add {
            self.0.execute(
                "INSERT INTO address_lists(allow,address,expires) VALUES(?1,?2,?3)
                 ON CONFLICT(allow,address) DO UPDATE SET expires=excluded.expires",
                params![allow, address, until],
            )?;
        } else {
            self.0.execute(
                "DELETE FROM address_lists WHERE allow=?1 AND address=?2",
                params![allow, address],
            )?;
        }
        Ok(())
    }

    pub fn lists(&self, now: u64) -> Result<Lists> {
        self.0
            .execute("DELETE FROM address_lists WHERE expires<=?1", [now])?;
        let mut stmt = self
            .0
            .prepare("SELECT allow,address,expires FROM address_lists ORDER BY allow,address")?;
        let mut rows = stmt.query([])?;
        let mut lists = Lists::default();
        while let Some(row) = rows.next()? {
            let value: String = row.get(1)?;
            if row.get::<_, bool>(0)? {
                lists.allow.push(network(&value)?);
            } else {
                lists.deny.insert(host(&value)?, row.get(2)?);
            }
        }
        Ok(lists)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn canonical_keys_and_expiry() -> Result<()> {
        let db = Store::open(Path::new(":memory:"))?;
        db.init_lists()?;
        db.change(true, true, "192.0.2.9/24", None)?;
        db.change(true, true, "::ffff:192.0.2.1/120", None)?;
        db.change(false, true, "::ffff:192.0.2.3", None)?;
        db.change(false, true, "192.0.2.3", Some(80))?;
        db.change(false, true, "2001:db8::4", None)?;
        db.init_lists()?;
        let saved = db.lists(79)?;
        assert_eq!(saved.allow, [network("192.0.2.0/24")?]);
        assert_eq!(saved.deny.len(), 2);
        assert_eq!(saved.deny[&host("192.0.2.3")?], Some(80));
        assert_eq!(db.lists(80)?.deny.len(), 1);
        db.change(true, false, "192.0.2.0/24", None)?;
        db.change(false, false, "2001:db8::4", None)?;
        assert!(db.lists(79)?.deny.is_empty());
        assert!(db.lists(80)?.allow.is_empty());
        Ok(())
    }

    #[test]
    fn invalid_changes_are_rejected() -> Result<()> {
        let db = Store::open(Path::new(":memory:"))?;
        db.init_lists()?;
        for invalid in [
            "::1",
            "::",
            "127.1.1.1",
            "::ffff:127.0.0.1",
            "224.0.0.1",
            "ff02::1",
            "0.0.0.0/0",
            "example.org",
        ] {
            assert!(db.change(false, true, invalid, None).is_err());
        }
        assert!(db.change(true, true, "::1", Some(10)).is_err());
        assert!(db.change(false, true, "192.0.2.4", Some(0)).is_err());
        assert!(db.lists(1)?.deny.is_empty());
        Ok(())
    }
}
