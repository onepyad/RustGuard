//! Local CSV lookups. Individual IP addresses never leave the server for enrichment.
use std::{fs, net::IpAddr, path::Path};

#[derive(Default)]
pub struct Countries {
    v4: Vec<(u32, u32, [u8; 2])>,
    v6: Vec<(u128, u128, [u8; 2])>,
}

impl Countries {
    pub fn load(dir: &Path) -> Self {
        let mut db = Self::default();
        for name in ["user-country-ipv4.csv", "user-country-ipv6.csv"] {
            if let Ok(csv) = fs::read_to_string(dir.join(name)) {
                db.ingest(&csv);
            }
        }
        db
    }

    fn ingest(&mut self, csv: &str) {
        for line in csv.lines() {
            let mut fields = line.trim().split(',');
            let (Some(a), Some(b), Some(cc)) = (fields.next(), fields.next(), fields.next()) else {
                continue;
            };
            let Ok(code) = <[u8; 2]>::try_from(cc.as_bytes()) else { continue };
            if !code.iter().all(u8::is_ascii_uppercase) || code == *b"ZZ" {
                continue;
            }
            match (a.parse(), b.parse()) {
                (Ok(IpAddr::V4(lo)), Ok(IpAddr::V4(hi))) if lo <= hi => {
                    self.v4.push((lo.into(), hi.into(), code));
                }
                (Ok(IpAddr::V6(lo)), Ok(IpAddr::V6(hi))) if lo <= hi => {
                    self.v6.push((lo.into(), hi.into(), code));
                }
                _ => {}
            }
        }
        self.v4.sort_unstable_by_key(|r| r.0);
        self.v6.sort_unstable_by_key(|r| r.0);
    }

    pub fn lookup(&self, address: &str) -> Option<&str> {
        fn find<T: Ord>(rows: &[(T, T, [u8; 2])], ip: T) -> Option<&str> {
            let idx = rows.partition_point(|r| r.0 <= ip).checked_sub(1)?;
            let (_, hi, code) = &rows[idx];
            if &ip > hi { return None; }
            std::str::from_utf8(code).ok()
        }
        match guard_core::normalize(address.parse().ok()?) {
            IpAddr::V4(ip) => find(&self.v4, u32::from(ip)),
            IpAddr::V6(ip) => find(&self.v6, u128::from(ip)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_ranges_and_gaps() {
        let mut db = Countries::default();
        db.ingest("192.0.2.1,192.0.2.3,FR\n2001:db8::1,2001:db8::9,DE\ninvalid");
        assert_eq!(db.lookup("192.0.2.3"), Some("FR"));
        assert_eq!(db.lookup("::ffff:192.0.2.1"), Some("FR"));
        assert_eq!(db.lookup("192.0.2.4"), None);
        assert_eq!(db.lookup("2001:db8::2"), Some("DE"));
        assert_eq!(db.lookup("2001:db8::10"), None);
        assert_eq!(db.lookup("192.0.2.0/24"), None);
    }
}
