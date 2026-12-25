//! An immutable group snapshot with a small, private overlay per agent.
//! Cursors are random, bound to the authenticated agent, group and revision.
use crate::crypto;
use guard_core::sync_lists::{Continuation, Delta, Page, Snapshot};
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::sync::Arc;

const MAX_ENTRIES: usize = 250_000;
const MAX_AGENTS: usize = 512;
// An IP/CIDR and a u64 expiry serialize to well below 96 bytes. The cap
// also leaves room for profiles, diagnostics and the authenticated envelope.
const PAGE_ENTRIES: usize = 8192;

struct Base {
    id: i64,
    group: String,
    revision: u64,
    cursor: String,
    common: Arc<Snapshot>,
    private: Option<Delta>,
}
impl Base {
    fn snapshot(&self) -> Snapshot {
        let mut s = (*self.common).clone();
        if let Some(d) = &self.private {
            let removed: BTreeSet<_> = d.remove_allow.iter().collect();
            s.allow.retain(|a| !removed.contains(a));
            s.allow.extend(d.set.allow.iter().cloned());
            s.allow.sort();
            for a in &d.remove_deny {
                s.deny.remove(a);
                s.deny_networks.remove(a);
            }
            s.deny.extend(d.set.deny.clone());
            s.deny_networks.extend(d.set.deny_networks.clone());
        }
        s
    }
}
fn diff(prev: &Snapshot, next: &Snapshot, key: String, rev: u64) -> Delta {
    let old: BTreeSet<_> = prev.allow.iter().cloned().collect();
    let new: BTreeSet<_> = next.allow.iter().cloned().collect();
    Delta {
        base: key,
        base_revision: rev,
        remove_allow: old.difference(&new).cloned().collect(),
        remove_deny: prev
            .deny
            .keys()
            .filter(|k| !next.deny.contains_key(*k))
            .chain(
                prev.deny_networks
                    .keys()
                    .filter(|k| !next.deny_networks.contains_key(*k)),
            )
            .cloned()
            .collect(),
        set: Snapshot {
            allow: new.difference(&old).cloned().collect(),
            deny: next
                .deny
                .iter()
                .filter(|(k, v)| prev.deny.get(*k) != Some(*v))
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
            deny_networks: next
                .deny_networks
                .iter()
                .filter(|(k, v)| prev.deny_networks.get(*k) != Some(*v))
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
        },
    }
}
fn edits(d: &Delta) -> usize {
    d.set.count() + d.remove_allow.len() + d.remove_deny.len()
}

#[derive(Default)]
pub(super) struct Cache {
    bases: VecDeque<Base>,
}

pub fn page(s: &Snapshot, offset: usize) -> Option<Page> {
    let total = s.count();
    if total <= PAGE_ENTRIES || offset >= total || !offset.is_multiple_of(PAGE_ENTRIES) {
        return None;
    }
    let mut items = Snapshot::default();
    let end = (offset + PAGE_ENTRIES).min(total);
    let slice = |start: usize, len: usize| {
        let first = offset.saturating_sub(start).min(len);
        (
            first,
            end.saturating_sub(start).min(len).saturating_sub(first),
        )
    };
    let (a, n) = slice(0, s.allow.len());
    items.allow.extend_from_slice(&s.allow[a..a + n]);
    let (a, n) = slice(s.allow.len(), s.deny.len());
    items
        .deny
        .extend(s.deny.iter().skip(a).take(n).map(|(k, v)| (k.clone(), *v)));
    let (a, n) = slice(s.allow.len() + s.deny.len(), s.deny_networks.len());
    items.deny_networks.extend(
        s.deny_networks
            .iter()
            .skip(a)
            .take(n)
            .map(|(k, v)| (k.clone(), *v)),
    );
    Some(Page {
        offset,
        total,
        items,
    })
}

impl Cache {
    fn size(&self) -> usize {
        let mut seen = HashSet::new();
        self.bases
            .iter()
            .map(|b| {
                let shared = if seen.insert(Arc::as_ptr(&b.common)) {
                    b.common.count()
                } else {
                    0
                };
                shared + b.private.as_ref().map_or(0, edits)
            })
            .sum()
    }
    fn find(&self, id: i64, group: &str, rev: u64, cursor: &str) -> Option<&Base> {
        self.bases
            .iter()
            .find(|b| b.id == id && b.revision == rev && b.group == group && b.cursor == cursor)
    }
    pub fn matches(&self, id: i64, group: &str, rev: u64, cursor: &str) -> bool {
        self.find(id, group, rev, cursor).is_some()
    }
    pub fn resume(&self, id: i64, group: &str, rev: u64, request: &Continuation) -> Option<Page> {
        if request.revision != rev || request.offset == 0 {
            return None;
        }
        let b = self.find(id, group, rev, &request.key)?;
        if b.private.is_none() {
            page(&b.common, request.offset)
        } else {
            page(&b.snapshot(), request.offset)
        }
    }
    pub fn prepare(
        &mut self,
        id: i64,
        group: &str,
        revision: u64,
        base_revision: u64,
        cursor: &str,
        full: &mut Option<Snapshot>,
    ) -> (String, Option<Delta>) {
        let Some(next) = full.take() else {
            return (cursor.to_owned(), None);
        };
        let old = self
            .bases
            .iter()
            .position(|b| b.id == id)
            .and_then(|i| self.bases.remove(i));
        let delta = old
            .filter(|b| {
                b.revision == base_revision
                    && revision > base_revision
                    && b.group == group
                    && b.cursor == cursor
            })
            .map(|b| diff(&b.snapshot(), &next, b.cursor, base_revision))
            .filter(|d| edits(d) <= PAGE_ENTRIES && edits(d) <= next.count().max(8));
        if delta.is_none() {
            *full = Some(next.clone());
        }
        let key = crypto::random_hex(16);
        let shared = self
            .bases
            .iter()
            .find(|b| b.group == group && b.revision == revision)
            .map(|b| Arc::clone(&b.common));
        let (common, private) = match shared {
            Some(data) if *data == next => (data, None),
            Some(data) => {
                let overlay = diff(&data, &next, String::new(), revision);
                if edits(&overlay) < next.count().max(1) {
                    (data, Some(overlay))
                } else {
                    (Arc::new(next), None)
                }
            }
            None => (Arc::new(next), None),
        };
        self.bases.push_back(Base {
            id,
            group: group.to_owned(),
            revision,
            cursor: key.clone(),
            common,
            private,
        });
        while self.bases.len() > 1 && (self.bases.len() > MAX_AGENTS || self.size() > MAX_ENTRIES) {
            self.bases.pop_front();
        }
        (key, delta)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(n: usize) -> Snapshot {
        Snapshot {
            deny: (0..n)
                .map(|i| (format!("198.18.{}.{}", i / 254, i % 254 + 1), Some(1234)))
                .collect(),
            ..Default::default()
        }
    }
    #[test]
    fn forty_recipients_share_bases_without_leaking_own_exclusions() {
        let mut c = Cache::default();
        let common = sample(6897);
        let mut keys = Vec::new();
        for i in 1..=40 {
            let mut individual = common.clone();
            let k = format!("198.18.0.{i}");
            individual.deny.remove(&k);
            let (key, _) = c.prepare(i, "a", 1, 0, "", &mut Some(individual));
            keys.push(key);
        }
        assert!(c.size() < 7100);
        for (i, key) in keys.iter().enumerate() {
            let id = (i + 1) as i64;
            let base = c.find(id, "a", 1, key).unwrap().snapshot();
            assert_eq!(base.count(), 6896);
            assert!(!base.deny.contains_key(&format!("198.18.0.{id}")));
            assert!(!c.matches(id, "b", 1, key));
        }
    }
    #[test]
    fn snapshot_pages_are_bounded_and_authenticated() {
        let mut c = Cache::default();
        let mut full = Some(sample(90000));
        let (key, _) = c.prepare(1, "a", 3, 0, "", &mut full);
        let mut n = page(full.as_ref().unwrap(), 0).unwrap().items.count();
        while n < 90000 {
            let q = Continuation {
                key: key.clone(),
                revision: 3,
                offset: n,
            };
            assert!(c.resume(2, "a", 3, &q).is_none());
            assert!(c.resume(1, "b", 3, &q).is_none());
            assert!(c.resume(1, "a", 4, &q).is_none());
            let p = c.resume(1, "a", 3, &q).unwrap();
            assert!(serde_json::to_vec(&p).unwrap().len() < 1024 * 1024);
            n += p.items.count();
        }
        assert_eq!(n, 90000);
    }
}
