//! Bounded, disposable per-agent bases. Losing the cache only costs one full sync.
use crate::crypto;
use guard_core::sync_lists::{Delta, Snapshot};
use std::collections::BTreeSet;

const MAX_ENTRIES: usize = 250_000;
const MAX_AGENTS: usize = 512;

struct Base {
    id: i64,
    group: String,
    revision: u64,
    cursor: String,
    data: Snapshot,
}

#[derive(Default)]
pub(super) struct Cache {
    bases: std::collections::VecDeque<Base>,
    entries: usize,
}

fn len(s: &Snapshot) -> usize {
    s.allow.len() + s.deny.len() + s.deny_networks.len()
}

impl Cache {
    pub fn matches(&self, id: i64, group: &str, rev: u64, cursor: &str) -> bool {
        self.bases
            .iter()
            .any(|b| b.id == id && b.revision == rev && b.group == group && b.cursor == cursor)
    }

    /// Called only after committing the sync. Never derive removals from another
    /// agent's list (including a previous group or an unacknowledged response).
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
        if let Some(b) = &old {
            self.entries -= len(&b.data);
        }
        let count = len(&next);
        let delta = old
            .filter(|b| {
                b.revision == base_revision
                    && revision > base_revision
                    && b.group == group
                    && b.cursor == cursor
            })
            .map(|b| {
                let prev = b.data;
                let a: BTreeSet<_> = prev.allow.iter().cloned().collect();
                let z: BTreeSet<_> = next.allow.iter().cloned().collect();
                Delta {
                    base: b.cursor,
                    base_revision,
                    remove_allow: a.difference(&z).cloned().collect(),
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
                        allow: z.difference(&a).cloned().collect(),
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
            })
            .filter(|d| {
                // Large replacements are cheaper as snapshots. Keep the delta small
                // even if an old large list has just been emptied.
                let edits = len(&d.set) + d.remove_allow.len() + d.remove_deny.len();
                edits <= 16_000 && edits <= count.max(8)
            });
        if delta.is_none() {
            *full = Some(next.clone());
        }
        let new_cursor = crypto::random_hex(16);
        if count <= MAX_ENTRIES {
            while self.entries + count > MAX_ENTRIES || self.bases.len() >= MAX_AGENTS {
                if let Some(expired) = self.bases.pop_front() {
                    self.entries -= len(&expired.data);
                }
            }
            self.entries += count;
            self.bases.push_back(Base {
                id,
                group: group.to_owned(),
                revision,
                cursor: new_cursor.clone(),
                data: next,
            });
        }
        (new_cursor, delta)
    }
}
