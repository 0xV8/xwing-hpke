//! Replay store trait and the in-memory implementation.

use crate::error::{ErrorCode, Result, ensure};
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};

/// Remembers request ids until their time-to-live runs out.
///
/// Normative semantics (identical for every implementation, for example Redis `SET NX EX`):
/// an id stored at time `t` with `ttl_secs` is live while `now < t + ttl_secs`. The server
/// passes `ttl_secs = 2 * window + 1`: a request is valid at server times `[ts - w, ts + w]`,
/// so an id first seen at `ts - w` must stay live through `ts + w = (ts - w) + 2w`, and the `+ 1`
/// keeps the `window = 0` case from accepting a same-second replay.
pub trait ReplayStore: Send + Sync {
    /// Records `id` if it is not live. Returns `Ok(true)` if the id was new (or its earlier
    /// entry had expired) and `Ok(false)` if it is a replay. Returns `replay_store_full` when
    /// the store is at capacity even after purging expired entries.
    fn check_and_store(&self, id: &[u8; 16], ttl_secs: u64, now: u64) -> Result<bool>;
}

/// Default capacity of [`MemoryReplayStore`].
pub const DEFAULT_CAPACITY: usize = 100_000;

#[derive(Debug, Default)]
struct Entries {
    /// id to expiry; the id is live while `now < expiry`.
    live: HashMap<[u8; 16], u64>,
    /// `(expiry, id)` in insertion order. With a constant ttl the expiries are monotonic, so
    /// purging pops from the front in O(1) amortised time.
    order: VecDeque<(u64, [u8; 16])>,
}

impl Entries {
    /// Drops every expired entry, wherever it sits in the queue. Needed only when the clock
    /// went backwards or ttls differ, which breaks the monotonic order the front purge relies on.
    fn sweep(&mut self, now: u64) {
        self.live.retain(|_, expiry| now < *expiry);
        let live = &self.live;
        self.order
            .retain(|(expiry, id)| live.get(id) == Some(expiry));
    }

    fn purge(&mut self, now: u64) {
        while let Some(&(expiry, id)) = self.order.front().filter(|(expiry, _)| *expiry <= now) {
            self.order.pop_front();
            // an id stored again after it expired has a newer entry further back
            if self.live.get(&id) == Some(&expiry) {
                self.live.remove(&id);
            }
        }
    }
}

/// Process-local replay store.
#[derive(Debug)]
pub struct MemoryReplayStore {
    capacity: usize,
    entries: Mutex<Entries>,
}

impl MemoryReplayStore {
    /// A store holding at most `capacity` request ids.
    pub fn new(capacity: usize) -> Self {
        MemoryReplayStore {
            capacity,
            entries: Mutex::new(Entries::default()),
        }
    }
}

impl Default for MemoryReplayStore {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

impl ReplayStore for MemoryReplayStore {
    fn check_and_store(&self, id: &[u8; 16], ttl_secs: u64, now: u64) -> Result<bool> {
        let mut e = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        e.purge(now);
        if e.live.get(id).is_some_and(|expiry| now < *expiry) {
            return Ok(false);
        }
        if !e.live.contains_key(id) && e.live.len() >= self.capacity {
            // still full after the cheap front purge: one full sweep before giving up
            e.sweep(now);
        }
        ensure(
            e.live.contains_key(id) || e.live.len() < self.capacity,
            ErrorCode::ReplayStoreFull,
        )?;
        let expiry = now.saturating_add(ttl_secs);
        e.live.insert(*id, expiry);
        e.order.push_back((expiry, *id));
        Ok(true)
    }
}
