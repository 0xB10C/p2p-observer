//! The address book and the pick.
//!
//! Everything here is synchronous and takes an explicit `now`, so the whole
//! thing can be driven from tests with a fake clock. The only state that is
//! not persisted is `active`, which exists purely so we never dial an address
//! we already have a task for.

use std::collections::HashMap;

use common::serde::{Deserialize, Serialize};

use super::banlist::Banlist;
use super::peer_addr::{Net, PeerAddr};
use super::policy::{self, Class, Origin, Outcome};

/// Hard ceiling on stored entries. Fake addresses are cheap to broadcast, so
/// the book needs a bound that does not depend on peers behaving.
/// At roughly 70 bytes of payload plus hashmap overhead, 2M entries is a few
/// hundred megabytes.
pub const DEFAULT_CAPACITY: usize = 2_000_000;

/// Upper bound on carried-over per-class credit.
///
/// Credit is a class's unspent share of earlier dial budgets. Every tick each
/// class earns `weight / total * budget`, and starting a dial costs it one
/// whole unit, so a class with no candidates banks its share instead of
/// wasting it — which is what lets a 70/20/10 split hold even at one dial per
/// tick, where no single batch can express it. The cap stops a class that has
/// had nothing to dial for a long stretch from releasing all of it at once the
/// moment a candidate turns up. Spent in `allocate`.
const CREDIT_CAP: f32 = 4.0;

/// What we have learned about which transport a peer speaks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(crate = "common::serde")]
pub enum TransportHint {
    /// Nothing known yet. Try v2, and fall back to v1 inside the same attempt.
    #[default]
    Unknown,
    /// Has spoken v2. Never downgraded by a failure: a failed v2 attempt is a
    /// failed attempt, not evidence the peer dropped support.
    V2,
    /// v2 did not work but v1 did. Dial v1 directly until the peer starts
    /// advertising `NODE_P2P_V2`, which is the only evidence we get that it
    /// has been upgraded.
    V1Only,
}

/// Whether a set of service flags advertises BIP324 support.
fn advertises_v2(services: u64) -> bool {
    const P2P_V2: u64 = 1 << 11;
    services & P2P_V2 != 0
}

/// Whether we currently have a task for an address. Memory only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Dialing,
    Connected,
}

/// What we know about one address.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(crate = "common::serde")]
pub struct Entry {
    /// Service flags, from gossip or from the peer's own version message.
    pub services: u64,
    /// When we last saw this address in gossip. Keeps a failing address alive
    /// while the network still believes in it.
    pub last_announced: u32,
    /// When we last started a dial. 0 means never attempted.
    pub last_attempt: u32,
    /// When we last completed a handshake. 0 means never.
    pub last_success: u32,
    /// Earliest time we may dial this again.
    pub next_attempt: u32,
    /// Consecutive failures since the last success.
    pub failures: u8,
    /// Consecutive sessions that ended suspiciously early.
    pub short_sessions: u8,
    /// Whether the most recent attempt failed. This is the one thing that
    /// separates `Good` from `WasGood`; both have connected at some point.
    pub last_attempt_failed: bool,
    pub origin: Origin,
    pub transport: TransportHint,
}

impl Entry {
    pub(super) fn new(now: u32, services: u64, origin: Origin) -> Self {
        Self {
            services,
            last_announced: now,
            last_attempt: 0,
            last_success: 0,
            // Dialable immediately.
            next_attempt: 0,
            failures: 0,
            short_sessions: 0,
            last_attempt_failed: false,
            origin,
            transport: TransportHint::Unknown,
        }
    }

    pub fn class(&self) -> Class {
        // Keyed on `failures`, not on `last_attempt`. A dial that has started
        // but not reported back has a `last_attempt` and no result, and using
        // that as "has been tried" would classify every address as bad the
        // moment it was first picked -- which also skewed the class weights,
        // because the unknown pool drained into the bad pool as it was dialled.
        // `failures` only moves when a real failure is recorded.
        policy::classify(
            self.failures > 0,
            self.last_success,
            self.last_attempt_failed,
        )
    }

    fn connected_before(&self) -> bool {
        self.last_success > 0
    }
}

/// An address learned from a peer's gossip.
#[derive(Clone, Copy, Debug)]
pub struct Gossiped {
    pub addr: PeerAddr,
    pub services: u64,
    /// The nTime the peer announced, exactly as announced. Carried for the
    /// published event only: no decision here reads a timestamp a peer chose.
    pub ntime: u32,
}

/// An address to dial, with what we know about its transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dial {
    pub addr: PeerAddr,
    pub transport: TransportHint,
    /// The services the book holds for the address: what it was last
    /// announced with, or what it claimed when we last connected. Zero when
    /// nothing is known, as for a seed.
    pub services: u64,
}

/// Which networks the operator has enabled.
#[derive(Clone, Copy, Debug)]
pub struct EnabledNets {
    pub ipv4: bool,
    pub ipv6: bool,
    pub tor: bool,
    pub cjdns: bool,
    pub i2p: bool,
}

impl EnabledNets {
    pub fn allows(&self, net: Net) -> bool {
        match net {
            Net::Ipv4 => self.ipv4,
            Net::Ipv6 => self.ipv6,
            Net::TorV3 => self.tor,
            Net::Cjdns => self.cjdns,
            Net::I2p => self.i2p,
        }
    }

    #[cfg(test)]
    pub fn all() -> Self {
        Self {
            ipv4: true,
            ipv6: true,
            tor: true,
            cjdns: true,
            i2p: true,
        }
    }
}

/// A snapshot of book sizes, for logging and the stats RPC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub total: usize,
    pub unknown: usize,
    pub good: usize,
    pub was_good: usize,
    pub bad: usize,
    pub dialing: usize,
    pub connected: usize,
}

/// xorshift64*. We need spread, not cryptographic quality, and we do not want
/// a dependency for it.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // A zero state is a fixed point for xorshift.
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform in `[0, 1)`.
    fn next_f32(&mut self) -> f32 {
        // Top 24 bits give a float with no rounding to exactly 1.0.
        ((self.next_u64() >> 40) as f32) / (1u32 << 24) as f32
    }

    /// Uniform in `[0, n)`. Returns 0 for n == 0.
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
}

/// Reservoir sampler: keeps up to `k` items uniformly at random from a stream
/// of unknown length, so the pick never has to collect or sort the whole book.
struct Reservoir {
    items: Vec<Dial>,
    seen: usize,
    k: usize,
}

impl Reservoir {
    fn new(k: usize) -> Self {
        Self {
            items: Vec::with_capacity(k),
            seen: 0,
            k,
        }
    }

    fn offer(&mut self, rng: &mut Rng, item: Dial) {
        if self.k == 0 {
            return;
        }
        self.seen += 1;
        if self.items.len() < self.k {
            self.items.push(item);
        } else {
            let j = rng.below(self.seen);
            if j < self.k {
                self.items[j] = item;
            }
        }
    }
}

/// Index into the per-class credit and weight arrays. Good is absent on
/// purpose: reconnects are taken ahead of the budget, not out of it.
const CLASS_UNKNOWN: usize = 0;
const CLASS_WAS_GOOD: usize = 1;
const CLASS_BAD: usize = 2;

/// How many entries one eviction pass reclaims.
///
/// Finding a victim means walking the table, and the table holds up to two
/// million entries. Reclaiming one entry per walk made the cost of learning an
/// address proportional to how many we already knew: a reply to our own
/// GETADDR is a thousand addresses and is exempt from the gossip rate limit --
/// we asked for it -- so one new connection could cost a thousand full walks,
/// on the manager task, which is also the task that starts every dial.
///
/// A pass now takes a batch of victims while it is already walking, so the
/// walk happens once per batch rather than once per address. Which entries go
/// is unchanged: anything past its forget rule first, then unknowns at random,
/// never an address we have reached and never a manual one.
const EVICTION_BATCH: usize = 1_024;

/// Never take more than this fraction of the table in one pass, so a small
/// configured capacity does not lose most of what it knows to one flood.
const EVICTION_BATCH_SHARE: usize = 16;

pub struct Book {
    entries: HashMap<PeerAddr, Entry>,
    active: HashMap<PeerAddr, Phase>,
    /// Carried-over fractional dial budget for unknown / was_good / bad.
    credit: [f32; 3],
    capacity: usize,
    /// Eviction passes made, so a test can show the walk is amortised rather
    /// than paid per address.
    eviction_passes: u64,
    rng: Rng,
}

impl Book {
    pub fn new(capacity: usize, seed: u64) -> Self {
        Self {
            entries: HashMap::new(),
            active: HashMap::new(),
            credit: [0.0; 3],
            capacity,
            eviction_passes: 0,
            rng: Rng::new(seed),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Kept alongside `len` because clippy's `len_without_is_empty` asks for
    /// it; the manager only ever reports the count.
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entry(&self, addr: &PeerAddr) -> Option<&Entry> {
        self.entries.get(addr)
    }

    /// Replace the whole entry set, as when loading a snapshot.
    pub fn restore(&mut self, entries: HashMap<PeerAddr, Entry>) {
        self.entries = entries;
        self.active.clear();
    }

    pub fn iter(&self) -> impl Iterator<Item = (&PeerAddr, &Entry)> {
        self.entries.iter()
    }

    pub fn stats(&self) -> Stats {
        let mut s = Stats {
            total: self.entries.len(),
            dialing: 0,
            connected: 0,
            ..Default::default()
        };
        for entry in self.entries.values() {
            match entry.class() {
                Class::Unknown => s.unknown += 1,
                Class::Good => s.good += 1,
                Class::WasGood => s.was_good += 1,
                Class::Bad => s.bad += 1,
            }
        }
        for phase in self.active.values() {
            match phase {
                Phase::Dialing => s.dialing += 1,
                Phase::Connected => s.connected += 1,
            }
        }
        s
    }

    pub fn dialing_count(&self) -> usize {
        self.active
            .values()
            .filter(|p| matches!(p, Phase::Dialing))
            .count()
    }

    // ── Ingest ───────────────────────────────────────────────────────────────

    /// Take addresses learned from gossip. Returns how many were newly added.
    ///
    /// Existing entries have their services and announcement time refreshed:
    /// a peer's service flags do change, so freezing them at whatever the first
    /// announcement happened to say would leave them stale.
    ///
    /// The announced nTime is deliberately not stored. It is a number the peer
    /// chose, and we have our own clock: `last_announced` records when we
    /// heard the address, which is the same fact without the trust.
    pub fn ingest(&mut self, now: u32, addrs: &[Gossiped], banlist: &Banlist) -> usize {
        let mut added = 0;
        for g in addrs {
            if !g.addr.is_routable() || banlist.contains(&g.addr) {
                continue;
            }
            if let Some(entry) = self.entries.get_mut(&g.addr) {
                entry.last_announced = now;
                // A peer that now advertises v2 is worth another v2 attempt
                // even if we previously filed it as v1-only.
                if g.services != entry.services {
                    if advertises_v2(g.services) && entry.transport == TransportHint::V1Only {
                        entry.transport = TransportHint::Unknown;
                    }
                    entry.services = g.services;
                }
                continue;
            }

            if self.entries.len() >= self.capacity && !self.evict_batch(now) {
                // Nothing evictable: the book is full of addresses we have
                // reason to keep. Drop the new one rather than grow.
                continue;
            }
            self.entries
                .insert(g.addr, Entry::new(now, g.services, Origin::Gossip));
            added += 1;
        }
        added
    }

    /// Add operator-supplied or bootstrap addresses. These are never forgotten
    /// and never evicted, and they are dialled ahead of everything else.
    pub fn insert_manual(&mut self, now: u32, addrs: &[PeerAddr]) -> usize {
        let mut added = 0;
        for addr in addrs {
            match self.entries.get_mut(addr) {
                Some(entry) => {
                    // Promote: the operator asked for this one explicitly.
                    if entry.origin != Origin::Manual {
                        entry.origin = Origin::Manual;
                        added += 1;
                    }
                }
                None => {
                    self.entries
                        .insert(*addr, Entry::new(now, 0, Origin::Manual));
                    added += 1;
                }
            }
        }
        added
    }

    /// Drop up to [`EVICTION_BATCH`] entries to make room, and say whether
    /// there is any. Prefers entries already past their forget rule; failing
    /// that, unknowns at random.
    ///
    /// Entries that have connected before are never evicted to make room for a
    /// new unknown one, which is what stops a flood of invented addresses from
    /// displacing peers we have actually reached. Manual entries are never
    /// evicted at all, and neither is an address a connection is using right
    /// now.
    ///
    /// A batch rather than one entry because the walk is the expensive part:
    /// see [`EVICTION_BATCH`].
    fn evict_batch(&mut self, now: u32) -> bool {
        self.eviction_passes += 1;
        let batch = EVICTION_BATCH
            .min(self.capacity / EVICTION_BATCH_SHARE)
            .max(1);
        let mut forgettable: Vec<PeerAddr> = Vec::new();
        let mut unknown = Reservoir::new(batch);

        for (addr, entry) in &self.entries {
            if entry.origin == Origin::Manual || self.active.contains_key(addr) {
                continue;
            }
            if policy::should_forget(
                now,
                entry.origin,
                entry.last_success,
                entry.last_announced,
                entry.failures,
            ) {
                forgettable.push(*addr);
                // Enough to fill the batch from entries nothing is waiting on;
                // the rest of the table can stay unread.
                if forgettable.len() >= batch {
                    break;
                }
                continue;
            }
            if entry.class() == Class::Unknown {
                unknown.offer(
                    &mut self.rng,
                    Dial {
                        addr: *addr,
                        transport: TransportHint::Unknown,
                        services: entry.services,
                    },
                );
            }
        }

        let mut removed = 0;
        for addr in &forgettable {
            if self.entries.remove(addr).is_some() {
                removed += 1;
            }
        }
        // Unknowns only make up what the forget rule did not, so a table full
        // of entries worth keeping still loses as little as possible.
        for dial in unknown.items.iter().take(batch - removed) {
            if self.entries.remove(&dial.addr).is_some() {
                removed += 1;
            }
        }
        removed > 0
    }

    /// Drop every entry matching a newly added ban.
    pub fn purge_banned(&mut self, banlist: &Banlist) -> usize {
        let before = self.entries.len();
        self.entries.retain(|addr, _| !banlist.contains(addr));
        before - self.entries.len()
    }

    // ── Outcomes ─────────────────────────────────────────────────────────────

    /// Note that a dial has been handed to a connection task.
    pub fn record_dialing(&mut self, addr: PeerAddr, now: u32) {
        self.active.insert(addr, Phase::Dialing);
        if let Some(entry) = self.entries.get_mut(&addr) {
            entry.last_attempt = now;
        }
    }

    /// Note a completed handshake.
    pub fn record_connected(
        &mut self,
        addr: PeerAddr,
        now: u32,
        services: u64,
        transport_version: u8,
    ) {
        self.active.insert(addr, Phase::Connected);
        let Some(entry) = self.entries.get_mut(&addr) else {
            return;
        };
        entry.last_success = now;
        entry.last_attempt_failed = false;
        entry.failures = 0;
        // The peer's own version message is more trustworthy than gossip, and a
        // change in what it advertises is the only thing that revises a
        // standing v1-only verdict.
        let upgraded = advertises_v2(services) && !advertises_v2(entry.services);
        entry.services = services;
        entry.transport = match transport_version {
            // Spoke v2. Never downgraded later: a failed v2 attempt is a
            // failed attempt, not evidence the peer dropped support.
            2 => TransportHint::V2,
            // v1 carried the session. With no verdict yet that means we tried
            // v2 first in this same attempt and it did not work, so file it —
            // direct evidence outranks whatever the peer advertises.
            _ if entry.transport == TransportHint::Unknown => TransportHint::V1Only,
            // A standing verdict is revisited only when the peer has started
            // advertising v2 since we last looked. Retrying v2 on every
            // reconnect instead would just repeat a handshake we know fails.
            _ if entry.transport == TransportHint::V1Only && upgraded => TransportHint::Unknown,
            _ => entry.transport,
        };
    }

    /// Note that an attempt or session has ended, and schedule the retry.
    ///
    /// This is the only place retry timing is decided. Connection tasks are
    /// single-shot and hold no backoff state of their own.
    pub fn record_ended(&mut self, addr: PeerAddr, now: u32, outcome: Outcome) {
        self.active.remove(&addr);
        let r = self.rng.next_f32();

        let Some(entry) = self.entries.get_mut(&addr) else {
            return;
        };

        match outcome {
            // Our own fault: no route, proxy down. Says nothing about the
            // peer, so no counter moves and the class does not change.
            Outcome::OurFault(_) => {}
            // It answered and handshook, so it is as reachable as any good
            // address; only the chain is wrong, and the delay says the rest.
            // Counting it as a short session would back it off as an eviction
            // on top of the day it already has.
            Outcome::OtherChain => {
                entry.last_attempt_failed = false;
                entry.failures = 0;
            }
            // It broke the protocol, which says nothing about whether the
            // address answers -- it answered, and handshook. Treated like a
            // chain we refuse: nothing counted against it, and the delay
            // carries the judgement. `short_sessions` is left where it is
            // rather than reset, so a peer alternating between being evicted
            // and misbehaving does not wipe its own eviction backoff.
            Outcome::Violated => {
                entry.last_attempt_failed = false;
                entry.failures = 0;
            }
            Outcome::Disconnected { .. } => {
                entry.last_attempt_failed = false;
                entry.failures = 0;
                if outcome.is_short_session() {
                    entry.short_sessions = entry.short_sessions.saturating_add(1);
                } else {
                    entry.short_sessions = 0;
                }
            }
            Outcome::Failed(_) => {
                entry.last_attempt_failed = true;
                entry.failures = entry.failures.saturating_add(1);
            }
        }

        let base = policy::retry_delay_secs(
            &outcome,
            entry.origin,
            entry.connected_before(),
            entry.failures,
            entry.short_sessions,
        );
        entry.next_attempt = now.saturating_add(policy::jitter(base, r));

        let forget = policy::should_forget(
            now,
            entry.origin,
            entry.last_success,
            entry.last_announced,
            entry.failures,
        );
        if forget {
            self.entries.remove(&addr);
        }
    }

    /// Record that v2 did not work for this address but v1 did, so later
    /// attempts can skip straight to v1.
    pub fn record_v1_only(&mut self, addr: PeerAddr) {
        if let Some(entry) = self.entries.get_mut(&addr)
            && entry.transport == TransportHint::Unknown
        {
            entry.transport = TransportHint::V1Only;
        }
    }

    // ── Pick ─────────────────────────────────────────────────────────────────

    /// Choose addresses to dial.
    ///
    /// One pass over the book. `room` is the hard cap: however many dials may
    /// still be in flight, and no class is exempt from it. `budget` is the
    /// per-tick rate, and only the three budgeted classes go through it --
    /// manual addresses and due reconnects to good addresses are taken
    /// outside it (reconnects capped by MAX_RECONNECTS_PER_TICK), in that
    /// order of claim on `room`. The budgeted classes share what `budget`
    /// and `room` leave by weight, with fractional shares carried between
    /// ticks as credit. Picked addresses are marked Dialing here, so the same
    /// address cannot be handed out twice.
    pub fn pick(
        &mut self,
        now: u32,
        budget: usize,
        room: usize,
        nets: &EnabledNets,
        banlist: &Banlist,
    ) -> Vec<Dial> {
        debug_assert!(budget <= room, "the dial rate cannot exceed the room");
        let mut manual = Reservoir::new(room);
        let mut reconnect = Reservoir::new(policy::MAX_RECONNECTS_PER_TICK.min(room));
        let mut by_class = [
            Reservoir::new(budget),
            Reservoir::new(budget),
            Reservoir::new(budget),
        ];

        for (addr, entry) in &self.entries {
            // Never dial an address we already have a task for. This is the
            // one invariant here that must never be approximate.
            if self.active.contains_key(addr) {
                continue;
            }
            if entry.next_attempt > now {
                continue;
            }
            if !nets.allows(addr.net()) || banlist.contains(addr) {
                continue;
            }

            let dial = Dial {
                addr: *addr,
                transport: entry.transport,
                services: entry.services,
            };

            if entry.origin == Origin::Manual {
                manual.offer(&mut self.rng, dial);
                continue;
            }

            match entry.class() {
                Class::Good => reconnect.offer(&mut self.rng, dial),
                Class::Unknown => by_class[CLASS_UNKNOWN].offer(&mut self.rng, dial),
                Class::WasGood => by_class[CLASS_WAS_GOOD].offer(&mut self.rng, dial),
                Class::Bad => by_class[CLASS_BAD].offer(&mut self.rng, dial),
            }
        }

        let available = [
            by_class[CLASS_UNKNOWN].items.len(),
            by_class[CLASS_WAS_GOOD].items.len(),
            by_class[CLASS_BAD].items.len(),
        ];
        // Whatever manual and reconnects claimed comes off the budget before
        // it is split, so no class is charged credit for a dial that the
        // ceiling then drops.
        let claimed = manual.items.len() + reconnect.items.len();
        let take = self.allocate(budget.min(room.saturating_sub(claimed)), available);

        let mut out = Vec::with_capacity(budget + claimed);
        out.extend(manual.items);
        out.extend(reconnect.items);
        for (i, res) in by_class.into_iter().enumerate() {
            out.extend(res.items.into_iter().take(take[i]));
        }
        // The ceiling is a ceiling: priority order decides who fits under it
        // when more is due than there is room for.
        out.truncate(room);

        for dial in &out {
            self.record_dialing(dial.addr, now);
        }
        out
    }

    /// Split `budget` between unknown / was_good / bad by weight.
    ///
    /// Shares are accumulated as credit rather than applied per batch: at one
    /// dial per tick a 70/20/10 split cannot be expressed in a single batch,
    /// but it comes out right over a few dozen ticks.
    fn allocate(&mut self, budget: usize, available: [usize; 3]) -> [usize; 3] {
        const W: [f32; 3] = [
            policy::WEIGHT_UNKNOWN,
            policy::WEIGHT_WAS_GOOD,
            policy::WEIGHT_BAD,
        ];
        let total: f32 = W[0] + W[1] + W[2];

        // Each class earns its share of this tick's budget as credit.
        for (credit, weight) in self.credit.iter_mut().zip(W) {
            *credit = (*credit + weight / total * budget as f32).min(CREDIT_CAP);
        }

        // Hand out slots one at a time to whichever class is owed most and
        // still has a candidate, debiting a whole dial from its credit.
        //
        // Deliberately not floor(credit) per class with the leftover shared
        // out: at a budget of one dial per tick every class floors to zero, so
        // the leftover decides every pick, and whichever class the loop
        // happens to visit first wins every time without being charged for
        // it. Assigning each slot to the most-owed class instead makes the
        // weights hold at any budget, down to one.
        //
        // A class with no candidates is skipped, so its share flows to the
        // others rather than being wasted -- but it keeps its credit and gets
        // the share back as soon as it has candidates again.
        let mut take = [0usize; 3];
        for _ in 0..budget {
            let mut best: Option<usize> = None;
            for i in 0..3 {
                if take[i] >= available[i] {
                    continue;
                }
                if best.is_none_or(|b| self.credit[i] > self.credit[b]) {
                    best = Some(i);
                }
            }
            match best {
                Some(i) => {
                    take[i] += 1;
                    // Bounded below as well as above, so a long run where only
                    // one class has candidates cannot leave it with an
                    // unpayable deficit.
                    self.credit[i] = (self.credit[i] - 1.0).max(-CREDIT_CAP);
                }
                // Nothing dialable left in any class.
                None => break,
            }
        }
        take
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addresses::banlist::BanEntry;
    use crate::addresses::policy::{OurFault, Reason};

    const DAY: u32 = 24 * 60 * 60;
    const NOW: u32 = 1_000_000;

    fn empty_banlist() -> Banlist {
        Banlist::from_entries(vec![])
    }

    fn ip(a: u8, b: u8, c: u8, d: u8) -> PeerAddr {
        PeerAddr::Ipv4([a, b, c, d], 8333)
    }

    /// Insert an entry already in a given class, so pick/eviction can be
    /// exercised without replaying a history of outcomes.
    fn insert(book: &mut Book, addr: PeerAddr, class: Class) {
        let mut e = Entry::new(NOW, 0, Origin::Gossip);
        match class {
            Class::Unknown => {}
            Class::Good => {
                e.last_attempt = NOW;
                e.last_success = NOW;
                e.last_attempt_failed = false;
            }
            Class::WasGood => {
                e.last_attempt = NOW;
                e.last_success = NOW - DAY;
                e.last_attempt_failed = true;
                e.failures = 1;
            }
            Class::Bad => {
                e.last_attempt = NOW;
                e.last_success = 0;
                e.last_attempt_failed = true;
                e.failures = 1;
            }
        }
        assert_eq!(e.class(), class);
        book.entries.insert(addr, e);
    }

    /// Clear the active set and make every entry due again, so a test can run
    /// many ticks of pick() without modelling connection outcomes.
    fn release_all(book: &mut Book) {
        book.active.clear();
        for e in book.entries.values_mut() {
            e.next_attempt = 0;
        }
    }

    // ── The invariants that must never be approximate ────────────────────────

    #[test]
    fn test_active_addresses_are_never_picked() {
        let mut t = Book::new(100, 1);
        let bl = empty_banlist();
        let addr = ip(1, 2, 3, 4);
        insert(&mut t, addr, Class::Unknown);

        // First pick hands it out and marks it active.
        let first = t.pick(NOW, 10, 10, &EnabledNets::all(), &bl);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].addr, addr);

        // While it is active it must not be handed out again, however many
        // ticks pass and even once it would otherwise be due.
        for tick in 0..5 {
            release_all(&mut t);
            t.active.insert(addr, Phase::Dialing);
            let again = t.pick(NOW + tick, 10, 10, &EnabledNets::all(), &bl);
            assert!(
                again.is_empty(),
                "active address picked again on tick {tick}"
            );
        }

        // Once the attempt ends it becomes eligible again.
        t.record_ended(addr, NOW, Outcome::OurFault(OurFault::NetworkUnreachable));
        release_all(&mut t);
        assert_eq!(t.pick(NOW, 10, 10, &EnabledNets::all(), &bl).len(), 1);
    }

    #[test]
    fn test_banned_addresses_are_never_picked() {
        let mut t = Book::new(100, 1);
        insert(&mut t, ip(10, 0, 0, 1), Class::Unknown);
        insert(&mut t, ip(1, 2, 3, 4), Class::Unknown);

        let bl = Banlist::from_entries(vec![BanEntry {
            comment: None,
            nets: vec!["10.0.0.0/8".parse().unwrap()],
            hosts: Vec::new(),
        }]);

        let picked = t.pick(NOW, 10, 10, &EnabledNets::all(), &bl);
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].addr, ip(1, 2, 3, 4));
    }

    #[test]
    fn test_disabled_networks_are_never_picked() {
        let mut t = Book::new(100, 1);
        insert(&mut t, ip(1, 2, 3, 4), Class::Unknown);
        insert(&mut t, PeerAddr::TorV3([7u8; 32], 8333), Class::Unknown);

        let nets = EnabledNets {
            ipv4: true,
            ipv6: false,
            tor: false,
            cjdns: false,
            i2p: false,
        };
        let picked = t.pick(NOW, 10, 10, &nets, &empty_banlist());
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].addr.net(), Net::Ipv4);
    }

    #[test]
    fn test_entries_not_yet_due_are_not_picked() {
        let mut t = Book::new(100, 1);
        let addr = ip(1, 2, 3, 4);
        insert(&mut t, addr, Class::Unknown);
        t.entries.get_mut(&addr).unwrap().next_attempt = NOW + 100;

        assert!(
            t.pick(NOW, 10, 10, &EnabledNets::all(), &empty_banlist())
                .is_empty()
        );
        assert_eq!(
            t.pick(NOW + 100, 10, 10, &EnabledNets::all(), &empty_banlist())
                .len(),
            1
        );
    }

    #[test]
    fn test_banning_purges_matching_entries() {
        let mut t = Book::new(100, 1);
        insert(&mut t, ip(10, 0, 0, 1), Class::Good);
        insert(&mut t, ip(10, 5, 5, 5), Class::Unknown);
        insert(&mut t, ip(1, 2, 3, 4), Class::Good);

        let bl = Banlist::from_entries(vec![BanEntry {
            comment: None,
            nets: vec!["10.0.0.0/8".parse().unwrap()],
            hosts: Vec::new(),
        }]);
        // Banning removes what is already stored, whatever its class.
        assert_eq!(t.purge_banned(&bl), 2);
        assert_eq!(t.len(), 1);
        assert!(t.entry(&ip(1, 2, 3, 4)).is_some());
    }

    // ── Growth ───────────────────────────────────────────────────────────────

    fn invented(i: u32) -> Gossiped {
        let b = i.to_be_bytes();
        Gossiped {
            addr: PeerAddr::Ipv4([100, b[1], b[2], b[3]], 8333),
            services: 0,
            ntime: NOW,
        }
    }

    /// The table is walked once per batch of victims, not once per address
    /// learned. A reply to our own GETADDR is a thousand addresses and is not
    /// rate limited, so one walk each meant a thousand walks of up to two
    /// million entries, on the task that also starts every dial.
    #[test]
    fn test_eviction_walks_the_table_once_per_batch() {
        let cap = 20_000;
        let mut t = Book::new(cap, 1);
        let bl = empty_banlist();

        let fill: Vec<Gossiped> = (0..cap as u32).map(invented).collect();
        t.ingest(NOW, &fill, &bl);
        assert_eq!(t.len(), cap);
        assert_eq!(t.eviction_passes, 0, "a table with room evicts nothing");

        // A thousand more, as one getaddr reply brings.
        let more: Vec<Gossiped> = (0..1_000u32).map(|i| invented(100_000 + i)).collect();
        let added = t.ingest(NOW, &more, &bl);
        assert_eq!(added, 1_000);
        assert!(t.len() <= cap, "capacity exceeded: {}", t.len());
        // One pass freed a batch of 1024 and the thousand inserts fitted in
        // it. Before this that was a thousand passes.
        assert_eq!(t.eviction_passes, 1);
    }

    #[test]
    fn test_flood_cannot_grow_the_table_past_capacity() {
        let cap = 1_000;
        let mut t = Book::new(cap, 1);
        let bl = empty_banlist();

        // 20k invented addresses arriving in batches, as a flooding peer
        // would send them.
        for chunk in 0..20u8 {
            let batch: Vec<Gossiped> = (0..1000u32)
                .map(|i| Gossiped {
                    addr: PeerAddr::Ipv4([100, chunk, (i / 256) as u8, (i % 256) as u8], 8333),
                    services: 0,
                    ntime: NOW,
                })
                .collect();
            t.ingest(NOW, &batch, &bl);
            assert!(t.len() <= cap, "capacity exceeded mid-flood: {}", t.len());
        }
        assert!(t.len() <= cap);
    }

    /// What the capacity does not bound, which is what its comment now says.
    ///
    /// `test_flood_cannot_grow_the_table_past_capacity` above covers the half
    /// a peer controls. These are the two paths that bypass it, and both
    /// bypasses are deliberate: a manual address is the operator's own doing
    /// and is never evicted, and a snapshot has to come back whole or a
    /// restart would quietly discard what the last run learned. The test is
    /// here to keep the comment honest rather than to argue with the code.
    #[test]
    fn test_capacity_bounds_gossip_and_not_the_operator() {
        fn v4(prefix: u8, n: u32) -> PeerAddr {
            PeerAddr::Ipv4([prefix, (n >> 16) as u8, (n >> 8) as u8, n as u8], 8333)
        }

        let cap = 1_024;
        let mut t = Book::new(cap, 1);
        let bl = empty_banlist();

        // More addresses than the whole table is allowed to hold, every one of
        // them asked for by name.
        let manual: Vec<PeerAddr> = (0..cap as u32 + 64).map(|i| v4(198, i)).collect();
        assert_eq!(t.insert_manual(NOW, &manual), manual.len());
        assert!(
            t.len() > cap,
            "the operator's own addresses were capped: {}",
            t.len()
        );

        // And a snapshot comes back whole, however much of it there is.
        let snapshot: HashMap<PeerAddr, Entry> = (0..cap as u32 * 3)
            .map(|i| (v4(203, i), Entry::new(NOW, 0, Origin::Gossip)))
            .collect();
        let restored = snapshot.len();
        t.restore(snapshot);
        assert_eq!(t.len(), restored, "a snapshot was trimmed on the way in");
        assert!(t.len() > cap);

        // Gossip is the half that is bounded, and it brings an over-full table
        // down rather than adding to it: each address that wants in evicts a
        // batch first, and a batch is a sixteenth of the ceiling.
        let flood: Vec<Gossiped> = (0..256u32)
            .map(|i| Gossiped {
                addr: v4(100, i),
                services: 0,
                ntime: NOW,
            })
            .collect();
        t.ingest(NOW, &flood, &bl);
        assert!(
            t.len() < restored,
            "gossip did not bring an over-full table down: {} of {restored}",
            t.len()
        );
    }

    #[test]
    fn test_flood_does_not_evict_addresses_we_have_reached() {
        let cap = 100;
        let mut t = Book::new(cap, 1);
        let bl = empty_banlist();

        // Addresses we have actually connected to, plus one the operator
        // added by hand.
        let good = ip(1, 2, 3, 4);
        let was_good = ip(5, 6, 7, 8);
        insert(&mut t, good, Class::Good);
        insert(&mut t, was_good, Class::WasGood);
        t.insert_manual(NOW, &[ip(9, 9, 9, 9)]);

        let batch: Vec<Gossiped> = (0..5000u32)
            .map(|i| Gossiped {
                addr: PeerAddr::Ipv4(
                    [100, (i / 65536) as u8, (i / 256) as u8, (i % 256) as u8],
                    8333,
                ),
                services: 0,
                ntime: NOW,
            })
            .collect();
        t.ingest(NOW, &batch, &bl);

        assert!(t.len() <= cap);
        // Eviction only ever takes unknowns, so everything we had evidence
        // for is still here.
        assert!(t.entry(&good).is_some(), "good address was evicted");
        assert!(t.entry(&was_good).is_some(), "was_good address was evicted");
        assert!(
            t.entry(&ip(9, 9, 9, 9)).is_some(),
            "manual address was evicted"
        );
    }

    #[test]
    fn test_unroutable_and_banned_addresses_are_not_ingested() {
        let mut t = Book::new(100, 1);
        let bl = Banlist::from_entries(vec![BanEntry {
            comment: None,
            nets: vec!["8.8.8.0/24".parse().unwrap()],
            hosts: Vec::new(),
        }]);

        let batch = [
            // Loopback, private, port 0: not worth storing.
            Gossiped {
                addr: ip(127, 0, 0, 1),
                services: 0,
                ntime: NOW,
            },
            Gossiped {
                addr: ip(10, 0, 0, 1),
                services: 0,
                ntime: NOW,
            },
            Gossiped {
                addr: PeerAddr::Ipv4([1, 2, 3, 4], 0),
                services: 0,
                ntime: NOW,
            },
            // Banned.
            Gossiped {
                addr: ip(8, 8, 8, 8),
                services: 0,
                ntime: NOW,
            },
            // The one good one.
            Gossiped {
                addr: ip(1, 2, 3, 4),
                services: 0,
                ntime: NOW,
            },
        ];
        assert_eq!(t.ingest(NOW, &batch, &bl), 1);
        assert_eq!(t.len(), 1);
    }

    // ── Ingest refreshes what gossip tells us ────────────────────────────────

    #[test]
    fn test_reannouncement_refreshes_services() {
        let mut t = Book::new(100, 1);
        let bl = empty_banlist();
        let addr = ip(1, 2, 3, 4);

        t.ingest(
            NOW,
            &[Gossiped {
                addr,
                services: 0b1,
                ntime: NOW - 500,
            }],
            &bl,
        );
        assert_eq!(t.entry(&addr).unwrap().services, 0b1);

        // Service flags do change, so a re-announcement must refresh them.
        t.ingest(
            NOW + 10,
            &[Gossiped {
                addr,
                services: 0b1001,
                ntime: NOW,
            }],
            &bl,
        );
        let e = t.entry(&addr).unwrap();
        assert_eq!(e.services, 0b1001);
        assert_eq!(e.last_announced, NOW + 10);
        // Re-announcing must not create a duplicate entry.
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn test_advertised_v2_clears_a_v1only_verdict() {
        let mut t = Book::new(100, 1);
        let bl = empty_banlist();
        let addr = ip(1, 2, 3, 4);
        const P2P_V2: u64 = 1 << 11;

        t.ingest(
            NOW,
            &[Gossiped {
                addr,
                services: 0,
                ntime: NOW,
            }],
            &bl,
        );
        t.record_v1_only(addr);
        assert_eq!(t.entry(&addr).unwrap().transport, TransportHint::V1Only);

        // The node was upgraded and now advertises v2: worth trying again.
        t.ingest(
            NOW,
            &[Gossiped {
                addr,
                services: P2P_V2,
                ntime: NOW,
            }],
            &bl,
        );
        assert_eq!(t.entry(&addr).unwrap().transport, TransportHint::Unknown);
    }

    /// The version message is the most trustworthy source of service flags we
    /// get, so it is also what revises the transport verdict.
    #[test]
    fn test_version_message_advertising_v2_clears_a_v1only_verdict() {
        const P2P_V2: u64 = 1 << 11;
        let mut t = Book::new(100, 1);
        let addr = ip(1, 2, 3, 4);
        insert(&mut t, addr, Class::Unknown);

        // A v1 session with no v2 advertised: the verdict stands, and a second
        // v1 session does not disturb it.
        t.record_connected(addr, NOW, 0, 1);
        assert_eq!(t.entry(&addr).unwrap().transport, TransportHint::V1Only);
        t.record_connected(addr, NOW + 10, 0, 1);
        assert_eq!(t.entry(&addr).unwrap().transport, TransportHint::V1Only);

        // Now it advertises v2 in its version message: worth v2 again.
        t.record_connected(addr, NOW + 20, P2P_V2, 1);
        assert_eq!(t.entry(&addr).unwrap().transport, TransportHint::Unknown);
    }

    #[test]
    fn test_connecting_over_v2_is_never_downgraded() {
        let mut t = Book::new(100, 1);
        let addr = ip(1, 2, 3, 4);
        insert(&mut t, addr, Class::Unknown);

        t.record_connected(addr, NOW, 0, 2);
        assert_eq!(t.entry(&addr).unwrap().transport, TransportHint::V2);

        // A later failure is a failed attempt, not evidence the peer dropped
        // v2 support.
        t.record_ended(addr, NOW, Outcome::Failed(Reason::TcpConnectTimeout));
        assert_eq!(t.entry(&addr).unwrap().transport, TransportHint::V2);
        t.record_v1_only(addr);
        assert_eq!(t.entry(&addr).unwrap().transport, TransportHint::V2);
    }

    // ── Outcomes and retry scheduling ────────────────────────────────────────

    #[test]
    fn test_success_then_failure_moves_good_to_was_good() {
        let mut t = Book::new(100, 1);
        let addr = ip(1, 2, 3, 4);
        insert(&mut t, addr, Class::Unknown);

        t.record_connected(addr, NOW, 0b1101, 1);
        assert_eq!(t.entry(&addr).unwrap().class(), Class::Good);
        // The peer's own version message outranks gossip.
        assert_eq!(t.entry(&addr).unwrap().services, 0b1101);

        t.record_ended(addr, NOW + 10, Outcome::Failed(Reason::ConnectionRefused));
        assert_eq!(t.entry(&addr).unwrap().class(), Class::WasGood);
        assert_eq!(t.entry(&addr).unwrap().failures, 1);
    }

    #[test]
    fn test_our_fault_does_not_count_against_the_address() {
        let mut t = Book::new(100, 1);
        let addr = ip(1, 2, 3, 4);
        insert(&mut t, addr, Class::Unknown);

        // No IPv6 route, Tor proxy down, and so on: nothing to do with the
        // peer, so the class and counters must not move. Marking these bad
        // would poison the book with perfectly good addresses whenever a
        // network was unavailable.
        for i in 0..5 {
            t.record_dialing(addr, NOW + i);
            t.record_ended(
                addr,
                NOW + i,
                Outcome::OurFault(OurFault::NetworkUnreachable),
            );
        }
        let e = t.entry(&addr).unwrap();
        assert_eq!(e.failures, 0);
        assert!(!e.last_attempt_failed);
        assert_eq!(
            e.class(),
            Class::Unknown,
            "our own fault must not make an address look bad"
        );
    }

    /// A peer on a chain we refuse is due again in a day, with nothing held
    /// against the address and its eviction count untouched.
    #[test]
    fn test_another_chain_is_due_in_a_day() {
        let mut t = Book::new(100, 1);
        let addr = ip(1, 2, 3, 4);
        insert(&mut t, addr, Class::Unknown);
        t.record_connected(addr, NOW, 0, 2);
        // A short session first, so there is a counter to leave alone.
        t.record_ended(
            addr,
            NOW,
            Outcome::Disconnected {
                uptime_secs: 2,
                silent: false,
            },
        );
        assert_eq!(t.entry(&addr).unwrap().short_sessions, 1);

        t.record_ended(addr, NOW, Outcome::OtherChain);
        let e = t.entry(&addr).unwrap();
        let delay = e.next_attempt - NOW;
        // A day, give or take the jitter every delay gets.
        assert!(
            (77_760..=95_040).contains(&delay),
            "expected about a day, got {delay}"
        );
        assert_eq!(e.failures, 0);
        assert!(!e.last_attempt_failed);
        assert_eq!(
            e.short_sessions, 1,
            "the eviction count is not ours to move"
        );
        // It connected, so it is still an address worth keeping.
        assert_eq!(e.class(), Class::Good);
    }

    /// A peer that broke a protocol limit is due in an hour rather than in
    /// five seconds, with nothing counted against the address and its
    /// eviction count untouched.
    #[test]
    fn test_a_violation_is_due_in_an_hour() {
        let mut t = Book::new(100, 1);
        let addr = ip(1, 2, 3, 4);
        insert(&mut t, addr, Class::Unknown);
        t.record_connected(addr, NOW, 0, 2);
        // A short session first, so there is a counter to leave alone.
        t.record_ended(
            addr,
            NOW,
            Outcome::Disconnected {
                uptime_secs: 2,
                silent: false,
            },
        );
        assert_eq!(t.entry(&addr).unwrap().short_sessions, 1);

        t.record_ended(addr, NOW, Outcome::Violated);
        let e = t.entry(&addr).unwrap();
        let delay = e.next_attempt - NOW;
        // An hour, give or take the jitter every delay gets.
        assert!(
            (3_240..=3_960).contains(&delay),
            "expected about an hour, got {delay}"
        );
        assert_eq!(e.failures, 0);
        assert!(!e.last_attempt_failed);
        assert_eq!(
            e.short_sessions, 1,
            "the eviction count is not ours to move"
        );
        // It connected and it answers: still an address worth keeping, just
        // not one worth dialling again right away.
        assert_eq!(e.class(), Class::Good);
    }

    #[test]
    fn test_short_sessions_back_off_but_a_stable_one_resets() {
        let mut t = Book::new(100, 1);
        let addr = ip(1, 2, 3, 4);
        insert(&mut t, addr, Class::Unknown);
        t.record_connected(addr, NOW, 0, 1);

        // Repeated evictions accumulate and the retry grows.
        let mut last = 0;
        for i in 1..=3u32 {
            t.record_ended(
                addr,
                NOW,
                Outcome::Disconnected {
                    uptime_secs: 2,
                    silent: false,
                },
            );
            let e = t.entry(&addr).unwrap();
            assert_eq!(u32::from(e.short_sessions), i);
            let delay = e.next_attempt - NOW;
            assert!(delay > last, "delay did not grow: {delay} after {last}");
            last = delay;
        }

        // A session that ran properly clears the suspicion.
        t.record_ended(
            addr,
            NOW,
            Outcome::Disconnected {
                uptime_secs: 600,
                silent: false,
            },
        );
        let e = t.entry(&addr).unwrap();
        assert_eq!(e.short_sessions, 0);
        assert!(
            e.next_attempt - NOW <= 6,
            "a stable peer should be retried fast"
        );
    }

    #[test]
    fn test_forgotten_entry_is_removed() {
        let mut t = Book::new(100, 1);
        let addr = ip(1, 2, 3, 4);
        insert(&mut t, addr, Class::Bad);
        t.entries.get_mut(&addr).unwrap().failures = 4;

        // Fifth failure on an address that has never once connected: dropped
        // regardless of how recently it was announced.
        t.record_ended(addr, NOW, Outcome::Failed(Reason::TcpConnectTimeout));
        assert!(t.entry(&addr).is_none(), "entry should have been forgotten");
        assert!(t.active.is_empty(), "active slot should have been released");
    }

    #[test]
    fn test_manual_entries_are_never_forgotten() {
        let mut t = Book::new(100, 1);
        let addr = ip(1, 2, 3, 4);
        t.insert_manual(NOW, &[addr]);

        for _ in 0..20 {
            t.record_ended(addr, NOW, Outcome::Failed(Reason::TcpConnectTimeout));
        }
        let e = t.entry(&addr).expect("manual entry was forgotten");
        // And it keeps a short retry rather than backing off to days.
        assert!(e.next_attempt - NOW < 120);
    }

    #[test]
    fn test_outcome_for_an_unknown_key_is_ignored() {
        let mut t = Book::new(100, 1);
        let addr = ip(1, 2, 3, 4);
        // An outcome can arrive after the entry was forgotten or banned away.
        t.active.insert(addr, Phase::Dialing);
        t.record_ended(addr, NOW, Outcome::Failed(Reason::Other));
        assert!(t.active.is_empty(), "active slot must still be released");
        assert!(t.is_empty());
    }

    // ── The pick ─────────────────────────────────────────────────────────────

    #[test]
    fn test_manual_and_reconnects_come_before_the_budget() {
        let mut t = Book::new(1000, 1);
        let bl = empty_banlist();

        t.insert_manual(NOW, &[ip(9, 9, 9, 9)]);
        for i in 0..10u8 {
            insert(&mut t, ip(1, 1, 1, i), Class::Good);
        }
        for i in 0..50u8 {
            insert(&mut t, ip(2, 2, 2, i), Class::Unknown);
        }

        // A budget of 2 still gets the manual address and the due reconnects
        // on top, because staying connected is the point. Room for a hundred
        // dials, so the ceiling is not what is being measured here.
        let picked = t.pick(NOW, 2, 100, &EnabledNets::all(), &bl);
        assert!(picked.len() > 2, "reconnects were squeezed into the budget");
        assert!(picked.iter().any(|d| d.addr == ip(9, 9, 9, 9)));
        let goods = picked
            .iter()
            .filter(|d| d.addr.to_string().starts_with("1.1.1."))
            .count();
        assert_eq!(goods, 10, "all due reconnects should be taken");
    }

    /// The flaw found reviewing the design notes: reconnects are taken outside
    /// the budget, which is unbounded unless it has a ceiling of its own.
    /// After downtime every good entry is due at once.
    #[test]
    fn test_reconnect_burst_is_capped() {
        let mut t = Book::new(10_000, 1);
        let bl = empty_banlist();

        // 5000 peers we have connected to, every one of them overdue, as
        // happens after the process has been stopped for a while.
        for i in 0..5000u32 {
            let addr = PeerAddr::Ipv4(
                [3, (i / 65536) as u8, (i / 256) as u8, (i % 256) as u8],
                8333,
            );
            insert(&mut t, addr, Class::Good);
        }

        // Room for a thousand, so MAX_RECONNECTS_PER_TICK is what has to stop
        // the burst rather than the in-flight ceiling.
        let picked = t.pick(NOW + 30 * DAY, 1, 1000, &EnabledNets::all(), &bl);
        assert!(
            picked.len() <= policy::MAX_RECONNECTS_PER_TICK + 1,
            "unbounded reconnect burst: {} dials in one tick",
            picked.len()
        );
    }

    #[test]
    fn test_class_shares_follow_the_weights() {
        let mut t = Book::new(10_000, 42);
        let bl = empty_banlist();

        // Plenty of candidates in each class, so availability never decides.
        for i in 0..100u8 {
            insert(&mut t, ip(10, 0, 0, i), Class::Unknown);
            insert(&mut t, ip(10, 1, 0, i), Class::WasGood);
            insert(&mut t, ip(10, 2, 0, i), Class::Bad);
        }

        let mut counts = [0usize; 3];
        // One dial per tick: the case a per-batch percentage cannot express.
        for _ in 0..1000 {
            release_all(&mut t);
            for dial in t.pick(NOW, 1, 1, &EnabledNets::all(), &bl) {
                match dial.addr {
                    PeerAddr::Ipv4([10, 0, ..], _) => counts[CLASS_UNKNOWN] += 1,
                    PeerAddr::Ipv4([10, 1, ..], _) => counts[CLASS_WAS_GOOD] += 1,
                    PeerAddr::Ipv4([10, 2, ..], _) => counts[CLASS_BAD] += 1,
                    other => panic!("unexpected pick: {other}"),
                }
            }
        }

        let total: usize = counts.iter().sum();
        assert_eq!(total, 1000, "every tick should have spent its budget");
        // 70 / 20 / 10, within a couple of points.
        for (i, expected) in [
            (CLASS_UNKNOWN, 700.0),
            (CLASS_WAS_GOOD, 200.0),
            (CLASS_BAD, 100.0),
        ] {
            let got = counts[i] as f32;
            assert!(
                (got - expected).abs() < 25.0,
                "class {i}: expected ~{expected}, got {got} (all: {counts:?})"
            );
        }
    }

    #[test]
    fn test_a_classs_unused_share_goes_to_the_others() {
        let mut t = Book::new(1000, 7);
        let bl = empty_banlist();

        // Only unknowns exist. The budget must still be spent in full rather
        // than 30% of it going nowhere.
        for i in 0..100u8 {
            insert(&mut t, ip(10, 0, 0, i), Class::Unknown);
        }
        for _ in 0..20 {
            release_all(&mut t);
            assert_eq!(t.pick(NOW, 10, 10, &EnabledNets::all(), &bl).len(), 10);
        }
    }

    #[test]
    fn test_pick_respects_the_budget_and_marks_dialing() {
        let mut t = Book::new(1000, 1);
        let bl = empty_banlist();
        for i in 0..100u8 {
            insert(&mut t, ip(10, 0, 0, i), Class::Unknown);
        }

        let picked = t.pick(NOW, 7, 7, &EnabledNets::all(), &bl);
        assert_eq!(picked.len(), 7);
        // Being dialled is not a result: these are still unknown until one
        // arrives, which is also what keeps the class weights honest.
        for dial in &picked {
            assert_eq!(t.entry(&dial.addr).unwrap().class(), Class::Unknown);
        }
        assert_eq!(t.dialing_count(), 7);
        assert_eq!(t.stats().dialing, 7);
        // Every pick records an attempt time, so classification advances.
        for dial in &picked {
            assert_eq!(t.entry(&dial.addr).unwrap().last_attempt, NOW);
        }
    }

    /// Zero is zero for every class, not only for the budgeted ones: manual
    /// addresses and due reconnects are outside the per-tick rate, not
    /// outside the in-flight ceiling.
    #[test]
    fn test_empty_table_and_zero_budget_are_fine() {
        let mut t = Book::new(100, 1);
        let bl = empty_banlist();
        assert!(t.pick(NOW, 10, 10, &EnabledNets::all(), &bl).is_empty());

        insert(&mut t, ip(1, 2, 3, 4), Class::Unknown);
        insert(&mut t, ip(1, 2, 3, 5), Class::WasGood);
        insert(&mut t, ip(1, 2, 3, 6), Class::Bad);
        insert(&mut t, ip(1, 2, 3, 7), Class::Good);
        t.insert_manual(NOW, &[ip(9, 9, 9, 9)]);

        // No room: nothing goes out, whatever its claim on the tick.
        assert!(t.pick(NOW, 0, 0, &EnabledNets::all(), &bl).is_empty());
        assert_eq!(t.dialing_count(), 0);

        // Room but no rate -- what a tick at a dial rate of zero looks like.
        // The budgeted classes wait; the manual address and the due reconnect
        // go out, in that order.
        let picked = t.pick(NOW, 0, 10, &EnabledNets::all(), &bl);
        assert_eq!(picked.len(), 2, "picked: {picked:?}");
        assert_eq!(picked[0].addr, ip(9, 9, 9, 9));
        assert_eq!(picked[1].addr, ip(1, 2, 3, 7));
    }

    #[test]
    fn test_stats_counts_each_class() {
        let mut t = Book::new(100, 1);
        insert(&mut t, ip(1, 0, 0, 1), Class::Unknown);
        insert(&mut t, ip(1, 0, 0, 2), Class::Unknown);
        insert(&mut t, ip(1, 0, 0, 3), Class::Good);
        insert(&mut t, ip(1, 0, 0, 4), Class::WasGood);
        insert(&mut t, ip(1, 0, 0, 5), Class::Bad);

        let s = t.stats();
        assert_eq!(s.total, 5);
        assert_eq!(s.unknown, 2);
        assert_eq!(s.good, 1);
        assert_eq!(s.was_good, 1);
        assert_eq!(s.bad, 1);
    }

    #[test]
    fn test_rng_is_in_range() {
        let mut rng = Rng::new(12345);
        for _ in 0..10_000 {
            let f = rng.next_f32();
            assert!((0.0..1.0).contains(&f), "next_f32 out of range: {f}");
            assert!(rng.below(7) < 7);
        }
        assert_eq!(rng.below(0), 0, "below(0) must not divide by zero");
    }

    /// Gossip that does not advertise v2 leaves a v1-only verdict where it
    /// is, even when it changes the services.
    ///
    /// Only the positive case was tested. Loosening the condition to an `or`
    /// -- which no test noticed -- makes any re-announcement of a v1-only
    /// peer clear the verdict, so every address gossip refreshes goes back to
    /// being tried over BIP324 first: a handshake that is known to fail,
    /// followed by the v1 retry, on every peer we have already learned this
    /// about.
    #[test]
    fn test_gossip_without_v2_leaves_a_v1only_verdict_alone() {
        let mut t = Book::new(100, 1);
        let bl = empty_banlist();
        let addr = ip(1, 2, 3, 4);

        t.ingest(
            NOW,
            &[Gossiped {
                addr,
                services: 0,
                ntime: NOW,
            }],
            &bl,
        );
        t.record_v1_only(addr);
        assert_eq!(t.entry(&addr).unwrap().transport, TransportHint::V1Only);

        // Services changed, so the branch is entered, but none of the new ones
        // is the v2 bit: NODE_NETWORK and NODE_WITNESS.
        t.ingest(
            NOW,
            &[Gossiped {
                addr,
                services: 0b1001,
                ntime: NOW,
            }],
            &bl,
        );
        assert_eq!(
            t.entry(&addr).unwrap().transport,
            TransportHint::V1Only,
            "a refresh that says nothing about v2 undid what we had learned"
        );
        assert_eq!(
            t.entry(&addr).unwrap().services,
            0b1001,
            "services still update"
        );
    }

    /// An address that has connected before is retried on the schedule for
    /// one that has, which is sixty times sooner than the one for an address
    /// that never answered.
    ///
    /// The policy knows the difference and is tested on both sides of it. What
    /// was not tested is that the book tells it the truth: `connected_before`
    /// could be pinned to either answer with nothing failing, and a false one
    /// would put every peer that had ever worked onto the hour-and-doubling
    /// schedule meant for addresses that have never answered at all.
    #[test]
    fn test_a_peer_that_connected_before_is_retried_sooner() {
        let mut t = Book::new(100, 1);

        let worked = ip(1, 2, 3, 4);
        insert(&mut t, worked, Class::Unknown);
        t.record_connected(worked, NOW, 0, 1);
        t.record_ended(worked, NOW, Outcome::Failed(Reason::ConnectionRefused));
        let due = t.entry(&worked).unwrap().next_attempt - NOW;
        assert!(
            (54..=66).contains(&due),
            "a peer that had connected waits {due}s, not about a minute"
        );

        let never = ip(1, 2, 3, 5);
        insert(&mut t, never, Class::Unknown);
        t.record_ended(never, NOW, Outcome::Failed(Reason::ConnectionRefused));
        let due = t.entry(&never).unwrap().next_attempt - NOW;
        assert!(
            (3_240..=3_960).contains(&due),
            "an address that never answered waits {due}s, not about an hour"
        );
    }

    /// An address the book already holds, handed to us by an operator, is
    /// promoted and counted as added.
    ///
    /// The count is what the RPC reports back, and the promotion is what
    /// makes the address exempt from forgetting and first in line to be
    /// dialled, so an operator adding one the crawl had already found gets a
    /// different address afterwards. Neither was tested: every test added
    /// addresses the book had never seen. Mutation testing found it -- the
    /// counter on that branch could be decremented instead of incremented
    /// without any test running the line.
    #[test]
    fn test_adding_an_address_the_book_already_has_promotes_it() {
        let mut t = Book::new(100, 1);
        let bl = empty_banlist();
        let addr = ip(100, 1, 0, 1);
        t.ingest(
            NOW,
            &[Gossiped {
                addr,
                services: 0,
                ntime: NOW,
            }],
            &bl,
        );
        assert_eq!(t.entries[&addr].origin, Origin::Gossip);

        assert_eq!(
            t.insert_manual(NOW, &[addr]),
            1,
            "a promotion is an addition"
        );
        assert_eq!(t.entries[&addr].origin, Origin::Manual);
        assert_eq!(t.len(), 1, "promoting must not add a second entry");

        // And again is no longer a change.
        assert_eq!(t.insert_manual(NOW, &[addr]), 0);
    }

    /// Eviction drops what the forget rule has given up on before it touches
    /// anything else.
    ///
    /// That is the whole point of the order -- a table full of entries worth
    /// keeping should lose as little as possible -- and the forget pass inside
    /// eviction had never run in a test: every eviction test filled the table
    /// with fresh unknowns, which nothing has given up on, so the trim always
    /// came from the reservoir instead. Mutation testing found it the same
    /// way, by a counter in that loop nothing ever reached.
    #[test]
    fn test_eviction_drops_what_the_forget_rule_gave_up_on_first() {
        let cap = 100;
        let mut t = Book::new(cap, 1);
        let bl = empty_banlist();

        // Never connected, failed five times: given up on however recently
        // somebody announced them.
        let given_up: Vec<PeerAddr> = (0..5).map(|i| ip(100, 1, 0, i)).collect();
        for addr in &given_up {
            let mut e = Entry::new(NOW, 0, Origin::Gossip);
            e.last_attempt = NOW;
            e.last_attempt_failed = true;
            e.failures = 5;
            t.entries.insert(*addr, e);
        }
        // Push past capacity, which is what runs the eviction.
        let flood: Vec<Gossiped> = (0..200u32)
            .map(|i| Gossiped {
                addr: PeerAddr::Ipv4([100, 0, (i / 256) as u8, (i % 256) as u8], 8333),
                services: 0,
                ntime: NOW,
            })
            .collect();
        t.ingest(NOW, &flood, &bl);

        assert!(t.len() <= cap);
        for addr in &given_up {
            assert!(
                !t.entries.contains_key(addr),
                "{addr} was given up on and survived the eviction"
            );
        }
    }

    /// The draws have to spread, not merely land in range.
    ///
    /// Everything about which addresses get dialled rests on this. The
    /// reservoir keeps a uniform sample only if the draws are uniform, and
    /// the class credit is then spent on whatever the reservoir kept. A
    /// generator that has collapsed fails nothing loudly: it dials the same
    /// addresses forever, and the crawl quietly stops being a sample of the
    /// network at all.
    ///
    /// Mutation testing asked for this one. xorshift with `^=` turned into
    /// `|=` saturates the state to all ones and returns the same number for
    /// ever after, and the test above was happy -- one number, in range,
    /// ten thousand times.
    #[test]
    fn test_the_draws_spread_and_not_merely_land_in_range() {
        const N: usize = 10_000;
        let mut rng = Rng::new(0x1234_5678);
        let mut eighths = [0usize; 8];
        let mut distinct = std::collections::HashSet::new();
        for _ in 0..N {
            let f = rng.next_f32();
            assert!((0.0..1.0).contains(&f), "{f} is not in [0, 1)");
            eighths[(f * 8.0) as usize] += 1;
            distinct.insert(f.to_bits());
        }
        assert!(
            distinct.len() > N / 2,
            "only {} distinct draws in {N}",
            distinct.len()
        );
        // Generous bounds: this is a test of spread, not of the generator's
        // pedigree. An eighth that takes less than a sixteenth or more than a
        // quarter is not spreading.
        for (i, n) in eighths.iter().enumerate() {
            assert!((N / 16..N / 4).contains(n), "eighth {i} took {n} of {N}");
        }

        // And the integer draw covers its range rather than favouring an end.
        let mut hits = [0usize; 10];
        for _ in 0..N {
            hits[rng.below(10)] += 1;
        }
        for (i, n) in hits.iter().enumerate() {
            assert!(*n > N / 20, "below(10) returned {i} only {n} times");
        }
    }

    /// Zero is a fixed point for xorshift, so the seed is forced odd. A
    /// generator seeded from a zeroed field would otherwise return zero for
    /// ever, which is in range and not random.
    #[test]
    fn test_a_zero_seed_still_moves() {
        let mut rng = Rng::new(0);
        let first = rng.next_u64();
        let second = rng.next_u64();
        assert_ne!(first, 0);
        assert_ne!(first, second);
    }

    #[test]
    fn test_reservoir_keeps_k_items() {
        let mut rng = Rng::new(9);
        let mut r = Reservoir::new(3);
        for i in 0..100u8 {
            r.offer(
                &mut rng,
                Dial {
                    addr: ip(1, 2, 3, i),
                    transport: TransportHint::Unknown,
                    services: 0,
                },
            );
        }
        assert_eq!(r.items.len(), 3);
        assert_eq!(r.seen, 100);

        // A zero-size reservoir accepts nothing and must not panic.
        let mut z = Reservoir::new(0);
        z.offer(
            &mut rng,
            Dial {
                addr: ip(1, 2, 3, 4),
                transport: TransportHint::Unknown,
                services: 0,
            },
        );
        assert!(z.items.is_empty());
    }
}
