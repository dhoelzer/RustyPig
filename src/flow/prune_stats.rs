//! `flow/prune_stats.h` (159 L, md5 `26f386d3e05de5fa2600ea92a7acd7fd`).
//!
//! The flow pruning statistics interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/prune_stats.h`.
//!
//! The Rust landing integrates `PruneReason`, `LRUType`, `LRUPruneStats`,
//! `PruneStats`, `FlowDeleteState` and `FlowDeleteStats` into this module.
//!
//! Deviations:
//! - Ground indexes `LRUPruneStats` by `PktType` (0..PktType::MAX) and
//!   `PruneStats` by `PruneReason`; Rust mirrors those with the `u8`
//!   discriminants (PktType::MAX == 8, PruneReason::MAX == 10).
//! - Ground `FlowDeleteState` is {FREELIST, ALLOWED, OFFLOADED, BLOCKED, MAX};
//!   the earlier Rust stub (Active/Deleted) was a placeholder and is replaced
//!   here with the ground face (no consumer existed at the time of the swap).
//! - `Counts`/`PegCount` are plain `u64`.

/// `PktType` values used as LRU indices (framework/decode_data.h:45-48).
/// NONE=0, IP=1, TCP=2, UDP=3, ICMP=4, USER=5, FILE=6, PDU=7, MAX=8.
pub const PKT_TYPE_MAX: u8 = 8;

/// `PruneReason` (prune_stats.h:30-42).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PruneReason {
    Excess = 0,
    Uni = 1,
    Memcap = 2,
    Ha = 3,
    Stale = 4,
    IdleMaxFlows = 5,
    IdleProtocolTimeout = 6,
    StreamClosed = 7,
    EndOfFlow = 8,
    None = 9,
}

/// Number of `PruneReason` variants excluding the `MAX` sentinel (ground
/// `get_total()` sums `prunes[0 .. PruneReason::NONE]`, i.e. 0..9).
pub const PRUNE_REASON_COUNT: usize = 9;

impl PruneReason {
    /// Convert a u8 to a PruneReason. Returns None for out-of-range values.
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => PruneReason::Excess,
            1 => PruneReason::Uni,
            2 => PruneReason::Memcap,
            3 => PruneReason::Ha,
            4 => PruneReason::Stale,
            5 => PruneReason::IdleMaxFlows,
            6 => PruneReason::IdleProtocolTimeout,
            7 => PruneReason::StreamClosed,
            8 => PruneReason::EndOfFlow,
            9 => PruneReason::None,
            _ => PruneReason::None,
        }
    }

    /// Convert to u8.
    pub fn to_u8(self) -> u8 {
        self as u8
    }
}

/// C `prune_reason_to_string` (prune_stats.h:44-54).
pub fn prune_reason_to_string(reason: PruneReason) -> &'static str {
    static NAMES: [&str; 10] = [
        "EXCESS",
        "UNI",
        "MEMCAP",
        "HA",
        "STALE",
        "IDLE_MAX_FLOWS",
        "IDLE_PROTOCOL_TIMEOUT",
        "STREAM_CLOSED",
        "EOF",
        "NONE",
    ];
    let idx = reason as u8;
    if (idx as usize) < NAMES.len() {
        NAMES[idx as usize]
    } else {
        "UNKNOWN"
    }
}

/// `LRUPruneStats` (prune_stats.h:57-79). One counter per PktType LRU index.
#[derive(Default)]
pub struct LRUPruneStats {
    pub lru_counts: [u64; PKT_TYPE_MAX as usize],
}

impl LRUPruneStats {
    /// C `PegCount get_total() const` (prune_stats.h:62-69).
    pub fn get_total(&self) -> u64 {
        let mut total = 0u64;
        for i in 0..PKT_TYPE_MAX {
            total += self.lru_counts[i as usize];
        }
        total
    }

    /// C `const PegCount& get(PktType type) const` (prune_stats.h:71).
    pub fn get(&self, typ: u8) -> u64 {
        self.lru_counts[typ as usize]
    }

    /// C `void update(PktType type)` (prune_stats.h:77).
    pub fn update(&mut self, typ: u8) {
        self.lru_counts[typ as usize] += 1;
    }
}

/// `PruneStats` (prune_stats.h:81-130). Per-reason prune counts plus a
/// per-reason per-PktType LRU breakdown.
#[derive(Default)]
pub struct PruneStats {
    pub prunes: [u64; PRUNE_REASON_COUNT],
    pub lru_prune_stats: [LRUPruneStats; PRUNE_REASON_COUNT],
}

impl PruneStats {
    /// C `PegCount get_total() const` (prune_stats.h:88-95). Sums
    /// `prunes[0 .. PruneReason::NONE]` (excludes the NONE slot itself).
    pub fn get_total(&self) -> u64 {
        let mut total = 0u64;
        for i in 0..PRUNE_REASON_COUNT {
            total += self.prunes[i];
        }
        total
    }

    /// C `const PegCount& get(PruneReason reason) const` (prune_stats.h:97).
    pub fn get(&self, reason: PruneReason) -> u64 {
        self.prunes[reason as usize]
    }

    /// C `void update(PruneReason reason, PktType type = PktType::NONE)`
    /// (prune_stats.h:99-103).
    pub fn update(&mut self, reason: PruneReason, typ: u8) {
        self.prunes[reason as usize] += 1;
        self.lru_prune_stats[reason as usize].update(typ);
    }

    /// C `const PegCount& get_proto_prune_count(PruneReason, PktType) const`
    /// (prune_stats.h:105).
    pub fn get_proto_prune_count(&self, reason: PruneReason, typ: u8) -> u64 {
        self.lru_prune_stats[reason as usize].get(typ)
    }
}

/// `FlowDeleteState` (prune_stats.h:132-138).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FlowDeleteState {
    Freelist = 0,
    Allowed = 1,
    Offloaded = 2,
    Blocked = 3,
}

/// Number of `FlowDeleteState` variants (ground `MAX`).
pub const FLOW_DELETE_STATE_COUNT: usize = 4;

/// `FlowDeleteStats` (prune_stats.h:140-158).
#[derive(Default)]
pub struct FlowDeleteStats {
    pub deletes: [u64; FLOW_DELETE_STATE_COUNT],
}

impl FlowDeleteStats {
    /// C `PegCount get_total() const` (prune_stats.h:144-150).
    pub fn get_total(&self) -> u64 {
        let mut total = 0u64;
        for i in 0..FLOW_DELETE_STATE_COUNT {
            total += self.deletes[i];
        }
        total
    }

    /// C `const PegCount& get(FlowDeleteState state) const` (prune_stats.h:152).
    pub fn get(&self, state: FlowDeleteState) -> u64 {
        self.deletes[state as usize]
    }

    /// C `void update(FlowDeleteState state)` (prune_stats.h:154).
    pub fn update(&mut self, state: FlowDeleteState) {
        self.deletes[state as usize] += 1;
    }
}

/// Keep the legacy `LRUPruneStats` alias name referenced by earlier notes.
pub type LegacyLRUPruneStats = LRUPruneStats;