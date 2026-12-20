//! Faithful Rust port of the ground `PacketCount` / `pc_names[]` /
//! THREAD_LOCAL `pc` block from `utils/stats.{h,cc}` (ground @ fe29cbe):
//!
//! - `utils/stats.h:37-90` — `struct PacketCount` (34 `PegCount` fields,
//!   the FIXIT-L "split this out into appropriate modules" global counter
//!   block).
//! - `utils/stats.h:92` — `extern const PegInfo pc_names[];`
//! - `utils/stats.cc:65` — `THREAD_LOCAL PacketCount pc;` (zero-init; the
//!   C++ THREAD_LOCAL global is value-initialized).
//! - `utils/stats.cc:137-175` — `const PegInfo pc_names[]` (34 rows +
//!   `{ CountType::END, nullptr, nullptr }` sentinel at :173).
//!
//! THE RUST POSTURE:
//! - `PacketCount` lands as a `Default`-zeroed plain struct (C++ value-init
//!   of the THREAD_LOCAL global is zero; `#[derive(Default)]` mirrors it).
//! - `pc_names[]` lands as `PC_NAMES: [PegInfo; 35]` — the 34 named rows
//!   verbatim + the END sentinel rendered in the landed Rust convention
//!   (`PegInfo { peg_type: CountType::End, name: "", help: "" }`; the
//!   framework/module.rs:89 and reload_survivor_subscriptions.rs:927
//!   precedents — the Rust `PegInfo` face has no Option name/help slot).
//! - THREAD_LOCAL `pc` lands as `std::thread_local!` + `RefCell` (the
//!   memory_module.rs:195 thread-local precedent). The C `(PegCount*)&pc`
//!   aliased-pointer posture has NO lawful Rust slot for a thread-local
//!   (cited deviation — the lru_cache_shared.rs:282 flatten precedent), so
//!   the read face is the caller-threaded `pc_snapshot()` flatten.
//!
//! This closes the Unit-15 documented seam in detection_module.rs
//! (get_pegs/get_counts -> None) — the ground faces
//! `DetectionModule::get_pegs() { return pc_names; }` (detection_module.h:39)
//! and `get_counts() { return (PegCount*)&pc; }` (:42) now have real twins.

use crate::framework::counts::{CountType, PegCount, PegInfo};

/// Ground `struct PacketCount` (utils/stats.h:37-90) — 34 fields, field
/// order EXACT (the struct is reinterpreted as a flat PegCount array by the
/// C walkers; field order is load-bearing).
#[derive(Clone, Copy, Debug, Default)]
pub struct PacketCount {
    pub analyzed_pkts: PegCount,        // h:39
    pub hard_evals: PegCount,           // h:40
    pub raw_searches: PegCount,         // h:41
    pub cooked_searches: PegCount,      // h:42
    pub pkt_searches: PegCount,         // h:43
    pub alt_searches: PegCount,         // h:44
    pub pdu_searches: PegCount,         // h:45
    pub file_searches: PegCount,        // h:46
    pub offloads: PegCount,             // h:47
    pub alert_pkts: PegCount,           // h:48
    pub total_alert_pkts: PegCount,     // h:49
    pub log_pkts: PegCount,             // h:50
    pub pass_pkts: PegCount,            // h:51
    pub match_limit: PegCount,          // h:52
    pub queue_limit: PegCount,          // h:53
    pub log_limit: PegCount,            // h:54
    pub event_limit: PegCount,          // h:55
    pub alert_limit: PegCount,          // h:56
    pub context_stalls: PegCount,       // h:57
    pub offload_busy: PegCount,         // h:58
    pub onload_waits: PegCount,         // h:59
    pub offload_fallback: PegCount,     // h:60
    pub offload_failures: PegCount,     // h:61
    pub offload_suspends: PegCount,     // h:62
    pub cont_creations: PegCount,       // h:63
    pub cont_recalls: PegCount,         // h:64
    pub cont_flows: PegCount,           // h:65
    pub cont_evals: PegCount,           // h:66
    pub cont_matches: PegCount,         // h:67
    pub cont_mismatches: PegCount,      // h:68
    pub cont_max_num: PegCount,         // h:69
    pub cont_match_distance: PegCount,  // h:70
    pub cont_mismatch_distance: PegCount, // h:71
    pub buf_dumps: PegCount,            // h:72
}

impl PacketCount {
    /// The zero-init face — `PacketCount::default()` is not const-callable
    /// (the trait default is not a const fn), and the C THREAD_LOCAL global
    /// utils/stats.cc:65 is zero-init by value-initialization. Mirrors it.
    pub const fn new() -> PacketCount {
        PacketCount {
            analyzed_pkts: 0,
            hard_evals: 0,
            raw_searches: 0,
            cooked_searches: 0,
            pkt_searches: 0,
            alt_searches: 0,
            pdu_searches: 0,
            file_searches: 0,
            offloads: 0,
            alert_pkts: 0,
            total_alert_pkts: 0,
            log_pkts: 0,
            pass_pkts: 0,
            match_limit: 0,
            queue_limit: 0,
            log_limit: 0,
            event_limit: 0,
            alert_limit: 0,
            context_stalls: 0,
            offload_busy: 0,
            onload_waits: 0,
            offload_fallback: 0,
            offload_failures: 0,
            offload_suspends: 0,
            cont_creations: 0,
            cont_recalls: 0,
            cont_flows: 0,
            cont_evals: 0,
            cont_matches: 0,
            cont_mismatches: 0,
            cont_max_num: 0,
            cont_match_distance: 0,
            cont_mismatch_distance: 0,
            buf_dumps: 0,
        }
    }

    /// The flattened per-field array (field order EXACT — the C walkers
    /// reinterpret `(PegCount*)&pc` as a flat array). The lru_cache_shared.rs:282
    /// flatten precedent.
    pub fn flatten(&self) -> [PegCount; 34] {
        [
            self.analyzed_pkts,
            self.hard_evals,
            self.raw_searches,
            self.cooked_searches,
            self.pkt_searches,
            self.alt_searches,
            self.pdu_searches,
            self.file_searches,
            self.offloads,
            self.alert_pkts,
            self.total_alert_pkts,
            self.log_pkts,
            self.pass_pkts,
            self.match_limit,
            self.queue_limit,
            self.log_limit,
            self.event_limit,
            self.alert_limit,
            self.context_stalls,
            self.offload_busy,
            self.onload_waits,
            self.offload_fallback,
            self.offload_failures,
            self.offload_suspends,
            self.cont_creations,
            self.cont_recalls,
            self.cont_flows,
            self.cont_evals,
            self.cont_matches,
            self.cont_mismatches,
            self.cont_max_num,
            self.cont_match_distance,
            self.cont_mismatch_distance,
            self.buf_dumps,
        ]
    }
}

/// Ground `const PegInfo pc_names[]` (utils/stats.cc:137-175) — 34 rows;
/// the `{ CountType::END, nullptr, nullptr }` sentinel (:173) rides the
/// LANDED table convention (the memory_module.rs:169 MEM_PEGS precedent —
/// the sentinel is dropped; the walkers bound-clamp and skip the End arm
/// at module.rs:505). Row order matches `PacketCount` field order EXACTLY
/// (the C walkers pair them by index).
pub static PC_NAMES: [PegInfo; 34] = [
    PegInfo { peg_type: CountType::Now, name: "analyzed", help: "total packets processed" },                       // cc:139
    PegInfo { peg_type: CountType::Sum, name: "hard_evals", help: "non-fast pattern rule evaluations" },           // cc:140
    PegInfo { peg_type: CountType::Sum, name: "raw_searches", help: "fast pattern searches in raw packet data" },  // cc:141
    PegInfo { peg_type: CountType::Sum, name: "cooked_searches", help: "fast pattern searches in cooked packet data" }, // cc:142
    PegInfo { peg_type: CountType::Sum, name: "pkt_searches", help: "fast pattern searches in packet data" },      // cc:143
    PegInfo { peg_type: CountType::Sum, name: "alt_searches", help: "alt fast pattern searches in packet data" },  // cc:144
    PegInfo { peg_type: CountType::Sum, name: "pdu_searches", help: "fast pattern searches in service buffers" },  // cc:145
    PegInfo { peg_type: CountType::Sum, name: "file_searches", help: "fast pattern searches in file buffer" },     // cc:146
    PegInfo { peg_type: CountType::Sum, name: "offloads", help: "fast pattern searches that were offloaded" },     // cc:147
    PegInfo { peg_type: CountType::Sum, name: "alerts", help: "alerts not including IP reputation" },              // cc:148
    PegInfo { peg_type: CountType::Sum, name: "total_alerts", help: "alerts including IP reputation" },            // cc:149
    PegInfo { peg_type: CountType::Sum, name: "logged", help: "logged packets" },                                  // cc:150
    PegInfo { peg_type: CountType::Sum, name: "passed", help: "passed packets" },                                  // cc:151
    PegInfo { peg_type: CountType::Sum, name: "match_limit", help: "fast pattern matches not processed" },         // cc:152
    PegInfo { peg_type: CountType::Sum, name: "queue_limit", help: "events not queued because queue full" },       // cc:153
    PegInfo { peg_type: CountType::Sum, name: "log_limit", help: "events queued but not logged" },                 // cc:154
    PegInfo { peg_type: CountType::Sum, name: "event_limit", help: "events filtered" },                            // cc:155
    PegInfo { peg_type: CountType::Sum, name: "alert_limit", help: "events previously triggered on same PDU" },    // cc:156
    PegInfo { peg_type: CountType::Sum, name: "context_stalls", help: "times processing stalled to wait for an available context" }, // cc:157
    PegInfo { peg_type: CountType::Sum, name: "offload_busy", help: "times offload was not available" },           // cc:158
    PegInfo { peg_type: CountType::Sum, name: "onload_waits", help: "times processing waited for onload to complete" }, // cc:159
    PegInfo { peg_type: CountType::Sum, name: "offload_fallback", help: "fast pattern offload search fallback attempts" }, // cc:160
    PegInfo { peg_type: CountType::Sum, name: "offload_failures", help: "fast pattern offload search failures" },  // cc:161
    PegInfo { peg_type: CountType::Sum, name: "offload_suspends", help: "fast pattern search suspends due to offload context chains" }, // cc:162
    PegInfo { peg_type: CountType::Sum, name: "cont_creations", help: "total number of continuations created" },   // cc:163
    PegInfo { peg_type: CountType::Sum, name: "cont_recalls", help: "total number of continuations recalled" },    // cc:164
    PegInfo { peg_type: CountType::Sum, name: "cont_flows", help: "total number of flows using continuation" },    // cc:165
    PegInfo { peg_type: CountType::Sum, name: "cont_evals", help: "total number of condition-met continuations" }, // cc:166
    PegInfo { peg_type: CountType::Sum, name: "cont_matches", help: "total number of continuations matched" },     // cc:167
    PegInfo { peg_type: CountType::Sum, name: "cont_mismatches", help: "total number of continuations mismatched" }, // cc:168
    PegInfo { peg_type: CountType::Max, name: "cont_max_num", help: "peak number of simultaneous continuations per flow" }, // cc:169
    PegInfo { peg_type: CountType::Sum, name: "cont_match_distance", help: "total number of bytes jumped over by matched continuations" }, // cc:170
    PegInfo { peg_type: CountType::Sum, name: "cont_mismatch_distance", help: "total number of bytes jumped over by mismatched continuations" }, // cc:171
    PegInfo { peg_type: CountType::Sum, name: "buf_dumps", help: "total number of IPS buffers collected from matched rules" }, // cc:172
];

/// Ground `THREAD_LOCAL PacketCount pc;` (utils/stats.cc:65) — zero-init,
/// one per thread. The Rust twin is a thread-local `RefCell` (the
/// memory_module.rs:195 thread-local precedent).
std::thread_local! {
    static PC: std::cell::RefCell<PacketCount> = const { std::cell::RefCell::new(PacketCount::new()) };
}

/// The flattened snapshot of the current thread's `pc` — the Rust read face
/// for the C `(PegCount*)&pc` aliased-pointer posture (cited deviation: a
/// thread-local has no `'static` lifetime; the flatten rides the
/// lru_cache_shared.rs:282 precedent).
pub fn pc_snapshot() -> [PegCount; 34] {
    PC.with(|cell| cell.borrow().flatten())
}

/// Mutate the current thread's `pc` (the C `(PegCount*)&pc` write posture;
/// the closure receives the live struct).
pub fn with_pc<R>(f: impl FnOnce(&mut PacketCount) -> R) -> R {
    PC.with(|cell| f(&mut cell.borrow_mut()))
}