//! `host_tracker/host_tracker_stats.h` (37 L, md5
//! `6d6c14b2dd6a9ecbbd26821aa10580cb`) — U3 of the host_tracker substrate
//! campaign: the `HostTrackerStats` counters (U2 landed the class core with
//! this file as a stub).
//!
//! Ground: `/opt/data/snort3-src/src/host_tracker/host_tracker_stats.h`
//! (READ-ONLY) + the cc:44 definition.
//!
//! FACES LANDED (ground cites re-measured 2026-12-25 at HEAD 8cce840a):
//!   - HostTrackerStats (h_stats:28-32): `service_adds` / `service_finds`,
//!     both `PegCount`.
//!   - h_stats:34 `extern THREAD_LOCAL struct HostTrackerStats
//!     host_tracker_stats;` + cc:44 `THREAD_LOCAL struct HostTrackerStats
//!     host_tracker_stats;` (the definition; zero-init) — the thread_local!
//!     seat below.
//!
//! DEVIATIONS (CITED-DEV):
//!   1. `PegCount` is REUSED, never re-forked: the landed home is
//!      framework/counts.rs:20 `pub type PegCount = u64;` (the C
//!      `typedef uint64_t PegCount`, framework/counts.h). The brief's
//!      u64 face IS PegCount — single home, ground value verbatim.
//!   2. The C face mutates the global in place (cc:346
//!      `host_tracker_stats.service_adds++;`). The Rust face rides the
//!      search_engines/pat_stats.rs:71-95 `PMQS` thread_local! + RefCell
//!      closure-seat precedent: `with_host_tracker_stats` (mutate) +
//!      `host_tracker_stats_snapshot` (read). The increment sites in
//!      host_tracker.rs call the closure face at EXACTLY the ground cc
//!      sites: service_adds cc:346/cc:452/cc:591, service_finds
//!      cc:493/cc:553/cc:627/cc:677.
//!   3. No peg RENDER face lands: the ground peg subsystem renders the
//!     THREAD_LOCAL at report time (a later layer, NOT landed); this seat
//!     is the storage + the increment/snapshot faces only.
//!   4. THREAD_LOCAL = thread_local (the C48/C49/C52 precedent: snort_types.h
//!      THREAD_LOCAL folds to Rust `thread_local!`).

use crate::framework::counts::PegCount;

/// h_stats:28-32 `struct HostTrackerStats { PegCount service_adds;
/// PegCount service_finds; }` — the two private HostTracker counters
/// (h_stats:24 comment: "private HostTracker data (not installed)").
/// PegCount = framework/counts.rs:20 `pub type PegCount = u64;` (dev 1).
/// `Copy` rides the snapshot face (the counters are plain u64 aggregates;
/// the C struct is a POD).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostTrackerStats {
    /// h_stats:30 `PegCount service_adds;`
    pub service_adds: PegCount,
    /// h_stats:31 `PegCount service_finds;`
    pub service_finds: PegCount,
}

thread_local! {
    /// h_stats:34 extern decl + cc:44 `THREAD_LOCAL struct HostTrackerStats
    /// host_tracker_stats;` — one zero-init record per thread (the C++
    /// THREAD_LOCAL definition posture; dev 2/dev 4). RefCell seat per the
    /// search_engines/pat_stats.rs:76-77 `PMQS` precedent.
    static HOST_TRACKER_STATS: std::cell::RefCell<HostTrackerStats> =
        std::cell::RefCell::new(HostTrackerStats::default());
}

/// The mutate face (dev 2): the caller passes a closure over the thread's
/// record; the borrow is held ONLY for the closure's duration (the
/// RefCell borrow discipline — the pat_stats.rs:88-95 `pmqs_with`
/// precedent). The ground increment sites ride this face:
/// `with_host_tracker_stats(|s| s.service_adds += 1);` etc.
pub fn with_host_tracker_stats<R>(f: impl FnOnce(&mut HostTrackerStats) -> R) -> R {
    HOST_TRACKER_STATS.with(|s| f(&mut s.borrow_mut()))
}

/// The read face (dev 2): a COPY of the thread's record (the
/// pat_stats.rs:82-84 `pmqs_snapshot` precedent). The twin tests delta
/// against this face.
pub fn host_tracker_stats_snapshot() -> HostTrackerStats {
    HOST_TRACKER_STATS.with(|s| *s.borrow())
}