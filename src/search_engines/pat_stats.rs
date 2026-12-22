//! U86 — `search_engines/pat_stats.h` LANDED.
//!
//! Ground (read-only): `/opt/data/snort3-src/src/search_engines/pat_stats.h`
//! 44 L / 1,485 B / md5 `4a524398de0e55dd3357b9e2f038d9ed`.
//!
//! THE GROUND HEADER (measured at the landing):
//!   :23 `#include "framework/counts.h"`        -> framework/counts.rs PegCount (landed :20)
//!   :24 `#include "main/snort_types.h"`        -> THREAD_LOCAL macro (snort_types.h :70-:73)
//!   :28-:37 `struct PatMatQStat`               -> SEVEN PegCount fields (h :30-:36)
//!   :41 `extern THREAD_LOCAL PatMatQStat pmqs;` (namespace snort)
//!
//! THE DEFINITION SEAT (the ONE-HOME law): the C++ DEFINITION of the
//! `pmqs` record lives at src/main/modules.cc:231
//! (`THREAD_LOCAL PatMatQStat pmqs;` inside `namespace snort`), and the
//! Rust record home is ALREADY landed as `PatMatQStatLite` at
//! src/main/modules.rs:1321 (the row-24e seat, REUSED by
//! detection/fp_detect.rs :242/:868). This landing NEVER forks the
//! record: the canonical name face rides here as a re-export shim, and
//! the extern THREAD_LOCAL face lands as a CALLER-OWNED seat below (the
//! perf_pegs.h "SEAT DEFERRED with the owner row" precedent + the
//! data_bus.rs `thread_local!` seat convention; the C global is NEVER
//! re-implemented — the get_counts reinterpret_cast leg at modules.cc
//! :256 has no lawful slot without an aliasing face, the 23c cited
//! deviation re-rides).
//!
//! THE STUB REPLACEMENT: the pre-landing stub declared a FABRICATED
//! `PatStats` name (stub :10-:14, "pat_stats.h:25-40") — the ground
//! struct is `PatMatQStat` (h :28, measured). The stub name has ZERO
//! references in src/ or tests/ (measured at the landing: grep 'PatStats'
//! -> no matches outside the stub itself), so it rides no face and is
//! replaced by the ground name (the authoritative-name law).
//!
//! FIDELITY NOTES:
//! - `PatMatQStat` re-exports `PatMatQStatLite` (modules.rs :1321): the
//!   SEVEN public PegCount fields ride the landed record VERBATIM in the
//!   C order (max_inq :30, tot_inq_flush :31, tot_inq_inserts :32,
//!   tot_inq_overruns :33, tot_inq_uinserts :34, non_qualified_events
//!   :35, qualified_events :36). The landed record's `Default` = the C
//!   aggregate zero-init posture (no C initializer exists; C++
//!   zero-initializes the thread-local storage).
//! - h :41 `extern THREAD_LOCAL PatMatQStat pmqs;` -> the `PMQS`
//!   thread_local seat below + the `pmqs_*` face fns. The seat is
//!   CALLER-OWNED (the statics law): the C++ global is one definition
//!   per thread at the LINKAGE level; the Rust twin is one seat per
//!   thread at the runtime level — the same observable face. The seat
//!   is NEVER reset by this module (the C++ definition zero-inits ONCE
//!   per thread; the Rust seat zero-inits on first access — the same
//!   observed state).
//! - The seven field legs mirror the fp_detect.rs :868-:928 bump legs
//!   (the REUSED seat): this module carries the CANONICAL FACE only;
//!   the bump logic stays with the fp_detect row (ONE-HOME law — the
//!   fp_detect seat is NOT edited).

use crate::framework::counts::PegCount;

// ---------------------------------------------------------------------------
// h :28-:37 `struct PatMatQStat` — the SEVEN PegCount slots.
// ---------------------------------------------------------------------------

/// h :28-:37 `struct PatMatQStat` — the pattern-matcher queue statistics
/// record. The canonical NAME face for the landed record home at
/// src/main/modules.rs:1321 (`PatMatQStatLite`): the SEVEN public PegCount
/// fields ride in the C order (h :30-:36), zero-init = the C aggregate
/// posture (Default).
pub use crate::main::modules::PatMatQStatLite as PatMatQStat;

// ---------------------------------------------------------------------------
// h :41 `extern THREAD_LOCAL PatMatQStat pmqs;` — the caller-owned seat.
// ---------------------------------------------------------------------------

thread_local! {
    /// h :41 the `pmqs` seat: one `PatMatQStat` record per thread,
    /// zero-init (the C++ THREAD_LOCAL definition posture, modules.cc
    /// :231). CALLER-OWNED: the C global is NEVER re-implemented here
    /// (the ONE-HOME law — the record home stays at main/modules.rs
    /// :1321, the definition seat stays with the modules row).
    static PMQS: std::cell::RefCell<PatMatQStat> =
        std::cell::RefCell::new(PatMatQStat::default());
}

/// h :41 `pmqs` — the read face (snapshot, the fp_detect.rs :897-:899
/// `pmqs_snapshot` precedent): a COPY of the thread's record.
pub fn pmqs_snapshot() -> PatMatQStat {
    PMQS.with(|p| *p.borrow())
}

/// h :41 `pmqs` — the write face (the C++ `pmqs.<field> += n` legs at
/// fp_detect.cc :750/:762/:784/:801 etc.): the caller passes a closure
/// over the record; the borrow is held ONLY for the closure's duration
/// (the RefCell borrow discipline — no re-entrant borrow is possible
/// from outside).
pub fn pmqs_with<R>(f: impl FnOnce(&mut PatMatQStat) -> R) -> R {
    PMQS.with(|p| f(&mut p.borrow_mut()))
}
