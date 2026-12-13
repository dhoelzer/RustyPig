//! network_inspectors/port_scan/ps_pegs.h — the port_scan peg table and
//! the per-thread peg stats struct (port_scan campaign unit 1; ground:
//! /opt/data/snort3-src/src/network_inspectors/port_scan/ps_pegs.h,
//! 46 L / 1848 B, md5 e62775c89ec7db3fbca67768db5e43e4, trailing
//! newline). HEADER-ONLY seat: the C face has NO .cc — it is a static
//! data header included by ps_module.cc (:27 get_pegs() hands the table
//! out) and ps_module.h (:25 include). The THREAD_LOCAL instance
//! `spstats` (ps_module.h :166 `extern THREAD_LOCAL PsPegStats spstats;`)
//! is a SEAT DEFERRED with the port_scan row — only the struct
//! definition rides here.
//!
//! Fidelity notes:
//! - C `static const PegInfo ps_module_pegs[]` (h :27-:35) ->
//!   `PS_MODULE_PEGS`: FIVE rows (four Sum + one Now) + the
//!   `{ CountType::END, nullptr, nullptr }` terminator in the
//!   load-bearing order (the peg-table law: counts.h :24-:26 "the number
//!   of elements in stats must be the same as the number of elements in
//!   the peg info (and in the same sequence)" — the five PsPegStats
//!   fields mirror the five rows one-for-one). The names/help strings
//!   ride VERBATIM from the C source.
//! - The C `{ nullptr, nullptr }` terminator lands as name:"" help:""
//!   — the landed PegInfo face's terminator posture (the perf_pegs.rs
//!   PERF_MODULE_PEGS twin, the module.rs SIMPLE_PEGS :84-:88 twin).
//! - C `struct PsPegStats` (h :37-:44) -> `PsPegStats`: the FIVE
//!   PegCount fields in the C order. No derived trait: the C struct has
//!   no initializer (default-zeroing is the C aggregate posture; the
//!   thread-local seat owner decides the default).
//! - C `#include "framework/counts.h"` (h :23) rides the landed
//!   `crate::framework::counts::{CountType, PegCount, PegInfo}`; the
//!   `main/snort_types.h` include (h :24) contributes nothing to this
//!   header's faces and rides no face.

use crate::framework::counts::{CountType, PegCount, PegInfo};

/// h :27-:35 `static const PegInfo ps_module_pegs[]` — FOUR Sum rows +
/// one Now row and the `{ CountType::END, nullptr, nullptr }` terminator
/// (h :34). The ordinal order is load-bearing (the peg-table law; the
/// five PsPegStats fields walk it one-for-one).
pub static PS_MODULE_PEGS: [PegInfo; 6] = [
    // h :29 `{ CountType::SUM, "packets", "number of packets processed by port scan" },`
    PegInfo { peg_type: CountType::Sum, name: "packets", help: "number of packets processed by port scan" },
    // h :30 `{ CountType::SUM, "trackers", "number of trackers allocated by port scan" },`
    PegInfo { peg_type: CountType::Sum, name: "trackers", help: "number of trackers allocated by port scan" },
    // h :31 `{ CountType::SUM, "alloc_prunes", "number of trackers pruned on allocation of new tracking" },`
    PegInfo { peg_type: CountType::Sum, name: "alloc_prunes", help: "number of trackers pruned on allocation of new tracking" },
    // h :32 `{ CountType::SUM, "reload_prunes", "number of trackers pruned on reload due to reduced memcap" },`
    PegInfo { peg_type: CountType::Sum, name: "reload_prunes", help: "number of trackers pruned on reload due to reduced memcap" },
    // h :33 `{ CountType::NOW, "bytes_in_use", "number of bytes currently used by portscan" },`
    PegInfo { peg_type: CountType::Now, name: "bytes_in_use", help: "number of bytes currently used by portscan" },
    // h :34 `{ CountType::END, nullptr, nullptr }` — the landed ""-terminator posture (perf_pegs.rs PERF_MODULE_PEGS twin).
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

/// h :37-:44 `struct PsPegStats` — the FIVE PegCount fields in the C
/// order (the field order mirrors PS_MODULE_PEGS rows h :29-:33). The
/// THREAD_LOCAL instance seat (`spstats`, ps_module.h :166) is DEFERRED
/// with the port_scan row.
pub struct PsPegStats
{
    pub packets: PegCount,              // h :39
    pub trackers: PegCount,             // h :40
    pub alloc_prunes: PegCount,         // h :41
    pub reload_prunes: PegCount,        // h :42
    pub bytes_in_use: PegCount,         // h :43
}
