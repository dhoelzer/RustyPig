//! perf_monitor/perf_pegs.h — the performance-monitor peg table and the
//! per-thread peg stats struct (row 113; ground:
//! /opt/data/snort3-src/src/network_inspectors/perf_monitor/perf_pegs.h,
//! 48 L / 1962 B, md5 500336f384966c2a2785f168f1f2a9e1, trailing
//! newline). HEADER-ONLY seat: the C face has NO .cc — it is a static
//! data header included by perf_module.cc (:39, :393 get_pegs() hands
//! the table out), perf_module.h (:28) and flow_ip_tracker.cc. The
//! THREAD_LOCAL instance `pmstats` (perf_monitor.cc :55
//! `THREAD_LOCAL PerfPegStats pmstats;`, extern-cited perf_module.h
//! :138) is a SEAT DEFERRED with the perf_monitor row — only the struct
//! definition rides here.
//!
//! Fidelity notes:
//! - C `static const PegInfo perf_module_pegs[]` (h :28-:36) ->
//!   `PERF_MODULE_PEGS`: FIVE Sum rows + the `{ CountType::END,
//!   nullptr, nullptr }` terminator (h :35) in the load-bearing order
//!   (the peg-table law: counts.h :24-:26 "the number of elements in
//!   stats must be the same as the number of elements in the peg info
//!   (and in the same sequence)" — the five PerfPegStats fields mirror
//!   the five rows one-for-one). The names/help strings ride VERBATIM
//!   from the C source.
//! - The C `{ nullptr, nullptr }` terminator lands as name:"" help:""
//!   — the landed PegInfo face's terminator posture (the module.rs
//!   SIMPLE_PEGS :84-:88 twin, the framework registry seat's :927
//!   sentinel, the sfdaq_module.rs :193 sentinel).
//! - C `struct PerfPegStats` (h :38-:45) -> `PerfPegStats`: the FIVE
//!   PegCount fields in the C order. No derived trait: the C struct has
//!   no initializer (default-zeroing is the C aggregate posture; the
//!   thread-local seat owner decides the default) and Copy would imply
//!   a clone semantic the C seat never exercises.
//! - C `#include "framework/counts.h"` (h :25) rides the landed
//!   `crate::framework::counts::{CountType, PegCount, PegInfo}`; the
//!   `main/snort_types.h` include (h :26) contributes nothing to this
//!   header's faces and rides no face.

use crate::framework::counts::{CountType, PegCount, PegInfo};

/// h :28-:36 `static const PegInfo perf_module_pegs[]` — FIVE Sum rows
/// and the `{ CountType::END, nullptr, nullptr }` terminator (h :35).
/// The ordinal order is load-bearing (the peg-table law; the five
/// PerfPegStats fields walk it one-for-one).
pub static PERF_MODULE_PEGS: [PegInfo; 6] = [
    // h :30 `{ CountType::SUM, "packets", "total packets processed by performance monitor" },`
    PegInfo { peg_type: CountType::Sum, name: "packets", help: "total packets processed by performance monitor" },
    // h :31 `{ CountType::SUM, "flow_tracker_creates", "total number of flow trackers created" },`
    PegInfo { peg_type: CountType::Sum, name: "flow_tracker_creates", help: "total number of flow trackers created" },
    // h :32 `{ CountType::SUM, "flow_tracker_total_deletes", "flow trackers deleted to stay below memcap limit" },`
    PegInfo { peg_type: CountType::Sum, name: "flow_tracker_total_deletes", help: "flow trackers deleted to stay below memcap limit" },
    // h :33 `{ CountType::SUM, "flow_tracker_reload_deletes", "flow trackers deleted due to memcap change on config reload" },`
    PegInfo { peg_type: CountType::Sum, name: "flow_tracker_reload_deletes", help: "flow trackers deleted due to memcap change on config reload" },
    // h :34 `{ CountType::SUM, "flow_tracker_prunes", "flow trackers pruned for reuse by new flows" },`
    PegInfo { peg_type: CountType::Sum, name: "flow_tracker_prunes", help: "flow trackers pruned for reuse by new flows" },
    // h :35 `{ CountType::END, nullptr, nullptr }` — the landed ""-terminator posture (module.rs SIMPLE_PEGS twin).
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

/// h :38-:45 `struct PerfPegStats` — the FIVE PegCount fields in the C
/// order (the field order mirrors PERF_MODULE_PEGS rows h :30-:34).
/// The THREAD_LOCAL instance seat (`pmstats`, perf_monitor.cc :55) is
/// DEFERRED with the perf_monitor row.
pub struct PerfPegStats
{
    pub total_packets: PegCount,              // h :40
    pub flow_tracker_creates: PegCount,       // h :41
    pub flow_tracker_total_deletes: PegCount, // h :42
    pub flow_tracker_reload_deletes: PegCount,// h :43
    pub flow_tracker_prunes: PegCount,        // h :44
}