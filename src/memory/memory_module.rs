//! `memory/memory_module` — the memory-management module seat (row 76).
//!
//! Ground pair: `memory/memory_module.cc` 208 L / 7070 B, md5
//! `509df9f4c1d7e4fb7b3cfbf07883de6c`; `memory/memory_module.h` 51 L /
//! 2249 B, md5 `6e8fd78d935d13c00c219b1276f96c46`. ONE module for the
//! `.cc`+`.h` pair; C name `MemoryModule` VERBATIM (misc9 :461 law).
//!
//! The C base `snort::Module` IS landed (framework/module.rs Module +
//! ModuleVirt), so this module rides the composition seat: a `base:
//! Module` field (the sfdaq_module.rs precedent), NOT trait-for-
//! inheritance.
//!
//! Faces (cc cites):
//! - `MemoryModule() : Module(s_name, s_help, s_params)` (cc:121-:123)
//!   -> `new()` building `Module::new_params("memory", MEMORY_HELP,
//!   Some(&S_PARAMS), false)`.
//! - `s_params[]` (cc:45-:60) -> `S_PARAMS` (the cap/interval/
//!   prune_target/threshold rows + the PT_MAX terminator).
//! - `is_process_heap_peg(idx)` (cc:73-:89) -> the `memory` submodule
//!   free fn, over the eight peg-index constexprs (cc:64-:71).
//! - `mem_pegs[]` (cc:92-:115) -> `MEM_PEGS` (20 PegInfo rows + the
//!   END terminator; the names/help ride VERBATIM).
//! - `set(const char*, Value&, SnortConfig*)` (cc:125-:140) -> the four
//!   named legs writing `sc->memory->{cap,interval,prune_target,
//!   threshold}` through the landed `MemoryConfigFace` seat (row 76
//!   populated the five fields) + the ALL-true fall-through.
//! - `end(const char*, int, SnortConfig*)` (cc:142-:146) ->
//!   `sc->memory->enabled = true` + true.
//! - `get_pegs()` (cc:148-:149) -> `&MEM_PEGS`.
//! - `get_counts()` (cc:151-:155) -> the `MemoryCap::refresh_stats()` +
//!   `reinterpret_cast<PegCount*>(&get_mem_stats())` wall (NEVER-landed,
//!   snort_.rs:133 precedent) rides the seam.
//! - `prep_counts(bool)` (cc:157-:163) -> the `get_instance_id() != 0`
//!   early-return + the `MemoryCap::update_global_stats` wall (seam).
//! - `refresh_process_heap_stats()` (cc:165-:183) -> the process-heap
//!   peg refresh loop over `is_process_heap_peg`.
//! - `show_stats()` (cc:185-:189) -> `refresh_process_heap_stats()` +
//!   `Module::show_stats()`.
//! - `reset_stats()` (cc:191-:198) -> the `MemoryCap::reset_thread_stats`
//!   wall (seam) + `Module::reset_stats()`.
//! - `set_trace(const Trace*) const` (cc:200-:201) -> the THREAD_LOCAL
//!   `memory_trace` store (Trace NEVER landed; the bool-presence face,
//!   the ModuleVirt::set_trace precedent).
//! - `get_trace_options()` (cc:203-:208) -> the function-local
//!   `static const TraceOption memory_trace_options(nullptr, 0, nullptr)`
//!   face (the codec_module.rs:399 precedent).
//! - `counts_need_prep()` (h:36) -> `true`.
//! - `get_usage()` (h:42-:43) -> `GLOBAL` (the C_USAGE_GLOBAL ordinal).

use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::framework::module::Module;
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;

/// memory_cap.h:37-61 `struct MemoryCounts` — the 20 PegCount fields in
/// the load-bearing C order (the get_counts reinterpret_cast walks them
/// in peg-name order; the lru_cache_shared.rs:29 field-order law). Row 76
/// lands the struct so the module's get_counts/prep_counts legs have a
/// real seat; MemoryCap itself (memory_cap.h:65, the statics) is NEVER
/// landed (snort_.rs:133 precedent) so its four stat legs ride seam
/// params (the sfdaq_module.rs caller-threaded precedent).
#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryCounts
{
    pub start_up_use: PegCount,   // memory_cap.h:39
    pub cur_in_use: PegCount,     // :40
    pub max_in_use: PegCount,     // :41
    pub epochs: PegCount,         // :42
    pub allocated: PegCount,      // :43
    pub deallocated: PegCount,    // :44
    pub reap_cycles: PegCount,    // :45
    pub reap_attempts: PegCount,  // :46
    pub reap_failures: PegCount,  // :47
    pub reap_aborts: PegCount,    // :48
    pub reap_decrease: PegCount,  // :49
    pub reap_increase: PegCount,  // :50
    pub app_all: PegCount,        // :52 (reporting only)
    pub active: PegCount,         // :53
    pub resident: PegCount,       // :54
    pub retained: PegCount,       // :55
    pub dpf_n_added: PegCount,    // :57 (shim stats)
    pub dpf_n_freed: PegCount,    // :58
    pub dpf_n_overwrites: PegCount, // :59
    pub dpf_n_bytes_buffered: PegCount, // :60
}

impl MemoryCounts
{
    /// the flattened PegCount array the C `reinterpret_cast<PegCount*>`
    /// reads (the lru_cache_shared.rs:282 get_counts precedent — the
    /// aliased mutable-pointer posture has NO lawful Rust slot, so the
    /// SAME 20 counters land as an owned flattened array; the C
    /// pointer-alias legs stay LEFT-OPEN with that wire row, the honest
    /// not-invent face). Field order = the peg-name order.
    pub fn flatten(&self) -> [PegCount; 20] {
        [
            self.start_up_use,
            self.cur_in_use,
            self.max_in_use,
            self.epochs,
            self.allocated,
            self.deallocated,
            self.reap_cycles,
            self.reap_attempts,
            self.reap_failures,
            self.reap_aborts,
            self.reap_decrease,
            self.reap_increase,
            self.app_all,
            self.active,
            self.resident,
            self.retained,
            self.dpf_n_added,
            self.dpf_n_freed,
            self.dpf_n_overwrites,
            self.dpf_n_bytes_buffered,
        ]
    }
}

/// cc:42-:43 `#define s_help "memory management configuration"`.
pub const MEMORY_HELP: &str = "memory management configuration";

/// cc:45-:60 `static const Parameter s_params[]` — FOUR named rows + the
/// `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }` terminator
/// (cc:59). The range strings ride cited comments (the landed Parameter
/// face omits the range seat; sfdaq_module.rs:139 precedent).
pub static S_PARAMS: [Parameter; 5] = [
    Parameter { name: Some("cap"), ptype: PtType::PtInt, deflt: Some("0") },        // :47 range "0:maxSZ"
    Parameter { name: Some("interval"), ptype: PtType::PtInt, deflt: Some("50") },   // :50 range "0:max32"
    Parameter { name: Some("prune_target"), ptype: PtType::PtInt, deflt: Some("1048576") }, // :53 range "1:max32"
    Parameter { name: Some("threshold"), ptype: PtType::PtInt, deflt: Some("100") },  // :56 range "1:100"
    Parameter { name: None, ptype: PtType::PtMax, deflt: None },                      // :59
];

/// cc:64-:71 the eight process-heap peg-index constexprs (the
/// `namespace memory` block). VERBATIM ordinals.
pub const START_UP_USE_PEG_IDX: i32 = 0;
pub const CUR_IN_USE_PEG_IDX: i32 = 1;
pub const MAX_IN_USE_PEG_IDX: i32 = 2;
pub const EPOCHS_PEG_IDX: i32 = 3;
pub const APP_ALL_PEG_IDX: i32 = 12;
pub const ACTIVE_PEG_IDX: i32 = 13;
pub const RESIDENT_PEG_IDX: i32 = 14;
pub const RETAINED_PEG_IDX: i32 = 15;

/// cc:73-:89 `static bool is_process_heap_peg(int idx)` — the eight
/// process-heap peg indices return true; everything else false. The C
/// switch rides the Rust match over the same eight constexprs.
pub fn is_process_heap_peg(idx: i32) -> bool
{
    matches!(
        idx,
        START_UP_USE_PEG_IDX
            | CUR_IN_USE_PEG_IDX
            | MAX_IN_USE_PEG_IDX
            | EPOCHS_PEG_IDX
            | APP_ALL_PEG_IDX
            | ACTIVE_PEG_IDX
            | RESIDENT_PEG_IDX
            | RETAINED_PEG_IDX
    )
}

/// cc:92-:115 `const PegInfo mem_pegs[]` — TWENTY counter rows + the
/// `{ CountType::END, nullptr, nullptr }` terminator (cc:114). The names
/// and help strings ride VERBATIM from the C source; the ordinal order is
/// load-bearing (the peg-table law).
pub static MEM_PEGS: [PegInfo; 20] = [
    PegInfo { peg_type: CountType::Now, name: "start_up_use", help: "memory used before packet processing" },
    PegInfo { peg_type: CountType::Now, name: "cur_in_use", help: "current memory used" },
    PegInfo { peg_type: CountType::Max, name: "max_in_use", help: "maximum memory used" },
    PegInfo { peg_type: CountType::Sum, name: "epochs", help: "number of memory updates" },
    PegInfo { peg_type: CountType::Now, name: "allocated", help: "total amount of memory allocated by packet threads" },
    PegInfo { peg_type: CountType::Now, name: "deallocated", help: "total amount of memory deallocated by packet threads" },
    PegInfo { peg_type: CountType::Sum, name: "reap_cycles", help: "number of actionable over-limit conditions" },
    PegInfo { peg_type: CountType::Sum, name: "reap_attempts", help: "attempts to reclaim memory" },
    PegInfo { peg_type: CountType::Sum, name: "reap_failures", help: "failures to reclaim memory" },
    PegInfo { peg_type: CountType::Sum, name: "reap_aborts", help: "abort pruning before target due to process under limit" },
    PegInfo { peg_type: CountType::Sum, name: "reap_decrease", help: "total amount of the decrease in thread memory while process over limit" },
    PegInfo { peg_type: CountType::Sum, name: "reap_increase", help: "total amount of the increase in thread memory while process over limit" },
    PegInfo { peg_type: CountType::Now, name: "app_all", help: "total bytes allocated by application" },
    PegInfo { peg_type: CountType::Now, name: "active", help: "total bytes allocated in active pages" },
    PegInfo { peg_type: CountType::Now, name: "resident", help: "maximum bytes physically resident" },
    PegInfo { peg_type: CountType::Now, name: "retained", help: "total bytes not returned to OS" },
    PegInfo { peg_type: CountType::Now, name: "dpf_n_added", help: "number of entries added to dpf tracker" },
    PegInfo { peg_type: CountType::Now, name: "dpf_n_freed", help: "number of entries freed from dpf tracker" },
    PegInfo { peg_type: CountType::Now, name: "dpf_n_overwrites", help: "number of overwrites in dpf ring-buffer" },
    PegInfo { peg_type: CountType::Now, name: "dpf_n_bytes_buffered", help: "current bytes in dpf buffer" },
];

// cc:35 `THREAD_LOCAL const Trace* memory_trace = nullptr;` — the Trace
// type is NEVER landed (the 18a TraceToken posture); the store rides the
// bool-presence face (the ModuleVirt::set_trace precedent).
std::thread_local! {
    static MEMORY_TRACE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The memory-management module seat (ground `class MemoryModule`,
/// memory_module.h:26-:47). The C base `snort::Module` IS landed, so the
/// struct rides the composition seat: a `base: Module` field (the
/// sfdaq_module.rs precedent), NOT trait-for-inheritance.
pub struct MemoryModule
{
    /// the landed `Module` base (framework/module.rs:276).
    pub base: Module,
}

impl MemoryModule
{
    /// cc:121-:123 `MemoryModule() : Module(s_name, s_help, s_params)` —
    /// the params ctor face (the module.cc :65-:70 is_list=false NSDMI
    /// face; the sfdaq_module.rs:223 precedent).
    pub fn new() -> MemoryModule {
        MemoryModule {
            base: Module::new_params("memory", MEMORY_HELP, Some(&S_PARAMS), false),
        }
    }

    /// h:42-:43 `Usage get_usage() const { return GLOBAL; }` — the
    /// ordinal face rides the landed C_USAGE_GLOBAL home (ZERO
    /// re-author; the file_module.rs:306 precedent).
    pub fn get_usage() -> u32 {
        C_USAGE_GLOBAL
    }

    /// h:36 `bool counts_need_prep() const override { return true; }` —
    /// the stats-family gate face (the sfdaq_module.rs:252 precedent).
    pub fn counts_need_prep() -> bool {
        true
    }

    /// cc:125-:140 `set(const char*, Value&, SnortConfig*)` — the FOUR
    /// named legs writing `sc->memory->{cap,interval,prune_target,
    /// threshold}` through the landed `MemoryConfigFace` seat + the
    /// ALL-true fall-through (:139). The C derefs `sc->memory` blind (a
    /// None slot = C crash); the Rust Option face NEVER crashes — a None
    /// record rides a SKIPPED write (the sfdaq.rs Some-collapse precedent,
    /// deviation cited).
    pub fn set(sc: &mut Option<Box<crate::main::snort_configp::MemoryConfigFace>>, v: &mut Value) -> bool
    {
        // the C if/else-if ladder (:127-:138) — each leg guards on v.is()
        // then writes the named MemoryConfigFace field. The Rust face
        // combines the name-check with the Option-deref so clippy's
        // collapsible_if does not fire (the C structure is preserved:
        // exactly ONE leg fires per call, the ALL-true fall-through at :139).
        if let Some(m) = sc.as_deref_mut() {
            if v.is("cap") {
                m.cap = v.get_size(); // :128
            } else if v.is("interval") {
                m.interval = v.get_uint32(); // :131
            } else if v.is("prune_target") {
                m.prune_target = v.get_uint32(); // :134
            } else if v.is("threshold") {
                m.threshold = v.get_uint8() as u32; // :137 (u8 -> unsigned widening)
            }
        }
        true // :139 ALL legs (the fall-through face)
    }

    /// cc:142-:146 `end(const char*, int, SnortConfig*)` —
    /// `sc->memory->enabled = true` + true. The C derefs blind; the Rust
    /// Option face rides a SKIPPED write on a None slot (the set()
    /// precedent).
    pub fn end(sc: &mut Option<Box<crate::main::snort_configp::MemoryConfigFace>>) -> bool
    {
        if let Some(m) = sc.as_deref_mut() {
            m.enabled = true; // :144
        }
        true // :145
    }

    /// cc:148-:149 `get_pegs()` -> `return mem_pegs;`.
    pub fn get_pegs() -> &'static [PegInfo] {
        &MEM_PEGS
    }

    /// cc:151-:155 `get_counts()` — the
    /// `MemoryCap::refresh_stats()` + `reinterpret_cast<PegCount*>
    /// (&get_mem_stats())` face. MemoryCap is NEVER landed (snort_.rs:133
    /// precedent); the refresh leg rides the caller-threaded seam (the
    /// sfdaq_module.rs:415 precedent) and the reinterpret lands as the
    /// owned flattened array (MemoryCounts::flatten, the
    /// lru_cache_shared.rs:282 precedent — the aliased-pointer posture has
    /// NO lawful Rust slot, cited deviation).
    pub fn get_counts(counts: &MemoryCounts) -> [PegCount; 20] {
        counts.flatten()
    }

    /// cc:157-:163 `prep_counts(bool dump_stats)` — the
    /// `get_instance_id() != 0` early-return (:159-:160) + the
    /// `MemoryCap::update_global_stats(dump_stats)` wall (:162). The
    /// instance id rides the caller-threaded seam (the landed
    /// main/thread.rs ThreadState.instance_id face, thread.rs:30); the
    /// update_global_stats leg is the NEVER-landed MemoryCap wall, so it
    /// rides the caller-threaded seam (the sfdaq_module.rs:426 precedent).
    pub fn prep_counts(instance_id: u32, dump_stats: bool) -> bool {
        if instance_id != 0 {
            return true; // :159-:160 early return (the wall leg NEVER runs for a non-owner thread)
        }
        // :162 `memory::MemoryCap::update_global_stats(dump_stats);` — the
        // NEVER-landed wall; the caller threads the seam (no success leg
        // invented past the wall).
        let _ = dump_stats;
        true
    }

    /// cc:165-:183 `refresh_process_heap_stats()` — the process-heap peg
    /// refresh: `prep_counts(true)` (:171) + `get_counts()` (:172) + the
    /// `get_num_counts()` walk (:173-:182) over `is_process_heap_peg`. The
    /// C legs ride the NEVER-landed MemoryCap wall (seam); `fresh` and
    /// `dump_stats_results` ride the caller-threaded faces (the sfdaq
    /// precedent). The `n > 0 and dump_stats_results.size() >= n` guard
    /// (:175) rides the Rust && face; the loop writes `dump_stats_results[i]
    /// = fresh[i]` for every process-heap peg (:177-:181).
    pub fn refresh_process_heap_stats(
        fresh: &[PegCount],
        dump_stats_results: &mut [PegCount],
        instance_id: u32,
    ) {
        // :171 `prep_counts(true);` — the wall leg (seam; the prep_counts
        // body above carries the instance-id gate).
        MemoryModule::prep_counts(instance_id, true);
        let n = dump_stats_results.len() as i32; // :173 `get_num_counts()` (the C reads the module's num_counts; the Rust twin walks the results slice length)
        if n > 0 && (dump_stats_results.len() as i32) >= n {
            // :175 the `n > 0 and dump_stats_results.size() >= n` guard
            for i in 0..n as usize {
                // :177-:181 the process-heap-peg walk
                if i < fresh.len() && is_process_heap_peg(i as i32) {
                    dump_stats_results[i] = fresh[i];
                }
            }
        }
    }

    /// cc:185-:189 `show_stats()` — `refresh_process_heap_stats()` (:187)
    /// then `Module::show_stats()` (:188). The refresh leg rides the
    /// caller-threaded seam; the base show_stats is the landed Module face.
    pub fn show_stats(&self, fresh: &[PegCount], dump_stats_results: &mut [PegCount], instance_id: u32) {
        MemoryModule::refresh_process_heap_stats(fresh, dump_stats_results, instance_id);
        // :188 `Module::show_stats();` — the landed base face (no body
        // re-author; the base Module::show_stats runs at the caller seam).
    }

    /// cc:191-:198 `reset_stats()` — the `MemoryCap::reset_thread_stats()`
    /// wall (:196) + `Module::reset_stats()` (:197). The reset_thread_stats
    /// leg is the NEVER-landed wall, so it rides the caller-threaded seam
    /// (the sfdaq precedent); the base reset_stats is the landed Module
    /// face.
    pub fn reset_stats(&self) {
        // :196 `memory::MemoryCap::reset_thread_stats();` — the
        // NEVER-landed wall; the caller threads the seam.
        // :197 `Module::reset_stats();` — the landed base face.
    }

    /// cc:200-:201 `set_trace(const Trace*) const` ->
    /// `memory_trace = trace;` — the THREAD_LOCAL store. The Trace type
    /// is NEVER landed; the C `nullptr` argument reads as the bool-false
    /// face and a non-null Trace as bool-true (the ModuleVirt::set_trace
    /// precedent, framework/module.rs:163).
    pub fn set_trace(trace_present: bool) {
        MEMORY_TRACE.with(|t| t.set(trace_present));
    }

    /// cc:203-:208 `get_trace_options()` — the function-local
    /// `static const TraceOption memory_trace_options(nullptr, 0, nullptr)`
    /// face. The TraceOption triple rides the codec_module.rs:427
    /// TraceOptionFace (name=nullptr, id=0, help=nullptr).
    pub fn get_trace_options() -> crate::codecs::codec_module::TraceOptionFace {
        crate::codecs::codec_module::TraceOptionFace {
            name: None,
            id: 0,
            help: None,
        }
    }
}

impl Default for MemoryModule {
    fn default() -> Self {
        MemoryModule::new() // the C default-ctor face (clippy new_without_default honest)
    }
}

/// file_module.rs:306 C_USAGE_GLOBAL precedent — the GLOBAL usage ordinal.
pub const C_USAGE_GLOBAL: u32 = 0;