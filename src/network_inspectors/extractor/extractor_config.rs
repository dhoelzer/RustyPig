//! Port of snort3
//! `network_inspectors/extractor/extractor.h` (137 L / 3896 B /
//! md5 `8679447f41e0905351f0e23ad124e3e3`) — the extractor config
//! seat: `ServiceConfig` (h:39-:50), `ExtractorConfig` (h:52-:59),
//! `extractor_pegs` (h:61-:65), `ExtractorStats` (h:67-:70) and the
//! two thread-local stats globals (h:74-:75). The `ServiceConfig::
//! clear()` body rides `network_inspectors/extractor/extractor.cc`
//! (406 L / 11075 B / md5 `ba156010d6027e2a3b44c920fa196010`)
//! cc:97-:104. `SamplingConfig` rides the sibling seat
//! extractor_rate_filter.rs (extractor_rate_filter.h:31-:35). The h:18
//! author line rides verbatim: `extractor.h author Anna Norokh
//! <anorokh@cisco.com>`.
//!
//! DEFERRED (later units):
//! - h:72 `class ExtractorReloadSwapper;` — forward decl only; the
//!   real class (extractor.cc:216) is ALREADY covered by
//!   src/main/reload_tuner.rs (NOT ported here).
//! - h:77-:106 `class ExtractorModule` + h:108-:135 `class Extractor`
//!   — the inspector/module faces are LATER units.
//!
//! Ground test: NONE dedicated. The twin
//! tests/extractor_config_parity_test.rs rides the ground identity +
//! the config defaults + the clear() face + the peg table + the
//! thread-local seats + the landing identity of this file.

use super::extractor_enums::{FormatType, ServiceType, TimeType};
use super::extractor_rate_filter::SamplingConfig;
use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::profiler::profiler_defs::ProfileStats;

// ---------------------------------------------------------------------------
// h:39-:50 `class ServiceConfig` — the per-service config record.
// ---------------------------------------------------------------------------

/// The C `class ServiceConfig` (extractor.h :39-:50): the extractor
/// per-service config record. The h:42 default ctor
/// `ServiceConfig() : service(ServiceType::ANY), tenant_id(0) {}` rides
/// `new()` + `Default` (the extractor_enums.rs default-ctor precedent).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ServiceConfig {
    /// h:45 `ServiceType service;` — the NSDMI-free ctor face (h:42)
    /// rides ANY via Default.
    pub service: ServiceType,
    /// h:46 `uint32_t tenant_id;` — the h:42 ctor face rides 0.
    pub tenant_id: u32,
    /// h:47 `std::vector<std::string> on_events;` — empty at ctor.
    pub on_events: Vec<String>,
    /// h:48 `std::vector<std::string> fields;` — empty at ctor.
    pub fields: Vec<String>,
    /// h:49 `SamplingConfig sampling;` — the sibling-seat record
    /// (extractor_rate_filter.h:31-:35); default 25/1000/600.
    pub sampling: SamplingConfig,
}

impl ServiceConfig {
    /// h:42 `ServiceConfig() : service(ServiceType::ANY), tenant_id(0)
    /// {}` — the default ctor face.
    pub fn new() -> Self {
        ServiceConfig {
            service: ServiceType::new(),
            tenant_id: 0,
            on_events: Vec::new(),
            fields: Vec::new(),
            sampling: SamplingConfig::default(),
        }
    }

    /// cc:97-:104 `void ServiceConfig::clear()` — the reset face,
    /// order-verbatim: service = ANY (cc:99), on_events.clear()
    /// (cc:100), tenant_id = 0 (cc:101), fields.clear() (cc:102),
    /// sampling = SamplingConfig{ } (cc:103).
    pub fn clear(&mut self) {
        self.service = ServiceType::new();
        self.on_events.clear();
        self.tenant_id = 0;
        self.fields.clear();
        self.sampling = SamplingConfig::default();
    }
}

impl Default for ServiceConfig {
    /// The h:42 default ctor rides Default (the extractor_enums.rs
    /// default-ctor precedent).
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// h:52-:59 `struct ExtractorConfig` — the extractor config record.
// ---------------------------------------------------------------------------

/// The C `struct ExtractorConfig` (extractor.h :52-:59): the extractor
/// top-level config record. The C has NO explicit ctor — the five
/// NSDMI faces (h:54-:58) ride `Default`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ExtractorConfig {
    /// h:54 `FormatType formatting = FormatType::CSV;`
    pub formatting: FormatType,
    /// h:55 `std::string output_conn;` — empty string at default.
    pub output_conn: String,
    /// h:56 `TimeType time_formatting = TimeType::UNIX;`
    pub time_formatting: TimeType,
    /// h:57 `bool pick_by_default = true;` — NOTE: rides `true`, NOT
    /// the bool zero-default (the C NSDMI face).
    pub pick_by_default: bool,
    /// h:58 `std::vector<ServiceConfig> protocols;` — empty at default.
    pub protocols: Vec<ServiceConfig>,
}

impl Default for ExtractorConfig {
    /// h:54-:58 — the five NSDMI faces: CSV / "" / UNIX / true / [].
    fn default() -> Self {
        ExtractorConfig {
            formatting: FormatType::new(),
            output_conn: String::new(),
            time_formatting: TimeType::new(),
            pick_by_default: true,
            protocols: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// h:61-:65 `extractor_pegs[]` — the peg table.
// ---------------------------------------------------------------------------

/// h:61-:65 `static const PegInfo extractor_pegs[]` — ONE counter row
/// {SUM, "total_events", "total events processed by extractor"}. The
/// name and help strings ride VERBATIM from the C source; the ordinal
/// order is load-bearing (the peg-table law).
///
/// DEVIATION (house precedent, spec-directed): the C table carries the
/// `{ CountType::END, nullptr, nullptr }` terminator at h:64; the
/// MEM_PEGS precedent (memory_module.rs:169) OMITS the sentinel and
/// this table follows it — `[PegInfo; 1]`, one row, deviation cited.
pub static EXTRACTOR_PEGS: [PegInfo; 1] = [PegInfo {
    peg_type: CountType::Sum,
    name: "total_events",
    help: "total events processed by extractor",
}];

// ---------------------------------------------------------------------------
// h:67-:70 `struct ExtractorStats` — the peg-count record.
// ---------------------------------------------------------------------------

/// h:67-:70 `struct ExtractorStats { PegCount total_events; }` — the
/// single-peg record. The C THREAD_LOCAL definition zero-inits per
/// thread; `Default` = zero = the same observed state (the
/// pat_stats.rs zero-init posture law).
#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
pub struct ExtractorStats {
    /// h:69 `PegCount total_events;`
    pub total_events: PegCount,
}

// ---------------------------------------------------------------------------
// h:74-:75 the thread-local stats globals — the caller-owned seats.
// ---------------------------------------------------------------------------

thread_local! {
    /// h:74 `extern THREAD_LOCAL ExtractorStats extractor_stats;` —
    /// the caller-owned seat (the pat_stats.rs :71 seat law: the C++
    /// global is one definition per thread at the LINKAGE level; the
    /// Rust twin is one seat per thread at the runtime level — the
    /// same observable face). Zero-init on first access = the C++
    /// zero-init definition (the same observed state).
    static EXTRACTOR_STATS: std::cell::RefCell<ExtractorStats> =
        std::cell::RefCell::new(ExtractorStats::default());

    /// h:75 `extern THREAD_LOCAL snort::ProfileStats extractor_perf_stats;`
    /// — the ProfileStats seat (profiler_defs.rs:59; no RAII Profile
    /// ctor seat lands here, so the seat holds the zeroed default —
    /// the perf_monitor.rs :204 precedent).
    static EXTRACTOR_PERF_STATS: std::cell::RefCell<ProfileStats> =
        std::cell::RefCell::new(ProfileStats::default());
}

/// h:74 `extractor_stats` — the read face (snapshot, the pat_stats.rs
/// `pmqs_snapshot` precedent): a COPY of the thread's record.
pub fn extractor_stats_snapshot() -> ExtractorStats {
    EXTRACTOR_STATS.with(|s| *s.borrow())
}

/// h:74 `extractor_stats` — the write face (the C++
/// `extractor_stats.total_events++` legs): the caller passes a
/// closure over the record; the borrow is held ONLY for the closure's
/// duration (the pat_stats.rs `pmqs_with` precedent).
pub fn extractor_stats_with<R>(f: impl FnOnce(&mut ExtractorStats) -> R) -> R {
    EXTRACTOR_STATS.with(|s| f(&mut s.borrow_mut()))
}

/// h:75 `extractor_perf_stats` — the read face (snapshot, the
/// perf_monitor.rs :255 `perfmon_stats` precedent). ProfileStats folds
/// two raw pointers (no Clone derive); both fields are Copy, so the
/// snapshot rebuilds field-by-field.
pub fn extractor_perf_stats_snapshot() -> ProfileStats {
    EXTRACTOR_PERF_STATS.with(|s| {
        let b = s.borrow();
        ProfileStats {
            time: b.time,
            memory: b.memory,
        }
    })
}
