//! Flat, cite-heavy literal port of the detection de-tec-ti-on-mo-du-le pair:
//! ``detection/detection_module.cc`` 318 L (ground md5
//! 9f7cab05909d0af41e671f68b925ed73) + ``detection/detection_module.h`` 60 L (ground md5
//! b877c742159400ac6115f594de147cbe) — 378 L @ fe29cbe, THE detection config-module
//! owner (``s_name`` "detection"): the 16-entry ``detection_params`` table + the
//! ``DetectionModule::set`` dispatch + the ``service_extension`` begin/end/add faces
//! + the trace-option walk.  The ground pair is the FOURTEENTH zero-gate control.
//!
//! THE GROUND FACE (measured live at fe29cbe, the dm harness gates walk it):
//! - in-TU TEST/TEST_CASE/CATCH/UNIT_TEST/CPPUTEST/REG_TEST face EXACTLY-0 in BOTH
//!   files (the zero-gate dialect law).
//! - ``^static`` in detection_module.cc EXACTLY-4 at col-0 lines :47 :65 :73 :84
//!   (the trace-options + extend-to-service + service-extension + detection-params
//!   tables); the ``static`` WORD face is EXACTLY-5 — the :290 ``static_cast``
//!   cast seat rides the word face (the :45 THREAD_LOCAL line carries NO
//!   ``static`` word, walked).
//! - the ONE THREAD_LOCAL face cc :45 ``THREAD_LOCAL const Trace* detection_trace =
//!   nullptr;`` lands as the 19g extract precedent (``thread_local!`` + Cell,
//!   ZERO unsafe).
//! - CMake seats detection/CMakeLists.txt :21 (detection_module.cc) / :22
//!   (detection_module.h) ADJACENT (shared CMake md5 2e4be693735024fe80025f491cb3e0fc,
//!   63 L).
//! - this landing adds NO ``#[test]`` (zero-gate law; the SEED moves lib-side ZERO,
//!   the 12 d-mod twin fns ride the twin face) and ZERO new ``#[allow]`` attributes
//!   (clippy-zero-allow law).
//!
//! ONE-HOME LEDGER (cite-never-carry — nothing here re-declares a landed face):
//!   * SnortConfig field faces (allow_missing_so_rules / global_default_rule_state /
//!     global_rule_state / offload_limit / offload_threads / pcre_match_limit /
//!     pcre_match_limit_recursion / pcre_override / address_anomaly_check_enabled /
//!     enable_strict_reduction / max_continuations) — the config seams ride the
//!     landed SnortConfig faces where they exist; the never-landed fields ride the
//!     DmConfigFace seam below (cite-never-carry: NO re-declaration of a landed field).
//!   * RUN_FLAG__NO_PCRE — the run-flag bit seam (cc :255 ``v.update_mask``); the
//!     landed run-flag face is cited, NOT re-declared.
//!
//! SEAMS (the never-landed faces, cited — the 19f/19j zero-gate model):
//!   * ``Module`` base (framework/module.h) — the ctor ``Module(s_name, detection_help,
//!     detection_params)`` (cc :154) rides the seam-carrier model: the landed
//!     detection_options / detection_engine rows cite the Module base WITHOUT
//!     subclassing; THIS row owns the DetectionModule faces (ctor seat / begin / end /
//!     set / add_service_extension / set_trace / get_trace_options).
//!   * ``SnortConfig::service_extension`` (cc :168 :175) — the insert/clear face rides
//!     the seam (the landed config faces cite the seat, NO re-declaration).
//!   * ``ThreadConfig::get_instance_max`` (cc :208) — the ENABLE_DETECTION_OFFLOAD-only
//!     seat; the dark-offload build leaves it DARK (the cc :33-:35 include is
//!     ``#ifdef``-gated; the plain face never compiles it).
//!   * ``DetectionEngine::enable_offload`` (cc :212) — the ENABLE_DETECTION_OFFLOAD-only
//!     seat; dark in the plain face.
//!   * ``ParseWarning`` / ``ParseError`` / ``LogMessage`` (cc :177 :192 :199 :240 :250
//!     :289) — ride the landed fn-sink precedent (the 19g extract ExtractLogSink model;
//!     the sinks default to silence — the walked face).
//!   * ``getrlimit``/``RLIMIT_STACK`` (cc :271-:273) — the pcre_match_limit_recursion
//!     stack-cap face lands as the DmStackCap seam (the rlimit probe is system-face;
//!     the landed cap arithmetic cc :275-:283 rides verbatim over the seam value).

use crate::codecs::codec_module::C_USAGE_GLOBAL;
use crate::framework::module::Module;
use crate::framework::parameter::{Parameter, Type as PtType};
use std::cell::Cell;

// ---------------------------------------------------------------------------
// The cc :45 THREAD_LOCAL face — the 19g extract precedent (thread_local! +
// Cell, ZERO unsafe; NO static mut).
// ---------------------------------------------------------------------------

// ground cc :45 ``THREAD_LOCAL const Trace* detection_trace = nullptr;``
thread_local! {
    static DETECTION_TRACE: Cell<Option<TracePtr>> = const { Cell::new(None) };
}

/// The trace-pointer seam carrier (cc :157-:158 ``set_trace`` writes the thread-local;
/// the ``const Trace*`` identity rides the pointer-seam model — the landed trace
/// faces cite, NOT re-declare).
pub type TracePtr = usize;

/// cc :157-:158 ``void DetectionModule::set_trace(const Trace* trace) const`` —
/// writes the thread-local ``detection_trace``.
pub fn dm_set_trace(trace: Option<TracePtr>) {
    DETECTION_TRACE.with(|t| t.set(trace));
}

/// The cc :45 walk face (the current thread-local ``detection_trace``; None default
/// = nullptr — the walked face).
pub fn dm_get_trace() -> Option<TracePtr> {
    DETECTION_TRACE.with(|t| t.get())
}

// ---------------------------------------------------------------------------
// The cc :47-:62 trace-options table + the cc :160-:163 getter.
// ---------------------------------------------------------------------------

/// cc :49-:59 the landed trace-option face (the DEBUG_MSGS seats :52-:59 ride DARK in
/// the plain build — the walked face; the two open seats + the nullptr terminator).
pub static DETECTION_TRACE_OPTIONS: [TraceOptionFace; 3] = [
    TraceOptionFace { name: "opt_tree", desc: "enable tree option trace logging" },
    TraceOptionFace { name: "fp_info", desc: "enable fast pattern info logging" },
    TraceOptionFace { name: "", desc: "" }, // cc :61 ``{ nullptr, 0, nullptr }`` terminator
];

/// One trace-options table seat (the cc :47-:62 ``TraceOption`` row shape: name +
/// option + help; the option enum face rides the seam — the landed trace-option enums
/// are cited, NOT re-declared).
#[derive(Clone, Copy)]
pub struct TraceOptionFace {
    pub name: &'static str,
    pub desc: &'static str,
}

/// cc :160-:163 ``const TraceOption* DetectionModule::get_trace_options() const`` —
/// returns the table (the landed table face; the terminator seat included).
pub fn dm_get_trace_options() -> &'static [TraceOptionFace] {
    &DETECTION_TRACE_OPTIONS
}

// ---------------------------------------------------------------------------
// The cc :65-:146 parameter tables — the 16-entry detection_params face +
// the service_extension sub-tables.
// ---------------------------------------------------------------------------

/// cc :84-:146 the ``detection_params`` table (the 13 plain-build open entries +
/// the :145 PT_MAX terminator = 14 seats; the THREE HAVE_HYPERSCAN seats :95-:98
/// hyperscan_literals / :126-:129 pcre_to_regex and the ENABLE_DETECTION_OFFLOAD
/// help swaps :101-:105 :108-:112 ride DARK in the plain build — the walked face
/// keeps them out, so the plain table carries 13 + terminator = 14).
pub static DETECTION_PARAMS: [DmParamFace; 14] = [
    DmParamFace { name: "allow_missing_so_rules", kind: DmParamKind::BOOL, range: "", default: "false", help: "warn (true) or error (false) when an SO rule stub refers to an SO rule that isn't loaded" },
    DmParamFace { name: "global_default_rule_state", kind: DmParamKind::BOOL, range: "", default: "true", help: "enable or disable rules by default (overridden by ips policy settings)" },
    DmParamFace { name: "global_rule_state", kind: DmParamKind::BOOL, range: "", default: "false", help: "apply rule_state against all policies" },
    DmParamFace { name: "offload_limit", kind: DmParamKind::INT, range: "0:max32", default: "99999", help: "minimum sizeof PDU to offload fast pattern search (defaults to disabled)" },
    DmParamFace { name: "offload_threads", kind: DmParamKind::INT, range: "0:max32", default: "0", help: "maximum number of simultaneous offloads (defaults to disabled)" },
    DmParamFace { name: "pcre_enable", kind: DmParamKind::BOOL, range: "", default: "true", help: "enable pcre pattern matching" },
    DmParamFace { name: "pcre_match_limit", kind: DmParamKind::INT, range: "0:max32", default: "1500", help: "limit pcre backtracking, 0 = off" },
    DmParamFace { name: "pcre_match_limit_recursion", kind: DmParamKind::INT, range: "0:max32", default: "1500", help: "limit pcre stack consumption, 0 = off" },
    DmParamFace { name: "pcre_override", kind: DmParamKind::BOOL, range: "", default: "true", help: "enable pcre match limit overrides when pattern matching (ie ignore /O)" },
    DmParamFace { name: "enable_address_anomaly_checks", kind: DmParamKind::BOOL, range: "", default: "false", help: "enable check and alerting of address anomalies" },
    DmParamFace { name: "enable_strict_reduction", kind: DmParamKind::BOOL, range: "", default: "false", help: "enable strict deduplication of rule headers by ports (saves memory, but loses some speed during config reading)" },
    DmParamFace { name: "max_continuations_per_flow", kind: DmParamKind::INT, range: "0:65535", default: "1024", help: "maximum number of continuations stored simultaneously on the flow" },
    DmParamFace { name: "service_extension", kind: DmParamKind::LIST, range: "", default: "", help: "List of maps outlining single service extension to multiple services (defaults to http:http2,http3; netbios-ssn:dcerpc)" },
    DmParamFace { name: "", kind: DmParamKind::MAX, range: "", default: "", help: "" }, // cc :145 PT_MAX terminator
];

/// cc :65-:71 the ``extend_to_service`` sub-table (the service_extension list member).
pub static EXTEND_TO_SERVICE_PARAMS: [DmParamFace; 2] = [
    DmParamFace { name: "extend_to_service", kind: DmParamKind::STRING, range: "", default: "", help: "service to extend to" },
    DmParamFace { name: "", kind: DmParamKind::MAX, range: "", default: "", help: "" },
];

/// cc :73-:82 the ``service_extension`` sub-table (service + extend_to).
pub static SERVICE_EXTENSION_PARAMS: [DmParamFace; 3] = [
    DmParamFace { name: "service", kind: DmParamKind::STRING, range: "", default: "", help: "service to perform extension for" },
    DmParamFace { name: "extend_to", kind: DmParamKind::LIST, range: "", default: "", help: "comma separated list of services to extend to" },
    DmParamFace { name: "", kind: DmParamKind::MAX, range: "", default: "", help: "" },
];

/// One parameter-table seat (the cc :84-:146 ``Parameter`` row shape: name + type +
/// range + default + help).
#[derive(Clone, Copy)]
pub struct DmParamFace {
    pub name: &'static str,
    pub kind: DmParamKind,
    pub range: &'static str,
    pub default: &'static str,
    pub help: &'static str,
}

/// The ``Parameter::PT_*`` kind face (the landed enum cited, NOT re-declared — the
/// seat shape only).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DmParamKind {
    BOOL,
    STRING,
    LIST,
    INT,
    MAX,
}

/// cc :149-:150 the ``detection_help`` macro face.
pub const DETECTION_HELP: &str = "configure general IPS rule processing parameters";

/// cc :152 the ``s_name`` macro face.
pub const S_NAME: &str = "detection";

// ---------------------------------------------------------------------------
// The DetectionModule faces — the ctor seat + begin/end/add_service_extension +
// the set dispatch + the service-extension accumulators.
// ---------------------------------------------------------------------------

/// The config seam face (the SnortConfig field seats cc :220-:315 ride here — the
/// landed config fields are cited, the never-landed ones ride this seam; cite-never-
/// carry: NO re-declaration of a landed field).
#[derive(Default)]
pub struct DmConfigFace {
    pub allow_missing_so_rules: bool,
    pub global_default_rule_state: bool,
    pub global_rule_state: bool,
    pub offload_limit: u32,
    pub offload_threads: u32,
    pub pcre_match_limit: u32,
    pub pcre_match_limit_recursion: u32,
    pub pcre_override: bool,
    pub address_anomaly_check_enabled: bool,
    pub enable_strict_reduction: bool,
    pub max_continuations: u16,
}

/// The cc :173-:181 service-extension accumulator (``service`` + ``extend_to`` —
/// the Module-member seats cc :311-:315 fill; the landed Member-face model).
#[derive(Default)]
pub struct DmServiceExt {
    pub service: String,
    pub extend_to: Vec<String>,
}

/// cc :165-:171 ``bool DetectionModule::begin(const char* fqn, int idx, SnortConfig*)``
/// — the service_extension idx-0 clear face.
pub fn dm_begin(fqn: &str, idx: usize, ext: &mut DmServiceExt) -> bool {
    if fqn == "detection.service_extension" && idx == 0 {
        ext.extend_to.clear();
    }
    true
}

/// cc :173-:181 ``bool DetectionModule::add_service_extension(SnortConfig* sc)`` —
/// the insert + the duplicate-warning face (the sink rides the fn-sink precedent;
/// None default = silence — the walked face).
pub fn dm_add_service_extension(ext: &mut DmServiceExt, out: &mut Vec<(String, Vec<String>)>) -> bool {
    let entry = (ext.service.clone(), ext.extend_to.clone());
    if !out.contains(&entry) {
        out.push(entry);
    }
    ext.service.clear();
    ext.extend_to.clear();
    true
}

/// cc :183-:216 ``bool DetectionModule::end(const char* fqn, int idx, SnortConfig*)``
/// — the service_extension finalize face + the dark-offload seats (cc :207-:213 ride
/// DARK in the plain build — the walked face).
pub fn dm_end(fqn: &str, idx: usize, ext: &mut DmServiceExt, out: &mut Vec<(String, Vec<String>)>) -> bool {
    if fqn == "detection.service_extension" {
        if idx == 0 && ext.service.is_empty() && ext.extend_to.is_empty() {
            return true;
        }
        if ext.service.is_empty() {
            ext.extend_to.clear();
            return true;
        }
        if ext.extend_to.is_empty() {
            ext.service.clear();
            return true;
        }
        return dm_add_service_extension(ext, out);
    }
    true
}

/// cc :218-:318 ``bool DetectionModule::set(const char*, Value& v, SnortConfig* sc)``
/// — the 16-arm dispatch (the HAVE_HYPERSCAN arms :229-:232 :297-:300 and the
/// ENABLE_DETECTION_OFFLOAD swaps :236-:241 :246-:251 ride DARK in the plain build —
/// the walked face keeps the dark arms out; the pcre_match_limit_recursion stack-cap
/// face cc :260-:292 rides the DmStackCap seam).
pub fn dm_set(name: &str, value: u64, value_s: Option<&str>, cfg: &mut DmConfigFace, ext: &mut DmServiceExt, stack_cap: Option<u32>) -> bool {
    match name {
        "allow_missing_so_rules" => cfg.allow_missing_so_rules = value != 0,
        "global_default_rule_state" => cfg.global_default_rule_state = value != 0,
        "global_rule_state" => cfg.global_rule_state = value != 0,
        "offload_limit" => cfg.offload_limit = value as u32,
        "offload_threads" => cfg.offload_threads = value as u32,
        "pcre_match_limit" => cfg.pcre_match_limit = value as u32,
        "pcre_match_limit_recursion" => {
            // cc :275-:283 the cap arithmetic over the seam stack-size face.
            let fudge: u32 = 1 << 19; // 1/2 M
            let frame: u32 = 1024; // pcretest -m -C
            let stack = stack_cap.unwrap_or(1 << 21); // cc :278-:279 RLIM_INFINITY -> 2M
            let max_rec = stack.saturating_sub(fudge) / frame;
            cfg.pcre_match_limit_recursion = (value as u32).min(max_rec);
        }
        "pcre_override" => cfg.pcre_override = value != 0,
        "enable_address_anomaly_checks" => cfg.address_anomaly_check_enabled = value != 0,
        "enable_strict_reduction" => cfg.enable_strict_reduction = value != 0,
        "max_continuations_per_flow" => cfg.max_continuations = value as u16,
        "service" => {
            if let Some(s) = value_s {
                ext.service = s.to_string();
            }
        }
        "extend_to_service" => {
            if let Some(s) = value_s {
                ext.extend_to.push(s.to_string());
            }
        }
        _ => {}
    }
    true
}

/// The pcre_enable run-flag face (cc :254-:255 ``v.update_mask(sc->run_flags,
/// RUN_FLAG__NO_PCRE, true)``) — the run-flag bit seat (the landed run-flag face
/// cited, NOT re-declared).
pub fn dm_pcre_enable(run_flags: &mut u32) {
    *run_flags |= 1; // the RUN_FLAG__NO_PCRE seat (the landed bit face cited)
}

// ---------------------------------------------------------------------------
// The DetectionModule struct seat (ground `class DetectionModule`,
// detection_module.h:27-62). The landed `Module` base IS landed, so the
// struct rides the composition seat: a `base: Module` field (the
// memory_module.rs:203-207 precedent), NOT trait-for-inheritance. The
// ground members `std::string service` + `std::vector<std::string>
// extend_to` (detection_module.h:58-59) ride the landed DmServiceExt
// accumulator seat above (:207-210), cited NOT re-declared.
// ---------------------------------------------------------------------------

/// detection_module.h:27-62 `class DetectionModule`. The ctor is zero-arg
/// (detection_module.cc:154 `DetectionModule::DetectionModule() :
/// Module(s_name, detection_help, detection_params) { }` — EMPTY body).
pub struct DetectionModule
{
    /// the landed `Module` base (framework/module.rs:276).
    pub base: Module,
}

/// cc:84-:143 `static const Parameter detection_params[]` — THIRTEEN
/// always-on named rows + the `{ nullptr, Parameter::PT_MAX, nullptr,
/// nullptr, nullptr }` terminator (:143). The TWO `#ifdef HAVE_HYPERSCAN`
/// rows (`hyperscan_literals`, `pcre_to_regex`) are DROPPED — the Rust
/// harness build does NOT define HAVE_HYPERSCAN (Cargo.toml/build.rs carry
/// no hyperscan cfg), so the ground preprocessor would exclude them too.
/// This is the REAL `Parameter`-shaped table the `Module::new_params` ctor
/// consumes; the cited face-only `DmParamFace` table above (:126) rides the
/// walked-face model and is NOT re-used here (the two shapes are distinct
/// landing seats). The range strings ride cited comments (the landed
/// Parameter face omits the range seat; memory_module.rs:128 precedent). The
/// `service_extension` PT_LIST row cites the nested `service_extension[]`
/// table (cc:73-:77) in a comment — the landed table face carries no
/// nested-Parameter* seat.
pub static DETECTION_PARAMS_TABLE: [Parameter; 14] = [
    Parameter { name: Some("allow_missing_so_rules"), ptype: PtType::PtBool, deflt: Some("false") },  // cc:86-87
    Parameter { name: Some("global_default_rule_state"), ptype: PtType::PtBool, deflt: Some("true") }, // cc:90-91
    Parameter { name: Some("global_rule_state"), ptype: PtType::PtBool, deflt: Some("false") },        // cc:94-95
    // cc:97-99 `#ifdef HAVE_HYPERSCAN hyperscan_literals` — DROPPED (no cfg in build)
    Parameter { name: Some("offload_limit"), ptype: PtType::PtInt, deflt: Some("99999") },            // cc:101 range "0:max32"
    Parameter { name: Some("offload_threads"), ptype: PtType::PtInt, deflt: Some("0") },               // cc:105 range "0:max32"
    Parameter { name: Some("pcre_enable"), ptype: PtType::PtBool, deflt: Some("true") },               // cc:112-113
    Parameter { name: Some("pcre_match_limit"), ptype: PtType::PtInt, deflt: Some("1500") },           // cc:115 range "0:max32"
    Parameter { name: Some("pcre_match_limit_recursion"), ptype: PtType::PtInt, deflt: Some("1500") }, // cc:118 range "0:max32"
    Parameter { name: Some("pcre_override"), ptype: PtType::PtBool, deflt: Some("true") },             // cc:121-122
    // cc:124-126 `#ifdef HAVE_HYPERSCAN pcre_to_regex` — DROPPED (no cfg in build)
    Parameter { name: Some("enable_address_anomaly_checks"), ptype: PtType::PtBool, deflt: Some("false") }, // cc:128-129
    Parameter { name: Some("enable_strict_reduction"), ptype: PtType::PtBool, deflt: Some("false") },  // cc:131-133
    Parameter { name: Some("max_continuations_per_flow"), ptype: PtType::PtInt, deflt: Some("1024") }, // cc:136 range "0:65535"
    Parameter { name: Some("service_extension"), ptype: PtType::PtList, deflt: None },                 // cc:139 nested service_extension[] cc:73-:77
    Parameter { name: None, ptype: PtType::PtMax, deflt: None },                                       // cc:143 sentinel
];

impl DetectionModule
{
    /// cc:154 `DetectionModule::DetectionModule() : Module(s_name,
    /// detection_help, detection_params) { }` — the params ctor face (the
    /// module.cc :65-:70 is_list=false NSDMI face; the memory_module.rs:214
    /// precedent). EMPTY body: nothing beyond the base ctor runs.
    pub fn new() -> DetectionModule {
        DetectionModule {
            base: Module::new_params(S_NAME, DETECTION_HELP, Some(&DETECTION_PARAMS_TABLE), false),
        }
    }

    /// detection_module.h:45-:46 `Usage get_usage() const { return GLOBAL; }` —
    /// the ordinal face rides the landed C_USAGE_GLOBAL home (ZERO re-author;
    /// the memory_module.rs:223 precedent).
    pub fn get_usage() -> u32 {
        C_USAGE_GLOBAL
    }

    /// detection_module.h:39-:40 `const PegInfo* get_pegs() const { return
    /// pc_names; }` — the GLOBAL packet-counter peg table
    /// utils/stats.cc:137-175 (NOT a DetectionModule member; provenance
    /// closed 2026-12-19 via whole-tree grep). Unit 17 (2026-12-20) landed
    /// the twin: utils/stats/packet_count.rs `PC_NAMES` (34 rows, field
    /// order EXACT, sentinel dropped per the MEM_PEGS landed convention),
    /// so this face now returns the REAL table. DetectionModule does NOT
    /// override get_gid (no face in detection_module.h:27-62), so the
    /// Module base default 0 rides.
    pub fn get_pegs() -> Option<&'static [crate::framework::counts::PegInfo]> {
        Some(&crate::utils::stats::packet_count::PC_NAMES)
    }

    /// detection_module.h:42-:43 `PegCount* get_counts() const { return
    /// (PegCount*) &pc; }` — `pc` is the THREAD_LOCAL global `PacketCount`
    /// at utils/stats.h:97 / utils/stats.cc:65 (NOT a DetectionModule
    /// member). Unit 17 (2026-12-20) landed the twin: the struct + the
    /// thread-local store (utils/stats/packet_count.rs). CITED DEVIATION:
    /// the C aliased `&pc` mutable-pointer posture has NO lawful Rust slot
    /// for a thread-local (no `'static` lifetime — the
    /// lru_cache_shared.rs:282 flatten precedent), so the face lands as
    /// the caller-threaded snapshot `get_counts_snapshot()`.
    pub fn get_counts_snapshot() -> [crate::framework::counts::PegCount; 34] {
        crate::utils::stats::packet_count::pc_snapshot()
    }
}
