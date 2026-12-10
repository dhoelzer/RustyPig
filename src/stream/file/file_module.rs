//! Row 97: stream/file/file_module.{cc,h} -> src/stream/file/file_module.rs
//!
//! Ground (2026-12-08 @ fe29cbe7403a, re-measured immediately before authoring):
//!   stream/file/file_module.cc  73 L / 2328 B / md5 ee29b8ad90898ea7353c79c0a42dc625
//!   stream/file/file_module.h   70 L / 2227 B / md5 7c4051c2e67f1ceabe83b52a6b8e8acb
//!
//! The stream_file Module (h :48-:67 `class StreamFileModule : public
//! snort::Module`) — the file-flow-tracking stream inspector's config
//! face: ONE `upload` PT_BOOL param (cc :43-:49), a begin() reset
//! (cc :55-:59), a set() arm (cc :61-:66), and the trace pair
//! (cc :68-:72).
//!
//! Folds:
//!  - h :40-:41 `#define MOD_NAME / MOD_HELP` -> S_NAME / S_HELP consts.
//!  - h :43-:46 `enum { TRACE_FILE_STATE = 0 }` -> TRACE_FILE_STATE const.
//!  - h :56-:57 `get_usage() -> INSPECT` -> C_USAGE_INSPECT (module.h :216
//!    order GLOBAL=0/CONTEXT=1/INSPECT=2/DETECT=3).
//!  - h :59-:60 `is_bindable() -> true` -> is_bindable() face.
//!  - h :33-:34 externs `file_pegs / file_stats / file_perf_stats` -> LEFT-OPEN
//!    (the stream/file stats seats never landed; ONE-HOME ledger — file_api
//!    owns the file-stats face; this TU's externs are driver-owned).
//!  - cc :31 `THREAD_LOCAL const Trace* stream_file_trace` -> LOCAL thread-local
//!    seat (the codec_module.rs :36-:40 TraceToken + Cell precedent; the Trace
//!    type stays unported — 18a TraceToken posture).
//!  - cc :33-:37 `stream_file_trace_options[]` -> STREAM_FILE_TRACE_OPTIONS
//!    (the codec_module.rs :431-:436 TraceOptionFace {name,id,help} shape).
//!  - cc :43-:49 `s_params[]` -> S_PARAMS (the landed Parameter struct keeps
//!    name/ptype/deflt, parameter.rs :36-:41 — the range+help slots carried
//!    deviation; the PT_BOOL row lands name=Some("upload"), deflt=Some("false")).
//!  - cc :51-:52 ctor -> Module::new_params(MOD_NAME, MOD_HELP, Some(&S_PARAMS), false).
//!  - cc :55-:59 begin() -> begin() face; upload = false reset.
//!  - cc :61-:66 set() -> set() face; debug_assert!(v.is("upload")) maps the
//!    C assert (the 21b NDEBUG precedent); upload = v.get_bool().
//!  - cc :68-:72 set_trace/get_trace_options -> the trace pair faces.

use crate::codecs::codec_module::C_USAGE_INSPECT;
use crate::framework::module::Module;
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;

// ============================================================================
// h :40-:46 — the module name/help + the trace-option enum.
// ============================================================================

/// h :40 `#define MOD_NAME "stream_file"`.
pub const S_NAME: &str = "stream_file";
/// h :41 `#define MOD_HELP "stream inspector for file flow tracking and processing"`.
pub const S_HELP: &str = "stream inspector for file flow tracking and processing";
/// h :43-:46 `enum { TRACE_FILE_STATE = 0 }`.
pub const TRACE_FILE_STATE: u32 = 0;

// ============================================================================
// cc :31 — the THREAD_LOCAL trace seat (the codec_module TraceToken precedent).
// ============================================================================

// A data-free token standing in for the unported `snort::Trace` type (the
// 18a TraceToken posture — the C pointer's liveness is modelled, the type is
// not carried).
pub struct TraceToken;

// cc :31 `THREAD_LOCAL const Trace* stream_file_trace = nullptr;` — the
// definition home lands HERE (the codec_module.rs :38-:40 seat precedent).
// A `///` doc block would trip the unused-doc-comment law on thread_local!,
// so the citation rides line comments.
std::thread_local! {
    pub static STREAM_FILE_TRACE: std::cell::Cell<Option<&'static TraceToken>> =
        const { std::cell::Cell::new(None) };
}

// ============================================================================
// cc :33-:37 — the trace-options table.
// ============================================================================

/// cc :33-:37 `static const TraceOption stream_file_trace_options[]` — the
/// ONE "state" row + the `{ nullptr, 0, nullptr }` terminator (cc :36). The
/// row shape rides the landed codec_module.rs :431-:436 TraceOptionFace
/// {name, id, help} (ONE-HOME reuse — the face is NOT re-declared here).
#[derive(Debug, PartialEq, Eq)]
pub struct StreamFileTraceOptionFace {
    pub name: Option<&'static str>,
    pub id: u32,
    pub help: Option<&'static str>,
}

/// cc :33-:37 the table (cc :35 the "state" row + cc :36 the terminator).
pub const STREAM_FILE_TRACE_OPTIONS: [StreamFileTraceOptionFace; 2] = [
    StreamFileTraceOptionFace {
        name: Some("state"), // cc :35
        id: TRACE_FILE_STATE,
        help: Some("enable stream file state trace logging"),
    },
    StreamFileTraceOptionFace {
        name: None,   // cc :36 terminator
        id: 0,
        help: None,
    },
];

// ============================================================================
// cc :43-:49 — the parameter table.
// ============================================================================

/// cc :43-:49 `static const Parameter s_params[]` — the ONE "upload" PT_BOOL
/// row + the `{ nullptr, Parameter::PT_MAX, ... }` terminator (cc :48). The
/// landed Parameter struct keeps name/ptype/deflt (parameter.rs :36-:41); the
/// range+help slots are carried deviation (both nullptr on the terminator).
pub const S_PARAMS: [Parameter; 2] = [
    Parameter {
        name: Some("upload"),        // cc :45 1st field
        ptype: PtType::PtBool,       // cc :45 Parameter::PT_BOOL
        deflt: Some("false"),        // cc :45 4th field (deflt)
    },
    Parameter {
        name: None,                  // cc :48 terminator
        ptype: PtType::PtMax,        // cc :48 Parameter::PT_MAX
        deflt: None,
    },
];

// ============================================================================
// h :48-:67 — the StreamFileModule face.
// ============================================================================

/// h :48-:67 `class StreamFileModule : public snort::Module`. The C object
/// carries ONE `bool upload` member (h :66, NSDMI `= false`). (No `#[derive(
/// Debug)]` — the landed `Module` base implements no Debug face.)
pub struct StreamFileModule {
    pub base: Module, // cc :51-:52 Module(MOD_NAME, MOD_HELP, s_params)
    pub upload: bool, // h :66 `bool upload = false;`
}

impl Default for StreamFileModule {
    fn default() -> Self {
        Self::new() // the C default-ctor face (clippy new_without_default)
    }
}

impl StreamFileModule {
    /// cc :51-:52 `StreamFileModule::StreamFileModule() :
    /// Module(MOD_NAME, MOD_HELP, s_params) { }` — the module.cc :65-:70
    /// params ctor; the C default is_list=false lands EXPLICIT. upload stays
    /// false (h :66 NSDMI).
    pub fn new() -> StreamFileModule {
        StreamFileModule {
            base: Module::new_params(S_NAME, S_HELP, Some(&S_PARAMS), false),
            upload: false, // h :66
        }
    }

    /// h :56-:57 `Usage get_usage() const override { return INSPECT; }` —
    /// the C Usage enum INSPECT ordinal 2 == the landed C_USAGE_INSPECT.
    pub fn get_usage(&self) -> u32 {
        C_USAGE_INSPECT // h :57
    }

    /// h :59-:60 `bool is_bindable() const override { return true; }`.
    pub fn is_bindable(&self) -> bool {
        true // h :60
    }

    /// Module base readbacks (module.cc get_name/get_help).
    pub fn get_name(&self) -> &'static str {
        S_NAME
    }
    pub fn get_help(&self) -> &'static str {
        S_HELP
    }

    /// cc :55-:59 `bool begin(const char*, int, SnortConfig*) { upload =
    /// false; return true; }` — the C assert-free reset. The two unbound C
    /// params (fqn, idx) + the unlanded SnortConfig seat ride `_sc: ()` /
    /// `let _ =` (the packet_tracer_module.rs :406 unused-C-parameter precedent).
    pub fn begin(&mut self, _fqn: &str, _idx: i32, _sc: ()) -> bool {
        self.upload = false; // cc :57
        true                 // cc :58
    }

    /// cc :61-:66 `bool set(const char*, Value& v, SnortConfig*) {
    /// assert(v.is("upload")); upload = v.get_bool(); return true; }` — the
    /// C assert maps to debug_assert! (the 21b NDEBUG arm +0 observable
    /// precedent); the unbound fqn + SnortConfig seat ride `_fqn` / `_sc`.
    pub fn set(&mut self, _fqn: &str, v: &mut Value, _sc: ()) -> bool {
        debug_assert!(v.is("upload")); // cc :63 (the C assert face)
        self.upload = v.get_bool();    // cc :64
        true                           // cc :65
    }

    /// cc :68-:69 `void set_trace(const Trace* trace) const {
    /// stream_file_trace = trace; }` — writes THIS TU's thread-local seat
    /// (the codec_module.rs :379-:381 set_trace precedent).
    pub fn set_trace(&self, trace: Option<&'static TraceToken>) {
        STREAM_FILE_TRACE.with(|t| t.set(trace));
    }

    /// cc :71-:72 `const TraceOption* get_trace_options() const { return
    /// stream_file_trace_options; }` — returns the table face.
    pub fn get_trace_options(&self) -> &'static [StreamFileTraceOptionFace] {
        &STREAM_FILE_TRACE_OPTIONS
    }

    /// the current-slot readback (the probe's face for the trace seat).
    pub fn stream_file_trace_armed() -> bool {
        STREAM_FILE_TRACE.with(|t| t.get().is_some())
    }
}
