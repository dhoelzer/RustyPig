//! `js_norm/js_norm_module.h` (86 L, md5 `aa7dad92c31fb1c86833f61b0ba39fd9`)
//! + `js_norm/js_norm_module.cc` (ground).
//!
//! JS normalization module.
//! Ground: `/opt/data/snort3-src/src/js_norm/js_norm_module.{h,cc}`.
//!
//! Deviations:
//! - The C `JSNormModule` static tables (`params`, `peg_names`, `events`)
//!   land VERBATIM as Rust statics (the peg-table / rule-table laws). The
//!   `config: JSNormConfig*` member (h:83) seam was the bare `JsConfig`
//!   stub; js_config.rs NOW LANDS the real `JSNormConfig` record (U86:
//!   six NSDMI scalars + two ignore-set faces, js_config.h:26-:36). The
//!   module's begin()/set() config-WRITING legs (cc:122-:175) are still
//!   NOT landed — the record exists, but this module does not yet carry
//!   the config member (the write legs ride with a future module row;
//!   NO config-writing legs land here).
//! - The ground `get_pegs()`/`get_counts()` return the module-OWNED
//!   `peg_names`/`peg_counts` tables (unlike DetectionModule, which returns
//!   the GLOBAL `pc_names`/`pc` from utils/stats) — so the JSNorm peg face
//!   lands a REAL 3-row table here, faithful to ground.

use crate::codecs::codec_module::{C_USAGE_INSPECT, RuleMap};
use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::framework::module::Module;
use crate::framework::parameter::{Parameter, Type as PtType};

/// cc:34 `static constexpr char s_name[] = "js_norm"`.
pub const S_NAME: &str = "js_norm";

/// cc:35 `static constexpr char s_help[] = "JavaScript normalizer"`.
pub const S_HELP: &str = "JavaScript normalizer";

/// js_enum.h:28 `static constexpr unsigned js_gid = 154` — RE-EXPORTED
/// from js_enum.rs (U86: js_enum.rs is the canonical js_enum.h home; the
/// module's pre-existing local copy is retired to keep ONE source of truth).
pub use crate::js_norm::js_enum::JS_GID;

/// js_enum.h:39-45 `enum PEG_COUNT { PEG_BYTES = 0, PEG_IDENTIFIERS,
/// PEG_IDENTIFIER_OVERFLOWS, PEG_COUNT_MAX }` — PEG_COUNT_MAX == 3.
/// RE-EXPORTED from js_enum.rs (U86); the landed `PegCount` enum face
/// (js_enum.rs, the http_enum.rs PEG_COUNT precedent) carries the C
/// variant names VERBATIM — the module's table legs index by ordinal.
pub use crate::js_norm::js_enum::PegCount as JsPegCount;

/// PEG_COUNT_MAX as a usize seat (the module's peg-table bound; U86:
/// re-exported from the js_enum.rs PegCount::PEG_COUNT_MAX ordinal).
pub const PEG_COUNT_MAX: usize = crate::js_norm::js_enum::PegCount::PEG_COUNT_MAX as usize;

/// cc:42-:45 nested `ident_ignore_param[]` (one named row + sentinel). The
/// range/help strings ride cited comments (the landed Parameter face omits
/// the range seat; memory_module.rs:128 precedent).
pub static IDENT_IGNORE_PARAMS: [Parameter; 2] = [
    Parameter { name: Some("ident_name"), ptype: PtType::PtString, deflt: None }, // cc:44
    Parameter { name: None, ptype: PtType::PtMax, deflt: None },                  // cc:45 sentinel
];

/// cc:48-:51 nested `prop_ignore_param[]` (one named row + sentinel).
pub static PROP_IGNORE_PARAMS: [Parameter; 2] = [
    Parameter { name: Some("prop_name"), ptype: PtType::PtString, deflt: None }, // cc:50
    Parameter { name: None, ptype: PtType::PtMax, deflt: None },                 // cc:51 sentinel
];

/// cc:54-:81 `static const Parameter JSNormModule::params[]` — SEVEN named
/// rows + the `{ nullptr, Parameter::PT_MAX, ... }` terminator (:80). The two
/// PT_LIST rows cite their nested tables in comments (the landed table face
/// carries no nested-Parameter* seat; memory_module.rs:128 precedent). Range
/// strings ride cited comments.
pub static JSNORM_PARAMS: [Parameter; 8] = [
    Parameter { name: Some("bytes_depth"), ptype: PtType::PtInt, deflt: Some("-1") }, // cc:55 range "-1:max53"
    Parameter { name: Some("identifier_depth"), ptype: PtType::PtInt, deflt: Some("65536") }, // cc:58 range "0:65536"
    Parameter { name: Some("max_tmpl_nest"), ptype: PtType::PtInt, deflt: Some("32") }, // cc:61 range "0:255"
    Parameter { name: Some("max_bracket_depth"), ptype: PtType::PtInt, deflt: Some("256") }, // cc:64 range "1:65535"
    Parameter { name: Some("max_scope_depth"), ptype: PtType::PtInt, deflt: Some("256") }, // cc:67 range "1:65535"
    Parameter { name: Some("pdf_max_dictionary_depth"), ptype: PtType::PtInt, deflt: Some("32") }, // cc:70 range "1:65535"
    Parameter { name: Some("ident_ignore"), ptype: PtType::PtList, deflt: None }, // cc:73 nested ident_ignore_param cc:42-:45
    Parameter { name: Some("prop_ignore"), ptype: PtType::PtList, deflt: None }, // cc:76 nested prop_ignore_param cc:48-:51
    // cc:79 sentinel `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
];

/// cc:94-:98 `const PegInfo JSNormModule::peg_names[PEG_COUNT_MAX + 1]` —
/// THREE SUM rows + the `{ CountType::END, nullptr, nullptr }` terminator.
/// The names/help strings ride VERBATIM; the ordinal order is load-bearing.
/// NOTE: the Rust peg-table law carries NO END sentinel (memory_module.rs:169
/// precedent), so the terminator row is NOT landed here — the three SUM rows
/// land faithfully and the END row is a C-only walk gate.
pub static JSNORM_PEGS: [PegInfo; 3] = [
    PegInfo { peg_type: CountType::Sum, name: "bytes", help: "total number of bytes processed" },
    PegInfo { peg_type: CountType::Sum, name: "identifiers", help: "total number of unique identifiers processed" },
    PegInfo { peg_type: CountType::Sum, name: "identifier_overflows", help: "total number of unique identifier limit overflows" },
];

/// cc:102-:113 `const RuleMap JSNormModule::events[]` — NINE rows + the
/// `{ 0, nullptr }` terminator (:112). The sids ride js_enum.h:51-:59
/// (EVENT_NEST_UNESCAPE_FUNC=1 .. EVENT_SCOPE_NEST_OVERFLOW=9). The Rust
/// rule-table law DOES carry the C sentinel row (codec_module.rs:443
/// GENERAL_DECODE_RULES precedent), so the `{ 0, None }` terminator lands.
pub static JSNORM_EVENTS: [RuleMap; 10] = [
    RuleMap { sid: 1, msg: Some("nested unescape functions") },                 // EVENT_NEST_UNESCAPE_FUNC js_enum.h:51
    RuleMap { sid: 2, msg: Some("mixed unescape sequence") },                   // EVENT_MIXED_UNESCAPE_SEQUENCE :52
    RuleMap { sid: 3, msg: Some("bad token") },                                 // EVENT_BAD_TOKEN :53
    RuleMap { sid: 4, msg: Some("unexpected HTML script opening tag") },        // EVENT_OPENING_TAG :54
    RuleMap { sid: 5, msg: Some("unexpected HTML script closing tag") },        // EVENT_CLOSING_TAG :55
    RuleMap { sid: 6, msg: Some("max number of unique identifiers reached") },  // EVENT_IDENTIFIER_OVERFLOW :56
    RuleMap { sid: 7, msg: Some("excessive bracket nesting") },                 // EVENT_BRACKET_NEST_OVERFLOW :57
    RuleMap { sid: 8, msg: Some("data gaps during normalization") },            // EVENT_DATA_LOST :58
    RuleMap { sid: 9, msg: Some("excessive scope nesting") },                   // EVENT_SCOPE_NEST_OVERFLOW :59
    RuleMap { sid: 0, msg: None },                                              // cc:112 `{ 0, nullptr }` sentinel
];

/// cc:39 `THREAD_LOCAL PegCount JSNormModule::peg_counts[PEG_COUNT_MAX] = {}`.
/// The ground peg counter seat (3 slots, PEG_BYTES/PEG_IDENTIFIERS/
/// PEG_IDENTIFIER_OVERFLOWS). Rides the thread_local! + Cell precedent
/// (detection_module.rs:65-67); ZERO unsafe; NO static mut.
thread_local! {
    pub static JSNORM_PEG_COUNTS: std::cell::Cell<[PegCount; 3]> = const { std::cell::Cell::new([0; 3]) };
}

/// js_norm_module.h:25-81 `class JSNormModule`. The ctor is zero-arg
/// (js_norm_module.cc:116 `JSNormModule::JSNormModule() :
/// Module(s_name, s_help, params), config(nullptr) { }`). The `config:
/// JSNormConfig*` member (h:83) seam is REAL at the record face since U86
/// (js_config.rs lands `JSNormConfig`); this module still does NOT carry
/// the member — the ground begin()/set() config-writing legs are NOT
/// landed (fabrication risk; the record-threading law).
pub struct JsNormModule
{
    /// the landed `Module` base (framework/module.rs:276).
    pub base: Module,
}

impl JsNormModule
{
    /// cc:116 `JSNormModule::JSNormModule() : Module(s_name, s_help, params),
    /// config(nullptr) { }` — the params ctor face (the module.cc :65-:70
    /// is_list=false NSDMI face; the memory_module.rs:214 precedent). The
    /// `config(nullptr)` init rides the seam: the JSNormConfig record is
    /// REAL (js_config.rs, U86) but this module carries no config member
    /// (the ground config legs are NOT landed).
    pub fn new() -> JsNormModule {
        JsNormModule {
            base: Module::new_params(S_NAME, S_HELP, Some(&JSNORM_PARAMS), false),
        }
    }

    /// js_norm_module.h:63-:64 `Usage get_usage() const { return INSPECT; }` —
    /// the ordinal face rides the landed C_USAGE_INSPECT home (ZERO re-author;
    /// the codec_module.rs:276 precedent).
    pub fn get_usage() -> u32 {
        C_USAGE_INSPECT
    }

    /// js_norm_module.h:49 `unsigned get_gid() const override` — body
    /// js_norm_module.cc:189 `return js_gid` (154, js_enum.h:28).
    pub fn get_gid() -> u32 {
        JS_GID
    }

    /// js_norm_module.h:51-:52 `const snort::RuleMap* get_rules() const {
    /// return events; }` — the module-OWNED events table (cc:102-:113), NOT a
    /// global. Lands the REAL 10-row table (9 events + sentinel).
    pub fn get_rules() -> Option<&'static [RuleMap]> {
        Some(&JSNORM_EVENTS)
    }

    /// js_norm_module.h:54-:55 `const PegInfo* get_pegs() const { return
    /// peg_names; }` — the module-OWNED peg_names table (cc:94-:98), NOT the
    /// global pc_names (unlike DetectionModule). Lands the REAL 3-row table.
    pub fn get_pegs() -> Option<&'static [PegInfo]> {
        Some(&JSNORM_PEGS)
    }

    /// js_norm_module.h:57-:58 `PegCount* get_counts() const { return
    /// peg_counts; }` — the module-OWNED thread-local peg counter seat
    /// (cc:39). The aliased mutable-pointer posture has NO lawful Rust slot,
    /// so the SAME 3 counters land as the thread-local Cell seat above
    /// (JSNORM_PEG_COUNTS); the C pointer-alias leg stays LEFT-OPEN with that
    /// wire row, the honest not-invent face (the memory_module.rs:95 flatten
    /// precedent).
    pub fn get_counts() -> [PegCount; 3] {
        JSNORM_PEG_COUNTS.with(|c| c.get())
    }

    /// js_norm_module.h:66-:67 `static void increment_peg_counts(counter)` —
    /// `peg_counts[counter]++` (cc:67). The thread-local seat is incremented
    /// by the given PEG_COUNT ordinal.
    pub fn increment_peg_counts(counter: usize) {
        JSNORM_PEG_COUNTS.with(|c| {
            let mut arr = c.get();
            if counter < arr.len() {
                arr[counter] += 1;
            }
            c.set(arr);
        });
    }

    /// js_norm_module.h:69-:70 `static void increment_peg_counts(counter,
    /// value)` — `peg_counts[counter] += value` (cc:70).
    pub fn increment_peg_counts_by(counter: usize, value: u64) {
        JSNORM_PEG_COUNTS.with(|c| {
            let mut arr = c.get();
            if counter < arr.len() {
                arr[counter] += value;
            }
            c.set(arr);
        });
    }

    /// js_norm_module.h:72-:73 `static PegCount get_peg_counts(counter)` —
    /// the per-peg read face (the get_counts seat, single-peg read).
    pub fn get_peg_count(counter: usize) -> PegCount {
        JSNORM_PEG_COUNTS.with(|c| {
            let arr = c.get();
            if counter < arr.len() {
                arr[counter]
            } else {
                0
            }
        })
    }
}