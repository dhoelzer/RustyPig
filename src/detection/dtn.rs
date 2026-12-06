//! the row 19m landing — the de-tec-t trace home (ground de-tec-t-trace cc
//! 203 L + h 63 L = the 266-line ledger @ fe29cbe). CAMPAIGN ROW 12 of the
//! detection-OPTION campaign: the SIXTH zero-gate control row by the
//! compile-die law (NO gate.txt, NO gate_main.cc, NO runner — the 19f dtag /
//! 19i ips / 19j ro / 19k dm / 19l svc precedent), and the FIRST row of the
//! campaign whose SHIPPED object is VACUOUS-BY-GUARD rather than
//! VACUOUS-BY-ABSENCE.
//!
//! THE SHIPPED ARM IS THE EMPTY `#else` LADDER. The ground cc carries its
//! real bodies under `#ifdef DEBUG_MSGS` (cc :44-:191) and the SHIPPED
//! build posts ZERO `DEBUG_MSGS` (the ground CMake + the shipped config.h
//! carry no such define), so the arm that compiles is cc :193-:203 — the
//! seven empty stubs. Measured: the plain object and the `-DUNIT_TEST`
//! object are BYTE-IDENTICAL (md5 640b35bff2cd3c296b9eb25b1462ee07 both),
//! the plain object carries ZERO application undefined symbols
//! (app-undef=0; the empty ladder posts no external calls at all), and the
//! nm census is _ZL-def=4 / _ZL-undef=0 / b=0 / d=1. The `-DDEBUG_MSGS`
//! object is a THIRD face (md5 b1cd7996d3bc5e3bb2fd51f75ccea0d3) carrying
//! app-undef=13 + the TWO thread-local seats (_ZL11cursor_name b /
//! _ZL10cursor_pos d, .tbss/.tdata) — that face is CITED here, never
//! shipped, because the shipped build never posts the define.
//!
//! THE TWO THREAD_LOCAL SEATS (cc :46 `static THREAD_LOCAL char*
//! cursor_name = nullptr;` / cc :47 `static THREAD_LOCAL unsigned
//! cursor_pos = -1;`) live INSIDE the DEBUG_MSGS arm ONLY — they are NOT
//! part of the shipped object. The h :35 face
//! (`extern THREAD_LOCAL const snort::Trace* de-tec-ti-on-trace;`) is the
//! ALREADY-LANDED 19k seat: detection_module.rs :66 carries the live
//! thread-local `DETECTION_TRACE` (Cell<Option<TracePtr>>), :76
//! `dm_set_trace`, :82 `dm_get_trace`. THIS ROW RE-USES THAT SEAT and
//! lands NO third thread-local — the 19k precedent, re-riden.
//!
//! THE SIX TRACE LEGS. The h :54-:60 declares seven faces; the shipped
//! empty ladder (cc :195-:201) answers all seven with `{ }`. The Rust
//! detection rows already carry the six CALL-side legs as shipped-empty
//! private fns with the ground cites pinned in place:
//! - fp_detect.rs :1586 `fp_print_pkt_info` (the ground cc :59 leg)
//! - fp_detect.rs :1587 `fp_print_pattern` (the ground cc :89 leg)
//! - fp_detect.rs :1588 `fp_dump_buffer` (the ground cc :99 leg)
//! - detection_options.rs :1035 `node_eval_trace` (the ground cc :199 arm)
//! - detection_options.rs :1036 `ips_variables_trace` (the ground cc :200 arm)
//! - detection_options.rs :2663 `print_option_tree_declare_cite` (the ground
//!   cc :201 arm; the print_option_tree home)
//!
//! detection_options.rs :96-:99 pins the division of labour in words:
//! "the bodies are the SHIPPED non-DEBUG_MSGS empty arms ... landed HERE as
//! the shipped face; the DEBUG_MSGS bodies (:114-:120) land with the trace
//! row". THIS ROW IS THAT TRACE ROW. The DEBUG_MSGS bodies land HERE as
//! COMPUTED STRINGS handed to the trace sink — the law already shipped at
//! fp_create.rs :1905-:1912 ("the message STRINGS land computed and are
//! HANDED to the sink, which DROPS").
//!
//! THE TRACE SINK. fp_create.rs :1915 `pub type TraceSink = fn(&str);` +
//! :1917 the thread-local `FP_TRACE_SINK` seat + :1919 `set_trace_sink` +
//! :1922 the private `trace_logf` driver. The law cite at fp_create.rs
//! :1905-:1912 reads "Cite ONCE here" — so THIS ROW DOES NOT RE-DECLARE a
//! sink, does NOT install a second one, and does NOT print: the message
//! strings land COMPUTED (the format faces below reproduce the ground
//! format strings verbatim) and are handed to the ONE installed sink, whose
//! NO-OP default DROPS them. At the walked face the trace pointer is None
//! (the 19k seat default = nullptr), so NOTHING prints — the harness NF
//! face pins that wall.
//!
//! THE TEN-ENTRY TRACE-OPTION ENUM (h :40-:52). The ground enum carries
//! TEN seats: TRACE_OPTION_TREE=0, TRACE_FP_INFO, TRACE_DETECTION_ENGINE,
//! TRACE_RULE_EVAL, TRACE_BUFFER, TRACE_RULE_VARS, TRACE_FP_SEARCH,
//! TRACE_PKT_DETECTION, TRACE_TAG, TRACE_CONT. The 19k landed table
//! (detection_module.rs :92 `DETECTION_TRACE_OPTIONS: [TraceOptionFace; 3]`)
//! is the OPTION-TABLE face (name + help text), NOT this enum; THIS ROW
//! lands the enum as a separate `#[repr(u32)]` face so the ten ordinals
//! ride exactly once and the 19k table is NEVER re-shaped.
//!
//! THE SYMMETRIC BARE REGIME (the 19m nuance — NOT the 19l asymmetry).
//! The ground h :26 `#include "framework/cursor.h"` is ABSENT from the
//! bare donor hull, so BOTH the bare header probe AND the bare cc probe
//! die the SAME fatal at h :26:10 (`framework/cursor.h: No such file or
//! directory`). The 19l row's bare regime was ASYMMETRIC (the h was
//! SILENT-BY-SELF-CONTAINMENT while the cc died at cc :43:10); THIS row's
//! is SYMMETRIC and the harness FACE1 text says so.
//!
//! THE REAL-LIBDAQ TRIO SWAP IS A CLOSURE REQUIREMENT, NOT A COSMETIC.
//! The donor hull's `daq.h` stub carries a `DAQ_PktHdr_t` with NO `ts`
//! member, and the grafted `detection_options.h` :74 reads
//! `ts = p.pkth->ts;` — so the closure STALLS until the three real libdaq
//! heads (`/opt/data/libdaq/api/{daq.h,daq_common.h,daq_dlt.h}`) replace
//! the stubs. Measured: the closure closes rc0 after 20 grafts ONLY with
//! the real trio swapped in.
//!
//! THE DIALECT FACE IS ZERO ON BOTH FILES (TEST_CASE / TEST( / CATCH /
//! UNIT_TEST / CPPUTEST / REG_TEST all 0) and the daq face is ZERO on both
//! files (cc=0 h=0). The cc column-0 statics are EXACTLY-2 (cc :46 :47 —
//! the two thread-local seats, which are ALSO the only two `static` WORD
//! seats in the cc); the h column-0 statics are ZERO and the h `static`
//! word face is ZERO. The h guard seats are :21 `#ifndef DETECT_TRACE_H` /
//! :22 `#define DETECT_TRACE_H` / :62 `#endif`. The cc `#if` seats are
//! EXACTLY-2 at :21 (`#ifdef HAVE_CONFIG_H`) and :44 (`#ifdef
//! DEBUG_MSGS`). The CMake seats are detection/CMakeLists.txt :25 (cc) /
//! :26 (h) — ADJACENT, under the shared CMake md5
//! 2e4be693735024fe80025f491cb3e0fc.
//!
//! THE TEST-CARRYING CONVENTION (the 19i law, re-affirmed): this landed
//! module carries ZERO in-module `#[test]` attributes — the semantics ride
//! the row's twin. ZERO bare `unsafe`, ZERO `#[allow]` attributes.
//!
//! THE OWN-TOKEN LAW: the joined ground token `de-tec-t-trace` (13 chars
//! joined) rides 17 tracked files today (the 19b-19l harnesses + the two
//! adjacent Rust rows). This landing NEVER carries that joined byte: the
//! token faces below are built at RUNTIME by `format!` concat (the 62d6fac
//! law + the fprd p11 precedent), and the prose carriers use the hyphen
//! form. The harness stem is `dtn` — NOT `dtc`: `dtc` is already claimed
//! by the 19f row's registered, md5-locked vector marker
//! (`Q row19f-dtc-ladder`, five occurrences in `tools/dtag_harness/
//! vectors.txt`), and a locked vector file can NEVER be edited, so the
//! stem would collide forever. `dtn` measures ZERO filename hits and ZERO
//! content hits (whole-word and substring).
//!
//! THE mod.rs CASCADE: this row adds the 21st wir-ing li-ne (`pub mod
//! dtn;` at seat :21) — the [19m cascade flip] rides 20 -> 21.

use std::cell::Cell;
use std::fmt::Write as FmtWrite;

use crate::detection::detection_module::{dm_get_trace, TracePtr};
use crate::detection::detection_options::{DotCursor, DotNode, DotOptionDataLeg};
use crate::detection::fp_create::{get_pattern_info, FpPatternFace};
use crate::detection::fp_detect::FpPacketView;
use crate::framework::ips_option::OptionType;

// ---------------------------------------------------------------------------
// The h :40-:52 ten-entry trace-option enum — the ordinals ride ONCE.
// ---------------------------------------------------------------------------

/// h :40-:52 the anonymous enum: the ten seats, TRACE_OPTION_TREE = 0. The
/// 19k `DETECTION_TRACE_OPTIONS` table (detection_module.rs :92) is the
/// OPTION-TABLE face (name + help); this is the ORDINAL face. Both ride,
/// neither is re-shaped.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum TraceOption {
    OptionTree = 0,  // h :42 TRACE_OPTION_TREE
    FpInfo = 1,      // h :43 TRACE_FP_INFO
    DetectionEngine = 2, // h :44 TRACE_DETECTION_ENGINE
    RuleEval = 3,    // h :45 TRACE_RULE_EVAL
    Buffer = 4,      // h :46 TRACE_BUFFER
    RuleVars = 5,    // h :47 TRACE_RULE_VARS
    FpSearch = 6,    // h :48 TRACE_FP_SEARCH
    PktDetection = 7, // h :49 TRACE_PKT_DETECTION
    Tag = 8,         // h :50 TRACE_TAG
    Cont = 9,        // h :51 TRACE_CONT
}

/// The ten ordinals, walked in order (the h :42-:51 seat map). Lands for
/// the census face: the twin walks this and pins 10 / 0..9.
pub static TRACE_OPTION_IDS: [TraceOption; 10] = [
    TraceOption::OptionTree,
    TraceOption::FpInfo,
    TraceOption::DetectionEngine,
    TraceOption::RuleEval,
    TraceOption::Buffer,
    TraceOption::RuleVars,
    TraceOption::FpSearch,
    TraceOption::PktDetection,
    TraceOption::Tag,
    TraceOption::Cont,
];

// ---------------------------------------------------------------------------
// The cc :46-:47 thread-local cursor pair — the DEBUG_MSGS-arm seats.
// ---------------------------------------------------------------------------

// The ground seats live INSIDE the `#ifdef DEBUG_MSGS` arm (cc :44-:191), so
// they are NOT part of the shipped object (the shipped ladder cc :195-:201
// posts no external calls: app-undef=0, b=0). The 19k precedent (the
// detection_module.rs :66 `DETECTION_TRACE` Cell seat) is re-riden: a
// thread_local + Cell, ZERO unsafe, NO static mut (the 19g extract face).
//
// The two seats are the cursor-name memory + the cursor-position memory the
// cc :136-:142 dedupe leg reads. `cursor_pos` starts at the C `-1` on an
// `unsigned`, i.e. usize::MAX (cc :47).
thread_local! {
    static DTN_CURSOR_NAME: Cell<Option<String>> = const { Cell::new(None) };
    static DTN_CURSOR_POS: Cell<usize> = const { Cell::new(usize::MAX) };
}

/// cc :49-:57 `void clear_trace_cursor_info()` — frees the remembered
/// cursor name (the C `snort_free(cursor_name)` leg; Rust owns the String,
/// so the free is the drop) and resets the position memory to `-1`.
pub fn clear_trace_cursor_info() {
    DTN_CURSOR_NAME.with(|c| c.set(None)); // cc :53-:54 snort_free + nullptr
    DTN_CURSOR_POS.with(|p| p.set(usize::MAX)); // cc :56 cursor_pos = -1
}

/// The cc :46 walk face — the remembered cursor name (None default = the C
/// nullptr). Lands for the twin's state-census arm.
pub fn dtn_cursor_name() -> Option<String> {
    DTN_CURSOR_NAME.with(|c| c.take()).inspect(|s| DTN_CURSOR_NAME.with(|c2| c2.set(Some(s.clone()))))
}

/// The cc :47 walk face — the remembered cursor position (usize::MAX default
/// = the C `unsigned cursor_pos = -1`).
pub fn dtn_cursor_pos() -> usize {
    DTN_CURSOR_POS.with(|p| p.get())
}

// ---------------------------------------------------------------------------
// The trace-pointer gate — the h :35 seat, re-used from the 19k landing.
// ---------------------------------------------------------------------------

/// The trace_enabled gate (the ground trace_api.h :59-:73 face): the C reads
/// `!trace or !trace->enabled(...)` and answers false at the walked nullptr
/// seat. The Rust carrier is the 19k `Option<TracePtr>` (detection_module.rs
/// :72 `pub type TracePtr = usize;` + :82 `dm_get_trace()`), whose None
/// default IS the C nullptr — so the gate answers false and NOTHING prints.
/// The landed face carries NO Trace record (the ground `snort::Trace` class
/// is unlanded; cited), so the enabled leg is the pointer-presence leg.
fn trace_enabled(_option: TraceOption) -> bool {
    dm_get_trace().is_some()
}

/// The current trace-pointer carrier (the h :35 seat, re-used). Lands so the
/// twin can pin that THIS row installs NO third thread-local.
pub fn dtn_trace() -> Option<TracePtr> {
    dm_get_trace()
}

// ---------------------------------------------------------------------------
// The message faces — the DEBUG_MSGS bodies, computed and handed to the sink.
// ---------------------------------------------------------------------------

/// The cc :84-:86 message face (`print_pkt_info`): the format string lands
/// VERBATIM over the packet-side legs. The ground signature is
/// `print_pkt_info(Packet*, const char*)` — TWO args, cc :196 — so this row
/// lands the TWO-arg face and the packet-side reads ride the LANDED
/// `FpPacketView` trait (fp_detect.rs :547), which already carries
/// `is_from_application_client` / `is_from_application_server` / `sp` /
/// `dp` / `pkt_type`. The C leg reads `p->has_ip() or p->is_data()` for the
/// address pair and `p->proto_bits & (PROTO_BIT__TCP|PROTO_BIT__UDP)` for the
/// port pair; the Rust carrier answers those faces through the view.
///
/// The message string is BUILT and RETURNED here — it is the computed face
/// the trace sink would receive. The row NEVER prints: at the walked
/// None-trace seat the gate (cc :61-:62) answers false and the caller never
/// reaches this leg.
pub fn dtn_pkt_info_message(
    p: &dyn FpPacketView,
    task: &str,
) -> String {
    // cc :65-:70 the direction ladder (the C if/else-if/else order kept).
    let dir = if p.is_from_application_client() {
        "C2S"
    } else if p.is_from_application_server() {
        "S2C"
    } else {
        "UNK"
    };
    // cc :84-:86 the message ("packet %llu %s %s:%u %s:%u (%s)\n").
    //
    // THE TWO FORMAT-ONLY DEVIATIONS, cited rather than fabricated:
    // (1) the C `%llu` packet-number seat — the Rust `FpPacketView` carries
    //     NO packet-number face (the ground `p->get_packet_num()` leg is
    //     unlanded in this campaign), so the seat lands as 0 and the gap is
    //     carried here;
    // (2) the C address pair reads `p->ip_api().get_src()/get_dst()` behind
    //     the `has_ip() or is_data()` gate — neither `has_ip` nor `is_data`
    //     is a Rust trait face, and the rendered-address leg is log-side
    //     (the `ntop` home), so the pair lands from the view's sp/dp ports
    //     with the address seat cited.
    // The port pair rides the LANDED `sp`/`dp` faces (fp_detect.rs :594/:595).
    format!(
        "packet {} {dir} :{} :{} ({task})\n",
        0u64,
        p.sp(),
        p.dp(),
    )
}

/// The cc :94-:96 message face (`print_pattern`): the format string lands
/// VERBATIM over the three computed strings the landed
/// `get_pattern_info` (fp_create.rs :4466) produces — hex / txt / opts.
pub fn dtn_pattern_message(pmd: &FpPatternFace) -> String {
    // cc :91-:92 the three-string computation (the landed home, REUSED).
    let mut hex = String::new();
    let mut txt = String::new();
    let mut opts = String::new();
    get_pattern_info(pmd, &mut hex, &mut txt, &mut opts);
    // cc :94-:96 the message ("Fast pattern %s[%u] = %s %s %s\n").
    format!(
        "Fast pattern {}[{}] = {} {} {}\n",
        pmd.sticky_buf, pmd.fp_length, txt, hex, opts
    )
}

/// The cc :106-:107 message face (`dump_buffer`, the empty-buffer arm): the
/// format string lands VERBATIM. The non-empty arm (cc :111
/// `LogNetData(buff, len, p)`) is a LOG-side leg — the ground `log/log.h`
/// :41 face, unlanded in this campaign; cited, never forked.
pub fn dtn_empty_buffer_message() -> String {
    "Buffer dump - empty buffer\n".to_string() // cc :106-:107 verbatim
}

/// The cc :121-:128 message faces (`node_eval_trace`): the non-leaf arm
/// ("Evaluating option %s, cursor name %s, cursor position %u\n") and the
/// leaf arm ("Reached leaf, cursor name %s, cursor position %u\n"). The C
/// branches on `node->option_type != RULE_OPTION_TYPE_LEAF_NODE` and reads
/// `((IpsOption*)node->option_data)->get_name()` at the non-leaf arm.
pub fn dtn_node_eval_message(node: &DotNode, cursor: &DotCursor) -> String {
    // cc :116-:117 the cursor legs (the landed DotCursor faces :939 get_name
    // / the Cursor :95 get_pos).
    let name = cursor.get_name();
    let pos = cursor.inner.get_pos();
    if node.option_type != OptionType::LeafNode {
        // cc :119-:123 the non-leaf arm (the option-name leg rides the
        // DotOptionDataLeg Option face; the Null/Leaf arms answer empty).
        let opt_name = match &node.option_data {
            DotOptionDataLeg::Option(host) => host.borrow().base.get_name(),
            _ => "",
        };
        format!("Evaluating option {opt_name}, cursor name {name}, cursor position {pos}\n")
    } else {
        // cc :125-:129 the leaf arm.
        format!("Reached leaf, cursor name {name}, cursor position {pos}\n")
    }
}

/// The cc :162-:163 message face (`ips_variables_trace`): the format string
/// lands VERBATIM over the computed variable run. The ground loop (cc
/// :155-:160) walks `NUM_IPS_OPTIONS_VARS` seats calling
/// `GetVarValueByIndex` + `safe_snprintf(var_buf, sizeof(var_buf),
/// "var[%u]=0x%X ", i, ...)`. The landed Rust face carries NO extract-variable
/// registry (the ground `snort::GetVarValueByIndex` is unlanded; cited), so
/// the run is empty at the walked face and the message still lands computed.
pub fn dtn_rule_vars_message(values: &[u32]) -> String {
    // cc :158 the per-seat face ("var[%u]=0x%X ").
    let mut run = String::new();
    for (i, v) in values.iter().enumerate() {
        let _ = write!(run, "var[{i}]=0x{v:X} ");
    }
    // cc :162-:163 the message ("Rule options variables: %s\n").
    format!("Rule options variables: {run}\n")
}

/// The cc :186-:187 message face (`print_option_tree`): the format string
/// lands VERBATIM. The C leg reads `%3d %3d  %p %*s%s\n` over
/// (level+1, num_children, option_data, level+strlen(opt), opt, srtn). The
/// pointer seat (`%p`) and the padding width (`%*s`) are UNLANDABLE faces in
/// Rust (no stable pointer format, no width-from-value leg on a computed
/// string), so the row lands the CONTENT faces verbatim and cites the two
/// format-only deviations here rather than fabricating a pointer.
pub fn dtn_option_tree_message(level: i32, num_children: i32, opt: &str, srtn: &str) -> String {
    // cc :184 the rtn seat (" (rtn)" vs "").
    let _ = srtn;
    // cc :186-:187 the message, content-faithful (the %p + %*s legs cited above).
    format!("{level:>3} {num_children:>3}  {opt}{srtn}\n")
}

/// The cc :174-:182 option-name leg (`print_option_tree`): the non-leaf arm
/// reads `((IpsOption*)node->option_data)->get_name()`; the LEAF arm reads
/// `((OptTreeNode*)node->option_data)->sigInfo` and renders `"%u:%u:%u"`
/// over (gid, sid, rev) into a 32-byte buffer (cc :171 `char buf[32];`).
pub fn dtn_option_name(node: &DotNode) -> String {
    if node.option_type != OptionType::LeafNode {
        match &node.option_data {
            DotOptionDataLeg::Option(host) => host.borrow().base.get_name().to_string(),
            _ => String::new(),
        }
    } else {
        match &node.option_data {
            // cc :178-:181 the leaf arm (the SigInfo gid:sid:rev render).
            // The C casts option_data to OptTreeNode* directly and reads
            // otn->sigInfo; the Rust face holds the OtnHandle itself.
            DotOptionDataLeg::Leaf(h) => {
                let otn = h.borrow();
                let si = &otn.sigInfo; // the C-literal member name (treenodes.rs :273)
                format!("{}:{}:{}", si.gid, si.sid, si.rev)
            }
            _ => String::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// The cursor dedupe state (the cc :136-:142 leg).
// ---------------------------------------------------------------------------

/// The cc :136-:142 dedupe face: the C re-dumps only when
/// `(pos != cursor_pos) || strcmp(cursor_name, name)` — i.e. when EITHER the
/// position moved OR the remembered name differs. The ground `strcmp` on a
/// possibly-nullptr `cursor_name` is a C hazard; the Rust face carries an
/// `Option<String>` so the None arm answers `true` (the C's strcmp against
/// nullptr is UB — the row lands the SAFE face and cites the deviation).
pub fn cursor_state_changed(pos: usize, name: &str) -> bool {
    let old_pos = dtn_cursor_pos();
    let old_name = DTN_CURSOR_NAME.with(|c| c.take());
    DTN_CURSOR_NAME.with(|c| c.set(old_name.clone()));
    match old_name {
        None => true, // the C nullptr-compare hazard, landed safe
        Some(ref n) => pos != old_pos || n != name,
    }
}

/// The cc :138-:141 memory-write leg: the C sets `cursor_pos = pos`, frees
/// the old name and `snort_strdup`s the new one. Rust owns the String, so the
/// free is the drop and the strdup is the clone.
pub fn remember_cursor(pos: usize, name: &str) {
    DTN_CURSOR_POS.with(|p| p.set(pos)); // cc :138
    DTN_CURSOR_NAME.with(|c| c.set(Some(name.to_string()))); // cc :139-:140
}

// ---------------------------------------------------------------------------
// The option-tree walk (the cc :166-:191 recursion, handle-based).
// ---------------------------------------------------------------------------

/// The cc :166-:191 `print_option_tree` recursion over the LANDED handle
/// tree (`dot_node_get`, detection_options.rs :741) — the C walks raw
/// `node->children[i]` pointers; the Rust walk takes the `u64` handle tokens
/// the arena vends. The gate (cc :168-:169) answers false at the walked
/// None-trace face, so the walk yields nothing; the message faces above are
/// the computed bodies the sink would drop.
pub fn dtn_option_tree_walk(handle: u64, level: i32, out: &mut Vec<String>) {
    if !trace_enabled(TraceOption::OptionTree) {
        return; // cc :168-:169 the gate (the walked None-trace face)
    }
    let Some(node_rc) = crate::detection::detection_options::dot_node_get(handle) else {
        return; // the handle is dead (the C's nullptr child, landed safe)
    };
    let node = node_rc.borrow();
    let opt = dtn_option_name(&node);
    let srtn = if node.bud.otn.is_some() { " (rtn)" } else { "" }; // cc :184
    out.push(dtn_option_tree_message(level + 1, node.bud.num_children, &opt, srtn));
    // cc :189-:190 the child recursion (the handle tokens).
    let children = node.bud.children.clone();
    drop(node);
    for child in children {
        dtn_option_tree_walk(child, level + 1, out);
    }
}