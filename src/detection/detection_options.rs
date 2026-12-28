//! Flat, cite-heavy literal port of the row pair: `detection/detection_
//! options.cc` 1282 L (ground md5 669774c3087ff722083f257bc888df91 @
//! fe29cbe) + `detection/detection_options.h` 230 L (md5
//! b4d1c76bc24c95480614527d666e054c). THE option-tree row: the dot
//! node-state faces, the two rule-option hash tables (option + option-
//! tree), the COMPLETE option-evaluate ladder (early-return order
//! preserved exactly; C arg-eval sequences landed via explicit lets —
//! probe-printf/eval-order law), the otn-stats update/reset ladders and
//! free_detection_option_root.
//!
//! ONE-HOME REUSE (cite-never-carry; nothing re-declares a landed face,
//! no private item is touched cross-home):
//!  * framework/ips_option.rs — IpsOption identity homes (hash() :81,
//!    option_eq() :90 = the C operator== :89), OptionType (the
//!    option_type_t face, detection/rule_option_types.h :23-:28),
//!    CursorActionType, RuleDirection, EvalStatus (ips_option.h :96
//!    `enum EvalStatus { NO_MATCH, MATCH, NO_ALERT, FAILED_BIT }`),
//!    is_buffer_setter (ips_option.h :112-:114 / ips_option.rs :107);
//!  * framework/cursor.rs — the landed Cursor core (name()/buffer()/
//!    size()/start()); the C extensible bit (cursor.h :185-:186
//!    awaiting_data legs) IS landed there but PRIVATE (cursor.rs :22;
//!    the :7 census comment; no awaiting_data/getter face), so the
//!    evaluate cursor wraps it as DotCursor (the landed home is never
//!    extended);
//!  * hash/xhash.rs + hash/hash_key_operations.rs + hash/hash_defs.rs —
//!    XHash, XHashNode, HashOps, HashKeyOperations (do_hash / key_compare,
//!    the row re-dispatches key_compare per the C xhash.cc :425 face —
//!    the landed find byte-compares, a cited simplification the row
//!    restores row-side at its own walks), HashKeyOperations::get_row,
//!    the jenkins mix/finalize trio, the HASH_* codes, the MemCap-
//!    Allocator legs (the hash-ladder law, 16e hash-pin precedent; the
//!    zhash.rs wrapper + *_pub-leg riding precedent for the two XHash
//!    subclasses — the landed free_user_data stub is never extended);
//!  * detection/treenodes.rs — OptTreeNode (the detection_filter seat
//!    :287, the sigInfo legs), OtnHandle, RtnHandle, SigInfo,
//!    get_rtn_from_otn :426 (the C getRtnFromOtn home, parser.h :73-
//!    :86; the one-arg :82-:86 face reads get_ips_policy()->policy_id —
//!    the runtime carrier supplies id 0, cite);
//!  * target_based/snort_protocols.rs — SnortProtocolId :14, UN-
//!    KNOWN_PROTOCOL_ID :24 (taken);
//!  * codecs/cd_udp.rs :158 — PROTO_BIT__UDP_TUNNELED (decode_data.h :106,
//!    taken); file_api/file_cache.rs :252 — PKT_ALLOW_MULTIPLE_DETECT
//!    (packet.h :62, taken);
//!  * time/clock_defs.rs — HrDuration, CLOCK_ZERO (the `0_ticks` face
//!    :55-:56); time/stopwatch.rs — Stopwatch<SnortClock> (the
//!    profiler RuleContext's `Stopwatch<SnortClock> sw` member,
//!    rule_profiler_defs.h :102);
//!  * main/snort_configp.rs :523-:524 — the C `XHash* detection_option_
//!    hash_table` / `..._tree_hash_table` fields (main/snort_config.h
//!    :383-:384) landed as Option<()> seats: CITED, NOT extended; the
//!    live tables ride the sc params of the two add_* fns on the row-
//!    scoped DetectionOptionTables carrier (deviation bullet below);
//!  * main/thread.rs :25-:33 — the landed ThreadState models the C
//!    thread.h THREAD_LOCAL naming trio as state; this row rides the
//!    FREE-FUNCTION shape (thread.h :40 get_run_num / :47 get_instance_-
//!    id) as cited thread_local seams (the 20c free-fn precedent for
//!    these externs), row-scoped DOT_* names.
//!
//! SEAMS (owner-ladder semantics land faithfully; foreign sites ride
//! thin faces with per-site cites — the ips_flowbit/latency/profiler/
//! continuation/ips-manager/detection_filter campaigns land LATER; the
//! honest deviation is stated once per site):
//!  * DotPacketEvalView — the C `snort::Packet` legs this TU reads:
//!    pkth->ts (h :74, cc :305), context->context_num (cc :493/:500),
//!    packet_flags (cc :316/:319/:325 + h :78), proto_bits/
//!    PROTO_BIT__UDP_TUNNELED + ptrs.udph assert (packet.h :224-:231,
//!    cc :325 via is_udp_tunneled — the inline body lands on the trait),
//!    p->flow (cc :411, flow.h — the never-landed flow world),
//!    get_snort_protocol_id (packet.h :374 / packet.cc :253-:256: the
//!    PDU arm reads context->get_snort_protocol_id (the ctor face
//!    packet.cc :52-:56 puts type PDU context-side), else
//!    rtn_list_node_context->rtn->snort_protocol_id (rtn face :84 —
//!    the decode rows own both legs)), push_matched_buffer (cc :633;
//!    ips_context.h :179 `std::vector<MatchedBuffer>`;
//!    detection_buf.h :57-:66 carries the const-ptr members — the port
//!    COPIES name/bytes (deviation: no zero-copy alias leg lands));
//!  * DotEvalRuntime — the C global legs bundled as one runtime carrier
//!    (the house fp_utils.rs :88 ServiceBridge single-ctx precedent):
//!    fastpath (latency/packet_latency.h :43, cc :566/:607), postpone
//!    (detection_continuation.h :46-:47 template<bool opt_parent>; body
//!    :114-:116 re-checks awaiting_data, :118-:122 the flow/ips_cont
//!    legs; cc :538/:540), recall (h :49, body :138-:142: the
//!    last_check vs nst context/run guard + LState::erase_group over
//!    nst.conts + pc.cont_recalls; cc :624), detection_filter_test
//!    (filters/detection_filter.h :57, cc :378 — the THD_NODE* slot
//!    rides the landed OptTreeNode.detection_filter Option<()>; the cc
//!    :1001 detection_filter_term face is UNIT-era), fp_eval_rtn
//!    (detection/fp_detect.h :53, body :347-:353 the rtn/enabled/
//!    user_mode legs, cc :364), fpAddMatch (fp_detect.h :93, body :304;
//!    the p->context->otnx arg is a carrier field, cc :400),
//!    ips_flowbits.h :25 flowbits_setter(void*) (cc :410 — the setter
//!    bit carries on the option host face; bit source = the ips_flow-
//!    bit campaign), get_ips_policy()->policy_id (parser.h :85; cc
//!    never calls getRtnFromOtn(otn) 1-arg in production :364 = 2-arg
//!    with policyId; id rides the carrier, UNIT arms :902-:904 set 0);
//!  * node_eval_trace (cc :489/:654), ips_variables_trace (cc :564) and
//!    print_option_tree (the h :222 declare; called by the fp_create
//!    row) — the bodies are the SHIPPED non-DEBUG_MSGS empty arms (
//!    detection/detect_trace.cc :199-:201 `... ) { }`), landed HERE as
//!    the shipped face; the DEBUG_MSGS bodies (:114-:120) land with the
//!    trace row;
//!  * the h :94 eval_func_t legs: C binds node->evaluate at tree-
//!    build; no production builder runs before the ips_options
//!    campaign — honest LEFT-OPEN provider, the Option<EvalFunc> slot
//!    stays None (its cc :408/:424 call dispatches through the slot;
//!    NEVER an invented option provider);
//!  * the extract.h :35/:82-:83 byte_extract legs (NUM_IPS_OPTIONS_VARS,
//!    Get/SetVarValueByIndex over the extract row's extracted_values
//!    seat): the extract home is unlanded, so the faces land row-scoped
//!    over the shipped bodies (extract.cc :100-:118, verbatim walk);
//!  * the OtnState seat legs (treenodes.h :198 `OtnState* state`; the
//!    landed treenodes.rs :266-:270 pins the per-instance array as NOT
//!    modeled): this row READS/WRITES it (cc :387 :681-:707 :720-:725),
//!    so it transports a row-scoped OtnStateFace seat table keyed by
//!    the otn handle identity (detection/treenodes.h :60-:78 record
//!    face, alignas(64) = a C-layout pin, no Rust layout mirror).
//!
//! DEVIATIONS (pinned):
//!  * the C raw-pointer identity law rides row-scoped thread_local
//!    registries (the landed s_* policy-thread-slot face, main/policy.
//!    rs :1032 precedent): nodes/options/roots resolve by identity tok-
//!    en; no unsafe anywhere; the C dangling/double-free UB arms are
//!    debug_assert-guarded instead. detection_option_key_t (cc :66-:70)
//!    lands as the 16-byte wire (u32 enum LE + 4 pad + u64 token LE) —
//!    the C struct's x86-64 size pin (cc :253/:258, 8-byte ptr, enum
//!    size 4);
//!  * the C XHash subclass ctor/initialize (cc :119-:123/:236,
//!    xhash.cc :107-:115) and the key_compare-dispatching
//!    find_node_row/insert/get_user_data/delete_hash_table walks
//!    (xhash.cc :232-:245/:417-:435/:310-:317/:172-:188) ride the row-
//!    scoped wrappers over the landed XHash legs (zhash.rs precedent);
//!    the C do_hash 2nd arg (ignored, cc :80/:199) is not in the landed
//!    HashOps shape;
//!  * ThreadConfig::get_instance_max (h :155/:177/:183) is row-OWNED by
//!    main/thread_config.rs :62-:69 (the get_instance_max drift law):
//!    the row reads the value through its DOT_* thread seat instead
//!    (deviation bullet; harness face 1, main/thread.rs :41 twin);
//!  * the two C++ function-local `static std::mutex` (cc :279, :694 —
//!    NOT counted in the ^static census, they sit at scope indent) ride
//!    the two std::sync::Mutex statics below; C++ mutexes don't poison,
//!    poison-collision recovery via into_inner (cited);
//!  * the `#if (defined(__ia64) or defined(__amd64) or defined(_LP64))`
//!    arm (cc :151-:159) is THE arm for this x86-64 target; the 32-bit
//!    #else arm (:160-:163) transcribes as comment;
//!  * DEBUG_MSGS is OFF in this build (trace_api.h :245-:246 compile
//!    the debug_log/debug_logf macros to nothing): every call site
//!    (:327, :357, :375, :380-:381, :396-:397, :534, :546, :561, :631)
//!    plus the `#ifdef DEBUG_MSGS` block :395-:398 compile to NOTHING
//!    — transcribed verbatim as commented cites; the shipped bodies of
//!    the three detect_trace fns are the empty arms (detect_trace.cc
//!    :199-:201).
//!
//! STATIC LAW ECHO: `^static` in the ground .cc is EXACTLY-13 — the 12
//! production seats (cc :142 :175 :251 :256 :296 :335 :367 :405 :416
//! :429 :673 :717, all landing here as plain PRIVATE fns — no caller-
//! owned World mirror needed, none of them holds state) + the ONE
//! UNIT_TEST-era helper (cc :785 set_was_evaluated — a cited test-
//! support face, not a production static). THREAD_LOCAL 0+0.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Mutex;

use crate::codecs::cd_udp::PROTO_BIT__UDP_TUNNELED; // decode_data.h :106 (landed cd_udp.rs :158, carried)
use crate::detection::treenodes::{
    get_rtn_from_otn, OptTreeNode, OtnHandle, RtnHandle,
}; // landed treenodes.rs :426 / the Otn faces
use crate::file_api::file_cache::PKT_ALLOW_MULTIPLE_DETECT; // packet.h :62 (landed file_cache.rs :252, carried)
use crate::framework::cursor::Cursor; // landed framework/cursor.rs
use crate::framework::ips_option::{CursorActionType, EvalStatus, IpsOption, OptionType}; // landed framework/ips_option.rs
use crate::hash::{
    finalize, mix, HashOps, HashKeyOperations, XHash, XHashNode, HASH_INTABLE, HASH_NOMEM, HASH_OK,
}; // hash/hash_key_operations.rs (mix/finalize :71, get_row :154) + hash/xhash.rs + hash_defs
use crate::main::snort_configp::SnortConfig; // landed main/snort_configp.rs :379 (the two table seats :523-:524, cited)
use crate::target_based::snort_protocols::{SnortProtocolId, UNKNOWN_PROTOCOL_ID}; // landed :14 / :24
use crate::time::clock_defs::{SnortClock, CLOCK_ZERO, HrDuration}; // landed clock_defs.rs (SnortClock :34; h :119 `0_ticks` = CLOCK_ZERO :56)
use crate::time::stopwatch::Stopwatch; // landed time/stopwatch.rs (rule_profiler_defs.h :102 sw member)

// cc :63-:64 `#define HASH_RULE_OPTIONS 16384` / `#define HASH_RULE_TREE 8192`
pub const HASH_RULE_OPTIONS: i32 = 16384; // (pub-on-landing law: the landed-home twins DRIVE the seat ladder for the vectors replay; the C file-static visibility deviation, pinned ONCE)
pub const HASH_RULE_TREE: i32 = 8192; // (pub-on-landing law: the landed-home twins DRIVE the seat ladder for the vectors replay; the C file-static visibility deviation, pinned ONCE)

// cc :48 / :68 — protocols/packet.h :48 `#define PKT_REBUILT_STREAM
// 0x00000002` and :68 `#define PKT_IP_RULE_2ND 0x00010000` (the two
// packet.h pins NOT landed anywhere yet — row-scoped carrier, honest
// deviation)
const PKT_REBUILT_STREAM: u32 = 0x0000_0002;
const PKT_IP_RULE_2ND: u32 = 0x0001_0000;

// detection/extract.h :35 `#define NUM_IPS_OPTIONS_VARS 2` (+ :37 the
// IPS_OPTIONS_NO_VAR (-1) — unlanded extract home; the cc :506 :580 :588
// seats need both faces, row-scoped pins with cites)
const NUM_IPS_OPTIONS_VARS: usize = 2;

// cc :171/:88/:213 — the `(int)IpsOption::NO_MATCH` / `MATCH` / `ALERT`
// faces are the landed EvalStatus enum casts (ips_option.h :96)
const NO_MATCH_INT: i32 = EvalStatus::NoMatch as i32;
const MATCH_INT: i32 = EvalStatus::Match as i32;
const NO_ALERT_INT: i32 = EvalStatus::NoAlert as i32;
const FAILED_BIT_INT: i32 = EvalStatus::FailedBit as i32;

/// cc :66-:70 `struct detection_option_key_t { option_type_t
/// option_type; void* option_data; };` — the C-ABI wire face is the
/// 16-byte pin below (u32 enum LE + 4 pad + 8-byte handle-token LE;
/// the C x86-64 struct size, cc :253/:258). The handle deviates from
/// the landed OptionHostRecord precedent: identity tokens over thread_-
/// local registries (the row's two tables key the C option/tree
/// pointers directly; see the registries block).
pub const SIZEOF_DETECTION_OPTION_KEY: usize = 16; // the C pin, NEVER Rust size_of

// (pub-on-landing law: the landed-home twins DRIVE the seat ladder for the vectors replay; the C file-static visibility deviation, pinned ONCE)
pub fn key_wire(ot_type: OptionType, handle: u64) -> [u8; SIZEOF_DETECTION_OPTION_KEY] {
    let mut w = [0u8; SIZEOF_DETECTION_OPTION_KEY];
    w[0..4].copy_from_slice(&(ot_type as u32).to_le_bytes()); // :68
    w[8..16].copy_from_slice(&handle.to_le_bytes()); // :69 (the void* face -> token)
    w
}
fn key_type_of(w: &[u8]) -> OptionType {
    match u32::from_le_bytes([w[0], w[1], w[2], w[3]]) {
        0 => OptionType::LeafNode,
        1 => OptionType::Content,
        2 => OptionType::Flowbit,
        _ => OptionType::Other,
    }
}
pub fn key_handle_of(
    // (pub-on-landing law: the landed-home twins DRIVE the seat ladder for the vectors replay; the C file-static visibility deviation, pinned ONCE)
    w: &[u8],
) -> u64 {
    u64::from_le_bytes([w[8], w[9], w[10], w[11], w[12], w[13], w[14], w[15]])
}

/// the C `struct timeval` legs (h :65 `ts`; the glibc long/long — the
/// row-scoped carrier face, the first landed home for the pair; the
/// file_api era pinned SZ_TIMEVAL=16 (file_cache.rs :79 comment) with-
/// out a record this row can cite, honest note).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DotTimeVal {
    pub tv_sec: i64, // packet.h :144 era `pkth->ts.tv_sec`
    pub tv_usec: i64, // `pkth->ts.tv_usec` (cc :305-:306 read order lands)
}

/// detection_options.h :59-:81 the nested `last_check` struct ("this is
/// per packet thread", h :59). C value-copies ride :300 (`auto
/// last_check = state.last_check;`) and :676 (the whole-state copy) —
/// Copy derives the face.
#[derive(Clone, Copy, Debug, Default)] // Default = the h :96 `last_check { }` value-init face
pub struct DotLastCheck {
    pub ts: DotTimeVal, // h :64 `struct timeval ts`
    pub context_num: u64, // h :65 NSDMI `= 0`
    pub rebuild_flag: u32, // h :66 NSDMI `= 0`
    pub run_num: u16, // h :67 NSDMI `= 0`
    pub result: i8, // h :68 `char result = 0` (the C signed-char face)
    pub flowbit_failed: i8, // h :69 `char flowbit_failed = 0`
}

impl DotLastCheck {
    /// h :72-:80 `void set(const snort::Packet& p, int last_result)` —
    /// C evaluation order lands explicitly (the get_run_num thread leg
    /// arrives as a param, cited; the Packet legs arrive as the view
    /// face):
    ///   ts = p.pkth->ts;  run_num = get_run_num();  context_num =
    ///   p.context->context_num;  flowbit_failed = 0;  rebuild_flag =
    ///   p.packet_flags & PKT_REBUILT_STREAM;  result = last_result;
    pub fn set(
        &mut self,
        p: &dyn DotPacketEvalView,
        run_num: u16, // h :75 get_run_num() (thread.h :40 seam leg)
        last_result: i32,
    ) {
        self.ts = p.pkth_ts(); // h :74 `ts = p.pkth->ts;`
        self.run_num = run_num; // h :75 `run_num = get_run_num();`
        self.context_num = p.context_num(); // h :76 `context_num = p.context->context_num;`
        self.flowbit_failed = 0; // h :77
        self.rebuild_flag = p.packet_flags() & PKT_REBUILT_STREAM; // h :78
        self.result = last_result as i8; // h :79 `result = last_result;` (the C signed-char narrowing, cited)
    }
}

/// h :104-:123 `struct dot_node_state_t` (the C alignas? No — the
/// plain struct; the per-thread array allocs ride h :155/:177/:183).
/// Copy/Clone ride the cc :300/:676 value copies; the C const-node/
/// mutable-state interiority (cc :494 `auto& state = node->state[
/// get_instance_id()]` through a const node*) rides the RefCell slots
/// inside DotNode (the landed Cell/RefCell seat law).
#[derive(Clone, Copy, Debug)]
pub struct DotNodeState {
    pub result: i32, // h :61 (ctor body :98 `result = 0;`)
    pub last_check: DotLastCheck, // h :61 the h :59-:81 nested struct (ctor :96 `last_check { }`)
    pub conts: u64, // h :82 `void* conts` = 0 (the continuation state seat, cc :52/:118 ride recall — seam)
    pub context_num: u64, // h :83 (ctor :100 `context_num = run_num = 0;`)
    pub run_num: u16, // h :84

    // h :86 `// FIXIT-L perf profiler stuff should be factored of the
    // node state struct` — transcribed verbatim (the comment ride IS
    // the law). h :87-:94:
    pub elapsed: HrDuration, // h :87
    pub elapsed_match: HrDuration, // h :88
    pub elapsed_no_match: HrDuration, // h :89
    pub checks: u64, // h :90
    pub disables: u64, // h :91
    // h :93-:94 (unsigned face -> u32):
    pub latency_timeouts: u32,
    pub latency_suspends: u32,
}

impl DotNodeState {
    /// h :96-:102 the ctor: `: last_check { }` + `result = 0; conts =
    /// nullptr; context_num = run_num = 0; reset_profiling();`
    pub fn new() -> DotNodeState {
        DotNodeState {
            result: 0, // :98
            last_check: DotLastCheck::default(), // h :96 `last_check { }`
            conts: 0, // :99 `conts = nullptr;`
            context_num: 0, // :100 `context_num = run_num = 0;`
            run_num: 0, // :100
            elapsed: CLOCK_ZERO, // :101 reset_profiling() -> h :119 (0_ticks)
            elapsed_match: CLOCK_ZERO,
            elapsed_no_match: CLOCK_ZERO,
            checks: 0, // h :120 (via reset_profiling)
            disables: 0,
            latency_timeouts: 0, // h :121
            latency_suspends: 0,
        }
    }

    /// h :104-:115 `void update(hr_duration delta, bool match)` —
    /// pulled by RuleContext::stop (rule_profiler.cc :215 `stats.update
    /// (sw.get(), match);`):
    pub fn update(&mut self, delta: HrDuration, matched: bool) {
        self.elapsed += delta; // h :107 (hr_duration wraps like the C chrono i64)
        if matched {
            self.elapsed_match += delta; // h :109-:110
        } else {
            self.elapsed_no_match += delta; // h :111-:112
        }
        self.checks += 1; // h :114 `++checks;`
    }

    /// h :117-:122 `void reset_profiling()` —
    /// `elapsed = elapsed_match = elapsed_no_match = 0_ticks;  checks =
    /// disables = 0;  latency_suspends = latency_timeouts = 0;`
    pub fn reset_profiling(&mut self) {
        self.elapsed = CLOCK_ZERO; // h :119 (the C `0_ticks` literal)
        self.elapsed_match = CLOCK_ZERO;
        self.elapsed_no_match = CLOCK_ZERO;
        self.checks = 0; // h :120
        self.disables = 0;
        self.latency_suspends = 0; // h :121
        self.latency_timeouts = 0;
    }
}

impl Default for DotNodeState {
    fn default() -> Self {
        DotNodeState::new()
    }
}

// h :42-:44 `struct RuleLatencyState` (latency/rule_latency_state.h
// :25-:44 — the SEAM record face: enable()/suspend() bodies never fire
// in this TU; the root ctor :177/:183 value-inits the per-thread array
// (cc :57 era `...()` face) — the latency campaign owns the home; the
// face mirrors the value-init data only). (h :127-:129 carries the
// declaration site — cited at the root_t ctor.)

/// the latency/rule_latency_state.h :26-:44 record face
#[derive(Clone, Copy, Debug, Default)]
pub struct RuleLatencyStateFace {
    pub suspend_time: i64, // :28 `hr_time suspend_time { }`
    pub timeouts: u32, // :29 `unsigned timeouts = 0`
    pub suspended: bool, // :30 `bool suspended = false`
}

// h :125 `struct detection_option_tree_node_t;` — the forward decl
// rides the arena index faces below.

/// cc :57 era `typedef int (* eval_func_t)(void* option_data, class
/// Cursor&, snort::Packet*);` (detection_options.h :57) — the landed
/// fn-ptr faces: the option_data + cursor + packet legs arrive as the
/// row record faces (the C raw-ptr legs resolve through the record
/// fields at the dispatch :57 cc :408/:424; the left-open provider
/// note below).
pub type EvalFunc =
    fn(option_data: &DotOptionDataLeg, cursor: &mut DotCursor, p: &DotPacketHandle) -> i32;

/// detection_options.h :87-:103 `struct detection_option_tree_bud_t` —
/// relative_children (:89), num_children (:90), children (:91, the
/// node_t** face -> row arena indices), otn (:92, OptTreeNode* — the
/// landed OtnHandle seat). C ctors :94-:98; PROTECTED dtor :97-:98
/// `~detection_option_tree_bud_t() {}` — the no-op face (the node_t
/// dtor :115-:122 does the child deletes; Rust ownership drops the
/// subtree at the owning node's drop — cited face).
#[derive(Clone, Debug)]
pub struct DotBud {
    pub relative_children: i32, // h :89
    pub num_children: i32, // h :90
    pub children: Vec<u64>, // h :91 (the C node_t** array -> handle tokens)
    pub otn: Option<OtnHandle>, // h :92 (const OptTreeNode*)
}

impl DotBud {
    /// h :94 `detection_option_tree_bud_t()` — `relative_children(0),
    /// num_children(0), children(nullptr), otn(nullptr)` :95
    pub fn new() -> DotBud {
        DotBud {
            relative_children: 0,
            num_children: 0,
            children: Vec::new(),
            otn: None,
        }
    }
    /// h :96-:97 `detection_option_tree_bud_t(int num, const
    /// OptTreeNode* _otn)` — `relative_children(0), num_children(num),
    /// children(nullptr), otn(_otn)`
    pub fn new_num(num: i32, otn: Option<OtnHandle>) -> DotBud {
        DotBud {
            relative_children: 0,
            num_children: num,
            children: Vec::new(),
            otn,
        }
    }
}

impl Default for DotBud {
    fn default() -> Self {
        DotBud::new()
    }
}

/// The `void* option_data` two-face leg (IpsOption* at the non-leaf
/// arms, OptTreeNode* at the LEAF arm — the cc :87/:105-:106 vs :371/
/// :681/:724 casts). The record holds both faces (the C union-by-cast
/// face made explicit).
#[derive(Clone, Debug)]
pub enum DotOptionDataLeg {
    Option(Rc<RefCell<DotOptionHost>>), // the IpsOption* face
    Leaf(OtnHandle), // the OptTreeNode* face (cc :371)
    Null, // the UNIT arms (:804 et al.)
}

/// framework/ips_option.h :65-:120 the virtual base the ips_options
/// campaign overrides (the base defaults cited per member): the
/// identity half REUSES the landed IpsOption (ips_option.rs :57-:93);
/// this row's reads (cc :108 *opt1 == *opt2 -> option_eq :90; :88 opt
/// ->hash() -> hash :81; :421/:460/:629/:643 is_buffer_setter() ->
/// ips_option.h :112-:114 over get_cursor_type :94-:95; :468 get_pat-
/// tern(0, RULE_WO_DIR) -> :103-:104 (base nullptr); :644 retry(cursor)
/// -> :93 base false) ride the face below.
#[derive(Debug)]
pub struct DotOptionHost {
    pub base: IpsOption, // the landed identity home (name/type ctor)
    pub cursor_type: CursorActionType, // the get_cursor_type face (ips_option.h :94-:95)
    pub retry_face: Option<fn(&mut DotCursor) -> bool>, // the retry face (ips_option.h :93 base: false)
    pub pattern: Option<DotPatternMatchData>, // the get_pattern face (ips_option.h :103-:104 base: nullptr)
    pub flowbits_setter: bool, // the ips_options/ips_flowbits.h :25 face seat (SEAM)
}

impl DotOptionHost {
    /// ips_option.h :112-:114 `bool is_buffer_setter() const { return
    /// get_cursor_type() > CAT_ADJUST; }` — REUSE the landed free
    /// computation (framework/ips_option.rs :107).
    pub fn is_buffer_setter(&self) -> bool {
        IpsOption::is_buffer_setter(self.cursor_type)
    }
    /// ips_option.h :93 `virtual bool retry(Cursor&) { return false; }`
    /// — the base false arm lands over an optional face.
    pub fn retry(&self, cursor: &mut DotCursor) -> bool {
        match self.retry_face {
            Some(f) => f(cursor),
            None => false, // ips_option.h :93 base arm
        }
    }
    /// ips_options/ips_flowbits.h :25 `bool flowbits_setter(void*);` —
    /// the SEAM seat (cc :410 dispatch site).
    pub fn flowbits_setter(&self) -> bool {
        self.flowbits_setter
    }
}

/// detection/pattern_match_data.h :79/:103/:112 the three query faces
/// the ladder reads (is_unbounded `{ return !depth; }`, is_negated,
/// is_literal — flag bits): the PMD home is unlanded; row-scoped face
/// (the :470 dispatch cites keep the owner cites).
#[derive(Clone, Copy, Debug, Default)]
pub struct DotPatternMatchData {
    pub depth: u16, // the is_unbounded base (:79 `!depth`)
    pub negated: bool, // :103 face
    pub literal: bool, // :112 face
}
impl DotPatternMatchData {
    fn is_unbounded(&self) -> bool {
        self.depth == 0 // pattern_match_data.h :79
    }
    fn is_negated(&self) -> bool {
        self.negated // :103
    }
    fn is_literal(&self) -> bool {
        self.literal // :112
    }
}

/// detection_options.h :105-:122 `struct detection_option_tree_node_t
/// : public detection_option_tree_bud_t` — evaluate (:107 eval_func_t,
/// ctor :113 nullptr), option_data (:108), state (:109 dot_node_-
/// state_t*), is_relative (:110 int), option_type (:111 option_type_t
/// = framework::ips_option::OptionType). Ctor :112-:116 allocs the
/// per-thread state array at get_instance_max (the row-scoped seam
/// value); dtor :118-:122 deletes each child (the subtree), snort_free
/// (children) and delete[] state — Rust ownership drops the Vec +
/// Box slice at the owning node's drop face (:121 `delete children[i]`
/// cites dot tree free).
#[derive(Debug)]
pub struct DotNode {
    pub bud: DotBud, // the public base
    pub evaluate: Option<EvalFunc>, // h :107 (ctor-face None: left-open provider, see header)
    pub option_data: DotOptionDataLeg, // h :108
    pub state: Vec<RefCell<DotNodeState>>, // h :109 (the ctor :115 instance_max alloc; the C const-node mutable-state interiority = RefCell cells)
    pub is_relative: i32, // h :110 (ctor-face 0)
    pub option_type: OptionType, // h :111
    pub handle: u64, // the row identity token (the wire-leg face, see registries)
}

impl DotNode {
    /// h :112-:116 the ctor face: `evaluate(nullptr, option_data(data),
    /// is_relative(0), option_type(type)) { state = new dot_node_-
    /// state_t[get_instance_max()]; }` (the instance_max seam, see the
    /// DOT_THREAD seat) + the bud() all-zero face (:105 base default).
    pub fn new(option_type: OptionType, option_data: DotOptionDataLeg) -> DotNode {
        let n = dot_instance_max(); // h :115 ThreadConfig::get_instance_max (seam)
        let cap = if n < 1 { 1usize } else { n as usize };
        DotNode {
            bud: DotBud::new(), // :105-:106 all-zero base face
            evaluate: None, // :114 ctor-face nullptr (left-open provider)
            option_data, // :113 data
            state: (0..cap).map(|_| RefCell::new(DotNodeState::new())).collect(), // :115 the array alloc (the RefCell cell face)
            is_relative: 0, // :113 is_relative(0)
            option_type, // :113 type
            handle: 0, // stamped at arena attach (dot_new_node)
        }
    }
}

/// detection_options.h :124-:146 `struct detection_option_tree_root_t
/// : public detection_option_tree_bud_t` — latency_state (:126), the
/// three ctors (:128 all-zero base + nullptr; :130-:134 `(OptTree-
/// Node* _otn)` -> bud(0, _otn) + `new RuleLatencyState[get_instance_-
/// max()]()`; :136-:140 the (num, _otn) twin), dtor :142-:146
/// `delete[] latency_state` (the bud children array delete rides
/// free_detection_option_root cc :768 `snort_free(root->children);`).
#[derive(Clone, Debug)]
pub struct DotRoot {
    pub bud: DotBud,
    pub latency_state: Option<Vec<RuleLatencyStateFace>>, // h :126 (ctor :129 nullptr / :133/:139 the value-init instance_max array)
}

impl DotRoot {
    /// h :128 `detection_option_tree_root_t() : latency_state(nullptr)`
    pub fn new_empty() -> DotRoot {
        DotRoot {
            bud: DotBud::new(),
            latency_state: None, // :129
        }
    }
    /// h :130-:134 `(OptTreeNode* _otn) : detection_option_tree_bud_t
    /// (0, _otn) { latency_state = new RuleLatencyState[instance_max]
    /// (); }`
    pub fn new_otn(otn: Option<OtnHandle>) -> DotRoot {
        DotRoot::new_bud_latency(DotBud::new_num(0, otn))
    }
    /// h :136-:140 the (num, _otn) twin ctor.
    pub fn new_num(num: i32, otn: Option<OtnHandle>) -> DotRoot {
        DotRoot::new_bud_latency(DotBud::new_num(num, otn))
    }
    fn new_bud_latency(bud: DotBud) -> DotRoot {
        let n = dot_instance_max(); // h :133/:139 get_instance_max (seam)
        let cap = if n < 1 { 1usize } else { n as usize };
        DotRoot {
            bud,
            latency_state: Some((0..cap).map(|_| RuleLatencyStateFace::default()).collect()), // the `new ...[]()` ZERO face
        }
    }
}

impl Default for DotRoot {
    fn default() -> Self {
        DotRoot::new_empty()
    }
}

/// detection_options.h :148-:170 `struct detection_option_eval_data_t`
/// — pmd (:150), p (:151), buf_selector (:152), otn (:153 "first rule
/// in current processed tree"), leaf_reached/flowbit_failed/flowbit_-
/// noalert (:154-:156 char). The C copy ctor (:166-:168) rides Clone.
#[derive(Clone)] // (no Debug: the p leg is a trait-object handle)
pub struct DetectionOptionEvalData {
    pub pmd: u64, // :150 `const void* pmd` (fast-pattern data: opaque token, carrier)
    pub p: Option<DotPacketHandle>, // :151 `snort::Packet* p` (NullPacketView = the :161 nullptr face)
    pub buf_selector: Option<Rc<RefCell<DotOptionHost>>>, // :152 `snort::IpsOption* buf_selector`
    pub otn: Option<OtnHandle>, // :153 `const struct OptTreeNode* otn`
    pub leaf_reached: i8, // :154 `char leaf_reached`
    pub flowbit_failed: i8, // :155 `char flowbit_failed`
    pub flowbit_noalert: i8, // :156 `char flowbit_noalert`
}

impl DetectionOptionEvalData {
    /// h :159-:161 the default ctor (pmd/p/buf_selector/otn nullptr;
    /// the three flags 0) — the C p = nullptr face lands as None p
    /// (the cc :487 `assert(node and eval_data.p)` guards the use).
    pub fn new() -> DetectionOptionEvalData {
        DetectionOptionEvalData {
            pmd: 0,
            p: None,
            buf_selector: None,
            otn: None,
            leaf_reached: 0,
            flowbit_failed: 0,
            flowbit_noalert: 0,
        }
    }
    /// h :162-:164 `(snort::Packet* packet, const OptTreeNode* otn,
    /// const void* match_data = nullptr)`
    pub fn with_p(
        p: DotPacketHandle,
        otn: Option<OtnHandle>,
        match_data: u64, // the `match_data = nullptr` default arg
    ) -> DetectionOptionEvalData {
        DetectionOptionEvalData {
            pmd: match_data, // :163 pmd(match_data)
            p: Some(p), // :163 p(packet)
            buf_selector: None,
            otn, // :163 otn(otn)
            leaf_reached: 0, // :164
            flowbit_failed: 0,
            flowbit_noalert: 0,
        }
    }
}

impl Default for DetectionOptionEvalData {
    fn default() -> Self {
        DetectionOptionEvalData::new()
    }
}

//-------------------------------------------------------------------------
// the row registries (thread_local identity seats; the landed s_*
// thread-slot posture precedents, main/policy.rs :1032-:1034). Handles
// are stable u64 tokens for the wire key legs; the C void* values are
// NEVER faked as addresses.
//-------------------------------------------------------------------------

thread_local! {
    /// the node graph (C `detection_option_tree_node_t*` seats; the cc
    /// :164/:189 recursion + :211/:223-:224 key casts + :246/:371/
    /// :420/:459/:467/:681/:724 casts resolve here)
    static DOT_NODES: RefCell<HashMap<u64, Rc<RefCell<DotNode>>>> = RefCell::new(HashMap::new());
    static DOT_NODE_SEQ: Cell<u64> = const { Cell::new(1) };
    /// the tree roots (the C `detection_option_tree_root_t*` seats; the
    /// cc :767 cast)
    static DOT_ROOTS: RefCell<HashMap<u64, DotRoot>> = RefCell::new(HashMap::new());
    static DOT_ROOT_SEQ: Cell<u64> = const { Cell::new(1) };
    /// the byte_extract seat (detect... extract.cc :37-era `static
    /// uint32_t extracted_values[NUM_IPS_OPTIONS_VARS]` — the un-
    /// landed extract home; the bodies ride :100-:118 verbatim)
    static DOT_EXTRACTED_VALUES: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
    /// thread.h :40 `uint16_t get_run_num();` + :47 `unsigned
    /// get_instance_id();` + ThreadConfig::get_instance_max legs (the
    /// C THREAD_LOCALs; the landed ThreadState mirror models the
    /// naming trio as fields — the free-fn shape rides here, cited;
    /// the 20c free-fn precedent for these externs)
    static DOT_THREAD: DotThreadSeat = DotThreadSeat::default();
    /// detection/treenodes.h :198 `OtnState* state` + :60-:78 the
    /// `struct alignas(64) OtnState` record face (alignas = a C-layout
    /// pin; no Rust layout mirror). The cc :387/:681-:707/:720-:725
    /// reads/writes; the otn key = the handle token (the landed
    /// treenodes.rs :266-:270 pins the array as not modeled — this
    /// row's seat table is the honest deviation, header-cited).
    static DOT_OTN_STATE: RefCell<HashMap<u64, Vec<OtnStateFace>>> = RefCell::new(HashMap::new());
}

struct DotThreadSeat {
    instance_id: Cell<u32>, // thread.h :47
    run_num: Cell<u16>, // thread.h :40
    instance_max: Cell<u32>, // ThreadConfig::get_instance_max (default 1 — the main/thread.rs :41 twin face)
}
impl Default for DotThreadSeat {
    /// the THREAD_LOCAL zero-face (instance_max 1 = the main/thread.
    /// rs :41 twin default; not derivable: the :1 seed)
    fn default() -> DotThreadSeat {
        DotThreadSeat {
            instance_id: Cell::new(0),
            run_num: Cell::new(0),
            instance_max: Cell::new(1), // main/thread.rs :41 twin (thread_config-era default)
        }
    }
}

/// thread.h :47 `unsigned get_instance_id();` — the cc :387/:494/:586/
/// :676/:720 `state[get_instance_id()]` selector (seam over the C
/// THREAD_LOCAL).
pub fn dot_get_instance_id() -> u32 {
    DOT_THREAD.with(|t| t.instance_id.get())
}
pub fn dot_set_instance_id(i: u32) {
    DOT_THREAD.with(|t| t.instance_id.set(i)); // the UNIT face :995 set_instance_id(0)
}
/// thread.h :40 `uint16_t get_run_num();` (cc :313 + h :75)
pub fn dot_get_run_num() -> u16 {
    DOT_THREAD.with(|t| t.run_num.get())
}
pub fn dot_set_run_num(n: u16) {
    DOT_THREAD.with(|t| t.run_num.set(n)); // the UNIT era :840/:843 set_run_num face
}
/// the ThreadConfig::get_instance_max seam READ face (h :155/:177/:183;
/// row-OWNED law, main/thread_config.rs :62-:69 — the row reads its
/// own seat, header deviation #3)
pub fn dot_instance_max() -> u32 {
    DOT_THREAD.with(|t| t.instance_max.get())
}
pub fn dot_set_instance_max(m: u32) {
    DOT_THREAD.with(|t| t.instance_max.set(m));
}

/// P2m evaluate attach seam: the C binds node->evaluate at the option-
/// tree BUILD (cc :408/:424 dispatch reads it; the Rust ctor seat leaves
/// it None, :536). The Content-node provider (P2m) attaches through this
/// seam after dot_new_node — the node handle is the arena key, the same
/// face dot_set_instance_id/dot_set_run_num write under.
pub fn dot_node_set_evaluate(h: u64, f: EvalFunc) {
    if let Some(node) = dot_node_get(h) {
        node.borrow_mut().evaluate = Some(f);
    }
}

// ---- P2m: the Content-node evaluate provider rail ----
// The dot tree's Content node GATES its leaf: the provider (a capture-less
// fn — the EvalFunc face, :385-:386) reads the per-rule literals from a
// thread-local seat keyed by the node's option-host pointer, matches them
// against the payload-windowed bytes (DotPacketEvalView::payload_bytes,
// :960), and returns MATCH/NO_MATCH. NO_MATCH short-circuits the walk
// (:532-:542), so the leaf is NEVER reached — content gates the leaf.
thread_local! {
    static DOT_CONTENT_LITERALS: RefCell<
        HashMap<usize, Vec<crate::detection::parse_rule::LiteralContent>>,
    > = RefCell::new(HashMap::new());
}

/// Seat a Content node's literals under its option-host pointer (the
/// fp_create build calls this when it manufactures the node; the provider
/// resolves the SAME pointer back out of the node's option_data leg).
pub fn dot_content_seat_install(
    host_ptr: usize,
    lcs: Vec<crate::detection::parse_rule::LiteralContent>,
) {
    DOT_CONTENT_LITERALS.with(|m| {
        m.borrow_mut().insert(host_ptr, lcs);
    });
}

/// The Content-node evaluate provider (attached via dot_node_set_evaluate).
/// Mirrors the ground content gate: a Content node whose literals do NOT
/// match the packet payload returns NO_MATCH and the leaf under it is
/// never evaluated (detection_options.cc :532 short-circuit).
pub fn dot_content_provider(
    option_data: &DotOptionDataLeg,
    _cursor: &mut DotCursor,
    p: &DotPacketHandle,
) -> i32 {
    let host_ptr = match option_data {
        DotOptionDataLeg::Option(host) => Rc::as_ptr(host).addr() as usize,
        _ => return MATCH_INT, // a non-option node carries no content gate
    };
    let lcs = match DOT_CONTENT_LITERALS.with(|m| m.borrow().get(&host_ptr).cloned()) {
        Some(l) if !l.is_empty() => l,
        // no literals seated for this node — don't gate (avoid under-fire)
        _ => return MATCH_INT,
    };
    let guard = p.borrow();
    let payload = guard.payload_bytes();
    if crate::detection::matcher::content_matches_payload(&lcs, payload) {
        MATCH_INT
    } else {
        NO_MATCH_INT
    }
}

// attach a node to the graph (the C `new detection_option_tree_node_t`
// and the fp_create tree-build wiring attach; harness/face-support,
// cited-never-called by the production walk itself)
pub fn dot_new_node(option_type: OptionType, option_data: DotOptionDataLeg) -> u64 {
    let h = DOT_NODE_SEQ.with(|s| {
        let v = s.get();
        s.set(v + 1);
        v
    });
    let mut n = DotNode::new(option_type, option_data); // h :112-:116
    n.handle = h;
    DOT_NODES.with(|m| m.borrow_mut().insert(h, Rc::new(RefCell::new(n))));
    h
}
pub fn dot_node_get(h: u64) -> Option<Rc<RefCell<DotNode>>> {
    DOT_NODES.with(|m| m.borrow().get(&h).cloned())
}
/// the cc :759 delete leg: drop the node seat (the C `delete (detection_
/// option_tree_node_t*)hnode->data` :246 + :128-:133 children deletes
/// ride the Rc graph drop face)
pub fn dot_node_drop(h: u64) {
    DOT_NODES.with(|m| {
        m.borrow_mut().remove(&h);
    });
}

/// attach a root (the C `new detection_option_tree_root_t...` seat face)
pub fn dot_new_root(bud_num: i32, otn: Option<OtnHandle>) -> u64 {
    // the cc free path treats both ctor forms; the bud(0, otn) face :130/:132
    let h = DOT_ROOT_SEQ.with(|s| {
        let v = s.get();
        s.set(v + 1);
        v
    });
    DOT_ROOTS.with(|m| m.borrow_mut().insert(h, DotRoot::new_num(bud_num, otn))); // h :136-:140
    h
}
pub fn dot_root_get(h: u64) -> Option<DotRoot> {
    DOT_ROOTS.with(|m| m.borrow().get(&h).cloned()) // DotRoot is not Copy; the roots map is the seat map
}
/// P2j root-sync face (the SEAT-MIRROR LAW closure, fp_create.rs :1707-
/// :1739 cited at its home): the row's build side mutates ONLY the
/// FP_ROOT_SEATS mirror (the DotRoot clone-by-value wall — 19b shipped
/// no in-place root-bud mutation), so the 19b DOT_ROOTS seat stays at
/// its ctor-empty face (dot_new_root :754 inserts num_children(0)). The
/// EVAL side reads DOT_ROOTS through dot_root_get (:764), so the built
/// root bud (children + num_children) is SYNCED back HERE under the
/// SAME token once the build/finalize walk completes — the one in-place
/// write face the clone wall forces. cc :157-:330 (otn_create_tree) +
/// :466-:470 (fpFinishRuleGroup) are the walk this mirrors; the sync is
/// the Rust-only seam that closes the seat-mirror law for the eval read.
pub fn dot_root_set(h: u64, bud: DotBud) {
    // the mutation rides INSIDE the with() closure (the RefCell borrow is
    // dropped when with() returns — a get_mut() escape would outlive it,
    // the E0515 face):
    DOT_ROOTS.with(|m| {
        if let Some(root) = m.borrow_mut().get_mut(&h) {
            root.bud = bud; // the in-place bud re-seat (the mirror's truth lands)
        }
    });
}

/// detection/treenodes.h :60-:78 `struct alignas(64) OtnState` — the
/// profile state legs this row walks (cc :387 matches++, :682-:707,
/// :725 reset). NSDMI face :62-:73 (`= 0_ticks` / `= 0`).
#[derive(Clone, Copy, Debug)]
pub struct OtnStateFace {
    pub elapsed: HrDuration, // :63
    pub elapsed_match: HrDuration, // :64
    pub elapsed_no_match: HrDuration, // :65
    pub checks: u64, // :67
    pub matches: u64, // :68
    pub noalerts: u8, // :69 `uint8_t noalerts = 0`
    pub alerts: u64, // :70
    pub latency_timeouts: u64, // :72
    pub latency_suspends: u64, // :73
}

impl Default for OtnStateFace {
    /// the `OtnState()` face (cc :725 `state = OtnState();`): the
    /// :63-:73 NSDMIs zero.
    fn default() -> Self {
        OtnStateFace {
            elapsed: CLOCK_ZERO,
            elapsed_match: CLOCK_ZERO,
            elapsed_no_match: CLOCK_ZERO,
            checks: 0,
            matches: 0,
            noalerts: 0,
            alerts: 0,
            latency_timeouts: 0,
            latency_suspends: 0,
        }
    }
}

impl OtnStateFace {
    /// detection/treenodes.h :75 `bool is_active() const` —
    /// `{ return elapsed > CLOCK_ZERO || checks > 0; }` (this row's
    /// face pin; the profiler home owns the use).
    pub fn is_active(&self) -> bool {
        self.elapsed > CLOCK_ZERO || self.checks > 0
    }
}

/// the per-thread OtnState slot selector (cc :387/:683/:724
/// `otn->state[get_instance_id()]`); the seat GROWS to the
/// instance_max seam face (a deviation over the C ctor-time alloc —
/// the seat table carries it, honest bump).
pub fn dot_otn_state_slot<F: FnOnce(&mut OtnStateFace)>(otn_key: u64, th: usize, f: F) {
    DOT_OTN_STATE.with(|m| {
        let cap = std::cmp::max(1, dot_instance_max() as usize);
        let mut m = m.borrow_mut();
        let row = m.entry(otn_key).or_insert_with(|| vec![OtnStateFace::default(); cap]);
        while row.len() <= th {
            row.push(OtnStateFace::default());
        }
        f(&mut row[th]);
    });
}

/// the cc :387 `otn->state[get_instance_id()].matches++;` leg + the
/// update-ladder legs; the otn key = the OptTreeNode handle token (the
/// Rc-identity face the side table keys by — deviation, header note).
fn dot_otn_key(otn: &OtnHandle) -> u64 {
    Rc::as_ptr(otn).addr() as u64 // the handle-token identity face (the C ptr-identity legs)
}

/// extract.h :35/:82-:83 + extract.cc :100-:118 — the two byte_extract
/// body legs this row dispatches (the extract home is unlanded; the
/// bodies are the SHIPPED :100-:118 verbatim walk). The dst nullptr
/// arm (:102) is structurally true in Rust (out-params only) — cited.
fn get_var_value_by_index(dst: &mut u32, var_number: i8) -> i32 {
    // extract.cc :102 `if (dst == nullptr or var_number >= NUM_IPS_
    // OPTIONS_VARS) return IPS_OPTIONS_NO_VAR;` ((int8_t) leg cc :581)
    if var_number < 0 || (var_number as usize) >= NUM_IPS_OPTIONS_VARS {
        return -1; // extract.h :37 IPS_OPTIONS_NO_VAR
    }
    DOT_EXTRACTED_VALUES.with(|v| {
        let mut g = v.borrow_mut();
        if g.len() < NUM_IPS_OPTIONS_VARS {
            g.resize(NUM_IPS_OPTIONS_VARS, 0); // the :76-era seat alloc face
        }
        *dst = g[var_number as usize]; // :105
    });
    0 // :107
}
fn set_var_value_by_index(value: u32, var_number: i8) -> i32 {
    // extract.cc :112 the same guard (nullptr arm structurally true)
    if var_number < 0 || (var_number as usize) >= NUM_IPS_OPTIONS_VARS {
        return -1;
    }
    DOT_EXTRACTED_VALUES.with(|v| {
        let mut g = v.borrow_mut();
        if g.len() < NUM_IPS_OPTIONS_VARS {
            g.resize(NUM_IPS_OPTIONS_VARS, 0);
        }
        g[var_number as usize] = value; // :115
    });
    0 // :117
}

//-------------------------------------------------------------------------
// the packet / runtime views (cited SEAMS — header ledger)
//-------------------------------------------------------------------------

/// The C `snort::Packet*` seats this row carries (the raw-ptr legs ride
/// the shared handle; C const-arms arrive as &self, mutation arms as
/// &mut self on the RefCell face).
pub type DotPacketHandle = Rc<RefCell<dyn DotPacketEvalView>>;

/// the C Packet legs this TU reads/mutates (header SEAM ledger;
/// protocols/packet.h is the owner — never landed).
pub trait DotPacketEvalView {
    /// h :74 `ts = p.pkth->ts;` + cc :305-:306 (was_evaluated reads
    /// tv_usec THEN tv_sec — the C `or` short-circuit order lands at
    /// the compare site explicitly).
    fn pkth_ts(&self) -> DotTimeVal;
    /// cc :493 `eval_data.p->context->context_num` (ips_context owner)
    fn context_num(&self) -> u64;
    /// cc :316/:319/:325 + h :78 packet_flags legs
    fn packet_flags(&self) -> u32;
    /// the UNIT-era legs :797 (`p->packet_flags = p->packet_flags |
    /// PKT_REBUILT_STREAM`) / :854/:860/:873 (`= 0` / `|=` face)
    fn set_packet_flags(&mut self, flags: u32);
    /// packet.h :224-:231 is_udp_tunneled() body base (proto_bits; the
    /// ptrs.udph assert arm :228 is the flow-side assert, cited)
    fn proto_bits(&self) -> u32;
    /// packet.h :228 `assert(ptrs.udph);` (the harness-side face)
    fn ptrs_udph_nonnull(&self) -> bool;
    /// cc :411 `!eval_data.p->flow` (flow.h leg)
    fn has_flow(&self) -> bool;
    /// packet.h :374 / packet.cc :253-:259 (non-const): the PDU arm
    /// reads context->get_snort_protocol_id (the ctor face packet.cc
    /// :52-:56 puts the PDU type context-side), else the
    /// rtn_list_node_context->rtn->snort_protocol_id leg — both decode-
    /// side legs land inside the impl; the row just calls.
    fn get_snort_protocol_id(&mut self) -> SnortProtocolId;
    /// cc :400 `p->context->otnx` (the OtnxMatchData seat, ip-
    /// s_context.h; the fpAddMatch arg)
    fn context_otnx_seat(&self) -> u64;
    /// cc :633 `p->context->matched_buffers.emplace_back(cursor.get_
    /// name(), cursor.buffer(), cursor.size());` — ip-
    /// s_context.h :179 vector<MatchedBuffer>; detection_buf.h :57-:66
    /// carries const name/data/size (the port copies — no zero-copy
    /// alias leg lands; deviation bullet).
    fn push_matched_buffer(&mut self, name: &str, bytes: &[u8], size: usize);
    /// the UNIT-era :791-:792 `if ( !p->pkth ) p->pkth = new
    /// DAQ_PktHdr_t();` face
    fn ensure_pkth(&mut self);
    /// the :355 head-chain ride arg: the landed rtn-checks chain's
    /// PacketLite twin mirror (the landed-home GAP carrier, (D4) cite —
    /// call_head/eval_rule take &PacketLite, never a dyn view). P2k: the
    /// seat rides this face from the DotPacketEvalView dyn (the ladder's
    /// handle is Rc<RefCell<dyn DotPacketEvalView>>), so the decl moves
    /// up from FpPacketView to THIS trait — the impl body is unchanged.
    fn pkt_lite_mirror(&self) -> crate::detection::rtn_checks::PacketLite;
    /// P2m: the packet payload bytes face (the Content node evaluate
    /// provider's byte-accessor). DEFAULTED to empty — the 3 test impls
    /// (UnitPkt/TwinPkt) inherit the empty default (their content rules
    /// don't need bytes). The production FpPacketViewImpl overrides to
    /// return the packet bytes (the same bytes FpPacketView::data() returns).
    fn payload_bytes(&self) -> &[u8] {
        &[]
    }
}

/// framework/cursor.h :185-:186
/// `bool awaiting_data() const { return extensible and current_pos >=
/// buf_size; }` — the landed framework/cursor.rs carries NO extensible
/// bit (cursor.rs :2-:7 pins the side-table fields as not modeled), so
/// the evaluate cursor is the row-scoped wrap over the landed home (the
/// home is never extended; deviation header). C copy `Cursor cursor =
/// orig_cursor;` (:508) rides Clone.
#[derive(Clone, Default)] // (no Debug: the landed Cursor is not Debug)
pub struct DotCursor {
    pub inner: Cursor, // the landed home (name/buffer/size/start)
    pub extensible: bool, // the C CursorData extensible bit face
}

impl DotCursor {
    /// cursor.h :185-:186 `bool awaiting_data() const { return
    /// extensible and current_pos >= buf_size; }` — the landed
    /// Cursor carries the extensible bit PRIVATE (cursor.rs :22, no
    /// face; the home stays untouched), so the wrap carries the bit.
    pub fn awaiting_data(&self) -> bool {
        self.extensible && self.inner.start() >= self.inner.size() // cursor.h :186
    }
    pub fn get_name(&self) -> &str {
        self.inner.name() // cursor.cc era get_name (the landed name() face)
    }
    pub fn buffer(&self) -> &[u8] {
        self.inner.buffer() // cursor.h buffer() (landed :72)
    }
    pub fn size(&self) -> usize {
        self.inner.size() // cursor.h size() (landed :76)
    }
}

/// pc the `extern THREAD_LOCAL PacketCount pc;` seat (utils/stats.h
/// :97; the record is the stats home, unlanded — row-scoped carrier of
/// the ONE field this TU touches, stats.h :72 `PegCount buf_dumps;`).
#[derive(Default, Debug)]
pub struct DotPacketCount {
    pub buf_dumps: crate::framework::counts::PegCount, // landed counts.rs :20 (u64)
}

thread_local! {
    /// the `pc` leg (stats.h :97) — only buf_dumps rides here
    static DOT_PC: RefCell<DotPacketCount> = RefCell::new(DotPacketCount::default());
    /// profiler/rule_profiler.cc :63 `THREAD_LOCAL bool
    /// RuleContext::enabled = false;` — the shipped OFF face; the
    /// profiler campaign owns the setter.
    static DOT_PROFILER_ENABLED: Cell<bool> = const { Cell::new(false) };
}

/// the cc :634 `pc.buf_dumps++;` accessor face
pub fn dot_pc_buf_dumps() -> u64 {
    DOT_PC.with(|p| p.borrow().buf_dumps)
}

pub fn dot_set_rule_profiler_enabled(b: bool) {
    DOT_PROFILER_ENABLED.with(|e| e.set(b)); // rule_profiler_defs.h :74-:76 set_enabled face
}
fn rule_profiler_is_enabled() -> bool {
    DOT_PROFILER_ENABLED.with(|e| e.get()) // rule_profiler_defs.h :100-:101 is_enabled
}

/// the cited global legs bundled as ONE runtime carrier (the house
/// fp_utils.rs :88 ServiceBridge single-ctx precedent) — NOT a World
/// mirror of the file statics (none of them holds state; the 12
/// production statics below land as plain private fns).
pub struct DotEvalRuntime {
    /// latency/packet_latency.h :43 `static bool fastpath();` (cc :566
    /// /:607 — the latency campaign owns the body; honest empty
    /// provider until then: the false arm = latency off)
    pub fastpath: fn() -> bool,
    /// detection_continuation.h :46-:47 template<bool opt_parent>
    /// `static inline void postpone(const Cursor&, const detection_-
    /// option_tree_node_t&, const detection_option_eval_data_t&);` —
    /// the body re-checks `awaiting_data()` (:114-:116 — cc :537's
    /// selector already picked the arm), the has_paf_payload/flow/
    /// max_continuations/ips_cont legs (:118-:135) are the
    /// continuation campaign — honest empty provider cited.
    pub postpone: fn(opt_parent: bool, cursor: &DotCursor, node: &DotNode, data: &DetectionOptionEvalData),
    /// detection_continuation.h :49 `static inline void recall(dot_-
    /// node_state_t&, const snort::Packet*);` — body :138-:142 guards
    /// on nst.last_check.context_num != nst.context_num or run_num
    /// (BOTH fields land in this row — the guard lands below before
    /// the seam call; the erase_group/cont_recalls legs belong to the
    /// continuation campaign).
    pub recall: fn(state: &mut DotNodeState, p: &dyn DotPacketEvalView),
    /// filters/detection_filter.h :57 `int detection_filter_test(THD_-
    /// NODE*, const snort::Packet* const p);` — the THD_NODE* arg
    /// seat rides the landed OptTreeNode.detection_filter Option<()>
    /// (treenodes.rs :287); nonzero (the C int, cc :378 gate) = filter
    /// match = header check FAILED. The cc :1001 detection_filter_-
    /// term face is UNIT-era.
    pub detection_filter_test: fn(otn: &OptTreeNode, p: &dyn DotPacketEvalView) -> bool,
    /// detection/fp_detect.h :53 `bool fp_eval_rtn(RuleTreeNode*,
    /// snort::Packet*, int check_ports);` — body :347-:353
    /// (`!rtn or !rtn->enabled()` false; `user_mode()` forces
    /// check_ports=1) — the FP campaign owns it; null rtn lands as the
    /// None face.
    pub fp_eval_rtn: fn(rtn: Option<&RtnHandle>, p: &DotPacketHandle, check_ports: i32) -> bool, // P2k: the C `Packet*` face (cc :364); the seat evaluates the head rail over the view's lite mirror (no &mut dyn — the RefMut aliasing hazard is dropped at the call site)
    /// detection/fp_detect.h :93 `int fpAddMatch(OtnxMatchData*, const
    /// OptTreeNode*);` (cc :400; body :304+ is the FP campaign)
    pub fp_add_match: fn(otn: &OtnHandle) -> i32, // P2k: the C `fpAddMatch(p->context->otnx, otn)` otn leg (cc :400); the otnx carrier rides the thread-local OTNX_SEAT (fp_detect.rs), so the seat needs only the OtnHandle
    /// parser/parser.h :85 `snort::get_ips_policy()->policy_id` — the
    /// one-arg getRtnFromOtn leg (the cc :364 site; landed home
    /// get_rtn_from_otn takes the id explicitly, treenodes.rs :426).
    pub ips_policy_id: fn() -> u32,
}

/// node_eval_trace / ips_variables_trace (detect_trace.h :58-:59): the
/// SHIPPED build-arms are the non-DEBUG_MSGS empty bodies —
/// detect_trace.cc :199 `void node_eval_trace(const detection_-
/// option_tree_node_t*, const Cursor&, Packet*) { }` and :200
/// `void ips_variables_trace(const Packet* const) { }` — landed as the
/// shipped face (the DEBUG_MSGS bodies :114-:128 land with the trace
/// row). print_option_tree (detect_trace.h :60, declared at
/// detection_options.h :161) is the SAME empty shipped arm and lives
/// at the trace home (detect_trace.cc :201) — declared here, cited,
/// NEVER defined (this header at :161 only DECLARES it).
fn node_eval_trace(_node: &DotNode, _cursor: &DotCursor, _p: &dyn DotPacketEvalView) {} // detect_trace.cc :199 shipped arm
fn ips_variables_trace(_p: &dyn DotPacketEvalView) {} // detect_trace.cc :200 shipped arm

/// profiler/rule_profiler_defs.h :53-:101 `class RuleContext` + the
/// stop body rule_profiler.cc :209-:216 (the enabled THREAD_LOCAL
/// :63 shipped-false seat; the `Stopwatch<SnortClock> sw` member :102
/// rides the landed time/stopwatch.rs). C RAII face: the ctor (:56-
/// :58 `{ start(); }`, start() :63-:64 `if ( enabled ) sw.start();`)
/// and dtor (:60-:61 `{ stop(); }`) land EXPLICIT: each C return
/// through the scope triggers the dtor stop() (the h :69 `void stop
/// (bool = false)` default) — reproduced at every evaluate return
/// site cited (no Drop-order surprises; deviation law). stop()
/// (:209-:216 body): `if ( !enabled or finished ) return; finished =
/// true; stats.update(sw.get(), match);` — note C never stops the
/// Stopwatch itself; sw.get() computes running elapsed (landed
/// stopwatch.rs :56-:62 face).
struct RuleContextLite {
    node_h: u64, // the `dot_node_state_t& stats` seat selector (cc :491-:492 profile(state))
    th: usize, // the instance selector (cc :491)
    sw: Stopwatch<SnortClock>, // h :102
    enabled: bool, // h :103 (the seat face above)
    finished: bool, // h :97 NSDMI `bool finished = false`
}

impl RuleContextLite {
    fn new(node_h: u64, th: usize) -> RuleContextLite {
        // :56-:58 (`: stats(stats) { start(); }`)
        let enabled = rule_profiler_is_enabled(); // :63 (`if ( enabled )`)
        let mut sw = Stopwatch::<SnortClock>::default();
        if enabled {
            sw.start(); // :64
        }
        RuleContextLite {
            node_h,
            th,
            sw,
            enabled,
            finished: false, // :97
        }
    }
    fn stop(&mut self, matched: bool) {
        // rule_profiler.cc :211-:212 `if ( !enabled or finished )
        // return;`
        if !self.enabled || self.finished {
            return;
        }
        self.finished = true; // :214
        // :215 `stats.update(sw.get(), match);` — dot-state interior
        // seat pull (the C dot_node_state_t& rides this row's cells):
        let swd = self.sw.get();
        dot_state_update(self.node_h, self.th, |st| st.update(swd, matched));
    }
}

/// the `node->state[get_instance_id()]` slot MUTATE face (cc :491;
/// the RefCell interiority = the C mutates the state through a const
/// node* face; cited)
fn dot_state_update(node_h: u64, th: usize, f: impl FnOnce(&mut DotNodeState)) {
    if let Some(n) = dot_node_get(node_h) {
        let nb = n.borrow();
        if let Some(cell) = nb.state.get(th) {
            f(&mut cell.borrow_mut());
        }
    }
}

//-------------------------------------------------------------------------
// the two hash tables — the C XHash subclasses ride row-scoped wrappers
// over the landed XHash legs (zhash.rs :8-:39 wrapper precedent; the
// landed free_user_data stub default, xhash.rs :195, is NEVER extended)
//-------------------------------------------------------------------------

/// cc :66-:70 the key struct + cc :73-:113
/// `class DetectionOptionHashKeyOps : public HashKeyOperations` — the
/// C ctor :76-:78 `: HashKeyOperations(rows)` rides the landed
/// HashKeyOps shape (rows unused in the override bodies).
pub struct DetectionOptionHashKeyOps;

impl HashOps for DetectionOptionHashKeyOps {
    /// :80-:91 `unsigned do_hash(const unsigned char* k, int)` — the
    /// C 2nd arg is ignored (:80); the landed HashOps::do_hash drops
    /// it (header deviation).
    fn do_hash(&self, k: &[u8]) -> u32 {
        debug_assert!(k.len() == SIZEOF_DETECTION_OPTION_KEY); // :82-:83 the reinterpret_cast face (the C `unsigned char*` never null in the walk)
        if key_type_of(k) != OptionType::LeafNode {
            // :87 `const IpsOption* opt = (IpsOption*)key->option_data;`
            if let Some(opt) = dot_option_get(key_handle_of(k)) {
                return opt.borrow().base.hash(); // :88 `return opt->hash();` (the landed IpsOption::hash home, ips_option.rs :81)
            }
            // the C null-cast arm only ever lands from the UNIT nodes
            // (:1085/:1131 nullptr data) which never call do_hash on
            // the production walk — debug-guard, resolve-else-0 (the C
            // UB arm replaced, cited):
            debug_assert!(
                false,
                "cc :87 the non-leaf option_data must resolve (null only in UNIT arms)"
            );
            return 0;
        }
        0 // :90 `return 0;` (the tree-table key shares this wire face)
    }
}

/// cc :93-:112 `key_compare` (the C key_compare the landed find
/// byte-compares instead, hash_key_operations.rs :149-:151 — restored
/// at this row's walk, header deviation #2). The landed key_compare
/// home is cited; this is the option-table C override face.
fn detection_option_key_compare(k1: &[u8], k2: &[u8]) -> bool {
    debug_assert!(!k1.is_empty() && !k2.is_empty()); // :98 `assert(key1 and key2);`
    if key_type_of(k1) != key_type_of(k2) {
        return false; // :100-:101
    }
    if key_type_of(k1) != OptionType::LeafNode {
        // :105-:106 the two IpsOption* casts
        let o1 = dot_option_get(key_handle_of(k1));
        let o2 = dot_option_get(key_handle_of(k2));
        if let (Some(a), Some(b)) = (o1, o2)
            && a.borrow().base.option_eq(&b.borrow().base)
        {
            return true; // :108-:109 `if ( *opt1 == *opt2 ) return true;` (the landed option_eq home, ips_option.rs :90)
        }
    }
    false // :111 `return false;`
}

/// the managers/ips_manager.h :52 `static void delete_option(snort.-
/// IpsOption*);` leg (cc :137) — the unlanded manager home; the row
/// releases the host from the option registry (the Rc drop face when
/// the last holder goes) — honest deviation bullet.
fn ips_manager_delete_option(handle: u64) {
    DOT_OPTIONS.with(|m| {
        m.borrow_mut().remove(&handle);
    });
}

/// cc :115-:140 `class DetectionOptionHash : public XHash` — the
/// zhash-style wrapper: the C 3-arg XHash ctor (rows, key_len;
/// num_lru_caches default 1, xhash.cc :62-:66) + :122 `initialize(new
/// DetectionOptionHashKeyOps(nrows))` (xhash.cc :107-:115: ops + table
/// calloc + lru alloc + mem_allocator — the landed base() preallocs
/// the same-shape zero-memcap allocator, initialize_with_ops lands the
/// rest, xhash.rs :153-:158 CITED).
pub struct DetectionOptionHash {
    pub x: XHash, // the landed engine (nodes arena / table / lru legs driven via its pub(crate) faces, the zhash precedent)
}

impl DetectionOptionHash {
    /// cc :119-:123
    pub fn new(rows: i32, key_len: i32) -> DetectionOptionHash {
        // xhash.cc XHash(rows, keysize, num=1 default): datasize/mem_-
        // cap 0 — xhash.cc ctor face; landed new_uninitialized rides
        // the uninitialized-table face, initialize_with_ops :122
        let mut x = XHash::new_uninitialized(rows, key_len as u32, 1);
        x.initialize_with_ops(Box::new(DetectionOptionHashKeyOps)); // ops rows face = x.nrows (the power-of-2, xhash.cc :?: nearest-power rounding, landed :106-:110)
        DetectionOptionHash { x }
    }

    /// cc :125-:128 `~DetectionOptionHash() { delete_hash_table(); }`
    /// — xhash.cc :172-:188 body restored at row scope: `assert(table)`
    /// ; for each row for each node: `free_user_data(xnode);
    /// mem_allocator->free(xnode);`; `snort_free(table);` (pub on the
    /// carrier seat's dtor face; the C dtor runs at the table delete)
    pub fn delete_hash_table(&mut self) {
        debug_assert!(self.x.initialized); // :174 `assert( table );`
        for i in 0..self.x.nrows as usize {
            let mut node = self.x.table[i]; // :177
            while let Some(n) = node {
                let next = self.x.nodes[n].next; // :180-:181
                self.free_user_data(n); // :182
                self.x.mem_allocator.free_(); // :183 (the landed accounting face)
                node = next;
            }
        }
        self.x.table = Vec::new(); // :186 `snort_free(table);  table = nullptr;`
    }

    /// cc :130-:139 `void free_user_data(HashNode* hnode) override`
    /// (the C subclass override — the default landed stub, xhash.rs
    /// :195-:198, stays untouched):
    pub fn free_user_data(&mut self, hnode: usize) {
        let key = self.x.nodes[hnode].key.clone(); // :132 `(detection_option_key_t*)hnode->key`
        if key_type_of(&key) != OptionType::LeafNode {
            // :136 `IpsOption* opt = (IpsOption*)key->option_data;`
            let opt = key_handle_of(&key);
            ips_manager_delete_option(opt); // :137 `IpsManager::delete_option(opt);` (SEAM)
        }
    }

    /// xhash.cc :310-:317 `void* get_user_data(const void* key,
    /// uint8_t type = 0, bool touch = true)` over the row-restored
    /// compare-dispatching find (xhash.cc :417-:435; cc :270/:289 call
    /// the 1-arg default face):
    pub fn get_user_data(&mut self, key: &[u8]) -> Option<usize> {
        let mut rindex = 0usize;
        let n = find_node_row(&mut self.x, key, &mut rindex, detection_option_key_compare);
        let _ = rindex; // (the get face does not consume the row index)
        n.map(|n| self.x.nodes[n].data) // :?: `return hnode ? hnode->data : nullptr` (the landed get_user_data :358-:363 shape, cited)
    }

    /// xhash.cc :232-:245 `int XHash::insert(const void* key, void*
    /// data)` over the row find + the row allocate_node (the C :273/
    /// :292 callers IGNORE the code — the face returns it anyway):
    pub fn insert(&mut self, key: &[u8], data: usize) -> i32 {
        let mut index = 0usize;
        let h = find_node_row(&mut self.x, key, &mut index, detection_option_key_compare); // :237
        if let Some(h) = h {
            self.x.cursor = Some(h); // :239-:241 `cursor = hnode; return HASH_INTABLE;`
            return HASH_INTABLE;
        }
        let h = allocate_node(&mut self.x, key, data, index); // :244
        self.x.cursor = h; // :245
        // :246 `return ( hnode ) ? HASH_OK : HASH_NOMEM;`
        if h.is_some() {
            HASH_OK
        } else {
            HASH_NOMEM
        }
    }
}

/// xhash.cc :417-:435 `HashNode* XHash::find_node_row(const void* key,
/// int& rindex, uint8_t type, bool touch)` — the compare-dispatching
/// C walk, restored row-side (the landed find byte-compares,
/// xhash.rs :234 — deviation header #2). `assert(type < num_lru_-
/// caches)` (:420, type default 0) + do_hash via the ops (:419) +
/// get_row (:421; the landed HashKeyOperations::get_row home :154) +
/// move_to_front (:427-:429, the landed link legs + lru touch shape
/// xhash.rs :342-:349).
fn find_node_row(
    x: &mut XHash,
    key: &[u8],
    rindex: &mut usize, // :417 `int& rindex`
    cmp: impl Fn(&[u8], &[u8]) -> bool,
) -> Option<usize> {
    debug_assert!(0u8 < x.num_lru_caches); // :420
    let hashkey = x.hashkey_ops.do_hash(key); // :419 (the ops dispatch, landed :230 precedent)
    *rindex = HashKeyOperations::get_row(hashkey, x.nrows) as usize; // :421 (landed associated fn, hash_key_operations.rs :154)
    let mut hnode = x.table[*rindex];
    while let Some(n) = hnode {
        if cmp(&x.nodes[n].key, key) {
            x.lfind = Some(n); // :427
            // :428-:429 `if ( touch ) move_to_front(hnode, type);`
            let th = 0u8;
            if x.table[x.nodes[n].rindex] != Some(n) {
                x.unlink_node_pub(n);
                x.link_node_pub(n);
            }
            x.lru_caches[th as usize].touch(&mut x.nodes, n); // xhash.rs :348 shape (the landed HashLruCache::touch pub home)
            return Some(n); // :432
        }
        hnode = x.nodes[n].next; // :433 `hnode = hnode->next`
    }
    None // :435
}
/// xhash.cc :250-:268 `HashNode* XHash::allocate_node(const void*
/// key, void* data, int index)` — the free-list leg (:253-:255) + the
/// fresh-alloc leg (:257-:261, alloc_node_mem) + the ANR leg
/// (:263-:266, `if ( !hnode and anr_enabled ) hnode =
/// release_lru_node(0);` — memcap 0 makes it structurally unreachable
/// here: allocate always lands a node until max_nodes (max_nodes == 0
/// = no limit; header deviation: the ANR arm cited, never reachable at
/// zero memcap; release stays the landed xhash.rs :536-:555 home for
/// the rows that DO set a memcap)) + :268-:272 initialize_node — all
/// row-side over the landed pub(crate) legs (the zhash :49-:57
/// precedent):
fn allocate_node(x: &mut XHash, key: &[u8], payload: usize, index: usize) -> Option<usize> {
    let mut hnode = x.get_free_node_pub(); // :253-:255
    if hnode.is_none() && (x.max_nodes == 0 || x.num_nodes < x.max_nodes) {
        hnode = alloc_node_mem(x); // :257-:261
    }
    // :263-:266 the ANR arm (cited-never-reachable at memcap 0, above)
    if let Some(n) = hnode {
        // initialize_node (:269, xhash.cc :189-:207): key copy (:195
        // memcpy face), `hnode->data = data` (the datasize == 0 arm,
        // :? else branch — the landed payload-handle law, cited
        // xhash.rs :303-:305), rindex (:199/:200), link (:201), lru
        // insert (:207):
        x.nodes[n].key.clear();
        x.nodes[n].key.extend_from_slice(key);
        x.nodes[n].data = payload;
        x.nodes[n].rindex = index;
        x.link_node_pub(n);
        x.lru_caches[0].insert(&mut x.nodes, n); // xhash.rs :308 shape (the landed HashLruCache::insert pub home :32)
        x.num_nodes += 1; // :271
    }
    hnode
}

/// xhash.cc :?: `bool XHash::alloc_node_mem()` — the mem_allocator
/// gate + a fresh zeroed node (the landed alloc_node_mem :287-:297
/// shape; row-side because the row calls it through its own allocate):
fn alloc_node_mem(x: &mut XHash) -> Option<usize> {
    if !x.mem_allocator.allocate() {
        return None;
    }
    x.nodes.push(XHashNode {
        key: vec![0u8; x.keysize as usize], // :?: the calloc node face (key bytes; the zeroed node Default)
        data: 0,
        ..Default::default()
    });
    Some(x.nodes.len() - 1)
}

/// cc :142-:173 `static uint32_t detection_option_tree_hash(detection_-
/// option_tree_node_t* node)` — the C ptr-mix walk over the option_-
/// data words, riding the landed jenkins homes (hash_key_operations.
/// rs :24 mix / :53 finalize — the hash-ladder law). The 64-bit arm
/// :151-:159 is THE arm for x86-64 (the #if face — the ptr word = the
/// handle token's wire face; the u64 option_data token = the C ptr
/// face above); the 32-bit #else arm (:160-:163 — `a += (uint32_t)
/// option_data; b += 0;`) transcribes as the cited comment.
// (pub-on-landing law: the landed-home twins DRIVE the seat ladder for the vectors replay; the C file-static visibility deviation, pinned ONCE)
pub fn detection_option_tree_hash(node_h: u64) -> u32 {
    let node = dot_node_get(node_h);
    debug_assert!(node.is_some()); // :144 `assert(node);`
    let node = match node {
        Some(n) => n,
        None => return 0, // the replaced UB arm (cited above)
    };
    let nb = node.borrow();
    let mut a: u32 = 0; // :146-:147 `uint32_t a, b, c; a = b = c = 0;`
    let mut b: u32 = 0;
    let mut c: u32 = 0;
    for i in 0..nb.bud.num_children {
        // :151-:159 (the 64-bit arm; the /* Cleanup warning because of
        // cast from 64bit ptr to 32bit int warning on 64bit OSs */
        // comment :153-:154 rides):
        let child = nb.bud.children[i as usize];
        let ptr: u64 = dot_child_option_data_word(child); // :156 `ptr = (uint64_t)node->children[i]->option_data;`
        a += (ptr >> 32) as u32; // :157 `a += (ptr >> 32);`
        b += (ptr & 0xFFFF_FFFF) as u32; // :158 `b += (ptr & 0xFFFFFFFF);`
        // :160-:163 (`#else  a += (uint32_t)...; b += 0;` — the 32-bit build arm, not this target)
        c += detection_option_tree_hash(child); // :164 (the recursion)
        mix(&mut a, &mut b, &mut c); // :165
        a += dot_child_num_children_word(child); // :166 `a += node->children[i]->num_children;`
        mix(&mut a, &mut b, &mut c); // :167
    }
    // :170 `finalize(a,b,c);` (the landed hash_key_operations.rs :53 home)
    finalize(&mut a, &mut b, &mut c);
    c // :172 `return c;`
}

/// the :156 word face: the child's `void* option_data` as its u64 wire
/// word (the C (uint64_t)ptr cast; the Rc-identity handles are the
/// wire tokens, deviation header).
fn dot_child_option_data_word(child_h: u64) -> u64 {
    match dot_node_get(child_h) {
        Some(n) => match &n.borrow().option_data {
            DotOptionDataLeg::Option(opt) => Rc::as_ptr(opt).addr() as u64,
            DotOptionDataLeg::Leaf(otn) => Rc::as_ptr(otn).addr() as u64,
            DotOptionDataLeg::Null => 0,
        },
        None => 0, // :?: the C node->children never null on a num_children-governed walk (debug face lands at the tree_compare assert)
    }
}

/// the :166 num_children word face.
fn dot_child_num_children_word(child_h: u64) -> u32 {
    dot_node_get(child_h)
        .map(|n| n.borrow().bud.num_children as u32)
        .unwrap_or(0)
}

/// cc :175-:194 `static bool detection_option_tree_compare(const
/// detection_option_tree_node_t* r, const detection_option_tree_-
/// node_t* l)` — option_data pointer-identity equality (the :180 C
/// `r->option_data != l->option_data` face = the wire word compare),
/// the num_children gate, then the children recursion (the `/* Recurse
/// & check the children for equality */` comment :188 rides).
// (pub-on-landing law: the landed-home twins DRIVE the seat ladder for the vectors replay; the C file-static visibility deviation, pinned ONCE)
pub fn detection_option_tree_compare(r_h: u64, l_h: u64) -> bool {
    let r = dot_node_get(r_h);
    let l = dot_node_get(l_h);
    debug_assert!(r.is_some() && l.is_some()); // :178 `assert(r and l);`
    let (r, l) = match (r, l) {
        (Some(r), Some(l)) => (r, l),
        _ => return false, // the replaced UB arm (:178)
    };
    let (rb, lb) = (r.borrow(), l.borrow());
    if dot_option_word_of(&rb.option_data) != dot_option_word_of(&lb.option_data) {
        return false; // :180-:181
    }
    if rb.bud.num_children != lb.bud.num_children {
        return false; // :183-:184
    }
    for i in 0..rb.bud.num_children {
        // :188 `/* Recurse & check the children for equality */`
        if !detection_option_tree_compare(rb.bud.children[i as usize], lb.bud.children[i as usize]) {
            return false; // :189-:190
        }
    }
    true // :193
}

/// the compare-side wire word face (:180 the C raw-ptr equality):
fn dot_option_word_of(d: &DotOptionDataLeg) -> u64 {
    match d {
        DotOptionDataLeg::Option(opt) => Rc::as_ptr(opt).addr() as u64,
        DotOptionDataLeg::Leaf(otn) => Rc::as_ptr(otn).addr() as u64,
        DotOptionDataLeg::Null => 0,
    }
}

/// cc :196-:228 `class DetectionOptionTreeHashKeyOps : public
/// HashKeyOperations` (ctor :199-:201 the same rows face).
pub struct DetectionOptionTreeHashKeyOps;

impl HashOps for DetectionOptionTreeHashKeyOps {
    /// :203-:214 `do_hash` — `assert(k);` :205; the option_data
    /// nullptr arm :208-:209; the node cast :211; the tree-hash tail
    /// :213
    fn do_hash(&self, k: &[u8]) -> u32 {
        debug_assert!(k.len() == SIZEOF_DETECTION_OPTION_KEY); // :205 (the `assert(k)` face -> the never-empty wire)
        if key_handle_of(k) == 0 {
            return 0; // :208-:209 `if ( !key->option_data ) return 0;`
        }
        // :211 `detection_option_tree_node_t* node = (detection_-
        // option_tree_node_t*)key->option_data;`
        detection_option_tree_hash(key_handle_of(k)) // :213
    }

}

impl DetectionOptionTreeHashKeyOps {
    /// :216-:227 `key_compare` (the C virtual-override face; the
    /// landed key_compare home cited, hash_key_operations.rs :149 —
    /// the landed HashOps trait carries do_hash only, so the override
    /// lands as the inherent face) — `assert(k1 and k2);` :218; the
    /// two node casts :223-:224; the compare tail :226
    fn key_compare(k1: &[u8], k2: &[u8]) -> bool {
        debug_assert!(!k1.is_empty() && !k2.is_empty()); // :218
        let r = key_handle_of(k1);
        let l = key_handle_of(k2);
        detection_option_tree_compare(r, l) // :226
    }
}

/// the :226 face as a free leg (the row find dispatch, cite above):
fn detection_option_tree_key_compare(k1: &[u8], k2: &[u8]) -> bool {
    DetectionOptionTreeHashKeyOps::key_compare(k1, k2)
}

/// cc :230-:249 `class DetectionOptionTreeHash : public XHash` — the
/// wrapper pair face of :115-:140; free_user_data :244-:247 `delete
/// (detection_option_tree_node_t*)hnode->data;`
pub struct DetectionOptionTreeHash {
    pub x: XHash,
}

impl DetectionOptionTreeHash {
    /// cc :233-:237
    pub fn new(rows: i32, key_len: i32) -> DetectionOptionTreeHash {
        let mut x = XHash::new_uninitialized(rows, key_len as u32, 1); // xhash.cc ctor face
        x.initialize_with_ops(Box::new(DetectionOptionTreeHashKeyOps)); // :236
        DetectionOptionTreeHash { x }
    }

    /// cc :239-:242 `~DetectionOptionTreeHash() { delete_hash_table(); }`
    pub fn delete_hash_table(&mut self) {
        debug_assert!(self.x.initialized); // :174
        for i in 0..self.x.nrows as usize {
            let mut node = self.x.table[i];
            while let Some(n) = node {
                let next = self.x.nodes[n].next;
                self.free_user_data(n);
                self.x.mem_allocator.free_();
                node = next;
            }
        }
        self.x.table = Vec::new();
    }

    /// :244-:247 — the data-node delete (row graph seat drop; the
    /// node->num_children children delete legs ride the node dtor face
    /// h :118-:122, cited at dot tree free):
    pub fn free_user_data(&mut self, hnode: usize) {
        let h = self.x.nodes[hnode].data as u64; // :246 the hnode->data cast
        dot_node_graph_release(h); // the C delete (the graph seat drop; see dot_node_graph_release)
    }

    /// xhash.cc :310-:317 (the row-compare find; cc :289):
    pub fn get_user_data(&mut self, key: &[u8]) -> Option<usize> {
        let mut rindex = 0usize;
        let n = find_node_row(&mut self.x, key, &mut rindex, detection_option_tree_key_compare);
        let _ = rindex; // (the get face does not consume the row index)
        n.map(|n| self.x.nodes[n].data)
    }

    /// xhash.cc :232-:245 (cc :292):
    pub fn insert(&mut self, key: &[u8], data: usize) -> i32 {
        let mut index = 0usize;
        let h = find_node_row(&mut self.x, key, &mut index, detection_option_tree_key_compare);
        if let Some(h) = h {
            self.x.cursor = Some(h);
            return HASH_INTABLE;
        }
        let h = allocate_node(&mut self.x, key, data, index);
        self.x.cursor = h;
        if h.is_some() {
            HASH_OK
        } else {
            HASH_NOMEM
        }
    }
}

/// the hnode->data delete leg (cc :246): the C deletes the WHOLE
/// subtree below the data node (node dtor h :118-:122); Rust: the
/// graph seats own children through the arena too — the delete drops
/// the node seat and its children seats (the C recursive delete).
fn dot_node_graph_release(h: u64) {
    if let Some(n) = dot_node_get(h) {
        let children: Vec<u64> = n.borrow().bud.children.clone();
        DOT_NODES.with(|m| {
            m.borrow_mut().remove(&h); // :?: the seat delete
        });
        for ch in children {
            dot_node_graph_release(ch); // h :121 `delete children[i];`
        }
    }
}

// the option registry (the wire tokens resolve; the cc :87/:105/:136
// IpsOption* seats): thread_local so identity is stable per thread
// (the C option lifetime is process-wide across configs — the table
// delete legs re-enter on a later config, so the token map persists
// per packet-thread; cite the C delete_option arms).
thread_local! {
    static DOT_OPTIONS: RefCell<HashMap<u64, Rc<RefCell<DotOptionHost>>>> = RefCell::new(HashMap::new());
}

/// register an option host (the wire-token seat; the C `new
/// detection_option_tree_node_t(OTHER, opt)` builder face stores the
/// opt pointer — the port pairs host->handle inside DotOptionDataLeg).
pub fn dot_option_index(host: &Rc<RefCell<DotOptionHost>>) -> u64 {
    let token: u64 = Rc::as_ptr(host).addr() as u64; // :87 face the C opt ptr value identity
    DOT_OPTIONS.with(|m| {
        m.borrow_mut().entry(token).or_insert_with(|| Rc::clone(host));
    });
    token
}
fn dot_option_get(token: u64) -> Option<Rc<RefCell<DotOptionHost>>> {
    DOT_OPTIONS.with(|m| m.borrow().get(&token).cloned())
}

// the C insert (:273) STORES the raw option_data face; the add
// (:271 "return existing data") re-presents that stored void* — the
// port mirrors the raw-pointer seat with a token->leg map (cited):
thread_local! {
    static DOT_LEG_TOKENS: RefCell<HashMap<u64, DotOptionDataLeg>> = RefCell::new(HashMap::new());
}
fn register_leg_token(token: u64, leg: &DotOptionDataLeg) {
    DOT_LEG_TOKENS.with(|m| m.borrow_mut().insert(token, leg.clone()));
}
fn option_leg_from_token(token: u64) -> Option<DotOptionDataLeg> {
    DOT_LEG_TOKENS.with(|m| m.borrow().get(&token).cloned())
}

// (the sc->detection_option_hash_table / sc->detection_option_-
// tree_hash_table seats: main/snort_config.h :383-:384; the landed
// Option<()> seats at main/snort_configp.rs :523-:524 carry no pay-
// load — CITED, NOT extended. The live tables ride the DOT_SC_TABLES
// thread_local carrier below; single-conf face, deviation header #1.)

thread_local! {
    /// the sc->detection_option_hash_table / sc->detection_option_-
    /// tree_hash_table seats (see above)
    static DOT_SC_TABLES: RefCell<(
        Option<DetectionOptionHash>,
        Option<DetectionOptionTreeHash>,
    )> = const { RefCell::new((None, None)) };
    // (the C tables self-delete at the ~SnortConfig dtor legs, cc
    // :127/:241 — the port drop leg rides the carrier seat replace-
    // ment face; cited, no third slot)
}

/// cc :251-:254 `static DetectionOptionHash*
/// allocate_option_hash_table() { return new DetectionOptionHash(-
/// HASH_RULE_OPTIONS, sizeof(detection_option_key_t)); }`
// (pub-on-landing law: the landed-home twins DRIVE the seat ladder for the vectors replay; the C file-static visibility deviation, pinned ONCE)
pub fn allocate_option_hash_table() -> DetectionOptionHash {
    DetectionOptionHash::new(HASH_RULE_OPTIONS, SIZEOF_DETECTION_OPTION_KEY as i32)
}

/// cc :256-:259 `static DetectionOptionTreeHash*
/// allocate_tree_hash_table() { return new DetectionOptionTreeHash(-
/// HASH_RULE_TREE, sizeof(detection_option_key_t)); }`
// (pub-on-landing law: the landed-home twins DRIVE the seat ladder for the vectors replay; the C file-static visibility deviation, pinned ONCE)
pub fn allocate_tree_hash_table() -> DetectionOptionTreeHash {
    DetectionOptionTreeHash::new(HASH_RULE_TREE, SIZEOF_DETECTION_OPTION_KEY as i32)
}

/// the DOT_SC_TABLES carrier faces for the vectors replay (pub-on-landing
/// law: the landed-home twins DRIVE the seat ladder for the C14/C15/C17
/// legs; the C reads these counts off sc->detection_option_(tree_)hash_-
/// table directly — the port keeps the seats on the row carrier, so the
/// read face lands here; the C file-static carrier deviation, cited):
/// (option-table nodes, tree-table nodes, option full?, tree full?) —
/// absent seats report (0, 0, true, true) (the fresh-XHash `full` face:
/// `!fhead`, xhash.h — empty free-list == the stock face).
pub fn dot_sc_table_faces() -> (u32, u32, bool, bool) {
    DOT_SC_TABLES.with(|t| {
        let mut t = t.borrow_mut();
        let na = t.0.as_mut().map(|x| x.x.get_num_nodes()).unwrap_or(0); // the C get_num_nodes face
        let nb = t.1.as_mut().map(|x| x.x.get_num_nodes()).unwrap_or(0);
        let fa = t.0.as_ref().map(|x| x.x.full()).unwrap_or(true); // full() (the !fhead quirk, cited)
        let fb = t.1.as_ref().map(|x| x.x.full()).unwrap_or(true);
        (na, nb, fa, fb)
    })
}



/// cc :261-:275 `void* add_detection_option(SnortConfig* sc,
/// option_type_t type, void* option_data)` — h :216 declare "return
/// existing data or add given and return nullptr" (h :215 comment).
/// The `sc->detection_option_hash_table` seat = main/snort_config.h
/// :383 (landed Option<()> seat, snort_configp.rs :523 — CITED, NOT
/// extended; the live table rides the row carrier, deviation header):
pub fn add_detection_option(
    sc: &SnortConfig,
    opt_type: OptionType,
    option_data: &DotOptionDataLeg,
) -> Option<DotOptionDataLeg> {
    // :263-:264 `if ( !sc->detection_option_hash_table ) sc->det-
    // ection_option_hash_table = allocate_option_hash_table();` — the
    // main/snort_config.h :383 field's landed seat (main/snort_con-
    // figp.rs :523, Option<()>, CITED, NOT extended); the live table
    // rides the row carrier below:
    let _ = sc;
    // :266-:268 `detection_option_key_t key; key.option_type = type;
    // key.option_data = option_data;`
    let key = key_wire(opt_type, dot_option_word_of(option_data));
    DOT_SC_TABLES.with(|t| {
        let mut t = t.borrow_mut();
        if t.0.is_none() {
            t.0 = Some(allocate_option_hash_table()); // :264
        }
        let table = match t.0.as_mut() {
            Some(tb) => tb,
            None => unreachable!(), // the :263 allocate just proven (the C seat-null arm closed)
        };
        // :270-:271 `if ( void* p = sc->detection_option_hash_table
        // ->get_user_data(&key) ) return p;`
        if let Some(p) = table.get_user_data(&key) {
            // :271 the stored option_data face (the payload == the
            // insert token, :273): reconstruct the leg from the row
            // seat (the C returns the stored IpsOption* raw):
            return option_leg_from_token(p as u64);
        }
        let payload = dot_option_word_of(option_data); // :273 insert(&key, option_data) — payload == the raw face
        register_leg_token(payload, option_data); // the port seat for C's stored raw pointer (reconstruct face)
        table.insert(&key, payload as usize); // :273 (the C code return face ignored)
        None // :274 `return nullptr;`
    })
}

/// cc :277-:294 `void* add_detection_option_tree(SnortConfig* sc,
/// detection_option_tree_node_t* option_tree)` (h :217 declare). The
/// return face: 0 == nullptr (added), nonzero == the existing tree:
pub fn add_detection_option_tree(sc: &SnortConfig, option_tree: u64) -> u64 {
    // :279-:280 `static std::mutex build_mutex; std::lock_guard<
    // std::mutex> lock(build_mutex);` — the C++ mutex does not poison;
    // poison-collision recovery rides into_inner (cited):
    static DOT_BUILD_MUTEX: Mutex<()> = Mutex::new(());
    let _guard = DOT_BUILD_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    // the sc seat legs (main/snort_config.h :384; the landed
    // Option<()> seat snort_configp.rs :524 — CITED, NOT extended;
    // the live table rides the carrier):
    let _ = sc;
    // :285-:287 `detection_option_key_t key;
    // key.option_data = (void*)option_tree; key.option_type =
    // RULE_OPTION_TYPE_LEAF_NODE;`
    let key = key_wire(OptionType::LeafNode, option_tree);
    DOT_SC_TABLES.with(|t| {
        let mut t = t.borrow_mut();
        if t.1.is_none() {
            t.1 = Some(allocate_tree_hash_table()); // :282-:283
        }
        let table = match t.1.as_mut() {
            Some(tb) => tb,
            None => unreachable!(), // the :283 allocate just proven
        };
        // :289-:290 `if ( void* p = ...get_user_data(&key) ) return p;`
        if let Some(p) = table.get_user_data(&key) {
            return p as u64; // :290 (the stored tree pointer face)
        }
        table.insert(&key, option_tree as usize); // :292
        0 // :293 `return nullptr;`
    })
}

//-------------------------------------------------------------------------
// the evaluate ladder's cited statics (the ^static seats :296 :335
// :367 :405 :416 :429 — plain private fns per the row precedent)
//-------------------------------------------------------------------------

/// cc :296-:333 `static inline bool was_evaluated(const detection_-
/// option_tree_node_t* node, const dot_node_state_t& state, uint64_t
/// cur_eval_context_num, const Packet* p)` — the `// FIXIT-L: once good
/// order is determined, move to dot_node_state_t::operator==` comment
/// (:299) + the `// FIXIT-P: re-order for non-pcap traffic + add
/// attributes` comment (:309) ride verbatim. The C passes state BY
/// REFERENCE and copies `auto last_check = state.last_check;` at :300
/// — the copy lands at :300 explicitly below.
pub fn was_evaluated( // (pub-on-landing law: the landed-home twins DRIVE the seat ladder for the vectors replay; the C file-static visibility deviation, pinned ONCE)
    node: &DotNode, // the :310 is_relative leg
    state: &DotNodeState, // :297 (the live-ref reads ONLY last_check — clone-arg equivalent)
    cur_eval_context_num: u64, // :297
    p: &dyn DotPacketEvalView, // :297
    run_now: u16, // :313 get_run_num() (thread.h :40 seam leg, probe-eval-order: the free face reads the thread seat at the call)
) -> bool {
    // :299 `// FIXIT-L: once good order is determined, move to
    // dot_node_state_t::operator==`
    let last_check = state.last_check; // :300 `auto last_check = state.last_check;`
    if last_check.context_num != cur_eval_context_num {
        return false; // :302-:303
    }
    // :305-:307 `if ( last_check.ts.tv_usec != p->pkth->ts.tv_usec or
    // last_check.ts.tv_sec != p->pkth->ts.tv_sec ) return false;` —
    // the tv_usec-first compare order lands explicitly (eval-order
    // law; the pkth read legs arrive once via the face):
    let pts = p.pkth_ts(); // pkth->ts (h :74 face)
    if last_check.ts.tv_usec != pts.tv_usec {
        return false;
    }
    if last_check.ts.tv_sec != pts.tv_sec {
        return false;
    }
    // :309 `// FIXIT-P: re-order for non-pcap traffic + add attributes`
    if node.is_relative != 0 {
        return false; // :310-:311
    }
    if last_check.run_num != run_now {
        return false; // :313
    }
    if last_check.rebuild_flag != (p.packet_flags() & PKT_REBUILT_STREAM) {
        return false; // :316-:317
    }
    if p.packet_flags() & PKT_ALLOW_MULTIPLE_DETECT != 0 {
        return false; // :319-:320
    }
    if last_check.flowbit_failed != 0 {
        return false; // :322-:323
    }
    if p.packet_flags() & PKT_IP_RULE_2ND == 0 && !is_udp_tunneled_leg(p) {
        // :327-:328 `debug_log(detection_trace, TRACE_RULE_EVAL, p,
        // "Was evaluated before, returning last check result\n");` —
        // compiled out (trace_api.h :245-:246)
        return true; // :329
    }
    false // :332
}

/// packet.h :224-:231 `bool is_udp_tunneled() const` — the base leg
/// (proto_bits) + the `assert(ptrs.udph);` :228 (debug-guarded, cited).
fn is_udp_tunneled_leg(p: &dyn DotPacketEvalView) -> bool {
    if p.proto_bits() & PROTO_BIT__UDP_TUNNELED != 0 {
        // :228 `assert(ptrs.udph);`
        debug_assert!(p.ptrs_udph_nonnull());
        return true; // :229
    }
    false
}

/// cc :335-:365 (h :313 era inline; declared inside the cc :335)
/// `static inline bool match_rtn(const detection_option_tree_node_t*
/// node, Packet* p)`. The `// FIXIT-L: all those checks could be moved
/// to OptTreeNode` (:338) and `// FIXIT-L: rework to use bool` (:343)
/// comments ride verbatim.
fn match_rtn(
    node: &DotNode,
    p: &DotPacketHandle,
    rt: &mut DotEvalRuntime,
) -> bool {
    // :337 `assert(p and node);` — the node seat rode dot_node_-
    // get at the caller; p is the non-null handle leg (cite-only)
    // :338 `// FIXIT-L: all those checks could be moved to OptTreeNode`
    let otn = match &node.bud.otn {
        // :339 `if ( !node->otn or node->otn->sigInfo.file_id ) return true;`
        None => return true,
        Some(o) => {
            if o.borrow().sigInfo.file_id != 0 {
                return true; // :339 (the file_id leg)
            }
            o
        }
    };
    // :342 `const SnortProtocolId snort_protocol_id = p->get_snort_protocol_id();` (non-const Packet leg, packet.h :374)
    let snort_protocol_id = p.borrow_mut().get_snort_protocol_id();
    // :343 `// FIXIT-L: rework to use bool`
    // :344 `int check_ports = 1;`
    let mut check_ports: i32 = 1;
    if snort_protocol_id != UNKNOWN_PROTOCOL_ID {
        // :346 `if ( snort_protocol_id != UNKNOWN_PROTOCOL_ID )`
        let ob = otn.borrow();
        let sig_info = &ob.sigInfo; // :348 `const auto& sig_info = node->otn->sigInfo;`
        // :350-:353 `if ( std::any_of(sig_info.services.cbegin(),
        // sig_info.services.cend(),
        // [snort_protocol_id] (const SignatureServiceInfo& svc)
        // { return snort_protocol_id == svc.snort_protocol_id; }) )
        // check_ports = 0;` — the SignatureServiceInfo legs land at
        // detection/treenodes.rs (landed home), cite:
        if sig_info
            .services
            .iter()
            .any(|svc: &crate::detection::treenodes::SignatureServiceInfo| {
                snort_protocol_id == svc.snort_protocol_id
            })
        {
            check_ports = 0; // :353
        }
        if !sig_info.services.is_empty() && check_ports != 0 {
            // :355-:361 the debug_logf "SID %u not matched because of
            // service mismatch %d\n" compiled out (trace_api.h :245-:246; sig_info.sid + snort_protocol_id args cited)
            return false; // :360
        }
    }
    // :364 `return fp_eval_rtn(getRtnFromOtn(node->otn), p, check_ports);`
    // — getRtnFromOtn(otn) 1-arg face = parser.h :82-:86 `getRtnFromOtn
    // (otn, snort::get_ips_policy()->policy_id)` — the policy id rides
    // the carrier (main/policy.rs landed home cited; the harness
    // UNIT-era arms :902-:904 set id 0); the REUSE home takes the id
    // explicitly (treenodes.rs :426):
    let rtn: Option<RtnHandle> = get_rtn_from_otn(otn, (rt.ips_policy_id)());
    // P2k WALL A (ground cc :364): the C passes the Packet* face through;
    // the landed fp_eval_rtn_seat evaluates the head rail over the view's
    // lite mirror. The `p.borrow_mut()` the pre-P2k seat took is dropped
    // so the seat's inner p.borrow()/pkt_lite_mirror() (fp_detect.rs:1920)
    // cannot trip the RefCell already-mutably-borrowed panic (the
    // fp_eval_packet :2955 scoped-borrow precedent).
    (rt.fp_eval_rtn)(rtn.as_ref(), p, check_ports) // SEAM (fp_detect.h :53; body :347-:353 the rtn->enabled()/user_mode() legs)
}

/// cc :367-:403 `static inline int match_leaf(const detection_-
/// option_tree_node_t* node, detection_option_eval_data_t& eval_data)`:
fn match_leaf(
    node: &DotNode,
    eval_data: &mut DetectionOptionEvalData,
    rt: &mut DotEvalRuntime,
) -> i32 {
    let p = match &eval_data.p {
        Some(p) => Rc::clone(p), // :370 `const Packet* p = eval_data.p;` (the :487 assert proven below)
        None => {
            debug_assert!(false, ":370 eval_data.p non-null (:487 assert)");
            return NO_MATCH_INT;
        }
    };
    // :371 `OptTreeNode* otn = (OptTreeNode*)node->option_data;`
    let otn = match &node.option_data {
        DotOptionDataLeg::Leaf(o) => Rc::clone(o),
        _ => {
            debug_assert!(false, ":371 the LEAF arms carry the OptTreeNode* face");
            return NO_MATCH_INT;
        }
    };
    // :373 `if ( otn->detection_filter )` — the THD_NODE* seat rides
    // the landed OptTreeNode.detection_filter Option<()> (treenodes.rs
    // :287):
    // :373 `if ( otn->detection_filter )` + :378 `if ( detection_-
    // filter_test(otn->detection_filter, p) )` — the two C chains land
    // as one &&-chain (short-circuit order identical; the :375-:376
    // "Evaluating detection filter" + :380-:381 "Header check failed"
    // debug cites compile to nothing, trace_api.h :245-:246):
    if otn.borrow().detection_filter.is_some()
        && (rt.detection_filter_test)(&otn.borrow(), &*p.borrow())
    {
        return NO_MATCH_INT; // :383 `return (int)IpsOption::NO_MATCH;`
    }
    // :387 `otn->state[get_instance_id()].matches++;` — the OtnState
    // seat leg (deviation header; the treenodes.h :198 face):
    dot_otn_state_slot(dot_otn_key(&otn), dot_get_instance_id() as usize, |s| {
        s.matches += 1;
    });
    eval_data.leaf_reached = 1; // :389
    if eval_data.flowbit_noalert != 0 {
        return MATCH_INT; // :391-:392 `if ( eval_data.flowbit_noalert ) return (int)IpsOption::MATCH;`
    }
    // :394-:398 `#ifdef DEBUG_MSGS` block — compiled out in this build:
    //     const SigInfo& si = otn->sigInfo;
    //     debug_logf(detection_trace, TRACE_RULE_EVAL, p,
    //         "Matched rule gid:sid:rev %u:%u:%u\n", si.gid, si.sid, si.rev);
    // P2k WALL A' (ground cc :400 `fpAddMatch(p->context->otnx, otn);`):
    // the seat rides the named fp_add_match_seat -> the thread-local
    // OTNX_SEAT -> the REAL fp_add_match (fp_detect.rs:1894). The &otn is
    // the OtnHandle the real fn reads (no context_otnx_seat() resolver —
    // the seat carries the live otnx, ground p->context->otnx one pointer).
    let _ = (rt.fp_add_match)(&otn);
    MATCH_INT // :402 `return (int)IpsOption::MATCH;`
}

/// cc :405-:414 `static inline int match_flowbit(const detection_-
/// option_tree_node_t* node, detection_option_eval_data_t& eval_data,
/// Cursor& cursor)` — the C eval-order legs land explicit (the
/// flowbits_setter pair at the assert reads the SAME option_data twice
/// per :410-:411, with the rval in between):
fn match_flowbit(
    node: &DotNode,
    eval_data: &DetectionOptionEvalData, // :406 (the C ref arg; this leg READS only)
    cursor: &mut DotCursor, // :406 `Cursor& cursor`
) -> i32 {
    // :408 `int rval = node->evaluate(node->option_data, cursor, eval_data.p);`
    let rval = dispatch_option_eval(node, eval_data, cursor);
    // :410-:411 `assert((flowbits_setter(node->option_data) and rval
    // == (int)IpsOption::MATCH) or !flowbits_setter(node->option_data)
    // or !eval_data.p->flow);` — the SEAM pair (ips_flowbits.h :25;
    // flow.h :411 leg):
    // :411 the p->flow leg needs the never-null face (assert-
    // proven at :487); the C deref arm replaces to the rval passthru:
    debug_assert!(eval_data.p.is_some()); // :411 (the :487 assert face)
    let p = match &eval_data.p {
        Some(pp) => pp,
        None => return rval, // the replaced UB arm (cited)
    };
    let fs0 = flowbits_setter_of(&node.option_data);
    debug_assert!(
        (fs0 && rval == MATCH_INT) || !fs0 || !p.borrow().has_flow(),
        ":410-:411 the failed-bit flowbit assert face"
    );
    rval // :413
}

/// the :410 flowbits_setter(void*) face over the two-faced option_data
// (SEAM; the ips_flowbit campaign resolves the real setter):
fn flowbits_setter_of(d: &DotOptionDataLeg) -> bool {
    match d {
        DotOptionDataLeg::Option(opt) => opt.borrow().flowbits_setter(), // ips_flowbits.h :25 face seat
        DotOptionDataLeg::Leaf(_) | DotOptionDataLeg::Null => false, // the C cast-of-non-option face (debug-guarded above)
    }
}

/// the :408/:424 `node->evaluate(...)` dispatch face (the C fn-ptr;
/// left-open provider note in the header):
fn dispatch_option_eval(
    node: &DotNode,
    eval_data: &DetectionOptionEvalData,
    cursor: &mut DotCursor,
) -> i32 {
    match node.evaluate {
        Some(f) => {
            // the C eval_data.p never-null face (:487):
            debug_assert!(eval_data.p.is_some());
            match &eval_data.p {
                Some(pp) => f(&node.option_data, cursor, pp), // :408/:424 the fn-ptr call face
                None => NO_MATCH_INT, // the replaced UB arm (cited)
            }
        }
        None => {
            // the C node->evaluate bound by the tree builder (the
            // fp-create row); left-open provider — the UB replaced-arm:
            debug_assert!(false, ":408/:424 node->evaluate is bound by the option-tree build — provider left open");
            NO_MATCH_INT
        }
    }
}

/// cc :416-:427 `static inline int match_node(const detection_-
/// option_tree_node_t* node, detection_option_eval_data_t& eval_data,
/// Cursor& cursor, IpsOption*& buf_selector)`:
fn match_node(
    node: &DotNode,
    eval_data: &DetectionOptionEvalData,
    cursor: &mut DotCursor,
    buf_selector: &mut Option<Rc<RefCell<DotOptionHost>>>, // :418 `IpsOption*&`
) -> i32 {
    // :420 `IpsOption* opt = (IpsOption*)node->option_data;`
    if let DotOptionDataLeg::Option(opt) = &node.option_data {
        // :421-:422 `if ( opt->is_buffer_setter() ) buf_selector = opt;`
        if opt.borrow().is_buffer_setter() {
            *buf_selector = Some(Rc::clone(opt)); // :422
        }
    }
    // the C leaf-cast UB arm (:420 on a leaf node) lands debug-guarded:
    debug_assert!(!matches!(node.option_data, DotOptionDataLeg::Leaf(_))); // :420 never a leaf here (the :527 default-arm face)
    // :424 `int rval = node->evaluate(node->option_data, cursor, eval_data.p);`
    dispatch_option_eval(node, eval_data, cursor)
    // :426 `return rval;`
}

/// cc :429-:481 `static inline bool skip_on_retry(const detection_-
/// option_tree_node_t* node, const detection_option_tree_node_t*
/// child_node, dot_node_state_t* child_state, int loop_count, int&
/// result)` — the in-body comments (:451-:453 `If it's a non-relative
/// content or pcre, no reason // to check again. // Only increment
/// result once. // Should hit this condition on first loop iteration.`
/// and :463-:466 `FIXIT-L: should be moved to IpsOption option / Check
/// for an unbounded relative search.  If this // failed before, it's
/// going to fail again so don't // go down this path again`; note the
/// :464-:466 line-break faces transcribed) ride verbatim.
pub fn skip_on_retry( // (pub-on-landing law: the landed-home twins DRIVE the seat ladder for the vectors replay; the C file-static visibility deviation, pinned ONCE)
    node_data: &DotOptionDataLeg, // :430 (the parent's option_data — only :459 used)
    child: &DotNode, // :430 child_node
    child_state: &DotNodeState, // :430 `dot_node_state_t* child_state`
    loop_count: i32, // :431
    result: &mut i32, // :431 `int& result`
) -> bool {
    debug_assert!(loop_count > 0); // :433 `assert(loop_count > 0);`
    // :434 `assert(child_state);` — structurally non-null in
    // the port (the & face); cite-only, no assert statement lands
    if child.option_type == OptionType::LeafNode {
        return true; // :436-:437
    }
    let matched_all_suboption = child_state.result == child.bud.num_children; // :439
    if matched_all_suboption {
        return true; // :440-:441
    }
    if child.option_type != OptionType::Content {
        return false; // :443-:444
    }
    if child_state.result != NO_MATCH_INT {
        return false; // :446-:447
    }
    if child.is_relative == 0 {
        // :451-:453 `// If it's a non-relative content or pcre, no reason
        // // to check again.  Only increment result once.
        // // Should hit this condition on first loop iteration.`
        if loop_count == 1 {
            *result += 1; // :454-:455
        }
        return true; // :456
    }
    // :459 `IpsOption* opt = (IpsOption*)node->option_data;` (the C
    // cast UB on a leaf parent debug-guarded at :420's face):
    if let DotOptionDataLeg::Option(opt) = node_data {
        // :460-:461 `if ( opt->is_buffer_setter() ) return false;`
        if opt.borrow().is_buffer_setter() {
            return false;
        }
    } else if matches!(node_data, DotOptionDataLeg::Leaf(_)) {
        debug_assert!(false, ":459 the parent at this site is never the leaf face");
    }
    // :463-:466 `// FIXIT-L: should be moved to IpsOption option
    // // Check for an unbounded relative search.  If this
    // // failed before, it's going to fail again so don't
    // // go down this path again`
    // :467-:468 `opt = (IpsOption*)child_node->option_data;
    // const PatternMatchData* pmd = opt->get_pattern(0, RULE_WO_DIR);`
    // (ips_option.h :103-:104; the get_pattern(0, RULE_WO_DIR) site —
    // pattern_match_data.h :34+):
    let pmd: Option<DotPatternMatchData> = match &child.option_data {
        DotOptionDataLeg::Option(opt) => opt.borrow().pattern, // the landed get_pattern return face (:103, base nullptr)
        _ => None, // the nullptr pattern face (the C never-null option arm debug-guarded via the option_type gate :443)
    };
    // :470-:478 `if ( pmd and pmd->is_literal() and pmd->is_unbounded()
    // and !pmd->is_negated() ) { ... }`:
    if let Some(pm) = pmd
        && pm.is_literal() && pm.is_unbounded() && !pm.is_negated()
    {
        // :472-:473 `// Only increment result once. Should hit this
        // // condition on first loop iteration`
        if loop_count == 1 {
            *result += 1; // :474-:475
        }
        return true; // :477
    }
    false // :480
}

//-------------------------------------------------------------------------
// cc :483-:671 — the option-evaluate ladder (public: h :219-:220
// declare). The C do{}while(continue_loop) (:510/:658) lands as the
// while(true){...} face with the :641/:647 continue_loop writes
// explicit (continue_loop true at :502 gates the first pass exactly).
//-------------------------------------------------------------------------

pub fn detection_option_node_evaluate(
    node_h: u64, // :484 `const detection_option_tree_node_t*`
    eval_data: &mut DetectionOptionEvalData, // :484
    orig_cursor: &DotCursor, // :485 `const Cursor& orig_cursor`
    rt: &mut DotEvalRuntime,
) -> i32 {
    // :487 `assert(node and eval_data.p);`
    let (node_rc, p_handle) = match (dot_node_get(node_h), eval_data.p.clone()) {
        (Some(n), Some(p)) => (n, p),
        _ => {
            debug_assert!(false, ":487 assert(node and eval_data.p)");
            return 0; // the replaced UB arm (:487)
        }
    };
    let th = dot_get_instance_id() as usize; // h era (thread.h :47)
    let nb = node_rc.borrow(); // the C const-node face (the state cells mutate through the RefCell interiority: the C dot_node_state_t* member)
    // :489 `node_eval_trace(node, orig_cursor, eval_data.p);` — the
    // shipped empty arm (detect_trace.cc :199):
    node_eval_trace(&nb, orig_cursor, &*p_handle.borrow());
    // :491 `auto& state = node->state[get_instance_id()];` — the RefCell
    // seat (:586 the sibling face `child_node->state + get_instance_id()`)
    // :492 `RuleContext profile(state);` — the profiler ctor face:
    let mut profile = RuleContextLite::new(node_h, th); // (node_h = the seat selector; cc :492 `RuleContext profile(state)`)
    // :493 `uint64_t cur_eval_context_num = eval_data.p->context->context_num;`
    let cur_eval_context_num = p_handle.borrow().context_num();
    // :494 `auto p = eval_data.p;` (the local copy face — the Rc clone above)
    // :496-:497 `if ( was_evaluated(node, state, cur_eval_context_num,
    // eval_data.p) ) return state.last_check.result;` — the C RETURN
    // traverses the profile dtor (:60-:61 { stop(); } -> stop(false),
    // h :69 default arg):
    {
        let st = *nb.state[th].borrow(); // :496 (the C live-ref param; the copy at :300 inside was_evaluated lands there — the ref legs READ ONLY, clone-equivalent)
        if was_evaluated(
            &nb,
            &st,
            cur_eval_context_num,
            &*p_handle.borrow(),
            dot_get_run_num(), // :313 get_run_num() seam leg
        ) {
            profile.stop(false); // the C return :497 through the dtor stop() (h :69 default false)
            // :497 `return state.last_check.result;` (the char -> int
            // promotion face on the landed i8):
            return nb.state[th].borrow().last_check.result as i32; // :497
        }
    }
    // :499 `state.last_check.set(*eval_data.p, state.last_check.result);`
    // (the h :72-:80 body; the `state.last_check.result` ARG evaluates
    // before the call per the probe-printf/eval-order law):
    {
        let mut stb = nb.state[th].borrow_mut();
        let prev_result = stb.last_check.result; // the arg-eval face
        stb.last_check.set(
            &*p_handle.borrow(), // :499 *eval_data.p
            dot_get_run_num(), // h :75 get_run_num() (seam)
            prev_result as i32, // h :79 (the C char -> int promotion into the i32 arg)
        );
    }
    // :500 `assert(state.last_check.context_num == eval_data.p->context->context_num);`
    debug_assert!(
        nb.state[th].borrow().last_check.context_num == p_handle.borrow().context_num()
    );
    let mut continue_loop = true; // :502 `bool continue_loop = true;`
    let mut loop_count: i32 = 0; // :503 `int loop_count = 0;`
    let mut result: i32 = 0; // :505 `int result = 0;`
    let mut tmp_byte_extract_vars = [0u32; NUM_IPS_OPTIONS_VARS]; // :506 `uint32_t tmp_byte_extract_vars[NUM_IPS_OPTIONS_VARS];`
    let mut buf_selector = eval_data.buf_selector.clone(); // :507 `IpsOption* buf_selector = eval_data.buf_selector;`
    let mut cursor = orig_cursor.clone(); // :509 `Cursor cursor = orig_cursor;`
    // :510 `do`
    loop {
        // :512 `int rval = (int)IpsOption::NO_MATCH;  // FIXIT-L refactor to eliminate casts to int.`
        // — the C value-init is a dead store (every :517 switch arm
        // re-writes rval before the :532 read; rustc proves it): the
        // declaration lands, the provably-dead init does not:
        let rval;
        // :514-:515 `if ( !match_rtn(node, p) )  break;`
        if !match_rtn(&nb, &p_handle, rt) {
            break;
        }
        // :517 `switch ( node->option_type )`
        match nb.option_type {
            // :519-:521 case RULE_OPTION_TYPE_LEAF_NODE: result = rval = match_leaf(node, eval_data); break;
            OptionType::LeafNode => {
                let lr = match_leaf(&nb, eval_data, rt);
                rval = lr; // :520 (the C chained assign ORDER: rval then result — `result = rval =` evaluates rval first then result; both equal)
                result = lr;
            }
            // :523-:525 case RULE_OPTION_TYPE_FLOWBIT: rval = match_flowbit(node, eval_data, cursor); break;
            OptionType::Flowbit => {
                rval = match_flowbit(&nb, eval_data, &mut cursor);
            }
            // :527-:529 default: rval = match_node(node, eval_data, cursor, buf_selector); break;
            _ => {
                rval = match_node(&nb, eval_data, &mut cursor, &mut buf_selector);
            }
        }
        // :532-:543 `if ( rval == (int)IpsOption::NO_MATCH ) { ... return result; }`
        if rval == NO_MATCH_INT {
            // :534 debug_log(...,"no match\n"); compiled out
            nb.state[th].borrow_mut().last_check.result = result as i8; // :535 (char narrowing, h :68)
            // :536 `// See if the option has failed due to incomplete input or its failed evaluation`
            // :537-:540 `if ( orig_cursor.awaiting_data() )
            //     Continuation::postpone<false>(orig_cursor, *node, eval_data);
            // else
            //     Continuation::postpone<true>(cursor, *node, eval_data);`
            if orig_cursor.awaiting_data() {
                // framework/cursor.h :185-:186 (the extensible+pos face)
                (rt.postpone)(false, orig_cursor, &nb, eval_data); // :538
            } else {
                (rt.postpone)(true, &cursor, &nb, eval_data); // :540
            }
            profile.stop(false); // the C return :542 through the dtor stop() (h :69)
            return result; // :542
        }
        // :544-:553 `if ( rval == (int)IpsOption::FAILED_BIT ) { ... return (int)IpsOption::NO_MATCH; }`
        if rval == FAILED_BIT_INT {
            // :546 debug_log(...,"failed bit\n"); compiled out
            eval_data.flowbit_failed = 1; // :547
            // :548 `// clear the timestamp so failed flowbit gets eval'd again`
            nb.state[th].borrow_mut().last_check.flowbit_failed = 1; // :549
            nb.state[th].borrow_mut().last_check.result = result as i8; // :550 (char narrowing, h :68)
            profile.stop(false); // the C return :552 through the dtor stop() (h :69 note)
            return NO_MATCH_INT; // :552
        }
        // :555-:556 `// Cache the current flowbit_noalert flag, and set it
        // // so nodes below this don't alert.`
        let tmp_noalert_flag = eval_data.flowbit_noalert; // :557 `char tmp_noalert_flag = eval_data.flowbit_noalert;`
        // :558-:562 `if ( rval == (int)IpsOption::NO_ALERT ) { eval_data.flowbit_noalert = 1; debug_log...flowbit no alert... }`
        if rval == NO_ALERT_INT {
            eval_data.flowbit_noalert = 1; // :560
            // :561 debug_log(...,"flowbit no alert\n"); compiled out
        }
        // :564 `ips_variables_trace(p);` — the shipped empty arm (detect_trace.cc :200)
        ips_variables_trace(&*p_handle.borrow());
        // :566-:573 `if ( PacketLatency::fastpath() ) { ... return result; }`
        if (rt.fastpath)() {
            // :568 `// Reset the flowbit_noalert flag in eval data`
            eval_data.flowbit_noalert = tmp_noalert_flag; // :569
            profile.stop(result != NO_MATCH_INT); // :570 `profile.stop(result != (int)IpsOption::NO_MATCH);`
            nb.state[th].borrow_mut().last_check.result = result as i8; // :571 (char narrowing, h :68)
            return result; // :572
        }
        // :575 `// Passed, check the children.`
        if nb.bud.num_children != 0 {
            // :576 (h the num_children gate)
            // :578-:579 `// Back up byte_extract vars so they don't get overwritten between rules
            // // If node has only 1 child - no need to back up on current step`
            // :580-:581 `for ( unsigned i = 0; node->num_children > 1 and i < NUM_IPS_OPTIONS_VARS; ++i )
            //         GetVarValueByIndex(&(tmp_byte_extract_vars[i]), (int8_t)i);`
            let mut i: usize = 0;
            while nb.bud.num_children > 1 && i < NUM_IPS_OPTIONS_VARS {
                get_var_value_by_index(&mut tmp_byte_extract_vars[i], i as i8); // :581 (the (int8_t) leg)
                i += 1;
            }
            // :583 `for ( int i = 0; i < node->num_children; ++i )`
            for ci in 0..nb.bud.num_children {
                let child_h = nb.bud.children[ci as usize]; // :585
                let child_rc = match dot_node_get(child_h) {
                    Some(n) => n,
                    None => {
                        debug_assert!(false, ":585/:595 the children array never holds a null node on this walk");
                        continue; // the replaced UB arm
                    }
                };
                let child_nr = child_rc.borrow(); // :585 child_node (C const)
                // :586 `dot_node_state_t* child_state = child_node->state + get_instance_id();`
                // :588-:590 `for ( unsigned j = 0; node->num_children > 1 and j < NUM_IPS_OPTIONS_VARS; ++j )
                //     SetVarValueByIndex(tmp_byte_extract_vars[j], (int8_t)j);`
                let mut j: usize = 0;
                while nb.bud.num_children > 1 && j < NUM_IPS_OPTIONS_VARS {
                    set_var_value_by_index(tmp_byte_extract_vars[j], j as i8); // :589
                    j += 1;
                }
                // :591-:592 `if ( loop_count > 0 and skip_on_retry(node, child_node, child_state, loop_count, result) ) continue;`
                // — the probe-eval-order law: skip_on_retry MUTATES result, so the guard + mutation land as an explicit let before the continue decision:
                if loop_count > 0 {
                    let cs_child = *child_nr.state[th].borrow(); // :591 (the `dot_node_state_t*` read face, cloned per :676-style copy semantics for the port compare; C reads result at :439/:446 only)
                    let parent_data = &nb.option_data; // :591 (the node param's :459 leg)
                    if skip_on_retry(parent_data, &child_nr, &cs_child, loop_count, &mut result) {
                        continue; // :592
                    }
                }
                // :594 `eval_data.buf_selector = buf_selector;`
                eval_data.buf_selector = buf_selector.clone();
                // :595 `child_state->result = detection_option_node_evaluate(node->children[i], eval_data, cursor);`
                let cres = detection_option_node_evaluate(child_h, eval_data, &cursor, rt);
                child_nr.state[th].borrow_mut().result = cres; // :595 (the write)
                // :597-:605 `if ( child LEAF ) { result += 1; } else if ( child_state->result == child_node->num_children ) ++result;`
                if child_nr.option_type == OptionType::LeafNode {
                    // :599-:600 `// Leaf node won't have any children but will return success
                    // // or failure; regardless we must count them here`
                    result += 1; // :601 `result += 1;`
                } else if child_nr.state[th].borrow().result == child_nr.bud.num_children {
                    // :604 `// Indicate that the child's tree branches are done`
                    result += 1; // :605 `++result;`
                }
                // :607-:611 `if ( PacketLatency::fastpath() ) { state.last_check.result = result; return result; }`
                if (rt.fastpath)() {
                    nb.state[th].borrow_mut().last_check.result = result as i8; // :609 (char narrowing, h :68)
                    profile.stop(false); // the C return :610 through the dtor stop() (h :69)
                    return result; // :610
                }
            }
            // :614-:620 `// If all children branches matched, we don't need to reeval any of
            // // the children so don't need to reeval this content/pcre rule
            // // option at a new offset.
            // // Else, reset the DOE ptr to last eval for offset/depth,
            // // distance/within adjustments for this same content/pcre rule option.
            // // If the node and its sub-tree propagate MATCH back,
            // // then all its continuations are recalled.`
            // :621-:625 `if ( result == node->num_children ) { continue_loop = false; Continuation::recall(state, p); }`
            if result == nb.bud.num_children {
                continue_loop = false; // :623
                // :624 `Continuation::recall(state, p);` — the body
                // guard (detection_continuation.h :140-:142
                // `if (nst.last_check.context_num != nst.context_num or
                // nst.last_check.run_num != nst.run_num) return;`)
                // lands HERE (both fields land in this TU); the
                // LState::erase_group face (:144, nst.conts + assert
                // :145 + the :147-:152 debug + pc.cont_recalls legs)
                // is the continuation SEAM behind the guard:
                {
                    let mut stb = nb.state[th].borrow_mut();
                    // (the C `if (a != b or c != d) return;`
                    // early-out, landed via De Morgan):
                    let guard_pass = stb.last_check.context_num == stb.context_num
                        && stb.last_check.run_num == stb.run_num;
                    if guard_pass {
                        // :144+ the erase_group/assert/debug legs (the
                        // recall body :143-:164 — the continuation
                        // campaign owns them; the nst.conts := nullptr
                        // assert :145 leg rides the seam):
                        (rt.recall)(&mut stb, &*p_handle.borrow()); // the auto-deref RefMut -> &mut dot_node_state_t seat
                    }
                }
            }
            // :627-:635 `if ( eval_data.leaf_reached and !eval_data.otn->sigInfo.file_id and
            //     node->option_type != RULE_OPTION_TYPE_LEAF_NODE and
            //     ((IpsOption*)node->option_data)->is_buffer_setter() )`
            if eval_data.leaf_reached != 0 {
                // :627-:630 the C flat if-chain: the otn never-null
                // debug face (the C derefs without a check) + the
                // file_id / option_type legs + the buffer-setter cast
                // (order preserved; the :631-:632 debug_logf
                // "Collecting \"%s\" buffer of size %u" cite compiles
                // out, trace_api.h :245-:246):
                let otn_face_ok = match &eval_data.otn {
                    Some(otn) => otn.borrow().sigInfo.file_id == 0, // :628
                    None => {
                        debug_assert!(false, ":627 eval_data.otn never null on the leaf-reached face (the C deref UB arm)");
                        false // the replaced UB arm
                    }
                };
                if otn_face_ok && nb.option_type != OptionType::LeafNode {
                    // :629
                    if let DotOptionDataLeg::Option(opt) = &nb.option_data
                        && opt.borrow().is_buffer_setter() // :630
                    {
                            // :633 `p->context->matched_buffers.emplace_back(cursor.get_name(), cursor.buffer(), cursor.size());` — the COPIED legs (deviation: no zero-copy alias)
                            let name = cursor.get_name().to_string(); // :633 cursor.get_name() face
                            let bytes = cursor.buffer().to_vec(); // :633 cursor.buffer()
                            let size = cursor.size(); // :633 cursor.size()
                            p_handle.borrow_mut().push_matched_buffer(&name, &bytes, size); // :633
                            // :634 `pc.buf_dumps++;` (stats.h :72/:97 — the thread seat):
                            DOT_PC.with(|pcx| {
                                pcx.borrow_mut().buf_dumps += 1;
                            });
                    }
                }
            }
        }
        // :638-:639 `// Reset the flowbit_noalert flag in eval data
        // eval_data.flowbit_noalert = tmp_noalert_flag;`
        eval_data.flowbit_noalert = tmp_noalert_flag;
        // :641-:647 `if ( continue_loop and rval == (int)IpsOption::MATCH and node->relative_children )
        // { IpsOption* opt = (IpsOption*)node->option_data;
        //   continue_loop = opt->retry(cursor); }
        // else
        //     continue_loop = false;`
        if continue_loop && rval == MATCH_INT && nb.bud.relative_children != 0 {
            // :643 `IpsOption* opt = (IpsOption*)node->option_data;`
            match &nb.option_data {
                DotOptionDataLeg::Option(opt) => {
                    // :644 `continue_loop = opt->retry(cursor);` (ips_option.h :93)
                    continue_loop = opt.borrow().retry(&mut cursor); // :644
                }
                _ => {
                    // the C cast-of-leaf UB arm (:643): debug-guarded
                    debug_assert!(false, ":643 the option-cast never lands on non-option data at this site");
                    continue_loop = false;
                }
            }
        } else {
            continue_loop = false; // :647
        }
        // :649-651 `// We're essentially checking this node again and it potentially
        // // might match again`
        // :651-:655 `if ( continue_loop ) { state.checks++; node_eval_trace(node, cursor, eval_data.p); }`
        if continue_loop {
            nb.state[th].borrow_mut().checks += 1; // :653 `state.checks++;`
            node_eval_trace(&nb, &cursor, &*p_handle.borrow()); // :654 (the shipped empty arm)
        }
        loop_count += 1; // :656 `loop_count++;`
        // :657-:658 `} while ( continue_loop );` — the bottom test
        // lands explicit (continue_loop written at :644/:647):
        if !continue_loop {
            break;
        }
    }
    // :660-:665 `if ( eval_data.flowbit_failed ) { // something deeper in the tree failed a flowbit test, we may need to
    //     // reeval this node
    //     state.last_check.flowbit_failed = 1; }`
    if eval_data.flowbit_failed != 0 {
        // :662-:663 comments transcribed (inside the body above)
        nb.state[th].borrow_mut().last_check.flowbit_failed = 1; // :664
    }
    // :667 `state.last_check.result = result;` (char narrowing, h :68)
    nb.state[th].borrow_mut().last_check.result = result as i8;
    // :668 `profile.stop(result != (int)IpsOption::NO_MATCH);`
    profile.stop(result != NO_MATCH_INT);
    result // :670 `return result;`
}

// (the cc :676 `stats.update` profile pull: the dot_node_-state_t::
// update face at h :105-:115; landed above on the DotNodeState impl.)

//-------------------------------------------------------------------------
// the otn-stats ladders — cc :673-:715 / :717-:733 (the ^static seats
// :673 / :717) + the public walkers cc :735-:746 / :748-:758 (h :223-
// :225 declares; the `std::vector<snort::HashNode*>&` args: the C
// hnode->data legs ride the row graph handles — deviation cite, the
// harness/iter face owns the vector).
//-------------------------------------------------------------------------

pub type OtnStatsMap = HashMap<usize, OtnStateFace>; // the C `std::unordered_map<SigInfo*, OtnState>&` (h :223) — the key = the otn seat token (the C SigInfo* of that otn; deviation cite at the update body)

/// cc :673-:715 `static void detection_option_node_update_otn_stats(
/// detection_option_tree_node_t* node, const dot_node_state_t* stats,
/// unsigned thread_id, std::unordered_map<SigInfo*, OtnState>& entries)`:
fn detection_option_node_update_otn_stats(
    node_h: u64, // :673
    stats: Option<DotNodeState>, // :674 `const dot_node_state_t* stats` (null at the root leg :744)
    thread_id: usize, // :674 unsigned
    entries: &mut OtnStatsMap, // :674
) {
    let node_rc = match dot_node_get(node_h) {
        Some(n) => n,
        None => {
            debug_assert!(false, ":676 the node seat never dangles on this walk");
            return;
        }
    };
    let nb = node_rc.borrow();
    // :676 `dot_node_state_t local_stats = stats ? *stats : node->state[thread_id];`
    let local_stats = match stats {
        Some(s) => s, // the copy face
        None => *nb.state[thread_id].borrow(), // the copy face
    };
    if nb.option_type == OptionType::LeafNode {
        // :680 `// Update stats for this otn`
        // :681 `auto* otn = (OptTreeNode*)node->option_data;`
        let otn = match &nb.option_data {
            DotOptionDataLeg::Leaf(o) => Rc::clone(o),
            _ => {
                debug_assert!(false, ":681 the LEAF type carries the OptTreeNode* face");
                return;
            }
        };
        // :682 `auto& state = otn->state[thread_id];` — the OtnState
        // seat leg (deviation header; treenodes.h :198):
        let otn_key = dot_otn_key(&otn) as usize;
        dot_otn_state_slot(dot_otn_key(&otn), thread_id, |state| {
            state.elapsed = local_stats.elapsed; // :684
            state.elapsed_match = local_stats.elapsed_match; // :685
            state.elapsed_no_match = local_stats.elapsed_no_match; // :686
            // :688-:689 `if ( local_stats.checks > state.checks ) state.checks = local_stats.checks;`
            if local_stats.checks > state.checks {
                state.checks = local_stats.checks;
            }
            state.latency_timeouts = local_stats.latency_timeouts as u64; // :691 (the u32->u64 widening leg, cited)
            state.latency_suspends = local_stats.latency_suspends as u64; // :692
            // :693-:695 `static std::mutex rule_prof_stats_mutex;
            // std::lock_guard<std::mutex> lock(rule_prof_stats_mutex);`
            // — the C++ mutex rides (the same into_inner face, cited):
            static DOT_RULE_PROF_STATS_MUTEX: Mutex<bool> = Mutex::new(false);
            let _g = DOT_RULE_PROF_STATS_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
            // :697 `// All threads totals`
            // :698 `OtnState& totals = entries[&otn->sigInfo];` (the
            // SigInfo* key rides otn_key — the profile-home face):
            let totals = entries.entry(otn_key).or_default(); // the operator[] default-ctor face
            // :700-:707 the totals += legs over the just-written state slot:
            totals.elapsed += state.elapsed; // :700
            totals.elapsed_match += state.elapsed_match; // :701
            totals.elapsed_no_match += state.elapsed_no_match; // :702
            totals.checks += state.checks; // :703
            totals.latency_timeouts += state.latency_timeouts; // :704
            totals.latency_suspends += state.latency_suspends; // :705
            totals.matches += state.matches; // :706
            totals.alerts += state.alerts; // :707
        });
    }
    // :710-:714 `if ( node->num_children ) { for ( int i = 0; i < node->num_children; ++i )
    //     detection_option_node_update_otn_stats(node->children[i], &local_stats, thread_id, entries); }`
    if nb.bud.num_children != 0 {
        for i in 0..nb.bud.num_children {
            detection_option_node_update_otn_stats(
                nb.bud.children[i as usize],
                Some(local_stats), // :713 `&local_stats`
                thread_id,
                entries,
            );
        }
    }
}

/// cc :717-:733 `static void detection_option_node_reset_otn_stats(
/// detection_option_tree_node_t* node, unsigned thread_id)`:
fn detection_option_node_reset_otn_stats(node_h: u64, thread_id: usize) {
    let node_rc = match dot_node_get(node_h) {
        Some(n) => n,
        None => {
            debug_assert!(false, ":720 the node seat never dangles on this walk");
            return;
        }
    };
    let nb = node_rc.borrow();
    nb.state[thread_id].borrow_mut().reset_profiling(); // :720 `node->state[thread_id].reset_profiling();`
    if nb.option_type == OptionType::LeafNode {
        // :724 `auto& state = ((OptTreeNode*)node->option_data)->state[thread_id];`
        if let DotOptionDataLeg::Leaf(o) = &nb.option_data {
            // :725 `state = OtnState();` — the all-zero face (the copy-
            // assign face of the landed record):
            dot_otn_state_slot(dot_otn_key(o), thread_id, |s| {
                *s = OtnStateFace::default();
            });
        } else {
            debug_assert!(false, ":724 the LEAF type carries the OptTreeNode* face");
        }
    }
    // :728-:732 the children recursion loop (h the num_children gate)
    if nb.bud.num_children != 0 {
        for i in 0..nb.bud.num_children {
            detection_option_node_reset_otn_stats(nb.bud.children[i as usize], thread_id); // :731
        }
    }
}

/// cc :736-:746 h :223-:224 `void detection_option_tree_update_otn_-
/// stats(std::vector<snort::HashNode*>&, std::unordered_map<SigInfo*,
/// OtnState>&, unsigned)` — the `// cppcheck-suppress
/// constParameterReference ; preserve the public declaration and ABI`
/// (:735) rides verbatim; the `std::vector<HashNode*>&` legs land as
/// the graph-handle slice (the :740 `hnode->data` cast face, cited
/// deviation):
pub fn detection_option_tree_update_otn_stats(
    nodes: &[u64], // the graph handle slice (the C hnode->data face, :740)
    stats: &mut OtnStatsMap, // h :224
    thread_id: usize, // h :224 unsigned
) {
    // :738-:745 `for ( auto hnode : nodes ) { auto* node = (detection_option_tree_node_t*)hnode->data;
    //     assert(node);
    //     if ( node->state[thread_id].checks )
    //         detection_option_node_update_otn_stats(node, nullptr, thread_id, stats); }`
    for &hnode_data in nodes {
        let present = dot_node_get(hnode_data).is_some(); // :740 the cast face
        debug_assert!(present); // :741 `assert(node);`
        if !present {
            continue; // the replaced UB arm (:741)
        }
        let nb_checked = dot_node_get(hnode_data).expect(":741 proven");
        // :743 `if ( node->state[thread_id].checks )`
        if nb_checked.borrow().state[thread_id].borrow().checks != 0 {
            detection_option_node_update_otn_stats(hnode_data, None, thread_id, stats); // :744 (the nullptr stats arm)
        }
    }
}

/// cc :749-:758 h :225 `void detection_option_tree_reset_otn_stats(
/// std::vector<HashNode*>&, unsigned)` — the same cppcheck-suppress
/// comment face (:748) + the same hnode->data deviation cite:
pub fn detection_option_tree_reset_otn_stats(nodes: &[u64], thread_id: usize) {
    // :751-:757 `for ( auto hnode : nodes ) { ... assert(node);
    //     detection_option_node_reset_otn_stats(node, thread_id); }`
    for &hnode_data in nodes {
        let present = dot_node_get(hnode_data).is_some(); // :753 the cast face
        debug_assert!(present); // :754 `assert(node);`
        if !present {
            continue; // the replaced UB arm (:754)
        }
        detection_option_node_reset_otn_stats(hnode_data, thread_id); // :756
    }
}

/// cc :760-:772 `void free_detection_option_root(void** existing_tree)`
/// (h :229 declare) — the `void**` seat lands as the root-token option
/// face (the C pointer-to-seat; the port's seat map is the carrier).
pub fn free_detection_option_root(existing_tree: Option<u64>) -> Option<u64> {
    // :762 `detection_option_tree_root_t* root;`
    // :764-:765 `if ( !existing_tree or !*existing_tree )  return;` —
    // the double-null C face lands as the None arm:
    let root_h = match existing_tree {
        None => return None, // :764 (!existing_tree arm)
        Some(0) => return None, // :764 (*existing_tree == nullptr arm — the C seat token 0 == nullptr)
        Some(h) => h,
    };
    // :767 `root = (detection_option_tree_root_t*)*existing_tree;`
    let pulled = DOT_ROOTS.with(|r| r.borrow_mut().remove(&root_h));
    if let Some(root) = pulled {
        // :768 `snort_free(root->children);` — the C frees the children
        // ARRAY only (the node deletes belong to the tree-hash delete
        // legs, cc :246 via delete_hash_table):
        drop(root.bud.children); // :768 (the array free face — the child NODES drop with the hash-table delete elsewhere, cited)
        // :770 `delete root;` — the dtor legs: `delete[] latency_state`
        // (h :162 era ~root :142-:146) rides the DotRoot drop with the
        // seat removal:
        drop(root.latency_state); // the delete[] face
    }
    // :771 `*existing_tree = nullptr;`
    None
}

//-------------------------------------------------------------------------
// the UNIT_TEST block (cc :775-:1282) — the `#ifdef UNIT_TEST` (:779)
// ships NONE of this in the production lib: the catch TEST_CASE faces
// :801-:1280 stay catch-harness-owned (this row has no tools/ harness —
// the row posture; the section names transcribe below as cites). The
// 13th ^static seat, cc :785 `static void set_was_evaluated(...)` —
// the UNIT-era helper — lands as the cited test-support face (NOT a
// production static — the STATICS LAW echo in the header):
//-------------------------------------------------------------------------

/// cc :785-:799 `static void set_was_evaluated(detection_option_tree_-
/// node_t& n, Packet* p, dot_node_state_t& s, uint64_t& c_num)` — the
/// test-support face (the TEST_CASE "Detection Engine: was_evaluated"
/// :801-:882 + "match_rtn" :884-:985 + "match_leaf" :987-:1059 +
/// "match_node" :1081-:1108 + "skip_on_retry" :1129-:1242 +
/// "detection_option_node_update_otn_stats: elapsed time" :1244-:1280
/// pulls it). The in-block faces transcribe at every site:
pub fn set_was_evaluated(
    n: u64, // :785 `detection_option_tree_node_t& n`
    p: &DotPacketHandle, // :785 `Packet* p`
    s: &mut DotNodeState, // :785 `dot_node_state_t& s`
    c_num: &mut u64, // :786 `uint64_t& c_num`
) {
    if let Some(nn) = dot_node_get(n) {
        nn.borrow_mut().is_relative = 0; // :788 `n.is_relative = false;`
    }
    // :789 `auto& last_check = s.last_check;` — the s param IS the
    // state face (the C dot_node_state_t& rides the port s ref).
    // :791-:792 `if ( !p->pkth )  p->pkth = new DAQ_PktHdr_t();` —
    // h :74 + the UNIT pkth-alloc face:
    p.borrow_mut().ensure_pkth();
    s.last_check.ts = p.borrow().pkth_ts(); // :794 `last_check.ts = p->pkth->ts;`
    s.last_check.run_num = dot_get_run_num(); // :795 `last_check.run_num = get_run_num();`
    s.last_check.context_num = 2; // :796 `last_check.context_num = c_num = 2;`
    *c_num = 2; // :796 (the chained assign faces)
    let flags = p.borrow().packet_flags() | PKT_REBUILT_STREAM; // :797 (the C chained `last_check.rebuild_flag = p->packet_flags = p->packet_flags | PKT_REBUILT_STREAM;` — the WHOLE word lands in BOTH legs, an honest UNIT face):
    p.borrow_mut().set_packet_flags(flags); // :797 (the p leg)
    s.last_check.rebuild_flag = flags; // :797 (the last_check leg — the unmasked C assignment)
    s.last_check.flowbit_failed = 0; // :798 `last_check.flowbit_failed = false;`
}

// cc :779 `#ifdef UNIT_TEST` face-pin: the set_instance_id :995 /
// set_run_num :840/:843 / SNORT_PROTO arms / THD_NODE + :1001
// detection_filter_term faces ride the harness era; this port's
// public set_* faces above (dot_set_instance_id / dot_set_run_num /
// dot_set_rule_profiler_active) are their cited counterparts.

/// h :222 declare `void print_option_tree(detection_option_tree_node_t*, int level);`
/// — NO definition lands in this TU (the body = detect_trace.cc :166-
/// :190 / the shipped empty arm :201, the trace row's home). Declared
/// here as the cited face, NEVER called from this row's code:
pub fn print_option_tree_declare_cite(_node: u64, _level: i32) {
    // detect_trace.cc :201 `void print_option_tree(detection_option_-
    // tree_node_t*, int) { }` (the shipped empty arm) — the C declare
    // face (detection_options.h :222); owner = detect_trace.
}
