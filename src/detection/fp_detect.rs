//! Flat, cite-heavy literal port of the detection f-p-detect pair:
//! ``detection/fp-detect.cc`` 1,399 L (ground md5 e73cf3b4c887d93dd5b
//! 31745b89ffd43) + ``detection/fp-detect.h`` 104 L (ground md5
//! 0a5fc71797cacbb22c57b4144e14de98) — 1,503 L @ fe29cbe, THE fast-
//! pattern-detect DISPATCH TU: "this is where the high-level fast pat-
//! tern matching action is; rule groups are selected based on traffic
//! and any fast pattern matches trigger rule tree evaluation" (h :28-
//! :30). THE pair never landed a Rust twin until THIS campaign row
//! (19d, the detection-option campaign row 3; sibling row 19c landed
//! the instantiator pair, 2.54x density; the eleventh zero-gate con-
//! trol of the 24b/24d/24f/24g/24i/24j/24k lineage).
//!
//! THE STATICS LAW echo (MEASURED, never assumed): '^static' cc EXACT-
//! LY-29 — the body legs :106 :107 :121 :131 :367 :388 :511 :535 :610
//! :679 :730 :768 :788 :821 :830 :855 :934 :971 :1046 :1059 :1076 :1090
//! :1108 :1125 :1144 :1189 :1214 :1309 :1324 :1338 + the two struct-
//! form :474/:487 comparator seats + the two static THREAD_LOCAL DECLS
//! :103-:104 INSIDE the same column-face census (the walked EXACTLY-29
//! pair pins the indented MpseStash members :705-:727 as NEVER column-
//! 0). h '^static' EXACTLY-0. THREAD_LOCAL cc EXACTLY-4 (:99 mpsePerf-
//! Stats / :100 rulePerfStats extern faces + :103 tr-context-bytes /
//! :104 tr-context-len static decls) + h EXACTLY-2 (:48-:49 externs) —
//! THE FIRST NON-ZERO THREAD_LOCAL QUARTET OF THE CAMPAIGN, landed hon-
//! estly per (D2) below: the :99/:100 DEFINITION identity already sits
//! at the main/snort_module.rs :652-:653 ProfileStatsToken pair (ONE-
//! HOME — this row imports, NEVER re-forks); the :103-:104 pair lands
//! as a thread_local seat (the 19c FP_ROW precedent). The in-TU TEST/
//! TEST_CASE/UNIT_TEST-CATCH face EXACTLY-0 BOTH files (MEASURED): NO
//! gate ships HERE; the walked census NEVER moves; the two :478/:491
//! REG_TEST tokens are COMPILE-DIALECT faces (the const posture, (D9))
//! NOT test hosts; the detection mo-d-r-s face FLIPS 10->11 (this row's
//! ONE wiring line, genuinely NEW) — the harness NEVER pins that face;
//! the cargo twin walks + pins 11. Ground CMake SEATS (walked, cited
//! only — the build system is NEVER this port's surface): src/detection/
//! CMakeLists.txt :34 (the pair cc seat) / :35 (the pair h seat) — ad-
//! jacent to the 19c :32/:33 pair.
//!
//! ONE-HOME REUSE (cite-never-carry; NOTHING re-declares a landed face):
//! main/snort_module.rs — MPSE_PERF_STATS/RULE_PERF_STATS (:652-:653),
//!  the data-free ProfileStatsToken pair that ALREADY cites this pair's
//!  h :48-:49 externs / cc :99-:100 definitions — the row IMPORTS the
//!  tokens (file_module.rs :132 token precedent);
//! detection/fp_create.rs (row 19c, LANDED) — MpseGroupFace/MpseFace +
//!  get_pattern_count (the batch :833 assert + the direct :1330 seat),
//!  PatternMatcherFace (the ptype/fp_opt/group legs :864/:904/:880),
//!  PmType (the :866/:899/:914 switch face), Pmx/NCListNode + the RcPmx/
//!  RcNc/NcRail aliases (the :391/:402-:408 casts), RuleGroupFace (the
//!  pm_list/nfp_tree/nfp_rule_count rails :862/:997/:1003), PortRule-
//!  MapFace (the prmSrcPort/prmDstPort/prmGeneric rails :100-:113),
//!  SopgTableFace::get_port_group (:1044 REUSE for the :1135/:1138/-
//!  :1366 service legs), the TraceSink fn-slot SEAT-SHAPE precedent
//!  (:1882-:1894 — the row daq-log/clock seats re-ride it), the de-
//!  bug_logf compile-out law (:1876-:1880 era);
//! detection/detection_options.rs (row 19b, LANDED) — DotRoot/DotBud +
//!  dot_root_get (the u64 tree-token law the :420/:566 casts resolve),
//!  detection_option_node_evaluate (the tree walk the :383/:1009 legs
//!  drive), DetectionOptionEvalData + with_p (:421/:1004), the 19b
//!  DetectionOptionNodeEvaluate wire-name wrap (the :2093 era), Dot-
//!  Cursor/DotEvalRuntime/DotPacketEvalView/DotPacketHandle/DotTimeVal/
//!  OtnCursorView (the packet + cursor + runtime faces the row RIDES —
//!  the fp view EXTENDS DotPacketEvalView, never re-forks it), dot_get_
//!  instance_id/dot_get_run_num (the thread.h :40/:47 homes for :408/
//!  :412 and :265), dot_otn_state_slot (:265 `otn->state[get_instance_
//!  id()].alerts++` REUSE), DotOptionHost + EvalFunc (the :904 + fp_ev-
//!  al_option faces), free-side empty shipped arms PRECEDENT (the node_-
//!  eval-shape arms), the DotPacketCount carrier PRECEDENT + pkth-tv
//!  value law (:184-:188 era);
//! detection/treenodes.rs — OptTreeNode (stateless() :358, sigInfo gid/
//!  sid/rev/message/priority :46-:54, longest_pattern_len :299 (the C
//!  longestPatternLen face at :492-:495), checks_flowbits() :398), Ot-
//!  nHandle, RuleTreeNode (enabled() :238, user_mode() :244, action :
//!  187, action_selector :202, listhead :190 + ListHead.rule_list_node
//! plus RuleListNode.eval_index :114 — the fpAddMatch :310 chain), get_-
//!  rtn_from_otn (:426 REUSE for :196/:306/:364-era one-arg faces over
//!  the policy-id leg), RuleFpList (the :355 chain SHAPE cite);
//! detection/rules.rs — event_is_internal/GID_SESSION (the cc :188 Ev-
//!  entIsInternal face REUSE, rules.h :43);
//! detection/rtn_checks.rs — PROTO_BIT__TCP/PROTO_BIT__UDP (:26/:27 REU-
//!  SE for the fpEvalPacket PDU arms :1247/:1250), IpApiLite (the ip-
//!  api subset :44-:76 the :208-:223/:438 legs ride), the call_head/-
//!  eval_rule head-ladder HOME (the :355 RuleHeadFunc SHAPE cite — the
//!  dyn-view gap pinned at the view method);
//! main/policy.rs — ActionSelector (:66), PolicyId (:65), get_ips_policy/
//!  set_ips_policy SLOT twins (:1032/:1050 — the :1379-:1380/:1397-:1398
//!  policy-swap legs REUSE the slots), IpsPolicy::get_action None-shape
//!  PRECEDENT (the :159/:232/:268/:1352 null arms — the act OBJECT home
//!  framework/act_info.h stays UNlanded: null-vs-object folds to the
//!  (action, selector) legs, deviation (D6));
//! main/snort_configp.rs — num_rule_types (:496) + eval_order/get_eval_
//!  index (:2799 REUSE for :259's pass-order leg), EventQueueConfigFace
//!  (:327-:330: the landed legs-only face — THIS row additionally reads
//!  max_events/log_events/order, the LANDING-HOME GAP pinned at the ci-
//!  ted superset face below); framework/ips_action.rs — ActionType :21
//!  (REUSE), get_action_string/get_action_type/get_max_action_types
//!  Cites (:139/:147/:183/:259/:183 legs — the ActionManager statics
//!  NEVER landed; the row carrier supplies the numeric legs (D6));
//! framework/ips_option.rs — EvalStatus (:43-:48, the rail at :364 —
//!  the landed variant order pins MATCH=1 (D7)); framework/cursor.rs —
//!  Cursor (the :902 cursor seat, wrapped); framework/pdu_section.rs —
//!  PduSection (:8-:15) + SECTION_TO_STR (:28, the :861 str rail CITE);
//! log/messages.rs — LogEngine.log_message_stdout (:353 the LogMessage
//!  home REUSE for :1001/:1067); log/log_stats.rs — Label-Home cite
//!  (the 1632-era labels the profile legs NEVER bump here); utils/cfmt.
//!  rs — Arg (the print-arg carriers); codecs/cd_udp.rs — PROTO_BIT__
//!  UDP_TUNNELED (:158) + UDP_HEADER_LEN (:116 the :1160 leg REUSE);
//!  codecs/cd_tcp.rs — PROTO_BIT__TCP (:379) (SECOND cite pair for the
//!  PDU arms — the landed rails walked EQUAL, cite both); sfip/sf_ip.rs
//!  — SfIp (:289, the cleared-pair :217-:222 leg), codecs cd_teredo —
//!  PduSection PsPayload (Ps* ordinals the :1160-era rebase leg cites);
//!  main/modules.rs — PatMatQStatLite (the pmqs record home, cc :231
//!  DEFINITION rider :1321 REUSE for :426-:428/:750/:762/:781-:784/-
//!  :801/:1012-:1014); file_api/file_module.rs — ProfileStatsToken (:132).
//!
//! UNLANDED-SIBLING SEAMS (cited NEVER-LIVE fn seats + carrier legs —
//! NOTHING below vends their owners' semantics): (i) the mpse ENGINE
//!  OBJECT body (framework/mpse.* + mpse_batch.cc — the 19c OPEN seam;
//!  the batch :844-:846 queue legs land LIVE as (buf-token,len)->group
//!  pairs, the engine FIRE behind fp_engine_fire (never-live default =
//!  ZERO matches, the walked face); MpseBatch::search_sync (:1279/-
//!  :1315/:1385) lands as the row control with the engine legs cited;
//!  (ii) the detect-trace BODY (detect-trace :55-:57/:194-:198 — print-
//!  pattern :394, print-pkt-info :1267/:1296/:1382/:1390, buffer-dump
//!  :848, cursor-info :385 all land SHIPPED-EMPTY over the 19b preced-
//!  ent; at the walked face the trace SINK is nullptr — the harness NF
//!  wall 19c re-rides, NOTHING prints, cited ONCE; (iii) the [p]-[t]-
//!  racer FAMILY HARD-ARMED holders (packet-tracer home — is-active :-
//!  137/:145, get-time :114, log :140, daq-log :114 ride fn seats de-
//!  fault-inert, the holders NEVER imported/aliased/edited — the 19c
//!  TraceSink SHAPE precedent); (iv) the event-trace holders :134-:135
//!  (event-trace home — enabled/log fn seats, default dead — at the
//!  walked config-event-trace face NOTHING logs, 24g default posture cite);
//!  (v) the event-numbering home (events/event.cc :32 the THREAD_LOCAL
//!  id + :48-:49 the ++ seat — the row seat fp_next_event_seq models the
//!  ++ face ONLY, cited); (vi) utils-stats (utils-stats :97 the extern
//!  THREAD_LOCAL pc PacketCount DEFINITION home — the row FpPacket-
//!  CountLite carrier records ONLY the ELEVEN legs this TU touches, the
//!  19b DotPacketCount precedent re-riden, deviation (D5)); (vii) the
//!  p-cr-m RUNTIME finds (p-cr-m.cc :77-:141 — fp_create.rs :527-:543
//!  pins the p-c-r-m OWNERSHIP; THIS row lands the runtime faces its
//!  dispatch needs (:1063/:1080/:1095/:1112) OVER the landed PortRule-
//!  MapFace rails, cited LANDING-HOME GAP (D4)); (viii) the rate-filter
//!  (rate-filter.h :41) + event-filter/sfthreshold (sfthreshold.h :44-
//!  :46) + tag (tag.h :70) + action-manager/otn-trigger (treenodes.h :
//!  289) + act-info + active (active.h the act/Active::queue legs) + la-
//!  tency (rule-latency :100-:105 the Context RAII + :43 suspended;
//!  packet-latency :43 the fastpath) + stream session-alert pair (stream.
//!  h :160/:163, stream.cc :762-:779) + the detection-continuation wall
//!  (detection-continuation — the :1284-:1293 ips-cont eval/reload arm,
//!  fn seat default "no continuation") + the context-switcher + service-
//!  map metadata + the event-queue BODY (event_queue.h owner — the row
//!  face LANDS the config READ legs cited to event_queue.cc :72-:82) +
//!  the detection-engine statics (the queue_event :658 + enable/-get/
//!  set-detect :1172/:1186 legs) EVERY one behind cited never-live fn
//!  carrier faces (D3); (ix) the protocol layer rebase legs (network/
//!  protocol layer.h :196/:208) folded into the packet-view rebase me-
//!  thods (view doc cites the fold).
//!
//! HONEST DEVIATIONS (record-threading law; each PINNED at its leg +
//! the header ONCE): (D1) the C Packet*/IpsContext* raw seats thread as
//! TWO handles — the row FpPacketHandle = Rc<RefCell<dyn FpPacketView-
//!  View>> where FpPacketView EXTENDS the landed 19b DotPacketEvalView
//!  (one seat serves BOTH ladders; the 19b handle type NEVER re-wraps —
//!  the tree-eval path passes &mut *p through the supertrait upcast);
//!  the ip-s-context legs this TU owns (stash/otnx/context_num/search-
//!  es, ip-s-context.h :152-:168) land as the caller-owned FpContext-
//!  Seat record (ips_context owner cited, NEVER forked); (D2) the thread-
//!  local mutable seats land as thread_local RefCell/Cell seats — ZERO
//!  static-mut, ZERO bare-unsafe (the 24h 4-slot navigator slot-lease +
//!  24g get-conf seam precedent family); the RAII Profile/RuleContext/
//!  Context ctor+dtor PAIRS land EXPLICIT (enter/exit legs cited; no
//!  Drop-order surprises, the 19b explicit-stop law); (D3) C free-fn /
//!  static-method calls that NO landed home serves ride fn SLOTS inside
//!  FpRuntime (the 19b DotEvalRuntime carrier pattern re-ridden) with
//!  default arms pinned to WALKED-NEUTRAL values — the defaults carry
//!  the C's face, NEVER the unlanded owners' bodies; (D4) p-cr-m + the
//!  event-queue + fast-pattern-config + rate-filter-numeric legs: the
//!  landed homes carry NO such faces — the row models MINIMAL cited
//!  faces OVER the landed rails/records, NEVER editing them; (D5) the
//!  global pc/pmq counters: pmqs REUSES the landed PatMatQStatLite
//!  record (carrier leg), pc lands as the row eleven-leg FpPacket-
//!  CountLite carrier (the utils-stats THREAD_LOCAL NEVER forked);
//!  (D6) the act OBJECT (framework/act_info.h era ActInfo/Action::exec)
//!  NEVER landed: the action_exec face takes (otn, action, selector,
//!  info-leg) — the C's get_action null arms fold onto the ACT MANAGER
//!  LATE null face (the 19b detection_filter_test late-face precedent —
//!  deviation pinned; the C null-return legs :233/:269 fold onto the
//!  same late face), Active::queue folds into the act late-leg (the
//!  C's get_active_action two-step :162-:164 cited); (D7) the IpsOption
//!  ::MATCH numeric rides the LANDED enum variant order (Match==1,
//!  framework/ips_option.rs :43-:48) — the C enum's ordinal face cited;
//!  (D8) `const Sc = SnortConfig::get_conf()` (:312) resolves to the
//!  Landed SnortConfig::get_conf() THREAD slot at the LEG (the sc legs
//!  read there when present, else the carrier face — deviation pinned
//!  per site); (D9) the :478/:491 `#ifdef REG_TEST` tie-break seats land
//!  as the const REG_TEST_DIALECT posture (FALSE = the shipped build;
//!  the tie-break lines stay CITED-NEVER-LIVE, the 24g RUN_FLAG dialect
//!  precedent); the parity twin flips the const at a REG_TEST posture
//!  walk — never a runtime seat; (D10) std::sort (UNSTABLE) -> sort_by
//!  (STABLE): observable ONLY on comparator TIES — cited at both com-
//!  parators; (D11) the C's fixed MatchArray[MAX_EVENT_MATCH] (h :73)
//!  lands as a GROW Vec gated by the SAME two caps (:326-:331) — the
//!  bounds law byte-for-byte preserved (the push-at-count legs :341-:
//!  342 re-ride the C index-write); (D12) the payload legs: C swaps p->
//!  data/p->dsize raw byte ptrs; the view models the pair as opaque (token,
//!  len) PayloadSeat saves + data()-window reads (the owning view re-
//!  solves the bytes — addresses NEVER FAKED; the batch KEYS are REAL
//!  buffer addresses of the window, deviation cited at the batch leg —
//!  the C keys the map the same way, mpse_batch.h :71-:85); (D13) the
//!  MpseStash::push C void* context param (:710) folds into the han-
//!  dle-carried ctx (the C back-reference leg cited); (D14) the tr-con-
//!  text bytes seat keeps BYTES (the C char[N] + NUL faces :113/:117 —
//!  the flush lossy-converts, cited); (D15) the C fpFinalSelectEvent
//!  TEMPLATE<Compare> pair (:610/:679 — the ifdef-PERIOD twin-PAIR,
//!  NOT an ifdef pair) lands as one generic fn + the entry selector.

use std::cell::{Cell, RefCell};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::rc::Rc;

use crate::codecs::cd_tcp::PROTO_BIT__TCP as TCP_BIT; // decode_data.h era (landed :379)
use crate::codecs::cd_udp::PROTO_BIT__UDP_TUNNELED as UDP_TUN_BIT; // decode_data.h :106 (landed :158); the udp.h :29 UDP-HEADER-LEN leg (:1160) rides INSIDE the view enter-face impl (fold cite; the landed cd-udp :116 twin owns the value)
use crate::detection::detection_options::{
    detection_option_node_evaluate, dot_get_instance_id, dot_get_run_num, dot_otn_state_slot,
    dot_root_get, DetectionOptionEvalData, DotCursor, DotEvalRuntime, DotOptionHost,
    DotPacketEvalView, DotPacketHandle, DotOptionDataLeg, DotRoot, DotTimeVal, EvalFunc,
}; // the LANDED 19b spine REUSE (the OtnEvalData wrap keeps the wire legs short)
use crate::detection::fp_create::{
    FpPatternFace, MAX_PORTS, MpseGroupFace, NcRail, PmType, PortRuleMapFace, RcPmx,
    RuleGroupFace, SopgTableFace,
}; // the LANDED 19c rails (REUSE; MAX_PORTS == the ports/port_item.rs SFPO_MAX_PORTS rail)
use crate::detection::fp_config::PL_DEBUG_PRINT_NC_DETECT_RULES; // fp_config.h :21 era bit (landed :9)
use crate::detection::mpse_from_rules::p2b_stash_batch; // P2b search-drive seat (mpse_from_rules.rs; the batch-stash push leg, cited at the :2416 batch arm)
use crate::detection::rules::event_is_internal; // rules.h :43 face (REUSE)
use crate::detection::rtn_checks::{IpApiLite, PROTO_BIT__UDP as UDP_BIT}; // landed :27/:44 (the PDU arm + ip-api subset)
use crate::detection::treenodes::{
    get_rtn_from_otn, OptTreeNode, OtnHandle, RtnHandle,
}; // the landed treenodes faces (REUSE)
use crate::file_api::file_module::ProfileStatsToken; // the token precedent :132 (REUSE)
use crate::framework::counts::PegCount; // utils-stats :17 era (landed :20)
use crate::framework::ips_action::ActionType; // landed :21 (REUSE)
use crate::framework::pdu_section::PduSection; // landed :8 (the :862 sect seat)
use crate::main::modules::PatMatQStatLite; // the pmqs home :1321 REUSE
use crate::main::policy::{get_ips_policy, set_ips_policy, ActionSelector, PolicyId}; // slot twins :1032/:1050 REUSE
use crate::main::snort_configp::SnortConfig; // landed :379 (get_conf :1130 + num_rule_types :496 + get_eval_index :2799 REUSE)
use crate::main::snort_module::{MPSE_PERF_STATS, RULE_PERF_STATS}; // h :48-:49 / cc :99-:100 seats ALREADY landed (ONE-HOME)
use crate::sfip::sf_ip::SfIp; // landed :289 (the cleared-pair :217-:222 leg)
use crate::target_based::snort_protocols::{
    INVALID_PROTOCOL_ID, UNKNOWN_PROTOCOL_ID as PROTO_UNKNOWN,
}; // landed :25/:24 (the :1129 gate rail)
use crate::target_based::snort_protocols::SnortProtocolId; // landed :14

//-------------------------------------------------------------------------
// h :31-:35 + the packet.h value pins + the enums the h walls declare.
// protocols/packet.h OWNS the PKT_* bits (NEVER landed home — the row
// pins ONLY the nine legs this TU reads, value-walked verbatim at pack-
// et.h :47-:90; the 19b home pinned PKT_REBUILT_STREAM at :188 — the
// SAME value re-pinned here, cited gap).
//-------------------------------------------------------------------------

/// fp_detect.cc :93-:97 `enum FPTask : uint8_t { FP = 1, NON_FP = 2 }`
/// — the bit-test legs :1052/:1055 (`task & FPTask::FP`) land verbatim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FpTask {
    Fp = 1,    // :95
    NonFp = 2, // :96
}

/// h :57 `#define MAX_NUM_RULE_TYPES 16   // max number of allowed rule
/// types` — fp_set_context :810 callocs EXACTLY this many MatchInfo rows.
pub const MAX_NUM_RULE_TYPES: usize = 16;

/// h :59-:64 (banner kept: "the number of unique events to match before
/// choosing which event to log ... the limit") `#define MAX_EVENT_MATCH
/// 100` — the fp_add_match cap leg :327.
pub const MAX_EVENT_MATCH: usize = 100;

/// h :35 `#define REBUILD_FLAGS (PKT_REBUILT_FRAG | PKT_REBUILT_STREAM)`
/// — this pair never READS the composite (the readers live in the packet
/// rows); declared for the head-face census, cite-never-invoke.
pub const REBUILD_FLAGS: u32 = PKT_REBUILT_FRAG | PKT_REBUILT_STREAM;

const CONTEXT_LEN: usize = 1024; // :102 `#define CONTEXT_LEN 1024` (the tr-context-bytes cap, :103's seat)

const PKT_REBUILT_FRAG: u32 = 0x0000_0001;   // packet.h :47 "is a rebuilt fragment"
const PKT_REBUILT_STREAM: u32 = 0x0000_0002; // packet.h :48 (the 19b :188 pin re-rides; neg_list leg :414)
const PKT_STREAM_INSERT: u32 = 0x0000_0010;  // packet.h :53 (skip-raw-tcp gate :1191)
const PKT_FROM_CLIENT: u32 = 0x0000_0080;    // packet.h :56 (the :1049 arg + :1194 leg)
const PKT_STATELESS: u32 = 0x0000_2000;      // packet.h :65 (fpLogEvent :177/:179 set/clear pair)
const PKT_PASS_RULE: u32 = 0x0000_4000;      // packet.h :66 (the :258 pass-rule gate)
const PKT_IP_RULE: u32 = 0x0000_8000;        // packet.h :67 (the ip-rule ladder :436/:450/:466/:941/:954/:991/:1027/:1034 legs)
const PKT_IP_RULE_2ND: u32 = 0x0001_0000;    // packet.h :68 (:451/:1027/:1034 legs)
const PKT_FAST_PAT_EVAL: u32 = 0x4000_0000;  // packet.h :90 (the fp_search :857/:930 flip pair; "temporary until IpsOption api updated" kept)

// decode-data.h :45-:48 `enum class Pkt-Type : uint8-t { NONE, IP, TCP,
// UDP, ICMP, USER, FILE, PDU, MAX }` — the landed twin pins ride (IP=1
// cd-ipv4 :221, TCP=2 cd-tcp :384, ICMP=4 cd-icmp4 :141, USER=5/FILE=6
// cd-user :95-:96); UDP=3 and PDU=7 = the walked ordinal face (no landed
// pin, cited); ONLY the switch legs (:1230/:1234/:1238/:1242/:1246) read.
const PKT_TYPE__IP: u8 = 1;   // decode-data.h :47 (landed cd-ipv4 :221)
const PKT_TYPE__TCP: u8 = 2;  // :47 (landed cd-tcp :384)
const PKT_TYPE__UDP: u8 = 3;  // :47 (ordinal face, cited)
const PKT_TYPE__ICMP: u8 = 4; // :47 (landed cd-icmp4 :141)
const PKT_TYPE__PDU: u8 = 7;  // :47 (ordinal face, cited)

const SNORT_EVENTQ_PRIORITY: i32 = 1;    // event_queue.h :25 (the final-select-entry gate :683)
const SNORT_EVENTQ_CONTENT_LEN: i32 = 2; // event_queue.h :26 (the ctor default order, event_queue.cc :79)

const ANYPORT: i32 = -1; // p-cr-m.h :35 `#define ANYPORT (-1)` (the prm wrapper legs :1063-:1141)

// IpsContext::ActiveRules (ip-s-context.h :90-:91 `enum ActiveRules {
// NONE, NON_CONTENT, CONTENT }`): the detection-engine trivial legs
// (enable/get/set-detects, detection-engine.cc :412-:422) read/write
// the view's active_rules seat DIRECTLY (the bodies are one-liners —
// cited below at the row twins, NOT slotted).
const ACTIVE_RULES_CONTENT: u8 = 2; // :91

// The nullary C call sites the managers own (framework/ips_action.cc
// era): `IpsAction::get_max_types()` (:183/:186, ips_action.cc :46-:47
// -> ActionManager::get_max_action_types — the landed framework/ips_act-
// ion.rs ActionRegistry::get_max_action_types :98 RECORD face REUSE-
// CITE: the static registry NEVER landed; the neutral default 0 pins
// the empty registry — action_override stays false on the -1 path, dev-
// iation (D6)); `IpsAction::get_type("pass")` (:259, ips_action.cc :43-
// :44 -> get_action_type — the landed :91 twin face REUSE-CITE; the
// pass action's Type never landed as a const: the carrier leg default
// 0, cited per site). ACT_DROP floor :238 rides the landed packet_io/
// active.rs :552 value (act.h era Active::ACT_DROP = 5) re-pinned.
// (the ACT-DROP floor 5 = the landed active.rs :552 twin value; the
// :238 `>=` compare folds INTO the view's active-action-ge-drop face —
// no in-TU consumer, so NO re-pin here, ONE-HOME law)

//-------------------------------------------------------------------------
// :103-:104 + :99-:100 — THE thread_local state quartet (the campaign's
// FIRST non-zero THREAD_LOCAL face, pinned by the census). The :103-
// :104 static pair lands as the FP_TR seat (the 19c FP_ROW thread_local
// precedent); :99/:100 land as EXPLICIT Profile enter/exit legs over
// the landed token pair (the 19b explicit-stop RAII law, RAII deviation
// (D2)).
//-------------------------------------------------------------------------

/// :103 `static THREAD_LOCAL char tr-context[CONTEXT_LEN];` + :104
/// `static THREAD_LOCAL uint32_t tr_len = 0;` — the daq-activated packet-
/// tracer-family staging buffer (the HARD-ARMED holders NEVER imported;
/// the words ride carriers per the row law). Deviation (D14): bytes kept
/// raw (the C `char[N]` + NUL faces :113/:117; the flush lossy-view is
/// cited at the populate leg).
#[derive(Debug)]
struct FpTrSeat {
    bytes: Vec<u8>, // :103
    len: u32,       // :104
}

thread_local! {
    static FP_TR: RefCell<FpTrSeat> =
        const { RefCell::new(FpTrSeat { bytes: Vec::new(), len: 0 }) };
    // :99/:100 RAII Profile depth seats (the data-free token legs carry
    // NO timing body here — profiler home cited, never forked):
    static FP_PROFILE: RefCell<(u32, u32)> = const { RefCell::new((0, 0)) }; // (mpsePerfStats :99, rulePerfStats :100)
    // events/event.cc :32 `static THREAD_LOCAL uint16_t g_event_id;` +
    // :48-:49 `get_next_seq_num()... { return ++g_event_id; }` — the
    // row seat models the ++ face ONLY (uint16 wrap kept; the event-
    // numbering owner cited, (v)).
    static FP_EVENT_SEQ: Cell<u16> = const { Cell::new(0) };
}

/// :99 `THREAD_LOCAL ProfileStats mpsePerfStats;` — the h :48 extern
/// face rides the landed snort-module.rs :652 token seat (ONE-HOME; the
/// accessor names the seat for the parity twin without a second decl).
pub fn fp_mpse_perf_stats_seat() -> &'static ProfileStatsToken {
    &MPSE_PERF_STATS // snort_module.rs :652 (already cites h :48 / cc :99)
}
/// :100 `THREAD_LOCAL ProfileStats rulePerfStats;` — h :49 rides the
/// landed :653 token seat.
pub fn fp_rule_perf_stats_seat() -> &'static ProfileStatsToken {
    &RULE_PERF_STATS // snort_module.rs :653 (already cites h :49 / cc :100)
}

/// the Profile RAII ctor leg (profiler_defs era): kind 0 = `Profile
/// mpse_profile(mpsePerfStats)` (:1261/:1278/:1314/:1328/:1365), kind 1
/// = `Profile rule_profile(rulePerfStats)` (:756/:1282/:1318/:1333/-
/// :1387). The dtor face lands as fp_profile_exit at the matching scope
/// exit (deviation (D2), the 19b explicit-stop law — no Drop-order sur-
/// prises, cited ONCE here).
fn fp_profile_enter(kind: u8) {
    FP_PROFILE.with(|p| {
        let mut p = p.borrow_mut();
        if kind == 0 { p.0 += 1 } else { p.1 += 1 }
    });
}
fn fp_profile_exit(kind: u8) {
    FP_PROFILE.with(|p| {
        let mut p = p.borrow_mut();
        if kind == 0 { p.0 -= 1 } else { p.1 -= 1 }
    });
}

/// the :103-:104 twin READ faces (the seat stays thread_local-owned;
/// the parity driver READS the staged bytes via these).
pub fn fp_tr_len() -> u32 {
    FP_TR.with(|t| t.borrow().len) // :104 read face
}
pub fn fp_tr_snapshot() -> Vec<u8> {
    FP_TR.with(|t| {
        let t = t.borrow();
        t.bytes[..t.len as usize].to_vec() // (D14) the staged bytes
    })
}

/// the tr-context-bytes APPEND face (the :148-:152 `tr_len += snprintf(
/// tr-context+tr_len, sizeof(tr-context) - tr_len, "gid:%u, sid:%u,
/// rev:%u, action:%s, msg:%s\n", ...)` seat): pushes bytes clamped at
/// CONTEXT_LEN — the C snprintf TRUNCATES at the remainder; the seat
/// clamps and DROPS the tail (value-identical under cap, pinned here).
fn fp_tr_append(s: &str) {
    FP_TR.with(|t| {
        let mut t = t.borrow_mut();
        let free = CONTEXT_LEN.saturating_sub(t.len as usize); // :148 `sizeof(tr-context) - tr_len`
        let take = std::cmp::min(free, s.len());
        if take > 0 {
            t.bytes.extend_from_slice(&s.as_bytes()[..take]);
            t.len = t.bytes.len() as u32;
        }
    });
}

/// the packet-tracer-family get-time slot (:114 arg-1 `Packet-Tracer::
/// get_time()`) — NEVER-live default 0 (the get-time holder is HARD-
/// ARMED; the seat-shape precedent = the landed 19c TraceSink pair,
/// fp-create :1882-:1894 cite).
pub fn fp_set_tracer_clock(f: Option<fn() -> u64>) {
    FP_TRACER_CLOCK.with(|t| *t.borrow_mut() = f);
}
fn fp_tracer_clock() -> u64 {
    FP_TRACER_CLOCK.with(|t| t.borrow().map(|f| f()).unwrap_or(0)) // :114 arg (the walked-inert default)
}
pub type FpDaqLogSink = fn(u64, String); // :114 `Packet-Tracer::daq_log(...)` carrier
thread_local! {
    static FP_TRACER_CLOCK: RefCell<Option<fn() -> u64>> = const { RefCell::new(None) };
    static FP_DAQ_LOG: RefCell<Option<FpDaqLogSink>> = const { RefCell::new(None) };
}
pub fn set_fp_daq_log_sink(s: Option<FpDaqLogSink>) {
    FP_DAQ_LOG.with(|t| *t.borrow_mut() = s); // the 19c set-trace-sink SHAPE precedent
}

/// h :55 extern `void populate_trace_data();` (cc :109-:119): flush the
/// staged tr-context bytes. The guard `if (tr_len > 0)` (:111) + the
/// `tr-context[tr_len-1] = ' '` (:113) tail-overwrite + the flush (:114)
/// plus the reset pair (`tr_len = 0; tr-context[0] = '\0';` :116-:117)
/// land EXACTLY; the flush STRING is handed to the installed daq-log
/// slot (None default = the walked-inert face, NOTHING fires, cite).
pub fn fp_populate_trace_data() {
    FP_TR.with(|t| {
        let mut t = t.borrow_mut();
        if t.len > 0 {
            if let Some(last) = t.bytes.last_mut() {
                *last = b' '; // :113
            }
            let stage = String::from_utf8_lossy(&t.bytes).into_owned(); // (D14) the C %s face over the char buffer
            let clock = fp_tracer_clock(); // :114 get_time arg (the row seat)
            FP_DAQ_LOG.with(|s| {
                if let Some(f) = *s.borrow() {
                    f(clock, stage); // :114 `daq_log("IPS+%" PRId64"++%s$", ...)`
                }
            });
            t.len = 0;             // :116
            t.bytes.clear();       // :117 (the `[0] = '\0'` face over the Vec seat)
        }
    });
}

/// events/event.cc :48-:49 twin (`static THREAD_LOCAL uint16_t
/// g_event_id` :32 + `{ return ++g_event_id; }`): the fpLogEvent :266
/// `uint16_t eseq = Event::get_next_seq_num();` seat (the events home
/// cited, (v)).
pub fn fp_next_event_seq() -> u16 {
    FP_EVENT_SEQ.with(|s| {
        let n = s.get().wrapping_add(1); // :49 pre-increment, uint16 wrap kept
        s.set(n);
        n
    })
}

//-------------------------------------------------------------------------
// h :66-:91 — the MatchInfo + OtnxMatchData pair (the :66-:70 banner
// kept: "the events that are matched get held in this structure, and
// i-Match-Index gets set to the event that holds the highest priority";
// the :79-:86 banner: "This structure holds information that is refe-
// renced during setwise pattern matches ..."). (D11): the fixed Match-
// Array[MAX_EVENT_MATCH] (h :73) lands as a GROW Vec gated by the SAME
// two caps at fp_add_match (:326-:331); i-Match-Index/i-Match-Max-Len
// (h :75-:76) are NEVER written by this pair (the pick sits upstream) —
// landed for the head census, cite-never-invoke.
//-------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct MatchInfo {
    pub match_array: Vec<OtnHandle>, // h :73 `const OptTreeNode* MatchArray[MAX_EVENT_MATCH]` (the (D11) grow face; i_match_count stays IN lock-step with len)
    pub i_match_count: u32,          // h :74 `unsigned iMatchCount` (the C count seat kept EXPLICIT: every :626/:644/:1345 walk reads it)
    pub i_match_index: u32,          // h :75 (cite-never-invoke)
    pub i_match_max_len: u32,        // h :76 (cite-never-invoke)
}

#[derive(Debug, Default)]
pub struct OtnxMatchData {
    pub match_info: Vec<MatchInfo>, // h :89 `MatchInfo* matchInfo` (the :810 calloc(MAX_NUM_RULE_TYPES,...) face -> the row Vec, fp_set_context)
    pub have_match: bool,           // h :90 `bool have_match` (:126/:343/:612/:1340 legs)
}

//-------------------------------------------------------------------------
// The FpPacketView law (D1): the row's view EXTENDS the landed 19b
// DotPacketEvalView (one seat serves BOTH ladders; the upcast Rc<Ref-
// Cell<dyn FpPacketView>> -> Rc<RefCell<dyn DotPacketEvalView>> is a
// plain coercion, walked). Every leg cites its packet.h / flow.h / ip-
// s-context.h / layer.h owner. protocols/packet.h / flow.h / ip-s-con-
// text.h / network layer.h are the OWNERS, NEVER landed — the faces
// land HERE, cited.
//-------------------------------------------------------------------------

/// the C (p->data, p->dsize) save/restore PAIR faces (:446-:447/:937-
/// :938/:977-:978/:1149-:1150 saves + the :468-:469/:966-:967/:1032-
/// :1033/:1183-:1184 restores): opaque (token,len) — the owning view
/// re-solves the bytes (addresses NEVER FAKED at the payload seat; the
/// batch KEYS are real window addresses, the C keys its map the same
/// way — mpse_batch.h :71-:85, deviation (D12)).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PayloadSeat {
    pub token: usize, // the opaque window identity (impl-resolved; the C p->data slot)
    pub len: u32,     // the C p->dsize leg (uint16 widened, value-cite)
}

/// the fpEvalPacketUdp swap-saves (:1146-:1150 + :1162/:1169): the tmp
/// sp/dp pair, the tmp payload pair and the saved detect-state (the C
/// tmp_api :1162 legs fold into the view's enter_outer_udp — cited once
/// there; the udph slot legs ride the impl-side ptrs seat).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FpUdpOuterSave {
    pub sp: u16,            // :1146
    pub dp: u16,            // :1147
    pub payload: PayloadSeat, // :1149-:1150 (tmp data + tmp dsize)
    pub active_rules: u8,   // :1169 (the save_detect leg, restore :1186)
}

/// the row packet+context view (:44 fp-detect.cc reads/writes; the 19b
/// DotPacketEvalView legs ride INHERITED). The C resolves these through
/// p-> and p->context-> raw seats (D1 fold).
pub trait FpPacketView: DotPacketEvalView {
    /// decode-data.h :45-:48 `enum class PktType : uint8_t { NONE, IP,
    /// TCP, UDP, ICMP, USER, FILE, PDU, MAX }` — the fpEvalPacket :1228
    /// switch seat (the ordinals pin the codec faces: TCP=2 cd-tcp.rs
    /// :379, ICMP=4 cd-icmp4.rs :141, UDP=3 cd-udp.rs era).
    fn pkt_type(&self) -> u8;

    /// the PduSection seat for the pm-list index (:862 `port_group->
    /// pm_list[p->sect]`); landed pdu-section.rs :8-:15 ordinals (the
    /// :861 string seat rides the landed SECTION_TO_STR rail — home cite
    /// :28, read by the compile-out debug leg below).
    fn sect(&self) -> PduSection;

    /// packet.h :304-:305 `bool is_from_client() const { return (pack-
    /// et_flags & PKT_FROM_CLIENT) != 0; }` — derived default rides the
    /// inherited packet_flags() face (:1049 arg + :1194 leg).
    fn is_from_client(&self) -> bool {
        (self.packet_flags() & PKT_FROM_CLIENT) != 0 // :305 body verbatim
    }
    /// packet.h era `is_from_application_server()` / `is_from_applica-
    /// tion_client()` (the fpEvalHeaderSvc :1134/:1137 legs).
    fn is_from_application_server(&self) -> bool;
    fn is_from_application_client(&self) -> bool;

    /// packet.cc :240-:248 `bool Packet::is_detection_enabled(bool to_
    /// server)` — the SSNFLAG_NO_DETECT_* gate (the get-session-flags
    /// flow seat cited inside the impl; the row answers the pair).
    fn detection_enabled(&self, to_server: bool) -> bool;

    /// `p->flow->gadget` (:858 `p->flow ? p->flow->gadget : nullptr` +
    /// the PMT_PDU :900 gate): flow.h owns the gadget slot (NEVER land-
    /// ed) — the face answers presence.
    fn flow_inspector_present(&self) -> bool;
    /// flow.h era `Flow::is_direction_aborted(bool)` (:1194 gate).
    fn flow_direction_aborted(&self, from_client: bool) -> bool;
    /// flow.h :570-:572 the `ips_pblock_event_suppressed` / `ips_wblock_
    /// event_suppressed` / `ips_block_event_suppressed` bitfaces (:240-
    /// :245 writer ladder): kind 0 = pblock (:241), 1 = wblock (:243),
    /// 2 = block (:245) — the C if/else-if/else order kept.
    fn suppress_flow_event(&mut self, kind: u8);

    /// `p->ptrs.icmph->type` (:1080, the ICMP rule-map key; icmp4.h owns
    /// the header slot — cited).
    fn icmp_type(&self) -> u8;
    /// `p->ptrs.sp` / `p->ptrs.dp` (:1095/:1112 read legs + the :1146-
    /// :1147 saves / :1158-:1159/:1180-:1181 swap pair inside enter/-
    /// exit_outer_udp).
    fn sp(&self) -> u16;
    fn dp(&self) -> u16;

    /// the (data, dsize) pair: `fn data()` is the C (p->data, p->dsize)
    /// window (the view KEEPS len == dsize; :884-:892 read legs); packet.h
    /// :264-:265 `get_detect_limit() { return (packet_flags & PKT_DETE-
    /// CT_LIMIT) ? alt_dsize : dsize; }` answers :888's `if (uint16_t
    /// length = p->get_detect_limit())` seat (PKT_DETECT_LIMIT packet.h
    /// :60 + the alt-dsize slot stay cited inside the impl).
    fn data(&self) -> &[u8];
    fn detect_limit(&self) -> u16;

    /// packet.h :218 `bool is_cooked() const` (:893's cooked/raw search
    /// counter split).
    fn is_cooked(&self) -> bool;

    /// the payload save/restore pair faces (:446-:447 etc, (D12)).
    fn payload_seat(&self) -> PayloadSeat;
    fn set_payload(&mut self, seat: PayloadSeat);

    /// protocols layer.h :208-:209 `bool set_outer_ip_api(const Packet*
    /// const, ip::IpApi&, int8_t& curr_layer)` FOLDED with the C caller
    /// legs `p->data = p->ptrs.ip_api.ip_data(); p->dsize = p->ptrs.ip_-
    /// api.pay_len();` (:952-:953/:989-:990/:1025-:1026) — the impl owns
    /// BOTH halves (the fold deviation cited ONCE here; the ip-api legs
    /// ride the landed IpApiLite subset, rtn-checks.rs :44-:76 REUSE).
    fn rebase_outer_ip(&mut self, curr_layer: &mut i8) -> bool;
    /// protocols layer.h :196-:197 `set_inner_ip_api(...)` + the :455-
    /// :456 inner rebase legs folded (same cite); the :441/:461 while-
    /// gate compares the COPY through fp_ip_api_eq (ip.h value semantics
    /// — the C `pkt->ptrs.ip_api != tmp_api`).
    fn rebase_inner_ip(&mut self, curr_layer: &mut i8) -> bool;

    /// `pkt->ptrs.ip_api` COPY face (:208 validity gate, :212-:213 get-
    /// src/get-dst pair, :438 tmp save): the landed IpApiLite rides.
    fn ip_api(&self) -> IpApiLite;

    /// the fpEvalPacketUdp outer-udp swap :1152-:1167 ENTIRE: the C reads
    /// the outer-udp layer seat (`layer::get_outer_udp_layer(p)` :1152;
    /// None = the :1154-:1155 early return, banner kept: "no outer layer
    /// found, the inner layer evaluates later"), then writes ptrs.udph +
    /// sp/dp (ntohs legs :1158-:1159), sets data past the header (:1160,
    /// the cd-udp.rs :116 UDP_HEADER_LEN value REUSE) and recomputes the
    /// tmp-ip-api pay_len pair (:1162-:1167: `layer::set_outer_ip_api(p,
    /// tmp_api, curr_layer)` + `if (tmp_api.pay_len() > udp::UDP_HEADER_
    /// LEN) p->dsize = tmp_api.pay_len() - udp::UDP_HEADER_LEN;`). The
    /// fold deviation cited here (impl owns all legs); the five tmps re-
    /// turn as the save record.
    fn enter_outer_udp(&mut self) -> Option<FpUdpOuterSave>;
    fn exit_outer_udp(&mut self, save: FpUdpOuterSave); // the :1180-:1184 restore ladder

    /// the :1371 `if (p->dsize)` face (the POST-swap dsize read inside the
    /// udp outer swap; packet.h :262 era `uint16_t dsize` — the C raw-leg
    /// fold onto the view, cited): the :884 dsize gate re-rides the data()-
    /// window len face (D12: the view KEEPS len == dsize).
    fn dsize(&self) -> u16;

    /// the active-drop suppression readers (:238 `p->active && p->flow &&
    /// (p->active->get_action() >= Active::ACT_DROP)`): the active home's
    /// get-action leg folds onto the bool face (the landed ACT_DROP floor
    /// active.rs :552 cite), `can_partial_block_session()` :240, `packet_-
    /// would_be_dropped()` :242 (active home legs, cited).
    fn active_action_ge_drop(&self) -> bool;
    fn can_partial_block_session(&self) -> bool;
    fn packet_would_be_dropped(&self) -> bool;

    /// the :1284-:1293 detection-continuation wall face (the C raw seat
    /// p->flow->ips_cont — NEVER landed owner; row fold cited): presence,
    /// the is-reloaded gate, the eval note leg, the delete-and-null drop
    /// face.
    fn has_ips_cont(&self) -> bool;
    fn ips_cont_reloaded(&self) -> bool;
    fn ips_cont_eval_note(&self) {} // :1287 (`eval(*p)` — the wall body, cited never-owned)
    fn ips_cont_drop(&mut self) {}  // :1290-:1291 (`delete; = nullptr` fold)

    /// ip-s-context.h :162 `DataBuffer alt_data` behind DetectionEngine::-
    /// get-alt-buffer (detection-engine.h :80 + .cc-in-h :140-:146 body
    /// `{ const auto& alt_buf = p->context->alt_data; return {alt_buf.-
    /// data, alt_buf.len}; }` — the one-liner cited; the fp_search PMT-
    /// PKT alt arm :873/:875/:880 reads it).
    fn alt_buffer(&self) -> &[u8];
    /// ip-s-context.h :158 `DataPointer file_data = DataPointer(nullptr,
    /// 0)` (the PMT_FILE arm :917-:924).
    fn file_data(&self) -> &[u8];

    /// packet.h :224-:231 `bool is_udp_tunneled() const` — the derived
    /// default rides the INHERITED proto_bits + ptrs-udph-nonnull faces
    /// (the :228 assert kept as debug_assert, the landed 19b fold).
    fn is_udp_tunneled(&self) -> bool {
        if self.proto_bits() & UDP_TUN_BIT != 0 {
            debug_assert!(self.ptrs_udph_nonnull(), ":228 assert(ptrs.udph)");
            return true; // :229
        }
        false // :231 (the "FIXIT-L udph is always inner; need to check
             // for outer" :1217 note rides fp_eval_packet)
    }
    /// network layer.h era `p->num_layers` (:439 `int8_t curr_layer =
    /// pkt->num_layers - 1;`) — the inner-rebase chain seat.
    fn num_layers(&self) -> i8;
}

/// the row handle (D1).
pub type FpPacketHandle = Rc<RefCell<dyn FpPacketView>>;

/// ip.h era `pkt->ptrs.ip_api != tmp_api` (:444/:462): the landed Ip-
/// ApiLite carries NO PartialEq (the home NEVER edited, ONE-HOME) — the
/// value-compare face lands as a free walk over the landed pub fields
/// (iat + both SfIp pairs; sf-ip.rs :290-:293 pub legs REUSED).
fn fp_ip_api_eq(a: &IpApiLite, b: &IpApiLite) -> bool {
    a.iat == b.iat
        && a.src.ip8 == b.src.ip8
        && a.src.family == b.src.family
        && a.dst.ip8 == b.dst.ip8
        && a.dst.family == b.dst.family
}
/// ip.h era `bool IpApi::is_valid() const` (:208 gate): the IAT_NONE
/// twin of the landed get-src/get-dst None law (rtn-checks.rs :59-:75).
/// P2f: made pub so the de_inspect gate seat can ride the REAL predicate
/// (ground ip.h:74 `bool is_valid() const { return type != IAT_NONE; }`).
pub fn fp_ip_api_valid(a: &IpApiLite) -> bool {
    a.get_src().is_some() && a.get_dst().is_some()
}

//-------------------------------------------------------------------------
// The config carriers. The C reads these through the per-thread config
// pointer (ctx->conf / SnortConfig::get_conf() — the landed conf slot
// snort-configp :1130 REUSE cite, D8). The LANCED FastPatternConfigFace
// (snort-configp :732-:734) carries ONLY search_api and the landed Even-
// tQueueConfigFace (:327-:331) ONLY process_all_events — landing-home
// GAP: the row models minimal cited faces over the home's shape (D4);
// the fp-config.h NSDMI defaults pin :153-:162 EXACTLY. The seats ride
// the row thread_local (the 19c FP_* install/read precedent): the parity
// twin installs, the legs read (the 24g get-conf seam family cite).
//-------------------------------------------------------------------------

/// detection f-p-config.h — the SIX legs this TU reads (the home's other
/// nine legs stay with the fp-config home, detection/fp-config.rs REUSE
/// cite; the debug bit rides that home's landed PL_DEBUG_* rail :9): the
/// getter twins cite each inline body.
#[derive(Clone, Debug)]
pub struct FpConfigFace {
    pub max_queue_events: u32,  // f-p-config.h :64 get-max-queue-events (NSDMI :158 `= 5`; the :326 cap leg)
    pub queue_limit: u32,       // :132 get-queue-limit (NSDMI :162 `= 0`; the stash ctor :705 leg)
    pub dedup: bool,            // :146 deduplicate (NSDMI :156 `= true`; the stash ctor :706 leg)
    pub stream_insert: bool,    // :58 get-stream-insert (NSDMI :153 `= true`; skip-raw-tcp :1197 leg)
    pub split_any_any: bool,    // :94 get-split-any-any (NSDMI :154 `= false`; the p-c-r-m find leg :107)
    pub debug_print_bits: u32,  // the debug-print-bits seat (the :79 get-debug-print-nc-rules gate `(bits & PL_DEBUG_PRINT_NC_DETECT_RULES)`; the landed fp-config.rs :9 bit REUSE)
}

impl Default for FpConfigFace {
    /// the f-p-config.h NSDMI zero/true face (:153-:162 walked order);
    /// the debug bits default 0 (the parse row arms the bit).
    fn default() -> FpConfigFace {
        FpConfigFace {
            max_queue_events: 5,      // :158 (the modules.cc :196 range note "upper bound is MAX_EVENT_MATCH" rides h :64)
            queue_limit: 0,           // :162
            dedup: true,              // :156
            stream_insert: true,      // :153 `inspect_stream_insert = true`
            split_any_any: false,     // :154
            debug_print_bits: 0,      // the :79 gate seat
        }
    }
}

impl FpConfigFace {
    pub fn get_max_queue_events(&self) -> u32 { self.max_queue_events } // :64-:65 one-liner
    pub fn get_queue_limit(&self) -> u32 { self.queue_limit }           // :132 one-liner
    pub fn deduplicate(&self) -> bool { self.dedup }                    // :146 one-liner
    pub fn get_stream_insert(&self) -> bool { self.stream_insert }      // :58-:59 one-liner
    pub fn get_split_any_any(&self) -> bool { self.split_any_any }      // :94-:95 one-liner
    /// :79-:80 `int get_debug_print_nc_rules() const` — the PL_DEBUG_-
    /// PRINT_NC_DETECT_RULES bit test (the landed fp-config.rs :9 bit).
    pub fn get_debug_print_nc_rules(&self) -> bool {
        self.debug_print_bits & PL_DEBUG_PRINT_NC_DETECT_RULES != 0     // :80
    }
}

/// events event-queue.h :28-:34 `struct EventQueueConfig { unsigned
/// max_events; unsigned log_events; int order; int process_all_events; }`
/// — the landed config record's event-queue slot carries ONLY process_-
/// all-events: landing-home GAP, the row superset face (D4). The ctor
/// twin = event-queue :74-:80 new face.
#[derive(Clone, Debug)]
pub struct FpEventQueueFace {
    pub max_events: u32,         // h :30 (:76 `max_events = 8;` — the :649 gate)
    pub log_events: u32,         // h :31 (:77 `log_events = 3;` — the :667 gate)
    pub order: i32,              // h :32 (:79 default SNORT_EVENTQ_CONTENT_LEN — the :683 entry gate)
    pub process_all_events: i32, // h :33 (:80 `= 0`; the LANDED slot face-shape REUSE cite — the :623 gate)
}

impl Default for FpEventQueueFace {
    /// event-queue :74-:80 (the calloc-zero base + the three NUDMIs).
    fn default() -> FpEventQueueFace {
        FpEventQueueFace {
            max_events: 8,                      // :76
            log_events: 3,                      // :77
            order: SNORT_EVENTQ_CONTENT_LEN,    // :79
            process_all_events: 0,              // :80
        }
    }
}

/// the row conf seat (D4/D8: the C's conf->fast_pattern_config, conf->
/// event_queue_config and conf->num_rule_types legs land as ONE cited
/// carrier; the landed sc record's num_rule_types leg snort-configp :496
/// SAME shape REUSE cite — the value arrives with the seat).
#[derive(Clone, Debug, Default)]
pub struct FpConfigSeat {
    pub fpcfg: FpConfigFace,
    pub eq: FpEventQueueFace,
    pub num_rule_types: usize, // sc :356 era `unsigned num_rule_types = 0;`
}

thread_local! {
    static FP_SEAT: RefCell<FpConfigSeat> = RefCell::new(FpConfigSeat::default());
}
pub fn fp_install_config(s: &FpConfigSeat) {
    FP_SEAT.with(|c| *c.borrow_mut() = s.clone()); // the twin install (the 24g get-conf seam cite)
}
fn fp_conf() -> FpConfigSeat {
    FP_SEAT.with(|c| c.borrow().clone()) // the read face used by EVERY conf-deref leg (cite at each leg)
}

//-------------------------------------------------------------------------
// P2k WALL A' — the OTNX seat: the leaf emit call site (match_leaf cc :400
// `fpAddMatch(p->context->otnx, otn)`) reaches the LIVE OtnxMatchData through
// a thread-local seat (the FP_SEAT/FP_PRM_SEATS precedent), because the plain
// fn-ptr seat cannot carry `&mut OtnxMatchData` and the leaf's packet view
// carries no context leg. fp_set_context installs it; fp_clear_context clears
// it; fp_add_match_seat borrows it and drives the REAL fp_add_match (:1830).
thread_local! {
    static OTNX_SEAT: RefCell<Option<Rc<RefCell<OtnxMatchData>>>> = RefCell::new(None);
}
fn fp_otnx_install(o: &Option<Rc<RefCell<OtnxMatchData>>>) {
    OTNX_SEAT.with(|s| *s.borrow_mut() = o.clone());
}
/// the seat face the emit call site resolves (detection_options.rs match_leaf
/// cc :400 rides it through fp_add_match_seat).
pub fn fp_otnx_seat() -> Option<Rc<RefCell<OtnxMatchData>>> {
    OTNX_SEAT.with(|s| s.borrow().clone())
}
/// fp-detect.h :93 `int fpAddMatch(OtnxMatchData*, const OptTreeNode*)` — the
/// production emit seat body (detection_options.rs match_leaf cc :400): resolve
/// the thread-local otnx seat (the live &mut OtnxMatchData carrier) and drive
/// the REAL fp_add_match (:1830). A bare seat (no live context) records nothing
/// (return 0, the pre-P2k stub face).
fn fp_add_match_seat(otn: &OtnHandle) -> i32 {
    match fp_otnx_seat() {
        Some(omd) => {
            let mut b = omd.borrow_mut();
            fp_add_match(&mut b, otn) // :304 the REAL body (fp_detect.rs :1830)
        }
        None => 0, // no live otnx seat (ground would deref a null context; the Rust seat records nothing)
    }
}
/// fp-detect.h :53 `bool fp_eval_rtn(RuleTreeNode*, snort::Packet*, int)` — the
/// production rtn-eval seat body (detection_options.rs match_rtn cc :364). The
/// seat rides the real fp_eval_rtn's head rail over the packet view's lite
/// mirror (the same eval_rule the :1890 twin drives at :1920); the enabled /
/// user_mode guards are the :349-:353 legs. The plain fn-ptr seat CAN carry
/// this because it only needs the (Rc-shared) packet handle + the rtn handle —
/// no &mut OtnxMatchData.
fn fp_eval_rtn_seat(rtn: Option<&RtnHandle>, p: &DotPacketHandle, check_ports: i32) -> bool {
    let r = match rtn {
        Some(r) => r,
        None => return false, // :349 `!rtn`
    };
    if !r.borrow().enabled() {
        return false; // :349-:350
    }
    let mut cp = check_ports;
    if r.borrow().user_mode() {
        cp = 1; // :352-353 `if (rtn->user_mode()) check_ports = 1;`
    }
    // :355 `if ( !rtn->rule_func->Rule-Head-Func(p, rtn, rtn->rule_func, check-ports)) return false;`
    // — THE head rails live at rtn-checks (call-head :398 / eval-rule :421, the
    //   PacketLite view): the seat threads the view's lite mirror through the
    //   landed chain (the :1920 fp_rule_head_via_view body, REUSE cite).
    // P2k: the handle is Rc<RefCell<dyn DotPacketEvalView>>; pkt_lite_mirror
    //   now rides the DotPacketEvalView trait (detection_options.rs :937), so
    //   the dyn resolves it directly (no FpPacketView downcast needed).
    let lite = p.borrow().pkt_lite_mirror();
    if crate::detection::rtn_checks::eval_rule(&lite, &r.borrow(), cp) == 0 {
        return false; // :356
    }
    true // :358
}

//-------------------------------------------------------------------------
// P2l WALL D — the queue-event alert leg. Ground's drain chain is
// fp_final_select_event (:658) -> Detection-Engine::queue-event -> sfeventq
// -> log_events -> fpLogEvent -> IpsAction::alert -> CallAlertFuncs ->
// EventManager::call-alerters -> FastLogger::alert. The port's sfeventq
// add/action legs are inert stubs (sfeventq.rs :84/:96), so the ground-shaped
// sfeventq drain cannot fire; this unit lands the ALERT face of that chain
// directly: the matched otn rides the working EventManager::fire-alerts sink
// (the SAME sink route-(b) uses — event_manager.rs :330 -> fire_one_fast ->
// FastLogger::alert, the alert_fast.cc :353-:354 `[gid:sid:rev] msg` line).
//
// The plain fn-ptr queue-event seat (FpRuntime.queue_event, :1088) carries no
// packet handle, so the live packet view rides a thread-local seat (the
// OTNX_SEAT precedent, :826) — installed per-packet by the dispatch, read here.
// max_procs == 1 (snort_.rs :254), so the seat is the single packet thread.
//-------------------------------------------------------------------------
thread_local! {
    static FP_PKT_SEAT: RefCell<Option<FpPacketHandle>> = RefCell::new(None);
}
/// Install the live packet view for the queue-event alert leg (the dispatch
/// drives it per-packet; ground's queue-event reads p->data off the same
/// context the drain walks).
pub fn fp_pkt_install(p: &FpPacketHandle) {
    FP_PKT_SEAT.with(|s| *s.borrow_mut() = Some(p.clone()));
}
/// Clear the seat (the dispatch's post-inspect face — the packet view is owned
/// by the dispatch and must not outlive the call).
pub fn fp_pkt_clear() {
    FP_PKT_SEAT.with(|s| *s.borrow_mut() = None);
}

//-------------------------------------------------------------------------
// P2w: the fired-key seat + the drain fire face.
//
// Route-(b) (the P2m dot ladder) owns the content fire authority and emits
// through `rt.queue_event` = `fp_queue_event_alert` (spine_world.rs:558).
// `fire_alerts` has NO dedup (spine_world.rs:629), so the P2b drain consumer
// (`matcher::p2w_drain_to_fire`) must never re-fire a (gid, sid) the ladder
// already emitted. The seat below records every (gid, sid) that passes
// through the queue-event sink THIS packet; the drain takes (and clears) it
// at the fire boundary. Ground shape: the stash/process dedup per rule
// (fp_detect.cc:815-:825 `rule_tree_queue` -> `MpseStash::push`, tree dedup).
//-------------------------------------------------------------------------
thread_local! {
    /// P2w: the (gid, sid) keys route-(b) fired through the queue-event sink
    /// for the CURRENT packet. Taken (swapped out empty) by the drain, so a
    /// stale key can never suppress a later packet's fire.
    static P2W_FIRED_KEYS: RefCell<std::collections::HashSet<(u32, u32)>> =
        RefCell::new(std::collections::HashSet::new());
}

/// P2w: record that (gid, sid) fired through the queue-event sink (called
/// from `fp_queue_event_alert` — every route-(b) emit passes through it).
pub fn p2w_note_fired(gid: u32, sid: u32) {
    P2W_FIRED_KEYS.with(|s| {
        s.borrow_mut().insert((gid, sid));
    });
}

/// P2w: take (and clear) the fired-key set — the drain's dedup authority.
pub fn p2w_take_fired_keys() -> std::collections::HashSet<(u32, u32)> {
    P2W_FIRED_KEYS.with(|s| std::mem::take(&mut *s.borrow_mut()))
}

/// P2w drain fire face: fire ONE recorded AC match through the same
/// packet-view logic as `fp_queue_event_alert` (the ground queue-event reads
/// p->data off the same packet — fp_detect.cc :658 / alert_fast.cc :306),
/// reusing the route-(b) sink face, NEVER a parallel logger. The drain only
/// calls this for (gid, sid) keys NOT in the fired set (hard dedup vs
/// route-(b)), and only for AC-expressible rules (window/negate rules stay
/// on the BM recheck — matcher.rs `p2s_emit_recorded` guard 1).
pub fn p2w_fire_recorded(msg: &str, gid: u32, sid: u32, rev: u32) {
    let view = FP_PKT_SEAT.with(|s| s.borrow().clone());
    match view {
        Some(p) => {
            let guard = p.borrow();
            let d = guard.data();
            crate::managers::event_manager::fire_alerts(msg, gid, sid, rev, Some(d), d.len() as u32);
        }
        None => {
            // no live packet view (the drain runs before fp_pkt_clear in the
            // dispatch, so this arm is the hermetic-test path only).
            crate::managers::event_manager::fire_alerts(msg, gid, sid, rev, None, 0);
        }
    }
}
/// The production queue-event seat body (FpRuntime.queue_event, :1088; the
/// ground call site is Detection-Engine::queue-event, cc detection-engine.cc
/// :95, reached from fp_final_select_event cc :658). Fire the matched otn's
/// alert through the WORKING EventManager sink — reuse the route-(b) face,
/// NEVER a parallel logger. The otn's SigInfo carries gid/sid/rev/message
/// (treenodes.rs :51-:62); the packet view carries the raw bytes for the
/// sink's pkt_data/pkt_len args (ground fpLogEvent -> IpsAction::alert ->
/// alert_fast.cc :306 reads p->data).
pub fn fp_queue_event_alert(otn: &OptTreeNode) -> i32 {
    // The seat takes a raw &OptTreeNode (fp_final_select_event calls
    // `(rt.queue_event)(&otn.borrow())`, cc :658) — the RefCell guard is held
    // by the CALLER, so the fields read straight off the reference.
    let (gid, sid, rev, msg) = (otn.sigInfo.gid, otn.sigInfo.sid, otn.sigInfo.rev, otn.sigInfo.message.clone());
    // P2w: record the fired key so the AC-engine drain (p2w_drain_to_fire)
    // can hard-dedup against route-(b) — fire_alerts has NO dedup
    // (spine_world.rs:629), so the seat is the ONLY dedup authority.
    p2w_note_fired(gid, sid);
    // Clone the live view handle (releases the seat's borrow — no deadlock),
    // then hold the view's RefCell guard through the sink call so the
    // `data()` borrow stays live (the ground queue-event reads p->data off the
    // same packet the drain walks).
    let view = FP_PKT_SEAT.with(|s| s.borrow().clone());
    match view {
        Some(p) => {
            let guard = p.borrow();
            let d = guard.data();
            crate::managers::event_manager::fire_alerts(&msg, gid, sid, rev, Some(d), d.len() as u32);
        }
        None => {
            // no live packet view (ground would deref a null p; the sink logs
            // the rule face alone — FastLogger::alert ignores _pkt_data).
            crate::managers::event_manager::fire_alerts(&msg, gid, sid, rev, None, 0);
        }
    }
    0 // :658 returns-0 = queued (the returns-1 face is the queue-limit hit, the :651 arm)
}

//-------------------------------------------------------------------------
// The `pc` / `pmqs` global-carrier seats (D5). utils/stats :97 `extern
// THREAD_LOCAL PacketCount pc` DEFINITION home UNLANDED — the row re-
// cords ONLY the ELEVEN legs this TU touches (stats.h :60-:75 field
// walk), the 19b DotPacketCount single-field precedent re-riden; the
// pmqs leg REUSES the LANDED PatMatQStatLite record (main/modules.rs :1321,
// the C THREAD_LOCAL :231 DEFINITION law "one record driven end to end"
// — the row carrier seat rides it, NEVER the C global). The bump faces
// land as cited kind-selectors (the 19c FpRowStatics bump precedent).
//-------------------------------------------------------------------------

/// the eleven pc legs this TU bumps (stats.h :60-:75 order; EVERY other
/// PacketCount field stays with the utils-stats owner, cited).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PcLeg {
    #[default]
    None,
    RawSearches,     // stats.h :62 (`raw_searches`, the :893 face)
    CookedSearches,  // :63
    PktSearches,     // :64 (`pktSearches` — the C camel leg lands snake, p06 cite)
    AltSearches,     // :65
    PduSearches,     // :66
    FileSearches,    // :67
    HardEvals,       // :61 (`hard_evals` :1016)
    MatchLimit,      // :71 (`match_limit` :317/:329)
    QueueLimit,      // :72 (`queue_limit` :651/:659)
    AlertLimit,      // :73 (`alert_limit` :664)
    EventLimit,      // :75 (`event_limit` :248 — the label "Events dropped due to rate filtering" kept)
}

/// the walk-ordered row twin of the ten touched PacketCount fields.
#[derive(Clone, Copy, Debug, Default)]
pub struct FpPacketCountLite {
    pub hard_evals: PegCount,      // stats.h :61
    pub raw_searches: PegCount,    // :62
    pub cooked_searches: PegCount, // :63
    pub pkt_searches: PegCount,    // :64
    pub alt_searches: PegCount,    // :65
    pub pdu_searches: PegCount,    // :66
    pub file_searches: PegCount,   // :67
    pub match_limit: PegCount,     // :71
    pub queue_limit: PegCount,     // :72
    pub alert_limit: PegCount,     // :73
    pub event_limit: PegCount,     // :75
}

thread_local! {
    static FP_PC: RefCell<FpPacketCountLite> = RefCell::new(FpPacketCountLite::default());
    static FP_PMQS: RefCell<PatMatQStatLite> = RefCell::new(PatMatQStatLite::default());
}

pub fn pc_bump(leg: PcLeg) {
    FP_PC.with(|p| {
        let mut p = p.borrow_mut();
        match leg {
            PcLeg::RawSearches => p.raw_searches += 1,      // :893
            PcLeg::CookedSearches => p.cooked_searches += 1, // :893
            PcLeg::PktSearches => p.pkt_searches += 1,       // :892
            PcLeg::AltSearches => p.alt_searches += 1,       // :880
            PcLeg::PduSearches => p.pdu_searches += 1,       // :909
            PcLeg::FileSearches => p.file_searches += 1,     // :924
            PcLeg::HardEvals => p.hard_evals += 1,           // :1016
            PcLeg::MatchLimit => p.match_limit += 1,         // :317/:329
            PcLeg::QueueLimit => p.queue_limit += 1,         // :659
            PcLeg::AlertLimit => p.alert_limit += 1,         // :664
            PcLeg::EventLimit => p.event_limit += 1,         // :248
            PcLeg::None => {}
        }
    });
}
/// the C :651 seat-leg `pc.queue_limit += count - j` (the only += leg).
pub fn pc_bump_queue_limit_by(n: PegCount) {
    FP_PC.with(|p| p.borrow_mut().queue_limit += n);
}
pub fn pc_snapshot() -> FpPacketCountLite {
    FP_PC.with(|p| *p.borrow()) // the twin read face (the :19c FP_ROW read precedent)
}
pub fn pmqs_snapshot() -> PatMatQStatLite {
    FP_PMQS.with(|p| *p.borrow()) // the modules.rs :1321 REUSE read face
}
/// the seven pmqs bump legs: kind 0 = max_inq SET (:781-:782), 1 = +=
/// tot_inq_flush (:801), 2 = += tot_inq_inserts (:784), 3 = ++ tot_inq_-
/// overruns (:750), 4 = ++ tot_inq_uinserts (:762), 5 = ++ non_qualified
/// (:428/:1014), 6 = ++ qualified (:426/:1012); `n` is the delta (1 at
/// the ++ legs).
pub fn pmqs_bump(kind: u8, n: PegCount) {
    FP_PMQS.with(|p| {
        let mut p = p.borrow_mut();
        match kind {
            0 => p.max_inq = n,
            1 => p.tot_inq_flush += n,
            2 => p.tot_inq_inserts += n,
            3 => p.tot_inq_overruns += 1,
            4 => p.tot_inq_uinserts += 1,
            5 => p.non_qualified_events += 1,
            _ => p.qualified_events += 1,
        }
    });
}
fn pmqs_max_inq() -> PegCount {
    FP_PMQS.with(|p| p.borrow().max_inq) // :781 read leg
}

// the is-packet-thread fold seat (:754 `is-packet-thread()`): the
// landed main/thread.rs :69 free-face REUSE cite pins the shape; the
// ThreadState arg folds onto the row seat (D3).
thread_local! {
    static FP_IS_PACKET_THREAD: Cell<bool> = const { Cell::new(true) }; // the walked single-packet-thread face (the offload thread never pushed here)
}
pub fn fp_set_packet_thread(is_pkt: bool) {
    FP_IS_PACKET_THREAD.with(|t| t.set(is_pkt)); // the twin install (thread.h :36 era seam cite)
}

//-------------------------------------------------------------------------
// HONEST DEVIATION (D3) carrier: the NEVER-LIVE fn seats bundle inside
// the caller-owned record (the 19b dot-eval-runtime carrier pattern re-
// ridden — header ledger cites each seat's owner). The defaults land on
// WALKED-NEUTRAL faces (the C's null/inert config), NEVER the owners'
// bodies.
//-------------------------------------------------------------------------

/// :658-era event-log pick args bundle (the sfthreshold.h :44-:46 free-
/// face walk: `sf-threshold_test(gid, sid, sip, dip, ts_sec, policy_id)`)
/// — ONE cited bundle keeps the fn seat below under the type-complexity
/// wall (D4 face-shape note).
#[derive(Debug)]
pub struct FpThreshArgs<'a> {
    pub gid: u32,            // :211 otn sigInfo gid
    pub sid: u32,            // :211 sid
    pub sip: &'a SfIp,       // :212 get-src() face (the None fold, :217-:218 cleared pair)
    pub dip: &'a SfIp,       // :212 get-dst()
    pub ts_sec: i64,         // :213 p pkth ts tv-sec (the 19b DotTimeVal law)
    pub policy_id: PolicyId, // :213 the NETWORK-policy id leg (the policy home cite)
}

/// the :1284-:1293 flow-continuation arms folded to ONE face: NoCont =
/// C no p flow ips-cont seat (:1284 false arm); Eval = the :1286-:1287
/// eval leg; DropReloaded = the :1288-:1292 else arm (the detection-
/// continuation wall owner cited, ledger (viii)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContOutcome {
    NoCont,
    Eval,
    DropReloaded,
}

/// the row runtime carrier (D3). Every seat cites the C leg it stands
/// for + the NEVER-LANDED owner; the parity twin installs real wheels at
/// the seats, the shipped defaults = the walked-inert face.
pub struct FpRuntime {
    /// the LANDED 19b runtime: the tree-eval walk (:383/:1009) REQUIRES
    /// it; its fp-eval-rtn / fp-add-match seats cite "the FP campaign
    /// owns it" — THIS row lands the bodies at the h :53/h :93 faces
    /// fp_eval_rtn / fp_add_match below; the dyn-view seat keeps the
    /// 19b neutral default (the handle-vs-&OptTreeNode fold, cited at
    /// the Default impl).
    pub dot_rt: DotEvalRuntime,
    /// :182 `Rate-Filter_Test(otn, p)` (rate-filter.h :41; the rate-filter
    /// row owns the body) — neutral default -1 (the C "no action" answer,
    /// sfrf.cc :383-era `int status = -1` no-filter face).
    pub rate_filter_test: fn(&OptTreeNode, &dyn DotPacketEvalView) -> i32,
    /// :210/:220 the event-filter test (sfthreshold.h :44-:46; the
    /// "returns 0 - log" face-doc :141 era) — neutral default 0.
    pub sfthreshold_test: fn(&FpThreshArgs<'_>) -> i32,
    /// :183/:186 `Ips-Action::get_max_types()` (the Action-Manager static
    /// never landed; the landed ActionRegistry twin face ips-action.rs
    /// :98 RECORD REUSE-shape cite) — empty-registry default 0.
    pub get_max_types: fn() -> ActionType,
    /// :259 `Ips-Action::get_type("pass")` (the string arg cited; the
    /// landed :91 twin face REUSE-shape cite) — default 0.
    pub get_pass_type: fn() -> ActionType,
    /// :139/:147 `Ips-Action::get_string(action)` — default "" (the
    /// string only feeds the tracer seats, default-dead; the C "ERROR"
    /// OOB answer stays cited-not-lived, ips-action.rs :14 era).
    pub get_action_string: fn(ActionType) -> String,
    /// :156 `otn-trigger-actions(otn, p)` (treenodes.h :289 declare; the
    /// action-manager ledger, home unlanded).
    pub otn_trigger_actions: fn(&OptTreeNode, &mut dyn FpPacketView),
    /// :231/:267/:1351 the policy get-action + null-check + ActInfo +
    /// exec ladder (the act OBJECT home unlanded, D6): the fn answers
    /// TRUE at the C's null-action early-return face (:233/:269 return
    /// 1 / :1352-:1353 continue), FALSE once the exec leg ran (the 19b
    /// detection-filter late-null precedent; the policy home get-action
    /// None-shape PRECEDENT policy.rs :345 REUSE cite).
    pub act_exec: fn(&OptTreeNode, ActionType, ActionSelector) -> bool,
    /// :158-:164 the fp-other response ladder (get-action + get-active-
    /// action + Active::queue two-step cited; the active home's queue
    /// face active.rs :2216 SEAM REUSE cite).
    pub queue_response_action: fn(&OptTreeNode, ActionType, ActionSelector),
    /// :134/:135 the event-trace holders (event-trace home, NEVER ed-
    /// ited): enabled default false (the walked build has event-trace
    /// OFF — the log seat then NEVER fires, faithful short-circuit).
    pub event_trace_enabled: fn() -> bool,
    pub event_trace_log: fn(&OptTreeNode, ActionType),
    /// :137/:145 the p-[a-c-k-e-t]-t-r-a-c-e-r gates (HARD-ARMED holders,
    /// never imported — seats only): defaults false/false.
    pub tracer_active: fn() -> bool,
    pub tracer_daq_active: fn() -> bool,
    /// :140-:142 the pre-rendered tracer log string (the C format kept
    /// "Event: %u:%u:%u, Action %s\n" — the twin's wire format cited).
    pub tracer_log: fn(String),
    /// :274 `Set-Tags(p, otn, eseq)` (tag.h :70; the tag row owns the body).
    pub set_tags: fn(&OptTreeNode, u16),
    /// :658 `Detection-Engine::queue-event(otn)` (detection-engine.h :95;
    /// returns-1 = hit-the-queue-limit face :659) — default 0.
    pub queue_event: fn(&OptTreeNode) -> i32,
    /// :1330 `mpg->get-normal-mpse()->search(buf, len, match-fn, context,
    /// &start-state)` (mpse.h :86-:87; the ENGINE body = the 19c OPEN
    /// seam, ledger (i)): never-live default ZERO-fire; the :833 count
    /// assert stays LIVE on the landed MpseFace record.
    pub engine_direct_search: fn(&MpseGroupFace, &[u8]) -> i32,
    /// :1279/:1315/:1385 `p context searches search-sync()` (mpse-batch.
    /// cc :37-:57 items-guard + search + receive-loop + items-clear):
    /// the control SKELETON lands LIVE (fp_search_sync); the engine fire
    /// legs ride this seat (never-live, ledger (i)).
    pub engine_batch_fire: fn(usize),
    /// :850 `Packet-Latency::fast-path()` (packet-latency.h :43; the la-
    /// tency row) — default false (latency off).
    pub packet_latency_fastpath: fn() -> bool,
    /// :372/:374 the rule-latency RAII pair (rule-latency.h era `Context
    /// (root, p)` push/pop + :43 suspended; C dtor :44 cited — the ex-
    /// plicit enter/exit land at the call sites, D2) — default no-op/no-
    /// suspended (the latency row; the arg = the root token, cited).
    pub rule_latency_push: fn(u64),
    pub rule_latency_pop: fn(),
    pub rule_latency_suspended: fn() -> bool,
    /// :519 `Stream::add-flow-alert(flow, p, gid, sid)` (stream.h :160 +
    /// stream.cc :762-:769; the null-flow arm folds onto the fp-side
    /// has-flow gate at the caller, :513 — cited): default false = the
    /// session ADD truth face (fresh alert).
    pub stream_add_flow_alert: fn(u32, u32) -> bool,
    /// :539 `Stream::check-flow-alerted(flow, p, gid, sid)` (stream.h :163
    /// plus stream.cc :772-:779, the null-flow :775-:776 arms fold onto the
    /// caller) — default false ("alert NOT previously generated", the
    /// :531-:533 doc face).
    pub stream_check_flow_alerted: fn(u32, u32) -> bool,
    /// :1380 the service-group policy swap: the C's get-ips-policy(CONF)
    /// OVERLOAD (free config arg, never landed) answers the slot the
    /// twin installs (default None); the set leg REUSEs the landed slot
    /// face policy.rs :1050.
    pub svc_policy_slot: fn() -> Option<usize>,
    /// :213/:222 `get-network-policy()->policy_id` (the network-policy
    /// home owns the id; row fold seat, default 0).
    pub network_policy_id: fn() -> PolicyId,
}

impl Default for FpRuntime {
    /// every seat = the walked-neutral default cited above (the 19b
    /// carrier Default precedent); the dot runtime's OWN seats ride the
    /// 19b shipped defaults at the two FP-owned legs (the handle-vs-ref
    /// fold cited ONCE here), ips-policy-id = 0 (the empty-policy face).
    fn default() -> FpRuntime {
        FpRuntime {
            dot_rt: DotEvalRuntime {
                fastpath: || false,                          // the 19b seat (packet-latency.h :43; the :566/:607 legs live in the 19b body)
                postpone: |_, _, _, _| {},                   // the 19b seat (detection-continuation wall, ledger (viii))
                recall: |_, _| {},                           // the 19b seat (same wall)
                detection_filter_test: |_, _| false,         // the 19b seat (detection-filter home)
                fp_eval_rtn: |r, p, cp| fp_eval_rtn_seat(r, p, cp), // fp-detect.h :53 (P2k WALL A: the seat rides the named fp_eval_rtn_seat -> fp_eval_rtn_core, the real :347-:353 head rail over the view's lite mirror; the stub `|_,_,_| false` short-circuited a real rtn to false and starved the LeafNode arm)
                fp_add_match: |o| fp_add_match_seat(o),  // fp-detect.h :93 (P2k WALL A': the seat rides the named fp_add_match_seat -> the real fp_add_match over the thread-local OTNX_SEAT; the stub `|_, _| 0` recorded nothing)
                ips_policy_id: || 0,                         // the empty-policy face (policy.rs slot home cite)
            },
            rate_filter_test: |_, _| -1,                    // :182
            sfthreshold_test: |_| 0,                        // :210 (0 = log)
            get_max_types: || 0,                            // :183
            get_pass_type: || 0,                            // :259
            get_action_string: |_| String::new(),           // :139
            otn_trigger_actions: |_, _| {},                 // :156
            act_exec: |_, _, _| false,                      // :231/:267/:1351 (false = the exec leg ran on the installed-null policy face)
            queue_response_action: |_, _, _| {},            // :158-:164
            event_trace_enabled: || false,                  // :134
            event_trace_log: |_, _| {},                     // :135
            tracer_active: || false,                        // :137
            tracer_daq_active: || false,                    // :145
            tracer_log: |_| {},                             // :140
            set_tags: |_, _| {},                            // :274
            queue_event: |_| 0,                             // :658
            engine_direct_search: |_, _| 0,                 // :1330 (never fires)
            engine_batch_fire: |_| {},                      // :1279 legs
            packet_latency_fastpath: || false,              // :850
            rule_latency_push: |_| {},                      // :372
            rule_latency_pop: || {},                        // :372 dtor face
            rule_latency_suspended: || false,               // :374
            stream_add_flow_alert: |_, _| false,            // :519
            stream_check_flow_alerted: |_, _| false,        // :539
            svc_policy_slot: || None,                       // :1380
            network_policy_id: || 0,                        // :213
        }
    }
}

/// the row LogMessage sink (:1001/:1067 `Log-Message(...)` legs — the
/// log home's stdout face log-message.rs :353 REUSE cite CANNOT be
/// driven without a LogEngine instance at this seat; the sink-shape =
/// the landed 19c trace-sink PRECEDENT fp-create :1882-:1894, cited;
/// None default = NOTHING prints, the walked face).
pub type FpLogSink = fn(String);
thread_local! {
    static FP_LOG_SINK: RefCell<Option<FpLogSink>> = const { RefCell::new(None) };
}
pub fn set_fp_log_sink(s: Option<FpLogSink>) {
    FP_LOG_SINK.with(|t| *t.borrow_mut() = s);
}
/// the :1001 `Log-Message("NC-testing %u rules\n", count)` + :1067
/// `Log-Message("f-p-Eval-Header-Ip: i-p_group=%p, any=%p\n", ...)` legs
/// (the %p legs fold onto the Some/None presence face, cited at the call).
fn fp_log_message(s: String) {
    FP_LOG_SINK.with(|t| {
        if let Some(f) = *t.borrow() {
            f(s); // the sink installed by the twin (the walked NONE face: NOTHING fires)
        }
    });
}

//-------------------------------------------------------------------------
// h :66-:91 — the MatchInfo + OtnxMatchData pair + the batch/stash/con-
// text records this TU owns. (The MatchInfo/OtnxMatchData face landed in
// part-B above; here: the batch seat, the MpseStash (:689-:803), the ip-
// s-context seat and the context set/clear legs :805-:819.)
//-------------------------------------------------------------------------

//-------------------------------------------------------------------------
// The batch seat (framework mpse-batch.h :99-:143 — the batch OWNERS
// are the mpse rows, the 19c OPEN seam: the items map + the match-fn/-
// context INSTALL legs land here; the engine FIRE legs run behind rt.en-
// gine_batch_fire (never-live default, ZERO matches — the walked face)).
// The C keys items by (buf-ptr, len) (h :71-:85 `BufPair { BUF buf; LEN
// len; }` + the == pair :83-:84) — the Rust key carries the REAL window
// token of the buffer the leg queues (the C keys the same address; win-
// dow lifetime = the packet, the batch drains before packet end via
// search_sync; (D12) cite at the push leg).
//-------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MpseBatchKeyFace {
    pub buf: usize, // mpse-batch.h :73 `BUF buf` (the ptr-identity key leg, :83 `buf == k.buf`)
    pub len: u32,   // :74 `LEN len` (unsigned; :84)
}

/// mpse-batch.h the per-key search bucket (the :845 `items[key].so.push_-
/// back(mpg)` leg appends HERE; the bucket's PegCount cnt seat never
/// bumps in this TU — cited census).
#[derive(Debug, Default)]
pub struct MpseBatchItemFace {
    pub so: Vec<Rc<RefCell<MpseGroupFace>>>, // h the `std::vector<MpseGroup*> so` leg
}

/// the mf-callback face (:1264/:1373 `searches.mf = rule_tree_queue;`).
/// The C's `MpseMatch match(void* context, const MpseGroup*, ...)` pair
/// plus the `searches.context = c` leg (:1265/:1374) fold into the handle-
/// threaded params (D13); `cnum` = the read-only context_num leg (:413)
/// copied BEFORE the stash re-borrow (the C back-ref :710 fold, cited).
pub type MpseMatchFn = fn(
    rt: &mut FpRuntime,
    ctx: &mut FpContextSeat,
    p: &FpPacketHandle,
    cnum: u64,
    md: StashMatchData, // the user/tree/index/list TAIL bundled = the :692-:698 Match-Data store record (the C arg-order fold, cited)
) -> i32;

/// mpse-batch.h :111-:143 `struct MpseBatch { MpseMatch mf; void* con-
/// text; unordered_map<...> items; bool search_sync(); }` — the Rust
/// pair. `mf` = the installed fn identity = fp_rule_tree_queue (the
/// :821 twin lands below); the installed wheel NEVER fires without an
/// engine (the 19c open seam, ledger (i)).
#[derive(Debug, Default)]
pub struct FpSearchesFace {
    pub mf: Option<MpseMatchFn>, // :1264/:1373 mf-install face (the fn-ptr identity twin; never invoked in-TU — the engine legs cited)
    pub items: HashMap<MpseBatchKeyFace, MpseBatchItemFace>, // :114 items
}

/// the pattern_match_data.h :28-:35-era PmdLastCheck legs the neg-list
/// walk writes (:407-:414). LANDING-HOME GAP (D4): the landed 19c FpPat-
/// ternFace carries NO last-check seat and the home is NEVER edited —
/// the row stows the five legs in a thread_local side table keyed by the
/// pmd ptr-identity (the 19b dot-otn-key side-table law REUSE cite, de-
/// tection-options :830-:832 precedent). pattern_match_data.h is the OW-
/// NER, cited never-forked.
#[derive(Clone, Copy, Debug, Default)]
pub struct FpPmdLastCheck {
    pub ts: DotTimeVal,    // pattern_match_data.h :30-era `struct timeval ts`
    pub run_num: u16,      // :31 `uint16_t run_num` (the thread.h :40 leg)
    pub context_num: u64,  // :32 (the ip-s-context.h :166 leg via :413)
    pub rebuild_flag: u32, // :34 (the PKT_REBUILT_STREAM leg :414)
}

thread_local! {
    static FP_PMD_LAST_CHECK: RefCell<HashMap<usize, FpPmdLastCheck>> =
        RefCell::new(HashMap::new());
}
/// the :405 `assert(neg_pmx->pmd->last_check)` + the :407 `neg_pmx->pmd
/// ->last_check + get_instance_id()` seat legs: the row keeps ONE slot
/// per pmd (the C per-instance array face folds to the current-instance
/// seat, cited carrier law), the ts legs arrive via the 19b DotTimeVal
/// law (:410-:411).
fn fp_pmd_last_check_bump(pmx: &RcPmx, ts: DotTimeVal, run_num: u16, cnum: u64, rebuild: u32) {
    let key = Rc::as_ptr(pmx).addr(); // the 19b :831 ptr-identity token law
    FP_PMD_LAST_CHECK.with(|m| {
        let mut m = m.borrow_mut(); // the map borrow lives across the entry legs (the temporary-drop fix)
        let row = m.entry(key).or_insert_with(|| {
            // :405 `assert(neg_pmx->pmd->last_check)` answers STRUCTUR-
            // ALLY in Rust: the entry slot IS the seat (a missing seat
            // is unrepresentable), cited never-re-armed. default() = the
            // calloc face.
            FpPmdLastCheck::default()
        }); // :405/:407 the seat-presence + slot-select legs (row carrier slot)
        row.ts = ts;          // :410 `last_check->ts.tv_sec/tv_usec`
        row.run_num = run_num; // :412
        row.context_num = cnum; // :413
        row.rebuild_flag = rebuild; // :414
    });
}
/// the twin's pmd-last-check read face (the parity driver verifies the
/// :402-:415 neg-list writes).
pub fn fp_pmd_last_check_snapshot(pmx: &RcPmx) -> Option<FpPmdLastCheck> {
    FP_PMD_LAST_CHECK.with(|m| m.borrow().get(&Rc::as_ptr(pmx).addr()).copied())
}

//-------------------------------------------------------------------------
// MpseStash (:689-:803) — the match-defer queue between the offload
// thread and the packet thread (the :709 "this is done in the offload
// thread" / :712 "this is done in the packet thread" comments kept). The
// MatchData void* legs land as typed tokens: user = the PMX handle (the
// engine's match-state user ptr, (D12) fold); tree = the 19b u64 root-
// token law; list = the neg-list rail Option (the :402 neg-list walk);
// index = i. (D13): the C push carries `void* context` (:710 — the back-
// ref for the :757 process re-entry); the Rust handles arrive as call
// params instead, the context_num READ leg (:413) arrives as `cnum`.
//-------------------------------------------------------------------------

/// :692-:698 `struct MatchData { void* user; void* tree; void* list;
/// int index; }` — the push-site store order (:760 user, tree, list,
/// index) kept.
#[derive(Debug)]
pub struct StashMatchData {
    pub user: Option<RcPmx>,      // :694 (the PMX* from the match state)
    pub tree: Option<u64>,        // :695 (the detection-option-tree root token, the 19b u64 law)
    pub list: Option<NcRail>,     // :696 (`void* list` — the NCListNode rail; the C next-chain rides the Vec order, the 19c NcRail deviation cite)
    pub index: i32,               // :697
}

/// :700 `using MatchStore = std::vector<MatchData>` — the Vec twin.
pub type MatchStore = Vec<StashMatchData>;

/// :689-:728 `class MpseStash` — the ctor pair legs (:703-:707) + the
/// :719-:720 banner kept ("balance insertion vs search cache"; qmax =
/// 128, an intrinsic const) + the NSDMI seats (:722 `inserts = 0`; the
/// max/dedup ctor stores :723-:724; the queue/defer rails :726-:727).
#[derive(Debug)]
pub struct MpseStash {
    inserts: usize,    // :722
    max: u32,          // :723 (the ctor :705 `max = fp.get_queue_limit()`)
    dup: bool,         // :724 (the ctor :706 `dedup = fp.deduplicate()`)
    queue: MatchStore, // :726
    defer: MatchStore, // :727
}

impl MpseStash {
    const QMAX: usize = 128; // :720 `static constexpr unsigned qmax = 128;`

    /// :703-:707 the ctor over the config face (the fp-config.h get-ter-
    /// twins REUSE above).
    pub fn new(fp: &FpConfigFace) -> MpseStash {
        MpseStash {
            inserts: 0,                    // :722 NSDMI face
            max: fp.get_queue_limit(),     // :705
            dup: fp.deduplicate(),         // :706
            queue: Vec::new(),
            defer: Vec::new(),
        }
    }

    /// :730-:766 the push leg (offload-thread side, :709 comment ride).
    /// The checker face :732-:733 (`!root or root->otn->checks_flowbits()`
    /// — the C derefs root->otn unconditionally; the crash arm folds onto
    /// the debug face: the bud-otn token presence answers it), the store
    /// select :734, the REVERSE dedup scan :736-:746 (rbegin..rend order
    /// kept), the `max and inserts == max` overrun :748-:752, the qmax
    /// flush gate :754-:758 (Profile RAII pair + the :757 re-entry into
    /// the queue store — the landed ThreadState is-packet-thread face-
    /// SHAPE REUSE cite main-thread.rs :69 lands on the row seat), the
    /// :760 push_back (user, tree, list, index order kept, NOT the param
    /// order), the :762-:763 uinserts/inserts bumps land EXACTLY.
    pub fn push(
        &mut self,
        rt: &mut FpRuntime,
        p: &FpPacketHandle,
        cnum: u64, // the :413-read context_num leg arriving per (D13) (the C :710 back-ref fold, cite)
        md: StashMatchData, // the user/tree/index/list tail bundled (the :730 push signature's void* legs, store-order cited)
    ) -> bool {
        let tree = md.tree; // the :730 `void* tree` leg read-back (the bundle fold cite)
        // :733 the checker face
        let checker = match &tree {
            None => true,
            Some(tok) => match dot_root_get(*tok) {
                Some(root) => {
                    let bits = root.bud.otn.as_ref().map(|o| o.borrow().checks_flowbits());
                    debug_assert!(bits.is_some(), ":733 the C nulls on a root whose bud carries no otn");
                    bits.unwrap_or(false)
                }
                None => true, // the token-less face (the C crash arm folded, cited)
            },
        };
        // :734 `MatchStore& store = checker ? defer : queue;` (the 0 =
        //   queue / 1 = defer store selector re-rides the private pro-
        //   cess twin)
        let store = if checker { 1 } else { 0 };

        // :736-:746 the dedup reverse scan (`tree == (*it).tree`, :740)
        if self.dup {
            let dup = {
                let s = if store == 0 { &self.queue } else { &self.defer };
                s.iter().rev().any(|it| it.tree == tree) // :738 rbegin..rend, :740
            };
            if dup {
                self.inserts += 1; // :742
                return true;       // :743
            }
        }

        // :748-:752 the overrun face
        if self.max != 0 && self.inserts == self.max as usize {
            pmqs_bump(3, 1); // :750 tot-inq-overruns++ (the modules.rs :1321 REUSE record)
            return false;    // :751
        }

        // :754-:758 the qmax flush gate (`!checker and qmax == queue.size()
        //   and is-packet-thread()`): the :756 Profile(rule-perf-stats)
        //   RAII = the explicit enter/exit PAIR (D2), the :757 process
        //   re-entry into the queue store (0).
        if !checker
            && Self::QMAX == self.queue.len()
            && FP_IS_PACKET_THREAD.with(|t| t.get()) // :754 is-packet-thread() (thread.h home cite, row seat fold)
        {
            fp_profile_enter(1);                                     // :756 ctor face
            self.process_store(rt, p, cnum, 0);                      // :757
            fp_profile_exit(1);                                      // :756 dtor face (scope :755-:758, D2)
        }

        // :760 `store.push_back({ user, tree, list, index });` — the
        // bundled md lands as-is (the four store legs verified at the
        // record's record-def cite, :692-:698)
        if store == 0 { self.queue.push(md) } else { self.defer.push(md) }

        pmqs_bump(4, 1);     // :762 tot-inq-uinserts++
        self.inserts += 1;   // :763
        true                 // :765
    }

    /// :768-:786 the packet-thread drain (`void Mpse-Stash::process
    /// (Ips-Context* context)`): the zero-insert guard :770-:776 (the
    /// :772-:774 debug leg rides the SHIPPED-OFF empty arm — DEBUG_MSGS
    /// defaults OFF, cmake create-options :47 cite, the 19b empty-arm
    /// precedent), the queue+defer drain pair :778-:779, the max-inq up-
    /// date :781-:782, the inserts flush :784-:785 land EXACTLY.
    pub fn process(&mut self, rt: &mut FpRuntime, p: &FpPacketHandle, cnum: u64) {
        if self.inserts == 0 {
            // :772-:774 debug-log "Fast pattern processing - no matches
            // found" — the shipped empty arm (the detect-trace home owns
            // the body, NEVER forked; the 19b shipped-face precedent).
            return; // :775
        }
        self.process_store(rt, p, cnum, 0); // :778
        self.process_store(rt, p, cnum, 1); // :779
        if self.inserts > pmqs_max_inq() as usize {
            pmqs_bump(0, self.inserts as PegCount); // :781-:782 `pmqs.max_inq = inserts`
        }
        pmqs_bump(2, self.inserts as PegCount); // :784 tot-inq-inserts += inserts
        self.inserts = 0;                        // :785
    }

    /// :788-:803 the per-store drain (store 0 = queue, 1 = defer — the
    /// C ref-select folded): the per-entry walk (:794-:800, the :796-:797
    /// per-entry debug leg = the SHIPPED-OFF empty arm, the :790-:792
    /// `#ifdef DEBUG_MSGS unsigned i` seat never-live cited with the
    /// "Processing pattern match #%d" string ride), the :801 tot-inq-
    /// flush += store.size() + the :802 sink pair land as the drain loop
    /// plus the bump (cited fold).
    fn process_store(&mut self, rt: &mut FpRuntime, p: &FpPacketHandle, cnum: u64, store: usize) {
        let n = if store == 0 { self.queue.len() } else { self.defer.len() };
        // the C for-loop then store.clear() (:794/:802) folds to drain()
        let drained: MatchStore = if store == 0 {
            std::mem::take(&mut self.queue)
        } else {
            std::mem::take(&mut self.defer)
        };
        pmqs_bump(1, n as PegCount); // :801 tot-inq-flush += store.size()
        for it in drained {          // :794-:800 (the :799 call leg)
            fp_rule_tree_match(rt, p, cnum, it.user, it.tree, it.index, it.list);
        }
    }
}

//-------------------------------------------------------------------------
// The per-context seat (ip-s-context.h :152-:168 legs the ip-s-context
// OWNER never landed: searches :152 / stash :153 (`Mpse-Stash* stash =
// nullptr` — None face) / otnx :154 / context_num :166 / packet_number
// :167 / active-rules :168). The C stores these ON the context object;
// the Rust row carries one caller-owned record (deviation (D1), like the
// 19b eval runtime). The conf legs stay on the FpConfSeat carrier (D8).
//-------------------------------------------------------------------------

/// ip-s-context.h :90-:91 `enum ActiveRules { NONE, NON_CONTENT, CONTENT }`
/// — the detection-engine trivial one-liner bodies (detection-engine.cc
/// :412-:422, WALKED verbatim above) land DIRECTLY at the row twins be-
/// low — cited trivial-body walk, NOT slotted behind a seam (the bodies
/// ARE the face).
const ACTIVE_RULES_NONE: u8 = 0;      // :90 (the :91 CONTENT pin rides the
                                      // earlier block above — ONE pin)

/// :168 `ActiveRules active_rules = NONE;` + the four Detection-Engine
/// twins (bodies cited inline):
///   enable-content (detection-engine.cc :412-:413 `{ p->context->active_-
///   rules = Ips-Context::CONTENT; }` — the :1172 leg),
///   content-enabled (:415-:416 `{ return p->context->active_rules == Ips-
///   Context::CONTENT; }` — the :958 leg),
///   get-detects (:418-:419 — the :1169 leg), set-detects (:421-:422 — the
///   :1186/:1397-era legs).
pub fn fp_enable_content(c: &mut FpContextSeat) {
    c.active_rules = ACTIVE_RULES_CONTENT; // detection-engine.cc :413 (cc :1172)
}
pub fn fp_content_enabled(c: &FpContextSeat) -> bool {
    c.active_rules == ACTIVE_RULES_CONTENT // detection-engine.cc :416 (cc :958)
}
pub fn fp_get_detects(c: &FpContextSeat) -> u8 {
    c.active_rules // detection-engine.cc :419 (cc :1169)
}
pub fn fp_set_detects(c: &mut FpContextSeat, ar: u8) {
    c.active_rules = ar; // detection-engine.cc :422 (cc :1186/:1377-:1378/:1397)
}

/// the row context seat (the ip-s-context.h legs enumerated above).
#[derive(Debug)]
pub struct FpContextSeat {
    pub stash: Option<MpseStash>,           // :153 (None = the `nullptr` NSDMI face; the :808 new-store / :816 delete faces at fp_set/fp_clear_context)
    pub otnx: Option<Rc<RefCell<OtnxMatchData>>>, // :154 (:809-:810 store; None = the :817-:818 freed face). P2k WALL A': re-owned as Rc<RefCell<_>> so the thread-local OTNX_SEAT and FpContextSeat SHARE one live OtnxMatchData (ground p->context->otnx is one pointer two walkers)
    pub context_num: u64,                   // :166 (:811 store + the :413 read leg)
    pub packet_number: u64,                 // :167 (rides the COMPILED-OUT debug legs' args ONLY — cited-never-invoke, the DEBUG_MSGS-OFF law)
    pub active_rules: u8,                   // :168 (NSDMI NONE :90; the detection-engine twins above)
    pub searches: FpSearchesFace,           // :152 `Mpse-Batch searches {}`
}

impl Default for FpContextSeat {
    /// the ip-s-context NSDMI zero face (:152-:168 walked order).
    fn default() -> FpContextSeat {
        FpContextSeat {
            stash: None,            // :153
            otnx: None,             // :154
            context_num: 0,         // :166
            packet_number: 0,       // :167
            active_rules: ACTIVE_RULES_NONE, // :168 -> :90
            searches: FpSearchesFace::default(), // :152
        }
    }
}

/// h :95 `void fp-set-context(snort::Ips-Context&)` (cc :805-:812): the
/// stash new-store :808 (over the fast-pattern-config face, D8/D4), the
/// otnx calloc :809 + the matchInfo calloc(MAX_NUM_RULE_TYPES, ...) :810
/// (the h :57 pin — the row Vec lands EXACTLY MAX_NUM_RULE_TYPES rows),
/// the context_num zero store :811 land verbatim.
pub fn fp_set_context(c: &mut FpContextSeat) {
    let conf = fp_conf(); // :807 `const Fast-Pattern-Config* fp = c->conf->fast_pattern_config` (the conf-slot carrier cite, D8)
    c.stash = Some(MpseStash::new(&conf.fpcfg)); // :808 (`new Mpse-Stash(*fp)`)
    c.otnx = Some(Rc::new(RefCell::new(OtnxMatchData {     // :809-:810 the calloc pair (zero face -> the Default rows)
        match_info: vec![MatchInfo::default(); MAX_NUM_RULE_TYPES], // :810 EXACTLY 16 rows (the h :57 law)
        have_match: false,
    })));
    fp_otnx_install(&c.otnx); // P2k WALL A': publish the live otnx to the thread-local seat the leaf emit call site resolves (ground p->context->otnx is one pointer the packet-thread legs reach; the FP_SEAT precedent)
    c.context_num = 0; // :811
}

/// h :96 `void fp-clear-context(const snort::Ips-Context&)` (cc :814-:819):
/// the stash delete :816 + the matchInfo/otnx free pair :817-:818 land as
/// the drop-to-None faces (Rust ownership drops the rows).
pub fn fp_clear_context(c: &mut FpContextSeat) {
    c.stash = None; // :816 `delete c->stash`
    c.otnx = None;  // :817-:818 `snort-free(c->otnx->matchInfo); snort-free(c->otnx)`
    fp_otnx_install(&None); // P2k WALL A': clear the thread-local seat with the context (ground frees otnx with the Ips-Context)
}

/// :121-:127 `static inline void init-match-info(const Ips-Context* c)`
/// — per num_rule_types zero the iMatchCount seats (the row twin keeps
/// the grow Vec in lock-step: clear BOTH) + the have_match face :126.
fn fp_init_match_info(c: &mut FpContextSeat) {
    if let Some(omd) = c.otnx.as_mut() {
            let nt = fp_conf().num_rule_types; // :123 `c->conf->num_rule_types` (landed sc :356 shape REUSE, conf-slot carrier cite)
            let mut ob = omd.borrow_mut();
            for mi in ob.match_info.iter_mut().take(nt) {
                mi.i_match_count = 0; // :124
                mi.match_array.clear(); // (D11) lock-step face
            }
            ob.have_match = false; // :126
    } // the C nulls on a context without otnx (:123-:126 crash arm folded, cited)
}

/// :367-:386 `static void detection-option-tree-evaluate(root, eval_da-
/// ta&)` — the rule-latency RAII pair (:372 ctor / :372-scope dtor land
/// EXPLICIT, D2), the :374 suspended early-return, the fresh `Cursor c
/// (eval_data.p)` (:377 — walked NEVER-read downstream by the 19b twin;
/// keep as the 19b DotCursor default face, pinned), the Starting-tree-
/// eval debug leg = the SHIPPED-OFF empty arm (:379, the detect-trace
/// home cite + DEBUG_MSGS-OFF cmake law), the :381-:384 child loop over
/// the LANDED detection-option-node-evaluate (19b :2093 REUSE), the :385
/// clear-trace-cursor-info shipped-empty arm (detect-trace home, NEVER
/// forked — the 19b shipped-face precedent).
fn fp_dot_tree_evaluate(root: &DotRoot, eval_data: &mut DetectionOptionEvalData, rt: &mut FpRuntime) {
    debug_assert!(!root.children_is_stub(), ":370 assert(root)");
    (rt.rule_latency_push)(0); // :372 `Rule-Latency::Context rule_latency_ctx(*root, eval_data.p)` (the root-token arg folds, cited; latency home)
    if (rt.rule_latency_suspended)() {
        (rt.rule_latency_pop)(); // the C dtor face lands on EVERY exit (D2 — the :375 early return still pops :44 dtor)
        return;                  // :375
    }
    let c = DotCursor::default(); // :377 (the 19b wrap; NEVER read downstream — walked 19b law)
    // :379 debug-log "Starting tree eval\n" — shipped empty (detect-trace home)
    for i in 0..root.bud.num_children { // :381 `for (int i = 0; i < root->num_children; ++i)`
        detection_option_node_evaluate(root.bud.children[i as usize], eval_data, &c, &mut rt.dot_rt); // :383 (REUSE the landed 19b spine)
    }
    (rt.rule_latency_pop)(); // :372 dtor face (scope exit, D2)
    // :385 clear-trace-cursor-info() — the shipped empty arm (detect-trace home cite)
}

/// the DotRoot-shape helper: the 19b DotRoot carries no stub flag — the
/// :370 assert folds onto the bud presence face. (Local face; the home
/// NEVER edited, D4.)
pub trait DotRootAssert { fn children_is_stub(&self) -> bool; }
impl DotRootAssert for DotRoot {
    fn children_is_stub(&self) -> bool { false } // the landed record is always the asserted face
}

/// :821-:828 `static int rule-tree-queue(user, tree, index, context,
/// list)` — `stash = ((Ips-Context*)context)->stash` (the row seat; the
/// :808 store ensures presence) + the :825 push fold (D13: the handles
/// thread the params) + the overrun 1/0 pair. THE mf identity installed
/// at :1264/:1373 (`searches.mf = rule-tree-queue`).
pub fn fp_rule_tree_queue(
    rt: &mut FpRuntime,
    ctx: &mut FpContextSeat,
    p: &FpPacketHandle,
    cnum: u64,
    md: StashMatchData, // the C user/tree/index/list tail BUNDLED = the :692-:698 Match-Data record (arg-order fold cite; the 8/7 wall answers the record, NOT a clamp)
) -> i32 {
    // :824 (`Mpse-Stash* stash = ((Ips-Context*)context)->stash`) — the
    // stash lives OUTSIDE the ctx borrow ONLY at the take-sites; here the
    // field-borrow is fine because push never re-enters ctx (D13 fold).
    let stash = match ctx.stash.as_mut() {
        Some(s) => s,
        None => return 1, // :824-era null face (the C null-derefs; folded cited)
    };
    if !stash.push(rt, p, cnum, md) { // :825
        return 1; // :826
    }
    0 // :827
}

//-------------------------------------------------------------------------
// The tracer/stats-free log & action ladders :109-:345 (the trace seats
// landed in part-B; here: the fp-other/fpLog-event ladder, the fp-add-
// match cap ladder + the h :93 twin, the fp-eval-rtn/option twins, the
// detect-trace shipped-empty faces and the session-alert pair).
//-------------------------------------------------------------------------

/// detect-trace.h :55-:57 (`print-pkt-info(p, const char*)` / `print-
/// pattern(pmd, p)` / `dump-buffer(buff, len, p)`) — the SHIPPED build
/// arms: at the walked face the detect-trace SINK is inactive so each
/// body's guard answers false and NOTHING prints (the 19c ledger-armed
/// shipped-empty PRECEDENT, re-riden; the bodies at detect-trace :59-
/// :89-era belong to the trace home, NEVER forked). ONE local fn per de-
/// clared face, cited; the arg legs keep the C shape.
fn fp_print_pkt_info(_p: &FpPacketHandle, _task: &str) {} // detect-trace.cc :59 shipped-empty (the :1267/:1296/:1382/:1390 call legs)
fn fp_print_pattern(_pmd: Option<&FpPatternFace>) {}      // detect-trace.cc :89 shipped-empty (the :394 call leg; the pmd seat = the 19c FpPatternFace REUSE)
fn fp_dump_buffer(_buf: &[u8]) {}                          // detect-trace.cc-era dump (the :848 call leg)

/// :131-:165 `static inline void fp-Log-Other(p, otn, action, selector)`
/// (the :129 banner kept: "called by fp-Log-Event(), which does the fil-
/// tering etc. this handles the non-rule-actions (responses)") — the
/// event-trace pair :134-:135, the tracer gates :137-:153 (the pre-ren-
/// dered strings ride the rt seats; the :148-:152 tr-context snprintf
/// append leg lands on part-B's clamp face), the :156 otn-trigger-acts
/// leg, the :158-:164 get-action / null-return / get-active-action + Ac-
/// tive::queue two-step fold (D6) land verbatim.
pub fn fp_log_other(
    rt: &mut FpRuntime,
    p: &FpPacketHandle,
    otn: &OtnHandle,
    action: ActionType,
    selector: ActionSelector,
) {
    if (rt.event_trace_enabled)() {
        (rt.event_trace_log)(&otn.borrow(), action); // :135 (the event-trace home cite)
    }

    if (rt.tracer_active)() { // :137 `[p]-[a]-c-k-e-t]-t-r-a-c-e-r is-active` (HARD-ARMED holder, seat only)
        let act = (rt.get_action_string)(action); // :139
        (rt.tracer_log)(format!(
            "Event: {}:{}:{}, Action {}\n", // :140-:142 the format string kept
            otn.borrow().sigInfo.gid,
            otn.borrow().sigInfo.sid,
            otn.borrow().sigInfo.rev,
            act
        ));
    }

    if (rt.tracer_daq_active)() { // :145 the daq-activated gate
        let act = (rt.get_action_string)(action); // :147
        let b = otn.borrow();
        // :148-:152 the staged append (the snprintf capacity-clamp face =
        // part-B's clamped-append seat, cited): "gid:%u, sid:%u, rev:%u,
        // action:%s, msg:%s\n"
        fp_tr_append(&format!(
            "gid:{}, sid:{}, rev:{}, action:{}, msg:{}\n",
            b.sigInfo.gid, b.sigInfo.sid, b.sigInfo.rev, act, b.sigInfo.message
        ));
    }

    // :155 the banner: "rule option actions are queued here (eg replace)"
    (rt.otn_trigger_actions)(&otn.borrow_mut(), &mut *p.borrow_mut()); // :156 (the trigger-action fold legs, cited)

    if (rt.act_exec)(&otn.borrow(), action, selector) {
        return; // :159-:160 the get-action null arm (D6: the act + get-active-action + queue two-step folds onto the exec seat — cited)
    }
    // :162-:164 the active-action queue leg: the C's two-step folds into
    // the response seat (the active.rs :2216 queue SEAM REUSE cite)
    (rt.queue_response_action)(&otn.borrow(), action, selector);
}

/// h :52 `int fp-Log-Event(const Opt-TreeNode*, snort::Packet*, int
/// rate-action = -1)` (cc :173-:278): the stream-module stateless pair
/// :176-:179, the rate-filter ladder :182-:186 (the override >= max-
/// types face + the -= bump), the :188-:189 internal-event no-op (the
/// landed event-is-internal REUSE, rules.rs :30), the :194-:203 unrate-
/// tested get-rtn-from-otn / enabled / action / selector face, the :205-
/// :223 event-filter ladder (the valid-ip-api get-src/get-dst pair vs the
/// :217-:222 Sf-Ip cleared pair — the landed sf-ip clear REUSE), the :225-
/// :250 filtered-action ladder (the act exec + :238-:246 the active-drop
/// suppress-writer if/elif/else ladder on the flow bitfaces + the fp-Log-
/// Other + :248 pc event-limit + return 1), the :252-:263 pass-rule gate
/// (the landed get-eval-index REUSE + the "pass" type seat), the :265-
/// :277 logged-event ladder (the otn-state alerts bump = the LANDED dot-
/// otn-state-slot REUSE :815, the next-seq seat, the act exec, the Set-
/// Tags seat, the fp-Log-Other ride, the return 0 face) land VERBATIM.
pub fn fp_log_event(rt: &mut FpRuntime, otn: &OtnHandle, p: &FpPacketHandle, rate_action: i32) -> i32 {
    // :175-:179 the stream-module face (h :52 twin: `if (otn->stateless())
    //   p->packet_flags |= PKT_STATELESS; else &= ~PKT_STATELESS`)
    {
        let st = otn.borrow().stateless();
        let mut pv = p.borrow_mut();
        let f = pv.packet_flags();
        pv.set_packet_flags(if st { f | PKT_STATELESS } else { f & !PKT_STATELESS });
    }

    // :181-:186 "rate filtering tests (impacts action)"
    let action_rate0 = if rate_action >= 0 {
        rate_action // :182 the passed-action face
    } else {
        (rt.rate_filter_test)(&otn.borrow(), &*p.borrow()) // :182 the rate-filter seam (home cited)
    };
    let mut action_rate = action_rate0;
    let action_override = action_rate >= (rt.get_max_types)() as i32; // :183
    if action_override {
        action_rate -= (rt.get_max_types)() as i32; // :186
    }

    // :188-:189 "internal events are no-ops" (the GID_SESSION-era home REUSE)
    if action_rate < 0 && event_is_internal(otn.borrow().sigInfo.gid) {
        return 1;
    }

    let mut action = action_rate; // :191
    let mut action_selector: ActionSelector = 0; // :192 (`Ips-Policy::ActionSelector action_selector = 0`)

    if action_rate < 0 {
        // :196 `const Rule-TreeNode* rtn = get-Rtn-From-Otn(otn)` — the
        // one-arg C face = the landed 2-arg twin over the policy-id seat
        // (treenodes.rs :426 REUSE, the 19b ips-policy-id note law)
        let rtn = get_rtn_from_otn(otn, (rt.dot_rt.ips_policy_id)());
        if rtn.as_ref().map(|r| !r.borrow().enabled()).unwrap_or(true) {
            return 0; // :198-:199 "not enabled in the policy"
        }
        let r = rtn.unwrap();
        action = r.borrow().action as i32;              // :201
        action_selector = r.borrow().action_selector;   // :202
    }

    // :205-:223 "event filtering tests (impacts logging)"
    let event_filter;
    {
        let pv = p.borrow();
        let api = pv.ip_api();
        if fp_ip_api_valid(&api) { // :208 `p->ptrs.ip_api.is-valid()`
            let sip = api.get_src().expect(":212 the valid-face src");
            let dip = api.get_dst().expect(":212 the valid-face dst");
            let ts = pv.pkth_ts();
            let pid = (rt.network_policy_id)(); // :213 the network-policy id seat
            event_filter = (rt.sfthreshold_test)(&FpThreshArgs {
                gid: otn.borrow().sigInfo.gid,
                sid: otn.borrow().sigInfo.sid,
                sip,
                dip,
                ts_sec: ts.tv_sec,
                policy_id: pid,
            }); // :210-:213
        } else {
            let mut cleared = SfIp::default(); // :217-:218 `Sf-Ip cleared; cleared.clear()` (the landed clear face REUSE sf-ip :306)
            cleared.clear();
            let ts = pv.pkth_ts();
            let pid = (rt.network_policy_id)();
            event_filter = (rt.sfthreshold_test)(&FpThreshArgs {
                gid: otn.borrow().sigInfo.gid,
                sid: otn.borrow().sigInfo.sid,
                sip: &cleared,
                dip: &cleared,
                ts_sec: ts.tv_sec,
                policy_id: pid,
            }); // :220-:222
        }
    }

    if event_filter < 0 || (event_filter > 0 && !action_override) {
        // :227-:230 "If InlineMode is on, then we still want to drop
        // packets that are drop rules. We just don't want to see the
        // alert."
        if (rt.act_exec)(&otn.borrow(), action as ActionType, action_selector) {
            return 1; // :232-:233 the get-action null arm
        }                                                  // :235-:236 the Act-Info + exec legs (D6 fold, cited)

        // :238-:246 the active-drop suppression ladder (the ACTIVE home's
        // get-action >= ACT-DROP face lands on the view seat; the flow
        // bitfaces ride the suppress-face kinds 0/1/2, the C if/elif/else
        // order kept)
        {
            // the gate legs read the CONSTANT p face (:238 derefs const);
            // the writer leg mutates the flow bitfaces — the Ref/RefMut
            // split rides two borrows (same walk, (D1) handle law)
            let kind = {
                let pv = p.borrow();
                if pv.active_action_ge_drop() && pv.has_flow() {
                    if pv.can_partial_block_session() {
                        Some(0) // :241 ip-p-block-event-suppressed
                    } else if pv.packet_would_be_dropped() {
                        Some(1) // :243 ip-w-block-event-suppressed
                    } else {
                        Some(2) // :245 ip-block-event-suppressed
                    }
                } else {
                    None // :238 the gate-false arm (the C && chain kept)
                }
            };
            if let Some(k) = kind {
                p.borrow_mut().suppress_flow_event(k); // :241/:243/:245 the flow-bit writers
            }
        }

        fp_log_other(rt, p, otn, action as ActionType, action_selector); // :247
        pc_bump(PcLeg::EventLimit); // :248 `pc.event_limit++`
        return 1; // :249
    }

    /* :252-:255 the banner kept: "If this packet has been passed based on
     * detection rules, check the builtin events (they have been added to
     * Event queue already). If its order is lower than 'pass', it should
     * have been passed. This is consistent with other detection rules" */
    let sc = SnortConfig::get_conf(); // :256 (the landed conf-slot REUSE, D8)

    if p.borrow().packet_flags() & PKT_PASS_RULE != 0
        && sc
            .as_ref()
            .map(|c| c.borrow().get_eval_index(action as ActionType)) // :259 (the landed :2799 REUSE)
            .unwrap_or(0)
            > sc
                .as_ref()
                .map(|c| c.borrow().get_eval_index((rt.get_pass_type)())) // :259 the "pass" type seat
                .unwrap_or(0)
    {
        fp_log_other(rt, p, otn, action as ActionType, action_selector); // :261
        return 1; // :262
    }

    // :265 `otn->state[get_instance_id()].alerts++` — the landed 19b slot
    // face REUSE (detection-options :815; the key = the handle-token law)
    dot_otn_state_slot(dot_otn_key_of(otn), dot_get_instance_id() as usize, |st| {
        st.alerts += 1
    });
    let eseq = fp_next_event_seq(); // :266 (`Event::get_next_seq-num()`, the row ++ seat, cited)

    if (rt.act_exec)(&otn.borrow(), action as ActionType, action_selector) {
        return 1; // :268-:269 the get-action null arm
    }                                  // :271-:273 the Act-Info ctor + exec legs (D6 fold)
    (rt.set_tags)(&otn.borrow(), eseq);          // :274 (`Set-Tags(p, otn, eseq)`, the tag home cite)
    fp_log_other(rt, p, otn, action as ActionType, action_selector); // :275
    0                                  // :277
}

/// the landed 19b dot-otn-key is PRIVATE (:830, Rc-identity face): the
/// row re-derives the SAME token law locally (the law cite ONCE, the
/// home's fn NEVER importable — a private-home gap, cited).
fn dot_otn_key_of(otn: &OtnHandle) -> u64 {
    Rc::as_ptr(otn).addr() as u64 // detection-options.rs :831 law REUSE (the private-face gap, cited)
}

/// :304-:345 `int fp-Add-Match(Otnx-Match-Data* omd, const Opt-Tree-
/// Node* otn)` — THE h :93 face. The :306 get-rtn / :307-:308 null = 2
/// face, the :310 eval-index chain (listhead -> rule-list-node -> eval-
/// index, the landed treenodes rails REUSE), the :312 conf read, the
/// :314-:319 bounds + pc match-limit face, the :326-:331 the two caps
/// (`>= get-max-queue-events() || >= MAX-EVENT-MATCH`) + pc bump, the
/// :333-:338 "don't store the same otn again" scan (the C ptr-compare =
/// Rc-identity), the :340-:343 push-at-count + have-match land VERBATIM
/// (the return-code banner :299-:301 kept: 2 = not-enabled, 1 = max hit,
/// 0 = success).
pub fn fp_add_match(omd: &mut OtnxMatchData, otn: &OtnHandle) -> i32 {
    let rtn = match get_rtn_from_otn(otn, 0) {
        // :306 the one-arg face at THIS site reads the CURRENT policy id;
        // the twin threads it — the caller-side policy leg cited (the C
        // get-Rtn-From-Otn(otn) one-arg = policy_id = get-ips-policy()-
        // >policy-id; the 19b one-arg law REUSE, default 0)
        Some(r) => r,
        None => return 2, // :307-:308
    };
    // :310 `unsigned evalIndex = rtn->listhead->ruleListNode->evalIndex`
    let eval_index = match rtn.borrow().listhead.as_ref() {
        Some(lh) => match lh.borrow().rule_list_node.borrow().as_ref() {
            Some(rln) => rln.borrow().eval_index as usize,
            None => return 2, // the C null-chains crash; folded cited (h :52 doc says 2 = "no longer enabled"; the null-chain arm shares the early-out code)
        },
        None => return 2,
    };

    let sc = SnortConfig::get_conf(); // :312 `const Snort-Config* sc = Snort-Config::get-conf()` (the conf-slot REUSE)
    let num_rule_types = sc.as_ref().map(|c| c.borrow().num_rule_types as usize).unwrap_or(0); // :315's `sc->num_rule_types` (the landed :496 shape REUSE)

    // :314-:319 "bounds check index"
    if eval_index >= num_rule_types {
        pc_bump(PcLeg::MatchLimit); // :317 `pc.match_limit++`
        return 1;
    }
    let mi = &mut omd.match_info[eval_index]; // :320 `MatchInfo* pmi = &omd->matchInfo[evalIndex]`

    // :322-:331 "If we hit the max number of unique events for any rule
    // type alert, log or pass, then we don't add it to the list."
    if mi.i_match_count >= fp_conf().fpcfg.get_max_queue_events() || mi.i_match_count >= MAX_EVENT_MATCH as u32 {
        pc_bump(PcLeg::MatchLimit); // :329
        return 1;
    }

    // :333 "don't store the same otn again" (the C ptr-equality = the Rc-
    // identity face, the 19b handle-token law)
    for stored in mi.match_array.iter() {
        if Rc::ptr_eq(stored, otn) {
            return 0; // :336-:337
        }
    }

    // :340-:343 "add the event to the appropriate list" (the C index-write
    // `MatchArray[iMatchCount] = otn; iMatchCount++` rides the (D11) grow
    // Vec push in lock-step)
    mi.match_array.push(otn.clone());
    mi.i_match_count += 1;
    omd.have_match = true; // :343
    0
}

/// h :53 `bool fp-eval-rtn(Rule-TreeNode*, snort::Packet*, int check-
/// ports)` (cc :347-:359): the :349-:350 null/disabled false face, the
/// :352-:353 user-mode port-force, the :355 head-chain call. THE head-
/// chain dispatch HOME landed at rtn-checks (the call-head/eval-rule lad-
/// der :398-:428 over the PacketLite) — the landed twin takes the LITE
/// view + the &-chain (no dyn-handle face exists there: landed-home GAP
/// (D4), pinned ONCE): the row keeps the h-face guard pair + the chain-
/// call cite to the landed :421 body over the view's lite mirror.
pub fn fp_eval_rtn(rt: &mut FpRuntime, rtn: Option<&RtnHandle>, p: &FpPacketHandle, check_ports: i32) -> bool {
    let _ = rt;
    let r = match rtn {
        Some(r) => r,
        None => return false, // :349 `!rtn`
    };
    if !r.borrow().enabled() {
        return false; // :349-:350
    }
    let mut cp = check_ports;
    if r.borrow().user_mode() {
        cp = 1; // :352-353 `if (rtn->user_mode()) check_ports = 1;`
    }
    // :355 `if ( !rtn->rule_func->Rule-Head-Func(p, rtn, rtn->rule_func,
    //   check-ports)) return false;` — THE head rails live at rtn-checks
    //   (call-head :398 / eval-rule :421, the PacketLite view): the row
    //   threads the view's lite mirror through the landed chain. The
    //   landed home takes &PacketLite + the chain slice; a dyn-view ver-
    //   sion never landed — cited GAP, the eval-rule body drives here.
    if fp_rule_head_via_view(r, p, cp) == 0 {
        return false; // :356
    }
    true // :358
}

/// the :355 head-chain ride over the LANDED rtn-checks chain (the eval-
/// rule body, rtn-checks :421-428, REUSE cite): the row view's lite mi-
/// rror face (the landing-home GAP (D4) carrier — the view answers the
/// PacketLite mirror the landed chain needs).
fn fp_rule_head_via_view(rtn: &RtnHandle, p: &FpPacketHandle, check_ports: i32) -> i32 {
    let lite = p.borrow().pkt_lite_mirror(); // the view's PacketLite mirror face (D4 carrier cite; the landed chain's arg, rtn-checks :77-82)
    crate::detection::rtn_checks::eval_rule(&lite, &rtn.borrow(), check_ports) // :355 (the landed :421 body)
}

/// h :54 `int fp-eval-option(void*, Cursor&, snort::Packet*)` (cc :361-
/// :365): :363 `Ips-Option* opt = (Ips-Option*)v;` + :364 `return opt->
/// eval(c, p);` — the virtual option-body home is the 19b Eval-Func law
/// (detection-options :385: the option body installs at the fn slot; the
/// landed Ips-Option base carries NO eval virtual — ips-options row owns
/// the bodies, cited): the row twin lands the h triple with the v slot
/// as the Eval-Func (the cast-leg face).
pub fn fp_eval_option(v: EvalFunc, c: &mut DotCursor, p: &DotPacketHandle) -> i32 {
    v(&DotOptionDataLeg::Null, c, p) // :364 (the option_data leg = the v-slot identity face; the Null face cites the cast)
}

//-------------------------------------------------------------------------
// THE dispatch spine :388-:1399 — rule-tree-match, the comparator pair,
// the final-select pair, MpseStash/process_store, the context set/clear,
// the batch/fp-search ladders, the eval ladders, the protocol headers,
// the packet entry trio and the service-group leg.
//-------------------------------------------------------------------------

/// :388-:472 `static void rule-tree-match(context, user, tree, index,
/// neg-list)` — THE engine match-fn twin (the MF identity installed at
/// :1264/:1373 via fp-rule-tree-queue): the :391 PMX cast + :392 pkt
/// seat, the :394 print-pattern shipped-empty leg, the :396-:399 NOTE
/// kept ("The otn will be the first one in the match state ..."), the
/// :401-:415 neg-list walk (the "Set flag for not contents so they aren't
/// evaluated" banner + :405 assert + the pmd-last-check five legs on the
/// row side table, D4), the :417-:418 null-tree early-out, the :420-:423
/// root-token resolve + eval triple (the :421 `eval_data(pkt, root->otn,
/// pmx->pmd)` = the landed 19b with-p twin REUSE with the pmd ptr-token)
/// plus the tree-eval ride, the :425-:431 qualified/non-qualified + flowbit-
/// failed ladder, the :434-:471 inner-IP recursion (the PKT_IP_RULE ladder,
/// the tmp-api != compare, the :449-:451 "clear so we don't keep recur-
/// sing" flag flip, the do-while :453-:462, the :464-:469 restore) over
/// the view rebase faces (D12/ledger (ix)).
pub fn fp_rule_tree_match(
    rt: &mut FpRuntime,
    p: &FpPacketHandle,
    cnum: u64, // :413 the read-only context-num leg, threaded per (D13)
    user: Option<RcPmx>,
    tree: Option<u64>,
    index: i32,
    neg_list: Option<NcRail>,
) {
    let _ = index; // the C param is NEVER read after the :399 NOTE (cited census)
    let pmx = match &user {
        Some(m) => m.clone(),
        None => return, // :391 C null-cast arm (the C stores a LIVE pmx; folded cited)
    };
    fp_print_pattern(Some(&pmx.borrow().pmd.borrow())); // :394 (the detect-trace home shipped-empty face)

    // :401 "Set flag for not contents so they aren't evaluated" —
    //   the NCListNode chain (the landed 19c RcNc/Nc-Rail Vec-order face
    //   REUSE; the C head-insert stack order cites fp-create :183-:195)
    if let Some(rail) = neg_list {
        for ncl in rail {
            let neg_pmx = ncl.borrow().pmx.clone(); // :404 `PMX* neg_pmx = (PMX*)ncl->pmx`
            let (ts, run_num, rebuild) = {
                let pv = p.borrow();
                (
                    pv.pkth_ts(),                          // :410-:411 (the 19b pkth-ts law)
                    dot_get_run_num(),                     // :412 (the 19b thread home REUSE)
                    pv.packet_flags() & PKT_REBUILT_STREAM, // :414
                )
            };
            fp_pmd_last_check_bump(&neg_pmx, ts, run_num, cnum, rebuild); // :405-:414
        }
    }

    let root_tok = match tree {
        Some(t) => t,
        None => return, // :417-418 `if ( !tree ) return;`
    };
    let root = match dot_root_get(root_tok) {
        Some(r) => r, // :420 (the 19b root-token registry REUSE)
        None => return, // the token-less face (the C cast crash arm folded, cited)
    };
    let pmd_tok = Rc::as_ptr(&pmx.borrow().pmd).addr() as u64; // :421 (the 19b u64-token law, detection-options :831 shape)
    let mut eval_data = DetectionOptionEvalData::with_p(
        {
            // the (D1) upcast, cited: Rc<RefCell-(dyn Fp-Packet-View)>>
            // coerces to the 19b Dot-Packet-Handle via the trait-upcast +
            // RefCell Coerce-Unsized rails (walked-verified on the tool-
            // chain; the `as` cast cannot carry an unsizing coercion)
            let h: DotPacketHandle = p.clone();
            h
        }, // one handle serves both ladders
        root.bud.otn.clone(),          // :421 `root->otn` (the bud-otn law)
        pmd_tok,                       // :421 `pmx->pmd`
    );
    fp_dot_tree_evaluate(&root, &mut eval_data, rt); // :423 (the local :367 twin)

    if eval_data.leaf_reached != 0 {
        pmqs_bump(6, 1); // :426 qualified-events++
    } else {
        pmqs_bump(5, 1); // :428 non-qualified-events++
    }
    if eval_data.flowbit_failed != 0 {
        return; // :430-431
    }

    /* :434-435 banner: "If this is for an IP rule set, evaluate the rules
     * from the inner IP offset as well" */
    if p.borrow().packet_flags() & PKT_IP_RULE != 0 {
        let tmp_api = p.borrow().ip_api(); // :438 the value copy
        let mut curr_layer = p.borrow().num_layers() - 1; // :439

        // :441-:444 the first set-inner-ip gate + the `!=` copy compare
        if p.borrow_mut().rebase_inner_ip(&mut curr_layer) && !fp_ip_api_eq(&p.borrow().ip_api(), &tmp_api) {
            let tmp_payload = p.borrow().payload_seat(); // :446-:447 (the (D12) opaque seat)
            let mut pv = p.borrow_mut();
            // :449-:451 "clear so we don't keep recursing"
            let f0 = pv.packet_flags(); // :449 the read leg first (the C seat read-then-write)
            pv.set_packet_flags((f0 & !PKT_IP_RULE) | PKT_IP_RULE_2ND); // :450-:451
            drop(pv);
            loop {
                // :455-:456 the data/dsize assigns ride the rebase-FOLD
                // (the view face sets ip_api THEN writes data/dsize — the
                // fold cites the :444/:460 cond legs; observable order is
                // set-then-compare-then-assign then recurse = the ground
                // set-then-compare then body-assign then recurse: the as-
                // signs affect only the (data, dsize) window, never the
                // ip_api value the gate compares (layer-walk inputs), (D12))
                fp_rule_tree_match(rt, p, cnum, Some(pmx.clone()), tree, index, None); // :459 RECURSE (the C passes nullptr for neg-list — kept)
                // :461-:462 the while gate (the next set_inner + the != compare)
                let more = p.borrow_mut().rebase_inner_ip(&mut curr_layer)
                    && !fp_ip_api_eq(&p.borrow().ip_api(), &tmp_api);
                if !more {
                    break;
                }
            }
            let mut pv = p.borrow_mut();
            // :464-:466 "cleanup restore original data & dsize"
            let f1 = pv.packet_flags(); // :464 the read leg first
            pv.set_packet_flags((f1 | PKT_IP_RULE) & !PKT_IP_RULE_2ND); // :465-:466 (the C flip pair, order kept)
            pv.set_payload(tmp_payload); // :468-:469
        }
    }
}

//-------------------------------------------------------------------------
// The sort comparators (:474-:497). D9: the two :478/:491 REG_TEST tie-
// break seats are COMPILE-DIALECT faces (FALSE = the shipped build; the
// tie lines land cited-never-live, the 24g RUN_FLAG-dialect precedent —
// the parity twin flips the const at a dialect walk, never a runtime
// seat). D10: std::sort (UNSTABLE) -> sort-by (STABLE): observable ONLY
// on comparator ties — cited at both.
//-------------------------------------------------------------------------

/// the :478/:491 dialect posture (FALSE = the walked shipped build).
const REG_TEST_DIALECT: bool = false; // (D9) the -DREG_TEST compile face never ON

/// :474-:484 `struct Sort-OrderBy-Priority` ("FIXIT" none) — priority
/// ASCENDING; the :479-:480 sid-descending tie seat dialect-cited.
fn sort_by_priority(a: &OtnHandle, b: &OtnHandle) -> Ordering {
    if REG_TEST_DIALECT && a.borrow().sigInfo.priority == b.borrow().sigInfo.priority {
        return b.borrow().sigInfo.sid.cmp(&a.borrow().sigInfo.sid); // :480 dialect arm (never-live)
    }
    a.borrow().sigInfo.priority.cmp(&b.borrow().sigInfo.priority) // :482
}

/// :486-:497 `// FIXIT-L pattern length is not a valid event sort crite-
/// rion for non-literals` + `struct Sort-OrderBy-Content-Length` — the
/// C `otn1->longestPatternLen > otn2->longestPatternLen` (DESCENDING —
/// the reverse compare); the :492-:493 tie seat dialect-cited.
fn sort_by_content_length(a: &OtnHandle, b: &OtnHandle) -> Ordering {
    if REG_TEST_DIALECT && a.borrow().longest_pattern_len == b.borrow().longest_pattern_len {
        return b.borrow().sigInfo.sid.cmp(&a.borrow().sigInfo.sid); // :493 dialect arm (never-live)
    }
    b.borrow().longest_pattern_len.cmp(&a.borrow().longest_pattern_len) // :495 (descending C `>`)
}

/// :511-:520 `static inline int fp-Add-Session-Alert(p, otn)` ("This
/// function flags an alert per session"): the :513-:514 null-flow / :516-
/// :517 null-otn false faces + the :519 `!Stream::add-flow-alert(...)`
/// fold (the stream home cite; the null-flow arm folds onto the view gate).
fn fp_add_session_alert(rt: &FpRuntime, p: &FpPacketHandle, otn: &OtnHandle) -> i32 {
    if !p.borrow().has_flow() {
        return 0; // :513-514
    }
    // :516 the C null-otn arm is UNreachable here (the array carries live
    // otns, :647 asserts); the handle type makes it impossible — cited
    let b = otn.borrow();
    if (rt.stream_add_flow_alert)(b.sigInfo.gid, b.sigInfo.sid) {
        0 // :519 the NOT face (alert already flagged)
    } else {
        1
    }
}

/// :522-543 ("This function indicates whether or not an alert has been
/// generated previously in this session, but only if this is a rebuilt
/// packet" — the :531-:533 doc: 0 = NOT previously generated, 1 = yes)
/// `static inline int fp-Session-Alerted(p, otn)` — the :539 check-flow-
/// alerted fold.
fn fp_session_alerted(rt: &FpRuntime, _p: &FpPacketHandle, otn: &OtnHandle) -> i32 {
    let b = otn.borrow();
    if (rt.stream_check_flow_alerted)(b.sigInfo.gid, b.sigInfo.sid) {
        1 // :541-542
    } else {
        0 // :540
    }
}

/// :609-:677 `template <typename Compare> static inline int fp-Final-
/// Select-Event(omd, p)` — the LONG :545-:608 banner pair rides the mo-
/// dule ledger (Jan-2006 mar-c norton notes kept verbatim in the header
/// cite; the "$.02 version" face: "default order -> pass drop alert log
/// ... the -o flag is useless, but accepted, for now"). The :612-:613 no-
/// match face, the tcnt/res pair, the :617 eq read (the row superset face,
/// D4), the :619-:624 process-all bail gate, the :626 group-nonzero gate,
/// the :628-:638 "We must always sort ..." banner + the Sort(:640-:641)
/// (D10 cite), the :643-:672 per-event walk (the :647 assert, the :649-
/// :654 max-events cap + queue-limit += count - j + res/break, the :656-
/// :664 session-alerted / queue-event / alert-limit ladder, the :666-:671
/// "Only count it if we're going to log it" face) land VERBATIM. (D15):
/// the template pair lands as ONE generic fn + the :679 entry selector.
fn fp_final_select_event<F>(rt: &mut FpRuntime, p: &FpPacketHandle, omd: &mut OtnxMatchData, compare: F) -> i32
where
    F: Fn(&OtnHandle, &OtnHandle) -> Ordering,
{
    if !omd.have_match {
        return 0; // :612-613
    }
    let mut tcnt: u32 = 0; // :615 `unsigned tcnt = 0`
    let mut res = 0;       // :616
    let eq = fp_conf().eq; // :617 (`const Event-Queue-Config* eq = p->context->conf->event_queue_config`)
    let nrt = fp_conf().num_rule_types; // :619

    // :620 `for (unsigned i = 0; i < num_rule_types; i++)` — the index
    // rail rides iter_mut().take (the p06 needless-index law; the C i-
    // seat only ever INDEXES match_info, walked)
    for mi in omd.match_info.iter_mut().take(nrt) {
        // :621-:624 "bail if were not dumping events in all the action
        //   groups, and we've already got some events"
        if eq.process_all_events == 0 && tcnt > 0 {
            return 1;
        }

        if mi.i_match_count != 0 {
            // :628-:638 the sort banner kept IN the :640 leg cite: sort
            //   ALWAYS (the queue-8-log-3 same-group face; priority and
            //   length sort do NOT take precedence over the action order)
            mi.match_array
                .sort_by(|a, b| compare(a, b)); // :640-:641 (D10 stable-vs-unstable cite: observable only on ties)

            // :643 "Process each event in the action (alert, drop, log,
            //   ...) groups"
            let count = mi.i_match_count as usize; // (the iter_mut leg, cited above)
            let mut j = 0usize;
            while j < count {
                let otn = mi.match_array[j].clone(); // :646
                // :647 `assert(otn)` answers STRUCTURALLY in Rust: the
                // Vec{OtnHandle} element type makes a null unrepresent-
                // able — cited never-re-armed.

                if tcnt >= eq.max_events {
                    // :651 `pc.queue-limit += iMatchCount - j` (the one
                    //   multi-bump pc leg)
                    pc_bump_queue_limit_by((count - j) as PegCount);
                    res = 1; // :652
                    break;   // :653
                }

                if fp_session_alerted(rt, p, &otn) == 0 {
                    // :658-:659 `if (Detection-Engine::queue-event(otn))
                    //   pc.queue-limit++;` (the event-log home seam)
                    if (rt.queue_event)(&otn.borrow()) != 0 {
                        pc_bump(PcLeg::QueueLimit);
                    }
                    tcnt += 1; // :661
                } else {
                    pc_bump(PcLeg::AlertLimit); // :664
                }

                // :666 "Only count it if we're going to log it"
                if tcnt <= eq.log_events && p.borrow().has_flow() {
                    // :666-:671 the collapse keeps the C short-circuit
                    // order (log-gate THEN the flow deref)
                    fp_add_session_alert(rt, p, &otn); // :669-:670
                }
                j += 1;
            }
        }
    }

    res // :676
}

/// :679-:687 the entry twin (`static inline int fp-Final-Select-Event(
/// omd, p)`): the order pick — SNORT-EVENTQ-PRIORITY -> the priority com-
/// parator ELSE the content-length default (the C else-arm, event-queue
/// order leg).
fn fp_final_select_event_entry(rt: &mut FpRuntime, p: &FpPacketHandle, omd: &mut OtnxMatchData) -> i32 {
    let eq = fp_conf().eq; // :681
    if eq.order == SNORT_EVENTQ_PRIORITY {
        fp_final_select_event(rt, p, omd, sort_by_priority) // :684
    } else {
        fp_final_select_event(rt, p, omd, sort_by_content_length) // :686
    }
}

//-------------------------------------------------------------------------
// The p-cr-m runtime faces (ledger (vii), D4): f-p-create.rs :527-:543
// pins the p-c-r-m OWNERSHIP law — the FIND bodies belong to the p-c-r-m
// owner and NEVER landed; the landed PortRule-MAPFace rails (19c :530-
// :541) serve as the map twins; the maps themselves live on the 19c pri-
// vate boot seat with NO map accessor — landing-home GAP: the row carries
// the cited install seat + the four wrapper twins OVER the landed rails.
// p-c-r-m.cc :77-:113 (prm-Find-Rule-Group, WALKED verbatim) + the :119-
// :141 four wrappers drive this block.
//-------------------------------------------------------------------------

#[derive(Default)]
struct FpPrmSeats {
    ip: Option<Rc<PortRuleMapFace>>,   // sc->prmIpRTNX (:1063) — the Rc handle carries the non-Clone map (the row's shared-seat law, the D4 cite)
    icmp: Option<Rc<PortRuleMapFace>>, // :1080
    tcp: Option<Rc<PortRuleMapFace>>,  // :1095
    udp: Option<Rc<PortRuleMapFace>>,  // :1112
    sopg: Option<SopgTableFace>,   // sc->sopgTable (:1135/:1138/:1366)
}
thread_local! {
    static FP_PRM_SEATS: RefCell<FpPrmSeats> = const { RefCell::new(FpPrmSeats { ip: None, icmp: None, tcp: None, udp: None, sopg: None }) };
}
/// the twin's boot-table install (the f-p-create private-seat gap cite).
pub fn fp_install_prm_seats(
    ip: Option<Rc<PortRuleMapFace>>,
    icmp: Option<Rc<PortRuleMapFace>>,
    tcp: Option<Rc<PortRuleMapFace>>,
    udp: Option<Rc<PortRuleMapFace>>,
    sopg: Option<SopgTableFace>,
) {
    FP_PRM_SEATS.with(|s| {
        let mut s = s.borrow_mut();
        s.ip = ip; s.icmp = icmp; s.tcp = tcp; s.udp = udp; s.sopg = sopg;
    });
}

/// the P2e boot->seats publish observability face (the twin calls this
/// after the spine override installs the seats, to verify the publish
/// landed). Returns (ip_present, icmp_present, tcp_present, udp_present,
/// sopg_present) — the five bools mirror the five Option slots.
pub fn fp_prm_seats_present() -> (bool, bool, bool, bool, bool) {
    FP_PRM_SEATS.with(|s| {
        let s = s.borrow();
        (
            s.ip.is_some(),
            s.icmp.is_some(),
            s.tcp.is_some(),
            s.udp.is_some(),
            s.sopg.is_some(),
        )
    })
}

/// p-c-r-m.cc :77-:113 `static int prm-Find-Rule-Group(p, dport, sport,
/// src, dst, gen)`: the :85-:86 null-map 0 face, the out-params zero, the
/// :91-:95 dport/sport rail reads (ANYPORT + < MAX-PORTS gates), the
/// :97-:103 generic-set face (`rule-count > 0` AND (the split-any-any leg
/// OR nothing found)), the :105-:108 1/0 face. The out-triple lands as
/// the Option triple (the C out-param fold, cited).
/// the p-cr-m.cc :79-:81 out-param legs (`RuleGroup** src, dst, gen`)
/// folded once as a NAMED leg type (the complexity wall answers the
/// record of the C signature, not a clamp).
type RuleGroupLeg = Option<Rc<RefCell<RuleGroupFace>>>;

fn prm_find_rule_group(
    map: Option<&PortRuleMapFace>,
    dport: i32,
    sport: i32,
) -> (RuleGroupLeg, RuleGroupLeg, RuleGroupLeg) {
    let p = match map {
        Some(p) => p,
        None => return (None, None, None), // :85-:86 `if ( !p ) return 0;`
    };
    // :88 the `*src = *dst = *gen = nullptr` face -> the None triple
    let dst = if dport != ANYPORT && dport < MAX_PORTS as i32 {
        p.prm_dst_port[dport as usize].clone() // :91-:92
    } else {
        None
    };
    let src = if sport != ANYPORT && sport < MAX_PORTS as i32 {
        p.prm_src_port[sport as usize].clone() // :94-:95
    } else {
        None
    };
    // :97-:103 "If no Src/Dst rules - use the generic set, if any exist"
    let gen_group = match p.prm_generic.as_ref() {
        Some(g) if g.borrow().rule_count > 0 => {
            if fp_conf().fpcfg.get_split_any_any() || (src.is_none() && dst.is_none()) {
                p.prm_generic.clone()
            } else {
                None
            }
        }
        _ => None,
    };
    (src, dst, gen_group)
}

/// p-c-r-m.cc :119-:122 the IP wrapper (`prm-Find-Rule-Group-Ip(prm, ip-
/// proto, ip-group, gen)` — the src slot is a DISCARDED local at :121):
/// the :1063 leg; the trailing bool = the find-ok face (the 1/0 return).
fn prm_find_rule_group_ip(
    prm: Option<&PortRuleMapFace>,
    ip_proto: i32,
) -> (RuleGroupLeg, RuleGroupLeg, bool) {
    // :121 `return prm-Find-Rule-Group(prm, ip-proto, ANYPORT, &src, ip-group, gen)`
    let (_src, ip_group, gen_group) = prm_find_rule_group(prm, ip_proto, ANYPORT);
    let ok = _src.is_some() || ip_group.is_some() || gen_group.is_some(); // :105-:108 (compute BEFORE the handle move)
    (ip_group, gen_group, ok)
}
/// :124-:127 the ICMP wrapper (the :1080 leg — the same discarded-src
/// shape as the Ip twin).
fn prm_find_rule_group_icmp(
    prm: Option<&PortRuleMapFace>,
    itype: i32,
) -> (RuleGroupLeg, RuleGroupLeg, bool) {
    // :126 `return prm-Find-Rule-Group(prm, type, ANYPORT, &src, type-group, gen)`
    let (_src, type_group, gen_group) = prm_find_rule_group(prm, itype, ANYPORT);
    let ok = _src.is_some() || type_group.is_some() || gen_group.is_some(); // :105-:108 (pre-move, cited law)
    (type_group, gen_group, ok)
}

/// p-c-r-m.cc :129-:133 the TCP wrapper (the :1095 leg).
fn prm_find_rule_group_tcp(
    prm: Option<&PortRuleMapFace>,
    dport: i32,
    sport: i32,
) -> (RuleGroupLeg, RuleGroupLeg, RuleGroupLeg, bool) {
    let (src, dst, gen_group) = prm_find_rule_group(prm, dport, sport); // :132
    let ok = src.is_some() || dst.is_some() || gen_group.is_some(); // :105-:108 (pre-move, cited law)
    (src, dst, gen_group, ok)
}
/// :135-:141 the UDP wrapper (the :1112 leg).
fn prm_find_rule_group_udp(
    prm: Option<&PortRuleMapFace>,
    dport: i32,
    sport: i32,
) -> (RuleGroupLeg, RuleGroupLeg, RuleGroupLeg, bool) {
    let (src, dst, gen_group) = prm_find_rule_group(prm, dport, sport); // :138
    let ok = src.is_some() || dst.is_some() || gen_group.is_some(); // :105-:108 (pre-move, cited law)
    (src, dst, gen_group, ok)
}

/// mpse-batch.cc :37-:59 `bool Mpse-Batch::search-sync()`: the items-
/// nonempty guard, the searches=true face, the search()+receive-responses
/// loop (the ENGINE legs = the 19c OPEN seam: rt.engine_batch_fire seats
/// them, NEVER live at the walked face) + the :59 items-CLEAR (the walked
/// face: the clear lands LIVE and ALWAYS — the "a normal search engine
/// will never fail" assumption-comment kept). The batch lives on the
/// ctx seat (D1); the fn takes the ctx seat directly (the C `this`).
fn fp_search_sync(rt: &mut FpRuntime, ctx: &mut FpContextSeat) -> bool {
    let mut searches = false;
    if !ctx.searches.items.is_empty() {
        searches = true; // :48
        // :50 `search()` + the :51-:54 receive-responses NOT-COMPLETE loop:
        // the engine fire legs ride the cited never-live seat (ledger (i))
        (rt.engine_batch_fire)(ctx.searches.items.len());
        // :57 the assumption comment kept: "Assumption here is a normal
        //   search engine will never fail"
    }
    ctx.searches.items.clear(); // :59 (the ALWAYS clear — the searched map
    //   empties even on zero items; the :1299/:1320/:1395 TUs' extra clears
    //   re-ride this face, cited harmless)
    searches // :61
}

/// :830-:853 `static inline int batch-search(mpg, p, buf, len, cnt)`:
/// the :833 pattern-count assert (LIVE over the landed MpseFace get-
/// pattern-count REUSE — the walked engines always carry >= 1), the :834
/// cnt bump (the pc leg arrives as the Pc-Leg kind), the :836-:837 FIXIT-
/// P banner kept ("Batch outer UDP payload searches for teredo set and
/// the outer header during any signature evaluation") + the udp-tunneled
/// immediate arm, the :844-:846 batch-key push (the (buf-token, len) key
/// over the REAL window addr — D12 cite), the :848 dump-buffer shipped-
/// empty leg, the :850-:852 packet-latency fastpath 1/0 face.
fn fp_batch_search(
    rt: &mut FpRuntime,
    ctx: &mut FpContextSeat,
    mpg: &Rc<RefCell<MpseGroupFace>>,
    p: &FpPacketHandle,
    buf: &[u8],
    len: u32,
    cnt: PcLeg,
) -> i32 {
    debug_assert!(
        mpg
            .borrow()
            .normal_mpse
            .as_ref()
            .map(|m| m.borrow().get_pattern_count() > 0)
            .unwrap_or(false),
        ":833 assert(mpg->get_normal_mpse()->get_pattern_count() > 0)"
    ); // :833 (the landed MpseFace REUSE; the walked seat never fires without a compiled engine)
    pc_bump(cnt); // :834 the cnt++ pc leg

    // :838-:845 the tunneled-payload split (the fp-immediate-group arm —
    // the C hands a NON-const mpg; the RefCell twin re-borrows)
    if p.borrow().is_udp_tunneled() {
        fp_immediate_group(rt, ctx, mpg, p, buf, len); // :840
    } else {
        // :844 `Mpse-BatchKey<> key = Mpse-BatchKey<>(buf, len);
        //   p->context->searches.items[key].so.push_back(mpg)` — the key
        //   carries the REAL window token (D12: the C keys the same ad-
        //   dress; the window outlives the packet-scoped batch)
        let key = MpseBatchKeyFace { buf: buf.as_ptr().addr(), len };
        ctx.searches
            .items
            .entry(key)
            .or_default()
            .so
            .push(mpg.clone()); // :845
        p2b_stash_batch(buf, len); // P2b search-drive seat: stash the OWNED payload at push
        //   time — the raw `buf: usize` key is UNSOUND to reconstruct at fire time
        //   (the PMT-PDU arm's buffer is scope-local, :2507, dropped before the
        //   :2361 fire). Zero-growth when no engine is registered (the seat gate
        //   inside the stash fn). Cited: mpse_batch.cc :37-:57 push-then-sync.
    }

    fp_dump_buffer(buf); // :848 (the detect-trace home shipped-empty face)

    if (rt.packet_latency_fastpath)() {
        return 1; // :851
    }
    0 // :852
}

/// :855-:932 `static int fp-search(const Rule-Group* port-group, p, srvc)`
/// — the :857/:930 PKT-FAST-PAT-EVAL flip pair, the :858 gadget seat (the
/// flow-gadget presence face), the :860-:861 per-section debug leg (the
/// COMPILED-OUT arm; the landed SECTION-TO-STR rail REUSE cites the str
/// arg), the :862 pm-list sect rail walk (the 19c Rule-Group-Face REUSE),
/// the :864-:928 three-arm Pattern-Matcher-Type switch:
///   PMT-PKT (:866-:897): the gadget/alt-buffer arm (:871-:872 banner
///   kept "need to add a norm-data keyword or telnet, rpc_decode, smtp
///   keywords until then we must use the standard packet mpse"), the
///   :884-:895 raw-payload arm (the dsize non-zero gate, the :886 as-
///   sert, the :888 detect-limit leg = the packet-h :264-:265 get-detect-
///   limit face on the view, the cooked/raw counter split :893),
///   PMT-PDU (:899-:912): the srvc+gadget gate, the fresh `Cursor c` +
///   the :904 fp-opt eval == MATCH face (the landed Eval-Status Match=1
///   order = (D7) cite), the :909 cursor-buffer batch leg,
///   PMT-FILE (:914-:927): the srvc gate + the file-data seat.
fn fp_search(rt: &mut FpRuntime, ctx: &mut FpContextSeat, port_group: &RuleGroupFace, p: &FpPacketHandle, srvc: bool) -> i32 {
    let fl = p.borrow().packet_flags();
    p.borrow_mut().set_packet_flags(fl | PKT_FAST_PAT_EVAL); // :857

    let gadget = p.borrow().flow_inspector_present(); // :858 `p->flow ? p->flow->gadget : nullptr`

    // :860-:861 debug-logf ("Fast pattern search, packet section %s" over
    //   the SECTION-TO-STR rail, the fp-utils home cite) — COMPILED-OUT
    //   (the DEBUG_MSGS-OFF cmake law; the sect read stays for the walk)
    let sect = p.borrow().sect() as usize; // :862
    for it_rc in port_group.pm_list[sect].clone() {
        let it = it_rc.borrow();
        match it.ptype {
            PmType::PmtPkt => {
                // :866-:897
                let mut alt_search = false;
                if gadget {
                    let pb = p.borrow(); // the borrow lives across the seat read (the temporary-drop law)
                    let alt = pb.alt_buffer(); // :873 (the detection-engine get-alt-buffer ONE-LINER body, the 19b face law)
                    if !alt.is_empty() {
                        // :877-:878 debug-logf "fp alt_data[%u]" COMPILED-OUT
                        fp_batch_search(rt, ctx, &it.group, p, alt, alt.len() as u32, PcLeg::AltSearches); // :880
                        alt_search = true; // :881
                    }
                }
                {
                    let pv = p.borrow();
                    if !pv.data().is_empty() && (!alt_search || it.raw_data) {
                        // :884 `if ( p->dsize and (!alt_search or it->raw_data))`
                        // :886 `assert(p->data)` — a Rust slice window is
                        // never null BY CONSTRUCTION (the seat answers
                        // non-null structurally; the assert face folds,
                        // honest cite)
                        let length = pv.detect_limit(); // :888 (`if (uint16_t length = p->get-detect-limit())`, packet.h :264-:265 on the view)
                        if length != 0 {
                            // :890-:891 debug-logf "fp pkt_data[%u]" COMPILED-OUT
                            let data = pv.data();
                            fp_batch_search(rt, ctx, &it.group, p, data, length as u32, PcLeg::PktSearches); // :892
                            // :893 `p->is-cooked() ? pc.cooked-searches++ : pc.raw-searches++`
                            pc_bump(if pv.is_cooked() { PcLeg::CookedSearches } else { PcLeg::RawSearches });
                        }
                    }
                }
            }

            PmType::PmtPdu => {
                // :899-:912
                if srvc && gadget {
                    let mut c = DotCursor::default(); // :902 (`Cursor c;` — the fresh default cursor seat, the 19b wrap)
                    // :904 `it->fp_opt->eval(c, p) == Ips-Option::MATCH`:
                    // the landed 19c fp_opt seat is the 19b Dot_Option_-
                    // Host IDENTITY twin with NO eval virtual (the ips-
                    // options row owns the bodies — cited seam: the row
                    // install seat below answers the Eval_Status ORDI-
                    // NAL; none installed = the walked zero-face false;
                    // the C null-fp-opt crash arm stays folded-cited).
                    let matched = FP_PDU_OPT_EVAL.with(|e| match *e.borrow() {
                        Some(f) => match it.fp_opt.clone() {
                            Some(h) => f(&h.borrow(), &mut c, p) == EVAL_STATUS_MATCH,
                            None => false,
                        },
                        None => false,
                    });
                    if matched {
                        // :906-:907 debug-logf "fp %s[%d]" over get-name/-
                        //   size COMPILED-OUT
                        let (buf, size) = (c.buffer().to_vec(), c.size());
                        fp_batch_search(rt, ctx, &it.group, p, &buf, size as u32, PcLeg::PduSearches); // :909 (the copy rides the row carrier; the cursor window outlives the call, cited)
                    }
                }
            }

            PmType::PmtFile => {
                // :914-:927
                if srvc {
                    let pf = p.borrow(); // the borrow lives across the seat read
                    let file_data = pf.file_data(); // :917 (the ip-s-context :158 file-data seat on the view)
                    if !file_data.is_empty() {
                        // :921-:922 debug-logf "fp search file_data[%d]" COMPILED-OUT
                        fp_batch_search(rt, ctx, &it.group, p, file_data, file_data.len() as u32, PcLeg::FileSearches); // :924
                    }
                }
            }
        }
    }
    let fl = p.borrow().packet_flags();
    p.borrow_mut().set_packet_flags(fl & !PKT_FAST_PAT_EVAL); // :930
    0 // :931 (the walked face: fp-search NEVER returns nonzero — the :961
      //  early-return arm is UNreachable; the C's return face kept)
}

/// the :904 `it->fp-opt->eval(c, p)` face: the landed DotOptionHost car-
/// ries NO eval virtual (detection-options :453-:470: the base carries
/// cursor-type/retry/pattern/flowbits legs; the ips-options row owns the
/// bodies) — the row answers via a CITED install seam (the parity twin
/// MAY install an eval face over the 19b option host; shipped = none =
/// the walked zero-face never-matches posture, ledger (xv)). The ret =
/// the landed Eval-Status ordinal (Match = 1, (D7)).
pub type PduOptEvalFn = fn(&DotOptionHost, &mut DotCursor, &FpPacketHandle) -> u8;
thread_local! {
    static FP_PDU_OPT_EVAL: RefCell<Option<PduOptEvalFn>> = const { RefCell::new(None) };
}
pub fn fp_install_pdu_opt_eval(f: Option<PduOptEvalFn>) {
    FP_PDU_OPT_EVAL.with(|e| *e.borrow_mut() = f);
}
pub fn fp_pdu_opt_eval_installed() -> bool {
    FP_PDU_OPT_EVAL.with(|e| e.borrow().is_some())
}

/// the :904 compare face: the C `Ips-Option::MATCH` = the landed Eval-
/// Status variant ORDINAL (framework/ips-option.rs :43-:48: Match = 1,
/// the (D7) cite; the C enum `NO_MATCH=0, MATCH, NO_ALERT, FAILED_BIT`
/// ips-option-h :96 order walked EQUAL).
const EVAL_STATUS_MATCH: u8 = 1; // framework/ips_option.rs Match (the 2nd variant, ordinal 1 — walked equal to ips-option.h :96 MATCH; NO_MATCH=0, MATCH, NO_ALERT, FAILED_BIT)

/// :934-:969 `static inline void eval-fp(port-group, p, ip-rule, srvc,
/// force = false)`: the tmp-payload pair, the :940-:941 ip-rule clear,
/// the :943-:956 outer-ip rebase ladder (the :947 FIXIT-M "restore even
/// with offload" kept, the set-outer-ip-api + the data/dsize store pair =
/// the view rebase-face fold, ledger (ix)), the :958-:963 content-en-
/// abled-or-force + fp-search early-return (the :960 cppcheck-suppress
/// comment kept), the :964-:968 conditional restore.
fn fp_eval_fp(
    rt: &mut FpRuntime,
    ctx: &mut FpContextSeat,
    port_group: &RuleGroupFace,
    p: &FpPacketHandle,
    ip_rule: bool,
    srvc: bool,
    force: bool,
) {
    let mut tmp_payload = PayloadSeat::default(); // :937-:938
    let mut curr_ip_layer: i8 = 0;                // :945 (`int8_t curr_ip_layer = 0`)

    if !ip_rule {
        let fl = p.borrow().packet_flags();
        p.borrow_mut().set_packet_flags(fl & !PKT_IP_RULE); // :940-:941
    } else {
        tmp_payload = p.borrow().payload_seat(); // :947-:948 (`tmp-payload = p->data; tmp-dsize = p->dsize;`, the FIXIT-M comment kept)
        if p.borrow_mut().rebase_outer_ip(&mut curr_ip_layer) {
            // :950 `if (layer::set-outer-ip-api(p, p->ptrs.ip-api, curr-ip-layer))`
            //   + the :952-:953 data/dsize store legs folded IN the view
            //   face (cited there)
            let fl = p.borrow().packet_flags();
            p.borrow_mut().set_packet_flags(fl | PKT_IP_RULE); // :954
        }
    }

    // :958 `if ( Detection-Engine::content-enabled(p) or force )` (the
    //   landed ONE-LINER body twin above)
    if fp_content_enabled(ctx) || force {
        // cppcheck-suppress knownConditionTrueFalse ; search result depends on packet and rule patterns  (:960 kept)
        if fp_search(rt, ctx, port_group, p, srvc) != 0 {
            return; // :961-:962 (the walked face never hits; the C return kept)
        }
    }
    if ip_rule {
        p.borrow_mut().set_payload(tmp_payload); // :964-:967 restore
    }
}

/// :971-:1040 `static inline void eval-nfp(Rule-Group* port-group, p,
/// ip-rule)`: the repeat/curr-ip-layer pair, the tmp pair, the :980 fp
/// conf read, the :982-:994 ip-rule rebase (the repeat=true flip on the
/// outer-ip success face), the :995-:1039 do-while: the :997-:1017 nfp-
/// rule-count arm (the :1000-:1001 debug-print-nc-rules Log-Message gate
/// — the sink seat, the "NC-testing %u rules" string kept; the :1003-:1004
/// nfp-tree root + eval DATA ctor `eval-data(p, root->otn)` — the no-
/// pmd twin face; the :1006-:1007 "Testing non-content rules" debug leg
/// COMPILED-OUT; the :1009 tree-eval ride; the :1011-:1014 qualified
/// ladder; the :1016 hard-evals bump), the :1019 FIXIT-L banner kept
/// ("should really be logging any events based on curr-ip-layer") + the
/// :1020-:1037 next-layer leg (the outer-rebase success face sets IP_-
/// RULE_2ND|IP_RULE; the else-arm restores the tmp pair + CLEARS BOTH +
/// repeat=false).
fn fp_eval_nfp(
    rt: &mut FpRuntime,
    _ctx: &mut FpContextSeat, // the h-arg rides the ladder shape; the C body NEVER touches the Ips-Context past the conf READ (:982, folded onto fp_conf(); the :814-era crash arms cited) — walked dead-arg census
    port_group: &RuleGroupFace,
    p: &FpPacketHandle,
    ip_rule: bool,
) {
    let mut repeat = false;      // :974
    let mut curr_ip_layer: i8 = 0; // :975
    let mut tmp_payload = PayloadSeat::default(); // :977-:978

    if ip_rule {
        tmp_payload = p.borrow().payload_seat(); // :984-:985
        if p.borrow_mut().rebase_outer_ip(&mut curr_ip_layer) {
            let fl = p.borrow().packet_flags();
            p.borrow_mut().set_packet_flags(fl | PKT_IP_RULE); // :989-:991 (folded legs cited at the view face)
            repeat = true; // :992
        }
    }
    loop {
        if port_group.nfp_rule_count != 0 {
            // :999 "walk and test the nfp OTNs" (the banner kept)
            if fp_conf().fpcfg.get_debug_print_nc_rules() {
                fp_log_message(format!("NC-testing {} rules\n", port_group.nfp_rule_count)); // :1001 (the log-message sink face)
            }
            // :1003 (`detection-option-tree-root-t* root = (detection-
            // option-tree-root-t*)port-group->nfp-tree`) — the C null-
            // cast crash arm folds to the token-default 0 (:1003 derefs
            // unconditionally; the registry face answers None at the
            // dot-root-get below, cited).
            let root_tok = port_group.nfp_tree.unwrap_or_default();
            let root = dot_root_get(root_tok);
            if let Some(root) = root {
                let mut eval_data = DetectionOptionEvalData::with_p(
                    { let h: DotPacketHandle = p.clone(); h }, // the (D1) upcast (coercion-binding law, cited above)
                    root.bud.otn.clone(), // :1004 `eval-data(p, root->otn)` (the pmd default nullptr face)
                    0,
                );
                // :1006-:1007 debug-log "Testing non-content rules" COMPILED-OUT
                fp_dot_tree_evaluate(&root, &mut eval_data, rt); // :1009 (the :367 twin ride)
                if eval_data.leaf_reached != 0 {
                    pmqs_bump(6, 1); // :1012 qualified-events++
                } else {
                    pmqs_bump(5, 1); // :1014 non-qualified-events++
                }
            }
            pc_bump(PcLeg::HardEvals); // :1016 `pc.hard-evals++`
        }

        // :1019 FIXIT-L banner kept ("should really be logging any events
        //   based on curr-ip-layer")
        if ip_rule {
            if p.borrow_mut().rebase_outer_ip(&mut curr_ip_layer) {
                // :1023-:1027 "Evaluate again with the next IP layer"
                let fl = p.borrow().packet_flags();
                p.borrow_mut().set_packet_flags(fl | PKT_IP_RULE_2ND | PKT_IP_RULE);
            } else {
                // :1031 "Set the data & dsize back to original values."
                p.borrow_mut().set_payload(tmp_payload);
                let fl = p.borrow().packet_flags();
                p.borrow_mut().set_packet_flags(fl & !(PKT_IP_RULE | PKT_IP_RULE_2ND)); // :1034
                repeat = false; // :1035
            }
        } else {
            break; // the do-while :1039 while(repeat) face (the non-ip-rule first pass: repeat stays false)
        }
        if !repeat {
            break; // :1039
        }
    }
}

/// :1042-:1044 banner kept ("This function does a set-wise match on con-
/// tent, and walks an otn list for non-content. The otn list search will
/// eventually be redone for performance purposes.") + :1046-:1057 `static
/// inline void f-p-Eval-Header-SW(port-group, p, ip-rule, task, srvc =
/// false, force = false)`: the :1049-:1050 detection-disabled gate (the
/// from-client flag leg = packet-h :304-:305 via the view), the :1052/:1055
/// task-bit-test pair (the FPTask bit faces on the u8 repr — the C `task
/// & FPTask::FP` lands as the bit test on the discriminant).
fn fp_eval_header_sw(
    rt: &mut FpRuntime,
    ctx: &mut FpContextSeat,
    port_group: &RuleGroupFace,
    p: &FpPacketHandle,
    ip_rule: bool,
    task: u8, // the FPTask bitset face (:1047; the C bit-ors the enum values)
    flags: (bool, bool), // the C defaulted (srvc = false, force = false) TAIL PAIR bundled (the 9/7 wall answers the default-arg legs, cited)
) {
    let (srvc, force) = flags; // the :1047 default-arg legs read back
    if !force && !p.borrow().detection_enabled(p.borrow().packet_flags() & PKT_FROM_CLIENT != 0) {
        return; // :1049-:1050 (`p->is-detection-enabled(p->packet-flags & PKT-FROM-CLIENT)` — packet.cc :240-:248 on the view)
    }
    if task & (FpTask::Fp as u8) != 0 {
        fp_eval_fp(rt, ctx, port_group, p, ip_rule, srvc, force); // :1052-:1053
    }
    if task & (FpTask::NonFp as u8) != 0 {
        fp_eval_nfp(rt, ctx, port_group, p, ip_rule); // :1055-:1056
    }
}

/// the port-rule-map read pair for the four header twins (the landed boot
/// seat gap cite, D4 — the seats ride FP-PRM-SEATS).
fn prm_seat(which: u8) -> Option<Rc<PortRuleMapFace>> {
    // the seat read returns the SHARED Rc (the map is never cloned — the
    // landed PortRuleMapFace is Debug-only, fp-create :530 ONE-HOME)
    FP_PRM_SEATS.with(|s| {
        let s = s.borrow();
        match which {
            0 => s.ip.clone(),
            1 => s.icmp.clone(),
            2 => s.tcp.clone(),
            _ => s.udp.clone(),
        }
    })
}

/// :1059-:1074 `static inline void f-p-Eval-Header-Ip(p, task)`: the :1063-
/// :1064 prm-Find-Rule-Group-Ip(conf->prmIpRTNX, ANYPORT) gate, the :1066-
/// :1067 debug-print Log-Message leg (the "%p" legs fold to the Some/None
/// presence face, cited), the ip-group-then-any eval pair (both ip-rule=1).
fn fp_eval_header_ip(rt: &mut FpRuntime, ctx: &mut FpContextSeat, p: &FpPacketHandle, task: u8) {
    // :1063 `if ( !prm-Find-Rule-Group-Ip(p->context->conf->prmIpRTNX,
    //   ANYPORT, &ip-group, &any)) return;`
    let (ip_group, any, ok) = prm_find_rule_group_ip(prm_seat(0).as_deref(), ANYPORT);
    if !ok {
        return;
    }
    if fp_conf().fpcfg.get_debug_print_nc_rules() {
        // :1067 `Log-Message("f-p-Eval-Header-Ip: i-p_group=%p, any=%p\n", ...)`
        //   (the %p legs fold to the presence faces, cited)
        fp_log_message(format!(
            "f-p-Eval-Header-Ip: i-p_group={}, any={}\n",
            ip_group.is_some(),
            any.is_some()
        ));
    }
    if let Some(g) = ip_group {
        fp_eval_header_sw(rt, ctx, &g.borrow(), p, true, task, (false, false)); // :1069-:1070 (ip_rule=1)
    }
    if let Some(g) = any {
        fp_eval_header_sw(rt, ctx, &g.borrow(), p, true, task, (false, false)); // :1072-:1073
    }
}

/// :1076-:1088 `static inline void f-p-Eval-Header-Icmp(p, task)`: the
/// :1080 icmph-type key leg (the ptrs-icmph seat on the view) + the type-
/// then-any pair (ip_rule=0).
fn fp_eval_header_icmp(rt: &mut FpRuntime, ctx: &mut FpContextSeat, p: &FpPacketHandle, task: u8) {
    let itype = p.borrow().icmp_type() as i32; // :1080 `p->ptrs.icmph->type`
    let (type_group, any, ok) = prm_find_rule_group_icmp(prm_seat(1).as_deref(), itype);
    if !ok {
        return; // :1081
    }
    if let Some(g) = type_group {
        fp_eval_header_sw(rt, ctx, &g.borrow(), p, false, task, (false, false)); // :1083-:1084
    }
    if let Some(g) = any {
        fp_eval_header_sw(rt, ctx, &g.borrow(), p, false, task, (false, false)); // :1086-:1087
    }
}

/// :1090-:1106 `static inline void f-p-Eval-Header-Tcp(p, task)`: the
/// :1095 dport/sp/dst/src/any find (prmTcpRTNX; the ptrs dp/sp seats) +
/// the dst-then-src-then-any eval order VERBATIM (ip_rule=0).
fn fp_eval_header_tcp(rt: &mut FpRuntime, ctx: &mut FpContextSeat, p: &FpPacketHandle, task: u8) {
    let (dp, sp) = {
        let pv = p.borrow();
        (pv.dp() as i32, pv.sp() as i32) // :1095 `p->ptrs.dp, p->ptrs.sp`
    };
    let (src, dst, any, ok) = prm_find_rule_group_tcp(prm_seat(2).as_deref(), dp, sp);
    if !ok {
        return; // :1096
    }
    if let Some(g) = dst {
        fp_eval_header_sw(rt, ctx, &g.borrow(), p, false, task, (false, false)); // :1098-:1099 ("dst first", the C order kept)
    }
    if let Some(g) = src {
        fp_eval_header_sw(rt, ctx, &g.borrow(), p, false, task, (false, false)); // :1101-:1102
    }
    if let Some(g) = any {
        fp_eval_header_sw(rt, ctx, &g.borrow(), p, false, task, (false, false)); // :1104-:1105
    }
}

/// :1108-:1123 the UDP twin (prmUdpRTNX, the same order).
fn fp_eval_header_udp(rt: &mut FpRuntime, ctx: &mut FpContextSeat, p: &FpPacketHandle, task: u8) {
    let (dp, sp) = {
        let pv = p.borrow();
        (pv.dp() as i32, pv.sp() as i32) // :1112
    };
    let (src, dst, any, ok) = prm_find_rule_group_udp(prm_seat(3).as_deref(), dp, sp);
    if !ok {
        return; // :1113
    }
    if let Some(g) = dst {
        fp_eval_header_sw(rt, ctx, &g.borrow(), p, false, task, (false, false)); // :1115-:1116
    }
    if let Some(g) = src {
        fp_eval_header_sw(rt, ctx, &g.borrow(), p, false, task, (false, false)); // :1118-:1119
    }
    if let Some(g) = any {
        fp_eval_header_sw(rt, ctx, &g.borrow(), p, false, task, (false, false)); // :1121-:1122
    }
}

/// :1125-:1142 `static inline void f-p-Eval-Header-Svc(p, task)`: the :1127
/// protocol-id leg (the pkt-h :374 era get-snort-protocol-id on the view)
/// plus the :1129 UNKNOWN/INVALID double gate (the landed consts REUSE), the
/// :1134-:1138 the server/client direction pick over the landed Sopg-Table-
/// Face get-port-group :1044 REUSE (the C's to-cli true leg from-applica-
/// tion-client note kept), the :1140-:1141 srvc=true eval.
fn fp_eval_header_svc(rt: &mut FpRuntime, ctx: &mut FpContextSeat, p: &FpPacketHandle, task: u8) {
    let snort_protocol_id = p.borrow_mut().get_snort_protocol_id(); // :1127
    if snort_protocol_id == PROTO_UNKNOWN || snort_protocol_id == INVALID_PROTOCOL_ID {
        return; // :1129-:1130
    }
    let svc = FP_PRM_SEATS.with(|s| {
        let s = s.borrow();
        s.sopg.as_ref().and_then(|t| {
            // :1134-:1138 (`if (p->is-from-application-server()) get-port-
            //   group(false,...) else if (p->is-from-application-client())
            //   get-port-group(true,...)`) — the to-server arg order kept
            if p.borrow().is_from_application_server() {
                t.get_port_group(false, snort_protocol_id)
            } else if p.borrow().is_from_application_client() {
                t.get_port_group(true, snort_protocol_id)
            } else {
                None
            }
        })
    });
    if let Some(g) = svc {
        fp_eval_header_sw(rt, ctx, &g.borrow(), p, false, task, (true, false)); // :1140-:1141 (srvc = true)
    }
}

/// :1144-:1187 `static void f-p-Eval-Packet-Udp(p, task)` — the outer-udp
/// swap ENTIRE: the five tmp saves (:1146-:1150, the udph seat cited at
/// the view enter-face), the :1152 get-outer-udp-lyr + the :1154-:1155
/// early return (the banner kept: "no outer layer found, the inner layer
/// evaluates later"), the :1157-:1167 ptrs udph/sp/dp ntohl pair + the
/// data-past-header leg (the landed cd-udp UDP-HEADER-LEN REUSE) + the
/// tmp-api pay-len recompute (folded IN the view enter face, cited there
/// — ledger (ix)), the :1169 save-detects twin, the :1171-:1172 enable-
/// content gate, the :1174 header-udp ride, the :1176-:1178 FIXIT-P banner
/// kept + the bare fp-immediate, the :1180-:1184 restore ladder + the
/// :1186 set-detects restore.
fn fp_eval_packet_udp(rt: &mut FpRuntime, ctx: &mut FpContextSeat, p: &FpPacketHandle, task: u8) {
    let save = match p.borrow_mut().enter_outer_udp() {
        Some(s) => s,   // :1152-:1157 (the tmp saves + the ptrs swap legs)
        None => return, // :1154-:1155 (the banner kept at the view face)
    };
    if p.borrow().dsize() != 0 {
        // the view answers (:1171 `if (p->dsize)` — the POST-swap dsize,
        // carried in the view; the dsize() face cites the leg)
        fp_enable_content(ctx); // :1172 (the detection-engine.cc :413 ONE-LINER twin)
    }
    fp_eval_header_udp(rt, ctx, p, task); // :1174

    // :1176-:1177 FIXIT-P banner kept ("Batch outer UDP payload searches
    //   for teredo set and the outer header during any signature evalua-
    //   tion")
    fp_immediate(rt, ctx, p); // :1178

    p.borrow_mut().exit_outer_udp(save); // :1180-:1184 restore ladder + the :1186 set-detects leg (the save rides the record's active-rules seat)
}

/// :1189-:1201 `static inline bool skip-raw-tcp(p)`: the :1191-:1192
/// stream-insert gate, the :1194-:1195 flow/gadget/aborted triple, the
/// :1197-:1198 stream-insert-config false leg.
fn skip_raw_tcp(p: &FpPacketHandle) -> bool {
    if p.borrow().packet_flags() & PKT_STREAM_INSERT == 0 {
        return false; // :1191-:1192
    }
    {
        let pv = p.borrow();
        if !pv.has_flow() || !pv.flow_inspector_present() || pv.flow_direction_aborted(pv.is_from_client()) {
            return false; // :1194-:1195 (`!p->flow or !p->flow->gadget or p->flow->is-direction-aborted(p->is-from-client())`)
        }
    }
    if !fp_conf().fpcfg.get_stream_insert() {
        return true; // :1197-:1198
    }
    false // :1200
}

/// :1203-:1212 the banner kept IN FULL ("the IP protocol is processed ...
/// it is the best for performance, which is what we are working on cur-
/// rently.") + :1214-:1257 `static void f-p-Eval-Packet(p, task)`: the
/// :1216-:1218 three FIXIT notes kept ("Run UDP rules against the UDP
/// header of Teredo packets / FIXIT-L udph is always inner; need to check
/// for outer / FIXIT-M UDP tunnel not searching service groups"), the :1220-
/// :1221 udp-tunneled arm, the :1223-:1224 skip-raw-tcp early-out, the
/// :1226 svc header ride, the :1228-:1256 the Pkt-Type switch (the landed
/// PKT-TYPE consts: IP=1 cd-ipv4 :221, TCP=2 cd-tcp :384, ICMP=4 cd-icmp4
/// :141; UDP=3/PDU=7 decode-data :47 order pins — the row-cited face walk;
/// the PDU arm's proto-bits TCP/UDP pair REUSE the landed legs) + the C's
/// default empty arm.
fn fp_eval_packet(rt: &mut FpRuntime, ctx: &mut FpContextSeat, p: &FpPacketHandle, task: u8) {
    if p.borrow().is_udp_tunneled() {
        fp_eval_packet_udp(rt, ctx, p, task); // :1220-:1221
    }
    if skip_raw_tcp(p) {
        return; // :1223-:1224
    }
    fp_eval_header_svc(rt, ctx, p, task); // :1226
    // :1228-:1255 (the pkt-type switch). The scrutinee binds the COPY of the
    //   u8 face in a scoped borrow so the Ref DROPS before the match arms run
    //   — the arms take borrow_mut()/nested borrows on the shared handle (the
    //   ground reads `p->pkt-type` off the raw Packet, no aliasing; the
    //   Rust twin carries an Rc<RefCell> so the scrutinee Ref must not span
    //   the arms or every borrow_mut arm panics "already borrowed").
    let pkt_type = { p.borrow().pkt_type() };
    match pkt_type {
        PKT_TYPE__IP => fp_eval_header_ip(rt, ctx, p, task),   // :1230-:1231
        PKT_TYPE__ICMP => fp_eval_header_icmp(rt, ctx, p, task), // :1234-:1235
        PKT_TYPE__TCP => fp_eval_header_tcp(rt, ctx, p, task),  // :1238-:1239
        PKT_TYPE__UDP => fp_eval_header_udp(rt, ctx, p, task),  // :1242-:1243
        PKT_TYPE__PDU => {
            // :1246-:1251 the proto-bits pair (the landed REUSE legs;
            // the C proto-bits seat rides the inherited 19b face)
            if p.borrow().proto_bits() & TCP_BIT != 0 {
                fp_eval_header_tcp(rt, ctx, p, task);
            } else if p.borrow().proto_bits() & UDP_BIT != 0 {
                fp_eval_header_udp(rt, ctx, p, task);
            }
        }
        _ => {} // :1254-:1255 the C default empty arm (NONE/USER/FILE/MAX)
    }
}

/// h :99 `void f-p-partial(snort::Packet*)` (cc :1259-:1269): the :1261
/// Profile-RAII pair (enter/exit D2), the init-match-info leg, the :1264-
/// :1265 mf/context installs (the fn-identity twin + the context-install
/// fold, D13 — the identity installs for the ENGINE legs, cited never-live),
/// the :1266 empty-items assert, the :1267 print-pkt-info shipped-empty leg
/// ("fast-patterns"), the FP-task eval ride.
pub fn fp_partial(rt: &mut FpRuntime, ctx: &mut FpContextSeat, p: &FpPacketHandle) {
    fp_profile_enter(0); // :1261 (`Profile mpse-profile(mpse-Perf-Stats)`)
    fp_init_match_info(ctx); // :1263
    ctx.searches.mf = Some(fp_rule_tree_queue); // :1264 (`searches.mf = rule-tree-queue`)
    // :1265 `searches.context = c` — the back-ref folds onto the handle
    //   threading (D13), the install identity recorded on the mf seat
    debug_assert!(ctx.searches.items.is_empty(), ":1266 assert(!c->searches.items.size())");
    fp_print_pkt_info(p, "fast-patterns"); // :1267
    fp_eval_packet(rt, ctx, p, FpTask::Fp as u8); // :1268
    fp_profile_exit(0); // :1261 scope exit (the C scope = the fn body)
}

/// the :1284-:1293 continuation fold face (the detection-continuation wall):
/// the answer drives the C's three arms (rt.seat NEVER-owned; the eval/
/// reload legs ride the fn seat).
fn fp_arms_of_cont(rt: &FpRuntime, p: &FpPacketHandle) -> ContOutcome {
    let _ = rt;
    if !p.borrow().has_ips_cont() {
        return ContOutcome::NoCont; // :1284
    }
    if p.borrow().ips_cont_reloaded() {
        ContOutcome::DropReloaded // :1288-:1292 (the delete-and-null fold = the drop face)
    } else {
        ContOutcome::Eval // :1286-:1287
    }
}

/// h :100 `void f-p-complete(snort::Packet*, bool search = false)` (cc :1271-
/// :1301): the :1274 stash read, the :1276-:1280 conditional search-sync
/// (the mpse Profile pair), the :1281-:1300 rule-Profile SCOPE (enter/exit
/// D2): the continuation arms, the :1295 stash-process, the :1296 print-
/// pkt-info ("non-fast-patterns"), the :1297 NON-FP eval, the :1298 final-
/// select (the h :52-era face), the :1299 items-clear.
pub fn fp_complete(rt: &mut FpRuntime, ctx: &mut FpContextSeat, p: &FpPacketHandle, search: bool) {
    let cnum = ctx.context_num; // the :413-law read for the drain legs
    if search {
        fp_profile_enter(0);        // :1278
        fp_search_sync(rt, ctx);    // :1279 (the control twin; the drain clears items — the :1299 re-ride cite)
        fp_profile_exit(0);         // :1278 scope exit
    }
    fp_profile_enter(1); // :1282 (`Profile rule-profile(rule-Perf-Stats)`)
    match fp_arms_of_cont(rt, p) { // :1284-:1293 (the continuation wall fold)
        ContOutcome::NoCont => {}
        ContOutcome::Eval => p.borrow().ips_cont_eval_note(), // :1287 (`ips-cont->eval(*p)` — the wall owner, cited view note)
        ContOutcome::DropReloaded => p.borrow_mut().ips_cont_drop(), // :1290-:1291 (the `delete; = nullptr` fold)
    }
    if let Some(stash) = ctx.stash.as_mut() {
        stash.process(rt, p, cnum); // :1295
    }
    fp_print_pkt_info(p, "non-fast-patterns"); // :1296
    fp_eval_packet(rt, ctx, p, FpTask::NonFp as u8); // :1297
    if let Some(omd) = ctx.otnx.clone() {
        let mut ob = omd.borrow_mut();
        fp_final_select_event_entry(rt, p, &mut ob); // :1298 (the :679 entry twin)
    }
    ctx.searches.items.clear(); // :1299 (the C's EXTRA clear; the search-
    //   sync face already cleared on the search arm — cited harmless re-ride)
    fp_profile_exit(1); // :1282 scope exit
}

/// h :98 `void f-p-full(snort::Packet*)` (cc :1303-:1307): the partial +
/// complete-with-search pair.
pub fn fp_full(rt: &mut FpRuntime, ctx: &mut FpContextSeat, p: &FpPacketHandle) {
    fp_partial(rt, ctx, p);          // :1305
    fp_complete(rt, ctx, p, true);   // :1306 (the h :100 `search = false`
    //   DEFAULT never applies at THIS site — the C passes true explicitly)
}

/// :1309-:1322 `static void fp-immediate(p)`: the mpse-sync scope pair +
/// the rule-scope stash-process + items-clear pair.
fn fp_immediate(rt: &mut FpRuntime, ctx: &mut FpContextSeat, p: &FpPacketHandle) {
    let cnum = ctx.context_num; // :413 law read
    fp_profile_enter(0);      // :1314
    fp_search_sync(rt, ctx);  // :1315
    fp_profile_exit(0);       // :1314 scope exit
    fp_profile_enter(1);      // :1318
    if let Some(stash) = ctx.stash.as_mut() {
        stash.process(rt, p, cnum); // :1319
    }
    ctx.searches.items.clear(); // :1320
    fp_profile_exit(1);         // :1318 scope exit
}

/// :1324-:1336 `static void fp-immediate(const Mpse-Group* mpg, p, buf,
/// len)`: the DIRECT engine seat (the :1330 `mpg->get-normal-mpse()->
/// search(buf, len, rule-tree-queue, context, &start-state)` = the (i)
/// never-live seat; the `int start-state = 0` leg cited on the seat), the
/// two Profile scopes, the stash-process.
fn fp_immediate_group(
    rt: &mut FpRuntime,
    ctx: &mut FpContextSeat,
    mpg: &Rc<RefCell<MpseGroupFace>>,
    p: &FpPacketHandle,
    buf: &[u8],
    _len: u32, // the C len leg; the seat walks the slice (the SAME-bytes
               //   face cited; the C passes (buf, len) == this slice)
) {
    fp_profile_enter(0); // :1328
    // :1329 `int start-state = 0` (the engine state seat rides the never-
    //   live fn) + :1330 the search call (the landed Mpse-GROUP-Face get-
    //   normal seat is the seat the C engine sat behind — count-face only;
    //   the fire rides rt, cited)
    let _ = mpg.borrow().normal_mpse.as_ref().map(|m| m.borrow().pattern_count); // the seat-presence walk (the assert face upstream :833)
    (rt.engine_direct_search)(&mpg.borrow(), buf); // :1330 (never-live default; the rule-tree-queue MF identity = the fp_rule_tree_queue twin above)
    fp_profile_exit(0); // :1328 scope exit
    fp_profile_enter(1); // :1333
    let cnum = ctx.context_num; // :413 law read
    if let Some(stash) = ctx.stash.as_mut() {
        stash.process(rt, p, cnum); // :1334
    }
    fp_profile_exit(1); // :1333 scope exit
}

/// :1338-:1361 `static inline int fp-do-actions(omd, p)`: the :1340-:1341
/// have-match face, the per-rule-type walk, the :1347-:1348 content-length
/// sort (the SAME comparator as the :686 arm; D10 cite), the :1349 first-
/// event pick, the :1350-:1353 get-rtn/get-action/continue (the D6 fold
/// answers the continue at the seat), the :1355-:1356 Act-Info + exec, the
/// return 0.
fn fp_do_actions(rt: &mut FpRuntime, ctx: &mut FpContextSeat, _p: &FpPacketHandle) -> i32 {
    let omd = match ctx.otnx.clone() {
        Some(o) => o,
        None => return 0, // :1340 reads have_match through the null seat (the C crash arm folded, cited)
    };
    let have_match = omd.borrow().have_match;
    if !have_match {
        return 0; // :1340-:1341
    }
    // :1344 the same index-rail leg as the :620 twin above (iter_mut +
    // take; the C i only EVER indexes match_info, walked)
    let nrt = fp_conf().num_rule_types;
    let mut ob = omd.borrow_mut();
    for mi in ob.match_info.iter_mut().take(nrt) {
        if mi.i_match_count != 0 {
            mi.match_array.sort_by(sort_by_content_length); // :1347-:1348 (D10 cite)
            let otn = mi.match_array[0].clone(); // :1349
            // :1350 `const Rule-TreeNode* rtn = get-Rtn-From-Otn(otn)` —
            // the one-arg face (the 19b current-policy law)
            let rtn = get_rtn_from_otn(&otn, 0);
            let (action, selector) = match rtn.as_ref() {
                Some(r) => (r.borrow().action, r.borrow().action_selector),
                None => continue, // the C null-crash arm folded cited (:1351 derefs rtn)
            };
            if (rt.act_exec)(&otn.borrow(), action, selector) {
                continue; // :1352-:1353 the get-action null arm (D6 fold)
            }
            // :1355-:1356 the Act-Info ctor + exec legs (the seat ran them)
        }
    }
    0 // :1360
}

/// h :101 `void f-p-eval-service-group(snort::Packet*, Snort-Protocol-Id)`
/// (cc :1363-:1399): the :1365 mpse-Profile pair (the fn-BODY scope), the
/// :1366-:1369 sopg get-port-group(true, id) + null return, the init/mf-
/// install/assert trio :1372-:1375, the :1377-:1378 active-rules save +
/// CONTENT set, the :1379-:1380/:1397-:1398 policy slot save/swap/restore
/// OVER the landed policy twins (:1032/:1050 REUSE — the config-arg over-
/// load rides the cited svc seat), the :1382/:1390 print-pkt-info shipped-
/// empty legs ("file-id fast-patterns" / "file-id non-fast-patterns", the
/// //FIXIT comments kept on the strings), the :1383 FP eval (srvc=force=
/// true), the :1385 sync, the :1386-:1396 rule-Profile scope (process,
/// NON-FP eval, the :1393 do-actions, the :1395 clear), the :1397-:1398
/// restores.
pub fn fp_eval_service_group(rt: &mut FpRuntime, ctx: &mut FpContextSeat, p: &FpPacketHandle, snort_protocol_id: SnortProtocolId) {
    fp_profile_enter(0); // :1365 (the body-scope Profile — the exit pairs at :1398's scope end)
    let svc = FP_PRM_SEATS.with(|s| {
        let s = s.borrow();
        // :1366 `sc->sopgTable->get-port-group(true, snort-protocol-id)`
        s.sopg.as_ref().and_then(|t| t.get_port_group(true, snort_protocol_id))
    });
    let svc = match svc {
        Some(g) => g,
        None => {
            fp_profile_exit(0); // :1365 scope exit (the C dtor on the early return, D2)
            return; // :1368-:1369
        }
    };

    let cnum = ctx.context_num; // :413 law read
    fp_init_match_info(ctx); // :1372
    ctx.searches.mf = Some(fp_rule_tree_queue); // :1373
    debug_assert!(ctx.searches.items.is_empty(), ":1375 assert(!c->searches.items.size())");

    let actv_rules = fp_get_detects(ctx); // :1377 save
    fp_set_detects(ctx, ACTIVE_RULES_CONTENT); // :1378 (`c->active-rules = Ips-Context::CONTENT`)
    let ips_policy = get_ips_policy(); // :1379 (the landed :1032 slot REUSE)
    set_ips_policy((rt.svc_policy_slot)()); // :1380 the get-ips-policy(CONF) overload face (never landed; the cited seat answers)

    fp_print_pkt_info(p, "file_id fast-patterns"); // :1382 //FIXIT (the C comment kept)
    fp_eval_header_sw(rt, ctx, &svc.borrow(), p, false, FpTask::Fp as u8, (true, true)); // :1383 (srvc=true, force=true)
    fp_search_sync(rt, ctx); // :1385
    fp_profile_enter(1); // :1387
    if let Some(stash) = ctx.stash.as_mut() {
        stash.process(rt, p, cnum); // :1388
    }
    fp_print_pkt_info(p, "file_id non-fast-patterns"); // :1390 //FIXIT
    fp_eval_header_sw(rt, ctx, &svc.borrow(), p, false, FpTask::NonFp as u8, (true, false)); // :1391
    fp_do_actions(rt, ctx, p); // :1393
    ctx.searches.items.clear(); // :1395
    fp_profile_exit(1); // :1387 scope exit

    fp_set_detects(ctx, actv_rules); // :1397 restore
    set_ips_policy(ips_policy); // :1398 (the landed :1050 slot REUSE)
    fp_profile_exit(0); // :1365 body-scope exit
}

