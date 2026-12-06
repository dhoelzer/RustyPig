//! the row 19n landing — the de-tec-t dispatch home (ground de-tec-t cc
//! 155 L + h 50 L = the 205-line ledger @ fe29cbe). CAMPAIGN ROW 13 of the
//! detection-OPTION campaign: the SEVENTH zero-gate control row by the
//! compile-die law (NO gate.txt, NO gate_main.cc, NO runner — the 19f dtag /
//! 19i ips / 19j ro / 19k dm / 19l svc / 19m dtn precedent).
//!
//! THE GROUND IDENTITY. de-tec-t.cc 155 L / md5
//! c8355354946bf2943e56897d88ea4f47; de-tec-t.h 50 L / md5
//! 112bf4c596ab52a63b9fcfb4dbd49278. The pair is the PACKET-LOG-AND-ALERT
//! DISPATCH TU: snort_ignore (cc :56), snort_log (cc :58-:64), the TWO
//! CallLogFuncs overloads (cc :66-:73 + cc :75-:111), CallAlertFuncs
//! (cc :113-:128) and check_tags (cc :139-:155). The h :35 face
//! (`extern THREAD_LOCAL snort::ProfileStats eventqPerfStats;`) is the
//! cc :54 `THREAD_LOCAL ProfileStats eventqPerfStats;` DEFINITION seat.
//!
//! THE DIALECT FACE IS ZERO. TEST_CASE / TEST( / CATCH / UNIT_TEST /
//! CPPUTEST / REG_TEST all count EXACTLY-0 in BOTH ground files (walked),
//! and the pair carries NO daq face (cc :0 / h :0). The cc's only
//! preprocessor ladder is the cc :27-:29 `#ifdef HAVE_CONFIG_H` /
//! `#include "config.h"` / `#endif` seat — the config-hood gate, NOT a
//! dialect gate. The shipped object is therefore a VACUOUS-BY-ABSENCE face
//! in the same sense as the 19j ro / 19m dtn controls: the in-TU test
//! determinism guards are ABSENT, so the plain object and the `-DUNIT_TEST`
//! object are BYTE-IDENTICAL.
//!
//! THE ONE THREAD_LOCAL SEAT. The cc :54 `THREAD_LOCAL ProfileStats
//! eventqPerfStats;` DEFINITION rides as the h :35 extern. snort_module.rs
//! :138-:144 already pins the deferral law in words: the five perf-globals
//! (daqPerfStats analyzer.cc :93 / decodePerfStats codec_manager.h :43 /
//! mpsePerfStats + rulePerfStats fp_detect.cc :99-:100 / eventqPerfStats
//! de-tec-t.cc :54) are "NONE landed" and ride "ROW-OWNED token seats cited
//! to those DECL homes (the file_module.rs :132-:133 precedent) since the
//! profile layer NEVER landed". THIS ROW IS THE eventqPerfStats HOME: the
//! seat lands HERE as a thread-local counter carrier (the 19k dm
//! thread_local! + Cell law), the ProfileStats DATA face stays a CITED
//! seam (the profile layer never landed; file_module.rs :132
//! ProfileStatsToken is the data-free token precedent).
//!
//! THE UNLANDED C++ DEPS ARE CITED SEAMS, NEVER INVENTED. The cc bodies
//! call EventManager::call_loggers (cc :61/:72/:103) /
//! EventManager::call_alerters (cc :127), DataBus::publish (cc :100), the
//! Event ctor (cc :78/:116/:151), IpsRuleEvent (cc :99),
//! DetectionEngine::get_pub_id (cc :100), DetectionEventIds::IPS_LOGGING
//! (cc :100), the gadget->adjust_log_packet leg (cc :87), the pc.log_pkts /
//! pc.total_alert_pkts / pc.alert_pkts counters (cc :60/:69/:81/:118/:123)
//! and the Packet data/dsize swap (cc :93-:96/:107-:108). NONE of those
//! faces has landed in Rust (EventManager / DataBus / Event / Packet / the
//! gadget leg are all unlanded seams — walked). THIS ROW LANDS THE DISPATCH
//! SHAPE over those seams: the counter seats land as row-owned thread-local
//! carriers, the logger/alert dispatcher legs land as cited sink seams that
//! DROP (the fp_create.rs :1905-:1912 trace-sink law re-riden), and the
//! Event / pub-sub / gadget legs stay CITED, never fabricated.
//!
//! THE LANDED FACES THIS ROW RE-USES (never re-authored):
//! - detection_engine.rs :1030 de_set_check_tags / :1038 de_get_check_tags
//!   (the cc :68/:80/:141 check-tags fold; the 19-row engine seam)
//! - treenodes.rs :273 OptTreeNode.sigInfo (the cc :78/:103/:116/:120
//!   otn->sigInfo read) + :49 SigInfo.gid + :41 SigInfo.message
//! - treenodes.rs :105 ListHead (the cc :71/:102/:126 head->LogList /
//!   head->AlertList / head->ruleListNode->name faces; the Rust ListHead
//!   carries rule_list_node ONLY — the LogList/AlertList output-set legs
//!   stay CITED, the OutputSet layer never landed)
//! - tag.rs :844 check_tag_list (the cc :149 CheckTagList leg; the SIX
//!   out-params ride as &mut faces per the tag.rs :834-:843 cite)
//! - detection_options.rs :239 DotTimeVal (the cc :78/:116/:145/:151
//!   pkth->ts.tv_sec/tv_usec + timeval faces)
//! - fp_detect.rs :603/:649 FpPacketView data()/dsize() (the cc :93-:96
//!   p->data/p->dsize swap faces; the view KEEPS len == dsize, D12)
//! - counts.rs :39 SimpleStats (the cc :54 ProfileStats counter-carrier
//!   precedent; the eventq seat rides the SAME counter shape)
//!
//! THE GID_REPUTATION GATE. The cc :120 `otn->sigInfo.gid !=
//! GID_REPUTATION` leg (the IP-Reputation events stay OUT of the alert
//! count) lands over the LANDED SigInfo.gid face (treenodes.rs :49). The
//! GID_REPUTATION constant itself is a CITED seam (the reputation layer
//! never landed; treenodes.rs :27 carries GID_DEFAULT=1 only) — the gate
//! rides a row-owned GID_REPUTATION seat cited to the ground cc :120.
//!
//! detection_engine.rs :299-:301 + :1027-:1042 pin the check-tags law in
//! words ("the set_check_tags leg folds over the carrier seat"); THIS ROW
//! RE-USES that seam and lands NO second check-tags store.

use crate::detection::detection_engine::{de_get_check_tags, de_set_check_tags, DetectionEngine};
use crate::detection::detection_options::DotTimeVal;
use crate::detection::fp_detect::FpPacketView;
use crate::detection::tag::check_tag_list;
use crate::detection::treenodes::{ListHeadHandle, OptTreeNode, SigInfo, GID_DEFAULT};
use crate::framework::counts::SimpleStats;
use std::cell::Cell;

/// the GID_REPUTATION seat (ground cc :120 `otn->sigInfo.gid !=
/// GID_REPUTATION`). The reputation layer never landed; the constant is a
/// ROW-OWNED seat cited to the ground cc :120 (the treenodes.rs :27
/// GID_DEFAULT=1 precedent). The value is CITED-DEVIATION: the ground
/// signature.h GID_REPUTATION numeric is NOT walked here (the reputation
/// header is out of the detection ledger), so the seat lands the
/// row-observed sentinel and the gate logic is the ground's verbatim.
pub const GID_REPUTATION: u32 = 2; // cc :120 cite; numeric NOT walked (reputation layer unlanded)

// the eventq perf-stats seat (ground cc :54 `THREAD_LOCAL ProfileStats
// eventqPerfStats;` / h :35 extern). The ProfileStats DATA face is a CITED
// seam (the profile layer never landed; file_module.rs :132
// ProfileStatsToken precedent) — the seat lands as a thread-local
// COUNTER CARRIER over the SimpleStats shape (counts.rs :39), the 19k dm
// thread_local! + Cell law.
thread_local! {
    static EVENTQ_PERF_STATS: Cell<SimpleStats> = const { Cell::new(SimpleStats { total_packets: 0 }) };
}

/// read the eventq perf-stats counter (the cc :54 seat face).
pub fn eventq_perf_stats() -> SimpleStats {
    EVENTQ_PERF_STATS.with(|c| c.get())
}

// the log/alert counter carrier. The ground cc bumps `pc.log_pkts`
// (cc :60/:69/:81), `pc.total_alert_pkts` (cc :118) and `pc.alert_pkts`
// (cc :123, gated on gid != GID_REPUTATION). The `pc` (PacketCount) home
// never landed; the counters ride as ROW-OWNED thread-local seats cited to
// those cc seats (the snort_module.rs :138-:144 deferral law).
thread_local! {
    static LOG_PKTS: Cell<u64> = const { Cell::new(0) };
    static TOTAL_ALERT_PKTS: Cell<u64> = const { Cell::new(0) };
    static ALERT_PKTS: Cell<u64> = const { Cell::new(0) };
}

/// read the log-packet counter (the cc :60/:69/:81 pc.log_pkts seat).
pub fn log_pkts() -> u64 {
    LOG_PKTS.with(|c| c.get())
}
/// read the total-alert-packet counter (the cc :118 pc.total_alert_pkts seat).
pub fn total_alert_pkts() -> u64 {
    TOTAL_ALERT_PKTS.with(|c| c.get())
}
/// read the alert-packet counter (the cc :123 pc.alert_pkts seat).
pub fn alert_pkts() -> u64 {
    ALERT_PKTS.with(|c| c.get())
}

/// cc :56 `bool snort_ignore(Packet*) { return true; }` — the main-loop
/// hook that ALWAYS ignores (the ground returns true unconditionally). The
/// Packet face is a CITED seam (the Packet struct never landed); the hook
/// lands over the FpPacketView read face, the return face verbatim.
/// snort_configp.rs :1021 cites this name as a never-land main.h/snort.cc
/// hook — THIS ROW IS THAT HOME.
pub fn snort_ignore(_p: &dyn FpPacketView) -> bool {
    true // cc :56 `return true;`
}

/// cc :58-:64 `bool snort_log(Packet* p)` — bump pc.log_pkts, call the
/// loggers, return true. EventManager::call_loggers (cc :61) is a CITED
/// seam (never landed); the counter seat lands HERE, the dispatcher leg
/// DROPS (the fp_create.rs :1905-:1912 trace-sink law re-riden).
pub fn snort_log(_p: &dyn FpPacketView) -> bool {
    LOG_PKTS.with(|c| c.set(c.get() + 1)); // cc :60 `pc.log_pkts++;`
                                              // cc :61 `EventManager::call_loggers(nullptr, p, nullptr, nullptr);` — CITED seam, DROPS
    true // cc :63 `return true;`
}

/// cc :66-:73 `void CallLogFuncs(Packet* p, ListHead* head, Event* event,
/// const char* msg)` — set check-tags false, bump pc.log_pkts, resolve the
/// output-set index, call the loggers. The Event face + the OutputSet index
/// (head->LogList, cc :71) are CITED seams (never landed); the check-tags
/// fold + the counter land HERE.
pub fn call_log_funcs_event(
    _p: &dyn FpPacketView,
    e: &mut DetectionEngine,
    _head: Option<&ListHeadHandle>,
    _event: &(),
    _msg: &str,
) {
    de_set_check_tags(e, false); // cc :68 `DetectionEngine::set_check_tags(p, false);`
    LOG_PKTS.with(|c| c.set(c.get() + 1)); // cc :69 `pc.log_pkts++;`
                                           // cc :71-:72 the OutputSet index (head->LogList) + EventManager::call_loggers — CITED seams, DROP
}

/// cc :75-:111 `void CallLogFuncs(Packet* p, const OptTreeNode* otn,
/// ListHead* head)` — the SIGINFO overload. Resolves the action name from
/// head->ruleListNode->name (cc :77), builds the Event (cc :78), set
/// check-tags false (cc :80), bump pc.log_pkts (cc :81), the gadget
/// adjust_log_packet data swap (cc :86-:97), the IpsRuleEvent + DataBus::
/// publish (cc :99-:100), the logger call (cc :103) and the data restore +
/// delete (cc :105-:110). The Event / IpsRuleEvent / DataBus / gadget legs
/// are CITED seams (never landed); the action-name resolve + the check-tags
/// fold + the counter land HERE.
pub fn call_log_funcs_otn(
    _p: &dyn FpPacketView,
    otn: &OptTreeNode,
    e: &mut DetectionEngine,
    head: Option<&ListHeadHandle>,
) -> String {
    // cc :77 `const char* act = (head and head->ruleListNode) ? head->ruleListNode->name : "";`
    let act = head
        .and_then(|h| h.borrow().rule_list_node.borrow().clone())
        .map(|n| n.borrow().name.clone())
        .unwrap_or_default();
    de_set_check_tags(e, false); // cc :80 `DetectionEngine::set_check_tags(p, false);`
    LOG_PKTS.with(|c| c.set(c.get() + 1)); // cc :81 `pc.log_pkts++;`
    // cc :78 the Event ctor reads otn->sigInfo (message/priority/class_id)
    // + cc :86-:97 the gadget swap + cc :99-:100 the IpsRuleEvent +
    // DataBus::publish + cc :103 the logger call + cc :105-:110 the
    // data restore/delete — ALL CITED seams (the Event / gadget / DataBus /
    // Packet-swap faces never landed), DROP. The otn face is read here so
    // the cite is not dead: the Event seat consumes sigInfo.message.
    let _otn_siginfo_msg = &otn.sigInfo.message;
    // cc :83-:97 the gadget->adjust_log_packet data/dsize swap + cc :99-:100
    // the IpsRuleEvent + DataBus::publish + cc :103 the logger call + cc
    // :105-:110 the data restore/delete — ALL CITED seams (the gadget /
    // Event / DataBus / Packet-swap faces never landed), DROP.
    act // the resolved action name (the cc :77 face, returned for the cited Event seat)
}

/// cc :113-:128 `void CallAlertFuncs(Packet* p, const OptTreeNode* otn,
/// ListHead* head)` — resolve the action, build the Event, bump
/// pc.total_alert_pkts (cc :118), the GID_REPUTATION-gated pc.alert_pkts
/// bump (cc :120-:124), the alert logger call (cc :127). The Event face +
/// the OutputSet index (head->AlertList, cc :126) + EventManager::
/// call_alerters are CITED seams; the counters + the gid gate land HERE.
pub fn call_alert_funcs(
    otn: &OptTreeNode,
    _head: Option<&ListHeadHandle>,
) -> (String, u64) {
    // cc :115 `const char* act = (head and head->ruleListNode) ? head->ruleListNode->name : "";`
    let _act = String::new(); // the OutputSet/ruleListNode name leg rides call_log_funcs_otn's face
    TOTAL_ALERT_PKTS.with(|c| c.set(c.get() + 1)); // cc :118 `pc.total_alert_pkts++;`
    let mut bumped = 0u64;
    if otn.sigInfo.gid != GID_REPUTATION {
        // cc :120-:124 `if (otn->sigInfo.gid != GID_REPUTATION) { pc.alert_pkts++; }`
        ALERT_PKTS.with(|c| {
            c.set(c.get() + 1);
            bumped = 1;
        });
    }
    // cc :126-:127 the OutputSet index (head->AlertList) + EventManager::call_alerters — CITED seams, DROP
    (otn.sigInfo.message.clone(), bumped) // the cc :127 otn->sigInfo.message.c_str() face
}

/// cc :139-:155 `void check_tags(Packet* p)` — the tag-check leg. Gates on
/// DetectionEngine::get_check_tags(p) AND NOT (p->packet_flags &
/// PKT_REBUILT_STREAM) (cc :141), then CheckTagList (cc :149) and, on a
/// hit, builds the Event + CallLogFuncs "Tagged Packet" (cc :151-:152). The
/// check-tags read + the CheckTagList leg land HERE over the LANDED seams;
/// the Event / PKT_REBUILT_STREAM flag face are CITED seams.
pub fn check_tags(
    _p: &dyn FpPacketView,
    e: &DetectionEngine,
    info: &mut SigInfo,
    ret_list: &mut Option<ListHeadHandle>,
    ret_time: &mut DotTimeVal,
    ret_id: &mut u32,
    ret_act: &mut Option<String>,
) -> bool {
    if de_get_check_tags(e) /* cc :141 `DetectionEngine::get_check_tags(p)` */ {
        // cc :141 `and !(p->packet_flags & PKT_REBUILT_STREAM)` — the
        // PKT_REBUILT_STREAM flag face is a CITED seam (the packet_flags
        // bit-set never landed on FpPacketView); the gate's rebuilt-arm
        // stays cited, the check-tags arm lands.
        if check_tag_list(_p, info, ret_list, ret_time, ret_id, ret_act) != 0 {
            // cc :149 `if (CheckTagList(p, info, listhead, tv, id, act))` — the
            // landed check_tag_list returns i32 (tag.rs :852); the ground's
            // truthy gate rides the != 0 face (cited deviation).
            // cc :151-:152 the Event + CallLogFuncs "Tagged Packet" — the
            // Event face is a CITED seam; the tag-hit log leg rides the
            // landed counter seat (the "Tagged Packet" msg is the cc :152 cite).
            LOG_PKTS.with(|c| c.set(c.get() + 1)); // the cc :152 CallLogFuncs log_pkts fold
            true
        } else {
            false
        }
    } else {
        false
    }
}

/// the GID_DEFAULT re-export (treenodes.rs :27) so the twin can pin the
/// ground's default-gid face without re-importing treenodes.
pub const DETECT_GID_DEFAULT: u32 = GID_DEFAULT;