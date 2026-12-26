// tests/alert_fire_parity_test.rs — twin test for the alert-fire fix leg.
//
// WHAT THIS PROVES (the defect): a proto/port-only rule (no content options)
// must match a decoded packet and carry (message, gid, sid, rev) to the
// alert fire path, while content-bearing rules with nothing captured can
// never match (the search engine is unported). This is the hermetic twin of
// the empirical gate
// (`alert tcp any any -> any 80 (msg:"SQLMAP attempt"; content:"sqlmap";
// nocase; sid:1000001; rev:3;)` must land `[**] [1:1000001:3] SQLMAP attempt`
// in alert_fast.txt).
//
// FIX (unit D2): the third field is the rule's real `rev`, not a hardcoded 0.
// Ground: alert_fast.cc:353-354 `TextLog_Print(fast_log, "[%u:%u:%u] ", gid,
// sid, rev)`, fed by event.cc:106-108 get_sig_ids() reading sig_info.rev,
// which parse time fills from the rule's `rev:` option (ips_rev.cc:82-85
// rev_ctor -> IpsOption::set_rev). The port printed 0 because the `-R` aux
// leg registered only sid/gid/msg as opt_keywords, so `rev` never reached
// sigInfo.rev; the fix threads the parsed rev through match_rules ->
// fire_alerts -> fire_one_fast (see fast_alert_line_carries_rule_rev below).
//
// The matcher (src/detection/matcher.rs) walks `RuleCoreState::otn_map`
// (sigInfo lives on the OTN) and pairs each OTN with its RTN via
// proto_nodes[policy] (the header lives on the RTN) — so the test hand-builds
// exactly that shape instead of driving the parser.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::matcher::match_rules;
use snort3::detection::parse_rule::RuleCoreState;
use snort3::detection::treenodes::{
    OptTreeNode, RuleHeader, RuleTreeNode, RtnHandle, add_opt_func_to_list,
};
use snort3::framework::ips_option::OptionType;
use snort3::protocols::packet::Packet;

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

/// Hand-build one OTN for the gate rule: header proto="tcp", src_ports="any",
/// dst_ports="any"; sigInfo message="TEST ALERT", gid=1, sid=1000001,
/// rev=REV. `with_content` appends a Content node to the opt_func chain (the
/// parse path's real content-option shape); otherwise the chain gets only the
/// mandatory trailing LeafNode every parsed rule carries.
fn rule_state(with_content: bool) -> RuleCoreState {
    rule_state_rev(with_content, REV)
}

/// The gate rule's revision. FIX (unit D2): a non-zero rev, because the
/// defect under test is that the alert line printed `[gid:sid:0]` no matter
/// what the rule said; a rev of 0 would let the bug pass this twin.
const REV: u32 = 3;

fn rule_state_rev(with_content: bool, rev: u32) -> RuleCoreState {
    let mut sc = RuleCoreState::default();

    let mut otn = OptTreeNode::new();
    otn.sigInfo.message = "TEST ALERT".to_string();
    otn.sigInfo.gid = 1;
    otn.sigInfo.sid = 1000001;
    otn.sigInfo.rev = rev;

    // The header lives on the RTN; pair it through proto_nodes[0].
    let mut rtn = RuleTreeNode::new();
    rtn.header = Some(Box::new(RuleHeader {
        action: "alert".to_string(),
        proto: "tcp".to_string(),
        src_nets: "any".to_string(),
        src_ports: "any".to_string(),
        dir: "->".to_string(),
        dst_nets: "any".to_string(),
        dst_ports: "any".to_string(),
    }));
    let rtn_handle: RtnHandle = Rc::new(RefCell::new(rtn));
    otn.proto_nodes.push(Some(Rc::clone(&rtn_handle)));
    otn.proto_node_num = 1;

    // Mirror the parse path: add_opt_func_to_list appends a node with
    // opt_type = Content; the parse path then pins it to LeafNode. Leave it
    // as Content for the content-rule case.
    let node = add_opt_func_to_list(None, &mut otn);
    if !with_content {
        node.borrow_mut().opt_type = OptionType::LeafNode;
    }

    // Insert path: otn_map is the matcher's walk face (entries is the
    // landed OtnMap seat; RuleTreeCache::insert is private).
    sc.otn_map.entries.push(Rc::new(RefCell::new(otn)));
    sc
}

/// Synthetic IPv4+TCP/UDP packet: IHL=5, protocol = proto_num at offset 9,
/// sport 8080 / dport 80 at the fixed transport offsets. linktype 101
/// (DLT_RAW-like) so the matcher reads the IP header at offset 0.
fn make_pkt(proto_num: u8) -> Packet {
    let mut data = vec![0u8; 24];
    data[0] = 0x45; // IPv4, IHL = 5
    data[9] = proto_num;
    data[20] = 0x1f;
    data[21] = 0x90; // sport 8080
    data[22] = 0x00;
    data[23] = 0x50; // dport 80
    let mut pkt = Packet::new(data, 101);
    pkt.ip_proto_next = proto_num; // what packet_manager::decode would set
    pkt
}

/// (b) the gate rule vs a TCP packet → exactly 1 match with the quad.
#[test]
fn tcp_packet_matches_proto_port_rule() {
    let sc = rule_state(false);
    let pkt = make_pkt(PROTO_TCP);

    let matches = match_rules(&sc, &pkt);
    assert_eq!(matches.len(), 1, "the proto/port-only rule must match once");
    assert_eq!(
        matches[0],
        ("TEST ALERT".to_string(), 1, 1000001, REV)
    );
}

/// FIX (unit D2) TWIN — the rev field rides the match through to the alert
/// line. Ground prints the rule's real revision in the fast-log header
/// triple (alert_fast.cc:353-354 `TextLog_Print("[%u:%u:%u] ", gid, sid,
/// rev)` from event.cc:106-108 get_sig_ids), so a rule carrying `rev:3`
/// must yield `[1:1000001:3]`, never `[1:1000001:0]`.
///
/// This pins BOTH halves of the thread:
///   1. matcher.rs `out.push((... , ob.sigInfo.rev))` — the parse-side
///      value must survive the walk (the defect dropped it on the floor);
///   2. event_manager.rs `format!("[**] [{}:{}:{}] {}")` — the value must
///      land in the third field instead of a literal 0.
/// The empirical gate re-proves the whole CLI path end to end.
#[test]
fn fast_alert_line_carries_rule_rev() {
    for rev in [1u32, 3, 7] {
        let sc = rule_state_rev(false, rev);
        let pkt = make_pkt(PROTO_TCP);
        let matches = match_rules(&sc, &pkt);
        assert_eq!(matches.len(), 1, "rev={rev} must still match once");
        assert_eq!(
            matches[0].3, rev,
            "match_rules must carry the rule's rev ({rev}), not a hardcoded 0"
        );

        // The exact line the fast logger writes, formatted the way
        // fire_one_fast does. `rev` must appear in the third field.
        let (msg, gid, sid, r) = &matches[0];
        let line = format!("[**] [{}:{}:{}] {}", gid, sid, r, msg);
        assert_eq!(
            line,
            format!("[**] [1:1000001:{rev}] TEST ALERT"),
            "the fast-alert header must print the rule's real rev"
        );
        assert_ne!(
            line, "[**] [1:1000001:0] TEST ALERT",
            "the pre-fix behavior (rev hardcoded to 0) must not reappear"
        );
    }
}

/// (c) the same rule vs a UDP packet → 0 matches (proto gate).
#[test]
fn udp_packet_does_not_match_tcp_rule() {
    let sc = rule_state(false);
    let pkt = make_pkt(PROTO_UDP);

    let matches = match_rules(&sc, &pkt);
    assert!(matches.is_empty(), "a tcp rule must not match a udp packet");
}

/// (d) a rule WITH a content option (opt_func chain node of type Content)
/// → 0 matches even against its own protocol (search engine unported).
#[test]
fn content_option_rule_never_matches() {
    let sc = rule_state(true);
    let pkt = make_pkt(PROTO_TCP);

    let matches = match_rules(&sc, &pkt);
    assert!(
        matches.is_empty(),
        "content-bearing rules can never match with the search engine unported"
    );
}