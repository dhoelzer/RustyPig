// tests/alert_fire_parity_test.rs — twin test for the alert-fire fix leg.
//
// WHAT THIS PROVES (the defect): a proto/port-only rule (no content options)
// must match a decoded packet and carry (message, gid, sid) to the alert
// fire path, while content-bearing rules can never match (the search engine
// is unported). This is the hermetic twin of the empirical gate
// (`alert tcp any any -> any any (msg:"TEST ALERT"; sid:1000001; rev:1;)`
// must land `[**] [1:1000001:0] TEST ALERT` in alert_fast.txt).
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
/// dst_ports="any"; sigInfo message="TEST ALERT", gid=1, sid=1000001, rev=0.
/// `with_content` appends a Content node to the opt_func chain (the parse
/// path's real content-option shape); otherwise the chain gets only the
/// mandatory trailing LeafNode every parsed rule carries.
fn rule_state(with_content: bool) -> RuleCoreState {
    let mut sc = RuleCoreState::default();

    let mut otn = OptTreeNode::new();
    otn.sigInfo.message = "TEST ALERT".to_string();
    otn.sigInfo.gid = 1;
    otn.sigInfo.sid = 1000001;
    otn.sigInfo.rev = 0;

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

/// (b) the gate rule vs a TCP packet → exactly 1 match with the triple.
#[test]
fn tcp_packet_matches_proto_port_rule() {
    let sc = rule_state(false);
    let pkt = make_pkt(PROTO_TCP);

    let matches = match_rules(&sc, &pkt);
    assert_eq!(matches.len(), 1, "the proto/port-only rule must match once");
    assert_eq!(matches[0], ("TEST ALERT".to_string(), 1, 1000001));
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