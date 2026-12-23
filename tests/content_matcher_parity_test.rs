// tests/content_matcher_parity_test.rs — twin test for the interim
// literal-content matcher leg (src/detection/matcher.rs + the parse_rule.rs
// side table).
//
// WHAT THIS PROVES: a rule carrying captured literal contents (the
// RuleCoreState::literal_contents_by_rule keyed table filled at parse time)
// fires (message, gid, sid) only when its proto/port gates pass AND every
// feasible entry's pattern is found in the payload (honoring nocase /
// negate / depth). Anything infeasible, anything content-bearing with
// nothing captured, and anything failing a header gate stays no-match.
//
// Ground identity anchors (measured, for the record — see the parity twins
// literal_search_parity_test / ips_content_parity_test for the deep pins):
// the literal search face is crate::helpers::boyer_moore_search
// (LiteralSearch::search(&self, buffer) -> i32, index or -1).
//
// The matcher walks RuleCoreState::otn_map (sigInfo on the OTN) and pairs
// each OTN with its RTN via proto_nodes[policy] (the header lives on the
// RTN) — so the test hand-builds exactly that shape, mirroring
// tests/alert_fire_parity_test.rs, and injects the keyed literal table
// directly (the parse-side capture is exercised by the parser twins).

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::matcher::match_rules;
use snort3::detection::parse_rule::{LiteralContent, RuleCoreState};
use snort3::detection::treenodes::{
    OptTreeNode, RuleHeader, RuleTreeNode, RtnHandle, add_opt_func_to_list,
};
use snort3::framework::ips_option::OptionType;
use snort3::protocols::packet::Packet;

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const GID: u32 = 1;

/// One feasible plain-literal entry (the shape the parse-side capture
/// produces for a plain ASCII literal with no modifiers).
fn lit(pattern: &[u8]) -> LiteralContent {
    LiteralContent {
        pattern: pattern.to_vec(),
        nocase: false,
        negate: false,
        depth: 0,
        depth_set: false,
        feasible: true,
    }
}

/// Hand-build the state for one rule: header proto="tcp", src/dst ports as
/// given, sigInfo (msg, gid, sid). `content_node` appends a non-LeafNode
/// opt_func chain node (the hand-built content-option shape); `literals`
/// fills the keyed table (the parsed-rule content shape — production parses
/// carry no content node on the chain, only the trailing LeafNode).
fn rule_state(
    msg: &str,
    sid: u32,
    dst_ports: &str,
    content_node: bool,
    literals: Vec<LiteralContent>,
) -> RuleCoreState {
    let mut sc = RuleCoreState::default();

    let mut otn = OptTreeNode::new();
    otn.sigInfo.message = msg.to_string();
    otn.sigInfo.gid = GID;
    otn.sigInfo.sid = sid;
    otn.sigInfo.rev = 0;

    let mut rtn = RuleTreeNode::new();
    rtn.header = Some(Box::new(RuleHeader {
        action: "alert".to_string(),
        proto: "tcp".to_string(),
        src_nets: "any".to_string(),
        src_ports: "any".to_string(),
        dir: "->".to_string(),
        dst_nets: "any".to_string(),
        dst_ports: dst_ports.to_string(),
    }));
    let rtn_handle: RtnHandle = Rc::new(RefCell::new(rtn));
    otn.proto_nodes.push(Some(Rc::clone(&rtn_handle)));
    otn.proto_node_num = 1;

    let node = add_opt_func_to_list(None, &mut otn);
    if !content_node {
        node.borrow_mut().opt_type = OptionType::LeafNode;
    }

    sc.otn_map.entries.push(Rc::new(RefCell::new(otn)));
    if !literals.is_empty() {
        sc.literal_contents_by_rule.insert((GID, sid), literals);
    }
    sc
}

/// Synthetic IPv4+TCP/UDP packet: IHL=5, protocol at offset 9, sport 8080 /
/// dport 80 at the fixed transport offsets, then `payload` appended after the
/// 24-byte header. linktype 101 (DLT_RAW-like).
fn make_pkt(proto_num: u8, payload: &[u8]) -> Packet {
    let mut data = vec![0u8; 24];
    data[0] = 0x45; // IPv4, IHL = 5
    data[9] = proto_num;
    data[20] = 0x1f;
    data[21] = 0x90; // sport 8080
    data[22] = 0x00;
    data[23] = 0x50; // dport 80
    data.extend_from_slice(payload);
    let mut pkt = Packet::new(data, 101);
    pkt.ip_proto_next = proto_num; // what packet_manager::decode would set
    pkt
}

/// (i) a feasible literal entry fires when the payload contains the pattern.
#[test]
fn literal_content_fires_on_payload_hit() {
    let sc = rule_state("LIT HIT", 1000001, "any", false, vec![lit(b"HELLO")]);
    let pkt = make_pkt(PROTO_TCP, b"say HELLO world");

    let matches = match_rules(&sc, &pkt);
    assert_eq!(matches.len(), 1, "the literal rule must fire on a payload hit");
    assert_eq!(matches[0], ("LIT HIT".to_string(), GID, 1000001));
}

/// (i') the same rule against a payload WITHOUT the pattern → no match.
#[test]
fn literal_content_no_match_on_payload_miss() {
    let sc = rule_state("LIT HIT", 1000002, "any", false, vec![lit(b"HELLO")]);
    let pkt = make_pkt(PROTO_TCP, b"say GOODBYE world");

    assert!(match_rules(&sc, &pkt).is_empty(), "no pattern, no alert");
}

/// (ii) nocase: the pattern is found regardless of payload case — and only
/// with the nocase flag (case-sensitive misses mixed case).
#[test]
fn literal_content_nocase() {
    let mut nc = lit(b"HELLO");
    nc.nocase = true;
    let sc = rule_state("LIT NC", 1000003, "any", false, vec![nc]);
    let pkt = make_pkt(PROTO_TCP, b"say hello WORLD");

    assert_eq!(match_rules(&sc, &pkt).len(), 1, "nocase must match mixed case");

    let sc_cs = rule_state("LIT CS", 1000004, "any", false, vec![lit(b"HELLO")]);
    assert!(
        match_rules(&sc_cs, &pkt).is_empty(),
        "case-sensitive must not match mixed case"
    );
}

/// (iii) negate inverts: fires when the pattern is ABSENT, no-match when
/// present.
#[test]
fn literal_content_negate_inverts() {
    let mut neg = lit(b"EVIL");
    neg.negate = true;

    // Pattern absent -> the negated entry matches -> rule fires.
    let sc = rule_state("LIT NEG", 1000005, "any", false, vec![neg.clone()]);
    let pkt = make_pkt(PROTO_TCP, b"say HELLO world");
    assert_eq!(match_rules(&sc, &pkt).len(), 1, "negate fires on absence");

    // Pattern present -> negated entry fails -> no match.
    let sc2 = rule_state("LIT NEG", 1000005, "any", false, vec![neg]);
    let pkt2 = make_pkt(PROTO_TCP, b"say EVIL world");
    assert!(match_rules(&sc2, &pkt2).is_empty(), "negate must not fire on presence");
}

/// (iv) depth bounds the search window: with a generous depth the pattern is
/// found and the rule fires; tightening depth so the window stops before the
/// pattern excludes it (same packet, only depth differs).
#[test]
fn literal_content_depth_bounds_window() {
    // Packet: 24-byte IP/TCP header, then "HELLO WORLD" as payload. The
    // "HELLO" pattern sits at buffer offset 24 (payload start).
    let mut data = vec![0u8; 24];
    data[0] = 0x45;
    data[9] = PROTO_TCP;
    data[20] = 0x1f;
    data[21] = 0x90;
    data[22] = 0x00;
    data[23] = 0x50;
    data.extend_from_slice(b"HELLO WORLD");
    let mut pkt = Packet::new(data, 101);
    pkt.ip_proto_next = PROTO_TCP; // buffer length = 24 + 11 = 35

    // Generous depth (>= buffer length): window covers the whole buffer, the
    // pattern at offset 24 is found -> fires.
    let mut wide = lit(b"HELLO");
    wide.depth = 1000;
    wide.depth_set = true;
    let sc_wide = rule_state("LIT DEPTH", 1000006, "any", false, vec![wide]);
    assert_eq!(
        match_rules(&sc_wide, &pkt).len(),
        1,
        "a generous depth must include the pattern"
    );

    // Tight depth (header only): window = data[..24] stops before the pattern
    // at offset 24 -> excluded -> no match.
    let mut tight = lit(b"HELLO");
    tight.depth = 24;
    tight.depth_set = true;
    let sc_tight = rule_state("LIT DEPTH", 1000007, "any", false, vec![tight]);
    assert!(
        match_rules(&sc_tight, &pkt).is_empty(),
        "depth must exclude a pattern beyond the window"
    );
}

/// (v) any infeasible entry keeps the rule a no-match even when the payload
/// contains the pattern (honest no-match posture).
#[test]
fn literal_content_infeasible_entry_never_fires() {
    let mut bad = lit(b"HELLO");
    bad.feasible = false;
    let sc = rule_state("LIT BAD", 1000008, "any", false, vec![bad]);
    let pkt = make_pkt(PROTO_TCP, b"say HELLO world");

    assert!(
        match_rules(&sc, &pkt).is_empty(),
        "infeasible entries keep the rule no-match"
    );
}

/// (vi) a content-bearing rule with NOTHING captured (regex-only / unparsed:
/// content node on the opt_func chain, keyed table empty) → no match —
/// unchanged behavior.
#[test]
fn content_options_without_capture_stay_skipped() {
    let sc = rule_state("REGEX ONLY", 1000009, "any", true, vec![]);
    let pkt = make_pkt(PROTO_TCP, b"say HELLO world");

    assert!(
        match_rules(&sc, &pkt).is_empty(),
        "content options with no captured literals must stay skipped"
    );
}

/// (vii) proto/port gates still respected for content rules: a tcp rule does
/// not match a udp packet, and a dst-port mismatch suppresses the alert even
/// when the payload contains the pattern.
#[test]
fn content_rule_respects_proto_and_port_gates() {
    // Proto gate: tcp rule vs udp packet.
    let sc = rule_state("LIT GATE", 1000010, "any", false, vec![lit(b"HELLO")]);
    let pkt_udp = make_pkt(PROTO_UDP, b"say HELLO world");
    assert!(
        match_rules(&sc, &pkt_udp).is_empty(),
        "a tcp rule must not match a udp packet"
    );

    // Port gate: dst 80 matches the synthetic packet; dst 22 does not.
    let sc80 = rule_state("LIT GATE", 1000011, "80", false, vec![lit(b"HELLO")]);
    let pkt = make_pkt(PROTO_TCP, b"say HELLO world");
    assert_eq!(match_rules(&sc80, &pkt).len(), 1, "dst 80 gate must pass");

    let sc22 = rule_state("LIT GATE", 1000012, "22", false, vec![lit(b"HELLO")]);
    assert!(
        match_rules(&sc22, &pkt).is_empty(),
        "dst 22 must not match a packet to dport 80"
    );
}

/// ALL-entries rule: multiple feasible entries fire only when every pattern
/// is present.
#[test]
fn literal_content_requires_all_entries() {
    let sc = rule_state(
        "LIT BOTH",
        1000013,
        "any",
        false,
        vec![lit(b"HELLO"), lit(b"WORLD")],
    );
    let both = make_pkt(PROTO_TCP, b"say HELLO WORLD");
    assert_eq!(match_rules(&sc, &both).len(), 1, "both patterns -> fire");

    let one = make_pkt(PROTO_TCP, b"say HELLO there");
    assert!(
        match_rules(&sc, &one).is_empty(),
        "one missing pattern -> no match"
    );
}