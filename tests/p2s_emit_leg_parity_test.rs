//! P2s emit-leg parity twin: the AC engine's recorded matches are the content
//! authority for AC-expressible rules — emitted exactly once, in OTN order,
//! and NEVER for window/negate rules (whose BM recheck stays authoritative).
//!
//! WHAT THIS PROVES (unit P2s, the emit leg):
//! (a) The recorded matches resolve to the rule's real (msg, gid, sid, rev)
//!     through `p2s_emit_recorded`/`p2s_emit_collected` — the drain half of
//!     ground's stash shape (fp_detect.cc:815-:825 `rule_tree_queue` ->
//!     `MpseStash::push`, drained by `MpseStash::process`).
//! (b) AC-expressibility membership gates the drain: a rule with
//!     offset/distance/depth/negate options is compiled by the engine
//!     (compile_engine_from_rules takes EVERY non-empty literal) but its
//!     recorded hit is PRESENCE-ONLY — `p2s_emit_recorded` must NOT emit it,
//!     so a `depth:30` rule can never fire on a deep packet through this leg
//!     (the depth repro's 1-alert contract).
//! (c) NO DOUBLE-FIRE: several recorded offsets for one (gid, sid) emit ONE
//!     match (ground's match tree dedups per rule).
//! (d) Empty collector -> empty emission: the production fire path today
//!     (engine inert, `RuleGroupFace.pm_list` empty, collector never fills)
//!     drains nothing — pinned so the fallback slice cannot regress into a
//!     spurious alert.
//! (e) Output order follows OTN INSERTION order (ground's rule walk), NOT AC
//!     record order — the same contract `match_rules_with_ac` pins.
//!
//! WHY THE TWIN STOPS AT THE DECISION FACE: the end-to-end fire (file write)
//! is carried by the empirical gate — the live
//! `-A fast -R detect.rules -r http_sqlmap.pcap` run whose alert_fast.txt the
//! P2s mission captures (the same split tests/alert_fire_parity_test.rs and
//! tests/p2c_fire_leg_parity_test.rs use: hermetic matcher twin + the CLI
//! repro as the end-to-end proof).
//!
//! House MD5 block + twin conventions (tests/p2b_search_drive_parity_test.rs,
//! tests/p2c_fire_leg_parity_test.rs).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use snort3::detection::matcher::{
    ac_expressible_keys, content_search_slice, p2s_emit_collected, p2s_emit_recorded,
};
use snort3::detection::mpse_from_rules::{
    P2bMatch, compile_engine_from_rules, p2b_clear_engine, p2b_clear_matches, p2b_drive_search,
    p2b_recorded_matches, p2b_register_engine,
};
use snort3::detection::parse_rule::{LiteralContent, RuleCoreState};
use snort3::detection::treenodes::{
    OptTreeNode, RuleHeader, RuleTreeNode, RtnHandle, add_opt_func_to_list,
};
use snort3::framework::ips_option::OptionType;
use snort3::protocols::packet::Packet;

const PROTO_TCP: u8 = 6;

fn lc(pattern: &[u8], nocase: bool) -> LiteralContent {
    LiteralContent {
        pattern: pattern.to_vec(),
        nocase,
        negate: false,
        depth: 0,
        depth_set: false,
        offset: 0,
        offset_set: false,
        distance: 0,
        distance_set: false,
        feasible: true,
    }
}

fn lc_with_depth(pattern: &[u8], depth: usize) -> LiteralContent {
    LiteralContent {
        depth,
        depth_set: true,
        ..lc(pattern, true)
    }
}

/// Hand-build one content-bearing rule (OTN + RTN header + captured literal),
/// mirroring the parse path's shape (tests/p2c_fire_leg_parity_test.rs:243-:280).
fn add_content_rule(
    sc: &mut RuleCoreState,
    msg: &str,
    gid: u32,
    sid: u32,
    rev: u32,
    literals: Vec<LiteralContent>,
) {
    let mut otn = OptTreeNode::new();
    otn.sigInfo.message = msg.to_string();
    otn.sigInfo.gid = gid;
    otn.sigInfo.sid = sid;
    otn.sigInfo.rev = rev;

    let mut rtn = RuleTreeNode::new();
    rtn.header = Some(Box::new(RuleHeader {
        action: "alert".to_string(),
        proto: "tcp".to_string(),
        src_nets: "any".to_string(),
        src_ports: "any".to_string(),
        dir: "->".to_string(),
        dst_nets: "any".to_string(),
        dst_ports: "80".to_string(),
    }));
    let rtn_handle: RtnHandle = Rc::new(RefCell::new(rtn));
    otn.proto_nodes.push(Some(Rc::clone(&rtn_handle)));
    otn.proto_node_num = 1;

    let node = add_opt_func_to_list(None, &mut otn);
    node.borrow_mut().opt_type = OptionType::Content;

    sc.otn_map.entries.push(Rc::new(RefCell::new(otn)));
    sc.literal_contents_by_rule
        .insert((gid, sid), literals);
}

/// Synthetic IPv4+TCP packet (tests/p2c_fire_leg_parity_test.rs:285-:298 shape).
fn make_tcp_pkt(payload: &[u8]) -> Packet {
    let mut data = vec![0u8; 40]; // 20 IP + 20 TCP
    data[0] = 0x45;
    data[9] = PROTO_TCP;
    data[20] = 0x1f;
    data[21] = 0x90; // sport 8080
    data[22] = 0x00;
    data[23] = 0x50; // dport 80
    data[20 + 12] = 0x50; // TCP doff = 5 at transport+12
    data.extend_from_slice(payload);
    let mut pkt = Packet::new(data, 101);
    pkt.ip_proto_next = PROTO_TCP;
    pkt
}

/// Drive the REAL AC engine over the packet's content slice and return the
/// collector (same drive the spine fire-leg does, detection_engine.cc:206-:207).
fn drive(sc: &RuleCoreState, pkt: &Packet) -> Vec<P2bMatch> {
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    for (key, lcs) in sc.literal_contents_by_rule.iter() {
        table.insert(*key, lcs.clone());
    }
    let engine = compile_engine_from_rules(&table).unwrap();
    p2b_register_engine(engine);
    p2b_clear_matches();
    p2b_drive_search(content_search_slice(pkt));
    p2b_recorded_matches()
}

// ============================================================================
// (a)+(e) recorded matches resolve to msg/rev, OTN order, exactly once
// ============================================================================

#[test]
fn p2s_emit_recorded_emits_ac_expressible_rules_in_otn_order() {
    let mut sc = RuleCoreState::default();
    // Insertion order: 1000001 first (detect.rules' sid order).
    add_content_rule(&mut sc, "SQLMAP attempt", 1, 1000001, 3, vec![lc(b"sqlmap", true)]);
    add_content_rule(&mut sc, "Admin login", 1, 1000002, 1, vec![lc(b"/admin", false)]);

    // The repro packet shape: both literals present, /admin BEFORE sqlmap in
    // the payload — AC record order differs from OTN order on purpose.
    let pkt = make_tcp_pkt(b"GET /admin/login HTTP/1.1\r\nUser-Agent: sqlmap/1.0\r\n\r\n");
    let recorded = drive(&sc, &pkt);
    assert!(recorded.len() >= 2, "the AC drive must record both hits");
    // Sanity: the collector order is NOT the OTN order (payload order).
    assert!(
        recorded.iter().any(|m| m.sid == 1000002) && recorded.iter().any(|m| m.sid == 1000001),
        "both rules recorded"
    );

    let emitted = p2s_emit_recorded(&sc, &recorded);
    assert_eq!(emitted.len(), 2, "both AC-expressible rules emit exactly once");
    // OTN INSERTION order, not AC record order (same contract as P2c).
    assert_eq!(
        emitted[0],
        ("SQLMAP attempt".to_string(), 1, 1000001, 3)
    );
    assert_eq!(emitted[1], ("Admin login".to_string(), 1, 1000002, 1));
}

/// The collector wrapper drains the live thread-local seat (the face the
/// production fire path would call after the engine drive).
#[test]
fn p2s_emit_collected_drains_the_live_collector() {
    let mut sc = RuleCoreState::default();
    add_content_rule(&mut sc, "SQLMAP attempt", 1, 1000001, 3, vec![lc(b"sqlmap", true)]);

    let pkt = make_tcp_pkt(b"User-Agent: sqlmap/1.0\r\n\r\n");
    let recorded = drive(&sc, &pkt);
    assert!(!recorded.is_empty());

    let emitted = p2s_emit_collected(&sc);
    assert_eq!(emitted.len(), 1, "the live collector drains to exactly one emit");
    assert_eq!(emitted[0], ("SQLMAP attempt".to_string(), 1, 1000001, 3));
}

// ============================================================================
// (b) window/negate rules are presence-only: NEVER emitted through this leg
// ============================================================================

#[test]
fn p2s_never_emits_window_rules_on_presence() {
    // The depth repro's shape: a depth:30 rule whose literal the engine
    // compiles and records (compile_engine_from_rules takes EVERY non-empty
    // literal), but whose verdict belongs to the BM recheck — the AC hit is
    // presence-only. Emitting it here would fire a depth rule on a deep
    // packet (the exact regression depth.rules pins).
    let mut sc = RuleCoreState::default();
    add_content_rule(&mut sc, "depth30 no", 1, 2000001, 1, vec![lc_with_depth(b"sqlmap", 30)]);

    let pkt = make_tcp_pkt(b"sqlmap");
    let recorded = drive(&sc, &pkt);
    assert!(
        !recorded.is_empty(),
        "the engine DOES record the window rule's literal (presence-only)"
    );

    let emitted = p2s_emit_recorded(&sc, &recorded);
    assert!(
        emitted.is_empty(),
        "a depth-windowed rule must NOT emit through the AC leg"
    );
    // And the membership set excludes it (the suppression authority agrees).
    assert!(
        !ac_expressible_keys(&sc).contains(&(1, 2000001)),
        "ac_expressible_keys must exclude window rules"
    );
}

#[test]
fn p2s_membership_excludes_negate_and_plain_includes_literals() {
    let mut sc = RuleCoreState::default();
    add_content_rule(&mut sc, "plain", 1, 1, 1, vec![lc(b"abc", false)]);
    let mut neg = lc(b"abc", false);
    neg.negate = true;
    add_content_rule(&mut sc, "negated", 1, 2, 1, vec![neg]);

    let keys = ac_expressible_keys(&sc);
    assert!(keys.contains(&(1, 1)), "a plain literal is AC-expressible");
    assert!(
        !keys.contains(&(1, 2)),
        "a negated literal is NOT AC-expressible"
    );
}

// ============================================================================
// (c) no double-fire: repeated recorded offsets emit ONE match per rule
// ============================================================================

#[test]
fn p2s_no_double_fire_on_repeated_recorded_offsets() {
    let mut sc = RuleCoreState::default();
    add_content_rule(&mut sc, "SQLMAP attempt", 1, 1000001, 3, vec![lc(b"sqlmap", true)]);

    // Synthetic collector state: THREE recorded hits for one (gid, sid) —
    // the engine can record one per literal occurrence in the buffer.
    let recorded = vec![
        P2bMatch { gid: 1, sid: 1000001, offset: 10, literal_index: 0 },
        P2bMatch { gid: 1, sid: 1000001, offset: 40, literal_index: 0 },
        P2bMatch { gid: 1, sid: 1000001, offset: 90, literal_index: 0 },
    ];
    let emitted = p2s_emit_recorded(&sc, &recorded);
    assert_eq!(
        emitted.len(),
        1,
        "three recorded offsets for one rule must emit exactly ONE match"
    );
    assert_eq!(emitted[0], ("SQLMAP attempt".to_string(), 1, 1000001, 3));
}

// ============================================================================
// (d) empty collector -> empty emission (the production state today)
// ============================================================================

#[test]
fn p2s_empty_collector_emits_nothing() {
    let mut sc = RuleCoreState::default();
    add_content_rule(&mut sc, "SQLMAP attempt", 1, 1000001, 3, vec![lc(b"sqlmap", true)]);

    p2b_clear_matches();
    let emitted = p2s_emit_collected(&sc);
    assert!(
        emitted.is_empty(),
        "the production drain must be inert while the engine records nothing"
    );
}

// ============================================================================
// Engine hygiene between tests (thread-local seats are per-test-process).
// ============================================================================

#[test]
fn p2s_clear_engine_hygiene() {
    p2b_clear_engine();
    p2b_clear_matches();
}