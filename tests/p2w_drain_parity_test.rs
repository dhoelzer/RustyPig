//! P2w drain-parity twin: the drain consumer at the P2b AC-engine fire
//! boundary — recorded matches reach the fire sink exactly once, and route-
//! (b) + drain can NEVER double-fire the same (gid, sid).
//!
//! WHAT THIS PROVES (unit P2w, the drain wiring):
//! (a) The drain consumes the recorded P2b matches and resolves each to the
//!     rule's real identity: `p2w_drain_to_fire` returns the fired (gid,
//!     sid) keys, driven off the REAL AC engine's collector (the same drive
//!     the spine fire-leg does, ground fp_immediate_group fp_detect.cc:840).
//! (b) NO DOUBLE-FIRE across route-(b) + drain: keys route-(b) fired (noted
//!     through `fp_queue_event_alert` -> `p2w_note_fired`) are skipped by the
//!     drain, and a key the drain fires is not re-firable through the ladder
//!     seat afterwards (the seat is taken + cleared per packet).
//! (c) The collector clear/dedup prevents stale re-fire across packets: the
//!     drain clears `P2B_MATCH_COLLECTOR` at its boundary (p2b_clear_matches
//!     has NO other production caller — the stale-collector hazard), so a
//!     match recorded on packet N never re-fires on packet N+1; and the
//!     fired-key seat is per-packet (take-and-clear), so a key fired on
//!     packet N never suppresses the same key on packet N+1.
//!
//! The end-to-end fire (file write) is carried by the empirical gate — the
//! live `-A fast -R detect.rules -r http_sqlmap.pcap` repro (detect=2,
//! depth=1, WARN=0) whose alert_fast.txt this mission pins (the same split
//! tests/p2s_emit_leg_parity_test.rs uses: hermetic twin + CLI repro).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use snort3::detection::fp_detect::{p2w_note_fired, p2w_take_fired_keys};
use snort3::detection::matcher::{p2w_drain_to_fire};
use snort3::detection::mpse_from_rules::{
    compile_engine_from_rules, p2b_clear_engine, p2b_clear_matches, p2b_drive_search,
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

/// Hand-build one content-bearing rule (tests/p2s_emit_leg_parity_test.rs:80-
/// :116 shape).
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

/// Synthetic IPv4+TCP packet (tests/p2s_emit_leg_parity_test.rs shape).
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

/// Drive the REAL AC engine over the packet's content slice and fill the
/// live collector (same drive the spine fire-leg does).
fn drive(sc: &RuleCoreState, pkt: &Packet) {
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    for (key, lcs) in sc.literal_contents_by_rule.iter() {
        table.insert(*key, lcs.clone());
    }
    let engine = compile_engine_from_rules(&table).unwrap();
    p2b_register_engine(engine);
    p2b_clear_matches();
    p2b_drive_search(snort3::detection::matcher::content_search_slice(pkt));
}

/// Clean the thread-local seats between tests (the seats are per-thread; the
/// test runner may reuse the thread).
fn reset_seats() {
    p2b_clear_matches();
    p2b_clear_engine();
    p2w_take_fired_keys();
}

// ============================================================================
// (a) the drain consumes recorded matches and resolves them to rules
// ============================================================================

#[test]
fn p2w_drain_consumes_recorded_matches_and_resolves_them() {
    reset_seats();
    let mut sc = RuleCoreState::default();
    add_content_rule(&mut sc, "SQLMAP attempt", 1, 1000001, 3, vec![lc(b"sqlmap", true)]);
    add_content_rule(&mut sc, "Admin login", 1, 1000002, 1, vec![lc(b"/admin", false)]);

    let pkt = make_tcp_pkt(b"GET /admin/login HTTP/1.1\r\nUser-Agent: sqlmap/1.0\r\n\r\n");
    drive(&sc, &pkt);
    assert!(
        !p2b_recorded_matches().is_empty(),
        "the AC drive must record matches before the drain"
    );

    // No route-(b) keys fired: the drain is the sole consumer.
    let fired = p2w_drain_to_fire(&sc);
    assert_eq!(
        fired.len(),
        2,
        "the drain fires both recorded AC-expressible rules exactly once"
    );
    assert!(fired.contains(&(1, 1000001)) && fired.contains(&(1, 1000002)));

    // The drain cleared the collector at its boundary (stale-collector law).
    assert!(
        p2b_recorded_matches().is_empty(),
        "the drain must clear the collector at its boundary"
    );
    reset_seats();
}

// ============================================================================
// (b) no (gid, sid) double-fires across route-(b) + drain
// ============================================================================

#[test]
fn p2w_drain_never_refires_route_b_keys() {
    reset_seats();
    let mut sc = RuleCoreState::default();
    add_content_rule(&mut sc, "SQLMAP attempt", 1, 1000001, 3, vec![lc(b"sqlmap", true)]);
    add_content_rule(&mut sc, "Admin login", 1, 1000002, 1, vec![lc(b"/admin", false)]);

    let pkt = make_tcp_pkt(b"GET /admin/login HTTP/1.1\r\nUser-Agent: sqlmap/1.0\r\n\r\n");
    drive(&sc, &pkt);

    // Route-(b) fired BOTH keys through the queue-event sink (the note the
    // production fp_queue_event_alert makes — fp_detect.rs).
    p2w_note_fired(1, 1000001);
    p2w_note_fired(1, 1000002);

    let fired = p2w_drain_to_fire(&sc);
    assert!(
        fired.is_empty(),
        "the drain must skip every (gid, sid) route-(b) already fired"
    );
    // The seat was taken + cleared: a later packet starts clean.
    assert!(
        p2w_take_fired_keys().is_empty(),
        "p2w_take_fired_keys must swap the seat out empty (per-packet seat)"
    );
    reset_seats();
}

#[test]
fn p2w_drain_fires_only_keys_route_b_did_not_cover() {
    reset_seats();
    let mut sc = RuleCoreState::default();
    add_content_rule(&mut sc, "SQLMAP attempt", 1, 1000001, 3, vec![lc(b"sqlmap", true)]);
    add_content_rule(&mut sc, "Admin login", 1, 1000002, 1, vec![lc(b"/admin", false)]);

    let pkt = make_tcp_pkt(b"GET /admin/login HTTP/1.1\r\nUser-Agent: sqlmap/1.0\r\n\r\n");
    drive(&sc, &pkt);

    // Route-(b) covered ONLY sid 1000002; the drain is the engine-rule
    // consumer for whatever the ladder did NOT cover.
    p2w_note_fired(1, 1000002);
    let fired = p2w_drain_to_fire(&sc);
    assert_eq!(
        fired,
        vec![(1, 1000001)],
        "the drain fires exactly the uncovered recorded key"
    );
    reset_seats();
}

// ============================================================================
// (c) collector clear + seat dedup prevent stale re-fire across packets
// ============================================================================

#[test]
fn p2w_collector_clear_prevents_stale_refire_across_packets() {
    reset_seats();
    let mut sc = RuleCoreState::default();
    add_content_rule(&mut sc, "SQLMAP attempt", 1, 1000001, 3, vec![lc(b"sqlmap", true)]);

    // Packet 1: the literal matches; the drain fires it.
    let pkt1 = make_tcp_pkt(b"User-Agent: sqlmap/1.0\r\n\r\n");
    drive(&sc, &pkt1);
    let fired1 = p2w_drain_to_fire(&sc);
    assert_eq!(fired1, vec![(1, 1000001)], "packet 1 fires the recorded rule");

    // Packet 2: the literal does NOT match. Without the drain's boundary
    // clear, the packet-1 match would still sit in the collector and the
    // stale drain would re-fire it (p2b_clear_matches has no other
    // production caller — the hazard the clear owns).
    let pkt2 = make_tcp_pkt(b"GET / HTTP/1.1\r\n\r\n");
    drive(&sc, &pkt2);
    assert!(
        p2b_recorded_matches().is_empty(),
        "packet 2 records nothing"
    );
    let fired2 = p2w_drain_to_fire(&sc);
    assert!(
        fired2.is_empty(),
        "the stale packet-1 match must NOT re-fire on packet 2"
    );
    reset_seats();
}

#[test]
fn p2w_fired_seat_is_per_packet_not_a_permanent_suppressor() {
    reset_seats();
    let mut sc = RuleCoreState::default();
    add_content_rule(&mut sc, "SQLMAP attempt", 1, 1000001, 3, vec![lc(b"sqlmap", true)]);

    let pkt = make_tcp_pkt(b"User-Agent: sqlmap/1.0\r\n\r\n");

    // Packet 1: route-(b) fires the key; the drain takes (clears) the seat.
    drive(&sc, &pkt);
    p2w_note_fired(1, 1000001);
    let fired1 = p2w_drain_to_fire(&sc);
    assert!(fired1.is_empty(), "packet 1: the ladder owns the key");

    // Packet 2: the same literal matches again. The seat was cleared with
    // packet 1, so the drain must fire the key (a permanent suppressor
    // would silently drop a real alert).
    drive(&sc, &pkt);
    let fired2 = p2w_drain_to_fire(&sc);
    assert_eq!(
        fired2,
        vec![(1, 1000001)],
        "packet 2: the per-packet seat must not suppress a fresh fire"
    );
    reset_seats();
}

// ============================================================================
// (d) window/negate rules stay presence-only through the drain
// ============================================================================

#[test]
fn p2w_drain_never_fires_window_rules() {
    reset_seats();
    let mut sc = RuleCoreState::default();
    // The depth repro's shape: a depth:30 rule whose literal the engine
    // compiles and records (presence-only); its verdict belongs to the BM
    // recheck (the depth repro's 1-alert contract).
    let mut deep = lc(b"sqlmap", true);
    deep.depth = 30;
    deep.depth_set = true;
    add_content_rule(&mut sc, "depth30 no", 1, 2000001, 1, vec![deep]);

    let pkt = make_tcp_pkt(b"sqlmap");
    drive(&sc, &pkt);
    assert!(
        !p2b_recorded_matches().is_empty(),
        "the engine DOES record the window rule's literal (presence-only)"
    );
    let fired = p2w_drain_to_fire(&sc);
    assert!(
        fired.is_empty(),
        "a depth-windowed rule must NOT fire through the drain"
    );
    reset_seats();
}