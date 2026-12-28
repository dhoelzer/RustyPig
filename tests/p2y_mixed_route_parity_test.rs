//! P2y mixed-route-parity twin: the two-route fire split under a MIXED rule
//! set — ONE `RuleCoreState` carrying BOTH AC-expressible rules (drain fire
//! authority) AND window/negate rules (route-(b) fire authority) must split
//! correctly: each rule fires exactly once, through its OWN authority, with
//! the correct (msg, gid, sid, rev) — no double-fire, no missed fire.
//!
//! WHAT THIS PROVES (unit P2y, the integration test of the two-route split):
//!
//! P2x proved the provider AC-GATE + drain + route-(b) on ISOLATED rule files
//! (all-AC-expressible detect.rules vs all-window depth.rules). The gap this
//! twin closes: a SINGLE rule file with BOTH kinds. The provider AC-GATE
//! (fp_create.rs:2240) feeds only AC-expressible rules to the engine route;
//! window/negate rules keep `nfp_rules` (route-(b)). The drain
//! (`p2w_drain_to_fire`, matcher.rs:563-:602) fires only the AC-expressible
//! recorded matches whose (gid, sid) route-(b) did NOT fire (`P2W_FIRED_KEYS`
//! seat, fp_detect.rs:930). This twin pins the split on one mixed core:
//!
//! (a) SPLIT AUTHORITY: in a mixed core (2 plain + 2 depth rules), the drain
//!     fires EXACTLY the AC-expressible recorded rules — the depth rules are
//!     NEVER decided by the AC set (guard 1, `ac_expressible_keys`,
//!     matcher.rs:450), and `ac_expressible_keys` itself carries the plain
//!     keys and excludes the depth keys in the SAME membership set.
//! (b) NO MISSED FIRE: both AC-expressible rules fire (the full detect.rules
//!     contract — 2 alerts, not 1), in OTN-insertion order.
//! (c) NO DOUBLE-FIRE with route-(b): the keys the drain fires land in the
//!     `P2W_FIRED_KEYS` seat (the drain's fire face `p2w_fire_recorded`
//!     reuses the route-(b) queue-event sink, fp_detect.rs:954), so a second
//!     drain pass over the same collector state fires NOTHING. Conversely a
//!     key route-(b) fired first (noted via `p2w_note_fired`) is skipped by
//!     the drain (the p2x(d) law, extended to the mixed core).
//! (d) PER-ROUTE ALERT SHAPE: each fired key resolves to its rule's real
//!     (msg, gid, sid, rev) — the exact triple the fast log prints
//!     (`[**] [gid:sid:rev] msg`, alert_fast.cc:353-354 shape pinned by
//!     tests/alert_fire_parity_test.rs).
//!
//! The end-to-end fire (file write) is carried by the empirical gate — the
//! live `-A fast -R /tmp/p2y_mixed.rules -r http_sqlmap.pcap` repro: 4
//! mixed rules -> EXACTLY 3 alerts ([1:2000002:1] depth70 yes via route-(b),
//! [1:1000001:3] SQLMAP attempt + [1:1000002:1] Admin login via the drain),
//! the depth:30 rule correctly silent (pattern sits past depth 30 — the
//! window rule's recheck authority refuses it), 0 WARN, 0 compile failures.
//! The originals (detect=2, depth=1) re-prove no regression under the same
//! binary.
//!
//! GROUND ANCHORS (read-only, cited):
//!   fp_detect.cc:815-:825    `rule_tree_queue` -> `MpseStash::push` (the
//!                            per-rule dedup the drain's guard 2 mirrors).
//!   acsmx2.cc:1015-:1077     the AC DFA has NO window concept (the gate's
//!                            reason window rules can't ride the engine).
//!   ips_content.cc:285-:428  uniSearchReal — the window/negate recheck
//!                            authority route-(b) keeps.
//!   fp_create.rs:2240        the P2x provider AC-GATE (feeds only
//!                            AC-expressible rules; window rules keep
//!                            nfp_rules — the split this twin integrates).
//!
//! House twin conventions (tests/p2x_provider_drain_parity_test.rs,
//! tests/p2w_drain_parity_test.rs).
#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use snort3::detection::fp_detect::{p2w_note_fired, p2w_take_fired_keys};
use snort3::detection::matcher::{ac_expressible_keys, p2w_drain_to_fire};
use snort3::detection::mpse_from_rules::{
    compile_engine_from_rules, p2b_clear_engine, p2b_clear_matches, p2b_drive_search,
    p2b_recorded_matches, p2b_register_engine,
};
use snort3::detection::parse_rule::{LiteralContent, RuleCoreState};
use snort3::detection::treenodes::{
    OptTreeNode, RuleHeader, RuleTreeNode, RtnHandle, add_opt_func_to_list,
};
use snort3::framework::ips_option::OptionType;

const GID: u32 = 1;
const SQLMAP_SID: u32 = 1000001; // plain content, nocase — drain route
const ADMIN_SID: u32 = 1000002; // plain content — drain route
const DEPTH30_SID: u32 = 2000001; // depth:30 — route-(b) authority (no-fire case)
const DEPTH70_SID: u32 = 2000002; // depth:70 — route-(b) authority (fire case)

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

/// Hand-build one content-bearing rule (tests/p2x_provider_drain_parity_test.rs
/// shape): OTN + RTN header + captured literal.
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
    sc.literal_contents_by_rule.insert((gid, sid), literals);
}

/// THE MIXED CORE: the exact /tmp/p2y_mixed.rules contract — 2 plain content
/// rules (AC-expressible, drain route) + 2 depth rules (window, route-(b)
/// route), in the file's OTN-insertion order.
fn mixed_core() -> RuleCoreState {
    let mut sc = RuleCoreState::default();
    add_content_rule(&mut sc, "SQLMAP attempt", GID, SQLMAP_SID, 3, vec![lc(b"sqlmap", true)]);
    add_content_rule(&mut sc, "Admin login", GID, ADMIN_SID, 1, vec![lc(b"/admin", false)]);
    add_content_rule(
        &mut sc,
        "depth30 no",
        GID,
        DEPTH30_SID,
        1,
        vec![lc_with_depth(b"sqlmap", 30)],
    );
    add_content_rule(
        &mut sc,
        "depth70 yes",
        GID,
        DEPTH70_SID,
        1,
        vec![lc_with_depth(b"sqlmap", 70)],
    );
    sc
}

/// Reset every thread-local seat the slice touches, so each test is
/// order-independent (cargo may run tests on a shared thread).
fn reset_seats() {
    p2b_clear_matches();
    p2b_clear_engine();
    // the fired-key seat is taken-and-cleared by the drain; start empty.
    let _ = p2w_take_fired_keys();
}

/// Compile the AC engine from the core's literals seat (the production
/// compile shape, mpse_from_rules.rs:530) and register it.
fn register_engine(core: &RuleCoreState) {
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    for (key, lcs) in core.literal_contents_by_rule.iter() {
        table.insert(*key, lcs.clone());
    }
    let engine = compile_engine_from_rules(&table).expect("compile the AC engine");
    p2b_register_engine(engine);
}

/// (a) SPLIT AUTHORITY on one mixed core: the membership set carries BOTH
/// plain keys and excludes BOTH depth keys — the provider AC-GATE and the
/// drain's guard 1 read this same set, so the AC route decides ONLY the
/// plain rules while the window rules keep route-(b).
#[test]
fn p2y_a_mixed_core_splits_membership_ac_vs_window() {
    reset_seats();
    let core = mixed_core();

    let keys = ac_expressible_keys(&core);
    assert!(
        keys.contains(&(GID, SQLMAP_SID)) && keys.contains(&(GID, ADMIN_SID)),
        "both plain content rules must be AC-expressible (the drain decides them)"
    );
    assert!(
        !keys.contains(&(GID, DEPTH30_SID)) && !keys.contains(&(GID, DEPTH70_SID)),
        "both depth (window) rules must be EXCLUDED (route-(b) stays their authority)"
    );
    assert_eq!(
        keys.len(),
        2,
        "the mixed core's AC membership must be exactly the 2 plain rules"
    );
}

/// (b) NO MISSED FIRE + (a) drain-side split: the engine records the plain
/// rules' patterns AND the depth rules' literals too (the engine compiles
/// every non-empty literal — presence-only for the window rules,
/// acsmx2.cc:1015-:1077), yet the drain fires ONLY the AC-expressible
/// recorded rules — exactly the 2 plain keys, in OTN-insertion order, and
/// the depth rules never ride the AC route even though their literals
/// matched. This is the mixed-file contract: detect-style alerts fire,
/// window alerts stay on their own authority.
#[test]
fn p2y_b_drain_fires_only_the_plain_rules_of_a_mixed_core() {
    reset_seats();
    let core = mixed_core();
    register_engine(&core);

    // A payload carrying BOTH patterns (the http_sqlmap.pcap contract):
    // the engine records all four rules' literals.
    let nfound = p2b_drive_search(b"GET /admin?q=sqlmap HTTP/1.0\r\n\r\n");
    assert!(nfound > 0, "the engine must record matches");
    let recorded = p2b_recorded_matches();
    for sid in [SQLMAP_SID, ADMIN_SID, DEPTH30_SID, DEPTH70_SID] {
        assert!(
            recorded.iter().any(|m| m.gid == GID && m.sid == sid),
            "the engine records every rule's literal (presence-only for window rules), sid={sid}"
        );
    }

    // The drain fires EXACTLY the 2 plain keys (guard 1 excludes the depth
    // rules; OTN-insertion order).
    let fired = p2w_drain_to_fire(&core);
    assert_eq!(
        fired,
        vec![(GID, SQLMAP_SID), (GID, ADMIN_SID)],
        "the drain must fire exactly the plain rules, in OTN order — no depth rule, no miss"
    );
    p2b_clear_engine();
}

/// (c) NO DOUBLE-FIRE, both directions, on the mixed core:
///  - the keys the drain fired ride the `P2W_FIRED_KEYS` seat (its fire face
///    reuses the route-(b) queue-event sink, fp_detect.rs:954), so a second
///    drain pass fires NOTHING (one emit per (gid, sid));
///  - a key route-(b) fired first (noted via `p2w_note_fired`) is skipped by
///    the drain — the ladder wins its own keys (the p2x(d) law on the mixed
///    core).
#[test]
fn p2y_c_no_double_fire_on_the_mixed_core() {
    reset_seats();
    let core = mixed_core();
    register_engine(&core);
    let _nfound = p2b_drive_search(b"GET /admin?q=sqlmap HTTP/1.0\r\n\r\n");

    // First drain: fires the 2 plain keys.
    let fired = p2w_drain_to_fire(&core);
    assert_eq!(fired.len(), 2, "first drain fires the plain rules");

    // Second drain over the same state: the seat was taken+cleared by the
    // first drain and the collector was cleared at its boundary — nothing
    // may re-fire (no double-fire, no stale re-fire).
    let again = p2w_drain_to_fire(&core);
    assert!(
        again.is_empty(),
        "a second drain must fire nothing (collector cleared at the boundary)"
    );

    // Direction 2: route-(b) fires a key first; the drain must skip it.
    reset_seats();
    register_engine(&core);
    let _nfound = p2b_drive_search(b"GET /admin?q=sqlmap HTTP/1.0\r\n\r\n");
    p2w_note_fired(GID, SQLMAP_SID); // the ladder already emitted this one
    let fired = p2w_drain_to_fire(&core);
    assert_eq!(
        fired,
        vec![(GID, ADMIN_SID)],
        "the drain must skip the key route-(b) already fired"
    );
    p2b_clear_engine();
}

/// (d) PER-ROUTE ALERT SHAPE: each fired key resolves to its rule's real
/// (msg, gid, sid, rev) quad — the drain's fire face reads them straight off
/// the OTN's sigInfo (matcher.rs:588-:593), so the fast-log triple the CLI
/// repro prints is `[1:sid:rev] msg` per rule. Pins the exact quads the
/// mixed repro's 3 alert lines carry (and the 4th rule's refusal shape).
#[test]
fn p2y_d_fired_keys_carry_the_rule_identity() {
    reset_seats();
    let core = mixed_core();
    register_engine(&core);
    let _nfound = p2b_drive_search(b"GET /admin?q=sqlmap HTTP/1.0\r\n\r\n");

    let fired = p2w_drain_to_fire(&core);
    let mut quads: Vec<(String, u32, u32, u32)> = Vec::new();
    for (gid, sid) in &fired {
        let otn = core
            .otn_map
            .entries
            .iter()
            .map(|e| e.borrow())
            .find(|o| o.sigInfo.gid == *gid && o.sigInfo.sid == *sid)
            .expect("the fired key must resolve to its OTN");
        quads.push((
            otn.sigInfo.message.clone(),
            otn.sigInfo.gid,
            otn.sigInfo.sid,
            otn.sigInfo.rev,
        ));
    }
    quads.sort();
    assert_eq!(
        quads,
        vec![
            ("Admin login".to_string(), 1, 1000002, 1),
            ("SQLMAP attempt".to_string(), 1, 1000001, 3),
        ],
        "each drain-fired rule must carry its real (msg, gid, sid, rev)"
    );

    // The fast-log line shape each key prints (the alert_fast.cc:353-354
    // `[%u:%u:%u] msg` triple, pinned end-to-end by tests/alert_fire_parity_test.rs
    // and by the CLI repro's alert_fast.txt).
    let mut lines: Vec<String> = quads
        .iter()
        .map(|(m, g, s, r)| format!("[**] [{}:{}:{}] {}", g, s, r, m))
        .collect();
    lines.sort();
    assert_eq!(
        lines,
        vec![
            "[**] [1:1000001:3] SQLMAP attempt".to_string(),
            "[**] [1:1000002:1] Admin login".to_string(),
        ],
        "the per-route alert lines must match the mixed repro's drain-route alerts"
    );

    // The route-(b) rule's shape (the window rule the CLI repro prints from
    // the ladder, NOT the drain): its identity comes off the same OTN seat.
    let otn = core
        .otn_map
        .entries
        .iter()
        .map(|e| e.borrow())
        .find(|o| o.sigInfo.sid == DEPTH70_SID)
        .expect("the depth70 OTN");
    assert_eq!(
        format!(
            "[**] [{}:{}:{}] {}",
            otn.sigInfo.gid, otn.sigInfo.sid, otn.sigInfo.rev, otn.sigInfo.message
        ),
        "[**] [1:2000002:1] depth70 yes",
        "route-(b)'s alert shape on the mixed core"
    );
    p2b_clear_engine();
}