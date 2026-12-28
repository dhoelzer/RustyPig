//! P2x provider-drain-parity twin: the provider install is made repro-safe by
//! bridging the tree-token gap — provider-fed content rules fire through the
//! P2b drain (the live consumer landed by P2w) WITHOUT regressing the repro.
//!
//! WHAT THIS PROVES (unit P2x, the provider install + the AC-gate bridge):
//!
//! THE BRIEF'S KEY PREMISE, MEASURED (and it holds): the P2b AC engine — the
//! drain's source — is compiled from `RuleCoreState.literal_contents_by_rule`
//! (`compile_engine_from_rules`, mpse_from_rules.rs:530), the SAME `(gid, sid)`
//! literals seat the content provider reads (`FP_CONTENT_LITERAL_SEAT`). The
//! drain resolves each recorded `(gid, sid)` straight to its OTN and fires it
//! (`p2w_drain_to_fire`, matcher.rs:563-:601) — it needs NO tree token. So a
//! provider-fed rule's literals are ALREADY in the engine, and the drain can
//! fire it: no `fp_rule_tree_match` leg, no `DOT_ROOTS` token.
//!
//! THE REPRO-SAFETY LAW (the P2x AC-GATE, fp_create.rs:2240): a NAIVE provider
//! install fed EVERY feasible content rule to the engine route, so window/depth
//! rules left `nfp_rules` (the add_rule early-return, fp_create.rs:3686) AND
//! the drain refused them (guard 1, ac_expressible_keys) -> they had NO fire
//! authority anywhere -> the depth repro went to 0 (the P2v W4 refutation). The
//! fix: the provider feeds ONLY AC-expressible rules. A window/negate rule
//! returns the EMPTY face, keeps `nfp_rules`, and route-(b) stays its fire
//! authority. Gated, the provider moves ONLY the drain-decidable rules onto the
//! drain fire authority — repro-safe (detect=2, depth=1, WARN=0, measured).
//!
//! (a) AC-GATE: with the provider installed, an AC-expressible content rule is
//!     fed to the engine route (pm_list populates, the engine records the
//!     pattern) and LEAVES `nfp_rules` (the drain fire authority).
//! (b) WINDOW-GUARD: with the provider installed, a depth (window) content rule
//!     is NOT fed (the provider returns the empty face) — it KEEPS `nfp_rules`
//!     and `pm_list` stays empty for it (route-(b) stays its authority). This is
//!     the repro-safety leg.
//! (c) DRAIN FIRES THE PROVIDER-FED RULE: the engine (compiled from the same
//!     literals seat) records the provider-fed rule's pattern and
//!     `p2w_drain_to_fire` resolves + fires it through the queue-event sink.
//! (d) NO DOUBLE-FIRE with route-(b): a key route-(b) already fired (noted via
//!     `p2w_note_fired`) is skipped by the drain.
//!
//! The end-to-end fire (file write) is carried by the empirical gate — the live
//! `-A fast -R detect.rules -r http_sqlmap.pcap` repro (detect=2, depth=1,
//! WARN=0) whose alert_fast.txt this mission pins (the same split the p2w/p2s
//! twins use: hermetic twin + CLI repro).
//!
//! GROUND ANCHORS (read-only, cited):
//!   mpse_from_rules.rs:530  `compile_engine_from_rules(&rules.literal_contents_by_rule)`
//!                           — the engine source IS the literals seat the provider reads.
//!   fp_create.rs:2240       the P2x AC-GATE in `fp_literals_content_provider`.
//!   fp_create.rs:3686/:3671 the add_rule early-return vs the add_nfp_rule tail
//!                           (ground fp_create.cc:724/:732).
//!   matcher.rs:450          `ac_expressible_keys` — the drain's guard 1 (the
//!                           provider gate mirrors it exactly).
//!   matcher.rs:563-:601     `p2w_drain_to_fire` — resolve (gid, sid) -> OTN -> fire.
//!
//! House twin conventions (tests/p2v_fire_authority_parity_test.rs,
//! tests/p2w_drain_parity_test.rs, tests/p2t_engine_drive_parity_test.rs).
#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use snort3::detection::fp_config::FastPatternConfig;
use snort3::detection::fp_create::{
    fp_add_rule_group_rule, fp_install_content_seat, fp_literals_content_provider,
    fp_row_reset_counters, install_content_literal_seat, install_fp_config,
    set_fp_content_provider, FpConfigFace, FpWorld, RuleGroupFace,
};
use snort3::detection::fp_detect::{p2w_note_fired, p2w_take_fired_keys};
use snort3::detection::matcher::{ac_expressible, p2w_drain_to_fire};
use snort3::detection::mpse_from_rules::{
    compile_engine_from_rules, p2b_clear_engine, p2b_clear_matches, p2b_drive_search,
    p2b_register_engine,
};
use snort3::detection::parse_rule::{LiteralContent, RuleCoreState};
use snort3::detection::treenodes::{
    OptTreeNode, RuleHeader, RuleTreeNode, RtnHandle, add_opt_func_to_list,
};
use snort3::framework::base_api::PlugType;
use snort3::framework::ips_option::OptionType;
use snort3::framework::mpse::{MpseApi, MPSE_MTBLD, MPSE_REGEX};
use snort3::log::messages::LogEngine;
use snort3::main::snort_configp::SnortConfig;

const GID: u32 = 1;
const SID: u32 = 1000001;
const DEPTH_SID: u32 = 2000002;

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

/// A live search-api seat for the bridge (the production `ac_bnfa` posture).
fn test_search_api() -> MpseApi {
    let mut api = MpseApi::new(PlugType::PtSearchEngine);
    api.base.name = Some("ac_bnfa");
    api.flags |= MPSE_REGEX | MPSE_MTBLD;
    api
}

/// A `SnortConfig` whose sc FastPatternConfig seat carries the live api
/// (the spine_world.rs boot posture).
fn conf_with_api(api: &MpseApi) -> SnortConfig {
    let mut conf = SnortConfig::default();
    let mut fpc = FastPatternConfig::new();
    fpc.search_api = api as *const MpseApi;
    conf.fast_pattern_config = Some(Box::new(fpc));
    conf
}

/// Hand-build one content-bearing rule (OTN + RTN header + captured literal),
/// mirroring the parse path's shape (tests/p2v_fire_authority_parity_test.rs).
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

/// Reset every thread-local seat the slice touches, so each test is
/// order-independent (cargo may run tests on a shared thread).
fn reset_seats() {
    set_fp_content_provider(None);
    install_fp_config(FpConfigFace::default());
    install_content_literal_seat(&RuleCoreState::default());
    fp_row_reset_counters();
    p2b_clear_matches();
    p2b_clear_engine();
    // the fired-key seat is taken-and-cleared by the drain; start empty.
    let _ = p2w_take_fired_keys();
}

/// (a) AC-GATE FEEDS THE ENGINE ROUTE: with the provider installed, an
/// AC-expressible content rule is fed to the engine route — `pm_list` populates
/// and the engine records the pattern — and it LEAVES `nfp_rules` (the drain
/// fire authority). The provider gate lets AC-expressible rules through.
#[test]
fn p2x_a_provider_feeds_the_engine_route_for_ac_expressible_rules() {
    reset_seats();
    let mut core = RuleCoreState::default();
    add_content_rule(&mut core, "sqlmap attempt", GID, SID, 3, vec![lc(b"sqlmap", true)]);
    install_content_literal_seat(&core);

    let api = test_search_api();
    let conf = conf_with_api(&api);
    // the bridge + the provider install (the P2x production posture).
    assert!(fp_install_content_seat(&conf), "the bridge must land");
    set_fp_content_provider(Some(fp_literals_content_provider));

    let pg = Rc::new(RefCell::new(RuleGroupFace::new()));
    let mut log = LogEngine::default();
    let otn = Rc::new(RefCell::new(OptTreeNode::new()));
    // seed the same rule as an otn handle the add leg can walk.
    {
        let mut o = otn.borrow_mut();
        o.sigInfo.gid = GID;
        o.sigInfo.sid = SID;
        o.sigInfo.rev = 3;
        let mut rtn = RuleTreeNode::new();
        rtn.set_enabled();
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
        o.proto_nodes.push(Some(Rc::clone(&rtn_handle)));
        o.proto_node_num = 1;
        let node = add_opt_func_to_list(None, &mut o);
        node.borrow_mut().opt_type = OptionType::Content;
    }
    {
        let mut world = FpWorld {
            core: &mut core,
            log: &mut log,
        };
        let _rc = fp_add_rule_group_rule(&conf, &pg, &otn, None, false, &mut world);
    }

    // the provider gate is AC-expressible -> the rule is fed (drain-decidable).
    let lcs = core.literal_contents_by_rule.get(&(GID, SID)).unwrap();
    assert!(
        ac_expressible(lcs),
        "the test rule must be ac-expressible (the provider feeds it)"
    );
    let g = pg.borrow();
    let populated: usize = g.pm_list.iter().map(|row| row.len()).sum();
    assert!(
        populated > 0,
        "the provider must feed the AC-expressible rule to the engine route (pm_list populates)"
    );
    let pm = g.pm_list.iter().flatten().next().expect("a populated pm_list");
    let mpg = pm.borrow().group.clone();
    let normal = mpg.borrow().normal_mpse.clone().expect("the normal mpse seat");
    assert!(
        normal.borrow().get_pattern_count() >= 1,
        "the engine must record >= 1 pattern for the provider-fed rule"
    );
    // it LEFT nfp_rules (the drain, not route-(b), is its fire authority).
    assert_eq!(
        g.nfp_rules.len(),
        0,
        "the provider-fed AC-expressible rule must leave nfp_rules (the drain fire authority)"
    );
}

/// (b) WINDOW-GUARD (the repro-safety leg): with the provider installed, a
/// depth (window) content rule is NOT fed — the provider returns the empty face
/// (the AC-gate) — so it KEEPS `nfp_rules` and `pm_list` stays empty for it.
/// Route-(b) stays its fire authority, so the depth repro cannot regress.
#[test]
fn p2x_b_provider_gate_keeps_window_rules_on_route_b() {
    reset_seats();
    let mut core = RuleCoreState::default();
    add_content_rule(
        &mut core,
        "depth70 yes",
        GID,
        DEPTH_SID,
        1,
        vec![lc_with_depth(b"sqlmap", 70)],
    );
    install_content_literal_seat(&core);

    let api = test_search_api();
    let conf = conf_with_api(&api);
    assert!(fp_install_content_seat(&conf), "the bridge must land");
    set_fp_content_provider(Some(fp_literals_content_provider));

    // the provider gate is NOT ac-expressible (depth_set) -> the provider
    // returns the empty face; this is the exact repro-safety leg.
    let lcs = core
        .literal_contents_by_rule
        .get(&(GID, DEPTH_SID))
        .unwrap();
    assert!(
        !ac_expressible(lcs),
        "the depth rule must NOT be ac-expressible (the provider gate refuses it)"
    );

    let pg = Rc::new(RefCell::new(RuleGroupFace::new()));
    let mut log = LogEngine::default();
    let otn = Rc::new(RefCell::new(OptTreeNode::new()));
    {
        let mut o = otn.borrow_mut();
        o.sigInfo.gid = GID;
        o.sigInfo.sid = DEPTH_SID;
        o.sigInfo.rev = 1;
        let mut rtn = RuleTreeNode::new();
        rtn.set_enabled();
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
        o.proto_nodes.push(Some(Rc::clone(&rtn_handle)));
        o.proto_node_num = 1;
        let node = add_opt_func_to_list(None, &mut o);
        node.borrow_mut().opt_type = OptionType::Content;
    }
    {
        let mut world = FpWorld {
            core: &mut core,
            log: &mut log,
        };
        let _rc = fp_add_rule_group_rule(&conf, &pg, &otn, None, false, &mut world);
    }

    let g = pg.borrow();
    // the window rule KEPT nfp_rules (route-(b) stays its fire authority) and
    // pm_list stayed empty (the provider did NOT feed it).
    assert_eq!(
        g.nfp_rules.len(),
        1,
        "the provider-gated window rule must KEEP nfp_rules (route-(b) stays its authority)"
    );
    let populated: usize = g.pm_list.iter().map(|row| row.len()).sum();
    assert_eq!(
        populated, 0,
        "the provider must NOT feed the window rule (pm_list stays empty)"
    );
}

/// (c) THE DRAIN FIRES THE PROVIDER-FED RULE: the P2b engine — compiled from the
/// SAME literals seat the provider reads — records the provider-fed rule's
/// pattern, and `p2w_drain_to_fire` resolves the recorded `(gid, sid)` to the
/// rule and fires it through the queue-event sink. This is the tree-token-gap
/// bridge: no `fp_rule_tree_match`, no `DOT_ROOTS` token — the drain's
/// `(gid, sid) -> OTN` resolution is sufficient for provider-fed rules.
#[test]
fn p2x_c_the_drain_fires_the_provider_fed_rule() {
    reset_seats();
    let mut core = RuleCoreState::default();
    add_content_rule(&mut core, "sqlmap attempt", GID, SID, 3, vec![lc(b"sqlmap", true)]);
    install_content_literal_seat(&core);

    // compile the engine from the literals seat (the production compile shape,
    // mpse_from_rules.rs:530) and drive it over a matching payload.
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    for (key, lcs) in core.literal_contents_by_rule.iter() {
        table.insert(*key, lcs.clone());
    }
    let engine = compile_engine_from_rules(&table).expect("compile the AC engine");
    p2b_register_engine(engine);
    p2b_clear_matches();
    let _nfound = p2b_drive_search(b"GET /x?q=sqlmap HTTP/1.0\r\n\r\n");

    // the engine recorded the provider-fed rule's pattern.
    let recorded = snort3::detection::mpse_from_rules::p2b_recorded_matches();
    assert!(
        recorded.iter().any(|m| m.gid == GID && m.sid == SID),
        "the engine must record the provider-fed rule's pattern"
    );

    // the drain fires it (the returned key set carries (gid, sid)).
    let fired = p2w_drain_to_fire(&core);
    assert_eq!(
        fired,
        vec![(GID, SID)],
        "the drain must resolve + fire the provider-fed rule"
    );
    p2b_clear_engine();
}

/// (d) NO DOUBLE-FIRE with route-(b): a key route-(b) already fired (noted via
/// `p2w_note_fired`) is skipped by the drain, so the two authorities emit once
/// per `(gid, sid)` (the hard-dedup law; `fire_alerts` has NO dedup).
#[test]
fn p2x_d_no_double_fire_with_route_b() {
    reset_seats();
    let mut core = RuleCoreState::default();
    add_content_rule(&mut core, "sqlmap attempt", GID, SID, 3, vec![lc(b"sqlmap", true)]);
    install_content_literal_seat(&core);

    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    for (key, lcs) in core.literal_contents_by_rule.iter() {
        table.insert(*key, lcs.clone());
    }
    let engine = compile_engine_from_rules(&table).expect("compile the AC engine");
    p2b_register_engine(engine);
    p2b_clear_matches();
    let _nfound = p2b_drive_search(b"GET /x?q=sqlmap HTTP/1.0\r\n\r\n");

    // route-(b) already fired this key (noted through the queue-event sink).
    p2w_note_fired(GID, SID);
    let fired = p2w_drain_to_fire(&core);
    assert!(
        fired.is_empty(),
        "the drain must skip a key route-(b) already fired (no double-fire)"
    );
    p2b_clear_engine();
}