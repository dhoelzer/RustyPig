//! P2v fire-authority WALL twin: pin, hermetically and with the REAL engine +
//! REAL drain, WHY the AC-engine route cannot be made the live fire authority
//! for provider-fed content rules in production — and therefore why the
//! provider install stays OUT of the production boot (the no-regression
//! posture; the measured P2t/P2u repro regression 2/1 -> 0/0).
//!
//! THE MEASURED WALL (this unit, P2v — every face below was walked, not guessed):
//!
//!   W1. TWO SEPARATE ENGINES. The engine whose trees `prep_patterns` builds
//!       (fp_create.rs:1668 -> `agent.create_tree` -> tokens on `MpseFace.trees`,
//!       fp_create.rs:1701) is the `MpseFace`/`pattern_seats` engine. The engine
//!       that the EVAL path actually drives is the P2b engine
//!       (`compile_engine_from_rules` -> `P2B_ENGINE_SEAT`; `rt.engine_batch_fire`
//!       = `p2b_batch_fire`, `rt.engine_direct_search` = `p2b_direct_search`,
//!       installed per-packet at spine_world.rs:586-588). They are built from the
//!       same literals but are DIFFERENT engines: the `MpseFace` engine is never
//!       driven at eval, and the P2b engine is a flat AC table with NO per-rule
//!       tree. The brief assumed one engine; measurement shows two.
//!
//!   W2. `MpseFace.trees` IS A DEAD END. `prep_patterns` pushes the tree tokens
//!       onto `MpseFace.trees` (fp_create.rs:1701) but NEVER registers them in
//!       `DOT_ROOTS` (no `dot_root_set` on that leg) and NEVER runs
//!       `fp_seat_content_gate` on them. `fp_rule_tree_match` (fp_detect.rs:2083)
//!       resolves its tree via `dot_root_get(tree)` — an UNregistered token
//!       resolves to `None`, so the engine-built trees can never reach
//!       `fp_rule_tree_match`. Exhaustive grep: `MpseFace.trees` has ZERO
//!       production readers.
//!
//!   W3. THE P2b MATCH RECORD CARRIES NO TREE TOKEN. `P2bMatch` is exactly
//!       `(gid, sid, offset, literal_index)` (mpse_from_rules.rs). There is no
//!       `(gid, sid) -> tree` mapping anywhere in the port, so even a recorded
//!       engine hit cannot be routed into `MpseStash`/`fp_rule_tree_match`
//!       (which need a `DOT_ROOTS` tree token + a neg_list). The ground
//!       `rule_tree_queue` mf face (fp_detect.cc:821/:1264) threads the rule's
//!       OWN tree through the stash; the port's engine callback does not carry it.
//!
//!   W4. THE ENGINE ROUTE IS PRESENCE-ONLY. `p2s_emit_recorded` (matcher.rs:493)
//!       gates emission on `ac_expressible_keys`: a `depth`/`offset`/`distance`/
//!       `negate` rule's recorded hit is PRESENCE-ONLY and is NOT emitted (the
//!       depth-repro contract). But `fp_literals_content_provider` returns
//!       literals for EVERY feasible content rule (it does NOT filter on
//!       ac-expressibility), so installing it in production STARVES `nfp_rules`
//!       of ALL content rules — including the window rules that the engine route
//!       cannot decide. Those rules would then have NO fire authority anywhere
//!       (no dot tree, and the drain refuses them) and the depth repro would go
//!       to 0. This is the decisive refutation: the engine route alone cannot be
//!       the fire authority for the full content-rule set.
//!
//!   W5. NO DRAIN CALLER IN PRODUCTION. `p2s_emit_recorded`/`p2s_emit_collected`
//!       have ZERO `src/` callers; `p2b_batch_fire` only RECORDS (the P2c fire-leg
//!       boundary, mpse_from_rules.rs:568-:570). Nothing bridges a recorded engine
//!       match to `fire_alerts`.
//!
//! The missing piece that would unify W1-W3 is the search-engine `setup`/pmx tree
//! leg (ground fp_create.cc:375-:390 `pmx_create_tree` + `acsmBuildMatchState-
//! Trees2` acsmx2.cc:852-:881) that the port's MkRowEngine never ported — the
//! "LATER unit" named at fp_create.rs:2312-:2313. Until it lands, the engine
//! route cannot consume the engine-built trees, so the provider install stays
//! twin-proven only (tests/p2t_engine_drive_parity_test.rs) and the production
//! boot keeps route-(b) as the sole fire authority (the no-regression posture).
//!
//! WHAT THIS TWIN PROVES (the wall, as executable assertions):
//! (a) STARVATION POINT: with the provider installed, a provider-fed content rule
//!     takes the add_rule early-return (fp_create.rs:3686, ground fp_create.cc:724)
//!     and NEVER joins `nfp_rules` -> the route-(b) dot-tree walk (fp_create.rs:
//!     :3253-:3290, consumes ONLY `nfp_rules`) builds NO tree for it. Meanwhile
//!     the engine route IS reachable (pm_list populates, the engine records the
//!     pattern) — the leg exists; it is the tree-consumption leg that is missing.
//! (b) ROUTE-(b) INTACT: without the provider (the production posture), the same
//!     content rule takes the nfp tail (fp_create.rs:3693, ground fp_create.cc:732)
//!     and keeps `nfp_rules` — route-(b) still owns it.
//! (c) PRESENCE-ONLY WALL: the real engine records a hit for BOTH an
//!     ac-expressible rule AND a depth (window) rule, but the drain emits ONLY the
//!     expressible one. So if the provider install made the engine route the sole
//!     fire authority for ALL content rules (they ALL leave `nfp_rules`), the
//!     depth rule would have NO fire authority and the depth repro would regress.
//!     The record also carries no tree token (W3) — `fp_rule_tree_match` is
//!     unreachable from the engine route.
//! (d) DISJOINT / NO DOUBLE-FIRE: a rule is on EXACTLY ONE route (provider-fed ->
//!     engine only, `nfp_rules` empty in (a); non-provider -> route-(b) only,
//!     `pm_list` empty in (b)) — never both; and within the engine route the drain
//!     dedups several recorded offsets for one `(gid, sid)` to ONE emission (the
//!     no-double-fire law; `fire_alerts` has NO dedup, spine_world.rs:629).
//!
//! GROUND ANCHORS (read-only, cited):
//!   fp_create.cc:375-:390   the search-engine `setup`/pmx_create_tree leg that
//!                           builds the content rule's tree (NEVER ported — W1/W2).
//!   fp_create.cc:460-:474   the nfp-chain walk -> trees (route-(b); the ONLY tree
//!                           walk the port landed; consumes `nfp_rules`).
//!   fp_create.cc:724/:732   the add_rule early-return vs the add_nfp_rule tail.
//!   acsmx2.cc:852-:881      `acsmBuildMatchStateTrees2` (the engine tree build).
//!   fp_detect.cc:821/:1264  `rule_tree_queue` mf -> `MpseStash::process` ->
//!                           `rule_tree_match` (the ground engine->tree->alert leg).
//!   fp_utils.cc:582-:645    `get_fp_content` (the provider body the row mirrors;
//!                           it does NOT filter on ac-expressibility — W4).
//!
//! House twin conventions (tests/p2t_engine_drive_parity_test.rs,
//! tests/p2s_emit_leg_parity_test.rs, tests/p2b_search_drive_parity_test.rs).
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
use snort3::detection::matcher::p2s_emit_recorded;
use snort3::detection::mpse_from_rules::{
    compile_engine_from_rules, p2b_clear_engine, p2b_clear_matches, p2b_drive_search,
    p2b_recorded_matches, p2b_register_engine, P2bMatch,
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
/// (the spine_world.rs:1137 boot posture).
fn conf_with_api(api: &MpseApi) -> SnortConfig {
    let mut conf = SnortConfig::default();
    let mut fpc = FastPatternConfig::new();
    fpc.search_api = api as *const MpseApi;
    conf.fast_pattern_config = Some(Box::new(fpc));
    conf
}

/// An enabled content-bearing OTN for (GID, SID) with one literal, seeded into
/// the rule core (the p2t seed shape).
fn seed_rule() -> (RuleCoreState, Rc<RefCell<OptTreeNode>>) {
    let mut core = RuleCoreState::default();
    let mut otn = OptTreeNode::new();
    otn.sigInfo.gid = GID;
    otn.sigInfo.sid = SID;
    otn.sigInfo.rev = 1;
    let mut rtn = RuleTreeNode::new();
    rtn.set_enabled();
    otn.proto_nodes = vec![Some(Rc::new(RefCell::new(rtn)))];
    otn.proto_node_num = 1;
    let otn = Rc::new(RefCell::new(otn));
    core.literal_contents_by_rule
        .insert((GID, SID), vec![lc(b"sqlmap", true)]);
    (core, otn)
}

/// Hand-build one content-bearing rule (OTN + RTN header + captured literal),
/// mirroring the parse path's shape (tests/p2s_emit_leg_parity_test.rs).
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

/// Reset every thread-local seat the slice touches, so each test is
/// order-independent (cargo may run tests on a shared thread).
fn reset_seats() {
    set_fp_content_provider(None);
    install_fp_config(FpConfigFace::default());
    install_content_literal_seat(&RuleCoreState::default());
    fp_row_reset_counters();
    p2b_clear_matches();
    p2b_clear_engine();
}

/// Drive the REAL AC engine over `buf` and return the recorded matches
/// (the same compile+register+drive the spine fire-leg rides).
fn drive(core: &RuleCoreState, buf: &[u8]) -> Vec<P2bMatch> {
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    for (key, lcs) in core.literal_contents_by_rule.iter() {
        table.insert(*key, lcs.clone());
    }
    let engine = compile_engine_from_rules(&table).expect("compile the AC engine");
    p2b_register_engine(engine);
    p2b_clear_matches();
    let _nfound = p2b_drive_search(buf);
    let matches = p2b_recorded_matches();
    p2b_clear_engine();
    matches
}

/// (a) THE STARVATION POINT + the engine route is reachable. With the provider
/// installed, the provider-fed content rule takes the add_rule early-return
/// (fp_create.rs:3686, ground fp_create.cc:724) and NEVER joins `nfp_rules` — so
/// the route-(b) dot-tree walk (which consumes ONLY `nfp_rules`) builds NO tree
/// for it. The engine route IS reachable (pm_list populates, the engine records
/// the pattern): the leg exists; the missing leg is the tree-consumption one (W1-
/// W3), which is why the provider install cannot be the production fire authority.
#[test]
fn p2v_a_provider_fed_rule_leaves_nfp_rules_the_starvation_point() {
    reset_seats();
    let (mut core, otn) = seed_rule();
    install_content_literal_seat(&core);

    let api = test_search_api();
    let conf = conf_with_api(&api);

    // bridge + the twin-only provider install (the P2t posture).
    assert!(fp_install_content_seat(&conf), "the bridge must land");
    set_fp_content_provider(Some(fp_literals_content_provider));

    let pg = Rc::new(RefCell::new(RuleGroupFace::new()));
    let mut log = LogEngine::default();
    {
        let mut world = FpWorld {
            core: &mut core,
            log: &mut log,
        };
        let _rc = fp_add_rule_group_rule(&conf, &pg, &otn, None, false, &mut world);
    }

    let g = pg.borrow();
    // THE STARVATION POINT: the provider-fed rule did NOT join nfp_rules, so the
    // route-(b) dot-tree walk builds no tree for it (the measured regression).
    assert_eq!(
        g.nfp_rules.len(),
        0,
        "a provider-fed content rule must NOT join nfp_rules (the starvation point)"
    );
    // the engine route IS reachable: pm_list populated + the engine holds the pattern.
    let populated: usize = g.pm_list.iter().map(|row| row.len()).sum();
    assert!(
        populated > 0,
        "the provider-fed rule must populate pm_list (the engine route is reachable)"
    );
    let pm = g.pm_list.iter().flatten().next().expect("a populated pm_list");
    let mpg = pm.borrow().group.clone();
    let normal = mpg.borrow().normal_mpse.clone().expect("the normal mpse seat");
    assert!(
        normal.borrow().get_pattern_count() >= 1,
        "the engine must record >= 1 pattern"
    );
}

/// (b) ROUTE-(b) INTACT: without the provider (the production posture), the same
/// content rule takes the nfp tail (fp_create.rs:3693, ground fp_create.cc:732)
/// and keeps `nfp_rules` — route-(b) still owns it, `pm_list` stays empty.
#[test]
fn p2v_b_without_provider_the_content_rule_keeps_route_b() {
    reset_seats();
    let (mut core, otn) = seed_rule();
    install_content_literal_seat(&core);

    let api = test_search_api();
    let conf = conf_with_api(&api);

    // BRIDGE only, NO provider (the production posture; the empty pmv face).
    assert!(fp_install_content_seat(&conf), "the bridge must land");

    let pg = Rc::new(RefCell::new(RuleGroupFace::new()));
    let mut log = LogEngine::default();
    {
        let mut world = FpWorld {
            core: &mut core,
            log: &mut log,
        };
        let _rc = fp_add_rule_group_rule(&conf, &pg, &otn, None, false, &mut world);
    }

    let g = pg.borrow();
    assert_eq!(
        g.nfp_rules.len(),
        1,
        "without the provider the content rule must keep route-(b) (nfp_rules)"
    );
    let populated: usize = g.pm_list.iter().map(|row| row.len()).sum();
    assert_eq!(
        populated, 0,
        "without the provider pm_list stays empty (the inert face)"
    );
}

/// (c) THE PRESENCE-ONLY WALL: the real engine records a hit for BOTH an
/// ac-expressible rule AND a depth (window) rule (it has no window concept), but
/// the drain emits ONLY the expressible one. So if the provider install made the
/// engine route the SOLE fire authority for ALL content rules (they ALL leave
/// `nfp_rules` -> no dot tree), the depth rule would have NO fire authority
/// anywhere and the depth repro would go to 0. The record also carries no tree
/// token — `fp_rule_tree_match` (which needs a `DOT_ROOTS` tree token) is
/// unreachable from the engine route (W2/W3).
#[test]
fn p2v_c_the_engine_route_is_presence_only_and_cannot_decide_window_rules() {
    reset_seats();
    let mut core = RuleCoreState::default();
    // an AC-expressible content rule + a depth (window) content rule, same pattern.
    add_content_rule(&mut core, "sqlmap attempt", 1, 1000001, 3, vec![lc(b"sqlmap", true)]);
    add_content_rule(
        &mut core,
        "depth70 yes",
        1,
        2000002,
        1,
        vec![lc_with_depth(b"sqlmap", 70)],
    );

    // the engine compiles BOTH (compile_engine_from_rules takes every literal).
    let matches = drive(&core, b"sqlmap");
    // BOTH rules recorded a presence hit (the engine has no window concept).
    assert_eq!(
        matches.len(),
        2,
        "the engine records a presence hit for BOTH the expressible and the depth rule"
    );
    for m in &matches {
        assert_eq!(m.literal_index, 0, "each rule has one literal");
        assert_eq!(
            m.offset, 6,
            "'sqlmap' (6 bytes) at offset 0 ends at one-past-end offset 6"
        );
    }

    // THE WALL: the drain emits ONLY the ac-expressible rule; the depth rule's hit
    // is PRESENCE-ONLY and is NOT emitted (p2s_emit_recorded guard 1).
    let emitted = p2s_emit_recorded(&core, &matches);
    assert_eq!(
        emitted.len(),
        1,
        "the drain must emit ONLY the ac-expressible rule (the depth rule is refused)"
    );
    assert_eq!(
        (emitted[0].1, emitted[0].2),
        (1, 1000001),
        "the emitted rule is the expressible one (gid, sid)"
    );

    // W3 (field-shape pin): the record is exactly (gid, sid, offset,
    // literal_index) — there is NO tree token, so `fp_rule_tree_match` cannot be
    // reached from the engine route. (The struct has no tree field; asserting the
    // four fields above is the pin.)
}

/// (d) DISJOINT / NO DOUBLE-FIRE: within the engine route the drain dedups
/// several recorded offsets for one `(gid, sid)` to ONE emission (the no-double-
/// fire law; `fire_alerts` has NO dedup, spine_world.rs:629). Combined with (a)
/// and (b) — a rule is on EXACTLY ONE route (provider-fed -> engine only,
/// `nfp_rules` empty; non-provider -> route-(b) only, `pm_list` empty) — the two
/// legs can never fire the same `(gid, sid)`.
#[test]
fn p2v_d_the_drain_dedups_so_the_two_routes_cannot_double_fire() {
    reset_seats();
    let mut core = RuleCoreState::default();
    add_content_rule(&mut core, "sqlmap attempt", 1, 1000001, 3, vec![lc(b"sqlmap", true)]);

    // two recorded hits for the SAME (gid, sid) (two literal occurrences).
    let two = vec![
        P2bMatch {
            gid: 1,
            sid: 1000001,
            offset: 6,
            literal_index: 0,
        },
        P2bMatch {
            gid: 1,
            sid: 1000001,
            offset: 20,
            literal_index: 0,
        },
    ];
    let emitted = p2s_emit_recorded(&core, &two);
    assert_eq!(
        emitted.len(),
        1,
        "the drain must dedup to ONE emission per (gid, sid) (the no-double-fire law)"
    );
    assert_eq!((emitted[0].1, emitted[0].2), (1, 1000001));
}