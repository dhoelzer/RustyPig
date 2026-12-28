//! P2t engine-drive reachability twin: prove the search_api bridge lands
//! in production and that — over a live provider — the AC engine drive is
//! reachable: `RuleGroupFace.pm_list` populates (the content provider
//! fires over the literals seat), `create_normal_mpse` succeeds (the
//! `has_api` face is truthy because the sc `FastPatternConfig`
//! `search_api` is bridged into the `FP_FP_CONFIG` carrier), and the
//! engine records a pattern. The fire authority is NOT switched (route
//! (b) stays the sole fire leg; `p2s_emit_collected` is NOT wired to
//! `fire_alerts`).
//!
//! PRODUCTION POSTURE (MEASURED, P2t): the production boot lands the
//! BRIDGE ONLY — the provider seat is NOT installed in production,
//! because the port's dot-tree build (and therefore route (b), the fire
//! authority) walks ONLY `nfp_rules` (the fast-pattern-FAILED rules;
//! fp_create.rs tree-build block, ground twin fp_create.cc:460-:474),
//! while ground reaches the content rules' trees through the search
//! engine `setup` callback (fp_create.cc:375-:390 pmx_create_tree leg)
//! — a leg the port's MkRowEngine never ported. Installing the provider
//! in production therefore STARVES `nfp_rules` of content rules and the
//! repro goes 2/1 -> 0/0 (MEASURED). The provider install stays
//! twin-proven only; the fire-authority switch + the pmx tree leg are
//! the LATER unit.
//!
//! GROUND ANCHORS (read-only, cited):
//!   fp_create.cc:504-511  the ladder reads `fp->get_search_api()` off the
//!                         sc FastPatternConfig seat and hands it to the
//!                         provider leg (`get_fp_content`) + the create legs.
//!   fp_utils.cc:582-645   `get_fp_content` — the provider body the row's
//!                         literals-seat twin mirrors (primary pattern LAST).
//!   fp_config.cc:43       the sc ctor resolves `ac_bnfa`
//!                         (`MpseManager::get_search_api("ac_bnfa")`).
//!
//! Tests:
//! (a) BRIDGE: `fp_install_content_seat` over a live search_api lands the
//!     carrier (`FP_FP_CONFIG` carries the api face); with NO provider the
//!     drive stays inert — pm_list empty, `mpse_count` 0 (the production
//!     posture; the no-regression face).
//! (b) REACHABILITY: installing the provider seat over the bridge makes
//!     `fp_add_rule_group_rule` populate pm_list, bump `mpse_count` (the
//!     create leg ran) and record a pattern on the engine (pattern_count
//!     >= 1) — the engine drive is reachable.
//! (c) COUPLING LAW: on a null search_api seat NOTHING installs — the
//!     provider seat stays empty, pm_list stays empty, `mpse_count` stays 0
//!     (the pre-P2t inert face).
#![allow(dead_code)]

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::fp_config::FastPatternConfig;
use snort3::detection::fp_create::{
    fp_add_rule_group_rule, fp_install_content_seat, fp_literals_content_provider, fp_row_faces,
    fp_row_reset_counters, install_content_literal_seat, install_fp_config,
    set_fp_content_provider, FpConfigFace, FpWorld, RuleGroupFace,
};
use snort3::detection::parse_rule::{LiteralContent, RuleCoreState};
use snort3::detection::treenodes::{OptTreeNode, RuleTreeNode};
use snort3::framework::base_api::PlugType;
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

/// A live search-api seat for the bridge: `ac_bnfa` with the regex +
/// parallel-compile capability bits the ladder reads (the production
/// `se_ac_bnfa` posture). Built stack-local — `api_face_from_raw` copies
/// name+flags into an owned `MpseApiFace` immediately, so the raw seat is
/// not retained past the install.
fn test_search_api() -> MpseApi {
    let mut api = MpseApi::new(PlugType::PtSearchEngine);
    api.base.name = Some("ac_bnfa");
    api.flags |= MPSE_REGEX | MPSE_MTBLD;
    api
}

/// A `SnortConfig` whose sc FastPatternConfig seat carries the live api
/// (the spine_world.rs:1137 boot posture). `search_api` is a pub field, so
/// the ctor's null arm (no LOAD_SET in a test thread) is overridden here.
fn conf_with_api(api: &MpseApi) -> SnortConfig {
    let mut conf = SnortConfig::default();
    let mut fpc = FastPatternConfig::new();
    fpc.search_api = api as *const MpseApi;
    conf.fast_pattern_config = Some(Box::new(fpc));
    conf
}

/// An enabled content-bearing OTN for (GID, SID) with one literal, seeded
/// into the rule core (the p2h/p2s seed shape).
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

/// Reset every thread-local seat the slice touches, so each test is
/// order-independent (cargo may run tests on a shared thread).
fn reset_seats() {
    set_fp_content_provider(None);
    install_fp_config(FpConfigFace::default());
    install_content_literal_seat(&RuleCoreState::default());
    fp_row_reset_counters();
}

/// (a) BRIDGE (the production posture): `fp_install_content_seat` over a
/// live search_api lands the carrier (returns true), and with NO provider
/// seat the drive stays INERT — pm_list empty, `mpse_count` 0. This is the
/// exact production shape (MEASURED: bridge-only repro = 2/1 intact).
#[test]
fn p2t_a_bridge_lands_production_posture_inert() {
    reset_seats();
    let (mut core, otn) = seed_rule();
    install_content_literal_seat(&core);

    let api = test_search_api();
    let conf = conf_with_api(&api);

    // STEP 2: the bridge lands (the carrier api face); NO provider install.
    assert!(
        fp_install_content_seat(&conf),
        "the bridge must land over a live search_api"
    );

    let pg = Rc::new(RefCell::new(RuleGroupFace::new()));
    let mut log = LogEngine::default();
    let rc = {
        let mut world = FpWorld {
            core: &mut core,
            log: &mut log,
        };
        fp_add_rule_group_rule(&conf, &pg, &otn, None, false, &mut world)
    };
    let _ = rc;

    // the production posture: no provider -> empty pmv -> the rule takes the
    // nfp tail -> pm_list stays empty and NO engine is created.
    let g = pg.borrow();
    let populated: usize = g.pm_list.iter().map(|row| row.len()).sum();
    assert_eq!(
        populated, 0,
        "the bridge-only posture must keep pm_list empty (got {})",
        populated
    );
    let (mpse_count, offload_count, _fp_only) = fp_row_faces();
    assert_eq!(
        (mpse_count, offload_count),
        (0, 0),
        "the bridge-only posture must not create any engine"
    );
}

/// (b) REACHABILITY (twin-proven): installing the content provider seat
/// over the bridge makes `fp_add_rule_group_rule` populate pm_list, run
/// `create_normal_mpse` (the `has_api` face truthy off the bridged carrier)
/// and record a pattern on the engine — the engine drive is reachable.
/// NOT installed in production (the nfp_rules/pmx wall, cited at
/// fp_install_content_seat); this test is the proof the LATER unit builds on.
#[test]
fn p2t_b_provider_over_bridge_makes_engine_drive_reachable() {
    reset_seats();
    let (mut core, otn) = seed_rule();
    install_content_literal_seat(&core);

    let api = test_search_api();
    let conf = conf_with_api(&api);

    // STEP 2 (bridge) + the twin-only provider install.
    assert!(fp_install_content_seat(&conf));
    set_fp_content_provider(Some(fp_literals_content_provider));

    let pg = Rc::new(RefCell::new(RuleGroupFace::new()));
    let mut log = LogEngine::default();
    let rc = {
        let mut world = FpWorld {
            core: &mut core,
            log: &mut log,
        };
        fp_add_rule_group_rule(&conf, &pg, &otn, None, false, &mut world)
    };
    let _ = rc;

    // (b1) pm_list is NON-EMPTY (the provider fired; get_pattern_matcher ran).
    let g = pg.borrow();
    let populated: usize = g.pm_list.iter().map(|row| row.len()).sum();
    assert!(
        populated > 0,
        "pm_list must be non-empty once the content provider fires (got {})",
        populated
    );

    // (b2) the create leg ran: mpse_count bumped (has_api was truthy).
    let (mpse_count, offload_count, _fp_only) = fp_row_faces();
    assert!(
        mpse_count >= 1,
        "create_normal_mpse must bump mpse_count over a truthy has_api (got {})",
        mpse_count
    );
    assert_eq!(
        offload_count, 0,
        "the offload engine must NOT be created (the null offload seat)"
    );

    // (b3) the engine recorded a pattern (fp_finish_rule_group_rule ->
    // add_pattern) — the fp_detect.rs:2534 debug_assert face.
    let pm = g.pm_list.iter().flatten().next().expect("a populated pm_list");
    let mpg = pm.borrow().group.clone();
    let normal = mpg.borrow().normal_mpse.clone().expect("the normal mpse seat");
    assert!(
        normal.borrow().get_pattern_count() >= 1,
        "the engine must record >= 1 pattern"
    );
}

/// (b) COUPLING LAW: on a null search_api seat NOTHING installs — the
/// provider seat stays empty, pm_list stays empty, `mpse_count` stays 0
/// (the pre-P2t inert face; the no-regression posture).
#[test]
fn p2t_b_null_search_api_installs_nothing_inert_face() {
    reset_seats();
    let (mut core, otn) = seed_rule();
    install_content_literal_seat(&core);

    // the default SnortConfig carries NO fast_pattern_config -> the bridge
    // yields None -> the coupling law installs NOTHING.
    let conf = SnortConfig::default();
    assert!(
        !fp_install_content_seat(&conf),
        "the null-api arm must NOT install the seat pair"
    );

    let pg = Rc::new(RefCell::new(RuleGroupFace::new()));
    let mut log = LogEngine::default();
    let rc = {
        let mut world = FpWorld {
            core: &mut core,
            log: &mut log,
        };
        fp_add_rule_group_rule(&conf, &pg, &otn, None, false, &mut world)
    };
    let _ = rc;

    // pm_list stays EMPTY (the provider seat is empty -> empty pmv face).
    let g = pg.borrow();
    let populated: usize = g.pm_list.iter().map(|row| row.len()).sum();
    assert_eq!(
        populated, 0,
        "the null-api posture must keep pm_list empty (got {})",
        populated
    );

    // mpse_count stays 0 (the create leg never ran).
    let (mpse_count, offload_count, _fp_only) = fp_row_faces();
    assert_eq!(
        (mpse_count, offload_count),
        (0, 0),
        "the null-api posture must not create any engine"
    );
}