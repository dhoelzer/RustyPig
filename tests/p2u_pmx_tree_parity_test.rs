//! P2u engine-setup/tree-build twin: prove the MISSING leg the P2t brief
//! named — the engine compile path that INVOKES the agent's create_tree
//! slots — now drives the detection-option tree build, so a content rule
//! fed by the literals provider gets a tree through the engine path.
//!
//! GROUND ANCHORS (read-only, cited):
//!   ac_full.cc:96-:97     `int prep_patterns(SnortConfig* sc) override
//!                         { return acsmCompile2(sc, obj); }` — the bridge:
//!                         prep_patterns TAKES sc and routes to acsmCompile2.
//!   acsmx2.cc:971-:978    `acsmCompile2` -> `_acsmCompile2` (:973), then
//!                         `if (acsm->agent)` (:976) `acsmBuildMatchState-
//!                         Trees2(sc, acsm)` (:977).
//!   acsmx2.cc:852-:881    `acsmBuildMatchStateTrees2` — the walk: per
//!                         pattern, negative -> `agent->negate_list(udata,
//!                         &neg_list)` (:866), else `agent->build_tree(sc,
//!                         udata, &rule_option_tree)` (:870); then the
//!                         per-state null-id finalize `agent->build_tree
//!                         (sc, nullptr, &rule_option_tree)` (:878).
//!   acsmx2.cc:811-:812    `acsmAddPattern2` seats `plist->negative` (:811)
//!                         + `plist->udata = user` (:812) — the per-pattern
//!                         PMX record the walk reads.
//!   fp_utils.cc:705       the C `if (!m->prep_patterns(sc)) c++;` — the
//!                         compile_mpse worker calls prep_patterns WITH sc.
//!
//! The port leg (fp_create.rs): `MpseFace.pattern_seats` records the PMX +
//! negative flag at add_pattern (the acsmx2.cc:811-:812 twin); `prep_patterns`
//! (sc, m) drives the agent's create_tree/add_neg slots over that record
//! (the acsmx2.cc:852-:881 walk twin) and seats the built tree token on
//! `MpseFace.trees`; `compile_mpse`/`compile_mpses` thread sc into prep.
//!
//! Tests:
//! (a) ENGINE-PATH TREE: with the provider installed over the P2t bridge,
//!     a content rule's PMX is recorded on the engine (pattern_seats), the
//!     engine is queued, and `compile_mpses` drives prep_patterns so the
//!     agent create_tree slot builds a detection-option tree (the tree
//!     token lands on MpseFace.trees and resolves through the 19b root
//!     seat — the otn_create_tree evidence).
//! (b) PRODUCTION POSTURE UNCHANGED: with NO provider installed, the rule
//!     takes the nfp tail (pm_list empty, no engine, no tree) — the exact
//!     pre-P2u production shape.
#![allow(dead_code)]

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::detection_options::dot_root_get;
use snort3::detection::fp_config::FastPatternConfig;
use snort3::detection::fp_create::{
    compile_mpses, fp_add_rule_group_rule, fp_install_content_seat, fp_literals_content_provider,
    fp_row_faces, fp_row_reset_counters, install_content_literal_seat, install_fp_config,
    queue_mpse, set_fp_content_provider, FpConfigFace, FpWorld, RuleGroupFace,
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
/// `se_ac_bnfa` posture).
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

/// An enabled content-bearing OTN for (GID, SID) with one literal, seeded
/// into the rule core (the p2t/p2s seed shape).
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
    // drain the tbd queue (the P2u engine drive pops it; a leftover engine
    // from a prior test would ride into the next compile).
    while snort3::detection::fp_create::get_mpse().is_some() {}
}

/// (a) ENGINE-PATH TREE (the P2u payoff): with the provider installed over
/// the P2t bridge, a content rule's PMX is recorded on the engine, the
/// engine is queued, and `compile_mpses` drives prep_patterns so the agent
/// create_tree slot builds a detection-option tree — the tree token lands
/// on MpseFace.trees and resolves through the 19b root seat (the
/// otn_create_tree evidence: a non-zero token whose root seat exists).
#[test]
fn p2u_a_provider_engine_path_builds_detection_option_tree() {
    reset_seats();
    let (mut core, otn) = seed_rule();
    install_content_literal_seat(&core);

    let api = test_search_api();
    let conf = conf_with_api(&api);

    // the bridge + the twin-only provider install (the P2t reachability shape).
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

    // (a1) the provider fired: pm_list populated + an engine recorded the
    // pattern (the P2t (b) face) AND the per-pattern PMX seat record landed.
    let engine = {
        let g = pg.borrow();
        let populated: usize = g.pm_list.iter().map(|row| row.len()).sum();
        assert!(populated > 0, "pm_list must populate over the provider (got {})", populated);
        let pm = g.pm_list.iter().flatten().next().expect("a populated pm_list");
        let mpg = pm.borrow().group.clone();
        let normal = mpg.borrow().normal_mpse.clone().expect("the normal mpse seat");
        assert!(
            normal.borrow().get_pattern_count() >= 1,
            "the engine must record >= 1 pattern"
        );
        // the P2u seat record: the PMX + negative flag captured at add_pattern.
        assert!(
            !normal.borrow().pattern_seats.is_empty(),
            "the engine must record the per-pattern PMX seat (the acsmx2.cc:811-:812 twin)"
        );
        normal.clone()
    };

    // (a2) queue the engine (the fp_finish_rule_group :449 s_tbd append the
    // boot drives) so compile_mpses drains it.
    queue_mpse(&engine);

    // (a3) the engine build path: compile_mpses -> prep_patterns drives the
    // agent create_tree slot. parallel=false (the serial replay face).
    let c = {
        let mut world = FpWorld {
            core: &mut core,
            log: &mut log,
        };
        compile_mpses(&mut world, &conf, false)
    };
    // P2x POLARITY: compile_mpses now counts SUCCESSES (the ground fp_utils.cc:705
    // face — `!prep_patterns` in C counts the 0-returns, i.e. the clean compiles;
    // the port's prep_patterns returns ok=true on success, so the port counts
    // `prep_patterns == true`). One queued engine compiling clean => c == 1.
    // (The pre-P2x twin asserted c == 0 under the inverted failure-count face.)
    assert_eq!(c, 1, "the engine must compile cleanly (1 success; got {})", c);

    // (a4) THE PAYOFF: the agent create_tree slot built a detection-option
    // tree — the token landed on MpseFace.trees and resolves through the
    // 19b root seat (the otn_create_tree -> fp_root_new_seat -> dot_new_root
    // chain; a non-zero token whose root seat is present).
    let trees = engine.borrow().trees.clone();
    assert!(
        !trees.is_empty(),
        "the engine-path drive must seat a detection-option tree on MpseFace.trees"
    );
    for t in trees.iter() {
        assert_ne!(*t, 0, "the tree token must be non-zero (the root-seat law)");
        assert!(
            dot_root_get(*t).is_some(),
            "the tree token {} must resolve through the 19b DOT_ROOTS seat (the otn_create_tree evidence)",
            t
        );
    }
}

/// (b) PRODUCTION POSTURE UNCHANGED: with NO provider installed, the rule
/// takes the nfp tail — pm_list empty, NO engine, NO tree. This is the exact
/// pre-P2u production shape (the bridge-only posture the repro rides).
#[test]
fn p2u_b_no_provider_production_posture_unchanged() {
    reset_seats();
    let (mut core, otn) = seed_rule();
    install_content_literal_seat(&core);

    let api = test_search_api();
    let conf = conf_with_api(&api);

    // the bridge lands (the production posture) but NO provider install.
    assert!(fp_install_content_seat(&conf));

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
    // nfp tail -> pm_list stays empty and NO engine is created (no tree).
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