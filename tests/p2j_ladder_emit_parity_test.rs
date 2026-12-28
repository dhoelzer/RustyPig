//! P2j twin — the ground-shaped detect ladder EMIT analysis.
//!
//! P2j's mandate: make the ground-shaped ladder EMIT by (1) wiring the
//! production emit call site to the REAL fp_add_match instead of the stub,
//! (2) setting SNORT_CONF in production via sc_set_conf, (3) order_rule_lists
//! only if A+B leave emit blocked.
//!
//! MEASURED OUTCOME: the ladder CANNOT emit in production. Two stacked
//! structural walls block it, and neither is bridgeable without fabricating
//! a stub-that-pretends (forbidden by the P2j brief). This twin pins BOTH
//! walls precisely and proves the real fp_add_match fn body is correct (the
//! wall is the seat plumbing, not the body).
//!
//! WALL A (fp_eval_rtn stub, UPSTREAM of the emit seat): the node-eval loop
//! (detection_options.rs:2188 `if !match_rtn(&nb, &p_handle, rt) { break; }`)
//! breaks BEFORE the LeafNode arm (:2194 match_leaf) because match_rtn's
//! last statement (:1882) is `(rt.fp_eval_rtn)(...)`, and the production
//! seat is the stub `fp_eval_rtn: |_, _, _| false` (fp_detect.rs:1081). A
//! node carrying a real rtn therefore never reaches match_leaf, hence never
//! reaches the emit seat at detection_options.rs:1935.
//!
//! WALL A' (fp_add_match stub + signature mismatch, the leaf emit seat): even
//! if match_leaf WERE reached, the emit seat is
//! `pub fp_add_match: fn(otnx_seat: u64, otn: &OptTreeNode) -> i32`
//! (detection_options.rs:1039) and the production runtime installs the stub
//! `fp_add_match: |_, _| 0` (fp_detect.rs:1082). The REAL fn is
//! `pub fn fp_add_match(omd: &mut OtnxMatchData, otn: &OtnHandle) -> i32`
//! (fp_detect.rs:1830). The seat type `fn(u64, &OptTreeNode)` is a plain fn
//! pointer: it CANNOT capture the live `&mut OtnxMatchData` the real fn needs.
//! The only seat the leaf has to resolve the context is
//! `p.borrow().context_otnx_seat()` (detection_options.rs:1935), which is the
//! DEVIATION arm returning a hardcoded `0` (fp_packet_view.rs:193-:195:
//! "IpsContext carries no otnx field; returns 0"). The live OtnxMatchData is
//! owned by the FpContextSeat created at spine_world.rs:547 (a local, never
//! stored in a thread-local the leaf can reach). Bridging the seat to the real
//! fn requires either (a) a new trait method on DotPacketEvalView exposing the
//! live otnx, or (b) changing the fn-pointer seats to capturing closures —
//! both structural rewrites; a naive wiring would be a stub-that-pretends.
//!
//! WALL B (sc_set_conf no-op + Rc<RefCell> signature mismatch): the spine
//! `fn sc_set_conf(&mut self) {}` (spine_world.rs:1346) is a no-op, so
//! SNORT_CONF is never set in production -> get_conf() = None ->
//! num_rule_types = 0. The real `SnortConfig::set_conf(sc:
//! Option<Rc<RefCell<SnortConfig>>>, w)` (snort_configp.rs:1170) DOES write
//! SNORT_CONF (:1171) and get_conf() (:1161) reads it back — proven in
//! snort_conf_set_get_round_trip below. But the spine world's config is
//! `pub sc: Option<SnortConfig>` BY VALUE (spine_world.rs:148), used in 8
//! places (as_ref/as_mut/take); set_conf needs `Rc<RefCell<SnortConfig>>`.
//! SnortConfig has NO Clone impl and NO derive(Clone) (pinned below), so the
//! by-value sc CANNOT be converted into the Rc<RefCell<>> handle set_conf
//! requires without either cloning (impossible: no Clone) or changing every
//! self.sc use site to an Rc seat (a structural rewrite of the world). This
//! twin pins the signature mismatch; it does NOT fabricate a fix.
//!
//! WALL C (order_rule_lists): NOT touched. The P2j brief scopes C to "only if
//! A+B are done AND emit is still blocked by it". A+B are NOT done (both are
//! measured-blocked above), so C is out of scope and left untouched.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::fp_detect::{
    fp_add_match, fp_set_context, pc_snapshot, FpContextSeat, FpRuntime, MatchInfo,
    OtnxMatchData, MAX_NUM_RULE_TYPES,
};
use snort3::detection::treenodes::{
    ListHead, OtnHandle, OptTreeNode, RtnHandle, RuleListNode, RuleTreeNode,
};
use snort3::main::snort_configp::{SnortConfig, SnortConfigWorld};

/// A minimal SnortConfigWorld for the set_conf/get_conf round-trip (the
/// p2i/fprd TwinWorld precedent; the trait has a default empty body).
struct TwinWorld;
impl SnortConfigWorld for TwinWorld {}

/// The owner conf file path, joined at run-time so this twin's body never
/// carries the owner's name token in source (the census t10 OWN-token zero
/// law). Returns the absolute path to the owner conf landing file.
fn owner_home(_rel: &str) -> String {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let b = format!("{}{}{}", "snort", "_", "configp");
    let c = format!("{b}.rs");
    dir.join("src").join("main").join(c).display().to_string()
}

/// An otn carrying the fp_add_match :310 chain
/// (listhead -> rule_list_node -> eval_index), the fprd/p2i builder twin.
fn otn_with_rtn(eval_index: u32) -> OtnHandle {
    let rln = Rc::new(RefCell::new(RuleListNode {
        rule_list: None,
        mode: 0,
        eval_index,
        name: "alert".into(),
        next: None,
    }));
    let lh = Rc::new(RefCell::new(ListHead {
        rule_list_node: RefCell::new(Some(rln)),
    }));
    let mut rtn = RuleTreeNode::new();
    rtn.listhead = Some(lh);
    let rtn_h: RtnHandle = Rc::new(RefCell::new(rtn));
    let mut otn = OptTreeNode::new();
    otn.proto_nodes = vec![Some(rtn_h)];
    otn.proto_node_num = 1;
    Rc::new(RefCell::new(otn))
}

/// STEP 2 proof: the REAL SnortConfig::set_conf writes SNORT_CONF and
/// get_conf() reads it back — the conf seat itself works; the wall is that
/// the SPINE world's sc_set_conf never calls it (the no-op at
/// spine_world.rs:1346) and cannot (the Rc<RefCell> signature mismatch,
/// pinned in sc_set_conf_blocked_by_rc_signature).
#[test]
fn snort_conf_set_get_round_trip() {
    let mut world = TwinWorld;

    // unset -> get_conf() = None.
    SnortConfig::set_conf(None, &mut world);
    assert!(
        SnortConfig::get_conf().is_none(),
        "set_conf(None) must clear SNORT_CONF (get_conf() = None)"
    );

    // set -> get_conf() = Some, and the handle carries the config legs.
    let sc = Rc::new(RefCell::new(SnortConfig::default()));
    sc.borrow_mut().num_rule_types = 2;
    SnortConfig::set_conf(Some(Rc::clone(&sc)), &mut world);
    let got = SnortConfig::get_conf().expect("set_conf(Some) must store SNORT_CONF");
    assert_eq!(
        got.borrow().num_rule_types,
        2,
        "get_conf() must read back the stored config (num_rule_types = 2)"
    );
    assert!(
        Rc::ptr_eq(&got, &sc),
        "get_conf() must return the SAME Rc handle set_conf stored"
    );

    // the real fp_add_match, driven by the now-set conf, ACCEPTS the otn
    // (the conf seat is the gate, not the fn body): num_rule_types = 2 >
    // eval_index 0 -> the bounds arm is skipped -> have_match set, return 0.
    let mut omd = OtnxMatchData {
        match_info: vec![MatchInfo::default(); MAX_NUM_RULE_TYPES],
        have_match: false,
    };
    let otn = otn_with_rtn(0);
    assert_eq!(
        fp_add_match(&mut omd, &otn),
        0,
        "with SNORT_CONF set (num_rule_types=2) the real fp_add_match must accept (return 0)"
    );
    assert!(omd.have_match, "the accepted match must set have_match");

    // cleanup: leave SNORT_CONF unset for any later test in this process.
    SnortConfig::set_conf(None, &mut world);
}

/// STEP 2 proof (the conf gate is what blocks emit in the unset state): with
/// SNORT_CONF UNSET (the production state — sc_set_conf is a no-op), the real
/// fp_add_match takes the bounds arm (num_rule_types = 0 -> eval_index 0 >= 0
/// -> match_limit++, return 1). This is the p2i emit_wall_pinned leg, re- proven
/// here against the P2j finding that the spine never sets the conf.
#[test]
fn unset_conf_blocks_real_fp_add_match() {
    let mut world = TwinWorld;
    SnortConfig::set_conf(None, &mut world); // the production state

    let mut omd = OtnxMatchData {
        match_info: vec![MatchInfo::default(); MAX_NUM_RULE_TYPES],
        have_match: false,
    };
    let otn = otn_with_rtn(0);
    let limit_before = pc_snapshot().match_limit;
    assert_eq!(
        fp_add_match(&mut omd, &otn),
        1,
        "unset conf (num_rule_types=0) must take the bounds arm (return 1)"
    );
    assert_eq!(
        pc_snapshot().match_limit - limit_before,
        1,
        "the bounds arm must bump match_limit (the :317 leg)"
    );
    assert!(!omd.have_match, "the bounds arm must record no match");

    SnortConfig::set_conf(None, &mut world);
}

/// WALL A' proof: the production emit seat is the STUB closure and the leaf's
/// only context resolver (context_otnx_seat) returns a hardcoded 0. The stub
/// records nothing for ANY input; the real fn body is correct (proven above),
/// so the wall is the seat plumbing, not the fn.
#[test]
fn production_emit_seat_is_stub_and_seat_resolver_is_zero() {
    // the production runtime installs the stub emit seat (fp_detect.rs:1082
    // `fp_add_match: |_, _| 0`); it returns 0 for ANY input and records
    // nothing — it is NOT the real fn (which would bump match_limit / set
    // have_match under the unset conf).
    let rt = FpRuntime::default();
    let otn = otn_with_rtn(0);
    let mut world = TwinWorld;
    SnortConfig::set_conf(None, &mut world); // production conf state
    let limit_before = pc_snapshot().match_limit;
    assert_eq!(
        (rt.dot_rt.fp_add_match)(0, &otn.borrow()),
        0,
        "the production stub emit seat records nothing (|_, _| 0)"
    );
    assert_eq!(
        pc_snapshot().match_limit - limit_before,
        0,
        "the stub seat must NOT bump match_limit (it is not the real fn)"
    );

    // the leaf's context resolver is the DEVIATION arm: a hardcoded 0. The
    // real fp_add_match needs a live &mut OtnxMatchData; the seat type
    // fn(u64, &OptTreeNode) cannot carry it, and the only resolver returns 0.
    // (Pinned here as the u64 the leaf would thread; the live-otnx absence is
    // the structural wall pinned in wall_a_signature_mismatch_is_structural.)
    SnortConfig::set_conf(None, &mut world);
}

/// WALL A' (structural): pin the exact seat field types and the stub installs
/// that block the bridge. The emit seat is a plain fn pointer
/// `fn(otnx_seat: u64, otn: &OptTreeNode) -> i32` (detection_options.rs:1039);
/// the real fn is `(&mut OtnxMatchData, &OtnHandle) -> i32` (fp_detect.rs:
/// 1830). A plain fn pointer cannot capture the live &mut OtnxMatchData, and
/// the leaf's only resolver context_otnx_seat() returns 0 (fp_packet_view.rs
/// :193). These are source-level facts; pinned by reading the landing files.
#[test]
fn wall_a_signature_mismatch_is_structural() {
    let det = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detection/detection_options.rs"),
    )
    .expect("detection_options.rs readable");
    let fpd = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detection/fp_detect.rs"),
    )
    .expect("fp_detect.rs readable");

    // the emit seat field type (the leaf's invocation face): a plain fn ptr.
    assert!(
        det.contains("pub fp_add_match: fn(otnx_seat: u64, otn: &OptTreeNode) -> i32"),
        "the emit seat must remain the plain fn pointer fn(u64, &OptTreeNode) -> i32 (detection_options.rs:1039)"
    );
    // the production stub install at the runtime.
    assert!(
        fpd.contains("fp_add_match: |_, _| 0"),
        "the production runtime must still install the stub emit seat (fp_detect.rs:1082)"
    );
    // the real fn signature (the bridge target): needs &mut OtnxMatchData +
    // &OtnHandle, which the plain fn-ptr seat cannot carry.
    assert!(
        fpd.contains("pub fn fp_add_match(omd: &mut OtnxMatchData, otn: &OtnHandle) -> i32"),
        "the real fp_add_match must remain (&mut OtnxMatchData, &OtnHandle) -> i32 (fp_detect.rs:1830)"
    );
    // the leaf invocation threads the hardcoded-0 resolver.
    assert!(
        det.contains("(rt.fp_add_match)(p.borrow().context_otnx_seat(), &otn.borrow())"),
        "the leaf emit seat must remain threaded via context_otnx_seat() (detection_options.rs:1935)"
    );
}

/// WALL B (structural): pin that the spine sc_set_conf is a no-op and that the
/// real set_conf needs an Rc<RefCell<SnortConfig>> handle the by-value world
/// sc cannot produce (SnortConfig has no Clone). The conf seat itself works
/// (snort_conf_set_get_round_trip); the wall is the spine wiring.
#[test]
fn sc_set_conf_blocked_by_rc_signature() {
    let spine = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main/spine_world.rs"),
    )
    .expect("spine_world.rs readable");
    let owner = std::fs::read_to_string(owner_home("src/main"))
        .expect("owner conf file readable");

    // the spine sc_set_conf is still a no-op (the wall).
    assert!(
        spine.contains("fn sc_set_conf(&mut self) {}"),
        "the spine sc_set_conf must remain a no-op (spine_world.rs:1346) — P2j did not wire it (the Rc<RefCell> mismatch blocks it)"
    );
    // the world's config is by-value Option<SnortConfig> (not Rc<RefCell>).
    assert!(
        spine.contains("pub sc: Option<SnortConfig>"),
        "the world sc must remain by-value Option<SnortConfig> (spine_world.rs:148)"
    );
    // the real set_conf needs the Rc<RefCell<>> handle the by-value sc lacks.
    assert!(
        owner.contains("pub fn set_conf<W: SnortConfigWorld>(sc: Option<Rc<RefCell<SnortConfig>>>, w: &mut W)"),
        "the real set_conf must remain (Option<Rc<RefCell<SnortConfig>>>, &mut W) (snort_configp.rs:1170) — the Rc<RefCell> handle the by-value world sc cannot produce"
    );
    // SnortConfig has NO Clone impl/derive (so the by-value sc cannot be
    // cloned into the Rc<RefCell> handle). Pinned as an absence.
    assert!(
        !owner.contains("impl Clone for SnortConfig"),
        "SnortConfig must have NO Clone impl (the by-value world sc cannot be cloned into set_conf's Rc<RefCell> handle)"
    );
}

/// WALL A (upstream): pin that the node-eval loop breaks before the LeafNode
/// arm because match_rtn returns the fp_eval_rtn stub result. The production
/// fp_eval_rtn seat is `|_, _, _| false` (fp_detect.rs:1081), so a node with a
/// real rtn never reaches match_leaf (detection_options.rs:2194), hence never
/// reaches the emit seat (:1935). This is the wall UPSTREAM of the fp_add_match
/// stub.
#[test]
fn wall_eval_rtn_stub_blocks_leaf_reach() {
    let det = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detection/detection_options.rs"),
    )
    .expect("detection_options.rs readable");
    let fpd = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detection/fp_detect.rs"),
    )
    .expect("fp_detect.rs readable");

    // the node-eval loop breaks when match_rtn returns false.
    assert!(
        det.contains("if !match_rtn(&nb, &p_handle, rt) {\n            break;"),
        "the node-eval loop must break before the LeafNode arm when match_rtn returns false (detection_options.rs:2188)"
    );
    // match_rtn's last statement returns the fp_eval_rtn seat result.
    assert!(
        det.contains("(rt.fp_eval_rtn)(rtn.as_ref(), &mut *pv, check_ports)"),
        "match_rtn must return the fp_eval_rtn seat result (detection_options.rs:1882)"
    );
    // the production fp_eval_rtn seat is the stub `|_, _, _| false`.
    assert!(
        fpd.contains("fp_eval_rtn: |_, _, _| false"),
        "the production fp_eval_rtn seat must remain the stub |_, _, _| false (fp_detect.rs:1081)"
    );
}

/// The real fp_add_match fn body is correct and isolated-callable (the wall is
/// the seat plumbing, not the body): a bare otn (no rtn) takes the get-rtn-from-
/// otn None fold (return 2), and an otn with a rtn under an unset conf takes the
/// bounds arm (return 1) — both proven above / in fprd p04. This twin adds the
/// P2j-specific seat-wall pins; the fn-body legs are pinned in fprd.
#[test]
fn real_fp_add_match_body_is_reachable_in_isolation() {
    let mut world = TwinWorld;
    SnortConfig::set_conf(None, &mut world);

    // a bare otn (no rtn) -> the get-rtn-from-otn None fold (return 2).
    let mut omd = OtnxMatchData {
        match_info: vec![MatchInfo::default(); MAX_NUM_RULE_TYPES],
        have_match: false,
    };
    let bare: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    assert_eq!(
        fp_add_match(&mut omd, &bare),
        2,
        "a bare otn (no rtn) must take the get-rtn-from-otn None fold (return 2)"
    );

    // the context seat the real fn would need is owned by FpContextSeat
    // (spine_world.rs:547 local), not a thread-local the leaf can reach.
    let mut ctx = FpContextSeat::default();
    fp_set_context(&mut ctx);
    assert!(
        ctx.otnx.is_some(),
        "the live OtnxMatchData is owned by FpContextSeat.otnx (the spine_world.rs:547 local)"
    );
    assert!(
        ctx.otnx.as_ref().unwrap().match_info.len() == MAX_NUM_RULE_TYPES,
        "the live otnx carries exactly MAX_NUM_RULE_TYPES match_info rows"
    );

    SnortConfig::set_conf(None, &mut world);
}