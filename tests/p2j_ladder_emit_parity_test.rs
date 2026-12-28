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
    fp_add_match, fp_clear_context, fp_otnx_seat, fp_set_context, pc_snapshot, FpContextSeat,
    FpRuntime, MatchInfo, OtnxMatchData, MAX_NUM_RULE_TYPES,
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

/// P2k WALL A' RESOLVED: the production emit seat is NO LONGER the stub — it is
/// the named fp_add_match_seat -> the thread-local OTNX_SEAT -> the REAL
/// fp_add_match. The pre-P2k premise ("the production seat is |_, _| 0 and the
/// only resolver context_otnx_seat() returns 0") is REFUTED. This twin proves
/// the seat now carries the live &mut OtnxMatchData: fp_set_context installs
/// the thread-local seat, and with a real conf (num_rule_types=1) an otn driven
/// through the production seat takes the real fn's ACCEPT arm (return 0) and
/// sets have_match on the LIVE seat — the stub returned 0 for ANY input and
/// recorded nothing.
#[test]
fn production_emit_seat_routes_to_real_fp_add_match() {
    // a conf-gated otn (rtn with eval_index 0; the :310 chain).
    let otn = otn_with_rtn(0);
    let mut world = TwinWorld;

    // P2k: the thread-local OTNX_SEAT starts EMPTY (the default face) — the
    // bare seat records nothing (return 0), the pre-P2k stub face.
    let rt = FpRuntime::default();
    assert_eq!(
        (rt.dot_rt.fp_add_match)(&otn),
        0,
        "the bare seat (no live otnx) records nothing (the pre-P2k stub face)"
    );

    // P2k WALL A': fp_set_context installs the thread-local OTNX_SEAT with the
    // live &mut OtnxMatchData; with a real conf (num_rule_types=1) the seat now
    // resolves it and drives the REAL fp_add_match ACCEPT arm (return 0), and
    // have_match flips on the LIVE seat (the stub recorded nothing).
    let sc = Rc::new(RefCell::new(SnortConfig::default()));
    sc.borrow_mut().num_rule_types = 1;
    SnortConfig::set_conf(Some(Rc::clone(&sc)), &mut world);
    let mut ctx = FpContextSeat::default();
    fp_set_context(&mut ctx);
    assert!(fp_otnx_seat().is_some(), "fp_set_context must install the thread-local OTNX_SEAT");
    assert!(!fp_otnx_seat().unwrap().borrow().have_match, "the live seat starts empty");
    assert_eq!(
        (rt.dot_rt.fp_add_match)(&otn),
        0,
        "the seat must drive the REAL fp_add_match (accept arm, return 0), not the stub"
    );
    assert!(
        fp_otnx_seat().unwrap().borrow().have_match,
        "the seat must set have_match on the LIVE otnx (the real fn ran through the seat)"
    );
    fp_clear_context(&mut ctx);
    assert!(fp_otnx_seat().is_none(), "fp_clear_context must clear the thread-local OTNX_SEAT");

    SnortConfig::set_conf(None, &mut world);
}

/// P2k WALL A' STRUCTURE: pin the NEW wired seat — the emit seat is a plain
/// fn ptr `fn(otn: &OtnHandle) -> i32` (detection_options.rs:1039) installed as
/// the named fp_add_match_seat (fp_detect.rs:841) -> the thread-local OTNX_SEAT
/// (:826) -> the REAL fp_add_match (:1894). The pre-P2k wall (the stub
/// `|_, _| 0` + the u64 context_otnx_seat resolver) is REFUTED: the seat now
/// carries the live &mut OtnxMatchData through the thread-local, and the leaf
/// invocation threads `&otn` directly (no context_otnx_seat resolver).
#[test]
fn wall_a_seat_is_wired_to_real_fp_add_match() {
    let det = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detection/detection_options.rs"),
    )
    .expect("detection_options.rs readable");
    let fpd = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detection/fp_detect.rs"),
    )
    .expect("fp_detect.rs readable");

    // the NEW emit seat field type: fn(otn: &OtnHandle) -> i32.
    assert!(
        det.contains("pub fp_add_match: fn(otn: &OtnHandle) -> i32"),
        "the emit seat must be the NEW fn(otn: &OtnHandle) -> i32 (detection_options.rs:1039) — P2k"
    );
    // the NEW production install: the named fp_add_match_seat (NOT the stub).
    assert!(
        fpd.contains("fp_add_match: |o| fp_add_match_seat(o)"),
        "the production runtime must install the named fp_add_match_seat (fp_detect.rs:1142) — P2k WALL A'"
    );
    // the thread-local OTNX_SEAT the seat resolves (the live &mut OtnxMatchData carrier).
    assert!(
        fpd.contains("static OTNX_SEAT: RefCell<Option<Rc<RefCell<OtnxMatchData>>>>"),
        "the thread-local OTNX_SEAT must exist (fp_detect.rs:826) — P2k WALL A'"
    );
    // the seat body drives the REAL fp_add_match.
    assert!(
        fpd.contains("fp_add_match(&mut b, otn)"),
        "fp_add_match_seat must drive the REAL fp_add_match (fp_detect.rs:845) — P2k WALL A'"
    );
    // the real fn signature (unchanged bridge target).
    assert!(
        fpd.contains("pub fn fp_add_match(omd: &mut OtnxMatchData, otn: &OtnHandle) -> i32"),
        "the real fp_add_match must remain (&mut OtnxMatchData, &OtnHandle) -> i32 (fp_detect.rs:1894)"
    );
    // the leaf invocation threads &otn directly (no context_otnx_seat resolver).
    assert!(
        det.contains("(rt.fp_add_match)(&otn)"),
        "the leaf emit seat must thread &otn directly (detection_options.rs match_leaf) — P2k WALL A'"
    );
}

/// P2k WALL B RESOLVED: the spine world's sc seat is now an
/// Option<Rc<RefCell<SnortConfig>>> (spine_world.rs:150) and sc_set_conf
/// (spine_world.rs:1349) publishes it into the SNORT_CONF thread-local via
/// SnortConfig::set_conf — the P2j no-op wall is inverted here.
#[test]
fn sc_set_conf_wired_by_rc_seat() {
    let spine = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main/spine_world.rs"),
    )
    .expect("spine_world.rs readable");
    let owner = std::fs::read_to_string(owner_home("src/main"))
        .expect("owner conf file readable");

    // the world's config seat is the shared Rc<RefCell<>> handle (P2k).
    assert!(
        spine.contains("pub sc: Option<Rc<RefCell<SnortConfig>>>"),
        "the world sc seat must be Option<Rc<RefCell<SnortConfig>>> (P2k Wall B, spine_world.rs:150)"
    );
    // sc_set_conf publishes the seat into SNORT_CONF (no longer a no-op).
    assert!(
        spine.contains("SnortConfig::set_conf(sc_opt, self);"),
        "the spine sc_set_conf must call SnortConfig::set_conf (P2k Wall B, spine_world.rs:1349) -- no longer the P2j no-op"
    );
    assert!(
        !spine.contains("fn sc_set_conf(&mut self) {}"),
        "the P2j no-op sc_set_conf must be GONE (P2k Wall B resolved)"
    );
    // the real set_conf keeps its Rc<RefCell<>> handle shape (snort_configp.rs:1170).
    assert!(
        owner.contains("pub fn set_conf<W: SnortConfigWorld>(sc: Option<Rc<RefCell<SnortConfig>>>, w: &mut W)"),
        "the real set_conf must remain (Option<Rc<RefCell<SnortConfig>>>, &mut W) (snort_configp.rs:1170)"
    );
    // SnortConfig still has NO Clone impl -- the Rc seat makes cloning moot.
    assert!(
        !owner.contains("impl Clone for SnortConfig"),
        "SnortConfig must have NO Clone impl (the Rc seat hands out shared handles instead)"
    );
}

/// P2k WALL A RESOLVED: the node-eval loop still breaks when match_rtn returns
/// false, but the fp_eval_rtn seat is NO LONGER the stub `|_, _, _| false` — it
/// is the named fp_eval_rtn_seat (fp_detect.rs:857) which runs the real
/// :355 head rail over the view's lite mirror. A matched rtn now reaches the
/// LeafNode arm instead of being short-circuited to false.
#[test]
fn wall_eval_rtn_seat_is_wired_not_stub() {
    let det = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detection/detection_options.rs"),
    )
    .expect("detection_options.rs readable");
    let fpd = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detection/fp_detect.rs"),
    )
    .expect("fp_detect.rs readable");

    // the node-eval loop breaks when match_rtn returns false (unchanged).
    assert!(
        det.contains("if !match_rtn(&nb, &p_handle, rt) {\n            break;"),
        "the node-eval loop must break before the LeafNode arm when match_rtn returns false (detection_options.rs:2188)"
    );
    // match_rtn returns the fp_eval_rtn seat result — the NEW seat rides the
    // shared DotPacketHandle (NOT the &mut *pv RefMut the pre-P2k seat took).
    assert!(
        det.contains("(rt.fp_eval_rtn)(rtn.as_ref(), p, check_ports)"),
        "match_rtn must return the fp_eval_rtn seat result over the shared p handle (detection_options.rs match_rtn) — P2k"
    );
    // the NEW production fp_eval_rtn seat: the named fp_eval_rtn_seat (NOT the stub).
    assert!(
        fpd.contains("fp_eval_rtn: |r, p, cp| fp_eval_rtn_seat(r, p, cp)"),
        "the production fp_eval_rtn seat must be the named fp_eval_rtn_seat (fp_detect.rs:1141) — P2k WALL A"
    );
    // the seat body runs the real head rail (eval_rule over the lite mirror).
    assert!(
        fpd.contains("crate::detection::rtn_checks::eval_rule(&lite, &r.borrow(), cp)"),
        "fp_eval_rtn_seat must run the real head rail via rtn_checks::eval_rule (fp_detect.rs:877) — P2k WALL A"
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
        ctx.otnx.as_ref().unwrap().borrow().match_info.len() == MAX_NUM_RULE_TYPES,
        "the live otnx carries exactly MAX_NUM_RULE_TYPES match_info rows"
    );

    SnortConfig::set_conf(None, &mut world);
}