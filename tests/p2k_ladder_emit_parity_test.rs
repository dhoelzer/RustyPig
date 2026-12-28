//! P2k — the emit-plumbing twin: the node-eval ladder's LeafNode arm
//! INVOKES THE REAL fp_add_match through the P2k seat layer.
//!
//! GROUND: detection_options.cc :400 `fpAddMatch(p->context->otnx, otn);`
//! + fp-detect.cc :299-:343 the real `fpAddMatch(OtnxMatchData*, OptTreeNode*)`.
//!
//! P2j pinned three walls; P2k rebuilt the bridges:
//!   WALL A  — fp_eval_rtn seat was the stub `|_,_,_| false` (fp_detect.rs
//!             pre-P2k :1081); the loop broke at detection_options.rs :2188
//!             before the LeafNode arm (:2194). P2k: the seat is the named
//!             fp_eval_rtn_seat (fp_detect.rs:857) running the real :347-:358
//!             guard pair + the rtn-checks head rail over the view's lite
//!             mirror, so an enabled rtn with a ListEnd head chain reaches
//!             match_leaf instead of short-circuiting.
//!   WALL A' — the emit seat could not carry the real fp_add_match (it needs
//!             &mut OtnxMatchData). P2k: the thread-local OTNX_SEAT
//!             (fp_detect.rs:826) installed by fp_set_context (:1551) and
//!             cleared by fp_clear_context (:1561); the leaf's
//!             (rt.fp_add_match)(&otn) call site resolves the seat and the
//!             REAL fp_add_match (fp_detect.rs:1894) records the match.
//!   WALL B  — sc_set_conf was a no-op because SnortConfig had no Clone and
//!             the world's sc was by-value. P2k: the world's sc seat is
//!             Option<Rc<RefCell<SnortConfig>>> (spine_world.rs:150) and
//!             sc_set_conf publishes it (spine_world.rs:1349) — SNORT_CONF
//!             round-trips through SnortConfig::get_conf(), which the real
//!             fp_add_match reads for its num_rule_types bounds check
//!             (fp_detect.rs:1913 :312-:319 legs).
//!
//! This twin drives the REAL production call site —
//! detection_options.rs `detection_option_node_evaluate` — over a real dot
//! tree node carrying a real OptTreeNode/RuleTreeNode, with the live otnx
//! published, and proves the match lands in the REAL OtnxMatchData.

#![allow(dead_code)]

use snort3::detection::detection_options::{
    DetectionOptionEvalData, DotCursor, DotOptionDataLeg, DotPacketEvalView, DotPacketHandle,
    DotTimeVal, detection_option_node_evaluate, dot_node_get, dot_new_node, dot_set_instance_id,
    dot_set_instance_max,
};
use snort3::detection::fp_detect::{
    fp_add_match, fp_clear_context, fp_install_config, fp_otnx_seat, fp_set_context, FpConfigFace,
    FpConfigSeat, FpContextSeat, FpEventQueueFace, FpRuntime, MAX_NUM_RULE_TYPES,
};
use snort3::detection::rtn_checks::{IpApiLite, PacketLite};
use snort3::detection::treenodes::{
    ListHead, OtnHandle, OptTreeNode, RtnHandle, RuleFpList, RuleFuncId, RuleListNode,
    RuleTreeNode,
};
use snort3::framework::ips_option::OptionType;
use snort3::main::snort_configp::{SnortConfig, SnortConfigWorld};
use std::cell::RefCell;
use std::rc::Rc;

/// the twin packet view (the fprd TwinPkt pattern — one Rc<RefCell<TwinPkt>>
/// serves as BOTH the FpPacketHandle and the DotPacketHandle).
#[derive(Default)]
struct TwinPkt {
    pbits: u32,
    ports: (u16, u16),
    payload: Vec<u8>,
}

impl DotPacketEvalView for TwinPkt {
    fn pkth_ts(&self) -> DotTimeVal {
        DotTimeVal::default()
    }
    fn context_num(&self) -> u64 {
        0
    }
    fn packet_flags(&self) -> u32 {
        // PKT_IP_RULE_2ND (packet.h :68): the production packet carries
        // this bit for IP-rule traffic, so was_evaluated's :327-:328 leg
        // does NOT early-return `true` on a fresh node (a zero-flag twin
        // would take the :329 early return and never reach the leaf arm).
        0x0001_0000
    }
    fn set_packet_flags(&mut self, _flags: u32) {}
    fn proto_bits(&self) -> u32 {
        self.pbits
    }
    fn ptrs_udph_nonnull(&self) -> bool {
        false
    }
    fn has_flow(&self) -> bool {
        false
    }
    fn get_snort_protocol_id(&mut self) -> u16 {
        0
    }
    fn context_otnx_seat(&self) -> u64 {
        0 // the DEVIATION arm (fp_packet_view.rs:193): P2k routes the otnx
          // through the thread-local OTNX_SEAT instead of this resolver
    }
    fn push_matched_buffer(&mut self, _name: &str, _bytes: &[u8], _size: usize) {}
    fn ensure_pkth(&mut self) {}
    fn pkt_lite_mirror(&self) -> PacketLite {
        PacketLite {
            proto_bits: self.pbits,
            sp: self.ports.0,
            dp: self.ports.1,
            ip_api: IpApiLite::default(),
        }
    }
}

fn twin_handles(proto_bits: u32) -> (DotPacketHandle, DotPacketHandle) {
    let raw = Rc::new(RefCell::new(TwinPkt {
        pbits: proto_bits,
        ports: (0, 0),
        payload: b"abc".to_vec(),
    }));
    (Rc::clone(&raw) as DotPacketHandle, raw as DotPacketHandle)
}

struct TwinWorld;
impl SnortConfigWorld for TwinWorld {}

/// the ground-shaped rtn/otn pair:
/// - rtn.rule_func = [ListEnd] (NON-EMPTY: eval_rule slices chain[0]; an
///   empty chain panics — the ground's SetupRTNFuncList always populates it)
/// - rtn.listhead -> ruleListNode(eval_index) — the real fp_add_match's
///   :310 evalIndex leg (fp_detect.rs:1903-:1911)
/// - otn.proto_nodes = [rtn], proto_node_num = 1 — get_rtn_from_otn(otn, 0)
fn enabled_rtn(eval_index: u32) -> RtnHandle {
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
    rtn.flags |= RuleTreeNode::ENABLED; // the :349-:350 enabled leg of fp_eval_rtn_seat
    rtn.rule_func = vec![RuleFpList {
        rule_head_func: RuleFuncId::ListEnd,
    }];
    rtn.listhead = Some(lh);
    Rc::new(RefCell::new(rtn))
}

fn otn_with(rtn: RtnHandle) -> OtnHandle {
    let mut otn = OptTreeNode::new();
    otn.proto_nodes = vec![Some(rtn)];
    otn.proto_node_num = 1;
    Rc::new(RefCell::new(otn))
}

/// install BOTH conf carriers (the p04_d1 pattern): the SNORT_CONF
/// thread-local (via the real SnortConfig::set_conf — the Wall B face) and
/// the FP_SEAT (fp_install_config). Returns the Rc so the caller can tune
/// num_rule_types before any eval.
fn install_conf(num_rule_types: u32) -> Rc<RefCell<SnortConfig>> {
    let mut world = TwinWorld;
    let sc = Rc::new(RefCell::new(SnortConfig::default()));
    sc.borrow_mut().num_rule_types = num_rule_types;
    SnortConfig::set_conf(Some(Rc::clone(&sc)), &mut world);
    fp_install_config(&FpConfigSeat {
        fpcfg: FpConfigFace {
            max_queue_events: 2,
            ..FpConfigFace::default()
        },
        eq: FpEventQueueFace::default(),
        num_rule_types: num_rule_types as usize,
    });
    sc
}

fn clear_conf() {
    let mut world = TwinWorld;
    SnortConfig::set_conf(None, &mut world);
    fp_install_config(&FpConfigSeat::default());
}

/// WALL A + WALL A' proven at the REAL call site: a LeafNode whose rtn
/// passes the real fp_eval_rtn_seat reaches match_leaf, whose emit seat
/// resolves the thread-local OTNX_SEAT and lands the match in the REAL
/// OtnxMatchData (have_match + match_array + i_match_count) via the REAL
/// fp_add_match body.
#[test]
fn ladder_leaf_emits_through_real_fp_add_match() {
    let _sc = install_conf(2);
    let mut ctx = FpContextSeat::default();
    fp_set_context(&mut ctx); // publishes the live otnx to OTNX_SEAT (:1551)
    assert!(fp_otnx_seat().is_some(), "fp_set_context must install the otnx seat");

    let rtn = enabled_rtn(0); // eval_index 0 < num_rule_types 2
    let otn = otn_with(Rc::clone(&rtn));

    dot_set_instance_max(1);
    dot_set_instance_id(0);
    let node_h = dot_new_node(
        OptionType::LeafNode,
        DotOptionDataLeg::Leaf(Rc::clone(&otn)),
    );
    dot_node_get(node_h)
        .expect("node in the graph")
        .borrow_mut()
        .bud
        .otn = Some(Rc::clone(&otn));

    let (_, dot_h) = twin_handles(0);
    let mut rt = FpRuntime::default();
    let mut eval_data = DetectionOptionEvalData::with_p(dot_h, Some(Rc::clone(&otn)), 0);
    let cursor = DotCursor::default();

    // THE production call site — the same fn the fp_eval ladder drives:
    let got = detection_option_node_evaluate(node_h, &mut eval_data, &cursor, &mut rt.dot_rt);

    assert_eq!(got, 1, "match_leaf returns MATCH_INT (:402)");
    assert_eq!(eval_data.leaf_reached, 1, ":389 leaf_reached face");

    // the REAL fp_add_match recorded the match in the LIVE otnx:
    let omd = fp_otnx_seat().expect("otnx seat live");
    assert!(omd.borrow().have_match, ":343 have_match face");
    let mi = omd.borrow().match_info[0].clone();
    assert_eq!(mi.i_match_count, 1, ":341 iMatchCount++ face");
    assert_eq!(mi.match_array.len(), 1, ":340 MatchArray push face");
    assert!(Rc::ptr_eq(&mi.match_array[0], &otn), "the stored otn IS the emitted one");
    drop(omd); // release the seat borrow before the borrow_mut cross-check

    // the direct real-fn cross-check (the same body the seat resolved):
    let omd2 = fp_otnx_seat().expect("otnx seat live (2)");
    let direct = {
        let mut b = omd2.borrow_mut();
        fp_add_match(&mut b, &otn)
    };
    assert_eq!(direct, 0, "the real fp_add_match dedup leg returns 0 (:336-:337)");

    fp_clear_context(&mut ctx); // clears the seat (:1561)
    assert!(fp_otnx_seat().is_none(), "fp_clear_context must clear the otnx seat");
    clear_conf();
}

/// WALL B proven end-to-end at the source level: the spine world's sc seat
/// is the Rc<RefCell<>> handle and sc_set_conf publishes it — the real
/// fp_add_match's SnortConfig::get_conf() bounds leg (:312-:319) therefore
/// reads the WORLD's config in production. (The spine-level publish itself
/// is pinned by the inverted p2j twin sc_set_conf_wired_by_rc_seat.)
#[test]
fn wall_b_set_conf_publishes_world_config_to_get_conf() {
    let mut world = TwinWorld;
    let sc = Rc::new(RefCell::new(SnortConfig::default()));
    sc.borrow_mut().num_rule_types = 3;
    SnortConfig::set_conf(Some(Rc::clone(&sc)), &mut world);

    let got = SnortConfig::get_conf().expect("SNORT_CONF set");
    assert_eq!(got.borrow().num_rule_types, 3, "get_conf round-trips the world's config");
    assert!(Rc::ptr_eq(&got, &sc), "the seat hands out the SAME Rc (no clone)");

    SnortConfig::set_conf(None, &mut world);
    assert!(SnortConfig::get_conf().is_none(), "set_conf(None) clears the seat");
}

/// the WALL A counterface: a DISABLED rtn never reaches the LeafNode arm —
/// the real fp_eval_rtn_seat's :349-:350 guard short-circuits match_rtn to
/// false, the loop breaks at :2202, and nothing is emitted (the ground's
/// disabled-rtn posture; the P2k seat must NOT fabricate a match).
#[test]
fn disabled_rtn_short_circuits_before_leaf() {
    let _sc = install_conf(2);
    let mut ctx = FpContextSeat::default();
    fp_set_context(&mut ctx);

    let mut rtn = enabled_rtn(0);
    // disable: clear_enabled (the :349-:350 leg of fp_eval_rtn_seat)
    Rc::get_mut(&mut rtn).expect("unshared").borrow_mut().clear_enabled();
    let otn = otn_with(rtn);

    dot_set_instance_max(1);
    dot_set_instance_id(0);
    let node_h = dot_new_node(OptionType::LeafNode, DotOptionDataLeg::Leaf(Rc::clone(&otn)));
    dot_node_get(node_h)
        .expect("node in the graph")
        .borrow_mut()
        .bud
        .otn = Some(Rc::clone(&otn));

    let (_, dot_h) = twin_handles(0);
    let mut rt = FpRuntime::default();
    let mut eval_data = DetectionOptionEvalData::with_p(dot_h, Some(Rc::clone(&otn)), 0);
    let cursor = DotCursor::default();

    let got = detection_option_node_evaluate(node_h, &mut eval_data, &cursor, &mut rt.dot_rt);
    assert_eq!(got, 0, "NO_MATCH_INT — the loop broke before the leaf arm");
    assert_eq!(eval_data.leaf_reached, 0, "the leaf never ran");

    let omd = fp_otnx_seat().expect("otnx seat live");
    assert!(!omd.borrow().have_match, "no match recorded for a disabled rtn");
    assert_eq!(omd.borrow().match_info[0].i_match_count, 0);

    fp_clear_context(&mut ctx);
    clear_conf();
}

/// the WALL A' bounds face: an rtn whose eval_index is >= the published
/// num_rule_types hits the real fp_add_match's :314-:319 bounds leg —
/// returns 1, records NOTHING, and the leaf still ran (leaf_reached 1).
/// This pins that the emit seat reaches the REAL body (a stub would return
/// 0 and record nothing with leaf_reached indistinguishable).
#[test]
fn emit_seat_bounds_leg_returns_1_not_stub_zero() {
    let _sc = install_conf(2); // num_rule_types = 2
    let mut ctx = FpContextSeat::default();
    fp_set_context(&mut ctx);

    let rtn = enabled_rtn(7); // eval_index 7 >= 2
    let otn = otn_with(rtn);

    dot_set_instance_max(1);
    dot_set_instance_id(0);
    let node_h = dot_new_node(OptionType::LeafNode, DotOptionDataLeg::Leaf(Rc::clone(&otn)));
    dot_node_get(node_h)
        .expect("node in the graph")
        .borrow_mut()
        .bud
        .otn = Some(Rc::clone(&otn));

    let (_, dot_h) = twin_handles(0);
    let mut rt = FpRuntime::default();
    let mut eval_data = DetectionOptionEvalData::with_p(dot_h, Some(Rc::clone(&otn)), 0);
    let cursor = DotCursor::default();

    let got = detection_option_node_evaluate(node_h, &mut eval_data, &cursor, &mut rt.dot_rt);
    assert_eq!(got, 1, "match_leaf still returns MATCH (the seat's i32 is discarded :400)");
    assert_eq!(eval_data.leaf_reached, 1, "the leaf arm RAN (Wall A unblocked)");

    let omd = fp_otnx_seat().expect("otnx seat live");
    assert!(
        !omd.borrow().have_match,
        "the bounds leg (:317 pc.match_limit++) recorded nothing — the REAL body ran, not a stub"
    );
    assert_eq!(omd.borrow().match_info.len(), MAX_NUM_RULE_TYPES, "16 rows (h :57 law)");

    fp_clear_context(&mut ctx);
    clear_conf();
}

/// the production wiring pin: the emit call site in detection_options.rs
/// routes through the seat (not context_otnx_seat's hardcoded 0), and the
/// fp_detect seat block resolves the thread-local OTNX_SEAT to the real
/// fp_add_match. Source-level so the wiring cannot silently regress.
#[test]
fn production_wiring_pins() {
    let det = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detection/detection_options.rs"),
    )
    .expect("detection_options.rs readable");
    let fpd = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detection/fp_detect.rs"),
    )
    .expect("fp_detect.rs readable");

    assert!(
        det.contains("(rt.fp_add_match)(&otn)"),
        "the leaf emit call site must invoke the seat (cc :400)"
    );
    assert!(
        fpd.contains("static OTNX_SEAT: RefCell<Option<Rc<RefCell<OtnxMatchData>>>>"),
        "the thread-local otnx seat must exist (P2k Wall A')"
    );
    assert!(
        fpd.contains("fp_add_match(&mut b, otn)"),
        "the seat must resolve to the REAL fp_add_match body"
    );
    assert!(
        fpd.contains("fp_otnx_install(&c.otnx)"),
        "fp_set_context must install the seat (:1551)"
    );
    assert!(
        fpd.contains("fp_otnx_install(&None)"),
        "fp_clear_context must clear the seat (:1561)"
    );
    assert!(
        !fpd.contains("fp_add_match: |_, _| 0"),
        "the P2j stub seat must be GONE"
    );
    assert!(
        !fpd.contains("fp_eval_rtn: |_, _, _| false"),
        "the P2j rtn stub seat must be GONE"
    );
}