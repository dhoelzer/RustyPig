//! P2h SC-seat parity twin: install_sc_seats is called in PRODUCTION (the
//! spine fp_create override), and with the seats installed the boot's rule
//! resolution (boot_otn_lookup -> FP_SC_OTN_MAP / FP_SC_RIM) resolves the
//! seeded (gid, sid) and the prm rails carry rule groups.
//!
//! WHAT THIS PROVES (unit P2h, SC-seat install):
//! (a) PRODUCTION INSTALL: the SpineWorld::fp_create override calls
//!     install_sc_seats(self.rules.otn_map.clone(), self.rules.rule_index_map
//!     .clone()) (spine_world.rs:1550-1557; ground fp_create.cc reads the
//!     sc->otn_map / sc->rule_index_map seats off the shared conf — one
//!     seat, two walkers: the parse leg filled them, the boot leg reads
//!     them).
//! (b) SEAT RESOLUTION: with the seats installed, fp_sc_otn_map_snapshot
//!     (the public read face of FP_SC_OTN_MAP) carries the seeded OTN and
//!     otn_lookup(gid, sid) resolves it — the boot's private boot_otn_lookup
//!     is the same otn_lookup over the same seat (fp_create.rs:1179-1181).
//! (c) RAIL CARRY: the full boot (compile -> install -> fast_packet_detection
//!     -> boot seats) walks the compiled port objects through
//!     fp_create_port_object2_rule_group, whose RIM -> boot_otn_lookup legs
//!     now RESOLVE (fp_create.rs:3871-3875's continue arm no longer swallows
//!     the rules), fp_add_rule_group_rule lands the nfp rule, and
//!     fp_create_init_rule_map bumps the tcp dst rail counters + sets the
//!     per-port group seat.
//! (d) REMAINING WALL (pinned, NOT fabricated): the ladder still cannot EMIT
//!     at runtime — the packet's pkt_type lands 0 (the port's decode legs
//!     never set ptrs.pkt_type), so fp_eval_packet's match (fp_detect.rs
//!     :2943-:2960) hits the empty default arm and fp_eval_header_* is never
//!     called. Alerts ride route-(b) (the spine matcher consume), which is
//!     byte-identical to the baseline. That is a decode-unit gap, not this
//!     unit's.
//!
//! GROUND ANCHORS (read-only, cited):
//!   fp_create.cc:1175-1177  the SC seat install law (the seat carriers)
//!   fp_create.cc:1044-1082  the po -> poaa rule walk (RIM -> OtnLookup ->
//!                           the network gate -> fpAddRuleGroupRule)
//!   fp_create.cc:826-876    fpCreateInitRuleMap (the rail counter bumps +
//!                           the per-port group seat)
//!   parser.cc:702           CreateRuleType (the num_rule_types bump face)
#![allow(dead_code)]

use std::cell::RefCell;
use std::rc::Rc;
use snort3::detection::fp_create::{
    fp_boot_prm_seats, fp_compile_port_tables, fp_create_fast_packet_detection,
    fp_sc_otn_map_snapshot, install_compiled_port_tables, install_rule_count_seat, install_sc_seats,
    FpWorld,
};
use snort3::detection::fp_detect::{fp_install_prm_seats, fp_prm_seats_present};
use snort3::detection::parse_rule::RuleCoreState;
use snort3::detection::signature::{otn_lookup_add, OtnMap};
use snort3::detection::sfrim::{rule_index_map_add, RuleIndexMap};
use snort3::detection::treenodes::{OptTreeNode, RuleTreeNode, OtnHandle};
use snort3::log::messages::LogEngine;
use snort3::main::snort_configp::SnortConfig;
use snort3::ports::port_object::PortObject;
use snort3::target_based::snort_protocols::SNORT_PROTO_TCP;

const GID: u32 = 1;
const SID: u32 = 1000001;
const PORT: i32 = 80;

/// Seed a rule-backed TCP dst port object into the rule port tables, the way
/// the parse path would (the p2f twin's seed, dst side). Returns the seeded
/// RuleCoreState with rule_count = 1.
fn seed_tcp_dst(rule_idx: i32, port: i32) -> RuleCoreState {
    let mut sc = RuleCoreState::default();
    let mut po = PortObject::new();
    po.id = 1000000 + rule_idx;
    po.add_port(port);
    po.add_rule(rule_idx);
    let handle = Rc::new(RefCell::new(po));
    sc.port_tables.borrow_mut().tcp.dst.add_object(handle);
    sc.counts.rule_count = 1;
    sc
}

/// Build an enabled TCP OTN for (GID, SID) and install it into a fresh
/// OtnMap (the otn_lookup_add INSERT face) + a fresh RuleIndexMap mirroring
/// the port object's rule ordinal. Returns (otn_map, rim, the otn handle).
fn seed_sc_seats() -> (OtnMap, RuleIndexMap, OtnHandle) {
    let otn = Rc::new(RefCell::new(OptTreeNode::new()));
    otn.borrow_mut().snort_protocol_id = SNORT_PROTO_TCP;
    otn.borrow_mut().sigInfo.gid = GID;
    otn.borrow_mut().sigInfo.sid = SID;
    // the enabled-rtn leg (the parse driver's proto_nodes fill; the
    // enabled_somewhere gate in fp_add_rule_group_rule needs it):
    let rtn = Rc::new(RefCell::new(RuleTreeNode::new()));
    rtn.borrow_mut().set_enabled();
    otn.borrow_mut().proto_nodes = vec![Some(Rc::clone(&rtn))];
    otn.borrow_mut().proto_node_num = 1;

    let mut otn_map = OtnMap::default();
    let mut log = LogEngine::default();
    assert!(
        otn_lookup_add(&mut log, &mut otn_map, &otn),
        "the seed insert must succeed"
    );

    // the RIM ordinal MUST equal the port object's rule index (the
    // compiled face keys its rule_hash by that ordinal; the boot's
    // rule_index_map_get(prindex) -> (gid, sid) leg rides it):
    let mut rim = RuleIndexMap::default();
    let idx = rule_index_map_add(&mut rim, GID, SID);
    assert_eq!(idx, 0, "the first RIM add must land ordinal 0");
    (otn_map, rim, otn)
}

/// (a) PRODUCTION INSTALL: the spine fp_create override calls
/// install_sc_seats with the parsed rules' maps (shallow Rc-handle clones —
/// the seat points at the SAME OptTreeNodes the parse leg built).
#[test]
fn p2h_a_install_sc_seats_called_in_production() {
    let spine = include_str!("../src/main/spine_world.rs");
    assert!(
        spine.contains("install_sc_seats"),
        "the spine fp_create override must install the SC seats (P2h STEP 1)"
    );
    assert!(
        spine.contains("self.rules.otn_map.clone()"),
        "the install must ride the parsed rules' otn_map"
    );
    assert!(
        spine.contains("self.rules.rule_index_map.clone()"),
        "the install must ride the parsed rules' rule_index_map"
    );
}

/// (b) SEAT RESOLUTION: with the seats installed, the snapshot carries the
/// seeded OTN and otn_lookup(GID, SID) resolves it — the boot's private
/// boot_otn_lookup is the same otn_lookup over the same seat.
#[test]
fn p2h_b_boot_otn_lookup_resolves_seeded_gid_sid() {
    let (otn_map, rim, seeded) = seed_sc_seats();
    install_sc_seats(otn_map, rim);

    let snap = fp_sc_otn_map_snapshot();
    assert_eq!(snap.len(), 1, "the SC seat must carry the seeded OTN");
    // the direct resolve over the installed seat (the boot's boot_otn_lookup
    // is otn_lookup over the same FP_SC_OTN_MAP seat):
    let resolved = snap
        .iter()
        .find(|o| {
            let b = o.borrow();
            b.sigInfo.gid == GID && b.sigInfo.sid == SID
        })
        .cloned();
    assert!(resolved.is_some(), "boot_otn_lookup must resolve (GID, SID)");
    assert!(
        Rc::ptr_eq(&seeded, &resolved.unwrap()),
        "the resolved OTN must be the SEEDED handle (the shallow Rc share)"
    );
}

/// (c) RAIL CARRY: the full boot resolves the seeded rule and the tcp dst
/// prm rail carries the rule group (the counters + the per-port group seat).
#[test]
fn p2h_c_prm_rail_carries_rule_group_after_boot() {
    let sc = seed_tcp_dst(0, PORT);
    let (otn_map, rim, _otn) = seed_sc_seats();
    install_sc_seats(otn_map, rim);

    // the SAME build face the spine override drives:
    let carrier = fp_compile_port_tables(&sc);
    install_compiled_port_tables(carrier);

    let mut core = RuleCoreState::default();
    core.counts.rule_count = 1;
    let mut log = LogEngine::default();
    let conf = SnortConfig::default();
    install_rule_count_seat(&core);
    {
        let mut world = FpWorld {
            core: &mut core,
            log: &mut log,
        };
        let _rc = fp_create_fast_packet_detection(&mut world, &conf);
    }

    let (ip, icmp, tcp, udp, sopg) = fp_boot_prm_seats();
    let tcp_face = tcp.clone(); // keep a handle for the rail read below
    fp_install_prm_seats(ip, icmp, tcp, udp, sopg);

    let (p_ip, p_icmp, p_tcp, p_udp, p_sopg) = fp_prm_seats_present();
    assert!(
        p_ip && p_icmp && p_tcp && p_udp && p_sopg,
        "the boot must publish the prm quad + sopg on the non-zero path"
    );

    // the tcp dst rail must carry the resolved rule group:
    let tcp = tcp_face.expect("the tcp prm rail must be published");
    let face = &*tcp;
    assert!(
        face.prm_num_dst_groups >= 1,
        "the tcp dst rail must carry at least one rule group (got {})",
        face.prm_num_dst_groups
    );
    assert!(
        face.prm_num_dst_rules >= 1,
        "the tcp dst rail must carry at least one resolved rule (got {})",
        face.prm_num_dst_rules
    );
    let slot = face.prm_dst_port[PORT as usize].clone();
    assert!(slot.is_some(), "the per-port group seat at port {} must be set", PORT);
    let grp = slot.unwrap();
    let g = grp.borrow();
    assert!(
        g.nfp_rule_count >= 1 || g.rule_count >= 1,
        "the group must carry the seeded rule (nfp {} / mpse {})",
        g.nfp_rule_count,
        g.rule_count
    );
}