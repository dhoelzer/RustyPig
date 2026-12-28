//! P2i twin — the pkt_type decode seam + the fp_eval_packet dispatch proof.
//!
//! Ground sets pkt_type in the protocol decode legs: cd_ipv4.cc:336
//! (PktType::IP), cd_tcp.cc:276 (TCP), cd_udp.cc:438 (UDP, constant),
//! cd_icmp4.cc:255 (ICMP) — each on the SHARED DecodeData, set before
//! `return true`. The port's dispatch adapters (codec_manager.rs) now
//! propagate the typed DecodeData stamp onto the framework ptrs; this twin
//! proves (a) the decode path stamps ptrs.pkt_type per protocol, (b)
//! fp_eval_packet dispatches to the right header evaluator (observable:
//! pc.hard_evals, bumped ONLY inside fp_eval_nfp via fp_eval_header_sw),
//! and (c) the emit wall: production conf state (SNORT_CONF never set)
//! makes the real fp_add_match take the bounds arm (match_limit++).

use std::cell::RefCell;
use std::fs::File;
use std::io::BufReader;
use std::rc::Rc;

use snort3::detection::fp_create::{prm_new_map, RuleGroupFace};
use snort3::detection::fp_detect::{
    fp_add_match, fp_complete, fp_install_prm_seats, fp_set_context, pc_snapshot, FpContextSeat,
    FpPacketHandle, FpRuntime, MatchInfo, OtnxMatchData, MAX_NUM_RULE_TYPES, PcLeg,
};
use snort3::detection::fp_packet_view::FpPacketViewImpl;
use snort3::detection::treenodes::{
    ListHead, OtnHandle, OptTreeNode, RtnHandle, RuleListNode, RuleTreeNode,
};
use snort3::framework::decode_data::PktType;
use snort3::main::snort_configp::{SnortConfig, SnortConfigWorld};
use snort3::packet_io::pcap_read::PcapReader;
use snort3::protocols::packet_manager::PacketManager;

fn corpus_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/capture_host/corpus/pcaps")
}

/// Decode the first packet of a corpus file; returns the decoded Packet.
fn decode_first(name: &str) -> snort3::protocols::packet::Packet {
    let path = corpus_dir().join(name);
    let file = File::open(&path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    let mut reader = PcapReader::new(BufReader::new(file))
        .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
    let linktype = reader.global_header().linktype;
    let mut pm = PacketManager::new();
    let rec = reader
        .next_record()
        .unwrap()
        .expect("corpus file must carry >= 1 record");
    let mut pkt = pm.alloc(rec.data, linktype as u16);
    pm.decode(&mut pkt, false);
    assert!(pkt.num_layers >= 1, "{name}: packet decoded to 0 layers");
    pkt
}

/// The production decode path stamps ptrs.pkt_type per protocol (the
/// ground cd_*.cc set_pkt_type legs, propagated by the P2i adapters).
#[test]
fn decode_stamps_pkt_type_per_protocol() {
    let tcp = decode_first("tcp_syn_scan.pcap");
    assert_eq!(
        tcp.ptrs.pkt_type,
        PktType::Tcp,
        "tcp_syn_scan: the TCP adapter must stamp PktType::Tcp (cd_tcp.cc:276)"
    );

    let udp = decode_first("udp_netbios.pcap");
    assert_eq!(
        udp.ptrs.pkt_type,
        PktType::Udp,
        "udp_netbios: the UDP adapter must stamp PktType::Udp (cd_udp.cc:438)"
    );

    let icmp = decode_first("icmp_echo_control.pcap");
    assert_eq!(
        icmp.ptrs.pkt_type,
        PktType::Icmp,
        "icmp_echo_control: the ICMP4 adapter must stamp PktType::Icmp (cd_icmp4.cc:255)"
    );
}

/// A generic rail (the p-cr-m.cc:97-:103 any/any face) carrying one nfp
/// rule: the generic group resolves regardless of sp/dp, so the header
/// evaluator legs are reachable even with the unpropagated sp/dp gap.
fn install_rails(with_tcp: bool, with_udp: bool) {
    let mut tcp_map = prm_new_map();
    if with_tcp {
        let mut grp = RuleGroupFace::new();
        grp.add_nfp_rule(bare_otn());
        tcp_map.prm_generic = Some(Rc::new(RefCell::new(grp)));
    }
    let mut udp_map = prm_new_map();
    if with_udp {
        let mut grp = RuleGroupFace::new();
        grp.add_nfp_rule(bare_otn());
        udp_map.prm_generic = Some(Rc::new(RefCell::new(grp)));
    }
    fp_install_prm_seats(
        None,
        None,
        if with_tcp { Some(Rc::new(tcp_map)) } else { None },
        if with_udp { Some(Rc::new(udp_map)) } else { None },
        None,
    );
}

fn bare_otn() -> OtnHandle {
    Rc::new(RefCell::new(OptTreeNode::new()))
}

/// Run the NonFp leg (fp_complete -> fp_eval_packet task=NonFp -> the
/// header evaluator) over a decoded packet; returns the hard_evals delta.
/// hard_evals is bumped ONLY inside fp_eval_nfp (fp_detect.rs:2685, the
/// :1016 leg) — reachable only through fp_eval_header_sw from a header
/// evaluator, so it is the dispatch observable.
fn run_nonfp_leg(pkt: &mut snort3::protocols::packet::Packet) -> u64 {
    let before = pc_snapshot().hard_evals;
    let view = FpPacketViewImpl::from_mut(pkt);
    let handle: FpPacketHandle = Rc::new(RefCell::new(view));
    let mut rt = FpRuntime::default();
    let mut ctx = FpContextSeat::default();
    fp_set_context(&mut ctx);
    fp_complete(&mut rt, &mut ctx, &handle, false);
    pc_snapshot().hard_evals - before
}

/// fp_eval_packet dispatches a TCP packet to fp_eval_header_tcp (and NOT
/// to any other header evaluator): with only the tcp rail carrying a
/// generic nfp group the hard_evals counter bumps; with no rail, or with
/// only the udp rail, or with pkt_type cleared to None (the pre-P2i state,
/// the empty default arm fp_detect.rs:2957), it does not.
#[test]
fn fp_eval_packet_dispatches_tcp_to_header_tcp() {
    // no rail at all: the header evaluator finds nothing -> no bump.
    install_rails(false, false);
    let mut pkt = decode_first("tcp_syn_scan.pcap");
    assert_eq!(run_nonfp_leg(&mut pkt), 0, "no rail must not bump hard_evals");

    // udp rail only: the TCP arm must NOT read the udp seat -> no bump.
    install_rails(false, true);
    let mut pkt = decode_first("tcp_syn_scan.pcap");
    assert_eq!(
        run_nonfp_leg(&mut pkt),
        0,
        "a TCP packet must not dispatch through the udp rail"
    );

    // tcp rail: the TCP arm resolves the generic group -> exactly one bump.
    install_rails(true, false);
    let mut pkt = decode_first("tcp_syn_scan.pcap");
    assert_eq!(
        run_nonfp_leg(&mut pkt),
        1,
        "a TCP packet must dispatch to fp_eval_header_tcp (generic rail)"
    );

    // pkt_type cleared to None (the pre-P2i production state): the empty
    // default arm swallows the packet even with the tcp rail present.
    install_rails(true, false);
    let mut pkt = decode_first("tcp_syn_scan.pcap");
    pkt.ptrs.pkt_type = PktType::None;
    assert_eq!(
        run_nonfp_leg(&mut pkt),
        0,
        "pkt_type=None must hit the empty default arm (the P2h wall)"
    );
}

/// The UDP twin: a UDP packet dispatches to fp_eval_header_udp through the
/// udp rail only.
#[test]
fn fp_eval_packet_dispatches_udp_to_header_udp() {
    install_rails(false, true);
    let mut pkt = decode_first("udp_netbios.pcap");
    assert_eq!(
        run_nonfp_leg(&mut pkt),
        1,
        "a UDP packet must dispatch to fp_eval_header_udp (generic rail)"
    );

    // cross-control: the udp rail must not serve a TCP packet.
    let mut pkt = decode_first("tcp_syn_scan.pcap");
    assert_eq!(
        run_nonfp_leg(&mut pkt),
        0,
        "the udp rail must not serve a TCP packet"
    );
}

struct TwinWorld;
impl SnortConfigWorld for TwinWorld {}

/// An otn with the fp_add_match :310 chain (listhead -> rule_list_node ->
/// eval_index), the fprd builder twin.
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

/// The MEASURED emit wall (STEP 2): with pkt_type wired, the ladder still
/// cannot EMIT in production because SNORT_CONF is never set (the spine
/// sc_set_conf is a no-op, spine_world.rs:1326) -> get_conf() = None ->
/// num_rule_types = 0 -> the real fp_add_match (:1830) takes the bounds
/// arm (:314-:319: match_limit++, return 1). And the production emit call
/// site rides the STUB closure (fp_detect.rs:1082 `fp_add_match: |_, _| 0`
/// via detection_options.rs:1914), which records nothing regardless.
#[test]
fn emit_wall_pinned() {
    // the production conf state: SNORT_CONF unset.
    let mut world = TwinWorld;
    SnortConfig::set_conf(None, &mut world);

    let mut omd = OtnxMatchData {
        match_info: vec![MatchInfo::default(); MAX_NUM_RULE_TYPES],
        have_match: false,
    };
    let otn = otn_with_rtn(0);
    let limit_before = pc_snapshot().match_limit;
    assert_eq!(
        fp_add_match(&mut omd, &otn),
        1,
        "production conf state (num_rule_types=0) must take the bounds arm (return 1)"
    );
    assert_eq!(
        pc_snapshot().match_limit - limit_before,
        1,
        "the bounds arm must bump match_limit (the :317 leg)"
    );
    assert!(!omd.have_match, "the bounds arm must record no match");

    // the P2k seat the production emit call site rides: the named
    // fp_add_match_seat -> the thread-local OTNX_SEAT -> the real fp_add_match
    // (fp_detect.rs :841/:826/:1894). With NO live otnx installed (the bare
    // default face) the seat records nothing — it returns 0 for ANY input, the
    // same observable face the pre-P2k stub had (the seat plumbing, not the fn
    // body, was the wall; P2k wired the seat to carry the live &mut OtnxMatchData).
    let rt = FpRuntime::default();
    assert_eq!(
        (rt.dot_rt.fp_add_match)(&otn),
        0,
        "the bare seat (no live otnx) records nothing (|o| fp_add_match_seat(o))"
    );

    // with the conf leg set (the test-only bypass fprd rides), the REAL
    // fp_add_match accepts the same otn — the wall is the conf seat, not
    // the fn body.
    let sc = Rc::new(RefCell::new(SnortConfig::default()));
    sc.borrow_mut().num_rule_types = 2;
    SnortConfig::set_conf(Some(sc), &mut world);
    assert_eq!(
        fp_add_match(&mut omd, &otn),
        0,
        "with num_rule_types set the real fp_add_match must accept (return 0)"
    );
    assert!(omd.have_match, "the accepted match must set have_match");

    // restore the production face for any same-thread later test.
    SnortConfig::set_conf(None, &mut world);
}

/// The PcLeg enum carries the HardEvals leg this twin observes (the
/// census-style pin of the observable itself).
#[test]
fn pc_leg_hard_evals_exists() {
    let _ = PcLeg::HardEvals;
    let _ = PcLeg::MatchLimit;
}