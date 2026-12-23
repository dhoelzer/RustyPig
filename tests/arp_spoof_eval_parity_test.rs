//! Parity twin: the ground `ArpSpoof::eval` body (arp_spoof.cc :165-:265)
//! driven over hand-built ARP packets, with the queued detection events
//! OBSERVABLE (the existing arp_spoof_impls_parity_test.rs U76 block only
//! proves no-panic — its default DetectionEngineRuntime's otn_lookup
//! returns None, so de_queue_event_ids early-returns at cc :722-:723 and
//! nothing is recorded).
//!
//! This twin installs a RECORDING `otn_lookup` seat on a
//! DetectionEngineRuntime (the ground `DetectionEngine::queue_event(GID,
//! SID)` static at cc :226/:231/:238/:243/:262 has no Rust owner; the port
//! rides `de_queue_event_ids(GID_ARP_SPOOF, sid, der)` — arp_spoof_impls.rs
//! DEVIATION (4)) and pins, line-for-line against the ground:
//!
//! - cc :223-:226  ARPOP_REQUEST + dst != bcast -> sid 1 (unicast request)
//! - cc :228-:231  ARPOP_REQUEST + dst == bcast + src != arp_sha -> sid 2
//! - cc :234-:238  ARPOP_REPLY + src != arp_sha -> sid 2
//! - cc :240-:243  ARPOP_REPLY + src == arp_sha + dst != arp_tha -> sid 3
//! - cc :249-:263  overwrite leg: check_overwrite + ipmel hit + MAC
//!   mismatch -> sid 4
//! - cc :215-:217  hrd/pro guard -> no event, no stats bump
//! - cc :219       ++asstats.total_packets (the ASSTATS thread_local seat)
//! - cc :183-:207  the WLAN frame_control 4-way dst/src selection
//!
//! The ground file identity (arp_spoof.cc 321 L, md5
//! d1ec08d22871a01588817de8f32aa7cf) is pinned in
//! arp_spoof_impls_parity_test.rs :: ground_identity_sc — NOT re-authored
//! here (the one-home law).
//!
//! Harness mirrors arp_spoof_impls_parity_test.rs :481-:524 (packet_with_
//! layers / arp_payload); the layer bytes are leaked (std::mem::forget) so
//! the raw pointers stay valid for the Packet's lifetime (test-only).

use snort3::detection::detection_engine::DetectionEngineRuntime;
use snort3::detection::treenodes::{OtnHandle, OptTreeNode};
use snort3::framework::codec::PROTO_BIT__ARP;
use snort3::framework::parameter::{Parameter, Type};
use snort3::framework::value::Value;
use snort3::network_inspectors::arp_spoof::arp_module::ArpSpoofModule;
use snort3::network_inspectors::arp_spoof::arp_spoof_impls::*;
use snort3::protocols::layer::Layer;
use snort3::protocols::packet::{Packet, PROTO_BIT__ETH};
use snort3::protocols::protocol_id::ProtocolId;
use std::cell::RefCell;
use std::rc::Rc;

// ----------------------------------------------------------------------
// recording otn_lookup seat: de_queue_event_ids calls (der.otn_lookup)
// (gid, sid) (detection_engine.rs :1359); with Some(otn) it proceeds to
// publish/sfeventq (default seats: publish no-op, alloc false -> return
// -1). The RECORD is the observable queue_event face.
// ----------------------------------------------------------------------

thread_local! {
    static REC: RefCell<Vec<(u32, u32)>> = const { RefCell::new(Vec::new()) };
}

/// The recording seat: plain fn (the DetectionEngineRuntime::otn_lookup
/// field is `fn(u32, u32) -> Option<OtnHandle>` — detection_engine.rs :501,
/// no captures possible), so the record rides the thread_local.
fn recorder(gid: u32, sid: u32) -> Option<OtnHandle> {
    REC.with(|r| r.borrow_mut().push((gid, sid)));
    Some(Rc::new(RefCell::new(OptTreeNode::new())))
}

fn recorded() -> Vec<(u32, u32)> {
    REC.with(|r| r.borrow().clone())
}

fn clear_rec() {
    REC.with(|r| r.borrow_mut().clear());
}

/// A DetectionEngineRuntime whose otn_lookup records (gid, sid) instead of
/// returning None — the ground queue_event(GID, SID) observability seat.
fn recording_der() -> DetectionEngineRuntime {
    let mut der = DetectionEngineRuntime::default();
    der.otn_lookup = recorder;
    der
}

// ----------------------------------------------------------------------
// packet harness (mirrors arp_spoof_impls_parity_test.rs :481-:524)
// ----------------------------------------------------------------------

/// Build a Packet with the given layers (start bytes + prot_id); the layer
/// bytes are leaked so the raw pointers stay valid (test-only).
fn packet_with_layers(layers: &[(Vec<u8>, u32)], proto_bits: u32) -> Packet {
    let mut layer_vec: Vec<Layer> = layers
        .iter()
        .map(|(bytes, pid)| {
            let leaked: &'static mut [u8] = Box::leak(bytes.clone().into_boxed_slice());
            Layer {
                start: leaked.as_ptr(),
                prot_id: *pid,
                length: leaked.len() as u16,
            }
        })
        .collect();
    let start_ptr = layer_vec.as_mut_ptr();
    let num_layers = layer_vec.len() as u8;
    std::mem::forget(layer_vec); // keep the slice alive for the Packet
    let mut p = Packet::new(Vec::new(), 1); // DLT_EN10MB
    p.proto_bits = proto_bits;
    p.num_layers = num_layers;
    p.layers = start_ptr;
    p
}

/// Build a 28-byte ARP payload (packed EtherARP, arp.h :37-:48):
/// ea_hdr {ar_hrd u16, ar_pro u16, ar_hln u8, ar_pln u8, ar_op u16},
/// arp_sha[6], arp_spa[4], arp_tha[6], arp_tpa[4] — the wire layout the
/// eval's raw-byte overlay reads (sha @ 8..14, spa @ 14..18, tha @ 18..24).
fn arp_payload(ar_op: u16, sha: [u8; 6], spa: u32, tha: [u8; 6], tpa: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(28);
    b.extend_from_slice(&1u16.to_be_bytes()); // ar_hrd = 1 (ethernet)
    b.extend_from_slice(&0x0800u16.to_be_bytes()); // ar_pro = ETHERNET_TYPE_IP
    b.push(6); // ar_hln
    b.push(4); // ar_pln
    b.extend_from_slice(&ar_op.to_be_bytes()); // ar_op
    b.extend_from_slice(&sha);
    b.extend_from_slice(&spa.to_be_bytes());
    b.extend_from_slice(&tha);
    b.extend_from_slice(&tpa.to_be_bytes());
    b
}

/// Build a 14-byte Ethernet frame (eth.h :39-:44: ether_dst[6],
/// ether_src[6], ether_type[2] — big-endian type on the wire).
fn eth_frame(dst: [u8; 6], src: [u8; 6], ether_type: u16) -> Vec<u8> {
    let mut b = Vec::with_capacity(14);
    b.extend_from_slice(&dst);
    b.extend_from_slice(&src);
    b.extend_from_slice(&ether_type.to_be_bytes());
    b
}

/// Build a 30-byte packed WifiHdr frame (the Rust wlan.rs WifiHdr layout
/// the eval overlays: frame_control u16 (0..2, LE — the eval reads
/// from_le_bytes, cc :187-:206 read the raw u16), duration_id u16 (2..4),
/// addr1[6] (4..10), addr2[6] (10..16), addr3[6] (16..22), seq_control
/// u16 (22..24), addr4[6] (24..30)).
fn wifi_frame(
    frame_control: u16,
    addr1: [u8; 6],
    addr2: [u8; 6],
    addr3: [u8; 6],
    addr4: [u8; 6],
) -> Vec<u8> {
    let mut b = Vec::with_capacity(30);
    b.extend_from_slice(&frame_control.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes()); // duration_id
    b.extend_from_slice(&addr1);
    b.extend_from_slice(&addr2);
    b.extend_from_slice(&addr3);
    b.extend_from_slice(&0u16.to_le_bytes()); // seq_control
    b.extend_from_slice(&addr4);
    b
}

// ----------------------------------------------------------------------
// cc :223-:226 — ARPOP_REQUEST + dst != bcast -> sid 1
// ----------------------------------------------------------------------

#[test]
fn unicast_request_queues_unicast_arp_request() {
    clear_rec();
    let dst = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]; // != bcast
    let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    let eth = eth_frame(dst, src, 0x0806);
    let arp = arp_payload(ARPOP_REQUEST_VAL, src, 0x0a00_0001, [0; 6], 0x0a00_0002);
    let p = packet_with_layers(
        &[
            (eth, 0x0000), // root layer (eth) — get_eth_layer falls back
            (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
        ],
        PROTO_BIT__ETH | PROTO_BIT__ARP,
    );
    let a = ArpSpoof::default();
    a.eval(&p, &mut recording_der());
    assert_eq!(
        recorded(),
        vec![(GID_ARP_SPOOF, ARPSPOOF_UNICAST_ARP_REQUEST)],
        "cc :226 queue_event(GID_ARP_SPOOF, ARPSPOOF_UNICAST_ARP_REQUEST)"
    );
}

/// Local copy of ARPOP_REQUEST=1 (the port const lives in
/// crate::protocols::arp — not re-exported through arp_spoof_impls; the
/// twin pins the value against the ground arp.h :56).
const ARPOP_REQUEST_VAL: u16 = 1;
const ARPOP_REPLY_VAL: u16 = 2;

// ----------------------------------------------------------------------
// cc :223-:231 — broadcast request: matching sha -> silent;
// mismatching sha -> sid 2
// ----------------------------------------------------------------------

#[test]
fn broadcast_request_matching_sha_is_silent() {
    clear_rec();
    let dst = ARP_BCAST; // cc :224 memcmp(dst, bcast, 6) == 0
    let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    let eth = eth_frame(dst, src, 0x0806);
    let arp = arp_payload(ARPOP_REQUEST_VAL, src, 0x0a00_0001, [0; 6], 0x0a00_0002);
    let p = packet_with_layers(
        &[
            (eth, 0x0000),
            (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
        ],
        PROTO_BIT__ETH | PROTO_BIT__ARP,
    );
    let a = ArpSpoof::default();
    a.eval(&p, &mut recording_der());
    assert!(
        recorded().is_empty(),
        "cc :224-:231: dst == bcast && src == arp_sha -> neither alert fires"
    );
}

#[test]
fn broadcast_request_mismatched_sha_queues_src_mismatch() {
    clear_rec();
    let dst = ARP_BCAST;
    let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    let sha = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06]; // != src
    let eth = eth_frame(dst, src, 0x0806);
    let arp = arp_payload(ARPOP_REQUEST_VAL, sha, 0x0a00_0001, [0; 6], 0x0a00_0002);
    let p = packet_with_layers(
        &[
            (eth, 0x0000),
            (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
        ],
        PROTO_BIT__ETH | PROTO_BIT__ARP,
    );
    let a = ArpSpoof::default();
    a.eval(&p, &mut recording_der());
    assert_eq!(
        recorded(),
        vec![(GID_ARP_SPOOF, ARPSPOOF_ETHERFRAME_ARP_MISMATCH_SRC)],
        "cc :228-:231 src != arp_sha -> MISMATCH_SRC"
    );
}

// ----------------------------------------------------------------------
// cc :234-:243 — ARPOP_REPLY: mismatched sha -> sid 2; matching sha +
// mismatched tha -> sid 3; matching both -> silent
// ----------------------------------------------------------------------

#[test]
fn reply_mismatched_sha_queues_src_mismatch() {
    clear_rec();
    let dst = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    let sha = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06]; // != src
    let eth = eth_frame(dst, src, 0x0806);
    let arp = arp_payload(ARPOP_REPLY_VAL, sha, 0x0a00_0001, [0; 6], 0x0a00_0002);
    let p = packet_with_layers(
        &[
            (eth, 0x0000),
            (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
        ],
        PROTO_BIT__ETH | PROTO_BIT__ARP,
    );
    let a = ArpSpoof::default();
    a.eval(&p, &mut recording_der());
    assert_eq!(
        recorded(),
        vec![(GID_ARP_SPOOF, ARPSPOOF_ETHERFRAME_ARP_MISMATCH_SRC)],
        "cc :234-:238 src != arp_sha -> MISMATCH_SRC"
    );
}

#[test]
fn reply_mismatched_tha_queues_dst_mismatch() {
    clear_rec();
    let dst = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    let tha = [0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]; // != dst
    let eth = eth_frame(dst, src, 0x0806);
    let arp = arp_payload(ARPOP_REPLY_VAL, src, 0x0a00_0001, tha, 0x0a00_0002);
    let p = packet_with_layers(
        &[
            (eth, 0x0000),
            (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
        ],
        PROTO_BIT__ETH | PROTO_BIT__ARP,
    );
    let a = ArpSpoof::default();
    a.eval(&p, &mut recording_der());
    assert_eq!(
        recorded(),
        vec![(GID_ARP_SPOOF, ARPSPOOF_ETHERFRAME_ARP_MISMATCH_DST)],
        "cc :240-:243 dst != arp_tha -> MISMATCH_DST"
    );
}

#[test]
fn reply_matching_sha_and_tha_is_silent() {
    clear_rec();
    let dst = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    let eth = eth_frame(dst, src, 0x0806);
    let arp = arp_payload(ARPOP_REPLY_VAL, src, 0x0a00_0001, dst, 0x0a00_0002);
    let p = packet_with_layers(
        &[
            (eth, 0x0000),
            (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
        ],
        PROTO_BIT__ETH | PROTO_BIT__ARP,
    );
    let a = ArpSpoof::default();
    a.eval(&p, &mut recording_der());
    assert!(recorded().is_empty(), "cc :234-:243: both memcmps == 0 -> silent");
}

// ----------------------------------------------------------------------
// cc :215-:217 — the hrd/pro guard: no event, no stats bump
// ----------------------------------------------------------------------

#[test]
fn hrd_guard_silences_the_eval() {
    clear_rec();
    let dst = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]; // unicast -> would be sid 1
    let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    let eth = eth_frame(dst, src, 0x0806);
    let mut arp = arp_payload(ARPOP_REQUEST_VAL, src, 0x0a00_0001, [0; 6], 0x0a00_0002);
    arp[0] = 0; // ar_hrd = 0 != 1 (cc :215)
    arp[1] = 0;
    let p = packet_with_layers(
        &[
            (eth, 0x0000),
            (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
        ],
        PROTO_BIT__ETH | PROTO_BIT__ARP,
    );
    let before = asstats_total_packets();
    let a = ArpSpoof::default();
    a.eval(&p, &mut recording_der());
    assert!(recorded().is_empty(), "cc :215-:217 guard -> return before switch");
    assert_eq!(
        asstats_total_packets(),
        before,
        "cc :219 ++asstats.total_packets rides AFTER the guard"
    );
}

#[test]
fn pro_guard_silences_the_eval() {
    clear_rec();
    let dst = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    let eth = eth_frame(dst, src, 0x0806);
    let mut arp = arp_payload(ARPOP_REQUEST_VAL, src, 0x0a00_0001, [0; 6], 0x0a00_0002);
    // ar_pro = 0x0800 -> corrupt to 0x0806 != 0x0800 (cc :216)
    arp[2] = 0x08;
    arp[3] = 0x06;
    let p = packet_with_layers(
        &[
            (eth, 0x0000),
            (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
        ],
        PROTO_BIT__ETH | PROTO_BIT__ARP,
    );
    let before = asstats_total_packets();
    let a = ArpSpoof::default();
    a.eval(&p, &mut recording_der());
    assert!(recorded().is_empty(), "cc :216 ar_pro != ETHERNET_TYPE_IP -> return");
    assert_eq!(asstats_total_packets(), before);
}

// ----------------------------------------------------------------------
// cc :219 — ++asstats.total_packets: one bump per packet past the guard
// ----------------------------------------------------------------------

#[test]
fn asstats_total_packets_bumps_per_evaluated_packet() {
    let dst = ARP_BCAST;
    let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    let eth = eth_frame(dst, src, 0x0806);
    let arp = arp_payload(ARPOP_REQUEST_VAL, src, 0x0a00_0001, [0; 6], 0x0a00_0002);
    let p = packet_with_layers(
        &[
            (eth, 0x0000),
            (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
        ],
        PROTO_BIT__ETH | PROTO_BIT__ARP,
    );
    let a = ArpSpoof::default();
    let mut der = recording_der();
    let before = asstats_total_packets();
    a.eval(&p, &mut der);
    a.eval(&p, &mut der);
    assert_eq!(
        asstats_total_packets(),
        before + 2,
        "cc :219 ++asstats.total_packets per evaluated packet"
    );
}

// ----------------------------------------------------------------------
// cc :249-:263 — the overwrite leg: check_overwrite + ipmel hit + MAC
// mismatch -> sid 4; matching -> silent; no hit -> silent; gate off -> silent
// ----------------------------------------------------------------------

/// Build a module carrying one hosts entry (ip, mac) with
/// check_overwrite=true (begin -> set ip -> set mac -> end(1) -> end(0)
/// flips check_overwrite = !ipmel.empty(), arp_module.cc :107-:126).
fn module_with_hosts(ip: u32, mac: [u8; 6]) -> ArpSpoofModule {
    let mut m = ArpSpoofModule::new();
    assert!(ArpSpoofModule::begin(&mut m, "", 0));
    let p_ip = Box::leak(Box::new(Parameter {
        name: Some("ip"),
        ptype: Type::PtIp4,
        deflt: None,
    }));
    let mut v_ip = Value::from_u64(ip as u64);
    v_ip.set_param(p_ip);
    assert!(ArpSpoofModule::set(&mut m, "", &mut v_ip));
    let p_mac = Box::leak(Box::new(Parameter {
        name: Some("mac"),
        ptype: Type::PtMac,
        deflt: None,
    }));
    // set_bytes (not from_str): arbitrary MAC bytes may be >= 0x80, which
    // UTF-8 would re-encode; Value::get_mac wants exactly 6 raw bytes
    // (value.rs :519-:525).
    let mut v_mac = Value::from_str("");
    v_mac.set_bytes(&mac);
    v_mac.set_param(p_mac);
    assert!(ArpSpoofModule::set(&mut m, "", &mut v_mac));
    assert!(ArpSpoofModule::end(&mut m, "", 1)); // push host onto ipmel
    assert!(ArpSpoofModule::end(&mut m, "", 0)); // check_overwrite = true
    m
}

#[test]
fn cache_overwrite_attack_on_mac_mismatch() {
    clear_rec();
    let ipme_mac = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]; // != ipme_mac
    let dst = ARP_BCAST;
    let eth = eth_frame(dst, src, 0x0806);
    // broadcast request, sha == src -> no request-leg alert; the OVERWRITE
    // leg fires: spa 0x0a000001 hits ipmel, cmp_ether_src != 0 (cc :255-:260)
    let arp = arp_payload(ARPOP_REQUEST_VAL, src, 0x0a00_0001, [0; 6], 0x0a00_0002);
    let p = packet_with_layers(
        &[
            (eth, 0x0000),
            (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
        ],
        PROTO_BIT__ETH | PROTO_BIT__ARP,
    );
    let mut m = module_with_hosts(0x0a00_0001, ipme_mac);
    let a = ArpSpoof::new(&mut m);
    a.eval(&p, &mut recording_der());
    assert_eq!(
        recorded(),
        vec![(GID_ARP_SPOOF, ARPSPOOF_ARP_CACHE_OVERWRITE_ATTACK)],
        "cc :260-:262 cmp_ether_src || cmp_arp_sha -> CACHE_OVERWRITE_ATTACK"
    );
}

#[test]
fn cache_overwrite_silent_when_macs_match() {
    clear_rec();
    let ipme_mac = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]; // == ipme_mac
    let dst = ARP_BCAST;
    let eth = eth_frame(dst, src, 0x0806);
    let arp = arp_payload(ARPOP_REQUEST_VAL, src, 0x0a00_0001, [0; 6], 0x0a00_0002);
    let p = packet_with_layers(
        &[
            (eth, 0x0000),
            (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
        ],
        PROTO_BIT__ETH | PROTO_BIT__ARP,
    );
    let mut m = module_with_hosts(0x0a00_0001, ipme_mac);
    let a = ArpSpoof::new(&mut m);
    a.eval(&p, &mut recording_der());
    assert!(
        recorded().is_empty(),
        "cc :260 both memcmps == 0 -> no alert"
    );
}

#[test]
fn cache_overwrite_silent_on_ipmel_miss() {
    clear_rec();
    let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    let dst = ARP_BCAST;
    let eth = eth_frame(dst, src, 0x0806);
    // spa 0x0a000009 NOT in ipmel (which carries 0x0a000001)
    let arp = arp_payload(ARPOP_REQUEST_VAL, src, 0x0a00_0009, [0; 6], 0x0a00_0002);
    let p = packet_with_layers(
        &[
            (eth, 0x0000),
            (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
        ],
        PROTO_BIT__ETH | PROTO_BIT__ARP,
    );
    let mut m = module_with_hosts(0x0a00_0001, [0x01; 6]);
    let a = ArpSpoof::new(&mut m);
    a.eval(&p, &mut recording_der());
    assert!(
        recorded().is_empty(),
        "cc :252-:253 ipme == nullptr -> no alert"
    );
}

#[test]
fn overwrite_leg_gated_off_without_check_overwrite() {
    clear_rec();
    let ipme_mac = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    let dst = ARP_BCAST;
    let eth = eth_frame(dst, src, 0x0806);
    let arp = arp_payload(ARPOP_REQUEST_VAL, src, 0x0a00_0001, [0; 6], 0x0a00_0002);
    let p = packet_with_layers(
        &[
            (eth, 0x0000),
            (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
        ],
        PROTO_BIT__ETH | PROTO_BIT__ARP,
    );
    // config WITHOUT the end(0) flip: check_overwrite stays false
    let mut m = ArpSpoofModule::new();
    assert!(ArpSpoofModule::begin(&mut m, "", 0));
    let p_ip = Box::leak(Box::new(Parameter {
        name: Some("ip"),
        ptype: Type::PtIp4,
        deflt: None,
    }));
    let mut v_ip = Value::from_u64(0x0a00_0001);
    v_ip.set_param(p_ip);
    assert!(ArpSpoofModule::set(&mut m, "", &mut v_ip));
    let p_mac = Box::leak(Box::new(Parameter {
        name: Some("mac"),
        ptype: Type::PtMac,
        deflt: None,
    }));
    let mut v_mac = Value::from_str("");
    v_mac.set_bytes(&ipme_mac);
    v_mac.set_param(p_mac);
    assert!(ArpSpoofModule::set(&mut m, "", &mut v_mac));
    assert!(ArpSpoofModule::end(&mut m, "", 1));
    // NO end(0): check_overwrite = false (arp_module.cc :124-:125)
    let a = ArpSpoof::new(&mut m);
    a.eval(&p, &mut recording_der());
    assert!(
        recorded().is_empty(),
        "cc :249-:250 !config->check_overwrite -> return before the lookup"
    );
}

// ----------------------------------------------------------------------
// cc :183-:207 — the WLAN frame_control 4-way dst/src selection
// ----------------------------------------------------------------------

#[test]
fn wlan_tods_only_routes_src_addr2_dst_addr3() {
    clear_rec();
    // cc :193-:196: TODS only -> src = addr2, dst = addr3.
    // dst (addr3) != bcast -> unicast request alert, which PROVES the
    // dst selection (a wrong route would read a different address).
    let a1 = [0x01, 0x01, 0x01, 0x01, 0x01, 0x01];
    let a2 = [0x02, 0x02, 0x02, 0x02, 0x02, 0x02];
    let a3 = [0x03, 0x03, 0x03, 0x03, 0x03, 0x03]; // dst
    let a4 = [0x04, 0x04, 0x04, 0x04, 0x04, 0x04];
    let wifi = wifi_frame(0x0100, a1, a2, a3, a4); // WLAN_FLAG_TODS
    let arp = arp_payload(ARPOP_REQUEST_VAL, a2, 0x0a00_0001, [0; 6], 0x0a00_0002);
    let p = packet_with_layers(
        &[
            (wifi, ProtocolId::ETHERNET_802_11.0 as u32),
            (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
        ],
        PROTO_BIT__ARP, // no PROTO_BIT__ETH -> the WLAN branch (cc :181)
    );
    let a = ArpSpoof::default();
    a.eval(&p, &mut recording_der());
    assert_eq!(
        recorded(),
        vec![(GID_ARP_SPOOF, ARPSPOOF_UNICAST_ARP_REQUEST)],
        "cc :195-:197 dst=addr3 (!= bcast) -> sid 1"
    );
}

#[test]
fn wlan_adhoc_routes_src_addr1_dst_addr2() {
    clear_rec();
    // cc :203-:206: neither flag -> dst = addr1, src = addr2.
    let a1 = ARP_BCAST; // dst == bcast -> no unicast alert
    let a2 = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    let a3 = [0x03; 6];
    let a4 = [0x04; 6];
    let sha_mismatch = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06]; // != a2
    let wifi = wifi_frame(0x0000, a1, a2, a3, a4);
    let arp = arp_payload(ARPOP_REQUEST_VAL, sha_mismatch, 0x0a00_0001, [0; 6], 0x0a00_0002);
    let p = packet_with_layers(
        &[
            (wifi, ProtocolId::ETHERNET_802_11.0 as u32),
            (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
        ],
        PROTO_BIT__ARP,
    );
    let a = ArpSpoof::default();
    a.eval(&p, &mut recording_der());
    assert_eq!(
        recorded(),
        vec![(GID_ARP_SPOOF, ARPSPOOF_ETHERFRAME_ARP_MISMATCH_SRC)],
        "cc :205-:206 dst=addr1 (== bcast), src=addr2 != sha -> sid 2"
    );
}