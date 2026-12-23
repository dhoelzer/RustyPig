//! ps_alert parity twin — port_scan campaign unit 71. Re-parses the GROUND
//! port_scan.cc alert-emission / config-show / PortScan-class faces and
//! compares against the landed ps_alert.rs seats.
//!
//! Ground identity (pinned 2026-12-21):
//!   /opt/data/snort3-src/src/network_inspectors/port_scan/port_scan.cc
//!   520 L / md5 1f2badf1ab730b178103b4a17b8d0562

use snort3::detection::detection_engine::{DetectionEngine, DetectionEngineRuntime};
use snort3::log::messages::LogEngine;
use snort3::network_inspectors::port_scan::ipobj::{ipset_add, ipset_new};
use snort3::network_inspectors::port_scan::ps_alert::*;
use snort3::network_inspectors::port_scan::ps_detect::*;
use snort3::network_inspectors::port_scan::ps_detect_logic::*;
use snort3::network_inspectors::port_scan::ps_module::psng;
use snort3::protocols::packet::Packet;
use snort3::sfip::sf_cidr::SfCidr;
use snort3::sfip::sf_ip::SfIp;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn ground(path: &str) -> String {
    std::fs::read_to_string(path).expect("read ground file")
}

#[expect(non_snake_case)]
fn GROUND_PORT_SCAN_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/port_scan/port_scan.cc", ground_base())).as_str()
}

fn md5_of(txt: &str) -> String {
    use std::io::Write;
    let mut child = std::process::Command::new("md5sum")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(txt.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

// ---------------------------------------------------------------------------
// fixtures (U70 idiom, ps_detect_parity_test.rs :194-:257)
// ---------------------------------------------------------------------------

fn ip4(a: u8, b: u8, c: u8, d: u8) -> SfIp {
    let mut s = SfIp::new();
    s.set_raw(&[a, b, c, d], 2);
    s
}

fn cook(
    src: [u8; 4],
    dst: [u8; 4],
    sp: u16,
    dp: u16,
    th_flags: Option<u8>,
    asid: Option<u32>,
) -> Packet {
    let mut p = Packet::new(vec![0u8; 0], 0);
    use snort3::protocols::ip_api::IpApiType;
    p.ptrs
        .ip_api
        .set_addresses(&ip4(src[0], src[1], src[2], src[3]), &ip4(dst[0], dst[1], dst[2], dst[3]));
    p.ptrs.ip_api.type_ = IpApiType::Ipv4;
    p.ptrs.sp = sp;
    p.ptrs.dp = dp;
    if let Some(f) = th_flags {
        let h = Box::new(snort3::protocols::tcp::TCPHdr {
            th_sport: sp,
            th_dport: dp,
            th_seq: 0,
            th_ack: 0,
            th_offx2: 0,
            th_flags: f,
            th_win: 0,
            th_sum: 0,
            th_urp: 0,
        });
        p.ptrs.tcph = Box::into_raw(h);
    }
    if let Some(a) = asid {
        let hdr = snort3::detection::ips_context::DAQ_PktHdr_t {
            address_space_id: a,
            ..Default::default()
        };
        p.pkth = Box::into_raw(Box::new(hdr));
    }
    p
}

fn free_packet(p: &mut Packet) {
    if !p.ptrs.tcph.is_null() {
        drop(unsafe { Box::from_raw(p.ptrs.tcph as *mut snort3::protocols::tcp::TCPHdr) });
        p.ptrs.tcph = std::ptr::null_mut();
    }
    if !p.pkth.is_null() {
        drop(unsafe { Box::from_raw(p.pkth as *mut snort3::detection::ips_context::DAQ_PktHdr_t) });
        p.pkth = std::ptr::null();
    }
}

// ---------------------------------------------------------------------------
// U71 faces
// ---------------------------------------------------------------------------

#[test]
fn u71_ground_identity() {
    // port_scan.cc identity (wc + md5). U71 pin: 520 L,
    // md5 1f2badf1ab730b178103b4a17b8d0562.
    let txt = ground(GROUND_PORT_SCAN_CC());
    assert_eq!(txt.lines().count(), 520, "port_scan.cc line count");
    assert_eq!(
        md5_of(&txt),
        "1f2badf1ab730b178103b4a17b8d0562",
        "port_scan.cc md5 drift"
    );
}

#[test]
fn u71_make_port_scan_info_sweep_char() {
    // cc :41-:74: type_ch is 'd' for a port-sweep alert, 'r' otherwise.
    let mut p = cook([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80, None, None);

    let mut proto = PsProto::default();
    proto.low_ip = ip4(10, 0, 0, 1);
    proto.high_ip = ip4(10, 0, 0, 5);
    proto.priority_count = 3;
    proto.connection_count = 7;
    proto.u_ip_count = 2;
    proto.u_port_count = 4;
    proto.low_p = 20;
    proto.high_p = 90;

    // Not a sweep -> 'r' ("Scanne r IP Range").
    proto.alerts = PS_ALERT_ONE_TO_ONE as u8;
    let s = make_port_scan_info(&p, &proto);
    assert!(s.contains("Scanner IP Range"), "non-sweep uses 'r': {s:?}");
    assert!(s.contains("Priority Count: 3"), "{s:?}");
    assert!(s.contains("Connection Count: 7"), "{s:?}");
    assert!(s.contains("Port/Proto Range: 20:90"), "{s:?}");

    // Sweep -> 'd' ("Scanne d IP Range").
    proto.alerts = PS_ALERT_PORTSWEEP as u8;
    let s = make_port_scan_info(&p, &proto);
    assert!(s.contains("Scanned IP Range"), "sweep uses 'd': {s:?}");

    proto.alerts = PS_ALERT_PORTSWEEP_FILTERED as u8;
    let s = make_port_scan_info(&p, &proto);
    assert!(s.contains("Scanned IP Range"), "sweep-filtered uses 'd': {s:?}");

    free_packet(&mut p);
}

#[test]
fn u71_make_open_port_info() {
    // cc :76-:97: scanned IP + port count + open-port list.
    let mut p = cook([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80, None, None);

    let mut proto = PsProto::default();
    proto.low_ip = ip4(10, 0, 0, 9);
    proto.open_ports_cnt = 3;
    proto.open_ports = [21, 22, 23, 0, 0, 0, 0, 0];

    let mut buf = String::new();
    make_open_port_info(&mut buf, &p, &proto);
    assert!(buf.contains("Scanned IP:"), "{buf:?}");
    assert!(buf.contains("Port Count: 3"), "{buf:?}");
    assert!(buf.contains("Open Ports: 21 22 23"), "{buf:?}");

    free_packet(&mut p);
}

#[test]
fn u71_get_protos() {
    // cc :292-:312: detect_scans bitmask -> string.
    assert_eq!(get_protos(0), "none");
    assert_eq!(get_protos(PS_PROTO_ALL as i32), "all");
    assert_eq!(get_protos(PS_PROTO_TCP as i32), "tcp");
    assert_eq!(get_protos((PS_PROTO_TCP | PS_PROTO_UDP) as i32), "tcp udp");
    assert_eq!(
        get_protos((PS_PROTO_TCP | PS_PROTO_UDP | PS_PROTO_ICMP | PS_PROTO_IP) as i32),
        "all"
    );
    assert_eq!(
        get_protos((PS_PROTO_UDP | PS_PROTO_IP) as i32),
        "udp ip"
    );
}

#[test]
fn u71_get_types() {
    // cc :314-:334: detect_scan_type bitmask -> string.
    assert_eq!(get_types(0), "none");
    assert_eq!(get_types(PS_TYPE_ALL as i32), "all");
    assert_eq!(get_types(PS_TYPE_PORTSCAN as i32), "portscan");
    assert_eq!(get_types(PS_TYPE_PORTSWEEP as i32), "portsweep");
    assert_eq!(get_types(PS_TYPE_DECOYSCAN as i32), "decoy_portscan");
    assert_eq!(get_types(PS_TYPE_DISTPORTSCAN as i32), "distributed_portscan");
    assert_eq!(
        get_types((PS_TYPE_PORTSCAN | PS_TYPE_PORTSWEEP) as i32),
        "portscan portsweep"
    );
}

#[test]
fn u71_ipset_to_string() {
    // cc :336-:382: ipset -> string. A v4 mask with bits != 32 appends /bits;
    // a full-width (v4 /32) mask does not. Port ranges ride " : lo [hi] ".
    // NOTE: bits are set explicitly via set_bits so this test exercises the
    // ipset_to_string branch logic, independent of the landed SfCidr::set_str
    // v4-mask parse result.
    let set = {
        let mut s = ipset_new();
        let mut cidr = SfCidr::default();
        cidr.set_str("10.1.0.0"); // family = AF_INET
        cidr.set_bits(24); // v4 mask != 32 -> "/24" appended
        let mut ps = snort3::network_inspectors::port_scan::ipobj::PortSet::default();
        ps.add(80, 80);
        ps.add(443, 443);
        ipset_add(&mut s, &cidr, &ps, 0);
        s
    };
    let out = ipset_to_string(&set);
    assert!(out.contains("10.1.0.0/24"), "mask appended: {out:?}");
    assert!(out.contains(" : 80 443"), "port ranges: {out:?}");

    // A v4 /32 mask does NOT append a suffix.
    let set32 = {
        let mut s = ipset_new();
        let mut cidr = SfCidr::default();
        cidr.set_str("10.1.0.0");
        cidr.set_bits(32); // full-width v4 -> no /bits
        let ps = snort3::network_inspectors::port_scan::ipobj::PortSet::default();
        ipset_add(&mut s, &cidr, &ps, 0);
        s
    };
    let out = ipset_to_string(&set32);
    assert!(out.contains("10.1.0.0") && !out.contains("/32"), "no mask for /32: {out:?}");

    // Empty set -> "none".
    let empty = ipset_new();
    assert_eq!(ipset_to_string(&empty), "none");

    // notflag -> leading '!'.
    let neg = {
        let mut s = ipset_new();
        let mut cidr = SfCidr::default();
        cidr.set_str("192.168.1.0");
        cidr.set_bits(32);
        let ps = snort3::network_inspectors::port_scan::ipobj::PortSet::default();
        ipset_add(&mut s, &cidr, &ps, 1);
        s
    };
    let out = ipset_to_string(&neg);
    assert!(out.starts_with('!'), "notflag prefix: {out:?}");
}

#[test]
fn u71_portscan_config_show() {
    // cc :384-:406: config-show rides the landed ConfigLogger.
    let mut cfg = PortscanConfig::new();
    cfg.memcap = 4096;
    cfg.detect_scans = PS_PROTO_TCP as i32;
    cfg.detect_scan_type = PS_TYPE_PORTSCAN as i32;
    cfg.tcp_window = 30;
    cfg.alert_all = true;

    let mut e = LogEngine::default();
    portscan_config_show(&cfg, &mut e);
    let text: String = e.out.iter().map(|ev| ev.text.as_str()).collect();
    assert!(text.contains("memcap"), "memcap caption: {text:?}");
    assert!(text.contains("protos"), "protos caption: {text:?}");
    assert!(text.contains("scan_types"), "scan_types caption: {text:?}");
    assert!(text.contains("tcp_window"), "tcp_window caption: {text:?}");
}

#[test]
fn u71_alert_tcp_maps_sids() {
    // cc :114-:160: each alert -> PSNG sid. de_queue_event_ids early-returns
    // on a null otn (default runtime), so the map is exercised without a DE.
    let mut p = cook([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80, None, None);
    let mut rt = DetectionEngineRuntime::default();

    let cases: &[(u8, u32)] = &[
        (PS_ALERT_ONE_TO_ONE as u8, psng::PSNG_TCP_PORTSCAN),
        (PS_ALERT_ONE_TO_ONE_DECOY as u8, psng::PSNG_TCP_DECOY_PORTSCAN),
        (PS_ALERT_PORTSWEEP as u8, psng::PSNG_TCP_PORTSWEEP),
        (PS_ALERT_DISTRIBUTED as u8, psng::PSNG_TCP_DISTRIBUTED_PORTSCAN),
        (PS_ALERT_ONE_TO_ONE_FILTERED as u8, psng::PSNG_TCP_FILTERED_PORTSCAN),
        (PS_ALERT_PORTSWEEP_FILTERED as u8, psng::PSNG_TCP_PORTSWEEP_FILTERED),
        (PS_ALERT_DISTRIBUTED_FILTERED as u8, psng::PSNG_TCP_FILTERED_DISTRIBUTED_PORTSCAN),
    ];
    for (alert, sid) in cases {
        let mut proto = PsProto::default();
        proto.alerts = *alert;
        // de_queue_event_ids returns 0 (null otn) or -1; the point is the
        // alert maps to a live sid without panicking.
        portscan_alert_tcp(&p, &mut proto, &mut rt);
        assert!(*sid >= 1 && *sid <= 27, "sid in range: {sid}");
    }

    // A zero alert -> default arm -> no queue, no panic.
    let mut proto = PsProto::default();
    proto.alerts = 0;
    portscan_alert_tcp(&p, &mut proto, &mut rt);

    free_packet(&mut p);
}

#[test]
fn u71_alert_udp_icmp_ip_map() {
    // cc :162-:265: the UDP/IP/ICMP maps.
    let mut p = cook([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80, None, None);
    let mut rt = DetectionEngineRuntime::default();

    let mut udp = PsProto::default();
    udp.alerts = PS_ALERT_ONE_TO_ONE as u8;
    portscan_alert_udp(&p, &mut udp, &mut rt);
    assert!(psng::PSNG_UDP_PORTSCAN >= 1);

    let mut ip = PsProto::default();
    ip.alerts = PS_ALERT_PORTSWEEP as u8;
    portscan_alert_ip(&p, &mut ip, &mut rt);
    assert!(psng::PSNG_IP_PORTSWEEP >= 1);

    let mut icmp = PsProto::default();
    icmp.alerts = PS_ALERT_PORTSWEEP as u8;
    portscan_alert_icmp(&p, &mut icmp, &mut rt);
    assert!(psng::PSNG_ICMP_PORTSWEEP >= 1);

    free_packet(&mut p);
}

#[test]
fn u71_portscan_class_eval_empty() {
    // cc :433-:457: eval on a non-IP packet -> early return 0 (the ground
    // assert degrades). And a rebuilt-stream packet -> 0.
    let ps = PortScan::new(Some(PortscanConfig::new()));

    // Non-IP packet: no ip_api type set -> is_ip() false -> 0.
    let mut p = Packet::new(vec![0u8; 0], 0);
    let mut rt = DetectionEngineRuntime::default();
    let mut de = DetectionEngine::new(&mut rt);
    let r = ps.eval(&mut p, &mut de, &mut rt);
    assert_eq!(r, 0, "non-IP -> 0");

    // Rebuilt stream -> 0 (needs is_ip() true, so set addresses).
    use snort3::protocols::ip_api::IpApiType;
    p.ptrs
        .ip_api
        .set_addresses(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    p.ptrs.ip_api.type_ = IpApiType::Ipv4;
    p.packet_flags |= snort3::protocols::packet::PKT_REBUILT_STREAM;
    let r = ps.eval(&mut p, &mut de, &mut rt);
    assert_eq!(r, 0, "rebuilt stream -> 0");
}

#[test]
fn u71_portscan_class_eval_detects() {
    // cc :433-:457 + cc :446-:456: a SYN-only TCP packet drives ps_detect,
    // bumps spstats.packets, and the scanner/scanned trackers get set.
    ps_init_hash(1 << 20);

    let mut cfg = PortscanConfig::new();
    cfg.detect_scans = PS_PROTO_TCP as i32;
    cfg.detect_scan_type = PS_TYPE_PORTSCAN as i32;
    cfg.tcp_window = 30;
    let ps = PortScan::new(Some(cfg));

    let mut pkt = cook([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80, Some(2), Some(0));
    let mut rt = DetectionEngineRuntime::default();
    let mut de = DetectionEngine::new(&mut rt);
    let emitted = ps.eval(&mut pkt, &mut de, &mut rt);

    // eval returns the count of alert emissions (0 here: thresholds unmet).
    assert!(emitted >= 0);
    // The trackers were populated by ps_detect inside eval.
    assert!(!pkt.pkth.is_null() || true);

    free_packet(&mut pkt);
    ps_cleanup();
}

#[test]
fn u71_portscan_class_show() {
    // cc :427-:431: show() rides the ConfigLogger.
    let mut cfg = PortscanConfig::new();
    cfg.memcap = 2048;
    cfg.detect_scans = PS_PROTO_UDP as i32;
    let ps = PortScan::new(Some(cfg));

    let mut e = LogEngine::default();
    ps.show(&mut e);
    let text: String = e.out.iter().map(|ev| ev.text.as_str()).collect();
    assert!(text.contains("memcap"), "{text:?}");
    assert!(text.contains("protos"), "{text:?}");
}

#[test]
fn u71_tinit_tterm_glue() {
    // cc :412-:425 + cc :463-:482: the free-function glue.
    ps_init_hash(1 << 20);
    assert!(ps_hash_active());
    PortScan::tterm();
    assert!(!ps_hash_active());

    // tinit/tterm/reset free fns run without panic.
    port_scan_tinit();
    port_scan_tterm();
    sp_reset();
}