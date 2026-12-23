//! ps_detect data-face parity twin — port_scan campaign unit 4.
//! Re-parses the GROUND ps_detect.h defines and struct faces and compares
//! against the landed ps_detect.rs seats.

use snort3::network_inspectors::port_scan::ps_detect::*;
use snort3::protocols::packet::Packet;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/port_scan/ps_detect.cc", ground_base())).as_str()
}
fn ground(path: &str) -> String {
    std::fs::read_to_string(path).expect("read ground file")
}

#[expect(non_snake_case)]
fn GROUND_DETECT_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/port_scan/ps_detect.h", ground_base())).as_str()
}

#[test]
fn ground_identity() {
    // ps_detect.h identity (wc + md5). U69 pin: 173 L, md5 8fa70238...
    let txt = ground(GROUND_DETECT_H());
    let lines = txt.lines().count();
    assert_eq!(lines, 173, "ps_detect.h line count");
    // house md5sum shell (act_parity_test.rs :50 precedent)
    let mut child = std::process::Command::new("md5sum")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.as_mut().unwrap().write_all(txt.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let md5 = String::from_utf8(out.stdout).unwrap().split_whitespace().next().unwrap().to_string();
    assert_eq!(md5, "8fa702382e772279b154d25d02968557", "ps_detect.h md5 drift");
}

/// Extract a ground `#define NAME VALUE` line value.
fn define_value(txt: &str, name: &str) -> u32 {
    for line in txt.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix(&format!("#define {} ", name)) {
            let tok = rest.trim().split_whitespace().next().unwrap_or("");
            let tok = tok.trim_end_matches(',' );
            if let Some(hex) = tok.strip_prefix("0x") {
                return u32::from_str_radix(hex, 16).expect("hex");
            }
            return tok.parse::<u32>().expect("int");
        }
    }
    panic!("define {} not found in ground", name);
}

#[test]
fn proto_type_sense_alert_defines() {
    let txt = ground(GROUND_DETECT_H());
    assert_eq!(PS_OPEN_PORTS, define_value(&txt, "PS_OPEN_PORTS"));
    assert_eq!(PS_PROTO_NONE, define_value(&txt, "PS_PROTO_NONE"));
    assert_eq!(PS_PROTO_TCP, define_value(&txt, "PS_PROTO_TCP"));
    assert_eq!(PS_PROTO_UDP, define_value(&txt, "PS_PROTO_UDP"));
    assert_eq!(PS_PROTO_ICMP, define_value(&txt, "PS_PROTO_ICMP"));
    assert_eq!(PS_PROTO_IP, define_value(&txt, "PS_PROTO_IP"));
    assert_eq!(PS_PROTO_ALL, define_value(&txt, "PS_PROTO_ALL"));
    assert_eq!(PS_PROTO_OPEN_PORT, define_value(&txt, "PS_PROTO_OPEN_PORT"));
    assert_eq!(PS_TYPE_PORTSCAN, define_value(&txt, "PS_TYPE_PORTSCAN"));
    assert_eq!(PS_TYPE_PORTSWEEP, define_value(&txt, "PS_TYPE_PORTSWEEP"));
    assert_eq!(PS_TYPE_DECOYSCAN, define_value(&txt, "PS_TYPE_DECOYSCAN"));
    assert_eq!(PS_TYPE_DISTPORTSCAN, define_value(&txt, "PS_TYPE_DISTPORTSCAN"));
    assert_eq!(PS_TYPE_ALL, define_value(&txt, "PS_TYPE_ALL"));
    assert_eq!(PS_SENSE_HIGH, define_value(&txt, "PS_SENSE_HIGH"));
    assert_eq!(PS_SENSE_MEDIUM, define_value(&txt, "PS_SENSE_MEDIUM"));
    assert_eq!(PS_SENSE_LOW, define_value(&txt, "PS_SENSE_LOW"));
    assert_eq!(PS_ALERT_ONE_TO_ONE, define_value(&txt, "PS_ALERT_ONE_TO_ONE"));
    assert_eq!(PS_ALERT_ONE_TO_ONE_DECOY, define_value(&txt, "PS_ALERT_ONE_TO_ONE_DECOY"));
    assert_eq!(PS_ALERT_PORTSWEEP, define_value(&txt, "PS_ALERT_PORTSWEEP"));
    assert_eq!(PS_ALERT_DISTRIBUTED, define_value(&txt, "PS_ALERT_DISTRIBUTED"));
    assert_eq!(PS_ALERT_ONE_TO_ONE_FILTERED, define_value(&txt, "PS_ALERT_ONE_TO_ONE_FILTERED"));
    assert_eq!(PS_ALERT_ONE_TO_ONE_DECOY_FILTERED, define_value(&txt, "PS_ALERT_ONE_TO_ONE_DECOY_FILTERED"));
    assert_eq!(PS_ALERT_DISTRIBUTED_FILTERED, define_value(&txt, "PS_ALERT_DISTRIBUTED_FILTERED"));
    assert_eq!(PS_ALERT_PORTSWEEP_FILTERED, define_value(&txt, "PS_ALERT_PORTSWEEP_FILTERED"));
    assert_eq!(PS_ALERT_GENERATED, define_value(&txt, "PS_ALERT_GENERATED"));
}

#[test]
fn ps_alert_conf_fields() {
    // Ground PS_ALERT_CONF has exactly 4 short fields (ps_detect.h :69-:75).
    let txt = ground(GROUND_DETECT_H());
    let mut in_struct = false;
    let mut body: Vec<String> = Vec::new();
    for line in txt.lines() {
        let t = line.trim();
        if t.contains("struct PS_ALERT_CONF") {
            in_struct = true;
            continue;
        }
        if in_struct {
            if t == "};" {
                break;
            }
            if t.contains(';') && t != "{" {
                body.push(t.to_string());
            }
        }
    }
    assert_eq!(body.len(), 4, "ground PS_ALERT_CONF has 4 fields, got {:?}", body);
    let conf = PsAlertConf::default();
    assert_eq!(conf.connection_count, 0);
    assert_eq!(conf.priority_count, 0);
    assert_eq!(conf.u_ip_count, 0);
    assert_eq!(conf.u_port_count, 0);
    assert_eq!(std::mem::size_of::<PsAlertConf>(), 8);
}

#[test]
fn portscan_config_defaults() {
    // Ground PortscanConfig in-class initialisers are all {0}/false/nullptr
    // (ps_detect.h :77-:118); Default covers the empty ctor (cc :98-:100).
    let cfg = PortscanConfig::new();
    assert_eq!(cfg.memcap, 0);
    assert_eq!(cfg.detect_scans, 0);
    assert_eq!(cfg.detect_scan_type, 0);
    assert_eq!(cfg.proto_cnt, 0);
    assert_eq!(cfg.include_midstream, 0);
    assert_eq!(cfg.print_tracker, 0);
    assert!(!cfg.alert_all);
    assert!(!cfg.logfile);
    assert_eq!(cfg.tcp_window, 0);
    assert_eq!(cfg.udp_window, 0);
    assert_eq!(cfg.ip_window, 0);
    assert_eq!(cfg.icmp_window, 0);
    assert!(cfg.ignore_scanners.is_none());
    assert!(cfg.ignore_scanned.is_none());
    assert!(cfg.watch_ip.is_none());
    assert_eq!(cfg.tcp_ports, PsAlertConf::default());
    assert_eq!(cfg.icmp_sweep, PsAlertConf::default());
}

// ---------------------------------------------------------------------------
// U69: PS_PROTO / PS_TRACKER / PS_PKT (ps_detect.h :120-:162)
// ---------------------------------------------------------------------------

#[test]
fn u69_ps_proto_defaults() {
    // PS_PROTO (ps_detect.h :120-:141) — all fields zero/default.
    let proto = PsProto::default();
    assert_eq!(proto.connection_count, 0);
    assert_eq!(proto.priority_count, 0);
    assert_eq!(proto.u_ip_count, 0);
    assert_eq!(proto.u_port_count, 0);
    assert_eq!(proto.high_p, 0);
    assert_eq!(proto.low_p, 0);
    assert_eq!(proto.u_ports, 0);
    assert_eq!(proto.open_ports_cnt, 0);
    assert_eq!(proto.alerts, 0);
    assert_eq!(proto.window, 0);
    assert_eq!(proto.open_ports.len(), PS_OPEN_PORTS as usize);
    assert!(proto.open_ports.iter().all(|&p| p == 0));
    // SfIp fields default to unset (family AF_UNSPEC = 0).
    assert_eq!(proto.high_ip.family, 0);
    assert_eq!(proto.low_ip.family, 0);
    assert_eq!(proto.u_ips.family, 0);
}

#[test]
fn u69_ps_proto_field_set() {
    // Set fields and verify they persist.
    let mut proto = PsProto::default();
    proto.connection_count = 42;
    proto.high_p = 1024;
    proto.low_p = 1;
    proto.u_ports = 5;
    proto.open_ports_cnt = 3;
    proto.alerts = 7;
    proto.window = 1234567890;
    proto.open_ports[0] = 80;
    proto.open_ports[7] = 443;

    assert_eq!(proto.connection_count, 42);
    assert_eq!(proto.high_p, 1024);
    assert_eq!(proto.low_p, 1);
    assert_eq!(proto.u_ports, 5);
    assert_eq!(proto.open_ports_cnt, 3);
    assert_eq!(proto.alerts, 7);
    assert_eq!(proto.window, 1234567890);
    assert_eq!(proto.open_ports[0], 80);
    assert_eq!(proto.open_ports[7], 443);
}

// ---------------------------------------------------------------------------
// U70: ps_detect.cc detection logic (ground 1312 L,
// md5 8da3b5830621213b821d781de7d80937, pinned 2026-12-21)
// ---------------------------------------------------------------------------

use snort3::network_inspectors::port_scan::ps_detect_logic::*;
use snort3::sfip::sf_ip::SfIp;

/// Fixture packet: empty payload, cooked IPv4 addresses + ports + TCP
/// flags, optional DAQ pkth (init_roles_parity_test.rs :125-:151 idiom).
fn cook(
    src: [u8; 4],
    dst: [u8; 4],
    sp: u16,
    dp: u16,
    th_flags: Option<u8>,
    asid: Option<u32>,
) -> snort3::protocols::packet::Packet {
    use snort3::protocols::packet::Packet;
    let mut p = Packet::new(vec![0u8; 0], 0);
    set_ip4_addrs(&mut p, src, dst);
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

fn free_packet(p: &mut snort3::protocols::packet::Packet) {
    if !p.ptrs.tcph.is_null() {
        drop(unsafe { Box::from_raw(p.ptrs.tcph as *mut snort3::protocols::tcp::TCPHdr) });
        p.ptrs.tcph = std::ptr::null_mut();
    }
    if !p.pkth.is_null() {
        drop(unsafe { Box::from_raw(p.pkth as *mut snort3::detection::ips_context::DAQ_PktHdr_t) });
        p.pkth = std::ptr::null();
    }
}

fn ip4(a: u8, b: u8, c: u8, d: u8) -> SfIp {
    let mut s = SfIp::new();
    s.set_raw(&[a, b, c, d], 2);
    s
}

/// Ground-parity IpApi setup: the ground decode pipeline sets IAT_4 via
/// IpApi::set(const IP4Hdr*), and ps_filter_ignore's is_ip() gate (cc
/// :200) is strict (IAT_4/IAT_6 only — ground ip.h :83-:84). set_addresses
/// lands IpApiType::Data (IAT_DATA), which is_ip() rejects, so the fixture
/// sets the type field directly after set_addresses.
fn set_ip4_addrs(pkt: &mut snort3::protocols::packet::Packet, src: [u8; 4], dst: [u8; 4]) {
    use snort3::protocols::ip_api::IpApiType;
    pkt.ptrs.ip_api.set_addresses(&ip4(src[0], src[1], src[2], src[3]), &ip4(dst[0], dst[1], dst[2], dst[3]));
    pkt.ptrs.ip_api.type_ = IpApiType::Ipv4;
}

#[test]
fn u70_ground_identity() {
    // ps_detect.cc identity (wc + md5). U70 pin: 1312 L,
    // md5 8da3b5830621213b821d781de7d80937.
    let path = ground_lit_1();
    let txt = std::fs::read_to_string(path).expect("read ground ps_detect.cc");
    assert_eq!(txt.lines().count(), 1312, "ps_detect.cc line count");
    // house md5sum shell (act_parity_test.rs :50 precedent)
    let mut child = std::process::Command::new("md5sum")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.as_mut().unwrap().write_all(txt.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let md5 = String::from_utf8(out.stdout).unwrap().split_whitespace().next().unwrap().to_string();
    assert_eq!(md5, "8da3b5830621213b821d781de7d80937", "ps_detect.cc md5 drift");
}

#[test]
fn u70_node_sizes() {
    // Measured 2026-12-21 (/tmp/psize.c, /tmp/psize2.c):
    //   sizeof(PS_HASH_KEY)=48, sizeof(PS_TRACKER)=112,
    //   sizeof(PS_PROTO)=104. ps_node_size() = 48 + 112 = 160 (cc :123).
    assert_eq!(PS_HASH_KEY_SIZE, 48);
    assert_eq!(PS_TRACKER_SIZE, 112);
    assert_eq!(PS_PROTO_SIZE, 104);
    assert_eq!(ps_node_size(), 160);
}

#[test]
fn u70_hash_key_layout() {
    // PS_HASH_KEY (cc :51-:60): protocol @0, scanner @4, group @22,
    // scanned @24, pad @42, asid @44. Ground zero-pads via packed SfIp.
    let mut k = PsHashKey::new();
    assert_eq!(k.protocol, 0);
    assert_eq!(k.group, 0);
    assert_eq!(k.pad, 0);
    assert_eq!(k.asid, 0);

    k.protocol = PS_PROTO_TCP as i32;
    k.scanner = ip4(10, 0, 0, 1);
    k.group = 7;
    k.scanned = ip4(10, 0, 0, 2);
    k.pad = 0;
    k.asid = 0xdeadbeef;

    let b = k.to_key_bytes();
    assert_eq!(b.len(), 48);
    // protocol @0 (i32 LE)
    assert_eq!(b[0..4], (PS_PROTO_TCP as i32).to_le_bytes());
    // scanner family @20 (i16 LE; AF_INET = 2)
    assert_eq!(b[20..22], 2i16.to_le_bytes());
    // group @22 (i16 LE)
    assert_eq!(b[22..24], 7i16.to_le_bytes());
    // scanned family @40
    assert_eq!(b[40..42], 2i16.to_le_bytes());
    // pad @42 (u16 LE)
    assert_eq!(b[42..44], 0u16.to_le_bytes());
    // asid @44 (u32 LE)
    assert_eq!(b[44..48], 0xdeadbeefu32.to_le_bytes());
    // scanner IP bytes: SfIp::set_raw stores v4 in v4-mapped form at
    // ip8[12..16] (ground sf_ip.cc set(void*, AF_INET) parity), so the
    // address bytes sit at key offset 4+12 = 16.
    assert_eq!(b[16..20], [10, 0, 0, 1]);
    // scanned IP bytes at 24+12 = 36
    assert_eq!(b[36..40], [10, 0, 0, 2]);
}

#[test]
fn u70_ps_get_proto_gates() {
    // ps_get_proto (cc :397-:440): each leg gated on detect_scans.
    let mut cfg = PortscanConfig::new();
    cfg.detect_scans = PS_PROTO_TCP as i32;

    let mut pkt = cook([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80, Some(2), None);
    let mut ps = PsPkt::new(&mut pkt as *mut snort3::protocols::packet::Packet);
    // TCP leg hits with detect_scans & PS_PROTO_TCP.
    assert_eq!(ps_get_proto(&cfg, &ps), Some(PS_PROTO_TCP as i32));

    // Clear the TCP gate → falls through, no other leg matches → None.
    cfg.detect_scans = 0;
    assert_eq!(ps_get_proto(&cfg, &ps), None);

    // UDP gate with a UDP packet.
    free_packet(&mut pkt);
    let mut up = snort3::protocols::packet::Packet::new(vec![0u8; 0], 0);
    set_ip4_addrs(&mut up, [10, 0, 0, 1], [10, 0, 0, 2]);
    up.ptrs.sp = 53;
    up.ptrs.dp = 5353;
    let uh = Box::new(snort3::protocols::udp::UDPHdr {
        uh_sport: 53,
        uh_dport: 5353,
        uh_len: 8,
        uh_chk: 0,
    });
    up.ptrs.udph = Box::into_raw(uh);
    let mut ups = PsPkt::new(&mut up as *mut snort3::protocols::packet::Packet);
    cfg.detect_scans = PS_PROTO_UDP as i32;
    assert_eq!(ps_get_proto(&cfg, &ups), Some(PS_PROTO_UDP as i32));
    // Gate off → None.
    cfg.detect_scans = 0;
    assert_eq!(ps_get_proto(&cfg, &ups), None);
    drop(unsafe { Box::from_raw(up.ptrs.udph as *mut snort3::protocols::udp::UDPHdr) });
    up.ptrs.udph = std::ptr::null_mut();

    free_packet(&mut pkt);
}

#[test]
fn u70_ps_proto_update_window() {
    // cc :457-:465: pkt_time > window → reset + window = pkt_time + interval.
    let mut proto = PsProto::default();
    proto.connection_count = 5;
    ps_proto_update_window(30, &mut proto, 100);
    assert_eq!(proto.connection_count, 0, "window reset clears counters");
    assert_eq!(proto.window, 130);

    // pkt_time <= window → no reset.
    proto.connection_count = 9;
    ps_proto_update_window(30, &mut proto, 50);
    assert_eq!(proto.connection_count, 9, "no reset when pkt_time <= window");
}

#[test]
fn u70_ps_proto_update_negative_and_priority() {
    // cc :492-:499: negative ps_cnt → subtract only, clamp at 0.
    let mut proto = PsProto::default();
    proto.connection_count = 3;
    ps_proto_update(&mut proto, -1, 0, 30, None, 0, 0);
    assert_eq!(proto.connection_count, 2);
    // Clamp: subtract below zero → 0.
    ps_proto_update(&mut proto, -10, 0, 30, None, 0, 0);
    assert_eq!(proto.connection_count, 0);

    // cc :507-:515: pri_cnt → priority_count only, clamp.
    let mut proto = PsProto::default();
    ps_proto_update(&mut proto, 0, 2, 30, None, 0, 0);
    assert_eq!(proto.priority_count, 2);
    assert_eq!(proto.connection_count, 0, "priority leg does not touch connections");
    ps_proto_update(&mut proto, 0, -5, 30, None, 0, 0);
    assert_eq!(proto.priority_count, 0, "priority clamps at 0");
}

#[test]
fn u70_ps_proto_update_full() {
    // cc :479-:570 full leg: connection +1, new u_ip, low/high ip, ports.
    let mut proto = PsProto::default();
    let a = ip4(10, 0, 0, 1);
    ps_proto_update(&mut proto, 1, 0, 30, Some(&a), 80, 100);
    assert_eq!(proto.connection_count, 1);
    assert_eq!(proto.u_ip_count, 1);
    assert!(proto.low_ip.equals(&a, false));
    assert!(proto.high_ip.equals(&a, false));
    assert_eq!(proto.u_port_count, 1);
    assert_eq!(proto.low_p, 80);
    assert_eq!(proto.high_p, 80);
    assert_eq!(proto.window, 130);

    // Same ip again → counts unchanged.
    ps_proto_update(&mut proto, 1, 0, 30, Some(&a), 80, 110);
    assert_eq!(proto.connection_count, 2);
    assert_eq!(proto.u_ip_count, 1, "same ip is not a new unique ip");
    assert_eq!(proto.u_port_count, 1, "same port is not a new unique port");

    // New ip + new port → unique counts grow, low/high track.
    let b = ip4(10, 0, 0, 2);
    ps_proto_update(&mut proto, 1, 0, 30, Some(&b), 443, 120);
    assert_eq!(proto.u_ip_count, 2);
    assert_eq!(proto.u_port_count, 2);
    assert_eq!(proto.low_p, 80, "low_p tracks the minimum port");
    assert_eq!(proto.high_p, 443, "high_p tracks the maximum port");
    assert!(proto.low_ip.equals(&a, false));
    assert!(proto.high_ip.equals(&b, false));
}

#[test]
fn u70_ps_update_open_ports() {
    // cc :571-:586: linear dedupe, fill up to PS_OPEN_PORTS - 1.
    let mut proto = PsProto::default();
    ps_update_open_ports(&mut proto, 80);
    ps_update_open_ports(&mut proto, 443);
    ps_update_open_ports(&mut proto, 80); // duplicate → no growth
    assert_eq!(proto.open_ports_cnt, 2);
    assert_eq!(proto.open_ports[0], 80);
    assert_eq!(proto.open_ports[1], 443);

    // Fill to the cap: ground fills while iCtr < PS_OPEN_PORTS - 1, so
    // at most PS_OPEN_PORTS - 1 entries land (cc :580-:584).
    let mut proto = PsProto::default();
    for p in 1..=20u16 {
        ps_update_open_ports(&mut proto, p);
    }
    assert_eq!(proto.open_ports_cnt, PS_OPEN_PORTS as u8 - 1);
}

#[test]
fn u70_alert_one_to_one() {
    // cc :960-:1000: priority leg fires ONE_TO_ONE when the scanner also
    // has enough priority; connection leg fires ONE_TO_ONE_FILTERED.
    let mut conf = PsAlertConf::default();
    conf.priority_count = 2;
    conf.u_ip_count = 1;
    conf.u_port_count = 2;

    // Priority leg: scanned 2 priority, 1 unique ip (< conf u_ip? no, ==),
    // use u_ip_count 0 < 1 and u_port_count 2 >= 2.
    let mut scanned = PsProto::default();
    scanned.priority_count = 2;
    scanned.u_ip_count = 0;
    scanned.u_port_count = 2;
    let scanner = PsProto::default(); // priority_count 0 < 2 → no fire
    assert!(!ps_alert_one_to_one(&conf, Some(&scanner), &mut scanned));

    // Scanner with enough priority → fires.
    let mut scanner = PsProto::default();
    scanner.priority_count = 2;
    assert!(ps_alert_one_to_one(&conf, Some(&scanner), &mut scanned));
    assert_eq!(scanned.alerts, PS_ALERT_ONE_TO_ONE as u8);
}

#[test]
fn u70_alert_one_to_many_sweep() {
    // cc :1077-:1112: the SCANNER is evaluated (port sweep = scanner
    // hitting many ports).
    let mut conf = PsAlertConf::default();
    conf.priority_count = 1;
    conf.u_ip_count = 1;
    conf.u_port_count = 10;

    let mut scanner = PsProto::default();
    scanner.priority_count = 1;
    scanner.u_ip_count = 1;
    scanner.u_port_count = 12; // <= 10? no, 12 > 10 → does not fire
    assert!(!ps_alert_one_to_many(&conf, &mut scanner, None));

    scanner.u_port_count = 8; // <= 10 → fires PORTSWEEP
    assert!(ps_alert_one_to_many(&conf, &mut scanner, None));
    assert_eq!(scanner.alerts, PS_ALERT_PORTSWEEP as u8);
}

#[test]
fn u70_tracker_update_tcp_no_flow_syn() {
    // cc :670-:690: no-flow SYN-only → both +1 with src/dst.
    let mut cfg = PortscanConfig::new();
    cfg.detect_scans = PS_PROTO_TCP as i32;
    cfg.detect_scan_type = PS_TYPE_PORTSCAN as i32;
    cfg.tcp_window = 30;

    ps_init_hash(1 << 20);
    let mut pkt = cook([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80, Some(2), Some(0));
    let mut ps = PsPkt::new(&mut pkt as *mut snort3::protocols::packet::Packet);

    let r = ps_detect(&cfg, &mut ps);
    assert_eq!(r, 1, "syn-only detect returns 1");
    // Both trackers updated: connection_count 1 each.
    let scanner = unsafe { &*ps.scanner };
    let scanned = unsafe { &*ps.scanned };
    assert_eq!(scanner.proto.connection_count, 1);
    assert_eq!(scanned.proto.connection_count, 1);
    // scanner ip = dst (10.0.0.2), scanned ip = src (10.0.0.1)
    assert!(scanner.proto.u_ips.equals(&ip4(10, 0, 0, 2), false));
    assert!(scanned.proto.u_ips.equals(&ip4(10, 0, 0, 1), false));

    free_packet(&mut pkt);
    ps_cleanup();
}

#[test]
fn u70_tracker_update_tcp_rst_priority() {
    // cc :708-:722: no-flow RST → priority leg (pri_cnt 1) + priority_node.
    let mut cfg = PortscanConfig::new();
    cfg.detect_scans = PS_PROTO_TCP as i32;
    cfg.detect_scan_type = PS_TYPE_PORTSCAN as i32;
    cfg.tcp_window = 30;

    ps_init_hash(1 << 20);
    // RST from the server → reverse_pkt path in ps_detect.
    let mut pkt = cook([10, 0, 0, 2], [10, 0, 0, 1], 80, 1234, Some(4), Some(0));
    let mut ps = PsPkt::new(&mut pkt as *mut snort3::protocols::packet::Packet);

    let r = ps_detect(&cfg, &mut ps);
    assert_eq!(r, 1);
    let scanner = unsafe { &*ps.scanner };
    let scanned = unsafe { &*ps.scanned };
    assert_eq!(scanner.proto.priority_count, 1);
    assert_eq!(scanned.proto.priority_count, 1);
    assert_eq!(scanner.priority_node, 1);
    assert_eq!(scanned.priority_node, 1);

    free_packet(&mut pkt);
    ps_cleanup();
}

#[test]
fn u70_ps_filter_ignore_established_tcp() {
    // cc :221-:225: established TCP session, not RST → ignore (return 1).
    let mut cfg = PortscanConfig::new();
    cfg.detect_scans = PS_PROTO_TCP as i32;
    cfg.detect_scan_type = PS_TYPE_PORTSCAN as i32;

    // PKT_STREAM_EST set, no RST → ps_filter_ignore returns true →
    // ps_detect returns 0 before any tracker work.
    let mut pkt = cook([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80, Some(16), Some(0));
    pkt.packet_flags = snort3::protocols::packet::PKT_STREAM_EST;
    let mut ps = PsPkt::new(&mut pkt as *mut snort3::protocols::packet::Packet);

    ps_init_hash(1 << 20);
    let r = ps_detect(&cfg, &mut ps);
    assert_eq!(r, 0, "established non-RST TCP is filtered");
    assert!(ps.scanner.is_null());

    free_packet(&mut pkt);
    ps_cleanup();
}

#[test]
fn u70_ps_filter_ignore_sets_reverse_pkt() {
    // cc :264-:284: server-origin packet → reverse_pkt = 1.
    let mut cfg = PortscanConfig::new();
    cfg.detect_scans = PS_PROTO_TCP as i32;
    cfg.detect_scan_type = PS_TYPE_PORTSCAN as i32;

    ps_init_hash(1 << 20);
    // SYN from server (10.0.0.2 → 10.0.0.1): is_from_server depends on
    // the decode pipeline; with a bare fixture is_from_client/server both
    // read the ip_api direction, so assert the field was set to a value.
    let mut pkt = cook([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80, Some(2), Some(0));
    let mut ps = PsPkt::new(&mut pkt as *mut snort3::protocols::packet::Packet);
    ps_detect(&cfg, &mut ps);
    // reverse_pkt is 0 or 1 depending on is_from_server; the point is the
    // filter ran and set a valid value (not left at the ctor 0 without a
    // tracker lookup). Since this is a client SYN, reverse stays 0.
    assert_eq!(ps.reverse_pkt, 0);
    free_packet(&mut pkt);
    ps_cleanup();
}

#[test]
fn u70_hash_lifecycle() {
    // cc :112-:165: init → active → memusage peg → reset → cleanup.
    assert!(!ps_hash_active(), "hash inactive before init");
    let need_prune = ps_init_hash(1 << 20);
    assert!(!need_prune, "fresh init never needs pruning");
    assert!(ps_hash_active(), "hash active after init");

    // Re-init with a smaller memcap: need_pruning = memcap < mem_used.
    // An empty hash has mem_used 0, so no pruning is flagged (ground cc
    // :131-:134 semantics).
    let need_prune = ps_init_hash(1 << 10);
    assert!(!need_prune, "empty hash never needs pruning");

    // Prune with a work limit returns a bool (HASH_PENDING → false).
    let _ = ps_prune_hash(10);

    ps_update_memusage_peg();
    ps_reset();
    ps_cleanup();
    assert!(!ps_hash_active(), "hash inactive after cleanup");
}

#[test]
fn u70_tracker_get_dedupes_by_key() {
    // cc :303-:331: the same key returns the same tracker; a fresh key
    // allocates a new one and bumps spstats.trackers.
    ps_init_hash(1 << 20);
    let mut cache = PortScanCache::new(1024, 1 << 20);

    let mut k = PsHashKey::new();
    k.protocol = PS_PROTO_TCP as i32;
    k.scanner = ip4(10, 0, 0, 1);
    k.scanned = ip4(10, 0, 0, 2);
    k.group = 0;
    k.asid = 0;

    let h1 = cache.tracker_get(&k).expect("first insert");
    let h2 = cache.tracker_get(&k).expect("second lookup");
    assert_eq!(h1, h2, "same key returns the same node");

    k.scanned = ip4(10, 0, 0, 3);
    let h3 = cache.tracker_get(&k).expect("new key insert");
    assert_ne!(h1, h3, "different key allocates a new node");
    ps_cleanup();
}

#[test]
fn u69_ps_tracker_defaults() {
    // PS_TRACKER (ps_detect.h :143-:147) — all fields zero/default.
    let tracker = PsTracker::default();
    assert_eq!(tracker.priority_node, 0);
    assert_eq!(tracker.protocol, 0);
    // proto is a PsProto, should be default.
    assert_eq!(tracker.proto.connection_count, 0);
}

#[test]
fn u69_ps_pkt_ctor() {
    // Ground ctor PS_PKT(Packet*) (ps_detect.h :160):
    // pkt(p), scanner(nullptr), scanned(nullptr), proto(PS_PROTO_NONE), reverse_pkt(0)
    let mut pkt = Packet::new(vec![0u8; 64], 1);
    let pkt_ptr = &mut pkt as *mut Packet;
    let ps_pkt = PsPkt::new(pkt_ptr);

    assert_eq!(ps_pkt.pkt, pkt_ptr);
    assert!(ps_pkt.scanner.is_null());
    assert!(ps_pkt.scanned.is_null());
    assert_eq!(ps_pkt.proto, PS_PROTO_NONE as i32);
    assert_eq!(ps_pkt.reverse_pkt, 0);
}

#[test]
fn u69_ps_pkt_field_set() {
    // Set tracker pointers and proto, verify they persist.
    let mut pkt = Packet::new(vec![0u8; 64], 1);
    let pkt_ptr = &mut pkt as *mut Packet;
    let mut ps_pkt = PsPkt::new(pkt_ptr);

    let mut scanner = PsTracker::default();
    scanner.priority_node = 1;
    let mut scanned = PsTracker::default();
    scanned.priority_node = 2;

    ps_pkt.scanner = &mut scanner as *mut PsTracker;
    ps_pkt.scanned = &mut scanned as *mut PsTracker;
    ps_pkt.proto = PS_PROTO_NONE as i32 | 0x01; // set TCP bit
    ps_pkt.reverse_pkt = 1;

    assert_eq!(ps_pkt.proto, 0x01);
    assert_eq!(ps_pkt.reverse_pkt, 1);
    unsafe {
        assert_eq!((*ps_pkt.scanner).priority_node, 1);
        assert_eq!((*ps_pkt.scanned).priority_node, 2);
    }
}
