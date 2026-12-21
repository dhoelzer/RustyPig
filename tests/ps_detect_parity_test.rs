//! ps_detect data-face parity twin — port_scan campaign unit 4.
//! Re-parses the GROUND ps_detect.h defines and struct faces and compares
//! against the landed ps_detect.rs seats.

use snort3::network_inspectors::port_scan::ps_detect::*;
use snort3::protocols::packet::Packet;

fn ground(path: &str) -> String {
    std::fs::read_to_string(path).expect("read ground file")
}

const GROUND_DETECT_H: &str = "/opt/data/snort3-src/src/network_inspectors/port_scan/ps_detect.h";

#[test]
fn ground_identity() {
    // ps_detect.h identity (wc + md5). U69 pin: 173 L, md5 8fa70238...
    let txt = ground(GROUND_DETECT_H);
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
    let txt = ground(GROUND_DETECT_H);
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
    let txt = ground(GROUND_DETECT_H);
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
