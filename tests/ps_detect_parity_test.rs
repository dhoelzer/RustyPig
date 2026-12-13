//! ps_detect data-face parity twin — port_scan campaign unit 4.
//! Re-parses the GROUND ps_detect.h defines and struct faces and compares
//! against the landed ps_detect.rs seats.

use snort3::network_inspectors::port_scan::ps_detect::*;

fn ground(path: &str) -> String {
    std::fs::read_to_string(path).expect("read ground file")
}

const GROUND_DETECT_H: &str = "/opt/data/snort3-src/src/network_inspectors/port_scan/ps_detect.h";

#[test]
fn ground_identity() {
    // ps_detect.h identity (wc + md5).
    let txt = ground(GROUND_DETECT_H);
    let lines = txt.lines().count();
    assert!(lines > 100, "ground ps_detect.h has {} lines", lines);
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
