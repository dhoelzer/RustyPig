// tests/port_scan_module_virt_parity_test.rs — port_scan campaign unit 5
// twin: the PortScanModule registration face (ps_module.h :171-:199;
// bodies ps_module.cc :189-:390). Ground-reparse identity + behavioural
// set()/begin()/get_alert_conf()/get_data() faces.

#![allow(dead_code)]

use snort3::framework::parameter::{Parameter, Type};
use snort3::framework::value::Value;
use snort3::network_inspectors::port_scan::ps_detect::PortscanConfig;
use snort3::network_inspectors::port_scan::ps_module::PortScanModule;
use std::path::PathBuf;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn SRC_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}
const CC_REL: &str = "network_inspectors/port_scan/ps_module.cc";
const H_REL: &str = "network_inspectors/port_scan/ps_module.h";

// Static Parameters for the set() arms — Value::is() is a strcmp against
// param->name (value.h:128-:129), so the twin binds each arm's name.
static P_MEMCAP: Parameter = Parameter { name: Some("memcap"), ptype: Type::PtInt, deflt: Some("1048576") };
static P_PROTOS: Parameter = Parameter { name: Some("protos"), ptype: Type::PtInt, deflt: Some("all") };
static P_SCAN_TYPES: Parameter = Parameter { name: Some("scan_types"), ptype: Type::PtInt, deflt: Some("all") };
static P_ALERT_ALL: Parameter = Parameter { name: Some("alert_all"), ptype: Type::PtBool, deflt: Some("true") };
static P_MIDSTREAM: Parameter = Parameter { name: Some("include_midstream"), ptype: Type::PtBool, deflt: Some("false") };
static P_WATCH_IP: Parameter = Parameter { name: Some("watch_ip"), ptype: Type::PtList, deflt: None };
static P_IGNORE_SCANNERS: Parameter = Parameter { name: Some("ignore_scanners"), ptype: Type::PtList, deflt: None };
static P_IGNORE_SCANNED: Parameter = Parameter { name: Some("ignore_scanned"), ptype: Type::PtList, deflt: None };
static P_TCP_PORTS: Parameter = Parameter { name: Some("tcp_ports"), ptype: Type::PtTable, deflt: None };
static P_TCP_PORTS_SCANS: Parameter = Parameter { name: Some("scans"), ptype: Type::PtInt, deflt: Some("100") };
static P_TCP_PORTS_REJECTS: Parameter = Parameter { name: Some("rejects"), ptype: Type::PtInt, deflt: Some("15") };
static P_UDP_SWEEP_NETS: Parameter = Parameter { name: Some("nets"), ptype: Type::PtInt, deflt: Some("25") };
static P_BOGUS: Parameter = Parameter { name: Some("scans"), ptype: Type::PtInt, deflt: Some("1") };
static P_TCP_WINDOW: Parameter = Parameter { name: Some("tcp_window"), ptype: Type::PtInt, deflt: Some("0") };
static P_UDP_WINDOW: Parameter = Parameter { name: Some("udp_window"), ptype: Type::PtInt, deflt: Some("0") };
static P_IP_WINDOW: Parameter = Parameter { name: Some("ip_window"), ptype: Type::PtInt, deflt: Some("0") };
static P_ICMP_WINDOW: Parameter = Parameter { name: Some("icmp_window"), ptype: Type::PtInt, deflt: Some("0") };

fn val_u64(p: &'static Parameter, n: u64) -> Value {
    let mut v = Value::from_u64(n);
    v.set_param(p);
    v
}
fn val_bool(p: &'static Parameter, b: bool) -> Value {
    let mut v = Value::from_bool(b);
    v.set_param(p);
    v
}

fn ground_lines(rel: &str) -> Vec<String> {
    let p = PathBuf::from(SRC_DIR()).join(rel);
    String::from_utf8_lossy(&std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e)))
        .lines()
        .map(|l| l.to_string())
        .collect()
}
fn ground_cc() -> String {
    let p = PathBuf::from(SRC_DIR()).join(CC_REL);
    String::from_utf8_lossy(&std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e))).to_string()
}

/// h :171-:198 class declaration faces.
#[test]
fn ground_class_face() {
    let h = ground_lines(H_REL);
    assert!(h[170].contains("class PortScanModule : public snort::Module"), "h:171 = {}", h[170]);
    assert!(h[186].contains("GID_PORT_SCAN"), "h:187 get_gid body = {}", h[186]);
    assert!(h[197].contains("PortscanConfig* config;"), "h:198 = {}", h[197]);
}

/// begin() — first bind allocates, second non-port_scan fqn fails (cc :216-:224).
#[test]
fn begin_semantics() {
    let mut m = PortScanModule::new();
    assert!(m.begin("port_scan"), "cc :224");
    assert!(!m.begin("other_module"), "cc :221-:222");
    assert!(m.begin("port_scan"));
}

/// set() — scalars land in the config (cc :242-:329).
#[test]
fn set_scalar_fields() {
    let mut m = PortScanModule::new();
    m.begin("port_scan");
    assert!(m.set("memcap", &mut val_u64(&P_MEMCAP, 1048576)), "cc :244-:245");
    assert!(m.set("alert_all", &mut val_bool(&P_ALERT_ALL, true)), "cc :261-:262");
    assert!(m.set("include_midstream", &mut val_bool(&P_MIDSTREAM, true)), "cc :264-:265");
    assert!(m.set("tcp_window", &mut val_u64(&P_TCP_WINDOW, 60)), "cc :316-:317");
    assert!(m.set("udp_window", &mut val_u64(&P_UDP_WINDOW, 120)), "cc :319-:320");
    assert!(m.set("ip_window", &mut val_u64(&P_IP_WINDOW, 4)), "cc :322-:323");
    assert!(m.set("icmp_window", &mut val_u64(&P_ICMP_WINDOW, 1)), "cc :325-:326");
    let cfg = m.get_data().expect("get_data");
    assert_eq!(cfg.memcap, 1048576, "cc :245");
    assert_eq!(cfg.tcp_window, 60, "cc :317");
    assert_eq!(cfg.udp_window, 120, "cc :320");
    assert_eq!(cfg.ip_window, 4, "cc :323");
    assert_eq!(cfg.icmp_window, 1, "cc :326");
    assert!(cfg.alert_all, "cc :262");
    assert_eq!(cfg.include_midstream, 1, "cc :265");
}

/// set() — protos/scan_types clamp (cc :247-:260).
#[test]
fn set_proto_type_clamp() {
    let mut m = PortScanModule::new();
    m.begin("port_scan");
    assert!(m.set("protos", &mut val_u64(&P_PROTOS, 16)), "cc :247");
    let cfg = m.get_data().expect("get_data");
    assert_eq!(cfg.detect_scans, 0x0f, "cc :249-:251 clamp to PS_PROTO_ALL");
    let mut m2 = PortScanModule::new();
    m2.begin("port_scan");
    assert!(m2.set("protos", &mut val_u64(&P_PROTOS, 1)), "cc :247");
    let cfg2 = m2.get_data().expect("get_data");
    assert_eq!(cfg2.detect_scans, 1, "cc :252");
}

/// set() — alert-conf arms land in the right PsAlertConf slot (cc :288-:315).
#[test]
fn set_alert_conf_arms() {
    let mut m = PortScanModule::new();
    m.begin("port_scan");
    assert!(m.set("port_scan.tcp_ports.scans", &mut val_u64(&P_TCP_PORTS_SCANS, 42)), "cc :288-:294");
    assert!(m.set("port_scan.tcp_ports.rejects", &mut val_u64(&P_TCP_PORTS_REJECTS, 7)), "cc :295-:301");
    assert!(m.set("port_scan.udp_sweep.nets", &mut val_u64(&P_UDP_SWEEP_NETS, 3)), "cc :302-:308");
    let cfg = m.get_data().expect("get_data");
    assert_eq!(cfg.tcp_ports.connection_count, 42, "cc :290");
    assert_eq!(cfg.tcp_ports.priority_count, 7, "cc :298");
    assert_eq!(cfg.udp_sweep.u_ip_count, 3, "cc :305");
    // unknown fqn arm -> get_alert_conf nullptr -> set returns false (cc :379, :292)
    let mut m2 = PortScanModule::new();
    m2.begin("port_scan");
    assert!(!m2.set("port_scan.bogus_field.scans", &mut val_u64(&P_BOGUS, 1)), "cc :379 + :292");
}

/// get_data() hands the config out and leaves the seat null (cc :382-:387).
#[test]
fn get_data_takes_and_nulls() {
    let mut m = PortScanModule::new();
    assert!(m.get_data().is_none(), "fresh module, config null (cc :192)");
    m.begin("port_scan");
    let cfg: Option<PortscanConfig> = m.get_data();
    assert!(cfg.is_some(), "after begin");
    assert!(m.get_data().is_none(), "cc :385 config = nullptr");
}

/// The deferred ipset_parse arms return false (unit-7 deviation).
#[test]
fn deferred_ipset_arms_return_false() {
    let mut m = PortScanModule::new();
    m.begin("port_scan");
    assert!(!m.set("watch_ip", &mut val_u64(&P_WATCH_IP, 1)), "cc :267-:273 deferred");
    assert!(!m.set("ignore_scanners", &mut val_u64(&P_IGNORE_SCANNERS, 1)), "cc :274-:280 deferred");
    assert!(!m.set("ignore_scanned", &mut val_u64(&P_IGNORE_SCANNED, 1)), "cc :281-:287 deferred");
}

/// get_gid / get_usage / pegs / rules / profile faces (h :181-:195; cc :201-:215).
#[test]
fn trait_faces() {
    use snort3::framework::module::ModuleVirt;
    let m = PortScanModule::new();
    assert_eq!(m.get_gid(), 122, "h :188 GID_PORT_SCAN");
    assert_eq!(m.get_usage(), 0, "h :195 GLOBAL = 0");
    let pegs = m.get_pegs().expect("cc :205");
    assert_eq!(pegs.len(), 5, "ps_module_pegs 5 rows (terminator dropped)");
    assert_eq!(pegs[0].name, "packets");
    assert!(m.get_rules().is_some(), "cc :215");
    assert!(m.get_profile(), "cc :202 non-null");
}

/// Ground-reparse: the set() v.is() arm order matches ground cc :244-:326.
#[test]
fn set_arm_order_matches_ground() {
    let cc = ground_cc();
    let arms: Vec<String> = cc
        .lines()
        .filter(|l| l.contains("v.is("))
        .map(|l| {
            let s = l.split("v.is(\"").nth(1).unwrap().split('"').next().unwrap();
            s.to_string()
        })
        .collect();
    assert_eq!(arms, vec![
        "memcap", "protos", "scan_types", "alert_all", "include_midstream",
        "watch_ip", "ignore_scanners", "ignore_scanned",
        "scans", "rejects", "nets", "ports",
        "tcp_window", "udp_window", "ip_window", "icmp_window",
    ], "cc :244-:326 arm order");
}
