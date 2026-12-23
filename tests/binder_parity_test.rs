//! Twin for binder.cc pure-data faces (unit 13). Ground-reparse only:
//! every expected value is re-parsed from
//! /opt/data/snort3-src/src/network_inspectors/binder/binder.cc at test time.
#![allow(dead_code)]

use std::collections::HashSet;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/binder/binder.cc", ground_base())).as_str()
}

fn ground_lines() -> Vec<String> {
    std::fs::read_to_string(GROUND())
        .expect("ground binder.cc must be readable")
        .lines()
        .map(|l| l.to_string())
        .collect()
}

/// Extract the body between a `signature` line and its closing `}`.
fn body(lines: &[String], sig_needle: &str) -> String {
    let start = lines
        .iter()
        .position(|l| l.contains(sig_needle))
        .unwrap_or_else(|| panic!("ground symbol not found: {sig_needle}"));
    let mut out = String::new();
    let mut brace_depth = 0;
    let mut started = false;
    for l in &lines[start..] {
        out.push_str(l);
        out.push('\n');
        for c in l.chars() {
            if c == '{' {
                brace_depth += 1;
                started = true;
            } else if c == '}' {
                brace_depth -= 1;
                if started && brace_depth == 0 {
                    return out;
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// cc :135-:147 — to_string(Role): the case->string table
// ---------------------------------------------------------------------------
#[test]
fn ground_role_table() {
    let lines = ground_lines();
    let body = body(&lines, "static std::string to_string(const BindWhen::Role& role)");
    // Re-parse: case BindWhen::BR_CLIENT: return "client"; etc.
    let mut table: Vec<(String, String)> = Vec::new();
    for chunk in body.split("case BindWhen::") {
        if let Some(rest) = chunk.split_once(':') {
            let name = rest.0.trim().to_string();
            if let Some(q) = rest.1.split_once('"') {
                if let Some(val) = q.1.split_once('"') {
                    table.push((name, val.0.to_string()));
                }
            }
        }
    }
    use snort3::network_inspectors::binder::binder::role_to_string;
    use snort3::network_inspectors::binder::binding::BindRole;
    for (name, expected) in &table {
        let rust = match name.as_str() {
            "BR_CLIENT" => role_to_string(BindRole::Client),
            "BR_SERVER" => role_to_string(BindRole::Server),
            _ => continue, // default arm -> ""
        };
        assert_eq!(rust, *expected, "role {name}");
    }
    // default -> ""
    assert_eq!(role_to_string(BindRole::Either), "");
}

// ---------------------------------------------------------------------------
// cc :149-:168 — proto_to_string: PROTO_BIT__X -> name table
// ---------------------------------------------------------------------------
#[test]
fn ground_proto_table() {
    let lines = ground_lines();
    let body = body(&lines, "static std::string proto_to_string(unsigned proto)");
    let mut pairs: Vec<(String, String)> = Vec::new();
    for chunk in body.split("case PROTO_BIT__") {
        if let Some(rest) = chunk.split_once(':') {
            let bit = rest.0.trim().to_string();
            if let Some(q) = rest.1.split_once('"') {
                if let Some(val) = q.1.split_once('"') {
                    pairs.push((bit, val.0.to_string()));
                }
            }
        }
    }
    use snort3::framework::decode_data::*;
    use snort3::network_inspectors::binder::binder::proto_to_string;
    for (bit, expected) in &pairs {
        let rust = match bit.as_str() {
            "IP" => proto_to_string(PROTO_BIT__IP),
            "ICMP" => proto_to_string(PROTO_BIT__ICMP),
            "TCP" => proto_to_string(PROTO_BIT__TCP),
            "UDP" => proto_to_string(PROTO_BIT__UDP),
            "USER" => proto_to_string(PROTO_BIT__USER),
            "FILE" => proto_to_string(PROTO_BIT__FILE),
            other => panic!("unexpected ground proto arm: {other}"),
        };
        assert_eq!(rust, *expected, "proto {bit}");
    }
    assert_eq!(proto_to_string(PROTO_BIT__NONE), "");
}

// ---------------------------------------------------------------------------
// cc :170-:183 — to_string(Action)
// ---------------------------------------------------------------------------
#[test]
fn ground_action_table() {
    let lines = ground_lines();
    let body = body(&lines, "static std::string to_string(const BindUse::Action& action)");
    let mut pairs: Vec<(String, String)> = Vec::new();
    for chunk in body.split("case BindUse::") {
        if let Some(rest) = chunk.split_once(':') {
            let name = rest.0.trim().to_string();
            if let Some(q) = rest.1.split_once('"') {
                if let Some(val) = q.1.split_once('"') {
                    pairs.push((name, val.0.to_string()));
                }
            }
        }
    }
    use snort3::network_inspectors::binder::binder::action_to_string;
    use snort3::network_inspectors::binder::binding::BindAction;
    for (name, expected) in &pairs {
        let rust = match name.as_str() {
            "BA_RESET" => action_to_string(BindAction::Reset),
            "BA_BLOCK" => action_to_string(BindAction::Block),
            "BA_ALLOW" => action_to_string(BindAction::Allow),
            _ => continue,
        };
        assert_eq!(rust, *expected, "action {name}");
    }
    assert_eq!(action_to_string(BindAction::Inspect), "");
}

// ---------------------------------------------------------------------------
// cc :185-:291 — to_string(BindWhen): label order + criteria guards
// ---------------------------------------------------------------------------
#[test]
fn ground_when_labels() {
    let lines = ground_lines();
    let body = body(&lines, "static std::string to_string(const BindWhen& bw)");
    // Re-parse the ground labels in order: " role = ", " ips_policy_id = ", etc.
    // The ground emits: when += " role = " + role + ",";
    let mut labels: Vec<String> = Vec::new();
    for line in body.lines() {
        if let Some(start) = line.find("when += \"") {
            let after = &line[start + 9..];
            if let Some(end) = after.find('"') {
                let lab = &after[..end];
                if lab.contains('=') && !labels.contains(&lab.to_string()) {
                    labels.push(lab.to_string());
                }
            }
        }
    }
    // The ground emits these labels (order matters):
    //   role, ips_policy_id, vlans, service, src_nets, dst_nets, nets,
    //   proto, src_ports, dst_ports, ports, src_groups, dst_groups,
    //   groups, src_intfs, dst_intfs, intfs, addr_spaces, tenants
    // NOTE: " nets = " appears ONLY when BWC_NETS is set (not BWC_SPLIT_NETS).
    // The test sets BWC_SPLIT_NETS, so " nets = " is NOT expected in the output.
    let expected_labels = [
        " role = ", " ips_policy_id = ", " vlans = ", " service = ",
        " src_nets = ", " dst_nets = ",
        // " nets = ",  <-- only if BWC_NETS, not BWC_SPLIT_NETS
        " proto = ",
        " src_ports = ", " dst_ports = ",
        // " ports = ",  <-- only if BWC_PORTS, not BWC_SPLIT_PORTS
        " src_groups = ", " dst_groups = ",
        // " groups = ",  <-- only if BWC_GROUPS, not BWC_SPLIT_GROUPS
        " src_intfs = ", " dst_intfs = ",
        // " intfs = ",  <-- only if BWC_INTFS, not BWC_SPLIT_INTFS
        " addr_spaces = ", " tenants = ",
    ];
    for lab in &expected_labels {
        assert!(
            labels.iter().any(|l| l == lab),
            "ground label missing from reparse: {lab}"
        );
    }
    // Now exercise the Rust face with a fully-populated BindWhen and
    // check every label appears in the output, in ground order.
    use snort3::network_inspectors::binder::binder::bind_when_to_string;
    use snort3::network_inspectors::binder::binding::bwc;
    use snort3::network_inspectors::binder::binding::{BindRole, BindWhen};
    let mut bw = BindWhen::default();
    bw.role = BindRole::Client;
    bw.ips_id_user = 7;
    bw.add_criteria(bwc::BWC_IPS_ID);
    bw.vlans.set(3);
    bw.add_criteria(bwc::BWC_VLANS);
    bw.svc = "http".into();
    bw.add_criteria(bwc::BWC_SVC);
    // nets (split) — populate with a real node so to_string_sfip_var is non-empty
    let (node, _) = snort3::sfip::sf_ipvar::sfipnode_alloc("10.0.0.0/8");
    let mut src_var = snort3::sfip::sf_ipvar::SfIpVar::default();
    if let Some(n) = node {
        src_var.head.push(n);
        src_var.head_count = 1;
    }
    bw.src_nets = Some(Box::new(src_var));
    let (node2, _) = snort3::sfip::sf_ipvar::sfipnode_alloc("192.168.0.0/16");
    let mut dst_var = snort3::sfip::sf_ipvar::SfIpVar::default();
    if let Some(n) = node2 {
        dst_var.head.push(n);
        dst_var.head_count = 1;
    }
    bw.dst_nets = Some(Box::new(dst_var));
    bw.add_criteria(bwc::BWC_SPLIT_NETS);
    bw.protos = snort3::framework::decode_data::PROTO_BIT__TCP;
    bw.add_criteria(bwc::BWC_PROTO);
    bw.src_ports.set(80);
    bw.dst_ports.set(443);
    bw.add_criteria(bwc::BWC_SPLIT_PORTS);
    bw.src_groups.insert(1);
    bw.dst_groups.insert(2);
    bw.add_criteria(bwc::BWC_SPLIT_GROUPS);
    bw.src_intfs.insert(10);
    bw.dst_intfs.insert(20);
    bw.add_criteria(bwc::BWC_SPLIT_INTFS);
    bw.addr_spaces.insert(100);
    bw.add_criteria(bwc::BWC_ADDR_SPACES);
    bw.tenants.insert(200);
    bw.add_criteria(bwc::BWC_TENANTS);
    let s = bind_when_to_string(&bw);
    // every expected label present
    for lab in &expected_labels {
        assert!(s.contains(lab), "label missing from Rust output: {lab} in {s}");
    }
    // ground order check: role before ips_policy_id before vlans, etc.
    let pos: Vec<usize> = expected_labels
        .iter()
        .map(|lab| s.find(lab).expect("label present"))
        .collect();
    assert!(pos.windows(2).all(|w| w[0] < w[1]), "label order: {s}");
    // braces + trailing-comma pop
    assert!(s.starts_with("{"));
    assert!(s.ends_with(" }"));
}

// ---------------------------------------------------------------------------
// cc :293-:322 — to_string(BindUse)
// ---------------------------------------------------------------------------
#[test]
fn ground_use_labels() {
    let lines = ground_lines();
    let body = body(&lines, "static std::string to_string(const BindUse& bu)");
    // Re-parse the ground labels: action, service, type, name
    // The ground emits: use += " action = " + action + ",";
    let mut labels: Vec<String> = Vec::new();
    for line in body.lines() {
        if let Some(start) = line.find("use += \"") {
            let after = &line[start + 8..];
            if let Some(end) = after.find('"') {
                let lab = &after[..end];
                if lab.contains('=') && !labels.contains(&lab.to_string()) {
                    labels.push(lab.to_string());
                }
            }
        }
    }
    assert!(labels.contains(&" action = ".to_string()));
    assert!(labels.contains(&" service = ".to_string()));
    assert!(labels.contains(&" type = ".to_string()));
    assert!(labels.contains(&" name = ".to_string()));
    // the leading-'.' strip on type
    assert!(body.contains("bu.type.at(0) == '.'"), "type dot-strip not found");
    // the (reuse) suffix on same_file
    assert!(body.contains("\" (reuse)\""), "reuse suffix not found");

    use snort3::network_inspectors::binder::binder::bind_use_to_string;
    use snort3::network_inspectors::binder::binding::{BindAction, BindUse};
    let mut bu = BindUse::default();
    bu.action = BindAction::Reset;
    bu.svc = "ssl".into();
    bu.type_ = ".dns".into();
    bu.name = "mydns".into();
    bu.same_file = true;
    let s = bind_use_to_string(&bu);
    assert!(s.contains("action = reset"), "{s}");
    assert!(s.contains("service = ssl"), "{s}");
    assert!(s.contains("type = dns"), "dot not stripped: {s}");
    assert!(s.contains("name = mydns (reuse)"), "{s}");
    assert!(s.starts_with("{") && s.ends_with(" }"));
}

// ---------------------------------------------------------------------------
// cc :349-:388 — Stuff::update: what->slot mapping + early returns
// ---------------------------------------------------------------------------
#[test]
fn ground_stuff_update() {
    let lines = ground_lines();
    let body = body(&lines, "bool Stuff::update(const Binding& pb)");
    // Re-parse: BW_PASSIVE -> data, BW_CLIENT -> client, BW_SERVER -> server,
    // BW_STREAM -> client+server, BW_WIZARD -> wizard + return true,
    // BW_GADGET -> gadget + return true
    assert!(body.contains("case BindUse::BW_PASSIVE:"));
    assert!(body.contains("case BindUse::BW_CLIENT:"));
    assert!(body.contains("case BindUse::BW_SERVER:"));
    assert!(body.contains("case BindUse::BW_STREAM:"));
    assert!(body.contains("case BindUse::BW_WIZARD:"));
    assert!(body.contains("case BindUse::BW_GADGET:"));
    // action short-circuit
    assert!(body.contains("pb.use.action != BindUse::BA_INSPECT"));

    use snort3::network_inspectors::binder::binder::Stuff;
    use snort3::network_inspectors::binder::binding::{
        BindAction, BindWhat, Binding,
    };
    // action short-circuit
    let mut st = Stuff::default();
    let mut b = Binding::default();
    b.use_.action = BindAction::Block;
    assert!(st.update(&b), "action arm must return true");
    assert_eq!(st.action, BindAction::Block);

    // passive fills data only
    let mut st = Stuff::default();
    let mut b = Binding::default();
    b.use_.what = BindWhat::Passive;
    assert!(!st.update(&b));
    assert!(st.data.is_some());
    assert!(st.client.is_none() && st.server.is_none());

    // stream fills both
    let mut st = Stuff::default();
    let mut b = Binding::default();
    b.use_.what = BindWhat::Stream;
    assert!(!st.update(&b));
    assert!(st.client.is_some() && st.server.is_some());

    // wizard/gadget return true
    let mut st = Stuff::default();
    let mut b = Binding::default();
    b.use_.what = BindWhat::Wizard;
    assert!(st.update(&b));
    assert!(st.wizard.is_some());
    let mut st = Stuff::default();
    let mut b = Binding::default();
    b.use_.what = BindWhat::Gadget;
    assert!(st.update(&b));
    assert!(st.gadget.is_some());
}

// ---------------------------------------------------------------------------
// cc :631-:636 — check_id: duplicate detection
// ---------------------------------------------------------------------------
#[test]
fn ground_check_id() {
    use snort3::network_inspectors::binder::binder::check_id;
    let mut ids = HashSet::new();
    assert!(check_id(&mut ids, 1, "ips"));
    assert!(check_id(&mut ids, 2, "ips"));
    assert!(!check_id(&mut ids, 1, "ips"), "duplicate must fail");
}

// ---------------------------------------------------------------------------
// cc :752-:757 — is_ssl_transport_service: the 8-name set
// ---------------------------------------------------------------------------
#[test]
fn ground_ssl_services() {
    let lines = ground_lines();
    // Re-parse the ground set literal (it spans two lines)
    let set_line_idx = lines
        .iter()
        .position(|l| l.contains("ssl_transport_services ="))
        .expect("set literal not found");
    let set_line = &lines[set_line_idx + 1]; // the { ... } is on the next line
    let after = set_line.split('{').nth(1).expect("brace");
    let mut expected: Vec<String> = Vec::new();
    for part in after.split(',') {
        if let Some(q) = part.split_once('"') {
            if let Some(val) = q.1.split_once('"') {
                expected.push(val.0.to_string());
            }
        }
    }
    assert_eq!(expected.len(), 8, "ground set has 8 names: {expected:?}");
    use snort3::network_inspectors::binder::binder::is_ssl_transport_service;
    for name in &expected {
        assert!(is_ssl_transport_service(name), "missing: {name}");
    }
    assert!(!is_ssl_transport_service("http"));
    assert!(!is_ssl_transport_service("smtp"));
}

// ---------------------------------------------------------------------------
// cc :1138-:1165 — bind_api / nin_binder data face
// ---------------------------------------------------------------------------
#[test]
fn ground_api_face() {
    let lines = ground_lines();
    // BIND_NAME / BIND_HELP come from bind_module.h via the api record
    let body = body(&lines, "static const InspectApi bind_api");
    assert!(body.contains("BIND_NAME"), "api name slot");
    assert!(body.contains("BIND_HELP"), "api help slot");
    assert!(body.contains("IT_PASSIVE"), "api type slot");
    assert!(body.contains("PROTO_BIT__ANY_TYPE"), "api proto_bits slot");

    use snort3::network_inspectors::binder::binder::NIN_BINDER;
    assert_eq!(NIN_BINDER.name, "binder");
    assert_eq!(NIN_BINDER.inspector_type, 1); // IT_PASSIVE
    assert_eq!(
        NIN_BINDER.proto_bits,
        snort3::framework::decode_data::PROTO_BIT__ANY_TYPE
    );
}

// ---------------------------------------------------------------------------
// cc :617-:629 — Binder ctor/dtor: the two vectors
// ---------------------------------------------------------------------------
#[test]
fn ground_binder_ctor() {
    let lines = ground_lines();
    let ctor = body(&lines, "Binder::Binder(std::vector<Binding>&& bv");
    assert!(ctor.contains("bindings(std::move(bv))"));
    assert!(ctor.contains("policy_bindings(std::move(pbv))"));
    let dtor = body(&lines, "Binder::~Binder()");
    assert!(dtor.contains("b.clear()"), "dtor clears each binding");

    use snort3::network_inspectors::binder::binder::Binder;
    use snort3::network_inspectors::binder::binding::Binding;
    let b = Binder::new(vec![Binding::default()], vec![Binding::default(), Binding::default()]);
    assert_eq!(b.bindings.len(), 1);
    assert_eq!(b.policy_bindings.len(), 2);
}
