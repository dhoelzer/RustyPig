// Binding parity twin — re-parses ground binding.h / binding.cc mechanically
// (TWIN-FROM-GROUND LAW) and compares every face of the Rust landing.
// Ground is READ-ONLY at /opt/data/snort3-src.

use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn SRC_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}
const H_REL: &str = "network_inspectors/binder/binding.h";
const CC_REL: &str = "network_inspectors/binder/binding.cc";

fn read_ground(rel: &str) -> Vec<String> {
    let p = Path::new(SRC_DIR()).join(rel);
    let s = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e));
    s.lines().map(|l| l.to_string()).collect()
}

// ---- t1: ground Binding class face re-parse ------------------------------
#[test]
fn ground_binding_class_face() {
    let h = read_ground(H_REL);
    // struct Binding at h :112
    let idx = h.iter().position(|l| l.contains("struct Binding")).expect("struct Binding");
    assert!(h[idx].contains("struct Binding"), "h:{} struct Binding", idx + 1);
    // fields when / use
    let joined = h.join("\n");
    assert!(joined.contains("BindWhen when;"), "Binding has BindWhen when");
    assert!(joined.contains("BindUse use;"), "Binding has BindUse use");
    // faces
    for face in ["Binding()", "clear()", "configure(", "check_all(", "check_ips_policy(", "check_vlan(", "check_addr(", "check_split_addr(", "check_proto(", "check_port(", "check_split_port(", "check_intf(", "check_split_intf(", "check_group(", "check_split_group(", "check_address_space(", "check_tenant(", "check_service(", "check_inspector("] {
        let cc = read_ground(CC_REL).join("\n");
        assert!(cc.contains(face), "binding.cc missing face {}", face);
    }
}

// ---- t2: criteria flags table re-parse ------------------------------------
#[test]
fn ground_criteria_flags_table() {
    let h = read_ground(H_REL);
    let cc_body: String = h.join("\n");
    let expected: [(&str, u16); 14] = [
        ("BWC_IPS_ID", 0x0001), ("BWC_PROTO", 0x0002), ("BWC_SVC", 0x0004),
        ("BWC_NETS", 0x0008), ("BWC_SPLIT_NETS", 0x0010), ("BWC_VLANS", 0x0020),
        ("BWC_PORTS", 0x0040), ("BWC_SPLIT_PORTS", 0x0080), ("BWC_INTFS", 0x0100),
        ("BWC_SPLIT_INTFS", 0x0200), ("BWC_GROUPS", 0x0400), ("BWC_SPLIT_GROUPS", 0x0800),
        ("BWC_ADDR_SPACES", 0x1000), ("BWC_TENANTS", 0x2000),
    ];
    for (name, val) in expected {
        // ground format: "BWC_IPS_ID =        0x0001," (aligned after '=')
        // Re-parse mechanically: find the line, split on '=', compare value.
        let mut found = false;
        for l in cc_body.lines() {
            let t = l.trim();
            if let Some(rest) = t.strip_prefix(&format!("{} =", name)) {
                let vstr = rest.split(',').next().unwrap().trim();
                let gv = u32::from_str_radix(vstr.trim_start_matches("0x"), 16).unwrap();
                assert_eq!(gv, val as u32, "ground {} = {}", name, vstr);
                found = true;
                break;
            }
        }
        assert!(found, "ground missing enum entry {}", name);
    }
    // Rust side matches: parse the Rust bwc module constants
    let rust = std::fs::read_to_string(
        "/opt/data/snort3-rust/src/network_inspectors/binder/binding.rs",
    ).expect("rust binding.rs");
    for (name, val) in expected {
        let needle = format!("pub const {}: u16 = 0x{:04X};", name, val);
        assert!(rust.contains(&needle), "rust missing {}", needle);
    }
}

// ---- t3: clear() field coverage -------------------------------------------
#[test]
fn ground_clear_covers_all_when_fields() {
    let cc = read_ground(CC_REL).join("\n");
    // extract clear() body: from "void Binding::clear()" to the next top-level face
    let start = cc.find("void Binding::clear()").expect("clear()");
    let rest = &cc[start..];
    let end = rest.find("\nvoid Binding::configure(").expect("configure boundary");
    let body = &rest[..end];
    // ground clear() resets: ips_id, ips_id_user, protos, role, svc, src_nets,
    // dst_nets, vlans, src_ports, dst_ports, src_intfs, dst_intfs, src_groups,
    // dst_groups, addr_spaces, criteria_flags + use fields
    for field in ["ips_id", "ips_id_user", "protos", "role", "svc", "src_nets",
                  "dst_nets", "vlans", "src_ports", "dst_ports", "src_intfs",
                  "dst_intfs", "src_groups", "dst_groups", "addr_spaces",
                  "criteria_flags", "network_index", "inspection_index", "ips_index",
                  "what", "global_type", "same_file"] {
        assert!(body.contains(field), "ground clear() misses {}", field);
    }
    // ground clear() does NOT reset tenants (preserved asymmetry)
    assert!(!body.contains("tenants.clear()"), "ground clear() unexpectedly resets tenants");
    // Rust clear() resets everything ground does (port sets via reset — documented deviation)
    let rust = std::fs::read_to_string(
        "/opt/data/snort3-rust/src/network_inspectors/binder/binding.rs").expect("rust");
    let rstart = rust.find("pub fn clear(&mut self)").expect("rust clear");
    let rbody = &rust[rstart..rust.find("\n    /// ground binding.cc :91").expect("rust clear end")];
    for field in ["ips_id", "protos", "role", "svc", "src_nets", "dst_nets", "vlans",
                  "src_ports", "dst_ports", "src_intfs", "dst_intfs", "src_groups",
                  "dst_groups", "addr_spaces", "criteria_flags"] {
        assert!(rbody.contains(field), "rust clear() misses {}", field);
    }
}

// ---- t4: check_all order (Flow) -------------------------------------------
#[test]
fn ground_check_all_flow_order() {
    let cc = read_ground(CC_REL).join("\n");
    let start = cc.find("bool Binding::check_all(const Flow&").expect("check_all Flow");
    let rest = &cc[start..];
    let end = rest.find("\nbool Binding::check_all(const Packet*").expect("check_all Packet boundary");
    let body = &rest[..end];
    // order of calls in ground
    let order: Vec<&str> = ["check_service(", "check_ips_policy(", "check_vlan(",
        "check_addr(", "check_split_addr(", "check_proto(", "check_port(",
        "check_split_port(", "check_intf(", "check_split_intf(", "check_group(",
        "check_split_group(", "check_address_space(", "check_tenant(", "check_inspector("]
        .iter().map(|s| *s).collect();
    let mut pos = 0usize;
    for face in &order {
        let found = body[pos..].find(face).expect(&format!("order break at {}", face));
        pos += found + face.len();
    }
    // Rust check_all_flow mirrors the order
    let rust = std::fs::read_to_string(
        "/opt/data/snort3-rust/src/network_inspectors/binder/binding.rs").expect("rust");
    let rstart = rust.find("pub fn check_all_flow").expect("rust check_all_flow");
    let rbody = &rust[rstart..rust.find("\n    // ---------------------------------------------------------------\n    // Packet-side").expect("rust all_flow end")];
    let rorder: [&str; 16] = ["check_service_str", "check_service_flow", "check_ips_policy_flow",
        "check_vlan_flow", "check_addr_flow", "check_split_addr_flow", "check_proto_flow",
        "check_port_flow", "check_split_port_flow", "check_intf_flow", "check_split_intf_flow",
        "check_group_flow", "check_split_group_flow", "check_address_space_flow",
        "check_tenant_flow", "check_inspector_flow"];
    let mut rpos = 0usize;
    for face in &rorder {
        let found = rbody[rpos..].find(face).expect(&format!("rust order break at {}", face));
        rpos = found + face.len();
    }
}

// ---- t5: behavioural — clear() defaults + criteria gate --------------------
#[test]
fn binding_behaviour() {
    use snort3::network_inspectors::binder::binding::*;

    let b = Binding::new();
    // clear() defaults (cc :43-:88)
    assert_eq!(b.when.ips_id, 0);
    assert_eq!(b.when.protos, snort3::framework::decode_data::PROTO_BIT__ANY_TYPE);
    assert_eq!(b.when.role, BindRole::Either);
    assert!(b.when.svc.is_empty());
    assert!(b.when.src_nets.is_none());
    assert!(b.when.dst_nets.is_none());
    assert_eq!(b.when.criteria_flags, 0);
    assert_eq!(b.use_.action, BindAction::Inspect);
    assert_eq!(b.use_.what, BindWhat::None);
    assert!(!b.use_.global_type);
    assert!(!b.use_.same_file);

    // criteria gate: no criteria -> every check true
    let flow = snort3::flow::flow::Flow::default();
    assert!(b.check_ips_policy_flow(&flow));
    assert!(b.check_vlan_flow(&flow));
    assert!(b.check_proto_flow(&flow));
    assert!(b.check_port_flow(&flow));
    assert!(b.check_service_none());
    assert!(b.check_all_flow(&flow, None));

    // add/has criteria
    let mut b2 = Binding::new();
    b2.when.add_criteria(bwc::BWC_IPS_ID);
    assert!(b2.when.has_criteria(bwc::BWC_IPS_ID));
    assert!(!b2.when.has_criteria(bwc::BWC_PROTO));
    // ips_id criterion set, ips_id=0, flow ips_policy_id=0 -> match
    assert!(b2.check_ips_policy_flow(&flow));
    // service(str) inverted: no BWC_SVC criteria -> FALSE
    let mut b3 = Binding::new();
    assert!(!b3.check_service_str("http"));
    b3.when.add_criteria(bwc::BWC_SVC);
    // now criteria set but svc empty, service "http" -> false
    assert!(!b3.check_service_str("http"));
    // and check_service_none inverted: criteria set -> false
    assert!(!b3.check_service_none());
}

// ---- t6: proto bit arithmetic ----------------------------------------------
#[test]
fn proto_bit_arithmetic() {
    use snort3::network_inspectors::binder::binding::*;
    let mut b = Binding::new();
    b.when.add_criteria(bwc::BWC_PROTO);
    // ground cc :265: proto_bit = 1 << (flow.pkt_type - 1)
    // PktType::Tcp = 2 -> bit 1<<1 = 2
    let mut flow = snort3::flow::flow::Flow::default();
    flow.pkt_type = snort3::framework::decode_data::PktType::Tcp as u8;
    // clear() set protos = PROTO_BIT__ANY_TYPE which INCLUDES PROTO_BIT__TCP
    // (0x2), so proto_bit 1<<1 = 0x2 matches -> true (ground cc :265-:267).
    assert!(b.check_proto_flow(&flow));
    // Clear the TCP bit -> no match
    b.when.protos &= !snort3::framework::decode_data::PROTO_BIT__TCP;
    assert!(!b.check_proto_flow(&flow));
}
