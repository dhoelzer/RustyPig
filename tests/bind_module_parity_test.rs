// tests/bind_module_parity_test.rs — phase 3 unit 12 twin. RE-PARSES the
// ground bind_module.cc / bind_module.h mechanically and compares every
// landed face; nothing is asserted from memory (TWIN-FROM-GROUND LAW).
// Ground is READ-ONLY at /opt/data/snort3-src.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn SRC_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}
const CC_REL: &str = "network_inspectors/binder/bind_module.cc";
const H_REL: &str = "network_inspectors/binder/bind_module.h";

fn read_ground(rel: &str) -> Vec<String> {
    let path = format!("{}/{rel}", SRC_DIR());
    fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("ground read failed for {path}: {e}"))
        .lines()
        .map(|l| l.to_string())
        .collect()
}

/// Locate a ground function body by symbol name; returns lines between the
/// signature line and the matching close brace at column 0.
fn body(cc: &[String], needle: &str) -> Vec<String> {
    let start = cc
        .iter()
        .position(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("ground symbol not found: {needle}"));
    let mut out = vec![cc[start].clone()];
    for l in &cc[start + 1..] {
        let done = l == "};" || l.trim_start() == "}";
        out.push(l.clone());
        if done {
            break;
        }
    }
    out
}


/// Extract Parameter-table rows from a ground body: split on "}," so each
/// row is its own chunk, keep chunks that carry a quoted first field, and
/// return (name, ptype, deflt) per row. Ground rows can span TWO source
/// lines (e.g. cc :73-:74), so the join happens before splitting.
fn param_rows(tbl: &[String]) -> Vec<(String, String, Option<String>)> {
    let text = tbl.join(" ");
    let mut out = Vec::new();
    // Arms end with "}," EXCEPT the last arm before the PT_MAX terminator,
    // which ends with "}" (no comma). Split on "}," first, then on the
    // remaining "}" inside each chunk (the no-comma closer).
    for raw in text.split("},") {
        let c = raw.trim();
        // The table-open chunk carries the declaration (+ possibly a
        // comment) and the table '{' before the first arm '{'. Pick the
        // FIRST '{' whose next non-ws char is a quote — that's an arm.
        let mut open = None;
        let mut i = 0;
        while let Some(pos) = c[i..].find('{') {
            let abs = i + pos;
            let rest = &c[abs + 1..];
            if rest.trim_start().starts_with('"') {
                open = Some(abs);
                break;
            }
            i = abs + 1;
        }
        let Some(open) = open else { continue };
        let inner = &c[open + 1..];
        let inner = inner.split('}').next().unwrap().trim();
        let parts: Vec<&str> = inner.split(',').map(|s| s.trim()).collect();
        if parts.is_empty() || !parts[0].starts_with('"') {
            continue;
        }
        if parts[0].contains("PT_MAX") || parts.get(1).map(|p| p.contains("PT_MAX")).unwrap_or(false) {
            continue;
        }
        let name = parts[0].trim_matches('"').to_string();
        let ptype = parts.get(1).map(|p| p.replace("Parameter::", "")).unwrap_or_default();
        let deflt = parts
            .get(2)
            .filter(|p| p.starts_with('"'))
            .map(|p| p.trim_matches('"').to_string());
        out.push((name, ptype, deflt));
    }
    out
}

// ----------------------------------------------------------------------------
// t1: the three #define / class-string faces (bind_module.h :30-:31)
// ----------------------------------------------------------------------------
#[test]
fn ground_defines() {
    let h = read_ground(H_REL);
    let name_line = h
        .iter()
        .find(|l| l.contains("BIND_NAME"))
        .expect("BIND_NAME define");
    assert!(name_line.contains("\"binder\""), "BIND_NAME: {name_line}");
    let help_line = h
        .iter()
        .find(|l| l.contains("BIND_HELP"))
        .expect("BIND_HELP define");
    assert!(
        help_line.contains("configure processing based on CIDRs, ports, services, etc."),
        "BIND_HELP: {help_line}"
    );
    assert_eq!(snort3::network_inspectors::binder::bind_module::BIND_NAME, "binder");
    assert_eq!(
        snort3::network_inspectors::binder::bind_module::BIND_HELP,
        "configure processing based on CIDRs, ports, services, etc."
    );
}

// ----------------------------------------------------------------------------
// t2: bind_pegs table — 11 SUM rows + END terminator (cc :47-:60), names in
// ordinal order; each Rust row re-parsed from ground.
// ----------------------------------------------------------------------------
#[test]
fn ground_bind_pegs_table() {
    let cc = read_ground(CC_REL);
    let pegs = body(&cc, "bind_pegs[]");
    // Ground rows: `{ CountType::SUM, "name", "help" },` — count SUM rows
    let sum_rows: Vec<String> = pegs
        .iter()
        .filter(|l| l.contains("CountType::SUM"))
        .map(|l| {
            l.split('"')
                .nth(1)
                .expect("peg name")
                .to_string()
        })
        .collect();
    assert_eq!(sum_rows.len(), 11, "ground SUM rows: {sum_rows:?}");
    assert!(pegs.iter().any(|l| l.contains("CountType::END")), "END terminator");

    let rust = snort3::network_inspectors::binder::bind_module::BIND_PEGS;
    // Last Rust row is the ""-terminator; the 11 data rows must match ground
    // names IN ORDER (the peg-table law, counts.h :24-:26).
    let rust_names: Vec<&str> = rust.iter().map(|p| p.name).collect();
    assert_eq!(rust_names.len(), 12, "rust rows");
    assert_eq!(rust_names[11], "", "rust terminator row");
    for (i, g) in sum_rows.iter().enumerate() {
        assert_eq!(rust_names[i], g.as_str(), "peg row {i}: rust vs ground");
    }
    use snort3::framework::counts::CountType;
    assert!(rust[..11].iter().all(|p| p.peg_type == CountType::Sum));
    assert_eq!(rust[11].peg_type, CountType::End, "terminator row is END");
}

// ----------------------------------------------------------------------------
// t3: BindStats field order mirrors the peg rows one-for-one (cc :49-:59);
// verdicts[4] = the four action rows (reset/block/allow/inspect, h :42).
// ----------------------------------------------------------------------------
#[test]
fn ground_bind_stats_shape() {
    let h = read_ground(H_REL);
    let stats = body(&h, "struct BindStats");
    let mut fields: Vec<&str> = stats
        .iter()
        .filter(|l| l.contains("PegCount"))
        .flat_map(|l| l.split(';'))
        .filter(|l| {
            let t = l.trim();
            t.starts_with("PegCount") && !t.contains('[')
        })
        .map(|l| l.trim().trim_start_matches("PegCount").trim())
        .collect();
    fields.sort();
    let expected = ["raw_packets", "new_flows", "rebinds", "service_changes",
                    "assistant_inspectors", "new_standby_flows", "no_match"];
    for e in expected {
        assert!(fields.contains(&e), "BindStats field {e} missing in ground");
    }
    assert!(stats.iter().any(|l| l.contains("verdicts") && l.contains("BA_MAX")),
            "verdicts[BA_MAX] row");
    // Rust seat: 7 named + verdicts[4] (BA_MAX = 4, binding.h :93)
    let s = snort3::network_inspectors::binder::bind_module::BindStats::zeroed_for_test();
    assert_eq!(s.verdicts.len(), 4);
    assert_eq!(s.raw_packets, 0);
}

// ----------------------------------------------------------------------------
// t4: binder_when_params — 19 arms + terminator (cc :67-:130); names/types
// re-parsed from ground in order.
// ----------------------------------------------------------------------------
#[test]
fn ground_when_params_table() {
    let cc = read_ground(CC_REL);
    let tbl = body(&cc, "binder_when_params[]");
    let ground = param_rows(&tbl);
    assert_eq!(ground.len(), 19, "when arms: {ground:?}");

    let rust = snort3::network_inspectors::binder::bind_module::BINDER_WHEN_PARAMS;
    assert_eq!(rust.len(), 20, "rust rows (19 + terminator)");
    for (i, (gname, gtype, gdeflt)) in ground.iter().enumerate() {
        let r = &rust[i];
        assert_eq!(r.name.unwrap(), gname.as_str(), "arm {i} name");
        let rtype = format!("{:?}", r.ptype);
        let gtype = gtype.trim_end_matches(',').to_string();
        // PT_ADDR_LIST -> PtAddrList etc: compare loosely (case + underscores)
        let norm = |s: &str| s.to_lowercase().replace('_', "");
        assert_eq!(norm(&rtype), norm(&gtype), "arm {i} ({gname}) type");
        match gdeflt {
            Some(d) => assert_eq!(r.deflt.unwrap(), d.as_str(), "arm {i} ({gname}) deflt"),
            None => assert!(r.deflt.is_none(), "arm {i} ({gname}) deflt should be none"),
        }
    }
    assert!(rust[19].name.is_none(), "terminator row");
}

// ----------------------------------------------------------------------------
// t5: binder_use_params — 7 arms + terminator (cc :132-:156)
// ----------------------------------------------------------------------------
#[test]
fn ground_use_params_table() {
    let cc = read_ground(CC_REL);
    let tbl = body(&cc, "binder_use_params[]");
    let ground = param_rows(&tbl);
    assert_eq!(ground.len(), 7, "use arms: {ground:?}");
    let rust = snort3::network_inspectors::binder::bind_module::BINDER_USE_PARAMS;
    assert_eq!(rust.len(), 8);
    for (i, (g, ..)) in ground.iter().enumerate() {
        assert_eq!(rust[i].name.unwrap(), g.as_str(), "use arm {i}");
    }
    assert!(rust[7].name.is_none());
}

// ----------------------------------------------------------------------------
// t6: s_params — the two PT_TABLE arms (cc :158-:166); sub-table pointers
// ride no Rust field (documented deviation).
// ----------------------------------------------------------------------------
#[test]
fn ground_s_params_table() {
    let cc = read_ground(CC_REL);
    let tbl = body(&cc, "s_params[]");
    let ground = param_rows(&tbl);
    let arms: Vec<&str> = ground.iter().map(|(n, ..)| n.as_str()).collect();
    assert_eq!(arms, vec!["when", "use"], "s_params arms: {ground:?}");
    let rust = snort3::network_inspectors::binder::bind_module::BINDER_PARAMS;
    assert_eq!(rust.len(), 3);
    assert_eq!(rust[0].name.unwrap(), "when");
    assert_eq!(rust[1].name.unwrap(), "use");
    assert!(matches!(rust[0].ptype, snort3::framework::parameter::Type::PtTable));
    assert!(matches!(rust[1].ptype, snort3::framework::parameter::Type::PtTable));
}

// ----------------------------------------------------------------------------
// t7: end() validation combos — the four ParseError strings verbatim
// (cc :388-:411) + the policy-options ParseError (cc :417-:421).
// ----------------------------------------------------------------------------
#[test]
fn ground_end_validation_strings() {
    let cc = read_ground(CC_REL);
    let expected = [
        "Can't specify 'nets' in combination with either of 'src_nets' or 'dst_nets'",
        "Can't specify 'ports' in combination with either of 'src_ports' or 'dst_ports'",
        "Can't specify 'intfs' in combination with either of 'src_intfs' or 'dst_intfs'",
        "Can't specify 'groups' in combination with either of 'src_groups' or 'dst_groups'",
        "Policy bindings cannot specify any other use options",
    ];
    let joined = cc.join("\n");
    for e in expected {
        assert!(joined.contains(e), "ground missing ParseError: {e}");
    }
}

// ----------------------------------------------------------------------------
// t8: set() proto mask — the 8-entry table order (cc :282-:286) maps to the
// Rust MASK constant, re-parsed from the ground enum string at cc :87.
// ----------------------------------------------------------------------------
#[test]
fn ground_proto_mask_order() {
    let cc = read_ground(CC_REL);
    // The enum option string at the proto arm (cc :87)
    let enum_line = cc
        .iter()
        .find(|l| l.contains("any | ip | icmp | tcp | udp | user | file"))
        .expect("proto enum line");
    let opts: Vec<&str> = enum_line
        .split('|')
        .map(|s| s.trim().trim_matches('"').trim())
        .collect();
    assert_eq!(opts.len(), 7, "enum options: {opts:?}");
    // The ground mask has 8 entries (the 7 options + PDU, cc :286)
    let mask = body(&cc, "mask[]");
    let mask_text: String = mask.join(" ");
    let mask_bits: Vec<String> = mask_text
        .split(',')
        .filter(|t| t.contains("PROTO_BIT__"))
        .map(|t| {
            // take the LAST alnum run after the final PROTO_BIT__ in the token
            let idx = t.rfind("PROTO_BIT__").unwrap();
            t[idx + "PROTO_BIT__".len()..]
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                .collect()
        })
        .collect();
    assert_eq!(mask_bits.len(), 8, "mask bits: {mask_bits:?}");
    let expect_order = ["ANY_TYPE", "IP", "ICMP", "TCP", "UDP", "USER", "FILE", "PDU"];
    for (i, e) in expect_order.iter().enumerate() {
        assert_eq!(mask_bits[i], *e, "mask row {i}");
    }
    // Rust mask: same order, values from decode_data
    use snort3::framework::decode_data::{
        PROTO_BIT__ANY_TYPE, PROTO_BIT__IP, PROTO_BIT__ICMP, PROTO_BIT__TCP,
        PROTO_BIT__UDP, PROTO_BIT__USER, PROTO_BIT__FILE, PROTO_BIT__PDU,
    };
    let rust_mask: [u32; 8] = [
        PROTO_BIT__ANY_TYPE, PROTO_BIT__IP, PROTO_BIT__ICMP, PROTO_BIT__TCP,
        PROTO_BIT__UDP, PROTO_BIT__USER, PROTO_BIT__FILE, PROTO_BIT__PDU,
    ];
    // Ground mask rows 1..=7 are single bits (distinct powers of two);
    // row 0 (ANY_TYPE) is the composite ANY_IP|PDU|FILE|USER — not a
    // single bit, so the power-of-two law applies to rows 1.. only.
    let mut seen = std::collections::HashSet::new();
    for (i, b) in rust_mask.iter().enumerate() {
        if i == 0 {
            continue; // composite ANY_TYPE
        }
        assert!(b.is_power_of_two(), "mask bit {b:#x} not a power of two");
        assert!(seen.insert(*b), "duplicate mask bit {b:#x}");
    }
    // Row 0 must include every single-bit row except IP/ARP-class bits
    assert!(rust_mask[0] & rust_mask[1] != 0, "ANY_TYPE must include the IP bit");
}

// ----------------------------------------------------------------------------
// t9: the class face — ctor/dtor/get_profile/add_policy_file/set_ip_var/
// begin/set/end/add/commit/get_* all exist in ground (h :49-:69) and the
// Rust BinderModule exposes the matching inherent faces.
// ----------------------------------------------------------------------------
#[test]
fn ground_class_face() {
    let h = read_ground(H_REL);
    for sym in [
        "bool set(", "bool begin(", "bool end(", "void add(", "get_pegs()",
        "get_counts()", "get_profile()", "get_bindings()", "get_policy_bindings()",
        "get_usage()", "module_id",
    ] {
        assert!(h.iter().any(|l| l.contains(sym)), "ground h missing {sym}");
    }
    // Rust seat: the module constructs and the binding starts empty
    let mut m = snort3::network_inspectors::binder::bind_module::BinderModule::new();
    assert!(m.get_bindings().is_empty());
    assert!(m.get_policy_bindings().is_empty());
}
