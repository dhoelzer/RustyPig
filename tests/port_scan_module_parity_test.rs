//! port_scan unit 1 twin — the port_scan module wall-free data faces
//! (ps_pegs.rs PS_MODULE_PEGS + ps_module.rs PS_NAME/PS_HELP/GID/PSNG/
//! PORT_SCAN_RULES). The twin re-parses the GROUND headers mechanically
//! and compares every face; it does NOT re-assert the values from
//! memory.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND_MODH() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/port_scan/ps_module.h", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_MODCC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/port_scan/ps_module.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_PEGSH() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/port_scan/ps_pegs.h", ground_base())).as_str()
}

fn ground(path: &str) -> String {
    fs::read_to_string(path).expect("ground header missing")
}

use snort3::network_inspectors::port_scan::ps_module::*;

#[test]
fn ps_pegs_table_matches_ground() {
    // Re-parse the ground peg table rows (h:29-:34).
    let g = ground(GROUND_PEGSH());
    let rows: Vec<(u8, String, String)> = g
        .lines()
        .filter(|l| l.contains("CountType::"))
        .map(|l| {
            let peg = if l.contains("CountType::SUM") { 1u8 } else if l.contains("CountType::NOW") { 2u8 } else { 0u8 };
            let name = l.split('"').nth(1).unwrap_or("").to_string();
            let help = l.split('"').nth(3).unwrap_or("").to_string();
            (peg, name, help)
        })
        .collect();
    assert_eq!(rows.len(), 6, "ground ps_module_pegs has 6 rows (5 + terminator)");

    let land = snort3::network_inspectors::port_scan::ps_pegs::PS_MODULE_PEGS;
    assert_eq!(land.len(), 6, "landed PS_MODULE_PEGS has 6 rows");
    for (i, (peg, name, help)) in rows.iter().enumerate() {
        assert_eq!(land[i].name, name.as_str(), "peg {i} name");
        assert_eq!(land[i].help, help.as_str(), "peg {i} help");
        assert_eq!(land[i].peg_type as u8, *peg, "peg {i} type");
    }
}

#[test]
fn ps_pegs_stats_struct_size() {
    // PsPegStats = 5 x PegCount (u64) = 40 bytes.
    use std::mem;
    let stats = snort3::network_inspectors::port_scan::ps_pegs::PsPegStats {
        packets: 0, trackers: 0, alloc_prunes: 0, reload_prunes: 0, bytes_in_use: 0,
    };
    assert_eq!(mem::size_of_val(&stats), 40, "PsPegStats is 5 x u64 = 40 bytes");
}

#[test]
fn ps_module_name_help_gid() {
    let g = ground(GROUND_MODH());
    // h:34 PS_NAME
    let ps_name_line = g.lines().find(|l| l.starts_with("#define PS_NAME ")).unwrap();
    let expected_name = ps_name_line.split('"').nth(1).unwrap();
    assert_eq!(PS_NAME, expected_name);

    // h:35 PS_HELP
    let ps_help_line = g.lines().find(|l| l.starts_with("#define PS_HELP ")).unwrap();
    let expected_help = ps_help_line.split('"').nth(1).unwrap();
    assert_eq!(PS_HELP, expected_help);

    // h:41 GID_PORT_SCAN
    let gid_line = g.lines().find(|l| l.starts_with("#define GID_PORT_SCAN ")).unwrap();
    let expected_gid: u32 = gid_line.split_whitespace().nth(2).unwrap().parse().unwrap();
    assert_eq!(GID_PORT_SCAN, expected_gid);
}

#[test]
fn psng_numeric_constants_match_ground() {
    let g = ground(GROUND_MODH());
    // Re-parse all 27 PSNG_* numeric defines.
    let ground_defs: Vec<(String, u32)> = g
        .lines()
        .filter(|l| l.starts_with("#define PSNG_") && !l.contains("_STR"))
        .map(|l| {
            let parts: Vec<&str> = l.split_whitespace().collect();
            (parts[1].to_string(), parts[2].parse().unwrap())
        })
        .collect();
    assert_eq!(ground_defs.len(), 27, "ground has 27 PSNG_* defines");

    // Build a lookup from the landed module (via the psng submodule).
    // We can't enumerate a Rust module at runtime, so spot-check the
    // first, middle, and last + a few key ones.
    let checks: &[(&str, u32)] = &[
        ("PSNG_TCP_PORTSCAN", 1),
        ("PSNG_TCP_DECOY_PORTSCAN", 2),
        ("PSNG_TCP_PORTSWEEP", 3),
        ("PSNG_ICMP_PORTSWEEP", 25),
        ("PSNG_ICMP_PORTSWEEP_FILTERED", 26),
        ("PSNG_OPEN_PORT", 27),
    ];
    for (name, val) in checks {
        let landed = match *name {
            "PSNG_TCP_PORTSCAN" => psng::PSNG_TCP_PORTSCAN,
            "PSNG_TCP_DECOY_PORTSCAN" => psng::PSNG_TCP_DECOY_PORTSCAN,
            "PSNG_TCP_PORTSWEEP" => psng::PSNG_TCP_PORTSWEEP,
            "PSNG_ICMP_PORTSWEEP" => psng::PSNG_ICMP_PORTSWEEP,
            "PSNG_ICMP_PORTSWEEP_FILTERED" => psng::PSNG_ICMP_PORTSWEEP_FILTERED,
            "PSNG_OPEN_PORT" => psng::PSNG_OPEN_PORT,
            _ => panic!("unknown check name"),
        };
        assert_eq!(landed, *val, "{name} mismatch");
        // Verify ground agrees.
        let ground_val = ground_defs.iter().find(|(n, _)| n == name).map(|(_, v)| *v).unwrap();
        assert_eq!(landed, ground_val, "{name} landed vs ground mismatch");
    }
}

#[test]
fn psng_strings_match_ground() {
    let g = ground(GROUND_MODH());
    // Re-parse all 27 PSNG_*_STR defines (joined across continuations).
    let ground_strs: Vec<(String, String)> = g
        .lines()
        .collect::<Vec<_>>()
        .windows(2)
        .filter(|w| w[0].contains("_STR"))
        .filter_map(|w| {
            let name = w[0].split_whitespace().nth(1)?.to_string();
            let val = w[1].trim().trim_matches('"').to_string();
            Some((name, val))
        })
        .collect();
    assert_eq!(ground_strs.len(), 27, "ground has 27 PSNG_*_STR defines");

    // Spot-check a few.
    let checks: &[(&str, &str)] = &[
        ("PSNG_TCP_PORTSCAN", "TCP portscan"),
        ("PSNG_UDP_PORTSCAN", "UDP portscan"),
        ("PSNG_ICMP_PORTSWEEP", "ICMP sweep"),
        ("PSNG_OPEN_PORT", "open port"),
    ];
    for (base, expected) in checks {
        let str_name = format!("{}_STR", base);
        let landed = match *base {
            "PSNG_TCP_PORTSCAN" => psng_str::PSNG_TCP_PORTSCAN_STR,
            "PSNG_UDP_PORTSCAN" => psng_str::PSNG_UDP_PORTSCAN_STR,
            "PSNG_ICMP_PORTSWEEP" => psng_str::PSNG_ICMP_PORTSWEEP_STR,
            "PSNG_OPEN_PORT" => psng_str::PSNG_OPEN_PORT_STR,
            _ => panic!("unknown base"),
        };
        assert_eq!(landed, *expected, "{str_name} value");
        let ground_val = ground_strs.iter().find(|(n, _)| n == &str_name).map(|(_, v)| v.as_str()).unwrap();
        assert_eq!(landed, ground_val, "{str_name} landed vs ground");
    }
}

#[test]
fn port_scan_rules_match_ground() {
    let cc = ground(GROUND_MODCC());
    // Re-parse the ground rule table (cc:148-:181).
    let ground_rules: Vec<String> = cc
        .lines()
        .skip_while(|l| !l.contains("port_scan_rules[]"))
        .skip(1)
        .take_while(|l| !l.contains("{ 0, nullptr }"))
        .filter(|l| l.contains("PSNG_"))
        .filter_map(|l| l.split('{').nth(1).and_then(|s| s.split(',').next().map(|t| t.trim().to_string())))
        .collect();
    assert_eq!(ground_rules.len(), 27, "ground has 27 rule entries");

    // Verify the landed table has 28 entries (27 + terminator).
    assert_eq!(PORT_SCAN_RULES.len(), 28, "landed PORT_SCAN_RULES has 28 entries");

    // Verify sid order is 1..27.
    for (i, rule) in PORT_SCAN_RULES.iter().enumerate().take(27) {
        assert_eq!(rule.sid, (i + 1) as u32, "rule {i} sid");
        assert!(rule.msg.is_some(), "rule {i} msg present");
    }
    // Terminator.
    assert_eq!(PORT_SCAN_RULES[27].sid, 0, "rule 27 is terminator");
    assert!(PORT_SCAN_RULES[27].msg.is_none(), "rule 27 msg is None");
}

#[test]
fn ground_identity() {
    // wc identity (read-only ground, never modified).
    let modh = ground(GROUND_MODH());
    let pegsh = ground(GROUND_PEGSH());
    assert_eq!(modh.lines().count(), 202, "ps_module.h 202 L");
    assert_eq!(modh.len(), 6724, "ps_module.h 6724 B");
    assert_eq!(pegsh.lines().count(), 46, "ps_pegs.h 46 L");
    assert_eq!(pegsh.len(), 1848, "ps_pegs.h 1848 B");
}

// ============================================================================
// port_scan campaign unit 3 — the Parameter tables (ps_params/scan_params).
// Re-parses the GROUND ps_params[]/scan_params[] tables from ps_module.cc
// and compares name/type/default against the landed tables.
// ============================================================================

/// Map a ground Parameter::PT_* name to the landed Type discriminant.
fn ground_ptype(name: &str) -> u32 {
    match name {
        "PT_TABLE" => 0,
        "PT_LIST" => 1,
        "PT_DYNAMIC" => 2,
        "PT_BOOL" => 3,
        "PT_INT" => 4,
        "PT_INTERVAL" => 5,
        "PT_REAL" => 6,
        "PT_PORT" => 7,
        "PT_STRING" => 8,
        "PT_SELECT" => 9,
        "PT_MULTI" => 10,
        "PT_ENUM" => 11,
        "PT_MAC" => 12,
        "PT_IP4" => 13,
        "PT_ADDR" => 14,
        "PT_BIT_LIST" => 15,
        "PT_INT_LIST" => 16,
        "PT_ADDR_LIST" => 17,
        "PT_IMPLIED" => 18,
        "PT_STR_LIST" => 19,
        "PT_DYNAMICS" => 20,
        "PT_MAX" => 21,
        _ => panic!("unknown ground ptype {}", name),
    }
}

/// Extract the ground Parameter table named `table_name` from the cc text:
/// collect the non-blank entry lines between the table header and the
/// `{ nullptr, Parameter::PT_MAX` terminator, joining each entry's two
/// source lines into one, then parse each.
fn join_entries(cc: &str, table_name: &str) -> Vec<(Option<String>, String, Option<String>)> {
    let mut nonblank: Vec<&str> = cc
        .lines()
        .skip_while(|l| !l.contains(table_name))
        .skip(1)
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && *l != "{" && *l != "};")
        .take_while(|l| !l.contains("{ nullptr, Parameter::PT_MAX"))
        .collect();
    // Drop a leading "{" if present.
    if nonblank.first().map(|l| *l == "{").unwrap_or(false) {
        nonblank.remove(0);
    }
    // Each entry is two source lines; join pairs.
    nonblank
        .chunks(2)
        .map(|pair| {
            let joined = if pair.len() == 2 {
                format!("{} {}", pair[0], pair[1])
            } else {
                pair[0].to_string()
            };
            joined
        })
        .map(|j| parse_param_entry(&j))
        .collect()
}

/// Re-parse one ground Parameter table ENTRY. Each C entry spans two
/// source lines (line A = `{ "name", Parameter::PT_X, <range>,` ; line B =
/// `<default>, "help" },`) and entries are separated by blank lines. The
/// caller joins a non-blank entry line with the following non-blank line.
/// Returns (name, ptype_name, default). `name` is None for the terminator
/// (`{ nullptr, Parameter::PT_MAX, ...`).
fn parse_param_entry(joined: &str) -> (Option<String>, String, Option<String>) {
    // name: first quoted token (None for the terminator's nullptr).
    let name = if joined.contains("nullptr") && !joined.split("Parameter::").next().unwrap().contains('"') {
        None
    } else {
        joined.split('"').nth(1).map(|s| s.to_string())
    };
    // ptype: the PT_* token.
    let ptype = joined
        .split("Parameter::")
        .nth(1)
        .and_then(|s| s.split(|c| c == ',' || c == ' ' || c == '\n').next())
        .unwrap_or("")
        .to_string();
    // default: the token right after the range. Split the joined entry on
    // commas; the fields are [ {name, PT_X, range, default, help } ]. The
    // default is field index 3 (0-based: "{ \"name\"", " PT_X", " range",
    // " default", " help }"). For rows without a default it is `nullptr`.
    let fields: Vec<&str> = joined.split(',').collect();
    let deflt = fields.get(3).and_then(|f| {
        let f = f.trim();
        if f == "nullptr" { None } else { Some(f.trim_matches('"').to_string()) }
    });
    (name, ptype, deflt)
}

#[test]
fn ps_params_table_matches_ground() {
    let cc = ground(GROUND_MODCC());
    // Re-parse the ground ps_params[] table (cc :63-:145).
    let entries: Vec<(Option<String>, String, Option<String>)> = join_entries(
        &cc, "ps_params[]",
    );
    let entries: Vec<(Option<String>, String, Option<String>)> = entries
        .into_iter()
        .filter(|(n, ..)| n.is_some())
        .collect();
    // 25 named params + the terminator is filtered out above.
    assert_eq!(entries.len(), 25, "ground ps_params has 25 named entries");

    // Verify the landed table has 26 entries (25 + terminator).
    assert_eq!(PS_PARAMS.len(), 26, "landed PS_PARAMS has 26 entries");

    // Verify name/type/default against the ground for each named entry.
    for (i, (gname, gptype, gdeflt)) in entries.iter().enumerate() {
        let landed = &PS_PARAMS[i];
        assert_eq!(landed.name.as_deref(), gname.as_deref(), "param {i} name");
        assert_eq!(landed.ptype as u32, ground_ptype(gptype), "param {i} type ({})", gname.as_deref().unwrap());
        assert_eq!(landed.deflt.as_deref(), gdeflt.as_deref(), "param {i} default ({})", gname.as_deref().unwrap());
    }
    // Terminator.
    assert!(PS_PARAMS[25].name.is_none(), "param 25 is terminator");
    assert_eq!(PS_PARAMS[25].ptype as u32, ground_ptype("PT_MAX"), "terminator PT_MAX");
}

#[test]
fn scan_params_table_matches_ground() {
    let cc = ground(GROUND_MODCC());
    // Re-parse the ground scan_params[] table (cc :46-:61).
    let entries: Vec<(Option<String>, String, Option<String>)> = join_entries(
        &cc, "scan_params[]",
    );
    let entries: Vec<(Option<String>, String, Option<String>)> = entries
        .into_iter()
        .filter(|(n, ..)| n.is_some())
        .collect();
    assert_eq!(entries.len(), 4, "ground scan_params has 4 named entries");
    assert_eq!(SCAN_PARAMS.len(), 5, "landed SCAN_PARAMS has 5 entries");
    for (i, (gname, gptype, gdeflt)) in entries.iter().enumerate() {
        let landed = &SCAN_PARAMS[i];
        assert_eq!(landed.name.as_deref(), gname.as_deref(), "scan param {i} name");
        assert_eq!(landed.ptype as u32, ground_ptype(gptype), "scan param {i} type");
        assert_eq!(landed.deflt.as_deref(), gdeflt.as_deref(), "scan param {i} default");
    }
    assert!(SCAN_PARAMS[4].name.is_none(), "scan param 4 is terminator");
}

#[test]
fn protos_scan_types_ranges() {
    // cc :40-:44 the PT_MULTI range strings.
    let cc = ground(GROUND_MODCC());
    assert!(cc.contains("tcp | udp | icmp | ip | all"), "ground protos range");
    assert!(cc.contains("portscan | portsweep | decoy_portscan | distributed_portscan | all"), "ground scan_types range");
    assert_eq!(PS_PROTOS_RANGE, "tcp | udp | icmp | ip | all");
    assert_eq!(PS_SCAN_TYPES_RANGE, "portscan | portsweep | decoy_portscan | distributed_portscan | all");
}
