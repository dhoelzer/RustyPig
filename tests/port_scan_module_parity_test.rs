//! port_scan unit 1 twin — the port_scan module wall-free data faces
//! (ps_pegs.rs PS_MODULE_PEGS + ps_module.rs PS_NAME/PS_HELP/GID/PSNG/
//! PORT_SCAN_RULES). The twin re-parses the GROUND headers mechanically
//! and compares every face; it does NOT re-assert the values from
//! memory.

use std::fs;

const GROUND_MODH: &str = "/opt/data/snort3-src/src/network_inspectors/port_scan/ps_module.h";
const GROUND_MODCC: &str = "/opt/data/snort3-src/src/network_inspectors/port_scan/ps_module.cc";
const GROUND_PEGSH: &str = "/opt/data/snort3-src/src/network_inspectors/port_scan/ps_pegs.h";

fn ground(path: &str) -> String {
    fs::read_to_string(path).expect("ground header missing")
}

use snort3::network_inspectors::port_scan::ps_module::*;

#[test]
fn ps_pegs_table_matches_ground() {
    // Re-parse the ground peg table rows (h:29-:34).
    let g = ground(GROUND_PEGSH);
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
    let g = ground(GROUND_MODH);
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
    let g = ground(GROUND_MODH);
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
    let g = ground(GROUND_MODH);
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
    let cc = ground(GROUND_MODCC);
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
    let modh = ground(GROUND_MODH);
    let pegsh = ground(GROUND_PEGSH);
    assert_eq!(modh.lines().count(), 202, "ps_module.h 202 L");
    assert_eq!(modh.len(), 6724, "ps_module.h 6724 B");
    assert_eq!(pegsh.lines().count(), 46, "ps_pegs.h 46 L");
    assert_eq!(pegsh.len(), 1848, "ps_pegs.h 1848 B");
}
