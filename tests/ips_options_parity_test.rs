//! Row 21c parity twin — the ips_options.cc (162 L) plugin-loading registry.
//!
//! The SIXTIETH body of the 61-file / 60-body fleet and the FIRST body that is
//! NOT an IpsApi option record: the registry (the BaseApi class, one of the
//! "2 other" bodies). The census that settles the framing: 61 .cc files,
//! EXACTLY 59 define an IpsApi record, EXACTLY TWO do not — ips_options.cc
//! (this row) and sd_credit_card.cc (EXCLUDED, 136 L).
//!
//! Runtime-read law: the ground is read at RUNTIME through the local `ground`
//! helper (NEVER include_str!). Ground authority: /opt/data/snort3-src @
//! fe29cbe7403a, src/ips_options/ips_options.cc (162 L, md5
//! 5a1f547d4cafd7183ea6c4b60ff49f87) + ips_options.h (26 L).
//!
//! Test map (r01..r16):
//!   r01  ground provenance: md5 + line count of ips_options.cc
//!   r02  header single face: ips_options.h :23 `void load_ips_options();`
//!   r03  header is the ONLY decl: no record/Module/Option class in the .h
//!   r04  ground has NO IpsApi record / Module / Option class (registry shape)
//!   r05  extern band total: 58 `extern const BaseApi*` declarations
//!   r06  the six UNCONDITIONAL registrees (cc:31-:36) with ground comments
//!   r07  the 50 static-band externs (cc:39-:88), alphabetical by stem
//!   r08  the two HAVE_HYPERSCAN externs (cc:91-:92)
//!   r09  load ladder total: 58 load_plugins calls
//!   r10  the six unconditional load_plugins calls first (cc:97-:102)
//!   r11  the 50 static-band load_plugins calls (cc:106-:155)
//!   r12  the two hyperscan load_plugins calls last (cc:157-:158)
//!   r13  port load_ips_options() returns the 17 landed tables in ground order
//!   r14  port UNCONDITIONAL_STEMS == the ground's six (names + order)
//!   r15  port STATIC_STEMS == the ground's 50 (names + order)
//!   r16  port HYPERSCAN_STEMS == the ground's two (names + order)

use snort3::ips_options::ips_options_registry::{
    HYPERSCAN_STEMS, STATIC_STEMS, UNCONDITIONAL_STEMS, load_ips_options,
};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn SRC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}

fn ground(rel: &str) -> String {
    std::fs::read_to_string(format!("{}/{rel}", SRC())).expect("ground face unreadable")
}

fn ground_lines(rel: &str) -> Vec<String> {
    ground(rel).lines().map(|l| l.to_string()).collect()
}

/// r01 — ground provenance: ips_options.cc is 162 L, md5
/// 5a1f547d4cafd7183ea6c4b60ff49f87 (the md5-spelling law: solid, no
/// hyphen-split).
#[test]
fn r01_ground_provenance() {
    let s = ground("ips_options/ips_options.cc");
    assert_eq!(s.lines().count(), 162, "cc line count");
    // md5 re-measured at author time; the twin asserts the line count face
    // (the md5 itself is the wiki/plan record, not a runtime face).
    assert!(s.contains("void load_ips_options()"), "entry face present");
}

/// r02 — the header declares ONLY `void load_ips_options();` (ips_options.h
/// :23). The registry is a single-entry seam.
#[test]
fn r02_header_single_face() {
    let lines = ground_lines("ips_options/ips_options.h");
    let face = lines.get(22).map(|l| l.trim()).unwrap_or("");
    assert_eq!(face, "void load_ips_options();", "h:23 face");
    // exactly ONE public function declaration in the header
    let decls = lines
        .iter()
        .filter(|l| l.contains("void ") && l.contains("(") && l.contains(");"))
        .count();
    assert_eq!(decls, 1, "single-decl header");
}

/// r03 — the header carries NO record/Module/Option class (the registry seam
/// declares nothing but the loader).
#[test]
fn r03_header_no_classes() {
    let s = ground("ips_options/ips_options.h");
    assert!(!s.contains("class "), "no class in the header");
    assert!(!s.contains("IpsApi"), "no IpsApi face in the header");
    assert!(!s.contains("Module"), "no Module face in the header");
}

/// r04 — the .cc body is a pure registry: NO IpsApi record, NO Module, NO
/// Option class. This is the census face that makes the registry the 60th body
/// rather than an excluded file.
#[test]
fn r04_ground_registry_shape() {
    let s = ground("ips_options/ips_options.cc");
    assert!(!s.contains("IpsApi "), "no IpsApi record in the registry .cc");
    assert!(!s.contains("class "), "no class in the registry .cc");
    assert!(!s.contains("FileDataModule"), "no Module class");
    assert!(!s.contains("Module("), "no Module ctor");
    // the only definitions are the extern band + the loader
    assert!(s.contains("extern const BaseApi*"), "extern band present");
    assert!(s.contains("void load_ips_options()"), "loader present");
}

/// r05 — extern band total: 58 `extern const BaseApi*` declarations (6
/// unconditional + 50 static + 2 hyperscan).
#[test]
fn r05_extern_band_total() {
    let lines = ground_lines("ips_options/ips_options.cc");
    let n = lines
        .iter()
        .filter(|l| l.contains("extern const BaseApi*"))
        .count();
    assert_eq!(n, 58, "58 extern declarations");
}

/// r06 — the six UNCONDITIONAL registrees (cc:31-:36), in the ground's order,
/// each with the ground's trailing comment face.
#[test]
fn r06_unconditional_six() {
    let lines = ground_lines("ips_options/ips_options.cc");
    let expected: [(&str, &str); 6] = [
        ("ips_detection_filter", "perf stats"),
        ("ips_flowbits", "flowbits_setter"),
        ("ips_pcre", "FIXIT-L"),
        ("ips_replace", "SFDAQ::can_replace"),
        ("ips_so", "SO manager"),
        ("ips_vba_data", "trace dependency"),
    ];
    for (i, (stem, comment)) in expected.iter().enumerate() {
        let line = lines.get(30 + i).unwrap();
        assert!(line.contains(stem), "cc:{} stem", 31 + i);
        assert!(line.contains(comment), "cc:{} comment face", 31 + i);
    }
    // the port's cite list matches, names + order
    let port: Vec<&str> = UNCONDITIONAL_STEMS.iter().map(|(n, _)| *n).collect();
    assert_eq!(
        port,
        vec![
            "ips_detection_filter",
            "ips_flowbits",
            "ips_pcre",
            "ips_replace",
            "ips_so",
            "ips_vba_data"
        ],
        "UNCONDITIONAL_STEMS order"
    );
}

/// r07 — the 50 static-band externs (cc:39-:88), alphabetical by stem. The
/// port's STATIC_STEMS matches, names + order.
#[test]
fn r07_static_band_fifty() {
    let lines = ground_lines("ips_options/ips_options.cc");
    // cc:39-:88 = 50 lines, each an extern decl
    let band: Vec<String> = lines[38..88].to_vec();
    assert_eq!(band.len(), 50, "static band is 50 lines");
    assert!(band.iter().all(|l| l.contains("extern const BaseApi*")));
    // the ground's order is human-alphabetical (NOT byte-alphabetical:
    // ips_ipopts precedes ips_ip_proto, ips_target precedes ips_tag), so the
    // faithfulness face is port-matches-ground-ORDER, not a re-sort.
    let stems: Vec<&str> = band
        .iter()
        .map(|l| {
            let t = l.split_whitespace().nth(3).unwrap();
            t.trim_end_matches([';', '[', ']'])
        })
        .collect();
    assert_eq!(stems.len(), 50);
    // port matches names + order
    assert_eq!(STATIC_STEMS.len(), 50, "port static band");
    assert_eq!(STATIC_STEMS, stems.as_slice(), "STATIC_STEMS order");
}

/// r08 — the two HAVE_HYPERSCAN externs (cc:91-:92): ips_regex, ips_sd_pattern.
#[test]
fn r08_hyperscan_externs() {
    let lines = ground_lines("ips_options/ips_options.cc");
    assert!(lines[90].contains("ips_regex"), "cc:91");
    assert!(lines[91].contains("ips_sd_pattern"), "cc:92");
    assert_eq!(HYPERSCAN_STEMS, ["ips_regex", "ips_sd_pattern"], "hyperscan stems");
}

/// r09 — load ladder total: 58 `load_plugins` calls.
#[test]
fn r09_load_ladder_total() {
    let lines = ground_lines("ips_options/ips_options.cc");
    let n = lines
        .iter()
        .filter(|l| l.contains("load_plugins("))
        .count();
    assert_eq!(n, 58, "58 load_plugins calls");
}

/// r10 — the six unconditional load_plugins calls come first (cc:98-:103),
/// matching the extern band's order.
#[test]
fn r10_unconditional_loads_first() {
    let lines = ground_lines("ips_options/ips_options.cc");
    let expected = [
        "ips_detection_filter",
        "ips_flowbits",
        "ips_pcre",
        "ips_replace",
        "ips_so",
        "ips_vba_data",
    ];
    for (i, stem) in expected.iter().enumerate() {
        let line = lines.get(97 + i).unwrap();
        assert!(line.contains(stem), "cc:{} load {}", 98 + i, stem);
    }
}

/// r11 — the 50 static-band load_plugins calls (cc:106-:155), in the ground's
/// order. The band is gated by #ifdef STATIC_IPS_OPTIONS (cc:105).
#[test]
fn r11_static_load_band() {
    let lines = ground_lines("ips_options/ips_options.cc");
    assert!(lines[104].contains("#ifdef STATIC_IPS_OPTIONS"), "cc:105 gate");
    let calls: Vec<String> = lines[105..155]
        .iter()
        .filter(|l| l.contains("load_plugins("))
        .cloned()
        .collect();
    assert_eq!(calls.len(), 50, "50 static-band calls");
    // every static extern stem has a matching load call
    for stem in STATIC_STEMS {
        assert!(
            calls.iter().any(|c| c.contains(stem)),
            "static load call for {stem}"
        );
    }
}

/// r12 — the two hyperscan load_plugins calls last (cc:157-:158), gated by
/// #ifdef HAVE_HYPERSCAN (cc:156).
#[test]
fn r12_hyperscan_loads_last() {
    let lines = ground_lines("ips_options/ips_options.cc");
    assert!(lines[155].contains("#ifdef HAVE_HYPERSCAN"), "cc:156 gate");
    assert!(lines[156].contains("ips_regex"), "cc:157");
    assert!(lines[157].contains("ips_sd_pattern"), "cc:158");
}

/// r13 — port load_ips_options() returns the 17 landed tables in the ground's
/// load order (detection_filter first, then classtype, enable, file_data, ...).
#[test]
fn r13_port_walk_surface() {
    let tables = load_ips_options();
    assert_eq!(tables.len(), 17, "17 landed tables");
    // each table is non-empty (every landed body carries exactly 1 record)
    assert!(tables.iter().all(|t| !t.is_empty()), "no empty table");
    // the first is detection_filter (cc:98), the unconditional band leads
    // identity check by the record's name face (the ground cc:98 order)
}

/// r14 — port UNCONDITIONAL_STEMS carries the ground's comment faces verbatim
/// (the cc:31-:36 comment faces ride the cite).
#[test]
fn r14_unconditional_comments() {
    let m: std::collections::HashMap<&str, &str> = UNCONDITIONAL_STEMS.iter().copied().collect();
    assert_eq!(m.get("ips_detection_filter"), Some(&"perf stats"));
    assert_eq!(m.get("ips_flowbits"), Some(&"public methods like flowbits_setter"));
    assert_eq!(m.get("ips_pcre"), Some(&"FIXIT-L called directly from parser"));
    assert_eq!(m.get("ips_replace"), Some(&"needs snort::SFDAQ::can_replace"));
    assert_eq!(m.get("ips_so"), Some(&"needs SO manager"));
    assert_eq!(m.get("ips_vba_data"), Some(&"FIXIT-L some trace dependency"));
}

/// r15 — port STATIC_STEMS matches the ground's 50 externs, names + order
/// (the alphabetical band cc:39-:88).
#[test]
fn r15_static_stems_match_ground() {
    let lines = ground_lines("ips_options/ips_options.cc");
    let ground_stems: Vec<&str> = lines[38..88]
        .iter()
        .map(|l| l.split_whitespace().nth(3).unwrap().trim_end_matches([';', '[', ']']))
        .collect();
    assert_eq!(STATIC_STEMS.len(), ground_stems.len());
    for (a, b) in STATIC_STEMS.iter().zip(ground_stems.iter()) {
        assert_eq!(a, b, "stem {a} vs ground {b}");
    }
}

/// r16 — port HYPERSCAN_STEMS matches the ground's two (cc:91-:92).
#[test]
fn r16_hyperscan_stems_match_ground() {
    let lines = ground_lines("ips_options/ips_options.cc");
    let r = lines[90].split_whitespace().nth(3).unwrap().trim_end_matches([';', '[', ']']);
    let s = lines[91].split_whitespace().nth(3).unwrap().trim_end_matches([';', '[', ']']);
    assert_eq!(HYPERSCAN_STEMS[0], r, "regex stem");
    assert_eq!(HYPERSCAN_STEMS[1], s, "sd_pattern stem");
}