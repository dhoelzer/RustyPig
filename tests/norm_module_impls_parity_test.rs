// norm_module_impls_parity_test.rs — Phase 3 unit 14 twin.
// Row 1051 continuation. Ground: network_inspectors/normalize/norm_module.cc
// (387 L) — the pure-config subset landed in
// src/network_inspectors/normalize/norm_module_impls.rs.
//
// TWIN-FROM-GROUND LAW: every expected face below is RE-PARSED mechanically
// from the ground file at test time — no value typed from memory.
// TWIN VALUE-PARAM LAW: Value::is() requires a bound Parameter (value.rs
// :181-:183), so every fixture Value carries set_param().

use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/normalize/norm_module.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/normalize/norm_module.h", ground_base())).as_str()
}

fn rd(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_else(|e| panic!("cannot read {p}: {e}"))
}

fn read_bytes(p: &Path) -> Vec<u8> {
    std::fs::read(p).expect("read ground")
}

fn md5_hex(bytes: &[u8]) -> String {
    // house std-only MD5 (no md5 crate; the house-md5 law)
    fn md5_rust(input: &[u8]) -> [u8; 16] {
        let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
        let mut msg = input.to_vec();
        let bit_len = (msg.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        for chunk in msg.chunks(64) {
            let mut m = [0u32; 16];
            for i in 0..16 {
                m[i] = u32::from_le_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                b = b
                    .wrapping_add(
                        a
                            .wrapping_add(f)
                            .wrapping_add(K[i])
                            .wrapping_add(m[g])
                            .rotate_left(S[i]),
                    );
                a = tmp;
            }
            s[0] = s[0].wrapping_add(a);
            s[1] = s[1].wrapping_add(b);
            s[2] = s[2].wrapping_add(c);
            s[3] = s[3].wrapping_add(d);
        }
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
        }
        out
    }
    md5_rust(bytes)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

/// Extract a `static const Parameter <name>[]` table's entries from ground.
/// Returns Vec<(option-name, ptype, default)>; PT_MAX terminator excluded.
/// TWIN C-TABLE NEEDLE LAW: parse string tokens, never match guessed spacing.
fn ground_param_table(lines: &[String], table: &str) -> Vec<(String, String, Option<String>)> {
    let start = lines
        .iter()
        .position(|l| l.contains(table) && l.contains('['))
        .unwrap_or_else(|| panic!("table {table} not found"));
    let mut out = Vec::new();
    let mut i = start + 1;
    while i < lines.len() {
        let l = &lines[i];
        if l.contains('{') && l.contains("Parameter") {
            if l.contains("PT_MAX") {
                break;
            }
            // name: first quoted token after Some(
            let name = l
                .split('"')
                .nth(1)
                .map(|s| s.to_string())
                .unwrap_or_default();
            // ptype
            let ptype = if l.contains("PT_BOOL") {
                "PT_BOOL".to_string()
            } else if l.contains("PT_SELECT") {
                "PT_SELECT".to_string()
            } else if l.contains("PT_MULTI") {
                "PT_MULTI".to_string()
            } else if l.contains("PT_STRING") {
                "PT_STRING".to_string()
            } else if l.contains("PT_TABLE") {
                "PT_TABLE".to_string()
            } else {
                panic!("unrecognized ptype in {l}");
            };
            // Ground format: { "name", Parameter::PT_x, <range>, <default>, "help" }
            // where <range> is either a quoted string or nullptr.
            // <default> is either a quoted string or nullptr.
            // We need to extract the 4th field (default), skipping nullptr tokens.
            // Split on commas at depth 0 (naive: the table entries are single-line).
            let fields: Vec<&str> = l.split(',').collect();
            // fields[0] = '{ "name"', fields[1] = ' Parameter::PT_x', fields[2] = range/nullptr,
            // fields[3] = default/nullptr, fields[4] = ' "help" }'
            // The default is fields[3], stripped of quotes and whitespace.
            let deflt_raw = if fields.len() >= 4 { fields[3].trim() } else { "nullptr" };
            let deflt = if deflt_raw == "nullptr" || deflt_raw.is_empty() {
                None
            } else {
                // strip surrounding quotes
                let s = deflt_raw.trim_matches('"');
                if s.is_empty() { None } else { Some(s.to_string()) }
            };
            out.push((name, ptype, deflt));
        }
        i += 1;
    }
    out
}

#[test]
fn ground_header_identity() {
    // md5 0cd73e8800aee47d3c8a8c1502871533 / 65 L / 2307 B — twin header pin.
    let bytes = read_bytes(Path::new(GROUND_H()));
    assert_eq!(bytes.len(), 2307, "norm_module.h byte count drifted");
    let text = rd(GROUND_H());
    assert_eq!(text.lines().count(), 65, "norm_module.h line count drifted");
    let digest = md5_hex(&bytes);
    assert_eq!(digest, "0cd73e8800aee47d3c8a8c1502871533");
}

#[test]
fn ground_ip4_table() {
    let lines: Vec<String> = rd(GROUND()).lines().map(|l| l.to_string()).collect();
    let entries = ground_param_table(&lines, "norm_ip4_params");
    let expected: Vec<(&str, &str, Option<&str>)> = vec![
        ("base", "PT_BOOL", Some("false")),
        ("df", "PT_BOOL", Some("false")),
        ("rf", "PT_BOOL", Some("false")),
        ("tos", "PT_BOOL", Some("false")),
        ("trim", "PT_BOOL", Some("false")),
    ];
    assert_eq!(entries.len(), expected.len(), "norm_ip4_params entry count");
    for (got, exp) in entries.iter().zip(expected.iter()) {
        assert_eq!(got.0, exp.0, "ip4 name mismatch");
        assert_eq!(got.1, exp.1, "ip4 ptype mismatch for {}", exp.0);
        assert_eq!(got.2.as_deref(), exp.2, "ip4 default mismatch for {}", exp.0);
    }
}

#[test]
fn ground_tcp_table() {
    let lines: Vec<String> = rd(GROUND()).lines().map(|l| l.to_string()).collect();
    let entries = ground_param_table(&lines, "norm_tcp_params");
    let names: Vec<&str> = entries.iter().map(|e| e.0.as_str()).collect();
    let expected_names = [
        "base", "block", "urp", "ips", "ecn", "pad", "trim_syn", "trim_rst",
        "trim_win", "trim_mss", "opts", "req_urg", "req_pay", "rsv", "req_urp",
        "allow_names", "allow_codes",
    ];
    assert_eq!(names, expected_names, "norm_tcp_params name order");
    let ecn = entries.iter().find(|e| e.0 == "ecn").unwrap();
    assert_eq!(ecn.1, "PT_SELECT");
    assert_eq!(ecn.2.as_deref(), Some("off"));
    let ips = entries.iter().find(|e| e.0 == "ips").unwrap();
    assert_eq!(ips.1, "PT_BOOL");
    assert_eq!(ips.2.as_deref(), Some("true"));
    let an = entries.iter().find(|e| e.0 == "allow_names").unwrap();
    assert_eq!(an.1, "PT_MULTI");
    let ac = entries.iter().find(|e| e.0 == "allow_codes").unwrap();
    assert_eq!(ac.1, "PT_STRING");
    assert_eq!(ac.2, None);
}

#[test]
fn ground_s_table() {
    let lines: Vec<String> = rd(GROUND()).lines().map(|l| l.to_string()).collect();
    let entries = ground_param_table(&lines, "s_params");
    let expected: Vec<(&str, &str, Option<&str>)> = vec![
        ("ip4", "PT_TABLE", None),
        ("tcp", "PT_TABLE", None),
        ("ip6", "PT_BOOL", Some("false")),
        ("icmp4", "PT_BOOL", Some("false")),
        ("icmp6", "PT_BOOL", Some("false")),
    ];
    assert_eq!(entries.len(), expected.len(), "s_params entry count");
    for (got, exp) in entries.iter().zip(expected.iter()) {
        assert_eq!(got.0, exp.0, "s_params name mismatch");
        assert_eq!(got.1, exp.1, "s_params ptype mismatch for {}", exp.0);
        assert_eq!(got.2.as_deref(), exp.2, "s_params default mismatch for {}", exp.0);
    }
}

#[test]
fn rust_tables_match_ground() {
    use snort3::framework::parameter::Type;
    use snort3::network_inspectors::normalize::norm_module_impls::*;

    let lines: Vec<String> = rd(GROUND()).lines().map(|l| l.to_string()).collect();

    // ip4 table
    let g = ground_param_table(&lines, "norm_ip4_params");
    assert_eq!(NORM_IP4_PARAMS.len(), g.len() + 1, "ip4 + sentinel");
    for (i, e) in g.iter().enumerate() {
        let p = &NORM_IP4_PARAMS[i];
        assert_eq!(p.name, Some(e.0.as_str()), "ip4[{}] name", i);
        assert_eq!(p.ptype, Type::PtBool, "ip4[{}] ptype", i);
        assert_eq!(p.deflt, e.2.as_deref(), "ip4[{}] default", i);
    }
    assert_eq!(NORM_IP4_PARAMS.last().unwrap().ptype, Type::PtMax);
    assert_eq!(NORM_IP4_PARAMS.last().unwrap().name, None);

    // tcp table
    let g = ground_param_table(&lines, "norm_tcp_params");
    assert_eq!(NORM_TCP_PARAMS.len(), g.len() + 1, "tcp + sentinel");
    for (i, e) in g.iter().enumerate() {
        let p = &NORM_TCP_PARAMS[i];
        assert_eq!(p.name, Some(e.0.as_str()), "tcp[{}] name", i);
        let expected_type = match e.1.as_str() {
            "PT_BOOL" => Type::PtBool,
            "PT_SELECT" => Type::PtSelect,
            "PT_MULTI" => Type::PtMulti,
            "PT_STRING" => Type::PtString,
            "PT_TABLE" => Type::PtTable,
            t => panic!("unknown ground ptype {t}"),
        };
        assert_eq!(p.ptype, expected_type, "tcp[{}] ptype {}", i, e.0);
        assert_eq!(p.deflt, e.2.as_deref(), "tcp[{}] default {}", i, e.0);
    }
    assert_eq!(NORM_TCP_PARAMS.last().unwrap().ptype, Type::PtMax);

    // s_params table
    let g = ground_param_table(&lines, "s_params");
    assert_eq!(S_PARAMS.len(), g.len() + 1, "s + sentinel");
    for (i, e) in g.iter().enumerate() {
        let p = &S_PARAMS[i];
        assert_eq!(p.name, Some(e.0.as_str()), "s[{}] name", i);
        let expected_type = match e.1.as_str() {
            "PT_BOOL" => Type::PtBool,
            "PT_TABLE" => Type::PtTable,
            t => panic!("unknown ground ptype {t}"),
        };
        assert_eq!(p.ptype, expected_type, "s[{}] ptype {}", i, e.0);
        assert_eq!(p.deflt, e.2.as_deref(), "s[{}] default {}", i, e.0);
    }
    assert_eq!(S_PARAMS.last().unwrap().ptype, Type::PtMax);

    // NORM_NAME / NORM_HELP from the header
    let h = rd(GROUND_H());
    assert!(h.contains(r#"#define NORM_NAME "normalizer""#));
    assert!(h.contains(r#"#define NORM_HELP "packet scrubbing for inline mode""#));
    assert_eq!(NORM_NAME, "normalizer");
    assert_eq!(NORM_HELP, "packet scrubbing for inline mode");
}

#[test]
fn allow_names_options() {
    use snort3::network_inspectors::normalize::norm::NormalizerConfig;
    use snort3::network_inspectors::normalize::norm_module_impls::allow_names;

    // Each ground arm (cc :33-:66) maps to its option codes.
    // norm_tcp_pass_option sets tcp_pass_option[1+option] = false (norm.cc :28-:33).
    let cases: Vec<(&str, &[u8])> = vec![
        ("sack", &[4, 5]),
        ("echo", &[6, 7]),
        ("partial_order", &[9, 10]),
        ("conn_count", &[11, 12, 13]),
        ("alt_checksum", &[14, 15]),
        ("md5", &[19]),
    ];
    for (name, opts) in cases {
        let mut cfg = NormalizerConfig::new();
        assert!(allow_names(&mut cfg, name));
        for &o in opts {
            let byte = (o >> 3) as usize;
            let bit = 1u8 << (o & 0x07);
            assert!(
                cfg.normalizer_options[byte] & bit != 0,
                "allow_names({name}) should have set option {o}"
            );
        }
    }
    // negative: unknown token sets nothing
    let mut cfg = NormalizerConfig::new();
    assert!(allow_names(&mut cfg, "nonexistent"));
    for &v in cfg.normalizer_options.iter() {
        assert_eq!(v, 0, "no option should be set by 'nonexistent'");
    }
}

#[test]
fn allow_codes_range() {
    use snort3::network_inspectors::normalize::norm::NormalizerConfig;
    use snort3::network_inspectors::normalize::norm_module_impls::allow_codes;

    // cc :77 `if ( 2 < opt && opt < 256 )`
    let mut cfg = NormalizerConfig::new();
    assert!(allow_codes(&mut cfg, "3 255"));
    // opt 3 -> byte 0, bit 3
    assert!(cfg.normalizer_options[0] & (1 << 3) != 0, "opt 3 should be set");
    // opt 255 -> byte 31, bit 7
    assert!(cfg.normalizer_options[31] & (1 << 7) != 0, "opt 255 should be set");

    // out of range -> false
    let mut cfg2 = NormalizerConfig::new();
    assert!(!allow_codes(&mut cfg2, "2"));
    let mut cfg3 = NormalizerConfig::new();
    assert!(!allow_codes(&mut cfg3, "256"));

    // garbage -> false (Rust rejection leg)
    let mut cfg4 = NormalizerConfig::new();
    assert!(!allow_codes(&mut cfg4, "abc"));
}

// ---- Value fixtures (TWIN VALUE-PARAM LAW: bind a Parameter or is() fails) ----

use snort3::framework::parameter::{Parameter, Type};
use snort3::framework::value::Value;

fn v_bool(param_name: &str, b: bool) -> Value {
    let mut v = Value::from_bool(b);
    // TWIN VALUE-PARAM LAW: bind a Parameter whose name == param_name.
    // param_name must be &'static str; we leak the String to get one.
    let name: &'static str = Box::leak(param_name.to_string().into_boxed_str());
    let p: &'static Parameter = Box::leak(Box::new(Parameter {
        name: Some(name),
        ptype: Type::PtBool,
        deflt: None,
    }));
    v.set_param(p);
    v
}

fn v_str(param_name: &str, s: &str) -> Value {
    let mut v = Value::from_str(s);
    let name: &'static str = Box::leak(param_name.to_string().into_boxed_str());
    let p: &'static Parameter = Box::leak(Box::new(Parameter {
        name: Some(name),
        ptype: Type::PtString,
        deflt: None,
    }));
    v.set_param(p);
    v
}

#[test]
fn set_ip4_flags() {
    use snort3::network_inspectors::normalize::norm::NormalizerConfig;
    use snort3::network_inspectors::normalize::norm_module_impls::set_ip4;
    use snort3::network_inspectors::normalize::normalize::norm_flags::*;

    // base -> NORM_IP4_BASE
    let mut cfg = NormalizerConfig::new();
    let v = v_bool("base", true);
    assert!(set_ip4(&mut cfg, &v));
    assert!(cfg.normalizer_flags & NORM_IP4_BASE != 0);

    // df -> NORM_IP4_DF
    let mut cfg = NormalizerConfig::new();
    let v = v_bool("df", true);
    assert!(set_ip4(&mut cfg, &v));
    assert!(cfg.normalizer_flags & NORM_IP4_DF != 0);

    // unknown -> false
    let mut cfg = NormalizerConfig::new();
    let v = v_bool("nonexistent", true);
    assert!(!set_ip4(&mut cfg, &v));
}

#[test]
fn set_tcp_base_sets_four() {
    use snort3::network_inspectors::normalize::norm::NormalizerConfig;
    use snort3::network_inspectors::normalize::norm_module_impls::set_tcp;
    use snort3::network_inspectors::normalize::normalize::norm_flags::*;

    let mut cfg = NormalizerConfig::new();
    let v = v_bool("base", true);
    assert!(set_tcp(&mut cfg, &v));
    // cc :244-:247 — base sets BLOCK, PAD, OPT, RSV
    assert!(cfg.normalizer_flags & NORM_TCP_BLOCK != 0);
    assert!(cfg.normalizer_flags & NORM_TCP_PAD != 0);
    assert!(cfg.normalizer_flags & NORM_TCP_OPT != 0);
    assert!(cfg.normalizer_flags & NORM_TCP_RSV != 0);
}

#[test]
fn set_tcp_ecn_packet_and_stream() {
    use snort3::network_inspectors::normalize::norm::NormalizerConfig;
    use snort3::network_inspectors::normalize::norm_module_impls::set_tcp;
    use snort3::network_inspectors::normalize::normalize::norm_flags::*;

    let mut cfg = NormalizerConfig::new();
    let v = v_str("ecn", "packet");
    assert!(set_tcp(&mut cfg, &v));
    assert!(cfg.normalizer_flags & NORM_TCP_ECN_PKT != 0);

    let mut cfg = NormalizerConfig::new();
    let v = v_str("ecn", "stream");
    assert!(set_tcp(&mut cfg, &v));
    assert!(cfg.normalizer_flags & NORM_TCP_ECN_STR != 0);
}

#[test]
fn set_tcp_allow_names_and_codes() {
    use snort3::network_inspectors::normalize::norm::NormalizerConfig;
    use snort3::network_inspectors::normalize::norm_module_impls::set_tcp;

    let mut cfg = NormalizerConfig::new();
    let v = v_str("allow_names", "sack");
    assert!(set_tcp(&mut cfg, &v));
    // sack sets options 4,5 -> byte 0, bits 4 and 5
    assert!(cfg.normalizer_options[0] & (1 << 4) != 0, "sack option 4");
    assert!(cfg.normalizer_options[0] & (1 << 5) != 0, "sack option 5");

    let mut cfg = NormalizerConfig::new();
    let v = v_str("allow_codes", "3");
    assert!(set_tcp(&mut cfg, &v));
    assert!(cfg.normalizer_options[0] & (1 << 3) != 0, "allow_codes opt 3");
}

#[test]
fn set_value_dispatch() {
    use snort3::network_inspectors::normalize::norm::NormalizerConfig;
    use snort3::network_inspectors::normalize::norm_module_impls::set_value;
    use snort3::network_inspectors::normalize::normalize::norm_flags::*;

    // normalizer.ip4 prefix -> set_ip4
    let mut cfg = NormalizerConfig::new();
    let mut v = v_bool("df", true);
    assert!(set_value(&mut cfg, "normalizer.ip4.df", &mut v));
    assert!(cfg.normalizer_flags & NORM_IP4_DF != 0);

    // normalizer.tcp prefix -> set_tcp
    let mut cfg = NormalizerConfig::new();
    let mut v = v_bool("block", true);
    assert!(set_value(&mut cfg, "normalizer.tcp.block", &mut v));
    assert!(cfg.normalizer_flags & NORM_TCP_BLOCK != 0);

    // ip6 / icmp4 / icmp6
    let mut cfg = NormalizerConfig::new();
    let mut v = v_bool("ip6", true);
    assert!(set_value(&mut cfg, "normalizer.ip6", &mut v));
    assert!(cfg.normalizer_flags & NORM_IP6_BASE != 0);

    let mut cfg = NormalizerConfig::new();
    let mut v = v_bool("icmp4", true);
    assert!(set_value(&mut cfg, "normalizer.icmp4", &mut v));
    assert!(cfg.normalizer_flags & NORM_ICMP4 != 0);

    let mut cfg = NormalizerConfig::new();
    let mut v = v_bool("icmp6", true);
    assert!(set_value(&mut cfg, "normalizer.icmp6", &mut v));
    assert!(cfg.normalizer_flags & NORM_ICMP6 != 0);

    // unknown fqn -> still true (ground cc :328 quirk)
    let mut cfg = NormalizerConfig::new();
    let mut v = v_bool("nonexistent", true);
    assert!(set_value(&mut cfg, "normalizer.unknown", &mut v));
}

#[test]
fn begin_fqn() {
    use snort3::network_inspectors::normalize::norm::NormalizerConfig;
    use snort3::network_inspectors::normalize::norm_module_impls::begin;
    use snort3::network_inspectors::normalize::normalize::norm_flags::*;

    let mut cfg = NormalizerConfig::new();
    assert!(begin(&mut cfg, "normalizer.ip4"));
    assert!(cfg.normalizer_flags & NORM_IP4_BASE != 0);

    let mut cfg = NormalizerConfig::new();
    assert!(begin(&mut cfg, "normalizer.tcp"));
    assert!(cfg.normalizer_flags & NORM_TCP_BLOCK != 0);
    assert!(cfg.normalizer_flags & NORM_TCP_PAD != 0);
    assert!(cfg.normalizer_flags & NORM_TCP_OPT != 0);
    assert!(cfg.normalizer_flags & NORM_TCP_RSV != 0);

    // unknown -> true, nothing set
    let mut cfg = NormalizerConfig::new();
    assert!(begin(&mut cfg, "normalizer.xyz"));
    assert_eq!(cfg.normalizer_flags, 0);
}

#[test]
fn rust_port_callable_faces() {
    // U79 flipped the norm_module.rs stub faces to the landed NormalizeModule
    // class face. The mutating set/begin ride the QUALIFIED inherent faces
    // (ROW-41 law); the read faces ride the ModuleVirt trait (deviations
    // a/b/c/e documented in norm_module.rs).
    use snort3::framework::module::ModuleVirt;
    use snort3::framework::parameter::{Parameter, Type};
    use snort3::framework::value::Value;
    use snort3::network_inspectors::normalize::normalize::norm_flags::NORM_IP4_BASE;

    let mut module = snort3::network_inspectors::normalize::norm_module::NormalizeModule::new();

    // TWIN VALUE-PARAM LAW: bind a Parameter or Value::is() fails.
    let mut v = Value::from_bool(true);
    let name: &'static str = Box::leak("base".to_string().into_boxed_str());
    let p: &'static Parameter = Box::leak(Box::new(Parameter {
        name: Some(name),
        ptype: Type::PtBool,
        deflt: None,
    }));
    v.set_param(p);

    assert!(snort3::network_inspectors::normalize::norm_module::NormalizeModule::set(
        &mut module, "normalizer.ip4.base", &mut v
    ));
    assert!(snort3::network_inspectors::normalize::norm_module::NormalizeModule::begin(
        &mut module, "normalizer.ip4"
    ));
    assert!(module.config.normalizer_flags & NORM_IP4_BASE != 0);

    assert!(ModuleVirt::get_pegs(&module).is_some());
    assert!(!ModuleVirt::get_profile(&module));
    assert_eq!(
        ModuleVirt::get_usage(&module),
        snort3::codecs::codec_module::C_USAGE_CONTEXT
    );
}