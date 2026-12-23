// U86 twin — js_norm/js_config.h (ground 38 L / 1,505 B / md5
// 68d21a8ff974a08e891f5a2a3cec1ccb) -> src/js_norm/js_config.rs.
//
// The ground header is PURE DATA: ZERO TEST_CASE bodies live in
// js_config.h (measured: grep 'TEST_CASE|TEST(' js_config.h -> no
// matches). Per the TWIN-FROM-GROUND law the twin therefore:
//   (1) pins the ground header identity (size + md5),
//   (2) MECHANICALLY RE-PARSES the `struct JSNormConfig` NSDMI faces and
//       the six default constants out of the ground text (never
//       hand-computed),
//   (3) MECHANICALLY RE-PARSES the four `config.<field>` override legs
//       from the ground test file js_norm/test/jsn_test.cc (the only
//       ground consumer text that writes JSNormConfig fields: :225, :242,
//       :266, :283 + the two ignored_ids.insert legs :243) and DRIVES the
//       ported record through the SAME overrides,
//   (4) pins the PRODUCTION landing identity (size + md5) — TWIN PIN LAW,
//       pinned LAST in the same session as the production bytes.

use std::fs;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/ssl_flow_data_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| ground_base()).as_str()
}
fn _read(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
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

#[expect(non_snake_case)]
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/js_norm", ground_base())).as_str()
}

fn ground(rel: &str) -> Vec<u8> {
    _read(&Path::new(ground_lit_1()).join(rel))
}

// ---------------------------------------------------------------------------
// (1) ground identity — the header under test, md5-pinned
// ---------------------------------------------------------------------------

#[test]
fn ground_header_identity() {
    let h = ground("src/js_norm/js_config.h");
    assert_eq!(h.len(), 1505, "ground js_config.h size drifted: expected 1505 B, got {}", h.len());
    assert_eq!(
        md5_hex(&h),
        "68d21a8ff974a08e891f5a2a3cec1ccb",
        "ground js_config.h md5 drifted"
    );
    let text = String::from_utf8_lossy(&h);
    assert_eq!(text.lines().count(), 38, "ground js_config.h line count");
    // the header is PURE DATA: no TEST_CASE / TEST bodies (measured zero —
    // the twin-from-ground law leaves nothing else to drive from THIS file).
    assert!(!text.contains("TEST_CASE"), "js_config.h must not carry TEST_CASE bodies");
    assert!(!text.contains("TEST("), "js_config.h must not carry TEST bodies");
}

// ---------------------------------------------------------------------------
// (2) mechanical re-parse of the ground struct NSDMI faces
// ---------------------------------------------------------------------------

/// One parsed ground struct field: (name, C type, NSDMI default or None).
#[derive(Debug, PartialEq, Eq)]
struct GroundField {
    name: String,
    ctype: String,
    default: Option<String>,
}

/// Mechanically re-parse `struct JSNormConfig { ... }` out of the ground
/// header text: field names in declaration order + NSDMI defaults.
fn parse_jsnormconfig_fields(text: &str) -> Vec<GroundField> {
    let marker = "struct JSNormConfig";
    let start = text
        .find(marker)
        .unwrap_or_else(|| panic!("struct JSNormConfig not found in ground"))
        + marker.len();
    let open = text[start..]
        .find('{')
        .map(|p| start + p)
        .expect("struct has no opening brace");
    let close = text[open..]
        .find('}')
        .map(|p| open + p)
        .expect("struct has no closing brace");
    let body = &text[open + 1..close];
    let mut out: Vec<GroundField> = Vec::new();
    for raw in body.lines() {
        let line = raw.split("//").next().unwrap().trim();
        if line.is_empty() {
            continue;
        }
        let line = line.trim_end_matches(';').trim();
        // split at the LAST '=' at top level (NSDMI default); the type is
        // everything before the first identifier token run.
        let (lhs, default) = match line.split_once('=') {
            Some((l, d)) => (l.trim(), Some(d.trim().to_string())),
            None => (line, None),
        };
        // lhs = "TYPE NAME" — the name is the final token (handles
        // "std::unordered_set<std::string> ignored_ids" with its spaces).
        let mut it = lhs.rsplitn(2, char::is_whitespace);
        let name = it.next().expect("field name").to_string();
        let ctype = it.next().expect("field type").to_string();
        assert!(!name.is_empty() && !ctype.is_empty(), "unparsed field line: {raw}");
        out.push(GroundField { name, ctype, default });
    }
    out
}

#[test]
fn struct_field_reparse() {
    let h = String::from_utf8_lossy(&ground("src/js_norm/js_config.h")).to_string();
    let fields = parse_jsnormconfig_fields(&h);
    // ground h:28-:35 — EIGHT fields in declaration order.
    assert_eq!(fields.len(), 8, "JSNormConfig field count (h:28-:35)");
    let expect: [(&str, &str, Option<&str>); 8] = [
        ("bytes_depth", "int64_t", Some("-1")),              // h:28
        ("identifier_depth", "int32_t", Some("0xffff")),     // h:29
        ("max_template_nesting", "uint8_t", Some("32")),     // h:30
        ("max_bracket_depth", "uint32_t", Some("256")),      // h:31
        ("max_scope_depth", "uint32_t", Some("256")),        // h:32
        ("pdf_max_dictionary_depth", "uint32_t", Some("32")), // h:33
        ("ignored_ids", "std::unordered_set<std::string>", None),    // h:34
        ("ignored_props", "std::unordered_set<std::string>", None),  // h:35
    ];
    for (i, (name, ctype, default)) in expect.iter().enumerate() {
        assert_eq!(fields[i].name, *name, "field {i} name (h:{})", 28 + i);
        assert_eq!(fields[i].ctype, *ctype, "field {i} C type (h:{})", 28 + i);
        assert_eq!(fields[i].default.as_deref(), *default, "field {i} NSDMI (h:{})", 28 + i);
    }
}

#[test]
fn nsmi_defaults_match_ported_consts() {
    use snort3::js_norm::js_config::*;
    let h = String::from_utf8_lossy(&ground("src/js_norm/js_config.h")).to_string();
    let fields = parse_jsnormconfig_fields(&h);
    // the six NSDMI scalars (h:28-:33) parsed from ground == the ported
    // DEFAULT_* consts (never hand-computed: the ground text drives).
    assert_eq!(fields[0].default.as_deref(), Some("-1"));
    assert_eq!(DEFAULT_BYTES_DEPTH, -1);
    assert_eq!(fields[1].default.as_deref(), Some("0xffff"));
    assert_eq!(DEFAULT_IDENTIFIER_DEPTH, 0xffff);
    assert_eq!(fields[2].default.as_deref(), Some("32"));
    assert_eq!(DEFAULT_MAX_TEMPLATE_NESTING, 32);
    assert_eq!(fields[3].default.as_deref(), Some("256"));
    assert_eq!(DEFAULT_MAX_BRACKET_DEPTH, 256);
    assert_eq!(fields[4].default.as_deref(), Some("256"));
    assert_eq!(DEFAULT_MAX_SCOPE_DEPTH, 256);
    assert_eq!(fields[5].default.as_deref(), Some("32"));
    assert_eq!(DEFAULT_PDF_MAX_DICTIONARY_DEPTH, 32);
    // the two set faces (h:34-:35) carry NO NSDMI -> empty on construct.
    assert_eq!(fields[6].default, None);
    assert_eq!(fields[7].default, None);
    let c = JSNormConfig::new();
    assert!(c.ignored_ids.is_empty(), "h:34 empty ignored_ids face");
    assert!(c.ignored_props.is_empty(), "h:35 empty ignored_props face");
}

#[test]
fn default_construct_face() {
    // the C default-construct posture (jsn_test.cc:54/:71/:146/:202
    // `JSNormConfig config;`) lands as Default == new() (deviation (c) in
    // the production header).
    use snort3::js_norm::js_config::JSNormConfig;
    let a = JSNormConfig::default();
    let b = JSNormConfig::new();
    assert_eq!(a.bytes_depth, b.bytes_depth);
    assert_eq!(a.identifier_depth, b.identifier_depth);
    assert_eq!(a.max_template_nesting, b.max_template_nesting);
    assert_eq!(a.max_bracket_depth, b.max_bracket_depth);
    assert_eq!(a.max_scope_depth, b.max_scope_depth);
    assert_eq!(a.pdf_max_dictionary_depth, b.pdf_max_dictionary_depth);
    assert!(a.ignored_ids.is_empty() && b.ignored_ids.is_empty());
    assert!(a.ignored_props.is_empty() && b.ignored_props.is_empty());
}

// ---------------------------------------------------------------------------
// (3) the ground test-file override legs, mechanically re-parsed from
//     js_norm/test/jsn_test.cc and DRIVEN on the ported record
// ---------------------------------------------------------------------------

/// Mechanically re-parse `config.<field> = <value>;` override legs from
/// the ground test text (jsn_test.cc) — field name + integer literal.
fn parse_config_overrides(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("config.") {
            if let Some((name, val)) = rest.split_once('=') {
                let val = val.trim().trim_end_matches(';').trim();
                if !val.is_empty()
                    && val
                        .chars()
                        .all(|c| c.is_ascii_digit() || c == 'x' || c == 'X' || c.is_ascii_hexdigit())
                {
                    out.push((name.trim().to_string(), val.to_string()));
                }
            }
        }
    }
    out
}

#[test]
fn ground_test_override_legs_drive_port() {
    use snort3::js_norm::js_config::JSNormConfig;
    let test = String::from_utf8_lossy(&ground("src/js_norm/test/jsn_test.cc")).to_string();
    let overrides = parse_config_overrides(&test);
    // jsn_test.cc :225 identifier_depth=0, :242 identifier_depth=1,
    // :266 max_bracket_depth=0, :283 max_scope_depth=0 — four scalar legs.
    assert_eq!(overrides.len(), 4, "config scalar override legs in jsn_test.cc");
    let mut c = JSNormConfig::new();
    for (name, val) in &overrides {
        let v: i64 = i64::from_str_radix(val, if val.starts_with("0x") || val.starts_with("0X") { 16 } else { 10 })
            .unwrap_or_else(|_| panic!("override value {val} not an integer"));
        match name.as_str() {
            "identifier_depth" => c.identifier_depth = v as i32,
            "max_bracket_depth" => c.max_bracket_depth = v as u32,
            "max_scope_depth" => c.max_scope_depth = v as u32,
            other => panic!("unexpected override field {other}"),
        }
    }
    // after the re-parsed override sequence (:225 -> :242 -> :266 -> :283):
    // identifier_depth ends at 1 (the LAST scalar write at :283 is
    // max_scope_depth; identifier_depth's last write is :242 = 1).
    assert_eq!(c.identifier_depth, 1, "jsn_test.cc:242 last identifier_depth write");
    assert_eq!(c.max_bracket_depth, 0, "jsn_test.cc:266");
    assert_eq!(c.max_scope_depth, 0, "jsn_test.cc:283");
    // bytes_depth / max_template_nesting / pdf_max_dictionary_depth were
    // NEVER overridden in the ground test -> NSDMI faces hold (h:28/:30/:33).
    assert_eq!(c.bytes_depth, -1, "h:28 NSDMI holds");
    assert_eq!(c.max_template_nesting, 32, "h:30 NSDMI holds");
    assert_eq!(c.pdf_max_dictionary_depth, 32, "h:33 NSDMI holds");

    // the ignored_ids.insert legs drive the set face. The ground test
    // carries THREE of them: jsn_test.cc:147 "unescape" (inside the
    // "normalization" TEST_CASE) and :243 "eval" + :244 "console" (inside
    // "blocking events") — re-parsed mechanically, never hand-listed.
    let mut ids: Vec<String> = Vec::new();
    for raw in test.lines() {
        // the ground inserts are `config.ignored_ids.insert("eval");` —
        // strip the statement, then take the string literal between quotes.
        let line = raw.trim().trim_end_matches(';');
        if let Some(rest) = line.strip_prefix("config.ignored_ids.insert") {
            let rest = rest.trim();
            let rest = rest.strip_prefix('(').unwrap_or(rest);
            let rest = rest.trim_start_matches('"');
            let end = rest.find('"').unwrap_or(rest.len());
            let lit = rest[..end].to_string();
            if !lit.is_empty() {
                ids.push(lit);
            }
        }
    }
    assert_eq!(ids.len(), 3, "ignored_ids.insert legs in jsn_test.cc (:147/:243/:244)");
    for id in &ids {
        c.ignored_ids.insert(id.clone());
    }
    assert_eq!(c.ignored_ids.len(), 3);
    for id in ["unescape", "eval", "console"] {
        assert!(c.ignored_ids.contains(id), "ignored_ids holds {id} (jsn_test.cc)");
    }
    // the set face is a SET: re-inserting an existing id does not grow it
    // (the std::unordered_set contract, h:34).
    c.ignored_ids.insert("eval".to_string());
    assert_eq!(c.ignored_ids.len(), 3, "unordered_set insert is idempotent (h:34)");
}

// ---------------------------------------------------------------------------
// (4) landing identity — the PRODUCTION file's final bytes (TWIN PIN LAW:
//     twin LAST, production measured in the same session; any later
//     production edit invalidates this pin and requires re-measure).
// ---------------------------------------------------------------------------

#[test]
fn landing_identity() {
    let prod = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/js_norm/js_config.rs");
    let bytes = _read(&prod);
    assert_eq!(
        bytes.len(),
        5418,
        "landing js_config.rs size drifted: expected 5418 B, got {}",
        bytes.len()
    );
    assert_eq!(
        md5_hex(&bytes),
        "26e9717f31fa90efe110a023be352a39",
        "landing js_config.rs md5 drifted — re-measure and re-pin"
    );
}

// ---------------------------------------------------------------------------
// (5) production source walk: the ported struct carries the ground field
//     names IN ORDER (the declaration-order law; source-text walk precedent
//     dirstor_parity_test.rs :646+).
// ---------------------------------------------------------------------------

#[test]
fn production_field_order_walk() {
    let prod = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/js_norm/js_config.rs"),
    )
    .expect("read production js_config.rs");
    let h = String::from_utf8_lossy(&ground("src/js_norm/js_config.h")).to_string();
    let fields = parse_jsnormconfig_fields(&h);
    let mut last = 0usize;
    for f in &fields {
        let pat = format!("pub {}:", f.name);
        let pos = prod
            .find(&pat)
            .unwrap_or_else(|| panic!("production field `{pat}` not found"));
        assert!(pos > last, "production field `{pat}` out of ground declaration order");
        last = pos;
    }
}
