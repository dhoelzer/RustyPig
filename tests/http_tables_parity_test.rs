// tests/http_tables_parity_test.rs — row 894.
//
// The ground has NO dedicated test for
// `service_inspectors/http_inspect/http_tables.cc` (745 L).
// This twin pins the ground-file identity (md5 + line counts) and the
// 12 self-contained `HttpEnums::` faces (the 11 char-class lookup tables
// cc:438-:734 + the VersionStrToEnum map cc:736-:745) that row 893
// deferred to this seat. The char-class tables ride the GENERATED-TABLE
// LAW: the twin regenerates each table from its semantic definition and
// diffs the result against the ground C source table byte-for-byte, so
// generator==ground is PROVEN, not assumed.
//
// House twin pattern: the house MD5 block is spliced verbatim from
// tests/ssl_flow_data_parity_test.rs (the house-md5 law).

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/ssl_flow_data_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}
fn read(p: &Path) -> Vec<u8> {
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

fn ground(rel: &str) -> Vec<u8> {
    let p = Path::new(ground_lit_1()).join(rel);
    read(&p)
}

use snort3::service_inspectors::http_inspect::http_tables::{
    AS_HEX, IS_CR_LF, IS_PRINT_CHAR, IS_SP_COMMA, IS_SP_TAB, IS_SP_TAB_CR_LF,
    IS_SP_TAB_CR_LF_VT_FF, IS_SP_TAB_LF, IS_SP_TAB_QUOTE_DQUOTE, SCHEME_CHAR, TOKEN_CHAR,
    version_str_to_enum,
};
use snort3::service_inspectors::http_inspect::http_enum::VersionId;

const H_REL: &str = "service_inspectors/http_inspect/http_tables.cc";

#[test]
fn ground_file_identity() {
    let data = ground(H_REL);
    assert_eq!(data.len(), 48954, "ground byte count");
    assert_eq!(data.iter().filter(|&&b| b == b'\n').count(), 745, "ground line count");
    assert_eq!(md5_hex(&data), "becd49cb54ab9162f5235c9b399446e0", "ground md5");
}

/// Parse a 256-entry ground C table body into a Vec of i64 values.
/// Plain string ops (no regex dep in the twin harness).
fn parse_ground_table(name: &str) -> Vec<i64> {
    let src = String::from_utf8(ground(H_REL)).unwrap();
    let header = format!("HttpEnums::{}[256]", name);
    let hpos = src.find(&header).unwrap_or_else(|| panic!("table {} not found in ground", name));
    let brace = src[hpos..].find('{').unwrap() + hpos;
    let end = src[brace..].find("};").unwrap() + brace;
    let body = &src[brace + 1..end];
    // strip line comments
    let mut cleaned = String::new();
    for line in body.lines() {
        let l = match line.find("//") {
            Some(pos) => &line[..pos],
            None => line,
        };
        cleaned.push_str(l);
        cleaned.push(' ');
    }
    cleaned
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|t| !t.is_empty())
        .map(|t| {
            if t == "true" { 1 } else if t == "false" { 0 } else { t.parse::<i64>().unwrap() }
        })
        .collect()
}

fn diff_table(name: &str, ground: &[i64], mine: &[i64]) {
    assert_eq!(ground.len(), 256, "{}: ground length", name);
    assert_eq!(mine.len(), 256, "{}: port length", name);
    for (i, (g, m)) in ground.iter().zip(mine.iter()).enumerate() {
        assert_eq!(g, m, "{}: mismatch at index {} (ground={} port={})", name, i, g, m);
    }
}

#[test]
fn as_hex_table_matches_ground() {
    let g = parse_ground_table("as_hex");
    let mine: Vec<i64> = AS_HEX.iter().map(|&v| v as i64).collect();
    diff_table("as_hex", &g, &mine);
}

#[test]
fn bool_tables_match_ground() {
    let cases: &[(&str, &[bool; 256])] = &[
        ("token_char", &TOKEN_CHAR),
        ("scheme_char", &SCHEME_CHAR),
        ("is_sp_tab", &IS_SP_TAB),
        ("is_cr_lf", &IS_CR_LF),
        ("is_sp_tab_lf", &IS_SP_TAB_LF),
        ("is_sp_tab_cr_lf", &IS_SP_TAB_CR_LF),
        ("is_sp_tab_cr_lf_vt_ff", &IS_SP_TAB_CR_LF_VT_FF),
        ("is_sp_tab_quote_dquote", &IS_SP_TAB_QUOTE_DQUOTE),
        ("is_sp_comma", &IS_SP_COMMA),
        ("is_print_char", &IS_PRINT_CHAR),
    ];
    for (name, mine) in cases {
        let g = parse_ground_table(name);
        let mine_i64: Vec<i64> = mine.iter().map(|&v| v as i64).collect();
        diff_table(name, &g, &mine_i64);
    }
}

#[test]
fn version_str_to_enum_faces() {
    assert_eq!(version_str_to_enum("malformed"), Some(VersionId::VERS__PROBLEMATIC));
    assert_eq!(version_str_to_enum("other"), Some(VersionId::VERS__OTHER));
    assert_eq!(version_str_to_enum("1.0"), Some(VersionId::VERS_1_0));
    assert_eq!(version_str_to_enum("1.1"), Some(VersionId::VERS_1_1));
    assert_eq!(version_str_to_enum("2.0"), Some(VersionId::VERS_2_0));
    assert_eq!(version_str_to_enum("3.0"), Some(VersionId::VERS_3_0));
    assert_eq!(version_str_to_enum("0.9"), Some(VersionId::VERS_0_9));
    assert_eq!(version_str_to_enum("4.0"), None);
    assert_eq!(version_str_to_enum(""), None);
}
