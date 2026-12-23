//! Parity twin for `src/service_inspectors/http_inspect/http_str_to_code.rs`
//! (row 73) — ground `service_inspectors/http_inspect/http_str_to_code.cc`
//! 73 L + `.h` 41 L. The four functions are PURE; the twin pins the ground's
//! exact-match / prefix-match / token-list semantics against the ground test's
//! own `color_table` fixture (test/http_msg_head_shared_util_test.cc:51-:64)
//! and the ground source's fall-through to `HttpCommon::STAT_OTHER`.

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn md5_hex(bytes: &[u8]) -> String {
    // the era twin's std-only m-d-5 (the h-l-p/a-c-m-d pre-c-e-d-e-n-t face)
    md5_rust(bytes)
}

fn md5_rust(input: &[u8]) -> String {
    // minimal std-only MD5 (the 24-era twins' sh-ape re-r-idd-en)
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let kk: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * (2u64.pow(32) as f64)) as u32)
        .collect();
    let mut msg = input.to_vec();
    let bitlen = (input.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    let mut a0 = 0x67452301u32;
    let mut b0 = 0xefcdab89u32;
    let mut c0 = 0x98badcfeu32;
    let mut d0 = 0x10325476u32;
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | ((!b) & d), i),
                1 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f2 = f
                .wrapping_add(a)
                .wrapping_add(kk[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::new();
    for v in [a0, b0, c0, d0] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn ground(rel: &str) -> String {
    read(&format!("{}/src/{rel}", ground_base()))
}



use snort3::service_inspectors::http_inspect::http_str_to_code::{
    str_to_code, str_to_code_cstr, substr_to_code, get_code_from_token_list,
    StrCode, STAT_OTHER,
};

// The ground test's Color enum (test/http_msg_head_shared_util_test.cc:49):
//   enum Color { COLOR_OTHER=1, COLOR_GREEN, COLOR_BLUE, COLOR_RED,
//                COLOR_YELLOW, COLOR_PURPLE };
// COLOR_OTHER == 1 == STAT_OTHER (the fall-through code).
const COLOR_OTHER: i32 = 1;
const COLOR_GREEN: i32 = 2;
const COLOR_BLUE: i32 = 3;
const COLOR_RED: i32 = 4;
const COLOR_YELLOW: i32 = 5;
const COLOR_PURPLE: i32 = 6;

/// The ground test's color_table (test/http_msg_head_shared_util_test.cc:
/// 51-:64): five named rows + the C `nullptr` sentinel (landed as `None`).
fn color_table() -> Vec<StrCode>
{
    vec![
        StrCode { code: COLOR_GREEN,  name: Some("green") },
        StrCode { code: COLOR_BLUE,   name: Some("blue") },
        StrCode { code: COLOR_RED,    name: Some("red") },
        StrCode { code: COLOR_YELLOW, name: Some("yellow") },
        StrCode { code: COLOR_PURPLE, name: Some("purple") },
        StrCode { code: 0,            name: None }, // { 0, nullptr } sentinel
    ]
}

// ==========================================================================
// p01: the GROUND-PAIR IDENTITY (md5 pinned against the live ground tree).
// ==========================================================================
#[test]
fn ground_pair_identity()
{
    // .cc 73 L / 2541 B, md5 a9fe11297a7c9c3f75b0ad869e012718
    let cc = ground("service_inspectors/http_inspect/http_str_to_code.cc");
    assert_eq!(md5_hex(cc.as_bytes()), "a9fe11297a7c9c3f75b0ad869e012718");
    assert_eq!(cc.lines().count(), 73);
    // .h 41 L / 1751 B, md5 b8fbb43423afd27bd7e14b21461d7141
    let h = ground("service_inspectors/http_inspect/http_str_to_code.h");
    assert_eq!(md5_hex(h.as_bytes()), "b8fbb43423afd27bd7e14b21461d7141");
    assert_eq!(h.lines().count(), 41);
}

// ==========================================================================
// p02: str_to_code EXACT match + STAT_OTHER fall-through (cc:35-:47).
// ==========================================================================
#[test]
fn str_to_code_exact_and_fallthrough()
{
    let table = color_table();
    // exact hits
    assert_eq!(str_to_code(b"green", 5, &table), COLOR_GREEN);
    assert_eq!(str_to_code(b"blue", 4, &table), COLOR_BLUE);
    assert_eq!(str_to_code(b"purple", 6, &table), COLOR_PURPLE);
    // length mismatch -> NOT an exact hit -> STAT_OTHER (cc:40 requires
    // text_len == strlen(name)); "gre" is a prefix of "green" but len 3 != 5.
    assert_eq!(str_to_code(b"gre", 3, &table), STAT_OTHER);
    // unknown token -> STAT_OTHER (the ground test's unknown_token case)
    assert_eq!(str_to_code(b"madeup", 6, &table), STAT_OTHER);
    // STAT_OTHER is HttpCommon::STAT_OTHER == 1 (http_common.h:30), which is
    // the ground test's COLOR_OTHER (test/http_msg_head_shared_util_test.cc:49).
    assert_eq!(STAT_OTHER, 1);
    assert_eq!(STAT_OTHER, COLOR_OTHER);
}

// ==========================================================================
// p03: str_to_code_cstr delegates with strlen (cc:30-:33).
// ==========================================================================
#[test]
fn str_to_code_cstr_delegates()
{
    let table = color_table();
    // The C `const char*` form computes strlen then calls the byte form.
    // "green\0" -> strlen 5 -> COLOR_GREEN.
    assert_eq!(str_to_code_cstr(b"green\0", &table), COLOR_GREEN);
    // "blue\0\0" -> strlen stops at first NUL -> 4 -> COLOR_BLUE.
    assert_eq!(str_to_code_cstr(b"blue\0\0", &table), COLOR_BLUE);
    // unknown -> STAT_OTHER.
    assert_eq!(str_to_code_cstr(b"madeup\0", &table), STAT_OTHER);
}

// ==========================================================================
// p04: substr_to_code PREFIX match (cc:49-:62).
// ==========================================================================
#[test]
fn substr_to_code_prefix()
{
    let table = color_table();
    // "greenX" with text_len 6: len = min(6, strlen("green")=5) = 5;
    // memcmp("greenX", "green", 5) == 0 -> COLOR_GREEN (prefix hit).
    assert_eq!(substr_to_code(b"greenX", 6, &table), COLOR_GREEN);
    // "blu" with text_len 3: len = min(3, 4) = 3; memcmp("blu","blue",3)==0
    // -> COLOR_BLUE (prefix hit, shorter of the two).
    assert_eq!(substr_to_code(b"blu", 3, &table), COLOR_BLUE);
    // "xyz" -> no prefix hit -> STAT_OTHER.
    assert_eq!(substr_to_code(b"xyz", 3, &table), STAT_OTHER);
}

// ==========================================================================
// p05: get_code_from_token_list — the ground's EXACT consumed semantics
// (cc:64-:72). Mirrors the ground test's basic/null token walks, but pins
// THIS function's out-parameter (the ground test exercises get_next_code,
// the caller; get_code_from_token_list is the direct seat).
// ==========================================================================
#[test]
fn get_code_from_token_list_semantics()
{
    let table = color_table();
    // "green,blue" (text_len 10), consumed starts 0:
    //   k scans to ',' at 5; code = str_to_code("green",5) = GREEN;
    //   consumed = (5 < 10) ? 6 : -1 = 6.
    let mut consumed = 0i32;
    assert_eq!(get_code_from_token_list(b"green,blue", 10, &mut consumed, &table),
               COLOR_GREEN);
    assert_eq!(consumed, 6);
    // second call from consumed=6: k scans "blue" to end (k=10=text_len);
    //   code = str_to_code("blue",4) = BLUE; consumed = (10<10)? no -> -1.
    assert_eq!(get_code_from_token_list(b"green,blue", 10, &mut consumed, &table),
               COLOR_BLUE);
    assert_eq!(consumed, -1);
}

// ==========================================================================
// p06: get_code_from_token_list — unknown + empty token (the ground test's
// null_token case: "green,,blue").
// ==========================================================================
#[test]
fn get_code_from_token_list_unknown_and_empty()
{
    let table = color_table();
    // "green,,blue" (text_len 11): first token "green" -> GREEN, consumed 6.
    let mut consumed = 0i32;
    assert_eq!(get_code_from_token_list(b"green,,blue", 11, &mut consumed, &table),
               COLOR_GREEN);
    assert_eq!(consumed, 6);
    // second: k=6, token_list[6]=',' immediately -> empty token, len 0 ->
    //   str_to_code("",0) -> no exact hit -> STAT_OTHER; consumed = 7.
    assert_eq!(get_code_from_token_list(b"green,,blue", 11, &mut consumed, &table),
               STAT_OTHER);
    assert_eq!(consumed, 7);
    // third: "blue" -> BLUE, consumed = -1 (end of list).
    assert_eq!(get_code_from_token_list(b"green,,blue", 11, &mut consumed, &table),
               COLOR_BLUE);
    assert_eq!(consumed, -1);
}
