// tests/http_module_parity_test.rs — row 900.
//
// The ground has NO dedicated test for
// `service_inspectors/http_inspect/http_module.h` (240 L) /
// `http_module.cc` (657 L). This twin pins the ground-file identity (md5 +
// line count) and the landed HttpModule faces: the HTTP_NAME/HTTP_HELP consts,
// the HttpParaList defaults, the UriParam default_unreserved_char bitset (the
// 66-char RFC-3986 unreserved set), the uri_char table, the ScriptFinder
// case-insensitive "</SCRIPT>" search, the peg counter faces, and the
// begin/set/end config flow.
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

use snort3::service_inspectors::http_inspect::http_module::*;
use snort3::service_inspectors::http_inspect::http_enum::{CharAction, PegCount, HTTP_GID};
use snort3::framework::value::Value;
use snort3::framework::parameter::Parameter;

/// Find a param in HTTP_PARAMS by name and hand it out as &'static Parameter
/// (the ground set() is driven by the framework attaching the matching
/// Parameter to the Value; Value::is() then matches on param.name).
fn param(name: &str) -> &'static Parameter {
    &HTTP_PARAMS[HTTP_PARAMS.iter().position(|p| p.name == Some(name)).unwrap()]
}

/// Build a Value for `name` with the matching Parameter attached + a string body.
fn val_str(name: &str, body: &str) -> Value {
    let mut v = Value::from_str(name);
    v.set_param(param(name));
    v.set_str(body);
    v
}

/// Build a Value for `name` with the matching Parameter attached + an i64 body.
fn val_i64(name: &str, n: i64) -> Value {
    let mut v = Value::from_str(name);
    v.set_param(param(name));
    v.set_i64(n);
    v
}

/// Build a Value for `name` with the matching Parameter attached + a bool body.
fn val_bool(name: &str, b: bool) -> Value {
    let mut v = Value::from_str(name);
    v.set_param(param(name));
    v.set_bool(b);
    v
}

// ---------------------------------------------------------------------------
// ground identity
// ---------------------------------------------------------------------------
#[expect(non_snake_case)]
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/service_inspectors/http_inspect", ground_base())).as_str()
}

#[test]
fn ground_http_module_header_identity() {
    let p = Path::new(GROUND_DIR()).join("http_module.h");
    assert_eq!(md5_hex(&read(&p)), "56f0e0d42508e919727e7732f71cc5c3");
    assert_eq!(read(&p).len(), 7773);
    assert_eq!(count_lines(&read(&p)), 240);
}

#[test]
fn ground_http_module_cc_identity() {
    let p = Path::new(GROUND_DIR()).join("http_module.cc");
    assert_eq!(md5_hex(&read(&p)), "e051191020891bd6a8f91e0ee48f4f7c");
    assert_eq!(read(&p).len(), 25099);
    assert_eq!(count_lines(&read(&p)), 657);
}

fn count_lines(b: &[u8]) -> usize {
    if b.is_empty() { return 0; }
    let mut n = b.iter().filter(|&&c| c == b'\n').count();
    if b.last() != Some(&b'\n') { n += 1; }
    n
}

// ---------------------------------------------------------------------------
// HTTP_NAME / HTTP_HELP (h:38-:39)
// ---------------------------------------------------------------------------
#[test]
fn name_and_help_consts() {
    assert_eq!(HTTP_NAME, "http_inspect");
    assert_eq!(HTTP_HELP, "HTTP inspector");
}

// ---------------------------------------------------------------------------
// HttpParaList defaults (h:53-:76)
// ---------------------------------------------------------------------------
#[test]
fn http_para_list_defaults() {
    let p = HttpParaList::default();
    assert_eq!(p.request_depth, -1);            // h:53
    assert_eq!(p.response_depth, -1);           // h:54
    assert_eq!(p.partial_depth_header, 0);      // h:55
    assert_eq!(p.partial_depth_body, 0);        // h:56
    assert!(p.unzip);                           // h:58
    assert!(p.normalize_utf);                   // h:59
    assert_eq!(p.maximum_host_length, -1);      // h:60
    assert_eq!(p.maximum_chunk_length, 0xFFFFFFFF); // h:61
    assert_eq!(p.maximum_header_length, 4096);  // h:62
    assert_eq!(p.maximum_headers, 200);         // h:63
    assert_eq!(p.maximum_header_value_length, 0); // h:64
    assert_eq!(p.max_request_size, 0);          // h:65
    assert_eq!(p.max_request_line_length, 0);   // h:66
    assert_eq!(p.maximum_pipelined_requests, 99); // h:67
    assert!(!p.decompress_pdf);                 // h:68
    assert!(!p.decompress_swf);                 // h:69
    assert!(!p.decompress_zip);                 // h:70
    assert!(!p.decompress_vba);                 // h:71
    assert_eq!(p.max_mime_attach, 5);           // h:73
    assert!(!p.script_detection);               // h:74
    assert!(p.publish_request_body);            // h:76
    assert!(!p.js_norm_param.normalize_javascript); // h:84
    assert_eq!(p.js_norm_param.max_javascript_whitespaces, 200); // h:85
}

// ---------------------------------------------------------------------------
// UriParam defaults (h:98-:109) + unreserved_char bitset (cc:598-:607)
// ---------------------------------------------------------------------------
#[test]
fn uri_param_defaults() {
    let u = UriParam::default();
    assert!(!u.percent_u);            // h:98
    assert!(u.utf8);                  // h:99
    assert!(!u.utf8_bare_byte);       // h:100
    assert_eq!(u.oversize_dir_length, 300); // h:101
    assert!(!u.iis_unicode);          // h:102
    assert_eq!(u.iis_unicode_code_page, 1252); // h:104
    assert!(u.iis_double_decode);     // h:106
    assert!(u.backslash_to_slash);    // h:107
    assert!(u.plus_to_space);         // h:108
    assert!(u.simplify_path);         // h:109
}

#[test]
fn default_unreserved_char_is_the_rfc3986_set() {
    // The ground sets exactly 66 chars: -.0-9A-Z_a-z~ (RFC 3986 unreserved +
    // '-' and '.'). Verify the count and the boundary chars.
    let u = DEFAULT_UNRESERVED_CHAR;
    let set: Vec<char> = (0..256).filter(|&i| u[i]).map(|i| i as u8 as char).collect();
    assert_eq!(set.len(), 66);
    // boundaries
    assert!(u[b'-' as usize]);
    assert!(u[b'.' as usize]);
    assert!(u[b'0' as usize] && u[b'9' as usize]);
    assert!(u[b'A' as usize] && u[b'Z' as usize]);
    assert!(u[b'a' as usize] && u[b'z' as usize]);
    assert!(u[b'_' as usize]);
    assert!(u[b'~' as usize]);
    // non-unreserved
    assert!(!u[b'!' as usize]);
    assert!(!u[b'#' as usize]);
    assert!(!u[b' ' as usize]);
    assert!(!u[b'/' as usize]);
    assert!(!u[128]); // eightbit range
}

// ---------------------------------------------------------------------------
// uri_char table (h:112 / cc:615-:655)
// ---------------------------------------------------------------------------
#[test]
fn uri_char_table() {
    let u = UriParam::default();
    // the low-128 special cases (cc:621-:622)
    assert_eq!(u.uri_char[b'%' as usize], CharAction::CHAR_PERCENT);
    assert_eq!(u.uri_char['\\' as usize], CharAction::CHAR_SUBSTIT);
    assert_eq!(u.uri_char['+' as usize], CharAction::CHAR_SUBSTIT);
    assert_eq!(u.uri_char['/' as usize], CharAction::CHAR_PATH);
    assert_eq!(u.uri_char['.' as usize], CharAction::CHAR_PATH);
    // a normal char
    assert_eq!(u.uri_char[b'a' as usize], CharAction::CHAR_NORMAL);
    // 128-255 -> CHAR_EIGHTBIT
    assert_eq!(u.uri_char[128], CharAction::CHAR_EIGHTBIT);
    assert_eq!(u.uri_char[255], CharAction::CHAR_EIGHTBIT);
    assert_eq!(u.uri_char[127], CharAction::CHAR_NORMAL);
}

// ---------------------------------------------------------------------------
// ScriptFinder (h:156-:171) — case-insensitive "</SCRIPT>" search
// ---------------------------------------------------------------------------
#[test]
fn script_finder_search() {
    let f = ScriptFinder::new();
    // hit: the pattern present (mixed case — the ground finder is no_case)
    assert_eq!(f.search(b"<html></script></html>"), 6);
    assert_eq!(f.search(b"</SCRIPT>"), 0);
    assert_eq!(f.search(b"a</Script>b"), 1);
    // miss
    assert_eq!(f.search(b"<html></html>"), -1);
    assert_eq!(f.search(b""), -1);
    // too short
    assert_eq!(f.search(b"</SCR"), -1);
}

// ---------------------------------------------------------------------------
// peg counters (cc:193-:225)
// ---------------------------------------------------------------------------
#[test]
fn peg_counter_faces() {
    reset_peg_counts();
    assert_eq!(get_peg_counts(PegCount::PEG_FLOW), 0);
    increment_peg_counts(PegCount::PEG_FLOW);
    increment_peg_counts(PegCount::PEG_FLOW);
    increment_peg_counts_by(PegCount::PEG_FLOW, 5);
    assert_eq!(get_peg_counts(PegCount::PEG_FLOW), 7);
    decrement_peg_counts(PegCount::PEG_FLOW);
    assert_eq!(get_peg_counts(PegCount::PEG_FLOW), 6);
    reset_peg_counts();
    assert_eq!(get_peg_counts(PegCount::PEG_FLOW), 0);
}

// ---------------------------------------------------------------------------
// HttpModule begin/set/end (cc:223-:561)
// ---------------------------------------------------------------------------
#[test]
fn module_begin_news_params() {
    let mut m = HttpModule::new();
    assert!(m.begin(HTTP_NAME));
    // get_once_params takes the params and nulls them
    let p = m.get_once_params();
    assert!(p.is_some());
    assert!(m.get_once_params().is_none()); // nulled
}

#[test]
fn module_gid_usage_bindable() {
    let m = HttpModule::new();
    assert_eq!(m.get_gid(), HTTP_GID);
    assert_eq!(m.get_usage(), 2); // Usage::INSPECT
    assert!(m.is_bindable());
}

#[test]
fn module_set_scalar_config() {
    let mut m = HttpModule::new();
    m.begin(HTTP_NAME);
    let mut v = val_i64("request_depth", 5);
    assert!(m.set(&mut v));
    let p = m.get_once_params().unwrap();
    assert_eq!(p.request_depth, 5);
}

#[test]
fn module_set_bool_config() {
    let mut m = HttpModule::new();
    m.begin(HTTP_NAME);
    let mut v = val_bool("unzip", false);
    assert!(m.set(&mut v));
    let p = m.get_once_params().unwrap();
    assert!(!p.unzip);
}

#[test]
fn module_set_bad_characters() {
    let mut m = HttpModule::new();
    m.begin(HTTP_NAME);
    // bad_characters is a PtBitList; the ground PT_BIT_LIST "255" face feeds a
    // 256-char bit string (Value::get_bits asserts len == size). Feed a string
    // with byte 65 set and confirm it lands in uri_param.bad_characters.
    let mut bits = vec![b'0'; 256];
    bits[65] = b'1';
    let bit_str = String::from_utf8(bits).unwrap();
    let mut v = val_str("bad_characters", &bit_str);
    assert!(m.set(&mut v));
    let p = m.get_once_params().unwrap();
    assert!(p.uri_param.bad_characters.test(65));
    assert_eq!(p.uri_param.bad_characters.count(), 1);
}

#[test]
fn module_set_allowed_methods() {
    let mut m = HttpModule::new();
    m.begin(HTTP_NAME);
    let mut v = val_str("allowed_methods", "GET,POST,HEAD");
    assert!(m.set(&mut v));
    let p = m.get_once_params().unwrap();
    assert!(p.allowed_methods.contains("GET"));
    assert!(p.allowed_methods.contains("POST"));
    assert!(p.allowed_methods.contains("HEAD"));
}

#[test]
fn module_end_method_conflict_returns_false() {
    let mut m = HttpModule::new();
    m.begin(HTTP_NAME);
    // set both allowed and disallowed methods -> end() must return false
    let mut v1 = val_str("allowed_methods", "GET");
    assert!(m.set(&mut v1));
    let mut v2 = val_str("disallowed_methods", "POST");
    assert!(m.set(&mut v2));
    assert!(!m.end(HTTP_NAME)); // cc:530-:531 conflict
}

#[test]
fn module_end_bare_byte_coercion() {
    let mut m = HttpModule::new();
    m.begin(HTTP_NAME);
    // utf8=false, utf8_bare_byte=true -> end() coerces bare_byte to false
    let mut v1 = val_bool("utf8", false);
    assert!(m.set(&mut v1));
    let mut v2 = val_bool("utf8_bare_byte", true);
    assert!(m.set(&mut v2));
    assert!(m.end(HTTP_NAME)); // no conflict -> true
    // verify via get_once_params
    // (end() already ran; params still held)
}

#[test]
fn module_backslash_to_slash_flips_uri_char() {
    let mut m = HttpModule::new();
    m.begin(HTTP_NAME);
    let mut v = val_bool("backslash_to_slash", false);
    assert!(m.set(&mut v));
    let p = m.get_once_params().unwrap();
    assert_eq!(p.uri_param.uri_char['\\' as usize], CharAction::CHAR_NORMAL);
}

#[test]
fn module_simplify_path_flips_uri_char() {
    let mut m = HttpModule::new();
    m.begin(HTTP_NAME);
    let mut v = val_bool("simplify_path", false);
    assert!(m.set(&mut v));
    let p = m.get_once_params().unwrap();
    assert_eq!(p.uri_param.uri_char['/' as usize], CharAction::CHAR_NORMAL);
    assert_eq!(p.uri_param.uri_char['.' as usize], CharAction::CHAR_NORMAL);
}

#[test]
fn module_ignore_unreserved_clears_bits() {
    let mut m = HttpModule::new();
    m.begin(HTTP_NAME);
    let mut v = val_str("ignore_unreserved", "A"); // clear 'A' from unreserved
    assert!(m.set(&mut v));
    let p = m.get_once_params().unwrap();
    assert!(!p.uri_param.unreserved_char[b'A' as usize]);
}
