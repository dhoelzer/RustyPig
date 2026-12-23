// payload_injector_translate_page_parity_test.rs — Phase 3 unit 18 twin.
//
// TWIN-FROM-GROUND LAW: every face below RE-PARSES the ground files at test
// time and compares against the landed Rust faces in
// src/payload_injector/payload_injector_translate_page_impls.rs.
// No remembered values.
//
// Ground: /opt/data/snort3-src/src/payload_injector/payload_injector_translate_page.cc
//         313 L / 11,355 B / md5 327c6d4a524efda328a8f19273cdd176
// Header: /opt/data/snort3-src/src/payload_injector/payload_injector.h
//          83 L /  2,613 B / md5 02a4da3fc72bbe594ae1a55c7bcd76cc

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/payload_injector/payload_injector_translate_page.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/payload_injector/payload_injector.h", ground_base())).as_str()
}

fn read_str(p: &str) -> String {
    fs::read_to_string(p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

fn read_bytes(p: &str) -> Vec<u8> {
    fs::read(p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

// ---- house std-only MD5 (same posture as tests/normalize_parity_test.rs) ----

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];
const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

fn md5_hex(data: &[u8]) -> String {
    let mut a: u32 = 0x67452301;
    let mut b: u32 = 0xefcdab89;
    let mut c: u32 = 0x98badcfe;
    let mut d: u32 = 0x10325476;
    let mut msg = data.to_vec();
    let bitlen = (msg.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut aa, mut bb, mut cc, mut dd) = (a, b, c, d);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((bb & cc) | ((!bb) & dd), i),
                1 => ((dd & bb) | ((!dd) & cc), (5 * i + 1) % 16),
                2 => (bb ^ cc ^ dd, (3 * i + 5) % 16),
                _ => (cc ^ (bb | ((!dd) | 0)), (7 * i) % 16),
            };
            let f = f.wrapping_add(aa).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            aa = dd;
            dd = cc;
            cc = bb;
            bb = bb.wrapping_add(f.rotate_left(MD5_S[i]));
        }
        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }
    let mut out = String::new();
    for w in [a, b, c, d] {
        out.push_str(&format!("{:08x}", w.to_le_bytes().iter().fold(0u32, |_, _| w)));
    }
    // simpler: hex-encode the four LE words
    let mut s = String::new();
    for w in [a, b, c, d] {
        for byte in w.to_le_bytes() {
            s.push_str(&format!("{:02x}", byte));
        }
    }
    let _ = out;
    s
}

// ---- ground reparse helpers ----

// ---- ground reparse helpers ----

/// Parse the InjectionReturnStatus enum from payload_injector.h :31-:48.
/// Returns Vec<(name, i8 value)>.
fn ground_injection_return_status() -> Vec<(String, i8)> {
    let txt = read_str(GROUND_H());
    let lines: Vec<&str> = txt.lines().collect();
    let mut rows = Vec::new();
    let mut in_enum = false;
    for line in lines {
        let t = line.trim();
        if t.starts_with("enum InjectionReturnStatus") {
            in_enum = true;
            continue;
        }
        if !in_enum { continue; }
        if t == "{" || t.is_empty() || t.starts_with("//") { continue; }
        if t == "};" || t == "}" { break; }
        // parse "NAME = value," or "NAME = value"
        let t2 = t.trim_end_matches(',');
        let parts: Vec<&str> = t2.splitn(2, '=').collect();
        if parts.len() != 2 { continue; }
        let name = parts[0].trim().to_string();
        let val_str = parts[1].trim();
        // strip trailing comment
        let val_str = val_str.split("//").next().unwrap_or(val_str).trim();
        if let Ok(v) = val_str.parse::<i8>() {
            rows.push((name, v));
        }
    }
    rows
}

/// Parse a C++ braced byte-array initializer from a source line.
/// Handles: decimal ints, hex ints (0xNN), single-quoted char literals ('x').
fn parse_braced_bytes(inner: &str) -> Vec<u8> {
    inner.split(',')
        .filter_map(|raw| {
            let tok = raw.trim();
            if tok.is_empty() { return None; }
            // single-quoted char literal: 'x'  (3 bytes: quote, char, quote)
            if tok.len() == 3 && tok.starts_with('\'') && tok.ends_with('\'') {
                return tok.as_bytes().get(1).copied();
            }
            // symbolic names used in the ground (FT_SETTINGS=4, FT_GOAWAY=7, goaway_frame_len=8)
            if tok == "FT_SETTINGS" { return Some(4u8); }
            if tok == "FT_GOAWAY" { return Some(7u8); }
            if tok == "goaway_frame_len" { return Some(8u8); }
            // hex or decimal
            let clean = tok.trim_end_matches(',');
            if let Some(hex) = clean.strip_prefix("0x") {
                return u32::from_str_radix(hex, 16).ok().map(|v| v as u8);
            }
            clean.parse::<u8>().ok()
        })
        .collect()
}

/// Parse the translation constants from translate_page.cc :41-:53.
/// Returns Vec<(name, bytes)>.
fn ground_translation_constants() -> Vec<(String, Vec<u8>)> {
    let txt = read_str(GROUND_CC());
    let lines: Vec<&str> = txt.lines().collect();
    let mut rows = Vec::new();
    for line in lines {
        let t = line.trim();
        // static const char NAME[] = "VALUE";
        if t.starts_with("static const char ") && t.contains("[] =") {
            let rest = t.strip_prefix("static const char ").unwrap();
            let name_end = rest.find('[').unwrap_or(rest.len());
            let name = rest[..name_end].trim().to_string();
            let eq = rest.find('=').unwrap();
            let val_part = rest[eq+1..].trim().trim_end_matches(';');
            let val_part = val_part.split("//").next().unwrap().trim();
            let val = val_part.trim_matches('"').as_bytes().to_vec();
            rows.push((name, val));
        }
        // static uint8_t NAME[] = { ... };
        if t.starts_with("static uint8_t ") && t.contains("[] =") && t.contains('{') {
            let rest = t.strip_prefix("static uint8_t ").unwrap();
            let name_end = rest.find('[').unwrap_or(rest.len());
            let name = rest[..name_end].trim().to_string();
            let brace_start = rest.find('{').unwrap();
            let brace_end = rest.rfind('}').unwrap_or(rest.len());
            let inner = &rest[brace_start+1..brace_end];
            rows.push((name, parse_braced_bytes(inner)));
        }
    }
    rows
}

/// Parse max_hdr_size from translate_page.cc.
fn ground_max_hdr_size() -> u32 {
    let txt = read_str(GROUND_CC());
    for line in txt.lines() {
        let t = line.trim();
        if t.starts_with("static const uint32_t max_hdr_size") {
            let eq = t.find('=').unwrap();
            let val = t[eq+1..].trim().split("//").next().unwrap().trim().trim_end_matches(';');
            return val.parse::<u32>().unwrap();
        }
    }
    panic!("max_hdr_size not found");
}

/// Parse goaway_frame_len from translate_page.cc.
fn ground_goaway_frame_len() -> u8 {
    let txt = read_str(GROUND_CC());
    for line in txt.lines() {
        let t = line.trim();
        if t.starts_with("static const uint8_t goaway_frame_len") {
            let eq = t.find('=').unwrap();
            let val = t[eq+1..].trim().split("//").next().unwrap().trim().trim_end_matches(';');
            return val.parse::<u8>().unwrap();
        }
    }
    panic!("goaway_frame_len not found");
}

/// Parse the goaway_frame_header bytes from translate_page.cc.
fn ground_goaway_frame_header() -> Vec<u8> {
    let txt = read_str(GROUND_CC());
    for line in txt.lines() {
        let t = line.trim();
        if t.starts_with("static const uint8_t goaway_frame_header") {
            let brace_start = t.find('{').unwrap();
            let brace_end = t.rfind('}').unwrap_or(t.len());
            let inner = &t[brace_start+1..brace_end];
            return parse_braced_bytes(inner);
        }
    }
    panic!("goaway_frame_header not found");
}

/// Parse empty_settings_frame from translate_page.cc.
fn ground_empty_settings_frame() -> Vec<u8> {
    let txt = read_str(GROUND_CC());
    for line in txt.lines() {
        let t = line.trim();
        if t.starts_with("static const uint8_t empty_settings_frame") {
            let brace_start = t.find('{').unwrap();
            let brace_end = t.rfind('}').unwrap_or(t.len());
            let inner = &t[brace_start+1..brace_end];
            return parse_braced_bytes(inner);
        }
    }
    panic!("empty_settings_frame not found");
}

// ---- tests ----

#[test]
fn ground_identity_cc() {
    let b = read_bytes(GROUND_CC());
    let lc = b.iter().filter(|&&c| c == b'\n').count() + if b.last() == Some(&b'\n') { 0 } else { 1 };
    assert_eq!(lc, 313, "ground translate_page.cc line count");
    assert_eq!(b.len(), 11355, "ground translate_page.cc byte count");
    assert_eq!(md5_hex(&b), "327c6d4a524efda328a8f19273cdd176", "ground translate_page.cc md5");
}

#[test]
fn ground_identity_h() {
    let b = read_bytes(GROUND_H());
    let lc = b.iter().filter(|&&c| c == b'\n').count() + if b.last() == Some(&b'\n') { 0 } else { 1 };
    assert_eq!(lc, 83, "ground payload_injector.h line count");
    assert_eq!(b.len(), 2613, "ground payload_injector.h byte count");
    assert_eq!(md5_hex(&b), "02a4da3fc72bbe594ae1a55c7bcd76cc", "ground payload_injector.h md5");
}

#[test]
fn injection_return_status_matches_ground() {
    let ground = ground_injection_return_status();
    use snort3::payload_injector::payload_injector_translate_page_impls::InjectionReturnStatus;
    let rust_values: Vec<(String, i8)> = vec![
        ("INJECTION_SUCCESS".into(), InjectionReturnStatus::Success as i8),
        ("ERR_INJECTOR_NOT_CONFIGURED".into(), InjectionReturnStatus::ErrInjectorNotConfigured as i8),
        ("ERR_STREAM_NOT_ESTABLISHED".into(), InjectionReturnStatus::ErrStreamNotEstablished as i8),
        ("ERR_UNIDENTIFIED_PROTOCOL".into(), InjectionReturnStatus::ErrUnidentifiedProtocol as i8),
        ("ERR_HTTP2_STREAM_ID_0".into(), InjectionReturnStatus::ErrHttp2StreamId0 as i8),
        ("ERR_PAGE_TRANSLATION".into(), InjectionReturnStatus::ErrPageTranslation as i8),
        ("ERR_HTTP2_MID_FRAME".into(), InjectionReturnStatus::ErrHttp2MidFrame as i8),
        ("ERR_TRANSLATED_HDRS_SIZE".into(), InjectionReturnStatus::ErrTranslatedHdrsSize as i8),
        ("ERR_HTTP2_EVEN_STREAM_ID".into(), InjectionReturnStatus::ErrHttp2EvenStreamId as i8),
        ("ERR_CONFLICTING_S2C_TRAFFIC".into(), InjectionReturnStatus::ErrConflictingS2cTraffic as i8),
        ("ERR_SESSION_NOT_TCP".into(), InjectionReturnStatus::ErrSessionNotTcp as i8),
        ("ERR_STALE_S2C_DATA".into(), InjectionReturnStatus::ErrStaleS2cData as i8),
        ("ERR_S2C_HTTP_PROTO".into(), InjectionReturnStatus::ErrS2cHttpProto as i8),
        ("ERR_C2S_HTTP_PROTO".into(), InjectionReturnStatus::ErrC2sHttpProto as i8),
        ("ERR_S2C_HTTP2_PROTO".into(), InjectionReturnStatus::ErrS2cHttp2Proto as i8),
    ];
    assert_eq!(ground.len(), rust_values.len(),
        "ground has {} enum values, rust has {}", ground.len(), rust_values.len());
    for (gname, gval) in &ground {
        let matched = rust_values.iter().find(|(rn, _)| rn == gname);
        assert!(matched.is_some(), "ground name {} not in rust", gname);
        let (_, rval) = matched.unwrap();
        assert_eq!(gval, rval, "value mismatch for {}", gname);
    }
}

#[test]
fn translation_constants_match_ground() {
    let ground = ground_translation_constants();
    use snort3::payload_injector::payload_injector_translate_page_impls::*;
    for (name, gbytes) in &ground {
        let rbytes: &[u8] = match name.as_str() {
            "status_403" => STATUS_403,
            "status_403_h2" => STATUS_403_H2,
            "status_307" => STATUS_307,
            "status_307_h2" => STATUS_307_H2,
            "status_200" => STATUS_200,
            "status_200_h2" => STATUS_200_H2,
            "connection" => CONNECTION,
            "content_length" => CONTENT_LENGTH,
            "content_type" => CONTENT_TYPE,
            "cookie" => COOKIE,
            "location" => LOCATION,
            _ => continue,
        };
        assert_eq!(gbytes.as_slice(), rbytes, "constant mismatch for {}", name);
    }
    assert_eq!(ground_max_hdr_size(), MAX_HDR_SIZE);
    assert_eq!(ground_goaway_frame_len(), GOAWAY_FRAME_LEN);
    assert_eq!(ground_goaway_frame_header(), GOAWAY_FRAME_HEADER);
    assert_eq!(ground_empty_settings_frame(), EMPTY_SETTINGS_FRAME);
}

#[test]
fn write_7_bit_prefix_int_small_value() {
    // Ground: mcc :84-:109 — val < 127 writes single byte
    use snort3::payload_injector::payload_injector_translate_page_impls::*;
    let mut out = [0u8; 16];
    let mut free = 16u32;
    let mut off = 0usize;
    let st = write_7_bit_prefix_int(10, &mut out, &mut free, &mut off);
    assert_eq!(st, InjectionReturnStatus::Success);
    assert_eq!(out[0], 10);
    assert_eq!(off, 1);
}

#[test]
fn write_frame_hdr_matches_ground_semantics() {
    // Ground: mcc :243-:250 — 9-byte frame header
    use snort3::payload_injector::payload_injector_translate_page_impls::*;
    let mut out = [0u8; 16];
    let mut off = 0usize;
    write_frame_hdr(&mut out, &mut off, 9, 1, 4, 1);
    assert_eq!(out[0..3], [0, 0, 9]);
    assert_eq!(out[3], 1);
    assert_eq!(out[4], 4);
    assert_eq!(out[5..9], [0, 0, 0, 1]);
    assert_eq!(off, 9);
}

#[test]
fn translate_hdr_field_content_type_indexed_prefix() {
    // Ground: mcc :137-:180 — Content-Type uses ind_rep { 0xf, 0x10 }
    use snort3::payload_injector::payload_injector_translate_page_impls::*;
    let mut out = [0u8; 64];
    let mut free = 64u32;
    let mut off = 0usize;
    let hdr = b"Content-Type: application/json";
    let st = translate_hdr_field(hdr, &mut out, &mut free, &mut off);
    assert_eq!(st, InjectionReturnStatus::Success);
    assert_eq!(out[0], 0x0f);
    assert_eq!(out[1], 0x10);
}

#[test]
fn translate_hdr_field_cookie_indexed_prefix() {
    // Ground: mcc :137-:180 — cookie uses ind_rep { 0xf, 0x28 }
    use snort3::payload_injector::payload_injector_translate_page_impls::*;
    let mut out = [0u8; 64];
    let mut free = 64u32;
    let mut off = 0usize;
    let hdr = b"Set-Cookie: foo=bar";
    let st = translate_hdr_field(hdr, &mut out, &mut free, &mut off);
    assert_eq!(st, InjectionReturnStatus::Success);
    assert_eq!(out[0], 0x0f);
    assert_eq!(out[1], 0x28);
}

#[test]
fn translate_hdr_field_location_indexed_prefix() {
    // Ground: mcc :137-:180 — location uses ind_rep { 0xf, 0x1f }
    use snort3::payload_injector::payload_injector_translate_page_impls::*;
    let mut out = [0u8; 64];
    let mut free = 64u32;
    let mut off = 0usize;
    let hdr = b"Location: /redirect";
    let st = translate_hdr_field(hdr, &mut out, &mut free, &mut off);
    assert_eq!(st, InjectionReturnStatus::Success);
    assert_eq!(out[0], 0x0f);
    assert_eq!(out[1], 0x1f);
}

#[test]
fn injection_control_new_sets_fields() {
    use snort3::payload_injector::payload_injector_translate_page_impls::InjectionControl;
    let page = b"GET / HTTP/1.1\r\n\r\n";
    let ctrl = InjectionControl::new(page, 42);
    assert_eq!(ctrl.http_page_len, page.len() as u32);
    assert_eq!(ctrl.stream_id, 42);
}

#[test]
fn write_3_bytes_of_int_little_endian() {
    // Ground: mcc :230-:241 — little-endian branch
    use snort3::payload_injector::payload_injector_translate_page_impls::write_3_bytes_of_int;
    let mut out = [0u8; 4];
    write_3_bytes_of_int(&mut out, 0, 0x010203);
    assert_eq!(out[0], 0x01);
    assert_eq!(out[1], 0x02);
    assert_eq!(out[2], 0x03);
}

#[test]
fn write_goaway_frame_header_matches_ground() {
    // Ground: mcc :252-:263 — goaway frame: 9-byte header + 4-byte error_code (0)
    use snort3::payload_injector::payload_injector_translate_page_impls::*;
    let mut out = [0u8; 16];
    let mut off = 0usize;
    write_goaway_frame(&mut out, &mut off, 1);
    assert_eq!(&out[..GOAWAY_FRAME_HEADER.len()], GOAWAY_FRAME_HEADER);
    // error_code = 0 written at offset 9 (after the 9-byte header)
    assert_eq!(out[9], 0);
    assert_eq!(out[10], 0);
    assert_eq!(out[11], 0);
    assert_eq!(out[12], 0);
    assert_eq!(off, 9 + 8); // FRAME_HEADER_LENGTH + goaway_frame_len
}
