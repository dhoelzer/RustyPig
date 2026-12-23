//! tests/ssl_curse_parity_test.rs — row 509+ provisional parity twin for
//! service_inspectors/wizard/ssl_curse.{h,cc} (the SSLv2 client-hello
//! curse). Reads the ground at runtime (row-61 law); NEVER include_str!
//! the ground.
//!
//! The twin's behavioral tests are the ground's two embedded Catch2
//! TEST_CASEs — ssl_curse.cc :204-:257 "sslv2 detect" and :259-:297
//! "sslv2 not found" — driven VERBATIM through the port's ssl_v2_curse
//! seam, with the ground's fixture arrays (ssl_v2_ch :183-:191,
//! ssl_v2_v3_ch :194-:202, bad_data :263) mechanically re-parsed from
//! the ground cc at test time (TWIN-FROM-GROUND law).
//!
//! DEVIATIONS pinned by this file (full text in the production header):
//!   - curse_book.h:77 declares ssl_v2_curse a static CurseBook member;
//!     the CurseBook face is pinned by row 947's curse_book.rs
//!     (off-limits to edit here), so the algorithm lands as the
//!     module-level free function `ssl_v2_curse` with the same
//!     (data, len, tracker) shape (len implicit in the slice).
//!   - the ground signature takes CurseTracker* (curse_book.h:35-44 — a
//!     six-tracker bundle incl. the unported opcua/socks/mms trackers);
//!     the port narrows the parameter to &mut SslTracker — the only
//!     tracker field the algorithm touches (ssl_curse.cc:41).

use std::fs;
use std::path::Path;

use snort3::service_inspectors::wizard::ssl_curse::{ssl_const, ssl_v2_curse, SslState, SslTracker};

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
                b = b.wrapping_add(
                    a.wrapping_add(f)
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
    V.get_or_init(|| format!("{}/src/service_inspectors/wizard", ground_base())).as_str()
}

fn ground_bytes(name: &str) -> Vec<u8> {
    read(Path::new(&format!("{}/{name}", GROUND_DIR())))
}

fn ground_text(name: &str) -> String {
    String::from_utf8_lossy(&ground_bytes(name)).into_owned()
}

// ---------------------------------------------------------------------------
// ground identity pins (TWIN PIN LAW: production-file identity; the ground
// pair identity is pinned here instead — the production file is the port)
// ---------------------------------------------------------------------------

#[test]
fn ground_header_identity() {
    let bytes = ground_bytes("ssl_curse.h");
    assert_eq!(
        md5_hex(&bytes),
        "c531c42853d417ef0274a475af2794a8",
        "ssl_curse.h md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 53, "ssl_curse.h line count");
}

#[test]
fn ground_cc_identity() {
    let bytes = ground_bytes("ssl_curse.cc");
    assert_eq!(
        md5_hex(&bytes),
        "7165c58e81f5a65c2640f4619d324c0b",
        "ssl_curse.cc md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 299, "ssl_curse.cc line count");
}

// ---------------------------------------------------------------------------
// mechanical ground re-parse helpers
// ---------------------------------------------------------------------------

/// Parse `NAME = VALUE` / bare `NAME` entries of a ground enum block,
/// computing C sequential discriminants. Returns (name, discriminant) in
/// declaration order.
fn parse_enum_discriminants(text: &str, enum_decl: &str) -> Vec<(String, u32)> {
    let start = text
        .find(enum_decl)
        .unwrap_or_else(|| panic!("enum decl {enum_decl} not found"));
    let open = text[start..].find('{').expect("enum {");
    let close = text[start + open..].find('}').expect("enum }");
    let body = &text[start + open + 1..start + open + close];
    let mut out = Vec::new();
    let mut next: u32 = 0;
    for entry in body.split(',') {
        let entry = entry.split("//").next().unwrap().trim();
        if entry.is_empty() {
            continue;
        }
        let (name, val) = match entry.split_once('=') {
            Some((n, v)) => (n.trim(), Some(v.trim())),
            None => (entry, None),
        };
        let d = match val {
            Some(v) => parse_u32_lit(v),
            None => next,
        };
        next = d + 1;
        out.push((name.to_string(), d));
    }
    out
}

fn parse_u32_lit(v: &str) -> u32 {
    if let Some(hex) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).unwrap_or_else(|e| panic!("parse {v}: {e}"))
    } else {
        v.parse::<u32>()
            .unwrap_or_else(|e| panic!("parse {v}: {e}"))
    }
}

/// Parse a ground `static const uint8_t NAME[] = { ... };` (or
/// `uint8_t NAME[] = { ... };`) byte-array body into values.
fn parse_u8_array(text: &str, decl: &str) -> Vec<u8> {
    let start = text
        .find(decl)
        .unwrap_or_else(|| panic!("array decl {decl} not found"));
    let open = text[start..].find('{').expect("array {");
    let close = text[start + open..].find('}').expect("array }");
    let body = &text[start + open + 1..start + open + close];
    body.split(',')
        .filter_map(|t| {
            let t = t.trim();
            if t.is_empty() {
                None
            } else {
                Some(
                    u8::from_str_radix(t.trim_start_matches("0x"), 16)
                        .unwrap_or_else(|e| panic!("parse byte {t}: {e}")),
                )
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// face re-parse: SSL_State discriminants (ground h :26-:41)
// ---------------------------------------------------------------------------

#[test]
fn ssl_state_enum_reparse() {
    let h = ground_text("ssl_curse.h");
    let parsed = parse_enum_discriminants(&h, "enum SSL_State");
    assert_eq!(parsed.len(), 13, "SSL_State variant count (h :26-:41)");
    let names: Vec<&str> = parsed.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names[0], "SSL_STATE__BYTE_0_LEN_MSB",
        "first variant (h :28)"
    );
    assert_eq!(
        names[12], "SSL_STATE__SSL_NOT_FOUND",
        "last variant (h :40)"
    );
    // every ground discriminant equals the ported variant's discriminant
    let ported: &[(&str, SslState)] = &[
        ("SSL_STATE__BYTE_0_LEN_MSB", SslState::Byte0LenMsb),
        ("SSL_STATE__BYTE_1_LEN_LSB", SslState::Byte1LenLsb),
        ("SSL_STATE__BYTE_2_CLIENT_HELLO", SslState::Byte2ClientHello),
        ("SSL_STATE__BYTE_3_MAX_MINOR_VER", SslState::Byte3MaxMinorVer),
        ("SSL_STATE__BYTE_4_V3_MAJOR", SslState::Byte4V3Major),
        ("SSL_STATE__BYTE_5_SPECS_LEN_MSB", SslState::Byte5SpecsLenMsb),
        ("SSL_STATE__BYTE_6_SPECS_LEN_LSB", SslState::Byte6SpecsLenLsb),
        ("SSL_STATE__BYTE_7_SSNID_LEN_MSB", SslState::Byte7SsnidLenMsb),
        ("SSL_STATE__BYTE_8_SSNID_LEN_LSB", SslState::Byte8SsnidLenLsb),
        ("SSL_STATE__BYTE_9_CHLNG_LEN_MSB", SslState::Byte9ChlngLenMsb),
        ("SSL_STATE__BYTE_10_CHLNG_LEN_LSB", SslState::Byte10ChlngLenLsb),
        ("SSL_STATE__SSL_FOUND", SslState::SslFound),
        ("SSL_STATE__SSL_NOT_FOUND", SslState::SslNotFound),
    ];
    assert_eq!(ported.len(), parsed.len());
    for ((gname, gd), (pname, pvariant)) in parsed.iter().zip(ported.iter()) {
        assert_eq!(gname, pname, "ground/port variant order");
        assert_eq!(
            *gd,
            *pvariant as u32,
            "{gname} discriminant vs ported {pname}"
        );
    }
}

#[test]
fn ssl_tracker_defaults_reparse() {
    // ground h :46-:50 — state = SSL_STATE__BYTE_0_LEN_MSB, the four
    // unsigned length fields = 0
    let t = SslTracker::default();
    assert_eq!(t.state, SslState::Byte0LenMsb);
    assert_eq!(t.total_len, 0);
    assert_eq!(t.ssnid_len, 0);
    assert_eq!(t.specs_len, 0);
    assert_eq!(t.chlng_len, 0);
}

#[test]
fn ssl_const_namespace_reparse() {
    // ground cc :30-:37 — namespace SSL_Const
    let cc = ground_text("ssl_curse.cc");
    let ns_start = cc.find("namespace SSL_Const").expect("namespace SSL_Const");
    let ns_end = cc[ns_start..].find('}').expect("namespace }");
    let body = &cc[ns_start..ns_start + ns_end];
    let pairs: &[(&str, u8)] = &[
        ("hdr_len", ssl_const::HDR_LEN),
        ("sslv2_msb_set", ssl_const::SSLV2_MSB_SET),
        ("client_hello", ssl_const::CLIENT_HELLO),
        ("sslv3_major_ver", ssl_const::SSLV3_MAJOR_VER),
        ("sslv3_max_minor_ver", ssl_const::SSLV3_MAX_MINOR_VER),
    ];
    for (gname, rust_val) in pairs {
        let needle = format!("uint8_t {gname} =");
        let line = body
            .lines()
            .find(|l| l.contains(&needle))
            .unwrap_or_else(|| panic!("SSL_Const::{gname} not found in ground cc"));
        let val = line
            .split('=')
            .nth(1)
            .expect("value")
            .split(';')
            .next()
            .expect(";")
            .trim();
        assert_eq!(
            parse_u32_lit(val) as u8,
            *rust_val,
            "SSL_Const::{gname}: ground {val} vs ported {rust_val}"
        );
    }
}

// ---------------------------------------------------------------------------
// ground TEST_CASE "sslv2 detect" (cc :204-:257) — verbatim drive
// ---------------------------------------------------------------------------

/// The ground test lambda (cc :209-:230), driven verbatim: feed the
/// fixture in chunks of `incr_by` bytes; while the chunk window stays
/// below the last detectable byte, each step must leave the state at the
/// chunk index and return false; the final chunk must return true and
/// park in SSL_FOUND; a subsequent one-byte call must keep returning
/// true (cc :228-:229).
fn detect_pass(tracker: &mut SslTracker, ch: &[u8], incr_by: usize) {
    let max_detect = SslState::Byte10ChlngLenLsb as usize; // cc :206 (= 10)
    let mut i = 0usize;
    while i <= max_detect {
        if (i + incr_by - 1) < max_detect {
            // cc :216-:217
            assert_eq!(
                tracker.state as u32,
                i as u32,
                "state == SSL_State({i}) before chunk at {i} (incr_by {incr_by})"
            );
            assert!(
                !ssl_v2_curse(&ch[i..i + incr_by], tracker),
                "chunk at {i} (incr_by {incr_by}) must return false"
            );
        } else {
            // cc :221-:222
            assert!(
                ssl_v2_curse(&ch[i..i + incr_by], tracker),
                "final chunk at {i} (incr_by {incr_by}) must return true"
            );
            assert_eq!(tracker.state, SslState::SslFound, "state must be SSL_FOUND");
        }
        i += incr_by; // cc :225
    }
    // cc :228-:229 — subsequent checks must return found
    assert!(
        ssl_v2_curse(&ch[max_detect + 1..max_detect + 2], tracker),
        "subsequent one-byte check must return true"
    );
    assert_eq!(tracker.state, SslState::SslFound, "state must stay SSL_FOUND");
}

#[test]
fn ground_testcase_sslv2_detect() {
    let cc = ground_text("ssl_curse.cc");
    // fixtures mechanically re-parsed from the ground (cc :183-:191, :194-:202)
    let ch_v2 = parse_u8_array(&cc, "static const uint8_t ssl_v2_ch[]");
    let ch_v2_v3 = parse_u8_array(&cc, "static const uint8_t ssl_v2_v3_ch[]");
    let max_detect = SslState::Byte10ChlngLenLsb as usize;
    assert!(ch_v2.len() > max_detect + 1, "ssl_v2_ch must span the detect window");
    assert!(
        ch_v2_v3.len() > max_detect + 1,
        "ssl_v2_v3_ch must span the detect window"
    );

    // Catch2 SECTIONs (cc :233-:256): each section re-runs the test case
    // with a fresh value-initialized tracker, so the port mirrors that
    // with a fresh SslTracker per section.
    // sslv2 with ssl version 2 (cc :232-:243)
    for incr_by in 1..=11 {
        let mut tracker = SslTracker::default();
        detect_pass(&mut tracker, &ch_v2, incr_by);
    }
    // sslv2 with tls version 1.0 (cc :245-:256)
    for incr_by in 1..=11 {
        let mut tracker = SslTracker::default();
        detect_pass(&mut tracker, &ch_v2_v3, incr_by);
    }
}

// ---------------------------------------------------------------------------
// ground TEST_CASE "sslv2 not found" (cc :259-:297) — verbatim drive
// ---------------------------------------------------------------------------

/// The ground test lambda (cc :264-:287), driven verbatim: corrupt one
/// byte of the good fixture, feed byte-by-byte; before the corrupted
/// byte the state must equal the byte index and each call false; at the
/// corrupted byte the call must be false and park in SSL_NOT_FOUND;
/// subsequent one-byte calls must keep returning false (cc :285-:286).
fn not_found_pass(tracker: &mut SslTracker, ch: &[u8], bad: &[u8], fail_at_byte: usize) {
    let max_detect = SslState::Byte10ChlngLenLsb as usize; // cc :261 (= 10)
    let mut ch_data = ch.to_vec(); // cc :266-:267
    ch_data[fail_at_byte] = bad[fail_at_byte]; // cc :269

    for i in 0..=fail_at_byte {
        if i < fail_at_byte {
            // cc :275-:276
            assert_eq!(
                tracker.state as u32,
                i as u32,
                "state == SSL_State({i}) before byte {i} (fail_at {fail_at_byte})"
            );
            assert!(
                !ssl_v2_curse(&ch_data[i..i + 1], tracker),
                "byte {i} before corruption point must return false"
            );
        } else {
            // cc :280-:281
            assert!(
                !ssl_v2_curse(&ch_data[i..i + 1], tracker),
                "corrupted byte {i} must return false"
            );
            assert_eq!(
                tracker.state,
                SslState::SslNotFound,
                "state must be SSL_NOT_FOUND at corrupted byte {i}"
            );
        }
    }
    // cc :285-:286 — subsequent checks must return ssl not found
    assert!(
        !ssl_v2_curse(&ch_data[max_detect + 1..max_detect + 2], tracker),
        "subsequent one-byte check must return false"
    );
    assert_eq!(
        tracker.state,
        SslState::SslNotFound,
        "state must stay SSL_NOT_FOUND"
    );
}

#[test]
fn ground_testcase_sslv2_not_found() {
    let cc = ground_text("ssl_curse.cc");
    let ch_v2 = parse_u8_array(&cc, "static const uint8_t ssl_v2_ch[]");
    let bad_data = parse_u8_array(&cc, "uint8_t bad_data[]"); // cc :263
    assert_eq!(bad_data.len(), 11, "bad_data size (cc :263)");

    // Catch2 SECTIONs (cc :289-:296): note the ground skips bytes 5, 7, 9
    let fail_bytes = [0usize, 1, 2, 3, 4, 6, 8, 10];
    for &fail_at_byte in &fail_bytes {
        let mut tracker = SslTracker::default();
        not_found_pass(&mut tracker, &ch_v2, &bad_data, fail_at_byte);
    }
}

// ---------------------------------------------------------------------------
// TWIN PIN LAW — production landing identity (pinned LAST)
// ---------------------------------------------------------------------------

/// Pin the production file's landing identity (size + md5). Any later edit to
/// src/service_inspectors/wizard/ssl_curse.rs invalidates this pin and requires re-measure + re-pin + re-run.
#[test]
fn landing_identity() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/service_inspectors/wizard/ssl_curse.rs");
    let bytes = fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    assert_eq!(
        bytes.len(),
        8210,
        "src/service_inspectors/wizard/ssl_curse.rs byte count drifted — re-measure and re-pin"
    );
    assert_eq!(
        md5_hex(&bytes),
        "22c7f563cb0dd4019207c6933520a9b2",
        "src/service_inspectors/wizard/ssl_curse.rs md5 drifted — re-measure and re-pin"
    );
}
