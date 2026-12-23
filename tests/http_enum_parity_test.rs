// tests/http_enum_parity_test.rs — row 893.
//
// The ground has NO dedicated test for
// `service_inspectors/http_inspect/http_enum.h` (547 L).
// This twin pins the ground-header identity (md5 + line counts) and
// the landed faces: the namespace constants, the enum ordinals
// (HttpRuleOpt, PegCount, VersionId, MethodId, HeaderId, Infraction,
// EventSid), version_id_to_str, and the two reason-code enums.
//
// House twin pattern: the house MD5 block is spliced verbatim from
// tests/ssl_flow_data_parity_test.rs (the house-md5 law).

// tests/http_buffer_info_parity_test.rs — row 88.
//
// The ground has NO dedicated test for
// `service_inspectors/http_inspect/http_buffer_info.cc` (34 L) or
// `service_inspectors/http_inspect/http_buffer_info.h` (79 L).
// This twin pins the ground-pair identity (md5 + line counts) and
// the landed faces: hash(), operator==, is_request().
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


const H_REL: &str = "service_inspectors/http_inspect/http_enum.h";

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[test]
fn ground_header_identity() {
    let h = ground(H_REL);
    assert_eq!(h.len(), 22513, "h byte count");
    assert_eq!(h.iter().filter(|&&b| b == b'\n').count(), 547, "h line count");
    assert!(h.ends_with(b"\n"), "h trailing newline");
    assert_eq!(md5_hex(&h), "02e53503fd563c6c32797ef8570261a7", "h md5");
}

#[test]
fn namespace_constant_faces() {
    use snort3::service_inspectors::http_inspect::http_enum::*;
    assert_eq!(MAX_OCTETS, 63780);
    assert_eq!(GZIP_BLOCK_SIZE, 2048);
    assert_eq!(MAX_SECTION_STRETCH, 1460);
    assert_eq!(BODY_PUBLISH_DEPTH, 2000);
    assert_eq!(HTTP_GID, 119);
    assert_eq!(GZIP_WINDOW_BITS, 31);
    assert_eq!(GZIP_HEADER_FLAG_OFFSET, 3);
    assert_eq!(GZIP_FLAG_FEXTRA, 0x4);
    assert_eq!(GZIP_RESERVED_FLAGS, 0xE0);
    assert_eq!(DEFLATE_WINDOW_BITS, 15);
    assert_eq!(MAX_FIELD_NAME_LENGTH, 100);
    assert_eq!(MAX_XFF_HEADERS, 8);
    assert_eq!(MAX_CUSTOM_HEADERS, 8);
    assert_eq!(FORM_REQUEST, 0x1);
}

#[test]
fn http_rule_opt_faces() {
    use snort3::service_inspectors::http_inspect::http_enum::HttpRuleOpt;
    assert_eq!(HttpRuleOpt::HTTP_BUFFER_CLIENT_BODY as i32, 2);
    assert_eq!(HttpRuleOpt::BUFFER_VBA_DATA as i32, 21);
    assert_eq!(HttpRuleOpt::DETAIL_119_306 as i32, 39);
    assert_eq!(HttpRuleOpt::HTTP_RANGE_MAX_TRAILER_LINE as i32, 47);
    assert_eq!(HttpRuleOpt::HTTP__MAX_RULE_OPTION as i32, 48);
    // the C sentinel aliases ride pub consts (E0081 duplicate-discriminant law)
    use snort3::service_inspectors::http_inspect::http_enum::{HTTP__BUFFER_MAX, HTTP__TMP_BUFFER_MAX};
    assert_eq!(HTTP__BUFFER_MAX as i32, 21);
    assert_eq!(HTTP__TMP_BUFFER_MAX as i32, 39);
}

#[test]
fn peg_count_faces() {
    use snort3::service_inspectors::http_inspect::http_enum::PegCount;
    assert_eq!(PegCount::PEG_FLOW as i32, 0);
    assert_eq!(PegCount::PEG_SCAN as i32, 1);
    assert_eq!(PegCount::PEG_COMPRESSED_UNKNOWN as i32, 44);
    assert_eq!(PegCount::PEG_COUNT_MAX as i32, 55);
}

#[test]
fn version_id_faces() {
    use snort3::service_inspectors::http_inspect::http_enum::{VersionId, version_id_to_str};
    assert_eq!(VersionId::VERS__PROBLEMATIC as i32, -12);
    assert_eq!(VersionId::VERS__NOT_PRESENT as i32, -11);
    assert_eq!(VersionId::VERS_1_0 as i32, 2);
    assert_eq!(VersionId::VERS_0_9 as i32, 6);
    // the C sentinel aliases ride pub consts
    use snort3::service_inspectors::http_inspect::http_enum::{VERS__MIN, VERS__MAX};
    assert_eq!(VERS__MIN as i32, -12);
    assert_eq!(VERS__MAX as i32, 6);
    // version_id_to_str faces
    assert_eq!(version_id_to_str(VersionId::VERS_1_0), Some("1.0"));
    assert_eq!(version_id_to_str(VersionId::VERS_1_1), Some("1.1"));
    assert_eq!(version_id_to_str(VersionId::VERS_2_0), Some("2.0"));
    assert_eq!(version_id_to_str(VersionId::VERS_3_0), Some("3.0"));
    assert_eq!(version_id_to_str(VersionId::VERS_0_9), Some("0.9"));
    assert_eq!(version_id_to_str(VersionId::VERS__OTHER), None);
    assert_eq!(version_id_to_str(VersionId::VERS__NOT_PRESENT), None);
}

#[test]
fn method_id_faces() {
    use snort3::service_inspectors::http_inspect::http_enum::MethodId;
    assert_eq!(MethodId::METH__NO_SOURCE as i32, -16);
    assert_eq!(MethodId::METH__OTHER as i32, 1);
    assert_eq!(MethodId::METH_GET as i32, 3);
    assert_eq!(MethodId::METH_PATCH as i32, 23);
    assert_eq!(MethodId::METH__WEBDAV_LOW as i32, 1000);
    assert_eq!(MethodId::METH_PROPFIND as i32, 1001);
    assert_eq!(MethodId::METH__WEBDAV_HIGH as i32, 1019);
}

#[test]
fn header_id_faces() {
    use snort3::service_inspectors::http_inspect::http_enum::HeaderId;
    assert_eq!(HeaderId::HEAD__OTHER as i32, 1);
    assert_eq!(HeaderId::HEAD_HOST as i32, 20);
    assert_eq!(HeaderId::HEAD_CONTENT_TYPE as i32, 48);
    assert_eq!(HeaderId::HEAD__MAX_VALUE as i32, 67);
}

#[test]
fn infraction_faces() {
    use snort3::service_inspectors::http_inspect::http_enum::Infraction;
    assert_eq!(Infraction::INF__NONE as i32, -1);
    assert_eq!(Infraction::INF_BARE_BYTE as i32, 0);
    assert_eq!(Infraction::INF_GZIP_FAILURE as i32, 55);
    // ordinal 54 (INF_GZIP_OVERRUN) is RETIRED — no Rust face, no reuse
    assert_eq!(Infraction::INF_GZIP_RESERVED_FLAGS as i32, 139);
    assert_eq!(Infraction::INF_METHOD_NOT_PRESENT as i32, 148);
    assert_eq!(Infraction::INF__MAX_VALUE as i32, 149);
}

#[test]
fn event_sid_faces() {
    use snort3::service_inspectors::http_inspect::http_enum::EventSid;
    assert_eq!(EventSid::EVENT__NONE as i32, -1);
    assert_eq!(EventSid::EVENT_ASCII as i32, 1);
    // ordinal 5 (EVENT_BASE_36) is RETIRED — no Rust face, no reuse
    assert_eq!(EventSid::EVENT_UTF_8 as i32, 6);
    assert_eq!(EventSid::EVENT_GZIP_RESERVED_FLAGS as i32, 288);
    assert_eq!(EventSid::EVENT_CONTENT_TYPE_NOT_ALLOWED as i32, 306);
    assert_eq!(EventSid::EVENT__MAX_VALUE as i32, 307);
}

#[test]
fn reason_code_faces() {
    use snort3::service_inspectors::http_inspect::http_enum::{
        RequestLineInvalidReasonCode, Detail301ReasonCode,
    };
    assert_eq!(RequestLineInvalidReasonCode::NONE as u8, 0);
    assert_eq!(RequestLineInvalidReasonCode::VERSION_NOT_UPPERCASE as u8, 14);
    assert_eq!(Detail301ReasonCode::DETAIL_301_NONE as u8, 0);
    assert_eq!(Detail301ReasonCode::DETAIL_301_NEGATIVE_CL as u8, 3);
}

#[test]
fn scan_and_chunk_state_faces() {
    use snort3::service_inspectors::http_inspect::http_enum::{
        ScanResult, PartialFlushType, ChunkState, GzipVerificationState,
    };
    assert_eq!(ScanResult::SCAN_NOT_FOUND as i32, 0);
    assert_eq!(ScanResult::SCAN_ABORT as i32, 8);
    assert_eq!(PartialFlushType::PF_NONE as u8, 0);
    assert_eq!(PartialFlushType::PF_PUBLISH as u8, 2);
    assert_eq!(ChunkState::CHUNK_NEWLINES as i32, 0);
    assert_eq!(ChunkState::CHUNK_BAD as i32, 10);
    assert_eq!(GzipVerificationState::GZIP_TBD as i32, 0);
    assert_eq!(GzipVerificationState::GZIP_FLAGS_PROCESSED as i32, 3);
}
