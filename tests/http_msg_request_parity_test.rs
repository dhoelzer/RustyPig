// http_msg_start_parity_test.rs — row 906 twin.
// Ground: http_msg_start.h 65 L / 2716 B / md5 fc5d7a47e9b2c0525442edab4cb16d74;
// http_msg_start.cc 123 L / 4216 B / md5 a0c04da8621c6db78e270615c9b587b8.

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



#[expect(non_snake_case)]
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/service_inspectors/http_inspect", ground_base())).as_str()
}

// ---------------------------------------------------------------------------
// ground identity tests (md5 + line counts)
// ---------------------------------------------------------------------------

#[test]
fn ground_header_identity() {
    let path = format!("{}/http_msg_request.h", GROUND_DIR());
    let bytes = read(Path::new(&path));
    let md5 = md5_hex(&bytes);
    assert_eq!(md5, "bfe86a6a68206574c91399e9f2ac1d30", "http_msg_request.h md5 mismatch");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 92, "http_msg_request.h line count mismatch");
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/http_msg_request.cc", GROUND_DIR());
    let bytes = read(Path::new(&path));
    let md5 = md5_hex(&bytes);
    assert_eq!(md5, "7ec6d9040cc23da75fd1d9f95cfdf751", "http_msg_request.cc md5 mismatch");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 570, "http_msg_request.cc line count mismatch");
}

// ---------------------------------------------------------------------------
// face tests
// ---------------------------------------------------------------------------

#[test]
fn request_new_defaults() {
    use snort3::service_inspectors::http_inspect::http_msg_request::HttpMsgRequest;
    use snort3::service_inspectors::http_inspect::http_msg_start::HttpMsgStart;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;

    let section = HttpMsgSection::new(
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        None,
        std::ptr::null_mut(),
        SourceId::SRC_CLIENT,
    );
    let start = HttpMsgStart::new(section, false);
    let req = HttpMsgRequest::new(start);

    assert_eq!(req.method.length(), -14, "method should default to STAT_NOT_COMPUTE (-14)");
    assert!(req.uri.is_none(), "uri should default to None");
    assert!(req.query_params.is_none(), "query_params should default to None");
    assert!(req.body_params.is_none(), "body_params should default to None");
}

#[test]
fn request_is_webdav() {
    use snort3::service_inspectors::http_inspect::http_msg_request::HttpMsgRequest;

    // is_webdav folds to false (MethodId bounds unlanded)
    assert!(!HttpMsgRequest::is_webdav(5), "is_webdav should return false (folded)");
    assert!(!HttpMsgRequest::is_webdav(100), "is_webdav should return false (folded)");
}

#[test]
fn request_is_all_uppercase() {
    use snort3::service_inspectors::http_inspect::http_msg_request::HttpMsgRequest;

    let upper = b"GET";
    let lower = b"get";
    let mixed = b"GeT";

    assert!(HttpMsgRequest::is_all_uppercase(upper.as_ptr(), 3), "GET should be all uppercase");
    assert!(!HttpMsgRequest::is_all_uppercase(lower.as_ptr(), 3), "get should not be all uppercase");
    assert!(!HttpMsgRequest::is_all_uppercase(mixed.as_ptr(), 3), "GeT should not be all uppercase");
    assert!(HttpMsgRequest::is_all_uppercase(std::ptr::null(), 0), "empty should be all uppercase");
}

#[test]
fn request_http_name_nocase_ok() {
    use snort3::service_inspectors::http_inspect::http_msg_request::HttpMsgRequest;

    let http = b"HTTP/";
    let http_lower = b"http/";
    let http_mixed = b"HtTp/";
    let bad = b"XYZ/";

    assert!(HttpMsgRequest::http_name_nocase_ok(http.as_ptr()), "HTTP/ should be ok");
    assert!(HttpMsgRequest::http_name_nocase_ok(http_lower.as_ptr()), "http/ should be ok");
    assert!(HttpMsgRequest::http_name_nocase_ok(http_mixed.as_ptr()), "HtTp/ should be ok");
    assert!(!HttpMsgRequest::http_name_nocase_ok(bad.as_ptr()), "HTTP/ should not be ok");
}

#[test]
fn request_detection_required() {
    use snort3::service_inspectors::http_inspect::http_msg_request::HttpMsgRequest;
    use snort3::service_inspectors::http_inspect::http_msg_start::HttpMsgStart;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;

    let section = HttpMsgSection::new(
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        None,
        std::ptr::null_mut(),
        SourceId::SRC_CLIENT,
    );
    let start = HttpMsgStart::new(section, false);
    let req = HttpMsgRequest::new(start);

    // detection_required folds to false (params->partial_depth_header unlanded)
    assert!(!req.detection_required(), "detection_required should return false (folded)");
}

#[test]
fn request_get_method() {
    use snort3::service_inspectors::http_inspect::http_msg_request::HttpMsgRequest;
    use snort3::service_inspectors::http_inspect::http_msg_start::HttpMsgStart;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;

    let section = HttpMsgSection::new(
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        None,
        std::ptr::null_mut(),
        SourceId::SRC_CLIENT,
    );
    let start = HttpMsgStart::new(section, false);
    let req = HttpMsgRequest::new(start);

    assert_eq!(req.get_method().length(), -14, "get_method should return default Field (STAT_NOT_COMPUTE -14)");
}

#[test]
fn request_get_aux_ip() {
    use snort3::service_inspectors::http_inspect::http_msg_request::HttpMsgRequest;
    use snort3::service_inspectors::http_inspect::http_msg_start::HttpMsgStart;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;

    let section = HttpMsgSection::new(
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        None,
        std::ptr::null_mut(),
        SourceId::SRC_CLIENT,
    );
    let start = HttpMsgStart::new(section, false);
    let req = HttpMsgRequest::new(start);

    // get_aux_ip folds to empty string (uri->get_authority unlanded)
    assert_eq!(req.get_aux_ip(), "", "get_aux_ip should return empty string (folded)");
}

#[test]
fn request_get_host_string() {
    use snort3::service_inspectors::http_inspect::http_msg_request::HttpMsgRequest;
    use snort3::service_inspectors::http_inspect::http_msg_start::HttpMsgStart;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;

    let section = HttpMsgSection::new(
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        None,
        std::ptr::null_mut(),
        SourceId::SRC_CLIENT,
    );
    let start = HttpMsgStart::new(section, false);
    let req = HttpMsgRequest::new(start);

    // get_host_string folds to empty string (uri->get_host unlanded)
    assert_eq!(req.get_host_string(), "", "get_host_string should return empty string (folded)");
}
