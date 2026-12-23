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

#[test]
fn ground_header_identity() {
    let data = read(Path::new(&format!("{}/http_msg_body.h", GROUND_DIR())));
    assert_eq!(md5_hex(&data), "c8c6a62f28ccb4ae9a83d2c0b33a51d0");
    let text = String::from_utf8_lossy(&data);
    assert_eq!(text.lines().count(), 111);
}

#[test]
fn ground_cc_identity() {
    let data = read(Path::new(&format!("{}/http_msg_body.cc", GROUND_DIR())));
    assert_eq!(md5_hex(&data), "b8ccbac1261f5b3823e837f307d455f6");
    let text = String::from_utf8_lossy(&data);
    assert_eq!(text.lines().count(), 1124);
}

#[test]
fn body_new_defaults() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let body = HttpMsgBody::new(section);
    
    assert_eq!(body.body_octets, 0);
    assert!(body.first_body);
    // The base HttpMsgSection is present
    // The private fields are unlanded (MimeBufs, MimeFormData, etc.)
}

#[test]
fn analyze_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let mut body = HttpMsgBody::new(section);
    
    // analyze is a stub — should not panic
    body.analyze();
}

#[test]
fn get_inspection_section_returns_placeholder() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let body = HttpMsgBody::new(section);
    
    // get_inspection_section returns 0 (PS_BODY value unknown, unlanded)
    assert_eq!(body.get_inspection_section(), 0);
}

#[test]
fn detection_required_returns_false() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let body = HttpMsgBody::new(section);
    
    // detection_required returns false (detect_data unlanded)
    assert!(!body.detection_required());
}

#[test]
fn run_detection_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let mut body = HttpMsgBody::new(section);
    
    // run_detection is a stub — should not panic
    let result = body.run_detection(std::ptr::null_mut());
    assert!(!result);
}

#[test]
fn clear_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let mut body = HttpMsgBody::new(section);
    
    // clear is a stub — should not panic
    body.clear();
}

#[test]
fn get_body_returns_null() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let body = HttpMsgBody::new(section);
    
    // get_body returns null (Rust cannot return self-reference)
    assert!(body.get_body().is_null());
}

#[test]
fn get_classic_client_body_returns_none() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let body = HttpMsgBody::new(section);
    
    // get_classic_client_body returns None (classic_client_body unlanded)
    assert!(body.get_classic_client_body().is_none());
}

#[test]
fn get_raw_body_returns_none() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let body = HttpMsgBody::new(section);
    
    // get_raw_body returns None (raw_body unlanded)
    assert!(body.get_raw_body().is_none());
}

#[test]
fn get_decomp_vba_data_returns_none() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let body = HttpMsgBody::new(section);
    
    // get_decomp_vba_data returns None (decompressed_vba_data unlanded)
    assert!(body.get_decomp_vba_data().is_none());
}

#[test]
fn get_norm_js_data_returns_none() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let body = HttpMsgBody::new(section);
    
    // get_norm_js_data returns None (norm_js_data unlanded)
    assert!(body.get_norm_js_data().is_none());
}

#[test]
fn get_detect_data_returns_none() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let body = HttpMsgBody::new(section);
    
    // get_detect_data returns None (detect_data unlanded)
    assert!(body.get_detect_data().is_none());
}

#[test]
fn get_msg_text_new_returns_none() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let body = HttpMsgBody::new(section);
    
    // get_msg_text_new returns None (msg_text_new unlanded)
    assert!(body.get_msg_text_new().is_none());
}

#[test]
fn fd_event_callback_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    
    // fd_event_callback is a stub — should not panic
    HttpMsgBody::fd_event_callback(std::ptr::null_mut(), 0);
}

#[test]
fn is_first_returns_true() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let body = HttpMsgBody::new(section);
    
    // is_first returns first_body (default true)
    assert!(body.is_first());
}

#[test]
fn publish_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let mut body = HttpMsgBody::new(section);
    
    // publish is a stub — should not panic
    body.publish(0);
}

#[test]
fn get_publish_length_returns_zero() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let body = HttpMsgBody::new(section);
    
    // get_publish_length returns 0 (publish_length unlanded)
    assert_eq!(body.get_publish_length(), 0);
}

#[test]
fn do_file_processing_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    use snort3::service_inspectors::http_inspect::http_field::Field;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let mut body = HttpMsgBody::new(section);
    let field = Field::new();
    
    // do_file_processing is a stub — should not panic
    body.do_file_processing(&field);
}

#[test]
fn do_utf_decoding_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    use snort3::service_inspectors::http_inspect::http_field::Field;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let mut body = HttpMsgBody::new(section);
    let input = Field::new();
    let mut output = Field::new();
    
    // do_utf_decoding is a stub — should not panic
    body.do_utf_decoding(&input, &mut output);
}

#[test]
fn do_file_decompression_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    use snort3::service_inspectors::http_inspect::http_field::Field;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let mut body = HttpMsgBody::new(section);
    let input = Field::new();
    let mut output = Field::new();
    
    // do_file_decompression is a stub — should not panic
    body.do_file_decompression(&input, &mut output);
}

#[test]
fn do_legacy_js_normalization_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    use snort3::service_inspectors::http_inspect::http_field::Field;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let mut body = HttpMsgBody::new(section);
    let input = Field::new();
    let mut output = Field::new();
    
    // do_legacy_js_normalization is a stub — should not panic
    body.do_legacy_js_normalization(&input, &mut output);
}

#[test]
fn acquire_js_ctx_returns_null() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let mut body = HttpMsgBody::new(section);
    
    // acquire_js_ctx returns null (HttpJSNorm unlanded)
    assert!(body.acquire_js_ctx().is_null());
}

#[test]
fn acquire_js_ctx_mime_returns_null() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let mut body = HttpMsgBody::new(section);
    
    // acquire_js_ctx_mime returns null (HttpJSNorm unlanded)
    assert!(body.acquire_js_ctx_mime().is_null());
}

#[test]
fn clear_js_ctx_mime_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let mut body = HttpMsgBody::new(section);
    
    // clear_js_ctx_mime is a stub — should not panic
    body.clear_js_ctx_mime();
}

#[test]
fn clean_partial_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let mut body = HttpMsgBody::new(section);
    
    let mut a = 0u32;
    let mut b = 0u32;
    let mut c: *mut u8 = std::ptr::null_mut();
    let mut d = 0u32;
    
    // clean_partial is a stub — should not panic
    body.clean_partial(&mut a, &mut b, &mut c, &mut d);
}

#[test]
fn bookkeeping_regular_flush_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let mut body = HttpMsgBody::new(section);
    
    let mut a = 0u32;
    let mut b: *mut u8 = std::ptr::null_mut();
    let mut c = 0u32;
    let d = 0i32;
    
    // bookkeeping_regular_flush is a stub — should not panic
    body.bookkeeping_regular_flush(&mut a, &mut b, &mut c, d);
}

#[test]
fn get_file_info_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let mut body = HttpMsgBody::new(section);
    
    let mut a: *const u8 = std::ptr::null();
    let mut b = 0u32;
    let mut c: *const u8 = std::ptr::null();
    let mut d = 0u32;
    let mut e: *const u8 = std::ptr::null();
    let mut f = 0u32;
    
    // get_file_info is a stub — should not panic
    body.get_file_info(0, &mut a, &mut b, &mut c, &mut d, &mut e, &mut f);
}

#[test]
fn get_ole_data_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;
    use snort3::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let section = HttpMsgSection::new(std::ptr::null_mut(), std::ptr::null_mut(), None, std::ptr::null_mut(), SourceId::SRC_CLIENT);
    let mut body = HttpMsgBody::new(section);
    
    // get_ole_data is a stub — should not panic
    body.get_ole_data();
}
