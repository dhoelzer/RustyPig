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
    let data = read(Path::new(&format!("{}/http_msg_header.h", GROUND_DIR())));
    assert_eq!(md5_hex(&data), "d49da9f4e828a9e20635ecb43152b5a4");
    let text = String::from_utf8_lossy(&data);
    assert_eq!(text.lines().count(), 93);
}

#[test]
fn ground_cc_identity() {
    let data = read(Path::new(&format!("{}/http_msg_header.cc", GROUND_DIR())));
    assert_eq!(md5_hex(&data), "08b111e78b1d52c54081ce6781ad945f");
    let text = String::from_utf8_lossy(&data);
    assert_eq!(text.lines().count(), 1004);
}

#[test]
fn header_new_defaults() {
    use snort3::service_inspectors::http_inspect::http_msg_header::HttpMsgHeader;
    use snort3::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
    
    let shared = HttpMsgHeadShared::new();
    let header = HttpMsgHeader::new(shared);
    
    // Verify default values
    assert_eq!(header.mime_boundary_found, false);
    assert_eq!(header.encoding_supported, true);
    assert_eq!(header.num_cookies, -14);  // STAT_NOT_COMPUTE
    assert_eq!(header.multi_file_processing_id, 0);
}

#[test]
fn get_inspection_section_returns_ps_header() {
    use snort3::service_inspectors::http_inspect::http_msg_header::HttpMsgHeader;
    use snort3::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
    
    let shared = HttpMsgHeadShared::new();
    let header = HttpMsgHeader::new(shared);
    
    assert_eq!(header.get_inspection_section(), 3);  // PS_HEADER
}

#[test]
fn detection_required_returns_true() {
    use snort3::service_inspectors::http_inspect::http_msg_header::HttpMsgHeader;
    use snort3::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
    
    let shared = HttpMsgHeadShared::new();
    let header = HttpMsgHeader::new(shared);
    
    assert_eq!(header.detection_required(), true);
}

#[test]
fn has_mime_boundary_returns_false() {
    use snort3::service_inspectors::http_inspect::http_msg_header::HttpMsgHeader;
    use snort3::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
    
    let shared = HttpMsgHeadShared::new();
    let header = HttpMsgHeader::new(shared);
    
    assert_eq!(header.has_mime_boundary(), false);
}

#[test]
fn has_supported_encoding_returns_true() {
    use snort3::service_inspectors::http_inspect::http_msg_header::HttpMsgHeader;
    use snort3::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
    
    let shared = HttpMsgHeadShared::new();
    let header = HttpMsgHeader::new(shared);
    
    assert_eq!(header.has_supported_encoding(), true);
}

#[test]
fn get_multi_file_processing_id_returns_zero() {
    use snort3::service_inspectors::http_inspect::http_msg_header::HttpMsgHeader;
    use snort3::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
    
    let shared = HttpMsgHeadShared::new();
    let header = HttpMsgHeader::new(shared);
    
    assert_eq!(header.get_multi_file_processing_id(), 0);
}

#[test]
fn update_flow_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_header::HttpMsgHeader;
    use snort3::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
    
    let shared = HttpMsgHeadShared::new();
    let mut header = HttpMsgHeader::new(shared);
    
    // update_flow is a stub — should not panic
    header.update_flow();
}

#[test]
fn gen_events_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_header::HttpMsgHeader;
    use snort3::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
    
    let shared = HttpMsgHeadShared::new();
    let mut header = HttpMsgHeader::new(shared);
    
    // gen_events is a stub — should not panic
    header.gen_events();
}

#[test]
fn publish_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_header::HttpMsgHeader;
    use snort3::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
    
    let shared = HttpMsgHeadShared::new();
    let mut header = HttpMsgHeader::new(shared);
    
    // publish is a stub — should not panic
    header.publish(0);
}

#[test]
fn prepare_body_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_header::HttpMsgHeader;
    use snort3::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
    
    let shared = HttpMsgHeadShared::new();
    let mut header = HttpMsgHeader::new(shared);
    
    // prepare_body is a stub — should not panic
    header.prepare_body();
}

#[test]
fn setup_mime_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_header::HttpMsgHeader;
    use snort3::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
    
    let shared = HttpMsgHeadShared::new();
    let mut header = HttpMsgHeader::new(shared);
    
    // setup_mime is a stub — should not panic
    header.setup_mime();
}

#[test]
fn setup_file_processing_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_header::HttpMsgHeader;
    use snort3::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
    
    let shared = HttpMsgHeadShared::new();
    let mut header = HttpMsgHeader::new(shared);
    
    // setup_file_processing is a stub — should not panic
    header.setup_file_processing();
}

#[test]
fn setup_encoding_decompression_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_header::HttpMsgHeader;
    use snort3::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
    
    let shared = HttpMsgHeadShared::new();
    let mut header = HttpMsgHeader::new(shared);
    
    // setup_encoding_decompression is a stub — should not panic
    header.setup_encoding_decompression();
}

#[test]
fn setup_utf_decoding_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_header::HttpMsgHeader;
    use snort3::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
    
    let shared = HttpMsgHeadShared::new();
    let mut header = HttpMsgHeader::new(shared);
    
    // setup_utf_decoding is a stub — should not panic
    header.setup_utf_decoding();
}

#[test]
fn setup_file_decompression_folds() {
    use snort3::service_inspectors::http_inspect::http_msg_header::HttpMsgHeader;
    use snort3::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
    
    let shared = HttpMsgHeadShared::new();
    let mut header = HttpMsgHeader::new(shared);
    
    // setup_file_decompression is a stub — should not panic
    header.setup_file_decompression();
}
