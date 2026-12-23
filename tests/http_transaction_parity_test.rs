// http_transaction_parity_test.rs — row 904 twin.
// Ground: http_transaction.h 211 L / 7786 B / md5 a700e09c7dc7f0bf245167a9853e32e1 @ fe29cbe7403a;
// http_transaction.cc 485 L / 19110 B / md5 06473d74536215f25a047ce6c14f945b @ fe29cbe7403a.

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
    let data = read(Path::new(&format!("{}/http_transaction.h", GROUND_DIR())));
    assert_eq!(md5_hex(&data), "a700e09c7dc7f0bf245167a9853e32e1");
    let text = String::from_utf8_lossy(&data);
    assert_eq!(text.lines().count(), 211);
}

#[test]
fn ground_cc_identity() {
    let data = read(Path::new(&format!("{}/http_transaction.cc", GROUND_DIR())));
    assert_eq!(md5_hex(&data), "06473d74536215f25a047ce6c14f945b");
    let text = String::from_utf8_lossy(&data);
    assert_eq!(text.lines().count(), 485);
}

#[test]
fn transaction_flag_constants() {
    use snort3::service_inspectors::http_inspect::http_transaction::TransactionFlag;
    assert_eq!(TransactionFlag::TF_RESPONSE_SEEN as u16, 1);
    assert_eq!(TransactionFlag::TF_ONE_HUNDRED_RESPONSE as u16, 2);
    assert_eq!(TransactionFlag::TF_SECOND_RESPONSE_EXPECTED as u16, 4);
    assert_eq!(TransactionFlag::TF_SHARED_OWNERSHIP as u16, 8);
    assert_eq!(TransactionFlag::TF_PUBLISH_ON_SSE_EVENT_BOUNDARY as u16, 16);
    assert_eq!(TransactionFlag::TF_PUBLISH_BODY_CLIENT as u16, 32);
    assert_eq!(TransactionFlag::TF_PUBLISH_BODY_SERVER as u16, 64);
}

#[test]
fn max_attachment_size_constant() {
    use snort3::service_inspectors::http_inspect::http_transaction::MAX_ATTACHMENT_SIZE;
    assert_eq!(MAX_ATTACHMENT_SIZE, 4096);
}

#[test]
fn small_things_constant() {
    use snort3::service_inspectors::http_inspect::http_transaction::SMALL_THINGS;
    assert_eq!(SMALL_THINGS, 400);
}

#[test]
fn get_publish_body_flag() {
    use snort3::service_inspectors::http_inspect::http_transaction::{
        get_publish_body_flag, TransactionFlag,
    };
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    assert_eq!(get_publish_body_flag(SourceId::SRC_CLIENT), TransactionFlag::TF_PUBLISH_BODY_CLIENT);
    assert_eq!(get_publish_body_flag(SourceId::SRC_SERVER), TransactionFlag::TF_PUBLISH_BODY_SERVER);
}

#[test]
fn to_mask_and_flag_operations() {
    use snort3::service_inspectors::http_inspect::http_transaction::{
        to_mask, HttpTransaction, TransactionFlag,
    };
    
    assert_eq!(to_mask(TransactionFlag::TF_RESPONSE_SEEN), 1);
    assert_eq!(to_mask(TransactionFlag::TF_PUBLISH_BODY_SERVER), 64);
    
    let mut txn = HttpTransaction::new(std::ptr::null_mut(), std::ptr::null_mut());
    assert!(!txn.has_flag(TransactionFlag::TF_RESPONSE_SEEN));
    
    txn.set_flag(TransactionFlag::TF_RESPONSE_SEEN);
    assert!(txn.has_flag(TransactionFlag::TF_RESPONSE_SEEN));
    
    txn.clear_flag(TransactionFlag::TF_RESPONSE_SEEN);
    assert!(!txn.has_flag(TransactionFlag::TF_RESPONSE_SEEN));
}

#[test]
fn transaction_new_defaults() {
    use snort3::service_inspectors::http_inspect::http_transaction::HttpTransaction;
    
    let dummy_flow = std::ptr::null_mut::<std::os::raw::c_void>();
    let txn = HttpTransaction::new(dummy_flow, dummy_flow);
    
    assert!(txn.next.is_none());
    assert_eq!(txn.active_sections, 0);
    assert!(txn.request.is_none());
    assert!(txn.status.is_none());
    assert!(txn.header[0].is_none());
    assert!(txn.header[1].is_none());
    assert!(txn.trailer[0].is_none());
    assert!(txn.trailer[1].is_none());
    assert!(txn.body_list.is_none());
    assert!(txn.archive_status_list.is_none());
    assert!(txn.infractions[0].is_none());
    assert!(txn.infractions[1].is_none());
    assert!(txn.pending_size_report.is_none());
    assert!(!txn.counted_298);
    assert_eq!(txn.flags, 0);
    assert_eq!(txn.pub_id, 0);
    assert_eq!(txn.body_len[0], 0);
    assert_eq!(txn.body_len[1], 0);
    assert!(txn.filename[0].is_empty());
    assert!(txn.filename[1].is_empty());
    assert!(txn.content_type[0].is_empty());
    assert!(txn.content_type[1].is_empty());
    assert!(!txn.capped_attachment[0]);
    assert!(!txn.capped_attachment[1]);
}

#[test]
fn transaction_request_status_header_trailer() {
    use snort3::service_inspectors::http_inspect::http_transaction::HttpTransaction;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let mut txn = HttpTransaction::new(std::ptr::null_mut(), std::ptr::null_mut());
    let dummy_ptr = std::ptr::null_mut::<std::os::raw::c_void>();
    
    txn.set_request(Some(dummy_ptr));
    assert!(txn.get_request().is_some());
    
    txn.set_status(Some(dummy_ptr));
    assert!(txn.get_status().is_some());
    
    txn.set_header(Some(dummy_ptr), SourceId::SRC_CLIENT);
    assert!(txn.get_header(SourceId::SRC_CLIENT).is_some());
    assert!(txn.get_header(SourceId::SRC_SERVER).is_none());
    
    txn.set_trailer(Some(dummy_ptr), SourceId::SRC_SERVER);
    assert!(txn.get_trailer(SourceId::SRC_SERVER).is_some());
    assert!(txn.get_trailer(SourceId::SRC_CLIENT).is_none());
}

#[test]
fn transaction_pending_size_298() {
    use snort3::service_inspectors::http_inspect::http_transaction::HttpTransaction;
    
    let mut txn = HttpTransaction::new(std::ptr::null_mut(), std::ptr::null_mut());
    
    assert!(!txn.has_pending_size_298());
    assert_eq!(txn.get_pending_size_298(), 0);
    
    txn.set_pending_size_298(12345);
    assert!(txn.has_pending_size_298());
    assert_eq!(txn.get_pending_size_298(), 12345);
    
    // First call returns true, subsequent calls return false
    assert!(txn.claim_size_298_count());
    assert!(!txn.claim_size_298_count());
}

#[test]
fn transaction_pending_length_299() {
    use snort3::service_inspectors::http_inspect::http_transaction::HttpTransaction;
    
    let mut txn = HttpTransaction::new(std::ptr::null_mut(), std::ptr::null_mut());
    
    assert!(!txn.has_pending_length_299());
    assert_eq!(txn.get_pending_length_299(), 0);
    
    txn.set_pending_length_299(67890);
    assert!(txn.has_pending_length_299());
    assert_eq!(txn.get_pending_length_299(), 67890);
}

#[test]
fn transaction_final_response() {
    use snort3::service_inspectors::http_inspect::http_transaction::{
        HttpTransaction, TransactionFlag,
    };
    
    let mut txn = HttpTransaction::new(std::ptr::null_mut(), std::ptr::null_mut());
    
    // Initially, no second response expected, so final_response() is true
    assert!(txn.final_response());
    
    txn.set_flag(TransactionFlag::TF_SECOND_RESPONSE_EXPECTED);
    assert!(!txn.final_response());
    
    txn.clear_flag(TransactionFlag::TF_SECOND_RESPONSE_EXPECTED);
    assert!(txn.final_response());
}

#[test]
fn transaction_publish_on_sse_event_boundary() {
    use snort3::service_inspectors::http_inspect::http_transaction::HttpTransaction;
    
    let mut txn = HttpTransaction::new(std::ptr::null_mut(), std::ptr::null_mut());
    
    assert!(!txn.should_publish_on_sse_event_boundary());
    
    txn.set_publish_on_sse_event_boundary();
    assert!(txn.should_publish_on_sse_event_boundary());
}

#[test]
fn transaction_should_publish_body() {
    use snort3::service_inspectors::http_inspect::http_transaction::HttpTransaction;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let mut txn = HttpTransaction::new(std::ptr::null_mut(), std::ptr::null_mut());
    
    assert!(!txn.should_publish_body(SourceId::SRC_CLIENT));
    assert!(!txn.should_publish_body(SourceId::SRC_SERVER));
    
    txn.set_should_publish_body(SourceId::SRC_CLIENT, true);
    assert!(txn.should_publish_body(SourceId::SRC_CLIENT));
    assert!(!txn.should_publish_body(SourceId::SRC_SERVER));
    
    txn.set_should_publish_body(SourceId::SRC_CLIENT, false);
    assert!(!txn.should_publish_body(SourceId::SRC_CLIENT));
}

#[test]
fn transaction_body_len() {
    use snort3::service_inspectors::http_inspect::http_transaction::HttpTransaction;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let mut txn = HttpTransaction::new(std::ptr::null_mut(), std::ptr::null_mut());
    
    assert_eq!(txn.get_body_len(SourceId::SRC_CLIENT), 0);
    assert_eq!(txn.get_body_len(SourceId::SRC_SERVER), 0);
    
    txn.add_body_len(SourceId::SRC_CLIENT, 100);
    txn.add_body_len(SourceId::SRC_CLIENT, 50);
    txn.add_body_len(SourceId::SRC_SERVER, 200);
    
    assert_eq!(txn.get_body_len(SourceId::SRC_CLIENT), 150);
    assert_eq!(txn.get_body_len(SourceId::SRC_SERVER), 200);
}

#[test]
fn transaction_add_filename() {
    use snort3::service_inspectors::http_inspect::http_transaction::HttpTransaction;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let mut txn = HttpTransaction::new(std::ptr::null_mut(), std::ptr::null_mut());
    
    txn.add_filename(SourceId::SRC_CLIENT, b"test.txt", b"text/plain");
    assert_eq!(txn.get_filename(SourceId::SRC_CLIENT), "test.txt");
    assert_eq!(txn.get_content_type(SourceId::SRC_CLIENT), "text/plain");
    
    // Append with separator
    txn.add_filename(SourceId::SRC_CLIENT, b"extra.log", b"application/octet-stream");
    assert_eq!(txn.get_filename(SourceId::SRC_CLIENT), "test.txt extra.log");
    assert_eq!(txn.get_content_type(SourceId::SRC_CLIENT), "text/plain application/octet-stream");
}

#[test]
fn transaction_add_filename_capped() {
    use snort3::service_inspectors::http_inspect::http_transaction::{
        HttpTransaction, MAX_ATTACHMENT_SIZE,
    };
    use snort3::service_inspectors::http_inspect::http_common::SourceId;
    
    let mut txn = HttpTransaction::new(std::ptr::null_mut(), std::ptr::null_mut());
    
    // Add a filename larger than MAX_ATTACHMENT_SIZE
    let large_filename = vec![b'a'; MAX_ATTACHMENT_SIZE as usize + 10];
    txn.add_filename(SourceId::SRC_CLIENT, &large_filename, b"");
    
    // Should be capped
    assert!(txn.capped_attachment[SourceId::SRC_CLIENT as usize]);
    assert_eq!(txn.get_filename(SourceId::SRC_CLIENT), "");
}

#[test]
fn transaction_is_clear() {
    use snort3::service_inspectors::http_inspect::http_transaction::HttpTransaction;
    
    let mut txn = HttpTransaction::new(std::ptr::null_mut(), std::ptr::null_mut());
    
    assert!(txn.is_clear());
    
    txn.active_sections = 1;
    assert!(!txn.is_clear());
    
    txn.clear_section();
    assert!(txn.is_clear());
}

#[test]
fn transaction_set_one_hundred_response() {
    use snort3::service_inspectors::http_inspect::http_transaction::{
        HttpTransaction, TransactionFlag,
    };
    
    let mut txn = HttpTransaction::new(std::ptr::null_mut(), std::ptr::null_mut());
    
    txn.set_flag(TransactionFlag::TF_RESPONSE_SEEN);
    txn.set_one_hundred_response();
    
    assert!(txn.has_flag(TransactionFlag::TF_ONE_HUNDRED_RESPONSE));
    assert!(txn.has_flag(TransactionFlag::TF_SECOND_RESPONSE_EXPECTED));
}
