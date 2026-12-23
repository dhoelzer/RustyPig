// http_context_data_parity_test.rs — row 903 twin.
// Ground: http_context_data.h 120 L / 4482 B / md5 97029e23641a72f0ef8253143b78496d @ fe29cbe7403a;
// http_context_data.cc 238 L / 7198 B / md5 5582947917aada5c89dbe045bc5ad96c @ fe29cbe7403a.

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
    let data = read(Path::new(&format!("{}/http_context_data.h", GROUND_DIR())));
    assert_eq!(md5_hex(&data), "97029e23641a72f0ef8253143b78496d");
    let text = String::from_utf8_lossy(&data);
    assert_eq!(text.lines().count(), 120);
}

#[test]
fn ground_cc_identity() {
    let data = read(Path::new(&format!("{}/http_context_data.cc", GROUND_DIR())));
    assert_eq!(md5_hex(&data), "5582947917aada5c89dbe045bc5ad96c");
    let text = String::from_utf8_lossy(&data);
    assert_eq!(text.lines().count(), 238);
}

#[test]
fn splitter_slot_constants() {
    use snort3::service_inspectors::http_inspect::http_context_data::{
        SplitterSlot, SPLITTER_SLOT_COUNT,
    };
    assert_eq!(SplitterSlot::SLOT_300 as u8, 0);
    assert_eq!(SplitterSlot::SLOT_299 as u8, 1);
    assert_eq!(SplitterSlot::SLOT_298 as u8, 2);
    assert_eq!(SPLITTER_SLOT_COUNT, 3);
}

#[test]
fn http_splitter_snapshot_defaults() {
    use snort3::service_inspectors::http_inspect::http_context_data::HttpSplitterSnapshot;
    use snort3::service_inspectors::http_inspect::http_enum::{RequestLineInvalidReasonCode, VersionId};
    
    let snap = HttpSplitterSnapshot::default();
    assert_eq!(snap.request_size, 0);
    assert_eq!(snap.request_line_length, 0);
    assert_eq!(snap.reason_code_detail_300, RequestLineInvalidReasonCode::NONE);
    assert_eq!(snap.raw_request_line.len(), 0);
    assert_eq!(snap.raw_request_line_len, 0);
    assert_eq!(snap.version_id, VersionId::VERS__NOT_PRESENT);
}

#[test]
fn http_splitter_snapshot_set_raw_request_line() {
    use snort3::service_inspectors::http_inspect::http_context_data::HttpSplitterSnapshot;
    use snort3::service_inspectors::http_inspect::http_cache_data::MAX_REQUEST_LINE_LOG_LEN;
    
    let mut snap = HttpSplitterSnapshot::default();
    let data = b"GET /test HTTP/1.1\r\n";
    snap.set_raw_request_line(data);
    
    assert_eq!(snap.raw_request_line_len as usize, data.len());
    assert_eq!(snap.raw_request_line, data);
    
    // Test truncation
    let long_data = vec![0u8; MAX_REQUEST_LINE_LOG_LEN as usize + 10];
    snap.set_raw_request_line(&long_data);
    assert_eq!(snap.raw_request_line_len, MAX_REQUEST_LINE_LOG_LEN as u16);
    assert_eq!(snap.raw_request_line.len(), MAX_REQUEST_LINE_LOG_LEN as usize);
}

#[test]
fn http_pending_size_report_defaults() {
    use snort3::service_inspectors::http_inspect::http_context_data::HttpPendingSizeReport;
    
    let report = HttpPendingSizeReport::default();
    assert!(!report.has_298);
    assert_eq!(report.size_298, 0);
    assert!(!report.has_299);
    assert_eq!(report.length_299, 0);
}

#[test]
fn http_context_data_init_and_ips_id() {
    use snort3::service_inspectors::http_inspect::http_context_data::HttpContextData;
    
    let id = HttpContextData::init();
    assert!(id > 0);
    assert_eq!(HttpContextData::ips_id(), id);
}

#[test]
fn http_context_data_default_and_clear() {
    use snort3::service_inspectors::http_inspect::http_context_data::HttpContextData;
    
    let mut hcd = HttpContextData::default();
    assert!(hcd.pending_section_buffer.is_none());
    assert!(hcd.current_section.is_none());
    assert_eq!(hcd.splitter_snapshots.len(), 3);
    assert!(hcd.pending_size_report.is_none());
    
    // Dirty some fields
    hcd.current_section = Some(std::ptr::null_mut());
    hcd.splitter_snapshots[0] = Some(Box::new(
        snort3::service_inspectors::http_inspect::http_context_data::HttpSplitterSnapshot::default()
    ));
    hcd.latch_pending_size_298(12345, false);
    
    hcd.clear();
    
    assert!(hcd.pending_section_buffer.is_none());
    assert!(hcd.current_section.is_none());
    for slot in &hcd.splitter_snapshots {
        assert!(slot.is_none());
    }
    assert!(hcd.pending_size_report.is_none());
}

#[test]
fn http_context_data_save_and_clear_snapshot() {
    use snort3::service_inspectors::http_inspect::http_context_data::HttpContextData;
    
    let mut hcd = HttpContextData::default();
    let dummy_ptr = std::ptr::null_mut::<std::os::raw::c_void>();
    
    hcd.save_snapshot(Some(dummy_ptr));
    assert!(hcd.current_section.is_some());
    
    let retrieved = hcd.clear_snapshot();
    assert!(retrieved.is_some());
    assert!(hcd.current_section.is_none());
}

#[test]
fn http_context_data_latch_pending_sizes() {
    use snort3::service_inspectors::http_inspect::http_context_data::HttpContextData;
    
    let mut hcd = HttpContextData::default();
    
    hcd.latch_pending_size_298(1000, false);
    hcd.latch_pending_length_299(2000, false);
    
    let report = hcd.claim_pending_size_report();
    assert!(report.has_298);
    assert_eq!(report.size_298, 1000);
    assert!(report.has_299);
    assert_eq!(report.length_299, 2000);
    
    // After claim, should be reset
    let report2 = hcd.claim_pending_size_report();
    assert!(!report2.has_298);
    assert!(!report2.has_299);
}

#[test]
fn http_context_data_first_write_wins_298() {
    use snort3::service_inspectors::http_inspect::http_context_data::HttpContextData;
    
    let mut hcd = HttpContextData::default();
    
    hcd.latch_pending_size_298(100, false);
    hcd.latch_pending_size_298(200, false); // Should not overwrite
    
    let report = hcd.claim_pending_size_report();
    assert_eq!(report.size_298, 100); // First write wins
}

#[test]
fn http_context_data_tmp_buffers() {
    use snort3::service_inspectors::http_inspect::http_context_data::HttpContextData;
    
    let mut hcd = HttpContextData::default();
    
    // get_tmp_buffers returns mutable ref
    let tmp = hcd.get_tmp_buffers();
    assert_eq!(tmp.tmp_bufs.len(), 18);
    
    // find_tmp_buffers returns Option<&HttpTmpBufferCache>
    let found = hcd.find_tmp_buffers();
    assert!(found.is_some());
    
    // clear_tmp_buffers
    hcd.clear_tmp_buffers();
}

#[test]
fn http_context_data_pending_section_buffer() {
    use snort3::service_inspectors::http_inspect::http_context_data::HttpContextData;
    
    let mut hcd = HttpContextData::default();
    let dummy_ptr = b"test".as_ptr();
    
    hcd.save_pending_section_buffer(dummy_ptr);
    assert!(hcd.pending_section_buffer.is_some());
    assert_eq!(hcd.pending_section_buffer.unwrap(), dummy_ptr);
    
    let claimed = hcd.claim_pending_section_buffer(dummy_ptr);
    assert!(claimed);
    assert!(hcd.pending_section_buffer.is_none());
    
    // Wrong pointer should fail
    hcd.save_pending_section_buffer(dummy_ptr);
    let wrong_ptr = b"wrong".as_ptr();
    let claimed_wrong = hcd.claim_pending_section_buffer(wrong_ptr);
    assert!(!claimed_wrong);
}
