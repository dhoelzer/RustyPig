// http_cache_data_parity_test.rs — row 902 twin.
// Ground: http_cache_data.h 89 L / 2715 B / md5 57af70d0e2156776f2bd18b48bbaa07f @ fe29cbe7403a.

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
    let data = read(Path::new(&format!("{}/http_cache_data.h", GROUND_DIR())));
    assert_eq!(md5_hex(&data), "57af70d0e2156776f2bd18b48bbaa07f");
    let text = String::from_utf8_lossy(&data);
    assert_eq!(text.lines().count(), 89);
}

#[test]
fn max_request_line_log_len() {
    use snort3::service_inspectors::http_inspect::http_cache_data::MAX_REQUEST_LINE_LOG_LEN;
    assert_eq!(MAX_REQUEST_LINE_LOG_LEN, 256);
}

#[test]
fn hx_request_line_suffix_len() {
    use snort3::service_inspectors::http_inspect::http_cache_data::HX_REQUEST_LINE_SUFFIX_LEN;
    assert_eq!(HX_REQUEST_LINE_SUFFIX_LEN, 7);
}

#[test]
fn tmp_buffer_constants() {
    use snort3::service_inspectors::http_inspect::http_cache_data::{
        HTTP_FIRST_TMP_BUFFER, HTTP_TMP_BUFFER_CNT,
    };
    assert_eq!(HTTP_FIRST_TMP_BUFFER, 22);
    assert_eq!(HTTP_TMP_BUFFER_CNT, 18);
}

#[test]
fn get_tmp_buffer_index_computes_correctly() {
    use snort3::service_inspectors::http_inspect::http_cache_data::{
        get_tmp_buffer_index, HTTP_FIRST_TMP_BUFFER, HTTP_TMP_BUFFER_CNT,
    };
    // BUFFER_TYPE = HTTP_FIRST_TMP_BUFFER -> index 0
    assert_eq!(get_tmp_buffer_index(HTTP_FIRST_TMP_BUFFER), 0);
    // BUFFER_TYPE = HTTP_FIRST_TMP_BUFFER + 5 -> index 5
    assert_eq!(get_tmp_buffer_index(HTTP_FIRST_TMP_BUFFER + 5), 5);
    // BUFFER_TYPE = HTTP_FIRST_TMP_BUFFER + HTTP_TMP_BUFFER_CNT - 1 -> last index
    assert_eq!(
        get_tmp_buffer_index(HTTP_FIRST_TMP_BUFFER + HTTP_TMP_BUFFER_CNT - 1),
        HTTP_TMP_BUFFER_CNT - 1
    );
}

#[test]
fn tmp_buffer_clear_resets_all() {
    use snort3::service_inspectors::http_inspect::http_cache_data::HttpTmpBuffer;
    let mut buf = HttpTmpBuffer {
        field: snort3::service_inspectors::http_inspect::http_field::Field::new(),
        text: "hello".to_string(),
        num: 42,
    };
    buf.clear();
    assert_eq!(buf.text.len(), 0);
    assert_eq!(buf.num, 0);
}

#[test]
fn cache_new_has_correct_slot_count() {
    use snort3::service_inspectors::http_inspect::http_cache_data::{
        HttpTmpBufferCache, HTTP_TMP_BUFFER_CNT,
    };
    let cache = HttpTmpBufferCache::new();
    assert_eq!(cache.tmp_bufs.len(), HTTP_TMP_BUFFER_CNT as usize);
}

#[test]
fn cache_clear_resets_all_slots() {
    use snort3::service_inspectors::http_inspect::http_cache_data::HttpTmpBufferCache;
    use snort3::service_inspectors::http_inspect::http_field::Field;

    let mut cache = HttpTmpBufferCache::new();
    // Dirty some slots
    cache.tmp_bufs[0].text = "dirty".to_string();
    cache.tmp_bufs[0].num = 99;
    cache.tmp_bufs[5].text = "also dirty".to_string();
    cache.tmp_bufs[5].num = 77;
    // Dirty sidecars
    cache.decoded_path = Field::new_borrowed(5, b"hello".as_ptr(), false);
    cache.long_value_header = Field::new_borrowed(3, b"abc".as_ptr(), false);

    cache.clear();

    // All slots should be clear
    for (i, slot) in cache.tmp_bufs.iter().enumerate() {
        assert_eq!(slot.text.len(), 0, "slot {} text not cleared", i);
        assert_eq!(slot.num, 0, "slot {} num not cleared", i);
    }
    // Sidecars should be reset
    // After reset(), Field::len is STAT_NOT_COMPUTE (-14); length() returns it.
    assert!(cache.decoded_path.length() <= 0, "decoded_path not reset");
}

#[test]
fn cache_default_matches_new() {
    use snort3::service_inspectors::http_inspect::http_cache_data::{
        HttpTmpBufferCache, HTTP_TMP_BUFFER_CNT,
    };
    let cache = HttpTmpBufferCache::default();
    assert_eq!(cache.tmp_bufs.len(), HTTP_TMP_BUFFER_CNT as usize);
}
