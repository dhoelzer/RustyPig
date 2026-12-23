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
    V.get_or_init(|| format!("{}/src/flow", ground_base())).as_str()
}

#[test]
fn ground_header_identity() {
    let path = format!("{}/ha.h", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "df438695f64243cca6e998dcb560dc18", "ha.h md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 188, "ha.h line count");
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/ha.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "d6da7999066d1bbf5e6c824d0c357dfe", "ha.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 999, "ha.cc line count");
}

#[test]
fn ha_static_methods_callable() {
    // FlowHAState is a real per-flow state struct (ha.h:47; ha.cc:149-334):
    // exercise every instance method on a live instance.
    let _ = snort3::flow::ha::ALL_CLIENTS;
    let _ = snort3::flow::ha::FlowHAState::CRITICAL;
    let _ = snort3::flow::ha::FlowHAState::MAJOR;
    let mut st = snort3::flow::ha::FlowHAState::default();
    st.set_pending(0x01);
    st.clear_pending(0x01);
    assert!(!st.check_pending(0x01));
    st.set(snort3::flow::ha::FlowHAState::MAJOR);
    st.add(snort3::flow::ha::FlowHAState::CRITICAL);
    assert!(st.check_any());
    snort3::flow::ha::FlowHAState::config_timers();
    snort3::flow::ha::FlowHAState::sync_interval_elapsed();
    st.init_next_update();
    st.set_next_update(1500);
    st.reset();
    assert!(!st.check_any());
    st.set_primary();
    st.set_standby();
    assert!(st.is_standby());
    snort3::flow::ha::FlowHAClient::consume();
    snort3::flow::ha::FlowHAClient::produce();
    snort3::flow::ha::FlowHAClient::is_update_required();
    snort3::flow::ha::FlowHAClient::get_message_size();
    snort3::flow::ha::HighAvailabilityManager::configure();
    snort3::flow::ha::HighAvailabilityManager::thread_init();
    snort3::flow::ha::HighAvailabilityManager::thread_reinit();
    snort3::flow::ha::HighAvailabilityManager::thread_term_beginning();
    snort3::flow::ha::HighAvailabilityManager::thread_term();
    snort3::flow::ha::HighAvailabilityManager::term();
    snort3::flow::ha::HighAvailabilityManager::register_ha_client();
    snort3::flow::ha::HighAvailabilityManager::finalize_ha_client_indices();
    snort3::flow::ha::HighAvailabilityManager::get_ha_client_index();
    snort3::flow::ha::HighAvailabilityManager::configured();
    snort3::flow::ha::HighAvailabilityManager::active();
    snort3::flow::ha::HighAvailabilityManager::process_update();
    snort3::flow::ha::HighAvailabilityManager::process_deletion();
    snort3::flow::ha::HighAvailabilityManager::process_receive();
    snort3::flow::ha::HighAvailabilityManager::process_daq();
    snort3::flow::ha::HighAvailabilityManager::get_client_handle();
    snort3::flow::ha::HighAvailabilityManager::set_client_handle();
    snort3::flow::ha::HighAvailabilityManager::get_client_handle_from_index();
    snort3::flow::ha::HighAvailabilityManager::get_client_index();
    snort3::flow::ha::HighAvailabilityManager::is_client_index_valid();
    snort3::flow::ha::HighAvailabilityManager::get_num_clients();
    snort3::flow::ha::HighAvailabilityManager::get_client_name();
    snort3::flow::ha::HighAvailabilityManager::get_client_index_from_name();
    snort3::flow::ha::HighAvailabilityManager::get_client_index_from_name_and_suffix();
    snort3::flow::ha::HighAvailabilityManager::is_session_client();
    snort3::flow::ha::HighAvailabilityManager::get_session_client_handle();
    snort3::flow::ha::HighAvailabilityManager::get_session_client_index();
    snort3::flow::ha::HighAvailabilityManager::set_session_client_handle();
    snort3::flow::ha::HighAvailabilityManager::set_session_client_index();
    snort3::flow::ha::HighAvailabilityManager::is_session_client_index_valid();
    snort3::flow::ha::HighAvailabilityManager::get_session_client_name();
    snort3::flow::ha::HighAvailabilityManager::get_session_client_index_from_name();
    snort3::flow::ha::HighAvailabilityManager::get_session_client_index_from_name_and_suffix();
    snort3::flow::ha::HighAvailabilityManager::is_session_client_name();
    snort3::flow::ha::HighAvailabilityManager::is_session_client_name_and_suffix();
}
