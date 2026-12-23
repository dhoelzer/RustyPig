//! Parity twin for network_inspectors/appid/appid_config.{h,cc}.
//! Ground: network_inspectors/appid/appid_config.h 457 L / 14089 B /
//! md5 d3f655f8affbea00c162fca3ecc53eb2
//! Ground: network_inspectors/appid/appid_config.cc 416 L / 17799 B /
//! md5 1831bf70752d60adedbf241f55f37c37
//!
//! House convention: the std-only MD5 block below is spliced verbatim
//! from tests/appid_session_api_parity_test.rs (the house-md5 law: no
//! md5 crate, the twins carry their own helper).

use std::fs;
use std::path::Path;

use snort3::network_inspectors::appid::app_info_table::APP_ID_NONE;
use snort3::network_inspectors::appid::appid_config::{AppIdConfig, OdpContext};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!("{}/src/network_inspectors/appid/appid_config.h", ground_base())
    })
    .as_str()
}

fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!("{}/src/network_inspectors/appid/appid_config.cc", ground_base())
    })
    .as_str()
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

// ---------------------------------------------------------------------
// Ground identity pins (bytes + lines + md5 on both faces).
// ---------------------------------------------------------------------

#[test]
fn test_ground_header_identity() {
    let content = fs::read(ground_lit_1()).expect("Failed to read ground header");
    assert_eq!(content.len(), 14089, "Ground header byte count mismatch");
    let content_str = String::from_utf8_lossy(&content);
    assert_eq!(content_str.lines().count(), 457, "Ground header line count mismatch");
    assert_eq!(
        md5_hex(&content),
        "d3f655f8affbea00c162fca3ecc53eb2",
        "Ground header md5 mismatch"
    );
}

#[test]
fn test_ground_cc_identity() {
    let content = fs::read(ground_lit_2()).expect("Failed to read ground cc");
    assert_eq!(content.len(), 17799, "Ground cc byte count mismatch");
    let content_str = String::from_utf8_lossy(&content);
    assert_eq!(content_str.lines().count(), 416, "Ground cc line count mismatch");
    assert_eq!(
        md5_hex(&content),
        "1831bf70752d60adedbf241f55f37c37",
        "Ground cc md5 mismatch"
    );
}

// ---------------------------------------------------------------------
// Port existence + structural faces.
// ---------------------------------------------------------------------

#[test]
fn test_rust_port_exists() {
    let rust_path = "src/network_inspectors/appid/appid_config.rs";
    assert!(Path::new(rust_path).exists(), "Rust port file does not exist");
    let content = fs::read_to_string(rust_path).expect("Failed to read Rust port");
    assert!(
        content.contains("pub struct OdpContext"),
        "OdpContext face not found"
    );
    assert!(
        content.contains("pub struct AppIdConfig"),
        "AppIdConfig face not found"
    );
}

// ---------------------------------------------------------------------
// Behavioral faces.
// ---------------------------------------------------------------------

#[test]
fn test_odp_context_bool_defaults() {
    // h:145-164: six knobs default true, the rest false.
    let config = AppIdConfig::new();
    let ctx = OdpContext::new(&config);
    assert!(ctx.dns_host_reporting);
    assert!(ctx.mdns_user_reporting);
    assert!(ctx.detector_deviceinfo);
    assert!(ctx.eve_http_client);
    assert!(ctx.appid_cpu_profiler);
    assert!(ctx.inspect_ooo_flows);
    assert!(!ctx.referred_appId_disabled);
    assert!(!ctx.chp_userid_disabled);
    assert!(!ctx.is_host_port_app_cache_runtime);
    assert!(!ctx.check_host_port_app_cache);
    assert!(!ctx.check_host_cache_unknown_ssl);
    assert!(!ctx.ftp_userid_disabled);
    assert!(!ctx.chp_body_collection_disabled);
    assert!(!ctx.need_reinspection);
    assert!(!ctx.tp_allow_probes);
    assert!(!ctx.allow_port_wildcard_host_cache);
    assert!(!ctx.allow_port_wildcard_firstpkt_cache);
    assert!(!ctx.recheck_for_portservice_appid);
    assert!(!ctx.kerberos_check_failed_login);
    assert!(!ctx.tp_memory_allocation_stats);
}

#[test]
fn test_odp_context_numeric_defaults() {
    // h:165-177 via the DEFAULT_* constants (h:60-80).
    let config = AppIdConfig::new();
    let ctx = OdpContext::new(&config);
    assert_eq!(ctx.brute_force_inprocess_threshold, 5);
    assert_eq!(ctx.max_packet_before_service_fail, 5);
    assert_eq!(ctx.max_packet_before_server_only, 10);
    assert_eq!(ctx.max_packet_service_fail_ignore_bytes, 10);
    assert_eq!(ctx.max_midstream_packet_before_service_fail, 4);
    assert_eq!(ctx.max_http_streams_per_flow, 100);
    assert_eq!(ctx.chp_body_collection_max, 0);
    assert_eq!(ctx.rtmp_max_packets, 15);
    assert_eq!(ctx.max_tp_flow_depth, 5);
    assert_eq!(ctx.failed_state_expiration_secs, 7200);
    assert_eq!(ctx.host_port_app_cache_lookup_interval, 10);
    assert_eq!(ctx.host_port_app_cache_lookup_range, 100000);
    assert_eq!(ctx.max_bytes_before_service_fail, 4096);
}

#[test]
fn test_get_version_and_ctor_bump() {
    // Ground cc:264 `version = next_version++` (static counter cc:59,
    // folded per-thread; this test thread starts at 0).
    let config = AppIdConfig::new();
    let first = OdpContext::new(&config);
    assert_eq!(first.get_version(), 0);
    assert_eq!(first.version, 0);

    let second = OdpContext::new(&config);
    assert_eq!(second.get_version(), 1);
    assert_eq!(second.version, 1);
}

#[test]
fn test_get_app_info_mgr() {
    // Ground h:191-194 returns the member; the empty manager answers
    // APP_ID_NONE for an unknown appid (app_info_table cc:268-272).
    let config = AppIdConfig::new();
    let ctx = OdpContext::new(&config);
    let mgr = ctx.get_app_info_mgr();
    assert_eq!(mgr.get_appid_by_name("http"), APP_ID_NONE);
    assert!(!mgr.configured());
}