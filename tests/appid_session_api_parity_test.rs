//! Parity twin for network_inspectors/appid/appid_session_api.{h,cc}.
//! Ground: network_inspectors/appid/appid_session_api.h 257 L / 10517 B /
//! md5 f3913613268b4b87dc97ee42dbc945af
//! Ground: network_inspectors/appid/appid_session_api.cc 612 L / 20341 B /
//! md5 6ec939759933f2c53fb4a5e6e44b6836
//!
//! House convention: the std-only MD5 block below is spliced verbatim
//! from tests/user_data_map_parity_test.rs (the house-md5 law: no md5
//! crate, the twins carry their own helper).

use std::fs;
use std::path::Path;

use snort3::network_inspectors::appid::application_ids::{AppProtoIdIndex, ApplicationIds};
use snort3::flow::flow_key::DAQ_PKTHDR_UNKNOWN;
use snort3::sfip::sf_ip::SfIp;
use snort3::network_inspectors::appid::appid_session_api::{
    AppIdDescriptor, AppIdSessionApi, HttpSessionIds, APP_ID_DNS_OVER_QUIC, APP_ID_HTTP2,
    APP_ID_HTTP3, APP_ID_NONE, APP_ID_QUIC, APP_ID_SMB_OVER_QUIC, APP_ID_UNKNOWN,
};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!("{}/src/network_inspectors/appid/appid_session_api.h", ground_base())
    })
    .as_str()
}

fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!("{}/src/network_inspectors/appid/appid_session_api.cc", ground_base())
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
    let content = fs::read(ground_lit_1());
    assert!(content.is_ok(), "Failed to read ground header");
    let content = match content {
        Ok(bytes) => bytes,
        Err(_) => Vec::new(),
    };
    assert_eq!(content.len(), 10517, "Ground header byte count mismatch");
    let content_str = String::from_utf8_lossy(&content);
    assert_eq!(content_str.lines().count(), 257, "Ground header line count mismatch");
    assert_eq!(
        md5_hex(&content),
        "f3913613268b4b87dc97ee42dbc945af",
        "Ground header md5 mismatch"
    );
}

#[test]
fn test_ground_cc_identity() {
    let content = fs::read(ground_lit_2());
    assert!(content.is_ok(), "Failed to read ground cc");
    let content = match content {
        Ok(bytes) => bytes,
        Err(_) => Vec::new(),
    };
    assert_eq!(content.len(), 20341, "Ground cc byte count mismatch");
    let content_str = String::from_utf8_lossy(&content);
    assert_eq!(content_str.lines().count(), 612, "Ground cc line count mismatch");
    assert_eq!(
        md5_hex(&content),
        "6ec939759933f2c53fb4a5e6e44b6836",
        "Ground cc md5 mismatch"
    );
}

// ---------------------------------------------------------------------
// Port existence + structural faces.
// ---------------------------------------------------------------------

#[test]
fn test_rust_port_exists() {
    let rust_path = "src/network_inspectors/appid/appid_session_api.rs";
    assert!(Path::new(rust_path).exists(), "Rust port file does not exist");
    let content = fs::read_to_string(rust_path);
    assert!(content.is_ok(), "Failed to read Rust port");
    let content = match content {
        Ok(text) => text,
        Err(_) => String::new(),
    };
    assert!(
        content.contains("pub struct AppIdSessionApi"),
        "AppIdSessionApi face not found"
    );
    // The AppId seat is reused, never redefined (application_ids.rs).
    assert!(!content.contains("pub type AppId"), "AppId must not be redefined");
}

// ---------------------------------------------------------------------
// Behavioral faces.
// ---------------------------------------------------------------------

fn svc_index() -> usize {
    AppProtoIdIndex::Service as usize
}
fn client_index() -> usize {
    AppProtoIdIndex::Client as usize
}
fn payload_index() -> usize {
    AppProtoIdIndex::Payload as usize
}
fn misc_index() -> usize {
    AppProtoIdIndex::Misc as usize
}
fn referred_index() -> usize {
    AppProtoIdIndex::Referred as usize
}

#[test]
fn test_get_service_app_id() {
    // cc:59-62: default is APP_ID_NONE; after populating the SERVICE seat
    // (ground does this via the friend AppIdSession, h:253), it rides back.
    let api = AppIdSessionApi::new();
    assert_eq!(api.get_service_app_id(), APP_ID_NONE);
    assert_eq!(APP_ID_NONE, ApplicationIds::NONE as i32);

    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = 24; // HTTP server
    assert_eq!(api.get_service_app_id(), 24);
}

#[test]
fn test_get_misc_app_id() {
    // cc:79-94. Non-HTTP2/3 at index 0 returns application_ids[MISC].
    let mut api = AppIdSessionApi::new();
    api.application_ids[misc_index()] = 7;
    assert_eq!(api.get_misc_app_id(0), 7);
    // Non-HTTP2/3 at a non-zero index is APP_ID_NONE.
    assert_eq!(api.get_misc_app_id(1), APP_ID_NONE);

    // HTTP2 with no hsessions: out-of-range non-zero index is APP_ID_NONE,
    // and index 0 with no hsession is also APP_ID_NONE (no HTTP3 fallback).
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = APP_ID_HTTP2;
    assert_eq!(api.get_misc_app_id(1), APP_ID_NONE);
    assert_eq!(api.get_misc_app_id(0), APP_ID_NONE);

    // HTTP2 with a first hsession reads its misc_app_id.
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = APP_ID_HTTP2;
    let mut hs = HttpSessionIds::new();
    hs.misc_app_id = 9;
    api.hsessions.push(hs);
    assert_eq!(api.get_misc_app_id(0), 9);

    // HTTP3 at index 0 with no hsession falls back to application_ids[MISC].
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = APP_ID_HTTP3;
    api.application_ids[misc_index()] = 11;
    assert_eq!(api.get_misc_app_id(0), 11);
    assert_eq!(api.get_misc_app_id(1), APP_ID_NONE);
}

#[test]
fn test_get_client_app_id() {
    // cc:102-120. Non-HTTP2/3 at index 0 returns application_ids[CLIENT].
    let mut api = AppIdSessionApi::new();
    api.application_ids[client_index()] = 5;
    assert_eq!(api.get_client_app_id(0), 5);
    assert_eq!(api.get_client_app_id(1), APP_ID_NONE);

    // HTTP2 with no hsessions: out-of-range non-zero index is APP_ID_NONE,
    // and index 0 is APP_ID_NONE (the prefer-eve fold is DEFERRED to false).
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = APP_ID_HTTP2;
    api.application_ids[client_index()] = 5;
    assert_eq!(api.get_client_app_id(1), APP_ID_NONE);
    assert_eq!(api.get_client_app_id(0), APP_ID_NONE);

    // HTTP2 with a first hsession reads its client.get_id().
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = APP_ID_HTTP2;
    let mut hs = HttpSessionIds::new();
    hs.client = AppIdDescriptor { my_id: 6, my_version: None, service_port: 0, service_ip: SfIp::new(), service_group: DAQ_PKTHDR_UNKNOWN, alpn_service_app_id: 0, deferred: false, port_service_id: 0, eve_client_app_id: 0, eve_client_app_detect_type: Default::default() };
    api.hsessions.push(hs);
    assert_eq!(api.get_client_app_id(0), 6);

    // HTTP3 at index 0 with no hsession falls back to application_ids[CLIENT].
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = APP_ID_HTTP3;
    api.application_ids[client_index()] = 8;
    assert_eq!(api.get_client_app_id(0), 8);
    assert_eq!(api.get_client_app_id(1), APP_ID_NONE);
}

#[test]
fn test_get_payload_app_id() {
    // cc:122-137. Same fold shape as misc/client.
    let mut api = AppIdSessionApi::new();
    api.application_ids[payload_index()] = 3;
    assert_eq!(api.get_payload_app_id(0), 3);
    assert_eq!(api.get_payload_app_id(1), APP_ID_NONE);

    // HTTP2 with no hsessions: out-of-range non-zero index is APP_ID_NONE.
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = APP_ID_HTTP2;
    api.application_ids[payload_index()] = 3;
    assert_eq!(api.get_payload_app_id(1), APP_ID_NONE);
    assert_eq!(api.get_payload_app_id(0), APP_ID_NONE);

    // HTTP2 with a first hsession reads its payload.get_id().
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = APP_ID_HTTP2;
    let mut hs = HttpSessionIds::new();
    hs.payload = AppIdDescriptor { my_id: 4, my_version: None, service_port: 0, service_ip: SfIp::new(), service_group: DAQ_PKTHDR_UNKNOWN, alpn_service_app_id: 0, deferred: false, port_service_id: 0, eve_client_app_id: 0, eve_client_app_detect_type: Default::default() };
    api.hsessions.push(hs);
    assert_eq!(api.get_payload_app_id(0), 4);

    // HTTP3 at index 0 with no hsession falls back to application_ids[PAYLOAD].
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = APP_ID_HTTP3;
    api.application_ids[payload_index()] = 13;
    assert_eq!(api.get_payload_app_id(0), 13);
    assert_eq!(api.get_payload_app_id(1), APP_ID_NONE);
}

#[test]
fn test_get_referred_app_id() {
    // cc:139-152. Non-HTTP2/3 at index 0 returns application_ids[REFERRED].
    let mut api = AppIdSessionApi::new();
    api.application_ids[referred_index()] = 17;
    assert_eq!(api.get_referred_app_id(0), 17);
    assert_eq!(api.get_referred_app_id(1), APP_ID_NONE);

    // HTTP2 out-of-range returns APP_ID_UNKNOWN, NOT APP_ID_NONE (cc:144).
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = APP_ID_HTTP2;
    api.application_ids[referred_index()] = 17;
    assert_eq!(api.get_referred_app_id(1), APP_ID_UNKNOWN);
    assert_ne!(APP_ID_UNKNOWN, APP_ID_NONE);

    // HTTP2 with a first hsession reads its referred_payload_app_id.
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = APP_ID_HTTP2;
    let mut hs = HttpSessionIds::new();
    hs.referred_payload_app_id = 19;
    api.hsessions.push(hs);
    assert_eq!(api.get_referred_app_id(0), 19);

    // HTTP3 at index 0 with no hsession has NO fallback: APP_ID_NONE (cc:151).
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = APP_ID_HTTP3;
    api.application_ids[referred_index()] = 17;
    assert_eq!(api.get_referred_app_id(0), APP_ID_NONE);
}

#[test]
fn test_get_first_stream_app_ids() {
    // cc:529-560. Non-HTTP2/3 returns (SERVICE, CLIENT, PAYLOAD, MISC) from
    // application_ids.
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = 24;
    api.application_ids[client_index()] = 25;
    api.application_ids[payload_index()] = 26;
    api.application_ids[misc_index()] = 27;
    assert_eq!(api.get_first_stream_app_ids(), (24, 25, 26, 27));

    // HTTP2 with a first hsession reads client/payload/misc off it.
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = APP_ID_HTTP2;
    let mut hs = HttpSessionIds::new();
    hs.client = AppIdDescriptor { my_id: 25, my_version: None, service_port: 0, service_ip: SfIp::new(), service_group: DAQ_PKTHDR_UNKNOWN, alpn_service_app_id: 0, deferred: false, port_service_id: 0, eve_client_app_id: 0, eve_client_app_detect_type: Default::default() };
    hs.payload = AppIdDescriptor { my_id: 26, my_version: None, service_port: 0, service_ip: SfIp::new(), service_group: DAQ_PKTHDR_UNKNOWN, alpn_service_app_id: 0, deferred: false, port_service_id: 0, eve_client_app_id: 0, eve_client_app_detect_type: Default::default() };
    hs.misc_app_id = 27;
    api.hsessions.push(hs);
    assert_eq!(api.get_first_stream_app_ids(), (APP_ID_HTTP2, 25, 26, 27));

    // HTTP3 with no hsession falls back to application_ids.
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = APP_ID_HTTP3;
    api.application_ids[client_index()] = 25;
    api.application_ids[payload_index()] = 26;
    api.application_ids[misc_index()] = 27;
    assert_eq!(api.get_first_stream_app_ids(), (APP_ID_HTTP3, 25, 26, 27));

    // HTTP2 with no hsession: the three ride APP_ID_NONE.
    let mut api = AppIdSessionApi::new();
    api.application_ids[svc_index()] = APP_ID_HTTP2;
    assert_eq!(api.get_first_stream_app_ids(), (APP_ID_HTTP2, APP_ID_NONE, APP_ID_NONE, APP_ID_NONE));
}

#[test]
fn test_is_service_over_quic() {
    // cc:240-251. True for HTTP3, QUIC, SMB over QUIC and DNS over QUIC.
    for id in [APP_ID_HTTP3, APP_ID_QUIC, APP_ID_SMB_OVER_QUIC, APP_ID_DNS_OVER_QUIC] {
        let mut api = AppIdSessionApi::new();
        api.application_ids[svc_index()] = id;
        assert!(api.is_service_over_quic(), "service {} must ride over QUIC", id);
    }
    // False otherwise, including the default APP_ID_NONE seat.
    let api = AppIdSessionApi::new();
    assert!(!api.is_service_over_quic());
    for id in [24, APP_ID_HTTP2] {
        let mut api = AppIdSessionApi::new();
        api.application_ids[svc_index()] = id;
        assert!(!api.is_service_over_quic());
    }
}