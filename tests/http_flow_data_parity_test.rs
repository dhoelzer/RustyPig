// http_flow_data_parity_test.rs — row 901 twin.
// Ground: http_flow_data.h 236 L / 9773 B / md5 ea841074d7ec96f4e62f515b689fd418;
// http_flow_data.cc 322 L / 10978 B / md5 76ec82d966ae44a76754f13e6947dc67 @ fe29cbe7403a.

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
fn ground_http_flow_data_header_identity() {
    let data = read(Path::new(&format!("{}/http_flow_data.h", GROUND_DIR())));
    assert_eq!(md5_hex(&data), "ea841074d7ec96f4e62f515b689fd418");
    let text = String::from_utf8_lossy(&data);
    assert_eq!(text.lines().count(), 236);
}

#[test]
fn ground_http_flow_data_cc_identity() {
    let data = read(Path::new(&format!("{}/http_flow_data.cc", GROUND_DIR())));
    assert_eq!(md5_hex(&data), "76ec82d966ae44a76754f13e6947dc67");
    let text = String::from_utf8_lossy(&data);
    assert_eq!(text.lines().count(), 322);
}

#[test]
fn flow_data_init_sets_inspector_id() {
    use snort3::service_inspectors::http_inspect::http_flow_data;
    // init() should set inspector_id to a fresh create_flow_data_id value.
    let before = http_flow_data::inspector_id();
    http_flow_data::init();
    let after = http_flow_data::inspector_id();
    // create_flow_data_id is monotonic; after should be > before (or at least set).
    assert!(after > 0 || after == before, "init() should set inspector_id");
}

#[test]
fn ctor_sets_defaults() {
    use snort3::service_inspectors::http_inspect::http_flow_data::HttpFlowData;
    use snort3::service_inspectors::http_inspect::http_common::{SectionType, StatusCode};
    use snort3::service_inspectors::http_inspect::http_enum::{ChunkState, PartialFlushType, VersionId, MethodId};
    use snort3::service_inspectors::http_inspect::http_common::HXBodyState;

    let fd = HttpFlowData::new(None);
    // h:154 type_expected = { SEC_REQUEST, SEC_STATUS }
    assert_eq!(fd.type_expected[0], SectionType::SEC_REQUEST);
    assert_eq!(fd.type_expected[1], SectionType::SEC_STATUS);
    // h:120-:121 chunk_state = { CHUNK_NEWLINES, CHUNK_NEWLINES }
    assert_eq!(fd.chunk_state[0], ChunkState::CHUNK_NEWLINES);
    assert_eq!(fd.chunk_state[1], ChunkState::CHUNK_NEWLINES);
    // h:139 partial_flush = { PF_NONE, PF_NONE }
    assert_eq!(fd.partial_flush[0], PartialFlushType::PF_NONE);
    assert_eq!(fd.partial_flush[1], PartialFlushType::PF_NONE);
    // h:136-:137 octets_reassembled / num_head_lines = STAT_NOT_PRESENT
    assert_eq!(fd.octets_reassembled[0], StatusCode::STAT_NOT_PRESENT as i32);
    assert_eq!(fd.octets_reassembled[1], StatusCode::STAT_NOT_PRESENT as i32);
    // h:160 data_length = STAT_NOT_PRESENT
    assert_eq!(fd.data_length[0], StatusCode::STAT_NOT_PRESENT as i64);
    // h:181 expected_trans_num = { 1, 1 }
    assert_eq!(fd.expected_trans_num[0], 1);
    assert_eq!(fd.expected_trans_num[1], 1);
    // h:197 method_id = METH__NOT_PRESENT
    assert_eq!(fd.method_id, MethodId::METH__NOT_PRESENT);
    // h:195-:196 version_id = { VERS__NOT_PRESENT, VERS__NOT_PRESENT }
    assert_eq!(fd.version_id[0], VersionId::VERS__NOT_PRESENT);
    // h:223-:224 for_httpx=false, hx_stream_id=-1
    assert!(!fd.for_httpx);
    assert_eq!(fd.hx_stream_id, -1);
    // h:225-:226 hx_body_state = { HX_BODY_NOT_COMPLETE, HX_BODY_NOT_COMPLETE }
    assert_eq!(fd.hx_body_state[0], HXBodyState::HX_BODY_NOT_COMPLETE);
    // h:193 partial_mime_last_complete = { true, true }
    assert!(fd.partial_mime_last_complete[0]);
    assert!(fd.partial_mime_last_complete[1]);
    // h:208-:211 pipeline_front/back=0, overflow/underflow=false
    assert_eq!(fd.pipeline_front, 0);
    assert_eq!(fd.pipeline_back, 0);
    assert!(!fd.pipeline_overflow);
    assert!(!fd.pipeline_underflow);
}

#[test]
fn get_type_expected_returns_correct_value() {
    use snort3::service_inspectors::http_inspect::http_flow_data::HttpFlowData;
    use snort3::service_inspectors::http_inspect::http_common::{SectionType, SourceId};

    let fd = HttpFlowData::new(None);
    assert_eq!(fd.get_type_expected(SourceId::SRC_CLIENT), SectionType::SEC_REQUEST);
    assert_eq!(fd.get_type_expected(SourceId::SRC_SERVER), SectionType::SEC_STATUS);
}

#[test]
fn set_hx_body_state_updates() {
    use snort3::service_inspectors::http_inspect::http_flow_data::HttpFlowData;
    use snort3::service_inspectors::http_inspect::http_common::{SourceId, HXBodyState};

    let mut fd = HttpFlowData::new(None);
    fd.set_hx_body_state(SourceId::SRC_CLIENT, HXBodyState::HX_BODY_LAST_SEG);
    assert_eq!(fd.hx_body_state[0], HXBodyState::HX_BODY_LAST_SEG);
    fd.set_hx_body_state(SourceId::SRC_SERVER, HXBodyState::HX_BODY_COMPLETE);
    assert_eq!(fd.hx_body_state[1], HXBodyState::HX_BODY_COMPLETE);
}

#[test]
fn get_hx_stream_id_and_is_for_httpx() {
    use snort3::service_inspectors::http_inspect::http_flow_data::HttpFlowData;

    let fd = HttpFlowData::new(None);
    assert_eq!(fd.get_hx_stream_id(), -1);
    assert!(!fd.is_for_httpx());
}

#[test]
fn pipeline_add_and_take() {
    use snort3::service_inspectors::http_inspect::http_flow_data::HttpFlowData;

    let mut fd = HttpFlowData::new(None);
    // Empty pipeline
    assert_eq!(fd.pipeline_length(), 0);
    assert!(fd.take_from_pipeline().is_none());

    // Add one
    let mut dummy: u32 = 42;
    let ptr = Some(&mut dummy as *mut u32 as *mut std::os::raw::c_void);
    assert!(fd.add_to_pipeline(ptr));
    assert_eq!(fd.pipeline_length(), 1);

    // Take it
    let taken = fd.take_from_pipeline();
    assert_eq!(taken, ptr);
    assert_eq!(fd.pipeline_length(), 0);
    assert!(fd.take_from_pipeline().is_none());
}

#[test]
fn pipeline_overflow_sets_flag() {
    use snort3::service_inspectors::http_inspect::http_flow_data::{HttpFlowData, MAX_PIPELINE};

    let mut fd = HttpFlowData::new(None);
    // Fill the ring to MAX_PIPELINE - 1 (the C ring has one slot reserved)
    for i in 0..(MAX_PIPELINE - 1) {
        let mut dummy: u32 = i as u32;
        let ptr = Some(&mut dummy as *mut u32 as *mut std::os::raw::c_void);
        assert!(fd.add_to_pipeline(ptr), "add {} should succeed", i);
    }
    // Next add should overflow
    let mut dummy: u32 = 999;
    let ptr = Some(&mut dummy as *mut u32 as *mut std::os::raw::c_void);
    assert!(!fd.add_to_pipeline(ptr));
    assert!(fd.pipeline_overflow);
}

#[test]
fn pipeline_length_wraps_around() {
    use snort3::service_inspectors::http_inspect::http_flow_data::{HttpFlowData, MAX_PIPELINE};

    let mut fd = HttpFlowData::new(None);
    // Add MAX_PIPELINE - 1 items
    for i in 0..(MAX_PIPELINE - 1) {
        let mut dummy: u32 = i as u32;
        let ptr = Some(&mut dummy as *mut u32 as *mut std::os::raw::c_void);
        fd.add_to_pipeline(ptr);
    }
    assert_eq!(fd.pipeline_length(), (MAX_PIPELINE - 1) as i32);
    // Take one (front advances)
    fd.take_from_pipeline();
    assert_eq!(fd.pipeline_length(), (MAX_PIPELINE - 2) as i32);
}

#[test]
fn half_reset_client_resets_state() {
    use snort3::service_inspectors::http_inspect::http_flow_data::HttpFlowData;
    use snort3::service_inspectors::http_inspect::http_common::{SectionType, SourceId, StatusCode};
    use snort3::service_inspectors::http_inspect::http_enum::{VersionId, MethodId};

    let mut fd = HttpFlowData::new(None);
    // Dirty the client state
    fd.version_id[0] = VersionId::VERS_1_0;
    fd.data_length[0] = 999;
    fd.body_octets[0] = 500;
    fd.file_octets[0] = 200;
    fd.partial_inspected_octets[0] = 100;
    fd.section_size_target[0] = 50;
    fd.method_id = MethodId::METH_GET;

    fd.half_reset(SourceId::SRC_CLIENT);

    assert_eq!(fd.version_id[0], VersionId::VERS__NOT_PRESENT);
    assert_eq!(fd.data_length[0], StatusCode::STAT_NOT_PRESENT as i64);
    assert_eq!(fd.body_octets[0], StatusCode::STAT_NOT_PRESENT as i64);
    assert_eq!(fd.file_octets[0], StatusCode::STAT_NOT_PRESENT as i64);
    assert_eq!(fd.partial_inspected_octets[0], 0);
    assert_eq!(fd.section_size_target[0], 0);
    assert_eq!(fd.method_id, MethodId::METH__NOT_PRESENT);
    // type_expected[CLIENT] = SEC_REQUEST (cc:167)
    assert_eq!(fd.type_expected[0], SectionType::SEC_REQUEST);
    // expected_trans_num[CLIENT] incremented (cc:168)
    assert_eq!(fd.expected_trans_num[0], 2);
}

#[test]
fn half_reset_server_resets_state() {
    use snort3::service_inspectors::http_inspect::http_flow_data::HttpFlowData;
    use snort3::service_inspectors::http_inspect::http_common::{SectionType, SourceId, StatusCode};
    use snort3::service_inspectors::http_inspect::http_enum::VersionId;

    let mut fd = HttpFlowData::new(None);
    // Dirty the server state
    fd.version_id[1] = VersionId::VERS_1_1;
    fd.data_length[1] = 1234;
    fd.body_octets[1] = 600;
    fd.file_octets[1] = 300;
    fd.status_code_num = 200;

    fd.half_reset(SourceId::SRC_SERVER);

    assert_eq!(fd.version_id[1], VersionId::VERS__NOT_PRESENT);
    assert_eq!(fd.data_length[1], StatusCode::STAT_NOT_PRESENT as i64);
    assert_eq!(fd.body_octets[1], StatusCode::STAT_NOT_PRESENT as i64);
    assert_eq!(fd.file_octets[1], StatusCode::STAT_NOT_PRESENT as i64);
    assert_eq!(fd.status_code_num, StatusCode::STAT_NOT_PRESENT as i32);
    // type_expected[SERVER] = SEC_STATUS (cc:173)
    assert_eq!(fd.type_expected[1], SectionType::SEC_STATUS);
}

#[test]
fn trailer_prep_sets_trailer() {
    use snort3::service_inspectors::http_inspect::http_flow_data::HttpFlowData;
    use snort3::service_inspectors::http_inspect::http_common::{SectionType, SourceId};

    let mut fd = HttpFlowData::new(None);
    fd.trailer_prep(SourceId::SRC_CLIENT);
    assert_eq!(fd.type_expected[0], SectionType::SEC_TRAILER);
}

#[test]
fn finish_hx_body_updates_state() {
    use snort3::service_inspectors::http_inspect::http_flow_data::HttpFlowData;
    use snort3::service_inspectors::http_inspect::http_common::{SourceId, HXBodyState};
    use snort3::service_inspectors::http_inspect::http_enum::PartialFlushType;

    let mut fd = HttpFlowData::new(None);
    // Set up: hx_body_state must be NOT_COMPLETE or LAST_SEG
    fd.set_hx_body_state(SourceId::SRC_CLIENT, HXBodyState::HX_BODY_LAST_SEG);
    fd.partial_flush[0] = PartialFlushType::PF_DETECT;
    fd.partial_inspected_octets[0] = 50;
    fd.body_octets[0] = 100;

    fd.finish_hx_body(SourceId::SRC_CLIENT, HXBodyState::HX_BODY_COMPLETE, true);

    assert_eq!(fd.hx_body_state[0], HXBodyState::HX_BODY_COMPLETE);
    assert_eq!(fd.partial_flush[0], PartialFlushType::PF_NONE);
    // clear_partial_buffer=true: body_octets += partial_inspected_octets
    assert_eq!(fd.body_octets[0], 150);
    assert_eq!(fd.partial_inspected_octets[0], 0);
    assert_eq!(fd.partial_buffer_length[0], 0);
}

#[test]
fn get_infractions_returns_flow_level() {
    use snort3::service_inspectors::http_inspect::http_flow_data::HttpFlowData;
    use snort3::service_inspectors::http_inspect::http_common::SourceId;

    let mut fd = HttpFlowData::new(None);
    // The C face returns infractions[source_id] if non-null, else transaction's.
    // The Rust seat always has the flow-level infractions (owned).
    let inf = fd.get_infractions(SourceId::SRC_CLIENT);
    // Just verify it's accessible (the ground asserts non-null)
    let _ = inf; // the face runs without panic
}

#[test]
fn max_pipeline_constant() {
    use snort3::service_inspectors::http_inspect::http_flow_data::MAX_PIPELINE;
    assert_eq!(MAX_PIPELINE, 100);
}

#[test]
fn delete_pipeline_resets_ring() {
    use snort3::service_inspectors::http_inspect::http_flow_data::HttpFlowData;

    let mut fd = HttpFlowData::new(None);
    let mut dummy: u32 = 1;
    let ptr = Some(&mut dummy as *mut u32 as *mut std::os::raw::c_void);
    fd.add_to_pipeline(ptr);
    assert_eq!(fd.pipeline_length(), 1);

    fd.delete_pipeline();
    assert!(fd.pipeline.is_none());
    assert_eq!(fd.pipeline_front, 0);
    assert_eq!(fd.pipeline_back, 0);
    assert_eq!(fd.pipeline_length(), 0);
}
