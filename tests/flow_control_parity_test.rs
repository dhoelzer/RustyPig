// http_msg_start_parity_test.rs — row 906 twin.
// Ground: http_msg_start.h 65 L / 2716 B / md5 fc5d7a47e9b2c0525442edab4cb16d74;
// http_msg_start.cc 123 L / 4216 B / md5 a0c04da8621c6db78e270615c9b587b8.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/ssl_flow_data_parity_test.rs)
// ---------------------------------------------------------------------------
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


const GROUND_DIR: &str = "/opt/data/snort3-src/src/flow";

#[test]
fn ground_header_identity() {
    let path = format!("{}/flow_control.h", GROUND_DIR);
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "e7b7b7cd98c9da886518c86406410d22", "flow_control.h md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 134, "flow_control.h line count");
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/flow_control.cc", GROUND_DIR);
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "a914651ae31252a23f483181e3dabb12", "flow_control.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 806, "flow_control.cc line count");
}

#[test]
fn flow_control_instance_methods() {
    // Create a FlowControl instance and verify it can be constructed
    let config = snort3::flow::flow_config::FlowCacheConfig {
        max_flows: 100,
        pruning_timeout: 60,
        proto: vec![],
        prune_flows: 10,
        allowlist_cache: false,
    };
    let mut fc = snort3::flow::flow_control::FlowControl::new(config);
    
    // Verify basic accessors work
    let _ = fc.get_flow_cache_config();
    let _ = fc.get_flows_allocated();
}

#[test]
fn flow_control_exp_cache_cluster() {
    use snort3::flow::flow_config::FlowCacheConfig;
    use snort3::flow::flow_control::FlowControl;

    let config = FlowCacheConfig {
        max_flows: 100,
        pruning_timeout: 60,
        proto: vec![],
        prune_flows: 10,
        allowlist_cache: false,
    };
    let mut fc = FlowControl::new(config);

    // ground h:129 `ExpectCache* exp_cache = nullptr` — get_exp_cache is null
    // before init_exp.
    assert!(fc.get_exp_cache().is_null(), "exp_cache null before init_exp");

    // Ground add_expected_ignore/add_expected deref a null exp_cache (UB); the
    // Rust SAFETY GUARD returns -1 while exp_cache is None.
    let ret = fc.add_expected_ignore(
        std::ptr::null(),
        snort3::framework::decode_data::PktType::Tcp,
        6,
        std::ptr::null(),
        0,
        std::ptr::null(),
        0,
        snort3::flow::expect_cache::SSN_DIR_BOTH,
        std::ptr::null_mut(),
    );
    assert_eq!(ret, -1, "add_expected_ignore returns -1 when exp_cache unset");

    // init_exp(max): ground cc:772 `max >>= 9`, cc:774-775 `if (!max) max = 2`.
    // max=1 -> 1>>9 == 0 -> bumped to 2, so the cache is allocated.
    fc.init_exp(1);
    assert!(!fc.get_exp_cache().is_null(), "exp_cache allocated after init_exp");

    // add_expected now delegates to the real ExpectCache. With a null ctrl_pkt
    // the write path would deref it, so instead exercise the delegation via the
    // null-pkth safety guard inside ExpectCache::add_flow is NOT reachable here
    // (ctrl_pkt null derefs first). We only assert the delegate is wired by
    // confirming a non-null exp_cache pointer and that get_exp_cache returns the
    // same address across calls.
    let p1 = fc.get_exp_cache();
    let p2 = fc.get_exp_cache();
    assert_eq!(p1, p2, "get_exp_cache is stable");
    assert!(!p1.is_null(), "exp_cache pointer non-null after init_exp");
}

#[test]
fn flow_control_init_proto_registry() {
    use snort3::flow::flow_config::FlowCacheConfig;
    use snort3::flow::flow_control::{FlowControl, InspectSsnFunc, PROTO_SESSION_SLOTS};

    let config = FlowCacheConfig {
        max_flows: 100,
        pruning_timeout: 60,
        proto: vec![],
        prune_flows: 10,
        allowlist_cache: false,
    };
    let mut fc = FlowControl::new(config);

    // ground h:125 `InspectSsnFunc get_proto_session[to_utype(PktType::MAX)] = {}`
    // — the registry starts all-null.
    assert_eq!(fc.get_proto_session.len(), PROTO_SESSION_SLOTS);
    for (i, slot) in fc.get_proto_session.iter().enumerate() {
        assert!(slot.is_none(), "slot {i} null before init_proto");
    }

    // ground cc:395-400 `get_proto_session[to_utype(type)] = get_ssn`.
    // A trivial fn pointer stands in for a real stream inspector session getter.
    extern "C" fn fake_get_ssn(_flow: *mut snort3::flow::flow::Flow) -> *mut snort3::stream::tcp::tcp_session::TcpSession {
        std::ptr::null_mut()
    }
    let fnp: InspectSsnFunc = fake_get_ssn;

    fc.init_proto(snort3::framework::decode_data::PktType::Tcp, fnp);
    // to_utype(PktType::Tcp) == 2 (decode_data.rs:17).
    assert!(fc.get_proto_session[2].is_some(), "TCP slot registered");
    assert!(fc.get_proto_session[3].is_none(), "UDP slot still null");

    // DEVIATION: out-of-range type is bounds-checked (ignored), where ground
    // would write past the array (UB). PktType::Max == 8 == PROTO_SESSION_SLOTS,
    // so it is out of range and must NOT panic.
    fc.init_proto(snort3::framework::decode_data::PktType::Max, fnp);
    assert_eq!(fc.get_proto_session.len(), PROTO_SESSION_SLOTS, "no resize on out-of-range");
}
