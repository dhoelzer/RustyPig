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
    let path = format!("{}/flow_control.h", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "e7b7b7cd98c9da886518c86406410d22", "flow_control.h md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 134, "flow_control.h line count");
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/flow_control.cc", GROUND_DIR());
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
    move_to_allowlist_on_excess: false,
    allowlist_max_excess_flows: 0,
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
    move_to_allowlist_on_excess: false,
    allowlist_max_excess_flows: 0,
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
    move_to_allowlist_on_excess: false,
    allowlist_max_excess_flows: 0,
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

// ======================================================================
// check_expected_flow (h:76; cc:780-789)
//
//     void FlowControl::check_expected_flow(Flow* flow, Packet* p)
//     {
//         bool ignore = exp_cache->check(p, flow);
//         if ( ignore )
//         {
//             flow->ssn_state.ignore_direction = SSN_DIR_BOTH;
//             DetectionEngine::disable_all(p);
//         }
//     }
// ======================================================================

/// Build a control Packet with an IpsContext carrying a real SnortConfig, so
/// ExpectCache::check's find_node_by_packet can deref pkt.context->conf without
/// faulting (expect_cache.rs:681) and init_vlan/init_mpls get a live config.
fn boxed_ctrl_with_context() -> *mut snort3::protocols::packet::Packet {
    let mut ctrl = snort3::protocols::packet::Packet::new(vec![0u8; 0], 0);
    let sc = Box::leak(Box::new(snort3::main::snort_configp::SnortConfig::default()));
    ctrl.context = Box::into_raw(Box::new(snort3::detection::ips_context::IpsContext {
        conf: sc as *const snort3::main::snort_configp::SnortConfig,
        ..Default::default()
    }));
    Box::into_raw(Box::new(ctrl))
}

fn test_config() -> snort3::flow::flow_config::FlowCacheConfig {
    snort3::flow::flow_config::FlowCacheConfig {
        max_flows: 100,
        pruning_timeout: 60,
        proto: vec![],
        prune_flows: 10,
        allowlist_cache: false,
    move_to_allowlist_on_excess: false,
    allowlist_max_excess_flows: 0,
    }
}

/// Ground cc:782 — when `init_exp` was never called (`exp_cache` is None) there
/// is no cache to consult. Ground derefs a null `exp_cache` (UB); the Rust port
/// guards `None` and no-ops (SAFETY-GUARD, documented on the method).
#[test]
fn check_expected_flow_no_cache_is_noop() {
    let mut fc = snort3::flow::flow_control::FlowControl::new(test_config());
    // exp_cache is None (init_exp not called).
    assert!(fc.get_exp_cache().is_null(), "exp_cache null before init_exp");

    let flow_ptr = Box::into_raw(Box::new(snort3::flow::flow::Flow::new()));
    let pkt_ptr = boxed_ctrl_with_context();

    // Must not panic, must not mutate the flow.
    fc.check_expected_flow(flow_ptr, pkt_ptr);

    // SAFETY: flow_ptr/pkt_ptr are live Box pointers owned by this test.
    let flow = unsafe { &*flow_ptr };
    assert_ne!(
        flow.ssn_state.ignore_direction,
        snort3::flow::expect_cache::SSN_DIR_BOTH as i8,
        "no-op path must not set ignore_direction"
    );

    // Cleanup.
    unsafe {
        let _ = Box::from_raw(flow_ptr);
        let p = Box::from_raw(pkt_ptr);
        let _ = Box::from_raw(p.context);
    }
}

/// Ground cc:784-788 — the ignore branch. When `exp_cache->check` reports a hit,
/// the flow's ignore_direction is forced to SSN_DIR_BOTH and the packet's
/// active_rules is reset to NONE (DetectionEngine::disable_all, cc:393-398).
///
/// The hit is produced by seeding ExpectCache with a FlowKey derived from a
/// control packet, then consulting the SAME packet through check(): both sides
/// run FlowKey::init_from_pkthdr over the identical pkth/ip_api, so the keys
/// round-trip and process_expected fires.
#[test]
fn check_expected_flow_hit_sets_ignore_and_disables() {
    let mut fc = snort3::flow::flow_control::FlowControl::new(test_config());
    fc.init_exp(16);
    let ec = fc.get_exp_cache();
    assert!(!ec.is_null(), "init_exp must create the cache");

    // ---- control packet: real context + pkth + ip_api ----
    let ctrl_ptr = boxed_ctrl_with_context();
    let pkth = snort3::detection::ips_context::DAQ_PktHdr_t::default();
    unsafe { (*ctrl_ptr).pkth = Box::into_raw(Box::new(pkth)) as *const _ };
    // proto_bits = 0 -> no VLAN/MPLS. The check-side FlowKey derives
    // pkt_type / ip_proto / sp / dp from the packet, so they must match the
    // add_flow explicit args or the keys will not round-trip:
    //   - pkt_type = PktType::Ip (1)  == add_flow pkt_type arg
    //   - ip_proto_next = TCP (6)     == add_flow ip_proto arg
    //   - ptrs.sp / ptrs.dp = 0       == add_flow cli/srv ports (zero ports,
    //     see the seeding note below — non-zero ports swap under init4)
    unsafe {
        (*ctrl_ptr).ptrs.ip_api.set_addresses(
            &ip4(10, 0, 0, 1),
            &ip4(10, 0, 0, 2),
        );
        (*ctrl_ptr).ptrs.set_pkt_type(snort3::framework::decode_data::PktType::Ip);
        (*ctrl_ptr).ptrs.sp = 0;
        (*ctrl_ptr).ptrs.dp = 0;
        (*ctrl_ptr).ip_proto_next = snort3::framework::codec::ip_protocol::TCP;
    }

    // The FlowKey add_flow builds from ctrl_ptr.
    let cli = ip4(10, 0, 0, 1);
    let srv = ip4(10, 0, 0, 2);

    // Seed the cache: add_flow derives a key from ctrl_ptr and stores an
    // ExpectFlow for (cli,srv). Ports are ZERO so the key round-trips:
    //   - add_flow key: init4(cli:10.0.0.1:0, srv:10.0.0.2:0, order=true)
    //     -> src_val < dst_val -> port_l=0, port_h=0, reversed=false.
    //   - check key: find_node_by_packet reads src=get_dst=10.0.0.2,
    //     dst=get_src=10.0.0.1, sp=0, dp=0 -> init4 -> port_l=0, port_h=0.
    // Non-zero ports would swap under init4 (server<client) and the key would
    // not match the full or partial-port fallback lookups.
    let ret = unsafe {
        (*ec).add_flow(
            ctrl_ptr,
            snort3::framework::decode_data::PktType::Ip as u8,
            6, // TCP
            &cli as *const snort3::sfip::sf_ip::SfIp,
            0,
            &srv as *const snort3::sfip::sf_ip::SfIp,
            0,
            snort3::flow::expect_cache::SSN_DIR_BOTH,
            std::ptr::null_mut(),
            snort3::target_based::snort_protocols::UNKNOWN_PROTOCOL_ID,
            false,
            false,
            false,
            false,
        )
    };
    assert!(ret >= 0, "add_flow must succeed, got {ret}");
    assert_eq!(unsafe { (*ec).get_expects() }, 1, "one expect seeded");

    // ---- the flow to be ignored ----
    let flow_ptr = Box::into_raw(Box::new(snort3::flow::flow::Flow::new()));
    assert_eq!(
        unsafe { (*flow_ptr).ssn_state.ignore_direction },
        0,
        "ignore_direction starts NONE"
    );
    // active_rules starts non-NONE so we can prove disable_all flips it.
    unsafe {
        (*(*ctrl_ptr).context).active_rules = snort3::detection::ips_context::ActiveRules::Content;
    }

    // ---- the hit: check() over the SAME control packet ----
    fc.check_expected_flow(flow_ptr, ctrl_ptr);

    unsafe {
        let flow = &*flow_ptr;
        assert_eq!(
            flow.ssn_state.ignore_direction,
            snort3::flow::expect_cache::SSN_DIR_BOTH as i8,
            "hit forces ignore_direction = SSN_DIR_BOTH"
        );
        assert_eq!(
            (*(*ctrl_ptr).context).active_rules,
            snort3::detection::ips_context::ActiveRules::None,
            "hit disables detection (active_rules = NONE)"
        );
        // Cleanup.
        let _ = Box::from_raw(flow_ptr);
        let p = Box::from_raw(ctrl_ptr);
        let _ = Box::from_raw(p.pkth as *mut snort3::detection::ips_context::DAQ_PktHdr_t);
        let _ = Box::from_raw(p.context);
    }
}

/// Ground cc:780-789 — a null Flow or null Packet is a SAFETY-GUARD early-return
/// in the Rust port (ground would fault inside exp_cache->check). Must not panic.
#[test]
fn check_expected_flow_null_guards() {
    let mut fc = snort3::flow::flow_control::FlowControl::new(test_config());
    fc.init_exp(16);

    let flow_ptr = Box::into_raw(Box::new(snort3::flow::flow::Flow::new()));
    let pkt_ptr = boxed_ctrl_with_context();

    // null packet -> no panic, no mutation.
    fc.check_expected_flow(flow_ptr, std::ptr::null_mut());
    // null flow -> no panic.
    fc.check_expected_flow(std::ptr::null_mut(), pkt_ptr);
    // both null -> no panic.
    fc.check_expected_flow(std::ptr::null_mut(), std::ptr::null_mut());

    let flow = unsafe { &*flow_ptr };
    assert_ne!(flow.ssn_state.ignore_direction, snort3::flow::expect_cache::SSN_DIR_BOTH as i8);

    unsafe {
        let _ = Box::from_raw(flow_ptr);
        let p = Box::from_raw(pkt_ptr);
        let _ = Box::from_raw(p.context);
    }
}

fn ip4(o1: u8, o2: u8, o3: u8, o4: u8) -> snort3::sfip::sf_ip::SfIp {
    let mut ip = snort3::sfip::sf_ip::SfIp::new();
    ip.set_raw(&[o1, o2, o3, o4], 2); // 2 = AF_INET (sf_ip.rs)
    ip
}
