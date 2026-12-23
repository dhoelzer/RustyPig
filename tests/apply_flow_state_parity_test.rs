// apply_flow_state parity twin — flow/flow_control.cc:587-633
// (FlowControl::apply_flow_state) plus the FlowControl::last_pkt_type member
// (flow_control.h:130) and the ActiveWorld-threaded set_drop_reason("session")
// legs (active.cc:1050-1054 via the with_ctx seat, active_ctx.rs).
//
// Ground behavior pinned here:
//   - SETUP -> set_state(ALLOW), return false (cc:591-593).
//   - INSPECT -> return true; the two asserts are debug-only (cc:595-598).
//   - ALLOW + new_flow -> Stream::stop_inspection(flow, p, SSN_DIR_BOTH)
//     (cc:601-602), which ends in set_state(ALLOW) + disable_all.
//   - ALLOW + !new_flow -> DetectionEngine::disable_all(p) (cc:604).
//   - BLOCK + new_flow -> Stream::drop_traffic(p, SSN_DIR_BOTH) sets BOTH
//     SSNFLAG_DROP_CLIENT|SSNFLAG_DROP_SERVER (stream.cc:315-329).
//   - BLOCK + !new_flow -> p->active->block_again() (cc:611) -> active_action
//     = ACT_BLOCK.
//   - BLOCK/RESET both end: set_drop_reason("session") (first-wins,
//     active.cc:1050-1054) + disable_all + flow_log (no-op stub).
//   - RESET + new_flow -> drop_traffic; RESET + !new_flow -> reset_again()
//     -> active_action = ACT_RESET; then blocked_flow predicate.
//   - Every non-INSPECT arm returns false (cc:605/617/631).
//   - FlowControl::last_pkt_type cold seed = PktType::NONE (h:130 NSDMI).
//
// House laws honored: std-only MD5 helper (house-md5 law); ground-source
// anchors + identity pins; order-independent snapshot-before / assert-after;
// free boxed packets ONLY via free_packet; free Flow+session via
// free_flow_session; tripwire tokens avoided.

use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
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
                b = b.wrapping_add(
                    a.wrapping_add(f)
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

fn ground(rel: &str) -> Vec<u8> {
    let p = Path::new(ground_lit_1()).join(rel);
    read(&p)
}

const FLOW_CONTROL_CC_REL: &str = "flow/flow_control.cc";
const FLOW_CONTROL_H_REL: &str = "flow/flow_control.h";

// ---------------------------------------------------------------------------
// Ground identity pins (the ground-read-only law)
// ---------------------------------------------------------------------------

/// flow_control.cc is the apply_flow_state home: 806 lines / 24,429 bytes.
#[test]
fn ground_identity_flow_control_cc() {
    let bytes = ground(FLOW_CONTROL_CC_REL);
    assert_eq!(bytes.len(), 24429, "flow_control.cc byte count");
    assert_eq!(
        String::from_utf8_lossy(&bytes).lines().count(),
        806,
        "flow_control.cc line count"
    );
    assert_eq!(
        md5_hex(&bytes),
        "a914651ae31252a23f483181e3dabb12",
        "flow_control.cc md5"
    );
}

/// flow_control.h carries the h:79 apply_flow_state decl and the h:130
/// last_pkt_type member: 134 lines / 4,939 bytes.
#[test]
fn ground_identity_flow_control_h() {
    let bytes = ground(FLOW_CONTROL_H_REL);
    assert_eq!(bytes.len(), 4939, "flow_control.h byte count");
    assert_eq!(
        String::from_utf8_lossy(&bytes).lines().count(),
        134,
        "flow_control.h line count"
    );
    assert_eq!(
        md5_hex(&bytes),
        "e7b7b7cd98c9da886518c86406410d22",
        "flow_control.h md5"
    );
}

/// The ground anchors: h:79 decl + h:130 NSDMI, and the cc:587 body head.
#[test]
fn ground_source_anchors() {
    let h_bytes = ground(FLOW_CONTROL_H_REL);
    let h = String::from_utf8_lossy(&h_bytes);
    let h_lines: Vec<&str> = h.lines().collect();
    assert!(
        h_lines[78].contains("static bool apply_flow_state"),
        "h:79 decl: {}",
        h_lines[78]
    );
    assert!(
        h_lines[129].contains("last_pkt_type") && h_lines[129].contains("PktType::NONE"),
        "h:130 member: {}",
        h_lines[129]
    );

    let cc_bytes = ground(FLOW_CONTROL_CC_REL);
    let cc = String::from_utf8_lossy(&cc_bytes);
    let cc_lines: Vec<&str> = cc.lines().collect();
    assert!(
        cc_lines[586].contains("bool FlowControl::apply_flow_state"),
        "cc:587 body head: {}",
        cc_lines[586]
    );
    assert!(
        cc_lines[631].contains("return false"),
        "cc:632 fall-through: {}",
        cc_lines[631]
    );
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

fn cfg() -> snort3::flow::flow_config::FlowCacheConfig {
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

/// Boxed Packet with a live SnortConfig + IpsContext (conf + active_rules
/// derefs) and a raw Active pointer, so the BLOCK/RESET legs are live.
fn boxed_packet_with_context() -> *mut snort3::protocols::packet::Packet {
    let mut p = snort3::protocols::packet::Packet::new(vec![0u8; 0], 0);
    let sc = Box::leak(Box::new(snort3::main::snort_configp::SnortConfig::default()));
    p.context = Box::into_raw(Box::new(snort3::detection::ips_context::IpsContext {
        conf: sc as *const snort3::main::snort_configp::SnortConfig,
        ..Default::default()
    }));
    let a = Box::leak(Box::new(snort3::packet_io::active::Active::new()));
    p.active = a as *mut snort3::packet_io::active::Active;
    Box::into_raw(Box::new(p))
}

fn free_packet(p: *mut snort3::protocols::packet::Packet) {
    if p.is_null() {
        return;
    }
    unsafe {
        let ctx = (*p).context;
        let act = (*p).active;
        if !ctx.is_null() {
            let _ = Box::from_raw(ctx);
        }
        if !act.is_null() {
            let _ = Box::from_raw(act);
        }
        let _ = Box::from_raw(p);
    }
}

fn _free_flow_session(flow: *mut snort3::flow::flow::Flow, session: *mut snort3::stream::tcp::tcp_session::TcpSession) {
    if !flow.is_null() {
        let _ = unsafe { Box::from_raw(flow) };
    }
    if !session.is_null() {
        let _ = unsafe { Box::from_raw(session) };
    }
}

// ---------------------------------------------------------------------------
// SETUP arm (cc:591-593)
// ---------------------------------------------------------------------------

#[test]
fn setup_arm_sets_allow_and_returns_false() {
    use snort3::flow::flow::FlowState;
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let flow = Box::into_raw(Box::new(snort3::flow::flow::Flow::default()));
    let p = boxed_packet_with_context();

    unsafe { (*flow).flow_state = FlowState::Setup };
    let before = unsafe { (*flow).flow_state };
    assert_eq!(before as u8, 0, "SETUP cold state");

    let ret = fc.apply_flow_state(flow, p, false);
    assert!(!ret, "cc:593 SETUP returns false");
    assert_eq!(
        unsafe { (*flow).flow_state } as u8,
        FlowState::Allow as u8,
        "cc:592 set_state(ALLOW)"
    );

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow) };
}

// ---------------------------------------------------------------------------
// INSPECT arm (cc:595-598)
// ---------------------------------------------------------------------------

#[test]
fn inspect_arm_returns_true() {
    use snort3::flow::flow::FlowState;
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let flow = Box::into_raw(Box::new(snort3::flow::flow::Flow::default()));
    let p = boxed_packet_with_context();

    unsafe { (*flow).flow_state = FlowState::Inspect };
    let ret = fc.apply_flow_state(flow, p, false);
    assert!(ret, "cc:597 INSPECT returns true");
    // the state is untouched
    assert_eq!(
        unsafe { (*flow).flow_state } as u8,
        FlowState::Inspect as u8,
        "INSPECT leaves state"
    );

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow) };
}

// ---------------------------------------------------------------------------
// ALLOW arm (cc:600-605)
// ---------------------------------------------------------------------------

#[test]
fn allow_new_flow_stops_inspection() {
    use snort3::flow::flow::FlowState;
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let mut flow = Box::new(snort3::flow::flow::Flow::default());
    // stop_inspection's flush legs only fire for pkt_type == TCP; keep the
    // cold (non-TCP) posture so the arm's observable is the state transition.
    flow.pkt_type = snort3::framework::decode_data::PktType::Ip as u8;
    let flow_ptr = Box::into_raw(flow);
    let p = boxed_packet_with_context();

    unsafe { (*flow_ptr).flow_state = FlowState::Allow };
    let ret = fc.apply_flow_state(flow_ptr, p, true);
    assert!(!ret, "cc:605 ALLOW returns false");
    // stop_inspection ends in set_state(ALLOW) (stream.cc:302) — already Allow.
    assert_eq!(
        unsafe { (*flow_ptr).flow_state } as u8,
        FlowState::Allow as u8,
        "cc:602 stop_inspection keeps ALLOW"
    );

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow_ptr) };
}

#[test]
fn allow_old_flow_disables_and_allows() {
    use snort3::detection::ips_context::ActiveRules;
    use snort3::flow::flow::FlowState;
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let flow = Box::into_raw(Box::new(snort3::flow::flow::Flow::default()));
    let p = boxed_packet_with_context();

    unsafe {
        (*flow).flow_state = FlowState::Allow;
        // arm the disable_all leg: context starts CONTENT.
        (*(*p).context).active_rules = ActiveRules::Content;
    }

    let ret = fc.apply_flow_state(flow, p, false);
    assert!(!ret, "cc:605 ALLOW returns false");
    assert_eq!(
        unsafe { (*(*p).context).active_rules } as u8,
        ActiveRules::None as u8,
        "cc:604 disable_all writes NONE"
    );

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow) };
}

// ---------------------------------------------------------------------------
// BLOCK arm (cc:607-617)
// ---------------------------------------------------------------------------

#[test]
fn block_new_flow_drops_traffic_both_dirs() {
    use snort3::flow::flow::{FlowState, SSNFLAG_DROP_CLIENT, SSNFLAG_DROP_SERVER};
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let flow = Box::new(snort3::flow::flow::Flow::default());
    let flow_ptr = Box::into_raw(flow);
    let p = boxed_packet_with_context();

    unsafe {
        (*flow_ptr).flow_state = FlowState::Block;
        (*p).flow = flow_ptr; // drop_traffic walks p->flow (stream.cc:315-329)
    }
    let before_flags = unsafe { (*flow_ptr).ssn_state.session_flags };

    let ret = fc.apply_flow_state(flow_ptr, p, true);
    assert!(!ret, "cc:617 BLOCK returns false");

    let after_flags = unsafe { (*flow_ptr).ssn_state.session_flags };
    assert_eq!(
        after_flags & (SSNFLAG_DROP_CLIENT | SSNFLAG_DROP_SERVER),
        SSNFLAG_DROP_CLIENT | SSNFLAG_DROP_SERVER,
        "cc:609 drop_traffic sets both dirs"
    );
    // order-independent: the pre-existing flags are preserved
    assert_eq!(
        after_flags & !before_flags,
        SSNFLAG_DROP_CLIENT | SSNFLAG_DROP_SERVER,
        "only the drop bits are added"
    );

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow_ptr) };
}

#[test]
fn block_old_flow_block_again_and_session_reason() {
    use snort3::flow::flow::FlowState;
    use snort3::packet_io::active::ACT_BLOCK;
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let flow = Box::into_raw(Box::new(snort3::flow::flow::Flow::default()));
    let p = boxed_packet_with_context();

    unsafe {
        (*flow).flow_state = FlowState::Block;
        // pre-arm: reason already set -> first-wins law must NOT overwrite.
        (*(*p).active).drop_reason = Some("snort");
    }

    let ret = fc.apply_flow_state(flow, p, false);
    assert!(!ret, "cc:617 BLOCK returns false");
    assert_eq!(
        unsafe { (*(*p).active).active_action },
        ACT_BLOCK,
        "cc:611 block_again -> ACT_BLOCK"
    );
    assert_eq!(
        unsafe { (*(*p).active).drop_reason },
        Some("snort"),
        "cc:613 first-wins: pre-existing reason kept"
    );

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow) };
}

#[test]
fn block_old_flow_sets_session_reason_when_cold() {
    use snort3::flow::flow::FlowState;
    use snort3::packet_io::active::ACT_BLOCK;
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let flow = Box::into_raw(Box::new(snort3::flow::flow::Flow::default()));
    let p = boxed_packet_with_context();

    unsafe {
        (*flow).flow_state = FlowState::Block;
        // cold reason (Active::new seeds None)
        assert!((*(*p).active).drop_reason.is_none());
    }

    let ret = fc.apply_flow_state(flow, p, false);
    assert!(!ret);
    assert_eq!(unsafe { (*(*p).active).active_action }, ACT_BLOCK);
    assert_eq!(
        unsafe { (*(*p).active).drop_reason },
        Some("session"),
        "cc:613 set_drop_reason(\"session\") on the cold seat"
    );

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow) };
}

// ---------------------------------------------------------------------------
// RESET arm (cc:619-631)
// ---------------------------------------------------------------------------

#[test]
fn reset_new_flow_drops_traffic_and_blocks() {
    use snort3::flow::flow::{FlowState, SSNFLAG_DROP_CLIENT, SSNFLAG_DROP_SERVER};
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let flow = Box::into_raw(Box::new(snort3::flow::flow::Flow::default()));
    let p = boxed_packet_with_context();

    unsafe {
        (*flow).flow_state = FlowState::Reset;
        (*p).flow = flow; // drop_traffic + blocked_flow walk p->flow
    }
    let before_flags = unsafe { (*flow).ssn_state.session_flags };

    let ret = fc.apply_flow_state(flow, p, true);
    assert!(!ret, "cc:631 RESET returns false");

    let after_flags = unsafe { (*flow).ssn_state.session_flags };
    assert_eq!(
        after_flags & (SSNFLAG_DROP_CLIENT | SSNFLAG_DROP_SERVER),
        SSNFLAG_DROP_CLIENT | SSNFLAG_DROP_SERVER,
        "cc:620 drop_traffic sets both dirs"
    );
    assert_eq!(
        after_flags & !before_flags,
        SSNFLAG_DROP_CLIENT | SSNFLAG_DROP_SERVER,
        "only the drop bits are added"
    );

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow) };
}

#[test]
fn reset_old_flow_reset_again_and_session_reason() {
    use snort3::flow::flow::FlowState;
    use snort3::packet_io::active::ACT_RESET;
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let flow = Box::into_raw(Box::new(snort3::flow::flow::Flow::default()));
    let p = boxed_packet_with_context();

    unsafe {
        (*flow).flow_state = FlowState::Reset;
        (*p).flow = flow;
    }

    let ret = fc.apply_flow_state(flow, p, false);
    assert!(!ret, "cc:631 RESET returns false");
    assert_eq!(
        unsafe { (*(*p).active).active_action },
        ACT_RESET,
        "cc:622 reset_again -> ACT_RESET"
    );
    assert_eq!(
        unsafe { (*(*p).active).drop_reason },
        Some("session"),
        "cc:627 set_drop_reason(\"session\")"
    );

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow) };
}

// ---------------------------------------------------------------------------
// Null guards + last_pkt_type member
// ---------------------------------------------------------------------------

#[test]
fn null_guards_return_false() {
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let flow = Box::into_raw(Box::new(snort3::flow::flow::Flow::default()));
    let p = boxed_packet_with_context();

    // SAFETY-GUARD deviation: ground derefs unconditionally; the port refuses.
    assert!(!fc.apply_flow_state(std::ptr::null_mut(), p, true), "null flow");
    assert!(!fc.apply_flow_state(flow, std::ptr::null_mut(), true), "null p");

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow) };
}

#[test]
fn last_pkt_type_cold_seed_none() {
    // ground h:130 `PktType last_pkt_type = PktType::NONE;`
    let fc = snort3::flow::flow_control::FlowControl::new(cfg());
    assert_eq!(
        fc.last_pkt_type as u8,
        snort3::framework::decode_data::PktType::None as u8,
        "h:130 NSDMI cold seed NONE"
    );
}