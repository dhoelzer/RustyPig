// stop_inspection parity twin — stream/stream.cc:270-303 (Stream::stop_inspection)
// plus the TcpSession flush legs it drives: stream/tcp/tcp_session.cc:930-946
// (flush_server) and :948-963 (flush_client).
//
// Ground behavior pinned here:
//   - ignore_direction is written for the three SSN_DIR values (cc:280-288);
//     any other value leaves the field untouched.
//   - TCP flows flush client and/or server per ignore_direction (cc:290-297).
//   - DetectionEngine::disable_all(p) is inlined as the single guarded write
//     `active_rules = NONE` (detection_engine.cc body), per the
//     check_expected_flow precedent (flow_control.rs).
//   - flow->set_state(FlowState::ALLOW) at the end (cc:302).
//   - TcpSession::flush_server: tcp_init guard, set TF_FORCE_FLUSH, early
//     return on PKT_REBUILT_STREAM (flag stays set for next pass), clear
//     TF_FORCE_FLUSH on the normal path.
//   - TcpSession::flush_client: same guards, but NO clear_tf_flags leg —
//     ground asymmetry, faithful (tcp_session.cc:948-963 vs :930-946).
//
// House laws honored: std-only MD5 helper (house-md5 law); ground-source
// anchors + identity pins; order-independent snapshot-before / assert-after;
// free boxed packets ONLY via free_packet; tripwire tokens avoided.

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

const STREAM_CC_REL: &str = "stream/stream.cc";
const TCP_SESSION_CC_REL: &str = "stream/tcp/tcp_session.cc";

// ---------------------------------------------------------------------------
// Ground identity pins (the ground-read-only law)
// ---------------------------------------------------------------------------

/// stream.cc is the stop_inspection home: 1,063 lines / 29,971 bytes.
#[test]
fn ground_identity_stream_cc() {
    let bytes = ground(STREAM_CC_REL);
    assert_eq!(bytes.len(), 29971, "stream.cc byte count");
    assert_eq!(
        String::from_utf8_lossy(&bytes).lines().count(),
        1063,
        "stream.cc line count"
    );
    assert_eq!(
        md5_hex(&bytes),
        "eab3ca3c4af37f23c3c6bcc81dd4a294",
        "stream.cc md5"
    );
}

/// tcp_session.cc is the flush_client/flush_server home: 1,735 lines / 56,403 bytes.
#[test]
fn ground_identity_tcp_session_cc() {
    let bytes = ground(TCP_SESSION_CC_REL);
    assert_eq!(bytes.len(), 56403, "tcp_session.cc byte count");
    assert_eq!(
        String::from_utf8_lossy(&bytes).lines().count(),
        1735,
        "tcp_session.cc line count"
    );
    assert_eq!(
        md5_hex(&bytes),
        "771ba4de061ad2b197f81983cb647246",
        "tcp_session.cc md5"
    );
}

/// Ground source anchors: the faces this twin pins must exist in the ground.
#[test]
fn ground_source_anchors() {
    let cc_bytes = ground(STREAM_CC_REL);
    let cc = String::from_utf8_lossy(&cc_bytes);
    assert!(
        cc.contains("void Stream::stop_inspection("),
        "ground Stream::stop_inspection anchor"
    );
    assert!(
        cc.contains("flow->ssn_state.ignore_direction = dir;"),
        "ground ignore_direction write anchor"
    );
    let tcc_bytes = ground(TCP_SESSION_CC_REL);
    let tcc = String::from_utf8_lossy(&tcc_bytes);
    assert!(
        tcc.contains("void TcpSession::flush_server(Packet* p)"),
        "ground TcpSession::flush_server anchor"
    );
    assert!(
        tcc.contains("void TcpSession::flush_client(Packet* p)"),
        "ground TcpSession::flush_client anchor"
    );
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

use snort3::detection::ips_context::{ActiveRules, IpsContext};
use snort3::flow::flow::{Flow, FlowState};
use snort3::framework::decode_data::PktType;
use snort3::protocols::packet::{Packet, PKT_REBUILT_STREAM};
use snort3::stream::stream_impl::stream_stop_inspection;
use snort3::stream::tcp::tcp_session::{
    SSN_DIR_BOTH, SSN_DIR_FROM_CLIENT, SSN_DIR_FROM_SERVER, TcpSession,
};
use snort3::stream::tcp::tcp_stream_tracker::tf_flags::TF_FORCE_FLUSH;

/// Box a Packet with a live IpsContext so the inlined disable_all write is
/// observable (active_rules starts at NON_CONTENT so the write to NONE is a
/// real state change).
fn boxed_packet() -> *mut Packet {
    let mut p = Box::new(Packet::new(vec![0u8; 0], 0));
    p.context = Box::into_raw(Box::new(IpsContext {
        active_rules: ActiveRules::NonContent,
        ..Default::default()
    }));
    Box::into_raw(p)
}

/// Box a Flow with a live TcpSession so the flush legs are observable.
/// pkt_type is TCP so the flush branch runs (cc:290).
fn boxed_tcp_flow_with_session() -> (*mut Flow, *mut TcpSession) {
    let mut flow = Box::new(Flow::default());
    flow.pkt_type = PktType::Tcp as u8;
    flow.flow_state = FlowState::Inspect;
    let session = Box::into_raw(Box::new(TcpSession::new()));
    flow.session = session;
    let fptr = Box::into_raw(flow);
    (fptr, session)
}

fn free_packet(p: *mut Packet) {
    if p.is_null() {
        return;
    }
    let p = unsafe { Box::from_raw(p) };
    if !p.context.is_null() {
        drop(unsafe { Box::from_raw(p.context) });
    }
}

fn free_flow_session(flow: *mut Flow, session: *mut TcpSession) {
    if !flow.is_null() {
        let _ = unsafe { Box::from_raw(flow) };
    }
    if !session.is_null() {
        let _ = unsafe { Box::from_raw(session) };
    }
}

// ---------------------------------------------------------------------------
// ignore_direction behavior (cc:280-288)
// ---------------------------------------------------------------------------

/// cc:280-288: SSN_DIR_BOTH / FROM_CLIENT / FROM_SERVER each write
/// ignore_direction; the field is otherwise untouched.
#[test]
fn stop_inspection_sets_ignore_direction() {
    for dir in [SSN_DIR_BOTH, SSN_DIR_FROM_CLIENT, SSN_DIR_FROM_SERVER] {
        let (flow, session) = boxed_tcp_flow_with_session();
        let p = boxed_packet();
        stream_stop_inspection(flow, p, dir);
        let after = unsafe { (*flow).ssn_state.ignore_direction };
        assert_eq!(after as u8, dir, "cc:287 ignore_direction = dir (dir={dir})");
        free_flow_session(flow, session);
        free_packet(p);
    }
}

/// cc:280-288: a dir value outside the three SSN_DIR cases leaves
/// ignore_direction untouched (the switch has no default arm).
#[test]
fn stop_inspection_other_dir_leaves_field() {
    let (flow, session) = boxed_tcp_flow_with_session();
    let p = boxed_packet();
    unsafe {
        (*flow).ssn_state.ignore_direction = 0;
    }
    stream_stop_inspection(flow, p, 0x7F); // not a SSN_DIR value
    let after = unsafe { (*flow).ssn_state.ignore_direction };
    assert_eq!(after, 0, "other dir leaves ignore_direction untouched");
    free_flow_session(flow, session);
    free_packet(p);
}

// ---------------------------------------------------------------------------
// disable_all + set_state legs (cc:300-302)
// ---------------------------------------------------------------------------

/// cc:300-302: disable_all is the single guarded write active_rules = NONE
/// (inlined per the check_expected_flow precedent), and the flow ends in
/// FlowState::ALLOW regardless of the starting state.
#[test]
fn stop_inspection_disables_and_allows() {
    let (flow, session) = boxed_tcp_flow_with_session();
    let p = boxed_packet();

    // Snapshot before.
    let rules_before = unsafe { (*(*p).context).active_rules };
    assert_eq!(rules_before, ActiveRules::NonContent, "precondition");
    let state_before = unsafe { (*flow).flow_state };
    assert_eq!(state_before, FlowState::Inspect, "precondition");

    stream_stop_inspection(flow, p, SSN_DIR_BOTH);

    let rules_after = unsafe { (*(*p).context).active_rules };
    assert_eq!(rules_after, ActiveRules::None, "cc:300 disable_all -> NONE");
    let state_after = unsafe { (*flow).flow_state };
    assert_eq!(state_after, FlowState::Allow, "cc:302 set_state(ALLOW)");

    free_flow_session(flow, session);
    free_packet(p);
}

/// SAFETY-GUARD: ground asserts flow && flow->session (cc:274). A null flow
/// or null packet is refused (no-op), not UB.
#[test]
fn stop_inspection_null_guards() {
    let p = boxed_packet();
    // null flow -> no-op, must not crash
    stream_stop_inspection(std::ptr::null_mut(), p, SSN_DIR_BOTH);
    // null packet -> no-op, must not crash
    let (flow, session) = boxed_tcp_flow_with_session();
    stream_stop_inspection(flow, std::ptr::null_mut(), SSN_DIR_BOTH);
    free_flow_session(flow, session);
    free_packet(p);
}

/// Null context: the inlined disable_all write is guarded (ground would
/// deref p->context unconditionally; the port refuses).
#[test]
fn stop_inspection_null_context_guarded() {
    let (flow, session) = boxed_tcp_flow_with_session();
    let mut p = Box::new(Packet::new(vec![0u8; 0], 0));
    p.context = std::ptr::null_mut();
    let pp = Box::into_raw(p);
    stream_stop_inspection(flow, pp, SSN_DIR_BOTH);
    // flow still reaches ALLOW despite the null context.
    assert_eq!(
        unsafe { (*flow).flow_state },
        FlowState::Allow,
        "ALLOW reached even with null context"
    );
    free_flow_session(flow, session);
    let p = unsafe { Box::from_raw(pp) };
    drop(p);
}

// ---------------------------------------------------------------------------
// TCP flush legs (cc:290-297) + TcpSession flush faces
// ---------------------------------------------------------------------------

/// cc:290-297: with ignore_direction == SSN_DIR_BOTH on a TCP flow, both
/// flush_client and flush_server run. Cold tcp_init=false means both return
/// at the guard, leaving tf_flags untouched — the observable proof is that
/// the flow reaches ALLOW and the legs did not panic.
#[test]
fn stop_inspection_tcp_flush_legs_cold() {
    let (flow, session) = boxed_tcp_flow_with_session();
    let p = boxed_packet();
    // Pre-seed ignore_direction so the flush branch fires for both dirs.
    unsafe {
        (*flow).ssn_state.ignore_direction = SSN_DIR_BOTH as i8;
    }
    stream_stop_inspection(flow, p, SSN_DIR_BOTH);
    // tcp_init=false (TcpSession::new) -> flush legs return at the guard.
    let tf = unsafe { (*session).client.get_tf_flags() };
    assert_eq!(tf & TF_FORCE_FLUSH, 0, "cold flush_client leaves flags");
    let tf_s = unsafe { (*session).server.get_tf_flags() };
    assert_eq!(tf_s & TF_FORCE_FLUSH, 0, "cold flush_server clears/leaves flags");
    free_flow_session(flow, session);
    free_packet(p);
}

/// cc:290-297: with ignore_direction == FROM_CLIENT only, flush_server must
/// NOT run. With tcp_init=true, the server tf_flags stay clear while the
/// client path executes (cold reassembler -> flags cleared at the end).
#[test]
fn stop_inspection_flush_from_client_only() {
    let (flow, session) = boxed_tcp_flow_with_session();
    let p = boxed_packet();
    unsafe {
        (*flow).ssn_state.ignore_direction = SSN_DIR_FROM_CLIENT as i8;
        (*session).tcp_init = true;
    }
    stream_stop_inspection(flow, p, SSN_DIR_FROM_CLIENT);
    // flush_client ran (tcp_init=true, no PKT_REBUILT_STREAM): set then the
    // reassembler leg is a no-op; flush_client has NO clear leg -> flag STAYS.
    let tf = unsafe { (*session).client.get_tf_flags() };
    assert_eq!(
        tf & TF_FORCE_FLUSH,
        TF_FORCE_FLUSH,
        "flush_client sets TF_FORCE_FLUSH and (no clear leg) leaves it"
    );
    // flush_server did NOT run -> server flags untouched.
    let tf_s = unsafe { (*session).server.get_tf_flags() };
    assert_eq!(tf_s & TF_FORCE_FLUSH, 0, "flush_server not called");
    free_flow_session(flow, session);
    free_packet(p);
}

/// tcp_session.cc:930-946 flush_server: PKT_REBUILT_STREAM early return
/// leaves TF_FORCE_FLUSH SET (checked & cleared next pass).
#[test]
fn flush_server_rebuilt_packet_keeps_flag() {
    let mut s = TcpSession::new();
    s.tcp_init = true;
    let mut p = Packet::new(vec![0u8; 0], 0);
    p.packet_flags = PKT_REBUILT_STREAM;
    s.flush_server(&p);
    let tf = s.server.get_tf_flags();
    assert_eq!(
        tf & TF_FORCE_FLUSH,
        TF_FORCE_FLUSH,
        "tcp_session.cc:938 early return keeps TF_FORCE_FLUSH"
    );
}

/// tcp_session.cc:948-963 flush_client: PKT_REBUILT_STREAM early return
/// leaves TF_FORCE_FLUSH SET (same ground behavior as flush_server).
#[test]
fn flush_client_rebuilt_packet_keeps_flag() {
    let mut s = TcpSession::new();
    s.tcp_init = true;
    let mut p = Packet::new(vec![0u8; 0], 0);
    p.packet_flags = PKT_REBUILT_STREAM;
    s.flush_client(&p);
    let tf = s.client.get_tf_flags();
    assert_eq!(
        tf & TF_FORCE_FLUSH,
        TF_FORCE_FLUSH,
        "tcp_session.cc:956 early return keeps TF_FORCE_FLUSH"
    );
}

/// tcp_session.cc:930-932: tcp_init=false -> flush_server is a no-op
/// (tf_flags untouched, no panic).
#[test]
fn flush_server_cold_noop() {
    let mut s = TcpSession::new();
    assert!(!s.tcp_init, "precondition: cold session");
    let p = Packet::new(vec![0u8; 0], 0);
    s.flush_server(&p);
    assert_eq!(s.server.get_tf_flags() & TF_FORCE_FLUSH, 0, "cold no-op");
}

/// tcp_session.cc:948-950: tcp_init=false -> flush_client is a no-op.
#[test]
fn flush_client_cold_noop() {
    let mut s = TcpSession::new();
    assert!(!s.tcp_init, "precondition: cold session");
    let p = Packet::new(vec![0u8; 0], 0);
    s.flush_client(&p);
    assert_eq!(s.client.get_tf_flags() & TF_FORCE_FLUSH, 0, "cold no-op");
}

/// tcp_session.cc:948-963: warm flush_client sets TF_FORCE_FLUSH and (with
/// the reassembler stub returning 0) leaves it set — ground asymmetry vs
/// flush_server, which clears.
#[test]
fn flush_client_warm_sets_no_clear() {
    let mut s = TcpSession::new();
    s.tcp_init = true;
    let p = Packet::new(vec![0u8; 0], 0);
    s.flush_client(&p);
    assert_eq!(
        s.client.get_tf_flags() & TF_FORCE_FLUSH,
        TF_FORCE_FLUSH,
        "flush_client sets flag; no clear leg (ground asymmetry)"
    );
}

/// tcp_session.cc:930-946: warm flush_server sets then CLEARS TF_FORCE_FLUSH.
#[test]
fn flush_server_warm_sets_and_clears() {
    let mut s = TcpSession::new();
    s.tcp_init = true;
    let p = Packet::new(vec![0u8; 0], 0);
    s.flush_server(&p);
    assert_eq!(
        s.server.get_tf_flags() & TF_FORCE_FLUSH,
        0,
        "flush_server clears TF_FORCE_FLUSH on the normal path"
    );
}