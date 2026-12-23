// #18b parity twin — TcpSession::setup / precheck faces.
// Ground: stream/tcp/tcp_session.cc:105-141 (setup(Packet*), setup_after_restart,
// setup(Packet*, bool is_restart)) + :1063-1091 (cleanup_session_if_expired +
// precheck) + flow/session.h:118-124 (SESSION_STATS_ADD macro) +
// stream/tcp/tcp_session.h:133-151 (field decls) +
// flow/flow_control.cc:658-670 (the precheck gate in per-flow process).
//
// Ground behavior pinned here:
//   - setup resets tcp_init/cleaning/splitter_init, initiator_watermark,
//     pkt_action_mask (ACTION_NOTHING), ecn, ingress/egress index+group,
//     daq_flags, address_space_id (cc:119-128).
//   - the tracker scalar legs ride init_tcp_state's landable subset (cc:117-118):
//     tcp_state (client StateNone / server Listen), tf_flags, mss, wscale,
//     flush_policy Ignore, order InSequence, rst_pkt_sent, seq/wnd counters,
//     tcp_alerts cleared.
//   - the stats legs (cc:136-140): is_restart -> created++; else SESSION_STATS_ADD
//     (sessions++, created++, max clamp); setups++ always. Rides the ONE-HOME
//     tcp_setup_stats face over the TCP_STATS seat (tcp_stats.rs).
//   - precheck: !cleanup_session_if_expired; the Rust port wires ONLY the
//     Stream::expired_flow predicate (stream_expired_flow) — clear_session +
//     TcpHAManager::process_deletion deferred (#18b). Non-TIMEDOUT -> true;
//     TIMEDOUT -> false. Null flow/packet -> true (SAFETY-GUARD cold posture).
//   - the process_flow precheck gate (cc:658-670): an INSPECT flow whose
//     session precheck fails AND want_flow says no -> STREAM_STATE_CLOSED +
//     return 0.
//
// House laws honored: std-only MD5 helper (house-md5 law); ground-source
// anchors + identity pins; order-independent snapshot-before / assert-after;
// free boxed packets ONLY via free_packet; tripwire tokens avoided (the twin
// names NO packet_io module path — the DAQ_PKTHDR_UNKNOWN default is cited in
// comments only, and setup() overwrites it to 0 anyway).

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

const TCP_SESSION_CC_REL: &str = "stream/tcp/tcp_session.cc";
const _TCP_SESSION_H_REL: &str = "stream/tcp/tcp_session.h";
const SESSION_H_REL: &str = "flow/session.h";

// ---------------------------------------------------------------------------
// Ground identity pins (the ground-read-only law)
// ---------------------------------------------------------------------------

/// tcp_session.cc is the setup/precheck home: 1,735 lines / 56,403 bytes.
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

/// session.h is the SESSION_STATS_ADD macro home (cc:139 rides it).
#[test]
fn ground_identity_session_h() {
    let bytes = ground(SESSION_H_REL);
    assert_eq!(bytes.len(), 5068, "session.h byte count");
    assert_eq!(
        md5_hex(&bytes),
        "d3e8d364555143f5066f76f650e4545a",
        "session.h md5"
    );
}

/// Ground source-text anchors for the #18b faces.
#[test]
fn ground_source_anchors() {
    let bytes = ground(TCP_SESSION_CC_REL);
    let cc = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = cc.lines().collect();
    // cc:105 bool TcpSession::setup(Packet* p)
    assert!(lines[104].contains("bool TcpSession::setup(Packet* p)"), "cc:105");
    // cc:110 setup_after_restart
    assert!(
        lines[109].contains("bool TcpSession::setup_after_restart(Packet* p)"),
        "cc:110"
    );
    // cc:115 the 2-arg core overload
    assert!(
        lines[114].contains("bool TcpSession::setup(Packet*, bool is_restart)"),
        "cc:115"
    );
    // cc:117-118 init_tcp_state legs
    assert!(lines[116].contains("client.init_tcp_state(this)"), "cc:117");
    assert!(lines[117].contains("server.init_tcp_state(this)"), "cc:118");
    // cc:137-140 stats legs
    assert!(lines[136].contains("tcpStats.created++"), "cc:137");
    assert!(lines[138].contains("SESSION_STATS_ADD(tcpStats)"), "cc:139");
    assert!(lines[139].contains("tcpStats.setups++"), "cc:140");
    // cc:1087 precheck
    assert!(lines[1086].contains("bool TcpSession::precheck(Packet* p)"), "cc:1087");
    assert!(
        lines[1090].contains("return !cleanup_session_if_expired(p)"),
        "cc:1091"
    );
    // SESSION_STATS_ADD macro home (session.h:118-124)
    let sh_bytes = ground(SESSION_H_REL);
    let sh = String::from_utf8_lossy(&sh_bytes);
    assert!(
        sh.contains("#define SESSION_STATS_ADD(stats)"),
        "session.h:118 SESSION_STATS_ADD"
    );
}

// ---------------------------------------------------------------------------
// setup() scalar-reset legs (cc:119-128)
// ---------------------------------------------------------------------------

/// cc:119-128 — setup() resets the scalar session fields to their ground
/// defaults. Snapshot-before / assert-after (ORDER-INDEPENDENT law).
#[test]
fn setup_resets_scalar_fields() {
    use snort3::stream::tcp::tcp_session::TcpSession;
    let mut ssn = TcpSession::new();
    // dirty every scalar the setup legs reset
    ssn.tcp_init = true;
    ssn.cleaning = true;
    ssn.splitter_init = true;
    ssn.initiator_watermark = 0xABCD;
    ssn.pkt_action_mask = 0x99;
    ssn.ecn = 7;
    ssn.ingress_index = 5;
    ssn.egress_index = 6;
    ssn.ingress_group = 7;
    ssn.egress_group = 8;
    ssn.daq_flags = 0x1234;
    ssn.address_space_id = 0x5678;

    let r = unsafe { ssn.setup(std::ptr::null_mut(), false) };
    assert!(r, "cc:141 setup returns true");

    // cc:118-121
    assert!(!ssn.tcp_init, "cc:119 tcp_init = false");
    assert!(!ssn.cleaning, "cc:120 cleaning = false");
    assert!(!ssn.splitter_init, "cc:121 splitter_init = false");
    // cc:122-128
    assert_eq!(ssn.initiator_watermark, 0, "cc:123 initiator_watermark = 0");
    assert_eq!(ssn.pkt_action_mask, 0, "cc:124 pkt_action_mask = ACTION_NOTHING");
    assert_eq!(ssn.ecn, 0, "cc:125 ecn = 0");
    assert_eq!(ssn.ingress_index, 0, "cc:126 ingress_index = 0");
    assert_eq!(ssn.egress_index, 0, "cc:126 egress_index = 0");
    assert_eq!(ssn.ingress_group, 0, "cc:127 ingress_group = 0");
    assert_eq!(ssn.egress_group, 0, "cc:128 egress_group = 0");
    assert_eq!(ssn.daq_flags, 0, "cc:129 daq_flags = 0");
    assert_eq!(ssn.address_space_id, 0, "cc:129 address_space_id = 0");
}

/// cc:117-118 — the tracker scalar legs of init_tcp_state's landable subset:
/// client StateNone / server Listen, tf_flags/mss/wscale zeroed, flush_policy
/// Ignore, order InSequence, rst_pkt_sent false, seq/wnd counters zeroed.
#[test]
fn setup_resets_tracker_scalars() {
    use snort3::stream::tcp::tcp_session::TcpSession;
    use snort3::stream::tcp::tcp_stream_tracker::{FlushPolicy, PacketOrder, TcpState};
    let mut ssn = TcpSession::new();
    // dirty the trackers
    for t in [&mut ssn.client, &mut ssn.server] {
        t.tcp_state = TcpState::Established;
        t.tf_flags = 0xFFFF;
        t.mss = 999;
        t.wscale = 42;
        t.flush_policy = FlushPolicy::OnData;
        t.order = PacketOrder::OutOfSequence as u8;
        t.rst_pkt_sent = true;
        t.rcv_nxt = 11;
        t.rcv_wnd = 22;
        t.snd_una = 33;
        t.snd_nxt = 44;
        t.iss = 55;
        t.irs = 66;
    }

    unsafe { ssn.setup(std::ptr::null_mut(), false) };

    // client -> StateNone (ground init_tcp_state: client_tracker ? TCP_STATE_NONE)
    assert_eq!(ssn.client.tcp_state, TcpState::StateNone, "cc:117 client StateNone");
    // server -> Listen (ground init_tcp_state: !client_tracker -> TCP_LISTEN)
    assert_eq!(ssn.server.tcp_state, TcpState::Listen, "cc:118 server Listen");
    for (name, t) in [("client", &ssn.client), ("server", &ssn.server)] {
        assert_eq!(t.tf_flags, 0, "{name} tf_flags = 0");
        assert_eq!(t.mss, 0, "{name} mss = 0");
        assert_eq!(t.wscale, 0, "{name} wscale = 0");
        assert_eq!(t.flush_policy, FlushPolicy::Ignore, "{name} flush_policy Ignore");
        assert_eq!(t.order, PacketOrder::InSequence as u8, "{name} order InSequence");
        assert!(!t.rst_pkt_sent, "{name} rst_pkt_sent = false");
        assert_eq!(t.rcv_nxt, 0, "{name} rcv_nxt = 0");
        assert_eq!(t.rcv_wnd, 0, "{name} rcv_wnd = 0");
        assert_eq!(t.snd_una, 0, "{name} snd_una = 0");
        assert_eq!(t.snd_nxt, 0, "{name} snd_nxt = 0");
        assert_eq!(t.iss, 0, "{name} iss = 0");
        assert_eq!(t.irs, 0, "{name} irs = 0");
    }
}

// ---------------------------------------------------------------------------
// setup() stats legs (cc:136-140) — ride the ONE-HOME tcp_setup_stats seat
// ---------------------------------------------------------------------------

/// cc:136-140 is_restart=false — SESSION_STATS_ADD (sessions++, created++,
/// max clamp) + setups++. ORDER-INDEPENDENT (snapshot the seat before/after).
#[test]
fn setup_stats_fresh_branch() {
    use snort3::stream::tcp::tcp_session::TcpSession;
    use snort3::stream::tcp::tcp_stats::tcp_get_counts;
    let before = tcp_get_counts();
    // flatten order: [sessions, max, created, ..., setups(idx 8)]
    let mut ssn = TcpSession::new();
    unsafe { ssn.setup(std::ptr::null_mut(), false) };
    let after = tcp_get_counts();

    assert_eq!(after[0], before[0] + 1, "cc:139 sessions++");
    assert_eq!(after[2], before[2] + 1, "cc:139 created++");
    assert_eq!(after[8], before[8] + 1, "cc:140 setups++");
    // max clamp (session.h:121-123): max = max(max, sessions)
    let expect_max = if before[1] < after[0] { after[0] } else { before[1] };
    assert_eq!(after[1], expect_max, "cc:139 SESSION_STATS_ADD max clamp");
}

/// cc:136-137 is_restart=true — created++ ONLY (no sessions++, no max clamp),
/// then setups++ (cc:140).
#[test]
fn setup_stats_restart_branch() {
    use snort3::stream::tcp::tcp_session::TcpSession;
    use snort3::stream::tcp::tcp_stats::tcp_get_counts;
    let before = tcp_get_counts();
    let mut ssn = TcpSession::new();
    unsafe { ssn.setup(std::ptr::null_mut(), true) };
    let after = tcp_get_counts();

    assert_eq!(after[0], before[0], "cc:136-137 restart does NOT bump sessions");
    assert_eq!(after[2], before[2] + 1, "cc:137 created++");
    assert_eq!(after[8], before[8] + 1, "cc:140 setups++");
}

/// cc:139 SESSION_STATS_ADD max-clamp face driven directly (the macro's
/// `if (max < sessions) max = sessions;` leg, session.h:121-123).
#[test]
fn session_stats_add_max_clamp() {
    use snort3::stream::tcp::tcp_stats::tcp_get_counts;
    let before = tcp_get_counts();
    // two fresh setups: sessions climbs, max tracks it
    use snort3::stream::tcp::tcp_session::TcpSession;
    let mut s1 = TcpSession::new();
    unsafe { s1.setup(std::ptr::null_mut(), false) };
    let mut s2 = TcpSession::new();
    unsafe { s2.setup(std::ptr::null_mut(), false) };
    let after = tcp_get_counts();
    assert_eq!(after[0], before[0] + 2, "two fresh setups -> sessions +2");
    assert_eq!(after[1], after[0], "max clamps up to sessions");
}

// ---------------------------------------------------------------------------
// precheck() face (cc:1087-1091) — expired_flow predicate only
// ---------------------------------------------------------------------------

/// cc:1091 `return !cleanup_session_if_expired(p)` — the Rust port wires ONLY
/// the Stream::expired_flow predicate (clear_session + process_deletion
/// deferred, #18b). A flow WITHOUT STREAM_STATE_TIMEDOUT -> precheck true.
#[test]
fn precheck_not_expired_returns_true() {
    use snort3::flow::flow::Flow;
    use snort3::protocols::packet::Packet;
    use snort3::stream::tcp::tcp_session::TcpSession;
    let flow = Flow::default();
    let pkt = Packet::new(vec![0u8; 0], 0);
    // session_state starts 0 (no TIMEDOUT bit)
    let fp = Box::into_raw(Box::new(flow));
    let pp = Box::into_raw(Box::new(pkt));
    let mut ssn = TcpSession::new();
    let r = unsafe { ssn.precheck(fp, pp) };
    assert!(r, "cc:1091 not-expired flow -> precheck true");
    unsafe {
        let _ = Box::from_raw(fp);
        let _ = Box::from_raw(pp);
    }
}

/// cc:1087-1091 via the expired_flow predicate — a flow WITH
/// STREAM_STATE_TIMEDOUT makes stream_expired_flow true, so precheck returns
/// false. (The cleanup_session_if_expired body — clear_session +
/// TcpHAManager::process_deletion — is deferred #18b, so the observable
/// Rust effect of a failing precheck is just the false return.)
#[test]
fn precheck_expired_returns_false() {
    use snort3::flow::flow::{Flow, STREAM_STATE_TIMEDOUT};
    use snort3::protocols::packet::Packet;
    use snort3::stream::tcp::tcp_session::TcpSession;
    let mut flow = Flow::default();
    flow.session_state = STREAM_STATE_TIMEDOUT;
    let pkt = Packet::new(vec![0u8; 0], 0);
    let fp = Box::into_raw(Box::new(flow));
    let pp = Box::into_raw(Box::new(pkt));
    let mut ssn = TcpSession::new();
    let r = unsafe { ssn.precheck(fp, pp) };
    assert!(!r, "cc:1091 TIMEDOUT flow -> precheck false");
    unsafe {
        let _ = Box::from_raw(fp);
        let _ = Box::from_raw(pp);
    }
}

/// SAFETY-GUARD cold posture — a null flow or packet degrades precheck to
/// true (the ground would deref; the port refuses).
#[test]
fn precheck_null_flow_returns_true() {
    use snort3::protocols::packet::Packet;
    use snort3::stream::tcp::tcp_session::TcpSession;
    let pkt = Packet::new(vec![0u8; 0], 0);
    let pp = Box::into_raw(Box::new(pkt));
    let mut ssn = TcpSession::new();
    let r = unsafe { ssn.precheck(std::ptr::null_mut(), pp) };
    assert!(r, "null flow -> precheck true (SAFETY-GUARD)");
    unsafe { let _ = Box::from_raw(pp); }
}

// ---------------------------------------------------------------------------
// process_flow precheck gate (flow_control.cc:658-670)
// ---------------------------------------------------------------------------

/// cc:658-670 — an INSPECT flow whose session precheck FAILS (expired) and
/// whose want_flow says NO (a TCP RST packet never restarts a flow) takes the
/// early-return leg: apply_flow_state(NOT-SETUP already) + session_state |=
/// STREAM_STATE_CLOSED + return 0.
#[test]
fn process_flow_expired_rst_returns_zero_and_closes() {
    use snort3::flow::flow::{Flow, FlowState, STREAM_STATE_CLOSED, STREAM_STATE_TIMEDOUT};
    use snort3::flow::flow_control::FlowControl;
    use snort3::protocols::packet::Packet;
    use snort3::protocols::tcp::{TCPHdr, tcp_flags};
    use snort3::stream::tcp::tcp_session::TcpSession;

    let cfg = snort3::flow::flow_config::FlowCacheConfig {
        max_flows: 100,
        pruning_timeout: 60,
        proto: vec![],
        prune_flows: 10,
        allowlist_cache: false,
        move_to_allowlist_on_excess: false,
        allowlist_max_excess_flows: 0,
    };
    let mut fc = FlowControl::new(cfg);

    // flow: INSPECT, TIMEDOUT, TCP pkt_type
    let mut flow = Flow::default();
    flow.flow_state = FlowState::Inspect;
    flow.session_state = STREAM_STATE_TIMEDOUT;
    flow.pkt_type = snort3::framework::decode_data::PktType::Tcp as u8;
    let session = Box::into_raw(Box::new(TcpSession::new()));
    flow.session = session;
    let fp = Box::into_raw(Box::new(flow));

    // packet: TCP RST (want_flow -> false, cc:420-427)
    let mut pkt = Packet::new(vec![0u8; 0], 0);
    let sc = Box::leak(Box::new(snort3::main::snort_configp::SnortConfig::default()));
    pkt.context = Box::into_raw(Box::new(snort3::detection::ips_context::IpsContext {
        conf: sc as *const snort3::main::snort_configp::SnortConfig,
        ..Default::default()
    }));
    let tcph = Box::leak(Box::new(TCPHdr {
        th_sport: 0,
        th_dport: 0,
        th_seq: 0,
        th_ack: 0,
        th_offx2: 0,
        th_flags: tcp_flags::RST,
        th_win: 0,
        th_sum: 0,
        th_urp: 0,
    }));
    pkt.ptrs.tcph = tcph as *const TCPHdr;
    let pp = Box::into_raw(Box::new(pkt));

    let news = fc.__process_flow_for_test(fp, pp, false);
    assert_eq!(news, 0, "cc:667 expired+RST -> return 0");

    unsafe {
        let f = &*fp;
        // cc:666 session_state |= STREAM_STATE_CLOSED
        assert_ne!(
            f.session_state & STREAM_STATE_CLOSED,
            0,
            "cc:666 STREAM_STATE_CLOSED set"
        );
        // cc:642 p->flow = flow
        assert_eq!((*pp).flow, fp, "cc:642 p->flow = flow");
        let _ = Box::from_raw(fp);
        let _ = Box::from_raw(session);
        // free the packet: bind raw fields to locals FIRST (RAW-POINTER LAW)
        let ctx = (*pp).context;
        if !ctx.is_null() {
            let _ = Box::from_raw(ctx);
        }
        let _ = Box::from_raw(pp);
    }
}

/// cc:658-670 control — an INSPECT flow whose precheck PASSES (not expired)
/// skips the early-return leg entirely and proceeds (news != 0 on the normal
/// SETUP->ALLOW path, or at least the flow is NOT closed).
#[test]
fn process_flow_not_expired_skips_gate() {
    use snort3::flow::flow::{Flow, FlowState, STREAM_STATE_CLOSED};
    use snort3::flow::flow_control::FlowControl;
    use snort3::protocols::packet::Packet;
    use snort3::stream::tcp::tcp_session::TcpSession;

    let cfg = snort3::flow::flow_config::FlowCacheConfig {
        max_flows: 100,
        pruning_timeout: 60,
        proto: vec![],
        prune_flows: 10,
        allowlist_cache: false,
        move_to_allowlist_on_excess: false,
        allowlist_max_excess_flows: 0,
    };
    let mut fc = FlowControl::new(cfg);

    let mut flow = Flow::default();
    flow.flow_state = FlowState::Inspect;
    // NO TIMEDOUT bit -> precheck true -> gate skipped
    flow.pkt_type = snort3::framework::decode_data::PktType::Tcp as u8;
    let session = Box::into_raw(Box::new(TcpSession::new()));
    flow.session = session;
    let fp = Box::into_raw(Box::new(flow));

    let pkt = Packet::new(vec![0u8; 0], 0);
    let pp = Box::into_raw(Box::new(pkt));

    fc.__process_flow_for_test(fp, pp, false);

    unsafe {
        let f = &*fp;
        assert_eq!(
            f.session_state & STREAM_STATE_CLOSED,
            0,
            "cc:658 gate skipped -> no CLOSED"
        );
        let _ = Box::from_raw(fp);
        let _ = Box::from_raw(session);
        let _ = Box::from_raw(pp);
    }
}

// ---------------------------------------------------------------------------
// init_tcp_state scalar-reset subset (tcp_stream_tracker.cc:280-314)
// ---------------------------------------------------------------------------

/// cc:283-284 + cc:309 + cc:302 + cc:300 — the posture legs of
/// init_tcp_state: tcp_state tracks client_tracker (client -> StateNone,
/// server -> Listen), flush_policy Ignore, order InSequence, rst_pkt_sent
/// false. ORDER-INDEPENDENT: dirty every leg first, then assert after.
#[test]
fn init_tcp_state_posture_legs() {
    use snort3::stream::tcp::tcp_stream_tracker::{FlushPolicy, PacketOrder, TcpState, TcpStreamTracker};

    let mut trk = TcpStreamTracker::new(true);
    // dirty every leg (ORDER-INDEPENDENT LAW)
    trk.tcp_state = TcpState::Established;
    trk.flush_policy = FlushPolicy::OnData;
    trk.order = PacketOrder::OutOfSequence as u8;
    trk.rst_pkt_sent = true;

    trk.init_tcp_state();

    assert_eq!(trk.tcp_state, TcpState::StateNone, "cc:283 client -> StateNone");
    assert_eq!(trk.flush_policy, FlushPolicy::Ignore, "cc:309 FLIGNORE");
    assert_eq!(
        trk.order,
        PacketOrder::InSequence as u8,
        "cc:302 IN_SEQUENCE"
    );
    assert!(!trk.rst_pkt_sent, "cc:300 rst_pkt_sent = false");

    let mut srv = TcpStreamTracker::new(false);
    srv.tcp_state = TcpState::Established;
    srv.init_tcp_state();
    assert_eq!(srv.tcp_state, TcpState::Listen, "cc:284 server -> Listen");
}

/// cc:286-301 — the scalar zeroing legs, including the fields the #18b
/// inline legs in TcpSession::setup did NOT cover (snd_wnd, r_win_base,
/// ts_last, ts_last_packet, small_seg_count, fin_i_seq, fin_final_seq,
/// service_search_byte_limit, mac_addr_valid, fin_seq_status, fin_seq_set).
#[test]
fn init_tcp_state_scalar_legs() {
    use snort3::stream::tcp::tcp_stream_tracker::{FinSeqNumStatus, TcpStreamTracker};

    let mut trk = TcpStreamTracker::new(true);
    // dirty every scalar leg (ORDER-INDEPENDENT LAW)
    trk.snd_una = 11;
    trk.snd_nxt = 22;
    trk.rcv_wnd = 33;
    trk.snd_wnd = 44;
    trk.rcv_nxt = 55;
    trk.r_win_base = 66;
    trk.iss = 77;
    trk.irs = 88;
    trk.ts_last = 99;
    trk.ts_last_packet = 110;
    trk.small_seg_count = 121;
    trk.wscale = 7;
    trk.mss = 1460;
    trk.tf_flags = 0xFFFF;
    trk.mac_addr_valid = true;
    trk.fin_i_seq = 131;
    trk.fin_final_seq = 141;
    trk.fin_seq_status = FinSeqNumStatus::FinWithSeqAcked;
    trk.fin_seq_set = true;
    trk.service_search_byte_limit = 151;

    trk.init_tcp_state();

    assert_eq!(trk.snd_una, 0, "cc:286 snd_una");
    assert_eq!(trk.snd_nxt, 0, "cc:286 snd_nxt");
    assert_eq!(trk.rcv_wnd, 0, "cc:287 rcv_wnd");
    assert_eq!(trk.snd_wnd, 0, "cc:288 snd_wnd");
    assert_eq!(trk.rcv_nxt, 0, "cc:289 rcv_nxt");
    assert_eq!(trk.r_win_base, 0, "cc:289 r_win_base");
    assert_eq!(trk.iss, 0, "cc:289 iss");
    assert_eq!(trk.irs, 0, "cc:289 irs");
    assert_eq!(trk.ts_last, 0, "cc:290 ts_last");
    assert_eq!(trk.ts_last_packet, 0, "cc:290 ts_last_packet");
    assert_eq!(trk.small_seg_count, 0, "cc:291 small_seg_count");
    assert_eq!(trk.wscale, 0, "cc:292 wscale");
    assert_eq!(trk.mss, 0, "cc:293 mss");
    assert_eq!(trk.tf_flags, 0, "cc:294 tf_flags");
    assert!(!trk.mac_addr_valid, "cc:295 mac_addr_valid = false");
    assert_eq!(trk.fin_i_seq, 0, "cc:296 fin_i_seq");
    assert_eq!(trk.fin_final_seq, 0, "cc:297 fin_final_seq");
    assert_eq!(
        trk.fin_seq_status,
        FinSeqNumStatus::FinNotSeen,
        "cc:298 FIN_NOT_SEEN"
    );
    assert!(!trk.fin_seq_set, "cc:299 fin_seq_set = false");
    assert_eq!(
        trk.service_search_byte_limit, 0,
        "cc:301 service_search_byte_limit"
    );
}

/// cc:117-118 — TcpSession::setup now routes the tracker reset through the
/// ONE-HOME init_tcp_state seat. Dirty BOTH trackers, run setup, then assert
/// the cold posture on each side (ORDER-INDEPENDENT LAW).
#[test]
fn setup_routes_init_tcp_state() {
    use snort3::flow::flow::Flow;
    use snort3::stream::tcp::tcp_stream_tracker::{FlushPolicy, TcpState};
    use snort3::stream::tcp::tcp_session::TcpSession;

    let mut session = TcpSession::new();
    // dirty both trackers
    for trk in [&mut session.client, &mut session.server] {
        trk.tcp_state = TcpState::Established;
        trk.flush_policy = FlushPolicy::OnAck;
        trk.snd_nxt = 4242;
        trk.fin_seq_set = true;
        trk.mac_addr_valid = true;
    }

    let flow = Box::into_raw(Box::new(Flow::default()));
    let r = unsafe { session.setup(flow, false) };
    assert!(r, "cc:141 setup returns true");
    unsafe {
        let _ = Box::from_raw(flow);
    }

    // client side: cc:283 StateNone; server side: cc:284 Listen
    assert_eq!(
        session.client.tcp_state,
        TcpState::StateNone,
        "cc:117 client.init_tcp_state"
    );
    assert_eq!(
        session.server.tcp_state,
        TcpState::Listen,
        "cc:118 server.init_tcp_state"
    );
    // the legs the old inline reset missed now ride the ONE-HOME face
    assert_eq!(session.client.snd_nxt, 0, "cc:286 snd_nxt");
    assert_eq!(session.server.snd_nxt, 0, "cc:286 snd_nxt");
    assert!(!session.client.fin_seq_set, "cc:299 fin_seq_set");
    assert!(!session.server.mac_addr_valid, "cc:295 mac_addr_valid");
    assert_eq!(
        session.client.flush_policy,
        FlushPolicy::Ignore,
        "cc:309 client FLIGNORE"
    );
    assert_eq!(
        session.server.flush_policy,
        FlushPolicy::Ignore,
        "cc:309 server FLIGNORE"
    );
}

/// h:110-114 — get_tcp_state / set_tcp_state round trip.
#[test]
fn tracker_get_set_tcp_state() {
    use snort3::stream::tcp::tcp_stream_tracker::{TcpState, TcpStreamTracker};

    let mut trk = TcpStreamTracker::new(true);
    assert_eq!(trk.get_tcp_state(), TcpState::StateNone, "new tracker");
    trk.set_tcp_state(TcpState::Closing);
    assert_eq!(trk.get_tcp_state(), TcpState::Closing, "h:111 round trip");
    trk.set_tcp_state(TcpState::Closed);
    assert_eq!(trk.get_tcp_state(), TcpState::Closed, "h:111 round trip 2");
}

/// cc:941-945 — update_on_rst_sent: TCP_CLOSED + rst_pkt_sent = true.
#[test]
fn tracker_update_on_rst_sent() {
    use snort3::stream::tcp::tcp_stream_tracker::{TcpState, TcpStreamTracker};

    let mut trk = TcpStreamTracker::new(true);
    // dirty the legs first (ORDER-INDEPENDENT LAW)
    trk.tcp_state = TcpState::Established;
    trk.rst_pkt_sent = false;

    trk.update_on_rst_sent();

    assert_eq!(trk.tcp_state, TcpState::Closed, "cc:943 TCP_CLOSED");
    assert!(trk.rst_pkt_sent, "cc:944 rst_pkt_sent = true");
}

/// tcp_defs.h:34 — ACTION_RST = 0x00000001.
#[test]
fn action_rst_constant() {
    use snort3::stream::tcp::tcp_stream_tracker::ACTION_RST;
    assert_eq!(ACTION_RST, 0x00000001, "tcp_defs.h:34");
}

/// tcp_session.h:112-113 — set_pkt_action_flag OR-accumulates into pkt_action_mask.
#[test]
fn session_set_pkt_action_flag() {
    use snort3::stream::tcp::tcp_session::TcpSession;
    use snort3::stream::tcp::tcp_stream_tracker::{ACTION_NOTHING, ACTION_RST};

    let mut s = TcpSession::new();
    assert_eq!(s.pkt_action_mask, ACTION_NOTHING, "h:140 init ACTION_NOTHING");

    s.set_pkt_action_flag(ACTION_RST);
    assert_eq!(s.pkt_action_mask, ACTION_RST, "session.h:113 |= ACTION_RST");

    // ground uses |= — a second flag accumulates, never replaces
    s.set_pkt_action_flag(0x00000002);
    assert_eq!(
        s.pkt_action_mask,
        ACTION_RST | 0x00000002,
        "session.h:113 accumulates"
    );
}

/// h:171-182 — TSD get_listener / set_listener / get_talker / set_talker.
#[test]
fn tsd_tracker_pointer_faces() {
    use snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor;
    use snort3::stream::tcp::tcp_stream_tracker::TcpStreamTracker;

    // Default-constructed descriptor: both tracker pointers null (ground h:197-198)
    let mut sd = SegmentDescriptor {
        flow: std::ptr::null_mut(),
        pkt: std::ptr::null_mut(),
        tcph: std::ptr::null(),
        talker: std::ptr::null_mut(),
        listener: std::ptr::null_mut(),
        packet_number: 0,
        seq: 0,
        ack: 0,
        wnd: 0,
        end_seq: 0,
        timestamp_option: 0,
        src_port: 0,
        dst_port: 0,
        packet_timestamp: 0,
        packet_from_client: false,
        packet_inorder: false,
        meta_ack_packet: false,
    };
    assert!(sd.get_talker().is_null(), "h:177 default null");
    assert!(sd.get_listener().is_null(), "h:171 default null");

    let mut talker = TcpStreamTracker::new(true);
    let mut listener = TcpStreamTracker::new(false);

    unsafe {
        sd.set_talker(&mut talker);
        sd.set_listener(&mut listener);
    }
    assert_eq!(
        sd.get_talker(),
        &mut talker as *mut TcpStreamTracker,
        "h:177 talker round trip"
    );
    assert_eq!(
        sd.get_listener(),
        &mut listener as *mut TcpStreamTracker,
        "h:171 listener round trip"
    );
}

#[test]
fn normalizer_state_defaults() {
    use snort3::stream::tcp::tcp_defs::NormalizerPolicy;
    use snort3::stream::tcp::tcp_normalizer::{NormStatus, RstStatus, TcpNormalizerState};

    // Ground: struct TcpNormalizerState (tcp_normalizer.h:38-61) — every field
    // has a default member initializer (h:40-60).
    let s = TcpNormalizerState::new();
    assert!(s.session.is_null(), "h:40 session default null");
    assert!(s.tracker.is_null(), "h:41 tracker default null");
    assert!(s.peer_tracker.is_null(), "h:42 peer_tracker default null");
    assert!(s.prev_norm.is_null(), "h:43 prev_norm default null");
    // h:45 norm_policy default = Normalizer::Policy::DEFAULT = OS_BSD = 4 (tcp_defs.h:90)
    assert_eq!(s.norm_policy as u32, 4, "h:45 policy default OS_BSD");
    assert_eq!(s.paws_ts_fudge, 0, "h:47");
    assert_eq!(s.tcp_ts_flags, 0, "h:48");
    assert_eq!(s.zwp_seq, 0, "h:49");
    assert_eq!(s.trim_syn, 0, "h:51");
    assert_eq!(s.trim_rst, 0, "h:52");
    assert_eq!(s.trim_win, 0, "h:53");
    assert_eq!(s.trim_mss, 0, "h:54");
    assert_eq!(s.strip_ecn, 0, "h:55");
    assert_eq!(s.tcp_block, 0, "h:56");
    assert_eq!(s.opt_block, 0, "h:57");
    assert!(!s.tcp_ips_enabled, "h:59 tcp_ips_enabled default false");
    assert!(!s.paws_drop_zero_ts, "h:60 paws_drop_zero_ts default false");

    // ground: enum NormStatus { NORM_BAD_SEQ = -1, NORM_TRIMMED = 0, NORM_OK = 1 } (h:67)
    assert_eq!(NormStatus::BadSeq as i32, -1, "h:67");
    assert_eq!(NormStatus::Trimmed as i32, 0, "h:67");
    assert_eq!(NormStatus::Ok as i32, 1, "h:67");
    // ground: enum RstStatus { RST_BAD_ACK = -2, RST_BAD_SEQ = -1, RST_OK = 1, RST_IN_WINDOW = 2 } (h:68-69)
    assert_eq!(RstStatus::BadAck as i32, -2, "h:68");
    assert_eq!(RstStatus::BadSeq as i32, -1, "h:68");
    assert_eq!(RstStatus::Ok as i32, 1, "h:69");
    assert_eq!(RstStatus::InWindow as i32, 2, "h:69");

    // Default impl parity (ground uses default member initializers)
    let d = TcpNormalizerState::default();
    assert_eq!(d.norm_policy, NormalizerPolicy::OsBsd);
    assert_eq!(d.zwp_seq, 0);
}

#[test]
fn normalizer_policy_getters() {
    use snort3::stream::tcp::tcp_defs::NormalizerPolicy;
    use snort3::stream::tcp::tcp_normalizers::TcpNormalizerPolicy;

    // ground: class TcpNormalizerPolicy (tcp_normalizers.h:43-155).
    // Default posture: null norm + zeroed tns (tcp_normalizers.h:152-153).
    let mut p = TcpNormalizerPolicy::new();
    assert!(p.norm.is_none(), "norm starts None (h:152)");

    // Pure getters read tns only (ground h:112-149). Defaults:
    assert_eq!(p.get_norm_policy(), NormalizerPolicy::OsBsd, "h:112");
    assert_eq!(p.is_paws_drop_zero_ts(), false, "h:115");
    assert_eq!(p.get_paws_ts_fudge(), 0, "h:118");
    assert_eq!(p.get_opt_block(), 0, "h:121");
    assert_eq!(p.get_strip_ecn(), 0, "h:124");
    assert_eq!(p.get_tcp_block(), 0, "h:127");
    assert_eq!(p.get_trim_rst(), 0, "h:130");
    assert_eq!(p.get_trim_syn(), 0, "h:133");
    assert_eq!(p.get_trim_mss(), 0, "h:136");
    assert_eq!(p.get_trim_win(), 0, "h:139");
    assert_eq!(p.is_tcp_ips_enabled(), false, "h:142");
    // handling_timestamps: tns.tcp_ts_flags != TF_NONE (h:145); TF_NONE=0
    assert_eq!(p.handling_timestamps(), false, "h:145");
    assert_eq!(p.get_timestamp_flags(), 0, "h:148");

    // Dirty the state; assert the getters track it (ORDER-INDEPENDENT law).
    p.tns.tcp_ips_enabled = true;
    p.tns.tcp_ts_flags = 0x0010; // TF_FORCE_FLUSH != TF_NONE
    p.tns.trim_rst = 1;
    p.tns.norm_policy = NormalizerPolicy::First;
    assert_eq!(p.is_tcp_ips_enabled(), true, "h:142 tracks tns");
    assert_eq!(p.handling_timestamps(), true, "h:145 tracks tns");
    assert_eq!(p.get_trim_rst(), 1, "h:130 tracks tns");
    assert_eq!(p.get_norm_policy(), NormalizerPolicy::First, "h:112 tracks tns");
    assert_eq!(p.get_timestamp_flags(), 0x0010, "h:148 tracks tns");

    // Default impl parity
    let d = TcpNormalizerPolicy::default();
    assert!(d.norm.is_none());
    assert_eq!(d.get_norm_policy(), NormalizerPolicy::OsBsd);
}

/// A minimal implementor proving the TcpNormalizer trait contract is
/// implementable. Ground's 15 concrete policy classes each impl this face set;
/// this witness pins that the contract compiles and that `init` is a default
/// no-op (ground h:72: virtual void init(State&) { }).
struct WitnessNormalizer;

impl snort3::stream::tcp::tcp_normalizer::TcpNormalizer for WitnessNormalizer {
    fn apply_normalizations(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        _seq: u32,
        _stream_is_inorder: bool,
    ) -> snort3::stream::tcp::tcp_normalizer::NormStatus {
        snort3::stream::tcp::tcp_normalizer::NormStatus::Ok
    }
    fn packet_dropper(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        _norm_flags: u32,
    ) -> bool {
        false
    }
    fn trim_syn_payload(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        _max: u32,
    ) -> bool {
        false
    }
    fn trim_rst_payload(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        _max: u32,
    ) {
    }
    fn trim_win_payload(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        _max: u32,
        _force: bool,
    ) {
    }
    fn trim_mss_payload(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        _max: u32,
    ) {
    }
    fn ecn_tracker(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tcph: *const snort3::protocols::tcp::TCPHdr,
    ) {
    }
    fn ecn_stripper(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) {
    }
    fn get_zwp_seq(&mut self, _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState) -> u32 {
        0
    }
    fn get_stream_window(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> u32 {
        0
    }
    fn get_tcp_timestamp(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        _strip: bool,
    ) -> u32 {
        0
    }
    fn handle_paws(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> i32 {
        0
    }
    fn validate_rst(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> snort3::stream::tcp::tcp_normalizer::RstStatus {
        snort3::stream::tcp::tcp_normalizer::RstStatus::Ok
    }
    fn handle_repeated_syn(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> i32 {
        0
    }
    fn set_urg_offset(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tcph: *const snort3::protocols::tcp::TCPHdr,
        _dsize: u16,
    ) -> u16 {
        0
    }
    fn set_zwp_seq(&mut self, _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        _force: bool,
        _reason: &str,
    ) {
    }
    fn is_keep_alive_probe(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> bool {
        false
    }
    fn validate_established_ack(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> bool {
        false
    }
    fn validate_rcvd_seq(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> bool {
        false
    }
}

#[test]
fn tcp_normalizer_trait_contract() {
    use snort3::stream::tcp::tcp_normalizer::TcpNormalizer;

    // The witness compiles against the full 21-face contract (init is a
    // default no-op, ground h:72). Call init to prove the default body runs.
    let mut w = WitnessNormalizer;
    let mut tns = snort3::stream::tcp::tcp_normalizer::TcpNormalizerState::new();
    w.init(&mut tns);

    // The trait is object-safe for the factory's later trait-object dispatch.
    fn _assert_dyn<T: TcpNormalizer + ?Sized>() {}
    _assert_dyn::<WitnessNormalizer>();
}

/// The forwarding faces on TcpNormalizerPolicy must delegate to the installed
/// `norm` trait object (ground tcp_normalizers.h:51-110, each a one-line
/// `norm-><face>(tns, …)`). This installs a witness into `norm` and drives the
/// delegate chain, proving the Box<dyn TcpNormalizer> seat dispatches.
#[test]
fn normalizer_policy_forwarding_dispatch() {
    use snort3::stream::tcp::tcp_normalizer::{NormStatus, RstStatus};
    use snort3::stream::tcp::tcp_normalizers::TcpNormalizerPolicy;
    use snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor;

    let mut p = TcpNormalizerPolicy::new();
    assert!(p.norm.is_none(), "h:152 norm default None");

    // Install the witness (ground: init installs a factory instance, h:55 cc).
    p.norm = Some(Box::new(WitnessNormalizer));

    let mut sd = SegmentDescriptor {
        flow: std::ptr::null_mut(),
        pkt: std::ptr::null_mut(),
        tcph: std::ptr::null(),
        talker: std::ptr::null_mut(),
        listener: std::ptr::null_mut(),
        packet_number: 0,
        seq: 0,
        ack: 0,
        wnd: 0,
        end_seq: 0,
        timestamp_option: 0,
        src_port: 0,
        dst_port: 0,
        packet_timestamp: 0,
        packet_from_client: false,
        packet_inorder: false,
        meta_ack_packet: false,
    };

    // Each face delegates and returns the witness's constant.
    assert_eq!(p.apply_normalizations(&mut sd, 0, true), NormStatus::Ok, "h:51-52");
    assert!(!p.packet_dropper(&mut sd, 0), "h:54-55");
    assert!(!p.trim_syn_payload(&mut sd, 0), "h:57-58");
    p.trim_rst_payload(&mut sd, 0); // h:60-61 — the update_session_on_rst leg
    p.trim_win_payload(&mut sd, 0, false); // h:63-64
    p.trim_mss_payload(&mut sd, 0); // h:66-67
    p.ecn_tracker(std::ptr::null()); // h:69-70
    p.ecn_stripper(&mut sd); // h:72-73
    assert_eq!(p.get_zwp_seq(), 0, "h:75-76");
    assert_eq!(p.get_stream_window(&mut sd), 0, "h:78-79");
    assert_eq!(p.get_tcp_timestamp(&mut sd, false), 0, "h:81-82");
    assert_eq!(p.handle_paws(&mut sd), 0, "h:84-85");
    assert_eq!(p.validate_rst(&mut sd), RstStatus::Ok, "h:87-88");
    assert_eq!(p.handle_repeated_syn(&mut sd), 0, "h:90-91");
    p.set_zwp_seq(0); // h:93-94
    p.log_trim_reason(&sd, false, "witness"); // h:96-98
    assert!(!p.is_keep_alive_probe(&sd), "h:100-101");
    assert!(!p.validate_established_ack(&mut sd), "h:103-104");
    assert!(!p.validate_rcvd_seq(&mut sd), "h:106-107");
    assert_eq!(p.set_urg_offset(std::ptr::null(), 0), 0, "h:109-110");

    // tns is untouched by the witness (it ignores it), but the policy still
    // reads it for the getters.
    assert_eq!(p.get_trim_rst(), 0, "tns getter still reads tns");
}

/// Minimal normalizer that inherits the DEFAULT bodies (only the faces with no
/// default are required; this witness overrides just those, exercising the
/// packet_dropper / trim_payload / trim_* default bodies landed for the
/// normalizer bodies unit (ground tcp_normalizer.cc:141-270).
struct BodiesWitnessNormalizer;

impl snort3::stream::tcp::tcp_normalizer::TcpNormalizer for BodiesWitnessNormalizer {
    fn apply_normalizations(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        _seq: u32,
        _stream_is_inorder: bool,
    ) -> snort3::stream::tcp::tcp_normalizer::NormStatus {
        snort3::stream::tcp::tcp_normalizer::NormStatus::Ok
    }
    fn ecn_tracker(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tcph: *const snort3::protocols::tcp::TCPHdr,
    ) {
    }
    fn ecn_stripper(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) {
    }
    fn get_zwp_seq(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
    ) -> u32 {
        0
    }
    fn get_stream_window(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> u32 {
        0
    }
    fn get_tcp_timestamp(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        _stream_is_inorder: bool,
    ) -> u32 {
        0
    }
    fn handle_paws(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> i32 {
        0
    }
    fn validate_rst(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> snort3::stream::tcp::tcp_normalizer::RstStatus {
        snort3::stream::tcp::tcp_normalizer::RstStatus::Ok
    }
    fn handle_repeated_syn(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> i32 {
        0
    }
    fn set_urg_offset(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tcph: *const snort3::protocols::tcp::TCPHdr,
        _offset: u16,
    ) -> u16 {
        0
    }
    fn set_zwp_seq(&mut self, _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        _force: bool,
        _reason: &str,
    ) {
    }
    fn is_keep_alive_probe(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> bool {
        false
    }
    fn validate_established_ack(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> bool {
        false
    }
    fn validate_rcvd_seq(
        &mut self,
        _tns: &mut snort3::stream::tcp::tcp_normalizer::TcpNormalizerState,
        _tsd: &mut snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> bool {
        false
    }
}

#[test]
fn normalizer_bodies_trim_and_drop() {
    use snort3::protocols::packet::Packet;
    use snort3::stream::tcp::tcp_normalizer::{TcpNormalizer, TcpNormalizerState};
    use snort3::stream::tcp::tcp_segment_descriptor::SegmentDescriptor;
    use snort3::stream::tcp::tcp_stats::tcp_get_counts;

    let mut norm = BodiesWitnessNormalizer;
    let mut tns = TcpNormalizerState::new();

    // Build a real Packet to back the TSD (get_len/set_len ride pkt->dsize,
    // packet.rs:53 / packet.h:166). Box it so the TSD holds a stable ptr.
    let pkt_box: Box<Packet> = Box::new(Packet::new(vec![0u8; 100], 1));
    let pkt_ptr: *mut Packet = Box::into_raw(pkt_box);

    let mut sd = SegmentDescriptor {
        flow: std::ptr::null_mut(),
        pkt: pkt_ptr,
        tcph: std::ptr::null(),
        talker: std::ptr::null_mut(),
        listener: std::ptr::null_mut(),
        packet_number: 0,
        seq: 0,
        ack: 0,
        wnd: 0,
        end_seq: 500,
        timestamp_option: 0,
        src_port: 0,
        dst_port: 0,
        packet_timestamp: 0,
        packet_from_client: false,
        packet_inorder: false,
        meta_ack_packet: false,
    };

    // --- trim_rst_payload: len(200) > max(50), trim_rst = ON ---
    // ground cc:216-228. Set dsize=200, end_seq=500, trim_rst=1 (ON).
    unsafe { (*pkt_ptr).dsize = 200 };
    tns.trim_rst = 1; // NORM_MODE_ON
    norm.trim_rst_payload(&mut tns, &mut sd, 50);
    // ground cc:151-154: fat = 200-50 = 150; set_len(50); end_seq = 500-150 = 350
    assert_eq!(sd.get_len(), 50, "cc:152 set_len(max)");
    assert_eq!(sd.get_end_seq(), 350, "cc:154 end_seq -= fat");
    assert!(
        unsafe { (*pkt_ptr).packet_flags } & snort3::protocols::packet::PKT_RESIZED != 0,
        "cc:153 PKT_RESIZED set"
    );
    // ground cc:147: norm_stats[PC_TCP_TRIM_RST][ON]++ — verify the peg moved
    // (NORM_STATS is global; read via the bump side-effect indirectly by
    //  re-deriving the peg ordinal. We assert the resize landed; the peg bump
    //  is exercised by the ordering test below.)

    // --- trim_syn_payload: len(200) > max(80), trim_syn = ON ---
    // ground cc:200-213
    unsafe { (*pkt_ptr).dsize = 200 };
    tns.trim_syn = 1; // ON
    let trimmed = norm.trim_syn_payload(&mut tns, &mut sd, 80);
    assert!(trimmed, "cc:211 trim_syn_payload returns trim_payload result");
    assert_eq!(sd.get_len(), 80, "cc:152 set_len(max)");
    // fat = 200-80 = 120; end_seq was 350 -> 230
    assert_eq!(sd.get_end_seq(), 230, "cc:154 end_seq -= fat");

    // --- trim_mss_payload: len(200) > max(60), trim_mss = ON ---
    // ground cc:257-270
    unsafe { (*pkt_ptr).dsize = 200 };
    tns.trim_mss = 1; // ON
    norm.trim_mss_payload(&mut tns, &mut sd, 60);
    assert_eq!(sd.get_len(), 60, "cc:152 set_len(max)");

    // --- packet_dropper: tcp_block mode ON -> discards++ ---
    // ground cc:179-198. tcp_block=1 (ON), f=NORM_TCP_BLOCK.
    tns.tcp_block = 1; // ON
    let before = tcp_get_counts();
    let dropped = norm.packet_dropper(&mut tns, &mut sd, snort3::network_inspectors::normalize::normalize::norm_flags::NORM_TCP_BLOCK);
    assert!(dropped, "cc:193 packet_dropper returns true when mode ON");
    let after = tcp_get_counts();
    // discards is the 43rd field (index 42) in TcpStats; compare the whole vec
    // delta is +1 on discards only.
    let mut delta = [0u64; 84];
    for i in 0..84 {
        delta[i] = after[i].wrapping_sub(before[i]);
    }
    let nonzero: Vec<usize> = delta.iter().enumerate().filter(|(_, v)| **v != 0).map(|(i, _)| i).collect();
    assert_eq!(nonzero.len(), 1, "exactly one peg moved (discards)");
    assert_eq!(nonzero[0], 12, "the moved peg is discards (TcpStats index 12)");

    // --- packet_dropper: meta_ack_packet -> early false, no peg ---
    // ground cc:183-184
    sd.meta_ack_packet = true;
    let before = tcp_get_counts();
    let dropped = norm.packet_dropper(&mut tns, &mut sd, snort3::network_inspectors::normalize::normalize::norm_flags::NORM_TCP_BLOCK);
    assert!(!dropped, "cc:184 meta_ack_packet returns false");
    let after = tcp_get_counts();
    assert!(before == after, "cc:184 no peg moved on meta_ack early return");
    sd.meta_ack_packet = false;

    // --- packet_dropper: mode OFF -> discards_skipped++ ---
    // ground cc:196
    tns.tcp_block = 0; // OFF (Test)
    let before = tcp_get_counts();
    let dropped = norm.packet_dropper(&mut tns, &mut sd, snort3::network_inspectors::normalize::normalize::norm_flags::NORM_TCP_BLOCK);
    assert!(!dropped, "cc:197 mode OFF returns false");
    let after = tcp_get_counts();
    let mut delta = [0u64; 84];
    for i in 0..84 {
        delta[i] = after[i].wrapping_sub(before[i]);
    }
    let nonzero: Vec<usize> = delta.iter().enumerate().filter(|(_, v)| **v != 0).map(|(i, _)| i).collect();
    assert_eq!(nonzero.len(), 1, "exactly one peg moved (discards_skipped)");
    assert_eq!(nonzero[0], 13, "the moved peg is discards_skipped (TcpStats index 13)");

    // --- trim_win_payload: force && !enforce -> forced_trims_skipped++ ---
    // ground cc:239-245. tns.session is null -> guard returns enforce=true, so
    // force stays true and NO skip peg moves. This asserts the null-guard path.
    tns.trim_win = 0; // OFF
    let before = tcp_get_counts();
    norm.trim_win_payload(&mut tns, &mut sd, 10, true);
    let after = tcp_get_counts();
    assert!(before == after, "cc:239-245 null session -> enforce=true, no skip peg");

    // free the Packet (RAW-POINTER TEARDOWN LAW: bind the raw ptr first)
    unsafe {
        let p = pkt_ptr;
        drop(Box::from_raw(p));
    }
}


#[test]
fn normalizer_factory_populates_15_slots() {
    // Ground: TcpNormalizerFactory::initialize() (tcp_normalizers.cc:639-657) populates
    // all 15 slots with concrete TcpNormalizer instances. Rust: initialize_factory()
    // populates a thread-local RefCell<Vec<Option<Box<dyn TcpNormalizer>>>> of 15 slots.
    use snort3::stream::tcp::tcp_defs::NormalizerPolicy;
    use snort3::stream::tcp::tcp_normalizers::{initialize_factory, get_normalizer_instance, term_factory};

    // Initialize the factory (populates all 15 slots)
    initialize_factory();

    // Verify each policy returns Some(instance) — ground cc:665-668 get_instance(sp)
    // returns normalizers[sp] for sp < MAX_NORM_POLICY (15).
    for sp in [
        NormalizerPolicy::First,
        NormalizerPolicy::Last,
        NormalizerPolicy::OsLinux,
        NormalizerPolicy::OsOldLinux,
        NormalizerPolicy::OsBsd,
        NormalizerPolicy::OsMacos,
        NormalizerPolicy::OsSolaris,
        NormalizerPolicy::OsIrix,
        NormalizerPolicy::OsHpux11,
        NormalizerPolicy::OsHpux10,
        NormalizerPolicy::OsWindows,
        NormalizerPolicy::OsWindows2k3,
        NormalizerPolicy::OsVista,
        NormalizerPolicy::Proxy,
        NormalizerPolicy::Missed3Whs,
    ] {
        let instance = get_normalizer_instance(sp);
        assert!(instance.is_some(), "factory slot {:?} is None after initialize_factory", sp);
    }

    // After taking all 15, slots are None (Option::take leaves None behind)
    for sp in [
        NormalizerPolicy::First,
        NormalizerPolicy::Last,
        NormalizerPolicy::OsLinux,
        NormalizerPolicy::OsOldLinux,
        NormalizerPolicy::OsBsd,
        NormalizerPolicy::OsMacos,
        NormalizerPolicy::OsSolaris,
        NormalizerPolicy::OsIrix,
        NormalizerPolicy::OsHpux11,
        NormalizerPolicy::OsHpux10,
        NormalizerPolicy::OsWindows,
        NormalizerPolicy::OsWindows2k3,
        NormalizerPolicy::OsVista,
        NormalizerPolicy::Proxy,
        NormalizerPolicy::Missed3Whs,
    ] {
        let instance = get_normalizer_instance(sp);
        assert!(instance.is_none(), "factory slot {:?} still Some after take", sp);
    }

    // term_factory() drops all resident instances (ground cc:658-663 delete loop)
    term_factory();
}
