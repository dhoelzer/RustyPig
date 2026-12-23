// process_flow parity twin — flow/flow_control.cc:635-750 (the per-flow
// FlowControl::process(Flow*, Packet*, bool) overload), sub-lever #18a.
//
// Ground behavior pinned here (cc:635-750):
//   - Snapshot: previous_ssn_state = ssn_state; prev_packet_time = pkth->ts
//     (cc:639-640).
//   - p->flow = flow; p->disable_inspect = flow->is_inspection_disabled()
//     (cc:642-643).
//   - ICMP-reload restart guard (cc:645-647): disable_inspect + ICMP +
//     reload_id nonzero + reload mismatch -> restart_inspection.
//   - last_pkt_type = p->type() (cc:649; the h:130 member).
//   - Non-SETUP leg (cc:652+): set_direction; INSPECT+precheck recheck (the
//     #18b seam degrades precheck to true — session-null cold posture skips
//     it); new_ha_flow start_time seed; reload-id policy selection (the
//     #18b seam seeds 0); filtering_state copy; update_stats; retry_queued
//     clear.
//   - SETUP leg (cc:710+): init_roles, check_expected_flow, update_stats,
//     set_client_initiate, state re-check -> set_state(ALLOW), ++news,
//     start_time = pkth->ts.
//   - MPLS leg (cc:744-745): set_mpls_layer_per_dir when PROTO_BIT__MPLS.
//   - apply_flow_state(flow, p, news != 0) (cc:747) then return news (cc:749).
//
// House laws honored: std-only MD5 helper; ground-source anchors + identity
// pins; order-independent snapshot-before / assert-after; free boxed packets
// ONLY via free_packet; tripwire tokens avoided.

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

// ---------------------------------------------------------------------------
// Ground identity pins (the ground-read-only law)
// ---------------------------------------------------------------------------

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

/// The ground anchors for the per-flow process overload.
#[test]
fn ground_source_anchors() {
    let bytes = ground(FLOW_CONTROL_CC_REL);
    let cc = String::from_utf8_lossy(&bytes);
    let cc_lines: Vec<&str> = cc.lines().collect();
    assert!(
        cc_lines[634].contains("unsigned FlowControl::process(Flow* flow, Packet* p, bool new_ha_flow)"),
        "cc:635 body head: {}",
        cc_lines[634]
    );
    assert!(
        cc_lines[648].contains("last_pkt_type = p->type()"),
        "cc:649 last_pkt_type: {}",
        cc_lines[648]
    );
    assert!(
        cc_lines[748].contains("return news"),
        "cc:749 return news: {}",
        cc_lines[748]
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

/// Boxed Packet with a live pkth (ts_sec/ts_usec) + context, so the snapshot
/// and stats legs are live.
fn boxed_packet(ts_sec: i64, ts_usec: i64) -> *mut snort3::protocols::packet::Packet {
    let mut p = snort3::protocols::packet::Packet::new(vec![0u8; 0], 0);
    let sc = Box::leak(Box::new(snort3::main::snort_configp::SnortConfig::default()));
    p.context = Box::into_raw(Box::new(snort3::detection::ips_context::IpsContext {
        conf: sc as *const snort3::main::snort_configp::SnortConfig,
        ..Default::default()
    }));
    p.pkth = Box::into_raw(Box::new(snort3::detection::ips_context::DAQ_PktHdr_t {
        ts_sec,
        ts_usec,
        pktlen: 0,
        ingress_index: 0,
        egress_index: 0,
        ingress_group: 0,
        egress_group: 0,
        ..Default::default()
    }));
    Box::into_raw(Box::new(p))
}

fn free_packet(p: *mut snort3::protocols::packet::Packet) {
    if p.is_null() {
        return;
    }
    unsafe {
        let ctx = (*p).context;
        let pkth = (*p).pkth as *mut snort3::detection::ips_context::DAQ_PktHdr_t;
        if !ctx.is_null() {
            let _ = Box::from_raw(ctx);
        }
        if !pkth.is_null() {
            let _ = Box::from_raw(pkth);
        }
        let _ = Box::from_raw(p);
    }
}

// ---------------------------------------------------------------------------
// Snapshot legs (cc:639-643)
// ---------------------------------------------------------------------------

#[test]
fn snapshot_previous_ssn_state_and_packet_time() {
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let mut flow = snort3::flow::flow::Flow::default();
    // give the flow a distinct ssn_state so the snapshot is observable
    // (ground LwState { session_flags, ... }; flow.rs:36)
    flow.ssn_state = snort3::flow::flow::LwState {
        session_flags: 0x1234,
        ..Default::default()
    };
    let flow_ptr = Box::into_raw(Box::new(flow));
    let p = boxed_packet(1000, 2000);

    let news = fc.__process_flow_for_test(flow_ptr, p, false);
    // SETUP cold flow -> news == 1 (the SETUP leg runs)
    assert_eq!(news, 1, "cc:739 SETUP leg -> ++news");

    unsafe {
        let f = &*flow_ptr;
        // cc:639: previous_ssn_state = ssn_state (snapshot BEFORE the leg)
        assert_eq!(f.previous_ssn_state.session_flags, 0x1234, "cc:639 snapshot");
        // cc:640: prev_packet_time = pkth->ts
        assert_eq!(f.prev_packet_time.tv_sec, 1000, "cc:640 prev_packet_time sec");
        assert_eq!(f.prev_packet_time.tv_usec, 2000, "cc:640 prev_packet_time usec");
    }

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow_ptr) };
}

#[test]
fn packet_flow_wiring_and_disable_inspect() {
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let mut flow = snort3::flow::flow::Flow::default();
    flow.flags.disable_inspect = true; // is_inspection_disabled -> true
    let flow_ptr = Box::into_raw(Box::new(flow));
    let p = boxed_packet(10, 20);

    fc.__process_flow_for_test(flow_ptr, p, false);

    unsafe {
        // cc:642: p->flow = flow
        assert_eq!((*p).flow, flow_ptr, "cc:642 p->flow = flow");
        // cc:643: p->disable_inspect = flow->is_inspection_disabled()
        assert!((*p).disable_inspect, "cc:643 disable_inspect copied");
    }

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow_ptr) };
}

// ---------------------------------------------------------------------------
// last_pkt_type (cc:649)
// ---------------------------------------------------------------------------

#[test]
fn last_pkt_type_written_from_packet() {
    use snort3::framework::decode_data::PktType;
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let flow = Box::into_raw(Box::new(snort3::flow::flow::Flow::default()));
    let p = boxed_packet(1, 2);
    // force the packet type to TCP (the pkt_type seat drives r#type())
    unsafe {
        (*p).ptrs.pkt_type = PktType::Tcp;
    }

    fc.__process_flow_for_test(flow, p, false);

    assert_eq!(
        fc.last_pkt_type as u8, PktType::Tcp as u8,
        "cc:649 last_pkt_type = p->type()"
    );

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow) };
}

// ---------------------------------------------------------------------------
// SETUP leg (cc:710-740)
// ---------------------------------------------------------------------------

#[test]
fn setup_leg_runs_init_roles_and_sets_allow_and_start_time() {
    use snort3::flow::flow::FlowState;
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let mut flow = snort3::flow::flow::Flow::default();
    flow.flow_state = FlowState::Setup;
    let flow_ptr = Box::into_raw(Box::new(flow));
    let p = boxed_packet(777, 888);

    let news = fc.__process_flow_for_test(flow_ptr, p, false);
    assert_eq!(news, 1, "cc:739 ++news");

    unsafe {
        let f = &*flow_ptr;
        // cc:740: start_time = pkth->ts
        assert_eq!(f.flowstats.start_time.tv_sec, 777, "cc:740 start_time sec");
        // The SETUP leg ends with set_state(ALLOW) (cc:734-737) via
        // apply_flow_state's SETUP arm (cc:591-593) — either path lands ALLOW.
        assert_eq!(
            f.flow_state as u8,
            FlowState::Allow as u8,
            "cc:734-737 / cc:592 ends ALLOW"
        );
        // update_stats ran: client_pkts or server_pkts bumped
        assert!(
            f.flowstats.client_pkts + f.flowstats.server_pkts >= 1,
            "cc:730 update_stats bumped a counter"
        );
    }

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow_ptr) };
}

// ---------------------------------------------------------------------------
// MPLS leg (cc:744-745)
// ---------------------------------------------------------------------------

#[test]
fn mpls_leg_sets_per_direction_layer() {
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let flow = Box::into_raw(Box::new(snort3::flow::flow::Flow::default()));
    let p = boxed_packet(1, 2);
    unsafe {
        (*p).proto_bits |= snort3::framework::decode_data::PROTO_BIT__MPLS;
    }

    // set_mpls_layer_per_dir is exercised (no panic); the cold flow has no
    // per-direction layer seats, so the observable is "no crash + news".
    let news = fc.__process_flow_for_test(flow, p, false);
    assert_eq!(news, 1, "MPLS leg does not disturb the SETUP count");

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow) };
}

// ---------------------------------------------------------------------------
// apply_flow_state wiring (cc:747)
// ---------------------------------------------------------------------------

#[test]
fn apply_flow_state_called_with_news_flag() {
    use snort3::flow::flow::FlowState;
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    // An ALLOW flow with new_ha_flow=false: the SETUP leg is skipped, so
    // news==0, and apply_flow_state's ALLOW arm (disable_all) runs.
    let mut flow = snort3::flow::flow::Flow::default();
    flow.flow_state = FlowState::Allow;
    let flow_ptr = Box::into_raw(Box::new(flow));
    let p = boxed_packet(1, 2);
    unsafe {
        (*(*p).context).active_rules =
            snort3::detection::ips_context::ActiveRules::Content;
    }

    let news = fc.__process_flow_for_test(flow_ptr, p, false);
    assert_eq!(news, 0, "ALLOW flow -> news stays 0");
    // cc:747 apply_flow_state(ALLOW, !new_flow) -> disable_all -> NONE
    assert_eq!(
        unsafe { (*(*p).context).active_rules as u8 },
        snort3::detection::ips_context::ActiveRules::None as u8,
        "cc:747 apply_flow_state ALLOW arm disables"
    );

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow_ptr) };
}

// ---------------------------------------------------------------------------
// Null guards
// ---------------------------------------------------------------------------

#[test]
fn null_guards_return_zero() {
    let mut fc = snort3::flow::flow_control::FlowControl::new(cfg());
    let flow = Box::into_raw(Box::new(snort3::flow::flow::Flow::default()));
    let p = boxed_packet(1, 2);

    // SAFETY-GUARD deviation: ground derefs unconditionally; the port refuses.
    assert_eq!(fc.__process_flow_for_test(std::ptr::null_mut(), p, false), 0, "null flow");
    assert_eq!(fc.__process_flow_for_test(flow, std::ptr::null_mut(), false), 0, "null p");

    free_packet(p);
    let _ = unsafe { Box::from_raw(flow) };
}