// rna_flow_parity_test.rs — U5 twin: RnaTracker alias (rna_tracker.rs) +
// RNAFlow class (rna_flow.rs), the FIRST unit to consume the landed
// HostTracker.
// Ground: rna_tracker.h  29 L / md5 6882963942b1c9c3a2674d9d44e2af61
//         rna_flow.h     69 L / md5 a52360777a766aa932859dfae9634138
//         rna_flow.cc   170 L / md5 b5f8b20001fcfb966a13f0b2e00d2cbb
//
// Token-scan law: NO unwrap/expect/panic/todo/unimplemented calls in this
// file — assertions ride assert_eq!/assert! and the ground reads ride
// unwrap_or_default (the house twin style, host_tracker_parity_test.rs).
// std-only MD5 (the house-md5 law; no md5 crate).
//
// FACES COVERED (src/network_inspectors/rna/rna_tracker.rs + rna_flow.rs):
//   (a) RnaTracker alias type identity = Arc<HostTracker> (compile-time fn
//       coercion pin + runtime round-trip)              (rna_tracker.h:26)
//   (b) set_server/get_server round-trip                (cc:66-75, cc:106-110)
//       + get_server/get_client None fold (host_cache stub, dev 4)
//   (c) clear_ht clears the MATCHING tracker + the client-first else-if
//       order pin                                       (cc:57-64)
//   (d) dtor remove_flow temp-copy via the U4 flows seat (cc:39-55) —
//       TESTABLE: HostTracker landed U1-U4 (add_flow/remove_flow/flows_count)
//   (e) get_tracker server/client paths + the cc:94/cc:96 server_ip QUIRK
//       routing pin + the !is_visible negative leg      (cc:90-104)
//   (f) init()/inspector_id monotonic face   (tcp.cc:46, tcp.cc:457-460)
//   (g) ground md5/line identity pins for rna_tracker.h + rna_flow.h/.cc

use std::fs;
use std::os::raw::c_void;
use std::path::Path;
use std::sync::Arc;

use snort3::flow::flow::Flow;
use snort3::helpers::discovery_filter::DiscoveryFilter;
use snort3::host_tracker::host_tracker::HostTracker;
use snort3::network_inspectors::rna::rna_flow::{FpFingerprintState, RNAFlow};
use snort3::network_inspectors::rna::rna_tracker::RnaTracker;
use snort3::protocols::packet::{Packet, PKT_FROM_CLIENT, PKT_FROM_SERVER};
use snort3::sfip::sf_ip::SfIp;

// ---------------------------------------------------------------------------
// house MD5 block (std-only, the house-md5 law; spliced from
// tests/host_tracker_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_rna_tracker_h() -> String {
    format!("{}/src/network_inspectors/rna/rna_tracker.h", ground_base())
}

fn ground_rna_flow_h() -> String {
    format!("{}/src/network_inspectors/rna/rna_flow.h", ground_base())
}

fn ground_rna_flow_cc() -> String {
    format!("{}/src/network_inspectors/rna/rna_flow.cc", ground_base())
}

fn read(p: &str) -> Vec<u8> {
    // Read the ground file; an unreadable ground yields empty bytes and
    // the identity test then fails loudly on the md5/line asserts.
    fs::read(Path::new(p)).unwrap_or_default()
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

fn line_count(bytes: &[u8]) -> usize {
    bytes.iter().filter(|&&b| b == b'\n').count()
}

// ---------------------------------------------------------------------------
// (a) RnaTracker alias type identity (rna_tracker.h:26)
// ---------------------------------------------------------------------------
#[test]
fn rna_tracker_alias_identity_arc_host_tracker() {
    // Compile-time type identity pin: RnaTracker IS
    // std::sync::Arc<HostTracker> (the shared_ptr fold) — a fn-coercion
    // that only type-checks when the two types are EXACTLY equal.
    let _alias_identity: fn(RnaTracker) -> Arc<HostTracker> = |t| t;
    let _alias_identity_rev: fn(Arc<HostTracker>) -> RnaTracker = |t| t;
    // The alias must also be the SAME Arc type the twin constructs.
    let ht = HostTracker::new();
    let rt: RnaTracker = Arc::new(ht);
    let back: Arc<HostTracker> = rt; // no conversion — identity
    assert!(Arc::strong_count(&back) >= 1, "alias rides the Arc seat");
    // Nullable face: Option<RnaTracker> None == ground nullptr (dev 2).
    let none: Option<RnaTracker> = None;
    assert!(none.is_none(), "Option fold carries the nullptr state");
}

// ---------------------------------------------------------------------------
// (b) set_server/get_server round-trip (cc:66-75, cc:106-110) + the
//     host_cache stub None fold (dev 4)
// ---------------------------------------------------------------------------
#[test]
fn rna_flow_set_get_server_round_trip() {
    let mut f = RNAFlow::new();
    let ip = SfIp::new();
    // Fresh flow: both trackers None (h:55-56 `= nullptr`), and the
    // get_server/get_client host_cache.find fallback folds to None (dev 4 —
    // HostCache is the 14 L stub, host_cache.rs:12-14).
    assert!(f.get_server(&ip).is_none(), "empty serverht -> None (dev 4 stub fold)");
    assert!(f.get_client(&ip).is_none(), "empty clientht -> None (dev 4 stub fold)");

    // cc:106-110 set_server + cc:66-75 get_server round-trip.
    let ht = Arc::new(HostTracker::new());
    f.set_server(&ht);
    let got = f.get_server(&ip);
    assert!(got.is_some(), "set_server then get_server returns the tracker");
    let got = got.unwrap_or_default();
    assert!(
        Arc::ptr_eq(&got, &ht),
        "get_server returns the SAME tracker (Arc identity)"
    );
    // The client face is untouched by set_server (cc:113-117 independence).
    assert!(f.get_client(&ip).is_none(), "set_server does not set clientht");

    // cc:113-117 set_client mirror.
    let ht2 = Arc::new(HostTracker::new());
    f.set_client(&ht2);
    let got2 = f.get_client(&ip).unwrap_or_default();
    assert!(Arc::ptr_eq(&got2, &ht2), "set_client then get_client identity");
    assert!(f.get_server(&ip).is_some(), "set_client does not clear serverht");
}

// ---------------------------------------------------------------------------
// (c) clear_ht clears the MATCHING tracker + the client-first else-if order
//     (cc:57-64: cc:60 client check BEFORE cc:62 server check)
// ---------------------------------------------------------------------------
#[test]
fn rna_flow_clear_ht_matching_and_order() {
    // Client match clears clientht (cc:60-61).
    let mut f = RNAFlow::new();
    let hc = Arc::new(HostTracker::new());
    f.set_client(&hc);
    f.clear_ht(&hc);
    assert!(f.get_client(&SfIp::new()).is_none(), "clear_ht clears the client match (cc:61)");

    // Server match clears serverht (cc:62-63).
    let mut f2 = RNAFlow::new();
    let hs = Arc::new(HostTracker::new());
    f2.set_server(&hs);
    f2.clear_ht(&hs);
    assert!(f2.get_server(&SfIp::new()).is_none(), "clear_ht clears the server match (cc:63)");

    // Non-match leaves both (the else-if falls through).
    let mut f3 = RNAFlow::new();
    let h_other = Arc::new(HostTracker::new());
    let h_keep = Arc::new(HostTracker::new());
    f3.set_server(&h_keep);
    f3.set_client(&h_keep.clone());
    f3.clear_ht(&h_other);
    assert!(f3.get_server(&SfIp::new()).is_some(), "non-match keeps serverht");
    assert!(f3.get_client(&SfIp::new()).is_some(), "non-match keeps clientht");

    // ORDER PIN: the SAME tracker set on BOTH faces + clear_ht clears the
    // CLIENT first (cc:60-61 fires; the cc:62 else-if never runs) — the
    // ground's client-first else-if order (cc:60 before cc:62) observed.
    let mut f4 = RNAFlow::new();
    let h_both = Arc::new(HostTracker::new());
    f4.set_server(&h_both);
    f4.set_client(&h_both);
    f4.clear_ht(&h_both);
    assert!(f4.get_client(&SfIp::new()).is_none(), "client face cleared first (cc:60)");
    assert!(
        f4.get_server(&SfIp::new()).is_some(),
        "server face SURVIVES one clear_ht (the else-if, cc:62, not reached)"
    );
}

// ---------------------------------------------------------------------------
// (d) dtor remove_flow temp-copy (cc:39-55) — TESTABLE: HostTracker landed
//     U1-U4 with the flows seat (add_flow cc:1127-1131 / remove_flow
//     cc:1133-1137 / flows_count, host_tracker.rs:2138-2181). The ground
//     cc:41-44 temp-copy race comment rides the port's Drop doc.
// ---------------------------------------------------------------------------
#[test]
fn rna_flow_dtor_remove_flow_via_flows_seat() {
    let ht = Arc::new(HostTracker::new());

    // Register this RNAFlow's (future) address in the tracker's flows set —
    // the ground dtor's remove_flow(this) target. The Box gives a stable
    // heap address; the port's Drop casts `self as *mut RNAFlow as *mut
    // c_void` (the SAME address; HostTracker::remove_flow compares with
    // ptr::eq, never dereferences — host_tracker.rs:2148-2154).
    let mut f = Box::new(RNAFlow::new());
    let flow_ptr = &*f as *const RNAFlow as *mut c_void;
    ht.add_flow(flow_ptr);
    assert_eq!(ht.flows_count(), 1, "add_flow seats the RNAFlow ptr (cc:1127-1131)");

    // Both faces armed; the drop must remove BOTH (cc:50-54) — the temp
    // copies under the lock (cc:45-48) then remove_flow AFTER unlock.
    f.set_server(&ht);
    f.set_client(&ht);
    drop(f);
    assert_eq!(
        ht.flows_count(),
        0,
        "dtor remove_flow temp-copy clears the flows seat (cc:50-54)"
    );

    // Negative leg: a flow that never set a tracker does NOT remove (the
    // `if (serverht_loc)` / `if (clientht_loc)` null checks, cc:50/cc:53).
    let ht2 = Arc::new(HostTracker::new());
    let f2 = Box::new(RNAFlow::new());
    let ptr2 = &*f2 as *const RNAFlow as *mut c_void;
    ht2.add_flow(ptr2);
    drop(f2);
    assert_eq!(
        ht2.flows_count(),
        1,
        "empty trackers -> no remove_flow (cc:50/cc:53 null checks)"
    );
}

// ---------------------------------------------------------------------------
// (e) get_tracker server/client paths (cc:90-104) + the cc:94/cc:96
//     server_ip QUIRK routing pin + the !is_visible negative leg (cc:98-101)
// ---------------------------------------------------------------------------

/// Build a Packet carrying a STACK Flow with the given from-server/from-
/// client flag + distinguishable client_ip/server_ip. The stack Flow lives
/// for the whole test body (no heap, no Drop needed).
fn make_pkt(flow: &mut Flow, flags: u64) -> (Packet, *mut Flow) {
    let mut p = Packet::new(Vec::new(), 1);
    p.packet_flags = flags;
    p.flow = flow as *mut Flow;
    (p, flow as *mut Flow)
}

#[test]
fn rna_flow_get_tracker_server_path() {
    use snort3::file_api::file_lib::TimeVal;
    use snort3::time::packet_time::{packet_time, packet_time_update};

    // Ground UNIT_TEST cc:129-153 face: advance the clock, set the server
    // flag, set_server, get_tracker -> the tracker + last_seen == clock.
    let base = packet_time();
    packet_time_update(&TimeVal { tv_sec: base + 1000, tv_usec: 0 });

    let mut flow = Flow::new();
    // Distinguishable IPs: the cc:94 QUIRK reads server_ip on the SERVER
    // path; a wrong-field read would still hit the stubbed host_cache, so
    // the ROUTING pin rides test (e2) below; here the face is the cc:98-99
    // visible/update_last_seen leg.
    flow.server_ip = SfIp::new();
    flow.client_ip = SfIp::new();
    let (p, _fptr) = make_pkt(&mut flow, PKT_FROM_SERVER);
    let filter = DiscoveryFilter::new(); // empty -> is_host_monitored true (dev (b) vartable-none)

    let mut f = RNAFlow::new();
    let ht = Arc::new(HostTracker::new());
    // Fresh tracker: visibility 0 -> is_visible TRUE (U2 seed face,
    // host_tracker.rs:1993-1997), so cc:98's `rt && rt->is_visible()` holds.
    f.set_server(&ht);

    let rt = f.get_tracker(&p, &filter);
    assert!(rt.is_some(), "server path returns the tracker (cc:93-94)");
    let rt = rt.unwrap_or_default();
    assert!(Arc::ptr_eq(&rt, &ht), "server path returns the SET tracker");
    // cc:99 update_last_seen: last_seen == the updated clock.
    assert_eq!(
        ht.get_last_seen(),
        (base + 1000) as u32,
        "get_tracker updates last_seen (cc:99, ground cc:151-153)"
    );
}

#[test]
fn rna_flow_get_tracker_client_path_and_quirk_routing() {
    use snort3::file_api::file_lib::TimeVal;
    use snort3::time::packet_time::{packet_time, packet_time_update};

    let base = packet_time();
    packet_time_update(&TimeVal { tv_sec: base + 2000, tv_usec: 0 });

    let mut flow = Flow::new();
    let (p, _fptr) = make_pkt(&mut flow, PKT_FROM_CLIENT);
    let filter = DiscoveryFilter::new();

    // ROUTING PIN 1: client path with ONLY clientht set -> returns it.
    let mut f = RNAFlow::new();
    let hc = Arc::new(HostTracker::new());
    f.set_client(&hc);
    let rt = f.get_tracker(&p, &filter);
    assert!(rt.is_some(), "client path returns the client tracker (cc:95-96)");
    let rt = rt.unwrap_or_default();
    assert!(Arc::ptr_eq(&rt, &hc), "client path identity");
    assert_eq!(
        hc.get_last_seen(),
        (base + 2000) as u32,
        "client path updates last_seen (cc:99, ground cc:158-165)"
    );

    // ROUTING PIN 2: client path with ONLY serverht set -> None. The
    // client branch routes through get_CLIENT (cc:96); had it (wrongly)
    // routed through get_server, the serverht face would have returned.
    // The host_cache.find fallback is stubbed to None (dev 4), so the
    // serverht-only face yields None on the client path.
    let mut f2 = RNAFlow::new();
    let hs = Arc::new(HostTracker::new());
    f2.set_server(&hs);
    assert!(
        f2.get_tracker(&p, &filter).is_none(),
        "client path does NOT route through get_server (cc:96 client routing)"
    );

    // QUIRK TEXT PIN (cc:94/cc:96): BOTH branches read
    // `p->flow->server_ip` — the CLIENT branch (cc:96) uses server_ip, NOT
    // client_ip. The ip ARG is unobservable in the return while
    // host_cache.find is stubbed (dev 4), so the quirk rides: (1) the
    // GROUND text pin below, (2) the PORT source text pin.
    let ground_cc = read(&ground_rna_flow_cc());
    let ground_txt = String::from_utf8_lossy(&ground_cc).to_string();
    assert!(
        ground_txt.contains("rt = get_server(p->flow->server_ip);"),
        "ground cc:94 server branch reads server_ip"
    );
    assert!(
        ground_txt.contains("rt = get_client(p->flow->server_ip);"),
        "ground cc:96 client branch reads server_ip (NOT client_ip) — the QUIRK"
    );
    let port_rs = read("src/network_inspectors/rna/rna_flow.rs");
    let port_txt = String::from_utf8_lossy(&port_rs).to_string();
    assert!(
        port_txt.contains("rt = self.get_server(&server_ip);"),
        "port server branch passes server_ip (cc:94 fold)"
    );
    assert!(
        port_txt.contains("rt = self.get_client(&server_ip);"),
        "port client branch passes server_ip (cc:96 QUIRK fold)"
    );

    // NEGATIVE LEG (cc:98-101): a NON-visible tracker -> None + NO
    // update_last_seen. init_visibility(1) makes is_visible FALSE
    // (host_tracker.rs:1993-1997 `visibility == 0`).
    let base2 = packet_time();
    let mut flow2 = Flow::new();
    let (p2, _fptr2) = make_pkt(&mut flow2, PKT_FROM_SERVER);
    let mut f3 = RNAFlow::new();
    let h_inv = Arc::new(HostTracker::new());
    let seen_before = h_inv.get_last_seen();
    h_inv.init_visibility(1);
    f3.set_server(&h_inv);
    assert!(
        f3.get_tracker(&p2, &filter).is_none(),
        "!is_visible tracker -> nullptr (cc:100-101)"
    );
    assert_eq!(
        h_inv.get_last_seen(),
        seen_before,
        "!is_visible -> NO update_last_seen (cc:98 guard)"
    );
    let _ = base2;
}

// ---------------------------------------------------------------------------
// (f) init()/inspector_id (tcp.cc:46 `= 0`; tcp.cc:457-460 init) + the ctor
//     face (h:47 `FlowData(inspector_id)`)
// ---------------------------------------------------------------------------
#[test]
fn rna_flow_init_and_inspector_id() {
    let before = RNAFlow::inspector_id();
    RNAFlow::init();
    let after = RNAFlow::inspector_id();
    // create_flow_data_id is the ++ counter (survivor_flow_data.rs:143-147,
    // the canonical one-home face) — strictly monotonic.
    assert!(after > before, "init() allocates a fresh id (tcp.cc:459)");
    assert!(after >= 1, "the counter starts at 0 -> first id >= 1");
    // The ctor reads the CURRENT static (h:47): a fresh RNAFlow's base id
    // == the current inspector_id.
    let f = RNAFlow::new();
    assert_eq!(f.base.get_id(), after, "ctor FlowData(inspector_id) face (h:47)");
    // The FpFingerprintState seat carries the ground NSDMI defaults
    // (rna_fingerprint_tcp.h:133-137); `set` is the C52 deferred leg (dev 3).
    let st: FpFingerprintState = FpFingerprintState::default();
    assert_eq!(st.initial_mss, -1, "h:133 initial_mss = -1");
    assert_eq!(st.timestamp, -1, "h:134 timestamp = -1");
    assert_eq!(st.numopts, -1, "h:135 numopts = -1");
    assert_eq!(st.tcpopts, [0, 0, 0, 0], "h:136 tcpopts = {{}}");
    assert_eq!(st.timeout, -1, "h:137 timeout = -1");
    // size_of face (h:44 FLOW_DATA_SIZE_OF).
    assert_eq!(f.size_of(), std::mem::size_of::<RNAFlow>(), "FLOW_DATA_SIZE_OF face (h:44)");
}

// ---------------------------------------------------------------------------
// (g) ground md5/line identity pins (house twin style)
// ---------------------------------------------------------------------------
#[test]
fn rna_flow_ground_identity() {
    let tracker_bytes = read(&ground_rna_tracker_h());
    assert_eq!(
        md5_hex(&tracker_bytes),
        "6882963942b1c9c3a2674d9d44e2af61",
        "rna_tracker.h md5"
    );
    assert_eq!(line_count(&tracker_bytes), 29, "rna_tracker.h line count");

    let h_bytes = read(&ground_rna_flow_h());
    assert_eq!(
        md5_hex(&h_bytes),
        "a52360777a766aa932859dfae9634138",
        "rna_flow.h md5"
    );
    assert_eq!(line_count(&h_bytes), 69, "rna_flow.h line count");

    let cc_bytes = read(&ground_rna_flow_cc());
    assert_eq!(
        md5_hex(&cc_bytes),
        "b5f8b20001fcfb966a13f0b2e00d2cbb",
        "rna_flow.cc md5"
    );
    assert_eq!(line_count(&cc_bytes), 170, "rna_flow.cc line count");
}