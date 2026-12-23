//! tests/flow_ip_tracker_parity_test.rs — TWIN for row 508 / U84, the port of
//! `network_inspectors/perf_monitor/flow_ip_tracker.{h,cc}`.
//!
//! House pattern (TWIN-FROM-GROUND law): every assertion here is anchored to a
//! ground line cite from the READ-ONLY C++ at /opt/data/snort3-src, NOT to
//! hand-computed expectations. The MD5 helper block is spliced verbatim from
//! the scratch file the session extracted (std-only MD5 — house law: pure
//! std + libc, no new deps).
//!
//! The ground's `flow_ip_tracker.h` (98 lines) carries NO CppUTest
//! TEST_CASE bodies (verified: `grep -c 'TEST_CASE\|UNIT_TEST\|TEST_GROUP'`
//! over both ground files returns zero). The parity spec is therefore the
//! ground's `update` / `process` / `update_state` / `find_stats` /
//! `initialize` semantics, cited to ground lines throughout. The twin's
//! module doc lists the lettered deviations (a)-(l) from the production
//! module doc (flow_ip_tracker.rs :1-:243).

use std::path::PathBuf;

use snort3::network_inspectors::perf_monitor::flow_ip_tracker::{FlowState, FlowType};
use snort3::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo;

// ============================================================================
// std-only MD5 helper block (spliced from /opt/data/cache/scratch/fip/
// helper_block.txt — TWIN-FROM-GROUND law; house law: NO new dependencies)
// ============================================================================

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

fn ground(rel: &str) -> Vec<u8> {
    let p = Path::new(ground_lit_1()).join(rel);
    read(&p)
}

use std::fs;
use std::path::Path;

// ============================================================================
// (1) ground identity — the pair under test, md5-pinned
// ============================================================================

#[test]
fn ground_pair_identity() {
    let cc = ground("network_inspectors/perf_monitor/flow_ip_tracker.cc");
    assert_eq!(
        cc.len(),
        10242,
        "ground flow_ip_tracker.cc changed size: expected 10242 B, got {}",
        cc.len()
    );
    assert_eq!(
        md5_hex(&cc),
        "e5ff5abf35ce91738ca57da26b33331c",
        "ground flow_ip_tracker.cc md5 drifted"
    );
    let h = ground("network_inspectors/perf_monitor/flow_ip_tracker.h");
    assert_eq!(
        h.len(),
        3134,
        "ground flow_ip_tracker.h changed size: expected 3134 B, got {}",
        h.len()
    );
    assert_eq!(
        md5_hex(&h),
        "7cc1c6df5341c9d1dec4812926046f44",
        "ground flow_ip_tracker.h md5 drifted"
    );
}

// ============================================================================
// (2) landing identity — the PRODUCTION file's final bytes (TWIN PIN LAW:
//     twin LAST, production measured in the same session; any later
//     production edit invalidates this pin and requires re-measure).
//
//     The path uses env!("CARGO_MANIFEST_DIR") — the house pattern for
//     integration tests that pin their own crate's file (precedents:
//     conf_parity_test.rs :90, dirstor_parity_test.rs :646+,
//     fconf_parity_test.rs :603). The main-repo copy of this file is still
//     the 228-byte stub, so a hardcoded absolute path would pin the wrong
//     bytes.
// ============================================================================

#[test]
fn landing_identity() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let prod = PathBuf::from(manifest)
        .join("src/network_inspectors/perf_monitor/flow_ip_tracker.rs");
    let bytes = read(&prod);
    assert_eq!(
        bytes.len(),
        58332,
        "landing flow_ip_tracker.rs size drifted: expected 58332 B, got {}",
        bytes.len()
    );
    assert_eq!(
        md5_hex(&bytes),
        "7bedc560be0b6b141e985dbce85089ed",
        "landing flow_ip_tracker.rs md5 drifted — re-measure and re-pin"
    );
}

// ============================================================================
// (3) constants — the ground's cc :42-:43 and the port's cited seat widths
// ============================================================================

#[test]
fn tracker_name_const() {
    // cc :43 `#define TRACKER_NAME PERF_NAME "_flow_ip"` -> "perf_monitor_flow_ip"
    assert_eq!(
        snort3::network_inspectors::perf_monitor::flow_ip_tracker::TRACKER_NAME,
        "perf_monitor_flow_ip"
    );
    // cc :42 `#define DEFAULT_XHASH_NROWS 1021`
    assert_eq!(
        snort3::network_inspectors::perf_monitor::flow_ip_tracker::DEFAULT_XHASH_NROWS,
        1021
    );
    // h :86-:89 the formatter char[] widths
    assert_eq!(
        snort3::network_inspectors::perf_monitor::flow_ip_tracker::IP_BUF_SIZE,
        41
    );
    assert_eq!(
        snort3::network_inspectors::perf_monitor::flow_ip_tracker::SMALL_BUF_SIZE,
        8
    );
    assert_eq!(
        snort3::network_inspectors::perf_monitor::flow_ip_tracker::APPID_BUF_SIZE,
        40
    );
    assert_eq!(
        snort3::network_inspectors::perf_monitor::flow_ip_tracker::LATENCY_BUF_SIZE,
        20
    );
    // h :88 `char appid_name[40] = "APPID_NONE"`
    assert_eq!(
        snort3::network_inspectors::perf_monitor::flow_ip_tracker::APPID_NONE,
        "APPID_NONE"
    );
    // cc :45-:49 FlowStateKey { SfIp ipA; SfIp ipB; } — ground SfIp is
    // __packed__ (sf_ip.h :115-:127): sizeof(SfIp) = 18, sizeof(FlowStateKey)
    // = 36. The port's explicit 36-byte serialisation satisfies the landed
    // insert assert `key.len() == self.keysize` (xhash.rs :203).
    assert_eq!(
        snort3::network_inspectors::perf_monitor::flow_ip_tracker::FLOW_STATE_KEY_SIZE,
        36
    );
}

// ============================================================================
// (4) ctor + registration face — cc :121-:168
// ============================================================================

fn make_tracker() -> (
    snort3::network_inspectors::perf_monitor::perf_formatter::PerfFormatter,
    snort3::network_inspectors::perf_monitor::flow_ip_tracker::FlowIpTracker,
) {
    let mut fmt = snort3::network_inspectors::perf_monitor::perf_formatter::PerfFormatter::new(
        snort3::network_inspectors::perf_monitor::flow_ip_tracker::TRACKER_NAME,
    );
    let t = snort3::network_inspectors::perf_monitor::flow_ip_tracker::FlowIpTracker::new(
        &mut fmt,
        0, // perf_flags — deviation (a): explicit seat for perf->perf_flags
        0, // flowip_memcap — deviation (a): explicit seat for perf->flowip_memcap
    );
    (fmt, t)
}

#[test]
fn ctor_registration_face() {
    // cc :123 register_section("flow_ip")
    let (fmt, _t) = make_tracker();
    assert_eq!(fmt.section_names, vec!["flow_ip"]);

    // cc :124-:165 — 23 register_field calls, in EXACTLY this order:
    //   ip_a, ip_b; 12 traffic_stats counters; 3 state_changes counters;
    //   6 char[] fields.
    let expected = vec![
        "ip_a",
        "ip_b",
        "tcp_packets_a_b",
        "tcp_bytes_a_b",
        "tcp_packets_b_a",
        "tcp_bytes_b_a",
        "udp_packets_a_b",
        "udp_bytes_a_b",
        "udp_packets_b_a",
        "udp_bytes_b_a",
        "other_packets_a_b",
        "other_bytes_a_b",
        "other_packets_b_a",
        "other_bytes_b_a",
        "tcp_established",
        "tcp_closed",
        "udp_created",
        "app_id",
        "port_a",
        "port_b",
        "protocol",
        "flow_latency",
        "rule_latency",
    ];
    assert_eq!(expected.len(), 23, "the ground registers 23 fields (cc :124-:165)");
    // field_names is per-section (Vec<Vec<String>>); the single "flow_ip"
    // section holds the 23 names.
    assert_eq!(fmt.field_names.len(), 1, "one section (cc :123)");
    assert_eq!(
        fmt.field_names[0],
        expected.iter().map(|s| s.to_string()).collect::<Vec<String>>(),
        "registration order/name drifted"
    );

    // The 15 PegCount seats (cc :126-:157) are registered as Pc views over
    // the leaked Cell owners (deviation (b)); the 8 char[] seats (cc :123-:124,
    // :158-:163) as S snapshots (deviation (c)).
    use snort3::network_inspectors::perf_monitor::perf_formatter::FormatterValue;
    let all_values: Vec<&FormatterValue> = fmt.values.iter().flatten().collect();
    let pc_count = all_values
        .iter()
        .filter(|v| matches!(v, FormatterValue::Pc(_)))
        .count();
    let s_count = all_values
        .iter()
        .filter(|v| matches!(v, FormatterValue::S(_)))
        .count();
    assert_eq!(pc_count, 15, "15 PegCount fields (cc :126-:157)");
    assert_eq!(s_count, 8, "8 char[] fields (cc :123-:124, :158-:163)");
    assert_eq!(all_values.len(), 23);

    // cc :166 finalize_fields() — the landed face is a no-op ({})
    // (perf_formatter.rs :199-:201); it must not have consumed anything.
    assert_eq!(fmt.section_names.len(), 1);
    assert_eq!(fmt.field_names[0].len(), 23);
}

// ============================================================================
// (5) bridge — FlowIpFormatterIo::collect_keys (deviation (i))
// ============================================================================

#[test]
fn bridge_collects_mock_keys() {
    let (mut fmt, _t) = make_tracker();
    // Expected keys computed BEFORE the bridge takes the mutable borrow —
    // cloned so the closure does not capture `fmt`.
    let secs: Vec<String> = fmt.section_names.clone();
    let fields: Vec<Vec<String>> = fmt.field_names.clone();
    let expected: Vec<String> = secs
        .iter()
        .enumerate()
        .flat_map(|(s, sec)| {
            fields[s]
                .iter()
                .map(move |f| format!("{sec}.{f}"))
        })
        .collect();
    let mut bridge =
        snort3::network_inspectors::perf_monitor::flow_ip_tracker::FlowIpFormatterIo::new(&mut fmt);
    // init_output collects the keys (the write face is collect_keys-only —
    // deviation (d))
    bridge.init_output(None);
    assert_eq!(bridge.keys, expected, "bridge keys drifted");
    assert_eq!(bridge.keys.len(), 23);
    assert_eq!(bridge.keys[0], "flow_ip.ip_a");
    assert_eq!(bridge.keys[1], "flow_ip.ip_b");
    assert_eq!(bridge.keys[22], "flow_ip.rule_latency");
    // The bridge's PerfFormatterIo face delegates (deviation (i) precedent:
    // flow_tracker.rs :474-:518 FlowFormatterIo)
    assert!(bridge.allow_append());
    assert_eq!(bridge.get_extension(), "");
    assert_eq!(
        bridge.get_tracker_name(),
        snort3::network_inspectors::perf_monitor::flow_ip_tracker::TRACKER_NAME
    );
}

// ============================================================================
// find_stats ground vectors (cc :51-:100)
// ============================================================================

fn ip4(a: u8, b: u8, c: u8, d: u8) -> snort3::sfip::sf_ip::SfIp {
    let mut s = snort3::sfip::sf_ip::SfIp::new();
    s.set_raw(&[a, b, c, d], 2); // 2 = AF_INET (sf_returns.rs :29)
    s
}

#[test]
fn find_stats_miss_seeds_default_value() {
    // cc :89-:98 the MISS leg: insert, then zero-fill from
    // `static constexpr FlowStateValue fsv_empty_value` (cc :95-:96).
    let (_fmt, mut t) = make_tracker();
    let src = ip4(10, 0, 0, 1);
    let dst = ip4(10, 0, 0, 2);
    let res = t.find_stats(&src, &dst, "APPID_NONE", 100, 200, 6, 7, 9);
    assert!(res.is_some(), "fresh insert must succeed (cc :92)");
    let (idx, swapped) = res.unwrap();
    assert!(!swapped, "10.0.0.1 less_than 10.0.0.2 -> unswapped (cc :57)");
    let v = t.value(idx).expect("arena seat");
    // h :54-:65 the default value: appid_name "APPID_NONE", everything 0.
    // NOTE cc :74-:75 only refreshes appid_name on the HIT leg; the miss leg
    // keeps fsv_empty_value's "APPID_NONE" — the port's default seeds it too.
    assert_eq!(v.appid_name, "APPID_NONE");
    assert_eq!(v.port_a, 0);
    assert_eq!(v.port_b, 0);
    assert_eq!(v.protocol, 0);
    assert_eq!(v.total_packets, 0);
    assert_eq!(v.total_bytes, 0);
    assert_eq!(v.total_flow_latency, 0);
    assert_eq!(v.total_rule_latency, 0);
    assert!(
        v.state_changes.iter().all(|c| *c == 0),
        "state_changes zero (h :64)"
    );
    assert!(
        v.traffic_stats
            .iter()
            .all(|ts| ts.packets_a_to_b == 0 && ts.bytes_a_to_b == 0),
        "traffic_stats zero (h :47-:50)"
    );
}

#[test]
fn find_stats_hit_refreshes_fields() {
    // cc :70-:88 the HIT leg: appid_name (strncpy, cc :74-:75), ports
    // (cc :76-:85), protocol + both latencies (cc :86-:88).
    let (_fmt, mut t) = make_tracker();
    let src = ip4(10, 0, 0, 1);
    let dst = ip4(10, 0, 0, 2);
    let (idx, _) = t
        .find_stats(&src, &dst, "APPID_NONE", 100, 200, 6, 7, 9)
        .expect("insert");
    // second call — same pair, different app_name/ports/latencies
    let (idx2, swapped2) = t
        .find_stats(&src, &dst, "HTTP", 111, 222, 17, 30, 40)
        .expect("hit");
    assert_eq!(idx, idx2, "same key -> same arena seat");
    assert!(!swapped2);
    let v = t.value(idx).expect("arena seat");
    assert_eq!(v.appid_name, "HTTP", "cc :74-:75");
    assert_eq!(v.port_a, 111, "cc :83");
    assert_eq!(v.port_b, 222, "cc :84");
    assert_eq!(v.protocol, 17, "cc :86");
    assert_eq!(v.total_flow_latency, 30, "cc :87");
    assert_eq!(v.total_rule_latency, 40, "cc :88");
}

#[test]
fn find_stats_orders_pair_by_less_than() {
    // cc :57-:68: less_than(src, dst) -> unswapped; else swapped.
    let (_fmt, mut t) = make_tracker();
    let lo = ip4(192, 168, 1, 1);
    let hi = ip4(10, 0, 0, 1);
    // hi less_than lo? 10.0.0.1 < 192.168.1.1 -> yes, so (hi, lo) is unswapped
    let (_, swapped_a) = t.find_stats(&hi, &lo, "A", 1, 2, 6, 0, 0).expect("insert");
    assert!(!swapped_a, "less_than(hi, lo) -> unswapped (cc :57)");
    // (lo, hi): less_than(lo, hi) is false -> swapped (cc :65)
    let (_, swapped_b) = t.find_stats(&lo, &hi, "B", 3, 4, 6, 0, 0).expect("insert");
    assert!(swapped_b, "greater -> swapped (cc :65)");
    // The swapped pair must map onto the SAME XHash key as the unswapped one
    // (key.ipA = min, key.ipB = max — cc :59-:67): find_stats on (lo, hi)
    // again must hit the seat the swapped call created.
    let (idx_b2, swapped_b2) = t.find_stats(&lo, &hi, "B", 3, 4, 6, 0, 0).expect("hit");
    assert!(swapped_b2);
    assert_eq!(
        t.value(idx_b2).unwrap().appid_name,
        "B",
        "swapped re-lookup hits the same seat"
    );
}

// ============================================================================
// update ground vectors (cc :183-:249)
// ============================================================================

struct NullIo;
impl snort3::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo for NullIo {
    fn init_output(&mut self, _out: Option<&mut std::fs::File>) {}
    fn write(&mut self, _out: Option<&mut std::fs::File>, _now: i64) {}
    fn allow_append(&self) -> bool {
        true
    }
    fn get_extension(&self) -> &str {
        ""
    }
    fn get_tracker_name(&self) -> &str {
        ""
    }
}

fn make_packet_tcp(src: [u8; 4], dst: [u8; 4], sp: u16, dp: u16) -> snort3::protocols::packet::Packet {
    let mut p = snort3::protocols::packet::Packet::new(Vec::new(), 0);
    let s = ip4(src[0], src[1], src[2], src[3]);
    let d = ip4(dst[0], dst[1], dst[2], dst[3]);
    p.ptrs.ip_api.set_addresses(&s, &d);
    p.ptrs.ip_api.type_ = snort3::protocols::ip_api::IpApiType::Ipv4;
    p.ptrs.tcph = Box::into_raw(Box::new(snort3::protocols::tcp::TCPHdr {
        th_sport: sp.to_be(),
        th_dport: dp.to_be(),
        th_seq: 0,
        th_ack: 0,
        th_offx2: 0,
        th_flags: 0,
        th_win: 0,
        th_sum: 0,
        th_urp: 0,
    }));
    p
}

fn make_packet_udp(src: [u8; 4], dst: [u8; 4], sp: u16, dp: u16) -> snort3::protocols::packet::Packet {
    let mut p = snort3::protocols::packet::Packet::new(Vec::new(), 0);
    let s = ip4(src[0], src[1], src[2], src[3]);
    let d = ip4(dst[0], dst[1], dst[2], dst[3]);
    p.ptrs.ip_api.set_addresses(&s, &d);
    p.ptrs.ip_api.type_ = snort3::protocols::ip_api::IpApiType::Ipv4;
    p.ptrs.udph = Box::into_raw(Box::new(snort3::protocols::udp::UDPHdr {
        uh_sport: sp.to_be(),
        uh_dport: dp.to_be(),
        uh_len: 0,
        uh_chk: 0,
    }));
    p
}

#[test]
fn update_accumulates_tcp_a_to_b() {
    // cc :232-:240 the unswapped TCP accumulate leg.
    let (_fmt, mut t) = make_tracker();
    let mut p = make_packet_tcp([10, 0, 0, 1], [10, 0, 0, 2], 111, 222);
    p.len = 100;
    t.update(&mut p, false);
    // find the seat: same pair via find_stats
    let (idx, _) = t
        .find_stats(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2), "X", 0, 0, 0, 0, 0)
        .expect("hit");
    let v = t.value(idx).expect("arena seat");
    let ts = &v.traffic_stats[snort3::network_inspectors::perf_monitor::flow_ip_tracker::FlowType::Tcp as usize];
    assert_eq!(ts.packets_a_to_b, 1, "cc :237");
    assert_eq!(ts.bytes_a_to_b, 100, "cc :238 (len widened, deviation (k))");
    assert_eq!(ts.packets_b_to_a, 0);
    assert_eq!(ts.bytes_b_to_a, 0);
    assert_eq!(v.total_packets, 1, "cc :246");
    assert_eq!(v.total_bytes, 100, "cc :247");
    // protocol stays 0 — the flow_ip_all leg (cc :198) was skipped
    assert_eq!(v.protocol, 0);
}

#[test]
fn update_accumulates_udp_b_to_a_when_swapped() {
    // cc :241-:245 the swapped accumulate leg (UDP type).
    let (_fmt, mut t) = make_tracker();
    // (hi, lo) pair -> swapped (cc :65-:67)
    let mut p = make_packet_udp([192, 168, 1, 1], [10, 0, 0, 1], 111, 222);
    p.len = 55;
    t.update(&mut p, false);
    let (idx, swapped) = t
        .find_stats(&ip4(192, 168, 1, 1), &ip4(10, 0, 0, 1), "X", 0, 0, 0, 0, 0)
        .expect("hit");
    assert!(swapped, "pair is swapped (cc :65)");
    let v = t.value(idx).expect("arena seat");
    let ts = &v.traffic_stats[snort3::network_inspectors::perf_monitor::flow_ip_tracker::FlowType::Udp as usize];
    assert_eq!(ts.packets_b_to_a, 1, "cc :243 (swapped -> b_to_a)");
    assert_eq!(ts.bytes_b_to_a, 55, "cc :244");
    assert_eq!(ts.packets_a_to_b, 0);
    assert_eq!(ts.bytes_a_to_b, 0);
    assert_eq!(v.total_packets, 1, "cc :246");
    assert_eq!(v.total_bytes, 55, "cc :247");
}

#[test]
fn update_gate_drops_non_ip_and_rebuilt() {
    // cc :185 the gate: `p->has_ip() && !p->is_rebuilt()`.
    let (_fmt, mut t) = make_tracker();
    // no ip_api type set -> has_ip() false -> dropped, no seat created
    let mut p = snort3::protocols::packet::Packet::new(Vec::new(), 0);
    p.ptrs.ip_api.type_ = snort3::protocols::ip_api::IpApiType::None;
    t.update(&mut p, false);
    assert_eq!(t.value_count(), 0, "cc :185 gate drops non-IP packets");
    // rebuilt flag -> dropped
    let mut p2 = make_packet_tcp([10, 0, 0, 1], [10, 0, 0, 2], 1, 2);
    p2.packet_flags |= snort3::protocols::packet::PKT_REBUILT_STREAM;
    t.update(&mut p2, false);
    assert_eq!(t.value_count(), 0, "cc :185 gate drops rebuilt packets");
}

// ============================================================================
// update_state ground vectors (cc :282-:296)
// ============================================================================

#[test]
fn update_state_increments_and_returns_zero() {
    // cc :288-:295: find_stats, then value->state_changes[state]++, return 0.
    let (_fmt, mut t) = make_tracker();
    let src = ip4(10, 0, 0, 1);
    let dst = ip4(10, 0, 0, 2);
    let rc = t.update_state(&src, &dst, FlowState::TcpEstablished, "HTTP", 1, 2, 6, 0, 0);
    assert_eq!(rc, 0, "cc :295");
    let (idx, _) = t.find_stats(&src, &dst, "HTTP", 1, 2, 6, 0, 0).expect("hit");
    let v = t.value(idx).expect("arena seat");
    assert_eq!(
        v.state_changes[FlowState::TcpEstablished as usize], 1,
        "cc :293"
    );
    // second call increments again
    let rc2 = t.update_state(&src, &dst, FlowState::TcpEstablished, "HTTP", 1, 2, 6, 0, 0);
    assert_eq!(rc2, 0);
    let v2 = t.value(idx).expect("arena seat");
    assert_eq!(v2.state_changes[FlowState::TcpEstablished as usize], 2);
    // other seats untouched
    assert_eq!(v2.state_changes[FlowState::TcpClosed as usize], 0);
    assert_eq!(v2.state_changes[FlowState::UdpCreated as usize], 0);
}

#[test]
fn flow_state_enum_faces() {
    // h :29-:35 the enum values
    assert_eq!(FlowState::TcpEstablished as u32, 0);
    assert_eq!(FlowState::TcpClosed as u32, 1);
    assert_eq!(FlowState::UdpCreated as u32, 2);
    assert_eq!(FlowState::Max as u32, 3);
    assert_eq!(FlowState::TcpEstablished.index(), Some(0));
    assert_eq!(FlowState::Max.index(), None, "Max has no seat (cc :293 bound check)");
    // h :37-:43
    assert_eq!(FlowType::Tcp as u32, 0);
    assert_eq!(FlowType::Udp as u32, 1);
    assert_eq!(FlowType::Other as u32, 2);
    assert_eq!(FlowType::Max as u32, 3);
    assert_eq!(FlowType::Tcp.index(), Some(0));
}

// ============================================================================
// process ground vectors (cc :252-:281) — the formatted seat read-back
// ============================================================================

#[test]
fn process_formats_and_walks() {
    // cc :254-:278: walk the hash, format each seat, write, then reset
    // unless PERF_SUMMARY (cc :279-:280).
    let (_fmt, mut t) = make_tracker();
    let mut p = make_packet_tcp([10, 0, 0, 1], [10, 0, 0, 2], 111, 222);
    p.len = 60;
    t.update(&mut p, false);
    // prime the formatted seats through update_state (hits find_stats)
    let _ = t.update_state(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2), FlowState::TcpEstablished, "HTTP", 111, 222, 6, 0, 0);

    let mut log = snort3::log::messages::LogEngine::default();
    let mut null_io = NullIo;
    let mut nofile: Option<std::fs::File> = None;
    t.process(&mut log, &mut null_io, &mut nofile);

    // cc :258-:259 the ntop legs
    let f = t.formatted();
    assert_eq!(f.ip_a, "10.0.0.1", "cc :258 key.ipA.ntop");
    assert_eq!(f.ip_b, "10.0.0.2", "cc :259 key.ipB.ntop");
    // cc :261-:266 the appid leg: "HTTP" was set by update_state
    assert_eq!(f.appid_name, "HTTP", "cc :261-:263");
    // cc :268-:271 the four snprintf legs
    assert_eq!(f.port_a, "111", "cc :268");
    assert_eq!(f.port_b, "222", "cc :269");
    assert_eq!(f.protocol, "6", "cc :270");
    assert_eq!(f.flow_latency, "0", "cc :271");
    assert_eq!(f.rule_latency, "0", "cc :271");
    // cc :273 the stats snapshot (write_stats copies the walked seat into the
    // `stats` seat BEFORE the post-walk reset clears the arena)
    let sv = t.stats_value();
    assert_eq!(sv.total_packets, 1, "cc :273 memcpy(&stats, cur_stats)");
    assert_eq!(sv.total_bytes, 60);
    assert_eq!(
        sv.state_changes[FlowState::TcpEstablished as usize], 1,
        "cc :273 copies state_changes too"
    );
    // cc :279-:280 the post-walk reset (perf_flags = 0 -> reset): the arena
    // and hash are cleared, but the formatted String seats survive (reset only
    // does ip_map->clear_hash() + values.clear(), cc :181 + deviation (d)).
    assert_eq!(t.value_count(), 0, "cc :280 reset() clears the arena");
    assert_eq!(t.ip_map().get_num_nodes(), 0, "cc :181 clear_hash()");
}

#[test]
fn process_resets_unless_perf_summary() {
    // cc :279-:280 `if (!(perf_flags & PERF_SUMMARY)) reset();`
    let mut fmt = snort3::network_inspectors::perf_monitor::perf_formatter::PerfFormatter::new(
        snort3::network_inspectors::perf_monitor::flow_ip_tracker::TRACKER_NAME,
    );
    let perf_summary = snort3::network_inspectors::perf_monitor::perf_module::PERF_SUMMARY;
    let mut t = snort3::network_inspectors::perf_monitor::flow_ip_tracker::FlowIpTracker::new(
        &mut fmt, perf_summary, 0,
    );
    let mut p = make_packet_tcp([10, 0, 0, 1], [10, 0, 0, 2], 1, 2);
    p.len = 10;
    t.update(&mut p, false);
    let mut log = snort3::log::messages::LogEngine::default();
    let mut null_io = NullIo;
    let mut nofile: Option<std::fs::File> = None;
    t.process(&mut log, &mut null_io, &mut nofile);
    // PERF_SUMMARY set -> NO reset -> the seat survives
    assert_eq!(t.value_count(), 1, "cc :279 PERF_SUMMARY skips reset");
    let (idx, _) = t
        .find_stats(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2), "X", 0, 0, 0, 0, 0)
        .expect("hit");
    assert_eq!(t.value(idx).unwrap().total_packets, 1);
}

// ============================================================================
// initialize / reset faces (cc :102-:119, cc :180-:181)
// ============================================================================

#[test]
fn initialize_sets_memcap_and_reports_pruning() {
    // cc :102-:119: first call builds the map (already done by the ctor);
    // later calls return need_pruning = (new_memcap < memcap) and set_memcap.
    let (_fmt, mut t) = make_tracker();
    // ctor built the map with memcap 0; initialize(1024) -> need_pruning false
    assert!(!t.initialize(1024), "cc :111-:114: 1024 < 0 is false");
    assert_eq!(t.ip_map().get_memcap(), 1024, "cc :113 set_memcap");
    // initialize(512) -> 512 < 1024 -> need_pruning true
    assert!(t.initialize(512), "cc :111: new_memcap < memcap");
    assert_eq!(t.ip_map().get_memcap(), 512);
    // initialize(512) again -> not smaller -> false
    assert!(!t.initialize(512));
}

#[test]
fn reset_clears_the_map() {
    // cc :180-:181 `ip_map->clear_hash()`
    let (_fmt, mut t) = make_tracker();
    let mut p = make_packet_tcp([10, 0, 0, 1], [10, 0, 0, 2], 1, 2);
    p.len = 10;
    t.update(&mut p, false);
    assert_eq!(t.value_count(), 1);
    t.reset();
    assert_eq!(t.value_count(), 0, "cc :181 clear_hash()");
    assert_eq!(t.ip_map().get_num_nodes(), 0);
}

// ============================================================================
// key serialisation round-trip (deviation (e))
// ============================================================================

#[test]
fn key_serialisation_round_trip() {
    use snort3::network_inspectors::perf_monitor::flow_ip_tracker::FlowStateKey;
    let a = ip4(10, 0, 0, 1);
    let b = ip4(192, 168, 1, 1);
    let k = FlowStateKey::new(&a, &b);
    let bytes = k.to_key_bytes();
    assert_eq!(bytes.len(), 36, "sizeof(FlowStateKey) = 2 * 18 (sf_ip.h :115-:127)");
    // set_raw writes v4-mapped: ip8[0..12] = ::ffff prefix, ip8[12..16] = the
    // four octets (sf_ip.rs :601-:616), then family i16 LE.
    assert_eq!(&bytes[12..16], &[10, 0, 0, 1], "ipA.ip8[12..16] (v4-mapped)");
    assert_eq!(i16::from_le_bytes([bytes[16], bytes[17]]), 2, "AF_INET");
    assert_eq!(&bytes[30..34], &[192, 168, 1, 1], "ipB.ip8[12..16]");
    let k2 = FlowStateKey::from_key_bytes(&bytes).expect("round-trip");
    assert_eq!(k2.ip_a, a);
    assert_eq!(k2.ip_b, b);
    // wrong length -> None
    assert!(FlowStateKey::from_key_bytes(&bytes[..35]).is_none());
    assert!(FlowStateKey::from_key_bytes(&[]).is_none());
}

#[test]
fn key_ordering_matches_ground_less_than() {
    // cc :57 `src_addr->less_than(*dst_addr)` — sf_ip.h :158-:173 /
    // sf_ip.rs :450-:455: false when either side is unset, else compare.
    let unset = snort3::sfip::sf_ip::SfIp::new();
    let a = ip4(10, 0, 0, 1);
    let b = ip4(10, 0, 0, 2);
    assert!(!unset.less_than(&a), "unset -> false (sf_ip.rs :450-:455)");
    assert!(!a.less_than(&unset));
    assert!(a.less_than(&b), "10.0.0.1 < 10.0.0.2");
    assert!(!b.less_than(&a));
    assert!(!a.less_than(&a), "equal -> false");
}

// ============================================================================
// FlowStateValue / TrafficStats default faces (h :45-:65)
// ============================================================================

#[test]
fn flow_state_value_defaults() {
    use snort3::network_inspectors::perf_monitor::flow_ip_tracker::FlowStateValue;
    let v = FlowStateValue::default();
    assert_eq!(v.appid_name, "APPID_NONE", "h :54 = \"APPID_NONE\"");
    assert_eq!(v.port_a, 0);
    assert_eq!(v.port_b, 0);
    assert_eq!(v.protocol, 0);
    assert_eq!(v.total_packets, 0);
    assert_eq!(v.total_bytes, 0);
    assert_eq!(v.total_flow_latency, 0);
    assert_eq!(v.total_rule_latency, 0);
    assert_eq!(v.traffic_stats.len(), 3, "h :60 traffic_stats[SFS_TYPE_MAX]");
    assert_eq!(v.state_changes.len(), 3, "h :64 state_changes[SFS_STATE_MAX]");
    assert!(v.traffic_stats.iter().all(|ts| {
        ts.packets_a_to_b == 0 && ts.bytes_a_to_b == 0 && ts.packets_b_to_a == 0 && ts.bytes_b_to_a == 0
    }));
    assert!(v.state_changes.iter().all(|c| *c == 0));
}

// ============================================================================
// the tracker's live read-back faces (deviation (b) law: never deref a
// registered view after a write; read back through the sound accessors)
// ============================================================================

#[test]
fn accessors_read_back_live_cells() {
    // The Cell owners (deviation (b)) are written ONLY by process()'s
    // write_stats leg (cc :273) — reset() clears the arena/hash but not the
    // leaked Cells. So: update -> process -> read back through the accessors.
    let (_fmt, mut t) = make_tracker();
    let mut p = make_packet_tcp([10, 0, 0, 1], [10, 0, 0, 2], 111, 222);
    p.len = 60;
    t.update(&mut p, false);
    let _ = t.update_state(
        &ip4(10, 0, 0, 1),
        &ip4(10, 0, 0, 2),
        FlowState::UdpCreated,
        "X",
        0,
        0,
        0,
        0,
        0,
    );
    let mut log = snort3::log::messages::LogEngine::default();
    let mut null_io = NullIo;
    let mut nofile: Option<std::fs::File> = None;
    t.process(&mut log, &mut null_io, &mut nofile);

    // traffic accessor over the leaked Cell owners (deviation (b))
    let ts = t.traffic(FlowType::Tcp).expect("tcp seat");
    assert_eq!(ts[0], 1, "packets_a_to_b (cc :237)");
    assert_eq!(ts[1], 60, "bytes_a_to_b (cc :238)");
    assert_eq!(ts[2], 0);
    assert_eq!(ts[3], 0);
    assert_eq!(t.traffic_packets_a_to_b(FlowType::Tcp), Some(1));
    assert_eq!(t.traffic_bytes_a_to_b(FlowType::Tcp), Some(60));
    assert_eq!(t.traffic_packets_b_to_a(FlowType::Tcp), Some(0));
    assert_eq!(t.traffic_bytes_b_to_a(FlowType::Tcp), Some(0));
    let ts2 = t.traffic(FlowType::Udp).expect("udp seat");
    assert_eq!(ts2[0], 0, "udp slot untouched");
    assert_eq!(t.traffic(FlowType::Other).expect("other seat")[0], 0);
    assert_eq!(t.total_packets(), 1, "h :62 seat");
    assert_eq!(t.total_bytes(), 60, "h :63 seat");
    // state_change accessor (cc :151-:157)
    assert_eq!(t.state_change(FlowState::UdpCreated), Some(1), "cc :293");
    assert_eq!(t.state_change(FlowState::TcpEstablished), Some(0));
    assert_eq!(t.state_change(FlowState::TcpClosed), Some(0));
    // perf_flags accessor (deviation (a))
    assert_eq!(t.perf_flags(), 0);
}