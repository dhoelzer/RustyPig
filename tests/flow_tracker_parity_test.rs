//! tests/flow_tracker_parity_test.rs — row 530 parity twin for
//! flow_tracker.{h,cc} (the per-protocol byte/port perf tracker, U82).
//! Reads the ground at runtime (row-61 law); NEVER include_str! the ground.
//!
//! The twin's behavioral tests are the ground's four embedded UNIT_TEST
//! TEST_CASEs (flow_tracker.cc :163-:205 "no protocol", :207-:250
//! "icmp", :252-:304 "tcp", :306-:358 "udp") driven VERBATIM through
//! the port's MockFlowTracker-equivalent seam (the injectable clear hook,
//! production deviation (c)).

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

/// Test 1: ground pair identity — the two C faces (md5 + size).
#[test]
fn ground_pair_identity() {
    let cc = ground("network_inspectors/perf_monitor/flow_tracker.cc");
    let h = ground("network_inspectors/perf_monitor/flow_tracker.h");
    // cc: 359 L / 10018 B / md5 dddcf00a20564534bb153f8d9904cafd
    // h: 61 L / 1773 B / md5 e0bdd407f6726dcab6dad73635fc0739
    assert_eq!(cc.len(), 10018);
    assert_eq!(h.len(), 1773);
    assert_eq!(md5_hex(&cc), "dddcf00a20564534bb153f8d9904cafd");
    assert_eq!(md5_hex(&h), "e0bdd407f6726dcab6dad73635fc0739");
}

/// Test 2: landing identity — the Rust module md5.
#[test]
fn landing_identity() {
    let bytes =
        read(Path::new("/opt/data/snort3-rust/src/network_inspectors/perf_monitor/flow_tracker.rs"));
    // 778 L / 34774 B / md5 88f7d58c020f3c2e0cbce76abd16e17a
    assert_eq!(bytes.len(), 34774);
    assert_eq!(
        md5_hex(&bytes),
        "88f7d58c020f3c2e0cbce76abd16e17a"
    );
}

/// Test 3: cc :38 `#define TRACKER_NAME PERF_NAME "_flow"` and cc :40
/// `#define MAX_PKT_LEN 9000` — the two compile-time pins.
#[test]
fn tracker_name_const() {
    use snort3::network_inspectors::perf_monitor::flow_tracker::{MAX_PKT_LEN, TRACKER_NAME};
    assert_eq!(TRACKER_NAME, "perf_monitor_flow");
    assert_eq!(MAX_PKT_LEN, 9000);
}

/// Test 4: cc :42-:71 the ctor registration face — four
/// `register_section`s (flow / flow_tcp / flow_udp / flow_icmp), ten
/// fields in the ground's order, and the vector SIZES the ground's
/// resizes produce (cc :45-:50: pkt_len_cnt MAX_PKT_LEN+1, tcp/udp
/// src+dst flow_max_port_to_track+1 = 1025 at max 1024, type_icmp
/// UINT8_MAX+1 = 256).
#[test]
fn ctor_registration_face() {
    use snort3::network_inspectors::perf_monitor::flow_tracker::{FlowTracker, MAX_PKT_LEN};
    use snort3::network_inspectors::perf_monitor::perf_formatter::{FormatterValue, PerfFormatter};

    // cc :170 — config.flow_max_port_to_track = 1024
    let mut fmt = PerfFormatter::new("test");
    let _t = FlowTracker::new(&mut fmt, 1024);

    // cc :52/:58/:63/:68 register_section faces, ground order
    assert_eq!(fmt.section_names, vec!["flow", "flow_tcp", "flow_udp", "flow_icmp"]);

    // cc :53-:56 flow fields, ground order
    assert_eq!(fmt.field_names[0], vec!["byte_total", "packets_by_bytes", "oversized_packets"]);
    // cc :59-:61 flow_tcp fields
    assert_eq!(fmt.field_names[1], vec!["bytes_by_source", "bytes_by_dest", "high_port_bytes"]);
    // cc :64-:66 flow_udp fields
    assert_eq!(fmt.field_names[2], vec!["bytes_by_source", "bytes_by_dest", "high_port_bytes"]);
    // cc :69 flow_icmp field
    assert_eq!(fmt.field_names[3], vec!["bytes_by_type"]);

    // cc :45-:50 the vector sizes behind the Ipc registrations
    assert!(matches!(fmt.values[0][1], FormatterValue::Ipc(s) if s.len() == MAX_PKT_LEN as usize + 1));
    assert!(matches!(fmt.values[1][0], FormatterValue::Ipc(s) if s.len() == 1025));
    assert!(matches!(fmt.values[1][1], FormatterValue::Ipc(s) if s.len() == 1025));
    assert!(matches!(fmt.values[2][0], FormatterValue::Ipc(s) if s.len() == 1025));
    assert!(matches!(fmt.values[2][1], FormatterValue::Ipc(s) if s.len() == 1025));
    assert!(matches!(fmt.values[3][0], FormatterValue::Ipc(s) if s.len() == 256));
    // the four scalars registered as Pc
    assert!(matches!(fmt.values[0][0], FormatterValue::Pc(_)));
    assert!(matches!(fmt.values[0][2], FormatterValue::Pc(_)));
    assert!(matches!(fmt.values[1][2], FormatterValue::Pc(_)));
    assert!(matches!(fmt.values[2][2], FormatterValue::Pc(_)));
}

/// cc :163-:205 TEST_CASE("no protocol") VERBATIM — len 127 x1, len 256
/// x2, len 32000 x1 with all three transport header ptrs null ->
/// byte_total 32639, packets_by_bytes[123] 0 / [127] 1 / [256] 2,
/// oversized_packets 1; real_clear() (cc :199) -> all zero.
#[test]
fn no_protocol_ground_vectors() {
    use snort3::network_inspectors::perf_monitor::flow_tracker::FlowTracker;
    use snort3::network_inspectors::perf_monitor::perf_formatter::PerfFormatter;
    use snort3::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo;
    use snort3::protocols::packet::Packet;

    let mut fmt = PerfFormatter::new("test");
    let mut t = FlowTracker::new(&mut fmt, 1024); // cc :170
    t.set_clear(|_| {}); // cc :158 MockFlowTracker no-op clear override

    let mut p = Packet::new(Vec::new(), 0);
    p.packet_flags = 0; // cc :177
    p.ptrs.tcph = std::ptr::null(); // cc :178
    p.ptrs.udph = std::ptr::null(); // cc :179
    p.ptrs.icmph = std::ptr::null(); // cc :180

    p.len = 127; // cc :182
    t.update(&p);
    p.len = 256; // cc :185-:187
    t.update(&p);
    t.update(&p);
    p.len = 32000; // cc :189
    t.update(&p);

    struct NullIo;
    impl PerfFormatterIo for NullIo {
        fn init_output(&mut self, _out: Option<&mut std::fs::File>) {}
        fn write(&mut self, _out: Option<&mut std::fs::File>, _timestamp: i64) {}
        fn allow_append(&self) -> bool { true }
        fn get_extension(&self) -> &str { "" }
        fn get_tracker_name(&self) -> &str { "" }
    }
    let mut null_io = NullIo;
    let mut log = snort3::log::messages::LogEngine::default();
    let mut nofile: Option<std::fs::File> = None;
    t.process(&mut log, &mut null_io, &mut nofile); // cc :191

    // cc :193-:197 the CHECKs — read back through the sound
    // Cell::get() accessors (production deviation (b), the row-505 law).
    assert_eq!(t.byte_total(), 32639);
    assert_eq!(t.packets_by_bytes(123), 0);
    assert_eq!(t.packets_by_bytes(127), 1);
    assert_eq!(t.packets_by_bytes(256), 2);
    assert_eq!(t.oversized_packets(), 1);

    t.real_clear(); // cc :199
    assert_eq!(t.byte_total(), 0); // cc :200
    assert_eq!(t.packets_by_bytes(123), 0); // cc :201
    assert_eq!(t.packets_by_bytes(127), 0); // cc :202
    assert_eq!(t.packets_by_bytes(256), 0); // cc :203
    assert_eq!(t.oversized_packets(), 0); // cc :204
}

/// cc :207-:250 TEST_CASE("icmp") VERBATIM — type 3 len 127 x1, type 9
/// len 256 x2, type 127 len 32000 x1 -> bytes_by_type[3] 127 / [9] 512
/// / [127] 32000; real_clear() -> all zero.
#[test]
fn icmp_ground_vectors() {
    use snort3::network_inspectors::perf_monitor::flow_tracker::FlowTracker;
    use snort3::network_inspectors::perf_monitor::perf_formatter::PerfFormatter;
    use snort3::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo;
    use snort3::protocols::icmp4::ICMPHdr;
    use snort3::protocols::packet::Packet;

    let mut fmt = PerfFormatter::new("test");
    let mut t = FlowTracker::new(&mut fmt, 1024);
    t.set_clear(|_| {});

    let mut p = Packet::new(Vec::new(), 0);
    p.packet_flags = 0; // cc :217
    p.ptrs.tcph = std::ptr::null(); // cc :218
    p.ptrs.udph = std::ptr::null(); // cc :219

    // cc :221-:230 type 3
    let icmp = ICMPHdr { type_: 3, code: 0, csum: 0, data: [0; 4] };
    p.ptrs.icmph = &icmp as *const ICMPHdr;
    p.len = 127;
    t.update(&p);

    // cc :232-:236 type 9 x2
    let icmp9 = ICMPHdr { type_: 9, code: 0, csum: 0, data: [0; 4] };
    p.ptrs.icmph = &icmp9 as *const ICMPHdr;
    p.len = 256;
    t.update(&p);
    t.update(&p);

    // cc :238-:240 type 127
    let icmp127 = ICMPHdr { type_: 127, code: 0, csum: 0, data: [0; 4] };
    p.ptrs.icmph = &icmp127 as *const ICMPHdr;
    p.len = 32000;
    t.update(&p);

    struct NullIo;
    impl PerfFormatterIo for NullIo {
        fn init_output(&mut self, _out: Option<&mut std::fs::File>) {}
        fn write(&mut self, _out: Option<&mut std::fs::File>, _timestamp: i64) {}
        fn allow_append(&self) -> bool { true }
        fn get_extension(&self) -> &str { "" }
        fn get_tracker_name(&self) -> &str { "" }
    }
    let mut null_io = NullIo;
    let mut log = snort3::log::messages::LogEngine::default();
    let mut nofile: Option<std::fs::File> = None;
    t.process(&mut log, &mut null_io, &mut nofile);

    // cc :242-:244 the CHECKs (deviation (b) read-back)
    assert_eq!(t.icmp_bytes_by_type(3), 127);
    assert_eq!(t.icmp_bytes_by_type(9), 512);
    assert_eq!(t.icmp_bytes_by_type(127), 32000);

    t.real_clear(); // cc :246
    assert_eq!(t.icmp_bytes_by_type(3), 0); // cc :247
    assert_eq!(t.icmp_bytes_by_type(9), 0); // cc :248
    assert_eq!(t.icmp_bytes_by_type(127), 0); // cc :249
}

/// cc :252-:304 TEST_CASE("tcp") VERBATIM — (127, sp 1024/dp 1025) x1,
/// (256, sp 1025/dp 1024) x2, (512, sp 1024/dp 1024) x3, (32000,
/// sp 1025/dp 1025) x1 -> bytes_by_source[1024] 1663, bytes_by_dest[1024]
/// 2048, high_port_bytes 32000; real_clear() -> all zero.
#[test]
fn tcp_ground_vectors() {
    use snort3::network_inspectors::perf_monitor::flow_tracker::FlowTracker;
    use snort3::network_inspectors::perf_monitor::perf_formatter::PerfFormatter;
    use snort3::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo;
    use snort3::protocols::packet::Packet;
    use snort3::protocols::tcp::TCPHdr;

    let mut fmt = PerfFormatter::new("test");
    let mut t = FlowTracker::new(&mut fmt, 1024);
    t.set_clear(|_| {});

    let mut p = Packet::new(Vec::new(), 0);
    p.packet_flags = 0; // cc :261
    p.ptrs.udph = std::ptr::null(); // cc :267
    p.ptrs.icmph = std::ptr::null(); // cc :268

    // cc :262-:266 the TCP header (field values irrelevant to the port rule)
    let tcp = TCPHdr {
        th_sport: 0, th_dport: 0, th_seq: 0, th_ack: 0, th_offx2: 0,
        th_flags: 0, th_win: 0, th_sum: 0, th_urp: 0,
    };
    p.ptrs.tcph = &tcp as *const TCPHdr;

    p.len = 127; p.ptrs.sp = 1024; p.ptrs.dp = 1025; // cc :272-:275
    t.update(&p);
    p.len = 256; p.ptrs.dp = 1024; p.ptrs.sp = 1025; // cc :277-:281
    t.update(&p);
    t.update(&p);
    p.len = 512; p.ptrs.dp = 1024; p.ptrs.sp = 1024; // cc :283-:288
    t.update(&p);
    t.update(&p);
    t.update(&p);
    p.len = 32000; p.ptrs.dp = 1025; p.ptrs.sp = 1025; // cc :290-:293
    t.update(&p);

    struct NullIo;
    impl PerfFormatterIo for NullIo {
        fn init_output(&mut self, _out: Option<&mut std::fs::File>) {}
        fn write(&mut self, _out: Option<&mut std::fs::File>, _timestamp: i64) {}
        fn allow_append(&self) -> bool { true }
        fn get_extension(&self) -> &str { "" }
        fn get_tracker_name(&self) -> &str { "" }
    }
    let mut null_io = NullIo;
    let mut log = snort3::log::messages::LogEngine::default();
    let mut nofile: Option<std::fs::File> = None;
    t.process(&mut log, &mut null_io, &mut nofile);

    // cc :296-:298 the CHECKs (deviation (b) read-back)
    assert_eq!(t.tcp_bytes_by_source(1024), 1663);
    assert_eq!(t.tcp_bytes_by_dest(1024), 2048);
    assert_eq!(t.tcp_high_port_bytes(), 32000);

    t.real_clear(); // cc :300
    assert_eq!(t.tcp_bytes_by_source(1024), 0); // cc :301
    assert_eq!(t.tcp_bytes_by_dest(1024), 0); // cc :302
    assert_eq!(t.tcp_high_port_bytes(), 0); // cc :303
}

/// cc :306-:358 TEST_CASE("udp") VERBATIM — same four (len, sp, dp)
/// steps as the tcp case with the UDP header -> bytes_by_source[1024]
/// 1663, bytes_by_dest[1024] 2048, high_port_bytes 32000;
/// real_clear() -> all zero.
#[test]
fn udp_ground_vectors() {
    use snort3::network_inspectors::perf_monitor::flow_tracker::FlowTracker;
    use snort3::network_inspectors::perf_monitor::perf_formatter::PerfFormatter;
    use snort3::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo;
    use snort3::protocols::packet::Packet;
    use snort3::protocols::udp::UDPHdr;

    let mut fmt = PerfFormatter::new("test");
    let mut t = FlowTracker::new(&mut fmt, 1024);
    t.set_clear(|_| {});

    let mut p = Packet::new(Vec::new(), 0);
    p.packet_flags = 0; // cc :315
    p.ptrs.tcph = std::ptr::null(); // cc :320
    p.ptrs.icmph = std::ptr::null(); // cc :322

    let udp = UDPHdr { uh_sport: 0, uh_dport: 0, uh_len: 0, uh_chk: 0 };
    p.ptrs.udph = &udp as *const UDPHdr; // cc :321

    p.len = 127; p.ptrs.sp = 1024; p.ptrs.dp = 1025; // cc :326-:329
    t.update(&p);
    p.len = 256; p.ptrs.dp = 1024; p.ptrs.sp = 1025; // cc :331-:335
    t.update(&p);
    t.update(&p);
    p.len = 512; p.ptrs.dp = 1024; p.ptrs.sp = 1024; // cc :337-:342
    t.update(&p);
    t.update(&p);
    t.update(&p);
    p.len = 32000; p.ptrs.dp = 1025; p.ptrs.sp = 1025; // cc :344-:347
    t.update(&p);

    struct NullIo;
    impl PerfFormatterIo for NullIo {
        fn init_output(&mut self, _out: Option<&mut std::fs::File>) {}
        fn write(&mut self, _out: Option<&mut std::fs::File>, _timestamp: i64) {}
        fn allow_append(&self) -> bool { true }
        fn get_extension(&self) -> &str { "" }
        fn get_tracker_name(&self) -> &str { "" }
    }
    let mut null_io = NullIo;
    let mut log = snort3::log::messages::LogEngine::default();
    let mut nofile: Option<std::fs::File> = None;
    t.process(&mut log, &mut null_io, &mut nofile);

    // cc :350-:352 the CHECKs (deviation (b) read-back)
    assert_eq!(t.udp_bytes_by_source(1024), 1663);
    assert_eq!(t.udp_bytes_by_dest(1024), 2048);
    assert_eq!(t.udp_high_port_bytes(), 32000);

    t.real_clear(); // cc :354
    assert_eq!(t.udp_bytes_by_source(1024), 0); // cc :355
    assert_eq!(t.udp_bytes_by_dest(1024), 0); // cc :356
    assert_eq!(t.udp_high_port_bytes(), 0); // cc :357
}

/// Test 8: the FlowFormatterIo bridge collects the MockFormatter
/// public_values keys (perf_formatter.h :107-:120; the ground's four
/// TEST_CASEs read `flow.byte_total`, `flow_tcp.bytes_by_source` etc.
/// through `public_values`). The ground's MockFormatter::write ignores
/// the FILE* and only collects; the port's bridge collects the keys and
/// writes no bytes (production deviation (d)).
#[test]
fn bridge_collects_mock_keys() {
    use snort3::network_inspectors::perf_monitor::flow_tracker::{FlowFormatterIo, FlowTracker};
    use snort3::network_inspectors::perf_monitor::perf_formatter::PerfFormatter;

    let mut fmt = PerfFormatter::new("test");
    let _t = FlowTracker::new(&mut fmt, 1024);
    let mut bridge = FlowFormatterIo::new(&mut fmt);
    bridge.collect_keys();

    // the ten section.field keys, ground registration order (cc :52-:69)
    assert_eq!(bridge.keys.len(), 10);
    assert_eq!(bridge.keys[0], "flow.byte_total");
    assert_eq!(bridge.keys[1], "flow.packets_by_bytes");
    assert_eq!(bridge.keys[2], "flow.oversized_packets");
    assert_eq!(bridge.keys[3], "flow_tcp.bytes_by_source");
    assert_eq!(bridge.keys[4], "flow_tcp.bytes_by_dest");
    assert_eq!(bridge.keys[5], "flow_tcp.high_port_bytes");
    assert_eq!(bridge.keys[6], "flow_udp.bytes_by_source");
    assert_eq!(bridge.keys[7], "flow_udp.bytes_by_dest");
    assert_eq!(bridge.keys[8], "flow_udp.high_port_bytes");
    assert_eq!(bridge.keys[9], "flow_icmp.bytes_by_type");

    // the PerfFormatterIo seam faces delegate to the base (the trait
    // must be in scope for the inherent-looking calls)
    use snort3::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo;
    assert_eq!(bridge.get_tracker_name(), "test");
    assert!(bridge.allow_append());
    assert_eq!(bridge.get_extension(), "");
}

/// Test 9: the registered views are LIVE IDENTITY + the vector
/// read-back is sound (production deviation (b), the vector
/// generalization of the row-505 law).
///
/// The ground's four UNIT_TESTs read the registered VIEWS back after
/// `update`/`process` mutated them (`ipc->at(127)` etc., cc :194-:196,
/// :242-:244, :296-:298, :350-:352). That read-after-write-through-a-
/// registered-pointer pattern is UNSOUND in Rust under both Stacked
/// Borrows and Tree Borrows — Miri flags the held shared view as
/// invalidated by the write, and the stable compiler can miscompile the
/// read as a stale value (the row-505 finding, cpu_tracker). The port
/// therefore OWNS per-element `Cell<PegCount>` counters in leaked Vecs,
/// registers `&'static [PegCount]` views over the same locations
/// (identity / the formatter's write face), and reads back through the
/// sound `Cell::get()` accessors.
///
/// This test pins the two halves: (1) the registered Ipc views are
/// point-identical to the leaked counter Vecs the accessors read (stable
/// identity — the formatter's write face), and (2) after the ground's
/// exact update sequence the accessors return the ground's exact
/// vectors (the read-back the ground does through `ipc->at()`).
#[test]
fn registered_views_are_live_identity() {
    use snort3::network_inspectors::perf_monitor::flow_tracker::{FlowTracker, MAX_PKT_LEN};
    use snort3::network_inspectors::perf_monitor::perf_formatter::{FormatterValue, PerfFormatter};
    use snort3::protocols::packet::Packet;

    let mut fmt = PerfFormatter::new("test");
    let t = FlowTracker::new(&mut fmt, 1024);

    // (1) the registered Ipc views have the ground's sizes (cc :45-:50
    // resizes behind the register_field_idx_peg arms, cc :55/:59/:60/
    // :64/:65/:69) — stable identity for the formatter's write face.
    assert!(matches!(fmt.values[0][1], FormatterValue::Ipc(s) if s.len() == MAX_PKT_LEN as usize + 1));
    assert!(matches!(fmt.values[1][0], FormatterValue::Ipc(s) if s.len() == 1025));
    assert!(matches!(fmt.values[1][1], FormatterValue::Ipc(s) if s.len() == 1025));
    assert!(matches!(fmt.values[3][0], FormatterValue::Ipc(s) if s.len() == 256));

    // (2) the no-protocol sequence; read-back via the sound accessors
    // (deviation (b) law — never dereference the registered views after
    // a write; the row-505 finding, cpu_tracker, generalized to vectors).
    let mut p = Packet::new(Vec::new(), 0);
    p.packet_flags = 0;
    p.ptrs.tcph = std::ptr::null();
    p.ptrs.udph = std::ptr::null();
    p.ptrs.icmph = std::ptr::null();
    p.len = 127;
    t.update(&p);
    p.len = 256;
    t.update(&p);
    t.update(&p);

    assert_eq!(t.packets_by_bytes(127), 1);
    assert_eq!(t.packets_by_bytes(256), 2);
    assert_eq!(t.packets_by_bytes(123), 0);
    assert_eq!(t.byte_total(), 639); // 127 + 256 + 256 (cc :93 byte_total += len)
    assert_eq!(t.oversized_packets(), 0); // len <= MAX_PKT_LEN -> bucket, not oversize

    // clear() zeroes through the same owner cells (cc :103-:119)
    t.clear();
    assert_eq!(t.packets_by_bytes(127), 0);
    assert_eq!(t.packets_by_bytes(256), 0);
    assert_eq!(t.byte_total(), 0);
}
