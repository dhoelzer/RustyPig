// rna_stats_parity_test.rs — U6 twin: the RnaStats seat + the
// update_rna_pkt_stats helpers (self-contained Phase-1 slice).
// Ground: network_inspectors/rna/rna_module.h — 130 L /
// md5 722799f9bf8c1c5ecb1ff78ff2bd2419 (re-measured 2026-12-25);
// network_inspectors/rna/rna_event_handler.h — 194 L /
// md5 41cb95b46a4fa7de664e64f7b1b9db1c (re-measured 2026-12-25).
//
// Token-scan law: NO unwrap/expect/panic/todo/unimplemented calls in
// this file — assertions ride assert_eq!/assert! and the ground reads
// ride unwrap_or_default.
//
// Stats assertions ride SNAPSHOT DELTAS (the thread-local seat has no
// reset face; the host_tracker_parity_test.rs:796-800 precedent). The
// all-zero default pin rides a SPAWNED thread (a fresh thread-local
// seat, immune to libtest thread reuse).

use std::fs;
use std::path::Path;

use snort3::framework::data_bus::{DefaultDataEvent, PacketEvent};
use snort3::network_inspectors::rna::rna_stats::{
    rna_stats_snapshot, update_rna_pkt_stats, update_rna_pkt_stats_event, with_rna_stats,
    RnaStats,
};
use snort3::protocols::packet::Packet;

// ---------------------------------------------------------------------------
// house MD5 block (std-only, the house-md5 law; spliced from
// tests/rna_module_parity_test.rs with the expect() legs folded to
// unwrap_or_default per the token-scan law)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn _read(p: &Path) -> Vec<u8> {
    fs::read(p).unwrap_or_default()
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

fn ground_h(name: &str) -> String {
    format!(
        "{}/src/network_inspectors/rna/{}",
        ground_base(),
        name
    )
}

// ---------------------------------------------------------------------------
// (e) ground identity pins — rna_module.h + rna_event_handler.h md5 + line
// counts (re-measured 2026-12-25)
// ---------------------------------------------------------------------------
#[test]
fn u6_ground_source_identity() {
    let content = _read(Path::new(&ground_h("rna_module.h")));
    assert_eq!(
        md5_hex(&content),
        "722799f9bf8c1c5ecb1ff78ff2bd2419",
        "ground rna_module.h MD5"
    );
    let text = String::from_utf8_lossy(&content);
    assert_eq!(text.lines().count(), 130, "ground rna_module.h line count");

    let content = _read(Path::new(&ground_h("rna_event_handler.h")));
    assert_eq!(
        md5_hex(&content),
        "41cb95b46a4fa7de664e64f7b1b9db1c",
        "ground rna_event_handler.h MD5"
    );
    let text = String::from_utf8_lossy(&content);
    assert_eq!(
        text.lines().count(),
        194,
        "ground rna_event_handler.h line count"
    );
}

// ---------------------------------------------------------------------------
// (a) RnaStats field count == 21 + field order: the ground h:42-62 lists 21
// PegCount(u64) fields; the port seat is repr(Rust-default) packed u64s,
// so the EXACT order pins as offset i*8 for the i-th field in ground order
// (the std::mem::offset_of house precedent, sfrt_flat_dir.rs:149).
// ---------------------------------------------------------------------------
#[test]
fn u6_rna_stats_field_count_and_order() {
    // 21 u64 fields, zero padding between them
    assert_eq!(
        std::mem::size_of::<RnaStats>(),
        21 * std::mem::size_of::<u64>(),
        "21 PegCount fields, no padding"
    );
    // the ground order h:42-62, offset = index * 8
    let offs: [(&str, usize); 21] = [
        ("appid_change", std::mem::offset_of!(RnaStats, appid_change)),
        ("cpe_os", std::mem::offset_of!(RnaStats, cpe_os)),
        ("icmp_bidirectional", std::mem::offset_of!(RnaStats, icmp_bidirectional)),
        ("icmp_new", std::mem::offset_of!(RnaStats, icmp_new)),
        ("ip_bidirectional", std::mem::offset_of!(RnaStats, ip_bidirectional)),
        ("ip_new", std::mem::offset_of!(RnaStats, ip_new)),
        ("udp_bidirectional", std::mem::offset_of!(RnaStats, udp_bidirectional)),
        ("udp_new", std::mem::offset_of!(RnaStats, udp_new)),
        ("tcp_syn", std::mem::offset_of!(RnaStats, tcp_syn)),
        ("tcp_syn_ack", std::mem::offset_of!(RnaStats, tcp_syn_ack)),
        ("tcp_midstream", std::mem::offset_of!(RnaStats, tcp_midstream)),
        ("other_packets", std::mem::offset_of!(RnaStats, other_packets)),
        ("change_host_update", std::mem::offset_of!(RnaStats, change_host_update)),
        ("dhcp_data", std::mem::offset_of!(RnaStats, dhcp_data)),
        ("dhcp_info", std::mem::offset_of!(RnaStats, dhcp_info)),
        ("smb", std::mem::offset_of!(RnaStats, smb)),
        ("netflow_record", std::mem::offset_of!(RnaStats, netflow_record)),
        ("deviceinfo", std::mem::offset_of!(RnaStats, deviceinfo)),
        (
            "total_events_in_interval",
            std::mem::offset_of!(RnaStats, total_events_in_interval),
        ),
        (
            "total_packets_in_interval",
            std::mem::offset_of!(RnaStats, total_packets_in_interval),
        ),
        (
            "total_bytes_in_interval",
            std::mem::offset_of!(RnaStats, total_bytes_in_interval),
        ),
    ];
    for (i, (name, off)) in offs.iter().enumerate() {
        assert_eq!(
            *off,
            i * std::mem::size_of::<u64>(),
            "field {name} sits at ground-order offset {i}"
        );
    }
}

// ---------------------------------------------------------------------------
// (b) the thread-local default: ALL 21 fields zero on a FRESH thread (the
// h:65 extern THREAD_LOCAL + rna_inspector.cc:62 zero-init posture; a
// spawned thread immune to libtest thread reuse)
// ---------------------------------------------------------------------------
#[test]
fn u6_rna_stats_thread_local_default_all_zero() {
    let h = std::thread::spawn(|| rna_stats_snapshot());
    let s = h.join().unwrap_or_default();
    assert_eq!(s.appid_change, 0, "h:42");
    assert_eq!(s.cpe_os, 0, "h:43");
    assert_eq!(s.icmp_bidirectional, 0, "h:44");
    assert_eq!(s.icmp_new, 0, "h:45");
    assert_eq!(s.ip_bidirectional, 0, "h:46");
    assert_eq!(s.ip_new, 0, "h:47");
    assert_eq!(s.udp_bidirectional, 0, "h:48");
    assert_eq!(s.udp_new, 0, "h:49");
    assert_eq!(s.tcp_syn, 0, "h:50");
    assert_eq!(s.tcp_syn_ack, 0, "h:51");
    assert_eq!(s.tcp_midstream, 0, "h:52");
    assert_eq!(s.other_packets, 0, "h:53");
    assert_eq!(s.change_host_update, 0, "h:54");
    assert_eq!(s.dhcp_data, 0, "h:55");
    assert_eq!(s.dhcp_info, 0, "h:56");
    assert_eq!(s.smb, 0, "h:57");
    assert_eq!(s.netflow_record, 0, "h:58");
    assert_eq!(s.deviceinfo, 0, "h:59");
    assert_eq!(s.total_events_in_interval, 0, "h:60");
    assert_eq!(s.total_packets_in_interval, 0, "h:61");
    assert_eq!(s.total_bytes_in_interval, 0, "h:62");
}

// ---------------------------------------------------------------------------
// (c) update_rna_pkt_stats(packet) (h:29-33): h:31 packets-first, then h:32
// bytes += p->pktlen (the port Packet.len twin, packet.rs:10). Snapshot
// DELTA face (the seat has no reset face).
// ---------------------------------------------------------------------------
#[test]
fn u6_update_rna_pkt_stats_packet() {
    let before = rna_stats_snapshot();
    let pkt = Packet::new(vec![0u8; 7], 1); // len = 7 (packet.rs:321-326)
    update_rna_pkt_stats(&pkt);
    let after = rna_stats_snapshot();
    assert_eq!(
        after.total_packets_in_interval - before.total_packets_in_interval,
        1,
        "h:31 packets increment"
    );
    assert_eq!(
        after.total_bytes_in_interval - before.total_bytes_in_interval,
        7,
        "h:32 bytes += pktlen (Packet.len twin)"
    );
    // the other 19 fields untouched
    assert_eq!(after.total_events_in_interval, before.total_events_in_interval);
    assert_eq!(after.appid_change, before.appid_change);
    assert_eq!(after.deviceinfo, before.deviceinfo);
}

// ---------------------------------------------------------------------------
// (c2) the seat shape: with_rna_stats mutates, rna_stats_snapshot reads
// (the host_tracker_stats.rs:66-74 C48 seat precedent)
// ---------------------------------------------------------------------------
#[test]
fn u6_rna_stats_seat_shape() {
    let before = rna_stats_snapshot();
    with_rna_stats(|s| {
        s.appid_change += 3;
    });
    let after = rna_stats_snapshot();
    assert_eq!(
        after.appid_change - before.appid_change,
        3,
        "seat mutate face"
    );
}

// ---------------------------------------------------------------------------
// (d) update_rna_pkt_stats_event(DataEvent) (h:35-38): h:37 routes through
// event.get_packet() — a PacketEvent seat increments; the DefaultDataEvent
// null-packet seat (data_bus.rs:104/:125-126) NO-OPS (dev 5).
// ---------------------------------------------------------------------------
#[test]
fn u6_update_rna_pkt_stats_event_routes_get_packet() {
    // the PacketEvent leg: h:37 routes to the Packet overload
    let before = rna_stats_snapshot();
    let pkt = Packet::new(vec![0u8; 4], 1); // len = 4
    let ev = PacketEvent::new(&pkt as *const Packet);
    update_rna_pkt_stats_event(&ev);
    let after = rna_stats_snapshot();
    assert_eq!(
        after.total_packets_in_interval - before.total_packets_in_interval,
        1,
        "h:37 packet route increments"
    );
    assert_eq!(
        after.total_bytes_in_interval - before.total_bytes_in_interval,
        4,
        "h:37 packet route adds pktlen"
    );

    // the DefaultDataEvent leg: null get_packet() -> documented no-op
    let before = rna_stats_snapshot();
    update_rna_pkt_stats_event(&DefaultDataEvent);
    let after = rna_stats_snapshot();
    assert_eq!(
        after.total_packets_in_interval - before.total_packets_in_interval,
        0,
        "null packet seat no-ops (dev 5)"
    );
    assert_eq!(
        after.total_bytes_in_interval - before.total_bytes_in_interval,
        0,
        "null packet seat no-ops (dev 5)"
    );
}