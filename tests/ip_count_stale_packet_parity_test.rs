// count_stale_packet lever parity twin (IP) — stream/ip/ip_session.h:104-105
// (`void count_stale_packet() override { ip_stats.stale_packets++; }`) ->
// src/stream/ip/ip_session.rs + ip_module.rs.
//
// Mirrors the UDP/ICMP/TCP count_stale_packet twins. The lever ports the IP
// `Session::count_stale_packet` override, which the process decomposition's stale
// branch (flow_control.cc:515 `flow->session->count_stale_packet()`) rides. The
// IP `IpStats` seat (ip_session.h:28 `extern THREAD_LOCAL IpStats ip_stats`,
// struct at ip_module.h:68-:90) is added here with its 26 PegCount fields (SESSION_STATS
// head of 7 + 19 fragment-tracking) plus the ONE-HOME increment face.
//
// Ground identities are pinned against the read-only C sources (the
// ground-read-only law); the stats behavior is pinned against the Rust seat.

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

const MODULE_H_REL: &str = "stream/ip/ip_module.h";
const SESSION_H_REL: &str = "stream/ip/ip_session.h";

/// Ground identities (the ground-read-only law): the IP count_stale_packet home.
#[test]
fn ground_pair_identity() {
    let h = ground(MODULE_H_REL);
    let sh = ground(SESSION_H_REL);
    assert_eq!(h.len(), 3866, "ip_module.h byte count");
    assert_eq!(sh.len(), 3923, "ip_session.h byte count");
    assert_eq!(
        md5_hex(&h),
        "b98a37828a2b046eac3e4408c87f156c",
        "ip_module.h md5"
    );
    assert_eq!(
        md5_hex(&sh),
        "cf996191eefa49b476dd06bd9fa57ab7",
        "ip_session.h md5"
    );
}

/// ip_module.h:68-:90 the IpStats seat has 26 PegCount fields (SESSION_STATS 7 + 19 frag).
#[test]
fn ip_stats_six_fields_fold() {
    use snort3::stream::ip::ip_module::IpStats;
    let s = IpStats {
        sessions: 1,
        max: 2,
        created: 3,
        released: 4,
        timeouts: 5,
        prunes: 6,
        stale_packets: 7,
        total_bytes: 8,
        total: 9,
        current_frags: 10,
        max_frags: 11,
        reassembles: 12,
        discards: 13,
        frag_timeouts: 14,
        overlaps: 15,
        anomalies: 16,
        alerts: 17,
        drops: 18,
        trackers_created: 19,
        trackers_released: 20,
        trackers_cleared: 21,
        trackers_completed: 22,
        nodes_created: 23,
        nodes_released: 24,
        reassembled_bytes: 25,
        fragmented_bytes: 26,
    };
    let flat = s.flatten();
    assert_eq!(
        flat.len(),
        26,
        "h:68-:90 26 PegCount fields (SESSION_STATS 7 + 19 frag)"
    );
    assert_eq!(
        &flat[0..26],
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26],
        "SESSION_STATS + frag field order"
    );
}

/// The IP_STATS seat starts zeroed (cold posture).
#[test]
fn ip_stats_seat_starts_zeroed() {
    use snort3::stream::ip::ip_module::ip_stale_packets;
    assert_eq!(ip_stale_packets(), 0, "seat starts zeroed");
}

/// h:105 one `ip_stats.stale_packets++` moves the seat by exactly +1.
/// ORDER-INDEPENDENT: snapshot before, mutate, assert after == before + delta.
#[test]
fn ip_count_stale_packet_increments_seat() {
    use snort3::stream::ip::ip_module::{ip_count_stale_packet, ip_stale_packets};
    let before = ip_stale_packets();
    ip_count_stale_packet();
    let after_one = ip_stale_packets();
    assert_eq!(
        after_one,
        before + 1,
        "one increment -> +1 (ORDER-INDEPENDENT)"
    );
    ip_count_stale_packet();
    let after_two = ip_stale_packets();
    assert_eq!(
        after_two,
        before + 2,
        "two increments -> +2 (ORDER-INDEPENDENT)"
    );
}

/// The IpSession::count_stale_packet method rides the same ONE-HOME seat.
#[test]
fn ip_session_count_stale_packet_rides_seat() {
    use snort3::stream::ip::ip_module::ip_stale_packets;
    use snort3::stream::ip::ip_session::IpSession;
    let mut ssn = IpSession::new();
    let before = ip_stale_packets();
    ssn.count_stale_packet();
    assert_eq!(
        ip_stale_packets(),
        before + 1,
        "IpSession::count_stale_packet -> +1 (ORDER-INDEPENDENT)"
    );
}

/// Ground source anchors (the ground-read-only law).
#[test]
fn ground_source_anchors() {
    let h = ground(MODULE_H_REL);
    let sh = ground(SESSION_H_REL);
    let hs = String::from_utf8_lossy(&h);
    let shs = String::from_utf8_lossy(&sh);
    assert!(hs.contains("struct IpStats"), "ip_module.h:68 struct IpStats");
    assert!(
        shs.contains("extern THREAD_LOCAL IpStats ip_stats;"),
        "ip_session.h:28"
    );
    assert!(
        shs.contains("void count_stale_packet() override"),
        "ip_session.h:104"
    );
    assert!(shs.contains("ip_stats.stale_packets++;"), "ip_session.h:105");
}