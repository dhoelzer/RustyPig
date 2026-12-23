// count_stale_packet lever parity twin — stream/tcp/tcp_module.h (TcpStats) +
// stream/tcp/tcp_session.h (count_stale_packet override) -> src/stream/tcp/
// tcp_stats.rs + tcp_session.rs.
//
// The lever ports the ground `TcpStats` stats seat (tcp_module.h:59-:139, the
// `extern THREAD_LOCAL` global at h:141 / tcp_module.cc:147) and the TCP
// `Session::count_stale_packet` override (tcp_session.h:129-:130
// `{ tcpStats.stale_packets++; }`), which the process decomposition's stale
// branch (flow_control.cc:515 `flow->session->count_stale_packet()`) rides.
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

const MODULE_H_REL: &str = "stream/tcp/tcp_module.h";
const SESSION_H_REL: &str = "stream/tcp/tcp_session.h";

/// Ground identities (the ground-read-only law): the TcpStats home
/// (tcp_module.h) + the count_stale_packet override home (tcp_session.h).
#[test]
fn ground_pair_identity() {
    let h = ground(MODULE_H_REL);
    let sh = ground(SESSION_H_REL);
    assert_eq!(h.len(), 6323, "tcp_module.h byte count");
    assert_eq!(sh.len(), 7768, "tcp_session.h byte count");
    assert_eq!(
        md5_hex(&h),
        "69f12ffa621ba8814d574f53d15fc80e",
        "tcp_module.h md5"
    );
    assert_eq!(
        md5_hex(&sh),
        "b6b6b8c774e751cfe1969a46d5b14cee",
        "tcp_session.h md5"
    );
}

/// h:59-:139 `struct TcpStats { SESSION_STATS; ... }` — SESSION_STATS
/// (session.h:107-:114, the 7 leading fields) + 77 explicit PegCount fields =
/// 84 total. The flatten fold must be 84 entries in ground field order.
#[test]
fn tcp_stats_eighty_four_fields() {
    use snort3::stream::tcp::tcp_stats::TcpStats;
    let s = TcpStats {
        sessions: 1,
        max: 2,
        created: 3,
        released: 4,
        timeouts: 5,
        prunes: 6,
        stale_packets: 7,
        // the 77 explicit fields all 0 except the first (instantiated) + last
        // (forced_trims_skipped) to pin the head + tail of the fold.
        instantiated: 8,
        forced_trims_skipped: 84,
        ..Default::default()
    };
    let flat = s.flatten();
    assert_eq!(flat.len(), 84, "h:59-:139 84 PegCount fields");
    // SESSION_STATS head (session.h:107-:114): sessions..stale_packets.
    assert_eq!(&flat[0..7], &[1, 2, 3, 4, 5, 6, 7], "SESSION_STATS head order");
    // the 8th field is `instantiated` (h:61, the first explicit PegCount).
    assert_eq!(flat[7], 8, "h:61 instantiated is field 8");
    // the last field is `forced_trims_skipped` (h:138).
    assert_eq!(flat[83], 84, "h:138 forced_trims_skipped is field 84");
}

/// h:141 / tcp_module.cc:147 `THREAD_LOCAL TcpStats tcpStats` — the seat
/// starts zeroed (the const-init explicit-zeroes literal). stale_packets == 0.
#[test]
fn tcp_stats_seat_starts_zeroed() {
    use snort3::stream::tcp::tcp_stats::tcp_stale_packets;
    assert_eq!(tcp_stale_packets(), 0, "seat starts zeroed");
}

/// tcp_session.h:129-:130 `{ tcpStats.stale_packets++; }` — the increment
/// face bumps the seat's stale_packets peg by exactly one per call.
#[test]
fn tcp_count_stale_packet_increments_seat() {
    use snort3::stream::tcp::tcp_stats::{tcp_count_stale_packet, tcp_stale_packets};
    let before = tcp_stale_packets();
    tcp_count_stale_packet();
    let after_one = tcp_stale_packets();
    assert_eq!(after_one, before + 1, "one increment -> +1 (ORDER-INDEPENDENT)");
    tcp_count_stale_packet();
    tcp_count_stale_packet();
    assert_eq!(
        tcp_stale_packets(),
        before + 3,
        "three increments -> +3 (ORDER-INDEPENDENT)"
    );
}

/// tcp_session.h:129-:130 — the TcpSession inherent `count_stale_packet`
/// rides the SAME seat as the free function (the ONE-HOME increment face).
/// A session-driven increment is observable on the seat.
#[test]
fn tcp_session_count_stale_packet_rides_seat() {
    use snort3::stream::tcp::tcp_session::TcpSession;
    use snort3::stream::tcp::tcp_stats::tcp_stale_packets;
    let mut ssn = TcpSession::new();
    let before = tcp_stale_packets();
    ssn.count_stale_packet();
    assert_eq!(
        tcp_stale_packets(),
        before + 1,
        "TcpSession::count_stale_packet bumps the seat"
    );
}

/// h:141 / tcp_module.cc:455 `PegCount* get_counts()` — the flatten fold over
/// the seat returns 84 PegCounts (the get_counts face).
#[test]
fn tcp_get_counts_returns_eighty_four() {
    use snort3::stream::tcp::tcp_stats::tcp_get_counts;
    assert_eq!(tcp_get_counts().len(), 84, "get_counts fold is 84 wide");
}

/// Ground source-text anchors (the ground-read-only law): the TcpStats struct
/// + the extern THREAD_LOCAL global + the count_stale_packet override.
#[test]
fn ground_source_anchors() {
    let h = String::from_utf8(ground(MODULE_H_REL)).unwrap();
    let sh = String::from_utf8(ground(SESSION_H_REL)).unwrap();
    assert!(h.contains("struct TcpStats"), "h:59 struct TcpStats");
    assert!(
        h.contains("extern THREAD_LOCAL struct TcpStats tcpStats;"),
        "h:141 extern THREAD_LOCAL tcpStats"
    );
    assert!(sh.contains("void count_stale_packet() override"), "tcp_session.h:129");
    assert!(sh.contains("tcpStats.stale_packets++;"), "tcp_session.h:130");
    // SESSION_STATS macro home (session.h:107-:114) — the stale_packets field.
    let sessh = String::from_utf8(ground("flow/session.h")).unwrap();
    assert!(sessh.contains("PegCount stale_packets"), "session.h:113 stale_packets");
}