// update_stats parity twin — flow/flow_control.cc:752-764
// (`void FlowControl::update_stats(Flow* flow, Packet* p)`).
//
// Ports the per-flow packet/byte counter bump. Ground reads `p->is_from_client()`
// and `p->pktlen` (a DIRECT Packet member, packet.h:162 "raw packet data length",
// set at packet_manager.cc:244); the Rust port maps `p->pktlen` onto `p.len` (the
// Rust Packet's raw-data-length field, seeded from data.len()) — a documented
// deviation (the Rust Packet carries no dedicated pktlen field).
//
// This is a prerequisite of the deferred per-flow `process` overload
// (flow_control.cc:635-750, which calls update_stats at cc:700 + cc:727), so this
// face has no production caller yet. Ground identity is pinned against the
// read-only C source (the ground-read-only law); the counter behavior is pinned
// against the Rust faces with ORDER-INDEPENDENT snapshot-before / assert-after.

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

const CC_REL: &str = "flow/flow_control.cc";
const H_REL: &str = "flow/flow_control.h";

/// Ground identity (the ground-read-only law): flow_control.cc is the update_stats
/// home. Pin byte count, line count, and md5.
#[test]
fn ground_identity_flow_control() {
    let bytes = ground(CC_REL);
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

/// cc:754-757 the client branch: is_from_client() -> client_pkts++ and
/// client_bytes += pktlen. Server counters untouched. ORDER-INDEPENDENT.
#[test]
fn update_stats_client_branch() {
    use snort3::flow::flow_control::FlowControl;
    use snort3::flow::flow::Flow;
    use snort3::protocols::packet::{Packet, PKT_FROM_CLIENT};

    let mut flow = Flow::default();
    let before = (
        flow.flowstats.client_pkts,
        flow.flowstats.client_bytes,
        flow.flowstats.server_pkts,
        flow.flowstats.server_bytes,
    );

    let mut p = Packet::new(vec![0u8; 100], 0);
    p.packet_flags |= PKT_FROM_CLIENT;
    assert!(p.is_from_client(), "PKT_FROM_CLIENT set -> is_from_client");

    FlowControl::update_stats(&mut flow, &p);

    let after = (
        flow.flowstats.client_pkts,
        flow.flowstats.client_bytes,
        flow.flowstats.server_pkts,
        flow.flowstats.server_bytes,
    );
    assert_eq!(after.0, before.0 + 1, "cc:755 client_pkts +1");
    assert_eq!(
        after.1,
        before.1 + 100,
        "cc:756 client_bytes += p.len (100)"
    );
    assert_eq!(after.2, before.2, "server_pkts untouched");
    assert_eq!(after.3, before.3, "server_bytes untouched");
}

/// cc:758-762 the server branch: !is_from_client() -> server_pkts++ and
/// server_bytes += pktlen. Client counters untouched. ORDER-INDEPENDENT.
#[test]
fn update_stats_server_branch() {
    use snort3::flow::flow_control::FlowControl;
    use snort3::flow::flow::Flow;
    use snort3::protocols::packet::Packet;

    let mut flow = Flow::default();
    let before = (
        flow.flowstats.client_pkts,
        flow.flowstats.client_bytes,
        flow.flowstats.server_pkts,
        flow.flowstats.server_bytes,
    );

    // no PKT_FROM_CLIENT flag -> server branch
    let p = Packet::new(vec![0u8; 250], 0);
    assert!(!p.is_from_client(), "no flag -> server branch");

    FlowControl::update_stats(&mut flow, &p);

    let after = (
        flow.flowstats.client_pkts,
        flow.flowstats.client_bytes,
        flow.flowstats.server_pkts,
        flow.flowstats.server_bytes,
    );
    assert_eq!(after.2, before.2 + 1, "cc:760 server_pkts +1");
    assert_eq!(
        after.3,
        before.3 + 250,
        "cc:761 server_bytes += p.len (250)"
    );
    assert_eq!(after.0, before.0, "client_pkts untouched");
    assert_eq!(after.1, before.1, "client_bytes untouched");
}

/// Accumulation: two client packets accumulate pkts and bytes. ORDER-INDEPENDENT.
#[test]
fn update_stats_accumulates() {
    use snort3::flow::flow_control::FlowControl;
    use snort3::flow::flow::Flow;
    use snort3::protocols::packet::{Packet, PKT_FROM_CLIENT};

    let mut flow = Flow::default();
    let mut p = Packet::new(vec![0u8; 50], 0);
    p.packet_flags |= PKT_FROM_CLIENT;

    FlowControl::update_stats(&mut flow, &p);
    FlowControl::update_stats(&mut flow, &p);

    assert_eq!(flow.flowstats.client_pkts, 2, "two client pkts -> 2");
    assert_eq!(flow.flowstats.client_bytes, 100, "50 + 50 -> 100");
}

/// Ground source anchors (the ground-read-only law).
#[test]
fn ground_source_anchors() {
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    let ccs = String::from_utf8_lossy(&cc);
    let hs = String::from_utf8_lossy(&h);
    assert!(
        ccs.contains("void FlowControl::update_stats(Flow* flow, Packet* p)"),
        "flow_control.cc:752 body"
    );
    assert!(ccs.contains("flow->flowstats.client_pkts++;"), "cc:755");
    assert!(ccs.contains("flow->flowstats.client_bytes += p->pktlen;"), "cc:756");
    assert!(ccs.contains("flow->flowstats.server_pkts++;"), "cc:760");
    assert!(ccs.contains("flow->flowstats.server_bytes += p->pktlen;"), "cc:761");
    assert!(
        hs.contains("void update_stats(snort::Flow*, snort::Packet*);"),
        "flow_control.h:122 decl"
    );
}