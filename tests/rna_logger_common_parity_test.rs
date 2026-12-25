// rna_logger_common_parity_test.rs — rna_logger_common twin.
// Ground: network_inspectors/rna/rna_logger_common.h 51 L / md5 c5827733d08e2ba8adc27335119e88aa.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/rna_events_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_logger_common.h",
            ground_base()
        )
    })
    .as_str()
}
fn read(p: &Path) -> Vec<u8> {
    // Read the ground file; an unreadable ground yields empty bytes and
    // the identity test then fails loudly on the md5/line asserts.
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

// ---------------------------------------------------------------------------
// Ground identity pin (house twin style)
// ---------------------------------------------------------------------------
#[test]
fn rna_logger_common_ground_identity() {
    let h_path = Path::new(ground_lit_1());
    let h_bytes = read(h_path);
    let h_md5 = md5_hex(&h_bytes);
    let h_lines = h_bytes.iter().filter(|&&b| b == b'\n').count();
    assert_eq!(
        h_md5, "c5827733d08e2ba8adc27335119e88aa",
        "rna_logger_common.h md5"
    );
    assert_eq!(h_lines, 51, "rna_logger_common.h line count");
}

// ---------------------------------------------------------------------------
// Every constant's value matches ground (24 #defines, h:24-49; the ground
// face is 24 defines, not 23 — the task sheet miscounted).
// ---------------------------------------------------------------------------
#[test]
fn rna_logger_common_faces_callable() {
    use snort3::network_inspectors::rna::rna_logger_common::*;

    // RNA_EVENT_NEW family (h:24-31)
    assert_eq!(RNA_EVENT_NEW, 1000, "RNA_EVENT_NEW (h:24)");
    assert_eq!(NEW_HOST, 1, "NEW_HOST (h:25)");
    assert_eq!(NEW_TCP_SERVICE, 2, "NEW_TCP_SERVICE (h:26)");
    assert_eq!(NEW_NET_PROTOCOL, 3, "NEW_NET_PROTOCOL (h:27)");
    assert_eq!(NEW_XPORT_PROTOCOL, 4, "NEW_XPORT_PROTOCOL (h:28)");
    assert_eq!(NEW_UDP_SERVICE, 6, "NEW_UDP_SERVICE (h:29)");
    assert_eq!(NEW_CLIENT_APP, 7, "NEW_CLIENT_APP (h:30)");
    assert_eq!(NEW_OS, 8, "NEW_OS (h:31)");

    // RNA_EVENT_CHANGE family (h:33-45)
    assert_eq!(RNA_EVENT_CHANGE, 1001, "RNA_EVENT_CHANGE (h:33)");
    assert_eq!(CHANGE_HOPS, 5, "CHANGE_HOPS (h:34)");
    assert_eq!(CHANGE_TCP_SERVICE_INFO, 6, "CHANGE_TCP_SERVICE_INFO (h:35)");
    assert_eq!(CHANGE_UDP_SERVICE_INFO, 10, "CHANGE_UDP_SERVICE_INFO (h:36)");
    assert_eq!(CHANGE_MAC_INFO, 13, "CHANGE_MAC_INFO (h:37)");
    assert_eq!(CHANGE_MAC_ADD, 14, "CHANGE_MAC_ADD (h:38)");
    assert_eq!(CHANGE_HOST_UPDATE, 15, "CHANGE_HOST_UPDATE (h:39)");
    assert_eq!(CHANGE_HOST_TYPE, 16, "CHANGE_HOST_TYPE (h:40)");
    assert_eq!(CHANGE_VLAN_TAG, 18, "CHANGE_VLAN_TAG (h:41)");
    assert_eq!(CHANGE_DEVICE_NAME, 21, "CHANGE_DEVICE_NAME (h:42)");
    assert_eq!(CHANGE_BANNER_UPDATE, 24, "CHANGE_BANNER_UPDATE (h:43)");
    assert_eq!(CHANGE_CLIENT_APP_UPDATE, 32, "CHANGE_CLIENT_APP_UPDATE (h:44)");
    assert_eq!(CHANGE_FULL_DHCP_INFO, 33, "CHANGE_FULL_DHCP_INFO (h:45)");

    // RUA_EVENT family (h:47-49)
    assert_eq!(RUA_EVENT, 1004, "RUA_EVENT (h:47)");
    assert_eq!(CHANGE_USER_LOGIN, 2, "CHANGE_USER_LOGIN (h:48)");
    assert_eq!(FAILED_USER_LOGIN, 5, "FAILED_USER_LOGIN (h:49)");
}
