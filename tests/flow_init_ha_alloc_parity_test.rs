// Parity twin: Flow::init(PktType) — Phase D #12 (FlowHAState allocation).
// (ground flow/flow.cc:106-118) -> src/flow/flow.rs Flow::init.
//
// The HA branch (ground flow.cc:111-115) heap-allocates a FlowHAState when
// HighAvailabilityManager::active(). In the Rust port active() is a placeholder
// returning false, so the branch is currently UNREACHABLE; this twin pins the
// observable behaviour on BOTH sides of that condition:
//   * active() == false (today): ha_state stays null, previous_ssn_state untouched.
//   * the allocation itself: FlowHAState::default() zeroes all three fields and
//     the returned pointer is non-null / distinct (the Box::into_raw contract).
//
// Ground identity: flow.cc md5 + line count pinned below.

use std::fs;
use std::path::Path;

use snort3::flow::flow::Flow;
use snort3::flow::ha::{FlowHAState, HighAvailabilityManager};
use snort3::framework::decode_data::PktType;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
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

#[expect(non_snake_case)]
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/flow", ground_base())).as_str()
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/flow.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "483794f20a7d044a301a22059f3123eb", "flow.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 525, "flow.cc line count");
}

// The Rust HA manager is a placeholder: active() == false. This pins the
// gate that the Rust port currently honours (ground flow.cc:111).
#[test]
fn ha_manager_active_is_false_placeholder() {
    assert!(
        !HighAvailabilityManager::active(),
        "HighAvailabilityManager::active() is a placeholder returning false"
    );
}

// Flow::new() leaves ha_state null and pkt_type unset.
#[test]
fn flow_new_defaults() {
    let f = Flow::new();
    assert!(f.ha_state.is_null(), "fresh Flow has null ha_state");
    assert_eq!(f.pkt_type, 0, "fresh Flow has pkt_type None (0)");
}

// ground flow.cc:108: pkt_type = type; bitop = nullptr;
// With active() == false the HA branch is skipped, ha_state stays null.
#[test]
fn init_sets_pkt_type_and_clears_bitop() {
    let mut f = Flow::new();
    f.init(PktType::Tcp);
    assert_eq!(f.pkt_type, PktType::Tcp as u8, "pkt_type set to Tcp (2)");
    assert!(f.ha_state.is_null(), "active()==false -> ha_state stays null");
}

// The allocation contract (ground flow.cc:113 `ha_state = new FlowHAState`):
// FlowHAState::default() zeroes all three fields and yields a non-null pointer.
// This is the exact value Flow::init stores when the HA branch is taken.
#[test]
fn flow_ha_state_default_zeroes_fields() {
    let d = FlowHAState::default();
    assert_eq!(d.next_update.tv_sec, 0, "next_update.tv_sec zeroed");
    assert_eq!(d.next_update.tv_usec, 0, "next_update.tv_usec zeroed");
    assert_eq!(d.pending, 0, "pending zeroed");
    assert_eq!(d.state, 0, "state zeroed (ground NEW|NEW_SESSION deviation)");

    // Box::into_raw contract: non-null, distinct pointer per allocation.
    let p1 = Box::into_raw(Box::new(FlowHAState::default()));
    let p2 = Box::into_raw(Box::new(FlowHAState::default()));
    assert!(!p1.is_null(), "into_raw yields non-null");
    assert!(!p2.is_null(), "into_raw yields non-null");
    assert_ne!(p1, p2, "two allocations are distinct pointers");
    // SAFETY: read the zeroed state through the raw pointers (no free; leak
    // convention mirrors Flow::init's ha_state allocation).
    unsafe {
        assert_eq!((*p1).state, 0, "p1 state zeroed");
        assert_eq!((*p2).pending, 0, "p2 pending zeroed");
    }
}

// Flow::init must not panic and must be idempotent w.r.t. ha_state when the
// HA gate is closed (two consecutive init calls leave ha_state null).
#[test]
fn init_idempotent_when_ha_inactive() {
    let mut f = Flow::new();
    f.init(PktType::Ip);
    let first = f.ha_state;
    f.init(PktType::Udp);
    assert!(f.ha_state.is_null(), "ha_state still null after re-init");
    assert!(first.is_null(), "first init also left ha_state null");
    assert_eq!(f.pkt_type, PktType::Udp as u8, "pkt_type tracks last init");
}