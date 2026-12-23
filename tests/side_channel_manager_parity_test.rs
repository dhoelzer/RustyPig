//! Unit 29 SideChannelManager lifecycle parity suite.
//!
//! Ground (read-only): `side_channel/side_channel.cc` (339 L, md5
//! `f89a7cb07f0fc76fcb1817636910983c`) + `side_channel.h` (119 L, md5
//! `5b85d16e8e120f9e5acffcc223b3d0e5`).
//!
//! Ports the ground SideChannelManager lifecycle: instantiate,
//! pre_config_init, thread_init, thread_term, term, get_side_channel,
//! SideChannel::set_default_port.

use snort3::side_channel::side_channel::{SideChannel, SideChannelManager};
use snort3::side_channel::side_channel_module::ScMsgFormat;
use snort3::utils::bits::CPortBitSet;
use std::fs;

// ---- house MD5 (the trace_parser_parity_test.rs block) ----
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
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

#[expect(non_snake_case)]
fn MODULE_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/side_channel/side_channel.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn MODULE_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/side_channel/side_channel.h", ground_base())).as_str()
}

// ---- ground identity ----

#[test]
fn ground_side_channel_cc_is_read_only() {
    let bytes = fs::read(MODULE_CC()).expect("ground side_channel.cc must exist");
    assert_eq!(bytes.len(), 9246, "side_channel.cc byte size");
    assert_eq!(
        md5_hex(&bytes),
        "f89a7cb07f0fc76fcb1817636910983c",
        "side_channel.cc md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 339, "side_channel.cc line count");
}

#[test]
fn ground_side_channel_h_is_read_only() {
    let bytes = fs::read(MODULE_H()).expect("ground side_channel.h must exist");
    assert_eq!(
        md5_hex(&bytes),
        "5b85d16e8e120f9e5acffcc223b3d0e5",
        "side_channel.h md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 119, "side_channel.h line count");
}

// ---- SideChannel ctor + set_default_port (cc :75-:78, :168-:169) ----

#[test]
fn side_channel_ctor_sets_format() {
    // cc :168-:169 SideChannel(ScMsgFormat fmt) : msg_format(fmt)
    let sc = SideChannel::new(ScMsgFormat::Text);
    assert_eq!(sc.msg_format() as u8, 1, "cc :169 msg_format=TEXT");
    assert_eq!(sc.default_port(), 0, "default_port starts 0");
}

#[test]
fn side_channel_set_default_port() {
    // cc :75-:78 void set_default_port(SCPort port) { default_port = port; }
    let mut sc = SideChannel::new(ScMsgFormat::Binary);
    sc.set_default_port(42);
    assert_eq!(sc.default_port(), 42);
}

// ---- instantiate (cc :80-:90) — closes U27's seam ----

#[test]
fn instantiate_pushes_mapping() {
    // cc :80-:90 instantiate pushes a new SideChannelMapping onto s_maps
    SideChannelManager::pre_config_init(); // cc :93-:96 clear first
    let connectors = vec!["unix".to_string()];
    let mut ports = CPortBitSet::new();
    ports.set(100);
    SideChannelManager::instantiate(&connectors, &ports, ScMsgFormat::Binary);

    // thread_init builds the per-thread tls_maps from s_maps (cc :99-:142)
    SideChannelManager::thread_init();

    // get_side_channel finds the mapping by port (cc :62-:73)
    let sc_ptr = SideChannelManager::get_side_channel(100);
    assert!(sc_ptr.is_some(), "cc :70 port 100 maps to a SideChannel");

    // cleanup
    SideChannelManager::thread_term(); // cc :145-:157
    SideChannelManager::term(); // cc :159-:166
}

#[test]
fn get_side_channel_unconfigured_port_returns_null() {
    // cc :62-:73 a port not in any mapping -> nullptr (cc :72)
    SideChannelManager::pre_config_init();
    SideChannelManager::thread_init();
    assert!(
        SideChannelManager::get_side_channel(9999).is_none(),
        "cc :72 unconfigured port -> null"
    );
    SideChannelManager::thread_term();
    SideChannelManager::term();
}

// ---- pre_config_init / term (cc :93-:96, :159-:166) ----

#[test]
fn pre_config_init_clears_maps() {
    // cc :93-:96 pre_config_init clears s_maps
    SideChannelManager::pre_config_init();
    SideChannelManager::thread_init();
    // no mappings -> get_side_channel returns null for any port
    assert!(SideChannelManager::get_side_channel(0).is_none());
    SideChannelManager::thread_term();
    SideChannelManager::term();
}

#[test]
fn term_clears_s_maps() {
    // cc :159-:166 term deletes s_maps
    let connectors = vec!["unix".to_string()];
    let ports = CPortBitSet::new();
    SideChannelManager::instantiate(&connectors, &ports, ScMsgFormat::Binary);
    SideChannelManager::term();
    // after term, pre_config_init + thread_init yields no mappings
    SideChannelManager::pre_config_init();
    SideChannelManager::thread_init();
    assert!(SideChannelManager::get_side_channel(0).is_none());
    SideChannelManager::thread_term();
}

// ---- thread_init / thread_term (cc :99-:142, :145-:157) ----

#[test]
fn thread_init_builds_tls_maps() {
    // cc :99-:142 thread_init builds tls_maps from s_maps
    SideChannelManager::pre_config_init();
    let connectors = vec![]; // no connectors -> the connector arms no-op (cc :116-:117)
    let mut ports = CPortBitSet::new();
    ports.set(50);
    SideChannelManager::instantiate(&connectors, &ports, ScMsgFormat::Text);
    SideChannelManager::thread_init();
    assert!(
        SideChannelManager::get_side_channel(50).is_some(),
        "cc :137 map built for port 50"
    );
    SideChannelManager::thread_term();
    SideChannelManager::term();
}

#[test]
fn thread_term_is_idempotent() {
    // cc :145-:157 thread_term deletes tls_maps; a second call is a no-op
    SideChannelManager::pre_config_init();
    SideChannelManager::thread_init();
    SideChannelManager::thread_term();
    SideChannelManager::thread_term(); // cc :147 if (tls_maps) — already null
    SideChannelManager::term();
}