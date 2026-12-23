//! Phase 2 unit 27 — `src/side_channel/side_channel_module.rs` (55 L → 10.5 KB).
//!
//! Provenance identity tests:
//! - ground `side_channel_module.h` (64 L, md5 `e90a8fc9c248276c0296e6d4d2317c95`)
//! - ground `side_channel_module.cc` (151 L, md5 `50217d033df3c46c10f8f3b0d393b834`)
//!
//! Behavior legs (ground-faithful):
//! - ctor: config == nullptr (h :61), sc_stats zeroed
//! - begin: builds config (cc :119-:127)
//! - set: the 3-arm dispatcher (format / connector / ports, cc :99-:117)
//! - end: idx==0 OR fqn=="side_channel.connectors" → true (cc :131-:132);
//!   else validate→instantiate→delete seams (cc :134-:149)
//! - get_pegs → simple_pegs (h :52-:53), get_usage GLOBAL (h :57-:58)

use std::io::Read;
use std::path::Path;

use snort3::framework::counts::CountType;
use snort3::framework::value::Value;
use snort3::side_channel::side_channel_module::{
    ScMsgFormat, SideChannelModule, SIMPLE_PEGS, SC_PARAMS, SIDECHANNEL_HELP, SIDECHANNEL_NAME,
};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(p: &Path) -> Vec<u8> {
    let mut f = std::fs::File::open(p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e));
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).unwrap();
    buf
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
fn GROUND_MODULE_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/side_channel/side_channel_module.h", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_MODULE_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/side_channel/side_channel_module.cc", ground_base())).as_str()
}
const GROUND_MODULE_H_MD5: &str = "e90a8fc9c248276c0296e6d4d2317c95";
const GROUND_MODULE_CC_MD5: &str = "50217d033df3c46c10f8f3b0d393b834";

#[test]
fn ground_module_h_is_read_only() {
    let bytes = read(Path::new(GROUND_MODULE_H()));
    assert_eq!(
        md5_hex(&bytes),
        GROUND_MODULE_H_MD5,
        "ground side_channel_module.h changed — re-scout"
    );
    assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 64);
}

#[test]
fn ground_module_cc_is_read_only() {
    let bytes = read(Path::new(GROUND_MODULE_CC()));
    assert_eq!(
        md5_hex(&bytes),
        GROUND_MODULE_CC_MD5,
        "ground side_channel_module.cc changed — re-scout"
    );
    assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 151);
}

#[test]
fn ctor_defaults_match_ground() {
    // h :61 config = nullptr; sc_stats zeroed.
    let m = SideChannelModule::new();
    assert!(m.config.is_none(), "h :61 config = nullptr");
    assert_eq!(m.sc_stats.total_packets, 0);
}

#[test]
fn begin_builds_config() {
    // cc :119-:127 config = new SideChannelConfig if null; return true.
    let mut m = SideChannelModule::new();
    assert!(m.begin(), "cc :126 begin returns true");
    assert!(m.config.is_some(), "cc :123 config built");
    let cfg = m.config.as_ref().unwrap();
    assert!(cfg.connectors.is_empty());
    assert!(cfg.ports.is_none(), "h :32 ports = nullptr initially");
    assert_eq!(cfg.format, ScMsgFormat::Binary, "h :34 format = BINARY");
}

#[test]
fn begin_is_idempotent() {
    // cc :121 if (!config) — a second begin does NOT rebuild.
    let mut m = SideChannelModule::new();
    assert!(m.begin());
    let cfg_ptr = m.config.as_ref().unwrap() as *const _;
    assert!(m.begin());
    let cfg_ptr2 = m.config.as_ref().unwrap() as *const _;
    assert_eq!(cfg_ptr, cfg_ptr2, "cc :121 idempotent begin");
}

#[test]
fn set_format_arm() {
    // cc :103-:104 config->format = (ScMsgFormat)v.get_uint8()
    let mut m = SideChannelModule::new();
    assert!(m.begin());
    let mut v = Value::from_u64(1); // TEXT
    v.set_param(&SC_PARAMS[3]);
    assert!(m.set(&mut v));
    assert_eq!(m.config.as_ref().unwrap().format, ScMsgFormat::Text, "cc :104");
}

#[test]
fn set_connector_arm() {
    // cc :106-:107 config->connectors.emplace_back(...)
    let mut m = SideChannelModule::new();
    assert!(m.begin());
    let mut v = Value::from_str("conn_alpha");
    v.set_param(&SC_PARAMS[2]);
    assert!(m.set(&mut v));
    let cfg = m.config.as_ref().unwrap();
    assert_eq!(cfg.connectors.len(), 1, "cc :107 one connector");
    assert_eq!(cfg.connectors[0], "conn_alpha");
}

#[test]
fn set_ports_arm() {
    // cc :109-:114 if (!config->ports) config->ports = new PortBitSet; v.get_bits(...)
    let mut m = SideChannelModule::new();
    assert!(m.begin());
    // get_bits asserts len == list.size() (65536); build a full-size bit string.
    let bits = format!("{}{}", "1", "0".repeat(65535));
    let mut v = Value::from_str(&bits);
    v.set_param(&SC_PARAMS[0]);
    assert!(m.set(&mut v));
    let cfg = m.config.as_ref().unwrap();
    assert!(cfg.ports.is_some(), "cc :112 ports built");
    assert!(cfg.ports.as_ref().unwrap().count() == 1, "cc :113 one bit set");
}

#[test]
fn set_without_begin_returns_false() {
    // cc :101 assert(config) guard (Rust null guard).
    let mut m = SideChannelModule::new();
    let mut v = Value::from_u64(1);
    v.set_param(&SC_PARAMS[3]);
    assert!(!m.set(&mut v), "null config guard");
}

#[test]
fn end_idx_zero_returns_true() {
    // cc :131-:132 if ((idx == 0) || ...) return true;
    let mut m = SideChannelModule::new();
    assert!(m.begin());
    assert!(m.end("side_channel", 0), "cc :131 idx==0 → true");
}

#[test]
fn end_connectors_fqn_returns_true() {
    // cc :131 fqn=="side_channel.connectors" → true.
    let mut m = SideChannelModule::new();
    assert!(m.begin());
    assert!(
        m.end("side_channel.connectors", 3),
        "cc :131 connectors fqn → true"
    );
}

#[test]
fn end_other_fqn_validate_fails_returns_false() {
    // cc :134-:139 validate_config(config) fails (empty connectors after
    // begin() with no set calls) → delete config; return false.
    let mut m = SideChannelModule::new();
    assert!(m.begin());
    assert!(!m.end("side_channel.other", 2), "cc :137 validate_config fails (empty connectors) -> false");
    assert!(m.config.is_none(), "cc :137 config deleted");
}

#[test]
fn end_null_config_returns_false() {
    // The Rust null-config guard (ground would UB at cc :134).
    let mut m = SideChannelModule::new();
    assert!(!m.end("side_channel.other", 2), "null config guard");
}

#[test]
fn pegs_table_is_simple_pegs() {
    // h :52-:53 get_pegs → simple_pegs; the Rust slice drops END.
    assert_eq!(SIMPLE_PEGS.len(), 2, "1 Sum row + END terminator");
    assert_eq!(SIMPLE_PEGS[0].peg_type, CountType::Sum);
    assert_eq!(SIMPLE_PEGS[0].name, "packets");
    assert_eq!(SIMPLE_PEGS[1].peg_type, CountType::End);
}

#[test]
fn params_table_is_four_rows_plus_terminator() {
    // cc :47-:62 the 4 rows + terminator.
    assert_eq!(SC_PARAMS.len(), 5, "4 rows + terminator");
    assert_eq!(SC_PARAMS[0].name, Some("ports"));
    assert_eq!(SC_PARAMS[1].name, Some("connectors"));
    assert_eq!(SC_PARAMS[2].name, Some("connector"));
    assert_eq!(SC_PARAMS[3].name, Some("format"));
    assert!(SC_PARAMS[4].name.is_none(), "cc :61 terminator");
}

#[test]
fn module_identity_constants() {
    // h :27-:28 SIDECHANNEL_NAME / SIDECHANNEL_HELP.
    assert_eq!(SIDECHANNEL_NAME, "side_channel");
    assert_eq!(SIDECHANNEL_HELP, "implement the side-channel asynchronous messaging subsystem");
}

#[test]
fn sc_msg_format_enum() {
    // side_channel.h :44-:47 BINARY=0, TEXT=1.
    assert_eq!(ScMsgFormat::Binary as u8, 0);
    assert_eq!(ScMsgFormat::Text as u8, 1);
    assert_eq!(ScMsgFormat::from_u8(0), ScMsgFormat::Binary);
    assert_eq!(ScMsgFormat::from_u8(1), ScMsgFormat::Text);
    assert_eq!(ScMsgFormat::from_u8(255), ScMsgFormat::Binary, "cc :104 default arm");
}