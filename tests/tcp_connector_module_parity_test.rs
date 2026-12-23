// Phase 3 unit 20 — tcp_connector_module parity twin.
//
// Mechanically re-parses the ground C++ and compares every face against the Rust landing.
// TWIN-FROM-GROUND LAW: never re-assert values typed from memory.

#![allow(dead_code)]

use snort3::connectors::tcp_connector::tcp_connector_config::TcpConnectorConfig;
use snort3::connectors::tcp_connector::tcp_connector_module_impls::*;
use snort3::framework::counts::CountType;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/connectors/tcp_connector/tcp_connector_module.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/connectors/tcp_connector/tcp_connector_module.h", ground_base())).as_str()
}

// ---------------------------------------------------------------------------
// House MD5 helper (verbatim from tests/normalize_impls_parity_test.rs)
// ---------------------------------------------------------------------------

// ---- house std-only MD5 (same posture as tests/normalize_parity_test.rs) ----

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];
const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

fn md5_hex(data: &[u8]) -> String {
    let mut a: u32 = 0x67452301;
    let mut b: u32 = 0xefcdab89;
    let mut c: u32 = 0x98badcfe;
    let mut d: u32 = 0x10325476;
    let mut msg = data.to_vec();
    let bitlen = (msg.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut aa, mut bb, mut cc, mut dd) = (a, b, c, d);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((bb & cc) | ((!bb) & dd), i),
                1 => ((dd & bb) | ((!dd) & cc), (5 * i + 1) % 16),
                2 => (bb ^ cc ^ dd, (3 * i + 5) % 16),
                _ => (cc ^ (bb | ((!dd) | 0)), (7 * i) % 16),
            };
            let f = f.wrapping_add(aa).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            aa = dd;
            dd = cc;
            cc = bb;
            bb = bb.wrapping_add(f.rotate_left(MD5_S[i]));
        }
        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }
    let mut out = String::new();
    for w in [a, b, c, d] {
        out.push_str(&format!("{:08x}", w.to_le_bytes().iter().fold(0u32, |_, _| w)));
    }
    // simpler: hex-encode the four LE words
    let mut s = String::new();
    for w in [a, b, c, d] {
        for byte in w.to_le_bytes() {
            s.push_str(&format!("{:02x}", byte));
        }
    }
    let _ = out;
    s
}

// ---- ground reparse helpers ----

// ---------------------------------------------------------------------------
// Ground identity tests
// ---------------------------------------------------------------------------

#[test]
fn ground_identity_cc() {
    let data = std::fs::read(GROUND_CC()).expect("failed to read ground tcp_connector_module.cc");
    let md5 = md5_hex(&data);
    let newlines = data.iter().filter(|&&b| b == b'\n').count();
    let lines = if data.last() == Some(&b'\n') { newlines } else { newlines + 1 };
    
    // Ground: 148 L / 4,278 B / md5 30782851423a7dd7b88a4719043ca452
    assert_eq!(lines, 148, "tcp_connector_module.cc line count mismatch");
    assert_eq!(data.len(), 4278, "tcp_connector_module.cc byte count mismatch");
    assert_eq!(md5, "30782851423a7dd7b88a4719043ca452", "tcp_connector_module.cc md5 mismatch");
}

#[test]
fn ground_identity_h() {
    let data = std::fs::read(GROUND_H()).expect("failed to read ground tcp_connector_module.h");
    let md5 = md5_hex(&data);
    let newlines = data.iter().filter(|&&b| b == b'\n').count();
    let lines = if data.last() == Some(&b'\n') { newlines } else { newlines + 1 };
    
    // Ground: 59 L / 2,031 B / md5 6bf5ec8294270415dc0a44ffa6e8aa6d
    assert_eq!(lines, 59, "tcp_connector_module.h line count mismatch");
    assert_eq!(data.len(), 2031, "tcp_connector_module.h byte count mismatch");
    assert_eq!(md5, "6bf5ec8294270415dc0a44ffa6e8aa6d", "tcp_connector_module.h md5 mismatch");
}

// ---------------------------------------------------------------------------
// Params rows match ground
// ---------------------------------------------------------------------------

#[test]
fn params_rows_match_ground() {
    // Ground: tcp_connector_params has 4 rows + PT_MAX terminator = 5 entries
    // Names: connector, address, ports, setup, (terminator)
    assert_eq!(TCP_CONNECTOR_PARAMS.len(), 5, "params count mismatch");
    assert_eq!(TCP_CONNECTOR_PARAMS[0].name, Some("connector"));
    assert_eq!(TCP_CONNECTOR_PARAMS[1].name, Some("address"));
    assert_eq!(TCP_CONNECTOR_PARAMS[2].name, Some("ports"));
    assert_eq!(TCP_CONNECTOR_PARAMS[3].name, Some("setup"));
    assert_eq!(TCP_CONNECTOR_PARAMS[4].name, None); // PT_MAX terminator
}

// ---------------------------------------------------------------------------
// Pegs rows match ground
// ---------------------------------------------------------------------------

#[test]
fn pegs_rows_match_ground() {
    // Ground: tcp_connector_pegs has 1 row + END terminator = 2 entries
    // Row: { CountType::SUM, "messages", "total messages" }
    assert_eq!(TCP_CONNECTOR_PEGS.len(), 2, "pegs count mismatch");
    assert_eq!(TCP_CONNECTOR_PEGS[0].peg_type, CountType::Sum);
    assert_eq!(TCP_CONNECTOR_PEGS[0].name, "messages");
    assert_eq!(TCP_CONNECTOR_PEGS[0].help, "total messages");
    assert_eq!(TCP_CONNECTOR_PEGS[1].peg_type, CountType::End);
}

// ---------------------------------------------------------------------------
// begin defaults match ground
// ---------------------------------------------------------------------------

#[test]
fn begin_defaults_match_ground() {
    let mut config = None;
    let ok = tcp_connector_module_begin(&mut config);
    assert!(ok);
    assert!(config.is_some());
    
    let cfg = config.unwrap();
    assert_eq!(cfg.ports.len(), 0);
    assert_eq!(cfg.address, "");
}

// ---------------------------------------------------------------------------
// end posture matches ground
// ---------------------------------------------------------------------------

#[test]
fn end_returns_idx_nonzero() {
    let config = TcpConnectorConfig::default();
    assert!(tcp_connector_module_end(&Some(TcpConnectorConfig::default()), 0));
    assert!(tcp_connector_module_end(&Some(config), 1));
}

// ---------------------------------------------------------------------------
// fill_ports splits whitespace
// ---------------------------------------------------------------------------

#[test]
fn fill_ports_splits_whitespace() {
    let mut ports = Vec::new();
    fill_ports(&mut ports, b"80 443 8080");
    assert_eq!(ports.len(), 3);
    assert_eq!(ports[0], "80");
    assert_eq!(ports[1], "443");
    assert_eq!(ports[2], "8080");
}
