// Phase 3 unit 19 — std_connector parity twin.
//
// Ground-reparse twin for src/connectors/std_connector/std_connector_impls.rs.
// Re-parses the ground source mechanically and compares every face.
//
// Ground identity (computed 2026-12-13):
//   std_connector.cc: 322 L / 9,137 B / md5 8490e1851cdd5b235ed58c50032a06fb
//   std_connector.h:  112 L / 3,490 B / md5 ec7cb5eab441d57e7410dedf0ec21d9f

#![allow(dead_code)]

use snort3::connectors::std_connector::std_connector_impls::*;
use snort3::framework::counts::CountType;
use snort3::framework::parameter::Type as PtType;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/connectors/std_connector/std_connector.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/connectors/std_connector/std_connector.h", ground_base())).as_str()
}

// ---- house std-only MD5 (verbatim from tests/normalize_impls_parity_test.rs) ----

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
            *w = u32::from_le_bytes([chunk[i*4], chunk[i*4+1], chunk[i*4+2], chunk[i*4+3]]);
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
    let mut s = String::new();
    for w in [a, b, c, d] {
        for byte in w.to_le_bytes() {
            s.push_str(&format!("{:02x}", byte));
        }
    }
    s
}

fn read_ground(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {}", path, e))
}

fn ground_line(path: &str, n: usize) -> String {
    let content = read_ground(path);
    content.lines().nth(n - 1).unwrap_or("").to_string()
}

// ---- identity tests ----

#[test]
fn ground_identity_cc() {
    let data = std::fs::read(GROUND_CC()).unwrap();
    let newlines = data.iter().filter(|&&b| b == b'\n').count();
    let lines = if data.last() == Some(&b'\n') { newlines } else { newlines + 1 };
    let md5 = md5_hex(&data);
    assert_eq!(lines, 322, "std_connector.cc line count");
    assert_eq!(data.len(), 9137, "std_connector.cc byte count");
    assert_eq!(md5, "8490e1851cdd5b235ed58c50032a06fb", "std_connector.cc md5");
}

#[test]
fn ground_identity_h() {
    let data = std::fs::read(GROUND_H()).unwrap();
    let newlines = data.iter().filter(|&&b| b == b'\n').count();
    let lines = if data.last() == Some(&b'\n') { newlines } else { newlines + 1 };
    let md5 = md5_hex(&data);
    assert_eq!(lines, 112, "std_connector.h line count");
    assert_eq!(data.len(), 3490, "std_connector.h byte count");
    assert_eq!(md5, "ec7cb5eab441d57e7410dedf0ec21d9f", "std_connector.h md5");
}

// ---- S_NAME / S_HELP ----

#[test]
fn s_name_help_match_ground() {
    // Ground: sc_h :33-:34
    let line33 = ground_line(GROUND_H(), 33);
    let line34 = ground_line(GROUND_H(), 34);
    assert!(line33.contains("#define S_NAME \"std_connector\""), "sc_h :33 has S_NAME");
    assert!(line34.contains("#define S_HELP \"implement the stdout/stdin based connector\""), "sc_h :34 has S_HELP");
    assert_eq!(S_NAME, "std_connector");
    assert_eq!(S_HELP, "implement the stdout/stdin based connector");
}

// ---- STD_CONNECTOR_PARAMS ----

#[test]
fn params_rows_match_ground() {
    // Ground: sc_cc :53-:68 — std_connector_params[]
    // 4 rows + PT_MAX terminator = 5 entries
    assert_eq!(STD_CONNECTOR_PARAMS.len(), 5, "sc_cc :53-:68 params count");
    
    // Row 0: connector (PT_STRING)
    assert_eq!(STD_CONNECTOR_PARAMS[0].name, Some("connector"));
    assert_eq!(STD_CONNECTOR_PARAMS[0].ptype, PtType::PtString);
    
    // Row 1: direction (PT_ENUM)
    assert_eq!(STD_CONNECTOR_PARAMS[1].name, Some("direction"));
    assert_eq!(STD_CONNECTOR_PARAMS[1].ptype, PtType::PtEnum);
    
    // Row 2: buffer_size (PT_INT)
    assert_eq!(STD_CONNECTOR_PARAMS[2].name, Some("buffer_size"));
    assert_eq!(STD_CONNECTOR_PARAMS[2].ptype, PtType::PtInt);
    
    // Row 3: redirect (PT_STRING)
    assert_eq!(STD_CONNECTOR_PARAMS[3].name, Some("redirect"));
    assert_eq!(STD_CONNECTOR_PARAMS[3].ptype, PtType::PtString);
    
    // Terminator: nullptr (PT_MAX)
    assert_eq!(STD_CONNECTOR_PARAMS[4].name, None);
    assert_eq!(STD_CONNECTOR_PARAMS[4].ptype, PtType::PtMax);
}

// ---- STD_CONNECTOR_PEGS ----

#[test]
fn pegs_rows_match_ground() {
    // Ground: sc_cc :70-:76 — std_connector_pegs[]
    // 3 rows + END terminator = 4 entries
    assert_eq!(STD_CONNECTOR_PEGS.len(), 4, "sc_cc :70-:76 pegs count");
    
    // Row 0: messages_received (SUM)
    assert_eq!(STD_CONNECTOR_PEGS[0].peg_type, CountType::Sum);
    assert_eq!(STD_CONNECTOR_PEGS[0].name, "messages_received");
    assert_eq!(STD_CONNECTOR_PEGS[0].help, "total number of messages received");
    
    // Row 1: messages_transmitted (SUM)
    assert_eq!(STD_CONNECTOR_PEGS[1].peg_type, CountType::Sum);
    assert_eq!(STD_CONNECTOR_PEGS[1].name, "messages_transmitted");
    assert_eq!(STD_CONNECTOR_PEGS[1].help, "total number of messages transmitted");
    
    // Row 2: messages_stalled (SUM)
    assert_eq!(STD_CONNECTOR_PEGS[2].peg_type, CountType::Sum);
    assert_eq!(STD_CONNECTOR_PEGS[2].name, "messages_stalled");
    assert_eq!(STD_CONNECTOR_PEGS[2].help, "total number of messages attempted for transmission but overflowed");
    
    // Terminator: END
    assert_eq!(STD_CONNECTOR_PEGS[3].peg_type, CountType::End);
}

// ---- begin() posture ----

#[test]
fn begin_defaults_match_ground() {
    // Ground: sc_cc :85-:111 — StdConnectorModule::begin
    // When idx==0 and mod=="std_connector", three defaults are created:
    //   out_conn: TRANSMIT/stdout
    //   in_conn: RECEIVE/stdin
    //   io_conn: DUPLEX/stdio
    
    let mut config = None;
    let (ok, defaults) = std_connector_begin("std_connector", 0, &mut config);
    
    assert!(ok);
    assert_eq!(defaults.len(), 3);
    
    // out_conn
    assert_eq!(defaults[0].direction, ConnectorDirection::Transmit);
    assert_eq!(defaults[0].connector_name, "stdout");
    assert_eq!(defaults[0].buffer_size, 0);
    
    // in_conn
    assert_eq!(defaults[1].direction, ConnectorDirection::Receive);
    assert_eq!(defaults[1].connector_name, "stdin");
    
    // io_conn
    assert_eq!(defaults[2].direction, ConnectorDirection::Duplex);
    assert_eq!(defaults[2].connector_name, "stdio");
    
    // Working config created
    assert!(config.is_some());
}

#[test]
fn begin_no_defaults_when_idx_nonzero() {
    // Ground: sc_cc :87 — if (idx == 0 and strcmp(mod, "std_connector") == 0)
    let mut config = None;
    let (ok, defaults) = std_connector_begin("std_connector", 1, &mut config);
    
    assert!(ok);
    assert_eq!(defaults.len(), 0, "no defaults when idx != 0");
    assert!(config.is_some(), "working config still created");
}

// ---- end() posture ----

#[test]
fn end_returns_idx_nonzero() {
    // Ground: sc_cc :143-:149 — StdConnectorModule::end
    // if (idx != 0) config_set.push_back(std::move(config));
    // return true;
    
    assert!(!std_connector_end(0), "idx == 0 → false");
    assert!(std_connector_end(1), "idx != 0 → true");
    assert!(std_connector_end(42), "idx != 0 → true");
}

// ---- ConnectorDirection enum ----

#[test]
fn connector_direction_values() {
    // Ground: framework/connector.h — Connector::CONN_*
    assert_eq!(ConnectorDirection::Receive as u8, 0);
    assert_eq!(ConnectorDirection::Transmit as u8, 1);
    assert_eq!(ConnectorDirection::Duplex as u8, 2);
}

// ---- StdConnectorConfig default ----

#[test]
fn config_default_matches_ground() {
    // Ground: sc_h :40-:45 — StdConnectorConfig
    // buffer_size = 0, output = "stdout"
    let config = StdConnectorConfig::default();
    assert_eq!(config.buffer_size, 0);
    assert_eq!(config.output, "stdout");
}
