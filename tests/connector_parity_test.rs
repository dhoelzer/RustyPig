//! Row 127 twin — framework/connector.h (197 L / 5527 B) parity.
//! Ground-header md5 identity + line counts + the connector family
//! faces (msg/config/direction/id/common/api-record) + the fold-posture.

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn md5_hex(bytes: &[u8]) -> String {
    // the era twin's std-only m-d-5 (the h-l-p/a-c-m-d pre-c-e-d-e-n-t face)
    md5_rust(bytes)
}

fn md5_rust(input: &[u8]) -> String {
    // minimal std-only MD5 (the 24-era twins' sh-ape re-r-idd-en)
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let kk: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * (2u64.pow(32) as f64)) as u32)
        .collect();
    let mut msg = input.to_vec();
    let bitlen = (input.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    let mut a0 = 0x67452301u32;
    let mut b0 = 0xefcdab89u32;
    let mut c0 = 0x98badcfeu32;
    let mut d0 = 0x10325476u32;
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | ((!b) & d), i),
                1 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f2 = f
                .wrapping_add(a)
                .wrapping_add(kk[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        d0 = d0.wrapping_add(d);
        c0 = c0.wrapping_add(c);
    }
    let mut out = String::new();
    for v in [a0, b0, c0, d0] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn ground(rel: &str) -> String {
    read(&format!("{}/src/{rel}", ground_base()))
}

const H_REL: &str = "framework/connector.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "0bb9582ca891410522c589c291879d92");
    // line count (wc -l authoritative): 197
    assert_eq!(ground(H_REL).lines().count(), 197);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/framework/connector.rs");
    assert!(landing.contains("0bb9582ca891410522c589c291879d92"), "the landing doc cites the ground md5");
    assert!(landing.contains("197 L, md5"), "the landing doc cites the ground line count");
}

/// The connector family faces: Direction (4 arms), ConnectorId
/// (Named/Numeric + NULL sentinel), ConnectorMsg (the owned buffer
/// face), ConnectorConfig (direction + name), ConnectorCommon (the
/// config-set holder), ConnectorApiRecord (the fold-posture api seat).
#[test]
fn connector_family_faces() {
    let landing = read("/opt/data/snort3-rust/src/framework/connector.rs");
    // Direction enum (h:106-112)
    assert!(landing.contains("pub enum Direction"), "Direction enum");
    assert!(landing.contains("ConnUndefined"), "CONN_UNDEFINED arm");
    assert!(landing.contains("ConnReceive"), "CONN_RECEIVE arm");
    assert!(landing.contains("ConnTransmit"), "CONN_TRANSMIT arm");
    assert!(landing.contains("ConnDuplex"), "CONN_DUPLEX arm");
    // ConnectorId (h:114)
    assert!(landing.contains("pub enum ConnectorId"), "ConnectorId enum");
    assert!(landing.contains("Named(&'static str)"), "Named variant");
    assert!(landing.contains("Numeric(i32)"), "Numeric variant");
    assert!(landing.contains("ConnectorId::NULL") || landing.contains("NULL: ConnectorId"), "NULL sentinel");
    // ConnectorMsg (h:50-101)
    assert!(landing.contains("pub struct ConnectorMsg"), "ConnectorMsg struct");
    assert!(landing.contains("fn get_data"), "get_data face");
    assert!(landing.contains("fn get_content"), "get_content face");
    assert!(landing.contains("fn get_length"), "get_length face");
    assert!(landing.contains("fn get_content_length"), "get_content_length face");
    assert!(landing.contains("fn owns"), "owns face");
    // ConnectorConfig (h:147-155)
    assert!(landing.contains("pub struct ConnectorConfig"), "ConnectorConfig struct");
    assert!(landing.contains("pub direction: Direction"), "direction field");
    assert!(landing.contains("pub connector_name: String"), "connector_name field");
    // Connector trait (h:103-145)
    assert!(landing.contains("pub trait Connector"), "Connector trait");
    assert!(landing.contains("fn transmit_message"), "transmit_message face");
    assert!(landing.contains("fn receive_message"), "receive_message face");
    assert!(landing.contains("fn flush"), "flush face");
    assert!(landing.contains("fn reinit"), "reinit face");
    assert!(landing.contains("fn get_connector_direction"), "get_connector_direction face");
    assert!(landing.contains("fn get_connector_name"), "get_connector_name face");
    // ConnectorCommon (h:164-174)
    assert!(landing.contains("pub struct ConnectorCommon"), "ConnectorCommon struct");
    assert!(landing.contains("pub config_set: Vec<ConnectorConfig>"), "config_set field");
    // ConnectorApiRecord (h:182-194) — the fold posture
    assert!(landing.contains("pub struct ConnectorApiRecord"), "ConnectorApiRecord struct");
    assert!(landing.contains("pub ptype: u32"), "BaseApi fold: ptype");
    assert!(landing.contains("pub api_version: u32"), "BaseApi fold: api_version");
    assert!(landing.contains("pub flags: u32"), "connector flags seat");
    assert!(landing.contains("pub pinit: bool"), "fn-slot presence: pinit");
    assert!(landing.contains("pub pterm: bool"), "fn-slot presence: pterm");
    assert!(landing.contains("pub tinit: bool"), "fn-slot presence: tinit");
    assert!(landing.contains("pub tterm: bool"), "fn-slot presence: tterm");
    assert!(landing.contains("pub ctor: bool"), "fn-slot presence: ctor");
    assert!(landing.contains("pub dtor: bool"), "fn-slot presence: dtor");
}

/// The API version constant (h:40): `(29 << 16) | 5` = 1900549.
#[test]
fn api_version_constant() {
    let landing = read("/opt/data/snort3-rust/src/framework/connector.rs");
    assert!(landing.contains("pub const CONNECTOR_API_VERSION: u32 = (29 << 16) | 5;"), "API version constant");
    // Verify the arithmetic: (29 << 16) | 5 = 1900544 + 5 = 1900549
    assert_eq!((29u32 << 16) | 5, 1_900_549);
}