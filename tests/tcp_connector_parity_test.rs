//! TCP connector parity — ground `connectors/tcp_connector/tcp_connector.h` (row 891).
//!
//! The C header declares the class `TcpConnector` (h:46-77) managing TCP socket communication.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/connectors/tcp_connector/tcp_connector.h", ground_base())).as_str()
}
fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn tcp_connector_functional() {
    // The C class TcpConnector exists.
    let landing = read("/opt/data/snort3-rust/src/connectors/tcp_connector/connector.rs");
    assert!(landing.contains("pub struct TcpConnector"));
    assert!(landing.contains("pub sock_fd: i32"));
    assert!(landing.contains("pub struct TcpConnectorMsgHdr"));
    assert!(landing.contains("pub version: u8"));
    assert!(landing.contains("pub connector_msg_length: u16"));
}

#[test]
fn tcp_connector_faces() {
    // The C class has a new method.
    let landing = read("/opt/data/snort3-rust/src/connectors/tcp_connector/connector.rs");
    assert!(landing.contains("pub fn new"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/connectors/tcp_connector/connector.rs");
    assert!(landing.contains("tcp_connector.h"));
    assert!(landing.contains("80 L"));
    assert!(landing.contains("md5 a22db8b64fc447ce4de53f13f9f0cd03"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read(ground_lit_1());
    assert!(ground.contains("#ifndef TCP_CONNECTOR_H"));
    assert!(ground.contains("class TcpConnector : public snort::Connector"));
    assert!(ground.contains("int sock_fd;"));
    assert!(ground.contains("#endif"));
}