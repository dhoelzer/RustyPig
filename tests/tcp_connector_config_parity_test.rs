//! TCP connector configuration parity — ground `connectors/tcp_connector/tcp_connector_config.h` (row 891).
//!
//! The C header declares the class `TcpConnectorConfig` (h:25-39) managing TCP connection parameters.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/connectors/tcp_connector/tcp_connector_config.h", ground_base())).as_str()
}
fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn tcp_connector_config_functional() {
    // The C class TcpConnectorConfig exists.
    let landing = read("/opt/data/snort3-rust/src/connectors/tcp_connector/tcp_connector_config.rs");
    assert!(landing.contains("pub struct TcpConnectorConfig"));
    assert!(landing.contains("pub ports: Vec<String>"));
    assert!(landing.contains("pub address: String"));
    assert!(landing.contains("pub setup: TcpConnectorSetup"));
    assert!(landing.contains("pub async_receive: bool"));
}

#[test]
fn tcp_connector_config_faces() {
    // The C class has a new method and enum.
    let landing = read("/opt/data/snort3-rust/src/connectors/tcp_connector/tcp_connector_config.rs");
    assert!(landing.contains("pub fn new"));
    assert!(landing.contains("pub enum TcpConnectorSetup"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/connectors/tcp_connector/tcp_connector_config.rs");
    assert!(landing.contains("tcp_connector_config.h"));
    assert!(landing.contains("44 L"));
    assert!(landing.contains("md5 178af0e138fe285436ac5b2745e1d43b"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read(ground_lit_1());
    assert!(ground.contains("#ifndef TCP_CONNECTOR_CONFIG_H"));
    assert!(ground.contains("class TcpConnectorConfig : public snort::ConnectorConfig"));
    assert!(ground.contains("enum Setup { CALL, ANSWER }"));
    assert!(ground.contains("#endif"));
}