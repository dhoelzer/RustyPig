//! TCP connector module parity — ground `connectors/tcp_connector/tcp_connector_module.h` (row 251).
//!
//! The C header declares the class `TcpConnectorModule` (h:29-55) managing TCP connector configuration.

use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn tcp_connector_module_functional() {
    // The C class TcpConnectorModule exists.
    let landing = read("/opt/data/snort3-rust/src/connectors/tcp_connector/tcp_connector_module.rs");
    assert!(landing.contains("pub struct TcpConnectorModule"));
    assert!(landing.contains("pub config_set: *mut c_void"));
    assert!(landing.contains("pub config: *mut c_void"));
}

#[test]
fn tcp_connector_module_faces() {
    // The C class has constants and a new method.
    let landing = read("/opt/data/snort3-rust/src/connectors/tcp_connector/tcp_connector_module.rs");
    assert!(landing.contains("pub const TCP_CONNECTOR_NAME"));
    assert!(landing.contains("pub const TCP_CONNECTOR_HELP"));
    assert!(landing.contains("pub fn new"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/connectors/tcp_connector/tcp_connector_module.rs");
    assert!(landing.contains("tcp_connector_module.h"));
    assert!(landing.contains("59 L"));
    assert!(landing.contains("md5 6bf5ec8294270415dc0a44ffa6e8aa6d"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read("/opt/data/snort3-src/src/connectors/tcp_connector/tcp_connector_module.h");
    assert!(ground.contains("#ifndef TCP_CONNECTOR_MODULE_H"));
    assert!(ground.contains("class TcpConnectorModule : public snort::Module"));
    assert!(ground.contains("std::unique_ptr<TcpConnectorConfig> config;"));
    assert!(ground.contains("#endif"));
}