//! Standard connector parity — ground `connectors/std_connector/std_connector.h` (row 196).
//!
//! The C header declares the classes `StdConnectorConfig` (h:46-51), `StdConnectorModule` (h:57-83),
//! `StdConnectorCommon` (h:89-95), and `StdConnector` (h:97-112).

use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn std_connector_functional() {
    // The C classes StdConnectorConfig, StdConnectorModule, StdConnectorCommon, and StdConnector exist.
    let landing = read("/opt/data/snort3-rust/src/connectors/std_connector/connector.rs");
    assert!(landing.contains("pub struct StdConnectorConfig"));
    assert!(landing.contains("pub struct StdConnectorModule"));
    assert!(landing.contains("pub struct StdConnectorCommon"));
    assert!(landing.contains("pub struct StdConnector"));
}

#[test]
fn std_connector_faces() {
    // The C config has fields buffer_size, buffer, and output.
    let landing = read("/opt/data/snort3-rust/src/connectors/std_connector/connector.rs");
    assert!(landing.contains("pub buffer_size: u32"));
    assert!(landing.contains("pub buffer: *mut c_void"));
    assert!(landing.contains("pub output: String"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/connectors/std_connector/connector.rs");
    assert!(landing.contains("std_connector.h"));
    assert!(landing.contains("112 L"));
    assert!(landing.contains("md5 ec7cb5eab441d57e7410dedf0ec21d9f"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read("/opt/data/snort3-src/src/connectors/std_connector/std_connector.h");
    assert!(ground.contains("#ifndef STD_CONNECTOR_H"));
    assert!(ground.contains("class StdConnectorConfig"));
    assert!(ground.contains("class StdConnectorModule"));
    assert!(ground.contains("#endif"));
}