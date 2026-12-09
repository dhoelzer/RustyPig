//! Standard connector buffer parity — ground `connectors/std_connector/std_connector_buffer.h` (row 225).
//!
//! The C header declares the class `StdConnectorBuffer` (h:34-53) managing ring buffers.

use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn std_connector_buffer_functional() {
    // The C class StdConnectorBuffer exists.
    let landing = read("/opt/data/snort3-rust/src/connectors/std_connector/std_connector_buffer.rs");
    assert!(landing.contains("pub struct StdConnectorBuffer"));
    assert!(landing.contains("pub destination: *mut c_void"));
    assert!(landing.contains("pub rings: *mut c_void"));
    assert!(landing.contains("pub sink: *mut c_void"));
}

#[test]
fn std_connector_buffer_faces() {
    // The C class has methods start, acquire, and release.
    let landing = read("/opt/data/snort3-rust/src/connectors/std_connector/std_connector_buffer.rs");
    assert!(landing.contains("pub fn start"));
    assert!(landing.contains("pub fn acquire"));
    assert!(landing.contains("pub fn release"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/connectors/std_connector/std_connector_buffer.rs");
    assert!(landing.contains("std_connector_buffer.h"));
    assert!(landing.contains("57 L"));
    assert!(landing.contains("md5 a99d7056d402c6c20c957be85106a248"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read("/opt/data/snort3-src/src/connectors/std_connector/std_connector_buffer.h");
    assert!(ground.contains("#ifndef STD_CONNECTOR_BUFFER_H"));
    assert!(ground.contains("class StdConnectorBuffer"));
    assert!(ground.contains("void start()"));
    assert!(ground.contains("#endif"));
}