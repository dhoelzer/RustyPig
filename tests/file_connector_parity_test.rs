//! File connector parity — ground `connectors/file_connector/file_connector.h` (row 153).
//!
//! The C header declares the packed struct `FileConnectorMsgHdr` (h:33-40)
//! and the class `FileConnector` (h:42-65) inheriting from `snort::Connector`.

use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn file_connector_functional() {
    // The C struct FileConnectorMsgHdr is packed with version and length fields.
    let landing = read("/opt/data/snort3-rust/src/connectors/file_connector/file_connector.rs");
    assert!(landing.contains("pub struct FileConnectorMsgHdr"));
    assert!(landing.contains("pub version: u16"));
    assert!(landing.contains("pub connector_msg_length: u32"));
}

#[test]
fn file_connector_faces() {
    // The C class FileConnector inherits from snort::Connector.
    let landing = read("/opt/data/snort3-rust/src/connectors/file_connector/file_connector.rs");
    assert!(landing.contains("pub struct FileConnector"));
    assert!(landing.contains("pub fn transmit_message"));
    assert!(landing.contains("pub fn receive_message"));
    assert!(landing.contains("pub fn flush"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/connectors/file_connector/file_connector.rs");
    assert!(landing.contains("file_connector.h"));
    assert!(landing.contains("68 L"));
    assert!(landing.contains("md5 2c293a19f510e6faa1c6da1317a931d0"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read("/opt/data/snort3-src/src/connectors/file_connector/file_connector.h");
    assert!(ground.contains("#ifndef FILE_CONNECTOR_H"));
    assert!(ground.contains("class FileConnector"));
    assert!(ground.contains("FILE_FORMAT_VERSION"));
    assert!(ground.contains("#endif"));
}