//! File connector config parity — ground `connectors/file_connector/file_connector_config.h` (row 891).
//!
//! The C header declares the class `FileConnectorConfig` (h:28-35) inheriting from `snort::ConnectorConfig`.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/connectors/file_connector/file_connector_config.h", ground_base())).as_str()
}
fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn file_connector_config_functional() {
    // The C class FileConnectorConfig inherits from snort::ConnectorConfig.
    let landing = read("/opt/data/snort3-rust/src/connectors/file_connector/file_connector_config.rs");
    assert!(landing.contains("pub struct FileConnectorConfig"));
    assert!(landing.contains("pub text_format: bool"));
    assert!(landing.contains("pub name: String"));
}

#[test]
fn file_connector_config_faces() {
    // The C class has a constructor that initializes fields.
    let landing = read("/opt/data/snort3-rust/src/connectors/file_connector/file_connector_config.rs");
    assert!(landing.contains("pub fn new()"));
    assert!(landing.contains("text_format: false"));
    assert!(landing.contains("name: String::new()"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/connectors/file_connector/file_connector_config.rs");
    assert!(landing.contains("file_connector_config.h"));
    assert!(landing.contains("40 L"));
    assert!(landing.contains("md5 ad51961c48cdacfa091a25ed4664206b"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read(ground_lit_1());
    assert!(ground.contains("#ifndef FILE_CONNECTOR_CONFIG_H"));
    assert!(ground.contains("class FileConnectorConfig"));
    assert!(ground.contains("#endif"));
}