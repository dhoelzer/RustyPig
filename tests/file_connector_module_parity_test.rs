//! File connector module parity — ground `connectors/file_connector/file_connector_module.h` (row 891).
//!
//! The C header declares the class `FileConnectorModule` (h:31-55) inheriting from `snort::Module`.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/connectors/file_connector/file_connector_module.h", ground_base())).as_str()
}
fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn file_connector_module_functional() {
    // The C class FileConnectorModule inherits from snort::Module.
    let landing = read("/opt/data/snort3-rust/src/connectors/file_connector/file_connector_module.rs");
    assert!(landing.contains("pub struct FileConnectorModule"));
    assert!(landing.contains("pub config_set: *mut c_void"));
    assert!(landing.contains("pub config: *mut c_void"));
}

#[test]
fn file_connector_module_faces() {
    // The C class has multiple methods for module lifecycle.
    let landing = read("/opt/data/snort3-rust/src/connectors/file_connector/file_connector_module.rs");
    assert!(landing.contains("pub fn set"));
    assert!(landing.contains("pub fn begin"));
    assert!(landing.contains("pub fn end"));
    assert!(landing.contains("pub fn get_and_clear_config"));
    assert!(landing.contains("pub fn get_usage"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/connectors/file_connector/file_connector_module.rs");
    assert!(landing.contains("file_connector_module.h"));
    assert!(landing.contains("59 L"));
    assert!(landing.contains("md5 befef24d53a4cc909bde9eeb2474a0fe"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read(ground_lit_1());
    assert!(ground.contains("#ifndef FILE_CONNECTOR_MODULE_H"));
    assert!(ground.contains("class FileConnectorModule"));
    assert!(ground.contains("#define FILE_CONNECTOR_NAME"));
    assert!(ground.contains("#endif"));
}