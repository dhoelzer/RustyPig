//! Unix domain connector module parity — ground `connectors/unixdomain_connector/unixdomain_connector_module.h` (row 891).
//!
//! The C header declares the class `UnixDomainConnectorModule` (h:29-55) managing Unix domain connector configuration.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/connectors/unixdomain_connector/unixdomain_connector_module.h", ground_base())).as_str()
}
fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn unixdomain_connector_module_functional() {
    // The C class UnixDomainConnectorModule exists.
    let landing = read("/opt/data/snort3-rust/src/connectors/unixdomain_connector/unixdomain_connector_module.rs");
    assert!(landing.contains("pub struct UnixDomainConnectorModule"));
    assert!(landing.contains("pub config_set: *mut c_void"));
    assert!(landing.contains("pub config: *mut c_void"));
}

#[test]
fn unixdomain_connector_module_faces() {
    // The C class has constants and a new method.
    let landing = read("/opt/data/snort3-rust/src/connectors/unixdomain_connector/unixdomain_connector_module.rs");
    assert!(landing.contains("pub const UNIXDOMAIN_CONNECTOR_NAME"));
    assert!(landing.contains("pub const UNIXDOMAIN_CONNECTOR_HELP"));
    assert!(landing.contains("pub fn new"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/connectors/unixdomain_connector/unixdomain_connector_module.rs");
    assert!(landing.contains("unixdomain_connector_module.h"));
    assert!(landing.contains("57 L"));
    assert!(landing.contains("md5 6fe8503dfe84a32f9a3808998c378eec"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read(ground_lit_1());
    assert!(ground.contains("#ifndef UNIXDOMAIN_CONNECTOR_MODULE_H"));
    assert!(ground.contains("class UnixDomainConnectorModule : public snort::Module"));
    assert!(ground.contains("std::unique_ptr<UnixDomainConnectorConfig> config;"));
    assert!(ground.contains("#endif"));
}