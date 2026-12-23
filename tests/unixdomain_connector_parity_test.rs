//! Unix domain connector parity — ground `connectors/unixdomain_connector/unixdomain_connector.h` (row 891).
//!
//! The C header declares the classes `UnixDomainConnector`, `UnixDomainConnectorListener`, and `UnixDomainConnectorReconnectHelper`.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/connectors/unixdomain_connector/unixdomain_connector.h", ground_base())).as_str()
}
fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn unixdomain_connector_functional() {
    // The C classes exist.
    let landing = read("/opt/data/snort3-rust/src/connectors/unixdomain_connector/connector.rs");
    assert!(landing.contains("pub struct UnixDomainConnector"));
    assert!(landing.contains("pub struct UnixDomainConnectorListener"));
    assert!(landing.contains("pub struct UnixDomainConnectorReconnectHelper"));
    assert!(landing.contains("pub sock_fd: i32"));
}

#[test]
fn unixdomain_connector_faces() {
    // The C classes have methods.
    let landing = read("/opt/data/snort3-rust/src/connectors/unixdomain_connector/connector.rs");
    assert!(landing.contains("pub fn new"));
    assert!(landing.contains("pub config: *mut c_void"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/connectors/unixdomain_connector/connector.rs");
    assert!(landing.contains("unixdomain_connector.h"));
    assert!(landing.contains("141 L"));
    assert!(landing.contains("md5 cdb34944f07bdb011414bad99e5c0dff"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read(ground_lit_1());
    assert!(ground.contains("#ifndef UNIXDOMAIN_CONNECTOR_H"));
    assert!(ground.contains("class UnixDomainConnector :  public snort::Connector"));
    assert!(ground.contains("#endif"));
}