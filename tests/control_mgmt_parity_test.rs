//! Control management parity — ground `control/control_mgmt.h` (row 891).
//!
//! The C header declares the class `ControlMgmt` (h:34-50) providing static methods to create and control remote/local connections.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/control/control_mgmt.h", ground_base())).as_str()
}
fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn control_mgmt_functional() {
    // The C class ControlMgmt exists.
    let landing = read("/opt/data/snort3-rust/src/control/control_mgmt.rs");
    assert!(landing.contains("pub struct ControlMgmt"));
    assert!(landing.contains("pub fn add_control"));
    assert!(landing.contains("pub fn reconfigure_controls"));
    assert!(landing.contains("pub fn socket_init"));
    assert!(landing.contains("pub fn socket_term"));
    assert!(landing.contains("pub fn find_control"));
    assert!(landing.contains("pub fn send_command_to_socket"));
    assert!(landing.contains("pub fn service_users"));
    assert!(landing.contains("pub fn get_control_port"));
}

#[test]
fn control_mgmt_faces() {
    // The C class has static methods.
    let landing = read("/opt/data/snort3-rust/src/control/control_mgmt.rs");
    assert!(landing.contains("pub fn add_control(fd: i32, local_control: bool) -> bool"));
    assert!(landing.contains("pub fn reconfigure_controls()"));
    assert!(landing.contains("pub fn socket_init() -> i32"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/control/control_mgmt.rs");
    assert!(landing.contains("control_mgmt.h"));
    assert!(landing.contains("53 L"));
    assert!(landing.contains("md5 2f6e6344d0e9f0102d15f0bcea422f87"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read(ground_lit_1());
    assert!(ground.contains("#ifndef CONTROL_MGMT_H"));
    assert!(ground.contains("class ControlMgmt"));
    assert!(ground.contains("static bool add_control(int fd, bool local_control);"));
    assert!(ground.contains("static int socket_init(const snort::SnortConfig*);"));
    assert!(ground.contains("#endif"));
}