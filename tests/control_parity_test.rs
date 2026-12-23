//! Control connection parity — ground `control/control.h` (row 891).
//!
//! The C header declares the class `ControlConn` (h:35-102) representing a control connection with a request and shell associated with it.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/control/control.h", ground_base())).as_str()
}
fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn control_functional() {
    // The C class ControlConn exists.
    let landing = read("/opt/data/snort3-rust/src/control/control.rs");
    assert!(landing.contains("pub struct ControlConn"));
    assert!(landing.contains("pub fd: i32"));
    assert!(landing.contains("pub local: bool"));
    assert!(landing.contains("pub removed: bool"));
    assert!(landing.contains("pub registered: bool"));
    assert!(landing.contains("pub closed: bool"));
    assert!(landing.contains("pub write_failed_main: bool"));
    assert!(landing.contains("pub touched: i64"));
    assert!(landing.contains("pub shell: *mut c_void"));
    assert!(landing.contains("pub blocked: i32"));
}

#[test]
fn control_faces() {
    // The C class has a new method.
    let landing = read("/opt/data/snort3-rust/src/control/control.rs");
    assert!(landing.contains("pub fn new"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/control/control.rs");
    assert!(landing.contains("control.h"));
    assert!(landing.contains("105 L"));
    assert!(landing.contains("md5 41fdee32a71003cd95d3ec2c3d9ec5a7"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read(ground_lit_1());
    assert!(ground.contains("#ifndef CONTROL_H"));
    assert!(ground.contains("class ControlConn"));
    assert!(ground.contains("int fd;"));
    assert!(ground.contains("bool local{false};"));
    assert!(ground.contains("#endif"));
}