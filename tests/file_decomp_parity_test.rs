//! File decompression parity — ground `decompress/file_decomp.h` (row 262).
//!
//! The C header declares the struct `fd_session_t` (h:104-153) representing the primary file decompression session state context.

use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn file_decomp_functional() {
    // The C struct fd_session_t exists.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_decomp.rs");
    assert!(landing.contains("pub struct FileDecompSession"));
    assert!(landing.contains("pub next_in: *const u8"));
    assert!(landing.contains("pub next_out: *mut u8"));
    assert!(landing.contains("pub avail_in: u32"));
    assert!(landing.contains("pub total_in: u32"));
    assert!(landing.contains("pub avail_out: u32"));
    assert!(landing.contains("pub total_out: u32"));
    assert!(landing.contains("pub compr_depth: u32"));
    assert!(landing.contains("pub decompr_depth: u32"));
    assert!(landing.contains("pub modes: u32"));
    assert!(landing.contains("pub error_event: i32"));
    assert!(landing.contains("pub file_type: u8"));
    assert!(landing.contains("pub decomp_type: u8"));
    assert!(landing.contains("pub sig_state: u8"));
    assert!(landing.contains("pub state: u8"));
    assert!(landing.contains("pub ole_data_ptr: *mut u8"));
    assert!(landing.contains("pub ole_data_len: u32"));
    assert!(landing.contains("pub vba_analysis: bool"));
}

#[test]
fn file_decomp_faces() {
    // The C struct has a new method.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_decomp.rs");
    assert!(landing.contains("pub fn new"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_decomp.rs");
    assert!(landing.contains("file_decomp.h"));
    assert!(landing.contains("329 L"));
    assert!(landing.contains("md5 86844951e959dd227ea8a42a1bfc4e24"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read("/opt/data/snort3-src/src/decompress/file_decomp.h");
    assert!(ground.contains("#ifndef FILE_DECOMP_H"));
    assert!(ground.contains("struct fd_session_t"));
    assert!(ground.contains("const uint8_t* Next_In;"));
    assert!(ground.contains("uint8_t* Next_Out;"));
    assert!(ground.contains("#endif"));
}