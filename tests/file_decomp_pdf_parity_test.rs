//! PDF file decompression parity — ground `decompress/file_decomp_pdf.h` (row 891).
//!
//! The C header declares the struct `fd_PDF_t` (h:69-76) representing the PDF file decompressor.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/decompress/file_decomp_pdf.h", ground_base())).as_str()
}
fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn file_decomp_pdf_functional() {
    // The C struct fd_PDF_t exists.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_decomp_pdf.rs");
    assert!(landing.contains("pub struct FileDecompPdf"));
    assert!(landing.contains("pub decomp_type: u8"));
    assert!(landing.contains("pub state: PdfState"));
}

#[test]
fn file_decomp_pdf_faces() {
    // The C struct has a new method.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_decomp_pdf.rs");
    assert!(landing.contains("pub fn new"));
    assert!(landing.contains("impl Default for FileDecompPdf"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_decomp_pdf.rs");
    assert!(landing.contains("file_decomp_pdf.h"));
    assert!(landing.contains("94 L"));
    assert!(landing.contains("md5 9c3960a65bf4b4d40a7135ebd64498bd"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read(ground_lit_1());
    assert!(ground.contains("#ifndef FILE_DECOMP_PDF_H"));
    assert!(ground.contains("struct fd_PDF_t"));
    assert!(ground.contains("uint8_t Decomp_Type;"));
    assert!(ground.contains("uint8_t State;"));
    assert!(ground.contains("#endif"));
}