//! PDF file decompression — `decompress/file_decomp_pdf.h` (row 166).
//!
//! Ground: `decompress/file_decomp_pdf.h` (94 L, md5 9c3960a65bf4b4d40a7135ebd64498bd).
//! Author: Ed Borgoyn

/// PDF decompression states (h:33-38).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PdfState {
    New = 0,
    LocateStream = 1,
    InitStream = 2,
    ProcessStream = 3,
}

/// PDF parse stack entry (h:40-43).
#[derive(Debug, Clone, Copy)]
pub struct PdfParseStack {
    pub state: u8,
    pub sub_state: u8,
}

/// PDF parser context (h:45-59).
pub struct PdfParse {
    pub xref_tok: *const u8,
    pub obj_number: u32,
    pub gen_number: u32,
    pub parse_stack_index: u8,
    pub sub_state: u8,
    pub state: u8,
    pub dict_nesting_cnt: u8,
    pub elem_index: u8,
    pub filter_spec_index: u8,
    pub elem_buf: [u8; 12],
    pub filter_spec_buf: [u8; 41],
    pub parse_stack: [PdfParseStack; 12],
}

/// PDF file decompressor (h:69-76).
pub struct FileDecompPdf {
    pub decomp_type: u8,
    pub state: PdfState,
}

impl FileDecompPdf {
    /// Create a new PDF decompressor.
    pub fn new() -> Self {
        Self {
            decomp_type: 0,
            state: PdfState::New,
        }
    }
}

impl Default for FileDecompPdf {
    fn default() -> Self {
        Self::new()
    }
}
