//! SWF file decompression — `decompress/file_decomp_swf.h` (row 167).
//!
//! Ground: `decompress/file_decomp_swf.h` (87 L, md5 e2427521a8d5d891c95203c9b2387a64).
//! Author: Ed Borgoyn

/// SWF decompression states (h:50-55).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SwfState {
    New = 0,
    GetHeader = 1,
    ProcHeader = 2,
    Data = 3,
}

/// SWF file decompressor (h:57-65).
pub struct FileDecompSwf {
    pub header_bytes: [u8; 14],
    pub state: SwfState,
    pub header_len: u8,
    pub header_cnt: u8,
}

impl FileDecompSwf {
    /// Create a new SWF decompressor.
    pub fn new() -> Self {
        Self {
            header_bytes: [0; 14],
            state: SwfState::New,
            header_len: 0,
            header_cnt: 0,
        }
    }
}

impl Default for FileDecompSwf {
    fn default() -> Self {
        Self::new()
    }
}
