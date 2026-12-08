//! ZIP file decompression — `decompress/file_decomp_zip.h` (row 168).
//!
//! Ground: `decompress/file_decomp_zip.h` (118 L, md5 939e421bb5b8cd7c093f3ef0d4810dd5).
//! Author: Brandon Stultz

/// ZIP decompression states (h:47-78).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ZipState {
    LH = 0,
    Bitflag = 1,
    Method = 2,
    Compsize = 3,
    FilenameLen = 4,
    ExtrainfoLen = 5,
    Filename = 6,
    OLEFile = 7,
    InflateInit = 8,
    Inflate = 9,
    Search = 10,
    Skip = 11,
}

/// ZIP file decompressor (h:80-104).
pub struct FileDecompZip {
    pub progress: u32,
    pub local_header: u32,
    pub bitflag: u16,
    pub data_descriptor: bool,
    pub method: u16,
    pub compressed_size: u32,
    pub filename_length: u16,
    pub extra_length: u16,
    pub file_name: *const u8,
    pub index: u32,
    pub state: ZipState,
    pub length: u32,
    pub next: ZipState,
    pub next_length: u32,
}

impl FileDecompZip {
    /// Create a new ZIP decompressor.
    pub fn new() -> Self {
        Self {
            progress: 0,
            local_header: 0,
            bitflag: 0,
            data_descriptor: false,
            method: 0,
            compressed_size: 0,
            filename_length: 0,
            extra_length: 0,
            file_name: std::ptr::null(),
            index: 0,
            state: ZipState::LH,
            length: 0,
            next: ZipState::LH,
            next_length: 0,
        }
    }
}

impl Default for FileDecompZip {
    fn default() -> Self {
        Self::new()
    }
}
