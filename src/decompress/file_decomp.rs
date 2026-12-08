//! File decompression — `decompress/file_decomp.h` (row 165).
//!
//! Ground: `decompress/file_decomp.h` (329 L, md5 86844951e959dd227ea8a42a1bfc4e24).
//! Author: Ed Borgoyn

use std::ptr;

/// File decompression session state context (h:104-153).
///
/// The C struct represents the primary file decompression session state context.
pub struct FileDecompSession {
    /// Next input byte (h:113).
    pub next_in: *const u8,
    /// Next output byte (h:114).
    pub next_out: *mut u8,
    /// Number of bytes available at next_in (h:119).
    pub avail_in: u32,
    /// Total number of input bytes read so far (h:120).
    pub total_in: u32,
    /// Remaining free space at next_out (h:122).
    pub avail_out: u32,
    /// Total number of bytes output so far (h:123).
    pub total_out: u32,
    /// Compression depth (h:127).
    pub compr_depth: u32,
    /// Decompression depth (h:128).
    pub decompr_depth: u32,
    /// Bit mapped set of potential file/algo modes (h:129).
    pub modes: u32,
    /// Specific event indicated by DecomprError return (h:131).
    pub error_event: i32,
    /// Active file type (h:134).
    pub file_type: u8,
    /// Active decompression type (h:135).
    pub decomp_type: u8,
    /// Sig search state machine (h:136).
    pub sig_state: u8,
    /// Main state machine (h:137).
    pub state: u8,
    /// Compressed ole file pointer (h:138).
    pub ole_data_ptr: *mut u8,
    /// Compressed ole file length (h:139).
    pub ole_data_len: u32,
    /// VBA analysis flag (h:140).
    pub vba_analysis: bool,
}

impl FileDecompSession {
    /// Create a new decompression session (h:286).
    pub fn new() -> Self {
        Self {
            next_in: ptr::null(),
            next_out: ptr::null_mut(),
            avail_in: 0,
            total_in: 0,
            avail_out: 0,
            total_out: 0,
            compr_depth: 0,
            decompr_depth: 0,
            modes: 0,
            error_event: 0,
            file_type: 0,
            decomp_type: 0,
            sig_state: 0,
            state: 0,
            ole_data_ptr: ptr::null_mut(),
            ole_data_len: 0,
            vba_analysis: false,
        }
    }
}

impl Default for FileDecompSession {
    fn default() -> Self {
        Self::new()
    }
}
