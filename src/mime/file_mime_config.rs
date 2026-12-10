//! file_mime_config.h — MIME configuration (row 992).
//!
//! Ground: file_mime_config.h :21-:96 (97 L),
//! file_mime_config.cc :1-:191 (191 L).
//!
//! List of MIME decode and log configuration functions.

/// DEFAULT_MIME_MEMCAP (file_mime_config.h :31).
pub const DEFAULT_MIME_MEMCAP: u32 = 838860;

/// DEFAULT_DEPTH (file_mime_config.h :32).
pub const DEFAULT_DEPTH: i32 = 0;

/// DEFAULT_DECOMP (file_mime_config.h :33).
pub const DEFAULT_DECOMP: u32 = 100000;

/// MAX_LOG_MEMCAP (file_mime_config.h :34).
pub const MAX_LOG_MEMCAP: u32 = 104857600;

/// MIN_LOG_MEMCAP (file_mime_config.h :35).
pub const MIN_LOG_MEMCAP: u32 = 3276;

/// MIN_MIME_MEM (file_mime_config.h :36).
pub const MIN_MIME_MEM: u32 = 3276;

/// MAX_DEPTH (file_mime_config.h :37).
pub const MAX_DEPTH: i32 = 65536;

/// MIN_DEPTH (file_mime_config.h :38).
pub const MIN_DEPTH: i32 = -1;

/// DecodeConfig (file_mime_config.h :42-:94).
#[derive(Debug)]
pub struct DecodeConfig {
    ignore_data: bool,
    b64_depth: i32,
    qp_depth: i32,
    bitenc_depth: i32,
    uu_depth: i32,
    decompress_pdf: bool,
    decompress_swf: bool,
    decompress_zip: bool,
    decompress_vba: bool,
    decompress_buffer_size: u32,
    file_depth: i64,
    decode_enabled: bool,
}

impl DecodeConfig {
    /// Create a new DecodeConfig (file_mime_config.h :82-:93).
    pub fn new() -> Self {
        Self {
            ignore_data: false,
            b64_depth: DEFAULT_DEPTH,
            qp_depth: DEFAULT_DEPTH,
            bitenc_depth: DEFAULT_DEPTH,
            uu_depth: DEFAULT_DEPTH,
            decompress_pdf: false,
            decompress_swf: false,
            decompress_zip: false,
            decompress_vba: false,
            decompress_buffer_size: DEFAULT_DECOMP,
            file_depth: MIN_DEPTH as i64,
            decode_enabled: true,
        }
    }

    /// Set ignore data (file_mime_config.h :45).
    pub fn set_ignore_data(&mut self, b: bool) {
        self.ignore_data = b;
    }

    /// Is ignore data (file_mime_config.h :46).
    pub fn is_ignore_data(&self) -> bool {
        self.ignore_data
    }

    /// Set b64 depth (file_mime_config.h :48).
    pub fn set_b64_depth(&mut self, d: i32) {
        self.b64_depth = d;
    }

    /// Get b64 depth (file_mime_config.h :49).
    pub fn get_b64_depth(&self) -> i32 {
        self.b64_depth
    }

    /// Set qp depth (file_mime_config.h :51).
    pub fn set_qp_depth(&mut self, d: i32) {
        self.qp_depth = d;
    }

    /// Get qp depth (file_mime_config.h :52).
    pub fn get_qp_depth(&self) -> i32 {
        self.qp_depth
    }

    /// Set bitenc depth (file_mime_config.h :54).
    pub fn set_bitenc_depth(&mut self, d: i32) {
        self.bitenc_depth = d;
    }

    /// Get bitenc depth (file_mime_config.h :55).
    pub fn get_bitenc_depth(&self) -> i32 {
        self.bitenc_depth
    }

    /// Set uu depth (file_mime_config.h :57).
    pub fn set_uu_depth(&mut self, d: i32) {
        self.uu_depth = d;
    }

    /// Get uu depth (file_mime_config.h :58).
    pub fn get_uu_depth(&self) -> i32 {
        self.uu_depth
    }

    /// Set decompress PDF (file_mime_config.h :60).
    pub fn set_decompress_pdf(&mut self, b: bool) {
        self.decompress_pdf = b;
    }

    /// Is decompress PDF (file_mime_config.h :61).
    pub fn is_decompress_pdf(&self) -> bool {
        self.decompress_pdf
    }

    /// Set decompress SWF (file_mime_config.h :63).
    pub fn set_decompress_swf(&mut self, b: bool) {
        self.decompress_swf = b;
    }

    /// Is decompress SWF (file_mime_config.h :64).
    pub fn is_decompress_swf(&self) -> bool {
        self.decompress_swf
    }

    /// Set decompress ZIP (file_mime_config.h :66).
    pub fn set_decompress_zip(&mut self, b: bool) {
        self.decompress_zip = b;
    }

    /// Is decompress ZIP (file_mime_config.h :67).
    pub fn is_decompress_zip(&self) -> bool {
        self.decompress_zip
    }

    /// Set decompress VBA (file_mime_config.h :69).
    pub fn set_decompress_vba(&mut self, b: bool) {
        self.decompress_vba = b;
    }

    /// Is decompress VBA (file_mime_config.h :70).
    pub fn is_decompress_vba(&self) -> bool {
        self.decompress_vba
    }

    /// Set decompress buffer size (file_mime_config.h :72).
    pub fn set_decompress_buffer_size(&mut self, s: u32) {
        self.decompress_buffer_size = s;
    }

    /// Get decompress buffer size (file_mime_config.h :73).
    pub fn get_decompress_buffer_size(&self) -> u32 {
        self.decompress_buffer_size
    }

    /// Get file depth (file_mime_config.h :75).
    pub fn get_file_depth(&self) -> i64 {
        self.file_depth
    }

    /// Is decoding enabled (file_mime_config.h :76).
    pub fn is_decoding_enabled(&self) -> bool {
        self.decode_enabled
    }
}

impl Default for DecodeConfig {
    fn default() -> Self {
        Self::new()
    }
}
