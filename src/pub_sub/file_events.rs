//! file_events.h — file events (row 995).
//!
//! Ground: file_events.h :23-:165 (166 L),
//! file_events.cc :1-:148 (148 L).
//!
//! File events published by File Service for MP snort support.

/// FileMPEvent (file_events.h :37-:134).
#[derive(Debug)]
pub struct FileMPEvent {
    timeout: i64,
    // hashkey is un-landed (depends on FileHashKey)
    _hashkey_placeholder: *mut std::os::raw::c_void,
    // file_ctx is un-landed (depends on FileInfo)
    _file_ctx_placeholder: *mut std::os::raw::c_void,
    len: u16,
}

impl FileMPEvent {
    /// Create a new FileMPEvent (file_events.h :41-:53).
    pub fn new(
        _key: *const std::os::raw::c_void,
        tm: i64,
        _file: *mut std::os::raw::c_void,
    ) -> Self {
        Self {
            timeout: tm,
            _hashkey_placeholder: std::ptr::null_mut(),
            _file_ctx_placeholder: std::ptr::null_mut(),
            len: 0,
        }
    }

    /// Create a default FileMPEvent (file_events.h :55-:59).
    pub fn default_event() -> Self {
        Self {
            timeout: 0,
            _hashkey_placeholder: std::ptr::null_mut(),
            _file_ctx_placeholder: std::ptr::null_mut(),
            len: 0,
        }
    }

    /// Get timeout (file_events.h :61-:64).
    pub fn get_timeout(&self) -> i64 {
        self.timeout
    }

    /// Get file context (file_events.h :67-:70).
    pub fn get_file_ctx(&self) -> *const std::os::raw::c_void {
        self._file_ctx_placeholder
    }

    /// Get hashkey (file_events.h :72-:75).
    pub fn get_hashkey(&self) -> *const std::os::raw::c_void {
        self._hashkey_placeholder
    }

    /// Get data length (file_events.h :77-:80).
    pub fn get_data_len(&self) -> u16 {
        self.len
    }

    /// Deserialize (file_events.h :82-:104).
    pub fn deserialize(&mut self, _buffer: *const std::os::raw::c_char, _data_len: u16) {
        // Placeholder — will be implemented when FileHashKey and FileInfo are landed
    }

    /// Serialize (file_events.h :106-:127).
    pub fn serialize(&self, _buffer: *mut std::os::raw::c_char, _data_len: u16) {
        // Placeholder — will be implemented when FileHashKey and FileInfo are landed
    }
}

impl Default for FileMPEvent {
    fn default() -> Self {
        Self::default_event()
    }
}

/// FileEvent (file_events.h :136-:163).
#[derive(Debug)]
pub struct FileEvent {
    // file_ctx is un-landed (depends on FileContext)
    _file_ctx_placeholder: *const std::os::raw::c_void,
}

impl FileEvent {
    /// Create a new FileEvent (file_events.h :139).
    pub fn new(data: *const std::os::raw::c_void) -> Self {
        Self {
            _file_ctx_placeholder: data,
        }
    }

    /// Get FUID (file_events.h :141).
    pub fn get_fuid(&self) -> u64 {
        // Placeholder — will be implemented when FileContext is landed
        0
    }

    /// Get source (file_events.h :142).
    pub fn get_source(&self) -> Option<&str> {
        // Placeholder — will be implemented when FileContext is landed
        None
    }

    /// Get mime type (file_events.h :143).
    pub fn get_mime_type(&self) -> Option<&str> {
        // Placeholder — will be implemented when FileContext is landed
        None
    }

    /// Get filename (file_events.h :144).
    pub fn get_filename(&self) -> Option<&str> {
        // Placeholder — will be implemented when FileContext is landed
        None
    }

    /// Get duration (file_events.h :145).
    pub fn get_duration(&self) -> f64 {
        // Placeholder — will be implemented when FileContext is landed
        0.0
    }

    /// Get is_orig (file_events.h :146).
    pub fn get_is_orig(&self) -> bool {
        // Placeholder — will be implemented when FileContext is landed
        false
    }

    /// Get seen bytes (file_events.h :147).
    pub fn get_seen_bytes(&self) -> u64 {
        // Placeholder — will be implemented when FileContext is landed
        0
    }

    /// Get total bytes (file_events.h :148).
    pub fn get_total_bytes(&self) -> u64 {
        // Placeholder — will be implemented when FileContext is landed
        0
    }

    /// Get timedout (file_events.h :149).
    pub fn get_timedout(&self) -> bool {
        // Placeholder — will be implemented when FileContext is landed
        false
    }

    /// Get sha256 (file_events.h :150).
    pub fn get_sha256(&self) -> Option<&str> {
        // Placeholder — will be implemented when FileContext is landed
        None
    }

    /// Get extracted name (file_events.h :151).
    pub fn get_extracted_name(&self) -> Option<&str> {
        // Placeholder — will be implemented when FileContext is landed
        None
    }

    /// Get extracted cutoff (file_events.h :152).
    pub fn get_extracted_cutoff(&self) -> bool {
        // Placeholder — will be implemented when FileContext is landed
        false
    }

    /// Get extracted size (file_events.h :153).
    pub fn get_extracted_size(&self) -> u64 {
        // Placeholder — will be implemented when FileContext is landed
        0
    }

    /// Snapshot (file_events.h :155).
    pub fn snapshot(&self) {
        // Placeholder — will be implemented when FileContext is landed
    }
}
