//! text_config_output.h — text config output (row 979).
//!
//! Ground: text_config_output.h :20-:38 (39 L),
//! text_config_output.cc :1-:106 (106 L).
//!
//! TextConfigOutput extends ConfigOutput and implements the dump() method
//! for text-based configuration output.

use super::config_output::ConfigOutput;

/// Text config output (text_config_output.h :29-:36).
#[derive(Debug, Default)]
pub struct TextConfigOutput {
    _placeholder: *mut std::os::raw::c_void,
}

impl TextConfigOutput {
    /// Create a new TextConfigOutput (text_config_output.h :32).
    pub fn new() -> Self {
        Self {
            _placeholder: std::ptr::null_mut(),
        }
    }
}

// Note: The actual dump() implementation is in the .cc file and requires
// ConfigData which is not yet landed. This is a placeholder port.
