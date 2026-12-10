//! payload_injector_config.h — payload_injector_config (row 1001).
//!
//! Ground: payload_injector_config.h :1-:28 (28 L).

use std::os::raw::c_void;

/// payload_injector_config placeholder.
#[derive(Debug)]
pub struct PayloadInjectorConfig {
    _placeholder: *mut c_void,
}

impl PayloadInjectorConfig {
    pub fn new() -> Self {
        Self {
            _placeholder: std::ptr::null_mut(),
        }
    }
}
