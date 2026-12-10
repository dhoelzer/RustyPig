//! appid_flow_data.h — appid_flow_data (row 1004).
//!
//! Ground: appid_flow_data.h :1-:31 (31 L).

use std::os::raw::c_void;

/// appid_flow_data placeholder.
#[derive(Debug)]
pub struct AppidFlowData {
    _placeholder: *mut c_void,
}

impl AppidFlowData {
    pub fn new() -> Self {
        Self {
            _placeholder: std::ptr::null_mut(),
        }
    }
}
