//! deviceinfo_stash.h — deviceinfo_stash (row 996).
//!
//! Ground: deviceinfo_stash.h :1-:19 (19 L).
//! No .cc file.

use std::os::raw::c_void;

/// DeviceInfoStash (deviceinfo_stash.h :10-:17).
/// Inherits from snort::StashGenericObject.
#[derive(Debug)]
pub struct DeviceInfoStash {
    // deviceinfo vector is un-landed (depends on String)
    _placeholder: *mut c_void,
}

impl DeviceInfoStash {
    /// Default constructor (deviceinfo_stash.h :14).
    pub fn new() -> Self {
        Self {
            _placeholder: std::ptr::null_mut(),
        }
    }
}

impl Default for DeviceInfoStash {
    fn default() -> Self {
        Self::new()
    }
}

/// STASH_DEVICEINFO constant (deviceinfo_stash.h :8).
pub const STASH_DEVICEINFO: &str = "deviceinfo";
