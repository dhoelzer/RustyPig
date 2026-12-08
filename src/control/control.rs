//! Control connection — `control/control.h` (row 164).
//!
//! Ground: `control/control.h` (105 L, md5 41fdee32a71003cd95d3ec2c3d9ec5a7).
//! Author: Bhagya Tholpady

use std::ffi::c_void;
use std::ptr;

/// Control connection (h:35-102).
///
/// The C class represents a control connection with a request and shell associated with it.
/// Each control class has a request and shell associated with it.
pub struct ControlConn {
    /// File descriptor (h:92).
    pub fd: i32,
    /// True if connection is from stdin (local), false for remote socket (h:93).
    pub local: bool,
    /// Marked for removal (h:94).
    pub removed: bool,
    /// True if fd is registered with epoll (h:95).
    pub registered: bool,
    /// True if fd has been closed (h:96).
    pub closed: bool,
    /// Prevents repeated write attempts (h:97).
    pub write_failed_main: bool,
    /// Last activity timestamp (h:98).
    pub touched: i64,
    /// Shell pointer (h:88).
    pub shell: *mut c_void,
    /// Number of commands blocking the channel (h:89).
    pub blocked: i32,
}

impl ControlConn {
    /// Create a new control connection (h:36-37).
    pub fn new(fd: i32, local: bool) -> Self {
        Self {
            fd,
            local,
            removed: false,
            registered: true,
            closed: false,
            write_failed_main: false,
            touched: 0,
            shell: ptr::null_mut(),
            blocked: 0,
        }
    }
}

impl Default for ControlConn {
    fn default() -> Self {
        Self::new(0, false)
    }
}
