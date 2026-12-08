//! Unix domain connector — `connectors/unixdomain_connector/unixdomain_connector.h` (row 161).
//!
//! Ground: `connectors/unixdomain_connector/unixdomain_connector.h` (141 L, md5 cdb34944f07bdb011414bad99e5c0dff).
//! Author: Umang Sharma

use std::ffi::c_void;
use std::ptr;

/// Unix domain connector format version (h:32).
pub const UNIXDOMAIN_FORMAT_VERSION: u8 = 1;

/// Unix domain connector message header (h:34-44).
///
/// The C class packs version and connector_msg_length.
pub struct UnixDomainConnectorMsgHdr {
    /// Version field (h:42).
    pub version: u8,
    /// Connector message length (h:43).
    pub connector_msg_length: u16,
}

impl UnixDomainConnectorMsgHdr {
    /// Create a new message header (h:36-38).
    pub fn new(length: u16) -> Self {
        Self {
            version: UNIXDOMAIN_FORMAT_VERSION,
            connector_msg_length: length,
        }
    }
}

/// Unix domain connector (h:52-87).
///
/// The C class inherits from `snort::Connector` and manages Unix domain socket connections.
pub struct UnixDomainConnector {
    /// Socket file descriptor (h:82).
    pub sock_fd: i32,
    /// Config pointer (h:85).
    pub config: *mut c_void,
    /// Instance ID (h:86).
    pub instance_id: usize,
    /// Reconnect helper pointer (h:87).
    pub reconnect_helper: *mut c_void,
}

impl UnixDomainConnector {
    /// Create a new connector instance (h:55).
    pub fn new(_config: *const c_void, _sfd: i32, _idx: usize) -> Self {
        Self {
            sock_fd: _sfd,
            config: ptr::null_mut(),
            instance_id: _idx,
            reconnect_helper: ptr::null_mut(),
        }
    }
}

/// Unix domain connector listener (h:93-107).
///
/// The C class manages accepting connections on a Unix domain socket.
pub struct UnixDomainConnectorListener {
    /// Socket path (h:104).
    pub sock_path: *const i8,
    /// Socket file descriptor (h:105).
    pub sock_fd: i32,
}

impl UnixDomainConnectorListener {
    /// Create a new listener instance (h:95).
    pub fn new(path: *const i8) -> Self {
        Self {
            sock_path: path,
            sock_fd: -1,
        }
    }
}

/// Unix domain connector reconnect helper (h:109-123).
///
/// The C class manages reconnection logic for Unix domain connectors.
pub struct UnixDomainConnectorReconnectHelper {
    /// Config pointer (h:116).
    pub config: *mut c_void,
    /// Reconnect enabled flag (h:118).
    pub reconnect_enabled: bool,
}

impl UnixDomainConnectorReconnectHelper {
    /// Create a new reconnect helper instance (h:111-113).
    pub fn new(_config: *const c_void) -> Self {
        Self {
            config: ptr::null_mut(),
            reconnect_enabled: true,
        }
    }
}
