#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! `pub_sub/ftp_events.h` (86 L, md5 `e94ffb68dc70a9b0591c580d9ecd5c40`).
//!
//! FTP events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/ftp_events.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :45, :59) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::PubKey ftp_pub_key` (ground :42) — NOT landed (needs data_bus).
//! - `FTP_SESSION` (ground :36, :51) — folded as raw pointer (service_inspectors/ftp_telnet/ftpp_si.h not landed).
//! - `snort::SfIp` (ground :72, :75) — NOT landed in this module (would need crate::sfip::sf_ip::SfIp if desired).

use std::os::raw::c_void;

/// `FtpEventIds` (ftp_events.h:33-40).
/// FTP event IDs (anonymous enum `: unsigned`).
pub struct FtpEventIds;

impl FtpEventIds {
    pub const FTP_REQUEST: u32 = 0;
    pub const FTP_RESPONSE: u32 = 1;
    pub const MAX: u32 = 2;
}

/// `FtpRequestEvent` (ftp_events.h:45-55).
/// Inherits from `snort::DataEvent` — base NOT landed; session folded as raw pointer.
pub struct FtpRequestEvent {
    session: *const c_void, // const FTP_SESSION& (ground :54)
}

impl FtpRequestEvent {
    /// Constructor (ftp_events.h:47).
    pub fn new(ssn: *const c_void) -> Self {
        Self { session: ssn }
    }

    /// `get_request` (ftp_events.h:49-50).
    pub fn get_request(&self) -> *const c_void {
        // Stub: C integration point (session.client.request).
        std::ptr::null()
    }
}

/// `FtpResponseEvent` (ftp_events.h:59-84).
/// Inherits from `snort::DataEvent` — base NOT landed; session folded as raw pointer.
pub struct FtpResponseEvent {
    session: *const c_void, // const FTP_SESSION& (ground :83)
}

impl FtpResponseEvent {
    /// Constructor (ftp_events.h:61).
    pub fn new(ssn: *const c_void) -> Self {
        Self { session: ssn }
    }

    /// `get_response` (ftp_events.h:63-64).
    pub fn get_response(&self) -> *const c_void {
        // Stub: C integration point (session.server.response).
        std::ptr::null()
    }

    /// `get_client_port` (ftp_events.h:66).
    pub fn get_client_port(&self) -> u64 {
        // Stub: C integration point (session.clientPort).
        0
    }

    /// `get_server_port` (ftp_events.h:69).
    pub fn get_server_port(&self) -> u64 {
        // Stub: C integration point (session.serverPort).
        0
    }

    /// `get_client_ip` (ftp_events.h:72).
    pub fn get_client_ip(&self) -> *const c_void {
        // Stub: C integration point (session.clientIP).
        std::ptr::null()
    }

    /// `get_server_ip` (ftp_events.h:75).
    pub fn get_server_ip(&self) -> *const c_void {
        // Stub: C integration point (session.serverIP).
        std::ptr::null()
    }

    /// `get_mode` (ftp_events.h:78).
    pub fn get_mode(&self) -> i8 {
        // Stub: C integration point (session.mode).
        0
    }

    /// `is_passive` (ftp_events.h:81).
    pub fn is_passive(&self) -> bool {
        // Stub: C integration point (session.mode == FTPP_XFER_PASSIVE).
        false
    }
}