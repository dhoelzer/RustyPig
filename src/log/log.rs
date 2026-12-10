// log.rs — Phase 1, Step 2 (row 1027).
// Ground: log/log.h 49 L / 1759 B / md5 a219e39de275c0746d8f1cc2320daa4c.

#![allow(dead_code)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

use std::os::raw::c_void;

// Forward declarations for un-landed types
// struct Packet; // in snort::Packet

/// Open the legacy logger.
pub fn OpenLogger() {
    // Legacy logging — stub for now
}

/// Close the legacy logger.
pub fn CloseLogger() {
    // Legacy logging — stub for now
}

/// Log an IP packet (legacy).
pub fn LogIPPkt(_pkt: *mut c_void) {
    // Legacy logging — stub for now
}

/// Log a flow (legacy).
pub fn LogFlow(_pkt: *mut c_void) {
    // Legacy logging — stub for now
}

/// Log network data (legacy).
pub fn LogNetData(_data: *const u8, _len: i32, _pkt: *mut c_void) {
    // Legacy logging — stub for now
}

/// Initialize protocol names.
pub fn InitProtoNames() {
    // Stub for now
}

/// Cleanup protocol names.
pub fn CleanupProtoNames() {
    // Stub for now
}

/// Get the protocol name for an IP protocol number.
pub fn get_protocol_name(_ip_proto: u8) -> *const i8 {
    // Stub for now — return a static empty string
    b"unknown\0".as_ptr() as *const i8
}
