//! stream_tcp_test_utils.h — TCP stream test utilities.
//!
//! Ground: stream_tcp_test_utils.h :22-:36 (37 L),
//! stream_tcp_test_utils.cc :1-:101 (101 L).
//!
//! This module provides test utilities for TCP stream testing.
//! The actual implementations are placeholders for now.

/// Get a SYN packet for testing (stream_tcp_test_utils.cc).
pub fn get_syn_packet(_flow: *mut std::os::raw::c_void) -> *mut std::os::raw::c_void {
    // Placeholder — will be implemented when TCP stream tests are ported
    std::ptr::null_mut()
}

/// Get a SYN-ACK packet for testing (stream_tcp_test_utils.cc).
pub fn get_syn_ack_packet(_flow: *mut std::os::raw::c_void) -> *mut std::os::raw::c_void {
    // Placeholder — will be implemented when TCP stream tests are ported
    std::ptr::null_mut()
}

/// Release a packet (stream_tcp_test_utils.cc).
pub fn release_packet(_packet: *mut std::os::raw::c_void) {
    // Placeholder — will be implemented when TCP stream tests are ported
}
