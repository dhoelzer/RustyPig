//! `flow/stream_flow.h` (51 L, md5 `79df3dbbee0c644ac6b919c44991d4bd`).
//!
//! The stream flow interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/stream_flow.h`.
//!
//! Deviations:
//! - The C `StreamFlowIntf` class — the Rust landing integrates this into this module.
//! - `Flow`, `FlowData`, `AppId` — folded as raw pointers or omitted per the KD sections.

use std::os::raw::c_void;

/// `StreamFlowIntf` (stream_flow.h:35-51).
/// Interface for stream-based flows (for munged services like http2).
pub struct StreamFlowIntf {
    // Stub: C integration point.
}

impl StreamFlowIntf {
    /// `get_stream_flow_data` (stream_flow.h:40-42).
    pub fn get_stream_flow_data(&self, _flow: *mut c_void) -> *mut c_void {
        std::ptr::null_mut()
    }

    /// `set_stream_flow_data` (stream_flow.h:43-45).
    pub fn set_stream_flow_data(&mut self, _flow: *mut c_void, _data: *mut c_void) {
        // Stub: C integration point.
    }

    /// `get_stream_id` (stream_flow.h:46-47).
    pub fn get_stream_id(&self, _flow: *mut c_void, _stream_id: &mut i64) {
        // Stub: C integration point.
        *_stream_id = 0;
    }

    /// `get_appid_from_stream` (stream_flow.h:43).
    pub fn get_appid_from_stream(&self, _flow: *mut c_void) -> u32 {
        // Stub: C integration point.
        0
    }

    /// `get_hi_msg_section` (stream_flow.h:40-41).
    pub fn get_hi_msg_section(&self, _flow: *mut c_void) -> *mut c_void {
        std::ptr::null_mut()
    }

    /// `set_hi_msg_section` (stream_flow.h:42).
    pub fn set_hi_msg_section(&mut self, _flow: *mut c_void, _section: *mut c_void) {
        // Stub: C integration point.
    }

    /// `get_stream_parent_flow` (stream_flow.h:46).
    /// Stream based flows should override this interface to return parent flow
    /// when child flow is passed as input.
    pub fn get_stream_parent_flow(&self, cflow: *mut c_void) -> *mut c_void {
        cflow
    }
}
