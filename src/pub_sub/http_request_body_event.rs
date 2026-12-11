#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! `pub_sub/http_request_body_event.h` (61 L, md5 `42ce27b8848a10fa2e6d3b32ea0c9db5`).
//!
//! HTTP request body event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/http_request_body_event.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :38) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `HttpMsgBody` (ground :30, :51) — folded as raw pointer (service_inspectors/http_inspect not landed).
//! - `HttpFlowData` (ground :31, :55) — folded as raw pointer (not landed in this module).

use std::os::raw::c_void;

/// `HttpRequestBodyEvent` (http_request_body_event.h:38-59).
/// Inherits from `snort::DataEvent` — base NOT landed; http_msg_body/http_flow_data folded as raw pointers.
/// All getter faces are stubs (C integration points) because HttpMsgBody is not landed.
pub struct HttpRequestBodyEvent {
    http_msg_body: *mut c_void, // HttpMsgBody* const (ground :51)
    publish_length: i32, // (ground :53)
    msg_offset: i32, // (ground :54)
    last_piece: bool, // (ground :55)
    http_flow_data: *mut c_void, // HttpFlowData* const (ground :55)
}

impl HttpRequestBodyEvent {
    /// Constructor (http_request_body_event.h:40-44).
    pub fn new(msg_body: *mut c_void, publish_length: i32, offset: i32, last: bool, flow_data: *mut c_void) -> Self {
        Self {
            http_msg_body: msg_body,
            publish_length,
            msg_offset: offset,
            last_piece: last,
            http_flow_data: flow_data,
        }
    }

    /// `get_request_body_data` (http_request_body_event.h:46).
    pub fn get_request_body_data(&self, _length: &mut i32, _offset: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_client_body` (http_request_body_event.h:47).
    pub fn get_client_body(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `is_last_request_body_piece` (http_request_body_event.h:48).
    pub fn is_last_request_body_piece(&self) -> bool {
        self.last_piece
    }

    /// `is_mime` (http_request_body_event.h:49).
    pub fn is_mime(&self) -> bool {
        // Stub: C integration point.
        false
    }

    /// `is_urlencoded` (http_request_body_event.h:50).
    pub fn is_urlencoded(&self) -> bool {
        // Stub: C integration point.
        false
    }

    /// `get_httpx_stream_id` (http_request_body_event.h:51).
    pub fn get_httpx_stream_id(&self) -> i64 {
        // Stub: C integration point.
        -1
    }
}