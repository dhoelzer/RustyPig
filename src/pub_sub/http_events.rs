#![allow(non_camel_case_types)]  // Phase 8: ground-faithful C enum variant names preserved
#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! `pub_sub/http_events.h` (75 L, md5 `298a8916ca3ff34b686d4e3a2db1946a`).
//!
//! HTTP events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/http_events.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :38) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `HttpMsgHeader` (ground :29, :65) — folded as raw pointer (service_inspectors/http_inspect not landed).
//! - `HttpEnums::MethodId` — folded as raw pointer (not landed in this module).

use std::os::raw::c_void;

/// `ContentLengthStatus` (http_events.h:36).
/// HTTP content length status (C++ enum class).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentLengthStatus {
    OK,
    NOT_FOUND,
    MALFORMED,
}

/// `HttpEvent` (http_events.h:38-73).
/// Inherits from `snort::DataEvent` — base NOT landed; http_msg_header folded as raw pointer.
/// All getter faces are stubs (C integration points) because `HttpMsgHeader` is not landed.
pub struct HttpEvent {
    http_msg_header: *mut c_void, // HttpMsgHeader* const (ground :65)
    is_httpx: bool, // (ground :66)
    httpx_stream_id: i64, // (ground :67)
}

impl HttpEvent {
    /// Constructor (http_events.h:40-41).
    pub fn new(http_msg_header: *mut c_void, httpx: bool, stream_id: i64) -> Self {
        Self { http_msg_header, is_httpx: httpx, httpx_stream_id: stream_id }
    }

    /// `get_all_raw_headers` (http_events.h:43).
    pub fn get_all_raw_headers(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_content_length` (http_events.h:44).
    pub fn get_content_length(&self, _value: &mut i64) -> ContentLengthStatus {
        // Stub: C integration point.
        ContentLengthStatus::NOT_FOUND
    }

    /// `get_content_type` (http_events.h:45).
    pub fn get_content_type(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_cookie` (http_events.h:46).
    pub fn get_cookie(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_authority` (http_events.h:47).
    pub fn get_authority(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_uri_host` (http_events.h:48).
    pub fn get_uri_host(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_uri_query` (http_events.h:49).
    pub fn get_uri_query(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_location` (http_events.h:50).
    pub fn get_location(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_method` (http_events.h:51).
    pub fn get_method(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_referer` (http_events.h:52).
    pub fn get_referer(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_server` (http_events.h:53).
    pub fn get_server(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_trueip_addr` (http_events.h:54).
    pub fn get_trueip_addr(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_uri` (http_events.h:55).
    pub fn get_uri(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_user_agent` (http_events.h:56).
    pub fn get_user_agent(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_via` (http_events.h:57).
    pub fn get_via(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_x_working_with` (http_events.h:58).
    pub fn get_x_working_with(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_response_phrase` (http_events.h:59).
    pub fn get_response_phrase(&self, _length: &mut i32) -> *const u8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_response_code` (http_events.h:60).
    pub fn get_response_code(&self) -> i32 {
        // Stub: C integration point.
        0
    }

    /// `contains_webdav_method` (http_events.h:61).
    pub fn contains_webdav_method(&self) -> bool {
        // Stub: C integration point.
        false
    }

    /// `get_is_httpx` (http_events.h:62).
    pub fn get_is_httpx(&self) -> bool {
        self.is_httpx
    }

    /// `get_httpx_stream_id` (http_events.h:63).
    pub fn get_httpx_stream_id(&self) -> i64 {
        self.httpx_stream_id
    }

    /// `has_supported_encoding` (http_events.h:64).
    pub fn has_supported_encoding(&self) -> bool {
        // Stub: C integration point.
        false
    }
}