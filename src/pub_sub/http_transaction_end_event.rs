#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! `pub_sub/http_transaction_end_event.h` (70 L, md5 `d32a1a1bd8f57a6251355b05854f4649`).
//!
//! HTTP transaction end event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/http_transaction_end_event.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :39) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `HttpTransaction` (ground :35, :65) — folded as raw pointer (service_inspectors/http_inspect not landed).
//! - `Field` (ground :45-51, :59-60) — folded as raw pointer (not landed in this module).
//! - `HttpEnums::VersionId` (ground :52) — folded as raw pointer (not landed in this module).
//! - `HttpCommon::SourceId` (ground :59-60) — folded as raw pointer (not landed in this module).

use std::os::raw::c_void;

/// `HttpTransactionEndEvent` (http_transaction_end_event.h:39-68).
/// Inherits from `snort::DataEvent` — base NOT landed; transaction folded as raw pointer.
/// All getter faces are stubs (C integration points) because HttpTransaction is not landed.
pub struct HttpTransactionEndEvent {
    transaction: *const c_void, // const HttpTransaction* const (ground :65)
    proxies: *mut c_void, // mutable std::string* (ground :66)
}

impl HttpTransactionEndEvent {
    /// Constructor (http_transaction_end_event.h:41).
    pub fn new(transaction: *const c_void) -> Self {
        Self { transaction, proxies: std::ptr::null_mut() }
    }

    /// `get_host_hdr` (http_transaction_end_event.h:45).
    pub fn get_host_hdr(&self) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_uri` (http_transaction_end_event.h:46).
    pub fn get_uri(&self) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_method` (http_transaction_end_event.h:47).
    pub fn get_method(&self) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_stat_code` (http_transaction_end_event.h:48).
    pub fn get_stat_code(&self) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_stat_msg` (http_transaction_end_event.h:49).
    pub fn get_stat_msg(&self) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_user_agent` (http_transaction_end_event.h:50).
    pub fn get_user_agent(&self) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_referer_hdr` (http_transaction_end_event.h:51).
    pub fn get_referer_hdr(&self) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_origin_hdr` (http_transaction_end_event.h:52).
    pub fn get_origin_hdr(&self) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_version` (http_transaction_end_event.h:53).
    pub fn get_version(&self) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_trans_depth` (http_transaction_end_event.h:54).
    pub fn get_trans_depth(&self) -> u64 {
        // Stub: C integration point.
        0
    }

    /// `get_request_body_len` (http_transaction_end_event.h:55).
    pub fn get_request_body_len(&self) -> u64 {
        // Stub: C integration point.
        0
    }

    /// `get_response_body_len` (http_transaction_end_event.h:56).
    pub fn get_response_body_len(&self) -> u64 {
        // Stub: C integration point.
        0
    }

    /// `get_info_code` (http_transaction_end_event.h:57).
    pub fn get_info_code(&self) -> u8 {
        // Stub: C integration point.
        0
    }

    /// `get_info_msg` (http_transaction_end_event.h:58).
    pub fn get_info_msg(&self) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_filename` (http_transaction_end_event.h:59).
    pub fn get_filename(&self, _source_id: *const c_void) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_content_type` (http_transaction_end_event.h:60).
    pub fn get_content_type(&self, _source_id: *const c_void) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_proxied` (http_transaction_end_event.h:61).
    pub fn get_proxied(&self) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_httpx_stream_id` (http_transaction_end_event.h:62).
    pub fn get_httpx_stream_id(&self) -> i64 {
        // Stub: C integration point.
        -1
    }
}