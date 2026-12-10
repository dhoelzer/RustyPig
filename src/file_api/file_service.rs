// file_service.rs — Phase 1, Step 15 (row 1041).
// Ground: file_api/file_service.h 112 L / 3540 B / md5 134ad315322b77e12d7d44ad8ee13cc0.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::os::raw::c_void;

// Forward declarations for un-landed types
// class FileEnforcer; // un-landed
// class FileCache; // un-landed
// class FileConfig; // un-landed
// struct DecodeConfig; // un-landed

/// File cache clear status (ground: FileCacheClearStatus).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FileCacheClearStatus {
    Ready = 0,
    Multiprocess = 1,
    Unavailable = 2,
    NotInitialized = 3,
    PacketThreadsBusy = 4,
}

impl Default for FileCacheClearStatus {
    fn default() -> Self {
        Self::Unavailable
    }
}

/// File cache clear report (ground: FileCacheClearReport).
/// Note: This is a stub — the ground type is un-landed.
#[derive(Debug, Clone, Default)]
pub struct FileCacheClearReport {
    // Stub fields
}

/// File cache clear result (ground: FileCacheClearResult).
#[derive(Debug, Clone, Default)]
pub struct FileCacheClearResult {
    pub status: FileCacheClearStatus,
    pub report: FileCacheClearReport,
}

/// File service (ground: FileService).
/// Note: This is a stub — the ground class has static methods and atomic state.
pub struct FileService;

impl FileService {
    /// This must be called when snort restarts.
    pub fn init() {
        // Stub for now
    }

    /// Called after permission is dropped.
    pub fn post_init() {
        // Stub for now
    }

    /// Called during reload.
    pub fn verify_reload(_config: *const c_void) {
        // Stub for now
    }

    /// This must be called when snort exits.
    pub fn close() {
        // Stub for now
    }

    pub fn thread_init() {
        // Stub for now
    }

    pub fn thread_term() {
        // Stub for now
    }

    pub fn enable_file_type() {
        // Stub for now
    }

    pub fn enable_file_signature() {
        // Stub for now
    }

    pub fn enable_file_capture() {
        // Stub for now
    }

    pub fn is_file_type_id_enabled() -> bool {
        // Stub for now
        false
    }

    pub fn is_file_signature_enabled() -> bool {
        // Stub for now
        false
    }

    pub fn is_file_capture_enabled() -> bool {
        // Stub for now
        false
    }

    pub fn is_file_service_enabled() -> bool {
        // Stub for now
        false
    }

    pub fn get_max_file_depth() -> i64 {
        // Stub for now
        0
    }

    pub fn set_max_file_depth(_config: *const c_void) {
        // Stub for now
    }

    pub fn collect_cache_usage() {
        // Stub for now
    }

    /// Cache entries can be freed only in a single-process configuration when
    /// every packet thread is fully paused. The status check does not modify the cache.
    pub fn get_file_cache_clear_status() -> FileCacheClearStatus {
        // Stub for now
        FileCacheClearStatus::Unavailable
    }

    pub fn clear_file_cache() -> FileCacheClearResult {
        // Stub for now
        FileCacheClearResult::default()
    }

    pub fn get_file_cache() -> *mut c_void {
        // Stub for now
        std::ptr::null_mut()
    }
}
