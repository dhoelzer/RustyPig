// log_errors.rs — Phase 1, Step 6 (row 1032).
// Ground: log/log_errors.h 30 L / 1246 B / md5 ed87148df471f96a61c3ef3c44e6f02f.

#![allow(dead_code)]

use std::sync::atomic::{AtomicU32, Ordering};

/// Parse errors counter.
static PARSE_ERRORS: AtomicU32 = AtomicU32::new(0);

/// Parse warnings counter.
static PARSE_WARNINGS: AtomicU32 = AtomicU32::new(0);

/// Reload errors counter.
static RELOAD_ERRORS: AtomicU32 = AtomicU32::new(0);

/// Reload errors description.
static RELOAD_ERRORS_DESC: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Reset parse errors counter.
pub fn reset_parse_errors() {
    PARSE_ERRORS.store(0, Ordering::SeqCst);
    PARSE_WARNINGS.store(0, Ordering::SeqCst);
}

/// Get parse errors count.
pub fn get_parse_errors() -> u32 {
    PARSE_ERRORS.load(Ordering::SeqCst)
}

/// Get parse warnings count.
pub fn get_parse_warnings() -> u32 {
    PARSE_WARNINGS.load(Ordering::SeqCst)
}

/// Reset reload errors counter.
pub fn reset_reload_errors() {
    RELOAD_ERRORS.store(0, Ordering::SeqCst);
    if let Ok(mut desc) = RELOAD_ERRORS_DESC.lock() {
        *desc = None;
    }
}

/// Get reload errors count.
pub fn get_reload_errors() -> u32 {
    RELOAD_ERRORS.load(Ordering::SeqCst)
}

/// Get reload errors description.
pub fn get_reload_errors_description() -> String {
    if let Ok(desc) = RELOAD_ERRORS_DESC.lock() {
        desc.clone().unwrap_or_default()
    } else {
        String::new()
    }
}
