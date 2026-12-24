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

// ==========================================================================
// A3.3c-vi — the free-function ParseError (ground log/messages.cc:123-135,
// declared src/log/messages.h:51). The ground is a variadic C function:
// vsnprintf(buf, STD_BUF, format, ap), log_message(stderr, "ERROR", buf),
// then parse_errors++. The port models the variadic leg with the house
// format+args precedent (LogEngine::parse_error, src/log/messages.rs:234) and
// the stderr leg with the house eprintln! precedent (src/control/
// control_mgmt.rs:279); the counter leg rides the SAME PARSE_ERRORS atomic
// this module already owns, so get_parse_errors() observes the increment.
//
// DEVIATIONS (documented):
//  - The ground's log_message(stderr, ...) prefixes the message with the
//    parse-location (file:line) when set. The free function here has no
//    LogEngine in hand to read parse_loc, so it emits the bare "ERROR: " +
//    formatted message — the location-prefix leg is the LogEngine's job
//    (messages.rs:297 log_message) and is NOT duplicated here. This matches
//    the ground's else-branch (no file_name/file_line) shape.
//  - The ground's ParseWarning/ReloadError siblings (messages.cc:110-160) are
//    NOT ported in this unit; only ParseError, the face the extractor
//    service's validate_events/validate_fields (extractor_service.cc:220-236)
//    consume.
// ==========================================================================

/// Ground messages.cc:123 `void ParseError(const char* format, ...)`.
/// Formats via the house cfmt (the variadic stand-in), writes "ERROR: <msg>"
/// to stderr, and bumps the PARSE_ERRORS counter get_parse_errors() reads.
pub fn parse_error(format: &str, args: &[crate::utils::cfmt::Arg<'_>]) {
    use crate::utils::cfmt::cfmt;
    // vsnprintf(buf, STD_BUF, ...) -> at most STD_BUF-1 chars (ground messages.cc:129)
    let buf: String = cfmt(format, args).chars().take(crate::log::messages::STD_BUF - 1).collect();
    // log_message(stderr, "ERROR", buf) -> the bare "ERROR: <msg>" shape (no
    // parse-location prefix; that leg is the LogEngine's, see the header note).
    eprintln!("ERROR: {}", buf);
    // parse_errors++ (ground messages.cc:134)
    PARSE_ERRORS.fetch_add(1, Ordering::SeqCst);
}
