//! extractor_file field getters — ported from network_inspectors/extractor/
//! extractor_file.cc:36-137 (the static field getters + field maps).
//!
//! GROUND PATTERN (extractor_file.cc:36-137):
//!   14 static getters, each `static_cast<const FileEvent*>(event)->get_X()`,
//!   registered into 4 field maps (sub_num_getters/sub_buf_getters/
//!   sub_dbl_getters/sub_getters) consumed by the FileExtractor ctor's
//!   append() loop.
//!
//! SLICE SCOPE (unit 12): the getters + field maps ONLY, taking &FileEvent
//! directly. The event-dispatch machinery (DataEvent->FileEvent downcast,
//! subscribe_global, log()/append(), the ctor loop, handle()) is a separate
//! design wall — NOT ported here.
//!
//! DEVIATIONS:
//! - The ground getters take (const DataEvent*, const Flow*); the port takes
//!   &FileEvent (no downcast path exists; DataEvent is a placeholder struct,
//!   data_bus.rs:104). The ground's const Flow* param is dropped — no getter
//!   in this slice reads it (get_analyzer, the only flow-reader, is deferred).
//! - get_analyzer (cc:82-88) is a documented-deferred seat: flow->gadget->
//!   get_name() has no valid target (Inspector is fieldless, inspector.rs:123;
//!   get_name() is a no-receiver placeholder, inspector.rs:231). Rides the
//!   ground's null-gadget fallback: returns "".

use crate::pub_sub::file_events::FileEvent;

// --- the 13 FileEvent-backed getters (ground cc:36-80, 89-104) ---

/// Ground cc:36-39: get_seen_bytes -> FileEvent::get_seen_bytes()
pub fn get_seen_bytes(ev: &FileEvent) -> u64 { ev.get_seen_bytes() }

/// Ground cc:41-44: get_total_bytes
pub fn get_total_bytes(ev: &FileEvent) -> u64 { ev.get_total_bytes() }

/// Ground cc:46-49: get_extracted_size
pub fn get_extracted_size(ev: &FileEvent) -> u64 { ev.get_extracted_size() }

/// Ground cc:51-54: get_duration (ground double -> port f64)
pub fn get_duration(ev: &FileEvent) -> f64 { ev.get_duration() }

/// Ground cc:56-59: get_timedout
pub fn get_timedout(ev: &FileEvent) -> bool { ev.get_timedout() }

/// Ground cc:61-64: get_is_orig
pub fn get_is_orig(ev: &FileEvent) -> bool { ev.get_is_orig() }

/// Ground cc:66-69: get_is_extracted_cutoff -> FileEvent::get_extracted_cutoff()
pub fn get_is_extracted_cutoff(ev: &FileEvent) -> bool { ev.get_extracted_cutoff() }

/// Ground cc:76-79: get_fuid
pub fn get_fuid(ev: &FileEvent) -> u64 { ev.get_fuid() }

// --- the string getters (ground .c_str() -> port Option<&str>) ---
// DEVIATION: the ground returns const char* via .c_str(); the port's
// FileEvent getters return Option<&str>. The .c_str() leg (empty C string
// for a null std::string) has no Option<&str> equivalent; the port returns
// the Option directly. Units 13+ (the log()/append() chain) will map
// Option<&str> -> C string at the dispatch boundary.

/// Ground cc:71-74: get_extracted_name -> FileEvent::get_extracted_name()
pub fn get_extracted_name(ev: &FileEvent) -> Option<&str> { ev.get_extracted_name() }

/// Ground cc:89-92: get_source
pub fn get_source(ev: &FileEvent) -> Option<&str> { ev.get_source() }

/// Ground cc:94-97: get_mime_type
pub fn get_mime_type(ev: &FileEvent) -> Option<&str> { ev.get_mime_type() }

/// Ground cc:99-102: get_filename
pub fn get_filename(ev: &FileEvent) -> Option<&str> { ev.get_filename() }

/// Ground cc:104-107: get_sha256
pub fn get_sha256(ev: &FileEvent) -> Option<&str> { ev.get_sha256() }

/// Ground cc:82-88: get_analyzer — DOCUMENTED-DEFERRED seat.
/// The ground reads flow->gadget->get_name(); the port's Inspector is
/// fieldless (inspector.rs:123) with a no-receiver placeholder get_name()
/// (inspector.rs:231). No valid target. Rides the ground's null-gadget
/// fallback (cc:86): returns "".
pub fn get_analyzer(_ev: &FileEvent) -> &str { "" }

/// Ground cc:82-88, Option<&str> seat form for the sub_buf_getters map
/// (the map's value type is fn(&FileEvent) -> Option<&str>; the deferred
/// analyzer rides Some("") == the ground's null-gadget fallback).
pub fn get_analyzer_deferred(_ev: &FileEvent) -> Option<&str> { Some("") }

// --- the 4 field maps (ground cc:109-137), key order + membership verbatim ---

/// Ground cc:109-115: sub_num_getters (NumGetFn map)
pub fn sub_num_getters() -> Vec<(&'static str, fn(&FileEvent) -> u64)> {
    vec![
        ("fuid", get_fuid),
        ("seen_bytes", get_seen_bytes),
        ("total_bytes", get_total_bytes),
        ("extracted_size", get_extracted_size),
    ]
}

/// Ground cc:117-125: sub_buf_getters (BufGetFn map)
/// DEVIATION: the ground's BufGetFn returns const char*; the port's string
/// getters return Option<&str>, so this map's value type is
/// fn(&FileEvent) -> Option<&str>. get_analyzer rides the deferred "".
pub fn sub_buf_getters() -> Vec<(&'static str, fn(&FileEvent) -> Option<&str>)> {
    vec![
        ("analyzers", get_analyzer_deferred), // get_analyzer deferred -> ""
        ("source", get_source),
        ("filename", get_filename),
        ("mime_type", get_mime_type),
        ("extracted", get_extracted_name),
        ("sha256", get_sha256),
    ]
}

/// Ground cc:127-130: sub_dbl_getters (DblGetFn map)
pub fn sub_dbl_getters() -> Vec<(&'static str, fn(&FileEvent) -> f64)> {
    vec![("duration", get_duration)]
}

/// Ground cc:132-137: sub_getters (SubGetFn map — the bool fields)
pub fn sub_getters() -> Vec<(&'static str, fn(&FileEvent) -> bool)> {
    vec![
        ("timedout", get_timedout),
        ("is_orig", get_is_orig),
        ("extracted_cutoff", get_is_extracted_cutoff),
    ]
}