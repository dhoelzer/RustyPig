//! Ground-behavior twin: extractor_file getters (extractor_file.cc:36-137).
//! Proves the unit-12 getters-only slice: each getter delegates to FileEvent,
//! each field map has the ground's membership (order-verbatim). NOT an
//! identity pin.

use snort3::network_inspectors::extractor::extractor_file::*;
use snort3::pub_sub::file_events::FileEvent;

#[test]
fn num_getters_delegate() {
    let ev = FileEvent::new(std::ptr::null());
    assert_eq!(get_fuid(&ev), ev.get_fuid());
    assert_eq!(get_seen_bytes(&ev), ev.get_seen_bytes());
    assert_eq!(get_total_bytes(&ev), ev.get_total_bytes());
    assert_eq!(get_extracted_size(&ev), ev.get_extracted_size());
}

#[test]
fn string_getters_delegate() {
    let ev = FileEvent::new(std::ptr::null());
    assert_eq!(get_extracted_name(&ev), ev.get_extracted_name());
    assert_eq!(get_source(&ev), ev.get_source());
    assert_eq!(get_mime_type(&ev), ev.get_mime_type());
    assert_eq!(get_filename(&ev), ev.get_filename());
    assert_eq!(get_sha256(&ev), ev.get_sha256());
}

#[test]
fn scalar_and_bool_getters_delegate() {
    let ev = FileEvent::new(std::ptr::null());
    assert_eq!(get_duration(&ev), ev.get_duration());
    assert_eq!(get_timedout(&ev), ev.get_timedout());
    assert_eq!(get_is_orig(&ev), ev.get_is_orig());
    assert_eq!(get_is_extracted_cutoff(&ev), ev.get_extracted_cutoff());
}

#[test]
fn map_membership_matches_ground() {
    // ground cc:109-137 membership, order-verbatim
    let num: Vec<_> = sub_num_getters().into_iter().map(|(k, _)| k).collect();
    assert_eq!(num, vec!["fuid", "seen_bytes", "total_bytes", "extracted_size"]);
    let dbl: Vec<_> = sub_dbl_getters().into_iter().map(|(k, _)| k).collect();
    assert_eq!(dbl, vec!["duration"]);
    let bools: Vec<_> = sub_getters().into_iter().map(|(k, _)| k).collect();
    assert_eq!(bools, vec!["timedout", "is_orig", "extracted_cutoff"]);
    let buf: Vec<_> = sub_buf_getters().into_iter().map(|(k, _)| k).collect();
    assert_eq!(
        buf,
        vec!["analyzers", "source", "filename", "mime_type", "extracted", "sha256"]
    );
}

#[test]
fn analyzer_deferred_returns_empty() {
    // ground cc:82-88, null-gadget fallback (cc:86)
    let ev = FileEvent::new(std::ptr::null());
    assert_eq!(get_analyzer(&ev), "");
    assert_eq!(get_analyzer_deferred(&ev), Some(""));
}