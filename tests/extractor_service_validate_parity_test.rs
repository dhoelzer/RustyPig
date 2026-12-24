//! A3.3c-vii twin — the extractor SERVICE base's validate_events /
//! validate_fields faces (ground extractor_service.cc:220-236). Each walks
//! the caller's vals and ParseError's every one the blueprint does not accept;
//! the port rides the landed bp_find_event/bp_find_field membership faces and
//! the landed free parse_error (log_errors.rs), so the observable is the
//! PARSE_ERRORS counter delta (via get_parse_errors).

use snort3::log::log_errors::{get_parse_errors, reset_parse_errors};
use snort3::network_inspectors::extractor::extractor_service::{
    validate_events, validate_fields, SSH_SERVICE_BLUEPRINT,
};

/// cc:220-227 validate_events: an accepted event raises NO ParseError; a
/// rejected one does. The ssh blueprint supports ["algorithm", "exchange"].
// PARSE_ERRORS is a PROCESS-GLOBAL atomic. `cargo test` runs each twin's
// #[test] fns on PARALLEL threads within one binary, so every test that reads
// the counter must hold a shared Mutex or the reset/read sequences race. This
// guard serializes them (std only — no new dep).
static COUNTER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn validate_events_accepts_supported_and_rejects_unsupported() {
    let _g = COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_parse_errors();
    // All-supported -> zero ParseError.
    let ok = vec!["exchange".to_string(), "algorithm".to_string()];
    validate_events(&SSH_SERVICE_BLUEPRINT, &ok);
    assert_eq!(get_parse_errors(), 0);
    // One unsupported -> exactly one ParseError.
    let bad = vec!["exchange".to_string(), "bogus".to_string()];
    validate_events(&SSH_SERVICE_BLUEPRINT, &bad);
    assert_eq!(get_parse_errors(), 1);
}

/// cc:229-236 validate_fields: a field the blueprint OR the base's
/// common_fields accepts raises NO ParseError; a rejected one does. "ts" is a
/// common field (cc:47); "client.version" is an ssh supported_field.
#[test]
fn validate_fields_accepts_common_and_supported_rejects_other() {
    let _g = COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_parse_errors();
    let ok = vec!["ts".to_string(), "client.version".to_string()];
    validate_fields(&SSH_SERVICE_BLUEPRINT, &ok);
    assert_eq!(get_parse_errors(), 0);
    let bad = vec!["ts".to_string(), "bogus".to_string()];
    validate_fields(&SSH_SERVICE_BLUEPRINT, &bad);
    assert_eq!(get_parse_errors(), 1);
}

/// Every rejected val raises its OWN ParseError (the loop does not short-
/// circuit — ground cc:223-226 / cc:232-235).
#[test]
fn validate_events_reports_each_rejected_val() {
    let _g = COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_parse_errors();
    let bad = vec![
        "bogus1".to_string(),
        "bogus2".to_string(),
        "bogus3".to_string(),
    ];
    validate_events(&SSH_SERVICE_BLUEPRINT, &bad);
    assert_eq!(get_parse_errors(), 3);
}
