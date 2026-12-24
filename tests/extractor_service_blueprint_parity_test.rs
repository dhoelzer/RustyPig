//! A3.3c-iii.a twin — the extractor service layer's blueprint + membership
//! faces (ground extractor_service.h:38-42, extractor_service.cc:45-54,
//! :207-218, :358-393).
//!
//! Every assertion below is a VERBATIM string from the ground's static
//! tables, in the ground's own order. The point of the twin is to pin the
//! 25-field ssh blueprint and the 8-entry base table so a later unit cannot
//! silently reorder or drop one.

use snort3::network_inspectors::extractor::extractor_service::{
    bp_find_event, bp_find_field, COMMON_FIELDS, SSH_SERVICE_BLUEPRINT, ServiceBlueprint,
};

/// ground cc:360-364 — exactly two supported events, in order.
#[test]
fn ssh_blueprint_events_are_algorithm_then_exchange() {
    assert_eq!(SSH_SERVICE_BLUEPRINT.supported_events, &["algorithm", "exchange"]);
    assert_eq!(SSH_SERVICE_BLUEPRINT.supported_events.len(), 2);
}

/// ground cc:365-392 — 25 supported fields. The count is the pin: a later
/// unit that adds or drops a field breaks here.
#[test]
fn ssh_blueprint_has_exactly_25_fields_in_ground_order() {
    assert_eq!(SSH_SERVICE_BLUEPRINT.supported_fields.len(), 25);
    // the ground's first three and last three, verbatim
    assert_eq!(SSH_SERVICE_BLUEPRINT.supported_fields[0], "version");
    assert_eq!(SSH_SERVICE_BLUEPRINT.supported_fields[1], "direction");
    assert_eq!(SSH_SERVICE_BLUEPRINT.supported_fields[2], "client.version");
    assert_eq!(SSH_SERVICE_BLUEPRINT.supported_fields[22], "cipher_alg");
    assert_eq!(SSH_SERVICE_BLUEPRINT.supported_fields[23], "mac_alg");
    assert_eq!(SSH_SERVICE_BLUEPRINT.supported_fields[24], "compression_alg");
}

/// ground cc:45-54 — the BASE's 8-entry common_fields table, verbatim order.
#[test]
fn common_fields_is_the_grounds_8_entry_table() {
    assert_eq!(COMMON_FIELDS.len(), 8);
    assert_eq!(
        COMMON_FIELDS,
        &["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "pkt_num", "tenant_id"]
    );
}

/// ground cc:207-211 `find_event` — membership over supported_events only.
/// NOTE the asymmetry the ground has: "ts" is a common FIELD, not an event,
/// so find_event("ts") is FALSE even though find_field("ts") is TRUE.
#[test]
fn find_event_is_blueprint_events_only() {
    assert!(bp_find_event(&SSH_SERVICE_BLUEPRINT, "algorithm"));
    assert!(bp_find_event(&SSH_SERVICE_BLUEPRINT, "exchange"));
    assert!(!bp_find_event(&SSH_SERVICE_BLUEPRINT, "ts"));
    assert!(!bp_find_event(&SSH_SERVICE_BLUEPRINT, "version"));
}

/// ground cc:213-218 `find_field` — the OR is the whole point: a common field
/// matches WITHOUT being in the ssh blueprint, and a blueprint field matches
/// WITHOUT being common.
#[test]
fn find_field_or_s_common_and_blueprint() {
    // common only — NOT in the ssh blueprint's 25
    assert!(bp_find_field(&SSH_SERVICE_BLUEPRINT, "ts"));
    assert!(bp_find_field(&SSH_SERVICE_BLUEPRINT, "pkt_num"));
    // blueprint only — NOT common
    assert!(bp_find_field(&SSH_SERVICE_BLUEPRINT, "version"));
    assert!(bp_find_field(&SSH_SERVICE_BLUEPRINT, "client.cipher_c2s_alg"));
    // neither
    assert!(!bp_find_field(&SSH_SERVICE_BLUEPRINT, "nope"));
    assert!(!bp_find_field(&SSH_SERVICE_BLUEPRINT, "id.orig_hx"));
}

/// ground cc:213-218 — the OR is over BOTH tables, so an EMPTY blueprint
/// still accepts the 8 common fields. This is the behavior a naive
/// "blueprint only" port would get wrong.
#[test]
fn an_empty_blueprint_still_accepts_the_common_fields() {
    let empty = ServiceBlueprint {
        supported_events: &[],
        supported_fields: &[],
    };
    assert_eq!(empty.supported_fields.len(), 0);
    assert!(bp_find_field(&empty, "uid"));
    assert!(!bp_find_field(&empty, "version"));
    assert!(!bp_find_event(&empty, "algorithm"));
}
