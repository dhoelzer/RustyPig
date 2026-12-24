//! A3.3c-viii twin — the remaining NINE per-protocol ServiceBlueprint tables +
//! the extractor SERVICE base's validate() face (ground
//! extractor_service.cc:238-303 + the blueprint statics cc:305/420/470/512/
//! 555/608/649/697/743). The port rides `&'static [&'static str]` tables and a
//! `match` on cfg.service.value() (ServiceValue) — the representable stand-in
//! for the ground's C++ enum switch.

use snort3::log::log_errors::{get_parse_errors, reset_parse_errors};
use snort3::network_inspectors::extractor::extractor_config::ServiceConfig;
use snort3::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};
use snort3::network_inspectors::extractor::extractor_service::{

    validate, BUILTIN_SERVICE_BLUEPRINT, CONN_SERVICE_BLUEPRINT, DNS_SERVICE_BLUEPRINT,
    FILE_SERVICE_BLUEPRINT, FTP_SERVICE_BLUEPRINT, HTTP_SERVICE_BLUEPRINT,
    IPS_USER_SERVICE_BLUEPRINT, QUIC_SERVICE_BLUEPRINT, SSL_SERVICE_BLUEPRINT,
};

fn cfg_for(v: ServiceValue, on_events: Vec<&str>, fields: Vec<&str>) -> ServiceConfig {
    // ServiceConfig has a public Default (extractor_config.rs:81); build via
    // it and override the three public fields, so the private SamplingConfig
    // seat is never named (its Default rides in).
    let mut cfg = ServiceConfig::default();
    cfg.service = ServiceType::from_value(v);
    cfg.tenant_id = 7;
    cfg.on_events = on_events.into_iter().map(|s| s.to_string()).collect();
    cfg.fields = fields.into_iter().map(|s| s.to_string()).collect();
    cfg
}

/// The nine new blueprint tables carry the ground's exact event/field counts.
// PARSE_ERRORS is a PROCESS-GLOBAL atomic. `cargo test` runs each twin's
// #[test] fns on PARALLEL threads within one binary, so every test that reads
// the counter must hold a shared Mutex or the reset/read sequences race. This
// guard serializes them (std only — no new dep).
static COUNTER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn the_nine_blueprints_carry_the_ground_tables() {
    // Http cc:305: 1 event, 19 fields
    assert_eq!(HTTP_SERVICE_BLUEPRINT.supported_events.len(), 1);
    assert_eq!(HTTP_SERVICE_BLUEPRINT.supported_fields.len(), 19);
    // Ftp cc:420: 3 events, 10 fields
    assert_eq!(FTP_SERVICE_BLUEPRINT.supported_events.len(), 3);
    assert_eq!(FTP_SERVICE_BLUEPRINT.supported_fields.len(), 10);
    // Ssl cc:470: 1 event, 8 fields
    assert_eq!(SSL_SERVICE_BLUEPRINT.supported_events.len(), 1);
    assert_eq!(SSL_SERVICE_BLUEPRINT.supported_fields.len(), 8);
    // Conn cc:512: 1 event, 9 fields
    assert_eq!(CONN_SERVICE_BLUEPRINT.supported_events.len(), 1);
    assert_eq!(CONN_SERVICE_BLUEPRINT.supported_fields.len(), 9);
    // Dns cc:555: 1 event, 19 fields
    assert_eq!(DNS_SERVICE_BLUEPRINT.supported_events.len(), 1);
    assert_eq!(DNS_SERVICE_BLUEPRINT.supported_fields.len(), 19);
    // Quic cc:608: 1 event, 7 fields
    assert_eq!(QUIC_SERVICE_BLUEPRINT.supported_events.len(), 1);
    assert_eq!(QUIC_SERVICE_BLUEPRINT.supported_fields.len(), 7);
    // File cc:649: 1 event, 14 fields
    assert_eq!(FILE_SERVICE_BLUEPRINT.supported_events.len(), 1);
    assert_eq!(FILE_SERVICE_BLUEPRINT.supported_fields.len(), 14);
    // IpsUser cc:697: 2 events, 10 fields
    assert_eq!(IPS_USER_SERVICE_BLUEPRINT.supported_events.len(), 2);
    assert_eq!(IPS_USER_SERVICE_BLUEPRINT.supported_fields.len(), 10);
    // Builtin cc:743: 1 event, 5 fields
    assert_eq!(BUILTIN_SERVICE_BLUEPRINT.supported_events.len(), 1);
    assert_eq!(BUILTIN_SERVICE_BLUEPRINT.supported_fields.len(), 5);
    // spot-check a few verbatim entries
    assert_eq!(HTTP_SERVICE_BLUEPRINT.supported_fields[0], "method");
    assert_eq!(DNS_SERVICE_BLUEPRINT.supported_fields[9], "AA");
    assert_eq!(FILE_SERVICE_BLUEPRINT.supported_fields.last().unwrap(), &"sha256");
}

/// cc:243-251: an HTTP config with an unsupported event ParseError's once.
#[test]
fn validate_http_dispatches_to_the_http_blueprint() {
    let _g = COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_parse_errors();
    let cfg = cfg_for(ServiceValue::Http, vec!["eot", "bogus"], vec!["method", "bogus"]);
    validate(&cfg);
    // "bogus" event + "bogus" field -> 2 ParseError
    assert_eq!(get_parse_errors(), 2);
}

/// cc:240-241: an empty on_events ParseError's "%s service misses on_events
/// field" BEFORE the dispatch; a supported-only config then adds nothing.
#[test]
fn validate_empty_on_events_parse_errors_once() {
    let _g = COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_parse_errors();
    let cfg = cfg_for(ServiceValue::Ssh, vec![], vec!["version"]);
    validate(&cfg);
    // empty on_events -> 1 (the misses-on_events ParseError); version field is
    // ssh-supported -> 0 more.
    assert_eq!(get_parse_errors(), 1);
}

/// cc:288-289 / cc:295-296: IPS_BUILTIN / IPS_USER validate_fields FIRST then
/// validate_events — a bad field AND a bad event both ParseError (order does
/// not change the count, but the faces are exercised).
#[test]
fn validate_builtin_and_ips_user_dispatch() {
    let _g = COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_parse_errors();
    let cfg = cfg_for(ServiceValue::IpsBuiltin, vec!["builtin"], vec!["sid", "bogus"]);
    validate(&cfg);
    assert_eq!(get_parse_errors(), 1); // bogus field only
    reset_parse_errors();
    let cfg = cfg_for(ServiceValue::IpsUser, vec!["ips_logging"], vec!["sid"]);
    validate(&cfg);
    assert_eq!(get_parse_errors(), 0); // all supported
}

/// cc:299-302: ANY / default ParseError "'%s' service is not supported".
#[test]
fn validate_unsupported_service_parse_errors() {
    let _g = COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_parse_errors();
    let cfg = cfg_for(ServiceValue::Any, vec!["x"], vec![]);
    validate(&cfg);
    // non-empty on_events (no misses error) + unsupported service -> 1
    assert_eq!(get_parse_errors(), 1);
}
