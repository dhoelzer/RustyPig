// appid session-support types twin. Ground: appid_session.h, appid_discovery.h,
// service_plugins/service_discovery.h, appid_session_api.h, length_app_cache.h.

use snort3::framework::codec::ip_protocol::PROTO_NOT_SET;
use snort3::network_inspectors::appid::appid_types::{
    AppIdDiscoveryState, AppIdSessionDirection, FirstPktAppIdDiscovered, MatchedTlsType,
    SessionServiceSearchState, APPID_SESSION_HTTP2_SESSION, APPID_SESSION_INITIATOR_SEEN,
    APPID_SESSION_RESPONDER_MONITORED, APPID_SESSION_SERVICE_DETECTED,
};
use snort3::network_inspectors::appid::length_app_cache::{LengthKey, LENGTH_SEQUENCE_CNT_MAX};

#[test]
fn appid_discovery_state_discriminants_match_ground() {
    // Ground enum APPID_DISCOVERY_STATE : uint8_t (appid_session.h:77-81).
    assert!((AppIdDiscoveryState::AppIdDiscoStateNone as u8) == 0);
    assert!((AppIdDiscoveryState::AppIdDiscoStateStateful as u8) == 1);
    assert!((AppIdDiscoveryState::AppIdDiscoStateFinished as u8) == 2);
}

#[test]
fn matched_tls_type_discriminants_match_ground() {
    // Ground enum MatchedTlsType : uint8_t (appid_session.h:83-90).
    assert!((MatchedTlsType::MatchedTlsNone as u8) == 0);
    assert!((MatchedTlsType::MatchedTlsSni as u8) == 1);
    assert!((MatchedTlsType::MatchedTlsFirstSan as u8) == 2);
    assert!((MatchedTlsType::MatchedTlsCname as u8) == 3);
    assert!((MatchedTlsType::MatchedTlsOrgUnit as u8) == 4);
}

#[test]
fn session_service_search_state_discriminants_match_ground() {
    // Ground enum SESSION_SERVICE_SEARCH_STATE (service_discovery.h:54-59).
    assert!((SessionServiceSearchState::Start as u8) == 0);
    assert!((SessionServiceSearchState::Port as u8) == 1);
    assert!((SessionServiceSearchState::Pattern as u8) == 2);
    assert!((SessionServiceSearchState::Pending as u8) == 3);
}

#[test]
fn first_pkt_appid_discovered_discriminants_match_ground() {
    // Ground enum FirstPktAppIdDiscovered : uint8_t (appid_discovery.h:60-68).
    assert!((FirstPktAppIdDiscovered::NoAppidFound as u8) == 0);
    assert!((FirstPktAppIdDiscovered::FirstClientAppidFound as u8) == 1);
    assert!((FirstPktAppIdDiscovered::FirstServiceAppidFound as u8) == 2);
    assert!((FirstPktAppIdDiscovered::FirstPayloadAppidFound as u8) == 3);
    assert!((FirstPktAppIdDiscovered::FirstClientPayloadAppidFound as u8) == 4);
    assert!((FirstPktAppIdDiscovered::FirstServicePayloadAppidFound as u8) == 5);
    assert!((FirstPktAppIdDiscovered::FirstServiceClientAppidFound as u8) == 6);
    assert!((FirstPktAppIdDiscovered::FirstAllAppidFound as u8) == 7);
}

#[test]
fn appid_session_flag_constants_spot_check() {
    // Spot-checks of the APPID_SESSION_* bit vocabulary
    // (appid_session_api.h:43-99). u64 keeps ground's exact bit positions.
    assert_eq!(APPID_SESSION_RESPONDER_MONITORED, 1u64 << 0);
    assert_eq!(APPID_SESSION_SERVICE_DETECTED, 1u64 << 14);
    // Ground skips bit 47 (no define); INITIATOR_SEEN sits at bit 48.
    assert_eq!(APPID_SESSION_INITIATOR_SEEN, 1u64 << 48);
    assert_eq!(APPID_SESSION_HTTP2_SESSION, 1u64 << 49);
}

#[test]
fn length_key_default_matches_ground_nsdmi() {
    // Ground struct LengthKey (length_app_cache.h:38-45) NSDMI defaults.
    // NOTE: PROTO_NOT_SET is 255 in ground (protocols/protocol_ids.h:85) and
    // in this repo's codec — the task brief's "(31)" is inconsistent with
    // both; we assert against the constant itself.
    let key = LengthKey::default();
    assert_eq!(key.proto, PROTO_NOT_SET);
    assert_eq!(key.sequence_cnt, 0);
    assert_eq!(LENGTH_SEQUENCE_CNT_MAX, 5);
    assert_eq!(key.sequence.len(), LENGTH_SEQUENCE_CNT_MAX);
    for entry in key.sequence.iter() {
        assert_eq!(entry.direction, AppIdSessionDirection::AppIdFromInitiator);
        assert_eq!(entry.length, 0);
    }
}

#[test]
fn length_key_ord_orders_by_sequence_cnt() {
    // Ground operator< (length_app_cache.h:47-70): the field-order derive
    // (proto -> sequence_cnt -> sequence) must order a default key below a
    // key carrying one populated entry.
    let default_key = LengthKey::default();
    let mut populated = LengthKey::default();
    populated.sequence_cnt = 1;
    assert!(default_key < populated);
    assert!(populated > default_key);
}