// appid_types + appid_flow_data twin. Ground: appid_types.h 74 L / md5
// e9717d31b217a71ea3074b5bce297476; appid_flow_data.h 31 L / md5
// ba1468b0531a38c2f7451f01b646a1aa.

use snort3::network_inspectors::appid::appid_flow_data::AppIdFlowData;
use snort3::network_inspectors::appid::appid_types::{
    AppIdSessionDirection, ClientAppDetectType, HttpFieldIds,
};

#[test]
fn http_field_ids_discriminants_match_ground() {
    // Ground enum HttpFieldIds : uint8_t (h:30-58). The 0-8 CHP values
    // must not be reassigned (Lua consumes them as raw numbers).
    assert!((HttpFieldIds::ReqAgent as u8) == 0);
    assert!((HttpFieldIds::ReqHost as u8) == 1);
    assert!((HttpFieldIds::ReqReferer as u8) == 2);
    assert!((HttpFieldIds::ReqUri as u8) == 3);
    assert!((HttpFieldIds::ReqCookie as u8) == 4);
    assert!((HttpFieldIds::ReqBody as u8) == 5);
    assert!((HttpFieldIds::RspContentType as u8) == 6);
    assert!((HttpFieldIds::RspLocation as u8) == 7);
    assert!((HttpFieldIds::RspBody as u8) == 8);
    assert!((HttpFieldIds::MiscVia as u8) == 9);
    assert!((HttpFieldIds::MiscRespCode as u8) == 10);
    assert!((HttpFieldIds::MiscServer as u8) == 11);
    assert!((HttpFieldIds::MiscXww as u8) == 12);
    assert!((HttpFieldIds::MiscUrl as u8) == 13);
    assert!((HttpFieldIds::NumMetadataFields as u8) == 14);
}

#[test]
fn http_field_ids_constants_match_ground() {
    // `NUM_HTTP_FIELDS = MISC_VIA_FID` (h:57) = 9.
    assert!(HttpFieldIds::NUM_HTTP_FIELDS == 9);
    // `MAX_KEY_PATTERN = REQ_URI_FID` (h:58) = 3.
    assert!(HttpFieldIds::MAX_KEY_PATTERN == 3);
}

#[test]
fn appid_session_direction_discriminants_match_ground() {
    // Ground enum AppidSessionDirection (h:60-64).
    assert!((AppIdSessionDirection::AppIdFromInitiator as u8) == 0);
    assert!((AppIdSessionDirection::AppIdFromResponder as u8) == 1);
    assert!((AppIdSessionDirection::AppIdAppidSessionDirectionMax as u8) == 2);
}

#[test]
fn client_app_detect_type_discriminants_match_ground() {
    // Ground enum ClientAppDetectType (h:66-69).
    assert!((ClientAppDetectType::ClientAppDetectAppid as u8) == 0);
    assert!((ClientAppDetectType::ClientAppDetectTlsFp as u8) == 1);
}

#[test]
fn appid_flow_data_new_equals_default() {
    // Ground class AppIdFlowData (h:25-30): empty marker base with a
    // defaulted constructor.
    let a = AppIdFlowData::new();
    let b = AppIdFlowData::default();
    assert!(a == b);
}