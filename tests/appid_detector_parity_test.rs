// appid_detector data types parity test — C34.
use snort3::network_inspectors::appid::appid_detector::*;

#[test]
fn detector_type_discriminants() {
    // Ground appid_detector.h:45-56.
    assert_eq!(DetectorType::DetectorTypeDecoder as u8, 0);
    assert_eq!(DetectorType::DetectorTypeNetflow as u8, 1);
    assert_eq!(DetectorType::DetectorTypePort as u8, 2);
    assert_eq!(DetectorType::DetectorTypeDerived as u8, 3);
    assert_eq!(DetectorType::DetectorTypeConflict as u8, 4);
    assert_eq!(DetectorType::DetectorTypePattern as u8, 5);
    assert_eq!(DetectorType::DetectorTypeNotSet as u8, 6);
}

#[test]
fn appid_status_code_discriminants() {
    // Ground appid_detector.h:94-106.
    assert_eq!(AppIdStatusCode::AppIdSuccess as i32, 0);
    assert_eq!(AppIdStatusCode::AppIdInprocess as i32, 10);
    assert_eq!(AppIdStatusCode::AppIdNeedReassembly as i32, 11);
    assert_eq!(AppIdStatusCode::AppIdNotCompatible as i32, 12);
    assert_eq!(AppIdStatusCode::AppIdInvalidClient as i32, 13);
    assert_eq!(AppIdStatusCode::AppIdReversed as i32, 14);
    assert_eq!(AppIdStatusCode::AppIdNomatch as i32, 100);
    assert_eq!(AppIdStatusCode::AppIdENull as i32, -10);
    assert_eq!(AppIdStatusCode::AppIdEinvalid as i32, -11);
    assert_eq!(AppIdStatusCode::AppIdEnomem as i32, -12);
}

#[test]
fn flow_content_pattern_fields() {
    // Ground appid_detector.h:58-65.
    let p = AppIdFlowContentPattern {
        pattern: vec![0xDE, 0xAD],
        length: 2,
        index: 0,
        nocase: 1,
        app_id: 42,
    };
    assert_eq!(p.pattern, vec![0xDE, 0xAD]);
    assert_eq!(p.length, 2);
    assert_eq!(p.nocase, 1);
    assert_eq!(p.app_id, 42);
}

#[test]
fn service_detector_port_fields() {
    // Ground appid_detector.h:68-73.
    let sp = ServiceDetectorPort {
        port: 443,
        proto: 6,
        reversed_validation: true,
    };
    assert_eq!(sp.port, 443);
    assert_eq!(sp.proto, 6);
    assert!(sp.reversed_validation);
}

#[test]
fn state_id_max_valid_count() {
    // Ground appid_detector.h:43.
    assert_eq!(STATE_ID_MAX_VALID_COUNT, 5);
}
