// tp_appid_types parity test — port of ground tp_appid_types.h enums + constants.
use snort3::network_inspectors::appid::tp_appid_types::{
    MAX_ATTR_LEN,
    TP_SESSION_FLAG_DPI, TP_SESSION_FLAG_MUTABLE, TP_SESSION_FLAG_FUTUREFLOW,
    TP_SESSION_FLAG_ATTRIBUTE, TP_SESSION_FLAG_TUNNELING,
    TP_STATE_INIT, TP_STATE_TERMINATED, TP_STATE_INSPECTING,
    TP_STATE_MONITORING, TP_STATE_CLASSIFIED, TP_STATE_HA,
    TP_ATTR_CONTINUE_MONITORING, TP_ATTR_COPY_RESPONSE_CONTENT,
    TP_ATTR_COPY_RESPONSE_LOCATION, TP_ATTR_COPY_RESPONSE_BODY, TP_ATTR_UNAME_KNOWN,
};

#[test]
fn tp_flags_constants() {
    assert_eq!(TP_SESSION_FLAG_DPI, 0x00000001);
    assert_eq!(TP_SESSION_FLAG_MUTABLE, 0x00000002);
    assert_eq!(TP_SESSION_FLAG_FUTUREFLOW, 0x00000004);
    assert_eq!(TP_SESSION_FLAG_ATTRIBUTE, 0x00000008);
    assert_eq!(TP_SESSION_FLAG_TUNNELING, 0x00000010);
}

#[test]
fn tp_state_constants() {
    assert_eq!(TP_STATE_INIT, 0);
    assert_eq!(TP_STATE_TERMINATED, 1);
    assert_eq!(TP_STATE_INSPECTING, 2);
    assert_eq!(TP_STATE_MONITORING, 3);
    assert_eq!(TP_STATE_CLASSIFIED, 4);
    assert_eq!(TP_STATE_HA, 21);
}

#[test]
fn tp_session_attr_constants() {
    assert_eq!(TP_ATTR_CONTINUE_MONITORING, 1);
    assert_eq!(TP_ATTR_COPY_RESPONSE_CONTENT, 2);
    assert_eq!(TP_ATTR_COPY_RESPONSE_LOCATION, 4);
    assert_eq!(TP_ATTR_COPY_RESPONSE_BODY, 8);
    assert_eq!(TP_ATTR_UNAME_KNOWN, 16);
}

#[test]
fn tp_max_attr_len() {
    assert_eq!(MAX_ATTR_LEN, 2048);
}
