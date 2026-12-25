// ssh event handler data faces parity test — C39.
use snort3::network_inspectors::appid::appid_ssh_event_handler::*;

#[test]
fn ssh_appid_info_defaults() {
    // Ground appid_ssh_event_handler.h:37-42 (finished = false).
    let info = SshAppIdInfo::default();
    assert!(info.vendor.is_empty());
    assert!(info.version.is_empty());
    assert!(!info.finished);
}

#[test]
fn ssh_appid_info_fields() {
    // Ground fields assignable.
    let mut info = SshAppIdInfo::default();
    info.vendor = "OpenSSH".to_string();
    info.version = "9.3".to_string();
    info.finished = true;
    assert_eq!(info.vendor, "OpenSSH");
    assert_eq!(info.version, "9.3");
    assert!(info.finished);
}

#[test]
fn ssh_event_flow_data_defaults() {
    // Ground appid_ssh_event_handler.h:44-60 (failed = false).
    let fd = SshEventFlowData::default();
    assert!(!fd.failed);
    assert!(fd.service_info.vendor.is_empty());
    assert!(fd.client_info.version.is_empty());
}

#[test]
fn ssh_event_flow_data_fields() {
    // Ground service_info / client_info / failed assignable.
    let mut fd = SshEventFlowData::default();
    fd.service_info.vendor = "libssh".to_string();
    fd.client_info.vendor = "OpenSSH".to_string();
    fd.failed = true;
    assert_eq!(fd.service_info.vendor, "libssh");
    assert_eq!(fd.client_info.vendor, "OpenSSH");
    assert!(fd.failed);
}

#[test]
fn ssh_event_flow_data_id() {
    // Ground h:52-57: init() sets the id, get_id() returns it.
    // Ground ordering: init() is called at module setup, get_id() after.
    SshEventFlowData::init();
    let id1 = SshEventFlowData::get_id();
    assert_ne!(id1, u32::MAX, "init() must set a real id");
    // init is idempotent (compare-exchange); id stable across calls.
    SshEventFlowData::init();
    let id2 = SshEventFlowData::get_id();
    assert_eq!(id1, id2);
}
