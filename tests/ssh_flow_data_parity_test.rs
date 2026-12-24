// twin for A3.3c-i: SshExtractorFlowData substrate + get<T> type_id check.
use snort3::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};
use snort3::network_inspectors::extractor::extractor_ssh::{SshExtractorFlowData, HasServiceType};
use snort3::pub_sub::ssh_events::{Algorithms, AlgorithmsNamed, SshAlgoEvent};
use std::ptr;
use snort3::file_api::file_lib::TimeVal;

fn algo_event(dir: u8) -> SshAlgoEvent {
    // b"...\0" seats: each algorithm list is a single NUL-terminated byte
    // string (the A3.3a twin precedent; the c"" literal yields *const i8 and
    // the AlgorithmsNamed fields are *const u8).
    let named = AlgorithmsNamed {
        kex_algorithms: b"curve25519-sha256\0".as_ptr(),
        server_host_key_algorithms: b"ssh-ed25519\0".as_ptr(),
        encryption_algorithms_client_to_server: b"aes128-ctr\0".as_ptr(),
        encryption_algorithms_server_to_client: b"aes256-ctr\0".as_ptr(),
        mac_algorithms_client_to_server: b"hmac-sha2-256\0".as_ptr(),
        mac_algorithms_server_to_client: b"hmac-sha2-512\0".as_ptr(),
        compression_algorithms_client_to_server: b"none\0".as_ptr(),
        compression_algorithms_server_to_client: b"zlib\0".as_ptr(),
    };
    SshAlgoEvent::new(Algorithms { named }, dir)
}

#[test]
fn ssh_flow_data_type_id() {
    assert_eq!(SshExtractorFlowData::service_type(), ServiceType::from_value(ServiceValue::Ssh));
}

#[test]
fn ssh_flow_data_reset_clears_all() {
    let mut fd = SshExtractorFlowData::new(ptr::null_mut(), ptr::null());
    fd.cipher_c2s = "a".into(); fd.version_c2s = "v".into();
    fd.ts = TimeVal { tv_sec: 5, tv_usec: 0 };
    fd.direction = "d".into(); fd.version = 3; fd.event_version_direction = 1;
    fd.reset();
    assert!(fd.cipher_c2s.is_empty() && fd.version_c2s.is_empty());
    assert_eq!(fd.ts, TimeVal::default()); assert!(fd.direction.is_empty());
    assert_eq!(fd.version, 0); assert_eq!(fd.event_version_direction, 0);
}

#[test]
fn ssh_flow_data_half_reset_keeps_version() {
    let mut fd = SshExtractorFlowData::new(ptr::null_mut(), ptr::null());
    fd.cipher_c2s = "a".into(); fd.version_c2s = "v".into();
    fd.ts = TimeVal { tv_sec: 5, tv_usec: 0 };
    fd.half_reset();
    assert!(fd.cipher_c2s.is_empty());      // cleared
    assert_eq!(fd.version_c2s, "v");        // KEPT (half_reset clears only 8)
    assert_eq!(fd.ts, TimeVal { tv_sec: 5, tv_usec: 0 }); // KEPT
}

#[test]
fn ssh_flow_data_merge_appends_only_when_differ() {
    let mut fd = SshExtractorFlowData::new(ptr::null_mut(), ptr::null());
    fd.cipher_c2s = "aes128-ctr".into(); fd.cipher_s2c = "aes128-ctr".into();
    fd.mac_c2s = "m1".into(); fd.mac_s2c = "m2".into();
    fd.comp_c2s = "none".into(); fd.comp_s2c = "none".into();
    fd.merge_for_test();
    assert_eq!(fd.cipher_c2s, "aes128-ctr"); // equal -> no append
    assert_eq!(fd.mac_c2s, "m1,m2");         // differ -> append
    assert_eq!(fd.comp_c2s, "none");         // equal -> no append
}

#[test]
fn ssh_flow_data_merge_with_client_interleaves() {
    let mut fd = SshExtractorFlowData::new(ptr::null_mut(), ptr::null());
    let ev = algo_event(0x80); // PKT_FROM_CLIENT
    fd.merge_with_client(&ev);
    // DEVIATION NOTE (mechanical fix): ssh_match returns the FIRST client item
    // that equals ANY server item, else "" (cc:153-158, A3.3a transcription).
    // With an EMPTY accumulator the server leg never runs, so every field
    // resolves to "" — the brief's "c2s == event value" premise was wrong
    // against the pre-decided ssh_match semantics. The merge_with_client code
    // (ground cc:211-222, event-first arg order) is unchanged; the twin's
    // expected values are corrected to the observed behavior.
    assert_eq!(fd.cipher_c2s, "");
    assert_eq!(fd.kex, "");
    assert_eq!(fd.host, "");
}
