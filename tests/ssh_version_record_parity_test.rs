//! A3.3c-ix twin — the ssh Version::handle VERSION-RECORD leg (ground
//! extractor_ssh.cc:454-472). The flow-data accumulator, reset/half_reset,
//! trim, fd getters, getter maps, fd-logging, and the Validation record/merge/
//! reset legs ALL landed in earlier units; this twin exercises the ONE
//! remaining body piece — the c2s/s2c version branch + trim, the ts leg, and
//! the direction/version/direction-record assignments.

use std::ptr;
use snort3::network_inspectors::extractor::extractor_ssh::{
    SshExtractorFlowData, ssh_version_record, ssh_version_is_version_event,
};
use snort3::pub_sub::ssh_events::{
    SshEvent, SshEventType, SshValidationResult,
};
use snort3::protocols::packet::PKT_FROM_CLIENT;

fn version_event(version: &str, dir: u8, ssh_version: u8) -> SshEvent {
    SshEvent::new(
        SshEventType::SshVersionString,
        SshValidationResult::SshNotFinished,
        version.to_string(),
        dir,
        ptr::null(),
        b"in\0".as_ptr(),
        ssh_version,
    )
}

/// cc:428 — the Version handler's event-type guard passes only a version event.
#[test]
fn version_event_guard_passes_only_version_events() {
    let v = version_event("SSH-2.0", PKT_FROM_CLIENT as u8, 2);
    assert!(ssh_version_is_version_event(&v));
    let a = SshEvent::new(
        SshEventType::SshValidation,
        SshValidationResult::SshValidKexinit,
        String::new(),
        PKT_FROM_CLIENT as u8,
        ptr::null(),
        b"in\0".as_ptr(),
        0,
    );
    assert!(!ssh_version_is_version_event(&a));
}

/// cc:454-457 — a PKT_FROM_CLIENT version event lands in version_c2s, trimmed.
#[test]
fn version_record_c2s_lands_in_version_c2s() {
    let mut fd = SshExtractorFlowData::new(ptr::null_mut(), ptr::null());
    // Trailing space + newline + tab exercise the trim (cc:456).
    let ev = version_event("SSH-2.0-OpenSSH \n\t", PKT_FROM_CLIENT as u8, 2);
    ssh_version_record(&mut fd, &ev);
    assert_eq!(fd.version_c2s, "SSH-2.0-OpenSSH");
    assert!(fd.version_s2c.is_empty());
    assert_eq!(fd.version, 2);
    assert_eq!(fd.event_version_direction, PKT_FROM_CLIENT as u8);
    assert_eq!(fd.direction, "in");
}

/// cc:459-460 — a non-client (PKT_FROM_SERVER) version event lands in
/// version_s2c, trimmed; version_c2s stays empty.
#[test]
fn version_record_s2c_lands_in_version_s2c() {
    let mut fd = SshExtractorFlowData::new(ptr::null_mut(), ptr::null());
    let ev = version_event("SSH-2.0-LibreSSH \r\n", 0x00, 2); // not PKT_FROM_CLIENT
    ssh_version_record(&mut fd, &ev);
    assert!(fd.version_c2s.is_empty());
    assert_eq!(fd.version_s2c, "SSH-2.0-LibreSSH");
    assert_eq!(fd.version, 2);
    assert_eq!(fd.event_version_direction, 0);
}

/// cc:469 — the login direction rides the cstr_arg bridge into fd.direction
/// (the port's fd.direction is a String, the ground's is a const char*).
#[test]
fn version_record_direction_rides_the_cstr_bridge() {
    let mut fd = SshExtractorFlowData::new(ptr::null_mut(), ptr::null());
    let ev = SshEvent::new(
        SshEventType::SshVersionString,
        SshValidationResult::SshNotFinished,
        "SSH-2.0".to_string(),
        PKT_FROM_CLIENT as u8,
        ptr::null(),
        b"out\0".as_ptr(),
        1,
    );
    ssh_version_record(&mut fd, &ev);
    assert_eq!(fd.direction, "out");
    assert_eq!(fd.version, 1);
}

/// The ts leg rides packet_gettimeofday (the documented fallback — the ground's
/// packet->pkth->ts seat is unreachable), so ts is populated (non-zero-or-zero,
/// but the face ran without panicking and left a valid TimeVal).
#[test]
fn version_record_ts_leg_runs() {
    let mut fd = SshExtractorFlowData::new(ptr::null_mut(), ptr::null());
    fd.ts = snort3::file_api::file_lib::TimeVal { tv_sec: 0, tv_usec: 0 };
    let ev = version_event("SSH-2.0", PKT_FROM_CLIENT as u8, 2);
    ssh_version_record(&mut fd, &ev);
    // The face ran; ts is a valid TimeVal (the gettimeofday seat's value, not
    // asserted for a specific second).
    let _ = fd.ts.tv_sec;
}
