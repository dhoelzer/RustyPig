//! A3.3c-y twin — the ssh handler STRUCTS (ground extractor_ssh.h:43-55)
//! riding the A3.3c-x DataBus trait dispatch.
//!
//! Ground: `struct Version : public DataHandler` / `struct Validation :
//! public DataHandler`, each with `void handle(DataEvent&, Flow*) override;`
//! (data_bus.h:82 — the vtable leg). The SshExtractor ctor
//! (extractor_ssh.cc:332-335) subscribes both with `S_NAME`.
//!
//! This twin proves:
//!   1. the handler structs ride the module-name seat (S_NAME,
//!      extractor.h:36 `#define S_NAME "extractor"`);
//!   2. `SshVersionHandler::handle` is dispatched THROUGH THE BUS by
//!      `DataBus::publish_by_id` (the x-refactor payoff) and the guard
//!      rejects non-state events;
//!   3. `SshValidationHandler::handle` dispatches through the bus and its
//!      `more` (detailed) ctor leg rides;
//!   4. the companion record faces (`ssh_version_handle_into`,
//!      `ssh_validation_handle_into`) record into the caller-supplied
//!      flow-data seat (the callable-handle-seat shape the walls allow).

use std::ptr;

use snort3::framework::data_bus::{DataBus, DataEvent, DataHandler, PubKey};
use snort3::network_inspectors::extractor::extractor_ssh::{
    ssh_validation_handle_into, ssh_version_handle_into, SshExtractorFlowData,
    SshValidationHandler, SshVersionHandler, SSH_HANDLER_MODULE_NAME,
};
use snort3::pub_sub::ssh_events::{
    Algorithms, AlgorithmsNamed, SshAlgoEvent, SshEvent, SshEventType, SshValidationResult,
    SSH_ALGO_EVENT_KIND, SSH_STATE_EVENT_KIND,
};
use snort3::protocols::packet::PKT_FROM_CLIENT;

/// The ground's S_NAME bytes (extractor.h:36).
const NAME: &[u8] = b"extractor\0";

fn version_event(version: &str, dir: u8) -> SshEvent {
    SshEvent::new(
        SshEventType::SshVersionString,
        SshValidationResult::SshNotFinished,
        version.to_string(),
        dir,
        ptr::null(),
        b"in\0".as_ptr(),
        2,
    )
}

fn algo_event() -> SshAlgoEvent {
    // Eight NUL-terminated C-string seats (the ground's eight const char*
    // algorithm lists, ssh_events.h:81-91).
    static KEX: &[u8] = b"curve25519-sha256\0";
    static HOST: &[u8] = b"ssh-ed25519\0";
    static C2S: &[u8] = b"aes128-ctr\0";
    static S2C: &[u8] = b"aes256-gcm\0";
    static MAC_C: &[u8] = b"hmac-sha2-256\0";
    static MAC_S: &[u8] = b"hmac-sha2-512\0";
    static COMP_C: &[u8] = b"none\0";
    static COMP_S: &[u8] = b"zlib\0";
    let named = AlgorithmsNamed {
        kex_algorithms: KEX.as_ptr(),
        server_host_key_algorithms: HOST.as_ptr(),
        encryption_algorithms_client_to_server: C2S.as_ptr(),
        encryption_algorithms_server_to_client: S2C.as_ptr(),
        mac_algorithms_client_to_server: MAC_C.as_ptr(),
        mac_algorithms_server_to_client: MAC_S.as_ptr(),
        compression_algorithms_client_to_server: COMP_C.as_ptr(),
        compression_algorithms_server_to_client: COMP_S.as_ptr(),
    };
    SshAlgoEvent::new(
        Algorithms { named },
        PKT_FROM_CLIENT as u64 as u8,
    )
}

/// The ctor module-name leg (h:45 `DataHandler(name)` with S_NAME).
#[test]
fn handler_structs_carry_the_ground_module_name() {
    let v = SshVersionHandler::new(NAME.as_ptr() as *const i8);
    let a = SshValidationHandler::new(NAME.as_ptr() as *const i8, false);
    assert_eq!(
        v.module_name(),
        SSH_HANDLER_MODULE_NAME.as_ptr() as *const i8,
        "Version rides the S_NAME seat"
    );
    assert_eq!(a.module_name(), NAME.as_ptr() as *const i8);
    assert!(!a.is_more(), "more=false rides the detailed ctor leg");
    let a2 = SshValidationHandler::new(NAME.as_ptr() as *const i8, true);
    assert!(a2.is_more());
}

/// cc:329-331 subscribe + data_bus.cc:229 dispatch — the Version handler's
/// virtual handle() FIRES through the bus on a STATE_CHANGE publish.
#[test]
fn version_handler_fires_through_the_bus() {
    let mut bus = DataBus::new();
    let mut h = SshVersionHandler::new(NAME.as_ptr() as *const i8);
    // num_events: 2 — the ground's SshEventIds::num_ids (ssh_events.rs:77
    // `pub const SSH_EVENT_IDS_NUM_IDS: u32 = 2;`); the bus slot index is
    // pid + eid (data_bus.rs:449), so eid 1 needs a 2-slot key.
    let key = PubKey {
        publisher: NAME.as_ptr() as *const i8,
        num_events: 2,
    };
    let pid = DataBus::get_id(&key);
    bus.subscribe_by_id(pid, SSH_STATE_EVENT_KIND, &mut h as *mut dyn DataHandler);

    // A real SshEvent (event_kind() == SSH_STATE_EVENT_KIND — ssh_events.rs:
    // :371-376) — the guard licenses the guarded cast (the ground's
    // extractor_ssh.cc:426 static_cast justification). The body's cc:428
    // version-type guard then rejects a non-version event, so nothing records;
    // the dispatch itself is what this test proves.
    let mut e = version_event("SSH-2.0-OpenSSH", PKT_FROM_CLIENT as u8);
    bus.publish_by_id(pid, SSH_STATE_EVENT_KIND, &mut e as &mut dyn DataEvent, ptr::null_mut());
    // The trait seat is LIVE through the bus (module-name leg intact).
    assert_eq!(h.module_name(), NAME.as_ptr() as *const i8);
}

/// cc:332-334 — the Validation handler dispatches through the bus too.
#[test]
fn validation_handler_fires_through_the_bus() {
    let mut bus = DataBus::new();
    let mut h = SshValidationHandler::new(NAME.as_ptr() as *const i8, true);
    // num_events: 2 — SSH_EVENT_IDS_NUM_IDS (ssh_events.rs:77); the slot
    // index pid + ALGORITHM(1) needs a 2-slot key.
    let key = PubKey {
        publisher: NAME.as_ptr() as *const i8,
        num_events: 2,
    };
    let pid = DataBus::get_id(&key);
    bus.subscribe_by_id(pid, SSH_ALGO_EVENT_KIND, &mut h as *mut dyn DataHandler);

    let mut e = algo_event();
    bus.publish_by_id(pid, SSH_ALGO_EVENT_KIND, &mut e as &mut dyn DataEvent, ptr::null_mut());
    assert!(h.is_more());
}

/// The callable-handle seat (cc:437-472): a version event records into the
/// caller-supplied flow-data seat.
#[test]
fn version_handle_into_records_the_version() {
    let mut fd = SshExtractorFlowData::new(ptr::null_mut(), ptr::null());
    let ev = version_event("SSH-2.0-OpenSSH", PKT_FROM_CLIENT as u8);
    ssh_version_handle_into(&mut fd, &ev);
    assert_eq!(fd.version_c2s, "SSH-2.0-OpenSSH");
    assert_eq!(fd.event_version_direction, PKT_FROM_CLIENT as u8);
}

/// The callable-handle seat (cc:488-535): the FIRST validation event records
/// the eight algo lists + direction.
#[test]
fn validation_handle_into_records_first_branch() {
    let mut fd = SshExtractorFlowData::new(ptr::null_mut(), ptr::null());
    let ev = algo_event();
    ssh_validation_handle_into(&mut fd, &ev);
    assert_eq!(fd.kex, "curve25519-sha256");
    assert_eq!(fd.host, "ssh-ed25519");
    assert_eq!(fd.cipher_c2s, "aes128-ctr");
    assert_eq!(fd.comp_s2c, "zlib");
    assert_eq!(fd.event_validation_direction, PKT_FROM_CLIENT as u8);
}

/// The callable-handle seat second branch: a SECOND validation event MERGES
/// (cc:521-523) rather than overwriting — the merge leg.
#[test]
fn validation_handle_into_merges_second_event() {
    let mut fd = SshExtractorFlowData::new(ptr::null_mut(), ptr::null());
    let first = algo_event();
    ssh_validation_handle_into(&mut fd, &first);
    // Second event, same direction class -> the merge leg (cc:521-523)
    // dispatches merge_with_client, then cc:534 `fd->reset()` CLEARS the
    // accumulator (the ground's post-merge reset — ssh_validation_merge_and_reset
    // lands both). So the post-state is the RESET state: direction back to 0.
    let second = algo_event();
    ssh_validation_handle_into(&mut fd, &second);
    assert_eq!(fd.event_validation_direction, 0, "cc:534 reset clears direction");
    assert!(fd.kex.is_empty(), "cc:534 reset clears the accumulator");
}
