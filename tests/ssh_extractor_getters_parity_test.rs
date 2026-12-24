//! A3.3a twin — network_inspectors/extractor/extractor_ssh.cc:43-168 parity.
//! The 16-entry buf_getters map (cc:99-117) shape + the direction-filter
//! semantics (cc:43-97: return the algorithm C string ONLY when the event's
//! direction equals the template's T, else "") + the match helper
//! (cc:136-159: first client_item that equals ANY server_item).
//!
//! Ground: src/network_inspectors/extractor/extractor_ssh.cc (554 L) —
//! READ-ONLY; this twin reads the port's own faces only (the event ctor/getter
//! faces are already twin-tested by tests/ssh_events_parity_test.rs).

use std::ffi::{CStr, c_char};

use snort3::network_inspectors::extractor::extractor_ssh::SSH_BUF_GETTER_FIELDS;
use snort3::network_inspectors::extractor::extractor_ssh::{ssh_match, ssh_next_item};
use snort3::protocols::packet::{PKT_FROM_CLIENT, PKT_FROM_SERVER};
use snort3::pub_sub::ssh_events::{Algorithms, AlgorithmsNamed, SshAlgoEvent};

use snort3::network_inspectors::extractor::extractor_logger::{
    ExtractorLogger, ExtractorLoggerFace,
};
use snort3::network_inspectors::extractor::extractor_ssh::{
    ssh_get_field_names, ssh_log_fd_fields, SSH_FD_BUF_GETTER_FIELDS,
    SSH_FD_NUM_GETTER_FIELDS, SshExtractorFlowData,
};
use snort3::network_inspectors::extractor::extractors::set_logger;
use snort3::file_api::file_lib::TimeVal;
use snort3::sfip::sf_ip::SfIp;
use snort3::framework::connector::ConnectorId;

/// The ground cc:99-117 name list, verbatim (order + spelling).
const GROUND_BUF_GETTER_NAMES: [&str; 16] = [
    "client.kex_alg",
    "client.host_key_alg",
    "client.cipher_c2s_alg",
    "client.cipher_s2c_alg",
    "client.mac_c2s_alg",
    "client.mac_s2c_alg",
    "client.compression_c2s_alg",
    "client.compression_s2c_alg",
    "server.kex_alg",
    "server.host_key_alg",
    "server.cipher_c2s_alg",
    "server.cipher_s2c_alg",
    "server.mac_c2s_alg",
    "server.mac_s2c_alg",
    "server.compression_c2s_alg",
    "server.compression_s2c_alg",
];

/// Build a SshAlgoEvent whose eight algorithm lists point at NUL-terminated
/// c"" literal seats (one per list so each getter's string is
/// distinguishable). The Algorithms union is constructed with the named arm
/// initialized (safe construction; the getter reads are unsafe inside
/// ssh_events.rs, already twin-tested there).
fn algo_event(direction: u8) -> SshAlgoEvent {
    let named = AlgorithmsNamed {
        kex_algorithms: c"curve25519-sha256".as_ptr() as *const u8,
        server_host_key_algorithms: c"ssh-ed25519".as_ptr() as *const u8,
        encryption_algorithms_client_to_server: c"aes128-ctr".as_ptr() as *const u8,
        encryption_algorithms_server_to_client: c"aes256-ctr".as_ptr() as *const u8,
        mac_algorithms_client_to_server: c"hmac-sha2-256".as_ptr() as *const u8,
        mac_algorithms_server_to_client: c"hmac-sha2-512".as_ptr() as *const u8,
        compression_algorithms_client_to_server: c"none".as_ptr() as *const u8,
        compression_algorithms_server_to_client: c"zlib".as_ptr() as *const u8,
    };
    SshAlgoEvent::new(Algorithms { named }, direction)
}

/// The eight algorithm strings in cc:101-108 (client.*) / cc:109-116
/// (server.*) table order — the per-entry expectations for a matching event.
const ALGO_BYTES: [&[u8]; 8] = [
    b"curve25519-sha256\0",
    b"ssh-ed25519\0",
    b"aes128-ctr\0",
    b"aes256-ctr\0",
    b"hmac-sha2-256\0",
    b"hmac-sha2-512\0",
    b"none\0",
    b"zlib\0",
];

/// Read a getter's returned pointer as bytes (the ground returns a
/// NUL-terminated C string; cc:43-97). SAFETY: every getter returns either
/// the event's algorithm seat (a c"" literal above, NUL-terminated) or the
/// ssh_empty_ptr() "" seat — both NUL-terminated and live for the call.
unsafe fn ptr_bytes(p: *const c_char) -> Vec<u8> {
    // SAFETY: callers pass NUL-terminated seat pointers (see doc above).
    unsafe { CStr::from_ptr(p) }.to_bytes_with_nul().to_vec()
}

#[test]
fn ssh_buf_table_shape() {
    // cc:99-117: 16 entries, names + order verbatim.
    assert_eq!(SSH_BUF_GETTER_FIELDS.len(), 16);
    for (i, (name, _)) in SSH_BUF_GETTER_FIELDS.iter().enumerate() {
        assert_eq!(*name, GROUND_BUF_GETTER_NAMES[i], "entry {i} name mismatch");
    }
    // Each fn pointer is callable and non-null: with a direction that matches
    // NEITHER template instantiation (ground T is PKT_FROM_CLIENT/PKT_FROM_SERVER
    // only, cc:101-116), every getter takes the "" leg — a valid non-null empty
    // C string (ground returns "", cc:47 etc.).
    let ev = algo_event(0);
    for (name, f) in SSH_BUF_GETTER_FIELDS.iter() {
        let p = f(&ev);
        assert!(!p.is_null(), "{name}: getter returned a null pointer");
        assert_eq!(unsafe { ptr_bytes(p) }, b"\0", "{name}: no-match leg must be \"\"");
    }
}

#[test]
fn ssh_buf_direction_filter_match() {
    // PKT_FROM_CLIENT event (cc:101-108): the client.* getters (table
    // indices 0-7) return the algorithm string; the server.* getters
    // (indices 8-15, cc:109-116) return "" (direction filter).
    let ev = algo_event(PKT_FROM_CLIENT as u8);
    for i in 0..8 {
        let p = SSH_BUF_GETTER_FIELDS[i].1(&ev);
        assert_eq!(
            unsafe { ptr_bytes(p) },
            ALGO_BYTES[i],
            "{}: direction filter (client event)",
            GROUND_BUF_GETTER_NAMES[i]
        );
    }
    for i in 8..16 {
        let p = SSH_BUF_GETTER_FIELDS[i].1(&ev);
        assert_eq!(
            unsafe { ptr_bytes(p) },
            b"\0",
            "{}: direction filter (client event -> \"\")",
            GROUND_BUF_GETTER_NAMES[i]
        );
    }

    // Mirror: a PKT_FROM_SERVER event (cc:109-116) — the server.* getters
    // return the algorithm string, the client.* getters return "".
    let ev = algo_event(PKT_FROM_SERVER as u8);
    for i in 8..16 {
        let p = SSH_BUF_GETTER_FIELDS[i].1(&ev);
        assert_eq!(
            unsafe { ptr_bytes(p) },
            ALGO_BYTES[i - 8],
            "{}: direction filter (server event)",
            GROUND_BUF_GETTER_NAMES[i]
        );
    }
    for i in 0..8 {
        let p = SSH_BUF_GETTER_FIELDS[i].1(&ev);
        assert_eq!(
            unsafe { ptr_bytes(p) },
            b"\0",
            "{}: direction filter (server event -> \"\")",
            GROUND_BUF_GETTER_NAMES[i]
        );
    }
}

#[test]
fn ssh_match_helper() {
    // cc:136-159: client OUTER, server INNER; return the FIRST client_item
    // that equals ANY server_item. The brief's example lists are
    // client="aes128,aes256,chacha20", server="chacha20,aes128" — the first
    // client item that also appears in the server list is "aes128" (the
    // brief's headline says "chacha20", but its own gloss — "the FIRST client
    // item that also appears in the server list — ground cc:136-159 iterates
    // client outer, server inner" — and the ground loop both yield "aes128";
    // ground-faithful wins, deviation noted in the unit report).
    assert_eq!(ssh_match("aes128,aes256,chacha20", "chacha20,aes128"), "aes128");
    // Unambiguous winner: "chacha20" is the only shared item.
    assert_eq!(ssh_match("aes128,aes256,chacha20", "chacha20,diffie-hellman"), "chacha20");
    // No-match case (cc:158): "".
    assert_eq!(ssh_match("aes128,aes256", "chacha20,poly1305"), "");
    // Empty client list (cc:143 loop never entered) -> "" (cc:158).
    assert_eq!(ssh_match("", "aes128"), "");

    // next_item advance semantics (cc:119-134): item out, pointer past the
    // comma; the past-the-end leg returns "" without advancing (cc:121-122).
    // (Rust 2024 bans \0 inside c"..." literals; the byte-literal seat is
    // NUL-terminated and 'static.)
    let seat: *const c_char = b"aes128,aes256\0".as_ptr() as *const c_char;
    let mut p: *const c_char = seat;
    assert_eq!(ssh_next_item(&mut p), "aes128");
    assert_eq!(ssh_next_item(&mut p), "aes256");
    assert_eq!(ssh_next_item(&mut p), "");
}

// ---------------------------------------------------------------------
// A3.3c-ii.b — the ssh fd getters + tables + trim.
// ---------------------------------------------------------------------

#[test]
fn ssh_fd_num_table_shape() {
    use snort3::network_inspectors::extractor::extractor_ssh::SSH_FD_NUM_GETTER_FIELDS;

    // ground cc:299-302: exactly ONE entry, named "version".
    assert_eq!(SSH_FD_NUM_GETTER_FIELDS.len(), 1);
    assert_eq!(SSH_FD_NUM_GETTER_FIELDS[0].0, "version");
}

#[test]
fn ssh_fd_buf_table_shape() {
    use snort3::network_inspectors::extractor::extractor_ssh::SSH_FD_BUF_GETTER_FIELDS;

    // ground cc:304-314: exactly EIGHT entries, names and order verbatim.
    let names: Vec<&str> = SSH_FD_BUF_GETTER_FIELDS.iter().map(|(n, _)| *n).collect();
    assert_eq!(
        names,
        vec![
            "direction",
            "client.version",
            "server.version",
            "cipher_alg",
            "mac_alg",
            "compression_alg",
            "kex_alg",
            "host_key_alg",
        ]
    );
}

#[test]
fn ssh_fd_getters_read_the_flow_data() {
    use snort3::network_inspectors::extractor::extractor_ssh::{
        ssh_fd_get_cipher_alg, ssh_fd_get_client_version, ssh_fd_get_direction,
        ssh_fd_get_host_key_alg, ssh_fd_get_kex_alg, ssh_fd_get_mac_alg,
        ssh_fd_get_server_version, ssh_fd_get_version, SshExtractorFlowData,
    };
    use std::ffi::CStr;
    use std::ptr;

    let mut fd = SshExtractorFlowData::new(ptr::null_mut(), ptr::null());
    fd.version = 2;
    fd.direction = String::from("client");
    fd.version_c2s = String::from("SSH-2.0-OpenSSH_8.9");
    fd.version_s2c = String::from("SSH-2.0-libssh");
    fd.cipher_c2s = String::from("aes128-ctr");
    fd.mac_c2s = String::from("hmac-sha2-256");
    fd.kex = String::from("curve25519-sha256");
    fd.host = String::from("ssh-ed25519");

    // SAFETY: each seat is refilled by its own getter immediately before the
    // read, and `fd` outlives every pointer. `.unwrap()` here is the
    // approved test-file posture (the src-side forbidden-token scan does NOT
    // apply to tests/).
    unsafe {
        assert_eq!(ssh_fd_get_version(&fd), 2);
        assert_eq!(CStr::from_ptr(ssh_fd_get_direction(&fd)).to_str().unwrap(), "client");
        assert_eq!(
            CStr::from_ptr(ssh_fd_get_client_version(&fd)).to_str().unwrap(),
            "SSH-2.0-OpenSSH_8.9"
        );
        assert_eq!(
            CStr::from_ptr(ssh_fd_get_server_version(&fd)).to_str().unwrap(),
            "SSH-2.0-libssh"
        );
        assert_eq!(
            CStr::from_ptr(ssh_fd_get_cipher_alg(&fd)).to_str().unwrap(),
            "aes128-ctr"
        );
        assert_eq!(
            CStr::from_ptr(ssh_fd_get_mac_alg(&fd)).to_str().unwrap(),
            "hmac-sha2-256"
        );
        assert_eq!(
            CStr::from_ptr(ssh_fd_get_kex_alg(&fd)).to_str().unwrap(),
            "curve25519-sha256"
        );
        assert_eq!(
            CStr::from_ptr(ssh_fd_get_host_key_alg(&fd)).to_str().unwrap(),
            "ssh-ed25519"
        );
    }
}

#[test]
fn ssh_trim_strips_trailing_whitespace_only() {
    use snort3::network_inspectors::extractor::extractor_ssh::ssh_trim;

    // ground cc:38-41: the character set is EXACTLY " \n\r\t".
    let mut s = String::from("SSH-2.0-OpenSSH_8.9  \n\t\r");
    ssh_trim(&mut s);
    assert_eq!(s, "SSH-2.0-OpenSSH_8.9");

    // Interior whitespace is KEPT (ground erases from the tail only).
    let mut s2 = String::from(" a b ");
    ssh_trim(&mut s2);
    assert_eq!(s2, " a b");

    // ground's `npos + 1` wraps to 0 -> erase(0) -> the whole string goes.
    let mut s3 = String::from("   \n\t ");
    ssh_trim(&mut s3);
    assert_eq!(s3, "");

    let mut s4 = String::new();
    ssh_trim(&mut s4);
    assert_eq!(s4, "");
}
// ---------------------------------------------------------------------
// A3.3c-ii.c — ssh_get_field_names + the two fd-log loops
// (ground extractor_ssh.cc:346-357, :390-401, :403-414).
// ---------------------------------------------------------------------

/// Ground cc:346-357 — the ssh fd field names, in order: the ONE fd_num
/// name then the EIGHT fd_buf names, verbatim from cc:300 / cc:306-313.
#[test]
fn ssh_get_field_names_is_num_then_buf() {
    let names = ssh_get_field_names();

    // cc:350-351 — fd_num_fields contributes exactly one name.
    assert_eq!(names.len(), 9, "1 fd_num + 8 fd_buf = 9");
    assert_eq!(names[0], "version");

    // cc:353-354 — fd_buf_fields contributes eight, in ground order.
    let expected_buf: [&str; 8] = [
        "direction",
        "client.version",
        "server.version",
        "cipher_alg",
        "mac_alg",
        "compression_alg",
        "kex_alg",
        "host_key_alg",
    ];
    for (i, want) in expected_buf.iter().enumerate() {
        assert_eq!(names[1 + i], *want, "fd_buf name {}", i);
    }

    // The two tables and the name list must agree element for element.
    for (i, (name, _)) in SSH_FD_NUM_GETTER_FIELDS.iter().enumerate() {
        assert_eq!(names[i], *name);
    }
    for (i, (name, _)) in SSH_FD_BUF_GETTER_FIELDS.iter().enumerate() {
        assert_eq!(names[1 + i], *name);
    }
}

/// A recording logger seat (the twin seat) — records the u64 and the
/// (name, value, len) emissions in call order. Same shape as the
/// RecordingLogger in tests/a3_typed_handler_parity_test.rs:51-75.
#[derive(Default)]
struct FdRecordingLogger {
    u64_fields: Vec<(String, u64)>,
    str_len_fields: Vec<(String, String, usize)>,
    open_count: usize,
    closed_with: Vec<ConnectorId>,
}

impl ExtractorLoggerFace for FdRecordingLogger {
    fn is_strict(&self) -> bool {
        false
    }
    fn add_header(&mut self, _fields: &[&str], _id: ConnectorId) {}
    fn add_footer(&mut self, _id: ConnectorId) {}
    fn add_field_str(&mut self, _name: &str, _value: &str) {}
    fn add_field_str_len(&mut self, name: &str, value: &str, len: usize) {
        self.str_len_fields
            .push((name.to_string(), value.to_string(), len));
    }
    fn add_field_u64(&mut self, name: &str, value: u64) {
        self.u64_fields.push((name.to_string(), value));
    }
    fn add_field_f64(&mut self, _name: &str, _value: f64) {}
    fn add_field_timeval(&mut self, _name: &str, _value: TimeVal) {}
    fn add_field_sfip(&mut self, _name: &str, _value: &SfIp) {}
    fn add_field_bool(&mut self, _name: &str, _value: bool) {}
    fn add_field_str_list(&mut self, _name: &str, _value: &[&str]) {}
    fn add_field_u64_list(&mut self, _name: &str, _value: &[u64]) {}
    fn add_field_bool_list(&mut self, _name: &str, _value: &[bool]) {}
    fn open_record(&mut self) {
        self.open_count += 1;
    }
    fn close_record(&mut self, id: ConnectorId) {
        self.closed_with.push(id);
    }
}

/// cc:390-401 / cc:403-414 via cc:546-553 — with the logger seat EMPTY,
/// the log path must emit NOTHING and report 0 fields (the null-seat guard,
/// same posture as ExtractorEvent::log extractors.rs:565).
#[test]
fn ssh_log_fd_fields_null_seat_emits_nothing() {
    let mut fd = SshExtractorFlowData::new(
        std::ptr::null_mut(),
        std::ptr::null(),
    );
    fd.version = 7;
    fd.direction = String::from("client");

    // The default seat is null (extractors_parity_test.rs:549 asserts it).
    set_logger(null_wide_seat());
    assert_eq!(ssh_log_fd_fields(&fd), 0);
}

/// cc:390-414 — with a RECORDING seat installed, the two loops emit the
/// fd_num group then the fd_buf group, in the ground's dump() order
/// (cc:550 then cc:551), and ssh_log_fd_fields reports 9 fields.
#[test]
fn ssh_log_fd_fields_records_num_then_buf() {
    let mut fd = SshExtractorFlowData::new(
        std::ptr::null_mut(),
        std::ptr::null(),
    );
    fd.version = 42;
    fd.direction = String::from("server");

    let mut rec = FdRecordingLogger::default();
    // SAFETY (house pattern, tests/a3_typed_handler_parity_test.rs:169-172):
    // rec outlives the seat because set_logger below is reset before rec
    // drops.
    let thin: *mut FdRecordingLogger = &mut rec;
    set_logger(thin as *mut dyn ExtractorLoggerFace);

    let emitted = ssh_log_fd_fields(&fd);
    assert_eq!(emitted, 9);

    // cc:544 + cc:553 — the record is opened once and closed once.
    assert_eq!(rec.open_count, 1);
    assert_eq!(rec.closed_with.len(), 1);

    // cc:390-401 — the fd_num group: ONE u64 emission.
    assert_eq!(rec.u64_fields.len(), 1);
    assert_eq!(rec.u64_fields[0].0, "version");
    assert_eq!(rec.u64_fields[0].1, 42);

    // cc:403-414 — the fd_buf group: EIGHT (name, value, len) emissions,
    // in ground order, and the FIRST is `direction`.
    assert_eq!(rec.str_len_fields.len(), 8);
    assert_eq!(rec.str_len_fields[0].0, "direction");
    assert_eq!(rec.str_len_fields[0].1, "server");
    assert_eq!(rec.str_len_fields[0].2, 6);
    assert_eq!(rec.str_len_fields[7].0, "host_key_alg");

    // The emitted order must match ssh_get_field_names()'s order.
    let names = ssh_get_field_names();
    let mut got: Vec<String> = Vec::new();
    got.push(rec.u64_fields[0].0.clone());
    for (n, _, _) in &rec.str_len_fields {
        got.push(n.clone());
    }
    assert_eq!(got, names.iter().map(|s| s.to_string()).collect::<Vec<_>>());

    // reset the thread_local seat (hygiene)
    set_logger(null_wide_seat());
}

/// The null wide logger seat (house pattern,
/// tests/extractors_parity_test.rs:534-539).
fn null_wide_seat() -> *mut dyn ExtractorLoggerFace {
    let thin: *const ExtractorLogger = std::ptr::null();
    thin as *const dyn ExtractorLoggerFace as *mut dyn ExtractorLoggerFace
}

/// cc:316 + cc:343-344 — the `log_id` subclass seat: `nullptr` until
/// `internal_tinit` runs, then the supplied id. cc:553 then closes the record
/// with that id (or `ConnectorId::NULL` while the seat is still null, the
/// representable stand-in for the ground's deref of a null pointer).
#[test]
fn ssh_internal_tinit_seeds_log_id_seat() {
    use snort3::network_inspectors::extractor::extractor_ssh::{
        ssh_internal_tinit, ssh_log_id,
    };
    use snort3::framework::connector::ConnectorId;

    // cc:316 — the initial value is null, so the seat reads None.
    ssh_internal_tinit(None);
    assert_eq!(ssh_log_id(), None);

    // cc:343-344 — internal_tinit(service_id) { log_id = service_id; }
    let id = ConnectorId::Named("ssh");
    ssh_internal_tinit(Some(&id));
    assert_eq!(ssh_log_id(), Some(ConnectorId::Named("ssh")));

    // cc:553 — with the seat seeded, close_record receives THAT id.
    let mut fd = SshExtractorFlowData::new(std::ptr::null_mut(), std::ptr::null());
    fd.version = 1;
    let mut rec = FdRecordingLogger::default();
    let thin: *mut FdRecordingLogger = &mut rec;
    set_logger(thin as *mut dyn ExtractorLoggerFace);
    ssh_log_fd_fields(&fd);
    assert_eq!(rec.closed_with, vec![ConnectorId::Named("ssh")]);

    // restore the null seat so no later test inherits this one's id.
    ssh_internal_tinit(None);
    // house reset (this twin's own pattern, line 390/443): drop the seat.
    set_logger(null_wide_seat());
}

/// cc:553 with an UNSEEDED seat — the ground would deref a null pointer (UB);
/// the port substitutes `ConnectorId::NULL` (framework/connector.rs:41).
#[test]
fn ssh_close_record_with_null_seat_uses_connector_null() {
    use snort3::network_inspectors::extractor::extractor_ssh::{
        ssh_internal_tinit, ssh_log_id,
    };
    use snort3::framework::connector::ConnectorId;

    ssh_internal_tinit(None);
    assert_eq!(ssh_log_id(), None);

    let mut fd = SshExtractorFlowData::new(std::ptr::null_mut(), std::ptr::null());
    fd.version = 2;
    let mut rec = FdRecordingLogger::default();
    let thin: *mut FdRecordingLogger = &mut rec;
    set_logger(thin as *mut dyn ExtractorLoggerFace);
    ssh_log_fd_fields(&fd);
    assert_eq!(rec.closed_with, vec![ConnectorId::NULL]);

    // house reset (this twin's own pattern, line 390/443): drop the seat.
    set_logger(null_wide_seat());
}
/// cc:505-521 — the first validation event COPIES all eight algorithm strings
/// from the event and records its direction. Assert the copy is verbatim (not
/// matched: the accumulators start empty, so match and copy agree here, and
/// the direction assignment is what makes the SECOND event take the merge leg).
#[test]
fn ssh_validation_record_algos_copies_eight_and_sets_direction() {
    use snort3::pub_sub::ssh_events::{Algorithms, AlgorithmsNamed, SshAlgoEvent};
    use snort3::network_inspectors::extractor::extractor_ssh::{
        ssh_validation_branch_is_first, ssh_validation_record_algos,
    };

    // A fully-populated named union: every getter returns a NUL-terminated seat.
    let named = AlgorithmsNamed {
        kex_algorithms: c"kex-curve25519".as_ptr() as *const u8,
        server_host_key_algorithms: c"ssh-ed25519".as_ptr() as *const u8,
        encryption_algorithms_client_to_server: c"aes128-ctr".as_ptr() as *const u8,
        encryption_algorithms_server_to_client: c"aes256-gcm".as_ptr() as *const u8,
        mac_algorithms_client_to_server: c"hmac-sha2-256".as_ptr() as *const u8,
        mac_algorithms_server_to_client: c"hmac-sha1".as_ptr() as *const u8,
        compression_algorithms_client_to_server: c"none".as_ptr() as *const u8,
        compression_algorithms_server_to_client: c"zlib".as_ptr() as *const u8,
    };
    let event = SshAlgoEvent::new(Algorithms { named }, 1); // PKT_FROM_CLIENT-shaped

    // cc:505 — a fresh accumulator is on the first-branch predicate.
    let mut fd = SshExtractorFlowData::new(std::ptr::null_mut(), std::ptr::null());
    assert!(ssh_validation_branch_is_first(&fd));
    assert_eq!(fd.cipher_c2s, "");
    assert_eq!(fd.kex, "");

    ssh_validation_record_algos(&mut fd, &event);

    // cc:507-514 — the eight copies are VERBATIM.
    assert_eq!(fd.cipher_c2s, "aes128-ctr");
    assert_eq!(fd.cipher_s2c, "aes256-gcm");
    assert_eq!(fd.mac_c2s, "hmac-sha2-256");
    assert_eq!(fd.mac_s2c, "hmac-sha1");
    assert_eq!(fd.comp_c2s, "none");
    assert_eq!(fd.comp_s2c, "zlib");
    assert_eq!(fd.kex, "kex-curve25519");
    assert_eq!(fd.host, "ssh-ed25519");

    // cc:516 — the direction is recorded, so the predicate is now false and
    // the second event would take the merge leg (cc:525-530).
    assert_eq!(fd.event_validation_direction, 1);
    assert!(!ssh_validation_branch_is_first(&fd));
}

/// cc:511-512 + cc:507 — a null/unnamed union leg yields "" on the accumulator,
/// the same result the C++ gives for the unnamed union arm. This is the
/// `cstr_arg` null-guard leg, exercised through the real branch.
#[test]
fn ssh_validation_record_algos_null_legs_yield_empty() {
    use std::ptr;
    use snort3::pub_sub::ssh_events::{Algorithms, AlgorithmsNamed, SshAlgoEvent};
    use snort3::network_inspectors::extractor::extractor_ssh::{
        ssh_validation_branch_is_first, ssh_validation_record_algos,
    };

    // Only kex is populated; the other seven are the null leg.
    let named = AlgorithmsNamed {
        kex_algorithms: c"kex-only".as_ptr() as *const u8,
        server_host_key_algorithms: ptr::null(),
        encryption_algorithms_client_to_server: ptr::null(),
        encryption_algorithms_server_to_client: ptr::null(),
        mac_algorithms_client_to_server: ptr::null(),
        mac_algorithms_server_to_client: ptr::null(),
        compression_algorithms_client_to_server: ptr::null(),
        compression_algorithms_server_to_client: ptr::null(),
    };
    let event = SshAlgoEvent::new(Algorithms { named }, 0);

    let mut fd = SshExtractorFlowData::new(std::ptr::null_mut(), std::ptr::null());
    assert!(ssh_validation_branch_is_first(&fd));
    ssh_validation_record_algos(&mut fd, &event);

    assert_eq!(fd.kex, "kex-only");
    assert_eq!(fd.cipher_c2s, "");
    assert_eq!(fd.host, "");
    // cc:516 with direction 0 — recorded, and the predicate stays true because
    // 0 == 0. That is faithful: the ground re-enters this branch on a second
    // direction-0 event.
    assert_eq!(fd.event_validation_direction, 0);
    assert!(ssh_validation_branch_is_first(&fd));
}
/// cc:521-523 — a client-shaped second event MERGES into the accumulator:
/// the surviving cipher is the ssh_match of the two sides, and merge()
/// (cc:239-247) appends "," + s2c when c2s != s2c. Pre-seeded accumulator +
/// a matching event makes the merge result observable.
#[test]
fn ssh_validation_merge_branch_client_merges() {
    use snort3::pub_sub::ssh_events::{Algorithms, AlgorithmsNamed, SshAlgoEvent};
    use snort3::network_inspectors::extractor::extractor_ssh::{
        ssh_validation_merge_branch, ssh_validation_record_algos,
    };
    use snort3::protocols::packet::PKT_FROM_CLIENT;

    // First branch (ii.e) runs: record a client-shaped event's algos.
    let named1 = AlgorithmsNamed {
        kex_algorithms: c"kex1".as_ptr() as *const u8,
        server_host_key_algorithms: c"host1".as_ptr() as *const u8,
        encryption_algorithms_client_to_server: c"aes128-ctr".as_ptr() as *const u8,
        encryption_algorithms_server_to_client: c"aes256-gcm".as_ptr() as *const u8,
        mac_algorithms_client_to_server: c"mac-c".as_ptr() as *const u8,
        mac_algorithms_server_to_client: c"mac-s".as_ptr() as *const u8,
        compression_algorithms_client_to_server: c"none".as_ptr() as *const u8,
        compression_algorithms_server_to_client: c"zlib".as_ptr() as *const u8,
    };
    let event1 = SshAlgoEvent::new(Algorithms { named: named1 }, PKT_FROM_CLIENT as u8);
    let mut fd = SshExtractorFlowData::new(std::ptr::null_mut(), std::ptr::null());
    ssh_validation_record_algos(&mut fd, &event1);
    assert_eq!(fd.event_validation_direction, PKT_FROM_CLIENT as u8);

    // Second branch (cc:521-523): a client-shaped event whose c2s cipher
    // matches the accumulator's. ssh_match returns the common item; merge()
    // then appends "," + s2c because c2s != s2c.
    let named2 = AlgorithmsNamed {
        kex_algorithms: c"kex2".as_ptr() as *const u8,
        server_host_key_algorithms: c"host2".as_ptr() as *const u8,
        encryption_algorithms_client_to_server: c"aes128-ctr".as_ptr() as *const u8,
        encryption_algorithms_server_to_client: c"aes256-gcm".as_ptr() as *const u8,
        mac_algorithms_client_to_server: c"mac-c2".as_ptr() as *const u8,
        mac_algorithms_server_to_client: c"mac-s2".as_ptr() as *const u8,
        compression_algorithms_client_to_server: c"none".as_ptr() as *const u8,
        compression_algorithms_server_to_client: c"zlib".as_ptr() as *const u8,
    };
    let event2 = SshAlgoEvent::new(Algorithms { named: named2 }, PKT_FROM_CLIENT as u8);
    ssh_validation_merge_branch(&mut fd, &event2);

    // merge_with_client: cipher_c2s = ssh_match(event_c2s, acc_c2s) = "aes128-ctr"
    // merge(): c2s != s2c -> cipher_c2s += "," + "aes256-gcm"
    assert_eq!(fd.cipher_c2s, "aes128-ctr,aes256-gcm");
    assert_eq!(fd.cipher_s2c, "aes256-gcm");
    // the kex/host fields are matched too (kex1 vs kex2 -> no common item -> "")
    assert_eq!(fd.kex, "");
    assert_eq!(fd.host, "");
}

/// cc:521-534 — the full second branch ends in reset(): after the merge,
/// EVERY accumulated field is cleared (cc:359-377), including the direction
/// flags. A direction-0 (server-shaped) accumulator takes the merge_with_server
/// leg and still ends cleared.
#[test]
fn ssh_validation_merge_and_reset_clears_everything() {
    use snort3::pub_sub::ssh_events::{Algorithms, AlgorithmsNamed, SshAlgoEvent};
    use snort3::network_inspectors::extractor::extractor_ssh::{
        ssh_validation_merge_and_reset, ssh_validation_record_algos,
    };

    // Seed via the first branch with direction 0 (server-shaped).
    let named = AlgorithmsNamed {
        kex_algorithms: c"kex".as_ptr() as *const u8,
        server_host_key_algorithms: c"host".as_ptr() as *const u8,
        encryption_algorithms_client_to_server: c"c1".as_ptr() as *const u8,
        encryption_algorithms_server_to_client: c"s1".as_ptr() as *const u8,
        mac_algorithms_client_to_server: c"m1".as_ptr() as *const u8,
        mac_algorithms_server_to_client: c"m2".as_ptr() as *const u8,
        compression_algorithms_client_to_server: c"z1".as_ptr() as *const u8,
        compression_algorithms_server_to_client: c"z2".as_ptr() as *const u8,
    };
    let event = SshAlgoEvent::new(Algorithms { named }, 0);
    let mut fd = SshExtractorFlowData::new(std::ptr::null_mut(), std::ptr::null());
    ssh_validation_record_algos(&mut fd, &event);
    assert_eq!(fd.cipher_c2s, "c1");

    // cc:521-534: direction 0 != PKT_FROM_CLIENT -> merge_with_server leg,
    // then cc:534 reset() clears everything.
    ssh_validation_merge_and_reset(&mut fd, &event);
    assert_eq!(fd.cipher_c2s, "");
    assert_eq!(fd.cipher_s2c, "");
    assert_eq!(fd.mac_c2s, "");
    assert_eq!(fd.mac_s2c, "");
    assert_eq!(fd.comp_c2s, "");
    assert_eq!(fd.comp_s2c, "");
    assert_eq!(fd.kex, "");
    assert_eq!(fd.host, "");
    assert_eq!(fd.event_validation_direction, 0);
}
