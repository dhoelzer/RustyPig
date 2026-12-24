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