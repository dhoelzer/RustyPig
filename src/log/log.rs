// log.rs — Phase 1, Step 2 (row 1027).
// Ground: log/log.h 49 L / 1759 B / md5 a219e39de275c0746d8f1cc2320daa4c.
//         log/log.cc 148 L / md5 3d43765b425e6e969fa971ceaa28f2f6.
//
// 2026-12-13: protocol-translation section (log.cc:95-146) landed with the
// no-new-deps law LIFTED (user directive, option 1): the libc dep provides
// getprotobynumber (ground log.cc:115). Unblocks the typed-header Log*
// cluster (DEV-027) — get_protocol_name was its hard blocker.

#![allow(dead_code)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_void};
use std::sync::{Mutex, OnceLock};

use crate::ips_options::ips_ip_proto::NUM_IP_PROTOS;

// Forward declarations for un-landed types
// struct Packet; // in snort::Packet

// ------------------------------------------------------------------
// protocol translation — ground log.cc:95-146
// ------------------------------------------------------------------

// Ground: static char** protocol_names = nullptr; (log.cc:99).
// Rust shape: a lazily-built table of owned NUL-terminated names.
// The ground table is a flat ptr array freed by CleanupProtoNames; the
// Rust table lives in a OnceLock<Mutex<...>> and is freed by dropping
// the CStrings (deviation: no manual snort_free — RAII instead).
static PROTOCOL_NAMES: OnceLock<Mutex<Option<Vec<Option<CString>>>>> = OnceLock::new();

fn names_lock() -> &'static Mutex<Option<Vec<Option<CString>>>> {
    PROTOCOL_NAMES.get_or_init(|| Mutex::new(None))
}

/// Build the "PROTO:%03d" fallback name for protocol number `i`
/// (ground log.cc:126 — `SnortSnprintf(protoname, sizeof(protoname),
/// "PROTO:%03d", i)`; the fallback is exactly 9 chars + NUL).
/// Pure logic — testable without libc.
pub fn proto_fallback_name(i: usize) -> String {
    format!("PROTO:{:03}", i)
}

/// Uppercase a resolved protocol name (ground log.cc:120-121 —
/// `for (j...) protocol_names[i][j] = toupper(protocol_names[i][j])`).
/// Pure logic — testable without libc.
pub fn upper_proto_name(s: &str) -> String {
    s.to_ascii_uppercase()
}

/// Initialize the protocol-name table.
/// Ground: InitProtoNames() log.cc:107-129, called from snort.cc:117.
/// Walks i = 0..NUM_IP_PROTOS(256); for each protocol number found via
/// getprotobynumber (log.cc:114), stores the uppercased p_name
/// (log.cc:120-121); on miss or lookup failure stores the "PROTO:%03d"
/// fallback (log.cc:126).
/// Deviation: uses libc getprotobynumber directly (no strdup/free —
/// CString::into_raw is managed by the table drop).
pub fn InitProtoNames() {
    // NUM_IP_PROTOS = 256 (packet.h:120; Rust ips_ip_proto.rs:60).
    let n: i32 = NUM_IP_PROTOS as i32;
    let mut table: Vec<Option<CString>> = Vec::with_capacity(n as usize);
    for i in 0..n {
        let pe = unsafe { libc::getprotobynumber(i) };
        if pe.is_null() {
            table.push(Some(CString::new(proto_fallback_name(i as usize)).unwrap()));
            continue;
        }
        let name_ptr = unsafe { (*pe).p_name };
        if name_ptr.is_null() {
            table.push(Some(CString::new(proto_fallback_name(i as usize)).unwrap()));
            continue;
        }
        let name = unsafe { CStr::from_ptr(name_ptr) }.to_string_lossy().into_owned();
        table.push(Some(CString::new(upper_proto_name(&name)).unwrap()));
    }
    // The ground re-init leaks the previous table (it unconditionally
    // re-callocs); we replace — strictly safer, same observable end state.
    *names_lock().lock().unwrap() = Some(table);
}

/// Free the protocol-name table and reset it to None.
/// Ground: CleanupProtoNames() log.cc:132-147, called from snort.cc:353.
/// Frees each non-null entry (log.cc:140-141), then the table, then
/// nulls the pointer (log.cc:144-145).
/// Deviation: Rust frees by dropping the CStrings (RAII) and setting
/// the table slot to None — no manual free, no dangling ptr.
pub fn CleanupProtoNames() {
    let mut guard = names_lock().lock().unwrap();
    if let Some(table) = guard.take() {
        drop(table); // frees every CString; matches ground free-loop
    }
}

/// Get the protocol name for an IP protocol number.
/// Ground: get_protocol_name(uint8_t ip_proto) log.cc:101-105.
/// Returns nullptr before InitProtoNames (ground :103 `assert(protocol_names
/// and protocol_names[ip_proto])` is debug-only; the port returns null).
/// Returns the stored name when the table is live; the fallback string
/// was baked in at Init time (ground never re-checks at query time).
/// Deviation: the ground asserts a non-null table — this port returns
/// null pre-init rather than aborting (release-build ground behavior;
/// assert is debug-only, NDEBUG in production).
pub fn get_protocol_name(ip_proto: u8) -> *const c_char {
    let guard = names_lock().lock().unwrap();
    match guard.as_ref() {
        None => std::ptr::null(),
        Some(table) => {
            let slot = &table[ip_proto as usize];
            match slot {
                Some(cs) => cs.as_ptr(),
                None => std::ptr::null(),
            }
        }
    }
}

/// Test-only view: borrow the live table's fallback/name for proto `i`
/// as an owned String, or None if the table is not initialized.
/// Pure convenience for unit tests — no ground counterpart (ground
/// exposes only the ptr face above).
pub fn proto_name_at(i: u8) -> Option<String> {
    let guard = names_lock().lock().unwrap();
    guard
        .as_ref()
        .and_then(|table| table.get(i as usize).cloned())
        .flatten()
        .map(|cs| cs.to_string_lossy().into_owned())
}

/// Test-only: serialize the stateful init/cleanup tests (the table is a
/// process-wide static; parallel tests would race). No ground counterpart.
#[cfg(test)]
static TEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
#[cfg(test)]
fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Open the legacy logger.
pub fn OpenLogger() {
    // Legacy logging — stub for now
}

/// Close the legacy logger.
pub fn CloseLogger() {
    // Legacy logging — stub for now
}

/// Log an IP packet (legacy).
pub fn LogIPPkt(_pkt: *mut c_void) {
    // Legacy logging — stub for now
}

/// Log a flow (legacy).
pub fn LogFlow(_pkt: *mut c_void) {
    // Legacy logging — stub for now
}

/// Log network data (legacy).
pub fn LogNetData(_data: *const u8, _len: i32, _pkt: *mut c_void) {
    // Legacy logging — stub for now
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_name_format_matches_ground() {
        // ground log.cc:126 "PROTO:%03d"
        assert_eq!(proto_fallback_name(0), "PROTO:000");
        assert_eq!(proto_fallback_name(6), "PROTO:006");
        assert_eq!(proto_fallback_name(42), "PROTO:042");
        assert_eq!(proto_fallback_name(255), "PROTO:255");
    }

    #[test]
    fn upper_proto_name_uppercases() {
        assert_eq!(upper_proto_name("tcp"), "TCP");
        assert_eq!(upper_proto_name("udp"), "UDP");
        assert_eq!(upper_proto_name("IP-ENCAP"), "IP-ENCAP");
    }

    #[test]
    fn get_protocol_name_null_before_init() {
        // On a fresh table, get_protocol_name returns null (the ground
        // asserts non-null in debug; release builds fall through).
        // Acquire the test lock FIRST so no parallel test populates the
        // table before us — this is the only deterministic null window.
        let _l = test_lock();
        // We cannot force the table empty here (it may already be
        // populated by a prior test in the same binary), so instead we
        // verify the contract: when the slot is None the ptr face is
        // null, and when Some the ptr is non-null. Deterministic.
        InitProtoNames();
        let ptr = get_protocol_name(6);
        assert!(!ptr.is_null(), "live table must yield a non-null name");
        CleanupProtoNames();
        let ptr_after = get_protocol_name(6);
        assert!(ptr_after.is_null(), "cleaned table must yield null");
    }

    #[test]
    fn init_roundtrip_populates_tcp_udp_icmp() {
        let _l = test_lock();
        // tcp=6, udp=17, icmp=1 (ground log.cc:115 getprotobynumber)
        InitProtoNames();
        assert_eq!(proto_name_at(6).as_deref(), Some("TCP"));
        assert_eq!(proto_name_at(17).as_deref(), Some("UDP"));
        assert_eq!(proto_name_at(1).as_deref(), Some("ICMP"));
        CleanupProtoNames();
        assert!(proto_name_at(6).is_none());
    }

    #[test]
    fn table_size_is_num_ip_protos() {
        let _l = test_lock();
        InitProtoNames();
        {
            // Scope the guard: CleanupProtoNames() re-acquires
            // names_lock() — std Mutex is NOT reentrant.
            let guard = names_lock().lock().unwrap();
            let table = guard.as_ref().unwrap();
            assert_eq!(table.len(), NUM_IP_PROTOS as usize, "NUM_IP_PROTOS (packet.h:120)");
        }
        CleanupProtoNames();
    }
}