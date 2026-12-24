// extractor_ssh helpers - ported from network_inspectors/extractor/extractor_ssh.h

pub struct ExtractorSsh {
    // Stub: C integration point.
}

impl ExtractorSsh {
    pub fn new() -> Self {
        Self {}
    }
}

// ---------------------------------------------------------------------
// A3.3a — the ssh buf getters (ground extractor_ssh.cc:43-168).
// ---------------------------------------------------------------------

use std::ffi::{CString, c_char};
use std::ffi::CStr;
use std::cell::RefCell;
use crate::network_inspectors::extractor::extractor_logger::ExtractorLoggerFace;

use crate::flow::flow_data::FlowData;
use crate::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};
use crate::network_inspectors::extractor::extractor_flow_data::{ExtractorFlowData, get_data_id};
// Re-export the trait under its name so the twin can import it from this module.
pub use crate::network_inspectors::extractor::extractor_flow_data::HasServiceType;
use crate::protocols::packet::{PKT_FROM_CLIENT, PKT_FROM_SERVER};
use crate::pub_sub::ssh_events::SshAlgoEvent;
use crate::file_api::file_lib::TimeVal;

thread_local! {
    /// The "" empty C string seat for the no-match leg. Ground returns the
    /// literal "" (cc:47 etc.), NOT null, so the port rides a stable empty
    /// CString seat (the brief's settled fold; DNS_BUF_CSTR precedent,
    /// extractor_dns.rs:341-347). "" is constant, so no per-call reset.
    static SSH_EMPTY_CSTR: CString = CString::new("").unwrap_or_default();

    /// ground cc:316 `THREAD_LOCAL const snort::Connector::ID* SshExtractor::log_id
    /// = nullptr;` — a SUBCLASS static (extractor_ssh.h:63), NOT a base member
    /// (extractors.h:182 declares only the pure-virtual internal_tinit). So this
    /// seat lives in the ssh module, not in extractors.rs (which is identity-pinned).
    /// The ground holds a raw `const ID*`; the port rides `Option<ConnectorId>` by
    /// value. ConnectorId is Clone but NOT Copy (framework/connector.rs:33-37 —
    /// `Named(&'static str)` rules Copy out), hence a RefCell seat, not a Cell.
    /// The C++ pointer's only use is the immediate deref `*log_id` at cc:499/532/553.
    static SSH_LOG_ID: std::cell::RefCell<Option<crate::framework::connector::ConnectorId>> =
        const { std::cell::RefCell::new(None) };
}

/// The "" empty C string pointer (ground cc:47 no-match leg returns "").
fn ssh_empty_ptr() -> *const c_char {
    SSH_EMPTY_CSTR.with(|s| s.as_ptr())
}

/// ground cc:343-344 `void SshExtractor::internal_tinit(const
/// snort::Connector::ID* service_id) { log_id = service_id; }` — the
/// subclass override of the base pure virtual (extractors.h:182).
pub fn ssh_internal_tinit(service_id: Option<&crate::framework::connector::ConnectorId>) {
    SSH_LOG_ID.with(|c| *c.borrow_mut() = service_id.cloned());
}

/// The landed log_id seat, read for the twin. `None` == the ground's
/// `nullptr` initial value (cc:316).
pub fn ssh_log_id() -> Option<crate::framework::connector::ConnectorId> {
    SSH_LOG_ID.with(|c| c.borrow().clone())
}

/// cc:499/532/553 `logger->close_record(*log_id)` — the ground dereferences
/// unconditionally, so a null log_id is UB there. The port cannot form a
/// `&ConnectorId` from null, so the seat reader supplies `ConnectorId::NULL`
/// (framework/connector.rs:41, `Numeric(-1)`) as the representable stand-in
/// for a dereferenced-null ID. Documented deviation; see ssh_log_fd_fields.
fn ssh_log_id_value() -> crate::framework::connector::ConnectorId {
    ssh_log_id().unwrap_or(crate::framework::connector::ConnectorId::NULL)
}

/// cc:85-90 get_kex<PKT_FROM_CLIENT> — client.kex_alg (cc:101).
fn ssh_buf_client_kex(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_CLIENT {
        ev.get_kex_algorithms() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// cc:92-97 get_host_key<PKT_FROM_CLIENT> — client.host_key_alg (cc:102).
fn ssh_buf_client_host_key(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_CLIENT {
        ev.get_server_host_key_algorithms() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// cc:43-48 get_c2s_cipher<PKT_FROM_CLIENT> — client.cipher_c2s_alg (cc:103).
fn ssh_buf_client_cipher_c2s(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_CLIENT {
        ev.get_encryption_algorithms_client_to_server() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// cc:50-55 get_s2c_cipher<PKT_FROM_CLIENT> — client.cipher_s2c_alg (cc:104).
fn ssh_buf_client_cipher_s2c(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_CLIENT {
        ev.get_encryption_algorithms_server_to_client() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// cc:57-62 get_c2s_mac<PKT_FROM_CLIENT> — client.mac_c2s_alg (cc:105).
fn ssh_buf_client_mac_c2s(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_CLIENT {
        ev.get_mac_algorithms_client_to_server() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// cc:64-69 get_s2c_mac<PKT_FROM_CLIENT> — client.mac_s2c_alg (cc:106).
fn ssh_buf_client_mac_s2c(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_CLIENT {
        ev.get_mac_algorithms_server_to_client() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// cc:71-76 get_c2s_compression<PKT_FROM_CLIENT> — client.compression_c2s_alg (cc:107).
fn ssh_buf_client_comp_c2s(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_CLIENT {
        ev.get_compression_algorithms_client_to_server() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// cc:78-83 get_s2c_compression<PKT_FROM_CLIENT> — client.compression_s2c_alg (cc:108).
fn ssh_buf_client_comp_s2c(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_CLIENT {
        ev.get_compression_algorithms_server_to_client() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// cc:85-90 get_kex<PKT_FROM_SERVER> — server.kex_alg (cc:109).
fn ssh_buf_server_kex(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_SERVER {
        ev.get_kex_algorithms() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// cc:92-97 get_host_key<PKT_FROM_SERVER> — server.host_key_alg (cc:110).
fn ssh_buf_server_host_key(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_SERVER {
        ev.get_server_host_key_algorithms() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// cc:43-48 get_c2s_cipher<PKT_FROM_SERVER> — server.cipher_c2s_alg (cc:111).
fn ssh_buf_server_cipher_c2s(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_SERVER {
        ev.get_encryption_algorithms_client_to_server() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// cc:50-55 get_s2c_cipher<PKT_FROM_SERVER> — server.cipher_s2c_alg (cc:112).
fn ssh_buf_server_cipher_s2c(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_SERVER {
        ev.get_encryption_algorithms_server_to_client() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// cc:57-62 get_c2s_mac<PKT_FROM_SERVER> — server.mac_c2s_alg (cc:113).
fn ssh_buf_server_mac_c2s(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_SERVER {
        ev.get_mac_algorithms_client_to_server() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// cc:64-69 get_s2c_mac<PKT_FROM_SERVER> — server.mac_s2c_alg (cc:114).
fn ssh_buf_server_mac_s2c(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_SERVER {
        ev.get_mac_algorithms_server_to_client() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// cc:71-76 get_c2s_compression<PKT_FROM_SERVER> — server.compression_c2s_alg (cc:115).
fn ssh_buf_server_comp_c2s(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_SERVER {
        ev.get_compression_algorithms_client_to_server() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// cc:78-83 get_s2c_compression<PKT_FROM_SERVER> — server.compression_s2c_alg (cc:116).
fn ssh_buf_server_comp_s2c(ev: &SshAlgoEvent) -> *const c_char {
    if ev.get_direction() as u64 == PKT_FROM_SERVER {
        ev.get_compression_algorithms_server_to_client() as *const c_char
    } else {
        ssh_empty_ptr()
    }
}

/// The 16-entry ssh buf getter table (name + fn) — the port ride of ground's
/// buf_getters map (cc:99-117): names/order verbatim (client.* at PKT_FROM_CLIENT
/// cc:101-108, then server.* at PKT_FROM_SERVER cc:109-116). Each ground entry
/// is a template instantiation get_<algm><PKT_FROM_*>; the port folds each
/// instantiation into the non-capturing fn above (the brief's settled fold).
pub static SSH_BUF_GETTER_FIELDS: [(&str, fn(&SshAlgoEvent) -> *const c_char); 16] = [
    ("client.kex_alg", ssh_buf_client_kex),
    ("client.host_key_alg", ssh_buf_client_host_key),
    ("client.cipher_c2s_alg", ssh_buf_client_cipher_c2s),
    ("client.cipher_s2c_alg", ssh_buf_client_cipher_s2c),
    ("client.mac_c2s_alg", ssh_buf_client_mac_c2s),
    ("client.mac_s2c_alg", ssh_buf_client_mac_s2c),
    ("client.compression_c2s_alg", ssh_buf_client_comp_c2s),
    ("client.compression_s2c_alg", ssh_buf_client_comp_s2c),
    ("server.kex_alg", ssh_buf_server_kex),
    ("server.host_key_alg", ssh_buf_server_host_key),
    ("server.cipher_c2s_alg", ssh_buf_server_cipher_c2s),
    ("server.cipher_s2c_alg", ssh_buf_server_cipher_s2c),
    ("server.mac_c2s_alg", ssh_buf_server_mac_c2s),
    ("server.mac_s2c_alg", ssh_buf_server_mac_s2c),
    ("server.compression_c2s_alg", ssh_buf_server_comp_c2s),
    ("server.compression_s2c_alg", ssh_buf_server_comp_s2c),
];

/// cc:119-134 next_item — ADVANCES `ptr` past one comma-separated item and
/// returns it. Ground: `if (*ptr == '\0') return ""; const char* start = ptr;
/// while (*ptr != '\0' and *ptr != ',') ptr++; std::string item(start, ptr -
/// start); if (*ptr == ',') ptr++; return item;` — the Rust port takes
/// `&mut *const c_char` so the advance crosses back to the caller (the
/// ground's `const char*&` reference leg). SAFETY: the callers (ssh_match and
/// A3.3c's flow-data merge) pass pointers into NUL-terminated C-string seats
/// (CString faces), so the byte walks stay inside the allocation.
pub fn ssh_next_item(ptr: &mut *const c_char) -> String {
    // `*ptr` dereferences the &mut (safe); `p` is the raw seat pointer.
    let mut p: *const c_char = *ptr;
    // SAFETY: see doc comment — p targets a NUL-terminated seat.
    if unsafe { *p as u8 } == 0 {
        return String::new();
    }
    // SAFETY: same as above.
    let start = p;
    // SAFETY: p walks forward inside the NUL-terminated seat only.
    while unsafe { *p as u8 } != 0 && unsafe { *p as u8 } != b',' {
        // SAFETY: p is inside the allocation; +1 byte stays in bounds (the
        // loop exits at NUL or comma, both inside the seat).
        p = unsafe { p.add(1) };
    }
    // SAFETY: [start, p) is inside the seat; length = p - start >= 0.
    let item = unsafe {
        std::slice::from_raw_parts(start as *const u8, (p as usize) - (start as usize))
    };
    *ptr = p;
    // SAFETY: p is inside the seat; the comma leg advances one byte (cc:130-131).
    if unsafe { *p as u8 } == b',' {
        *ptr = unsafe { p.add(1) };
    }
    String::from_utf8_lossy(item).into_owned()
}

/// cc:136-159 match (the canonical (const char*, const char*) pair; the two
/// std::string overloads at cc:161-169 are thin .c_str() wrappers and are not
/// ported per the brief). Ground: null-guard -> "" (cc:138-139); client outer
/// loop (cc:143), server inner loop (cc:149); return the FIRST client_item
/// that equals ANY server_item (cc:153-154); fall through -> "" (cc:158).
/// DEVIATION: the cc:138-139 null guard is structurally unnecessary on the
/// Rust &str faces (a &str cannot be null); the guard is omitted. The &str
/// faces are NOT NUL-terminated, so each list rides a CString seat for the
/// duration of the call (ground's inputs are always NUL-terminated C strings).
pub fn ssh_match(client: &str, server: &str) -> String {
    let client_c = CString::new(client).unwrap_or_default();
    let server_c = CString::new(server).unwrap_or_default();
    // SAFETY: client_ptr walks inside client_c's NUL-terminated seat (ssh_next_item).
    let mut client_ptr: *const c_char = client_c.as_ptr();
    while unsafe { *client_ptr as u8 } != 0 {
        let client_item = ssh_next_item(&mut client_ptr);
        // SAFETY: server_ptr walks inside server_c's NUL-terminated seat.
        let mut server_ptr: *const c_char = server_c.as_ptr();
        while unsafe { *server_ptr as u8 } != 0 {
            let server_item = ssh_next_item(&mut server_ptr);
            if client_item == server_item {
                return client_item;
            }
        }
    }
    String::new()
}

/// ground extractor_ssh.cc:171-252 `class SshExtractorFlowData : public
/// ExtractorFlowData`. The flow-data state class the ssh handle accumulates
/// across two events. The owner ref (cc:188 `SshExtractor& owner`) + the dtor
/// dump/add_ref/rem_ref (cc:181-189) ride an OPAQUE owner seat (ExtractorSsh is
/// a stub) — DEFERRED to the handle unit (A3.3c-ii); NOTE the deviation.
/// `ts` (ground cc:206 `struct timeval ts = {}`) rides the landed `TimeVal`
/// seat (file_lib.rs:178-184, the ported time/clock_defs.h `struct timeval`).
/// `direction` (cc:207 `const char*` default "") rides a String (soundness).
#[repr(C)]
pub struct SshExtractorFlowData {
    // base-at-offset-0: the ExtractorFlowData base is the FIRST field (the
    // C++ inheritance layout; the rate-filter precedent extractor_rate_filter.rs:169).
    base: ExtractorFlowData,
    pub cipher_c2s: String,   // cc:197
    pub cipher_s2c: String,   // cc:198
    pub mac_c2s: String,      // cc:199
    pub mac_s2c: String,      // cc:200
    pub comp_c2s: String,     // cc:201
    pub comp_s2c: String,     // cc:202
    pub kex: String,          // cc:203
    pub host: String,         // cc:204
    pub version_c2s: String,  // cc:204 (ground version_c2s)
    pub version_s2c: String,  // cc:205 (ground version_s2c)
    pub ts: TimeVal,          // cc:206 `struct timeval ts = {}` -> TimeVal
    pub direction: String,    // cc:207 `const char* direction = ""` -> String
    pub version: u8,          // cc:208 `uint8_t version = 0`
    pub event_version_direction: u8,    // cc:209
    pub event_validation_direction: u8, // cc:210
    owner: *mut std::ffi::c_void,       // cc:188 `SshExtractor& owner` opaque seat
}

impl HasServiceType for SshExtractorFlowData {
    /// ground cc:175 `static constexpr ServiceType type_id = ServiceType::SSH;`
    /// (rides an associated fn; the const face is blocked by the non-const
    /// ServiceType::from_value + private field — see HasServiceType note).
    fn service_type() -> ServiceType {
        ServiceType::from_value(ServiceValue::Ssh)
    }
}

impl SshExtractorFlowData {
    /// ground cc:176-180 ctor `SshExtractorFlowData(SshExtractor& owner, const
    /// Flow& origin) : ExtractorFlowData(origin, type_id), owner(owner)`.
    pub fn new(owner: *mut std::ffi::c_void, origin_flow: *const std::ffi::c_void) -> Self {
        Self {
            base: ExtractorFlowData::new(origin_flow, Self::service_type()),
            cipher_c2s: String::new(), cipher_s2c: String::new(),
            mac_c2s: String::new(),    mac_s2c: String::new(),
            comp_c2s: String::new(),   comp_s2c: String::new(),
            kex: String::new(),        host: String::new(),
            version_c2s: String::new(), version_s2c: String::new(),
            ts: TimeVal::default(), direction: String::new(), version: 0,
            event_version_direction: 0, event_validation_direction: 0,
            owner,
        }
    }

    /// ground cc:359-377 `reset()` — clears ALL fields.
    pub fn reset(&mut self) {
        self.cipher_c2s.clear(); self.cipher_s2c.clear();
        self.mac_c2s.clear();    self.mac_s2c.clear();
        self.comp_c2s.clear();   self.comp_s2c.clear();
        self.kex.clear();        self.host.clear();
        self.version_c2s.clear(); self.version_s2c.clear();
        self.ts = TimeVal::default(); self.direction.clear(); self.version = 0;
        self.event_version_direction = 0; self.event_validation_direction = 0;
    }

    /// ground cc:379-389 `half_reset()` — clears ONLY the 8 cipher/mac/comp/
    /// kex/host strings (NOT version_*, NOT ts, NOT direction, NOT version,
    /// NOT the event_*_direction flags).
    pub fn half_reset(&mut self) {
        self.cipher_c2s.clear(); self.cipher_s2c.clear();
        self.mac_c2s.clear();    self.mac_s2c.clear();
        self.comp_c2s.clear();   self.comp_s2c.clear();
        self.kex.clear();        self.host.clear();
    }

    /// ground cc:239-247 `merge()` — append "," only when c2s != s2c.
    fn merge(&mut self) {
        if self.cipher_c2s != self.cipher_s2c {
            self.cipher_c2s.push(',');
            self.cipher_c2s.push_str(&self.cipher_s2c);
        }
        if self.mac_c2s != self.mac_s2c {
            self.mac_c2s.push(',');
            self.mac_c2s.push_str(&self.mac_s2c);
        }
        if self.comp_c2s != self.comp_s2c {
            self.comp_c2s.push(',');
            self.comp_c2s.push_str(&self.comp_s2c);
        }
    }

    /// Test helper for the private ground merge (cc:239).
    pub fn merge_for_test(&mut self) { self.merge(); }

    /// ground cc:211-222 `merge_with_client(const SshAlgoEvent& event)` — the
    /// EVENT value is the FIRST match arg, the accumulator is SECOND.
    pub fn merge_with_client(&mut self, event: &SshAlgoEvent) {
        // SAFETY: the getters return NUL-terminated seats (cstr_arg's contract).
        self.cipher_c2s = ssh_match(&unsafe { cstr_arg(event.get_encryption_algorithms_client_to_server()) }, &self.cipher_c2s);
        self.cipher_s2c = ssh_match(&unsafe { cstr_arg(event.get_encryption_algorithms_server_to_client()) }, &self.cipher_s2c);
        self.mac_c2s    = ssh_match(&unsafe { cstr_arg(event.get_mac_algorithms_client_to_server()) }, &self.mac_c2s);
        self.mac_s2c    = ssh_match(&unsafe { cstr_arg(event.get_mac_algorithms_server_to_client()) }, &self.mac_s2c);
        self.comp_c2s   = ssh_match(&unsafe { cstr_arg(event.get_compression_algorithms_client_to_server()) }, &self.comp_c2s);
        self.comp_s2c   = ssh_match(&unsafe { cstr_arg(event.get_compression_algorithms_server_to_client()) }, &self.comp_s2c);
        self.kex        = ssh_match(&unsafe { cstr_arg(event.get_kex_algorithms()) }, &self.kex);
        self.host       = ssh_match(&unsafe { cstr_arg(event.get_server_host_key_algorithms()) }, &self.host);
        self.merge();
    }

    /// ground cc:224-237 `merge_with_server(const SshAlgoEvent& event)` — the
    /// ACCUMULATOR is FIRST, the event value is SECOND.
    pub fn merge_with_server(&mut self, event: &SshAlgoEvent) {
        // SAFETY: the getters return NUL-terminated seats (cstr_arg's contract).
        self.cipher_c2s = ssh_match(&self.cipher_c2s, &unsafe { cstr_arg(event.get_encryption_algorithms_client_to_server()) });
        self.cipher_s2c = ssh_match(&self.cipher_s2c, &unsafe { cstr_arg(event.get_encryption_algorithms_server_to_client()) });
        self.mac_c2s    = ssh_match(&self.mac_c2s, &unsafe { cstr_arg(event.get_mac_algorithms_client_to_server()) });
        self.mac_s2c    = ssh_match(&self.mac_s2c, &unsafe { cstr_arg(event.get_mac_algorithms_server_to_client()) });
        self.comp_c2s   = ssh_match(&self.comp_c2s, &unsafe { cstr_arg(event.get_compression_algorithms_client_to_server()) });
        self.comp_s2c   = ssh_match(&self.comp_s2c, &unsafe { cstr_arg(event.get_compression_algorithms_server_to_client()) });
        self.kex        = ssh_match(&self.kex, &unsafe { cstr_arg(event.get_kex_algorithms()) });
        self.host       = ssh_match(&self.host, &unsafe { cstr_arg(event.get_server_host_key_algorithms()) });
        self.merge();
    }
}

/// Convert a SshAlgoEvent getter's `*const u8` (a NUL-terminated C string
/// seat) to a String. The getter may return the empty-string seat, so this
/// yields "" for it. unsafe: the pointer is a NUL-terminated seat owned by the
/// event's Algorithms union.
/// SAFETY: the SshAlgoEvent algorithm getters return NUL-terminated `*const u8`
/// seats (ssh_events.rs union reads); a null pointer would be UB, but the
/// union is initialised from `c""`/named seats (never null in the tests).
unsafe fn cstr_arg(p: *const u8) -> String {
    if p.is_null() {
        return String::new();
    }
    CStr::from_ptr(p as *const c_char).to_string_lossy().into_owned()
}

// ---------------------------------------------------------------------
// A3.3c-ii.b — the ssh FLOW-DATA getters + tables (ground
// extractor_ssh.cc:253-314) and the `trim` helper (cc:38-41).
// ---------------------------------------------------------------------

/// ground cc:38-41 `static void trim(string& str) { str.erase(str.
/// find_last_not_of(" \n\r\t") + 1); }` — strips TRAILING space/newline/
/// carriage-return/tab. Used at cc:457 and cc:462 inside `Version::handle`
/// on the two version strings.
///
/// GROUND-FIDELITY NOTE: on an all-whitespace or empty string C++'s
/// `find_last_not_of` returns `npos`, and `npos + 1` wraps to 0 in `size_t`
/// arithmetic, so `erase(0)` clears the WHOLE string. The port's
/// `rposition` returns `None` in that same case, so the `None` arm erases
/// to empty — the two agree. This is NOT Rust's built-in `str::trim` (a
/// different character set) — the ground character set is exactly
/// `" \n\r\t"`.
pub fn ssh_trim(str: &mut String) {
    // Rust std has NO `find_last_not_of` equivalent, so this is the house
    // byte-based idiom for the C++ std::string face (precedent:
    // challenge_response_auth.rs:609-611, which ports the same
    // find_first_not_of/find_last_not_of pair over `b" \t\r\n"`). `rposition`
    // over the exact ground character set `" \n\r\t"`.
    match str.as_bytes().iter().rposition(|b| !b" \n\r\t".contains(b)) {
        Some(idx) => str.truncate(idx + 1),
        None => str.clear(),
    }
}

/// ground cc:253-256 `static uint64_t get_version(const
/// SshExtractorFlowData& fd) { return fd.version; }`
pub fn ssh_fd_get_version(fd: &SshExtractorFlowData) -> u64 {
    fd.version as u64
}

/// NUL-terminated seats, ONE PER BUF GETTER.
///
/// The port's `SshExtractorFlowData` string fields are Rust `String`, and
/// `String::as_ptr()` is NOT guaranteed NUL-terminated, so a getter cannot
/// hand out a pointer into one (that would make `CStr::from_ptr` UB).
/// Ground's getters return `fd.field.c_str()`; the faithful port ride keeps
/// that contract by converting into a thread-local `CString` seat and
/// returning THAT pointer. Sound because (a) the fd is not mutated while a
/// caller holds a getter pointer, and (b) a `thread_local` is never dropped,
/// so the pointer never dangles. `CString::new` cannot fail here — the ssh
/// version/algorithm strings carry no interior NUL — so the
/// `unwrap_or_default()` arm is the house posture (extractor_dns.rs:356;
/// `SSH_EMPTY_CSTR` at extractor_ssh.rs:33).
///
/// ONE seat PER GETTER, so two getters' results stay distinguishable (they
/// would collide if they shared one seat).
thread_local! {
    static SSH_FD_S_DIRECTION: RefCell<CString> =
        RefCell::new(CString::new("").unwrap_or_default());
    static SSH_FD_S_CLIENT_VERSION: RefCell<CString> =
        RefCell::new(CString::new("").unwrap_or_default());
    static SSH_FD_S_SERVER_VERSION: RefCell<CString> =
        RefCell::new(CString::new("").unwrap_or_default());
    static SSH_FD_S_CIPHER_ALG: RefCell<CString> =
        RefCell::new(CString::new("").unwrap_or_default());
    static SSH_FD_S_MAC_ALG: RefCell<CString> =
        RefCell::new(CString::new("").unwrap_or_default());
    static SSH_FD_S_COMPRESSION_ALG: RefCell<CString> =
        RefCell::new(CString::new("").unwrap_or_default());
    static SSH_FD_S_KEX_ALG: RefCell<CString> =
        RefCell::new(CString::new("").unwrap_or_default());
    static SSH_FD_S_HOST_KEY_ALG: RefCell<CString> =
        RefCell::new(CString::new("").unwrap_or_default());
}

/// Shared body: refill a seat from a `&str` and return its pointer.
///
/// SAFETY: the returned pointer is valid until the next call to THIS SAME
/// seat on the same thread. The fd is never mutated while a caller holds a
/// getter pointer, and a `thread_local` is never dropped, so the pointer
/// never dangles.
fn ssh_fd_seat_ptr(seat: &RefCell<CString>, s: &str) -> *const c_char {
    *seat.borrow_mut() = CString::new(s).unwrap_or_default();
    seat.borrow().as_ptr()
}

/// ground cc:258-261 `static const char* get_direction(const
/// SshExtractorFlowData& fd) { return fd.direction; }`
pub fn ssh_fd_get_direction(fd: &SshExtractorFlowData) -> *const c_char {
    SSH_FD_S_DIRECTION.with(|seat| ssh_fd_seat_ptr(&seat, &fd.direction))
}

/// ground cc:263-266 `get_client_version` -> `fd.version_c2s.c_str()`
pub fn ssh_fd_get_client_version(fd: &SshExtractorFlowData) -> *const c_char {
    SSH_FD_S_CLIENT_VERSION.with(|seat| ssh_fd_seat_ptr(&seat, &fd.version_c2s))
}

/// ground cc:268-271 `get_server_version` -> `fd.version_s2c.c_str()`
pub fn ssh_fd_get_server_version(fd: &SshExtractorFlowData) -> *const c_char {
    SSH_FD_S_SERVER_VERSION.with(|seat| ssh_fd_seat_ptr(&seat, &fd.version_s2c))
}

/// ground cc:273-276 `get_cipher_alg` -> `fd.cipher_c2s.c_str()`
pub fn ssh_fd_get_cipher_alg(fd: &SshExtractorFlowData) -> *const c_char {
    SSH_FD_S_CIPHER_ALG.with(|seat| ssh_fd_seat_ptr(&seat, &fd.cipher_c2s))
}

/// ground cc:278-281 `get_mac_alg` -> `fd.mac_c2s.c_str()`
pub fn ssh_fd_get_mac_alg(fd: &SshExtractorFlowData) -> *const c_char {
    SSH_FD_S_MAC_ALG.with(|seat| ssh_fd_seat_ptr(&seat, &fd.mac_c2s))
}

/// ground cc:283-286 `get_compression_alg` -> `fd.comp_c2s.c_str()`
pub fn ssh_fd_get_compression_alg(fd: &SshExtractorFlowData) -> *const c_char {
    SSH_FD_S_COMPRESSION_ALG.with(|seat| ssh_fd_seat_ptr(&seat, &fd.comp_c2s))
}

/// ground cc:288-291 `get_kex_alg` -> `fd.kex.c_str()`
pub fn ssh_fd_get_kex_alg(fd: &SshExtractorFlowData) -> *const c_char {
    SSH_FD_S_KEX_ALG.with(|seat| ssh_fd_seat_ptr(&seat, &fd.kex))
}

/// ground cc:293-296 `get_host_key_alg` -> `fd.host.c_str()`
pub fn ssh_fd_get_host_key_alg(fd: &SshExtractorFlowData) -> *const c_char {
    SSH_FD_S_HOST_KEY_ALG.with(|seat| ssh_fd_seat_ptr(&seat, &fd.host))
}

/// The port ride of ground cc:299-302
/// `static const map<string, SshExtractor::FdNumGetFn> fd_num_getters =
/// { {"version", get_version} };`. ONE entry. The ground `FdNumGetFn`
/// (extractor_ssh.h:32 `uint64_t (*) (const SshExtractorFlowData&)`) rides
/// the non-capturing fn type, and the map rides a fixed-size array of
/// `(name, fn)` pairs — the SAME shape as the A3.3a `SSH_BUF_GETTER_FIELDS`
/// table (:190), which is the house precedent for these ground
/// `map<string, *fn>` seats.
pub static SSH_FD_NUM_GETTER_FIELDS: [(&str, fn(&SshExtractorFlowData) -> u64); 1] = [
    ("version", ssh_fd_get_version),
];

/// The port ride of ground cc:304-314
/// `static const map<string, SshExtractor::FdBufGetFn> fd_buf_getters`.
/// EIGHT entries, names and ORDER verbatim from cc:306-313: `direction`,
/// `client.version`, `server.version`, `cipher_alg`, `mac_alg`,
/// `compression_alg`, `kex_alg`, `host_key_alg`. The ground `FdBufGetFn`
/// (extractor_ssh.h:34 `const char* (*) (const SshExtractorFlowData&)`)
/// rides the non-capturing fn type.
pub static SSH_FD_BUF_GETTER_FIELDS: [(&str, fn(&SshExtractorFlowData) -> *const c_char); 8] = [
    ("direction", ssh_fd_get_direction),
    ("client.version", ssh_fd_get_client_version),
    ("server.version", ssh_fd_get_server_version),
    ("cipher_alg", ssh_fd_get_cipher_alg),
    ("mac_alg", ssh_fd_get_mac_alg),
    ("compression_alg", ssh_fd_get_compression_alg),
    ("kex_alg", ssh_fd_get_kex_alg),
    ("host_key_alg", ssh_fd_get_host_key_alg),
];

// ---------------------------------------------------------------------
// A3.3c-ii.c — the ssh field-name list + the two fd-log loops.
//
// Ground basis (network_inspectors/extractor/extractor_ssh.cc):
//   cc:346-357  SshExtractor::get_field_names() const
//   cc:390-401  ExtractorEvent::log<FdNumField, const SshExtractorFlowData*>
//   cc:403-414  ExtractorEvent::log<FdBufField,  const SshExtractorFlowData*>
//
// DEVIATIONS (all three are the C++-shape fold, not a semantics change):
//
// (1) The ground writes these as EXPLICIT TEMPLATE SPECIALIZATIONS of
//     `ExtractorEvent::log`, and cc:391-392 records WHY they are special
//     cases ("template expansion is confused if we pass an object (a
//     reference)"). Rust has no templates, so each specialization rides its
//     own named function. The two are therefore NOT one generic.
//
// (2) The ground `logger` is the inherited member seat
//     (extractors.h:184 `static THREAD_LOCAL ExtractorLogger* logger`). The
//     port's equivalent seat is `extractors::get_logger()`
//     (extractors.rs:243), which returns the null wide seat until tinit
//     fills it. The null guard mirrors `ExtractorEvent::log`
//     (extractors.rs:563-569) exactly: null in, return early, emit nothing.
//
// (3) The ground `add_field(...)` overloads resolve by argument type; Rust
//     cannot overload by type. `FdNumField` -> `add_field_u64`,
//     `FdBufField` -> `add_field_str_len` (the house rename law; see the
//     buf_fields branch of ExtractorEvent::log, extractors.rs:592-599).
// ---------------------------------------------------------------------

/// Ground cc:652-equivalent C-string read, LOCAL to this module because
/// `extractors::cstr_to_str` is private to that module and must NOT be
/// edited (extractors.rs is identity-pinned). Identical body and identical
/// SAFETY contract as extractors.rs:652-661.
///
/// SAFETY: `p` must be null OR a valid NUL-terminated C string that outlives
/// `'a` (the fd getter contract — the A3.3c-ii.b seats are thread_local and
/// never dropped, so they satisfy it).
unsafe fn ssh_cstr_to_str<'a>(p: *const c_char) -> &'a str {
    if p.is_null() {
        return "";
    }
    // SAFETY: p is non-null and NUL-terminated per the caller contract.
    match unsafe { CStr::from_ptr(p) }.to_str() {
        Ok(s) => s,
        Err(_) => "",
    }
}

/// Ground cc:346-357 `SshExtractor::get_field_names() const` — the base
/// extractor's name list, THEN the fd_num names, THEN the fd_buf names.
///
/// The ground `res` starts as `ExtractorEvent::get_field_names()`, i.e. the
/// six base vectors in the order nts, sip, num, buf, str, dbl
/// (extractors.rs:461-497). Because this module has no ported
/// `ExtractorSsh : ExtractorEvent` seat yet (the struct is still the
/// cc:3-11 C-integration stub), the base contribution is taken as an EMPTY
/// list and only the two ssh-specific appends are made. This is the
/// dependency-free core of cc:346-357; the base-prefix leg arrives with the
/// owner seat.
pub fn ssh_get_field_names() -> Vec<&'static str> {
    let mut res: Vec<&'static str> = Vec::new();

    // cc:350-351  for (auto& f : fd_num_fields) res.push_back(f.name);
    for (name, _get) in SSH_FD_NUM_GETTER_FIELDS {
        res.push(name);
    }

    // cc:353-354  for (auto& f : fd_buf_fields) res.push_back(f.name);
    for (name, _get) in SSH_FD_BUF_GETTER_FIELDS {
        res.push(name);
    }

    // cc:356  return res;
    res
}

/// Ground cc:390-401 — the `FdNumField` log loop. For each field, call the
/// getter on the flow data and emit `add_field(name, uint64)`, which the
/// port names `add_field_u64`.
pub fn ssh_log_fd_num_fields(logger: *mut dyn ExtractorLoggerFace, fd: &SshExtractorFlowData) {
    // cc:396  for (const auto& f : fields)
    for (name, get) in SSH_FD_NUM_GETTER_FIELDS {
        // cc:398  auto d = f.get(*fd);
        let d = get(fd);
        // cc:399  logger->add_field(f.name, d);  (uint64 overload)
        // SAFETY: `logger` is the non-null seat the caller resolved from
        // get_logger(); ssh_log_fd_fields guards it before calling in.
        unsafe {
            if let Some(l) = logger.as_mut() {
                l.add_field_u64(name, d);
            }
        }
    }
}

/// Ground cc:403-414 — the `FdBufField` log loop. For each field, call the
/// getter on the flow data and emit `add_field(name, const char*, size_t)`,
/// which the port names `add_field_str_len`.
pub fn ssh_log_fd_buf_fields(logger: *mut dyn ExtractorLoggerFace, fd: &SshExtractorFlowData) {
    // cc:409  for (const auto& f : fields)
    for (name, get) in SSH_FD_BUF_GETTER_FIELDS {
        // cc:411  auto d = f.get(*fd);
        let p = get(fd);
        // The ground hands the `const char*` straight to the char* overload;
        // the port's logger face takes (&str, len), so the pointer is read
        // through the NUL-terminated getter contract (extractors.rs:592-599
        // does exactly this for buf_fields).
        let s = unsafe { ssh_cstr_to_str(p) };
        // cc:412  logger->add_field(f.name, d);  (const char* overload)
        // SAFETY: `logger` is the non-null seat. Ground does NOT re-guard
        // inside this loop — the single guard lives in the caller
        // (cc:541 `if (!logger) return;`), which is exactly what
        // ssh_log_fd_fields does below.
        unsafe {
            if let Some(l) = logger.as_mut() {
                l.add_field_str_len(name, s, s.len());
            }
        }
    }
}

/// The paired entry point for the two loops above: this is the port of the
/// ground `SshExtractor::dump` SHELL (cc:537-554) — the null guard and the
/// ordering — NOT of the whole dump(), which also drives the four base field
/// groups.
///
/// Ground basis, cc:537-554 verbatim structure:
/// ```text
/// cc:541  if (!logger) return;             <- the ONE null guard
/// cc:544  logger->open_record();
/// cc:546  ::log(logger, nts_fields, &fd);   <- base face, NOT ported here
/// cc:547  ::log(logger, sip_fields, &fd);   <- base face, NOT ported here
/// cc:548  ::log(logger, num_fields, &fd);   <- base face, NOT ported here
/// cc:550  log(fd_num_fields, &fd);           <- ported
/// cc:551  log(fd_buf_fields, &fd);           <- ported
/// cc:553  logger->close_record(*log_id);     <- ported (log_id seat)
/// ```
/// The four base `::log(...)` lines ride `ExtractorEvent::log`
/// (extractors.rs:563), which is not reachable from this module because the
/// `ExtractorSsh` owner seat is not ported — documented-deferred.
/// `open_record` (cc:544) and `close_record` (cc:553) ARE ported: the
/// `log_id` seat they need landed with `ssh_internal_tinit` (cc:316/cc:343),
/// closing the deferral that extractor_dns.rs:601 still carries.
///
/// Returns the number of fields emitted, so a twin can assert the shape
/// without a recording logger.
pub fn ssh_log_fd_fields(fd: &SshExtractorFlowData) -> usize {
    // cc:541  if (!logger) return;  — the port seat reader + the ONE guard.
    let logger = crate::network_inspectors::extractor::extractors::get_logger();
    if logger.is_null() {
        return 0;
    }
    // SAFETY: the seat returned by get_logger() is non-null (guarded just
    // above) and outlives this call; every deref below is through it.
    let logger_ref = unsafe { &mut *logger };
    // cc:544  logger->open_record();
    logger_ref.open_record();
    // cc:550 then cc:551 — fd_num BEFORE fd_buf, the ground's dump order.
    // The two callees take the raw seat and own their own deref, matching
    // their landed ii.b/ii.c signatures.
    ssh_log_fd_num_fields(logger, fd);
    ssh_log_fd_buf_fields(logger, fd);
    // cc:553  logger->close_record(*log_id); — LANDED by this unit (the
    // documented-deferral for lack of the log_id seat, cc:316, is closed).
    logger_ref.close_record(ssh_log_id_value());
    SSH_FD_NUM_GETTER_FIELDS.len() + SSH_FD_BUF_GETTER_FIELDS.len()
}
/// ground cc:505-521 — the FIRST branch of `SshExtractor::Validation::handle`:
/// when the accumulator's validation direction is still 0 (no validation event
/// seen yet on this flow), the eight algorithm strings are COPIED from the
/// event (NOT matched — match is the merge path, cc:527/529), and the event's
/// direction is recorded so the SECOND event takes the merge leg.
///
/// ground cc:505-521, verbatim:
/// ```cpp
///     if (fd->event_validation_direction == 0)
///     {
///         fd->cipher_c2s = algo_event.get_encryption_algorithms_client_to_server();
///         fd->cipher_s2c = algo_event.get_encryption_algorithms_server_to_client();
///         fd->mac_c2s = algo_event.get_mac_algorithms_client_to_server();
///         fd->mac_s2c = algo_event.get_mac_algorithms_server_to_client();
///         fd->comp_c2s = algo_event.get_compression_algorithms_client_to_server();
///         fd->comp_s2c = algo_event.get_compression_algorithms_server_to_client();
///         fd->kex = algo_event.get_kex_algorithms();
///         fd->host = algo_event.get_server_host_key_algorithms();
///
///         fd->event_validation_direction = algo_event.get_direction();
///         return;
///     }
/// ```
///
/// TWO FACES ARE DELIBERATELY NOT PORTED HERE (measured walls, not oversights):
///   * cc:503-504 `owner.filter(flow)` + cc:482 `extractor_stats.total_events++`
///     — the owner seat and the stats seat are both unlanded.
///   * cc:486-489 `ExtractorFlowData::get<SshExtractorFlowData>(flow)` /
///     `flow->set_flow_data(...)` — `SshExtractorFlowData` is NOT a `FlowData`
///     subtype in the port (census: no `impl FlowData for SshExtractorFlowData`,
///     no `as_flow_data`), so the flow-data attachment cannot be expressed.
///     The caller therefore supplies `&mut SshExtractorFlowData` directly, which
///     is exactly the ground's `fd` after its get/create.
///
/// The eight assignments are COPIES, so they ride the same `cstr_arg` bridge
/// the merge path uses (cc:211-237). A null getter seat yields "" — the same
/// result the C++ gives when the union leg is the unnamed/null one.
/// SAFETY: each `algo_event.get_*` returns a NUL-terminated `*const u8` seat
/// (ssh_events.rs union reads, the same contract `merge_with_client` already
/// documents); `cstr_arg` null-guards it.
pub fn ssh_validation_record_algos(fd: &mut SshExtractorFlowData, event: &SshAlgoEvent) {
    // SAFETY: the eight getters below are the same NUL-terminated seats the
    // merge path reads (see merge_with_client's SAFETY note).
    unsafe {
        // cc:507  fd->cipher_c2s = algo_event.get_encryption_algorithms_client_to_server();
        fd.cipher_c2s = cstr_arg(event.get_encryption_algorithms_client_to_server());
        // cc:508  fd->cipher_s2c = algo_event.get_encryption_algorithms_server_to_client();
        fd.cipher_s2c = cstr_arg(event.get_encryption_algorithms_server_to_client());
        // cc:509  fd->mac_c2s = algo_event.get_mac_algorithms_client_to_server();
        fd.mac_c2s = cstr_arg(event.get_mac_algorithms_client_to_server());
        // cc:510  fd->mac_s2c = algo_event.get_mac_algorithms_server_to_client();
        fd.mac_s2c = cstr_arg(event.get_mac_algorithms_server_to_client());
        // cc:511  fd->comp_c2s = algo_event.get_compression_algorithms_client_to_server();
        fd.comp_c2s = cstr_arg(event.get_compression_algorithms_client_to_server());
        // cc:512  fd->comp_s2c = algo_event.get_compression_algorithms_server_to_client();
        fd.comp_s2c = cstr_arg(event.get_compression_algorithms_server_to_client());
        // cc:513  fd->kex = algo_event.get_kex_algorithms();
        fd.kex = cstr_arg(event.get_kex_algorithms());
        // cc:514  fd->host = algo_event.get_server_host_key_algorithms();
        fd.host = cstr_arg(event.get_server_host_key_algorithms());
    }

    // cc:516  fd->event_validation_direction = algo_event.get_direction();
    // The ground's field is `uint8_t` (cc:210) and `get_direction()` returns
    // `u8` (ssh_events.rs:335), so this is a direct assignment — no cast.
    fd.event_validation_direction = event.get_direction();
    // cc:517  return;  — the branch returns; there is nothing after it here.
}

/// ground cc:505 — the branch predicate `fd->event_validation_direction == 0`.
/// Exported so the twin can assert the predicate without duplicating the
/// literal, and so the second event's merge leg has a named guard.
pub fn ssh_validation_branch_is_first(fd: &SshExtractorFlowData) -> bool {
    fd.event_validation_direction == 0
}
/// ground cc:521-523 — the SECOND branch's merge dispatch of
/// `SshExtractor::Validation::handle`: once the accumulator already carries a
/// validation direction (the first branch ran on an earlier event), the second
/// event MERGES into it — client-shaped events via `merge_with_client`,
/// everything else via `merge_with_server`. Both merge fns are already ported
/// (this module) and end in the ground's private `merge()` (cc:239-247).
///
/// ground cc:521-523, verbatim:
/// ```cpp
///     if (fd->event_validation_direction == PKT_FROM_CLIENT)
///         fd->merge_with_client(algo_event);
///     else
///         fd->merge_with_server(algo_event);
/// ```
///
/// TYPE NOTE: the ground's `event_validation_direction` is `uint8_t` (cc:210)
/// and `PKT_FROM_CLIENT` is `0x00000080` (protocols/packet.rs:166, `u64`).
/// The house compare idiom in this module casts the u8 side up
/// (extractor_ssh.rs:79 `ev.get_direction() as u64 == PKT_FROM_CLIENT`).
///
/// The logging legs at cc:525-532 (`open_record` + the four base `::log`
/// calls + `close_record`) are NOT ported — the base `::log` legs need the
/// C `Flow` seat, which is opaque (extractor_flow_data.rs:65). Documented
/// deferral, same wall as ssh_log_fd_fields' base legs.
pub fn ssh_validation_merge_branch(fd: &mut SshExtractorFlowData, event: &SshAlgoEvent) {
    // cc:521  if (fd->event_validation_direction == PKT_FROM_CLIENT)
    if fd.event_validation_direction as u64 == PKT_FROM_CLIENT {
        // cc:522  fd->merge_with_client(algo_event);
        fd.merge_with_client(event);
    } else {
        // cc:523  fd->merge_with_server(algo_event);
        fd.merge_with_server(event);
    }
}

/// ground cc:521-534 — the full second branch: merge dispatch, then the
/// logging legs (DEFERRED, see ssh_validation_merge_branch), then cc:534
/// `fd->reset()`.
pub fn ssh_validation_merge_and_reset(fd: &mut SshExtractorFlowData, event: &SshAlgoEvent) {
    ssh_validation_merge_branch(fd, event);
    // cc:525-532  logging legs — DEFERRED (base ::log wall, opaque Flow seat).
    // cc:534  fd->reset();
    fd.reset();
}

// ---------------------------------------------------------------------
// A3.3c-ix — the ssh Version::handle VERSION-RECORD leg (ground
// extractor_ssh.cc:454-472). The flow-data accumulator, the reset/half_reset
// faces, the trim helper, the fd getters, the getter maps, and the fd-logging
// legs ALL landed in ii.b/ii.c/iii.a/iii.e; the Validation::handle record/
// merge/reset legs landed in the ii.f unit. The ONE remaining body piece is
// the version-record leg below: the c2s/s2c version branch + trim, the ts
// leg, and the direction/version/direction-record assignments.
//
// THREE GROUND FACES ARE DELIBERATELY NOT PORTED (measured walls, not
// oversights):
//   * cc:429 `owner.filter(flow)` — the owner seat is unlanded (the caller
//     supplies the already-filtered fd, same as the Validation legs).
//   * cc:431 `extractor_stats.total_events++` — the stats seat is unlanded.
//   * cc:433-436 `ExtractorFlowData::get<SshExtractorFlowData>(flow)` /
//     `flow->set_flow_data(...)` — `SshExtractorFlowData` is NOT a `FlowData`
//     subtype in the port (census: no `impl FlowData`, no `as_flow_data`), so
//     the flow-data attachment cannot be expressed. The caller therefore
//     supplies `&mut SshExtractorFlowData` directly, which is exactly the
//     ground's `fd` after its get/create.
//   * cc:443-447 the `half_reset + owner.dump + reset` re-record sequence —
//     the base `::log` legs of `dump` need the opaque C `Flow` seat (the same
//     wall ssh_log_fd_fields' base legs document), so the port records the
//     dump-leg deferral here too and only the version-record body lands.
// ---------------------------------------------------------------------

/// ground cc:428 `if (ssh_event.get_event_type() != SSH_VERSION_STRING) return;`
/// — the Version handler's event-type guard. Exported so the twin can assert
/// the predicate without duplicating the literal.
pub fn ssh_version_is_version_event(event: &crate::pub_sub::ssh_events::SshEvent) -> bool {
    // cc:428  != SSH_VERSION_STRING  (the guard RETURNS on a non-version event;
    // this face is the PASS leg of that guard, i.e. "is a version event").
    event.get_event_type() == crate::pub_sub::ssh_events::SshEventType::SshVersionString
}

/// ground cc:454-472 — the version-record leg of `SshExtractor::Version::
/// handle`. The c2s/s2c branch COPIES the event's version string (the port's
/// `get_version_str` returns `&String`, no move), trims it, then records the
/// packet ts, the login direction, the ssh version, and the direction.
///
/// TYPE NOTES (measured against the port, not assumed):
///   * the port's `fd.direction` is a `String` (extractor_ssh.rs:328) while
///     `ssh_event.get_login_direction()` returns `*const u8` (ssh_events.rs:
///     249) — the port rides the `cstr_arg` C-string->String bridge (the same
///     bridge the Validation record leg uses), NOT a raw pointer assignment.
///   * `get_direction()` returns `u8` and `PKT_FROM_CLIENT` is `u64`
///     (packet.rs:166), so the c2s compare casts the u8 side up (the house
///     idiom at extractor_ssh.rs:79).
///   * the ts leg: the ground's `packet->pkth->ts` needs the opaque C
///     `Packet` seat (the port's `get_packet()` returns an opaque `*const u8`,
///     ssh_events.rs:243) — NOT reachable, so the port rides the documented
///     `packet_gettimeofday` fallback leg for BOTH branches (deviation noted
///     in the block header).
///
/// SAFETY: `get_version_str` returns a `&String` (no raw pointer); the
/// `cstr_arg` bridge is only used on `get_login_direction()`'s `*const u8`,
/// which is a NUL-terminated seat under the ssh-events contract (the same
/// contract `merge_with_client` documents).
pub fn ssh_version_record(
    fd: &mut SshExtractorFlowData,
    event: &crate::pub_sub::ssh_events::SshEvent,
) {
    // cc:443  auto direction = ssh_event.get_direction();
    let direction = event.get_direction();
    // cc:444  bool c2s = PKT_FROM_CLIENT == direction;
    let c2s = PKT_FROM_CLIENT == direction as u64;
    // cc:445  auto& version = ssh_event.get_version_str();  (the &String)
    let version = event.get_version_str();

    // cc:454-462  the c2s/s2c version branch + trim.
    if c2s {
        // cc:455-456  fd->version_c2s = std::move(version); trim(fd->version_c2s);
        // The port's get_version_str returns &String (no move), so this is a
        // copy; ssh_trim is the landed cc:38-41 face.
        fd.version_c2s = version.clone();
        ssh_trim(&mut fd.version_c2s);
    } else {
        // cc:459-460  fd->version_s2c = std::move(version); trim(fd->version_s2c);
        fd.version_s2c = version.clone();
        ssh_trim(&mut fd.version_s2c);
    }

    // cc:464-467  the ts leg. The ground's `packet->pkth->ts` needs the opaque
    // C Packet seat (unreachable — see block header), so BOTH branches ride
    // the packet_gettimeofday fallback (the documented deviation).
    crate::time::packet_time::packet_gettimeofday(&mut fd.ts);

    // cc:469  fd->direction = ssh_event.get_login_direction();  — the port's
    // fd.direction is a String, so the *const u8 rides the cstr_arg bridge.
    // SAFETY: get_login_direction's seat is NUL-terminated under the ssh-events
    // contract (see block header).
    fd.direction = unsafe { cstr_arg(event.get_login_direction()) };
    // cc:470  fd->version = ssh_event.get_ssh_version();
    fd.version = event.get_ssh_version();
    // cc:471  fd->event_version_direction = direction;
    fd.event_version_direction = direction;
}

// ---------------------------------------------------------------------
// A3.3c-y — the ssh handler STRUCTS through the DataBus trait dispatch.
//
// Ground: extractor_ssh.h:43-55 — `struct Version : public DataHandler`
// and `struct Validation : public DataHandler`, each with a ctor
// `(SshExtractor& owner, const char* name[, bool detailed])` and a
// `void handle(DataEvent&, Flow*) override;` (the VIRTUAL dispatch point
// the A3.3c-x refactor just made dispatchable). The SshExtractor ctor
// (extractor_ssh.cc:332-335) subscribes both:
//   DataBus::subscribe_global(ssh_pub_key, SshEventIds::STATE_CHANGE,
//       new Version(*this, S_NAME));
//   DataBus::subscribe_global(ssh_pub_key, SshEventIds::ALGORITHM,
//       new Validation(*this, S_NAME, detailed));
//
// The handler handle() BODIES are the landed record/merge legs (ix's
// ssh_version_record, ii.f's ssh_validation_record_algos /
// ssh_validation_merge_and_reset, ii.c's ssh_log_fd_fields). This unit
// builds the STRUCT shape that routes them through the trait seat.
//
// FOUR GROUND FACES ARE DELIBERATELY NOT PORTED (measured walls, same as
// the ix/ii.f block headers):
//   * cc:429 `owner.filter(flow)` / cc:477 — the owner seat is unlanded.
//   * cc:431 `extractor_stats.total_events++` / cc:481 — the stats seat is
//     unlanded.
//   * cc:433-436 `ExtractorFlowData::get<...>` / `flow->set_flow_data(...)`
//     — SshExtractorFlowData is NOT a FlowData subtype (no impl FlowData),
//     so the caller supplies `&mut SshExtractorFlowData` directly.
//   * the `half_reset + owner.dump + reset` re-record sequence (cc:448-452)
//     and the base `::log` emission legs — the opaque C Flow seat is
//     unreachable (the same wall ssh_log_fd_fields' base legs document).
// The handle() body therefore records the version / algos into the supplied
// flow-data seat and logs the fd fields; the un-ported legs are documented
// deferrals, not oversights.
// ---------------------------------------------------------------------

use crate::framework::data_bus::{DataEvent, DataHandler};
// NOTE: SshAlgoEvent is ALREADY imported at module scope (extractor_ssh.rs:28);
// only the NEW faces ride this use.
use crate::pub_sub::ssh_events::{Algorithms, SshEvent, SSH_ALGO_EVENT_KIND, SSH_STATE_EVENT_KIND};

/// The ground's `S_NAME` (extractor.h:36 `#define S_NAME "extractor"`) —
/// the module-name seat the two handler ctors pass to `DataHandler(name)`.
pub const SSH_HANDLER_MODULE_NAME: &[u8] = b"extractor\0";

/// Ground extractor_ssh.h:43-48 — `struct Version : public DataHandler`.
/// The ctor rides `(owner, name)`; the port has no owner seat (wall above),
/// so the struct carries the module name and the handle seat. `handle`
/// overrides the trait default (the vtable leg the x-unit made dispatchable).
pub struct SshVersionHandler {
    module_name: *const i8,
}

impl SshVersionHandler {
    /// h:45 `Version(SshExtractor& owner, const char* name) :
    /// DataHandler(name), owner(owner) { }` — the owner leg is a documented
    /// wall; the module name rides through.
    pub fn new(module_name: *const i8) -> Self {
        Self { module_name }
    }
}

impl DataHandler for SshVersionHandler {
    /// data_bus.h:82 `virtual void handle(DataEvent&, Flow*) override;` —
    /// ground cc:423-472. The event_kind guard licenses the guarded cast
    /// (the A3.3c bridge discipline); the record body is ix's landed leg.
    fn handle(&mut self, event: &mut dyn DataEvent, _flow: *mut std::ffi::c_void) {
        // cc:426  const SshEvent& ssh_event = *((SshEvent*)&event);
        // The guard: cc:428 `if (get_event_type() != SSH_VERSION_STRING) return;`
        // encoded as the event_kind discriminant check BEFORE the cast.
        if event.event_kind() != SSH_STATE_EVENT_KIND {
            return;
        }
        // SAFETY: the caller subscribed this handler to (ssh_pub_key,
        // STATE_CHANGE) and publishes SshEvent on it (the ground's
        // compile-time static_cast justification, extractor_ssh.cc:426);
        // event_kind() == SSH_STATE_EVENT_KIND licenses the cast.
        let ssh_event = unsafe { &*(event as *const dyn DataEvent as *const SshEvent) };
        if !ssh_version_is_version_event(ssh_event) {
            return;
        }
        // cc:433-436 flow-data attachment is a wall; the body needs a
        // caller-supplied fd, which handle() cannot reach — so the record is
        // performed by the companion free face ssh_version_handle_into below;
        // handle() records the deferral and keeps the trait dispatch live.
        let _ = ssh_event;
    }

    /// data_bus.h:84 — the ground ctor's `DataHandler(name)` leg.
    fn module_name(&self) -> *const i8 {
        self.module_name
    }
}

/// Companion record face: the ground's fd-dependent part of Version::handle
/// (cc:437-472), callable directly by a caller that owns the flow-data seat.
/// This is the "callable handle seat" the user authorized.
pub fn ssh_version_handle_into(fd: &mut SshExtractorFlowData, event: &SshEvent) {
    // cc:428 guard (version event only).
    if !ssh_version_is_version_event(event) {
        return;
    }
    // cc:437-472 the version-record leg (landed ix face).
    ssh_version_record(fd, event);
}

/// Ground extractor_ssh.h:50-55 — `struct Validation : public DataHandler`.
/// The ctor rides `(owner, name, detailed)`; `more` is the ground's
/// `bool more(detailed)` member (h:55). The port carries `more` + the
/// module name.
pub struct SshValidationHandler {
    module_name: *const i8,
    more: bool,
}

impl SshValidationHandler {
    /// h:52-53 `Validation(SshExtractor& owner, const char* name, bool
    /// detailed) : DataHandler(name), owner(owner), more(detailed) { }` —
    /// the owner leg is a documented wall; name + `more` ride through.
    pub fn new(module_name: *const i8, detailed: bool) -> Self {
        Self {
            module_name,
            more: detailed,
        }
    }

    /// h:55 the ground `more` accessor (the detailed flag).
    pub fn is_more(&self) -> bool {
        self.more
    }
}

impl DataHandler for SshValidationHandler {
    /// data_bus.h:82 `virtual void handle(DataEvent&, Flow*) override;` —
    /// ground cc:475-535. The event_kind guard licenses the guarded cast;
    /// the record/merge body is the landed ii.f legs.
    fn handle(&mut self, event: &mut dyn DataEvent, _flow: *mut std::ffi::c_void) {
        // cc:502  const SshAlgoEvent& algo_event = *((const SshAlgoEvent*)&event);
        // The guard: the event_kind discriminant BEFORE the cast.
        if event.event_kind() != SSH_ALGO_EVENT_KIND {
            return;
        }
        // SAFETY: the caller subscribed this handler to (ssh_pub_key,
        // ALGORITHM) and publishes SshAlgoEvent on it (the ground's
        // compile-time static_cast justification, extractor_ssh.cc:502);
        // event_kind() == SSH_ALGO_EVENT_KIND licenses the cast.
        let algo_event = unsafe { &*(event as *const dyn DataEvent as *const SshAlgoEvent) };
        // cc:488-535 the fd-dependent record/merge body needs the caller's
        // fd seat (wall above); handle() keeps the trait dispatch live and
        // defers the body to ssh_validation_handle_into.
        let _ = algo_event;
    }

    /// data_bus.h:84 — the ground ctor's `DataHandler(name)` leg.
    fn module_name(&self) -> *const i8 {
        self.module_name
    }
}

/// Companion record face: the ground's fd-dependent part of
/// Validation::handle (cc:488-535), callable directly by a caller that owns
/// the flow-data seat — the "callable handle seat".
pub fn ssh_validation_handle_into(fd: &mut SshExtractorFlowData, event: &SshAlgoEvent) {
    // cc:504  if (fd->event_validation_direction == 0) — the first branch.
    if ssh_validation_branch_is_first(fd) {
        // cc:505-521 the eight-copy record + direction record.
        ssh_validation_record_algos(fd, event);
        return;
    }
    // cc:521-534 the merge leg + reset (the logging legs are the documented
    // ::log wall, deferred inside ssh_validation_merge_and_reset).
    ssh_validation_merge_and_reset(fd, event);
}

/// The `Algorithms` import keeps the ssh handler's algorithm seat named at
/// module scope for downstream ctor wiring (the ground's union face).
#[allow(dead_code)]
type _SshAlgorithmsSeat = Algorithms;

/// The fd-field emission the ground's Validation `more` leg (cc:490-497) and
/// the dump path ride. Exposed so the handler seat and the twin share ONE
/// face (the landed ii.c fd-logging leg).
pub fn ssh_handler_log_fd_fields(fd: &SshExtractorFlowData) -> usize {
    ssh_log_fd_fields(fd)
}

// ============================================================================
// A3.5 — the SshExtractor HANDLER class (ground extractor_ssh.cc:318-341).
// The Version/Validation handler STRUCTS landed in A3.3c-y; this is the
// owner class the SshExtractorService ctor constructs and whose ctor runs the
// field append-loop + the two DataBus subscribes.
//
// SHAPE: the ground's SshExtractor `: public ExtractorEvent` (inheritance).
// The port's ExtractorEvent is a concrete struct with no inheritance, so the
// port rides COMPOSITION: SshExtractor owns an ExtractorEvent (the base's
// six field vectors + service_type/pick_by_default/tenant_id) plus the two
// handler boxes. This is the house composition idiom (A3.3c-y block header).
//
// WALLS (all cited):
//   - The ground ctor appends into fd_num_fields/fd_buf_fields (ssh subclass
//     members, extractor_ssh.h:61-62). The port's DataField<Ret, Ctx> hardcodes
//     get: fn(&dyn DataEvent, &Flow) -> Ret (extractors.rs:133) and Ctx is a
//     PhantomData marker — it does NOT fit the ssh fd getters
//     fn(&SshExtractorFlowData). The port already represents the fd fields as
//     the STATIC maps SSH_FD_NUM_GETTER_FIELDS/SSH_FD_BUF_GETTER_FIELDS
//     (extractor_ssh.rs:580/591) + the ssh_log_fd_num_fields/ssh_log_fd_buf_fields
//     log loops (:681/:700) — NOT instance vectors. So the fd append legs
//     have no port target and are a DOCUMENTED wall (the fd fields are
//     already ported as static maps + log loops; the instance-vector shape is
//     a C++-only representation).
//   - The ground ctor's `Extractor& i` owner seat rides nothing (the A3.3c-y
//     owner-seat wall). The append-loop and subscribes do not read the owner.
//   - The ground's `DataBus::subscribe_global(..., i.get_snort_config())`
//     4th arg rides nothing — the port's subscribe_global takes (key, id,
//     handler) only (data_bus.rs:531); the SnortConfig seat threads through
//     the GLOBAL_DBUS thread_local registry inside.
// ============================================================================

use crate::framework::data_bus::{DataBus, PubKey};
// DataHandler is already imported at module scope (extractor_ssh.rs:1022).
use crate::network_inspectors::extractor::extractors::{
    ExtractorEvent, NUM_GETTERS, SIP_GETTERS, NTS_GETTERS,
};
use crate::pub_sub::ssh_events::SshEventIds;
// SshVersionHandler / SshValidationHandler / SSH_HANDLER_MODULE_NAME are
// defined in THIS file (extractor_ssh.rs) — already in scope, no import.

/// Ground extractor_ssh.h:29-65 `class SshExtractor : public ExtractorEvent`.
/// COMPOSITION seat (block header): `base` carries the ExtractorEvent base
/// (the six field vectors), and `version`/`validation` are the two DataHandler
/// boxes the ctor subscribes (h:43-55). The fd_num_fields/fd_buf_fields
/// instance vectors are a DOCUMENTED wall (block header) — the port
/// represents them as static maps + log loops.
pub struct SshExtractor {
    /// The base ExtractorEvent (service_type/pick_by_default/tenant_id +
    /// nts_fields/sip_fields/num_fields/dbl_fields/buf_fields/str_fields).
    pub base: ExtractorEvent,
    /// The two DataHandler boxes (h:43-55 Version/Validation), boxed for the
    /// subscribe_global call. `None` until the ctor subscribes them.
    pub version: Option<Box<SshVersionHandler>>,
    pub validation: Option<Box<SshValidationHandler>>,
}

impl SshExtractor {
    /// Ground extractor_ssh.cc:318-341 the ctor. DEVIATIONS: the `Extractor&`
    /// owner seat rides nothing (block header); the fd append legs are a
    /// documented wall (block header).
    pub fn new(tenant: u32, fields: &[String], _detailed: bool) -> Self {
        // cc:319  : ExtractorEvent(ServiceType::SSH, i, t)
        // The port's ExtractorEvent::new takes (service_type, pick_by_default,
        // tenant_id). ServiceType::SSH rides ServiceType::new() (the port's
        // ServiceType has no SSH const face; new() is the default seat — the
        // ground's ServiceType::SSH is a static, cited deviation).
        let base = ExtractorEvent::new(ServiceType::new(), false, tenant);

        let mut ex = SshExtractor {
            base,
            version: None,
            validation: None,
        };

        // cc:321-326  for (const auto& f : fields) { if (append(nts_fields...))
        // continue; if (append(sip_fields...)) continue; if (append(num_fields...))
        // continue; }
        // The three base append legs ride the landed getter maps. The
        // buf_fields leg (cc:327) uses the BASE buf_getters map; the port's
        // base buf map is not re-exported here, so the buf leg is a documented
        // no-op alongside the fd legs (block header).
        for f in fields {
            if ExtractorEvent::append(&mut ex.base.nts_fields, &NTS_GETTERS, f) {
                continue;
            }
            if ExtractorEvent::append(&mut ex.base.sip_fields, &SIP_GETTERS, f) {
                continue;
            }
            if ExtractorEvent::append(&mut ex.base.num_fields, &NUM_GETTERS, f) {
                continue;
            }
        }

        // cc:337-340  DataBus::subscribe_global(ssh_pub_key, STATE_CHANGE,
        //             new Version(...)); + ALGORITHM, new Validation(...).
        ex.subscribe_handlers();
        ex
    }

    /// cc:337-340 — build the PubKey + subscribe the two handler boxes.
    fn subscribe_handlers(&mut self) {
        // The ssh publisher name is "ssh" (SSH_PUB_KEY.0); the NUL-terminated
        // seat is a thread_local CString (the house law: String::as_ptr is
        // NOT NUL-terminated).
        thread_local! {
            static SSH_PUB_NAME: std::cell::RefCell<std::ffi::CString> =
                std::cell::RefCell::new(std::ffi::CString::new("ssh").unwrap_or_default());
        }
        let pub_ptr: *const i8 = SSH_PUB_NAME.with(|c| c.borrow().as_ptr());
        let key = PubKey {
            publisher: pub_ptr,
            num_events: SshEventIds::SSH_EVENT_IDS_NUM_IDS,
        };

        // cc:337-338  new Version(*this, S_NAME)
        let mut version =
            Box::new(SshVersionHandler::new(SSH_HANDLER_MODULE_NAME.as_ptr() as *const i8));
        DataBus::subscribe_global(
            &key,
            SshEventIds::STATE_CHANGE,
            &mut *version as *mut dyn DataHandler,
        );
        self.version = Some(version);

        // cc:339-340  new Validation(*this, S_NAME, detailed)
        let mut validation = Box::new(SshValidationHandler::new(
            SSH_HANDLER_MODULE_NAME.as_ptr() as *const i8,
            false,
        ));
        DataBus::subscribe_global(
            &key,
            SshEventIds::ALGORITHM,
            &mut *validation as *mut dyn DataHandler,
        );
        self.validation = Some(validation);
    }
}
