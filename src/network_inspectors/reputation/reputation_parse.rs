//! reputation_parse — ported from network_inspectors/reputation/reputation_parse.{h,cc}
//! (955 L / 27,077 B, md5 1ee33ffe722740e48cdef761ba56a461, re-measured read-only).
//!
//! FACES LANDED (task 7a dependency-free salvage slice):
//!   - IP_INSERT_* result ordinals (cc:46-53)
//!   - MAX_ADDR_LINE_LENGTH / MANIFEST_SEPARATORS / MIN_MANIFEST_COLUMNS (cc:55-58)
//!   - block_info / allow_info / monitor_info list-type strings (cc:60-62)
//!   - legacy keyword constants (cc:65-69)
//!   - list-type ordinals UNKNOWN/MONITOR/BLOCK/ALLOW_LIST (cc:71-74)
//!   - estimate_size (cc:83-106) — pure saturating arithmetic
//!   - snort_pton_address (cc:306-318) — inet_pton + SfCidr::set
//!   - snort_pton (cc:322-443) — the CIDR/IP string state machine
//!   - ReputationParser shell with get_usage() (reputation_parse.h:43-44)
//!
//! DEVIATIONS (task 7a):
//!   (a) The segment-backed methods (duplicate_info, update_entry_info_impl,
//!       update_entry_info, get_last_index, add_ip, process_line, ip_list_init,
//!       load_list_file, read_manifest, add_block_allow_List,
//!       estimate_num_entries) are NOT landed. The ground callbacks write
//!       segment cells through `&base[offset]` and allocate via
//!       `table.segment_snort_calloc`, which the port's sfrt callback seam
//!       cannot yet express without an overlapping-mutable-borrow or an
//!       unsafe audit. Those faces are deferred to a follow-up unit that
//!       resolves the sfrt callback/segment-access design first.
//!   (b) The ground `isident` macro (cc:321) rides as a private const fn
//!       `is_ident` (Rust cannot carry C macros).
//!   (c) The ground `strtol` CIDR parse (cc:431) rides a local pure helper
//!       `strtol_cidr` returning the same (value, end_ptr, erange) triple;
//!       the ground rejects `value > dest->get_bits() || value <= 0 ||
//!       errno == ERANGE` (cc:433), which the port mirrors exactly.
//!   (d) The ground `inet_pton` (glibc) rides the ported `sf_ip::inet_pton`
//!       (sf_ip.rs:23), which returns 1/0/-1 exactly like glibc.
//!   (e) The ground `ReputationParser` class name rides the port's
//!       `ReputationParser` (the prior inert stub `ReputationParse` was
//!       unreferenced and is renamed to the ground class name).
//!   (f) The ground `unsigned get_usage()` (reputation_parse.h:43-44) rides
//!       `pub fn get_usage(&self) -> u32` delegating to
//!       `RtTable::sfrt_flat_usage` (returns 0 when the table is uninit).

use crate::sfip::sf_cidr::SfCidr;
use crate::sfip::sf_ip::inet_pton;
use crate::sfip::sf_returns::{AF_INET, AF_INET6};
use crate::sfrt::sfrt_flat::RtTable;
use crate::sfrt::sfrt_flat_dir::SfrtFlatDir;

/// cc:46-53 `enum { IP_INSERT_SUCCESS, IP_INVALID, IP_INSERT_FAILURE,
/// IP_INSERT_DUPLICATE, IP_MEM_ALLOC_FAILURE }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum IpInsertResult {
    IpInsertSuccess = 0, // cc:48
    IpInvalid = 1,       // cc:49
    IpInsertFailure = 2, // cc:50
    IpInsertDuplicate = 3, // cc:51
    IpMemAllocFailure = 4, // cc:52
}

/// cc:55 `#define MAX_ADDR_LINE_LENGTH 8192`
pub const MAX_ADDR_LINE_LENGTH: usize = 8192;

/// cc:57 `#define MANIFEST_SEPARATORS ",\r\n"`
pub const MANIFEST_SEPARATORS: &str = ",\r\n";

/// cc:58 `#define MIN_MANIFEST_COLUMNS 3`
pub const MIN_MANIFEST_COLUMNS: usize = 3;

/// cc:60 `static const char block_info[] = "blocklist";`
pub const BLOCK_INFO: &str = "blocklist";

/// cc:61 `static const char allow_info[] = "allowlist";`
pub const ALLOW_INFO: &str = "allowlist";

/// cc:62 `static const char monitor_info[] = "monitorlist";`
pub const MONITOR_INFO: &str = "monitorlist";

/// cc:65 `#define WHITE_TYPE_KEYWORD "white"` (backward compatibility)
pub const WHITE_TYPE_KEYWORD: &str = "white";

/// cc:67 `#define TRUST_TYPE_KEYWORD "trust"`
pub const TRUST_TYPE_KEYWORD: &str = "trust";

/// cc:68 `#define BLOCK_TYPE_KEYWORD "block"`
pub const BLOCK_TYPE_KEYWORD: &str = "block";

/// cc:69 `#define MONITOR_TYPE_KEYWORD "monitor"`
pub const MONITOR_TYPE_KEYWORD: &str = "monitor";

/// cc:71 `#define UNKNOWN_LIST 0`
pub const UNKNOWN_LIST: u8 = 0;

/// cc:72 `#define MONITOR_LIST 1`
pub const MONITOR_LIST: u8 = 1;

/// cc:73 `#define BLOCK_LIST 2`
pub const BLOCK_LIST: u8 = 2;

/// cc:74 `#define ALLOW_LIST 3`
pub const ALLOW_LIST: u8 = 3;

/// cc:76 `#define MAX_MSGS_TO_PRINT 20`
pub const MAX_MSGS_TO_PRINT: usize = 20;

/// cc:83-106 `static uint32_t estimate_size(uint32_t num_entries, uint32_t memcap)`.
///
/// Pure saturating arithmetic, ported verbatim:
///   - `size = (uint64_t)memcap << 20`, capped to `u32::MAX`
///   - if `num_entries > ((u32::MAX - (1 << 20)) >> 15)` then
///     `size_from_entries = u32::MAX`, else `(num_entries << 15) + (1 << 20)`
///   - return `min(size, size_from_entries)` as `u32`
pub fn estimate_size(num_entries: u32, memcap: u32) -> u32 {
    let mut size = (memcap as u64) << 20;
    if size > u32::MAX as u64 {
        size = u32::MAX as u64;
    }

    let size_from_entries = if num_entries > ((u32::MAX - (1 << 20)) >> 15) {
        u32::MAX
    } else {
        (num_entries << 15) + (1 << 20)
    };

    if size > size_from_entries as u64 {
        size = size_from_entries as u64;
    }

    size as u32
}

/// cc:306-318 `static int snort_pton_address(char const* src, SfCidr* dest)`.
///
/// Tries `inet_pton(AF_INET, ...)` then `inet_pton(AF_INET6, ...)`; on success
/// calls `dest->set(_temp, AF_INET/AF_INET6)`. Returns 1 on success, 0 when
/// neither family parses.
///
/// DEVIATION (d): the ground glibc `inet_pton` rides the ported
/// `sf_ip::inet_pton` (returns 1/0/-1 like glibc); `dest->set(_temp, fam)`
/// rides `SfCidr::set_raw(&[u8], fam)` (sets bits=128 on success).
pub fn snort_pton_address(src: &str, dest: &mut SfCidr) -> i32 {
    let mut temp = [0u8; 16]; // sizeof(struct in6_addr)

    if inet_pton(AF_INET, src, &mut temp) == 1 {
        dest.set_raw(&temp[..4], AF_INET);
    } else if inet_pton(AF_INET6, src, &mut temp) == 1 {
        dest.set_raw(&temp[..16], AF_INET6);
    } else {
        return 0;
    }

    1
}

/// cc:321 `#define isident(x) (isxdigit((x)) || (x) == ':' || (x) == '.')`.
/// DEVIATION (b): the C macro rides as a private const fn.
fn is_ident(ch: u8) -> bool {
    ch.is_ascii_hexdigit() || ch == b':' || ch == b'.'
}

/// cc:431 `strtol(cidrbuf, &end, 10)` equivalent. DEVIATION (c): returns the
/// (value, end_index, erange) triple; the caller applies the ground's
/// `value > dest->get_bits() || value <= 0 || errno == ERANGE` rejection.
fn strtol_cidr(cidrbuf: &str) -> (i64, usize, bool) {
    let b = cidrbuf.as_bytes();
    let mut i = 0usize;
    let mut neg = false;

    // skip leading whitespace
    while i < b.len() && (b[i] == b' ' || b[i] == b'\t' || b[i] == b'\n' || b[i] == b'\r' || b[i] == 0x0b || b[i] == 0x0c) {
        i += 1;
    }

    // optional sign
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }

    let start = i;
    let mut val: i64 = 0;
    let mut erange = false;
    while i < b.len() && b[i].is_ascii_digit() {
        let d = (b[i] - b'0') as i64;
        // saturating check for ERANGE (ground rejects on overflow)
        if val > (i64::MAX - d) / 10 {
            erange = true;
        }
        val = val.saturating_mul(10).saturating_add(d);
        i += 1;
    }

    let end = if i == start { start } else { i };
    (if neg { -val } else { val }, end, erange)
}

/// cc:322-443 `static int snort_pton(char const* src, SfCidr* dest)`.
///
/// The CIDR/IP string state machine. Returns:
///   - `-1` on INVALID state (junk character)
///   - `0` when the address or CIDR fails to parse
///   - `1` on success
///
/// DEVIATIONS (b)/(c)/(d): `isident` rides `is_ident`; `strtol` rides
/// `strtol_cidr`; glibc `inet_pton` rides the ported `sf_ip::inet_pton`.
pub fn snort_pton(src: &str, dest: &mut SfCidr) -> i32 {
    const INET6_ADDRSTRLEN: usize = 46;
    const CIDRBUFSZ: usize = 4; // sizeof("128")

    let mut ipbuf = [0u8; INET6_ADDRSTRLEN];
    let mut cidrbuf = [0u8; CIDRBUFSZ];
    let mut ip_out = 0usize; // pointer into ipbuf
    let mut cidr_out = 0usize; // pointer into cidrbuf
    #[derive(PartialEq)]
    #[allow(dead_code)]
    enum State {
        Begin,
        Ip,
        Cidr1,
        Cidr2,
        End,
        Invalid,
    }
    let mut state = State::Begin;

    let b = src.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        let ch = b[i];
        i += 1;

        match state {
            // Scan for beginning of IP address
            State::Begin => {
                if is_ident(ch) {
                    if ip_out < ipbuf.len() {
                        ipbuf[ip_out] = ch;
                        ip_out += 1;
                    }
                    state = State::Ip;
                } else if !(ch == b' ' || ch == b'\t' || ch == b'\n' || ch == b'\r' || ch == 0x0b || ch == 0x0c) {
                    state = State::Invalid;
                }
            }

            // Fill in ipbuf with ip identifier characters
            // Move to CIDR1 if a cidr divider (i.e., '/') is found.
            State::Ip => {
                if is_ident(ch) && ip_out < ipbuf.len() {
                    ipbuf[ip_out] = ch;
                    ip_out += 1;
                } else if ch == b'/' {
                    state = State::Cidr1;
                } else if ch == b' ' || ch == b'\t' || ch == b'\n' || ch == b'\r' || ch == 0x0b || ch == 0x0c {
                    state = State::End;
                } else {
                    state = State::Invalid;
                }
            }

            // First cidr digit
            State::Cidr1 => {
                if !ch.is_ascii_digit() {
                    state = State::Invalid;
                } else {
                    // Set output to the cidrbuf buffer
                    cidr_out = 0;
                    if cidr_out < cidrbuf.len() {
                        cidrbuf[cidr_out] = ch;
                        cidr_out += 1;
                    }
                    state = State::Cidr2;
                }
            }

            // Consume any addition digits for cidrbuf
            State::Cidr2 => {
                if ch.is_ascii_digit() && cidr_out < cidrbuf.len() {
                    cidrbuf[cidr_out] = ch;
                    cidr_out += 1;
                } else if ch == b' ' || ch == b'\t' || ch == b'\n' || ch == b'\r' || ch == 0x0b || ch == 0x0c {
                    state = State::End;
                } else {
                    state = State::Invalid;
                }
            }

            // Scan for junk at the EOL
            State::End => {
                if !(ch == b' ' || ch == b'\t' || ch == b'\n' || ch == b'\r' || ch == 0x0b || ch == 0x0c) {
                    state = State::Invalid;
                }
            }

            // Can't get here
            State::Invalid => {}
        }

        if state == State::Invalid {
            return -1;
        }
    }

    // NUL-terminate the ipbuf view
    let ip_str = match std::str::from_utf8(&ipbuf[..ip_out.min(ipbuf.len())]) {
        Ok(s) => s,
        Err(_) => return 0,
    };

    if snort_pton_address(ip_str, dest) < 1 {
        return 0;
    }

    // NUL-terminate the cidrbuf view
    let cidr_str = if cidr_out > 0 {
        match std::str::from_utf8(&cidrbuf[..cidr_out.min(cidrbuf.len())]) {
            Ok(s) => s,
            Err(_) => return 0,
        }
    } else {
        ""
    };

    if !cidr_str.is_empty() {
        let (value, _end, erange) = strtol_cidr(cidr_str);

        if value > dest.get_bits() as i64 || value <= 0 || erange {
            return 0;
        }

        if dest.get_addr().is_ip4() && value <= 32 {
            dest.set_bits(value as u16 + 96);
        } else {
            dest.set_bits(value as u16);
        }
    }

    1
}

/// reputation_parse.h:32-55 `class ReputationParser`.
///
/// DEVIATION (a): only the dependency-free shell is landed — the segment-backed
/// methods (duplicate_info, update_entry_info_impl, update_entry_info,
/// get_last_index, add_ip, process_line, ip_list_init, load_list_file,
/// read_manifest, add_block_allow_List, estimate_num_entries) are deferred to
/// a follow-up unit that resolves the sfrt callback/segment-access design first.
pub struct ReputationParser {
    /// reputation_parse.h:54 `RtTable table;`
    table: RtTable,
}

impl ReputationParser {
    /// Construct the parser shell. DEVIATION (a): the segment-backed faces are
    /// deferred; the shell carries the ground's `RtTable table` seat.
    pub fn new() -> Self {
        ReputationParser {
            table: RtTable::new(Box::new(SfrtFlatDir::new())),
        }
    }

    /// reputation_parse.h:43-44 `unsigned get_usage() const { return
    /// table.sfrt_flat_usage(); }`. DEVIATION (f): rides `u32`.
    pub fn get_usage(&self) -> u32 {
        self.table.sfrt_flat_usage()
    }
}

impl Default for ReputationParser {
    fn default() -> Self {
        Self::new()
    }
}