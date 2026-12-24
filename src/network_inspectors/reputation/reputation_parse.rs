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
use crate::sfrt::sfrt::{return_codes, RT_FAVOR_ALL};
use crate::sfrt::sfrt_flat::{DirSeg, RtTable, SaveDest};
use crate::sfrt::sfrt_flat_dir::SfrtFlatDir;
use crate::network_inspectors::reputation::reputation_config::{NUM_INDEX_PER_ENTRY, ReputationConfig};
use libc::c_void;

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

// ---------------------------------------------------------------------------
// IPrepInfo segment byte layout (reputation_config.h:91-95 /
// reputation_config.rs IPrepInfo seat)
// ---------------------------------------------------------------------------

/// Byte layout of `IPrepInfo` (reputation_config.h:91-95):
/// `char list_indexes[NUM_INDEX_PER_ENTRY]; MEM_OFFSET next;`
/// NUM_INDEX_PER_ENTRY = 4 (reputation_config.rs:30). No padding:
/// list_indexes occupies bytes 0..3, next occupies bytes 4..7. Total 8 bytes.
/// (the `IPrepInfo` prefix mirrors the ground C type name — house convention
/// preserves C identifiers, cf. sfrt_flat.rs `#![allow(non_camel_case_types)]`)
#[allow(non_upper_case_globals)]
pub const IPrepInfo_SIZE: usize = 8;
/// offset of `list_indexes[0]` within an IPrepInfo cell
#[allow(non_upper_case_globals)]
pub const IPrepInfo_LIST_INDEXES_OFF: usize = 0;
/// offset of `next` within an IPrepInfo cell
#[allow(non_upper_case_globals)]
pub const IPrepInfo_NEXT_OFF: usize = 4;

// ---------------------------------------------------------------------------
// bounds-checked segment byte accessors
// ---------------------------------------------------------------------------
// DEVIATION: the sfrt_flat_dir.rs byte helpers (rd_u32/rd_u8/wr_u32/wr_u8)
// are module-private and that file is out of scope for this unit, so the
// reputation faces ride local equivalents with IDENTICAL bounds-checked
// semantics (out-of-range reads refuse with the null seat 0; out-of-range
// writes skip). These mirror sfrt_flat_dir.rs:184-230 verbatim.

/// Read a u32 at a byte offset (bounds-checked; out-of-range refuses with 0).
fn seg_rd_u32(seg: &[u8], off: usize) -> u32 {
    let end = match off.checked_add(4) {
        Some(e) => e,
        None => return 0,
    };
    if end > seg.len() {
        return 0;
    }
    u32::from_ne_bytes(seg[off..end].try_into().expect("4-byte window"))
}

/// Read a u8 at a byte offset (bounds-checked; out-of-range refuses with 0).
fn seg_rd_u8(seg: &[u8], off: usize) -> u8 {
    seg.get(off).copied().unwrap_or(0)
}

/// Write a u32 at a byte offset (bounds-checked; out-of-range skips).
fn seg_wr_u32(seg: &mut [u8], off: usize, v: u32) {
    let end = match off.checked_add(4) {
        Some(e) => e,
        None => return,
    };
    if end <= seg.len() {
        seg[off..end].copy_from_slice(&v.to_ne_bytes());
    }
}

/// Write a u8 at a byte offset (bounds-checked; out-of-range skips).
fn seg_wr_u8(seg: &mut [u8], off: usize, v: u8) {
    if let Some(b) = seg.get_mut(off) {
        *b = v;
    }
}

/// Read the `next` field of an IPrepInfo at a byte offset in the segment.
fn read_next(base: &[u8], offset: usize) -> u32 {
    seg_rd_u32(base, offset + IPrepInfo_NEXT_OFF)
}

/// Read a `list_index` character from an IPrepInfo at a byte offset.
fn read_list_index(base: &[u8], offset: usize, idx: usize) -> u8 {
    seg_rd_u8(base, offset + IPrepInfo_LIST_INDEXES_OFF + idx)
}

/// Write a `list_index` character to an IPrepInfo at a byte offset.
fn write_list_index(base: &mut [u8], offset: usize, idx: usize, val: u8) {
    seg_wr_u8(base, offset + IPrepInfo_LIST_INDEXES_OFF + idx, val);
}

/// Write the `next` field of an IPrepInfo at a byte offset.
fn write_next(base: &mut [u8], offset: usize, val: u32) {
    seg_wr_u32(base, offset + IPrepInfo_NEXT_OFF, val);
}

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
/// DEVIATIONS (task 7b): the segment-backed faces (get_last_index,
/// duplicate_info, update_entry_info_impl, update_entry_info, add_ip) are now
/// landed. The ground's `reinterpret_cast<IPrepInfo*>(&base[offset])` segment
/// access rides bounds-checked byte-offset helpers (seg_rd_u32/seg_rd_u8/
/// seg_wr_u32/seg_wr_u8 — the sfrt_flat_dir.rs helpers are module-private and
/// that file is out of scope for this unit). The sfrt callback `update_entry_info`
/// casts the `data` raw pointer back to `ReputationParser` (ground-parity
/// static_cast; the pointer is valid for the duration of the insert call).
/// DEVIATION (a, still open): process_line, ip_list_init, load_list_file,
/// read_manifest, add_block_allow_List, estimate_num_entries remain deferred.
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

    /// cc:137-163 `int ReputationParser::duplicate_info(IPrepInfo* dest_info,
    /// const IPrepInfo* current_info, uint8_t* base)`.
    ///
    /// Deep-copies the `current_info` chain into `dest_info` (allocating new
    /// IPrepInfo cells for every link after the head). Returns the total bytes
    /// allocated, or -1 when `segment_snort_calloc` fails mid-chain (the failing
    /// link's `dest_info->next` is zeroed first, mirroring cc:150).
    fn duplicate_info(&mut self, dest_offset: usize, current_offset: usize, base: &mut [u8]) -> i32 {
        // cc:139: int bytes_allocated = 0;
        let mut bytes_allocated: i32 = 0;
        let mut cur = current_offset;
        let mut dest = dest_offset;

        // cc:141: while (current_info)  — the C walks the chain via the `next`
        // offset (0 = nullptr sentinel).
        loop {
            // cc:144: *dest_info = *current_info;  (field-by-field byte copy)
            let cur_next = read_next(base, cur);
            write_next(base, dest, cur_next);
            for i in 0..NUM_INDEX_PER_ENTRY {
                let v = read_list_index(base, cur, i);
                write_list_index(base, dest, i, v);
            }

            // cc:145-146: if (!current_info->next) break;
            if cur_next == 0 {
                break;
            }

            // cc:147: next_info = table.segment_snort_calloc(1, sizeof(IPrepInfo));
            let next_info = self.table.segment_snort_calloc(1, IPrepInfo_SIZE);
            // cc:148-152: if (!next_info) { dest_info->next = 0; return -1; }
            if next_info == 0 {
                write_next(base, dest, 0);
                return -1;
            }
            // cc:153-156: else dest_info->next = next_info;
            write_next(base, dest, next_info);

            // cc:157: bytes_allocated += sizeof(IPrepInfo);
            bytes_allocated += IPrepInfo_SIZE as i32;
            // cc:158-159: advance both cursors to the next cells
            cur = cur_next as usize;
            dest = next_info as usize;
        }

        // cc:162: return bytes_allocated;
        bytes_allocated
    }

    /// cc:165-259 `int64_t ReputationParser::update_entry_info_impl(INFO*
    /// current, INFO new_entry, SaveDest save_dest, uint8_t* base)`.
    ///
    /// Appends `new_entry`'s latest list index onto the `current` chain. On
    /// `SAVE_TO_NEW` the current chain is first duplicated into the new entry
    /// (cc:202-215) so the parent's list history is preserved. Returns the
    /// total bytes allocated, or -1 on allocation failure.
    fn update_entry_info_impl(
        &mut self,
        current: &mut u32,
        new_entry: u32,
        save_dest: SaveDest,
        base: &mut [u8],
    ) -> i64 {
        // cc:171: int64_t bytes_allocated = 0;
        let mut bytes_allocated: i64 = 0;
        let mut current_off = *current;
        let new_off = new_entry;

        // cc:175-184: if (!(*current)) allocate a fresh IPrepInfo cell
        if current_off == 0 {
            current_off = self.table.segment_snort_calloc(1, IPrepInfo_SIZE);
            if current_off == 0 {
                return -1;
            }
            bytes_allocated = IPrepInfo_SIZE as i64;
            *current = current_off;
        }

        // cc:186-187: if (*current == new_entry) return bytes_allocated;
        if current_off == new_off {
            return bytes_allocated;
        }

        // cc:189-190: current_info / new_info seat offsets
        let current_info = current_off as usize;
        let new_info = new_off as usize;

        // cc:192-199: last_info = get_last_index(new_info, base, &i);
        //     if (!last_info) return bytes_allocated;
        let mut i: i32 = 0;
        let last_info = match get_last_index(new_info, base, &mut i) {
            Some(off) => off,
            None => return bytes_allocated,
        };

        // cc:200: new_index = last_info->list_indexes[i++];
        // (the C post-increments `i` here but never reuses it; the port reads
        // the slot at `i` — the increment is dead in the ground)
        let new_index = read_list_index(base, last_info, i as usize);

        // cc:202-219: dest_info seat (duplicate current into new on SAVE_TO_NEW)
        let dest_start;
        if save_dest == SaveDest::SAVE_TO_NEW {
            // cc:209-212: if ((bytes_duplicated = duplicate_info(new_info,
            //     current_info, base)) < 0) return -1; else bytes_allocated += ...
            let bytes_duplicated = self.duplicate_info(new_info, current_info, base);
            if bytes_duplicated < 0 {
                return -1;
            }
            bytes_allocated += bytes_duplicated as i64;
            dest_start = new_info;
        } else {
            dest_start = current_info;
        }

        // cc:227-230: while (dest_info->next) dest_info = &base[dest_info->next];
        let mut dest = dest_start;
        loop {
            let nxt = read_next(base, dest);
            if nxt == 0 {
                break;
            }
            dest = nxt as usize;
        }

        // cc:232-240: find the first empty slot, or bail if new_index already present
        let mut slot: usize = 0;
        while slot < NUM_INDEX_PER_ENTRY {
            let v = read_list_index(base, dest, slot);
            if v == 0 {
                break;
            } else if v == new_index {
                return bytes_allocated;
            }
            slot += 1;
        }

        // cc:242-256: write the new index into the empty slot, or allocate a
        // fresh IPrepInfo cell when the list_indexes array is full
        if slot < NUM_INDEX_PER_ENTRY {
            write_list_index(base, dest, slot, new_index);
        } else {
            let ip_info_ptr = self.table.segment_snort_calloc(1, IPrepInfo_SIZE);
            if ip_info_ptr == 0 {
                return -1;
            }
            write_next(base, dest, ip_info_ptr);
            write_list_index(base, ip_info_ptr as usize, 0, new_index);
            bytes_allocated += IPrepInfo_SIZE as i64;
        }

        // cc:258: return bytes_allocated;
        bytes_allocated
    }

    /// cc:269-303 `int ReputationParser::add_ip(SfCidr* ip_addr, INFO info_ptr,
    /// const ReputationConfig& config)`.
    ///
    /// Inserts `ip_addr` into the flat table, wiring `update_entry_info` as the
    /// sfrt callback and `self` as the callback's `data` seat (ground cc:284-285).
    /// Returns an `IpInsertResult` ordinal: duplicate / mem-alloc-failure /
    /// insert-failure / success, decided by the pre/post usage probes and the
    /// memcap ceiling exactly as the ground orders them (cc:277-301).
    pub fn add_ip(&mut self, ip_addr: &SfCidr, info_ptr: u32, config: &ReputationConfig) -> i32 {
        // cc:277: usage_before = table.sfrt_flat_usage();
        let usage_before = self.table.sfrt_flat_usage();

        // cc:279: int final_ret = IP_INSERT_SUCCESS;
        let mut final_ret = IpInsertResult::IpInsertSuccess as i32;

        // cc:280-282: if the same or a more generic address is already present
        // mark duplicate (the insert below still runs; the final ordinal is
        // decided by the probes at cc:294-300).
        if self.table.sfrt_flat_lookup(Some(ip_addr.get_addr())).is_some() {
            final_ret = IpInsertResult::IpInsertDuplicate as i32;
        }

        // cc:284-285: table.sfrt_flat_insert(ip_addr, bits, info_ptr,
        //     RT_FAVOR_ALL, &update_entry_info, this);
        // DEVIATION (ground-parity unsafe): `this` rides as a raw `data` pointer
        // for the callback to cast back (the ground's static_cast). The pointer
        // is valid for the duration of the insert call — sfrt_flat_insert runs
        // the callback synchronously and does not outlive this borrow.
        let self_ptr = self as *mut ReputationParser as *mut c_void;
        let ret = self.table.sfrt_flat_insert(
            Some(ip_addr),
            ip_addr.get_bits() as u8,
            info_ptr,
            RT_FAVOR_ALL,
            update_entry_info,
            self_ptr,
        );

        // cc:287-292: RT_SUCCESS -> totalNumEntries++; MEM_ALLOC_FAILURE ->
        // IP_MEM_ALLOC_FAILURE; else -> IP_INSERT_FAILURE.
        if ret == return_codes::RT_SUCCESS {
            // cc:288: totalNumEntries++ — the ground's file-static counter (cc:81)
            // has no port seat yet (no other face reads it); the increment is
            // deferred with the counter seat. It does not affect the return value.
        } else if ret == return_codes::MEM_ALLOC_FAILURE {
            final_ret = IpInsertResult::IpMemAllocFailure as i32;
        } else {
            final_ret = IpInsertResult::IpInsertFailure as i32;
        }

        // cc:294-300: usage_after probe; memcap ceiling and the override check
        let usage_after = self.table.sfrt_flat_usage();

        // cc:296-297: if (usage_after > (config.memcap << 20)) IP_MEM_ALLOC_FAILURE
        if usage_after > (config.memcap << 20) {
            final_ret = IpInsertResult::IpMemAllocFailure as i32;
        }
        // cc:299-300: if (usage_before > usage_after) IP_INSERT_DUPLICATE
        if usage_before > usage_after {
            final_ret = IpInsertResult::IpInsertDuplicate as i32;
        }

        // cc:302: return final_ret;
        final_ret
    }
}

/// cc:108-135 `static inline IPrepInfo* get_last_index(IPrepInfo* rep_info,
/// uint8_t* base, int* last_index)`.
///
/// A ground free function (static inline, no `self`). Walks the `next` chain to
/// its tail, then scans for the first empty `list_indexes` slot. Returns the
/// tail-cell offset and writes the last-filled slot index through `last_index`;
/// returns `None` (C `nullptr`) when the tail is full or no slot is filled
/// (`i == 0`).
fn get_last_index(rep_info_offset: usize, base: &mut [u8], last_index: &mut i32) -> Option<usize> {
    // cc:114-118: while (rep_info->next) rep_info = &base[rep_info->next];
    let mut offset = rep_info_offset;
    loop {
        let nxt = read_next(base, offset);
        if nxt == 0 {
            break;
        }
        offset = nxt as usize;
    }

    // cc:120-124: for (i = 0; i < NUM_INDEX_PER_ENTRY; i++)
    //     if (!rep_info->list_indexes[i]) break;
    let mut i = 0usize;
    while i < NUM_INDEX_PER_ENTRY {
        if read_list_index(base, offset, i) == 0 {
            break;
        }
        i += 1;
    }

    // cc:126-134: if (i > 0) { *last_index = i-1; return rep_info; }
    //     else return nullptr;
    if i > 0 {
        *last_index = (i - 1) as i32;
        Some(offset)
    } else {
        None
    }
}

/// cc:261-267 `int64_t ReputationParser::update_entry_info(INFO* current, INFO
/// new_entry, SaveDest save_dest, uint8_t* base, void* data)` — the sfrt
/// callback.
///
/// DEVIATION (ground-parity unsafe): casts the `data` raw pointer back to
/// `ReputationParser` (the ground's static_cast, cc:265). The pointer originates
/// from `self as *mut ReputationParser` in `add_ip` and is valid for the
/// duration of the synchronous `sfrt_flat_insert` call that drives this callback.
fn update_entry_info(
    current: &mut u32,
    new_entry: u32,
    save_dest: SaveDest,
    seg: &mut DirSeg<'_>,
    data: *mut c_void,
) -> i64 {
    // cc:264: assert(data);
    assert!(!data.is_null());
    // cc:265: ReputationParser* parser = static_cast<ReputationParser*>(data);
    let parser = unsafe { &mut *(data as *mut ReputationParser) };
    // cc:266: return parser->update_entry_info_impl(current, new_entry, save_dest, base);
    parser.update_entry_info_impl(current, new_entry, save_dest, &mut seg.segment)
}

impl Default for ReputationParser {
    fn default() -> Self {
        Self::new()
    }
}