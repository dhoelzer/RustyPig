//! `protocols/tcp_options.h` (181 L, md5 `68f3fc3b024290ebbb928c7a217e2c47`).
//!
//! TCP options.
//! Ground: `/opt/data/snort3-src/src/protocols/tcp_options.h` +
//! `/opt/data/snort3-src/src/protocols/tcp_options.cc`.
//!
//! DEV-033 layer 6c — the TCP-option WALKER, rewritten ground-faithful as a
//! safe byte-window over the raw TCP segment (the same shape as
//! `ipv4_options.rs`'s `IpOptionsWindow`). The previous landing was a dead
//! placeholder: a pointer-based `TcpOption { code, data*, len }` whose `data*`
//! was never populated, a `TcpOptIterator::new` with a hard-coded `end_ptr =
//! start + 40`, and an `iter()` that dereferenced a null header. Its only
//! caller (`stream/stream_log_impl.rs::stringify_tcp_options`) passed a null
//! `tcp_header`, so the walk never produced a real option.
//!
//! Ground's `TcpOption` (tcp_options.h:98-121) is a PACKED WIRE OVERLAY:
//! ```text
//! struct TcpOption
//! {
//!     TcpOptCode code;      // 1 byte  @ +0
//!     uint8_t len;          // 1 byte  @ +1
//!     uint8_t data[40];     //          @ +2  (maximum possible)
//!
//!     inline uint8_t get_len() const
//!     { return ((uint8_t)code <= 1) ? 1 : len; }
//!
//!     inline const uint8_t* get_data() const
//!     { return ((uint8_t)code <= 1 || len < 2) ? nullptr : &data[0]; }
//!
//!     inline const TcpOption& next() const
//!     {
//!         if ( (uint8_t)code <= 1 )
//!             return reinterpret_cast<const TcpOption&>(len);
//!         else if (len < 2)
//!             return eol_opt;  // static { EOL, 0 }
//!         else
//!             return reinterpret_cast<const TcpOption&>(data[len - 2]);
//!     }
//! };
//! ```
//! The Rust twin reads `code`/`len` from the window and steps by the same
//! `next()` arithmetic; it carries NO `data[40]` inline buffer (the window IS
//! the buffer), exposing `data_slice()` where ground exposes `get_data()`.
//!
//! `TcpOptIterator` (tcp_options.h:150-176) bounds the walk with `start_ptr =
//! hdr + TCP_MIN_HEADER_LEN` and `end_ptr` (tcp_options.cc:50-85): the
//! `(hdr, valid_hdr_len)` ctor sets `end_ptr = start` when `valid_hdr_len <
//! TCP_MIN_HEADER_LEN`, else `hdr + valid_hdr_len`. The `(hdr, pkt)` ctor scans
//! `p->layers` for the TCP layer; the Rust twin keeps that face but the layer
//! scan is not yet wired (the `(hdr, valid_hdr_len)` face is the one the
//! `-L dump` codec-log path uses, matching ground's `LogTcpOptions(tcph,
//! valid_tcp_len)` wrapper at log_text.cc:565-569).
//!
//! Deviations:
//! - The C `TcpOptCode` enum — the Rust landing integrates this into this module.
//! - The C namespace `snort::tcp` — folded into the module namespace.

use crate::protocols::packet::Packet;

/// tcp.h:76 `constexpr int OPT_TRUNC = -1;` — a truncated option (the walk
/// stops; ground's decode_options sets `code = OPT_TRUNC` at cd_tcp.cc:495).
pub const OPT_TRUNC: i32 = -1;

/// tcp.h:77 `constexpr int OPT_BADLEN = -2;` — a bad option length (the walk
/// stops; ground's decode_options sets `code = OPT_BADLEN` at cd_tcp.cc:498).
pub const OPT_BADLEN: i32 = -2;

/// `TcpOptCode` (tcp_options.h:36-80).
/// TCP option codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TcpOptCode {
    /// `EOL` (tcp_options.h:38).
    Eol = 0,
    /// `NOP` (tcp_options.h:39).
    Nop = 1,
    /// `MAXSEG` (tcp_options.h:40).
    Maxseg = 2,
    /// `WSCALE` (tcp_options.h:41).
    Wscale = 3,
    /// `SACKOK` (tcp_options.h:42).
    Sackok = 4,
    /// `SACK` (tcp_options.h:43).
    Sack = 5,
    /// `ECHO` (tcp_options.h:44).
    Echo = 6,
    /// `ECHOREPLY` (tcp_options.h:45).
    Echoreply = 7,
    /// `TIMESTAMP` (tcp_options.h:46).
    Timestamp = 8,
    /// `PARTIAL_PERM` (tcp_options.h:47).
    PartialPerm = 9,
    /// `PARTIAL_SVC` (tcp_options.h:48).
    PartialSvc = 10,
    /// `CC` (tcp_options.h:49).
    Cc = 11,
    /// `CC_NEW` (tcp_options.h:50).
    CcNew = 12,
    /// `CC_ECHO` (tcp_options.h:51).
    CcEcho = 13,
}

/// ground: `struct TcpOption` (tcp_options.h:98-121) — modelled as a raw byte
/// window over the TCP segment. `code` and `len` are read from the window; the
/// inline `data[40]` is the window itself (no copy), exposed via `data_slice()`.
///
/// # Safety contract
/// The `ptr` must point at a live `code`/`len` byte pair within the packet
/// buffer for the iterator's lifetime. The constructor and `next()` guard the
/// reads against the bounded end pointer.
#[derive(Clone, Copy)]
pub struct TcpOption {
    /// ground: TcpOptCode code (tcp_options.h:100).
    code: u8,
    /// ground: uint8_t len (tcp_options.h:101).
    len: u8,
    /// ground: `this` — the window start (code byte).
    ptr: *const u8,
    /// The bounded end (the iterator's `end_ptr`); `next()`/`data_slice()`
    /// clamp their reads to this.
    end: *const u8,
}

impl TcpOption {
    /// Read a `code`/`len` pair at `ptr`, clamped to `end`. Null `ptr` or
    /// `ptr >= end` yields a zeroed window (the caller's loop compares against
    /// `end` before dereferencing, so this is the guard-of-last-resort).
    ///
    /// # Safety
    /// `ptr` (when `< end`) must be valid for 2 readable bytes.
    unsafe fn from_raw(ptr: *const u8, end: *const u8) -> Self {
        if ptr.is_null() || ptr >= end {
            return TcpOption { code: 0, len: 0, ptr: std::ptr::null(), end };
        }
        let code = unsafe { *ptr };
        let len = unsafe { *ptr.add(1) };
        TcpOption { code, len, ptr, end }
    }

    /// ground: `get_len()` (tcp_options.h:104-105) — `code <= 1` (EOL/NOP) is
    /// always 1 byte; otherwise the `len` byte.
    pub fn get_len(&self) -> u8 {
        if self.code <= 1 {
            1
        } else {
            self.len
        }
    }

    /// ground: `get_data()` (tcp_options.h:107-108) — null for `code <= 1` or
    /// `len < 2`; else the byte after the code+len header. Twin: returns the
    /// data slice (empty when ground would return null), clamped to `end`.
    pub fn data_slice(&self) -> &[u8] {
        if self.code <= 1 || self.len < 2 {
            return &[];
        }
        // data starts at ptr + 2; the option spans `len` bytes total, so the
        // data is `len - 2` bytes, clamped to the bounded end.
        let data_start = unsafe { self.ptr.add(2) };
        let avail = (self.end as usize).saturating_sub(data_start as usize);
        let n = (self.len as usize).saturating_sub(2).min(avail);
        if n == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(data_start, n) }
        }
    }

    /// ground: `next()` (tcp_options.h:110-121) — the step arithmetic.
    /// `code <= 1` steps 1 byte (to the `len` byte, which is the next option's
    /// code); `len < 2` (and code > 1) is ground's static EOL end marker; else
    /// steps to `data[len - 2]`.
    pub fn next(&self) -> TcpOption {
        if self.ptr.is_null() {
            return TcpOption { code: 0, len: 0, ptr: std::ptr::null(), end: self.end };
        }
        if self.code <= 1 {
            // step 1 byte: the next code byte is at ptr+1.
            unsafe { TcpOption::from_raw(self.ptr.add(1), self.end) }
        } else if self.len < 2 {
            // ground returns a static { EOL, 0 } — an empty sentinel that the
            // loop's `code == Eol` check treats as the end. Twin: a null window.
            TcpOption { code: 0, len: 0, ptr: std::ptr::null(), end: self.end }
        } else {
            // step to data[len - 2]: ptr + 2 + (len - 2) = ptr + len.
            unsafe { TcpOption::from_raw(self.ptr.add(self.len as usize), self.end) }
        }
    }

    /// The raw option code byte.
    pub fn code(&self) -> u8 {
        self.code
    }

    /// The raw option length byte (the `len` field, NOT `get_len()`).
    pub fn len(&self) -> u8 {
        self.len
    }

    /// ground: `TcpOptIteratorIter::operator==` compares the option pointers.
    /// Twin: two windows are equal iff their `ptr` and `end` match (a null
    /// window equals only another null window).
    pub fn equals(&self, other: &TcpOption) -> bool {
        self.ptr == other.ptr && self.end == other.end
    }

    /// True when the window is the null/end sentinel (ground's `next()` returns
    /// a static EOL option for `len < 2`; the twin models that as a null window).
    /// The printer loops guard on this so a malformed option cannot walk past
    /// the bounded end.
    pub fn is_null(&self) -> bool {
        self.ptr.is_null()
    }
}

/// `TcpOptIterator` (tcp_options.h:150-176).
/// Iterator over the TCP options of a segment, bounded by `start_ptr`/`end_ptr`.
#[derive(Clone, Copy)]
pub struct TcpOptIterator {
    /// ground: const uint8_t* start_ptr (tcp_options.h:172).
    start_ptr: *const u8,
    /// ground: const uint8_t* end_ptr (tcp_options.h:173).
    end_ptr: *const u8,
}

impl TcpOptIterator {
    /// ground: `TcpOptIterator(const TCPHdr*, const Packet*)` (tcp_options.cc:50-72).
    /// `start_ptr = hdr + TCP_MIN_HEADER_LEN`; `end_ptr` is found by scanning
    /// `p->layers` for the TCP layer. The layer scan is not yet wired (the
    /// decode layer table does not carry the TCP layer start for this face);
    /// the `(hdr, valid_hdr_len)` ctor below is the one the `-L dump` path uses.
    ///
    /// # Safety
    /// `tcp_header` must be a valid TCP header pointer (or null — a null header
    /// yields an empty walk).
    pub fn new(tcp_header: *const u8, _pkt: &Packet) -> Self {
        let start_ptr = unsafe { tcp_header.add(20) }; // TCP_MIN_HEADER_LEN = 20
        // ground: end_ptr = start_ptr unless a matching TCP layer is found.
        Self { start_ptr, end_ptr: start_ptr }
    }

    /// ground: `TcpOptIterator(const TCPHdr*, const uint32_t valid_hdr_len)`
    /// (tcp_options.cc:74-85) — `start_ptr = hdr + TCP_MIN_HEADER_LEN`;
    /// `end_ptr = start_ptr` when `valid_hdr_len < TCP_MIN_HEADER_LEN`, else
    /// `hdr + valid_hdr_len`.
    ///
    /// # Safety
    /// `tcp_header` must be a valid TCP header pointer (or null — a null header
    /// yields an empty walk).
    pub fn new_with_len(tcp_header: *const u8, valid_hdr_len: u16) -> Self {
        let start_ptr = unsafe { tcp_header.add(20) }; // TCP_MIN_HEADER_LEN = 20
        let end_ptr = if valid_hdr_len < 20 {
            start_ptr
        } else {
            unsafe { tcp_header.add(valid_hdr_len as usize) }
        };
        Self { start_ptr, end_ptr }
    }

    /// ground: `begin()` (tcp_options.cc:87-90).
    pub fn begin(&self) -> TcpOption {
        unsafe { TcpOption::from_raw(self.start_ptr, self.end_ptr) }
    }

    /// ground: `end()` (tcp_options.cc:92-95).
    pub fn end(&self) -> TcpOption {
        TcpOption { code: 0, len: 0, ptr: self.end_ptr, end: self.end_ptr }
    }
}

/// Iterator adapter for `TcpOptIterator` (ground: `TcpOptIteratorIter`,
/// tcp_options.h:127-149 + tcp_options.cc:39-48).
pub struct TcpOptIteratorIter<'a> {
    /// Current option window.
    opt: TcpOption,
    /// The end sentinel.
    end: TcpOption,
    /// Iterator context (keeps the borrow alive).
    iter: &'a TcpOptIterator,
}

impl<'a> Iterator for TcpOptIteratorIter<'a> {
    type Item = TcpOption;

    fn next(&mut self) -> Option<Self::Item> {
        // ground: if (opt->code != EOL) opt = &opt->next(); else *this = end().
        if self.opt.ptr.is_null() || self.opt.ptr >= self.iter.end_ptr {
            return None;
        }
        if self.opt.code == TcpOptCode::Eol as u8 {
            self.opt = self.end;
            return None;
        }
        let result = self.opt;
        self.opt = self.opt.next();
        Some(result)
    }
}

impl<'a> TcpOptIterator {
    /// Create an iterator over TCP options.
    pub fn iter(&self) -> TcpOptIteratorIter<'_> {
        TcpOptIteratorIter {
            opt: self.begin(),
            end: self.end(),
            iter: self,
        }
    }
}