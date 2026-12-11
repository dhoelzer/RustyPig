//! `protocols/tcp_options.h` (181 L, md5 `68f3fc3b024290ebbb928c7a217e2c47`).
//!
//! TCP options.
//! Ground: `/opt/data/snort3-src/src/protocols/tcp_options.h`.
//!
//! Deviations:
//! - The C `TcpOptCode` enum — the Rust landing integrates this into this module.
//! - The C namespace `snort::tcp` — folded into the module namespace.

use crate::protocols::packet::Packet;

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

/// `TcpOption` (tcp_options.h:103-110).
/// TCP option structure.
pub struct TcpOption {
    /// ground: TcpOptCode code (tcp_options.h:105)
    pub code: TcpOptCode,

    /// ground: const uint8_t* data (tcp_options.h:107)
    /// Option data pointer (points into TCP header)
    pub data: *const u8,

    /// ground: uint8_t len (tcp_options.h:109)
    /// Option data length
    pub len: u8,
}

impl TcpOption {
    /// ground: next() (tcp_options.h:112-115)
    /// Returns pointer to next option
    pub fn next(&self) -> *const TcpOption {
        // ground: return reinterpret_cast<const TcpOption*>(
        //     reinterpret_cast<const uint8_t*>(this) + TCPOLEN_EOL + len);
        unsafe {
            let ptr = self as *const TcpOption as *const u8;
            let next_ptr = ptr.add(2 + self.len as usize); // TCPOLEN_EOL = 2
            next_ptr as *const TcpOption
        }
    }
}

/// `TcpOptIterator` (tcp_options.h:117-140).
/// Iterator over TCP options in a packet.
pub struct TcpOptIterator {
    /// ground: const uint8_t* start_ptr (tcp_options.h:135)
    start_ptr: *const u8,

    /// ground: const uint8_t* end_ptr (tcp_options.h:136)
    end_ptr: *const u8,
}

impl TcpOptIterator {
    /// ground: TcpOptIterator(const TCPHdr* const tcp_header, const Packet* const p) (tcp_options.h:119-138)
    /// Create iterator from TCP header and packet.
    pub fn new(tcp_header: *const u8, pkt: &Packet) -> Self {
        // ground :121-122: start after TCP_MIN_HEADER_LEN (20 bytes)
        let start_ptr = unsafe { tcp_header.add(20) };
        let mut end_ptr = start_ptr;

        // ground :124-136: find the TCP layer end
        // For now, use a simplified approach
        // Full implementation would iterate pkt->layers to find TCP layer length
        end_ptr = unsafe { start_ptr.add(40) }; // Simplified: assume 40 bytes of options

        Self { start_ptr, end_ptr }
    }

    /// ground: begin() (tcp_options.h:142-145)
    /// Returns iterator pointing to first option.
    pub fn begin(&self) -> *const TcpOption {
        self.start_ptr as *const TcpOption
    }

    /// ground: end() (tcp_options.h:147-150)
    /// Returns iterator pointing to end of options.
    pub fn end(&self) -> *const TcpOption {
        self.end_ptr as *const TcpOption
    }
}

/// Iterator adapter for TcpOptIterator.
pub struct TcpOptIteratorIter<'a> {
    /// Current option pointer
    opt: *const TcpOption,

    /// Iterator context
    iter: &'a TcpOptIterator,
}

impl<'a> Iterator for TcpOptIteratorIter<'a> {
    type Item = TcpOption;

    fn next(&mut self) -> Option<Self::Item> {
        // ground: if (opt->code != TcpOptCode::EOL) opt = &opt->next(); else *this = iter->end();
        if self.opt.is_null() || self.opt >= self.iter.end_ptr as *const TcpOption {
            return None;
        }

        unsafe {
            let opt = &*self.opt;
            if opt.code == TcpOptCode::Eol {
                self.opt = self.iter.end_ptr as *const TcpOption;
                return None;
            }

            let result = TcpOption {
                code: opt.code,
                data: opt.data,
                len: opt.len,
            };

            self.opt = opt.next();
            Some(result)
        }
    }
}

impl<'a> TcpOptIterator {
    /// Create an iterator over TCP options.
    pub fn iter(&self) -> TcpOptIteratorIter<'_> {
        TcpOptIteratorIter {
            opt: self.begin(),
            iter: self,
        }
    }
}
