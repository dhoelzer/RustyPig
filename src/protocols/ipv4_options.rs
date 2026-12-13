//! `protocols/ipv4_options.h` (150 L, md5 `cc4f7b4ab7c966ae5b516789a32ae9f1`).
//!
//! IPv4 options.
//! Ground: `/opt/data/snort3-src/src/protocols/ipv4_options.h` +
//! `/opt/data/snort3-src/src/protocols/ipv4_options.cc`.
//!
//! Deviations:
//! - The C `IPOptionCodes` enum — the Rust landing integrates this into this module.
//! - The C namespace `snort::ip` — folded into the module namespace.
//! - ground `IpOptions` carries an inline `data[40]` array (max option payload);
//!   the Rust landing models a single option as a raw byte window
//!   (`IpOptionsWindow { code, len, data: *const u8 }`) and walks it by offset,
//!   because the options live inline in the IP header buffer rather than in a
//!   standalone struct array. `get_len`/`get_data`/`next` are preserved verbatim.

/// `IPOptionCodes` (ipv4_options.h:30-42).
/// IP option codes.
#[repr(u8)]
pub enum IpoOptionCodes {
    /// `EOL` (ipv4_options.h:32).
    Eol = 0x00,
    /// `NOP` (ipv4_options.h:33).
    Nop = 0x01,
    /// `RR` (ipv4_options.h:34).
    Rr = 0x07,
    /// `TS` (ipv4_options.h:35).
    Ts = 0x44,
    /// `SECURITY` (ipv4_options.h:36).
    Security = 0x82,
    /// `LSRR` (ipv4_options.h:37).
    Lsrr = 0x83,
    /// `LSRR_E` (ipv4_options.h:38).
    LsrrE = 0x84,
    /// `ESEC` (ipv4_options.h:39).
    Esec = 0x85,
    /// `SATID` (ipv4_options.h:40).
    Satid = 0x88,
    /// `SSRR` (ipv4_options.h:41).
    Ssrr = 0x89,
    /// `RTRALT` (ipv4_options.h:42).
    Rtralt = 0x94,
    /// `ANY` (ipv4_options.h:43).
    Any = 0xff,
}

use crate::protocols::ip_api::IP4_HEADER_LEN;

/// `IpOptions` (ipv4_options.h:51-90).
///
/// A single IPv4 option, modelled as a raw byte window over the IP header
/// buffer. ground carries `code`, `len`, and an inline `data[40]`; here `code`
/// and `len` are read from the window and `data` points at the payload byte
/// (window + 2) when the option has one. `get_len`/`get_data`/`next` mirror
/// ground verbatim.
#[derive(Debug, Clone, Copy)]
pub struct IpOptionsWindow {
    /// ground: IPOptionCodes code (ipv4_options.h:53)
    code: u8,
    /// ground: uint8_t len (ipv4_options.h:54) — total option length incl. code+len bytes
    len: u8,
    /// pointer to the start of this option (the code byte)
    ptr: *const u8,
}

impl IpOptionsWindow {
    /// Wrap a raw pointer to an option's code byte.
    ///
    /// # Safety
    /// `ptr` must point at a valid option code byte within the IP header.
    pub unsafe fn from_raw(ptr: *const u8) -> Self {
        Self {
            code: unsafe { if ptr.is_null() { 0 } else { *ptr } },
            len: unsafe { if ptr.is_null() { 0 } else { *ptr.add(1) } },
            ptr,
        }
    }

    /// ground: get_len() (ipv4_options.h:57-58)
    /// `((uint8_t)code <= 1) ? 1 : len`
    pub fn get_len(&self) -> u8 {
        if self.code <= 1 {
            1
        } else {
            self.len
        }
    }

    /// ground: get_data() (ipv4_options.h:60-61)
    /// `(((uint8_t)code <= 1) || (len < 2)) ? nullptr : &data[0]`
    pub fn get_data(&self) -> *const u8 {
        if self.code <= 1 || self.len < 2 {
            std::ptr::null()
        } else {
            unsafe { self.ptr.add(2) }
        }
    }

    /// ground: next() (ipv4_options.h:63-88)
    /// Advances by `get_len()` bytes.
    pub fn next(&self) -> IpOptionsWindow {
        let step = self.get_len() as usize;
        unsafe { IpOptionsWindow::from_raw(self.ptr.add(step)) }
    }

    /// The raw option code byte.
    pub fn code(&self) -> u8 {
        self.code
    }

    /// The raw option length byte.
    pub fn len(&self) -> u8 {
        self.len
    }
}

/// `IpOptionIterator` (ipv4_options.h:126-146).
///
/// Ranged-for iterator over the IPv4 options of a header. Two constructors
/// mirror ground: one from a validated option length, one from the packet's
/// layer table (the latter bounds the walk to the IP layer's own length).
pub struct IpOptionIterator {
    /// ground: const uint8_t* start_ptr (ipv4_options.h:145)
    start_ptr: *const u8,
    /// ground: const uint8_t* end_ptr (ipv4_options.h:144)
    end_ptr: *const u8,
}

impl IpOptionIterator {
    /// ground: IpOptionIterator(const IP4Hdr*, const uint8_t valid_hdr_len)
    /// (ipv4_options.cc:55-63)
    ///
    /// Options start after the fixed 20-byte header; the walk is bounded by
    /// `valid_hdr_len`. If `valid_hdr_len < IP4_HEADER_LEN` there are no options.
    pub fn new_with_len(ip4_header: *const u8, valid_hdr_len: u8) -> Self {
        let start_ptr = unsafe { ip4_header.add(IP4_HEADER_LEN as usize) };
        let end_ptr = if valid_hdr_len < IP4_HEADER_LEN {
            start_ptr
        } else {
            unsafe { ip4_header.add(valid_hdr_len as usize) }
        };
        Self { start_ptr, end_ptr }
    }

    /// ground: IpOptionIterator(const IP4Hdr*, const Packet*) (ipv4_options.cc:32-53)
    ///
    /// Bounds the option walk to the IP layer's recorded length by scanning the
    /// packet's layer table for the layer whose `start` matches `ip4_header`.
    /// If no matching layer is found (e.g. tcp_layer > max_layers) there are no
    /// options, matching ground's "Can occur if tcp_layer > max_layers" note.
    pub fn new_from_packet(ip4_header: *const u8, pkt: &crate::protocols::packet::Packet) -> Self {
        let start_ptr = unsafe { ip4_header.add(IP4_HEADER_LEN as usize) };
        let mut end_ptr = start_ptr;

        // ground: if (!ip4_header->has_options()) return;  -> hlen() > 20,
        // hlen() = (ihl & 0xF) * 4 (ipv4.h:96). With no options the walk stays
        // empty (start_ptr == end_ptr), matching ground's early return.
        let ihl = unsafe { *ip4_header } & 0x0F;
        if ihl * 4 <= IP4_HEADER_LEN {
            return Self { start_ptr, end_ptr };
        }

        // Walk layers from num_layers-1 down to find the IP layer.
        let mut i = pkt.num_layers;
        while i > 0 {
            i -= 1;
            let lyr = unsafe { &*pkt.layers.offset(i as isize) };
            if lyr.start == ip4_header {
                // ground: end_ptr = hdr + p->layers[i].length
                end_ptr = unsafe { ip4_header.add(lyr.length as usize) };
                break;
            }
        }

        Self { start_ptr, end_ptr }
    }

    /// ground: begin() (ipv4_options.cc:65-68)
    pub fn begin(&self) -> IpOptionsWindow {
        unsafe { IpOptionsWindow::from_raw(self.start_ptr) }
    }

    /// ground: end() (ipv4_options.cc:70-73)
    pub fn end(&self) -> IpOptionsWindow {
        unsafe { IpOptionsWindow::from_raw(self.end_ptr) }
    }

    /// Ranged-for adapter: yields each option window while `ptr < end_ptr`.
    pub fn iter(&self) -> IpOptionIter {
        IpOptionIter {
            cur: self.begin(),
            end_ptr: self.end_ptr,
        }
    }
}

/// Iterator adapter over `IpOptionIterator` (ground `IpOptionIteratorIter`,
/// ipv4_options.h:91-124).
pub struct IpOptionIter {
    cur: IpOptionsWindow,
    end_ptr: *const u8,
}

impl Iterator for IpOptionIter {
    type Item = IpOptionsWindow;

    fn next(&mut self) -> Option<Self::Item> {
        // ground: iterator ends when opt reaches end_ptr.
        if self.cur.ptr >= self.end_ptr {
            return None;
        }
        let item = self.cur;
        // EOL/NOP (code <= 1) still advance by 1; a zero-length non-EOL option
        // would loop, so guard against a zero step.
        let step = item.get_len();
        if step == 0 {
            return None;
        }
        self.cur = item.next();
        Some(item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ground ipv4_options.h:57-58 — get_len: code <= 1 -> 1, else len.
    #[test]
    fn get_len_eol_nop_is_one() {
        // EOL option: code=0, len=0 -> get_len()==1
        let buf = [0x00u8, 0x00];
        let w = unsafe { IpOptionsWindow::from_raw(buf.as_ptr()) };
        assert_eq!(w.get_len(), 1);
    }

    /// ground ipv4_options.h:57-58 — NOP: code=1 -> get_len()==1.
    #[test]
    fn get_len_nop_is_one() {
        let buf = [0x01u8, 0x00];
        let w = unsafe { IpOptionsWindow::from_raw(buf.as_ptr()) };
        assert_eq!(w.get_len(), 1);
    }

    /// ground ipv4_options.h:57-58 — RR: code=7, len=11 -> get_len()==11.
    #[test]
    fn get_len_rr_uses_len() {
        let buf = [0x07u8, 11];
        let w = unsafe { IpOptionsWindow::from_raw(buf.as_ptr()) };
        assert_eq!(w.get_len(), 11);
    }

    /// ground ipv4_options.h:60-61 — get_data null for code <= 1 or len < 2.
    #[test]
    fn get_data_null_for_short_options() {
        let eol = [0x00u8, 0x00];
        let w = unsafe { IpOptionsWindow::from_raw(eol.as_ptr()) };
        assert!(w.get_data().is_null());

        let short = [0x07u8, 0x01]; // len < 2
        let w2 = unsafe { IpOptionsWindow::from_raw(short.as_ptr()) };
        assert!(w2.get_data().is_null());
    }

    /// ground ipv4_options.h:60-61 — get_data valid for RR len >= 2.
    #[test]
    fn get_data_valid_for_rr() {
        let buf = [0x07u8, 11, 0xAA, 0xBB];
        let w = unsafe { IpOptionsWindow::from_raw(buf.as_ptr()) };
        let d = w.get_data();
        assert!(!d.is_null());
        assert_eq!(unsafe { *d }, 0xAA);
    }

    /// ground ipv4_options.cc:55-63 — new_with_len: valid_hdr_len < 20 -> no options.
    #[test]
    fn iterator_empty_when_hdr_too_short() {
        let mut hdr = [0u8; 40];
        hdr[5] = 0x07; // RR at offset 5 (inside fixed 20)
        let it = IpOptionIterator::new_with_len(hdr.as_mut_ptr(), 10);
        assert_eq!(it.iter().count(), 0);
    }

    /// ground ipv4_options.cc:55-63 — new_with_len walks RR then stops at end.
    #[test]
    fn iterator_walks_rr_option() {
        // 24-byte header: 20 fixed + 4 option bytes (RR, len=4 -> but len includes
        // code+len so payload is 2 bytes). Use len=4 so get_len()=4, data at +2.
        let mut hdr = [0u8; 24];
        hdr[20] = 0x07; // RR code
        hdr[21] = 4; // len = 4 (total)
        hdr[22] = 0x01;
        hdr[23] = 0x02;
        let it = IpOptionIterator::new_with_len(hdr.as_mut_ptr(), 24);
        let opts: Vec<_> = it.iter().collect();
        assert_eq!(opts.len(), 1);
        assert_eq!(opts[0].code(), 0x07);
        assert_eq!(opts[0].len(), 4);
    }

    /// ground ipv4_options.h:30-42 — IpoOptionCodes discriminants.
    #[test]
    fn option_code_discriminants() {
        assert_eq!(IpoOptionCodes::Eol as u8, 0x00);
        assert_eq!(IpoOptionCodes::Nop as u8, 0x01);
        assert_eq!(IpoOptionCodes::Rr as u8, 0x07);
        assert_eq!(IpoOptionCodes::Ts as u8, 0x44);
        assert_eq!(IpoOptionCodes::Rtralt as u8, 0x94);
        assert_eq!(IpoOptionCodes::Any as u8, 0xff);
    }
}
