//! pcap_read — classic pcap file reader for the `-r` (read-file) spine leg.
//!
//! GROUND: the ground binary reads pcap files through libdaq's pcap module
//! (`/opt/data/libdaq/modules/pcap/daq_pcap.c`), which wraps libpcap's
//! `pcap_open_offline()` / `pcap_next_ex()` loop (daq_pcap.c:661-681). The
//! ground tree itself never touches libpcap directly — the Trough only
//! collects FILE NAMES (`trough.cc` queue), and the DAQ instance opens each
//! one.
//!
//! DEVIATION: this crate has no libpcap dependency and adds none (no-new-deps
//! law). The classic pcap on-disk format is fixed and public, and the Rust
//! tree already pins its record layout on the WRITE side —
//! `loggers/log_pcap.rs::PcapPktHdr` (ts_sec/ts_usec/caplen/len, 4x u32 LE)
//! mirrors the ground `pcap_pkthdr` disk form (log_pcap.cc:120-122). This
//! module is the READ-side mirror: a pure-Rust reader for classic (magic
//! 0xa1b2c3d4 / 0xd4c3b2a1) pcap files, little-endian and big-endian.
//!
//! NOT supported (honest walls, not fabricated):
//!   * pcapng (magic 0x0a0d0d0a) — libpcap reads it transparently; this
//!     reader rejects it with `PcapError::NotClassicPcap`.
//!   * nano-second / tsresol extensions — rejected on the resolution field.
//!   * snapshot-truncated records are returned as-is (caplen < len), exactly
//!     as libpcap does — the caller decides.
//!
//! The reader is a simple forward-only iterator over records; the spine's
//! packet loop consumes it packet-by-packet. Ground's `pcap_loop_count`
//! replay behavior rides `Trough::get_next()` (trough.rs:409, the loop-wrap
//! arm at :251-255), NOT this reader — one reader = one pass over one file.

use std::io::{self, Read};

/// The classic pcap global-header magic, little-endian on disk.
/// (libpcap: `PCAP_MAGIC` 0xa1b2c3d4 written as u32 LE; byte-swapped 0xd4c3b2a1
/// signals a big-endian file.)
pub const PCAP_MAGIC_LE: u32 = 0xa1b2_c3d4;
pub const PCAP_MAGIC_BE: u32 = 0xd4c3_b2a1;

/// The global header size on disk: 24 bytes.
pub const PCAP_GLOBAL_HDR_LEN: usize = 24;

/// The per-record header size on disk: 16 bytes (ts_sec, ts_usec, caplen, len).
/// Layout twin: `loggers/log_pcap.rs::PcapPktHdr` (the WRITE side of the
/// same format, ground log_pcap.cc:120-122).
pub const PCAP_REC_HDR_LEN: usize = 16;

/// Read error faces. Each maps to a distinct ground/libpcap failure class;
/// the reader never guesses a cause it cannot see.
#[derive(Debug)]
pub enum PcapError {
    /// Short read / unexpected EOF (truncated file or truncated record).
    /// libpcap analog: `PCAP_ERROR_BREAK` / short `pcap_next_ex`.
    UnexpectedEof,
    /// I/O error from the underlying file.
    Io(io::Error),
    /// Magic is not the classic pcap magic (e.g. pcapng 0x0a0d0d0a, or a
    /// non-capture file). DEVIATION wall: pcapng is not read.
    NotClassicPcap,
    /// Global header version is not 2.x (or 2.x with a non-zero minor
    /// resolution the reader cannot honor). libpcap analog:
    /// `pcap_open_dead` version rejection.
    BadVersion(u16, u16),
}

impl std::fmt::Display for PcapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PcapError::UnexpectedEof => write!(f, "unexpected EOF reading pcap"),
            PcapError::Io(e) => write!(f, "pcap I/O error: {e}"),
            PcapError::NotClassicPcap => {
                write!(f, "not a classic pcap file (pcapng unsupported)")
            }
            PcapError::BadVersion(maj, min) => {
                write!(f, "unsupported pcap version {maj}.{min}")
            }
        }
    }
}

impl std::error::Error for PcapError {}

impl From<io::Error> for PcapError {
    fn from(e: io::Error) -> Self {
        PcapError::Io(e)
    }
}

/// The classic pcap global header (24 bytes on disk).
///
/// Disk layout (all little-endian unless the file is byte-swapped):
///   u32 magic | u16 version_major | u16 version_minor | i32 thiszone |
///   u32 sigfigs | u32 snaplen | u32 network (linktype)
///
/// Twin field names ride `loggers/log_pcap.rs` (the write side) plus the
/// libpcap `pcap_file_header` public layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcapGlobalHeader {
    /// Link layer type (DLT_*). 1 = Ethernet (the corpus default).
    pub linktype: u32,
    /// Capture snapshot length (max bytes kept per record).
    pub snaplen: u32,
    /// This-zone offset (historically unused; libpcap reads it, ignores it).
    pub thiszone: i32,
    /// Sigsfigs — timestamp accuracy (historically zero).
    pub sigfigs: u32,
    /// True when the file is byte-swapped relative to the reader's endianness.
    pub swapped: bool,
}

/// One packet record: the header fields plus the captured bytes.
///
/// `caplen` is the number of bytes actually in `data` (may be less than
/// `wirelen` when the capture was snapshot-truncated — libpcap hands the
/// truncated buffer over and the codec layer copes).
#[derive(Debug, Clone)]
pub struct PcapRecord {
    /// Timestamp seconds (u32 on disk; the corpus writer used u32 seconds).
    pub ts_sec: u32,
    /// Timestamp microseconds.
    pub ts_usec: u32,
    /// Captured length = data.len().
    pub caplen: u32,
    /// Original (on-wire) length — the ground `pkth->pktlen` twin.
    pub wirelen: u32,
    /// The captured packet bytes (link-layer frame inclusive).
    pub data: Vec<u8>,
}

/// A forward-only reader over classic pcap files.
pub struct PcapReader<R: Read> {
    r: R,
    hdr: PcapGlobalHeader,
    /// True once the first record header has been parsed (distinguishes a
    /// clean zero-record EOF from a truncated first record).
    started: bool,
    /// True when the previous `next_record` hit a clean EOF at a record
    /// boundary (normal end-of-file).
    eof: bool,
}

impl<R: Read> PcapReader<R> {
    /// Open and parse the global header. Rejects non-classic magic and
    /// unsupported versions BEFORE any record is read.
    pub fn new(mut r: R) -> Result<Self, PcapError> {
        let mut buf = [0u8; PCAP_GLOBAL_HDR_LEN];
        read_exact(&mut r, &mut buf)?;

        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let swapped: bool = match magic {
            PCAP_MAGIC_LE => false,
            PCAP_MAGIC_BE => true,
            _ => return Err(PcapError::NotClassicPcap),
        };

        // Field reads go through these closures; when the file is
        // byte-swapped (magic read LE equals the BE constant), every
        // multi-byte field is reversed.
        let u16_at = |off: usize| -> u16 {
            let v = u16::from_le_bytes([buf[off], buf[off + 1]]);
            if swapped { v.swap_bytes() } else { v }
        };
        let i32_at = |off: usize| -> i32 {
            let v = i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            if swapped { v.swap_bytes() } else { v }
        };
        let u32_at = |off: usize| -> u32 {
            let v = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            if swapped { v.swap_bytes() } else { v }
        };

        let version_major = u16_at(4);
        let version_minor = u16_at(6);
        // Classic versions: 2.0 (microseconds). 2.4 permits nanosecond
        // timestamps via the if_tsresol SHB option; this reader does NOT
        // parse SHB options (deviation), so a 2.4 file is read as
        // microsecond resolution — the libpcap default when tsresol is
        // absent, and what the deterministic corpus writer emitted.
        if version_major != 2 || (version_minor != 0 && version_minor != 4) {
            return Err(PcapError::BadVersion(version_major, version_minor));
        }

        let hdr = PcapGlobalHeader {
            linktype: u32_at(20),
            snaplen: u32_at(16),
            thiszone: i32_at(8),
            sigfigs: u32_at(12),
            swapped,
        };

        Ok(PcapReader {
            r,
            hdr,
            started: false,
            eof: false,
        })
    }

    /// The parsed global header (linktype etc. — the spine needs linktype
    /// for `Packet::new(data, linktype)`).
    pub fn global_header(&self) -> PcapGlobalHeader {
        self.hdr
    }

    /// Read the next record. `Ok(None)` = clean end-of-file at a record
    /// boundary; `Err` = malformed/truncated stream.
    pub fn next_record(&mut self) -> Result<Option<PcapRecord>, PcapError> {
        if self.eof {
            return Ok(None);
        }

        let mut hbuf = [0u8; PCAP_REC_HDR_LEN];
        let (consumed, herr) = read_exact_partial(&mut self.r, &mut hbuf);
        if let Some(e) = herr {
            // Zero bytes consumed = clean EOF at a record boundary (the
            // file ended exactly where the previous record ended) —
            // libpcap reports 0 packets, no error. ANY partial consumption
            // means the file ended INSIDE a record header — true
            // truncation, must be an error (the corpus manifest's
            // determinism guarantee depends on this distinction).
            if consumed == 0 {
                self.eof = true;
                return Ok(None);
            }
            let _ = e;
            return Err(PcapError::UnexpectedEof);
        }
        self.started = true;

        let u32f = |off: usize| -> u32 {
            let v = u32::from_le_bytes([hbuf[off], hbuf[off + 1], hbuf[off + 2], hbuf[off + 3]]);
            if self.hdr.swapped { v.swap_bytes() } else { v }
        };

        let ts_sec = u32f(0);
        let ts_usec = u32f(4);
        let caplen = u32f(8);
        let wirelen = u32f(12);

        // Sanity wall: a caplen beyond the global snaplen means the file is
        // corrupt (libpcap would also reject). Never allocate on attacker
        // data — caplen is bounded by snaplen AND by a hard ceiling.
        const MAX_CAPLEN: u32 = 256 * 1024; // 256 KiB hard ceiling
        if caplen > self.hdr.snaplen && self.hdr.snaplen != 0 {
            return Err(PcapError::UnexpectedEof);
        }
        if caplen > MAX_CAPLEN {
            return Err(PcapError::UnexpectedEof);
        }

        let mut data = vec![0u8; caplen as usize];
        // A short read here means the record header promised caplen bytes but
        // the file ended first — mid-record truncation, always an error.
        read_exact(&mut self.r, &mut data)?;

        Ok(Some(PcapRecord {
            ts_sec,
            ts_usec,
            caplen,
            wirelen,
            data,
        }))
    }
}

/// Exact-read helper: fills `buf` or reports UnexpectedEof/IO.
fn read_exact<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<(), PcapError> {
    let (consumed, err) = read_exact_partial(r, buf);
    if err.is_some() {
        return Err(PcapError::UnexpectedEof);
    }
    debug_assert_eq!(consumed, buf.len());
    Ok(())
}

/// Partial-aware exact read: returns (bytes_consumed, Option<error>).
/// `consumed == 0` with an EOF error means a clean boundary (nothing left);
/// `0 < consumed < buf.len()` means the stream ended mid-field.
fn read_exact_partial<R: Read>(r: &mut R, buf: &mut [u8]) -> (usize, Option<PcapError>) {
    let mut off = 0;
    while off < buf.len() {
        match r.read(&mut buf[off..]) {
            Ok(0) => return (off, Some(PcapError::UnexpectedEof)),
            Ok(n) => off += n,
            Err(e) => return (off, Some(PcapError::Io(e))),
        }
    }
    (off, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal classic pcap in memory: 1 Ethernet frame.
    fn make_pcap() -> Vec<u8> {
        let mut v = Vec::new();
        // global header: magic LE, ver 2.4, zone 0, sigfigs 0, snaplen 65535, DLT_EN10MB
        v.extend_from_slice(&PCAP_MAGIC_LE.to_le_bytes());
        v.extend_from_slice(&2u16.to_le_bytes());
        v.extend_from_slice(&4u16.to_le_bytes());
        v.extend_from_slice(&0i32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&65535u32.to_le_bytes());
        v.extend_from_slice(&1u32.to_le_bytes()); // linktype = Ethernet
        // one record: ts 1.5s, 14-byte dummy frame
        let frame = [0xffu8; 14];
        v.extend_from_slice(&1u32.to_le_bytes()); // ts_sec
        v.extend_from_slice(&500000u32.to_le_bytes()); // ts_usec
        v.extend_from_slice(&(frame.len() as u32).to_le_bytes()); // caplen
        v.extend_from_slice(&(frame.len() as u32).to_le_bytes()); // wirelen
        v.extend_from_slice(&frame);
        v
    }

    #[test]
    fn reads_classic_pcap() {
        let bytes = make_pcap();
        let mut r = PcapReader::new(&bytes[..]).unwrap();
        assert_eq!(r.global_header().linktype, 1);
        assert!(!r.global_header().swapped);
        let rec = r.next_record().unwrap().unwrap();
        assert_eq!(rec.ts_sec, 1);
        assert_eq!(rec.ts_usec, 500000);
        assert_eq!(rec.caplen, 14);
        assert_eq!(rec.data, vec![0xff; 14]);
        assert!(r.next_record().unwrap().is_none());
    }

    #[test]
    fn rejects_pcapng_magic() {
        let mut v = Vec::new();
        v.extend_from_slice(&0x0a0d_0d0au32.to_le_bytes()); // pcapng SHB magic
        v.extend_from_slice(&[0u8; 20]);
        match PcapReader::new(&v[..]) {
            Err(PcapError::NotClassicPcap) => {}
            other => panic!("expected NotClassicPcap, got {:?}", other.is_ok()),
        }
    }

    #[test]
    fn rejects_bad_version() {
        let mut v = Vec::new();
        v.extend_from_slice(&PCAP_MAGIC_LE.to_le_bytes());
        v.extend_from_slice(&3u16.to_le_bytes()); // major 3 — unsupported
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&[0u8; 16]);
        match PcapReader::new(&v[..]) {
            Err(PcapError::BadVersion(3, 0)) => {}
            other => panic!("expected BadVersion(3,0), got {:?}", other.is_ok()),
        }
    }

    #[test]
    fn truncated_record_is_error() {
        let bytes = make_pcap();
        let truncated = &bytes[..bytes.len() - 5]; // cut into the frame
        let mut r = PcapReader::new(&truncated[..]).unwrap();
        assert!(r.next_record().is_err());
    }

    #[test]
    fn empty_file_after_global_hdr_is_clean_eof() {
        let mut v = Vec::new();
        v.extend_from_slice(&PCAP_MAGIC_LE.to_le_bytes());
        v.extend_from_slice(&2u16.to_le_bytes());
        v.extend_from_slice(&4u16.to_le_bytes());
        v.extend_from_slice(&0i32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&65535u32.to_le_bytes());
        v.extend_from_slice(&1u32.to_le_bytes());
        let mut r = PcapReader::new(&v[..]).unwrap();
        assert!(r.next_record().unwrap().is_none());
    }
}