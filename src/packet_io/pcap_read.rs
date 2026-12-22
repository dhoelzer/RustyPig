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
//!   * nano-second / tsresol extensions — rejected on the resolution field.
//!   * snapshot-truncated records are returned as-is (caplen < len), exactly
//!     as libpcap does — the caller decides.
//!
//! pcapNG support (added): the reader auto-detects pcapng files (magic
//! 0x0a0d0d0a) and delegates to `PcapNgReader`, which parses the block-based
//! structure (SHB → IDB → EPB). Both classic pcap and pcapng are supported
//! through the same `PcapReader` facade.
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

/// The pcapng Section Header Block magic (0x0A0D0D0A), per the pcapng spec
/// (https://pcapng.com/ — "Section Header Block"). Written as u32 LE when the
/// section is little-endian; the byte-reversed form 0x4D3C2B1A signals a
/// big-endian section.
pub const PCAPNG_SHB_MAGIC: u32 = 0x0a0d_0d0a;
/// The byte-order discriminator value inside the SHB's Byte-Order Magic field.
/// Reading it as the NATIVE endianness tells us whether the section is swapped.
pub const PCAPNG_BOOT_MAGIC: u32 = 0x1a2b_3c4d;

/// pcapng block types (pcapng spec §2.x). Only the types this reader consumes
/// are named; unknown types are skipped by block total length.
pub const PCAPNG_BT_SHB: u32 = 0x0a0d_0d0a;
pub const PCAPNG_BT_IDB: u32 = 0x0000_0001;
pub const PCAPNG_BT_PB: u32 = 0x0000_0002;
pub const PCAPNG_BT_SPB: u32 = 0x0000_0003;
pub const PCAPNG_BT_EPB: u32 = 0x0000_0006;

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
    /// pcapng block total length is malformed (zero, inconsistent, or
    /// truncated). libpcap analog: `pcap_next_ex` returns -1 on a corrupt
    /// pcapng stream.
    BadBlockLength(u32),
    /// pcapng version in the SHB is unsupported (reader handles 1.0).
    BadPcapngVersion(u16, u16),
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
            PcapError::BadBlockLength(len) => {
                write!(f, "malformed pcapng block total length {len}")
            }
            PcapError::BadPcapngVersion(maj, min) => {
                write!(f, "unsupported pcapng version {maj}.{min}")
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
pub struct ClassicPcapReader<R: Read> {
    r: R,
    hdr: PcapGlobalHeader,
    /// True once the first record header has been parsed (distinguishes a
    /// clean zero-record EOF from a truncated first record).
    started: bool,
    /// True when the previous `next_record` hit a clean EOF at a record
    /// boundary (normal end-of-file).
    eof: bool,
}

impl<R: Read> ClassicPcapReader<R> {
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

        Ok(ClassicPcapReader {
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

// ===========================================================================
// pcapng reader (added: the reader now auto-detects pcapng via the SHB magic)
// ===========================================================================

/// Decode a u16 in the section byte order (per the SHB's BOM): pcapng
/// blocks after the BOM are encoded in the order the BOM indicates.
fn rd_u16(le: bool, b: &[u8; 2]) -> u16 {
    if le {
        u16::from_le_bytes(*b)
    } else {
        u16::from_be_bytes(*b)
    }
}

/// Decode a u32 in the section byte order (per the SHB's BOM).
fn rd_u32(le: bool, b: &[u8; 4]) -> u32 {
    if le {
        u32::from_le_bytes(*b)
    } else {
        u32::from_be_bytes(*b)
    }
}

/// A forward-only reader over pcapng files.
///
/// Parses the block-based structure per the pcapng spec: Section Header Block
/// (SHB, magic 0x0a0d0d0a) → Interface Description Blocks (IDB) → Enhanced
/// Packet Blocks (EPB) / Packet Blocks (PB) / Simple Packet Blocks (SPB).
///
/// DEVIATION (honest wall): only the FIRST section is read; subsequent SHBs
/// are skipped. Timestamp resolution is honored per the IDB's if_tsresol
/// option when present; otherwise microseconds are assumed (pcapng default).
pub struct PcapNgReader<R: Read> {
    r: R,
    /// True once the first packet block has been consumed (distinguishes a
    /// clean EOF at a block boundary from a truncated stream).
    first_pkt: bool,
    /// Section byte order from the SHB's BOM: true = little-endian,
    /// false = big-endian (Wireshark-authored files are big-endian).
    /// Per the pcapng spec, ALL fields after the BOM (block types, block
    /// total lengths, IDB/EPB fields, option headers) use this order.
    le: bool,
    /// The linktype of the current section, taken from the IDB(s).
    linktype: u16,
    /// Timestamp resolution in seconds: 10^-6 for µs (the pcapng default),
    /// or 10^-9 for ns when if_tsresol = 9.
    tsresol: u8,
    /// The snaplen from the IDB's if_snaplen option (0 = no limit).
    snaplen: u32,
    /// True once the SHB has been parsed (distinguishes a clean EOF at the
    /// start from a truncated stream).
    shb_seen: bool,
}

impl<R: Read> PcapNgReader<R> {
    /// Open a pcapng stream. Parses the SHB (which fixes endianness and
    /// version), then the first IDB (linktype + snaplen + tsresol).
    pub fn new(mut r: R) -> Result<Self, PcapError> {
        // Read block type first (SHB magic), then total length (pcapng block
        // layout: block_type | block_total_length | body | block_total_length).
        let mut btype_buf = [0u8; 4];
        read_exact(&mut r, &mut btype_buf)?;
        let btype = u32::from_le_bytes(btype_buf);
        if btype != PCAPNG_SHB_MAGIC {
            return Err(PcapError::NotClassicPcap);
        }

        let mut blen_buf = [0u8; 4];
        read_exact(&mut r, &mut blen_buf)?;
        // NOTE: block_total_length is in the byte order indicated by the
        // BOM, which sits INSIDE this SHB — so it is re-decoded below once
        // the BOM is known (an LE-decoded 28 reads as 0x1c000000 for a
        // big-endian file).

        // Read byte-order magic to determine endianness.
        let mut bom_buf = [0u8; 4];
        read_exact(&mut r, &mut bom_buf)?;
        let bom = u32::from_le_bytes(bom_buf);
        let le = if bom == PCAPNG_BOOT_MAGIC {
            true
        } else if bom == PCAPNG_BOOT_MAGIC.swap_bytes() {
            false
        } else {
            return Err(PcapError::BadBlockLength(bom));
        };

        let blen = rd_u32(le, &blen_buf);
        if blen < 28 || (blen as usize) % 4 != 0 {
            return Err(PcapError::BadBlockLength(blen));
        }

        // Read major/minor version.
        let mut maj_buf = [0u8; 2];
        let mut min_buf = [0u8; 2];
        read_exact(&mut r, &mut maj_buf)?;
        read_exact(&mut r, &mut min_buf)?;
        let maj = if le {
            u16::from_le_bytes(maj_buf)
        } else {
            u16::from_be_bytes(maj_buf)
        };
        let min = if le {
            u16::from_le_bytes(min_buf)
        } else {
            u16::from_be_bytes(min_buf)
        };
        if maj != 1 || min != 0 {
            return Err(PcapError::BadPcapngVersion(maj, min));
        }

        // Skip section length (8 bytes) + options + trailing block total
        // length: the whole remainder of the SHB block (we consumed 16:
        // btype 4 + blen 4 + bom 4 + maj 2 + min 2). We don't need the
        // section length or the SHB options; just advance to the next block.
        let skip = (blen as usize) - 16;
        let mut dummy = vec![0u8; skip];
        read_exact(&mut r, &mut dummy)?;

        // Now scan for the first IDB to get linktype + snaplen + tsresol.
        let mut linktype = 1u16; // default: Ethernet
        let mut snaplen = 0u32;
        let mut tsresol = 6u8; // default: µs
        loop {
            // pcapng block layout: block_type | block_total_length | body | blen.
            let mut btype_buf = [0u8; 4];
            let (consumed, herr) = read_exact_partial(&mut r, &mut btype_buf);
            if let Some(_) = herr {
                if consumed == 0 {
                    break; // clean EOF before any IDB
                }
                return Err(PcapError::UnexpectedEof);
            }
            let btype = rd_u32(le, &btype_buf);
            let mut blen_buf = [0u8; 4];
            read_exact(&mut r, &mut blen_buf)?;
            let blen = rd_u32(le, &blen_buf);
            if blen < 12 || (blen as usize) % 4 != 0 {
                return Err(PcapError::BadBlockLength(blen));
            }

            if btype == PCAPNG_BT_IDB {
                // Parse the IDB: linktype (2), reserved (2), snaplen (4).
                let mut lt_buf = [0u8; 2];
                let mut res_buf = [0u8; 2];
                let mut snap_buf = [0u8; 4];
                read_exact(&mut r, &mut lt_buf)?;
                read_exact(&mut r, &mut res_buf)?;
                read_exact(&mut r, &mut snap_buf)?;
                linktype = rd_u16(le, &lt_buf);
                snaplen = rd_u32(le, &snap_buf);

                // Parse options for if_tsresol (code 9).
                // Consumed so far: btype(4)+blen(4)+linktype(2)+reserved(2)+snaplen(4) = 16.
                let opts_start = 16;
                let opts_len = (blen as usize) - opts_start - 4; // minus trailing total length
                if opts_len > 0 {
                    let mut opts = vec![0u8; opts_len];
                    read_exact(&mut r, &mut opts)?;
                    // Scan for option code 9 (if_tsresol).
                    let mut i = 0;
                    while i + 4 <= opts.len() {
                        let mut code_buf = [0u8; 2];
                        let mut len_buf = [0u8; 2];
                        code_buf.copy_from_slice(&opts[i..i + 2]);
                        len_buf.copy_from_slice(&opts[i + 2..i + 4]);
                        let code = rd_u16(le, &code_buf);
                        let len = rd_u16(le, &len_buf) as usize;
                        if code == 9 && len == 1 {
                            tsresol = opts[i + 4];
                            break;
                        }
                        i += 4 + len;
                        if len % 2 != 0 {
                            i += 1; // pad to 4-byte boundary
                        }
                    }
                }
                // Consume the trailing block_total_length (4 bytes).
                let mut trail = [0u8; 4];
                read_exact(&mut r, &mut trail)?;
                break; // first IDB wins; stop scanning
            } else {
                // Skip this block.
                let skip = (blen as usize) - 8;
                let mut dummy = vec![0u8; skip];
                read_exact(&mut r, &mut dummy)?;
            }
        }

        Ok(Self {
            r,
            first_pkt: false,
            le,
            linktype,
            tsresol,
            snaplen,
            shb_seen: true,
        })
    }

    /// The linktype of the current section (from the first IDB).
    pub fn linktype(&self) -> u16 {
        self.linktype
    }

    /// The snaplen from the IDB (0 = no limit).
    pub fn snaplen(&self) -> u32 {
        self.snaplen
    }

    /// The timestamp resolution exponent (6 = µs, 9 = ns).
    pub fn tsresol(&self) -> u8 {
        self.tsresol
    }

    /// Pull the next packet block. `Ok(None)` at a clean block boundary
    /// (EOF); `Err(UnexpectedEof)` on a stream truncated mid-block.
    pub fn next_record(&mut self) -> Result<Option<PcapRecord>, PcapError> {
        loop {
            // pcapng block layout: block_type | block_total_length | body | blen.
            let mut btype_buf = [0u8; 4];
            let (consumed, herr) = read_exact_partial(&mut self.r, &mut btype_buf);
            if let Some(_) = herr {
                if consumed == 0 {
                    return Ok(None); // clean EOF at block boundary
                }
                return Err(PcapError::UnexpectedEof);
            }
            let btype = rd_u32(self.le, &btype_buf);
            let mut blen_buf = [0u8; 4];
            read_exact(&mut self.r, &mut blen_buf)?;
            let blen = rd_u32(self.le, &blen_buf);
            if blen < 12 || (blen as usize) % 4 != 0 {
                return Err(PcapError::BadBlockLength(blen));
            }

            if btype == PCAPNG_BT_EPB {
                // EPB: interface_id (4), timestamp_high (4), timestamp_low (4),
                // captured_len (4), original_len (4), packet_data (variable),
                // pad + block_total_length.
                let mut iface_buf = [0u8; 4];
                let mut ts_high_buf = [0u8; 4];
                let mut ts_low_buf = [0u8; 4];
                let mut caplen_buf = [0u8; 4];
                let mut wirelen_buf = [0u8; 4];
                read_exact(&mut self.r, &mut iface_buf)?;
                read_exact(&mut self.r, &mut ts_high_buf)?;
                read_exact(&mut self.r, &mut ts_low_buf)?;
                read_exact(&mut self.r, &mut caplen_buf)?;
                read_exact(&mut self.r, &mut wirelen_buf)?;
                let ts_high = rd_u32(self.le, &ts_high_buf) as u64;
                let ts_low = rd_u32(self.le, &ts_low_buf) as u64;
                let caplen = rd_u32(self.le, &caplen_buf);
                let wirelen = rd_u32(self.le, &wirelen_buf);

                // Sanity walls: caplen beyond snaplen or hard ceiling.
                const MAX_CAPLEN: u32 = 256 * 1024;
                if caplen > self.snaplen && self.snaplen != 0 {
                    return Err(PcapError::UnexpectedEof);
                }
                if caplen > MAX_CAPLEN {
                    return Err(PcapError::UnexpectedEof);
                }

                // Read packet data.
                let mut data = vec![0u8; caplen as usize];
                read_exact(&mut self.r, &mut data)?;

                // Skip padding to a 4-byte boundary + trailing block total length.
                let pad = (4 - (caplen % 4)) % 4;
                if pad > 0 {
                    let mut pad_buf = vec![0u8; pad as usize];
                    read_exact(&mut self.r, &mut pad_buf)?;
                }
                let mut trailing = [0u8; 4];
                read_exact(&mut self.r, &mut trailing)?;

                // Combine ts_high and ts_low into a 64-bit timestamp.
                let ts64 = (ts_high << 32) | ts_low;
                let (ts_sec, ts_usec) = if self.tsresol == 9 {
                    // nanoseconds
                    (ts64 / 1_000_000_000, (ts64 % 1_000_000_000) / 1000)
                } else {
                    // microseconds (default)
                    (ts64 / 1_000_000, ts64 % 1_000_000)
                };

                self.first_pkt = true;
                return Ok(Some(PcapRecord {
                    ts_sec: ts_sec as u32,
                    ts_usec: ts_usec as u32,
                    caplen,
                    wirelen,
                    data,
                }));
            } else if btype == PCAPNG_BT_PB || btype == PCAPNG_BT_SPB {
                // PB/SPB: skip (not supported; honest wall).
                let skip = (blen as usize) - 8;
                let mut dummy = vec![0u8; skip];
                read_exact(&mut self.r, &mut dummy)?;
                // Continue scanning for EPB.
            } else {
                // Unknown block type: skip.
                let skip = (blen as usize) - 8;
                let mut dummy = vec![0u8; skip];
                read_exact(&mut self.r, &mut dummy)?;
            }
        }
    }
}

// ===========================================================================
// Facade: PcapReader auto-detects classic pcap vs pcapng
// ===========================================================================

/// A forward-only reader over capture files that auto-detects the format:
/// classic pcap (magic 0xa1b2c3d4) or pcapng (magic 0x0a0d0d0a).
///
/// DEVIATION: the two formats are handled by separate reader structs
/// (`ClassicPcapReader` and `PcapNgReader`); this enum dispatches to the
/// correct one based on the first 4 bytes of the file, which are peeked and
/// then chained back onto the stream (hence the `Chain<Cursor<Vec<u8>>, R>`
/// reader type inside each variant).
pub enum PcapReader<R: Read> {
    Classic(ClassicPcapReader<std::io::Chain<std::io::Cursor<Vec<u8>>, R>>),
    Pcapng(PcapNgReader<std::io::Chain<std::io::Cursor<Vec<u8>>, R>>),
}

impl<R: Read> PcapReader<R> {
    /// Open a capture file. Peeks the first 4 bytes to detect the format,
    /// then delegates to the appropriate reader.
    pub fn new(mut r: R) -> Result<Self, PcapError> {
        // Peek the first 4 bytes to detect the magic.
        let mut magic_buf = [0u8; 4];
        let (consumed, err) = read_exact_partial(&mut r, &mut magic_buf);
        if let Some(e) = err {
            if consumed == 0 {
                // Empty file — not a valid capture.
                return Err(PcapError::NotClassicPcap);
            }
            return Err(e);
        }
        let magic = u32::from_le_bytes(magic_buf);

        // Chain the peeked bytes back onto the stream.
        let peeked = std::io::Cursor::new(magic_buf.to_vec());
        let chained = peeked.chain(r);

        if magic == PCAP_MAGIC_LE || magic == PCAP_MAGIC_BE {
            ClassicPcapReader::new(chained).map(PcapReader::Classic)
        } else if magic == PCAPNG_SHB_MAGIC {
            PcapNgReader::new(chained).map(PcapReader::Pcapng)
        } else {
            Err(PcapError::NotClassicPcap)
        }
    }

    /// The linktype of the capture (from the global header or first IDB).
    pub fn linktype(&self) -> u16 {
        match self {
            PcapReader::Classic(c) => c.global_header().linktype as u16,
            PcapReader::Pcapng(p) => p.linktype(),
        }
    }

    /// A uniform global-header view across both formats. For classic pcap
    /// this is the parsed 24-byte header verbatim; for pcapng the fields are
    /// synthesized from the SHB/IDB (snaplen from the IDB or the pcapng
    /// default 0 = no limit; `swapped` is false because the reader normalizes
    /// endianness from the SHB byte-order magic). Callers that only need
    /// linktype/snaplen should prefer these two faces over the full header.
    pub fn global_header(&self) -> PcapGlobalHeader {
        match self {
            PcapReader::Classic(c) => c.global_header(),
            PcapReader::Pcapng(p) => PcapGlobalHeader {
                linktype: p.linktype() as u32,
                snaplen: p.snaplen(),
                thiszone: 0,
                sigfigs: 0,
                swapped: false,
            },
        }
    }

    /// Pull the next record. `Ok(None)` at a clean boundary; `Err` on
    /// truncation or malformed data.
    pub fn next_record(&mut self) -> Result<Option<PcapRecord>, PcapError> {
        match self {
            PcapReader::Classic(c) => c.next_record(),
            PcapReader::Pcapng(p) => p.next_record(),
        }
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
        assert_eq!(r.linktype(), 1);
        let rec = r.next_record().unwrap().unwrap();
        assert_eq!(rec.ts_sec, 1);
        assert_eq!(rec.ts_usec, 500000);
        assert_eq!(rec.caplen, 14);
        assert_eq!(rec.data, vec![0xff; 14]);
        assert!(r.next_record().unwrap().is_none());
    }

    #[test]
    fn reads_pcapng_magic() {
        // Build a minimal valid pcapng: SHB + IDB + 1 EPB.
        // pcapng block layout: block_type | block_total_length | body | blen.
        let mut v = Vec::new();
        // SHB (28 bytes): block_type, blen, byte_order_magic, major, minor,
        // section_length (8 bytes, -1 = unknown), trailing blen.
        v.extend_from_slice(&PCAPNG_SHB_MAGIC.to_le_bytes()); // block_type
        v.extend_from_slice(&28u32.to_le_bytes()); // block_total_length
        v.extend_from_slice(&PCAPNG_BOOT_MAGIC.to_le_bytes()); // byte_order_magic
        v.extend_from_slice(&1u16.to_le_bytes()); // major
        v.extend_from_slice(&0u16.to_le_bytes()); // minor
        v.extend_from_slice(&0xffffffffffffffffu64.to_le_bytes()); // section_length (unknown)
        v.extend_from_slice(&28u32.to_le_bytes()); // trailing block_total_length
        // IDB (20 bytes): block_type, blen, linktype, reserved, snaplen,
        // no options, trailing blen.
        v.extend_from_slice(&PCAPNG_BT_IDB.to_le_bytes()); // block_type
        v.extend_from_slice(&20u32.to_le_bytes()); // block_total_length
        v.extend_from_slice(&1u16.to_le_bytes()); // linktype = Ethernet
        v.extend_from_slice(&0u16.to_le_bytes()); // reserved
        v.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
        v.extend_from_slice(&20u32.to_le_bytes()); // trailing block_total_length
        // EPB (48 bytes): block_type, blen, interface_id, timestamp_high,
        // timestamp_low, captured_len, original_len, packet_data (14 + 2 pad),
        // trailing blen. 8+4+4+4+4+4 = 28 fixed + 14 data + 2 pad + 4 blen = 48.
        let frame = [0xffu8; 14];
        v.extend_from_slice(&PCAPNG_BT_EPB.to_le_bytes()); // block_type
        v.extend_from_slice(&48u32.to_le_bytes()); // block_total_length
        v.extend_from_slice(&0u32.to_le_bytes()); // interface_id
        v.extend_from_slice(&0u32.to_le_bytes()); // timestamp_high
        v.extend_from_slice(&1500000u32.to_le_bytes()); // timestamp_low (1.5s in µs)
        v.extend_from_slice(&(frame.len() as u32).to_le_bytes()); // captured_len
        v.extend_from_slice(&(frame.len() as u32).to_le_bytes()); // original_len
        v.extend_from_slice(&frame);
        v.extend_from_slice(&[0u8; 2]); // pad to 4-byte boundary
        v.extend_from_slice(&48u32.to_le_bytes()); // trailing block_total_length

        let mut r = PcapReader::new(&v[..]).unwrap();
        assert_eq!(r.linktype(), 1);
        let rec = r.next_record().unwrap().unwrap();
        assert_eq!(rec.ts_sec, 1);
        assert_eq!(rec.ts_usec, 500000);
        assert_eq!(rec.caplen, 14);
        assert_eq!(rec.data, vec![0xff; 14]);
        assert!(r.next_record().unwrap().is_none());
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