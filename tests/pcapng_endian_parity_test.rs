//! pcapng endianness parity twin — the SHB byte-order fix.
//!
//! Bug: PcapNgReader detected the SHB's BOM into a local `le` but never
//! stored it; every subsequent block field was hardcoded little-endian, so
//! big-endian (Wireshark-authored) pcapng files decoded garbage
//! ('malformed pcapng block total length', 'unsupported pcapng version 256.0').
//!
//! Ground: the pcapng spec (block_type/block_total_length and all block
//! fields after the BOM follow the byte order indicated by the BOM).
//!
//! Fixtures are built IN-TEST as byte arrays (no external files) so the
//! byte order of every field is explicit and byte-exact against the port's
//! parse code in PcapNgReader::new / next_record.

use snort3::packet_io::pcap_read::{PcapNgReader, PcapReader, PCAPNG_BOOT_MAGIC};

/// Encode u32 in the given byte order.
fn u32b(le: bool, v: u32) -> [u8; 4] {
    if le {
        v.to_le_bytes()
    } else {
        v.to_be_bytes()
    }
}

/// Encode u16 in the given byte order.
fn u16b(le: bool, v: u16) -> [u8; 2] {
    if le {
        v.to_le_bytes()
    } else {
        v.to_be_bytes()
    }
}

const SHB_MAGIC: u32 = 0x0a0d_0d0a;
const BT_IDB: u32 = 0x0000_0001;
const BT_EPB: u32 = 0x0000_0006;

/// Build a full SHB + IDB + one EPB pcapng section in the given byte order.
///
/// IDB layout per the port's parse: btype(4) + blen(4) + linktype(2) +
/// reserved(2) + snaplen(4) + options(0) + trailing blen(4) = 20 bytes,
/// so the IDB's block_total_length field = 20.
///
/// EPB layout: btype(4) + blen(4) + iface(4) + ts_high(4) + ts_low(4) +
/// caplen(4) + wirelen(4) + data(caplen) + pad + trailing blen(4).
fn fixture(le: bool) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();

    // --- SHB (28 bytes) ---
    v.extend_from_slice(&SHB_MAGIC.to_le_bytes()); // byte-order-agnostic pattern
    v.extend_from_slice(&u32b(le, 28)); // block_total_length
    v.extend_from_slice(&u32b(le, PCAPNG_BOOT_MAGIC)); // byte-order magic
    v.extend_from_slice(&u16b(le, 1)); // major version
    v.extend_from_slice(&u16b(le, 0)); // minor version
    v.extend_from_slice(&u32b(le, 0xffff_ffff)); // section length = -1 (unknown)
    v.extend_from_slice(&u32b(le, 0xffff_ffff)); //   (second word)
    v.extend_from_slice(&u32b(le, 28)); // trailing block_total_length

    // --- IDB (20 bytes, linktype=Ethernet(1), snaplen=65535, no options) ---
    v.extend_from_slice(&u32b(le, BT_IDB));
    v.extend_from_slice(&u32b(le, 20)); // block_total_length
    v.extend_from_slice(&u16b(le, 1)); // linktype
    v.extend_from_slice(&u16b(le, 0)); // reserved
    v.extend_from_slice(&u32b(le, 65535)); // snaplen
    v.extend_from_slice(&u32b(le, 20)); // trailing block_total_length

    // --- EPB (40 bytes): 8 data bytes, pad 0, blen = 8 + 20 + 8 + 4 = 40 ---
    let data: [u8; 8] = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];
    let ts64: u64 = 1_700_000_123_456_789; // µs resolution (no if_tsresol option)
    v.extend_from_slice(&u32b(le, BT_EPB));
    v.extend_from_slice(&u32b(le, 40)); // block_total_length
    v.extend_from_slice(&u32b(le, 0)); // interface_id
    v.extend_from_slice(&u32b(le, (ts64 >> 32) as u32)); // timestamp_high
    v.extend_from_slice(&u32b(le, (ts64 & 0xffff_ffff) as u32)); // timestamp_low
    v.extend_from_slice(&u32b(le, data.len() as u32)); // captured_len
    v.extend_from_slice(&u32b(le, 1500)); // original_len (wire length)
    v.extend_from_slice(&data);
    // 8 bytes of data: caplen % 4 == 0, no padding needed.
    v.extend_from_slice(&u32b(le, 40)); // trailing block_total_length

    v
}

#[test]
fn little_endian_section_reads_one_packet() {
    let bytes = fixture(true);
    let mut r = PcapNgReader::new(bytes.as_slice()).unwrap();
    assert_eq!(r.linktype(), 1);
    assert_eq!(r.snaplen(), 65535);
    let rec = r.next_record().unwrap().expect("one packet expected");
    assert_eq!(rec.caplen, 8);
    assert_eq!(rec.wirelen, 1500);
    assert_eq!(
        rec.data,
        vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04]
    );
    assert_eq!(rec.ts_sec, 1_700_000_123);
    assert_eq!(rec.ts_usec, 456_789);
    assert!(r.next_record().unwrap().is_none());
}

#[test]
fn big_endian_section_reads_identical_packet() {
    let bytes = fixture(false);
    let mut r = PcapNgReader::new(bytes.as_slice()).unwrap();
    assert_eq!(r.linktype(), 1);
    assert_eq!(r.snaplen(), 65535);
    let rec = r.next_record().unwrap().expect("one packet expected");
    assert_eq!(rec.caplen, 8);
    assert_eq!(rec.wirelen, 1500);
    assert_eq!(
        rec.data,
        vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04]
    );
    assert_eq!(rec.ts_sec, 1_700_000_123);
    assert_eq!(rec.ts_usec, 456_789);
    assert!(r.next_record().unwrap().is_none());
}

#[test]
fn endian_parity_identical_records() {
    let le_bytes = fixture(true);
    let be_bytes = fixture(false);
    let mut a = PcapNgReader::new(le_bytes.as_slice()).unwrap();
    let mut b = PcapNgReader::new(be_bytes.as_slice()).unwrap();
    let ra = a.next_record().unwrap().unwrap();
    let rb = b.next_record().unwrap().unwrap();
    assert_eq!(ra.ts_sec, rb.ts_sec);
    assert_eq!(ra.ts_usec, rb.ts_usec);
    assert_eq!(ra.caplen, rb.caplen);
    assert_eq!(ra.wirelen, rb.wirelen);
    assert_eq!(ra.data, rb.data);
}

#[test]
fn big_endian_block_total_length_decodes() {
    // The 28-byte big-endian SHB must not raise BadBlockLength, and the
    // IDB's big-endian block_total_length (20) must not raise BadBlockLength
    // (pre-fix it decoded as 0x00000014 LE-correct by luck, but the EPB and
    // subsequent headers were garbage: 294914 = 0x48002 style errors).
    let bytes = fixture(false);
    let r = PcapNgReader::new(bytes.as_slice());
    assert!(
        r.is_ok(),
        "big-endian SHB must parse: {:?}",
        r.err().map(|e| e.to_string())
    );
}

#[test]
fn classic_pcap_magic_is_not_classic_pcap_via_pcapng_reader() {
    // Classic pcap global header (btype 0xa1b2c3d4) fed directly to the
    // pcapng reader must be rejected as NotClassicPcap, and the facade must
    // still route it to the classic reader.
    let mut classic: Vec<u8> = Vec::new();
    classic.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes()); // magic
    classic.extend_from_slice(&2u16.to_le_bytes()); // major
    classic.extend_from_slice(&4u16.to_le_bytes()); // minor
    classic.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    classic.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    classic.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    classic.extend_from_slice(&1u32.to_le_bytes()); // linktype: Ethernet

    match PcapNgReader::new(classic.as_slice()) {
        Err(snort3::packet_io::pcap_read::PcapError::NotClassicPcap) => {}
        other => panic!("expected NotClassicPcap, got {:?}", other.map(|_| "ok")),
    }

    // Facade: classic magic routes to the Classic variant (no regression).
    match PcapReader::new(classic.as_slice()) {
        Ok(PcapReader::Classic(_)) => {}
        other => panic!("facade should route classic pcap to Classic, got {:?}", other.is_ok()),
    }
}