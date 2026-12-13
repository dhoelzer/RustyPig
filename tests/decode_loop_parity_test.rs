//! decode_loop twin — validates PacketManager::decode over the real corpus.
//!
//! Reads all 5 corpus pcap files (tools/capture_host/corpus/pcaps/), runs each
//! packet through PacketManager::decode, and verifies:
//!   * every packet decodes at least one layer (num_layers >= 1)
//!   * the total decoded-packet count matches the manifest (37 across 5 files)
//!   * the decode loop does not panic (the corpus is all Ethernet/IPv4/TCP/UDP/ICMP)
//!
//! GROUND: PacketManager::decode (packet_manager.cc :226-:420) walks the codec
//! dispatch ladder (CodecManager::get_codec) pushing one layer per encapsulation.
//! This twin is the DECODE-side mirror of pcap_read_parity_test.rs (the READ side).

use std::fs::File;
use std::io::BufReader;

use snort3::packet_io::pcap_read::PcapReader;
use snort3::protocols::packet_manager::PacketManager;

/// Path to the corpus pcap directory, relative to CARGO_MANIFEST_DIR.
fn corpus_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tools/capture_host/corpus/pcaps")
}

/// The 5 corpus cases and their manifest record counts.
const CORPUS: &[(&str, usize)] = &[
    ("tcp_syn_scan.pcap", 30),
    ("icmp_echo_control.pcap", 1),
    ("http_traversal_uri.pcap", 1),
    ("udp_netbios.pcap", 1),
    ("benign_http_session.pcap", 4),
];

/// Decode one corpus file; returns (records_read, packets_with_layers).
fn decode_file(name: &str) -> (usize, usize) {
    let path = corpus_dir().join(name);
    let file = File::open(&path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    let mut reader =
        PcapReader::new(BufReader::new(file)).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));

    let linktype = reader.global_header().linktype;
    let mut pm = PacketManager::new();

    let mut records = 0;
    let mut with_layers = 0;

    loop {
        match reader.next_record() {
            Ok(Some(rec)) => {
                let mut pkt = pm.alloc(rec.data, linktype as u16);
                pm.decode(&mut pkt, false);
                records += 1;
                if pkt.num_layers >= 1 {
                    with_layers += 1;
                }
            }
            Ok(None) => break,
            Err(e) => panic!("read {}: {e}", path.display()),
        }
    }

    (records, with_layers)
}

/// Every corpus file decodes every packet into at least one layer, and the
/// total record count matches the manifest.
#[test]
fn corpus_decodes_to_layers() {
    let mut total_records = 0;
    let mut total_with_layers = 0;

    for (name, expected) in CORPUS {
        let (records, with_layers) = decode_file(name);
        assert_eq!(
            records, *expected,
            "{name}: record count {} != manifest {expected}",
            records
        );
        assert_eq!(
            with_layers, *expected,
            "{name}: only {with_layers} of {records} packets decoded to a layer"
        );
        total_records += records;
        total_with_layers += with_layers;
    }

    assert_eq!(total_records, 37, "corpus total != 37");
    assert_eq!(total_with_layers, 37, "corpus packets without layers != 0");
}

/// The single-file leg (icmp_echo_control, 1 ICMP packet) decodes to >= 1 layer.
#[test]
fn single_icmp_packet_decodes() {
    let (records, with_layers) = decode_file("icmp_echo_control.pcap");
    assert_eq!(records, 1);
    assert_eq!(with_layers, 1, "ICMP echo packet decoded to 0 layers");
}

/// The syn-scan file (30 TCP packets) decodes every packet to >= 1 layer.
#[test]
fn syn_scan_all_decoded() {
    let (records, with_layers) = decode_file("tcp_syn_scan.pcap");
    assert_eq!(records, 30);
    assert_eq!(with_layers, 30, "syn-scan packets decoded to 0 layers");
}
