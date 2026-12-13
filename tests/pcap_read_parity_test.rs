//! pcap_read twin — validates the classic pcap reader against the real corpus.
//!
//! Reads all 5 corpus pcap files (tools/capture_host/corpus/pcaps/) and
//! verifies:
//!   * global header parses (linktype 1 = Ethernet for all 5)
//!   * record count matches the manifest (37 total across 5 files)
//!   * no record is truncated (caplen <= snaplen, data.len() == caplen)
//!   * the syn-scan file has exactly 30 records (the sweep)
//!
//! GROUND: libpcap's pcap_open_offline/pcap_next_ex loop (libdaq
//! daq_pcap.c:661-681). This twin is the READ-side mirror — the corpus
//! files are the deterministic scapy output (manifest.json: "fixed scapy
//! clock + fixed packet bytes; re-run => byte-identical pcaps").

use snort3::packet_io::pcap_read::PcapReader;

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

#[test]
fn reads_all_corpus_files() {
    let dir = corpus_dir();
    assert!(dir.is_dir(), "corpus dir missing: {}", dir.display());

    let mut total = 0usize;
    for (name, expected_count) in CORPUS {
        let path = dir.join(name);
        let file = std::fs::File::open(&path)
            .unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
        let mut reader = PcapReader::new(std::io::BufReader::new(file))
            .unwrap_or_else(|e| panic!("parse {}: {e}", name));

        // Global header: all corpus files are Ethernet (linktype 1).
        let gh = reader.global_header();
        assert_eq!(gh.linktype, 1, "{name}: expected linktype 1");
        assert!(!gh.swapped, "{name}: expected LE");
        assert!(gh.snaplen >= 65535, "{name}: snaplen too small");

        // Read every record; count them.
        let mut count = 0usize;
        loop {
            match reader.next_record() {
                Ok(Some(rec)) => {
                    count += 1;
                    assert_eq!(
                        rec.data.len() as u32, rec.caplen,
                        "{name} rec {count}: caplen mismatch"
                    );
                    assert!(
                        rec.caplen <= gh.snaplen,
                        "{name} rec {count}: caplen > snaplen"
                    );
                }
                Ok(None) => break,
                Err(e) => panic!("{name}: read error: {e}"),
            }
        }

        assert_eq!(
            count, *expected_count,
            "{name}: expected {expected_count} records, got {count}"
        );
        total += count;
    }

    // Manifest total: 37 packets across 5 cases.
    assert_eq!(total, 37, "corpus total: expected 37, got {total}");
}

#[test]
fn syn_scan_has_30_sweep_packets() {
    // The tcp_syn_scan case is the 30-packet port sweep (10.1.2.3 -> 10.9.8.7
    // ports 20-49, 1/sec apart). Verify the record count AND that the first
    // record is a SYN (TCP flags bit 0x02 set in the flags field at offset
    // 47 in a 14-byte Ethernet + 20-byte IP header).
    let path = corpus_dir().join("tcp_syn_scan.pcap");
    let file = std::fs::File::open(&path).unwrap();
    let mut reader = PcapReader::new(std::io::BufReader::new(file)).unwrap();

    let mut count = 0;
    let mut syn_count = 0;
    while let Ok(Some(rec)) = reader.next_record() {
        count += 1;
        // Ethernet(14) + IPv4(20) = 34 bytes to the TCP header.
        // TCP flags byte is at TCP offset 13 => frame offset 34 + 13 = 47.
        if rec.data.len() > 47 {
            let flags = rec.data[47];
            if flags & 0x02 != 0 {
                syn_count += 1;
            }
        }
    }

    assert_eq!(count, 30, "syn_scan: expected 30 packets");
    // All 30 should be SYNs (the sweep sends only SYNs, no responses).
    assert_eq!(syn_count, 30, "syn_scan: expected 30 SYNs, got {syn_count}");
}

#[test]
fn icmp_control_is_single_echo_request() {
    // The icmp_echo_control case is a negative control: 1 ICMP echo-request,
    // NO alert expected. Verify it is exactly 1 record and the IP protocol
    // field (offset 23 in the IP header => frame offset 14 + 9 = 23) is 1
    // (ICMP).
    let path = corpus_dir().join("icmp_echo_control.pcap");
    let file = std::fs::File::open(&path).unwrap();
    let mut reader = PcapReader::new(std::io::BufReader::new(file)).unwrap();

    let rec_opt = reader.next_record().expect("should have 1 record");
    assert!(reader.next_record().unwrap().is_none(), "should be exactly 1");
    let rec = rec_opt.expect("record should be Some");

    assert!(rec.data.len() > 23, "frame too short for IP header");
    // Ethernet(14) + IPv4: protocol field at IP offset 9 => frame offset 23.
    let proto = rec.data[23];
    assert_eq!(proto, 1, "expected ICMP (protocol 1), got {proto}");
}
