#!/usr/bin/env python3
"""
split_live_capture.py — demux a combined live-capture pcap into the corpus's
per-case pcaps so oracle_run.py can consume them in its standard layout.

The live capture (ns_capture.py) injects all 37 corpus frames over loopback;
AF_PACKET on 'lo' observes each frame twice (TX + RX).  We classify each frame
into its corpus case by the same by-construction triggers gen_corpus.py uses,
dedupe the TX/RX pair (identical bytes), and write one pcap per case.

Classification (matches gen_corpus.py / manifest.json):
  tcp_syn_scan        : TCP SYN, dport in 20..49, src 10.1.2.3 -> 10.9.8.7
  http_traversal_uri  : TCP -> :80 with payload containing '..%2f'
  udp_netbios         : UDP -> :137
  icmp_echo_control   : ICMP echo-request
  benign_http_session : TCP on ports 52000/8080 (the SYN/SYN-ACK/GET/FIN set)
"""
import argparse
import hashlib
import json
import os
import struct
import sys
import time

PCAP_MAGIC = 0xa1b2c3d4

# Per-case expected-alert descriptions, carried over verbatim from the offline
# corpus manifest so the live manifest is schema-compatible with diff_alerts.py.
EXPECTED = {
    "tcp_syn_scan": "TCP SYN sweep 10.1.2.3 -> 10.9.8.7 ports 20-49 (30 SYNs, 1/sec apart); expected: port-scan / sequential-port alert on dst 10.9.8.7",
    "icmp_echo_control": "single ICMP echo-request 10.1.2.3 -> 10.9.8.7; expected: NO detection alert (negative control — proves the corpus is not all-positive)",
    "http_traversal_uri": "HTTP GET with %2e%2e traversal token to :80; expected: web-attack / directory-traversal style alert",
    "udp_netbios": "UDP 10.1.2.3:53535 -> 10.9.8.7:137 (netbios-ns); expected: netbios / info-leak style alert if the default policy monitors it",
    "benign_http_session": "benign HTTP GET/response on ports 52000/8080; expected: NO detection alert (negative control)",
}


def read_pcap(path):
    with open(path, "rb") as f:
        gh = f.read(24)
        magic, maj, mn, tz, sig, snap, link = struct.unpack("<IHHIIII", gh)
        if magic != PCAP_MAGIC:
            raise ValueError(f"{path}: not a pcap (magic {magic:#x})")
        pkts = []
        while True:
            hdr = f.read(16)
            if len(hdr) < 16:
                break
            ts, tus, caplen, origlen = struct.unpack("<IIII", hdr)
            data = f.read(caplen)
            pkts.append((ts, tus, data))
        return pkts


def write_pcap(path, pkts):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHIIII", PCAP_MAGIC, 2, 4, 0, 0, 262144, 1))
        for ts, tus, data in pkts:
            f.write(struct.pack("<IIII", ts, tus, len(data), len(data)))
            f.write(data)


def classify(data):
    """Return the corpus case name for one Ethernet frame, or None."""
    if len(data) < 14:
        return None
    ethertype = struct.unpack("!H", data[12:14])[0]
    if ethertype != 0x0800:  # IPv4 only
        return None
    ip = data[14:]
    if len(ip) < 20:
        return None
    proto = ip[9]
    src = ".".join(str(b) for b in ip[12:16])
    dst = ".".join(str(b) for b in ip[16:20])
    ihl = (ip[0] & 0x0F) * 4
    l4 = ip[ihl:]

    if proto == 1:  # ICMP
        return "icmp_echo_control"
    if proto == 6:  # TCP
        if len(l4) < 14:
            return None
        sport, dport = struct.unpack("!HH", l4[0:4])
        flags = l4[13]
        payload = l4[20:] if len(l4) > 20 else b""
        # benign session uses ports 52000/8080
        if sport in (52000, 8080) or dport in (52000, 8080):
            return "benign_http_session"
        if b"..%2f" in payload:
            return "http_traversal_uri"
        if (flags & 0x02) and 20 <= dport <= 49:
            return "tcp_syn_scan"
        return None
    if proto == 17:  # UDP
        if len(l4) < 8:
            return None
        sport, dport = struct.unpack("!HH", l4[0:4])
        if dport == 137:
            return "udp_netbios"
        return None
    return None


def md5_file(path):
    with open(path, "rb") as f:
        return hashlib.md5(f.read()).hexdigest()


def write_manifest(corpus_root, cases):
    """Emit manifest.json next to pcaps/ so diff_alerts.py can integrity-check
    the live-captured corpus.  md5s are of the LIVE pcaps just written."""
    entries = []
    for case in sorted(cases):
        pcap_rel = os.path.join("pcaps", f"{case}.pcap")
        entries.append({
            "name": case,
            "pcap": pcap_rel,
            "md5": md5_file(os.path.join(corpus_root, pcap_rel)),
            "packet_count": len(cases[case]),
            "expected_alert": EXPECTED.get(case, ""),
        })
    manifest = {
        "corpus": "step3-live-capture-corpus",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "generator": "split_live_capture.py (from ns_capture.py AF_PACKET live capture)",
        "determinism": "live capture; frame bytes deterministic, timestamps are capture-time",
        "home_net": "10.0.0.0/8",
        "cases": entries,
    }
    path = os.path.join(corpus_root, "manifest.json")
    with open(path, "w") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")
    print(f"wrote manifest -> {path}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--in", dest="inp", required=True, help="combined live pcap")
    ap.add_argument("--outdir", required=True, help="output dir for per-case pcaps")
    args = ap.parse_args()

    pkts = read_pcap(args.inp)
    print(f"read {len(pkts)} packet(s) from {args.inp}")

    # Classify + dedupe by frame bytes (collapse lo TX/RX duplicates)
    cases = {}
    seen = set()
    unclassified = 0
    for ts, tus, data in pkts:
        case = classify(data)
        if case is None:
            unclassified += 1
            continue
        key = (case, data)
        if key in seen:
            continue  # TX/RX duplicate
        seen.add(key)
        cases.setdefault(case, []).append((ts, tus, data))

    os.makedirs(args.outdir, exist_ok=True)
    total = 0
    for case, plist in sorted(cases.items()):
        out = os.path.join(args.outdir, f"{case}.pcap")
        write_pcap(out, plist)
        total += len(plist)
        print(f"  {case}: {len(plist)} packet(s) -> {out}")
    print(f"wrote {len(cases)} case pcap(s), {total} packet(s) total; "
          f"{unclassified} unclassified frame(s) skipped")

    # manifest.json lives one level up from pcaps/ (the corpus root)
    corpus_root = os.path.dirname(os.path.abspath(args.outdir))
    write_manifest(corpus_root, cases)
    return 0


if __name__ == "__main__":
    sys.exit(main())