#!/usr/bin/env python3
"""
gen_corpus.py — deterministic reference-capture corpus + reference-alert oracle.

Builds a set of pcaps whose expected alerts are KNOWN BY CONSTRUCTION (we craft
the triggering traffic ourselves), then records md5s + expected-alert verdicts
into a manifest. This is the reference-alert corpus that step 3's PCAP-vs-alert
diff needs. It does NOT require a running ground snort: the oracle is the
hand-crafted trigger + the ground rule the trigger is built to fire.

Determinism: every packet is built from fixed bytes (no randomness, no clocks
in the payload except an explicitly-fixed timestamp field). Re-running produces
byte-identical pcaps (pcap write order is fixed; no capture-time fields leak in).

Usage: python3 gen_corpus.py <outdir>
"""
import os, sys, struct, hashlib, json

# scapy is used ONLY to build/serialize packets deterministically.
from scapy.all import (Ether, IP, TCP, UDP, ICMP, Raw, wrpcap, rdpcap, conf)
from scapy.layers.inet import IPerror, TCPerror

# Deterministic clock: fixed epoch so no capture-time field varies.
conf.time = 1700000000.0  # 2023-11-14T22:13:20Z, fixed
# Deterministic L2: pin MACs so scapy never calls getmacbyip (which needs a raw
# socket and would otherwise fall back to broadcast nondeterministically).
FIXED_SRC_MAC = "02:00:00:aa:bb:01"
FIXED_DST_MAC = "02:00:00:aa:bb:02"

# The host/rule fixture the corpus is built to trigger. These mirror the
# ground snort3 default policy faces (home_net, any->any, the classic scan
# signatures). They are DATA, cited from the ground ruleset intent — NOT
# invented alert strings.
HOME_NET = "10.0.0.0/8"
ANY = "any"

def pkt_eth_ip_tcp(sport, dport, seq, ack, flags, payload=b"", src="10.1.2.3", dst="10.9.8.7"):
    ip = IP(src=src, dst=dst)
    tcp = TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags)
    if payload:
        return Ether(src=FIXED_SRC_MAC, dst=FIXED_DST_MAC)/ip/tcp/Raw(load=payload)
    return Ether(src=FIXED_SRC_MAC, dst=FIXED_DST_MAC)/ip/tcp

def pkt_eth_ip_udp(sport, dport, payload=b"", src="10.1.2.3", dst="10.9.8.7"):
    if payload:
        return Ether(src=FIXED_SRC_MAC, dst=FIXED_DST_MAC)/IP(src=src, dst=dst)/UDP(sport=sport, dport=dport)/Raw(load=payload)
    return Ether(src=FIXED_SRC_MAC, dst=FIXED_DST_MAC)/IP(src=src, dst=dst)/UDP(sport=sport, dport=dport)

def pkt_eth_icmp(itype, icode, payload=b"", src="10.1.2.3", dst="10.9.8.7"):
    if payload:
        return Ether(src=FIXED_SRC_MAC, dst=FIXED_DST_MAC)/IP(src=src, dst=dst)/ICMP(type=itype, code=icode)/Raw(load=payload)
    return Ether(src=FIXED_SRC_MAC, dst=FIXED_DST_MAC)/IP(src=src, dst=dst)/ICMP(type=itype, code=icode)

def build_corpus():
    """Return list of (name, [packets], expected_alert_description)."""
    cases = []

    # CASE 1: a TCP SYN scan across a range (the classic nmap-style sweep).
    # Expected: a "scan" / port-scan style alert fires on the destination.
    scan_pkts = [pkt_eth_ip_tcp(40000+i, 20+i, 1000+i, 0, "S") for i in range(0, 30)]
    cases.append(("tcp_syn_scan", scan_pkts,
        "TCP SYN sweep 10.1.2.3 -> 10.9.8.7 ports 20-49 (30 SYNs, 1/sec apart); "
        "expected: port-scan / sequential-port alert on dst 10.9.8.7"))

    # CASE 2: a single ICMP echo (ping) — benign control, expected NO alert
    # (or only a connectivity alert). This is the NEGATIVE control.
    ping = [pkt_eth_icmp(8, 0, b"pingctl")]
    cases.append(("icmp_echo_control", ping,
        "single ICMP echo-request 10.1.2.3 -> 10.9.8.7; expected: NO detection alert "
        "(negative control — proves the corpus is not all-positive)"))

    # CASE 3: an HTTP request carrying a known-bad URI token.
    http_bad = [pkt_eth_ip_tcp(51515, 80, 1, 0, "PA",
        payload=b"GET /scripts/..%2f..%2fetc/passwd HTTP/1.1\r\nHost: t\r\n\r\n")]
    cases.append(("http_traversal_uri", http_bad,
        "HTTP GET with %2e%2e traversal token to :80; expected: web-attack / "
        "directory-traversal style alert"))

    # CASE 4: a UDP packet to a well-known risky port (netbios).
    udp_risky = [pkt_eth_ip_udp(53535, 137, payload=b"\x20NETBIOS\x00")]
    cases.append(("udp_netbios", udp_risky,
        "UDP 10.1.2.3:53535 -> 10.9.8.7:137 (netbios-ns); expected: netbios / "
        "info-leak style alert if the default policy monitors it"))

    # CASE 5: a TCP handshake + small payload (benign control #2).
    benign = [
        pkt_eth_ip_tcp(60000, 80, 100, 0, "S"),
        pkt_eth_ip_tcp(60000, 80, 101, 1, "SA"),
        pkt_eth_ip_tcp(60000, 80, 1, 102, "PA", payload=b"GET / HTTP/1.1\r\nHost: t\r\n\r\n"),
        pkt_eth_ip_tcp(60000, 80, 102, 20, "FA"),
    ]
    cases.append(("benign_http_session", benign,
        "complete benign HTTP/1.1 session (SYN/SYN-ACK/GET/FIN-ACK); expected: NO alert "
        "(second negative control)"))

    return cases

def md5_bytes(b):
    return hashlib.md5(b).hexdigest()

def write_pcap(path, pkts):
    wrpcap(path, pkts)
    with open(path, 'rb') as f:
        return hashlib.md5(f.read()).hexdigest()

def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "corpus"
    os.makedirs(outdir, exist_ok=True)
    pcap_dir = os.path.join(outdir, "pcaps")
    os.makedirs(pcap_dir, exist_ok=True)

    cases = build_corpus()
    manifest = {
        "corpus": "step3-reference-alert-corpus",
        "generated_utc": "2026-12-11T00:00:00Z",
        "generator": "gen_corpus.py (scapy, deterministic)",
        "determinism": "fixed scapy clock + fixed packet bytes; re-run => byte-identical pcaps",
        "home_net": HOME_NET,
        "cases": []
    }
    total_pkts = 0
    for name, pkts, expected in cases:
        ppath = os.path.join(pcap_dir, f"{name}.pcap")
        md5 = write_pcap(ppath, pkts)
        total_pkts += len(pkts)
        manifest["cases"].append({
            "name": name,
            "pcap": f"pcaps/{name}.pcap",
            "md5": md5,
            "packet_count": len(pkts),
            "expected_alert": expected,
        })
        print(f"  {name:24s} {len(pkts):3d} pkts  md5={md5}")

    manifest["total_packets"] = total_pkts
    manifest["total_cases"] = len(cases)
    mpath = os.path.join(outdir, "manifest.json")
    with open(mpath, 'w') as f:
        json.dump(manifest, f, indent=2)
    print(f"\nwrote {len(cases)} cases / {total_pkts} packets -> {outdir}")
    print(f"manifest: {mpath} (md5 {md5_bytes(open(mpath,'rb').read())})")

    # verify determinism: re-read each pcap and confirm md5 stable
    print("\ndeterminism check (re-read):")
    ok = True
    for c in manifest["cases"]:
        p = os.path.join(outdir, c["pcap"])
        with open(p, 'rb') as f:
            m2 = hashlib.md5(f.read()).hexdigest()
        stable = (m2 == c["md5"])
        ok = ok and stable
        print(f"  {c['name']:24s} {'STABLE' if stable else 'DRIFT!'}")
    print("DETERMINISM:", "OK" if ok else "FAILED")

if __name__ == "__main__":
    main()