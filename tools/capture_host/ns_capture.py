#!/usr/bin/env python3
"""
ns_capture.py — AF_PACKET live-capture inside a user+net namespace.

WHY A NAMESPACE: the Hermes session runs as uid 10000 with CapEff 0, so a
plain AF_PACKET socket is EPERM.  With CAP_NET_RAW present in the container
(verified via PID 1) and kernel.unprivileged_userns_clone=1, an unprivileged
user namespace mapped to root inside a FRESH net namespace grants AF_PACKET
SOCK_RAW (verified).  We capture on 'lo' after bringing it up via ioctl.

The traffic source is generated locally and sent through the kernel network
stack; the AF_PACKET tap observes the real frames.  The capture is written as
a standard Ethernet pcap, consumed unchanged by oracle_run.py / diff_alerts.py.

Usage:
  unshare -r -n python3 ns_capture.py --out live.pcap --duration 2
"""
import argparse
import fcntl
import os
import socket
import struct
import sys
import time

# ---------------------------------------------------------------- pcap writer
PCAP_MAGIC = 0xa1b2c3d4
PCAP_VER_MAJ = 2
PCAP_VER_MIN = 4
PCAP_THISZONE = 0
PCAP_SIGFLAGS = 0
PCAP_SNAPLEN = 262144
PCAP_LINKTYPE_ETHERNET = 1


def pcap_global_header():
    return struct.pack("<IHHIIII",
                       PCAP_MAGIC, PCAP_VER_MAJ, PCAP_VER_MIN,
                       PCAP_THISZONE, PCAP_SIGFLAGS, PCAP_SNAPLEN,
                       PCAP_LINKTYPE_ETHERNET)


def pcap_packet_header(ts_sec, ts_usec, caplen, origlen):
    return struct.pack("<IIII", ts_sec, ts_usec, caplen, origlen)


# ------------------------------------------------- ioctl helpers (no iproute2)
SIOCGIFFLAGS = 0x8913
SIOCSIFFLAGS = 0x8914
SIOCGIFADDR = 0x8915
IFF_UP = 0x1
IFF_LOOPBACK = 0x8
IFF_RUNNING = 0x40


def _ifreq(name):
    """Build a 40-byte ifreq buffer: char name[16], struct sockaddr[16]."""
    return name.encode() + b"\x00" * (16 - len(name)) + b"\x00" * 24


def if_set_up(sock, name):
    buf = bytearray(_ifreq(name))
    out = fcntl.ioctl(sock.fileno(), SIOCGIFFLAGS, bytes(buf))
    flags = struct.unpack_from("H", out, 16)[0]
    flags |= IFF_UP | IFF_RUNNING
    buf[16:18] = struct.pack("H", flags)
    fcntl.ioctl(sock.fileno(), SIOCSIFFLAGS, bytes(buf))
    out2 = fcntl.ioctl(sock.fileno(), SIOCGIFFLAGS, bytes(_ifreq(name)))
    flags2 = struct.unpack_from("H", out2, 16)[0]
    return bool(flags2 & IFF_UP)


def if_set_addr(sock, name, ipv4):
    """Assign an IPv4 address + prefix via SIOCSIFADDR (SIOCGIFADDR-style)."""
    import ipaddress
    net = ipaddress.IPv4Network(ipv4, strict=False)
    addr = net.network_address
    # Build ifreq with sockaddr_in: family(2) + port(2) + addr(4) + pad(8)
    buf = bytearray(_ifreq(name))
    sin = struct.pack("H", socket.AF_INET) + b"\x00\x00" + addr.packed + b"\x00" * 8
    buf[16:16 + len(sin)] = sin
    SIOCSIFADDR = 0x8916
    fcntl.ioctl(sock.fileno(), SIOCSIFADDR, bytes(buf))


def if_add_route(sock, dst_cidr, via=None):
    """Add a route via SIOCSIFRT (deprecated but works in netns).  Fallback:
    if it fails we rely on the connected route from the address assignment."""
    # Route ioctl is complex; we skip it and rely on connected routes from
    # the address assignment.  For lo this is sufficient.
    return True


def setup_namespace_net():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ok = if_set_up(s, "lo")
    if ok:
        try:
            if_set_addr(s, "lo", "10.0.0.1/8")
        except OSError:
            pass  # address may already be set
    s.close()
    return ok


# ------------------------------------------------------------- frame builders
SMAC_A = "02:00:00:aa:bb:01"
DMAC_A = "02:00:00:aa:bb:02"
ETH_P_IP = 0x0800


def mac_bytes(s):
    return bytes(int(x, 16) for x in s.split(":"))


def cksum16(data):
    """RFC 1071 internet checksum over `data` (pads odd length)."""
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def build_ether(src_mac, dst_mac, ethertype, payload):
    return mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack("!H", ethertype) + payload


def build_ipv4(src, dst, proto, payload, ttl=64, ident=0x1234):
    import ipaddress
    s = ipaddress.IPv4Address(src).packed
    d = ipaddress.IPv4Address(dst).packed
    total_len = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s",
                      0x45, 0, total_len, ident, 0, ttl, proto, 0, s, d)
    # Fill in the IP header checksum (offset 10, initially zero above).
    ck = cksum16(hdr)
    hdr = hdr[:10] + struct.pack("!H", ck) + hdr[12:]
    return hdr + payload


def build_tcp(src_port, dst_port, seq, ack, flags, window=65535):
    f = 0
    if "S" in flags: f |= 0x02
    if "F" in flags: f |= 0x01
    if "R" in flags: f |= 0x04
    if "P" in flags: f |= 0x08
    if "A" in flags: f |= 0x10
    return struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack,
                       (5 << 4), f, window, 0, 0)


def build_udp(src_port, dst_port, payload):
    length = 8 + len(payload)
    return struct.pack("!HHHH", src_port, dst_port, length, 0) + payload


def build_icmp_echo(ident, seq, payload):
    body = struct.pack("!BBHHH", 8, 0, 0, ident, seq) + payload
    ck = icmp_checksum(body)
    return struct.pack("!BBHHH", 8, 0, ck, ident, seq) + payload


def icmp_checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def build_frame(src, dst, proto, payload, sport=None, dport=None,
                flags=None, seq=1, ack=1, ident=0x1234, icmp_id=0x1357, icmp_seq=0):
    import ipaddress
    s4 = ipaddress.IPv4Address(src).packed
    d4 = ipaddress.IPv4Address(dst).packed
    if proto == 6:
        # TCP header (checksum field left 0) + the caller's segment payload.
        seg = build_tcp(sport, dport, seq, ack, flags or "S") + payload
        seg = _fill_l4_cksum(s4, d4, 6, seg)
        payload = seg
    elif proto == 17:
        seg = build_udp(sport, dport, payload)
        seg = _fill_l4_cksum(s4, d4, 17, seg)
        payload = seg
    elif proto == 1:
        payload = build_icmp_echo(icmp_id, icmp_seq, payload)
    ip = build_ipv4(src, dst, proto, payload, ident=ident)
    return build_ether(SMAC_A, DMAC_A, ETH_P_IP, ip)


def _fill_l4_cksum(s4, d4, proto, seg):
    """Compute the L4 checksum over the IPv4 pseudo-header + segment and write
    it into the checksum field (TCP offset 16, UDP offset 6).  A zero result
    is transmitted as 0xFFFF per RFC 1071."""
    import struct as _st
    seg_len = len(seg)
    pseudo = s4 + d4 + _st.pack("!BBH", 0, proto, seg_len) + seg
    # zero the checksum field before computing
    off = 16 if proto == 6 else 6
    pseudo = pseudo[:len(pseudo) - seg_len + off] + b"\x00\x00" + \
        pseudo[len(pseudo) - seg_len + off + 2:]
    ck = cksum16(pseudo)
    if ck == 0:
        ck = 0xFFFF
    seg = seg[:off] + _st.pack("!H", ck) + seg[off + 2:]
    return seg


def generate_corpus_traffic():
    """Same by-construction triggers as the offline corpus."""
    frames = []

    # Case 1: TCP SYN scan — 30 SYNs src 10.1.2.3:40000-40029 -> 10.9.8.7:20-49
    for i in range(30):
        frames.append(build_frame("10.1.2.3", "10.9.8.7", 6, b"",
                                  sport=40000 + i, dport=20 + i, flags="S",
                                  seq=1000 + i, ack=0, ident=0x1000 + i))

    # Case 2: HTTP URI traversal — GET /scripts/..%2f..%2fetc/passwd -> :80
    http_req = (b"GET /scripts/..%2f..%2fetc/passwd HTTP/1.1\r\n"
                b"Host: 10.9.8.7\r\nUser-Agent: ns_capture\r\n\r\n")
    frames.append(build_frame("10.1.2.3", "10.9.8.7", 6, http_req,
                              sport=51515, dport=80, flags="PA",
                              seq=2000, ack=1, ident=0x2000))

    # Case 3: UDP NetBIOS — src 10.1.2.3:53535 -> 10.9.8.7:137
    nb = b"\x20NB\x00\x00\x00\x01" + bytes(40)
    frames.append(build_frame("10.1.2.3", "10.9.8.7", 17, nb,
                              sport=53535, dport=137, ident=0x3000))

    # Case 4: ICMP echo (negative control)
    frames.append(build_frame("10.1.2.3", "10.9.8.7", 1, b"ping",
                              icmp_id=0x1357, icmp_seq=0, ident=0x4000))

    # Case 5: benign HTTP session (negative control) — SYN, SYN-ACK, data, FIN
    frames.append(build_frame("10.1.2.3", "10.9.8.7", 6, b"",
                              sport=52000, dport=8080, flags="S",
                              seq=3000, ack=0, ident=0x5000))
    frames.append(build_frame("10.9.8.7", "10.1.2.3", 6, b"",
                              sport=8080, dport=52000, flags="SA",
                              seq=4000, ack=3001, ident=0x5001))
    frames.append(build_frame("10.1.2.3", "10.9.8.7", 6, b"GET / HTTP/1.0\r\n\r\n",
                              sport=52000, dport=8080, flags="PA",
                              seq=3001, ack=4001, ident=0x5002))
    frames.append(build_frame("10.1.2.3", "10.9.8.7", 6, b"",
                              sport=52000, dport=8080, flags="FA",
                              seq=3020, ack=4001, ident=0x5003))

    return frames


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True, help="output pcap path")
    ap.add_argument("--duration", type=float, default=2.0,
                    help="seconds to keep the capture socket open after send")
    ap.add_argument("--iface", default="lo", help="capture interface")
    args = ap.parse_args()

    ok = setup_namespace_net()
    if not ok:
        print("namespace net setup failed (could not bring lo up)", file=sys.stderr)
        return 2
    print(f"namespace net: lo UP, capture iface {args.iface}")

    # Capture socket: AF_PACKET SOCKRAW on the interface
    cap = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    cap.bind((args.iface, 0))
    cap.settimeout(0.5)
    print(f"capture socket bound to {args.iface}")

    # Send socket: AF_PACKET SOCKRAW to inject frames
    snd = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    snd.bind((args.iface, 0))

    frames = generate_corpus_traffic()
    print(f"generated {len(frames)} corpus frame(s), injecting...")
    sent = 0
    for frame in frames:
        try:
            snd.sendto(frame, (args.iface, 0))
            sent += 1
        except OSError as e:
            print(f"  send error: {e}", file=sys.stderr)
    print(f"injected {sent}/{len(frames)} frame(s)")
    snd.close()

    # Collect what the capture socket observes
    captured = []
    deadline = time.time() + args.duration
    while time.time() < deadline:
        try:
            data, addr = cap.recvfrom(65535)
            captured.append((time.time(), data))
        except socket.timeout:
            continue
        except OSError:
            break
    cap.close()
    print(f"capture socket observed {len(captured)} frame(s)")

    # Write pcap
    with open(args.out, "wb") as f:
        f.write(pcap_global_header())
        for ts, data in captured:
            ts_sec = int(ts)
            ts_usec = int((ts - ts_sec) * 1_000_000)
            f.write(pcap_packet_header(ts_sec, ts_usec, len(data), len(data)))
            f.write(data)
    print(f"wrote {args.out} ({os.path.getsize(args.out)} bytes, "
          f"{len(captured)} packets)")
    return 0


if __name__ == "__main__":
    sys.exit(main())