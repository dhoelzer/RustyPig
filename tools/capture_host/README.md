# Capture-host + reference-alert corpus (steps 2 + 3 unblock)

Date: 2026-12-11 · Host: dev container (uid 10000, hermes)

## What this is

Two deliverables that unblock the walled steps of the snort3-rust port:

1. **CAP_NET_RAW capture host** — `provision_capture_host.sh`
2. **Reference-alert corpus** — `gen_corpus.py` + `corpus/` + `diff_alerts.py`

## The hard wall (measured, not assumed)

The dev container **cannot** grant CAP_NET_RAW:

| probe | result |
|---|---|
| `socket(AF_PACKET, SOCK_RAW)` | `PermissionError: [Errno 1] Operation not permitted` |
| CapBnd | `a80425fb` — bit 13 (CAP_NET_RAW) **not set** |
| Seccomp | `2` (filter) — user namespaces blocked (`unshare` → EPERM) |
| root / sudo / docker daemon | none available |

So the **live-capture leg (step 2)** is hard-walled *on this host by policy*,
not by code. The row-20 `afpacket.rs` face is complete and twin-proven; it
just cannot be exercised here. `provision_capture_host.sh` provisions the host
that CAN run it (`--cap-add=NET_RAW`) and degrades to an explicit BLOCKED
verdict where it cannot.

The **reference-alert corpus (step 3)** does NOT need live capture or a running
ground snort — it is built deterministically and is complete now.

## Deliverable 1 — capture host

```
./provision_capture_host.sh            # up: start a NET_RAW container (or detect a live host)
./provision_capture_host.sh --prove    # run the live-capture proof (AF_PACKET recv N pkts)
./provision_capture_host.sh --down     # tear down
```

The proof opens `AF_PACKET SOCK_RAW`, binds an interface, captures N packets —
the exact face `src/packet_io/afpacket.rs` implements in Rust. On a host with
CAP_NET_RAW it prints `LIVE-CAPTURE PROOF: PASS (n/N packets)`; here it prints
`BLOCKED`.

## Deliverable 2 — reference-alert corpus

```
python3 gen_corpus.py corpus           # regenerate (deterministic)
python3 diff_alerts.py corpus          # self-oracle validation (works now)
python3 diff_alerts.py corpus --ground <alerts.log>   # compare vs a real detector
```

`corpus/` holds 5 cases / 37 packets, each a pcap whose expected alert is
**known by construction** (we craft the triggering traffic):

| case | packets | proto | expected |
|---|---|---|---|
| tcp_syn_scan | 30 | TCP | port-scan alert on dst |
| icmp_echo_control | 1 | ICMP | **no alert** (negative control) |
| http_traversal_uri | 1 | TCP | traversal / web-attack alert |
| udp_netbios | 1 | UDP | netbios info-leak alert |
| benign_http_session | 4 | TCP | **no alert** (negative control) |

`corpus/manifest.json` records each pcap's md5, packet count, and the expected
alert. `diff_alerts.py` re-checks md5 integrity, validates the oracle, and (in
GROUND mode) parses a detector's fast-alert lines `[gid:sid:rev] msg` and
reports MATCH/MISSING/EXTRA.

### Determinism

`gen_corpus.py` pins the scapy clock (`conf.time`) and both MAC addresses, so
re-running produces **byte-identical** pcaps (verified: md5 STABLE on re-read).
No randomness, no capture-time fields leak in.

## What is NOT done (honest status)

- **Ground snort oracle build**: blocked on this host. Ground snort 3.13.2
  needs DAQ, DNET, FlexLexer, HWLOC, OpenSSL, PCAP, flex — none present, and no
  root to install. The corpus + diff harness are ready to consume a ground
  oracle's output the moment one exists (e.g. built on a host with the deps).
- **Live capture**: blocked on CAP_NET_RAW (see wall above). Provisioning
  script + proof harness ready for a capable host.
- **Rust port pcap-read leg**: `src/main/spine_world.rs` still has no pcap-read
  / packet-loop leg (the step-3 code wall). The corpus is the input it will
  need; the leg itself is a separate port work-unit (row 30 territory).

## Files

```
capture_host/
  PLAN.md                       # status log
  provision_capture_host.sh     # deliverable 1
  gen_corpus.py                 # deliverable 2 (corpus generator)
  diff_alerts.py                # deliverable 2 (diff harness)
  corpus/
    manifest.json               # oracle: md5s + expected alerts
    pcaps/*.pcap                # 5 deterministic captures
```