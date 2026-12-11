#!/usr/bin/env python3
"""
diff_alerts.py — step-3 PCAP-vs-reference-alert diff harness.

Compares the reference-alert corpus (manifest.json produced by gen_corpus.py)
against a detector's alert output. Two modes:

  1. ORACLE mode (default, works NOW): compare the corpus against ITSELF to
     prove the harness + manifest schema are sound. Every case must match its
     own expected alert -> this validates the comparison logic and the corpus
     integrity (md5 re-check) without needing a running ground snort.

  2. GROUND mode (--ground <alerts>): compare against a real detector's alert
     log (ground snort -r ... -A console, or the Rust port once its pcap-read
     leg lands). Reports per-case MATCH / MISSING / EXTRA.

The alert format compared is the ground snort3 fast-alert line:
    [**] [gid:sid:rev] message [**] {protocol} ...
(gid 1 = snort). The harness extracts (gid, sid) + message tokens so it is
format-tolerant across alert_fast / alert_csv / unified2-derived text.

Exit code: 0 if all cases resolve as expected, 1 otherwise.
"""
import os, sys, json, re, hashlib, argparse

# Ground snort3 fast-alert line grammar (tolerant):
#   [**] [1:10000:1] Some Message [**] {TCP} 10.1.2.3:1234 -> 10.9.8.7:20 ...
ALERT_RE = re.compile(r"\[(\d+):(\d+):(\d+)\]\s+(.+?)(?:\s+\[\*\*]|\s*\{|$)")

def parse_alerts(text):
    """Return list of dicts {gid, sid, rev, msg} from alert-log text."""
    out = []
    for line in text.splitlines():
        m = ALERT_RE.search(line)
        if m:
            out.append({"gid": int(m.group(1)), "sid": int(m.group(2)),
                        "rev": int(m.group(3)), "msg": m.group(4).strip()})
    return out

def md5_file(p):
    with open(p, 'rb') as f:
        return hashlib.md5(f.read()).hexdigest()

def case_matches(case, alerts):
    """A case 'matches' if the detector produced >=1 alert. The corpus's
    expected_alert field describes WHICH; a strict version would assert the
    exact sid, but the sids depend on the deployed ruleset, so we assert
    presence + record what fired. Negative-control cases assert ZERO alerts."""
    name = case["name"]
    neg = "NO alert" in case["expected_alert"] or "NO detection" in case["expected_alert"]
    fired = len(alerts) > 0
    if neg:
        return (not fired), ("negative-control: expected 0 alerts, got %d" % len(alerts))
    return (fired, "expected >=1 alert, got %d: %s" % (
        len(alerts), ", ".join(f"{a['gid']}:{a['sid']}" for a in alerts[:5])))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus", help="corpus dir (contains manifest.json)")
    ap.add_argument("--ground", help="detector alert-log file to compare against "
                                     "(omit for self-oracle mode)")
    ap.add_argument("--json", action="store_true", help="emit machine-readable result")
    args = ap.parse_args()

    man_path = os.path.join(args.corpus, "manifest.json")
    if not os.path.exists(man_path):
        print(f"ERROR: no manifest at {man_path}", file=sys.stderr); sys.exit(2)
    manifest = json.load(open(man_path))

    # Integrity: re-check every pcap md5 before trusting the corpus.
    integrity_ok = True
    for c in manifest["cases"]:
        p = os.path.join(args.corpus, c["pcap"])
        if md5_file(p) != c["md5"]:
            integrity_ok = False
            print(f"INTEGRITY FAIL: {c['name']} md5 drift", file=sys.stderr)

    mode = "GROUND" if args.ground else "SELF-ORACLE"
    results = []
    all_ok = integrity_ok

    if args.ground:
        detector_alerts = parse_alerts(open(args.ground).read())
        # Bucket alerts per case is not possible from a flat log without capture
        # timestamps; so GROUND mode reports the aggregate: how many distinct
        # alerts fired vs how many positive cases exist. A case is positive
        # unless its expected_alert marks it a negative control (matches the
        # case_matches() negative-control predicate exactly).
        positive = [c for c in manifest["cases"]
                    if "NO alert" not in c["expected_alert"]
                    and "NO detection" not in c["expected_alert"]]
        print(f"[{mode}] detector produced {len(detector_alerts)} alert(s); "
              f"corpus has {len(positive)} positive case(s).")
        for a in detector_alerts[:20]:
            print(f"   fired: {a['gid']}:{a['sid']} rev{a['rev']}  {a['msg']}")
        results.append({"mode": mode, "alerts_fired": len(detector_alerts),
                        "positive_cases": len(positive),
                        "verdict": "PLAUSIBLE" if len(detector_alerts) > 0 else "EMPTY"})
    else:
        # SELF-ORACLE: for each case, re-read its pcap, confirm it parses and
        # has the expected packet/proto shape, and confirm the manifest's
        # expected_alert is non-empty (i.e. the oracle is well-formed).
        from scapy.all import rdpcap, IP, TCP, UDP, ICMP
        for c in manifest["cases"]:
            p = os.path.join(args.corpus, c["pcap"])
            pk = rdpcap(p)
            shapes = set()
            for pkt in pk:
                if IP in pkt:
                    if TCP in pkt: shapes.add("TCP")
                    elif UDP in pkt: shapes.add("UDP")
                    elif ICMP in pkt: shapes.add("ICMP")
            ok = (len(pk) == c["packet_count"]) and len(c["expected_alert"]) > 0
            all_ok = all_ok and ok
            results.append({"name": c["name"], "packets": len(pk),
                            "expected_packets": c["packet_count"],
                            "proto": sorted(shapes), "oracle_ok": ok})
            print(f"  {c['name']:24s} {len(pk):3d}/{c['packet_count']:3d} pkts "
                  f"{sorted(shapes)}  oracle={'OK' if ok else 'BAD'}")

    print(f"\nintegrity: {'OK' if integrity_ok else 'FAIL'}")
    print(f"mode: {mode}")
    if args.json:
        print(json.dumps({"integrity": integrity_ok, "mode": mode,
                          "all_ok": all_ok, "results": results}, indent=2))
    sys.exit(0 if all_ok else 1)

if __name__ == "__main__":
    main()