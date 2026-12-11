#!/usr/bin/env python3
"""
oracle_run.py — run the GROUND snort 3.13.2 oracle against the reference-alert
corpus and collect per-case fast-alert lines.

This is the step-3 oracle side: ground snort reads each corpus pcap via -r
(read-file DAQ mode), detects with the corpus rules (oracle_rules.txt inlined
into oracle_snort.lua), and emits fast alerts. The collected alerts are then
diffed against the corpus manifest's expected alerts by diff_alerts.py.

BUILD DEPENDENCY (out-of-tree, read-only ground):
    The ground snort binary is NOT checked into this repo. It was built once
    from /opt/data/snort3-src (3.13.2) against libdaq 3.0.29.0 under
    /opt/data/cache/scratch/ground_build. Override paths with --snort /
    --build-root if the oracle tree lives elsewhere.

Usage:
    python3 oracle_run.py [--corpus DIR] [--out DIR] [--snort BIN]
                          [--build-root DIR]

The snort config (oracle_snort.lua) and snort_defaults.lua are resolved
relative to THIS script's directory, so it is portable with the repo.
"""
import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.environ.get("GROUND_BUILD_ROOT", "/opt/data/cache/scratch/ground_build")
DEFAULT_SNORT = f"{BUILD}/snort-build/src/snort"
DAQ = f"{BUILD}/daq-prefix"
LJPREFIX = f"{BUILD}/luajit-prefix"
LZ = f"{BUILD}/lzma-prefix"
# System shared libs (libdumbnet/libpcap/libhwloc/libnuma) staged out-of-tree
# so the oracle runs without a root apt install.  Override with GROUND_SYSLIBS.
SYSLIBS = os.environ.get("GROUND_SYSLIBS",
                         f"{BUILD}/syslibs/usr/lib/x86_64-linux-gnu")
DEFAULT_CORPUS = os.path.join(HERE, "corpus")


def env():
    e = os.environ.copy()
    e["LD_LIBRARY_PATH"] = f"{DAQ}/lib:{LJPREFIX}/lib:{LZ}/lib:{SYSLIBS}"
    return e


def run_case(snort, config_dir, pcap, workdir):
    """Run ground snort -r on one pcap; return list of fast-alert lines."""
    logdir = os.path.join(workdir, "logs")
    shutil.rmtree(logdir, ignore_errors=True)
    os.makedirs(logdir, exist_ok=True)

    cmd = [
        snort,
        "-c", os.path.join(config_dir, "oracle_snort.lua"),
        "-r", pcap,
        "-l", logdir,
        "-q",
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, env=env(),
                       timeout=120, cwd=config_dir)
    # alert_fast.file=true writes alert_fast.txt in the log dir
    fast = os.path.join(logdir, "alert_fast.txt")
    alerts = []
    if os.path.exists(fast):
        with open(fast) as f:
            for line in f:
                line = line.strip()
                if line:
                    alerts.append(line)
    return alerts, r.returncode, r.stdout, r.stderr


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", default=DEFAULT_CORPUS)
    ap.add_argument("--out", default=os.path.join(HERE, "oracle_out"))
    ap.add_argument("--snort", default=DEFAULT_SNORT)
    ap.add_argument("--build-root", default=BUILD,
                    help="ground build tree root (daq/luajit/lzma prefixes)")
    args = ap.parse_args()

    # honor --build-root for the runtime library paths
    global DAQ, LJPREFIX, LZ
    DAQ = os.path.join(args.build_root, "daq-prefix")
    LJPREFIX = os.path.join(args.build_root, "luajit-prefix")
    LZ = os.path.join(args.build_root, "lzma-prefix")

    config_dir = HERE  # oracle_snort.lua + snort_defaults.lua live here
    pcap_dir = os.path.join(args.corpus, "pcaps")
    os.makedirs(args.out, exist_ok=True)

    pcaps = sorted(f for f in os.listdir(pcap_dir) if f.endswith(".pcap"))
    print(f"ground snort oracle: {args.snort}")
    print(f"corpus: {pcap_dir} ({len(pcaps)} pcaps)")
    print(f"config: {os.path.join(config_dir, 'oracle_snort.lua')}")
    print()

    all_alerts = {}
    for pcap in pcaps:
        case = pcap[:-5]  # strip .pcap
        workdir = os.path.join(args.out, case)
        alerts, rc, so, se = run_case(args.snort, config_dir,
                                      os.path.join(pcap_dir, pcap), workdir)
        all_alerts[case] = alerts
        status = "OK" if rc == 0 else f"rc={rc}"
        print(f"  {case:24s} {status:8s} alerts={len(alerts)}")
        for a in alerts:
            print(f"      {a}")
        if rc != 0:
            print(f"      stderr tail: {se.strip()[-200:]}")

    # write collected alerts as a ground-alerts file diff_alerts.py can consume
    out_file = os.path.join(args.out, "ground_alerts.txt")
    with open(out_file, "w") as f:
        for case, alerts in all_alerts.items():
            f.write(f"# {case}\n")
            for a in alerts:
                f.write(a + "\n")
    print()
    print(f"collected alerts -> {out_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())