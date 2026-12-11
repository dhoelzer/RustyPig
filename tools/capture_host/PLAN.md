# Capture-host + reference-alert-corpus unblock (steps 2 + 3)

## Host facts (measured 2026-12-11)
- uid 10000, CapEff 0, CapBnd a80425fb (CAP_NET_RAW bit 13 NOT set) -> no raw sockets
- Seccomp: 2 (filter mode), 1 filter -> unshare/userns blocked (EPERM despite max_user_namespaces=513903)
- No root/sudo available; no setuid binaries usable
- => CAP_NET_RAW inside THIS container is HARD-WALLED by the seccomp/caps policy, not by code.
- Network egress: OK (github.com reachable). Toolchain: gcc/g++/cmake/make present.
- Deps on host: pcre2 (/opt/data/tools/pcre2-10.46), luajit-src (/opt/data/tools/luajit-src),
  zlib likely; MISSING: dnet, hwloc, openssl headers, pcap, flex.

## Plan
1. PROVE the live-capture leg (row 20) against a REAL AF_PACKET socket on a host that allows it.
   Since this container cannot, the deliverable is:
   (a) a capture-host provisioning script (docker run --cap-add=NET_RAW + netns veth pair)
   (b) a live-capture proof test the host runs, which the repo twin can then cite.
2. Build the reference-alert corpus:
   (a) build the ground snort from /opt/data/snort3-src (needs dnet/hwloc/openssl/pcap/flex)
   (b) synthesize a deterministic capture corpus (pure-python pcap writer, no deps)
   (c) run ground snort -r corpus -> alert.log / unified2 reference outputs
   (d) record md5s + verdicts into the repo as the oracle corpus.

## Status log
- [x] host recon
- [ ] user namespace attempt (FAILED: seccomp)
- [ ] provisioning script
- [ ] ground snort build
- [ ] corpus generator
- [ ] reference run + oracle recording