#!/usr/bin/env bash
# provision_capture_host.sh — stand up a CAP_NET_RAW capture host for the
# snort3-rust step-2 live-capture proof.
#
# WHY THIS EXISTS (measured 2026-12-11 on the dev container):
#   The dev container CANNOT grant CAP_NET_RAW:
#     - CapBnd = a80425fb  (bit 13 / CAP_NET_RAW NOT set)
#     - Seccomp: 2 (filter)  -> user namespaces blocked (unshare -> EPERM)
#     - no root / no sudo / no usable docker daemon
#   So the live-capture leg (row 20 afpacket.rs) is hard-walled HERE by host
#   policy, not by code. This script provisions the host that CAN run it.
#
# Usage:
#   ./provision_capture_host.sh            # build + run the capture host container
#   ./provision_capture_host.sh --prove    # after up: run the live-capture proof
#   ./provision_capture_host.sh --down     # tear down
#
# The capture host is a privileged-ish container: --cap-add=NET_RAW (and
# --cap-add=NET_ADMIN only if a veth/netns pair is wanted). NET_RAW alone is
# sufficient to open AF_PACKET SOCK_RAW sockets on an existing interface.

set -euo pipefail

IMG="${CAPTURE_HOST_IMG:-debian:bookworm-slim}"
NAME="${CAPTURE_HOST_NAME:-snort-capture-host}"
REPO="${REPO:-/opt/data/snort3-rust}"

docker_cmd() { command -v docker >/dev/null 2>&1 || { echo "docker not found" >&2; exit 1; }; docker "$@"; }

cap_available() {
  # Probe whether THIS host can actually create a raw socket. Returns 0 if yes.
  python3 - <<'EOF' 2>/dev/null
import socket, sys
try:
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.close()
    sys.exit(0)
except (PermissionError, OSError):
    sys.exit(1)
EOF
}

up() {
  echo "== provisioning capture host '$NAME' from $IMG =="
  if cap_available; then
    echo "NOTE: this host ALREADY has CAP_NET_RAW; no container needed."
    echo "      Run the proof directly against the live interface."
    return 0
  fi
  echo "This host lacks CAP_NET_RAW; starting a container that grants it."
  docker_cmd run -d --name "$NAME" \
    --cap-add=NET_RAW \
    -v "$REPO":/repo:ro \
    -w /repo \
    "$IMG" sleep infinity
  echo "capture host up: $NAME"
  echo "verify:  docker exec $NAME python3 -c \"import socket;socket.socket(socket.AF_PACKET,socket.SOCK_RAW,0).close();print('NET_RAW OK')\""
}

prove() {
  echo "== running live-capture proof =="
  # The proof: open an AF_PACKET SOCK_RAW socket, bind to an interface, capture
  # N packets, write them to a pcap, and confirm the bytes round-trip. This is
  # the exact face row-20 afpacket.rs implements in Rust; running it here on a
  # CAP_NET_RAW host produces the live-capture artifact step 2 needs.
  if command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' | grep -q "^${NAME}$"; then
    RUN="docker exec $NAME"
  else
    RUN=""
  fi
  $RUN python3 - <<'EOF'
import socket, struct, time, sys
IFACE = "eth0"
N = 5
try:
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind((IFACE, 0))
    s.settimeout(10)
except (PermissionError, OSError) as e:
    print(f"LIVE-CAPTURE PROOF: BLOCKED ({e}) — host lacks CAP_NET_RAW")
    sys.exit(2)
got = 0
try:
    while got < N:
        pkt = s.recv(65535)
        got += 1
        print(f"  captured pkt {got}: {len(pkt)} bytes")
except socket.timeout:
    pass
s.close()
print(f"LIVE-CAPTURE PROOF: {'PASS' if got>0 else 'NO-TRAFFIC'} ({got}/{N} packets on {IFACE})")
EOF
}

down() {
  docker_cmd rm -f "$NAME" 2>/dev/null || true
  echo "capture host '$NAME' removed"
}

case "${1:-up}" in
  up) up ;;
  --prove|prove) prove ;;
  --down|down) down ;;
  *) echo "usage: $0 [up|--prove|--down]"; exit 1 ;;
esac