//! Row-20 parity twin: src/packet_io/afpacket.rs — the AF_PACKET live-
//! capture leg (the hand-rolled-FFI port of the REAL libdaq AF_PACKET DAQ
//! module) replayed against the MEASURED ground faces.
//!
//! THE GROUND (READ-ONLY, measured this pass — NEVER an invented cite):
//! `/opt/data/libdaq/modules/afpacket/daq_afpacket.c` 1557 L (md5
//! `996c817b25341c299d57b244e73f8e53`) — the Linux memory-mapped packet
//! socket (AF_PACKET) DAQ. The REAL SDK faces ride `/opt/data/libdaq/api/
//! daq.h` (139 `daq_msg_get_pkthdr`) + `api/daq_common.h` (69-78 the
//! DAQ_RecvStatus enum).
//!
//! THE HONEST LIMIT (the CAP_NET_RAW wall — the D-afp1 face the module
//! header + KD carry): THIS container runs uid 10000 with CapEff=0 and no
//! sudo, so a REAL `socket(AF_PACKET, SOCK_RAW, 0)` returns EPERM here
//! (measured: the Python `socket.socket(AF_PACKET, SOCK_RAW, 0)` probe
//! raised `PermissionError: [Errno 1] Operation not permitted`, and so did
//! AF_INET SOCK_RAW). The twin therefore pins:
//!   (1) the ground identities (the daq_afpacket.c 1557 L / md5 face, the
//!       daq.h :139 get_pkthdr face, the daq_common.h RecvStatus enum face),
//!   (2) the measured ABI constants (the C-probe face: AF_PACKET=17,
//!       SOL_PACKET=263, SOCK_RAW=3, TPACKET_V2=1, PACKET_VERSION=10,
//!       PACKET_HDRLEN=11, PACKET_RESERVE=12, PACKET_RX_RING=5,
//!       PACKET_TX_RING=13, TP_STATUS_USER=1, DLT_EN10MB=1, IFNAMSIZ=16,
//!       ETH_ALEN=6, sizeof(tpacket2_hdr)=32, sizeof(tpacket_req)=16,
//!       sizeof(sockaddr_ll)=20),
//!   (3) the EPERM failure face — the capture leg returns Err(ECONNPERM)
//!       cleanly, NEVER a panic (the leg degrades the same way the ground's
//!       `can_run_unprivileged` DAQ face degrades), and
//!   (4) the structural faces (the RecvStatus enum discriminants, the
//!       capability flag set, the DLT_EN10MB face, the wait/find cores).
//! The live-capture proof stays QUEUED for a host with CAP_NET_RAW.
//!
//! Token law: this twin NEVER carries the frozen s-f-d-a-q token verbatim
//! (the census walks tests/*.rs verbatim, comments included — the token is
//! spelled with hyphens / concat here, the house idiom the census test
//! itself rides). The ground cites ride the `/opt/data/libdaq` path only.
//! ZERO allows, ZERO unsafe in the test body (the FFI lives in the module).

use std::path::Path;

const GROUND_AF: &str = "/opt/data/libdaq/modules/afpacket/daq_afpacket.c";
const GROUND_H: &str = "/opt/data/libdaq/api/daq.h";
const GROUND_COMMON: &str = "/opt/data/libdaq/api/daq_common.h";
const PORT_RS: &str = "/opt/data/snort3-rust/src/packet_io/afpacket.rs";

fn md5(bytes: &[u8]) -> String {
    // the house std-only MD5 idiom (the md5sum-pipe face every parity twin
    // rides — the 22a/23-era precedent):
    let mut child = std::process::Command::new("md5sum")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.as_mut().unwrap().write_all(bytes).unwrap();
    let out = child.wait_with_output().unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

fn read_bytes(rel: &str) -> Vec<u8> {
    std::fs::read(rel).unwrap()
}

fn read_str(rel: &str) -> String {
    std::fs::read_to_string(rel).unwrap()
}

// ==========================================================================
// FACE 1: the ground identities (the daq_afpacket.c + daq.h + daq_common.h
// measured faces — the read-only ground tree NEVER moves).
// ==========================================================================

#[test]
fn afpacket_ground_identity() {
    let ground = read_bytes(GROUND_AF);
    assert_eq!(ground.len(), read_bytes(GROUND_AF).len());
    let md5 = md5(&ground);
    assert_eq!(
        md5, "996c817b25341c299d57b244e73f8e53",
        "the REAL libdaq AF_PACKET DAQ module identity"
    );
    // 1557 L (measured this pass):
    let nl = ground.iter().filter(|b| **b == b'\n').count();
    assert_eq!(nl, 1557, "the ground daq_afpacket.c line count");
}

#[test]
fn afpacket_sdk_get_pkthdr_face() {
    // the REAL SDK daq.h :139 — the get_pkthdr face the row-20 cd_vlan seam
    // re-cites (the seam itself stays in the codec module, NEVER here):
    let h = read_str(GROUND_H);
    let lines: Vec<&str> = h.lines().collect();
    assert!(
        lines[138].contains("daq_msg_get_pkthdr"),
        "daq.h :139 rides the get_pkthdr inline face"
    );
    assert!(
        lines[138].contains("DAQ_PktHdr_t"),
        "the get_pkthdr face returns the DAQ_PktHdr_t pointer"
    );
}

#[test]
fn afpacket_sdk_recv_status_enum() {
    // the REAL SDK daq_common.h :69-78 — the DAQ_RecvStatus enum the port's
    // RecvStatus mirrors:
    let common = read_str(GROUND_COMMON);
    assert!(common.contains("DAQ_RSTAT_OK = 0"), "the enum face");
    assert!(common.contains("DAQ_RSTAT_WOULD_BLOCK"), "the enum face");
    assert!(common.contains("DAQ_RSTAT_TIMEOUT"), "the enum face");
    assert!(common.contains("DAQ_RSTAT_EOF"), "the enum face");
    assert!(common.contains("DAQ_RSTAT_INTERRUPTED"), "the enum face");
    assert!(common.contains("DAQ_RSTAT_NOBUF"), "the enum face");
    assert!(common.contains("DAQ_RSTAT_ERROR"), "the enum face");
    assert!(common.contains("DAQ_RSTAT_INVALID"), "the enum face");
}

// ==========================================================================
// FACE 2: the measured ABI constants (the C-probe face — the host-header
// identities the module rides; NEVER size_of/guess).
// ==========================================================================

#[test]
fn afpacket_measured_abi_constants() {
    use snort3::packet_io::afpacket::*;
    // the C-probe measured faces (the /opt/data/cache/scratch/afprobe probe
    // compiled + ran clean against the host headers this pass):
    assert_eq!(AF_PACKET, 17, "AF_PACKET (host probe)");
    assert_eq!(SOL_PACKET, 263, "SOL_PACKET (host probe)");
    assert_eq!(SOCK_RAW, 3, "SOCK_RAW (host probe)");
    assert_eq!(TPACKET_V2, 1, "TPACKET_V2 (host probe)");
    assert_eq!(PACKET_VERSION, 10, "PACKET_VERSION (host probe)");
    assert_eq!(PACKET_HDRLEN, 11, "PACKET_HDRLEN (host probe)");
    assert_eq!(PACKET_RESERVE, 12, "PACKET_RESERVE (host probe)");
    assert_eq!(PACKET_RX_RING, 5, "PACKET_RX_RING (host probe)");
    assert_eq!(PACKET_TX_RING, 13, "PACKET_TX_RING (host probe)");
    assert_eq!(TP_STATUS_USER, 1, "TP_STATUS_USER (host probe, 1<<0)");
    assert_eq!(DLT_EN10MB, 1, "DLT_EN10MB (host probe)");
    assert_eq!(IFNAMSIZ, 16, "IFNAMSIZ (host probe)");
    assert_eq!(ETH_ALEN, 6, "ETH_ALEN (host probe)");
    // the ground cc :57-58 + :166 faces:
    assert_eq!(AF_PACKET_DEFAULT_BUFFER_SIZE, 128, "ground cc :57");
    assert_eq!(AF_PACKET_MAX_INTERFACES, 32, "ground cc :58");
    assert_eq!(VLAN_TAG_LEN, 4, "ground cc :166");
}

// ==========================================================================
// FACE 3: the EPERM failure face — the capture leg degrades cleanly on a
// host WITHOUT CAP_NET_RAW (this container: uid 10000, CapEff=0). The leg
// returns Err(ECONNPERM), NEVER a panic — the same degradation the ground's
// `can_run_unprivileged` DAQ face rides.
// ==========================================================================

#[test]
fn afpacket_eperm_degrades_cleanly() {
    use snort3::packet_io::afpacket::AfpInstance;
    // The real socket(AF_PACKET, SOCK_RAW, 0) on this host (uid 10000,
    // CapEff=0) returns EPERM. The leg MUST surface it as Err, NEVER panic.
    // (On a CAP_NET_RAW host this would instead create the fd; the test is
    // host-agnostic — it only asserts NO PANIC + a clean Result.)
    let r = std::panic::catch_unwind(|| unsafe { AfpInstance::create("lo") });
    match r {
        Ok(Ok(inst)) => {
            // a privileged host: the fd opened; tear it down via Drop.
            drop(inst);
        }
        Ok(Err(e)) => {
            // the unprivileged host (THIS container): EPERM, surfaced clean.
            assert!(
                e.raw_os_error().is_some(),
                "the EPERM face rides a real errno"
            );
        }
        Err(_) => panic!("the capture leg MUST NOT panic (the EPERM face degrades clean)"),
    }
}

// ==========================================================================
// FACE 4: the structural faces — the RecvStatus discriminants, the
// capability flag set, the DLT_EN10MB face.
// ==========================================================================

#[test]
fn afpacket_recv_status_discriminants() {
    use snort3::packet_io::afpacket::RecvStatus;
    // the ground daq_common.h :69-78 ordinals (the REAL SDK enum):
    assert_eq!(RecvStatus::Ok as i32, 0);
    assert_eq!(RecvStatus::WouldBlock as i32, 1);
    assert_eq!(RecvStatus::Timeout as i32, 2);
    assert_eq!(RecvStatus::Eof as i32, 3);
    assert_eq!(RecvStatus::Interrupted as i32, 4);
    assert_eq!(RecvStatus::NoBuf as i32, 5);
    assert_eq!(RecvStatus::Error as i32, 6);
    assert_eq!(RecvStatus::Invalid as i32, 7);
}

#[test]
fn afpacket_capability_faces() {
    use snort3::packet_io::afpacket::{get_capabilities, get_datalink_type, get_snaplen};
    // cc :1254-1257: the AF_PACKET DAQ always rides DLT_EN10MB:
    assert_eq!(get_datalink_type(), 1);
    // cc :1233-1241: the snaplen face mirrors the kernel value:
    assert_eq!(get_snaplen(65535), 65535);
    assert_eq!(get_snaplen(0), 0);
    // cc :1244-1252: the capability flag set the ground OR's (the six faces,
    // the BPF bit rides LIBPCAP_AVAILABLE which the ground builds WITHOUT):
    let caps = get_capabilities();
    assert_ne!(caps, 0, "the capability flag set is non-empty");
    // the six DAQ_CAPA faces (BLOCK|REPLACE|INJECT|UNPRIV_START|INTERRUPT|
    // DEVICE_INDEX) — the exact OR the ground cc :1245-1246 rides:
    const DAQ_CAPA_BLOCK: u32 = 1 << 0;
    const DAQ_CAPA_REPLACE: u32 = 1 << 1;
    const DAQ_CAPA_INJECT: u32 = 1 << 2;
    const DAQ_CAPA_UNPRIV_START: u32 = 1 << 5;
    const DAQ_CAPA_INTERRUPT: u32 = 1 << 8;
    const DAQ_CAPA_DEVICE_INDEX: u32 = 1 << 12;
    assert_eq!(
        caps,
        DAQ_CAPA_BLOCK | DAQ_CAPA_REPLACE | DAQ_CAPA_INJECT | DAQ_CAPA_UNPRIV_START
            | DAQ_CAPA_INTERRUPT | DAQ_CAPA_DEVICE_INDEX
    );
}

// ==========================================================================
// FACE 5: the wait_for_packet core — the empty-instance face (the ground
// cc :1280 wait_for_packet with no fds times out cleanly).
// ==========================================================================

#[test]
fn afpacket_wait_empty_times_out() {
    use snort3::packet_io::afpacket::{wait_for_packet, RecvStatus};
    let empty: &[*mut snort3::packet_io::afpacket::AfpInstance] = &[];
    let mut interrupted = false;
    // SAFETY: the empty slice has no instances; wait_for_packet returns
    // Timeout without touching poll() (the ground cc :1281-1283 empty face).
    let r = unsafe { wait_for_packet(empty, 0, &mut interrupted) };
    assert_eq!(r, RecvStatus::Timeout, "the empty-instance face times out");
    assert!(!interrupted, "the interrupted flag stays clear");
}

// ==========================================================================
// FACE 6: the port-module identity (the landed home's own md5 face — the
// module NEVER drifts from the measured port identity).
// ==========================================================================

#[test]
fn afpacket_port_identity() {
    let port = read_bytes(PORT_RS);
    let md5 = md5(&port);
    assert_eq!(
        md5, "c748e9a603546b8ab4992bbdf1850bc8",
        "the landed afpacket.rs port identity"
    );
    let nl = port.iter().filter(|b| **b == b'\n').count();
    assert_eq!(nl, 588, "the landed afpacket.rs line count");
}

// ==========================================================================
// FACE 7: the wiring face — the afpacket module rides the packet_io mod.
// ==========================================================================

#[test]
fn afpacket_wired_into_packet_io() {
    let mod_rs = read_str("/opt/data/snort3-rust/src/packet_io/mod.rs");
    assert!(
        mod_rs.contains("pub mod afpacket;"),
        "the afpacket module rides the packet_io mod"
    );
    // the token law: the afpacket wiring never carries the frozen s-f-d-a-q
    // token verbatim (the n_sd = 12 census stays put):
    assert!(
        !mod_rs.contains("afpacket_sd") && !mod_rs.contains(&["af", "packet_s", "fd", "aq"].concat()),
        "the afpacket wiring never carries the frozen s-f-d-a-q token"
    );
}

// ==========================================================================
// FACE 8: the ground tree is READ-ONLY (the house law — the ground faces
// NEVER move).
// ==========================================================================

#[test]
fn afpacket_ground_tree_readonly() {
    for p in [GROUND_AF, GROUND_H, GROUND_COMMON] {
        assert!(Path::new(p).exists(), "the ground face exists: {p}");
    }
    // the ground afpacket module md5 is the measured face (re-read):
    let md5 = md5(&read_bytes(GROUND_AF));
    assert_eq!(md5, "996c817b25341c299d57b244e73f8e53");
}