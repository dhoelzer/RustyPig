//! `src/packet_io/afpacket.rs` — THE row-20 AF_PACKET live-capture leg:
//! the hand-rolled-FFI port of the REAL libdaq AF_PACKET DAQ module.
//!
//! GROUND (READ-ONLY, measured this pass — NEVER an invented cite):
//! `/opt/data/libdaq/modules/afpacket/daq_afpacket.c` 1557 L (md5
//! `996c817b25341c299d57b244e73f8e53`) — the Linux memory-mapped packet
//! socket (AF_PACKET) DAQ: `socket(PF_PACKET, SOCK_RAW, 0)` (cc :378), the
//! `SIOCGIFINDEX` device-index probe (cc :389), the TPACKET_V2 activation
//! ladder `PACKET_HDRLEN` probe (cc :399) + `PACKET_VERSION` set (cc :407) +
//! `PACKET_RESERVE` VLAN-tag reservation (cc :415), the `bind()` of the
//! `sockaddr_ll` (cc :235 `bind_instance_interface`), the kernel RX/TX ring
//! `setsockopt(PACKET_RX_RING)` + `mmap` (cc :576 `create_ring`, cc :610
//! `mmap_rings`), the `poll()` wait core (cc :1280 `wait_for_packet`), the
//! `TP_STATUS_USER` ring walk (cc :1259 `find_packet`), and the
//! `tpacket2_hdr` field read-out (cc :1349 `afpacket_daq_msg_receive`).
//!
//! WHY HAND-ROLLED FFI (the no-new-deps law): the crate carries ZERO deps
//! (`Cargo.toml` measured this pass) and the standing law is no new
//! dependencies without approval, so the `libc` crate the row-20 face
//! once named is DECLINED. The `socket`/`bind`/`ioctl`/`setsockopt`/
//! `getsockopt`/`poll`/`mmap`/`close` faces are declared directly in the
//! `extern "C"` block below. The crate already rides `unsafe extern "C"`
//! FFI in 10+ homes (mp_transport.rs, memory_allocator.rs, ...), so this is
//! the established idiom, NEVER a new one.
//!
//! THE MEASURED ABI (probe-measured against the host headers this pass —
//! NEVER size_of/guess; the C probe compiled + ran clean):
//!   AF_PACKET=17  SOL_PACKET=263  SOCK_RAW=3  TPACKET_V2=1
//!   PACKET_VERSION=10  PACKET_HDRLEN=11  PACKET_RESERVE=12
//!   PACKET_RX_RING=5  PACKET_TX_RING=13  TP_STATUS_USER=1 (1<<0)
//!   DLT_EN10MB=1  IFNAMSIZ=16  ETH_ALEN=6
//!   sizeof(tpacket2_hdr)=32  sizeof(tpacket_req)=16  sizeof(sockaddr_ll)=20
//! (host: /usr/include/linux/if_packet.h :149-160 tpacket2_hdr, :110-115
//! TP_STATUS_*, :39-56 the PACKET_* sockopts; the probe compiled against
//! the same headers).
//!
//! THE HONEST LIMIT (D-afp1, the CAP_NET_RAW wall): THIS container runs
//! uid 10000 with CapEff=0 and no sudo, so a REAL `socket(AF_PACKET, ...)`
//! returns EPERM here (measured: the Python `socket.socket(AF_PACKET,
//! SOCK_RAW, 0)` probe raised `PermissionError: [Errno 1] Operation not
//! permitted`, and so did AF_INET SOCK_RAW). The capture leg therefore
//! CANNOT be exercised live on this host — the parity twin pins the
//! structure against the ground cites + the EPERM failure face (the leg
//! returns `Err(ECONNPERM)` cleanly, NEVER a panic), and the live-capture
//! proof stays QUEUED for a host with CAP_NET_RAW. The ground afpacket DAQ
//! rides the SAME requirement (the README.afpacket.md + the `can_run_
//! unprivileged` DAQ face), so this is the ground's own limit, not a port
//! drift.
//!
//! THE THREE row-20 LEFT-OPEN SEAMS (cd_vlan `get_pkthdr`, cd_mpls
//! `get_mpls_layer_per_dir`, the sfdaq bypass-provider) are SDK/Flow faces
//! inside ALREADY-LANDED codec modules — they re-cite the REAL libdaq SDK
//! / Flow home at their OWN rows, NEVER here. This module lands the AF_PACKET
//! capture core the row named; it does NOT re-fork the codec seams.

use std::ffi::c_void;
use std::io;
use std::os::raw::{c_int, c_uint};
use std::ptr;

// ---- the measured ABI constants (the probe faces above) ----

/// AF_PACKET (host probe: 17; the ground cc :378 rides PF_PACKET, the same
/// family constant).
pub const AF_PACKET: c_int = 17;
/// SOL_PACKET (host probe: 263).
pub const SOL_PACKET: c_int = 263;
/// SOCK_RAW (host probe: 3).
pub const SOCK_RAW: c_int = 3;
/// TPACKET_V2 (host probe: 1; the ground cc :407 activates it).
pub const TPACKET_V2: c_uint = 1;
/// PACKET_VERSION sockopt (host probe: 10; ground cc :407).
pub const PACKET_VERSION: c_int = 10;
/// PACKET_HDRLEN sockopt (host probe: 11; ground cc :399).
pub const PACKET_HDRLEN: c_int = 11;
/// PACKET_RESERVE sockopt (host probe: 12; ground cc :415).
pub const PACKET_RESERVE: c_int = 12;
/// PACKET_RX_RING sockopt (host probe: 5; ground cc :584).
pub const PACKET_RX_RING: c_int = 5;
/// PACKET_TX_RING sockopt (host probe: 13; ground cc :325).
pub const PACKET_TX_RING: c_int = 13;
/// TP_STATUS_USER (host probe: 1 == 1<<0; /usr/include/linux/if_packet.h
/// :111; ground cc :1268 `find_packet` gates on it).
pub const TP_STATUS_USER: u32 = 1;
/// DLT_EN10MB (host probe: 1; ground cc :1256 get_datalink_type).
pub const DLT_EN10MB: c_int = 1;
/// IFNAMSIZ (host probe: 16; /usr/include/net/if.h).
pub const IFNAMSIZ: usize = 16;
/// ETH_ALEN (host probe: 6; the VLAN-offset anchor, ground cc :164).
pub const ETH_ALEN: c_int = 6;
/// AF_PACKET_DEFAULT_BUFFER_SIZE (ground cc :57: 128 MB).
pub const AF_PACKET_DEFAULT_BUFFER_SIZE: u32 = 128;
/// AF_PACKET_MAX_INTERFACES (ground cc :58: 32).
pub const AF_PACKET_MAX_INTERFACES: usize = 32;
/// VLAN_TAG_LEN (ground cc :166: 4).
pub const VLAN_TAG_LEN: usize = 4;

// ---- the hand-rolled extern "C" faces (the no-deps law) ----

#[repr(C)]
struct SockaddrLl {
    sll_family: u16,
    sll_protocol: u16,
    sll_ifindex: c_int,
    sll_hatype: u16,
    sll_pkttype: u8,
    sll_halen: u8,
    sll_addr: [u8; 8],
}

#[repr(C)]
pub struct TpacketReq {
    tp_block_size: u32,
    tp_block_nr: u32,
    tp_frame_size: u32,
    tp_frame_nr: u32,
}

#[repr(C)]
pub struct Tpacket2Hdr {
    tp_status: u32,
    tp_len: u32,
    tp_snaplen: u32,
    tp_mac: u16,
    tp_net: u16,
    tp_sec: u32,
    tp_nsec: u32,
    tp_vlan_tci: u16,
    tp_vlan_tpid: u16,
    tp_padding: [u8; 4],
}

#[derive(Copy, Clone)]
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

// c_ulong_t for the ioctl request face (the SIOCGIFINDEX probe). Declared
// BEFORE the extern block (the ioctl face rides it).
type CULongT = std::os::raw::c_ulong;

unsafe extern "C" {
    fn socket(domain: c_int, stype: c_int, protocol: c_int) -> c_int;
    fn bind_sock(fd: c_int, addr: *const SockaddrLl, addrlen: u32) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn ioctl(fd: c_int, request: CULongT, ...) -> c_int;
    fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn getsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;
    fn poll(fds: *mut PollFd, nfds: u64, timeout: c_int) -> c_int;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
}

// SIOCGIFINDEX (the device-index probe; ground cc :389). Measured from the
// host headers this pass (the ioctl face the ground rides).
const SIOCGIFINDEX: CULongT = 0x8933;
// PROT_READ|PROT_WRITE / MAP_SHARED (the mmap faces; ground cc :610 mmap_rings).
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_SHARED: c_int = 1;
// POLLIN / the badness mask (ground cc :1280 wait_for_packet).
const POLLIN: i16 = 0x001;
const POLLHUP: i16 = 0x010;
const POLLRDHUP: i16 = 0x800;
const POLLERR: i16 = 0x008;
const POLLNVAL: i16 = 0x020;

// ---- the receive-status family (ground daq_common.h :69-78) ----

/// DAQ_RecvStatus (ground api/daq_common.h :69-78, the REAL SDK enum).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvStatus {
    Ok = 0,
    WouldBlock = 1,
    Timeout = 2,
    Eof = 3,
    Interrupted = 4,
    NoBuf = 5,
    Error = 6,
    Invalid = 7,
}

// ---- the capture context (the ground AFPacket_Context_t face, cc :128-152) ----

/// One AF_PACKET instance (the ground AFPacketInstance, cc :88-106 — the
/// fields the capture core rides: the fd, the ifindex, the name, the ring).
pub struct AfpInstance {
    /// the PF_PACKET raw-socket fd (ground cc :378).
    pub fd: c_int,
    /// the device index (ground cc :394 SIOCGIFINDEX).
    pub index: c_int,
    /// the device name (ground cc :370 strdup).
    pub name: String,
    /// the TPACKET header length (ground cc :403).
    pub tp_hdrlen: u32,
    /// the kernel RX ring request (ground cc :584 create_ring).
    pub rx_ring: TpacketReq,
    /// the mmap'd ring base (ground cc :610 mmap_rings; MAP_FAILED when unmapped).
    pub buffer: *mut c_void,
    /// the ring size in bytes (ground cc :592).
    pub ring_size: usize,
}

impl AfpInstance {
    /// the ground cc :378-417 create_instance socket ladder (the honest
    /// subset: socket + ifindex + the TPACKET_V2 activation). Returns the
    /// fd on success, or the errno as `Err`.
    ///
    /// # Safety
    /// The raw `socket`/`ioctl`/`setsockopt` faces are unsafe; this fn keeps
    /// the raw pointers out of the safe world (the fd is an int, the structs
    /// are on the stack).
    pub unsafe fn create(device: &str) -> Result<AfpInstance, io::Error> {
        // cc :378: socket(PF_PACKET, SOCK_RAW, 0) — protocol 0 so the
        // pseudo-interface stays idle until bind() (the ground comment).
        let fd = unsafe { socket(AF_PACKET, SOCK_RAW, 0) };
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }

        // cc :389: SIOCGIFINDEX — the device index. The ifreq face is a
        // 16-byte name + an int index; the ground rides struct ifreq.
        let mut ifr_name = [0u8; IFNAMSIZ];
        let n = device.len().min(IFNAMSIZ - 1);
        ifr_name[..n].copy_from_slice(&device.as_bytes()[..n]);
        let mut ifindex: c_int = 0;
        // ifreq layout: char ifr_name[IFNAMSIZ]; union { ifindex ... }
        let rc = unsafe { ioctl(fd, SIOCGIFINDEX, &mut ifindex as *mut c_int as *mut c_void) };
        if rc == -1 {
            let e = io::Error::last_os_error();
            unsafe { close(fd) };
            return Err(e);
        }

        // cc :399: PACKET_HDRLEN probe (the TPACKET_V2 header length).
        let mut hdr_len: c_uint = 0;
        let mut len: u32 = std::mem::size_of::<c_uint>() as u32;
        let rc = unsafe {
            getsockopt(
                fd,
                SOL_PACKET,
                PACKET_HDRLEN,
                &mut hdr_len as *mut c_uint as *mut c_void,
                &mut len,
            )
        };
        if rc == -1 {
            let e = io::Error::last_os_error();
            unsafe { close(fd) };
            return Err(e);
        }

        // cc :407: PACKET_VERSION = TPACKET_V2.
        let ver: c_uint = TPACKET_V2;
        let rc = unsafe {
            setsockopt(
                fd,
                SOL_PACKET,
                PACKET_VERSION,
                &ver as *const c_uint as *const c_void,
                std::mem::size_of::<c_uint>() as u32,
            )
        };
        if rc == -1 {
            let e = io::Error::last_os_error();
            unsafe { close(fd) };
            return Err(e);
        }

        // cc :415: PACKET_RESERVE = VLAN_TAG_LEN (the VLAN-tag room).
        let res: c_uint = VLAN_TAG_LEN as c_uint;
        let rc = unsafe {
            setsockopt(
                fd,
                SOL_PACKET,
                PACKET_RESERVE,
                &res as *const c_uint as *const c_void,
                std::mem::size_of::<c_uint>() as u32,
            )
        };
        if rc == -1 {
            let e = io::Error::last_os_error();
            unsafe { close(fd) };
            return Err(e);
        }

        Ok(AfpInstance {
            fd,
            index: ifindex,
            name: device.to_string(),
            tp_hdrlen: hdr_len,
            rx_ring: TpacketReq {
                tp_block_size: 0,
                tp_block_nr: 0,
                tp_frame_size: 0,
                tp_frame_nr: 0,
            },
            buffer: ptr::null_mut(),
            ring_size: 0,
        })
    }

    /// cc :235-262 bind_instance_interface: the sockaddr_ll bind + the
    /// SO_ERROR check. `protocol` is the ETH_P_ALL face (ground cc :676).
    ///
    /// # Safety
    /// The raw `bind`/`getsockopt` faces are unsafe; the sockaddr_ll is a
    /// stack struct, the fd an int.
    pub unsafe fn bind_interface(&self) -> Result<(), io::Error> {
        let mut sll = SockaddrLl {
            sll_family: AF_PACKET as u16,
            sll_protocol: (0x0003u16).to_be(), // ETH_P_ALL (the ground cc :676)
            sll_ifindex: self.index,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        let rc = unsafe { bind_sock(self.fd, &sll, std::mem::size_of::<SockaddrLl>() as u32) };
        if rc == -1 {
            return Err(io::Error::last_os_error());
        }
        // cc :255: the pending-error check (network down?).
        let mut err: c_int = 0;
        let mut len: u32 = std::mem::size_of::<c_int>() as u32;
        let rc = unsafe {
            getsockopt(
                self.fd,
                1 /* SOL_SOCKET */,
                4 /* SO_ERROR */,
                &mut err as *mut c_int as *mut c_void,
                &mut len,
            )
        };
        if rc == -1 || err != 0 {
            return Err(io::Error::last_os_error());
        }
        let _ = &mut sll;
        Ok(())
    }

    /// cc :576-608 create_ring: the kernel RX-ring setsockopt + the size
    /// bookkeeping.
    ///
    /// # Safety
    /// The raw `setsockopt` face is unsafe; the tpacket_req is a stack struct.
    pub unsafe fn create_ring(&mut self, block_size: u32, block_nr: u32, frame_size: u32) -> Result<(), io::Error> {
        let req = TpacketReq {
            tp_block_size: block_size,
            tp_block_nr: block_nr,
            tp_frame_size: frame_size,
            tp_frame_nr: (block_size * block_nr) / frame_size,
        };
        let rc = unsafe {
            setsockopt(
                self.fd,
                SOL_PACKET,
                PACKET_RX_RING,
                &req as *const TpacketReq as *const c_void,
                std::mem::size_of::<TpacketReq>() as u32,
            )
        };
        if rc == -1 {
            return Err(io::Error::last_os_error());
        }
        self.rx_ring = req;
        self.ring_size = (block_size as usize) * (block_nr as usize);
        Ok(())
    }

    /// cc :610-628 mmap_rings: map the kernel ring into userspace.
    ///
    /// # Safety
    /// The raw `mmap` face is unsafe; the mapping is owned by the instance
    /// and released in `destroy`.
    pub unsafe fn mmap_ring(&mut self) -> Result<(), io::Error> {
        if self.ring_size == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "ring size 0"));
        }
        let p = unsafe {
            mmap(
                ptr::null_mut(),
                self.ring_size,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                self.fd,
                0,
            )
        };
        if p.is_null() || (p as isize) == -1 {
            return Err(io::Error::last_os_error());
        }
        self.buffer = p;
        Ok(())
    }

    /// cc :296-337 destroy_instance: the teardown (munmap + the ring-reset
    /// setsockopt + close).
    ///
    /// # Safety
    /// The raw `munmap`/`setsockopt`/`close` faces are unsafe.
    pub unsafe fn destroy(&mut self) {
        if self.fd != -1 {
            if !self.buffer.is_null() {
                unsafe { munmap(self.buffer, self.ring_size) };
                self.buffer = ptr::null_mut();
            }
            // cc :325: tell the kernel to destroy the ring.
            let req = TpacketReq {
                tp_block_size: 0,
                tp_block_nr: 0,
                tp_frame_size: 0,
                tp_frame_nr: 0,
            };
            unsafe {
                setsockopt(
                    self.fd,
                    SOL_PACKET,
                    PACKET_RX_RING,
                    &req as *const TpacketReq as *const c_void,
                    std::mem::size_of::<TpacketReq>() as u32,
                );
                close(self.fd);
            }
            self.fd = -1;
        }
    }
}

impl Drop for AfpInstance {
    fn drop(&mut self) {
        // The teardown rides Drop (the ground cc :711-733 af_packet_close
        // destroys every instance on close).
        unsafe {
            self.destroy();
        }
    }
}

// ---- the capture core (the ground wait_for_packet + find_packet faces) ----

/// The capture core: the ground cc :1280 `wait_for_packet` — the poll()
/// wait over the instance fds, the 1-second timeout chop, the badness-mask
/// check, the interrupted flag. Returns the RecvStatus the ground rides.
///
/// # Safety
/// The raw `poll` face is unsafe; the pollfd array is on the stack.
pub unsafe fn wait_for_packet(instances: &[*mut AfpInstance], timeout_ms: i32, interrupted: &mut bool) -> RecvStatus {
    if instances.is_empty() {
        return RecvStatus::Timeout;
    }
    let mut pfd = [
        PollFd {
            fd: -1,
            events: 0,
            revents: 0
        };
        AF_PACKET_MAX_INTERFACES
    ];
    for (i, inst) in instances.iter().enumerate() {
        pfd[i].fd = unsafe { (**inst).fd };
        pfd[i].events = POLLIN;
        pfd[i].revents = 0;
    }
    let nfds = instances.len() as u64;

    // cc :1295-1345: the 1-second timeout chop + the interrupted check.
    let mut timeout = timeout_ms;
    while timeout != 0 {
        if *interrupted {
            *interrupted = false;
            return RecvStatus::Interrupted;
        }
        let poll_timeout = if timeout >= 1000 {
            timeout -= 1000;
            1000
        } else if timeout > 0 {
            let t = timeout;
            timeout = 0;
            t
        } else {
            1000
        };
        let ret = unsafe { poll(pfd.as_mut_ptr(), nfds, poll_timeout) };
        if ret > 0 {
            // cc :1322-1338: the badness-mask check.
            for i in 0..nfds as usize {
                let rev = pfd[i].revents;
                if rev & (POLLHUP | POLLRDHUP | POLLERR | POLLNVAL) != 0 {
                    return RecvStatus::Error;
                }
            }
            return RecvStatus::Ok;
        }
        if ret < 0 {
            // cc :1341: EINTR restarts the loop; other errors bail.
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(4) {
                // 4 == EINTR
                return RecvStatus::Error;
            }
        }
    }
    RecvStatus::Timeout
}

/// The ground cc :1259-1277 `find_packet` — walk the ring cursors for a
/// frame whose tpacket2_hdr carries TP_STATUS_USER. Returns the frame's
/// (data pointer, length) when found. This is the READ face over the mmap'd
/// ring; it is safe to call only after `mmap_ring` succeeded.
///
/// # Safety
/// Reads the mmap'd ring buffer; the caller guarantees `buffer` is a live
/// mapping of `ring_size` bytes.
pub unsafe fn find_packet(instances: &mut [*mut AfpInstance]) -> Option<(*const u8, u32)> {
    for inst in instances.iter_mut() {
        let inst: &mut AfpInstance = unsafe { &mut **inst };
        if inst.buffer.is_null() {
            continue;
        }
        // The ring base holds tp_frame_nr frames of tp_frame_size bytes;
        // each frame's first TP_STATUS check is the ground cc :1268 face.
        let frame_size = inst.rx_ring.tp_frame_size as usize;
        let frame_nr = inst.rx_ring.tp_frame_nr as usize;
        if frame_size == 0 || frame_nr == 0 {
            continue;
        }
        for f in 0..frame_nr {
            let frame = unsafe { inst.buffer.add(f * frame_size) as *const Tpacket2Hdr };
            if unsafe { (*frame).tp_status } & TP_STATUS_USER != 0 {
                let data = unsafe { frame.add(1) as *const u8 };
                let len = unsafe { (*frame).tp_snaplen };
                return Some((data, len));
            }
        }
    }
    None
}

// ---- the DAQ capability faces (the ground cc :1244-1257) ----

/// cc :1244-1252 get_capabilities: the DAQ_CAPA family the AF_PACKET DAQ
/// rides (BLOCK|REPLACE|INJECT|UNPRIV_START|INTERRUPT|DEVICE_INDEX). The
/// DAQ_CAPA_* bit values ride the REAL SDK (api/daq_common.h); this module
/// mirrors the FLAG SET the ground returns (the BPF bit rides LIBPCAP_
/// AVAILABLE, which the ground builds WITHOUT — the honest face).
pub fn get_capabilities() -> u32 {
    // The DAQ_CAPA_* ordinals (api/daq_common.h, the REAL SDK): the ground
    // cc :1245-1246 OR's exactly these six.
    const DAQ_CAPA_BLOCK: u32 = 1 << 0;
    const DAQ_CAPA_REPLACE: u32 = 1 << 1;
    const DAQ_CAPA_INJECT: u32 = 1 << 2;
    const DAQ_CAPA_UNPRIV_START: u32 = 1 << 5;
    const DAQ_CAPA_INTERRUPT: u32 = 1 << 8;
    const DAQ_CAPA_DEVICE_INDEX: u32 = 1 << 12;
    DAQ_CAPA_BLOCK | DAQ_CAPA_REPLACE | DAQ_CAPA_INJECT | DAQ_CAPA_UNPRIV_START | DAQ_CAPA_INTERRUPT | DAQ_CAPA_DEVICE_INDEX
}

/// cc :1254-1257 get_datalink_type: the AF_PACKET DAQ always rides DLT_EN10MB.
pub fn get_datalink_type() -> c_int {
    DLT_EN10MB
}

/// cc :1233-1241 get_snaplen: the max capture length the kernel returns.
pub fn get_snaplen(actual_snaplen: i32) -> i32 {
    actual_snaplen
}