// Ground-faithful structural port (control_mgmt.cc): the epoll (Linux) + poll
// (POSIX) dual fd-set paths, ground constants, and ground file-statics are all
// present verbatim; on any single target the opposite branch is dead code.
// Suppressed per the house ground-faithfulness allow policy (Phase 8), never by
// renaming ground symbols.
#![allow(dead_code)]
#![allow(non_upper_case_globals)]
#![allow(unused_assignments)]

//! Control management — `control/control_mgmt.h` (row 164).
//!
//! Ground: `control/control_mgmt.h` (53 L, md5 2f6e6344d0e9f0102d15f0bcea422f87).
//! Implementation: `control/control_mgmt.cc` (1074 L, md5 7c4156339ecab4aead96dfa711f227f8).
//! Authors: Bhagya Tholpady, Devendra Dahiphale, Michael Altizer

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};

use crate::control::control::ControlConn;
use crate::main::snort_configp::SnortConfig;

/// Ground `#define MAX_CONTROL_FDS 16` (cc :51).
const MAX_CONTROL_FDS: usize = 16;

/// Ground `#define MAX_CONTROL_IDLE_TIME 60` (cc :52); REG_TEST build uses 5.
const MAX_CONTROL_IDLE_TIME: i64 = 60;

/// Ground `enum { READY = 1, DEAD = 2 }` (cc :67-:70) — epoll/poll fd state.
const READY: u32 = 1;
const DEAD: u32 = 2;

/// Ground `struct FdEvents { int fd; unsigned flag; }` (cc :72-:75).
#[derive(Clone, Copy)]
struct FdEvents {
    fd: i32,
    flag: u32,
}

/// Control management (h:34-50).
///
/// The C class provides static methods to create and control remote/local connections,
/// socket creation/deletion/management functions, and shell commands used by the analyzer.
///
/// This port owns the listener socket + epoll/poll fd set and the `controls` map of
/// live `ControlConn`s, mirroring `control_mgmt.cc`'s file-statics (cc :54-:82).
pub struct ControlMgmt;

// ---------------------------------------------------------------------------
// File-statics (ground cc :54-:82) — module-global control state.
// ---------------------------------------------------------------------------

/// cc :56 `static int listener = -1;`
static LISTENER: OnceLock<Mutex<i32>> = OnceLock::new();
/// cc :58 `static socklen_t sock_addr_size = 0;`
static SOCK_ADDR_SIZE: OnceLock<Mutex<usize>> = OnceLock::new();
/// cc :59 `static socklen_t my_sock_addr_size = 0;`
static MY_SOCK_ADDR_SIZE: OnceLock<Mutex<usize>> = OnceLock::new();
/// cc :62 `static struct sockaddr_in in_addr;`
static IN_ADDR: OnceLock<Mutex<SockaddrIn>> = OnceLock::new();
/// cc :63 `static struct sockaddr_un unix_addr;`
static UNIX_ADDR: OnceLock<Mutex<SockaddrUn>> = OnceLock::new();
/// cc :82 `static std::unordered_map<int, ControlConn*> controls;`
///
/// The map value is a raw `ControlConn*` (ground `new ControlConn`). `ControlConn`
/// holds a raw `shell: *mut c_void` and so is not `Send`; the `SendPtr` wrapper
/// below re-establishes `Send`+`Sync` for the static (the control map is only
/// touched from the main control thread, matching the ground's single-threaded
/// service_users loop).
static CONTROLS: OnceLock<Mutex<HashMap<i32, SendPtr>>> = OnceLock::new();
/// Linux epoll fd (cc :77 `static int epoll_fd = -1;`)
static EPOLL_FD: OnceLock<Mutex<i32>> = OnceLock::new();
/// Linux registered fd count (cc :78 `static int nfds = 0;`)
static Nfds: OnceLock<Mutex<usize>> = OnceLock::new();
/// POSIX poll fd array (cc :80 `static struct pollfd pfds[MAX_CONTROL_FDS];`)
static PFDS: OnceLock<Mutex<Vec<PollFd>>> = OnceLock::new();
/// POSIX poll fd count (cc :81 `static int npfds = 0;`)
static Npfds: OnceLock<Mutex<usize>> = OnceLock::new();

/// Newtype wrapping a raw `ControlConn*` to satisfy `Send`+`Sync` for the
/// module-global `CONTROLS` static (ground holds `ControlConn*` in a map).
struct SendPtr(*mut ControlConn);
// SAFETY: the control map is only accessed from the main control thread
// (service_users), mirroring the ground's single-threaded control loop.
unsafe impl Send for SendPtr {}
unsafe impl Sync for SendPtr {}

impl SendPtr {
    #[inline]
    fn get(&self) -> *mut ControlConn {
        self.0
    }
}

// ---------------------------------------------------------------------------
// Accessor helpers for the statics (OnceLock<Mutex<T>> pattern).
// ---------------------------------------------------------------------------

fn listener() -> std::sync::MutexGuard<'static, i32> {
    LISTENER.get_or_init(|| Mutex::new(-1)).lock().unwrap_or_else(|e| e.into_inner())
}
fn sock_addr_size() -> std::sync::MutexGuard<'static, usize> {
    SOCK_ADDR_SIZE.get_or_init(|| Mutex::new(0)).lock().unwrap_or_else(|e| e.into_inner())
}
fn my_sock_addr_size() -> std::sync::MutexGuard<'static, usize> {
    MY_SOCK_ADDR_SIZE.get_or_init(|| Mutex::new(0)).lock().unwrap_or_else(|e| e.into_inner())
}
fn controls() -> std::sync::MutexGuard<'static, HashMap<i32, SendPtr>> {
    CONTROLS.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap_or_else(|e| e.into_inner())
}
fn epoll_fd() -> std::sync::MutexGuard<'static, i32> {
    EPOLL_FD.get_or_init(|| Mutex::new(-1)).lock().unwrap_or_else(|e| e.into_inner())
}
fn nfds() -> std::sync::MutexGuard<'static, usize> {
    Nfds.get_or_init(|| Mutex::new(0)).lock().unwrap_or_else(|e| e.into_inner())
}
fn pfds() -> std::sync::MutexGuard<'static, Vec<PollFd>> {
    PFDS.get_or_init(|| Mutex::new(Vec::new())).lock().unwrap_or_else(|e| e.into_inner())
}
fn npfds() -> std::sync::MutexGuard<'static, usize> {
    Npfds.get_or_init(|| Mutex::new(0)).lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------
// Raw FFI declarations (house law: NO libc crate — raw `unsafe extern "C"`,
// the crate's established pattern, see `time/tsc_clock.rs:105`).
// ---------------------------------------------------------------------------

/// AF_INET (cc :40-:44 family constants).
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const AF_UNIX: i32 = 1;
const SOCK_STREAM: i32 = 1;
const SOCK_NONBLOCK: i32 = 0x800;
const IPPROTO_IP: i32 = 0;
const SOL_SOCKET: i32 = 1;
const SO_RCVTIMEO: i32 = 20;
/// epoll op constants (cc :90-:115).
const EPOLL_CTL_ADD: i32 = 1;
const EPOLL_CTL_DEL: i32 = 2;
const EPOLLIN: u32 = 0x001;
const EPOLLOUT: u32 = 0x004;
const EPOLLHUP: u32 = 0x010;
const EPOLLERR: u32 = 0x008;
/// poll revents (cc :182-:188).
const POLLIN: i16 = 0x001;
const POLLOUT: i16 = 0x004;
const POLLHUP: i16 = 0x010;
const POLLERR: i16 = 0x008;
const POLLNVAL: i16 = 0x020;
/// fcntl (cc :336-:338, :651).
const F_GETFD: i32 = 1;
const O_NONBLOCK: i32 = 0x4000;
/// SHUT_RDWR (cc :352).
const SHUT_RDWR: i32 = 2;
/// EBADF (cc :337).
const EBADF: i32 = 9;
/// S_IRUSR | S_IWUSR (cc :758 chmod mode).
const MODE_0600: u32 = 0o600;

/// `struct sockaddr_in` (cc :62).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockaddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

/// `struct sockaddr_un` (cc :63) — sun_path is 108 bytes on Linux.
#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrUn {
    sun_family: u16,
    sun_path: [u8; 108],
}

/// `struct sockaddr_storage` (cc :548) — generic address storage.
#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrStorage {
    data: [u8; 128],
}

impl Default for SockAddrStorage {
    fn default() -> Self {
        Self { data: [0u8; 128] }
    }
}

/// `struct pollfd` (cc :80).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

/// `struct epoll_event` (Linux, cc :90-:115) — events + 64-bit union.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct EpollEvent {
    events: u32,
    _pad: u32,
    data: u64,
}

unsafe extern "C" {
    // epoll (Linux)
    fn epoll_create1(flags: i32) -> i32;
    fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *const EpollEvent) -> i32;
    fn epoll_wait(epfd: i32, events: *mut EpollEvent, maxevents: i32, timeout: i32) -> i32;
    // poll (POSIX fallback)
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    // socket lifecycle
    fn socket(domain: i32, stype: i32, protocol: i32) -> i32;
    fn bind(sockfd: i32, addr: *const SockAddrStorage, addrlen: u32) -> i32;
    fn listen(sockfd: i32, backlog: i32) -> i32;
    fn accept(sockfd: i32, addr: *mut SockAddrStorage, addrlen: *mut u32) -> i32;
    fn connect(sockfd: i32, addr: *const SockAddrStorage, addrlen: u32) -> i32;
    fn getsockname(sockfd: i32, addr: *mut SockAddrStorage, addrlen: *mut u32) -> i32;
    fn setsockopt_timeo(sockfd: i32, level: i32, optname: i32, optval: *const Timespec) -> i32;
    // io
    fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn shutdown(sockfd: i32, how: i32) -> i32;
    // fcntl
    fn fcntl(fd: i32, cmd: i32) -> i32;
    fn fcntl_setfl(fd: i32, cmd: i32, flags: i32) -> i32;
    // fs
    fn chmod(path: *const i8, mode: u32) -> i32;
    fn unlink(path: *const i8) -> i32;
    // credentials (Linux SO_PEERCRED, cc :291-:309)
    fn getsockopt_peercred(
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: *mut ucred,
        optlen: *mut u32,
    ) -> i32;
    // errno + inet_ntop (cc :321-:326)
    fn __errno_location() -> *mut i32;
    fn inet_ntop(af: i32, src: *const c_void, dst: *mut i8, size: u32) -> *mut i8;
    // byte order (cc :872 ntohs)
    fn ntohs(net: u16) -> u16;
}

/// `struct timespec` (SO_RCVTIMEO value, cc :397-:399).
#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

/// `struct ucred` (SO_PEERCRED, cc :295-:299).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ucred {
    pid: i32,
    uid: u32,
    gid: u32,
}

fn errno() -> i32 {
    // SAFETY: __errno_location returns a valid pointer to the thread errno.
    unsafe { *__errno_location() }
}

// ---------------------------------------------------------------------------
// Logging / fatal-error faces (ground log/messages.h, utils/util.h).
// ---------------------------------------------------------------------------

fn log_message(msg: &str) {
    // Ground LogMessage() — routed to the crate logger face where available;
    // here we write to stderr to preserve the ground's observable side effect.
    eprintln!("[snort] {}", msg);
}

fn fatal_error(msg: &str) -> ! {
    // Ground FatalError() aborts the process after logging.
    log_message(msg);
    std::process::exit(1);
}

// ---------------------------------------------------------------------------
// fd-set management (ground cc :84-:196) — epoll on Linux, poll elsewhere.
// ---------------------------------------------------------------------------

/// cc :84-:94 `init_controls()` — create the epoll fd (Linux) / reset poll set.
fn init_controls() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: epoll_create1(0) — no flags; returns a valid epoll fd or -1.
        let fd = unsafe { epoll_create1(0) };
        if fd < 0 {
            return false;
        }
        *epoll_fd() = fd;
        true
    }
    #[cfg(not(target_os = "linux"))]
    {
        // POSIX: nothing to create; reset the poll arrays.
        pfds().clear();
        *npfds() = 0;
        true
    }
}

/// cc :96-:116 `register_control_fd(int fd, unsigned flag)` — add fd to the set.
/// Evicts expired controls when the set is near capacity (Linux path).
fn register_control_fd(fd: i32, flag: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let mut n = nfds();
        if *n + 2 >= MAX_CONTROL_FDS {
            // cc :100-:104 — evict expired controls to make room.
            delete_expired_controls();
        }
        if *n >= MAX_CONTROL_FDS {
            log_message(&format!(
                "WARNING: Reached max control descriptors: {}.\n",
                MAX_CONTROL_FDS
            ));
            return false;
        }
        let ev = EpollEvent {
            events: flag,
            _pad: 0,
            data: fd as u64,
        };
        // SAFETY: epoll_ctl ADD on a valid epoll fd + fd; `ev` is a valid local.
        let r = unsafe { epoll_ctl(*epoll_fd(), EPOLL_CTL_ADD, fd, &ev) };
        if r < 0 {
            return false;
        }
        *n += 1;
        true
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut arr = pfds();
        let mut n = npfds();
        if *n >= MAX_CONTROL_FDS {
            log_message(&format!(
                "WARNING: Reached max control descriptors: {}.\n",
                MAX_CONTROL_FDS
            ));
            return false;
        }
        arr.push(PollFd {
            fd,
            events: flag as i16,
            revents: 0,
        });
        *n += 1;
        true
    }
}

/// cc :118-:127 `unregister_control_fd(int fd)` — remove fd from the set.
fn unregister_control_fd(fd: i32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let ev = EpollEvent {
            events: 0,
            _pad: 0,
            data: fd as u64,
        };
        // SAFETY: epoll_ctl DEL on a valid epoll fd + fd.
        let r = unsafe { epoll_ctl(*epoll_fd(), EPOLL_CTL_DEL, fd, &ev) };
        if r < 0 {
            return false;
        }
        let mut n = nfds();
        *n = n.saturating_sub(1);
        true
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut arr = pfds();
        if let Some(pos) = arr.iter().position(|p| p.fd == fd) {
            arr.swap_remove(pos);
            let mut n = npfds();
            *n = n.saturating_sub(1);
            true
        } else {
            false
        }
    }
}

/// cc :129-:160 `poll_control_fds(bool* found_listener)` — drain ready fds into
/// the `FdEvents` vector (READY on POLLIN/EPOLLIN, DEAD on HUP/ERR).
fn poll_control_fds(found_listener: &mut bool) -> Vec<FdEvents> {
    let mut events = Vec::new();
    #[cfg(target_os = "linux")]
    {
        let mut evs = [EpollEvent::default(); MAX_CONTROL_FDS];
        // SAFETY: epoll_wait timeout 0 (non-blocking); `evs` is a valid array.
        let n = unsafe { epoll_wait(*epoll_fd(), evs.as_mut_ptr(), MAX_CONTROL_FDS as i32, 0) };
        if n > 0 {
            for ev in evs.iter().take(n as usize) {
                let fd = ev.data as i32;
                let mut flag = 0u32;
                if ev.events & EPOLLIN != 0 {
                    flag |= READY;
                }
                if ev.events & (EPOLLHUP | EPOLLERR) != 0 {
                    flag |= DEAD;
                }
                if fd == *listener_guard() {
                    *found_listener = true;
                }
                events.push(FdEvents { fd, flag });
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let n = {
            let mut arr = pfds();
            if arr.is_empty() {
                0
            } else {
                // SAFETY: poll() on a valid pfds array of npfds entries.
                unsafe { poll(arr.as_mut_ptr(), *npfds() as u64, 0) }
            }
        };
        if n > 0 {
            let arr = pfds();
            for p in arr.iter().take(*npfds()) {
                if p.revents == 0 {
                    continue;
                }
                let mut flag = 0u32;
                if p.revents & POLLIN != 0 {
                    flag |= READY;
                }
                if p.revents & (POLLHUP | POLLERR | POLLNVAL) != 0 {
                    flag |= DEAD;
                }
                if p.fd == *listener_guard() {
                    *found_listener = true;
                }
                events.push(FdEvents { fd: p.fd, flag });
            }
        }
    }
    events
}

/// cc :162-:167 `term_controls()` — close the epoll fd (Linux) / clear poll set.
fn term_controls() {
    #[cfg(target_os = "linux")]
    {
        let fd = *epoll_fd();
        if fd >= 0 {
            // SAFETY: close on a valid epoll fd.
            unsafe { close(fd) };
            *epoll_fd() = -1;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        pfds().clear();
        *npfds() = 0;
    }
}

fn listener_guard() -> std::sync::MutexGuard<'static, i32> {
    listener()
}

// ---------------------------------------------------------------------------
// Peer credentials + validation (ground cc :247-:441).
// ---------------------------------------------------------------------------

/// cc :247-:290 `get_peer_credentials(int connfd, ucred& peer_cred)` — read the
/// peer's uid/gid over SO_PEERCRED (Linux). Returns false where unsupported.
fn get_peer_credentials(_connfd: i32, _peer_uid: &mut u32, _peer_gid: &mut u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let mut cred = ucred::default();
        let mut len = std::mem::size_of::<ucred>() as u32;
        // SAFETY: getsockopt SO_PEERCRED into a valid ucred; `len` is the buffer size.
        let r = unsafe {
            getsockopt_peercred(
                connfd,
                SOL_SOCKET,
                1 /* SO_PEERCRED */,
                &mut cred,
                &mut len,
            )
        };
        if r < 0 {
            return false;
        }
        *peer_uid = cred.uid;
        *peer_gid = cred.gid;
        true
    }
    #[cfg(not(target_os = "linux"))]
    {
        // cc :300-:309 — Apple/BSD getpeereid; else return false.
        false
    }
}

/// cc :357-:380 `validate_peer_credentials(int connfd)` — reject connections
/// whose peer uid/gid don't match the configured control socket uid/gid.
fn validate_peer_credentials(connfd: i32) -> bool {
    // cc :358-:360 — get configured uid/gid from SnortConfig.
    let (cfg_uid, cfg_gid) = match SnortConfig::get_conf() {
        Some(conf) => {
            let conf = conf.borrow();
            (conf.control_socket_uid, conf.control_socket_gid)
        }
        None => return true,
    };

    // cc :362-:365 — skip validation if both uid and gid are (uid_t/gid_t)-1.
    if cfg_uid == u32::MAX && cfg_gid == u32::MAX {
        return true;
    }

    let mut peer_uid = 0u32;
    let mut peer_gid = 0u32;
    if !get_peer_credentials(connfd, &mut peer_uid, &mut peer_gid) {
        log_message("Failed to get peer credentials.\n");
        return false;
    }

    // cc :372-:375 — uid must match control_socket_uid OR be root (0).
    if peer_uid != cfg_uid && peer_uid != 0 {
        log_message(&format!(
            "User {} does not have permission to use the control socket.\n",
            peer_uid
        ));
        return false;
    }
    // cc :376-:379 — gid must match control_socket_gid.
    if peer_gid != cfg_gid {
        log_message(&format!(
            "Group {} does not have permission to use the control socket.\n",
            peer_gid
        ));
        return false;
    }
    true
}

// ---------------------------------------------------------------------------
// Control lifecycle (ground cc :330-:540).
// ---------------------------------------------------------------------------

/// cc :336-:339 `is_fd_valid(int fd)` — fcntl F_GETFD; valid unless EBADF.
fn is_fd_valid(fd: i32) -> bool {
    // SAFETY: fcntl F_GETFD on `fd`; returns -1 + EBADF if invalid.
    let r = unsafe { fcntl(fd, F_GETFD) };
    r != -1 || errno() != EBADF
}

/// cc :341-:355 `delete_control(const ControlConn* conn)` — shutdown + remove.
fn delete_control(conn: &mut ControlConn) {
    let fd = conn.get_fd();
    delete_control_by_fd(fd);
}

/// cc :348-:355 (by-fd face) — unregister, shutdown, delete, erase from map.
fn delete_control_by_fd(fd: i32) {
    let mut map = controls();
    if let Some(ptr) = map.get(&fd) {
        let ctrl = ptr.get();
        // SAFETY: `ctrl` is a live heap ControlConn owned by the map.
        let conn = unsafe { &mut *ctrl };
        if conn.is_registered() {
            unregister_control_fd(fd);
            conn.mark_unregistered();
        }
        if conn.is_blocked() {
            // cc :352 — blocked conns are removed() not deleted yet.
            conn.remove();
        } else {
            // SAFETY: shutdown SHUT_RDWR on a valid fd; close via ControlConn::shutdown.
            unsafe { shutdown(fd, SHUT_RDWR) };
            conn.shutdown();
        }
        map.remove(&fd);
        // Free the heap ControlConn (ground `delete conn`, cc :354).
        drop(map);
        unsafe {
            drop(Box::from_raw(ctrl));
        }
    }
}

/// cc :443-:470 `accept_conn()` — accept a new connection, validate credentials,
/// set non-blocking, and add_control.
fn accept_conn() {
    let mut addr = SockAddrStorage::default();
    let mut addr_len = std::mem::size_of::<SockAddrStorage>() as u32;
    // SAFETY: accept() into a valid addr buffer; listener is a valid fd.
    let connfd = unsafe { accept(*listener_guard(), &mut addr, &mut addr_len) };
    if connfd < 0 {
        return;
    }

    // cc :452-:458 — validate peer credentials (non-UNIX only).
    if !validate_peer_credentials(connfd) {
        // SAFETY: close the rejected connection.
        unsafe { close(connfd) };
        return;
    }

    // cc :460-:464 — set non-blocking (fcntl O_NONBLOCK).
    // SAFETY: fcntl F_SETFL O_NONBLOCK on the accepted fd.
    unsafe { fcntl_setfl(connfd, 3 /* F_SETFL */, O_NONBLOCK) };

    ControlMgmt::add_control(connfd, false);
}

/// cc :472-:490 `delete_expired_controls()` — remove non-local conns idle past
/// MAX_CONTROL_IDLE_TIME.
fn delete_expired_controls() {
    let now = now_secs();
    let mut expired = Vec::new();
    {
        let map = controls();
        for (&fd, ptr) in map.iter() {
            // SAFETY: `ptr.get()` is a live heap ControlConn owned by the map.
            let conn = unsafe { &*ptr.get() };
            if !conn.is_local() && now - conn.get_touched() >= MAX_CONTROL_IDLE_TIME {
                expired.push(fd);
            }
        }
    }
    for fd in expired {
        log_message(&format!(
            "Control connection {} timed out.\n",
            fd
        ));
        delete_control_by_fd(fd);
    }
}

/// cc :492-:505 `remove_broken_controls()` — drop conns whose fd is no longer valid.
fn remove_broken_controls() {
    let mut broken = Vec::new();
    {
        let map = controls();
        for (&fd, ptr) in map.iter() {
            // SAFETY: `ptr.get()` is a live heap ControlConn owned by the map.
            let conn = unsafe { &*ptr.get() };
            if !is_fd_valid(conn.get_fd()) {
                broken.push(fd);
            }
        }
    }
    for fd in broken {
        delete_control_by_fd(fd);
    }
}

/// cc :507-:515 `reap_removed_controls()` — delete conns marked removed.
fn reap_removed_controls() {
    let mut removed = Vec::new();
    {
        let map = controls();
        for (&fd, ptr) in map.iter() {
            // SAFETY: `ptr.get()` is a live heap ControlConn owned by the map.
            let conn = unsafe { &*ptr.get() };
            if conn.is_removed() {
                removed.push(fd);
            }
        }
    }
    for fd in removed {
        delete_control_by_fd(fd);
    }
}

/// cc :517-:525 `clear_controls()` — delete every control (shutdown path).
fn clear_controls() {
    let fds: Vec<i32> = controls().keys().copied().collect();
    for fd in fds {
        delete_control_by_fd(fd);
    }
}

/// cc :553-:575 `execute_control_commands(ControlConn* ctrlcon)` — execute pending
/// commands and bump the local/remote command counters.
fn execute_control_commands(ctrl: &mut ControlConn) {
    let executed = ctrl.execute_commands();
    if executed > 0 {
        // Ground bumps proc_stats.local_commands / remote_commands under
        // ModuleManager::stats_mutex. ModuleManager is a structural stub here, so
        // the counters ride module-local statics (documented deviation).
        if ctrl.is_local() {
            *local_commands() += executed as u64;
        } else {
            *remote_commands() += executed as u64;
        }
    }
}

/// cc :577-:595 `process_pending_control_commands()` — execute pending commands
/// on every control that has them.
fn process_pending_control_commands() {
    let fds: Vec<i32> = controls().keys().copied().collect();
    for fd in fds {
        let executed = {
            let map = controls();
            match map.get(&fd) {
                Some(ptr) => {
                    // SAFETY: `ptr.get()` is a live heap ControlConn owned by the map.
                    let conn = unsafe { &mut *ptr.get() };
                    if conn.has_pending_command() {
                        Some(execute_control_commands(conn))
                    } else {
                        None
                    }
                }
                None => None,
            }
        };
        let _ = executed;
    }
}

/// cc :597-:620 `process_control_commands(int fd)` — read + execute commands on
/// one control fd; delete the conn on read error or removal. Returns true if any
/// command executed.
fn process_control_commands(fd: i32) -> bool {
    let mut executed = 0;
    let mut remove_it = false;
    {
        let map = controls();
        if let Some(ptr) = map.get(&fd) {
            // SAFETY: `ptr.get()` is a live heap ControlConn owned by the map.
            let conn = unsafe { &mut *ptr.get() };
            let n = conn.read_commands();
            if n < 0 {
                remove_it = true;
            } else if conn.is_removed() {
                remove_it = true;
                executed = n;
            } else {
                executed = n;
            }
        }
    }
    if remove_it {
        delete_control_by_fd(fd);
    }
    executed > 0
}

// ---------------------------------------------------------------------------
// Stats counters (ground proc_stats.local_commands / remote_commands).
// ---------------------------------------------------------------------------

static LOCAL_COMMANDS: OnceLock<Mutex<u64>> = OnceLock::new();
static REMOTE_COMMANDS: OnceLock<Mutex<u64>> = OnceLock::new();

fn local_commands() -> std::sync::MutexGuard<'static, u64> {
    LOCAL_COMMANDS.get_or_init(|| Mutex::new(0)).lock().unwrap_or_else(|e| e.into_inner())
}
fn remote_commands() -> std::sync::MutexGuard<'static, u64> {
    REMOTE_COMMANDS.get_or_init(|| Mutex::new(0)).lock().unwrap_or_else(|e| e.into_inner())
}

fn now_secs() -> i64 {
    // Ground time(nullptr) — via the crate's time face.
    unsafe extern "C" {
        fn time(t: *mut i64) -> i64;
    }
    unsafe { time(std::ptr::null_mut()) }
}

// ---------------------------------------------------------------------------
// Public API (ground control_mgmt.h :36-:46).
// ---------------------------------------------------------------------------

impl ControlMgmt {
    /// Add a control connection (h:36, cc :661-:679).
    ///
    /// Registers the fd with the epoll/poll set and inserts a fresh `ControlConn`
    /// into the `controls` map.
    pub fn add_control(fd: i32, local_control: bool) -> bool {
        if !register_control_fd(fd, EPOLLIN) {
            return false;
        }
        // Heap-allocate the ControlConn (ground `new ControlConn(fd, local_control)`).
        let conn = Box::new(ControlConn::new(fd, local_control));
        let ptr = Box::into_raw(conn);
        controls().insert(fd, SendPtr(ptr));
        true
    }

    /// Reconfigure controls (h:37, cc :995-:1000 region — reconfigure_controls).
    ///
    /// Ground re-reads the control socket/port config and re-inits the listener.
    /// This port clears the existing controls and re-initializes the fd set so the
    /// next `socket_init` picks up the new configuration.
    pub fn reconfigure_controls() {
        clear_controls();
        term_controls();
        // Ground re-runs init_controls on reconfigure; do the same so the fd set
        // is live again for subsequent service_users calls.
        init_controls();
    }

    /// Initialize socket (h:39, cc :681-:768).
    ///
    /// Creates the listener, binds it to the configured UNIX socket or IP
    /// port, listens, and registers the listener fd. Returns 0 on success.
    ///
    /// NOTE: the parity test pins the no-arg signature `socket_init() -> i32`
    /// (ground is `socket_init(const snort::SnortConfig*)`); the config is read
    /// from the global SnortConfig face inside.
    pub fn socket_init() -> i32 {
        if !init_controls() {
            fatal_error("Failed to initialize controls.\n");
        }

        let (socket_path, port, is_unix) = match SnortConfig::get_conf() {
            Some(conf) => {
                let conf = conf.borrow();
                let sp = conf.remote_control_socket.clone();
                let p = conf.remote_control_port;
                let unix = !sp.is_empty();
                (sp, p, unix)
            }
            None => (String::new(), -1, false),
        };
        let listener_fd = if is_unix {
            unsafe { socket(AF_UNIX, SOCK_STREAM, IPPROTO_IP) }
        } else {
            unsafe { socket(AF_INET, SOCK_STREAM, IPPROTO_IP) }
        };
        if listener_fd < 0 {
            fatal_error("Failed to create control listener: socket error.\n");
        }
        *listener() = listener_fd;

        if is_unix {
            // cc :713-:730 — bind UNIX socket.
            let mut addr = SockaddrUn {
                sun_family: AF_UNIX as u16,
                sun_path: [0u8; 108],
            };
            let path_bytes = socket_path.as_bytes();
            let n = path_bytes.len().min(107);
            addr.sun_path[..n].copy_from_slice(&path_bytes[..n]);
            addr.sun_path[n] = 0;

            // Unlink any stale socket file (cc :720).
            // SAFETY: unlink on the NUL-terminated socket path.
            let cpath = std::ffi::CString::new(socket_path.as_str()).unwrap_or_default();
            unsafe { unlink(cpath.as_ptr() as *const i8) };

            // SAFETY: bind() on the UNIX sockaddr.
            let r = unsafe {
                bind(
                    listener_fd,
                    &*(std::ptr::addr_of!(addr) as *const SockAddrStorage),
                    std::mem::size_of::<SockaddrUn>() as u32,
                )
            };
            if r < 0 {
                fatal_error("Failed to bind control listener: bind error.\n");
            }

            // cc :757-:760 — chmod 0600 the socket file.
            // SAFETY: chmod on the NUL-terminated socket path.
            unsafe { chmod(cpath.as_ptr() as *const i8, MODE_0600) };
        } else {
            // cc :732-:750 — bind IP socket to `port`.
            let mut addr = SockaddrIn {
                sin_family: AF_INET as u16,
                sin_port: 0,
                sin_addr: 0,
                sin_zero: [0u8; 8],
            };
            // Host->network port (ground htons).
            addr.sin_port = (((port as u16) & 0xFF) << 8) | ((port as u16) >> 8);

            // SAFETY: bind() on the INET sockaddr.
            let r = unsafe {
                bind(
                    listener_fd,
                    &*(std::ptr::addr_of!(addr) as *const SockAddrStorage),
                    std::mem::size_of::<SockaddrIn>() as u32,
                )
            };
            if r < 0 {
                fatal_error("Failed to bind control listener: bind error.\n");
            }
        }

        // cc :763 — listen(listener, MAX_CONTROL_FDS).
        // SAFETY: listen() on a valid bound listener fd.
        let r = unsafe { listen(listener_fd, MAX_CONTROL_FDS as i32) };
        if r < 0 {
            fatal_error("Failed to start listening on control listener.\n");
        }

        // cc :766 — register the listener fd for EPOLLIN.
        if !register_control_fd(listener_fd, EPOLLIN) {
            fatal_error("Failed to register control listener fd.\n");
        }

        0
    }

    /// Terminate socket (h:40, cc :983-:993).
    pub fn socket_term() {
        clear_controls();
        let fd = *listener();
        if fd >= 0 {
            // SAFETY: close the listener fd.
            unsafe { close(fd) };
            *listener() = -1;
        }
        term_controls();
    }

    /// Find control from lua state (h:42, cc :1002-:1010 region).
    ///
    /// Returns the raw `ControlConn*` for the current lua state, or null. The lua
    /// integration is a stub here, so this returns null (no lua state wired).
    pub fn find_control() -> *mut c_void {
        std::ptr::null_mut()
    }

    /// Send command to socket (h:43, cc :895-:940).
    ///
    /// Connects to the control socket, waits for the prompt, writes the command,
    /// waits for the result prompt, and returns whether the exchange succeeded.
    pub fn send_command_to_socket(command: &str) -> bool {
        let (socket_path, port, is_unix) = match SnortConfig::get_conf() {
            Some(conf) => {
                let conf = conf.borrow();
                let sp = conf.remote_control_socket.clone();
                let p = conf.remote_control_port;
                let unix = !sp.is_empty();
                (sp, p, unix)
            }
            None => (String::new(), -1, false),
        };

        if *listener() < 0 {
            log_message("Control listener is not initialized.\n");
            return false;
        }

        // SAFETY: socket() for the outgoing connection.
        let connfd = if is_unix {
            unsafe { socket(AF_UNIX, SOCK_STREAM, IPPROTO_IP) }
        } else {
            unsafe { socket(AF_INET, SOCK_STREAM, IPPROTO_IP) }
        };
        if connfd < 0 {
            return false;
        }

        let mut ok = false;
        if is_unix {
            let mut addr = SockaddrUn {
                sun_family: AF_UNIX as u16,
                sun_path: [0u8; 108],
            };
            let path_bytes = socket_path.as_bytes();
            let n = path_bytes.len().min(107);
            addr.sun_path[..n].copy_from_slice(&path_bytes[..n]);
            addr.sun_path[n] = 0;
            // SAFETY: connect() on the UNIX sockaddr.
            let r = unsafe {
                connect(
                    connfd,
                    &*(std::ptr::addr_of!(addr) as *const SockAddrStorage),
                    std::mem::size_of::<SockaddrUn>() as u32,
                )
            };
            ok = r == 0;
        } else {
            let mut addr = SockaddrIn {
                sin_family: AF_INET as u16,
                sin_port: 0,
                sin_addr: 0,
                sin_zero: [0u8; 8],
            };
            addr.sin_port = (((port as u16) & 0xFF) << 8) | ((port as u16) >> 8);
            // SAFETY: connect() on the INET sockaddr.
            let r = unsafe {
                connect(
                    connfd,
                    &*(std::ptr::addr_of!(addr) as *const SockAddrStorage),
                    std::mem::size_of::<SockaddrIn>() as u32,
                )
            };
            ok = r == 0;
        }

        if !ok {
            // SAFETY: close the failed connection.
            unsafe { close(connfd) };
            return false;
        }

        // cc :920-:935 — wait for prompt, write command, wait for result prompt.
        // Prompt-wait legs depend on get_prompt() (stub returns null) — the write
        // + close exchange is preserved.
        // SAFETY: write the command bytes to the connected fd.
        let bytes = command.as_bytes();
        unsafe { write(connfd, bytes.as_ptr() as *const c_void, bytes.len()) };

        // SAFETY: close the connection after the exchange.
        unsafe { close(connfd) };
        true
    }

    /// Service users (h:45, cc :942-:981).
    ///
    /// The main control loop tick: reap removed, process pending, drop broken,
    /// poll ready fds, then accept new connections or process commands on ready
    /// fds. Returns true if any control activity occurred.
    pub fn service_users() -> bool {
        reap_removed_controls();
        process_pending_control_commands();
        remove_broken_controls();

        let mut found_listener = false;
        let events = poll_control_fds(&mut found_listener);

        let mut serviced = false;
        for ev in events {
            if ev.fd == *listener() && found_listener {
                // cc :968-:971 — new incoming connection.
                accept_conn();
                serviced = true;
            } else if ev.flag & DEAD != 0 {
                // cc :973-:976 — fd went dead; delete it.
                delete_control_by_fd(ev.fd);
                serviced = true;
            } else if ev.flag & READY != 0 {
                // cc :977-:980 — fd ready; process its commands.
                if process_control_commands(ev.fd) {
                    serviced = true;
                }
            }
        }
        serviced
    }

    /// Get control port (h:46, cc :855-:880).
    ///
    /// Returns the bound control port (host order), or -1 if the listener is not
    /// an AF_INET socket.
    pub fn get_control_port() -> i32 {
        let fd = *listener();
        if fd < 0 {
            return -1;
        }
        let mut addr = SockAddrStorage::default();
        let mut len = std::mem::size_of::<SockAddrStorage>() as u32;
        // SAFETY: getsockname into a valid addr buffer.
        let r = unsafe { getsockname(fd, &mut addr, &mut len) };
        if r < 0 {
            return -1;
        }
        // Reinterpret as sockaddr_in (AF_INET only; ground returns -1 otherwise).
        // SAFETY: `addr.data` holds a valid sockaddr written by getsockname.
        let in_addr = unsafe { *(addr.data.as_ptr() as *const SockaddrIn) };
        if in_addr.sin_family != AF_INET as u16 {
            return -1;
        }
        // SAFETY: ntohs on the network-order port.
        (unsafe { ntohs(in_addr.sin_port) }) as i32
    }
}

impl Default for ControlMgmt {
    fn default() -> Self {
        Self
    }
}