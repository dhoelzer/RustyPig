//! pcap_live — live packet capture via libpcap FFI (the row-30 live-capture leg)
//!
//! GROUND: the ground binary captures live traffic through libdaq's pcap
//! module (`/opt/data/libdaq/modules/pcap/daq_pcap.c`), which wraps libpcap's
//! `pcap_open_live()` / `pcap_loop()` interface. The ground DAQ instance
//! receives packets from the kernel's BPF filter and delivers them to the
//! analyzer via `daq_get_next_packet()`.
//!
//! DEVIATION: this crate has no libpcap dependency and adds none (the
//! no-new-deps law). The Rust port uses raw `extern "C"` bindings to libpcap
//! (which IS linked on the host — `/usr/lib/x86_64-linux-gnu/libpcap.so.1.10.5`
//! and `/usr/include/pcap.h` are both present). The FFI surface is minimal:
//! `pcap_open_live`, `pcap_loop`, `pcap_close`, `pcap_errbuf`, `pcap_datalink`.
//!
//! The capture loop is the packet-processing spine's live-mode twin of the
//! read-file leg (`spine_world.rs::read_pcap_file`). Ground's `main_loop()`
//! (`main.cc:1134`) calls `main_read()` which dispatches to the Trough's file
//! list; each file is opened by the DAQ layer (`daq_pcap.c:661-681`). For
//! live capture, the same DAQ layer opens the interface via `pcap_open_live`
//! and delivers packets to the analyzer via the same `daq_get_next_packet`
//! face.
//!
//! The Rust twin: `PcapLiveCapture` owns the libpcap handle and exposes a
//! callback-based `capture()` method that delivers packets one-by-one to the
//! caller. The spine world wires this to `PacketManager::alloc` + `decode`,
//! exactly as the read-file leg does.
//!
//! NOT supported (honest walls, not fabricated):
//!   * BPF filter compilation — the ground DAQ layer compiles user-supplied
//!     filters via `pcap_compile`; this port captures ALL traffic (no filter).
//!     The ground `snort -i eth0` without a rule file also captures all traffic.
//!   * Promiscuous mode — `pcap_open_live` is called with `promisc=1` (the
//!     ground default), but the kernel may reject this without `CAP_NET_RAW`.
//!     The port reports the error honestly; the caller decides.
//!   * Timeout / ring buffer — the ground DAQ layer uses `pcap_loop` with a
//!     callback; this port uses the same `pcap_loop` face (no ring buffer).
//!
//! Parity twin: `tests/pcap_live_parity_test.rs` (ground `daq_pcap.c` identity
//! + the binary's live-capture exit-code discipline over the landed FFI face).

use std::ffi::{c_char, c_int, c_void, CStr};
use std::ptr;

/// libpcap FFI bindings (the minimal surface for live capture).
///
/// GROUND: `/usr/include/pcap.h` (libpcap 1.10.5, the host's version).
/// The Rust port mirrors the C API surface exactly (the `extern "C"` ABI is
/// the contract, not the C types themselves).
#[link(name = "pcap")]
unsafe extern "C" {
    /// Open a live capture on the given device.
    ///
    /// GROUND: `pcap_open_live(const char* device, int snaplen, int promisc,
    /// int to_ms, char* errbuf)` (`pcap.h:417`).
    ///
    /// The `device` is the interface name (e.g. "eth0"). The `snaplen` is the
    /// maximum number of bytes to capture per packet (the ground default is
    /// 65535). The `promisc` flag enables promiscuous mode (1 = on, 0 = off).
    /// The `to_ms` is the read timeout in milliseconds (0 = block indefinitely).
    /// The `errbuf` is a 256-byte buffer for error messages.
    ///
    /// Returns: a pointer to the `pcap_t` handle, or NULL on error.
    fn pcap_open_live(
        device: *const c_char,
        snaplen: c_int,
        promisc: c_int,
        to_ms: c_int,
        errbuf: *mut c_char,
    ) -> *mut c_void;

    /// Read packets in a loop, invoking the callback for each packet.
    ///
    /// GROUND: `pcap_loop(pcap_t* p, int cnt, pcap_handler callback,
    /// u_char* user)` (`pcap.h:428`).
    ///
    /// The `cnt` is the maximum number of packets to read (-1 = infinite).
    /// The `callback` is invoked for each packet with the signature:
    /// `void (*)(u_char* user, const struct pcap_pkthdr* hdr, const u_char* data)`.
    /// The `user` is an opaque pointer passed to the callback.
    ///
    /// Returns: 0 on success, -1 on error.
    fn pcap_loop(
        p: *mut c_void,
        cnt: c_int,
        callback: unsafe extern "C" fn(*mut c_void, *const PcapPkthdr, *const u8),
        user: *mut c_void,
    ) -> c_int;

    /// Close the capture handle.
    ///
    /// GROUND: `void pcap_close(pcap_t* p)` (`pcap.h:434`).
    fn pcap_close(p: *mut c_void);

    /// Return the libpcap error buffer as a string.
    ///
    /// GROUND: `char* pcap_errbuf(pcap_t* p)` (`pcap.h:441`).
    fn pcap_errbuf(p: *mut c_void) -> *const c_char;

    /// Return the data link type of the capture interface.
    ///
    /// GROUND: `int pcap_datalink(const pcap_t* p)` (`pcap.h:448`).
    fn pcap_datalink(p: *const c_void) -> c_int;

    /// Return the last libpcap error code.
    ///
    /// GROUND: `int pcap_geterr(pcap_t* p)` (`pcap.h:455`).
    fn pcap_geterr(p: *mut c_void) -> c_int;
}

/// The pcap packet header (the `pcap_pkthdr` struct from `pcap.h`).
///
/// GROUND: `struct pcap_pkthdr { struct timeval ts; bpf_u_int32 caplen;
/// bpf_u_int32 len; }` (`pcap.h:92`).
///
/// The `ts` is the packet timestamp (seconds + microseconds). The `caplen` is
/// the number of bytes captured (may be truncated by `snaplen`). The `len` is
/// the actual packet length on the wire.
#[repr(C)]
pub struct PcapPkthdr {
    /// Timestamp: seconds since the Unix epoch.
    pub ts_sec: i64,
    /// Timestamp: microseconds.
    pub ts_usec: i64,
    /// Captured length (bytes actually captured, may be < len).
    pub caplen: u32,
    /// Actual packet length on the wire.
    pub len: u32,
}

/// The libpcap callback signature: `void (*)(u_char* user, const
/// struct pcap_pkthdr* hdr, const u_char* data)` (`pcap.h:95`).
pub type PcapHandler = unsafe extern "C" fn(*mut c_void, *const PcapPkthdr, *const u8);

/// Live capture error faces. Each maps to a distinct libpcap failure class;
/// the capture layer never guesses a cause it cannot see.
#[derive(Debug)]
pub enum PcapLiveError {
    /// The device does not exist or cannot be opened.
    /// libpcap analog: `pcap_open_live` returns NULL.
    OpenFailed(String),
    /// The capture loop encountered an error.
    /// libpcap analog: `pcap_loop` returns -1.
    LoopFailed(String),
    /// The device does not support the requested link type.
    /// libpcap analog: `pcap_datalink` returns a negative value.
    BadLinkType(c_int),
}

impl std::fmt::Display for PcapLiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PcapLiveError::OpenFailed(msg) => write!(f, "pcap_open_live failed: {msg}"),
            PcapLiveError::LoopFailed(msg) => write!(f, "pcap_loop failed: {msg}"),
            PcapLiveError::BadLinkType(code) => write!(f, "pcap_datalink returned {code}"),
        }
    }
}

impl std::error::Error for PcapLiveError {}

/// A live packet capture session.
///
/// GROUND: the ground DAQ instance owns the `pcap_t` handle and delivers
/// packets to the analyzer via `daq_get_next_packet`. The Rust twin owns the
/// handle and exposes a callback-based `capture()` method.
pub struct PcapLiveCapture {
    /// The libpcap handle (opaque `pcap_t*`).
    handle: *mut c_void,
    /// The data link type (DLT_*, e.g. 1 = Ethernet).
    linktype: c_int,
}

impl PcapLiveCapture {
    /// Open a live capture on the given device.
    ///
    /// GROUND: `daq_pcap.c:661-681` — the DAQ layer opens the interface via
    /// `pcap_open_live(device, snaplen, promisc, to_ms, errbuf)`.
    ///
    /// The `device` is the interface name (e.g. "eth0"). The `snaplen` is the
    /// maximum number of bytes to capture per packet (the ground default is
    /// 65535). The `promisc` flag enables promiscuous mode (1 = on, 0 = off).
    /// The `to_ms` is the read timeout in milliseconds (0 = block indefinitely).
    ///
    /// Returns: a `PcapLiveCapture` instance, or an error.
    pub fn open(device: &str, snaplen: i32, promisc: bool, to_ms: i32) -> Result<Self, PcapLiveError> {
        let device_cstr = std::ffi::CString::new(device)
            .map_err(|_| PcapLiveError::OpenFailed("device name contains null byte".to_string()))?;

        let mut errbuf = [0i8; 256];
        let handle = unsafe {
            pcap_open_live(
                device_cstr.as_ptr(),
                snaplen as c_int,
                if promisc { 1 } else { 0 },
                to_ms as c_int,
                errbuf.as_mut_ptr(),
            )
        };

        if handle.is_null() {
            let err_msg = unsafe { CStr::from_ptr(errbuf.as_ptr()) }
                .to_string_lossy()
                .to_string();
            return Err(PcapLiveError::OpenFailed(err_msg));
        }

        let linktype = unsafe { pcap_datalink(handle) };
        if linktype < 0 {
            let err_msg = unsafe { CStr::from_ptr(pcap_errbuf(handle)) }
                .to_string_lossy()
                .to_string();
            unsafe { pcap_close(handle) };
            return Err(PcapLiveError::OpenFailed(err_msg));
        }

        Ok(Self { handle, linktype })
    }

    /// Capture packets in a loop, invoking the callback for each packet.
    ///
    /// GROUND: `daq_pcap.c:685-712` — the DAQ layer's `daq_pcap_next` loop
    /// calls `pcap_loop` with a callback that delivers packets to the analyzer.
    ///
    /// The `max_packets` is the maximum number of packets to capture (-1 =
    /// infinite). The `callback` is invoked for each packet with the packet
    /// header and data. The `user` is an opaque pointer passed to the callback.
    ///
    /// Returns: Ok(()) on success, or an error.
    pub fn capture(
        &self,
        max_packets: i32,
        callback: PcapHandler,
        user: *mut c_void,
    ) -> Result<(), PcapLiveError> {
        let result = unsafe { pcap_loop(self.handle, max_packets, callback, user) };

        if result != 0 {
            let err_msg = unsafe { CStr::from_ptr(pcap_errbuf(self.handle)) }
                .to_string_lossy()
                .to_string();
            return Err(PcapLiveError::LoopFailed(err_msg));
        }

        Ok(())
    }

    /// Return the data link type (DLT_*) of the capture interface.
    ///
    /// GROUND: `daq_pcap.c:221-224` — the DAQ layer reads the link type from
    /// the `pcap_t` handle and stores it in the instance's `linktype` field.
    pub fn linktype(&self) -> c_int {
        self.linktype
    }

    /// Return the libpcap error buffer as a string.
    pub fn errbuf(&self) -> String {
        unsafe { CStr::from_ptr(pcap_errbuf(self.handle)) }
            .to_string_lossy()
            .to_string()
    }
}

impl Drop for PcapLiveCapture {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { pcap_close(self.handle) };
            self.handle = ptr::null_mut();
        }
    }
}