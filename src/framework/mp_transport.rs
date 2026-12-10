//! `framework/mp_transport.h` (111 L, md5 `39774776c97587f0a594e9155d951e4d`).
//!
//! The multiprocessing transport interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/framework/mp_transport.h`.
//!
//! Deviations:
//! - The C `MPTransport` class and related interfaces — the Rust landing integrates these into this module.
//! - `SnortConfig`, `Packet`, `Pipe` — folded as raw pointers or omitted per the KD sections.
//! - `MPEventInfo`, `MPHelperFunctions` — folded as raw pointers per the KD sections.

use std::os::raw::c_void;

/// `MP_TRANSPORT_API_VERSION` (mp_transport.h:32).
pub const MP_TRANSPORT_API_VERSION: u32 = (1 << 16) | 2;

/// `MPTransportChannelStatus` (mp_transport.h:40-47).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MPTransportChannelStatus {
    #[default]
    Disconnected = 0,
    Accepting = 1,
    Connecting = 2,
    Connected = 3,
    Max = 4,
}

/// `MPTransportChannelStatusHandle` (mp_transport.h:49-66).
#[derive(Default)]
pub struct MPTransportChannelStatusHandle {
    pub id: i32,
    pub name: String,
    pub status: MPTransportChannelStatus,
}

impl MPTransportChannelStatusHandle {
    /// `get_status_string` (mp_transport.h:55-65).
    pub fn get_status_string(&self) -> &'static str {
        match self.status {
            MPTransportChannelStatus::Disconnected => "DISCONNECTED",
            MPTransportChannelStatus::Connecting => "CONNECTING",
            MPTransportChannelStatus::Connected => "CONNECTED",
            MPTransportChannelStatus::Accepting => "ACCEPTING",
            _ => "UNKNOWN",
        }
    }
}

/// `MPTransport` (mp_transport.h:68-87).
/// Abstract interface for multiprocessing transport.
pub struct MPTransport {
    // Stub: C integration point.
}

impl MPTransport {
    pub fn new() -> Self {
        Self {}
    }

    /// `configure` (mp_transport.h:75).
    pub fn configure(&mut self, _config: *mut c_void) -> bool {
        // Stub: C integration point.
        true
    }

    /// `thread_init` (mp_transport.h:76).
    pub fn thread_init(&mut self) {
        // Stub: C integration point.
    }

    /// `thread_term` (mp_transport.h:77).
    pub fn thread_term(&mut self) {
        // Stub: C integration point.
    }

    /// `init_connection` (mp_transport.h:78).
    pub fn init_connection(&mut self) {
        // Stub: C integration point.
    }

    /// `send_to_transport` (mp_transport.h:79).
    pub fn send_to_transport(&mut self, _event: *mut c_void) -> bool {
        // Stub: C integration point.
        true
    }

    /// `register_event_helpers` (mp_transport.h:80).
    pub fn register_event_helpers(&mut self, _pub_id: u32, _event_id: u32, _helper: *mut c_void) {
        // Stub: C integration point.
    }

    /// `register_receive_handler` (mp_transport.h:81).
    pub fn register_receive_handler(&mut self, _handler: *mut c_void) {
        // Stub: C integration point.
    }

    /// `unregister_receive_handler` (mp_transport.h:82).
    pub fn unregister_receive_handler(&mut self) {
        // Stub: C integration point.
    }

    /// `enable_logging` (mp_transport.h:83).
    pub fn enable_logging(&mut self) {
        // Stub: C integration point.
    }

    /// `disable_logging` (mp_transport.h:84).
    pub fn disable_logging(&mut self) {
        // Stub: C integration point.
    }

    /// `is_logging_enabled` (mp_transport.h:85).
    pub fn is_logging_enabled(&self) -> bool {
        // Stub: C integration point.
        false
    }

    /// `get_channel_status` (mp_transport.h:86).
    pub fn get_channel_status(&mut self, _size: *mut u32) -> *mut MPTransportChannelStatusHandle {
        // Stub: C integration point.
        std::ptr::null_mut()
    }
}

/// `MPTransportApi` (mp_transport.h:96-108).
/// API structure for MPTransport plugins.
#[derive(Default)]
pub struct MPTransportApi {
    pub base: *mut c_void,  // BaseApi
    pub flags: u32,
    pub pinit: Option<unsafe extern "C" fn()>,
    pub pterm: Option<unsafe extern "C" fn()>,
    pub tinit: Option<unsafe extern "C" fn(*mut MPTransport)>,
    pub tterm: Option<unsafe extern "C" fn(*mut MPTransport)>,
    pub ctor: Option<unsafe extern "C" fn(*mut c_void) -> *mut MPTransport>,
    pub dtor: Option<unsafe extern "C" fn(*mut MPTransport)>,
}
