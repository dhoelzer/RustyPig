//! `pub_sub/ssl_events.h` (95 L, md5 `8be83bd1d3c68c3ec45f5c9ea0377317`).
//!
//! SSL events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/ssl_events.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :41, :57, :74) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::Packet` (ground :43, :59, :76) — folded as raw pointer.
//! - `snort::PubKey ssl_pub_key` (ground :38) — NOT landed (needs data_bus).

use std::os::raw::c_void;

/// `SslEventIds` (ssl_events.h:25-33).
/// SSL event IDs (anonymous enum `: unsigned`).
pub struct SslEventIds;

impl SslEventIds {
    pub const CHELLO_SERVER_NAME: u32 = 0;  // sic: ground spells "CHELLO"
    pub const SERVER_COMMON_NAME: u32 = 1;
    pub const SSL_TLS_METADATA_EVENT: u32 = 2;
    pub const NUM_IDS: u32 = 3;
}

/// `SslClientHelloEvent` (ssl_events.h:41-53).
/// Inherits from `snort::DataEvent` — base NOT landed; packet folded as raw pointer.
pub struct SslClientHelloEvent {
    ch_server_name: String, // const std::string (ground :51)
    packet: *const c_void,  // const snort::Packet* (ground :52)
}

impl SslClientHelloEvent {
    /// Constructor (ground :43-45).
    pub fn new(ch_server_name: String, packet: *const c_void) -> Self {
        Self { ch_server_name, packet }
    }

    /// `get_packet` (ssl_events.h:48-49, override).
    pub fn get_packet(&self) -> *const c_void {
        self.packet
    }

    /// `get_host_name` (ssl_events.h:51).
    pub fn get_host_name(&self) -> &str {
        &self.ch_server_name
    }
}

/// `SslServerCommonNameEvent` (ssl_events.h:57-69).
/// Inherits from `snort::DataEvent` — base NOT landed; packet folded as raw pointer.
pub struct SslServerCommonNameEvent {
    server_common_name: String, // const std::string (ground :67)
    packet: *const c_void,      // const snort::Packet* (ground :68)
}

impl SslServerCommonNameEvent {
    /// Constructor (ground :59-61).
    pub fn new(server_common_name: String, packet: *const c_void) -> Self {
        Self { server_common_name, packet }
    }

    /// `get_packet` (ssl_events.h:64-65, override).
    pub fn get_packet(&self) -> *const c_void {
        self.packet
    }

    /// `get_common_name` (ssl_events.h:67).
    pub fn get_common_name(&self) -> &str {
        &self.server_common_name
    }
}

/// `SslTlsMetadataBaseEvent` (ssl_events.h:74-89).
/// Abstract class (ground has 8 pure virtuals) — NOT landable as concrete Rust; faces listed as trait stubs.
/// Inherits from `snort::DataEvent` — base NOT landed.
pub trait SslTlsMetadataBaseEvent {
    /// `get_version` (ssl_events.h:78) — host machine byte order.
    fn get_version(&self) -> i32;
    /// `get_curve` (ssl_events.h:79).
    fn get_curve(&self) -> i32;
    /// `get_cipher` (ssl_events.h:80).
    fn get_cipher(&self) -> i32;
    /// `get_server_name` (ssl_events.h:81).
    fn get_server_name(&self) -> &str;
    /// `get_subject` (ssl_events.h:82).
    fn get_subject(&self) -> &str;
    /// `get_issuer` (ssl_events.h:83).
    fn get_issuer(&self) -> &str;
    /// `get_validation_status` (ssl_events.h:84).
    fn get_validation_status(&self) -> &str;
    /// `get_module_identifier` (ssl_events.h:85).
    fn get_module_identifier(&self) -> &str;
}