//! `pub_sub/quic_events.h` (68 L, md5 `63f9e77510567fa066e80836f9512e46`).
//!
//! QUIC events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/quic_events.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :33, :46) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::PubKey quic_logging_pub_key` (ground :30) — NOT landed (needs data_bus).

/// `QuicLoggingEventIds` (quic_events.h:26-30).
/// QUIC logging event IDs (C++ enum `: unsigned`).
pub struct QuicLoggingEventIds;

impl QuicLoggingEventIds {
    pub const QUIC_CLIENT_HELLO_EVENT: u32 = 0;
    pub const QUIC_HANDSHAKE_COMPLETE_EVENT: u32 = 1;
    pub const QUIC_MAX_EVENT: u32 = 2;
}

/// `QuicClientHelloEvent` (quic_events.h:33-42).
/// Abstract class (ground has 5 pure virtuals) — NOT landable as concrete Rust; faces listed as trait stubs.
/// Inherits from `snort::DataEvent` — base NOT landed.
pub trait QuicClientHelloEvent {
    /// `get_version` (quic_events.h:37).
    fn get_version(&self) -> &str;
    /// `get_client_initial_dcid` (quic_events.h:38).
    fn get_client_initial_dcid(&self) -> &str;
    /// `get_client_scid` (quic_events.h:39).
    fn get_client_scid(&self) -> &str;
    /// `get_server_name` (quic_events.h:40).
    fn get_server_name(&self) -> &str;
    /// `get_client_protocol` (quic_events.h:41).
    fn get_client_protocol(&self) -> &str;
}

/// `QuicHandshakeCompleteEvent` (quic_events.h:46-63).
/// Abstract class (ground has 7 pure virtuals + 1 virtual) — NOT landable as concrete Rust; faces listed as trait stubs.
/// Inherits from `snort::DataEvent` — base NOT landed.
pub trait QuicHandshakeCompleteEvent {
    /// `supersede` (quic_events.h:51) — Returns true if this event's data should override fields already populated by a preceding QuicClientHelloEvent on the same flow.
    fn supersede(&self) -> bool {
        false
    }

    /// `get_version` (quic_events.h:53).
    fn get_version(&self) -> &str;
    /// `get_client_initial_dcid` (quic_events.h:54).
    fn get_client_initial_dcid(&self) -> &str;
    /// `get_client_scid` (quic_events.h:55).
    fn get_client_scid(&self) -> &str;
    /// `get_server_name` (quic_events.h:56).
    fn get_server_name(&self) -> &str;
    /// `get_client_protocol` (quic_events.h:57).
    fn get_client_protocol(&self) -> &str;
    /// `get_server_scid` (quic_events.h:58).
    fn get_server_scid(&self) -> &str;
    /// `get_history` (quic_events.h:59).
    fn get_history(&self) -> &str;
}