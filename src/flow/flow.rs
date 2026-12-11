// flow - ported from flow/flow.h (637 L) - STUB
// Original: 637 lines, md5: 765663d466f59ac9af76344d4ba1de9b @ fe29cbe7403a
//
// Flow represents a network connection (TCP, UDP, ICMP, etc.).
// This is a STUB - the full Flow implementation is complex and not yet ported.
//
// Deviations (documented):
// - This is a minimal stub to satisfy dependencies.
// - Full Flow implementation deferred to future work.
// - session: *mut TcpSession added for Stream integration (ground: Session* session, flow.h:510).
// - pkt_type: u8 added for Stream integration (ground: PktType pkt_type, flow.h:593).

use crate::stream::tcp::tcp_session::TcpSession;

/// PktType - ground: framework/decode_data.h:45-48 (enum class PktType)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PktType {
    None = 0,
    Ip = 1,
    Tcp = 2,
    Udp = 3,
    Icmp = 4,
    User = 5,
    File = 6,
    Pdu = 7,
}

/// Flow - ground: flow/flow.h (class Flow)
/// Rust: STUB - minimal struct to satisfy dependencies.
pub struct Flow {
    // Stub fields - full implementation deferred
    _placeholder: u32,

    /// ground: Session* session = nullptr (flow.h:510)
    /// Rust: raw pointer for Stream integration (cast to TcpSession in stream_impl)
    pub session: *mut TcpSession,

    /// ground: PktType pkt_type = PktType::NONE (flow.h:593)
    pub pkt_type: u8,
}

impl Flow {
    /// Create a new Flow (stub)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
            session: std::ptr::null_mut(),
            pkt_type: PktType::None as u8,
        }
    }
}

impl Default for Flow {
    fn default() -> Self {
        Self::new()
    }
}
