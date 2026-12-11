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

/// LwState - ground: flow/flow.h:156-165 (struct LwState)
/// Rust: minimal struct for Stream integration (ipprotocol field)
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct LwState {
    /// ground: uint32_t session_flags
    pub session_flags: u32,

    /// ground: int16_t ipprotocol
    pub ipprotocol: i16,

    /// ground: SnortProtocolId snort_protocol_id
    pub snort_protocol_id: u16,

    /// ground: char direction
    pub direction: i8,

    /// ground: char ignore_direction
    pub ignore_direction: i8,
}

impl Default for LwState {
    fn default() -> Self {
        Self {
            session_flags: 0,
            ipprotocol: 0,
            snort_protocol_id: 0,
            direction: 0,
            ignore_direction: 0,
        }
    }
}

/// SnortProtocolId constants - ground: target_based/snort_protocols.h:38-44
pub const SNORT_PROTO_IP: i16 = 1;
pub const SNORT_PROTO_ICMP: i16 = 2;
pub const SNORT_PROTO_TCP: i16 = 3;
pub const SNORT_PROTO_UDP: i16 = 4;
pub const SNORT_PROTO_FILE: i16 = 5;

/// SSNFLAG_DROP_CLIENT - ground: flow/flow.h:77
pub const SSNFLAG_DROP_CLIENT: u32 = 0x00010000;

/// SSNFLAG_DROP_SERVER - ground: flow/flow.h:78
pub const SSNFLAG_DROP_SERVER: u32 = 0x00020000;

/// SSNFLAG_BLOCK - ground: flow/flow.h:97
pub const SSNFLAG_BLOCK: u32 = SSNFLAG_DROP_CLIENT | SSNFLAG_DROP_SERVER;

/// STREAM_STATE_BLOCK_PENDING - ground: flow/flow.h:107
pub const STREAM_STATE_BLOCK_PENDING: u16 = 0x0080;

/// ground: #define SSNFLAG_TIMEDOUT 0x00001000 (flow.h:71)
pub const SSNFLAG_TIMEDOUT: u32 = 0x00001000;

/// ground: #define STREAM_STATE_TIMEDOUT 0x0010 (flow.h:104)
pub const STREAM_STATE_TIMEDOUT: u16 = 0x0010;

/// ground: #define FROM_SERVER 0 (stream.h:48)
pub const FROM_SERVER: u8 = 0;
/// ground: #define FROM_CLIENT 1 (stream.h:49)
pub const FROM_CLIENT: u8 = 1;




/// Flow - ground: flow/flow.h (class Flow)
/// Rust: STUB - minimal struct to satisfy dependencies.
/// ground: enum class FlowState : uint8_t (flow.h:173-179)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FlowState {
    Setup = 0,
    Inspect = 1,
    Block = 2,
    Reset = 3,
    Allow = 4,
}

pub struct Flow {
    // Stub fields - full implementation deferred
    _placeholder: u32,

    /// ground: FlowState flow_state (flow.h - set_state, flow.h:314)
    pub flow_state: FlowState,

    /// ground: Flow* prev = nullptr (flow.h:508)
    /// Rust: raw pointer for FlowUniList integration
    pub prev: *mut Flow,

    /// ground: Flow* next = nullptr (flow.h:509)
    /// Rust: raw pointer for FlowUniList integration
    pub next: *mut Flow,

    /// ground: Session* session = nullptr (flow.h:510)
    /// Rust: raw pointer for Stream integration (cast to TcpSession in stream_impl)
    pub session: *mut TcpSession,

    /// ground: PktType pkt_type = PktType::NONE (flow.h:593)
    pub pkt_type: u8,

    /// ground: LwState ssn_state (flow.h:562)
    pub ssn_state: LwState,

    /// ground: uint16_t session_state = 0 (flow.h:590)
    pub session_state: u16,

    /// ground: uint8_t inner_client_ttl = 0 (flow.h:595)
    pub inner_client_ttl: u8,
    /// ground: uint8_t inner_server_ttl = 0 (flow.h:596)
    pub inner_server_ttl: u8,
    /// ground: uint8_t outer_client_ttl = 0 (flow.h:597)
    pub outer_client_ttl: u8,
    /// ground: uint8_t outer_server_ttl = 0 (flow.h:598)
    pub outer_server_ttl: u8,
}

impl Flow {
    /// Create a new Flow (stub)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
            prev: std::ptr::null_mut(),
            next: std::ptr::null_mut(),
            session: std::ptr::null_mut(),
            pkt_type: PktType::None as u8,
            ssn_state: LwState::default(),
            session_state: 0,
            flow_state: FlowState::Setup,
            inner_client_ttl: 0,
            inner_server_ttl: 0,
            outer_client_ttl: 0,
            outer_server_ttl: 0,
        }
    }
}

impl Default for Flow {
    fn default() -> Self {
        Self::new()
    }
}

impl Flow {
    /// ground: void set_block_flags(uint32_t drop_flags) - flow.cc
    /// Rust: stub - updates session_flags, defers update_uni_candidacy
    pub fn set_block_flags(&mut self, drop_flags: u32) {
        // ground: const uint32_t prev_session_flags = ssn_state.session_flags;
        // ground: ssn_state.session_flags |= drop_flags;
        // ground: update_uni_candidacy(prev_session_flags);
        self.ssn_state.session_flags |= drop_flags;
        // Note: update_uni_candidacy omitted - needs key and flow_con
    }

    /// ground: void disable_inspection() - flow.cc
    /// Rust: stub - not yet implemented
    pub fn disable_inspection(&mut self) {
        // ground: disables inspection for this flow
        // Note: implementation omitted - needs InspectorManager integration
    }

    /// ground: void set_state(FlowState fs) (flow.h:314-320, inline)
    /// DEV: inspected_packet_count leg deferred (flowstats not ported).
    pub fn set_state(&mut self, fs: FlowState) {
        self.flow_state = fs;
        // ground: if (fs > FlowState::INSPECT) { inspected_packet_count = min(...); }
        // DEFERRED: flowstats.client_pkts + server_pkts not ported.
    }

}

