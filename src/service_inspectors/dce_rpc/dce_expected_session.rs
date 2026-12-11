#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
// dce_expected_session - ported from service_inspectors/dce_rpc/dce_expected_session.cc (88 L) + .h (87 L)
// Original: 175 lines total, md5: cc904226793e00b242c09738f7b0e222 (.cc) / 0ec8610a91a321e2ff5bab4883940ca3 (.h) @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses virtual create_expected_session_impl; Rust uses enum dispatch (no vtables)
// - ground uses PigPen::get_inspector for module lookup; Rust integration deferred
// - ground uses Stream::set_snort_protocol_id_expected; Rust Stream stub lacks this API
// - ground uses DataBus::publish for pub/sub; Rust integration deferred
// - ground uses memset for zero-init; Rust uses Default trait
// - ground uses raw pointers (SfIp*, Packet*); Rust uses references

use super::dce_common::{Dce2CommonProtoConf, Dce2Policy};

// IP protocol enum (ground target_based/snort_protocols.h)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IpProtocol {
    Unknown = 0,
    Tcp = 6,
    Udp = 17,
}

// Packet type enum (ground target_based/snort_protocols.h)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PktType {
    Unknown = 0,
    Tcp = 1,
    Udp = 2,
}

// Snort protocol ID (ground target_based/snort_protocols.h)
pub type SnortProtocolId = u32;
pub const UNKNOWN_PROTOCOL_ID: SnortProtocolId = 0;

// Expected session manager base (ground dce_expected_session.h:35-65)
/// DceExpSsnManager - base class for expected session management
/// Ground: virtual create_expected_session_impl dispatch
/// Rust: enum-based dispatch (TransportManager::Tcp or TransportManager::Udp)
#[derive(Debug)]
pub enum TransportManager {
    Tcp(DceTcpExpSsnManager),
    // Udp variant deferred - ground has no UDP expected session manager
}

impl TransportManager {
    pub fn get_proto_id(&self) -> SnortProtocolId {
        match self {
            TransportManager::Tcp(tm) => tm.proto_id,
        }
    }

    pub fn set_proto_id(&mut self, id: SnortProtocolId) {
        match self {
            TransportManager::Tcp(tm) => tm.proto_id = id,
        }
    }

    pub fn get_ip_proto(&self) -> IpProtocol {
        match self {
            TransportManager::Tcp(tm) => tm.proto,
        }
    }

    pub fn get_pkt_type(&self) -> PktType {
        match self {
            TransportManager::Tcp(tm) => tm.pkt_type,
        }
    }

    /// Create expected session (ground dce_expected_session.cc:32-55)
    /// Ground: static method, uses PigPen to find inspector, creates session via Stream
    /// Rust: integration deferred - would need PigPen, Stream::set_snort_protocol_id_expected, DataBus::publish
    pub fn create_expected_session(
        &self,
        _ept_ip: &[u8],
        _ept_port: u16,
        _mod_name: &str,
    ) -> bool {
        // Deferred: would call Dce2Tcp inspector's ESM, then Stream::set_snort_protocol_id_expected
        // For now: no-op, return success
        true
    }

    /// Create expected session implementation (ground dce_expected_session.h:55-58, .cc:57-88)
    /// Ground: virtual method, creates Dce2TcpFlowData, initializes CO tracker, sets up Stream
    /// Rust: TCP variant only (ground has no UDP expected session)
    pub fn create_expected_session_impl(
        &self,
        _src_ip: &[u8],
        _src_port: u16,
        _dst_ip: &[u8],
        _dst_port: u16,
    ) -> i32 {
        match self {
            TransportManager::Tcp(tm) => tm.create_expected_session_impl(),
        }
    }
}

// TCP expected session manager (ground dce_expected_session.h:67-85, .cc:57-88)
/// DceTcpExpSsnManager - TCP-specific expected session manager
/// Ground: inherits DceExpSsnManager, creates Dce2TcpFlowData with CO tracker
/// Rust: owned struct, stores config reference
#[derive(Debug)]
pub struct DceTcpExpSsnManager {
    proto_id: SnortProtocolId,
    proto: IpProtocol,
    pkt_type: PktType,
    /// Ground: const dce2TcpProtoConf& pc (reference to config)
    /// Rust: owned copy of config
    config: Dce2CommonProtoConf,
}

impl DceTcpExpSsnManager {
    /// Constructor (ground dce_expected_session.cc:57-58)
    /// Ground: DceTcpExpSsnManager(const dce2TcpProtoConf& config)
    pub fn new(config: &Dce2CommonProtoConf) -> Self {
        Self {
            proto_id: UNKNOWN_PROTOCOL_ID,
            proto: IpProtocol::Tcp,
            pkt_type: PktType::Tcp,
            config: config.clone(),
        }
    }

    /// Create expected session implementation (ground dce_expected_session.cc:60-88)
    /// Ground: creates Dce2TcpFlowData, initializes CO tracker, calls Stream::set_snort_protocol_id_expected
    /// Rust: integration deferred - would need Dce2TcpFlowData, Stream API, DataBus
    fn create_expected_session_impl(&self) -> i32 {
        // Deferred: would create Dce2TcpFlowData, initialize CO tracker, set up Stream
        // For now: return success (0)
        0
    }
}

/// Expected session event (ground pub_sub/dcerpc_events.h, referenced in .cc:48)
/// Ground: DceExpectedSessionEvent struct for pub/sub
/// Rust: placeholder struct
#[derive(Debug, Clone)]
pub struct DceExpectedSessionEvent {
    pub src_ip: [u8; 16],
    pub src_port: u16,
    pub dst_ip: [u8; 16],
    pub dst_port: u16,
    pub proto: IpProtocol,
    pub protocol_id: SnortProtocolId,
}

/// Initialize expected session manager (ground dce_expected_session.h constructor)
pub fn dce_expected_session_init(config: &Dce2CommonProtoConf) -> TransportManager {
    TransportManager::Tcp(DceTcpExpSsnManager::new(config))
}

/// Get expected session policy (ground dce_expected_session.cc:76)
/// Ground: client_policy = DCE2_POLICY__WINXP
pub fn dce_expected_session_get_client_policy() -> Dce2Policy {
    Dce2Policy::WinXP
}

/// Get expected session transport type (ground dce_expected_session.cc:75)
/// Ground: trans = DCE2_TRANS_TYPE__TCP
pub fn dce_expected_session_get_trans_type() -> u8 {
    1  // DCE2_TRANS_TYPE__TCP
}
