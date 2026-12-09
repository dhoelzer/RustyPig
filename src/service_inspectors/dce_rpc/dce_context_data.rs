// dce_context_data - ported from service_inspectors/dce_rpc/dce_context_data.cc (162 L) + .h (53 L)
// Original: 215 lines total, md5: d1ca33f7e008d9d2d51dd2501c4fcaf8 (.cc) / c76ec9a450306b872c3c5b60f0970439 (.h) @ fe29cbe7403a
//
// Deviations (documented):
// - ground inherits snort::IpsContextData; Rust has no IpsContextData port yet
// - ground uses DetectionEngine::get_data(ips_id, p->context); Rust integration deferred
// - ground uses raw pointers (DCE2_Roptions*, DceContextData*); Rust uses owned structs
// - ground uses static class members (smb_ips_id, tcp_ips_id, udp_ips_id); Rust uses thread_local!
// - ground uses assert(p); Rust uses debug_assert!
// - ground uses get_dce2_trans_type(p) helper; Rust integration deferred

/// DCE2 transport type enum (ground dce_utils.h)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Dce2TransType {
    Unknown = 0,
    Tcp = 1,
    Udp = 2,
    // SMB is a pseudo-transport for DCE2_TRANS_TYPE__SMB
    Smb = 3,
}

impl Default for Dce2TransType {
    fn default() -> Self {
        Dce2TransType::Unknown
    }
}

/// DCE2 runtime options placeholder (ground dce_utils.h: DCE2_Roptions)
/// Ground: full struct with fragment tracking, defrag, etc.
/// Rust: minimal placeholder
#[derive(Debug, Clone, Default)]
pub struct Dce2Roptions {
    // Placeholder fields - full port deferred
    pub max_frag_len: u16,
    pub disable_defrag: bool,
}

/// DCE2 session data placeholder (ground dce_utils.h: DCE2_SsnData)
/// Ground: full session state with CO tracker, file trackers, etc.
/// Rust: minimal placeholder
#[derive(Debug, Clone, Default)]
pub struct Dce2SsnData {
    pub trans: Dce2TransType,
    pub server_policy: u8,
    pub client_policy: u8,
}

/// Thread-local IPS IDs (ground dce_context_data.cc:31-33: static unsigned smb_ips_id, tcp_ips_id, udp_ips_id)
thread_local! {
    static SMB_IPS_ID: std::cell::Cell<u32> = std::cell::Cell::new(0);
    static TCP_IPS_ID: std::cell::Cell<u32> = std::cell::Cell::new(0);
    static UDP_IPS_ID: std::cell::Cell<u32> = std::cell::Cell::new(0);
}

/// DceContextData - context data for DCE/RPC inspectors (ground dce_context_data.h:27-51)
/// Ground: inherits snort::IpsContextData, stores current_ropts and no_inspect
/// Rust: owned struct, thread_local IPS IDs, no inheritance yet
#[derive(Debug, Clone, Default)]
pub struct DceContextData {
    /// Ground: DCE2_Roptions* current_ropts = nullptr (raw pointer, manual delete)
    /// Rust: owned Option (RAII auto-cleanup)
    pub current_ropts: Option<Dce2Roptions>,
    /// Ground: bool no_inspect = false
    pub no_inspect: bool,
}

impl DceContextData {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clear context data (ground dce_context_data.cc:156-162)
    /// Ground: delete current_ropts if non-null, set no_inspect = false
    /// Rust: set current_ropts = None, no_inspect = false (RAII auto-cleanup)
    pub fn clear(&mut self) {
        self.current_ropts = None;
        self.no_inspect = false;
    }
}

/// Initialize IPS ID for transport type (ground dce_context_data.cc:35-38)
/// Ground: set_ips_id(trans, IpsContextData::get_ips_id())
/// Rust: integration deferred - would need IpsContextData::get_ips_id()
pub fn dce_context_data_init(_trans: Dce2TransType) {
    // Deferred: would call IpsContextData::get_ips_id() and set_ips_id()
}

/// Get IPS ID for transport type (ground dce_context_data.cc:40-54)
/// Ground: switch on trans, return static smb_ips_id/tcp_ips_id/udp_ips_id
/// Rust: thread_local access
pub fn dce_context_data_get_ips_id(trans: Dce2TransType) -> u32 {
    match trans {
        Dce2TransType::Smb => SMB_IPS_ID.with(|id| id.get()),
        Dce2TransType::Tcp => TCP_IPS_ID.with(|id| id.get()),
        Dce2TransType::Udp => UDP_IPS_ID.with(|id| id.get()),
        _ => 0,
    }
}

/// Set IPS ID for transport type (ground dce_context_data.cc:56-74)
/// Ground: switch on trans, set static smb_ips_id/tcp_ips_id/udp_ips_id
/// Rust: thread_local access
pub fn dce_context_data_set_ips_id(trans: Dce2TransType, id: u32) {
    match trans {
        Dce2TransType::Smb => SMB_IPS_ID.with(|i| i.set(id)),
        Dce2TransType::Tcp => TCP_IPS_ID.with(|i| i.set(id)),
        Dce2TransType::Udp => UDP_IPS_ID.with(|i| i.set(id)),
        _ => {}
    }
}

/// Get current context data from packet (ground dce_context_data.cc:76-94)
/// Ground: get_dce2_trans_type(p), get_ips_id, DetectionEngine::get_data(ips_id, p->context)
/// Rust: integration deferred - would need Packet API, DetectionEngine::get_data
pub fn dce_context_data_get_current_data(_p: &()) -> Option<&'static DceContextData> {
    // Deferred: would call get_dce2_trans_type, get_ips_id, DetectionEngine::get_data
    None
}

/// Get current runtime options from packet (ground dce_context_data.cc:102-110)
/// Ground: get_current_data(p), return dcd->current_ropts
/// Rust: integration deferred
pub fn dce_context_data_get_current_ropts(_p: &()) -> Option<&'static Dce2Roptions> {
    // Deferred: would call get_current_data
    None
}

/// Check if packet should skip inspection (ground dce_context_data.cc:96-100)
/// Ground: get_current_data(p), return dcd->no_inspect (or true if dcd is null)
/// Rust: integration deferred
pub fn dce_context_data_is_noinspect(_p: &()) -> bool {
    // Ground: return true if no context data (skip inspection)
    // Rust: deferred - would call get_current_data
    true
}

/// Set current runtime options from session data (ground dce_context_data.cc:112-130)
/// Ground: get_current_data, set current_ropts from sd->ropts
/// Rust: integration deferred
pub fn dce_context_data_set_current_ropts(_sd: &Dce2SsnData) {
    // Deferred: would call get_current_data, copy ropts
}

/// Clear current runtime options for packet (ground dce_context_data.cc:132-148)
/// Ground: get_current_data, delete current_ropts, set to nullptr
/// Rust: integration deferred
pub fn dce_context_data_clear_current_ropts(_p: &(), _trans: Dce2TransType) {
    // Deferred: would call get_current_data, clear ropts
}

/// Session data type alias (ground dce_context_data.h: DCE2 context/session data).
/// Full port deferred; alias keeps dce_co's EPT-map handler signature compiling.
pub type DceRpcSsnData = DceContextData;
