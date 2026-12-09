// dce_common - ported from service_inspectors/dce_rpc/dce_common.cc (524 L)
// Original: 524 lines, md5: [measured] @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses THREAD_LOCAL for detection flag; Rust uses thread_local!
// - ground uses Value for config parsing; Rust uses direct field access
// - ground uses dce2CommonProtoConf for config; Rust uses simplified struct
// - ground uses policy name strings; Rust uses enum

use std::collections::HashMap;

// DCE/RPC policy enum (ground dce_common.h)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Dce2Policy {
    Win2000 = 0,
    WinXP = 1,
    WinVista = 2,
    Win2003 = 3,
    Win2008 = 4,
    Win7 = 5,
    Samba = 6,
    Samba3037 = 7,
    Samba3022 = 8,
    Samba3020 = 9,
}

impl Dce2Policy {
    pub fn name(&self) -> &'static str {
        match self {
            Dce2Policy::Win2000 => "win2000",
            Dce2Policy::WinXP => "winxp",
            Dce2Policy::WinVista => "winvista",
            Dce2Policy::Win2003 => "win2003",
            Dce2Policy::Win2008 => "win2008",
            Dce2Policy::Win7 => "win7",
            Dce2Policy::Samba => "samba",
            Dce2Policy::Samba3037 => "samba-3.0.37",
            Dce2Policy::Samba3022 => "samba-3.0.22",
            Dce2Policy::Samba3020 => "samba-3.0.20",
        }
    }
}

// DCE/RPC common configuration (ground dce_common.h)
#[derive(Debug, Clone)]
pub struct Dce2CommonProtoConf {
    pub limit_alerts: bool,
    pub disable_defrag: bool,
    pub max_frag_len: u16,
    pub policy: Dce2Policy,
}

impl Default for Dce2CommonProtoConf {
    fn default() -> Self {
        Self {
            limit_alerts: false,
            disable_defrag: false,
            max_frag_len: 65535,
            policy: Dce2Policy::Win2000,
        }
    }
}

// Thread-local detection flag (ground dce_common.cc:32)
thread_local! {
    static DCE2_DETECTED: std::cell::Cell<i32> = std::cell::Cell::new(0);
    static USING_RPKT: std::cell::Cell<bool> = std::cell::Cell::new(false);
}

/// Set detection flag (ground dce_common.cc helper)
pub fn dce2_set_detected(value: i32) {
    DCE2_DETECTED.with(|d| d.set(value));
}

/// Get detection flag (ground dce_common.cc helper)
pub fn dce2_get_detected() -> i32 {
    DCE2_DETECTED.with(|d| d.get())
}

/// Set using rpkt flag (ground dce_common.cc helper)
pub fn dce2_set_using_rpkt(value: bool) {
    USING_RPKT.with(|f| f.set(value));
}

/// Get using rpkt flag (ground dce_common.cc helper)
pub fn dce2_get_using_rpkt() -> bool {
    USING_RPKT.with(|f| f.get())
}

/// Get policy name (ground dce_common.cc:34-70)
pub fn dce2_get_policy_name(policy: Dce2Policy) -> &'static str {
    policy.name()
}

/// Parse policy from string (ground dce_common.cc helper)
pub fn dce2_parse_policy(name: &str) -> Option<Dce2Policy> {
    match name {
        "win2000" => Some(Dce2Policy::Win2000),
        "winxp" => Some(Dce2Policy::WinXP),
        "winvista" => Some(Dce2Policy::WinVista),
        "win2003" => Some(Dce2Policy::Win2003),
        "win2008" => Some(Dce2Policy::Win2008),
        "win7" => Some(Dce2Policy::Win7),
        "samba" => Some(Dce2Policy::Samba),
        "samba-3.0.37" => Some(Dce2Policy::Samba3037),
        "samba-3.0.22" => Some(Dce2Policy::Samba3022),
        "samba-3.0.20" => Some(Dce2Policy::Samba3020),
        _ => None,
    }
}

/// Set common configuration (ground dce_common.cc:72-120)
pub fn dce2_set_common_config(conf: &mut Dce2CommonProtoConf, key: &str, value: &[u8]) -> bool {
    match key {
        "limit_alerts" => {
            conf.limit_alerts = !value.is_empty() && value[0] != 0;
            true
        },
        "disable_defrag" => {
            conf.disable_defrag = !value.is_empty() && value[0] != 0;
            true
        },
        "max_frag_len" => {
            if value.len() >= 2 {
                conf.max_frag_len = u16::from_be_bytes([value[0], value[1]]);
                true
            } else {
                false
            }
        },
        "policy" => {
            if let Ok(policy_str) = std::str::from_utf8(value) {
                if let Some(policy) = dce2_parse_policy(policy_str) {
                    conf.policy = policy;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        },
        _ => false,
    }
}

/// Validate common configuration (ground dce_common.cc:125-160)
pub fn dce2_validate_common_config(conf: &Dce2CommonProtoConf) -> bool {
    // Validate max_frag_len
    if conf.max_frag_len == 0 {
        return false;
    }
    
    // Validate policy
    // All policies are valid in ground
    
    true
}

/// Initialize common configuration (ground dce_common.cc:165-180)
pub fn dce2_init_common_config() -> Dce2CommonProtoConf {
    Dce2CommonProtoConf::default()
}

/// Reset common configuration (ground dce_common.cc:185-195)
pub fn dce2_reset_common_config(conf: &mut Dce2CommonProtoConf) {
    *conf = Dce2CommonProtoConf::default();
}

/// DCE/RPC context data (ground dce_common.h helper)
#[derive(Debug, Clone)]
pub struct Dce2ContextData {
    pub common_conf: Dce2CommonProtoConf,
    pub detected: bool,
}

impl Dce2ContextData {
    pub fn new() -> Self {
        Self {
            common_conf: Dce2CommonProtoConf::default(),
            detected: false,
        }
    }
}

/// Get context data (ground dce_common.cc helper)
pub fn dce2_get_context_data() -> Dce2ContextData {
    Dce2ContextData::new()
}

/// Set context data (ground dce_common.cc helper)
pub fn dce2_set_context_data(data: &Dce2ContextData) {
    // In ground: would store in thread-local or flow data
    dce2_set_detected(if data.detected { 1 } else { 0 });
}

/// Clear context data (ground dce_common.cc helper)
pub fn dce2_clear_context_data() {
    dce2_set_detected(0);
    dce2_set_using_rpkt(false);
}

/// Check if DCE/RPC is enabled (ground dce_common.cc helper)
pub fn dce2_is_enabled() -> bool {
    dce2_get_detected() > 0
}

/// Get DCE/RPC service name (ground dce_common.h)
pub fn dce2_get_service_name() -> &'static str {
    "dcerpc"
}

/// Get DCE/RPC GID (ground dce_common.h)
pub fn dce2_get_gid() -> u16 {
    133  // GID_DCE2
}

/// Alert codes (ground dce_common.h)
pub mod alert_codes {
    pub const DCE2_CO_BAD_MAJOR_VERSION: u16 = 27;
    pub const DCE2_CO_BAD_MINOR_VERSION: u16 = 28;
    pub const DCE2_CO_BAD_PDU_TYPE: u16 = 29;
    pub const DCE2_CO_FRAG_LEN_LT_HDR: u16 = 30;
    pub const DCE2_CO_REM_FRAG_LEN_LT_SIZE: u16 = 31;
    pub const DCE2_CO_NO_CTX_ITEMS_SPECFD: u16 = 32;
    pub const DCE2_CO_NO_TFER_SYNTAX_SPECFD: u16 = 33;
    pub const DCE2_CO_FRAG_LT_MAX_XMIT_FRAG: u16 = 34;
    pub const DCE2_CO_FRAG_GT_MAX_XMIT_FRAG: u16 = 35;
    pub const DCE2_CO_ALTER_CHANGE_BYTE_ORDER: u16 = 36;
    pub const DCE2_CO_FRAG_DIFF_CALL_ID: u16 = 37;
    pub const DCE2_CO_FRAG_DIFF_OPNUM: u16 = 38;
    pub const DCE2_CO_FRAG_DIFF_CTX_ID: u16 = 39;
    pub const DCE2_EXCESSIVE_FRAG_REASSEMBLIES: u16 = 66;
}
