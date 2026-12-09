// dce_tcp_module - ported from service_inspectors/dce_rpc/dce_tcp_module.cc (165 L) + .h (76 L)
// Original: 241 lines total, md5: ac743d608a57f8496cae1c784ce7038d (.cc) / 269d929146adac9850681693021e3e58 (.h) @ fe29cbe7403a
//
// Deviations (documented):
// - ground inherits snort::Module; Rust has no Module trait, so Dce2TcpModule is a plain struct
//   with get_data/set accessors (the inspector framework integration is deferred)
// - ground dce2CoProtoConf lives in dce_common.h:111 (unported); defined here locally with
//   ground's fields (common, policy, co_reassemble_threshold)
// - ground dce2_set_co_config (dce_common.cc:102); Rust implements the equivalent logic inline
// - ground THREAD_LOCAL dce2_tcp_stats / dce2_tcp_pstat_main (dce_tcp.h, unported); Rust returns
//   empty pegs/counts/profile placeholders
// - ground ConfigLogger::log_limit; Rust uses ConfigLogger::log_limit_int (src/log/messages.rs:500)
// - ground DCE2_CO rule strings (DCE2_CO_*_STR) are in dce_co.h (unported); re-declared here
// - ground Parameter table s_params; Rust preserves the parameter names/defaults as constants
// - ground STRINGIFY_MX macro; Rust uses the literal default value

use super::dce_common::{Dce2CommonProtoConf, dce2_set_common_config, Dce2Policy};
use super::dce_co::{
    DCE2_CO_BAD_MAJOR_VERSION, DCE2_CO_BAD_MINOR_VERSION, DCE2_CO_BAD_PDU_TYPE,
    DCE2_CO_FRAG_LEN_LT_HDR, DCE2_CO_REM_FRAG_LEN_LT_SIZE, DCE2_CO_NO_CTX_ITEMS_SPECFD,
    DCE2_CO_NO_TFER_SYNTAX_SPECFD, DCE2_CO_FRAG_LT_MAX_XMIT_FRAG, DCE2_CO_FRAG_GT_MAX_XMIT_FRAG,
    DCE2_CO_ALTER_CHANGE_BYTE_ORDER, DCE2_CO_FRAG_DIFF_CALL_ID, DCE2_CO_FRAG_DIFF_OPNUM,
    DCE2_CO_FRAG_DIFF_CTX_ID, DCE2_CO_EXCESSIVE_FRAG_REASSEMBLIES,
};

// Module name/help (ground dce_tcp.h:34-35)
pub const DCE2_TCP_NAME: &str = "dce_tcp";
pub const DCE2_TCP_HELP: &str = "dce over tcp inspection";

// Default (ground dce_tcp_module.h:31)
pub const DCE2_TCP_DEFAULT_MAX_FRAG_REASSEMBLIES: u16 = 50;

// CO alert strings (ground dce_co.h, unported)
pub const DCE2_CO_BAD_MAJOR_VERSION_STR: &str = "connection-oriented DCE/RPC - invalid major version";
pub const DCE2_CO_BAD_MINOR_VERSION_STR: &str = "connection-oriented DCE/RPC - invalid minor version";
pub const DCE2_CO_BAD_PDU_TYPE_STR: &str = "connection-oriented DCE/RPC - invalid PDU type";
pub const DCE2_CO_FRAG_LEN_LT_HDR_STR: &str = "connection-oriented DCE/RPC - fragment length less than header size";
pub const DCE2_CO_REM_FRAG_LEN_LT_SIZE_STR: &str = "connection-oriented DCE/RPC - remaining fragment length less than size";
pub const DCE2_CO_NO_CTX_ITEMS_SPECFD_STR: &str = "connection-oriented DCE/RPC - no context items specified";
pub const DCE2_CO_NO_TFER_SYNTAX_SPECFD_STR: &str = "connection-oriented DCE/RPC - no transfer syntax specified";
pub const DCE2_CO_FRAG_LT_MAX_XMIT_FRAG_STR: &str = "connection-oriented DCE/RPC - fragment less than max xmit frag";
pub const DCE2_CO_FRAG_GT_MAX_XMIT_FRAG_STR: &str = "connection-oriented DCE/RPC - fragment greater than max xmit frag";
pub const DCE2_CO_ALTER_CHANGE_BYTE_ORDER_STR: &str = "connection-oriented DCE/RPC - alter context changed byte order";
pub const DCE2_CO_FRAG_DIFF_CALL_ID_STR: &str = "connection-oriented DCE/RPC - fragment with different call id";
pub const DCE2_CO_FRAG_DIFF_OPNUM_STR: &str = "connection-oriented DCE/RPC - fragment with different opnum";
pub const DCE2_CO_FRAG_DIFF_CTX_ID_STR: &str = "connection-oriented DCE/RPC - fragment with different context id";
pub const DCE2_CO_EXCESSIVE_FRAG_REASSEMBLIES_STR: &str = "connection-oriented DCE/RPC - excessive fragment reassemblies causing potential DoS";

// Rule table (ground dce_tcp_module.cc:61-76: dce2_tcp_rules[])
pub const DCE2_TCP_RULES: &[(u16, &str)] = &[
    (DCE2_CO_BAD_MAJOR_VERSION, DCE2_CO_BAD_MAJOR_VERSION_STR),
    (DCE2_CO_BAD_MINOR_VERSION, DCE2_CO_BAD_MINOR_VERSION_STR),
    (DCE2_CO_BAD_PDU_TYPE, DCE2_CO_BAD_PDU_TYPE_STR),
    (DCE2_CO_FRAG_LEN_LT_HDR, DCE2_CO_FRAG_LEN_LT_HDR_STR),
    (DCE2_CO_REM_FRAG_LEN_LT_SIZE, DCE2_CO_REM_FRAG_LEN_LT_SIZE_STR),
    (DCE2_CO_NO_CTX_ITEMS_SPECFD, DCE2_CO_NO_CTX_ITEMS_SPECFD_STR),
    (DCE2_CO_NO_TFER_SYNTAX_SPECFD, DCE2_CO_NO_TFER_SYNTAX_SPECFD_STR),
    (DCE2_CO_FRAG_LT_MAX_XMIT_FRAG, DCE2_CO_FRAG_LT_MAX_XMIT_FRAG_STR),
    (DCE2_CO_FRAG_GT_MAX_XMIT_FRAG, DCE2_CO_FRAG_GT_MAX_XMIT_FRAG_STR),
    (DCE2_CO_ALTER_CHANGE_BYTE_ORDER, DCE2_CO_ALTER_CHANGE_BYTE_ORDER_STR),
    (DCE2_CO_FRAG_DIFF_CALL_ID, DCE2_CO_FRAG_DIFF_CALL_ID_STR),
    (DCE2_CO_FRAG_DIFF_OPNUM, DCE2_CO_FRAG_DIFF_OPNUM_STR),
    (DCE2_CO_FRAG_DIFF_CTX_ID, DCE2_CO_FRAG_DIFF_CTX_ID_STR),
    (DCE2_CO_EXCESSIVE_FRAG_REASSEMBLIES, DCE2_CO_EXCESSIVE_FRAG_REASSEMBLIES_STR),
];

// Peg table (ground dce_tcp_module.cc:78-115: dce2_tcp_pegs[])
pub const DCE2_TCP_PEGS: &[(&str, &str)] = &[
    ("events", "total events"),
    ("pdus", "total connection-oriented PDUs"),
    ("binds", "total connection-oriented binds"),
    ("bind_acks", "total connection-oriented binds acks"),
    ("alter_contexts", "total connection-oriented alter contexts"),
    ("alter_context_responses", "total connection-oriented alter context responses"),
    ("bind_naks", "total connection-oriented bind naks"),
    ("requests", "total connection-oriented requests"),
    ("responses", "total connection-oriented responses"),
    ("cancels", "total connection-oriented cancels"),
    ("orphaned", "total connection-oriented orphaned"),
    ("faults", "total connection-oriented faults"),
    ("auth3s", "total connection-oriented auth3s"),
    ("shutdowns", "total connection-oriented shutdowns"),
    ("rejects", "total connection-oriented rejects"),
    ("ms_rpc_http_pdus", "total connection-oriented MS requests to send RPC over HTTP"),
    ("other_requests", "total connection-oriented other requests"),
    ("other_responses", "total connection-oriented other responses"),
    ("request_fragments", "total connection-oriented request fragments"),
    ("response_fragments", "total connection-oriented response fragments"),
    ("client_max_fragment_size", "connection-oriented client maximum fragment size"),
    ("client_min_fragment_size", "connection-oriented client minimum fragment size"),
    ("client_segs_reassembled", "total connection-oriented client segments reassembled"),
    ("client_frags_reassembled", "total connection-oriented client fragments reassembled"),
    ("server_max_fragment_size", "connection-oriented server maximum fragment size"),
    ("server_min_fragment_size", "connection-oriented server minimum fragment size"),
    ("server_segs_reassembled", "total connection-oriented server segments reassembled"),
    ("server_frags_reassembled", "total connection-oriented server fragments reassembled"),
    ("tcp_sessions", "total tcp sessions"),
    ("tcp_expected_sessions", "total tcp dynamic endpoint expected sessions"),
    ("tcp_expected_realized", "total tcp dynamic endpoint expected realized sessions"),
    ("tcp_packets", "total tcp packets"),
    ("tcp_frag_budget_blocks", "total flows blocked by the fragment reassembly budget"),
    ("concurrent_sessions", "total concurrent sessions"),
    ("max_concurrent_sessions", "maximum concurrent sessions"),
];

// Parameter table (ground dce_tcp_module.cc:32-58: s_params[])
pub const DCE2_TCP_PARAMS: &[(&str, &str)] = &[
    ("limit_alerts", "bool, default true: limit DCE alert to at most one per signature per flow"),
    ("disable_defrag", "bool, default false: disable DCE/RPC defragmentation"),
    ("max_frag_len", "int 1514:65535, default 65535: maximum fragment size for defragmentation"),
    ("reassemble_threshold", "int 0:65535, default 0: minimum bytes received before performing reassembly"),
    ("policy", "enum Win2000|WinXP|WinVista|Win2003|Win2008|Win7|Samba|Samba-3.0.37|Samba-3.0.22|Samba-3.0.20, default WinXP: target based policy to use"),
    ("max_frag_reassemblies", "int 0:65535, default 50: fragment reassemblies allowed per DCE/TCP PAF flush"),
];

/// Connection-oriented protocol configuration (ground dce_common.h:111-115: struct dce2CoProtoConf)
#[derive(Debug, Clone)]
pub struct Dce2CoProtoConf {
    pub common: Dce2CommonProtoConf,
    pub policy: Dce2Policy,
    pub co_reassemble_threshold: u16,
}

impl Default for Dce2CoProtoConf {
    fn default() -> Self {
        Self {
            common: Dce2CommonProtoConf::default(),
            policy: Dce2Policy::WinXP,
            co_reassemble_threshold: 0,
        }
    }
}

/// TCP protocol configuration (ground dce_tcp_module.h:33-36: struct dce2TcpProtoConf)
#[derive(Debug, Clone)]
pub struct Dce2TcpProtoConf {
    pub common: Dce2CoProtoConf,
    pub max_frag_reassemblies: u16,
}

impl Default for Dce2TcpProtoConf {
    fn default() -> Self {
        Self {
            common: Dce2CoProtoConf::default(),
            max_frag_reassemblies: DCE2_TCP_DEFAULT_MAX_FRAG_REASSEMBLIES,
        }
    }
}

/// DCE/RPC TCP module (ground dce_tcp_module.h:38-67: class Dce2TcpModule)
pub struct Dce2TcpModule {
    pub config: Dce2TcpProtoConf,
}

impl Dce2TcpModule {
    /// ground dce_tcp_module.cc:117-118: Dce2TcpModule() : Module(DCE2_TCP_NAME, DCE2_TCP_HELP, s_params)
    pub fn new() -> Self {
        Dce2TcpModule {
            config: Dce2TcpProtoConf::default(),
        }
    }

    /// ground dce_tcp_module.cc:136-143: bool set(const char*, Value& v, SnortConfig*)
    pub fn set(&mut self, key: &str, value: &[u8]) -> bool {
        // ground lines 137-141: max_frag_reassemblies
        if key == "max_frag_reassemblies" {
            if let Ok(s) = std::str::from_utf8(value) {
                if let Ok(v) = s.parse::<u16>() {
                    self.config.max_frag_reassemblies = v;
                    return true;
                }
            }
            return false;
        }

        // ground line 142: dce2_set_co_config(v, config.common)
        // dce_common.cc:102-115: dce2_set_common_config + policy + reassemble_threshold
        if dce2_set_common_config(&mut self.config.common.common, key, value) {
            return true;
        }
        if key == "policy" {
            if let Ok(s) = std::str::from_utf8(value) {
                if let Some(v) = Self::parse_policy(s) {
                    self.config.common.policy = v;
                    return true;
                }
            }
            return false;
        }
        if key == "reassemble_threshold" {
            if let Ok(s) = std::str::from_utf8(value) {
                if let Ok(v) = s.parse::<u16>() {
                    self.config.common.co_reassemble_threshold = v;
                    return true;
                }
            }
            return false;
        }

        false
    }

    /// Parse policy name (ground dce_common.h:93-104: enum DCE2_Policy)
    fn parse_policy(s: &str) -> Option<Dce2Policy> {
        match s {
            "Win2000" => Some(Dce2Policy::Win2000),
            "WinXP" => Some(Dce2Policy::WinXP),
            "WinVista" => Some(Dce2Policy::WinVista),
            "Win2003" => Some(Dce2Policy::Win2003),
            "Win2008" => Some(Dce2Policy::Win2008),
            "Win7" => Some(Dce2Policy::Win7),
            "Samba" => Some(Dce2Policy::Samba),
            "Samba-3.0.37" => Some(Dce2Policy::Samba3037),
            "Samba-3.0.22" => Some(Dce2Policy::Samba3022),
            "Samba-3.0.20" => Some(Dce2Policy::Samba3020),
            _ => None,
        }
    }

    /// ground dce_tcp_module.cc:145-148: void get_data(dce2TcpProtoConf&)
    pub fn get_data(&self) -> Dce2TcpProtoConf {
        self.config.clone()
    }
}

/// Print TCP configuration (ground dce_tcp_module.cc:150-155: print_dce2_tcp_conf)
pub fn print_dce2_tcp_conf(config: &Dce2TcpProtoConf) {
    // ground line 152: print_dce2_co_config(config.common)
    // (dce_common.rs does not export print_dce2_co_config; omitted)
    eprintln!("max_frag_reassemblies = {}", config.max_frag_reassemblies);
}

/// Get max frag reassemblies (ground dce_tcp_module.h:69-73: inline DCE2_ScTcpMaxFragReassemblies)
pub fn dce2_sc_tcp_max_frag_reassemblies(sc: Option<&Dce2TcpProtoConf>) -> u16 {
    match sc {
        None => DCE2_TCP_DEFAULT_MAX_FRAG_REASSEMBLIES,
        Some(s) => s.max_frag_reassemblies,
    }
}
