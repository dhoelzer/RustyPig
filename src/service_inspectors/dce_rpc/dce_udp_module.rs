// dce_udp_module - ported from service_inspectors/dce_rpc/dce_udp_module.cc (161 L) + .h (93 L)
// Original: 254 lines total, md5: 87dc2679c0523fd5c485bcc77dd465ad (.cc) / 44bacd0c768e744295fe2d0246c8f7dd (.h) @ fe29cbe7403a
//
// Deviations (documented):
// - ground inherits snort::Module; Rust has no Module trait, so Dce2UdpModule is a plain struct
//   with get_data/set accessors (the inspector framework integration is deferred)
// - ground THREAD_LOCAL const Trace* dce_udp_trace; Rust has no Trace API, omitted
// - ground dce2_udp_stats / dce2_udp_pstat_main (dce_udp.h:67-68, unported); Rust returns empty
//   pegs/counts/profile placeholders
// - ground ConfigLogger::log_limit; Rust uses ConfigLogger::log_limit_uint (src/log/messages.rs:503)
// - ground dce2_set_common_config(v, config.common); Rust uses dce2_set_common_config from
//   dce_common.rs:114 (key/value based)
// - ground Parameter table s_params; Rust preserves the parameter names/defaults as constants
// - ground RuleMap dce2_udp_rules; Rust preserves the rule ids/strings as constants
// - ground PegInfo dce2_udp_pegs; Rust preserves the peg names/types as constants

use super::dce_common::{Dce2CommonProtoConf, dce2_set_common_config};

// Module name/help (ground dce_udp.h:29-30)
pub const DCE2_UDP_NAME: &str = "dce_udp";
pub const DCE2_UDP_HELP: &str = "dce over udp inspection";

// Alert codes (ground dce_udp_module.h:37-42)
pub const DCE2_CL_BAD_MAJOR_VERSION: u16 = 40;
pub const DCE2_CL_BAD_PDU_TYPE: u16 = 41;
pub const DCE2_CL_DATA_LT_HDR: u16 = 42;
pub const DCE2_CL_BAD_SEQ_NUM: u16 = 43;
pub const DCE2_CL_EXCESSIVE_ACTIVITY_TRACKERS: u16 = 61;
pub const DCE2_CL_EXCESSIVE_FRAGMENTS: u16 = 62;

// Alert strings (ground dce_udp_module.h:44-53)
pub const DCE2_CL_BAD_MAJOR_VERSION_STR: &str = "connection-less DCE/RPC - invalid major version";
pub const DCE2_CL_BAD_PDU_TYPE_STR: &str = "connection-less DCE/RPC - invalid PDU type";
pub const DCE2_CL_DATA_LT_HDR_STR: &str = "connection-less DCE/RPC - data length less than header size";
pub const DCE2_CL_BAD_SEQ_NUM_STR: &str = "connection-less DCE/RPC - bad sequence number";
pub const DCE2_CL_EXCESSIVE_ACTIVITY_TRACKERS_STR: &str =
    "connection-less DCE/RPC - excessive activity trackers causing potential DoS";
pub const DCE2_CL_EXCESSIVE_FRAGMENTS_STR: &str =
    "connection-less DCE/RPC - excessive fragments causing potential DoS";

// Defaults (ground dce_udp_module.h:55-56)
pub const DCE2_CL_DEFAULT_MAX_ACTIVITY_TRACKERS: u32 = 16;
pub const DCE2_CL_DEFAULT_MAX_FRAG_TRACKER_NODES: u32 = 1024;

// Rule table (ground dce_udp_module.cc:60-68: dce2_udp_rules[])
pub const DCE2_UDP_RULES: &[(u16, &str)] = &[
    (DCE2_CL_BAD_MAJOR_VERSION, DCE2_CL_BAD_MAJOR_VERSION_STR),
    (DCE2_CL_BAD_PDU_TYPE, DCE2_CL_BAD_PDU_TYPE_STR),
    (DCE2_CL_DATA_LT_HDR, DCE2_CL_DATA_LT_HDR_STR),
    (DCE2_CL_BAD_SEQ_NUM, DCE2_CL_BAD_SEQ_NUM_STR),
    (DCE2_CL_EXCESSIVE_ACTIVITY_TRACKERS, DCE2_CL_EXCESSIVE_ACTIVITY_TRACKERS_STR),
    (DCE2_CL_EXCESSIVE_FRAGMENTS, DCE2_CL_EXCESSIVE_FRAGMENTS_STR),
];

// Peg table (ground dce_udp_module.cc:70-93: dce2_udp_pegs[])
pub const DCE2_UDP_PEGS: &[(&str, &str)] = &[
    ("events", "total events"),
    ("udp_sessions", "total udp sessions"),
    ("udp_packets", "total udp packets"),
    ("requests", "total connection-less requests"),
    ("acks", "total connection-less acks"),
    ("cancels", "total connection-less cancels"),
    ("client_facks", "total connection-less client facks"),
    ("ping", "total connection-less ping"),
    ("responses", "total connection-less responses"),
    ("rejects", "total connection-less rejects"),
    ("cancel_acks", "total connection-less cancel acks"),
    ("server_facks", "total connection-less server facks"),
    ("faults", "total connection-less faults"),
    ("no_calls", "total connection-less no calls"),
    ("working", "total connection-less working"),
    ("other_requests", "total connection-less other requests"),
    ("other_responses", "total connection-less other responses"),
    ("fragments", "total connection-less fragments"),
    ("max_fragment_size", "connection-less maximum fragment size"),
    ("frags_reassembled", "total connection-less fragments reassembled"),
    ("max_seqnum", "max connection-less seqnum"),
    ("concurrent_sessions", "total concurrent sessions"),
    ("max_concurrent_sessions", "maximum concurrent sessions"),
];

// Parameter table (ground dce_udp_module.cc:37-57: s_params[])
pub const DCE2_UDP_PARAMS: &[(&str, &str)] = &[
    ("limit_alerts", "bool, default true: limit DCE alert to at most one per signature per flow"),
    ("disable_defrag", "bool, default false: disable DCE/RPC defragmentation"),
    ("max_frag_len", "int 1514:65535, default 65535: maximum fragment size for defragmentation"),
    ("max_activity_trackers", "int 1:max32, default 16: maximum connection-less activity trackers per flow"),
    ("max_frag_tracker_nodes", "int 1:max32, default 1024: maximum connection-less fragment tracker nodes per activity"),
];

/// UDP protocol configuration (ground dce_udp_module.h:58-62: struct dce2UdpProtoConf)
#[derive(Debug, Clone)]
pub struct Dce2UdpProtoConf {
    pub common: Dce2CommonProtoConf,
    pub max_activity_trackers: u32,
    pub max_frag_tracker_nodes: u32,
}

impl Default for Dce2UdpProtoConf {
    fn default() -> Self {
        Self {
            common: Dce2CommonProtoConf::default(),
            max_activity_trackers: DCE2_CL_DEFAULT_MAX_ACTIVITY_TRACKERS,
            max_frag_tracker_nodes: DCE2_CL_DEFAULT_MAX_FRAG_TRACKER_NODES,
        }
    }
}

/// DCE/RPC UDP module (ground dce_udp_module.h:64-89: class Dce2UdpModule)
pub struct Dce2UdpModule {
    pub config: Dce2UdpProtoConf,
}

impl Dce2UdpModule {
    /// ground dce_udp_module.cc:96: Dce2UdpModule() : Module(DCE2_UDP_NAME, DCE2_UDP_HELP, s_params), config {}
    pub fn new() -> Self {
        Dce2UdpModule {
            config: Dce2UdpProtoConf::default(),
        }
    }

    /// ground dce_udp_module.cc:131-143: bool set(const char*, Value& v, SnortConfig*)
    pub fn set(&mut self, key: &str, value: &[u8]) -> bool {
        // ground line 133: dce2_set_common_config(v, config.common)
        if dce2_set_common_config(&mut self.config.common, key, value) {
            return true;
        }

        // ground lines 136-140
        if key == "max_activity_trackers" {
            if let Ok(s) = std::str::from_utf8(value) {
                if let Ok(v) = s.parse::<u32>() {
                    self.config.max_activity_trackers = v;
                    return true;
                }
            }
            return false;
        } else if key == "max_frag_tracker_nodes" {
            if let Ok(s) = std::str::from_utf8(value) {
                if let Ok(v) = s.parse::<u32>() {
                    self.config.max_frag_tracker_nodes = v;
                    return true;
                }
            }
            return false;
        }

        false
    }

    /// ground dce_udp_module.cc:145-148: void get_data(dce2UdpProtoConf&)
    pub fn get_data(&self) -> Dce2UdpProtoConf {
        self.config.clone()
    }
}

/// Print UDP configuration (ground dce_udp_module.cc:150-156: print_dce2_udp_conf)
pub fn print_dce2_udp_conf(config: &Dce2UdpProtoConf) {
    // ground line 152: print_dce2_common_config(config.common)
    // (dce_common.rs does not export print_dce2_common_config; omitted)
    eprintln!("max_activity_trackers = {}", config.max_activity_trackers);
    eprintln!("max_frag_tracker_nodes = {}", config.max_frag_tracker_nodes);
}
