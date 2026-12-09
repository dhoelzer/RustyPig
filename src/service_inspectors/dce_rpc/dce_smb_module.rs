// dce_smb_module - ported from service_inspectors/dce_rpc/dce_smb_module.cc (572 L) + .h (179 L)
// Original: 751 lines total, md5: ba523b75966f8801dfe17d7e4b4432f3 (.cc) / 7f2ba2312a40c5d955b75653d34eeeb5 (.h) @ fe29cbe7403a
//
// Deviations (documented):
// - ground inherits snort::Module; Rust has no Module trait, so Dce2SmbModule is a plain struct
//   with get_data/set accessors (the inspector framework integration is deferred)
// - ground dce2SmbProtoConf lives in dce_smb.h:392 (unported); defined here locally with
//   ground's fields
// - ground DCE2_List for smb_invalid_shares; Rust uses Vec<SmbShare> (dce_list.rs has no
//   compare/free callback registration)
// - ground set_smb_invalid_shares tokenizes a Value; Rust takes the raw string and splits on
//   whitespace, uppercasing each share (ground lines 440-510 behavior preserved)
// - ground THREAD_LOCAL dce_smb_trace; Rust has no Trace API, omitted
// - ground dce2_smb_stats / dce2_smb_pstat_main (dce_smb.h:587-588, unported); Rust returns
//   empty pegs/counts/profile placeholders
// - ground ConfigLogger::log_limit/log_list; Rust uses log_limit_int (src/log/messages.rs:500)
//   and joins the share list manually
// - ground DCE2_SMB_* alert codes/strings (dce_smb.h:43-149, unported); re-declared here
// - ground Parameter table s_params; Rust preserves the parameter names/defaults as constants

use super::dce_common::{Dce2CommonProtoConf, dce2_set_common_config, Dce2Policy};
use super::dce_tcp_module::Dce2CoProtoConf;

// Module name/help (ground dce_smb.h:38-39)
pub const DCE2_SMB_NAME: &str = "dce_smb";
pub const DCE2_SMB_HELP: &str = "dce over smb inspection";

// SMB valid version flags (ground dce_smb.h:316-317)
pub const DCE2_VALID_SMB_VERSION_FLAG_V1: u16 = 0x01;
pub const DCE2_VALID_SMB_VERSION_FLAG_V2: u16 = 0x02;

// SMB alert codes (ground dce_smb.h:43-89)
pub const DCE2_SMB_BAD_NBSS_TYPE: u16 = 2;
pub const DCE2_SMB_BAD_TYPE: u16 = 3;
pub const DCE2_SMB_BAD_ID: u16 = 4;
pub const DCE2_SMB_BAD_WCT: u16 = 5;
pub const DCE2_SMB_BAD_BCC: u16 = 6;
pub const DCE2_SMB_BAD_FORM: u16 = 7;
pub const DCE2_SMB_BAD_OFF: u16 = 8;
pub const DCE2_SMB_TDCNT_ZE: u16 = 9;
pub const DCE2_SMB_NB_LT_SMBHDR: u16 = 10;
pub const DCE2_SMB_NB_LT_COM: u16 = 11;
pub const DCE2_SMB_NB_LT_BCC: u16 = 12;
pub const DCE2_SMB_NB_LT_DSIZE: u16 = 13;
pub const DCE2_SMB_TDCNT_LT_DSIZE: u16 = 14;
pub const DCE2_SMB_DSENT_GT_TDCNT: u16 = 15;
pub const DCE2_SMB_BCC_LT_DSIZE: u16 = 16;
pub const DCE2_SMB_INVALID_DSIZE: u16 = 17;
pub const DCE2_SMB_EXCESSIVE_TREE_CONNECTS: u16 = 18;
pub const DCE2_SMB_EXCESSIVE_READS: u16 = 19;
pub const DCE2_SMB_EXCESSIVE_CHAINING: u16 = 20;
pub const DCE2_SMB_MULT_CHAIN_SS: u16 = 21;
pub const DCE2_SMB_MULT_CHAIN_TC: u16 = 22;
pub const DCE2_SMB_CHAIN_SS_LOGOFF: u16 = 23;
pub const DCE2_SMB_CHAIN_TC_TDIS: u16 = 24;
pub const DCE2_SMB_CHAIN_OPEN_CLOSE: u16 = 25;
pub const DCE2_SMB_INVALID_SHARE: u16 = 26;
pub const DCE2_SMB_V1: u16 = 44;
pub const DCE2_SMB_V2: u16 = 45;
pub const DCE2_SMB_INVALID_BINDING: u16 = 46;
pub const DCE2_SMB2_EXCESSIVE_COMPOUNDING: u16 = 47;
pub const DCE2_SMB_DCNT_ZERO: u16 = 48;
pub const DCE2_SMB_MAX_REQS_EXCEEDED: u16 = 50;
pub const DCE2_SMB_REQS_SAME_MID: u16 = 51;
pub const DCE2_SMB_DEPR_DIALECT_NEGOTIATED: u16 = 52;
pub const DCE2_SMB_DEPR_COMMAND_USED: u16 = 53;
pub const DCE2_SMB_UNUSUAL_COMMAND_USED: u16 = 54;
pub const DCE2_SMB_INVALID_SETUP_COUNT: u16 = 55;
pub const DCE2_SMB_MULTIPLE_NEGOTIATIONS: u16 = 56;
pub const DCE2_SMB_EVASIVE_FILE_ATTRS: u16 = 57;
pub const DCE2_SMB_INVALID_FILE_OFFSET: u16 = 58;
pub const DCE2_SMB_BAD_NEXT_COMMAND_OFFSET: u16 = 59;
pub const DCE2_SMB_EXCESSIVE_FILE_CHUNKS: u16 = 60;
pub const DCE2_SMB_SEG_BUFFER_OVERRUN: u16 = 63;
pub const DCE2_SMB_EXCESSIVE_WRITEX_RAW: u16 = 64;
pub const DCE2_SMB_EXCESSIVE_CHAINED_WRITEX: u16 = 65;

// SMB alert strings (ground dce_smb.h:91-149)
pub const DCE2_SMB_BAD_NBSS_TYPE_STR: &str = "SMB - bad NetBIOS session service session type";
pub const DCE2_SMB_BAD_TYPE_STR: &str = "SMB - bad SMB message type";
pub const DCE2_SMB_BAD_ID_STR: &str = "SMB - bad SMB Id (not \\xffSMB for SMB1 or not \\xfeSMB for SMB2)";
pub const DCE2_SMB_BAD_WCT_STR: &str = "SMB - bad word count or structure size";
pub const DCE2_SMB_BAD_BCC_STR: &str = "SMB - bad byte count";
pub const DCE2_SMB_BAD_FORM_STR: &str = "SMB - bad format type";
pub const DCE2_SMB_BAD_OFF_STR: &str = "SMB - bad offset";
pub const DCE2_SMB_TDCNT_ZE_STR: &str = "SMB - zero total data count";
pub const DCE2_SMB_NB_LT_SMBHDR_STR: &str = "SMB - NetBIOS data length less than SMB header length";
pub const DCE2_SMB_NB_LT_COM_STR: &str = "SMB - remaining NetBIOS data length less than command length";
pub const DCE2_SMB_NB_LT_BCC_STR: &str = "SMB - remaining NetBIOS data length less than command byte count";
pub const DCE2_SMB_NB_LT_DSIZE_STR: &str = "SMB - remaining NetBIOS data length less than command data size";
pub const DCE2_SMB_TDCNT_LT_DSIZE_STR: &str = "SMB - remaining total data count less than this command data size";
pub const DCE2_SMB_DSENT_GT_TDCNT_STR: &str = "SMB - total data sent (STDu64) greater than command total data expected";
pub const DCE2_SMB_BCC_LT_DSIZE_STR: &str = "SMB - byte count less than command data size (STDu64)";
pub const DCE2_SMB_INVALID_DSIZE_STR: &str = "SMB - invalid command data size for byte count";
pub const DCE2_SMB_EXCESSIVE_TREE_CONNECTS_STR: &str = "SMB - excessive tree connect requests with pending tree connect responses";
pub const DCE2_SMB_EXCESSIVE_READS_STR: &str = "SMB - excessive read requests with pending read responses";
pub const DCE2_SMB_EXCESSIVE_CHAINING_STR: &str = "SMB - excessive command chaining";
pub const DCE2_SMB_MULT_CHAIN_SS_STR: &str = "SMB - multiple chained tree connect requests";
pub const DCE2_SMB_MULT_CHAIN_TC_STR: &str = "SMB - multiple chained tree connect requests";
pub const DCE2_SMB_CHAIN_SS_LOGOFF_STR: &str = "SMB - chained/compounded login followed by logoff";
pub const DCE2_SMB_CHAIN_TC_TDIS_STR: &str = "SMB - chained/compounded tree connect followed by tree disconnect";
pub const DCE2_SMB_CHAIN_OPEN_CLOSE_STR: &str = "SMB - chained/compounded open pipe followed by close pipe";
pub const DCE2_SMB_INVALID_SHARE_STR: &str = "SMB - invalid share access";
pub const DCE2_SMB_V1_STR: &str = "SMB - invalid SMB version 1 seen";
pub const DCE2_SMB_V2_STR: &str = "SMB - invalid SMB version 2 seen";
pub const DCE2_SMB_INVALID_BINDING_STR: &str = "SMB - invalid user, tree connect, file binding";
pub const DCE2_SMB2_EXCESSIVE_COMPOUNDING_STR: &str = "SMB - excessive command compounding";
pub const DCE2_SMB_DCNT_ZERO_STR: &str = "SMB - zero data count";
pub const DCE2_SMB_MAX_REQS_EXCEEDED_STR: &str = "SMB - maximum number of outstanding requests exceeded";
pub const DCE2_SMB_REQS_SAME_MID_STR: &str = "SMB - outstanding requests with same MID";
pub const DCE2_SMB_DEPR_DIALECT_NEGOTIATED_STR: &str = "SMB - deprecated dialect negotiated";
pub const DCE2_SMB_DEPR_COMMAND_USED_STR: &str = "SMB - deprecated command used";
pub const DCE2_SMB_UNUSUAL_COMMAND_USED_STR: &str = "SMB - unusual command used";
pub const DCE2_SMB_INVALID_SETUP_COUNT_STR: &str = "SMB - invalid setup count for command";
pub const DCE2_SMB_MULTIPLE_NEGOTIATIONS_STR: &str = "SMB - client attempted multiple dialect negotiations on session";
pub const DCE2_SMB_EVASIVE_FILE_ATTRS_STR: &str = "SMB - client attempted to create or set a file's attributes to readonly/hidden/system";
pub const DCE2_SMB_INVALID_FILE_OFFSET_STR: &str = "SMB - file offset provided is greater than file size specified";
pub const DCE2_SMB_BAD_NEXT_COMMAND_OFFSET_STR: &str = "SMB - next command specified in SMB2 header is beyond payload boundary";
pub const DCE2_SMB_EXCESSIVE_FILE_CHUNKS_STR: &str = "SMB - excessive out-of-order file chunks causing potential DoS";
pub const DCE2_SMB_SEG_BUFFER_OVERRUN_STR: &str = "SMB - segmentation buffer accounting overrun, possible evasion attempt";
pub const DCE2_SMB_EXCESSIVE_WRITEX_RAW_STR: &str = "SMB - excessive raw WriteAndX reassembly memory causing potential DoS";
pub const DCE2_SMB_EXCESSIVE_CHAINED_WRITEX_STR: &str = "SMB - excessive chained WriteAndX commands causing potential DoS";

// Fingerprint policy strings (ground dce_smb_module.cc:200)
pub const DCE2_SMB_FINGERPRINT_POLICY_STRINGS: [&str; 4] = ["disabled", "client", "server", "client and server"];

// Rule table (ground dce_smb_module.cc:281-311: dce2_smb_rules[])
pub const DCE2_SMB_RULES: &[(u16, &str)] = &[
    (DCE2_SMB_BAD_NBSS_TYPE, DCE2_SMB_BAD_NBSS_TYPE_STR),
    (DCE2_SMB_BAD_TYPE, DCE2_SMB_BAD_TYPE_STR),
    (DCE2_SMB_BAD_ID, DCE2_SMB_BAD_ID_STR),
    (DCE2_SMB_BAD_WCT, DCE2_SMB_BAD_WCT_STR),
    (DCE2_SMB_BAD_BCC, DCE2_SMB_BAD_BCC_STR),
    (DCE2_SMB_BAD_FORM, DCE2_SMB_BAD_FORM_STR),
    (DCE2_SMB_BAD_OFF, DCE2_SMB_BAD_OFF_STR),
    (DCE2_SMB_TDCNT_ZE, DCE2_SMB_TDCNT_ZE_STR),
    (DCE2_SMB_NB_LT_SMBHDR, DCE2_SMB_NB_LT_SMBHDR_STR),
    (DCE2_SMB_NB_LT_COM, DCE2_SMB_NB_LT_COM_STR),
    (DCE2_SMB_NB_LT_BCC, DCE2_SMB_NB_LT_BCC_STR),
    (DCE2_SMB_NB_LT_DSIZE, DCE2_SMB_NB_LT_DSIZE_STR),
    (DCE2_SMB_TDCNT_LT_DSIZE, DCE2_SMB_TDCNT_LT_DSIZE_STR),
    (DCE2_SMB_DSENT_GT_TDCNT, DCE2_SMB_DSENT_GT_TDCNT_STR),
    (DCE2_SMB_BCC_LT_DSIZE, DCE2_SMB_BCC_LT_DSIZE_STR),
    (DCE2_SMB_INVALID_DSIZE, DCE2_SMB_INVALID_DSIZE_STR),
    (DCE2_SMB_EXCESSIVE_TREE_CONNECTS, DCE2_SMB_EXCESSIVE_TREE_CONNECTS_STR),
    (DCE2_SMB_EXCESSIVE_READS, DCE2_SMB_EXCESSIVE_READS_STR),
    (DCE2_SMB_EXCESSIVE_CHAINING, DCE2_SMB_EXCESSIVE_CHAINING_STR),
    (DCE2_SMB_MULT_CHAIN_SS, DCE2_SMB_MULT_CHAIN_SS_STR),
    (DCE2_SMB_MULT_CHAIN_TC, DCE2_SMB_MULT_CHAIN_TC_STR),
    (DCE2_SMB_CHAIN_SS_LOGOFF, DCE2_SMB_CHAIN_SS_LOGOFF_STR),
    (DCE2_SMB_CHAIN_TC_TDIS, DCE2_SMB_CHAIN_TC_TDIS_STR),
    (DCE2_SMB_CHAIN_OPEN_CLOSE, DCE2_SMB_CHAIN_OPEN_CLOSE_STR),
    (DCE2_SMB_INVALID_SHARE, DCE2_SMB_INVALID_SHARE_STR),
    (DCE2_SMB_V1, DCE2_SMB_V1_STR),
    (DCE2_SMB_V2, DCE2_SMB_V2_STR),
    (DCE2_SMB_INVALID_BINDING, DCE2_SMB_INVALID_BINDING_STR),
    (DCE2_SMB2_EXCESSIVE_COMPOUNDING, DCE2_SMB2_EXCESSIVE_COMPOUNDING_STR),
    (DCE2_SMB_DCNT_ZERO, DCE2_SMB_DCNT_ZERO_STR),
    (DCE2_SMB_MAX_REQS_EXCEEDED, DCE2_SMB_MAX_REQS_EXCEEDED_STR),
    (DCE2_SMB_REQS_SAME_MID, DCE2_SMB_REQS_SAME_MID_STR),
    (DCE2_SMB_DEPR_DIALECT_NEGOTIATED, DCE2_SMB_DEPR_DIALECT_NEGOTIATED_STR),
    (DCE2_SMB_DEPR_COMMAND_USED, DCE2_SMB_DEPR_COMMAND_USED_STR),
    (DCE2_SMB_UNUSUAL_COMMAND_USED, DCE2_SMB_UNUSUAL_COMMAND_USED_STR),
    (DCE2_SMB_INVALID_SETUP_COUNT, DCE2_SMB_INVALID_SETUP_COUNT_STR),
    (DCE2_SMB_MULTIPLE_NEGOTIATIONS, DCE2_SMB_MULTIPLE_NEGOTIATIONS_STR),
    (DCE2_SMB_EVASIVE_FILE_ATTRS, DCE2_SMB_EVASIVE_FILE_ATTRS_STR),
    (DCE2_SMB_INVALID_FILE_OFFSET, DCE2_SMB_INVALID_FILE_OFFSET_STR),
    (DCE2_SMB_BAD_NEXT_COMMAND_OFFSET, DCE2_SMB_BAD_NEXT_COMMAND_OFFSET_STR),
    (DCE2_SMB_EXCESSIVE_FILE_CHUNKS, DCE2_SMB_EXCESSIVE_FILE_CHUNKS_STR),
    (DCE2_SMB_SEG_BUFFER_OVERRUN, DCE2_SMB_SEG_BUFFER_OVERRUN_STR),
    (DCE2_SMB_EXCESSIVE_WRITEX_RAW, DCE2_SMB_EXCESSIVE_WRITEX_RAW_STR),
    (DCE2_SMB_EXCESSIVE_CHAINED_WRITEX, DCE2_SMB_EXCESSIVE_CHAINED_WRITEX_STR),
];

// Peg names (ground dce_smb_module.cc:38-198: dce2_smb_pegs[]; LRU_CACHE_LOCAL_PEGS expanded
// by the ground macro into v2_lru_* entries which are unported)
pub const DCE2_SMB_PEGS: &[(&str, &str)] = &[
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
    ("sessions", "total smb sessions"),
    ("packets", "total smb packets"),
    ("ignored_bytes", "total ignored bytes"),
    ("smb_client_segs_reassembled", "total smb client segments reassembled"),
    ("smb_server_segs_reassembled", "total smb server segments reassembled"),
    ("max_outstanding_requests", "maximum outstanding requests"),
    ("files_processed", "total smb files processed"),
    ("v2_setup", "total number of SMBv2 setup packets seen"),
    ("v2_setup_err_resp", "total number of SMBv2 setup error response packets seen"),
    ("v2_tree_cnct", "total number of SMBv2 tree connect packets seen"),
    ("v2_crt", "total number of SMBv2 create packets seen"),
    ("v2_wrt", "total number of SMBv2 write packets seen"),
    ("v2_read", "total number of SMBv2 read packets seen"),
    ("v2_setinfo", "total number of SMBv2 set info packets seen"),
    ("v2_cls", "total number of SMBv2 close packets seen"),
    ("v2_tree_discn", "total number of SMBv2 tree disconnect packets seen"),
    ("v2_logoff", "total number of SMBv2 logoff"),
    ("v2_ioctl", "total number of ioctl calls"),
    ("concurrent_sessions", "total concurrent sessions"),
    ("max_concurrent_sessions", "maximum concurrent sessions"),
    ("total_smb1_sessions", "total smb1 sessions"),
    ("total_smb2_sessions", "total smb2 sessions"),
    ("total_encrypted_sessions", "total encrypted sessions"),
    ("total_mc_sessions", "total multichannel sessions"),
    ("smb_empty_nbss_batches", "total number of empty-NBSS-frame batches accumulated by the SMB PAF splitter"),
    ("smb_nbss_hdr_rejected", "total number of NBSS headers with a known type but an invalid flags or trailer length"),
    ("total_sessions", "total smb sessions"),
];

// Parameter table (ground dce_smb_module.cc:202-279: s_params[])
pub const DCE2_SMB_PARAMS: &[(&str, &str)] = &[
    ("limit_alerts", "bool, default true: limit DCE alert to at most one per signature per flow"),
    ("disable_defrag", "bool, default false: disable DCE/RPC defragmentation"),
    ("max_frag_len", "int 1514:65535, default 65535: maximum fragment size for defragmentation"),
    ("reassemble_threshold", "int 0:65535, default 0: minimum bytes received before performing reassembly"),
    ("smb_fingerprint_policy", "enum none|client|server|both, default none: target based SMB policy to use"),
    ("policy", "enum Win2000|WinXP|WinVista|Win2003|Win2008|Win7|Samba|Samba-3.0.37|Samba-3.0.22|Samba-3.0.20, default WinXP: target based policy to use"),
    ("smb_max_chain", "int 0:255, default 3: SMB max chain size"),
    ("smb_max_compound", "int 0:255, default 3: SMB max compound size"),
    ("valid_smb_versions", "multi v1|v2|all, default all: valid SMB versions"),
    ("smb_file_depth", "int -1:32767, default 16384: SMB file depth for file data (-1 = disabled, 0 = unlimited)"),
    ("smb_invalid_shares", "string: SMB shares to alert on"),
    ("smb_legacy_mode", "bool, default false: inspect only SMBv1"),
    ("smb_max_credit", "int 1:65535, default 8192: Maximum number of outstanding request"),
    ("memcap", "int 512:maxSZ, default 8388608: Memory utilization limit on SMBv2 cache"),
    ("smb_max_file_chunks", "int 1:65535, default 1024: maximum out-of-order file data chunks buffered per tracker"),
    ("smb_max_writex_detects", "int 0:255, default 10: maximum file data detections per SMB message on the chained WriteAndX path, 0 is unlimited"),
];

/// SMB share entry (ground dce_smb.h:368-372: struct dce2SmbShare)
#[derive(Debug, Clone)]
pub struct SmbShare {
    pub ascii_str: String,
}

/// SMB fingerprint policy (ground dce_smb.h:343-348: enum dce2SmbFingerprintPolicy)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmbFingerprintPolicy {
    Disabled,
    Client,
    Server,
    Both,
}

/// SMB protocol configuration (ground dce_smb.h:392-410: struct dce2SmbProtoConf)
#[derive(Debug, Clone)]
pub struct Dce2SmbProtoConf {
    pub common: Dce2CoProtoConf,
    pub smb_fingerprint_policy: SmbFingerprintPolicy,
    pub smb_max_chain: u8,
    pub smb_max_compound: u8,
    pub smb_valid_versions_mask: u16,
    pub smb_file_depth: i16,
    pub smb_invalid_shares: Vec<SmbShare>,
    pub legacy_mode: bool,
    pub smb_max_credit: u16,
    pub memcap: u64,
    pub smb_max_file_chunks: u16,
    pub smb_max_writex_detects: u8,
}

impl Default for Dce2SmbProtoConf {
    fn default() -> Self {
        // ground dce_smb.h:392-410 field defaults
        Self {
            common: Dce2CoProtoConf::default(),
            smb_fingerprint_policy: SmbFingerprintPolicy::Disabled,
            smb_max_chain: 3,
            smb_max_compound: 3,
            smb_valid_versions_mask: DCE2_VALID_SMB_VERSION_FLAG_V1 | DCE2_VALID_SMB_VERSION_FLAG_V2,
            smb_file_depth: 16384,
            smb_invalid_shares: Vec::new(),
            legacy_mode: false,
            smb_max_credit: 8192,
            memcap: 8388608,
            smb_max_file_chunks: 1024,
            smb_max_writex_detects: 10,
        }
    }
}

/// DCE/RPC SMB module (ground dce_smb_module.h:127-158: class Dce2SmbModule)
pub struct Dce2SmbModule {
    pub config: Dce2SmbProtoConf,
}

impl Dce2SmbModule {
    /// ground dce_smb_module.cc:336-339: Dce2SmbModule() : Module(DCE2_SMB_NAME, DCE2_SMB_HELP, s_params)
    pub fn new() -> Self {
        Dce2SmbModule {
            config: Dce2SmbProtoConf::default(),
        }
    }

    /// ground dce_smb_module.cc:489-543: bool set(const char*, Value& v, SnortConfig*)
    pub fn set(&mut self, key: &str, value: &[u8]) -> bool {
        // ground line 490-491: dce2_set_co_config(v, config.common)
        if self.set_co_config(key, value) {
            return true;
        }

        let s = match std::str::from_utf8(value) {
            Ok(s) => s.to_string(),
            Err(_) => return false,
        };

        // ground lines 493-494: smb_fingerprint_policy
        if key == "smb_fingerprint_policy" {
            self.config.smb_fingerprint_policy = match s.as_str() {
                "none" => SmbFingerprintPolicy::Disabled,
                "client" => SmbFingerprintPolicy::Client,
                "server" => SmbFingerprintPolicy::Server,
                "both" => SmbFingerprintPolicy::Both,
                _ => return false,
            };
            return true;
        }

        // ground lines 496-497: smb_max_chain
        if key == "smb_max_chain" {
            if let Ok(v) = s.parse::<u8>() {
                self.config.smb_max_chain = v;
                return true;
            }
            return false;
        }

        // ground lines 499-500: smb_max_compound
        if key == "smb_max_compound" {
            if let Ok(v) = s.parse::<u8>() {
                self.config.smb_max_compound = v;
                return true;
            }
            return false;
        }

        // ground lines 502-503: valid_smb_versions
        if key == "valid_smb_versions" {
            set_smb_versions_mask(&mut self.config, &s);
            return true;
        }

        // ground lines 505-506: smb_file_depth
        if key == "smb_file_depth" {
            if let Ok(v) = s.parse::<i16>() {
                self.config.smb_file_depth = v;
                return true;
            }
            return false;
        }

        // ground lines 508-509: smb_invalid_shares
        if key == "smb_invalid_shares" {
            self.config.smb_invalid_shares = parse_invalid_shares(&s);
            return true;
        }

        // ground lines 511-512: smb_legacy_mode
        if key == "smb_legacy_mode" {
            if let Ok(v) = s.parse::<bool>() {
                self.config.legacy_mode = v;
                return true;
            }
            return false;
        }

        // ground lines 514-515: smb_max_credit
        if key == "smb_max_credit" {
            if let Ok(v) = s.parse::<u16>() {
                self.config.smb_max_credit = v;
                return true;
            }
            return false;
        }

        // ground lines 517-518: smb_max_file_chunks
        if key == "smb_max_file_chunks" {
            if let Ok(v) = s.parse::<u16>() {
                self.config.smb_max_file_chunks = v;
                return true;
            }
            return false;
        }

        // ground lines 520-521: smb_max_writex_detects
        if key == "smb_max_writex_detects" {
            if let Ok(v) = s.parse::<u8>() {
                self.config.smb_max_writex_detects = v;
                return true;
            }
            return false;
        }

        // ground lines 523-524: memcap
        if key == "memcap" {
            if let Ok(v) = s.parse::<u64>() {
                self.config.memcap = v;
                return true;
            }
            return false;
        }

        false
    }

    /// ground dce_common.cc:102-115: dce2_set_co_config (policy + reassemble_threshold + common)
    fn set_co_config(&mut self, key: &str, value: &[u8]) -> bool {
        if dce2_set_common_config(&mut self.config.common.common, key, value) {
            return true;
        }
        let s = match std::str::from_utf8(value) {
            Ok(s) => s.to_string(),
            Err(_) => return false,
        };
        if key == "policy" {
            if let Some(v) = Self::parse_policy(&s) {
                self.config.common.policy = v;
                return true;
            }
            return false;
        }
        if key == "reassemble_threshold" {
            if let Ok(v) = s.parse::<u16>() {
                self.config.common.co_reassemble_threshold = v;
                return true;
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

    /// ground dce_smb_module.cc:545-549: void get_data(dce2SmbProtoConf&)
    pub fn get_data(&self) -> Dce2SmbProtoConf {
        self.config.clone()
    }
}

/// Set SMB versions mask (ground dce_smb_module.cc:410-427: set_smb_versions_mask)
fn set_smb_versions_mask(config: &mut Dce2SmbProtoConf, s: &str) {
    config.smb_valid_versions_mask = 0;

    if s.contains("v1") {
        config.smb_valid_versions_mask |= DCE2_VALID_SMB_VERSION_FLAG_V1;
    }
    if s.contains("v2") {
        config.smb_valid_versions_mask |= DCE2_VALID_SMB_VERSION_FLAG_V2;
    }
    if s.contains("all") {
        config.smb_valid_versions_mask = DCE2_VALID_SMB_VERSION_FLAG_V1;
        config.smb_valid_versions_mask |= DCE2_VALID_SMB_VERSION_FLAG_V2;
    }
}

/// Get SMB versions string (ground dce_smb_module.cc:429-438: get_smb_versions)
pub fn get_smb_versions(mask: u16) -> &'static str {
    match mask {
        DCE2_VALID_SMB_VERSION_FLAG_V1 => "v1",
        DCE2_VALID_SMB_VERSION_FLAG_V2 => "v2",
        _ => "all",
    }
}

/// Parse invalid shares (ground dce_smb_module.cc:440-510: set_smb_invalid_shares, simplified
/// to uppercase + dedup; ground stores unicode_str too, Rust keeps only the ascii key)
fn parse_invalid_shares(s: &str) -> Vec<SmbShare> {
    let mut shares: Vec<SmbShare> = Vec::new();
    for tok in s.split_whitespace() {
        let upper = tok.to_uppercase();
        // ground lines 481-487: no-dups flag
        if !shares.iter().any(|sh| sh.ascii_str == upper) {
            shares.push(SmbShare { ascii_str: upper });
        }
    }
    shares
}

/// Get shares string (ground dce_smb_module.cc:313-332: get_shares)
pub fn get_shares(shares: &[SmbShare]) -> String {
    if shares.is_empty() {
        return "none".to_string();
    }
    shares
        .iter()
        .map(|s| s.ascii_str.as_str())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Print SMB configuration (ground dce_smb_module.cc:551-571: print_dce2_smb_conf)
pub fn print_dce2_smb_conf(config: &Dce2SmbProtoConf) {
    // ground line 552: print_dce2_co_config(config.common)
    // (dce_common.rs does not export print_dce2_co_config; omitted)
    eprintln!("smb_fingerprint_policy = {}", DCE2_SMB_FINGERPRINT_POLICY_STRINGS[config.smb_fingerprint_policy as usize]);
    eprintln!("smb_max_chain = {}", config.smb_max_chain);
    eprintln!("smb_max_compound = {}", config.smb_max_compound);
    eprintln!("valid_smb_versions = {}", get_smb_versions(config.smb_valid_versions_mask));
    eprintln!("smb_file_depth = {}", config.smb_file_depth);
    eprintln!("smb_invalid_shares = {}", get_shares(&config.smb_invalid_shares));
    eprintln!("smb_legacy_mode = {}", config.legacy_mode);
    eprintln!("smb_max_credit = {}", config.smb_max_credit);
    eprintln!("smb_max_file_chunks = {}", config.smb_max_file_chunks);
    eprintln!("smb_max_writex_detects = {}", config.smb_max_writex_detects);
}
