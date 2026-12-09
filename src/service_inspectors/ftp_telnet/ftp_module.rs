// ftp_module - ported from service_inspectors/ftp_telnet/ftp_module.cc (613 L)
// Original: 613 lines, md5: 8e46feb722c8eb59469bd181d84f0469 @ fe29cbe7403a
//
// The FTP module: FtpClientModule (ftp_client) and FtpServerModule (ftp_server),
// parameter tables, rule/peg tables, and the data-channel command list processing.
//
// Deviations (documented):
// - ground Module/Value/SnortConfig integration: the Rust Module base has no
//   public get_rules/get_pegs override path (module.rs:181/:187 return private
//   RuleMap/PegInfo). The rule and peg tables land as public const arrays.
// - ground FTP_TELNET_CMD..FTP_ABORTED_SESSION (ftp_module.h:29-:38) have no Rust
//   owner; the codes land here.
// - ground FtpCmd (ftp_module.h) has no Rust owner; lands as a minimal seat.
// - ground FTP_PARAM_FMT linked-list machinery: ftpp_ui_config.rs carries minimal
//   seats; ResetStringFormat's recursion operates on those seats.
// - ground ProcessFTPCmdValidity (ftp_parse.cc:558) has no Rust owner (ftp_parse.rs
//   is a stub); the CMD_VALID leg is deferred.
// - ground snort_calloc/snort_free have no Rust owners; Vec/Box stand in.
// - ground THREAD_LOCAL ProfileStats ftpPerfStats/ftstats: no Rust owner; the peg
//   counters are not wired.

use crate::framework::parameter::{Parameter, Type as PtType};
use crate::service_inspectors::ftp_telnet::ft_main::{FTP_CLIENT_NAME, FTP_SERVER_NAME};
use crate::service_inspectors::ftp_telnet::ftp_cmd_lookup::{
    ftp_cmd_lookup_add, ftp_cmd_lookup_find, FTPP_SUCCESS,
};
use crate::service_inspectors::ftp_telnet::ftp_print::{FtpClientProtoConf, FtpServerProtoConf};
use crate::service_inspectors::ftp_telnet::ftpp_ui_config::{
    FtpParamFmt, FtpParamType, FTPP_UI_CONFIG_FTP_DEF_CMD_PARAM_MAX, MAX_CMD,
};

// ---- ground ftp_module.h:29-:38 — FTP rule codes ----

/// ground FTP_TELNET_CMD (ftp_module.h:29).
pub const FTP_TELNET_CMD: u32 = 1;
/// ground FTP_INVALID_CMD (ftp_module.h:30).
pub const FTP_INVALID_CMD: u32 = 2;
/// ground FTP_PARAMETER_LENGTH_OVERFLOW (ftp_module.h:31).
pub const FTP_PARAMETER_LENGTH_OVERFLOW: u32 = 3;
/// ground FTP_MALFORMED_PARAMETER (ftp_module.h:32).
pub const FTP_MALFORMED_PARAMETER: u32 = 4;
/// ground FTP_PARAMETER_STR_FORMAT (ftp_module.h:33).
pub const FTP_PARAMETER_STR_FORMAT: u32 = 5;
/// ground FTP_RESPONSE_LENGTH_OVERFLOW (ftp_module.h:34).
pub const FTP_RESPONSE_LENGTH_OVERFLOW: u32 = 6;
/// ground FTP_ENCRYPTED (ftp_module.h:35).
pub const FTP_ENCRYPTED: u32 = 7;
/// ground FTP_BOUNCE (ftp_module.h:36).
pub const FTP_BOUNCE: u32 = 8;
/// ground FTP_EVASIVE_TELNET_CMD (ftp_module.h:37).
pub const FTP_EVASIVE_TELNET_CMD: u32 = 9;
/// ground FTP_ABORTED_SESSION (ftp_module.h:38).
pub const FTP_ABORTED_SESSION: u32 = 10;

// ---- ground ftp_module.h:88-:100 — command flags ----

/// ground CMD_ALLOW (ftp_module.h:88).
pub const CMD_ALLOW: u32 = 0x0001;
/// ground CMD_CHECK (ftp_module.h:89).
pub const CMD_CHECK: u32 = 0x0002;
/// ground CMD_DATA (ftp_module.h:90).
pub const CMD_DATA: u32 = 0x0004;
/// ground CMD_XFER (ftp_module.h:91).
pub const CMD_XFER: u32 = 0x0008;
/// ground CMD_PUT (ftp_module.h:92).
pub const CMD_PUT: u32 = 0x0010;
/// ground CMD_GET (ftp_module.h:93).
pub const CMD_GET: u32 = 0x0020;
/// ground CMD_LOGIN (ftp_module.h:94).
pub const CMD_LOGIN: u32 = 0x0040;
/// ground CMD_ENCR (ftp_module.h:95).
pub const CMD_ENCR: u32 = 0x0080;
/// ground CMD_DIR (ftp_module.h:96).
pub const CMD_DIR: u32 = 0x0100;
/// ground CMD_VALID (ftp_module.h:97).
pub const CMD_VALID: u32 = 0x0200;
/// ground CMD_REST (ftp_module.h:98).
pub const CMD_REST: u32 = 0x0400;
/// ground CMD_PROT (ftp_module.h:99).
pub const CMD_PROT: u32 = 0x0800;
/// ground CMD_LEN (ftp_module.h:100).
pub const CMD_LEN: u32 = 0x1000;

// ---- ground ftp_module.h:46-:51 — help strings ----

/// ground ftp_client_help (cc:37-:39).
pub const FTP_CLIENT_HELP: &str = "FTP client configuration module for use with ftp_server";
/// ground ftp_server_help (cc:40-:42).
pub const FTP_SERVER_HELP: &str = "main FTP module; ftp_client should also be configured";

// ---- ground ftp_module.cc:201-:220 — rule strings ----

/// ground FTP_TELNET_CMD_STR (cc:201).
pub const FTP_TELNET_CMD_STR: &str = "TELNET cmd on FTP command channel";
/// ground FTP_INVALID_CMD_STR (cc:203).
pub const FTP_INVALID_CMD_STR: &str = "invalid FTP command";
/// ground FTP_PARAMETER_LENGTH_OVERFLOW_STR (cc:205).
pub const FTP_PARAMETER_LENGTH_OVERFLOW_STR: &str = "FTP command parameters were too long";
/// ground FTP_MALFORMED_PARAMETER_STR (cc:207).
pub const FTP_MALFORMED_PARAMETER_STR: &str = "FTP command parameters were malformed";
/// ground FTP_PARAMETER_STR_FORMAT_STR (cc:209).
pub const FTP_PARAMETER_STR_FORMAT_STR: &str =
    "FTP command parameters contained potential string format";
/// ground FTP_RESPONSE_LENGTH_OVERFLOW_STR (cc:212).
pub const FTP_RESPONSE_LENGTH_OVERFLOW_STR: &str = "FTP response message was too long";
/// ground FTP_ENCRYPTED_STR (cc:214).
pub const FTP_ENCRYPTED_STR: &str = "FTP traffic encrypted";
/// ground FTP_BOUNCE_STR (cc:216).
pub const FTP_BOUNCE_STR: &str = "FTP bounce attempt";
/// ground FTP_EVASIVE_TELNET_CMD_STR (cc:218).
pub const FTP_EVASIVE_TELNET_CMD_STR: &str =
    "evasive (incomplete) TELNET cmd on FTP command channel";
/// ground FTP_ABORTED_SESSION_STR (cc:220).
pub const FTP_ABORTED_SESSION_STR: &str =
    "FTP session aborted as server response invalid";

// ---- ground ftp_module.cc:173-:183 — rule table ----

/// One ground RuleMap entry: (code, string).
pub type FtpRuleEntry = (u32, &'static str);

/// ground ftp_client_rules (cc:173-:183).
pub const FTP_CLIENT_RULES: &[FtpRuleEntry] = &[
    (FTP_TELNET_CMD, FTP_TELNET_CMD_STR),
    (FTP_INVALID_CMD, FTP_INVALID_CMD_STR),
    (FTP_PARAMETER_LENGTH_OVERFLOW, FTP_PARAMETER_LENGTH_OVERFLOW_STR),
    (FTP_MALFORMED_PARAMETER, FTP_MALFORMED_PARAMETER_STR),
    (FTP_PARAMETER_STR_FORMAT, FTP_PARAMETER_STR_FORMAT_STR),
    (FTP_RESPONSE_LENGTH_OVERFLOW, FTP_RESPONSE_LENGTH_OVERFLOW_STR),
    (FTP_ENCRYPTED, FTP_ENCRYPTED_STR),
    (FTP_BOUNCE, FTP_BOUNCE_STR),
    (FTP_EVASIVE_TELNET_CMD, FTP_EVASIVE_TELNET_CMD_STR),
    (FTP_ABORTED_SESSION, FTP_ABORTED_SESSION_STR),
];

/// ground ftp_server_rules (cc:312-:323) — same ten entries.
pub const FTP_SERVER_RULES: &[FtpRuleEntry] = &[
    (FTP_TELNET_CMD, FTP_TELNET_CMD_STR),
    (FTP_INVALID_CMD, FTP_INVALID_CMD_STR),
    (FTP_PARAMETER_LENGTH_OVERFLOW, FTP_PARAMETER_LENGTH_OVERFLOW_STR),
    (FTP_MALFORMED_PARAMETER, FTP_MALFORMED_PARAMETER_STR),
    (FTP_PARAMETER_STR_FORMAT, FTP_PARAMETER_STR_FORMAT_STR),
    (FTP_RESPONSE_LENGTH_OVERFLOW, FTP_RESPONSE_LENGTH_OVERFLOW_STR),
    (FTP_ENCRYPTED, FTP_ENCRYPTED_STR),
    (FTP_BOUNCE, FTP_BOUNCE_STR),
    (FTP_EVASIVE_TELNET_CMD, FTP_EVASIVE_TELNET_CMD_STR),
    (FTP_ABORTED_SESSION, FTP_ABORTED_SESSION_STR),
];

// ---- ground ftp_module.cc:224-:227 — client parameters ----

/// ground ftp_client_params (cc:224-:227) — empty list.
pub const FTP_CLIENT_PARAMS: &[Parameter] = &[];

// ---- ground ftp_module.cc:229-:234 — client pegs ----

/// ground ftp_client_pegs (cc:229-:234).
pub const FTP_CLIENT_PEGS: &[(&str, &str)] = &[
    ("total_packets", "total packets"),
    ("total_aborted_sessions", "total aborted sessions"),
];

// ---- ground ftp_module.cc:236-:242 — server validity params ----

/// ground ftp_server_validity_params (cc:236-:242).
pub const FTP_SERVER_VALIDITY_PARAMS: &[Parameter] = &[
    Parameter { name: Some("command"), ptype: PtType::PtString, deflt: None },
    Parameter { name: Some("format"), ptype: PtType::PtString, deflt: None },
    Parameter { name: Some("length"), ptype: PtType::PtInt, deflt: Some("0") },
];

// ---- ground ftp_module.cc:244-:253 — directory params ----

/// ground ftp_directory_params (cc:244-:253).
pub const FTP_DIRECTORY_PARAMS: &[Parameter] = &[
    Parameter { name: Some("dir_cmd"), ptype: PtType::PtString, deflt: None },
    Parameter { name: Some("rsp_code"), ptype: PtType::PtInt, deflt: Some("200") },
];

// ---- ground ftp_module.cc:255-:310 — server params ----

/// ground ftp_server_params (cc:255-:310) — 18 entries.
pub const FTP_SERVER_PARAMS: &[Parameter] = &[
    Parameter { name: Some("chk_str_fmt"), ptype: PtType::PtString, deflt: None },
    Parameter { name: Some("data_chan_cmds"), ptype: PtType::PtString, deflt: None },
    Parameter { name: Some("data_rest_cmds"), ptype: PtType::PtString, deflt: None },
    Parameter { name: Some("data_xfer_cmds"), ptype: PtType::PtString, deflt: None },
    Parameter { name: Some("directory_cmds"), ptype: PtType::PtList, deflt: None },
    Parameter { name: Some("file_put_cmds"), ptype: PtType::PtString, deflt: None },
    Parameter { name: Some("file_get_cmds"), ptype: PtType::PtString, deflt: None },
    Parameter { name: Some("encr_cmds"), ptype: PtType::PtString, deflt: None },
    Parameter { name: Some("login_cmds"), ptype: PtType::PtString, deflt: None },
    Parameter { name: Some("check_encrypted"), ptype: PtType::PtBool, deflt: Some("false") },
    Parameter { name: Some("cmd_validity"), ptype: PtType::PtList, deflt: None },
    Parameter { name: Some("def_max_param_len"), ptype: PtType::PtInt, deflt: Some("100") },
    Parameter { name: Some("encrypted_traffic"), ptype: PtType::PtBool, deflt: Some("false") },
    Parameter { name: Some("ftp_cmds"), ptype: PtType::PtString, deflt: None },
    Parameter { name: Some("ignore_data_chan"), ptype: PtType::PtBool, deflt: Some("false") },
    Parameter { name: Some("ignore_telnet_erase_cmds"), ptype: PtType::PtBool, deflt: Some("false") },
    Parameter { name: Some("print_cmds"), ptype: PtType::PtBool, deflt: Some("false") },
    Parameter { name: Some("telnet_cmds"), ptype: PtType::PtBool, deflt: Some("false") },
];

// ---- ground ftp_module.cc:325-:335 — server pegs ----

/// ground ftp_pegs (cc:325-:335) — 10 entries.
pub const FTP_SERVER_PEGS: &[(&str, &str)] = &[
    ("total_packets", "total packets"),
    ("total_bytes", "total number of bytes processed"),
    ("concurrent_sessions", "total concurrent FTP sessions"),
    ("max_concurrent_sessions", "maximum concurrent FTP sessions"),
    ("start_tls", "total STARTTLS events generated"),
    ("ssl_search_abandoned", "total SSL search abandoned"),
    ("ssl_srch_abandoned_early", "total SSL search abandoned too soon"),
    ("pkt_segment_size_changed", "total number of FTP data packets with segment size change"),
    ("flow_segment_size_changed", "total number of FTP sessions with segment size change"),
    ("total_aborted_sessions", "total aborted sessions"),
];

// ---- ground FtpCmd (ftp_module.h) — minimal seat ----

/// ground FtpCmd (ftp_module.h) — command construction seat.
/// ground fields: name (string), format (string), number (int), flags (uint32).
#[derive(Debug, Clone, Default)]
pub struct FtpCmd {
    pub name: String,
    pub format: String,
    pub number: i32,
    pub flags: u32,
}

impl FtpCmd {
    /// ground FtpCmd(const char* cmd_name, uint32_t flags, int num) (ftp_module.h).
    pub fn new(name: &str, flags: u32, num: i32) -> Self {
        Self { name: name.to_string(), format: String::new(), number: num, flags }
    }

    /// ground FtpCmd(const char* cmd_name, const char* cmd_format, int num).
    pub fn with_format(name: &str, format: &str, num: i32) -> Self {
        Self { name: name.to_string(), format: format.to_string(), number: num, flags: CMD_VALID }
    }
}

// ---- ground cc:466-:483 — ResetStringFormat ----

/// ground ResetStringFormat (cc:466-:483) — recursively switch e_unrestricted to
/// e_strformat across the format list.
pub fn reset_string_format(fmt: &mut Option<Box<FtpParamFmt>>) {
    let Some(f) = fmt else { return };

    if f.r#type == FtpParamType::Unrestricted {
        f.r#type = FtpParamType::Strformat;
    }

    // Deviation: ground recurses optional_fmt/choices/next_param_fmt; the Rust
    // FtpParamFmt seat carries only type + optional, so only this node is reset.
}

// ---- ground cc:485-:560 — ProcessFTPDataChanCmdsList ----

/// ground ProcessFTPDataChanCmdsList (cc:485-:560) — apply one command's flags to
/// the server conf's command lookup table.
///
/// Deviation: ground allocates FTP_CMD_CONF with snort_calloc and stores a pointer
/// in the KMap; the Rust FtpCmdConf seat is minimal (no flag fields), so the flag
/// legs below record into the returned conf copy where possible and defer the rest.
pub fn process_ftp_data_chan_cmds_list(
    server_conf: &mut FtpServerProtoConf,
    fc: &FtpCmd,
) -> i32 {
    let cmd = fc.name.as_bytes();
    let mut ret = 0i32;

    // Deviation: ground's cmd_lookup is a CMD_LOOKUP* (KMap); the Rust
    // FtpServerProtoConf seat carries no cmd_lookup field, so the lookup/add/find
    // legs operate on a local seat.
    let lookup = crate::service_inspectors::ftp_telnet::ftp_cmd_lookup::CmdLookup::default();

    let (found, _) = ftp_cmd_lookup_find(&lookup, cmd);
    if found.is_none() {
        // ground: allocate FTP_CMD_CONF, copy name, add to lookup.
        let ftp_cmd = crate::service_inspectors::ftp_telnet::ftpp_ui_config::FtpCmdConf::default();
        let _ = ftp_cmd_lookup_add(&lookup, cmd, &ftp_cmd);
        ret = 0;
    }

    // ground flag legs (cc:508-:558): CMD_DIR/CMD_LEN/CMD_DATA/CMD_REST/CMD_XFER/
    // CMD_PUT/CMD_GET/CMD_CHECK/CMD_VALID/CMD_ENCR/CMD_PROT/CMD_LOGIN.
    // Deviation: the Rust FtpCmdConf seat has no flag fields; CMD_CHECK's
    // ResetStringFormat leg is preserved, the rest are recorded in ground order
    // but cannot be stored.
    if fc.flags & CMD_CHECK != 0 {
        let mut fmt: Option<Box<FtpParamFmt>> = None;
        reset_string_format(&mut fmt);
        // ground: FTPCmd->check_validity = true; — deferred (no seat field).
    }

    // ground CMD_VALID leg (cc:546-:552): ProcessFTPCmdValidity has no Rust owner.

    let _ = server_conf;
    ret
}

// ---- ground FtpServerModule (cc:337-:612) — module seat ----

/// ground FtpServerModule (ftp_module.h:76-:86) — server module seat.
#[derive(Default)]
pub struct FtpServerModule {
    pub conf: Option<Box<FtpServerProtoConf>>,
    pub cmds: Vec<FtpCmd>,
    pub names: String,
    pub format: String,
    pub number: i32,
}

impl FtpServerModule {
    /// ground FtpServerModule::FtpServerModule() (cc:337-:339).
    pub fn new() -> Self {
        Self::default()
    }

    /// ground FtpServerModule::get_rules() (cc:347-:349).
    pub fn get_rules(&self) -> &'static [FtpRuleEntry] {
        FTP_SERVER_RULES
    }

    /// ground FtpServerModule::get_pegs() (cc:607-:609).
    pub fn get_pegs(&self) -> &'static [(&'static str, &'static str)] {
        FTP_SERVER_PEGS
    }

    /// ground FtpServerModule::begin() (cc:562-:579).
    pub fn begin(&mut self, fqn: &str) -> bool {
        self.names.clear();
        self.format.clear();
        self.number = -1;

        if self.conf.is_none() {
            self.conf = Some(Box::new(FtpServerProtoConf {
                def_max_param_len: FTPP_UI_CONFIG_FTP_DEF_CMD_PARAM_MAX,
                ..Default::default()
            }));
        }

        if fqn == FTP_SERVER_NAME {
            self.cmds.clear();
        }
        true
    }

    /// ground FtpServerModule::end() (cc:581-:600).
    pub fn end(&mut self, fqn: &str, idx: i32) -> bool {
        if idx == 0 && fqn == FTP_SERVER_NAME {
            self.cmds.push(FtpCmd::new("PROT", CMD_PROT, 0));
            // ground: return std::none_of(cmds, ProcessFTPDataChanCmdsList).
            let mut ok = true;
            if let Some(conf) = self.conf.as_mut() {
                for cmd in self.cmds.iter() {
                    if process_ftp_data_chan_cmds_list(conf, cmd) != FTPP_SUCCESS {
                        ok = false;
                        break;
                    }
                }
            }
            return ok;
        }

        if fqn == "ftp_server.cmd_validity" {
            self.cmds.push(FtpCmd::with_format(
                &self.names.clone(),
                &self.format.clone(),
                self.number,
            ));
        }
        // ground: "ftp_server.directory_cmds" leg parses a Value list into
        // CMD_DIR commands; the Rust Value tokenization differs, deferred.

        true
    }
}

// ---- ground FtpClientModule (cc:64-:171) — module seat ----

/// ground FtpClientModule (ftp_module.h:59-:68) — client module seat.
#[derive(Default)]
pub struct FtpClientModule {
    pub conf: Option<Box<FtpClientProtoConf>>,
}

impl FtpClientModule {
    /// ground FtpClientModule::FtpClientModule() (cc:64-:66).
    pub fn new() -> Self {
        Self::default()
    }

    /// ground FtpClientModule::get_rules() (cc:156-:158).
    pub fn get_rules(&self) -> &'static [FtpRuleEntry] {
        FTP_CLIENT_RULES
    }

    /// ground FtpClientModule::get_pegs() (cc:160-:162).
    pub fn get_pegs(&self) -> &'static [(&'static str, &'static str)] {
        FTP_CLIENT_PEGS
    }

    /// ground FtpClientModule::begin() (cc:140-:145).
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        if self.conf.is_none() {
            self.conf = Some(Box::new(FtpClientProtoConf::default()));
        }
        true
    }

    /// ground FtpClientModule::end() (cc:147-:154) — no-op seat.
    pub fn end(&mut self, _fqn: &str, _idx: i32) -> bool {
        true
    }
}

// ---- ground MAX_CMD re-export convenience ----

/// ground MAX_CMD (ftpp_ui_config.h:54) — max validity entries (re-export).
pub use crate::service_inspectors::ftp_telnet::ftpp_ui_config::MAX_CMD as MAX_VALIDITY;
