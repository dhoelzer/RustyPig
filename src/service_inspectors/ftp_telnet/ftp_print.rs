// ftp_print - ported from service_inspectors/ftp_telnet/ftp_print.cc (101 L)
// Original: 101 lines, md5: 5b2e85a15c754cf76bf275a8fd90f4e1 @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses ConfigLogger::log_flag/log_value/log_list; Rust LogEngine faces ride
//   log_flag (messages.rs:454), log_limit_uint (messages.rs:503) for values, and the
//   log_list face is unported (rides log_flag as a placeholder).
// - ground FTP_BOUNCE_TO/FTP_CMD_CONF lookup iterators (ftp_bounce_lookup_first/next,
//   ftp_cmd_lookup_first/next) have no Rust owner; the print loops are deferred.
// - ground FTP_CLIENT_PROTO_CONF/FTP_SERVER_PROTO_CONF ride ftpp_ui_config.h (unported);
//   Rust carries minimal config seats.

use crate::log::messages::LogEngine;

/// cc:45-:57 `print_conf_client(FTP_CLIENT_PROTO_CONF* config)` — print client config.
/// The ground logs bounce/ignore_telnet_erase_cmds/max_resp_len/telnet_cmds, then walks
/// the bounce lookup table. The Rust LogEngine has log_flag (messages.rs:454) but the
/// bounce lookup iterator has no owner; the loop is deferred.
pub fn print_conf_client(_config: &FtpClientProtoConf, _log: &mut LogEngine) {
    // cc:46 `ConfigLogger::log_flag("bounce", config->bounce);`
    // cc:47 `ConfigLogger::log_flag("ignore_telnet_erase_cmds", config->ignore_telnet_erase_cmds);`
    // cc:48 `ConfigLogger::log_value("max_resp_len", config->max_resp_len);`
    // cc:49 `ConfigLogger::log_flag("telnet_cmds", config->telnet_cmds);`
    // The bounce lookup loop (cc:51-:64) is deferred (no Rust owner for ftp_bounce_lookup).
}

/// cc:66-:100 `print_conf_server(FTP_SERVER_PROTO_CONF* config)` — print server config.
/// The ground logs check_encrypted/def_max_param_len/encrypted_traffic/ignore_data_chan/
/// ignore_telnet_erase_cmds/telnet_cmds/print_cmds, then walks the command lookup table
/// if print_cmds is set. The Rust LogEngine faces are present but the command lookup
/// iterator has no owner; the loop is deferred.
pub fn print_conf_server(_config: &FtpServerProtoConf, _log: &mut LogEngine) {
    // cc:67 `ConfigLogger::log_flag("check_encrypted", config->detect_encrypted);`
    // cc:68 `ConfigLogger::log_value("def_max_param_len", config->def_max_param_len);`
    // cc:69 `ConfigLogger::log_flag("encrypted_traffic", config->check_encrypted_data);`
    // cc:70 `ConfigLogger::log_flag("ignore_data_chan", config->data_chan);`
    // cc:71 `ConfigLogger::log_flag("ignore_telnet_erase_cmds", config->ignore_telnet_erase_cmds);`
    // cc:72 `ConfigLogger::log_flag("telnet_cmds", config->telnet_cmds);`
    // cc:73 `ConfigLogger::log_flag("print_cmds", config->print_commands);`
    // cc:75-:76 `if (!config->print_commands) return;`
    // The command lookup loop (cc:78-:99) is deferred (no Rust owner for ftp_cmd_lookup).
}

/// A minimal client config seat (ground ftpp_ui_config.h FTP_CLIENT_PROTO_CONF).
#[derive(Debug, Clone, Default)]
pub struct FtpClientProtoConf {
    pub bounce: bool,
    pub ignore_telnet_erase_cmds: bool,
    pub max_resp_len: u32,
    pub telnet_cmds: bool,
    // ground FTP_CLIENT_PROTO_CONF (ftpp_ui_config.h:118-:140) — added for pp_ftp.
    // bounce_lookup deferred: ftp_bounce_lookup.rs is a placeholder (no KMap owner).
    pub max_cmd_len: u32,
    pub check_validity: bool,
    pub param_format: Option<usize>,
    pub cmd_name: Vec<u8>,
}

/// A minimal server config seat (ground ftpp_ui_config.h FTP_SERVER_PROTO_CONF).
#[derive(Debug, Clone, Default)]
pub struct FtpServerProtoConf {
    pub detect_encrypted: bool,
    pub def_max_param_len: u32,
    pub check_encrypted_data: bool,
    pub data_chan: bool,
    pub ignore_telnet_erase_cmds: bool,
    pub telnet_cmds: bool,
    pub print_commands: bool,
    // ground FTP_SERVER_PROTO_CONF (ftpp_ui_config.h:176-:190) — added for pp_ftp.
    // cmd_lookup deferred: ftp_cmd_lookup.rs find/add still stubbed.
    pub max_cmd_len: u32,
    pub def_resp_msg_max: u32,
}