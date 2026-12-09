// ftpp_ui_config - ported from service_inspectors/ftp_telnet/ftpp_ui_config.cc (171 L)
// Original: 171 lines, md5: 529047e4b4a646d68fc91140bc79b63b @ fe29cbe7403a
//
// Deviations (documented):
// - ground FTP_CLIENT_PROTO_CONF/FTP_SERVER_PROTO_CONF/TELNET_PROTO_CONF ride
//   ftpp_ui_config.h; Rust carries minimal config seats (ftp_print.rs already has
//   FtpClientProtoConf/FtpServerProtoConf; TelnetProtoConf rides telnet_module.rs).
// - ground ftp_bounce_lookup_init/cleanup and ftp_cmd_lookup_init/cleanup have
//   no Rust owners (ftp_bounce_lookup.rs ports them as placeholders); the config
//   constructors are no-ops.
// - ground FTP_DATE_FMT/FTP_PARAM_FMT/FTP_CMD_CONF have no Rust owners; the reset
//   functions are ported as placeholders.
// - ground snort_free has no Rust owner; the reset functions are no-ops.

/// ground FTPP_UI_CONFIG_TELNET_DEF_AYT_THRESHOLD (ftpp_ui_config.h:50) — -1.
pub const FTPP_UI_CONFIG_TELNET_DEF_AYT_THRESHOLD: i32 = -1;

/// ground FTPP_UI_CONFIG_FTP_DEF_RESP_MSG_MAX (ftpp_ui_config.h:51) — -1.
pub const FTPP_UI_CONFIG_FTP_DEF_RESP_MSG_MAX: i32 = -1;

/// ground FTPP_UI_CONFIG_FTP_DEF_CMD_PARAM_MAX (ftpp_ui_config.h:52) — 100.
pub const FTPP_UI_CONFIG_FTP_DEF_CMD_PARAM_MAX: u32 = 100;

/// ground MAX_CMD (ftpp_ui_config.h:54) — 4.
pub const MAX_CMD: u32 = 4;

/// ground FTP_PARAM_TYPE enum (ftpp_ui_config.h:62-74).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FtpParamType {
    #[default]
    Head,
    Unrestricted,
    Strformat,
    Int,
    Number,
    Char,
    Date,
    Literal,
    HostPort,
    LongHostPort,
    ExtdHostPort,
}

/// ground FTP_BOUNCE_TO (ftpp_ui_config.h) — bounce-to entry.
/// Note: ftp_bounce_lookup.rs already defines FtpBounceTo; this is a re-export.
pub use crate::service_inspectors::ftp_telnet::ftp_bounce_lookup::FtpBounceTo;

/// ground FTP_CLIENT_PROTO_CONF (ftpp_ui_config.h) — client protocol config.
/// Note: ftp_print.rs already defines FtpClientProtoConf; this is a re-export.
pub use crate::service_inspectors::ftp_telnet::ftp_print::FtpClientProtoConf;

/// ground FTP_SERVER_PROTO_CONF (ftpp_ui_config.h) — server protocol config.
/// Note: ftp_print.rs already defines FtpServerProtoConf; this is a re-export.
pub use crate::service_inspectors::ftp_telnet::ftp_print::FtpServerProtoConf;

/// ground TELNET_PROTO_CONF (ftpp_ui_config.h) — telnet protocol config.
/// Note: telnet_module.rs already defines TelnetProtoConf; this is a re-export.
pub use crate::service_inspectors::ftp_telnet::telnet_module::TelnetProtoConf;

/// cc:45-:48 `FTP_CLIENT_PROTO_CONF::FTP_CLIENT_PROTO_CONF()` — client config constructor.
/// ground: `ftp_bounce_lookup_init(&bounce_lookup);`
/// Deviation: ftp_bounce_lookup_init has no Rust owner; the constructor is a no-op.
pub fn ftp_client_proto_conf_new() -> FtpClientProtoConf {
    FtpClientProtoConf::default()
}

/// cc:50-:53 `FTP_CLIENT_PROTO_CONF::~FTP_CLIENT_PROTO_CONF()` — client config destructor.
/// ground: `ftp_bounce_lookup_cleanup(&bounce_lookup);`
/// Deviation: ftp_bounce_lookup_cleanup has no Rust owner; the destructor is a no-op.
pub fn ftp_client_proto_conf_drop(_conf: &mut FtpClientProtoConf) {
    // Cleanup deferred (no Rust owner).
}

/// cc:55-:58 `FTP_SERVER_PROTO_CONF::FTP_SERVER_PROTO_CONF()` — server config constructor.
/// ground: `ftp_cmd_lookup_init(&cmd_lookup);`
/// Deviation: ftp_cmd_lookup_init has no Rust owner; the constructor is a no-op.
pub fn ftp_server_proto_conf_new() -> FtpServerProtoConf {
    FtpServerProtoConf::default()
}

/// cc:60-:63 `FTP_SERVER_PROTO_CONF::~FTP_SERVER_PROTO_CONF()` — server config destructor.
/// ground: `ftp_cmd_lookup_cleanup(&cmd_lookup);`
/// Deviation: ftp_cmd_lookup_cleanup has no Rust owner; the destructor is a no-op.
pub fn ftp_server_proto_conf_drop(_conf: &mut FtpServerProtoConf) {
    // Cleanup deferred (no Rust owner).
}

/// cc:65-:70 `TELNET_PROTO_CONF::TELNET_PROTO_CONF()` — telnet config constructor.
/// ground: `normalize = check_encrypted_data = false; ayt_threshold = FTPP_UI_CONFIG_TELNET_DEF_AYT_THRESHOLD; detect_encrypted = false;`
pub fn telnet_proto_conf_new() -> TelnetProtoConf {
    TelnetProtoConf {
        ayt_threshold: FTPP_UI_CONFIG_TELNET_DEF_AYT_THRESHOLD,
        check_encrypted_data: false,
        detect_encrypted: false,
        normalize: false,
    }
}

/// cc:72-:90 `ftpp_ui_config_reset_ftp_cmd_date_format(FTP_DATE_FMT* DateFmt)` — reset date format.
/// ground: recursive reset of optional/next, snort_free(format_string), snort_free(DateFmt).
/// Deviation: FTP_DATE_FMT has no Rust owner; the reset is a no-op.
pub fn ftpp_ui_config_reset_ftp_cmd_date_format(_date_fmt: &mut Option<Box<FtpDateFmt>>) {
    // Reset deferred (no Rust FTP_DATE_FMT owner).
}

/// ground FTP_DATE_FMT (ftpp_ui_config.h) — date format (minimal seat).
#[derive(Debug, Default)]
pub struct FtpDateFmt {
    pub format_string: Option<Vec<u8>>,
    pub empty: bool,
    // next/prev/optional/next_a/next_b deferred (no Rust owner).
}

/// cc:92-:115 `ftpp_ui_config_reset_ftp_cmd_format(FTP_PARAM_FMT* ThisFmt)` — reset param format.
/// ground: recursive reset of optional_fmt/choices/next_param_fmt, snort_free(literal), snort_free(ThisFmt).
/// Deviation: FTP_PARAM_FMT has no Rust owner; the reset is a no-op.
pub fn ftpp_ui_config_reset_ftp_cmd_format(_this_fmt: &mut Option<Box<FtpParamFmt>>) {
    // Reset deferred (no Rust FTP_PARAM_FMT owner).
}

/// ground FTP_PARAM_FMT (ftpp_ui_config.h) — parameter format (minimal seat).
#[derive(Debug, Default)]
pub struct FtpParamFmt {
    pub r#type: FtpParamType,
    pub optional: bool,
    // format union, prev/next/optional_fmt, choices deferred (no Rust owner).
}

/// cc:117-:135 `ftpp_ui_config_reset_ftp_cmd(FTP_CMD_CONF* FTPCmd)` — reset FTP command.
/// ground: `if (NextCmdFormat) { ftpp_ui_config_reset_ftp_cmd_format(NextCmdFormat); } return FTPP_SUCCESS;`
/// Deviation: FTP_CMD_CONF has no Rust owner; the reset is a no-op.
pub fn ftpp_ui_config_reset_ftp_cmd(_ftp_cmd: &mut Option<Box<FtpCmdConf>>) -> i32 {
    // Reset deferred (no Rust FTP_CMD_CONF owner).
    crate::service_inspectors::ftp_telnet::ftp_bounce_lookup::FTPP_SUCCESS
}

/// ground FTP_CMD_CONF (ftpp_ui_config.h) — FTP command config (minimal seat).
#[derive(Debug, Default)]
pub struct FtpCmdConf {
    pub max_param_len: u32,
    pub max_param_len_overridden: bool,
    // ground FTP_CMD_CONF flag fields (ftpp_ui_config.h:148-:168), added for pp_ftp.
    // cmd_lookup / bounce_lookup / param_format / cmd_name deferred: no Rust
    // KMap owner yet (ftp_cmd_lookup.rs find/add still stubbed).
    pub check_validity: bool,
    pub data_chan_cmd: bool,
    pub data_xfer_cmd: bool,
    pub data_rest_cmd: bool,
    pub file_put_cmd: bool,
    pub file_get_cmd: bool,
    pub encr_cmd: bool,
    pub login_cmd: bool,
    pub prot_cmd: bool,
    /// ground FTP_CMD_CONF.dir_response.
    pub dir_response: i32,
}