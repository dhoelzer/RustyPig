// ft_main - ported from service_inspectors/ftp_telnet/ft_main.cc (199 L)
// Original: 199 lines, md5: 65fcaf5daa0349b78de2c23862304393 @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses DataBus::publish, DetectionEngine::disable_all, PigPen::get_inspector;
//   Rust PigPen exists (framework/pig_pen.rs:13) but DataBus has no owner.
// - ground FTP_CMD_CONF/FTP_SERVER_PROTO_CONF ride ftpp_ui_config.h; the config
//   cleanup functions are ported as placeholders.
// - ground snort_free has no Rust owner; the cleanup functions are no-ops.
// - ground get_ftp_client/get_ftp_server are not ported here (they ride ftp_impl.rs).

/// ground FTP_CLIENT_NAME (ft_main.h:47) — "ftp_client".
pub const FTP_CLIENT_NAME: &str = "ftp_client";

/// ground FTP_DATA_NAME (ft_main.h:48) — "ftp_data".
pub const FTP_DATA_NAME: &str = "ftp_data";

/// ground FTP_SERVER_NAME (ft_main.h:49) — "ftp_server".
pub const FTP_SERVER_NAME: &str = "ftp_server";

/// ground BUF_SIZE (ft_main.h:42) — 1024.
pub const BUF_SIZE: usize = 1024;

/// ground CleanupFTPCMDConf(void* ftpCmd) — cleanup FTP command config.
/// ground: `ftpp_ui_config_reset_ftp_cmd(FTPCmd); snort_free(FTPCmd);`
/// Deviation: snort_free has no Rust owner; the cleanup is a no-op.
pub fn cleanup_ftp_cmd_conf(_ftp_cmd: &mut Option<Box<crate::service_inspectors::ftp_telnet::ftpp_ui_config::FtpCmdConf>>) {
    // Cleanup deferred (no Rust owner).
}

/// ground CleanupFTPServerConf(void* serverConf) — cleanup FTP server config.
/// ground: `ftp_cmd_lookup_cleanup(&ServerConf->cmd_lookup);`
/// Deviation: ftp_cmd_lookup_cleanup has no Rust owner; the cleanup is a no-op.
pub fn cleanup_ftp_server_conf(_server_conf: &mut Option<crate::service_inspectors::ftp_telnet::ftp_print::FtpServerProtoConf>) {
    // Cleanup deferred (no Rust owner).
}

/// ground CleanupFTPBounceTo(void* ftpBounce) — cleanup FTP bounce entry.
/// ground: `snort_free(FTPBounce);`
/// Deviation: snort_free has no Rust owner; the cleanup is a no-op.
pub fn cleanup_ftp_bounce_to(_bounce: &mut Option<crate::service_inspectors::ftp_telnet::ftp_bounce_lookup::FtpBounceTo>) {
    // Cleanup deferred (no Rust owner).
}

/// cc:100-:127 `CheckFTPCmdOptions(FTP_SERVER_PROTO_CONF* serverConf)` — check FTP command options.
/// ground: iterate cmd_lookup, check max_cmd_len/max_param_len/check_validity.
/// Deviation: ftp_cmd_lookup_first/next have no Rust owners; the check is a no-op.
pub fn check_ftp_cmd_options(_server_conf: &crate::service_inspectors::ftp_telnet::ftp_print::FtpServerProtoConf) -> bool {
    // Check deferred (no Rust owner).
    false
}

/// cc:129-:140 `CheckFTPServerConfigs(SnortConfig*, FTP_SERVER_PROTO_CONF* serverConf)`
/// — check FTP server configurations.
/// ground: `if (CheckFTPCmdOptions(serverConf)) { ErrorMessage(...); return -1; } return 0;`
/// Deviation: CheckFTPCmdOptions has no Rust owner; the check returns 0.
pub fn check_ftp_server_configs(
    _sc: &(),
    _server_conf: &crate::service_inspectors::ftp_telnet::ftp_print::FtpServerProtoConf,
) -> i32 {
    // Check deferred (no Rust owner).
    0
}

/// cc:143-:170 `FTPCheckConfigs(SnortConfig* sc, void* pData)` — check FTP configurations.
/// ground: `if (!config) { ErrorMessage(...); return -1; } if (CheckFTPServerConfigs(...)) return rval; ...`
/// Deviation: PigPen::get_inspector has no Rust owner; the check returns 0.
pub fn ftp_check_configs(_sc: &(), _data: &Option<crate::service_inspectors::ftp_telnet::ftp_print::FtpServerProtoConf>) -> i32 {
    // Check deferred (no Rust owner).
    0
}

/// cc:172-:176 `do_detection(Packet* p)` — publish intrinsic event and disable detection.
/// ground: `DataBus::publish(intrinsic_pub_id, IntrinsicEventIds::ALT_PACKET, p); DetectionEngine::disable_all(p);`
/// Deviation: DataBus has no Rust owner; the detection is a no-op.
pub fn do_detection(_pkt: &crate::protocols::packet::Packet) {
    // Detection deferred (no Rust DataBus owner).
}