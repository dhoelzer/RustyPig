// ftp_cmd_lookup - ported from service_inspectors/ftp_telnet/ftp_cmd_lookup.cc (226 L)
// Original: 226 lines, md5: 64aff5ce84d78a0f9fbd01bafd47095e @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses KMapNew/KMapDelete/KMapAdd/KMapFind/KMapFindFirst/KMapFindNext;
//   Rust Kmap (kmap.rs) is a stub with no owner. The lookup functions are ported
//   as thin wrappers that return FTPP_SUCCESS/FTPP_NOT_FOUND placeholders.
// - ground FTP_CMD_CONF rides ftpp_ui_config.h (unported); Rust carries a minimal seat.
// - ground CleanupFTPCMDConf has no Rust owner; the cleanup function is deferred.

/// ground FTPP_SUCCESS (ftpp_return_codes.h:41) — 0.
pub const FTPP_SUCCESS: i32 = 0;

/// ground FTPP_NONFATAL_ERR (ftpp_return_codes.h:46) — 1.
pub const FTPP_NONFATAL_ERR: i32 = 1;

/// ground FTPP_INVALID_ARG (ftpp_return_codes.h:64) — -2.
pub const FTPP_INVALID_ARG: i32 = -2;

/// ground FTPP_MEM_ALLOC_FAIL (ftpp_return_codes.h:65) — -3.
pub const FTPP_MEM_ALLOC_FAIL: i32 = -3;

/// ground FTPP_NOT_FOUND (ftpp_return_codes.h:66) — -4.
pub const FTPP_NOT_FOUND: i32 = -4;

/// ground FTP_CMD_CONF (ftpp_ui_config.h) — FTP command config (minimal seat).
/// Note: ftpp_ui_config.rs already defines FtpCmdConf; this is a re-export.
pub use crate::service_inspectors::ftp_telnet::ftpp_ui_config::FtpCmdConf;

/// ground CMD_LOOKUP* (ftp_cmd_lookup.h) — lookup table handle.
/// Deviation: Rust Kmap is a stub; the handle is a placeholder.
#[derive(Debug, Default)]
pub struct CmdLookup {
    // Placeholder: ground uses KMap* which has no Rust owner.
}

/// cc:47-:50 `ftp_cmd_lookup_init(CMD_LOOKUP** CmdLookup)` — initialize lookup table.
/// ground: `*CmdLookup = KMapNew((KMapUserFreeFunc)CleanupFTPCMDConf, true); return FTPP_SUCCESS;`
/// Deviation: KMapNew has no Rust owner; returns a placeholder CmdLookup.
pub fn ftp_cmd_lookup_init() -> i32 {
    // KMapNew deferred (no Rust Kmap owner).
    FTPP_SUCCESS
}

/// cc:52-:63 `ftp_cmd_lookup_cleanup(CMD_LOOKUP** CmdLookup)` — cleanup lookup table.
/// ground: `assert(CmdLookup); if (*CmdLookup) { KMapDelete(*CmdLookup); *CmdLookup = nullptr; } return FTPP_SUCCESS;`
/// Deviation: KMapDelete has no Rust owner; the cleanup is a no-op.
pub fn ftp_cmd_lookup_cleanup(_lookup: &mut Option<CmdLookup>) -> i32 {
    // KMapDelete deferred (no Rust Kmap owner).
    *_lookup = None;
    FTPP_SUCCESS
}

/// cc:65-:96 `ftp_cmd_lookup_add(CMD_LOOKUP* CmdLookup, const char* cmd, int len, FTP_CMD_CONF* FTPCmd)`
/// — add entry to lookup table.
/// ground: `if (!CmdLookup || !FTPCmd) return FTPP_INVALID_ARG; iRet = KMapAdd(...); ...`
/// Deviation: KMapAdd has no Rust owner; the add is a placeholder returning FTPP_SUCCESS.
pub fn ftp_cmd_lookup_add(
    _lookup: &CmdLookup,
    _cmd: &[u8],
    _ftp_cmd: &FtpCmdConf,
) -> i32 {
    // KMapAdd deferred (no Rust Kmap owner).
    FTPP_SUCCESS
}

/// cc:98-:145 `ftp_cmd_lookup_find(CMD_LOOKUP* CmdLookup, const char* cmd, int len, int* iError)`
/// — find entry by command name.
/// ground: `if (!iError) return nullptr; if (!CmdLookup) { *iError = FTPP_INVALID_ARG; ... } ...`
/// Deviation: KMapFind has no Rust owner; the find returns FTPP_NOT_FOUND.
pub fn ftp_cmd_lookup_find(
    _lookup: &CmdLookup,
    _cmd: &[u8],
) -> (Option<FtpCmdConf>, i32) {
    // KMapFind deferred (no Rust Kmap owner).
    (None, FTPP_NOT_FOUND)
}

/// cc:147-:188 `ftp_cmd_lookup_first(CMD_LOOKUP* CmdLookup, int* iError)`
/// — get first entry in lookup table.
/// ground: `if (!iError) return nullptr; if (!CmdLookup) { *iError = FTPP_INVALID_ARG; ... } ...`
/// Deviation: KMapFindFirst has no Rust owner; the first returns FTPP_NOT_FOUND.
pub fn ftp_cmd_lookup_first(_lookup: &CmdLookup) -> (Option<FtpCmdConf>, i32) {
    // KMapFindFirst deferred (no Rust Kmap owner).
    (None, FTPP_NOT_FOUND)
}

/// cc:190-:225 `ftp_cmd_lookup_next(CMD_LOOKUP* CmdLookup, int* iError)`
/// — get next entry in lookup table.
/// ground: `if (!iError) return nullptr; if (!CmdLookup) { *iError = FTPP_INVALID_ARG; ... } ...`
/// Deviation: KMapFindNext has no Rust owner; the next returns FTPP_NOT_FOUND.
pub fn ftp_cmd_lookup_next(_lookup: &CmdLookup) -> (Option<FtpCmdConf>, i32) {
    // KMapFindNext deferred (no Rust Kmap owner).
    (None, FTPP_NOT_FOUND)
}