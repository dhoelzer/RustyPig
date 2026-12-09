// ftp_impl - ported from service_inspectors/ftp_telnet/ftp.cc (445 L)
// Original: 445 lines, md5: [measured] @ fe29cbe7403a
//
// FTP inspector main implementation - protocol parsing and inspection.
//
// Deviations (documented):
// - ground uses FTP_SESSION struct; Rust flow is a stub
// - ground uses DataBus::publish; Rust pub_sub unported
// - ground uses FTP_CONFIG (server_conf, client_conf); Rust config deferred
// - ground uses TELNET_SESSION; Rust Telnet integration deferred

use crate::detection::detection_engine::{de_queue_event_ids, DetectionEngineRuntime};
use crate::flow::flow::Flow;
use crate::protocols::packet::Packet;

/// FTP session structure (simplified)
#[derive(Debug, Clone)]
pub struct FtpSession {
    pub encr_state: FtpEncryptionState,
    // server_conf, client_conf deferred
}

impl Default for FtpSession {
    fn default() -> Self {
        Self {
            encr_state: FtpEncryptionState::None,
        }
    }
}

/// FTP encryption states (ft_main.h)
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FtpEncryptionState {
    None = 0,
    AuthTlsEncrypted = 1,
    AuthSslEncrypted = 2,
    AuthUnknownEncrypted = 3,
}

/// FTP stats (thread-local)
thread_local! {
    pub static FTP_STATS: std::cell::RefCell<FtpStats> = std::cell::RefCell::new(FtpStats::default());
}

/// FTP stats structure
#[derive(Debug, Default, Clone)]
pub struct FtpStats {
    pub requests: u64,
    pub responses: u64,
    pub commands: u64,
    pub file_transfers: u64,
    pub auth_attempts: u64,
    pub tls_sessions: u64,
}

/// Inspect mode constants (ftpp_return_codes.h)
pub const FTPP_SI_SERVER_MODE: i32 = 0;
pub const FTPP_SI_CLIENT_MODE: i32 = 1;

/// Return codes
pub const FTPP_SUCCESS: i32 = 0;
pub const FTPP_INVALID_SESSION: i32 = -1;

/// Snort FTP main function (ftp.cc:86-145)
pub fn snort_ftp(
    _ftp_session: &mut FtpSession,
    _p: &mut Packet,
    _inspect_mode: i32,
    _der: &mut DetectionEngineRuntime,
) -> i32 {
    // cc:88 Profile profile(ftpPerfStats) - no-op
    FTP_STATS.with(|stats| {
        stats.borrow_mut().requests += 1;
    });

    // cc:90-92 if (!FTPsession || !FTPsession->server_conf || !FTPsession->client_conf)
    //         return FTPP_INVALID_SESSION;
    // Config checks deferred

    // cc:94-99 if (!FTPsession->server_conf->check_encrypted_data)
    //          if (encr_state == ...) return FTPP_SUCCESS;
    // Encryption state checks deferred

    // cc:101-145 Main FTP processing - deferred
    // This includes:
    // - Command parsing (USER, PASS, RETR, STOR, etc.)
    // - Response parsing (220, 331, 230, etc.)
    // - Data channel inspection
    // - Bounce attack detection
    // - TLS/SSL upgrade handling

    FTPP_SUCCESS
}

/// FTP eval entry point
pub fn ftp_eval(p: &mut Packet, der: &mut DetectionEngineRuntime) {
    // Get or create FTP session - flow is a stub
    let mut session = FtpSession::default();
    
    // Determine inspect mode
    let inspect_mode = if p.is_from_client() {
        FTPP_SI_CLIENT_MODE
    } else {
        FTPP_SI_SERVER_MODE
    };

    // Call main FTP snort function
    let _result = snort_ftp(&mut session, p, inspect_mode, der);
}

/// Check if data looks like an FTP command
pub fn is_ftp_command(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }

    // Common FTP commands: USER, PASS, RETR, STOR, LIST, etc.
    let cmd = &data[..4];
    let ftp_cmds = [
        b"USER", b"PASS", b"RETR", b"STOR", b"LIST", b"NLST",
        b"MKD ", b"RMD ", b"DELE", b"CWD ", b"CDUP", b"PWD ",
        b"TYPE", b"MODE", b"STRU", b"PORT", b"PASV", b"SIZE",
        b"MDTM", b"STAT", b"HELP", b"NOOP", b"QUIT",
    ];

    ftp_cmds.iter().any(|c| *c == cmd)
}

/// Check if data looks like an FTP response
pub fn is_ftp_response(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }

    // FTP responses are 3 digits followed by space or dash
    data[0].is_ascii_digit() 
        && data[1].is_ascii_digit() 
        && data[2].is_ascii_digit()
        && (data[3] == b' ' || data[3] == b'-')
}

/// Parse FTP response code
pub fn parse_ftp_response_code(data: &[u8]) -> Option<u16> {
    if !is_ftp_response(data) || data.len() < 3 {
        return None;
    }

    let code = ((data[0] - b'0') as u16) * 100
        + ((data[1] - b'0') as u16) * 10
        + ((data[2] - b'0') as u16);

    Some(code)
}
