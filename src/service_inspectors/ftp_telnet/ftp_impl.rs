#![allow(non_camel_case_types)]  // Phase 8: ground-faithful C enum variant names preserved
// ftp_impl - ported from service_inspectors/ftp_telnet/ftp.cc (445 L)
// Original: 445 lines, md5: ea0b2263737431989e5436ac7394741c @ fe29cbe7403a
//
// FTP service inspector - main inspection logic.
//
// Deviations (documented):
// - ground uses FTP class; Rust uses free functions
// - ground uses FTPFlowData; Rust flow is a stub
// - ground uses Profile; Rust uses no-op profile
// - ground uses FTPDataChannel; Rust data channel integration deferred
// - ground uses DataBus::publish; Rust pub-sub layer unported
// - ground uses PigPen for protocol events; Rust integration deferred
// - ground uses StreamSplitter; Rust splitter integration deferred

use crate::detection::detection_engine::DetectionEngineRuntime;
use crate::protocols::packet::Packet;

/// FTP source IDs
pub const SRC_CLIENT: u8 = 0;
pub const SRC_SERVER: u8 = 1;

/// Global stats thread-local
thread_local! {
    pub static FTP_STATS: std::cell::RefCell<FtpStats> = std::cell::RefCell::new(FtpStats::default());
}

/// FTP stats structure
#[derive(Debug, Default, Clone)]
pub struct FtpStats {
    pub packets: u64,
    pub total_bytes: u64,
    pub sessions: u64,
    pub commands: u64,
    pub responses: u64,
    pub file_transfers: u64,
    pub bounce_attacks: u64,
    pub anonymous_logins: u64,
    pub failed_logins: u64,
    // ground ftpp_si.h:311-:323 FtpStats peg fields (added for pp_ftp).
    pub concurrent_sessions: u64,
    pub max_concurrent_sessions: u64,
    pub starttls: u64,
    pub ssl_search_abandoned: u64,
    pub ssl_search_abandoned_too_soon: u64,
    pub total_packets_mss_changed: u64,
    pub total_sessions_mss_changed: u64,
    pub aborted_sessions: u64,
}

/// FTP command enum (simplified from ftp_cmd_lookup.cc)
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FtpCmd {
    CMD_NONE = 0,
    CMD_USER,
    CMD_PASS,
    CMD_QUIT,
    CMD_PORT,
    CMD_PASV,
    CMD_TYPE,
    CMD_STRU,
    CMD_MODE,
    CMD_RETR,
    CMD_STOR,
    CMD_LIST,
    CMD_NLST,
    CMD_CWD,
    CMD_PWD,
    CMD_DELE,
    CMD_RMD,
    CMD_MKD,
    CMD_SIZE,
    CMD_SYST,
    CMD_STAT,
    CMD_HELP,
    CMD_NOOP,
    CMD_ALLO,
    CMD_STOU,
    CMD_REST,
    CMD_RNFR,
    CMD_RNTO,
    CMD_ABOR,
    CMD_CDUP,
    CMD_XPWD,
}

/// FTP response code enum (simplified from ftpp_return_codes.h)
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FtpRespCode {
    RESP_NONE = 0,
    RESP_110,  // Restart marker replayed
    RESP_120,  // Service ready in NNN minutes
    RESP_125,  // Data connection already open
    RESP_150,  // File status okay
    RESP_200,  // Command okay
    RESP_202,  // Command not implemented
    RESP_211,  // System status
    RESP_212,  // Directory status
    RESP_213,  // File status
    RESP_214,  // Help message
    RESP_215,  // Name system type
    RESP_220,  // Service ready
    RESP_221,  // Service closing control connection
    RESP_225,  // Data connection open
    RESP_226,  // Closing data connection
    RESP_227,  // Entering passive mode
    RESP_230,  // User logged in
    RESP_250,  // File action okay
    RESP_257,  // Directory created
    RESP_331,  // User name okay, need password
    RESP_332,  // Need account for login
    RESP_350,  // File action pending
    RESP_425,  // Can't open data connection
    RESP_426,  // Connection closed
    RESP_450,  // File unavailable
    RESP_451,  // Requested action aborted
    RESP_452,  // Insufficient storage
    RESP_500,  // Syntax error
    RESP_501,  // Parameter error
    RESP_502,  // Command not implemented
    RESP_503,  // Bad sequence
    RESP_504,  // Command not implemented
    RESP_530,  // Not logged in
    RESP_532,  // Need account for storage
    RESP_550,  // Action not taken
    RESP_551,  // Requested action aborted
    RESP_552,  // Exceeded storage allocation
    RESP_553,  // Action not taken
}

/// FTP data channel states (simplified from ftp_data.h)
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FtpDataState {
    DATA_NONE = 0,
    DATA_PORT,
    DATA_PASV,
    DATA_ACTIVE,
    DATA_PASSIVE,
}

/// FTP encryption states
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FtpEncryption {
    ENCRYPT_NONE = 0,
    ENCRYPT_TLS,
    ENCRYPT_SSL,
    ENCRYPT_UNKNOWN,
}

/// FTP flow data structure (simplified)
#[derive(Debug, Clone)]
pub struct FtpFlowData {
    pub state: i32,
    pub encrypted: FtpEncryption,
    pub data_state: FtpDataState,
    pub username: Vec<u8>,
    pub password: Vec<u8>,
    pub login_successful: bool,
    pub current_command: FtpCmd,
    pub file_transfers: u32,
}

impl Default for FtpFlowData {
    fn default() -> Self {
        Self {
            state: 0,
            encrypted: FtpEncryption::ENCRYPT_NONE,
            data_state: FtpDataState::DATA_NONE,
            username: Vec::new(),
            password: Vec::new(),
            login_successful: false,
            current_command: FtpCmd::CMD_NONE,
            file_transfers: 0,
        }
    }
}

/// Known FTP commands table (ftp_cmd_lookup.cc)
pub const FTP_COMMANDS: &[(&str, FtpCmd)] = &[
    ("USER", FtpCmd::CMD_USER),
    ("PASS", FtpCmd::CMD_PASS),
    ("QUIT", FtpCmd::CMD_QUIT),
    ("PORT", FtpCmd::CMD_PORT),
    ("PASV", FtpCmd::CMD_PASV),
    ("TYPE", FtpCmd::CMD_TYPE),
    ("STRU", FtpCmd::CMD_STRU),
    ("MODE", FtpCmd::CMD_MODE),
    ("RETR", FtpCmd::CMD_RETR),
    ("STOR", FtpCmd::CMD_STOR),
    ("LIST", FtpCmd::CMD_LIST),
    ("NLST", FtpCmd::CMD_NLST),
    ("CWD", FtpCmd::CMD_CWD),
    ("PWD", FtpCmd::CMD_PWD),
    ("DELE", FtpCmd::CMD_DELE),
    ("RMD", FtpCmd::CMD_RMD),
    ("MKD", FtpCmd::CMD_MKD),
    ("SIZE", FtpCmd::CMD_SIZE),
    ("SYST", FtpCmd::CMD_SYST),
    ("STAT", FtpCmd::CMD_STAT),
    ("HELP", FtpCmd::CMD_HELP),
    ("NOOP", FtpCmd::CMD_NOOP),
    ("ALLO", FtpCmd::CMD_ALLO),
    ("STOU", FtpCmd::CMD_STOU),
    ("REST", FtpCmd::CMD_REST),
    ("RNFR", FtpCmd::CMD_RNFR),
    ("RNTO", FtpCmd::CMD_RNTO),
    ("ABOR", FtpCmd::CMD_ABOR),
    ("CDUP", FtpCmd::CMD_CDUP),
    ("XPWD", FtpCmd::CMD_XPWD),
];

/// Parse FTP command from data
pub fn ftp_parse_command(data: &[u8]) -> Option<FtpCmd> {
    let cmd_str = String::from_utf8_lossy(data);
    for (name, cmd) in FTP_COMMANDS {
        if cmd_str.starts_with(name) {
            return Some(*cmd);
        }
    }
    None
}

/// Parse FTP response code from data
pub fn ftp_parse_response_code(data: &[u8]) -> Option<FtpRespCode> {
    if data.len() < 3 {
        return None;
    }
    
    let code_str = &data[..3];
    if let Ok(code) = std::str::from_utf8(code_str) {
        match code {
            "110" => Some(FtpRespCode::RESP_110),
            "120" => Some(FtpRespCode::RESP_120),
            "125" => Some(FtpRespCode::RESP_125),
            "150" => Some(FtpRespCode::RESP_150),
            "200" => Some(FtpRespCode::RESP_200),
            "202" => Some(FtpRespCode::RESP_202),
            "211" => Some(FtpRespCode::RESP_211),
            "212" => Some(FtpRespCode::RESP_212),
            "213" => Some(FtpRespCode::RESP_213),
            "214" => Some(FtpRespCode::RESP_214),
            "215" => Some(FtpRespCode::RESP_215),
            "220" => Some(FtpRespCode::RESP_220),
            "221" => Some(FtpRespCode::RESP_221),
            "225" => Some(FtpRespCode::RESP_225),
            "226" => Some(FtpRespCode::RESP_226),
            "227" => Some(FtpRespCode::RESP_227),
            "230" => Some(FtpRespCode::RESP_230),
            "250" => Some(FtpRespCode::RESP_250),
            "257" => Some(FtpRespCode::RESP_257),
            "331" => Some(FtpRespCode::RESP_331),
            "332" => Some(FtpRespCode::RESP_332),
            "350" => Some(FtpRespCode::RESP_350),
            "425" => Some(FtpRespCode::RESP_425),
            "426" => Some(FtpRespCode::RESP_426),
            "450" => Some(FtpRespCode::RESP_450),
            "451" => Some(FtpRespCode::RESP_451),
            "452" => Some(FtpRespCode::RESP_452),
            "500" => Some(FtpRespCode::RESP_500),
            "501" => Some(FtpRespCode::RESP_501),
            "502" => Some(FtpRespCode::RESP_502),
            "503" => Some(FtpRespCode::RESP_503),
            "504" => Some(FtpRespCode::RESP_504),
            "530" => Some(FtpRespCode::RESP_530),
            "532" => Some(FtpRespCode::RESP_532),
            "550" => Some(FtpRespCode::RESP_550),
            "551" => Some(FtpRespCode::RESP_551),
            "552" => Some(FtpRespCode::RESP_552),
            "553" => Some(FtpRespCode::RESP_553),
            _ => None,
        }
    } else {
        None
    }
}

/// Check if login is successful based on response code
pub fn ftp_is_login_successful(resp_code: FtpRespCode) -> bool {
    matches!(resp_code, FtpRespCode::RESP_230 | FtpRespCode::RESP_202)
}

/// Check if command requires authentication
pub fn ftp_requires_auth(cmd: FtpCmd) -> bool {
    !matches!(cmd, 
        FtpCmd::CMD_USER | FtpCmd::CMD_PASS | FtpCmd::CMD_QUIT | 
        FtpCmd::CMD_NOOP | FtpCmd::CMD_HELP
    )
}

/// Handle FTP command (simplified from ftp.cc:200-350)
pub fn ftp_handle_command(
    _config: &FtpProtoConf,
    _p: &mut Packet,
    ssn: &mut FtpFlowData,
    ptr: &[u8],
) -> usize {
    // Parse command
    let cmd = ftp_parse_command(ptr);
    
    if let Some(cmd) = cmd {
        ssn.current_command = cmd;
        
        // Update stats
        FTP_STATS.with(|stats| {
            stats.borrow_mut().commands += 1;
        });
        
        // Handle specific commands
        match cmd {
            FtpCmd::CMD_USER => {
                // Extract username (simplified)
                if ptr.len() > 5 {
                    ssn.username = ptr[5..].to_vec();
                }
            }
            FtpCmd::CMD_PASS => {
                // Extract password (simplified)
                if ptr.len() > 5 {
                    ssn.password = ptr[5..].to_vec();
                }
            }
            FtpCmd::CMD_PASV => {
                ssn.data_state = FtpDataState::DATA_PASV;
            }
            FtpCmd::CMD_PORT => {
                ssn.data_state = FtpDataState::DATA_PORT;
            }
            FtpCmd::CMD_RETR | FtpCmd::CMD_STOR | FtpCmd::CMD_LIST | FtpCmd::CMD_NLST => {
                ssn.file_transfers += 1;
                FTP_STATS.with(|stats| {
                    stats.borrow_mut().file_transfers += 1;
                });
            }
            _ => {}
        }
    }
    
    ptr.len()
}

/// Handle FTP response (simplified from ftp.cc:350-450)
pub fn ftp_handle_response(
    _config: &FtpProtoConf,
    _p: &mut Packet,
    ssn: &mut FtpFlowData,
    ptr: &[u8],
) -> usize {
    // Parse response code
    let resp_code = ftp_parse_response_code(ptr);
    
    if let Some(resp_code) = resp_code {
        // Update stats
        FTP_STATS.with(|stats| {
            stats.borrow_mut().responses += 1;
        });
        
        // Handle specific responses
        match resp_code {
            FtpRespCode::RESP_230 => {
                // Login successful
                ssn.login_successful = true;
                FTP_STATS.with(|stats| {
                    stats.borrow_mut().anonymous_logins += 1;
                });
            }
            FtpRespCode::RESP_331 => {
                // Username okay, need password
                // Wait for PASS command
            }
            FtpRespCode::RESP_530 => {
                // Not logged in
                ssn.login_successful = false;
                FTP_STATS.with(|stats| {
                    stats.borrow_mut().failed_logins += 1;
                });
            }
            FtpRespCode::RESP_227 => {
                // Entering passive mode
                ssn.data_state = FtpDataState::DATA_PASSIVE;
            }
            _ => {}
        }
    }
    
    ptr.len()
}

/// Main FTP eval entry point (simplified from ftp.cc:240-260)
pub fn snort_ftp(p: &mut Packet, _der: &mut DetectionEngineRuntime) {
    FTP_STATS.with(|stats| {
        stats.borrow_mut().packets += 1;
    });

    // Copy packet data to avoid borrow conflict when passing &mut p to handlers
    let data = p.data().to_vec();
    if data.is_empty() {
        return;
    }
    let data = &data[..];

    // Determine source ID
    // Direction detection: ground uses p->is_from_server() but Rust Packet is a stub.
    // For now, default to client side (will be wired when Packet gains direction tracking).
    let source_id = SRC_CLIENT;

    // Create or get flow data (simplified - flow is a stub)
    let mut flow_data = FtpFlowData::default();

    // Parse based on direction
    if source_id == SRC_CLIENT {
        // Client command
        ftp_handle_command(&FtpProtoConf::default(), p, &mut flow_data, data);
    } else {
        // Server response
        ftp_handle_response(&FtpProtoConf::default(), p, &mut flow_data, data);
    }

    // Update stats
    FTP_STATS.with(|stats| {
        let mut stats = stats.borrow_mut();
        stats.total_bytes += data.len() as u64;
    });
}

/// FTP eval entry point
pub fn ftp_eval(p: &mut Packet, der: &mut DetectionEngineRuntime) {
    // cc:248 `SnortProtocolId* proto_id = get_snort_protocol_id(p);`
    if let Some(_proto_id) = get_snort_protocol_id(p) {
        // cc:249 `assert(*proto_id != ftp_data_snort_protocol_id);`
        snort_ftp(p, der);
    }
}

/// FTP clear (ftp.cc:252-255)
pub fn ftp_clear(_p: &mut Packet) {
    // cc:254 `FTPDataChannel::clear(p);` - deferred
}

/// Get snort protocol ID (placeholder)
pub fn get_snort_protocol_id(_p: &mut Packet) -> Option<u32> {
    // In full implementation, would return the protocol ID
    None
}

/// Default FTP protocol configuration
#[derive(Debug, Clone)]
pub struct FtpProtoConf {
    pub max_command_line_len: u32,
    pub max_response_line_len: u32,
    pub enable_bounce_check: bool,
}

impl Default for FtpProtoConf {
    fn default() -> Self {
        Self {
            max_command_line_len: 512,
            max_response_line_len: 1024,
            enable_bounce_check: true,
        }
    }
}

/// Check if data looks like an FTP command
pub fn is_ftp_command(data: &[u8]) -> bool {
    ftp_parse_command(data).is_some()
}

/// Check if data looks like an FTP response
pub fn is_ftp_response(data: &[u8]) -> bool {
    data.len() >= 3 && data[0].is_ascii_digit() && data[1].is_ascii_digit() && data[2].is_ascii_digit()
}
