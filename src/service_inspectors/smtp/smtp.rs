#![allow(unused_assignments)]  // Phase 8: ground-faithful parser/hash dead stores preserved
#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
// smtp - ported from service_inspectors/smtp/smtp.cc (2076 L) and smtp.h (223 L)
// Original: 2299 lines total, md5: 6eb9897e3e27401942dca4a9c495cefb (smtp.cc) @ fe29cbe7403a
//
// SMTP service inspector - protocol parsing and inspection logic.
//
// Deviations (documented):
// - ground uses THREAD_LOCAL ProfileStats smtpPerfStats; Rust uses no-op profile
// - ground uses DetectionEngine::queue_event; Rust uses de_queue_event_ids
// - ground uses SmtpMime (MimeSession); Rust MIME integration deferred
// - ground uses PDFJSNorm for PDF/JS normalization; Rust PDF integration deferred
// - ground uses SmtpSplitter; Rust splitter integration deferred
// - ground uses p->flow->get_flow_data/set_flow_data; Rust flow is a stub
// - ground uses SearchTool for command/response matching; Rust uses simpler string matching

use crate::detection::detection_engine::DetectionEngineRuntime;
use crate::framework::counts::PegCount;
use crate::flow::flow::Flow;
use crate::protocols::packet::Packet;

/// cc:54-56 Direction flags
pub const SMTP_PKT_FROM_UNKNOWN: u8 = 0;
pub const SMTP_PKT_FROM_CLIENT: u8 = 1;
pub const SMTP_PKT_FROM_SERVER: u8 = 2;

/// cc:58-61 Search modes
pub const SEARCH_CMD: u8 = 0;
pub const SEARCH_RESP: u8 = 1;
pub const SEARCH_HDR: u8 = 2;
pub const SEARCH_DATA_END: u8 = 3;
pub const NUM_SEARCHES: u8 = 4;

/// cc:63-71 State constants
pub const STATE_CONNECT: i32 = 0;
pub const STATE_COMMAND: i32 = 1;
pub const STATE_DATA: i32 = 2;
pub const STATE_BDATA: i32 = 3;
pub const STATE_TLS_CLIENT_PEND: i32 = 4;
pub const STATE_TLS_SERVER_PEND: i32 = 5;
pub const STATE_TLS_DATA: i32 = 6;
pub const STATE_AUTH: i32 = 7;
pub const STATE_XEXCH50: i32 = 8;
pub const STATE_UNKNOWN: i32 = 9;

/// cc:73-77 Data state constants
pub const STATE_DATA_INIT: i32 = 0;
pub const STATE_DATA_HEADER: i32 = 1;
pub const STATE_DATA_BODY: i32 = 2;
pub const STATE_MIME_HEADER: i32 = 3;
pub const STATE_DATA_UNKNOWN: i32 = 4;

/// cc:79-83 State flags
pub const SMTP_FLAG_GOT_MAIL_CMD: u32 = 0x00000001;
pub const SMTP_FLAG_GOT_RCPT_CMD: u32 = 0x00000002;
pub const SMTP_FLAG_BDAT: u32 = 0x00001000;
pub const SMTP_FLAG_ABORT: u32 = 0x00002000;
pub const SMTP_FLAG_ABANDON_EVT: u32 = 0x00010000;

/// cc:85-89 Session flags
pub const SMTP_FLAG_XLINK2STATE_GOTFIRSTCHUNK: u32 = 0x00000001;
pub const SMTP_FLAG_XLINK2STATE_ALERTED: u32 = 0x00000002;
pub const SMTP_FLAG_NEXT_STATE_UNKNOWN: u32 = 0x00000004;
pub const SMTP_FLAG_GOT_NON_REBUILT: u32 = 0x00000008;
pub const SMTP_FLAG_CHECK_SSL: u32 = 0x00000010;

/// cc:91 MAX_AUTH_NAME_LEN
pub const MAX_AUTH_NAME_LEN: usize = 20;

/// cc:93-94 Base file ID range
pub const SMTP_MIN_BASE_FILE_ID: u32 = 1;
pub const SMTP_MAX_BASE_FILE_ID: u32 = 10000000;

/// EOL tracking enum (smtp.h:126-130)
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SMTPEol {
    EolNotSeen = 0,
    EolLf,
    EolCrlf,
    EolMixed,
}

/// SMTPAuthName structure (smtp.h:137-140)
#[derive(Debug, Clone)]
pub struct SmtpAuthName {
    pub length: i32,
    pub name: [u8; MAX_AUTH_NAME_LEN],
}

impl Default for SmtpAuthName {
    fn default() -> Self {
        Self {
            length: 0,
            name: [0; MAX_AUTH_NAME_LEN],
        }
    }
}

/// SMTPData structure (smtp.h:156-189)
#[derive(Debug, Clone)]
pub struct SmtpData {
    pub state: i32,
    pub state_flags: u32,
    pub session_flags: u32,
    pub dat_chunk: u32,
    pub auth_name: Option<SmtpAuthName>,
    pub client_requested_starttls: bool,
    pub pipelined_command_counter: usize,
    pub server_accepted_starttls: bool,
    pub client_eol: SMTPEol,
    pub server_eol: SMTPEol,
}

impl Default for SmtpData {
    fn default() -> Self {
        Self {
            state: STATE_CONNECT,
            state_flags: 0,
            session_flags: 0,
            dat_chunk: 0,
            auth_name: None,
            client_requested_starttls: false,
            pipelined_command_counter: 0,
            server_accepted_starttls: false,
            client_eol: SMTPEol::EolNotSeen,
            server_eol: SMTPEol::EolNotSeen,
        }
    }
}

/// SmtpFlowData (smtp.h:191-205)
#[derive(Debug, Clone)]
pub struct SmtpFlowData {
    pub session: SmtpData,
}

impl Default for SmtpFlowData {
    fn default() -> Self {
        Self {
            session: SmtpData::default(),
        }
    }
}

/// SMTP command type enum
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SmtpCmdType {
    Normal = 0,
    Auth = 1,
    Bdata = 2,
    Data = 3,
}

/// SMTP command token (smtp.cc:54-116)
#[derive(Debug, Clone)]
pub struct SmtpToken {
    pub name: &'static str,
    pub name_len: u32,
    pub code: u32,
    pub cmd_type: SmtpCmdType,
}

/// Known SMTP commands (smtp.cc:66-116)
pub const SMTP_KNOWN_CMDS: &[SmtpToken] = &[
    SmtpToken { name: "ATRN", name_len: 4, code: 0, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "AUTH", name_len: 4, code: 1, cmd_type: SmtpCmdType::Auth },
    SmtpToken { name: "BDAT", name_len: 4, code: 2, cmd_type: SmtpCmdType::Bdata },
    SmtpToken { name: "DATA", name_len: 4, code: 3, cmd_type: SmtpCmdType::Data },
    SmtpToken { name: "DEBUG", name_len: 5, code: 4, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "EHLO", name_len: 4, code: 5, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "EMAL", name_len: 4, code: 6, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "ESAM", name_len: 4, code: 7, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "ESND", name_len: 4, code: 8, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "ESOM", name_len: 4, code: 9, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "ETRN", name_len: 4, code: 10, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "EVFY", name_len: 4, code: 11, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "EXPN", name_len: 4, code: 12, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "HELO", name_len: 4, code: 13, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "HELP", name_len: 4, code: 14, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "IDENT", name_len: 5, code: 15, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "MAIL", name_len: 4, code: 16, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "NOOP", name_len: 4, code: 17, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "ONEX", name_len: 4, code: 18, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "QUEU", name_len: 4, code: 19, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "QUIT", name_len: 4, code: 20, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "RCPT", name_len: 4, code: 21, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "RSET", name_len: 4, code: 22, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "SAML", name_len: 4, code: 23, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "SEND", name_len: 4, code: 24, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "SIZE", name_len: 4, code: 25, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "STARTTLS", name_len: 8, code: 26, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "SOML", name_len: 4, code: 27, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "TICK", name_len: 4, code: 28, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "TIME", name_len: 4, code: 29, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "TURN", name_len: 4, code: 30, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "TURNME", name_len: 6, code: 31, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "VERB", name_len: 4, code: 32, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "VRFY", name_len: 4, code: 33, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "X-EXPS", name_len: 6, code: 34, cmd_type: SmtpCmdType::Auth },
    SmtpToken { name: "XADR", name_len: 4, code: 35, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "XAUTH", name_len: 5, code: 36, cmd_type: SmtpCmdType::Auth },
    SmtpToken { name: "XCIR", name_len: 4, code: 37, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "XEXCH50", name_len: 7, code: 38, cmd_type: SmtpCmdType::Bdata },
    SmtpToken { name: "XGEN", name_len: 4, code: 39, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "XLICENSE", name_len: 8, code: 40, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "X-LINK2STATE", name_len: 12, code: 41, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "XQUE", name_len: 4, code: 42, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "XSTA", name_len: 4, code: 43, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "XTRN", name_len: 4, code: 44, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "XUSR", name_len: 4, code: 45, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "X-ANONYMOUSTLS", name_len: 14, code: 46, cmd_type: SmtpCmdType::Normal },
    SmtpToken { name: "*", name_len: 1, code: 47, cmd_type: SmtpCmdType::Normal },
];

/// SMTP response token (smtp.cc:118-148)
#[derive(Debug, Clone)]
pub struct SmtpRespToken {
    pub name: &'static str,
    pub name_len: u32,
    pub code: u32,
    pub cmd_type: SmtpCmdType,
}

/// Known SMTP responses (smtp.cc:118-148)
pub const SMTP_RESPS: &[SmtpRespToken] = &[
    SmtpRespToken { name: "220", name_len: 3, code: 0, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "221", name_len: 3, code: 1, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "235", name_len: 3, code: 2, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "250", name_len: 3, code: 3, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "334", name_len: 3, code: 4, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "354", name_len: 3, code: 5, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "421", name_len: 3, code: 6, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "450", name_len: 3, code: 7, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "451", name_len: 3, code: 8, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "452", name_len: 3, code: 9, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "454", name_len: 3, code: 10, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "500", name_len: 3, code: 11, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "501", name_len: 3, code: 12, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "502", name_len: 3, code: 13, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "503", name_len: 3, code: 14, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "504", name_len: 3, code: 15, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "535", name_len: 3, code: 16, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "550", name_len: 3, code: 17, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "551", name_len: 3, code: 18, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "552", name_len: 3, code: 19, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "553", name_len: 3, code: 20, cmd_type: SmtpCmdType::Normal },
    SmtpRespToken { name: "554", name_len: 3, code: 21, cmd_type: SmtpCmdType::Normal },
];

/// Authentication mechanisms without context (smtp.cc:156-161)
pub const SMTP_AUTH_NO_CTX: &[(&str, usize)] = &[
    ("ANONYMOUS", 9),
    ("PLAIN", 5),
    ("LOGIN", 5),
];

// Global stats thread-local (smtp.cc:164)
thread_local! {
    pub static SMTP_STATS: std::cell::RefCell<SmtpStats> = std::cell::RefCell::new(SmtpStats::default());
}

/// SMTP stats structure (smtp.cc:174-190)
#[derive(Debug, Default, Clone)]
pub struct SmtpStats {
    pub packets: u64,
    pub total_bytes: u64,
    pub sessions: u64,
    pub concurrent_sessions: u64,
    pub max_concurrent_sessions: u64,
    pub start_tls: u64,
    pub ssl_search_abandoned: u64,
    pub ssl_srch_abandoned_early: u64,
    pub b64_attachments: u64,
    pub b64_decoded_bytes: u64,
    pub qp_attachments: u64,
    pub qp_decoded_bytes: u64,
    pub uu_attachments: u64,
    pub uu_decoded_bytes: u64,
    pub non_encoded_attachments: u64,
    pub non_encoded_bytes: u64,
    pub js_pdf_scripts: u64,
    pub responses: PegCount,
}

/// Get session data from flow (simplified - flow is a stub)
pub fn get_session_data(_flow: &mut Flow) -> Option<&'static mut SmtpData> {
    // flow is a stub, return None
    None
}

/// Initialize SMTP command search (smtp.cc:1733)
pub fn smtp_init() {
    // SmtpFlowData::init();
    // Registration of flow data ID - deferred
}

/// SMTP term (smtp.cc:1736)
pub fn smtp_term() {
    // Cleanup - deferred
}

/// Reset SMTP state (smtp.cc:603-612)
pub fn smtp_reset_state(_flow: &mut Flow) {
    // SMTP_ResetState implementation
    // In a full implementation, this would reset the session data
}

/// Setup first packet (smtp.cc:619-655)
pub fn smtp_setup(_p: &mut Packet, ssn: &mut SmtpData) -> u8 {
    // cc:625-629 Determine packet direction
    let pkt_dir = SMTP_PKT_FROM_CLIENT; // TODO: implement direction detection

    // cc:631-632 Set SSL check flag if not already set
    if ssn.session_flags & SMTP_FLAG_CHECK_SSL == 0 {
        ssn.session_flags |= SMTP_FLAG_CHECK_SSL;
    }

    // cc:636-653 Check for reassembly gaps (simplified)
    if pkt_dir != SMTP_PKT_FROM_SERVER {
        // In full implementation: check Stream::missing_in_reassembled
        // For now, skip the complex reassembly gap logic
    }

    pkt_dir
}

/// Check if auth context should be ignored (smtp.cc:680-688)
pub fn smtp_is_auth_ctx_ignored(start: &[u8]) -> bool {
    for (name, name_len) in SMTP_AUTH_NO_CTX {
        if *name_len == start.len() && start == name.as_bytes() {
            return true;
        }
    }
    false
}

/// Check if auth mechanism changed (smtp.cc:690-722)
pub fn smtp_is_auth_changed(ssn: &mut SmtpData, start: &[u8]) -> bool {
    // Skip leading whitespace
    let mut start_idx = 0;
    let mut end_idx = start.len();
    
    while start_idx < end_idx && start[start_idx].is_ascii_whitespace() {
        start_idx += 1;
    }
    
    while end_idx > start_idx && start[end_idx - 1].is_ascii_whitespace() {
        end_idx -= 1;
    }
    
    if start_idx >= end_idx {
        return false;
    }
    
    let length = end_idx - start_idx;
    
    if length > MAX_AUTH_NAME_LEN {
        return false;
    }
    
    let auth_data = &start[start_idx..end_idx];
    
    if smtp_is_auth_ctx_ignored(auth_data) {
        return false;
    }
    
    let mut auth_changed = false;
    
    if let Some(ref auth_name) = ssn.auth_name {
        if auth_name.length as usize != length {
            auth_changed = true;
        } else if auth_name.name[..length] != auth_data[..] {
            auth_changed = true;
        }
    } else {
        ssn.auth_name = Some(SmtpAuthName::default());
    }
    
    if auth_changed || ssn.auth_name.as_ref().map(|a| a.length == 0).unwrap_or(true) {
        if let Some(ref mut auth_name) = ssn.auth_name {
            auth_name.name[..length].copy_from_slice(&auth_data[..length]);
            auth_name.length = length as i32;
        }
    }
    
    auth_changed
}

/// Find EOL in data (simplified version of SMTP_GetEOL)
pub fn smtp_find_eol(data: &[u8]) -> Option<(usize, SMTPEol)> {
    let mut i = 0;
    let mut last_eol = SMTPEol::EolNotSeen;
    
    while i < data.len() {
        match data[i] {
            b'\n' => {
                if last_eol == SMTPEol::EolCrlf && i > 0 && data[i-1] == b'\r' {
                    return Some((i - 1, SMTPEol::EolCrlf));
                }
                last_eol = SMTPEol::EolLf;
                return Some((i, SMTPEol::EolLf));
            }
            b'\r' => {
                if i + 1 < data.len() && data[i + 1] == b'\n' {
                    return Some((i, SMTPEol::EolCrlf));
                }
                last_eol = SMTPEol::EolCrlf;
                return Some((i, SMTPEol::EolCrlf));
            }
            _ => i += 1,
        }
    }
    
    None
}

/// Handle SMTP command (smtp.cc:724-895) - simplified
pub fn smtp_handle_command(
    _config: &SmtpProtoConf,
    _p: &mut Packet,
    ssn: &mut SmtpData,
    ptr: &[u8],
    _end: &[u8],
) -> usize {
    // cc:733-734 Get end of line
    let eol_result = smtp_find_eol(ptr);
    let eol_pos = eol_result.map(|(pos, _)| pos).unwrap_or(ptr.len());
    
    // cc:737 Command line length
    let _cmd_line_len = eol_pos;
    
    // cc:741-745 Check for command line exceeding maximum (deferred - config not available)
    let _alert_long_command_line = false;
    
    // cc:752-776 Search for command using SearchTool (simplified to string matching)
    let mut cmd_found = false;
    let mut cmd_start = 0;
    let mut cmd_len = 0;
    
    // Skip leading whitespace
    let mut tmp = 0;
    while tmp < ptr.len() && ptr[tmp].is_ascii_whitespace() {
        tmp += 1;
    }
    
    // Try to match known commands
    for token in SMTP_KNOWN_CMDS {
        if tmp + token.name_len as usize <= ptr.len() {
            if &ptr[tmp..tmp + token.name_len as usize] == token.name.as_bytes() {
                cmd_found = true;
                cmd_start = tmp;
                cmd_len = token.name_len as usize;
                
                // Verify next char is whitespace or end of line
                if tmp + cmd_len < eol_pos && !ptr[tmp + cmd_len].is_ascii_whitespace() {
                    cmd_found = false;
                }
                break;
            }
        }
    }
    
    // cc:779-812 Handle command not found
    if !cmd_found {
        // cc:784-805 Check for SSL/TLS if in unknown state
        if ssn.state == STATE_UNKNOWN {
            // In full implementation: check for SSL/TLS handshake
            // For now, just return
            return eol_pos + 1;
        }
        
        // cc:807-812 If not in unknown state, abort
        ssn.state_flags |= SMTP_FLAG_ABORT;
        return eol_pos + 1;
    }
    
    // cc:814-895 Process found command
    if !ssn.client_requested_starttls {
        ssn.pipelined_command_counter += 1;
    }
    
    // Extract command name
    let cmd_name = &ptr[cmd_start..cmd_start + cmd_len];
    let cmd_str = String::from_utf8_lossy(cmd_name);
    
    // Update state based on command
    match cmd_str.as_ref() {
        "DATA" => {
            ssn.state = STATE_DATA;
            ssn.state_flags |= SMTP_FLAG_GOT_MAIL_CMD | SMTP_FLAG_GOT_RCPT_CMD;
        }
        "BDAT" | "XEXCH50" => {
            ssn.state = STATE_BDATA;
        }
        "AUTH" | "X-EXPS" | "XAUTH" => {
            ssn.state = STATE_AUTH;
        }
        "STARTTLS" => {
            ssn.client_requested_starttls = true;
        }
        _ => {
            // Other commands - stay in COMMAND state
        }
    }
    
    // Update stats
    SMTP_STATS.with(|stats| {
        let mut stats = stats.borrow_mut();
        stats.total_bytes += ptr.len() as u64;
        if cmd_str.as_ref() == "MAIL" {
            stats.sessions += 1;
        }
    });
    
    eol_pos + 1
}

/// Main SMTP eval entry point (smtp.cc:1611-1622)
pub fn smtp_eval(p: &mut Packet, _der: &mut DetectionEngineRuntime) {
    // cc:1613 `Profile profile(smtpPerfStats);` - no-op
    SMTP_STATS.with(|stats| {
        stats.borrow_mut().packets += 1;
    });

    // cc:1616 `assert(p->has_tcp_data());` - precondition check deferred
    // cc:1617 `assert(p->flow);` - precondition check deferred

    // cc:1621 `snort_smtp(config, p);` - main parsing
    // In full implementation, this would call snort_smtp with the config
    // For now, use simplified parsing
    
    let data = p.data();
    if !data.is_empty() {
        // Create a temporary session for parsing
        let _session = SmtpData::default();
        
        // Handle the packet as a command or response
        if data.len() >= 3 && data[0].is_ascii_digit() && data[1].is_ascii_digit() && data[2].is_ascii_digit() {
            // Looks like a response - would call SMTP_HandleResponse
            SMTP_STATS.with(|stats| {
                stats.borrow_mut().responses += 1;
            });
        } else {
            // Looks like a command - call SMTP_HandleCommand
            // TODO: fix borrow checker - smtp_handle_command(&SmtpProtoConf::default(), p, &mut session, data, data);
        }
    }
}

/// SMTP clear (smtp.cc:1624-1627)
pub fn smtp_clear(_p: &mut Packet) {
    // cc:1626 `SMTP_ResetAltBuffer(p);` - deferred
}

/// Check if data looks like a known SMTP command
pub fn is_known_smtp_command(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }

    let cmd_str = String::from_utf8_lossy(&data[..4.min(data.len())]);
    SMTP_KNOWN_CMDS.iter().any(|token| token.name == cmd_str)
}

/// Check if data looks like a known SMTP response
pub fn is_known_smtp_response(data: &[u8]) -> bool {
    if data.len() < 3 {
        return false;
    }

    let resp_str = String::from_utf8_lossy(&data[..3.min(data.len())]);
    SMTP_RESPS.iter().any(|token| token.name == resp_str)
}

/// Default SMTP protocol configuration
#[derive(Debug, Clone)]
pub struct SmtpProtoConf {
    pub max_command_line_len: u32,
    pub max_header_line_len: u32,
    pub max_auth_command_line_len: u32,
    pub max_response_line_len: u32,
}

impl Default for SmtpProtoConf {
    fn default() -> Self {
        Self {
            max_command_line_len: 512,
            max_header_line_len: 1024,
            max_auth_command_line_len: 1024,
            max_response_line_len: 1024,
        }
    }
}
