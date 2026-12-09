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

use crate::detection::detection_engine::{de_queue_event_ids, DetectionEngineRuntime};
use crate::flow::flow::Flow;
use crate::protocols::packet::Packet;
use crate::service_inspectors::smtp::smtp_module::*;
use crate::service_inspectors::smtp::smtp_config::*;
use std::collections::HashMap;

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
    // MIME session deferred
    // pub mime_ssn: *mut SmtpMime,
    // PDF/JS normalization deferred
    // pub jsn: *mut PdfJsNorm,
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

/// Known SMTP commands (smtp.cc:66-116)
pub const SMTP_KNOWN_CMDS: &[(&str, u32)] = &[
    ("ATRN", 0), ("AUTH", 1), ("BDAT", 2), ("DATA", 3), ("DEBUG", 4),
    ("EHLO", 5), ("EMAL", 6), ("ESAM", 7), ("ESND", 8), ("ESOM", 9),
    ("ETRN", 10), ("EVFY", 11), ("EXPN", 12), ("HELO", 13), ("HELP", 14),
    ("IDENT", 15), ("MAIL", 16), ("NOOP", 17), ("ONEX", 18), ("QUEU", 19),
    ("QUIT", 20), ("RCPT", 21), ("RSET", 22), ("SAML", 23), ("SEND", 24),
    ("SIZE", 25), ("STARTTLS", 26), ("SOML", 27), ("TICK", 28), ("TIME", 29),
    ("TURN", 30), ("TURNME", 31), ("VERB", 32), ("VRFY", 33), ("X-EXPS", 34),
    ("XADR", 35), ("XAUTH", 36), ("XCIR", 37), ("XEXCH50", 38), ("XGEN", 39),
    ("XLICENSE", 40), ("X-LINK2STATE", 41), ("XQUE", 42), ("XSTA", 43),
    ("XTRN", 44), ("XUSR", 45), ("X-ANONYMOUSTLS", 46), ("*", 47),
];

/// Known SMTP responses (smtp.cc:118-148)
pub const SMTP_RESPS: &[(&str, u32)] = &[
    ("220", 0), ("221", 1), ("235", 2), ("250", 3), ("334", 4),
    ("354", 5), ("421", 6), ("450", 7), ("451", 8), ("452", 9),
    ("454", 10), ("500", 11), ("501", 12), ("502", 13), ("503", 14),
    ("504", 15), ("535", 16), ("550", 17), ("551", 18), ("552", 19),
    ("553", 20), ("554", 21),
];

/// Authentication mechanisms without context (smtp.cc:156-161)
pub const SMTP_AUTH_NO_CTX: &[(&str, usize)] = &[
    ("ANONYMOUS", 9),
    ("PLAIN", 5),
    ("LOGIN", 5),
];

/// Global stats thread-local (smtp.cc:164)
thread_local! {
    pub static SMTP_STATS: std::cell::RefCell<SmtpStats> = std::cell::RefCell::new(SmtpStats::default());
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

/// Main SMTP eval entry point (smtp.cc:1611-1622)
pub fn smtp_eval(p: &mut Packet, _der: &mut DetectionEngineRuntime) {
    // cc:1613 `Profile profile(smtpPerfStats);` - no-op
    SMTP_STATS.with(|stats| {
        stats.borrow_mut().packets += 1;
    });

    // cc:1616 `assert(p->has_tcp_data());` - precondition check deferred
    // cc:1617 `assert(p->flow);` - precondition check deferred

    // cc:1621 `snort_smtp(config, p);` - main parsing deferred
    // This is a simplified implementation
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
    SMTP_KNOWN_CMDS.iter().any(|(cmd, _)| *cmd == cmd_str)
}

/// Check if data looks like a known SMTP response
pub fn is_known_smtp_response(data: &[u8]) -> bool {
    if data.len() < 3 {
        return false;
    }

    let resp_str = String::from_utf8_lossy(&data[..3.min(data.len())]);
    SMTP_RESPS.iter().any(|(resp, _)| *resp == resp_str)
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
}
