// ftpp_si - ported from service_inspectors/ftp_telnet/ftpp_si.cc (555 L)
// Original: 555 lines, md5: 1048be2701599bf6d27689a7f4a8892a @ fe29cbe7403a
//
// The session inspection module: selects client/server configuration and begins
// the FTPTelnet process. Supplies FTP_TELNET_SESSION / FTP_SESSION /
// FTPP_SI_INPUT seats and the direction-detection logic.
//
// Deviations (documented):
// - ground FTP_FLOW / TelnetFlowData / FtpFlowData / FtpDataFlowData subclass
//   snort::FlowData and use create_flow_data_id(); Rust Flow has no flow-data
//   registry, so the per-flow seats are plain structs and the inspector_id
//   statics are omitted.
// - ground FTP_SESSION.client (FTP_CLIENT) / .server (FTP_SERVER) carry request/
//   response pipeline state; the Rust FtpClient/FtpServer seats are empty, so
//   FTPResetsession's pipeline_req/state clears (cc:400-:403) are stubbed.
// - ground get_ftp_client/get_ftp_server (ftp.cc:300/:313) have no Rust owners;
//   FTPInitConf's config selection defaults to the no-FTP-traffic case.
// - ground Packet faces is_from_server/is_from_client/is_from_application_client,
//   dsize, data[], ptrs.ip_api, and Stream::is_midstream/get_packet_direction
//   have no Rust owners; the direction legs in FTPInitConf, FTPDataDirection and
//   SetSiInput are stubbed to their no-determination defaults.
// - ground THREAD_LOCAL ftstats/tnstats; Rust has no ThreadLocal owner for these
//   (ftp_impl.rs keeps its own FTP_STATS thread_local); the concurrent-session
//   counters ride ftp_impl.rs's seat.
// - ground FTPFreesession's ftp_unlink_datassn clears a raw datassn pointer; the
//   Rust seat carries Option<NonNull<()>> and drops it with the struct.
// - ground FTP_SESSION's FTP_CLIENT/FTP_SERVER members and FTP_DATA_SESSION's
//   FlowKey/FilePosition members ride unported ground types; the Rust seats are
//   minimal (see field comments).

use crate::sfip::sf_ip::SfIp;

// ---- ground ftpp_si.h — inspection modes (ftpp_si.h:52-:54) ----

/// ground FTPP_SI_NO_MODE (ftpp_si.h:52).
pub const FTPP_SI_NO_MODE: i32 = 0;
/// ground FTPP_SI_CLIENT_MODE (ftpp_si.h:53).
pub const FTPP_SI_CLIENT_MODE: i32 = 1;
/// ground FTPP_SI_SERVER_MODE (ftpp_si.h:54).
pub const FTPP_SI_SERVER_MODE: i32 = 2;

// ---- ground ftpp_si.h — protocol tags (ftpp_si.h:56-:59) ----

/// ground FTPP_SI_PROTO_UNKNOWN (ftpp_si.h:56).
pub const FTPP_SI_PROTO_UNKNOWN: i32 = 0;
/// ground FTPP_SI_PROTO_TELNET (ftpp_si.h:57).
pub const FTPP_SI_PROTO_TELNET: i32 = 1;
/// ground FTPP_SI_PROTO_FTP (ftpp_si.h:58).
pub const FTPP_SI_PROTO_FTP: i32 = 2;
/// ground FTPP_SI_PROTO_FTP_DATA (ftpp_si.h:59).
pub const FTPP_SI_PROTO_FTP_DATA: i32 = 3;

// ---- ground ftpp_si.h — session state values (ftpp_si.h:118-:119, :208-:213) ----

/// ground NO_STATE (ftpp_si.h:118).
pub const NO_STATE: i32 = 0x00;
/// ground LOST_STATE (ftpp_si.h:119).
pub const LOST_STATE: u32 = 0xFFFFFFFF;

/// ground FTPP_XFER_NOT_SET (ftpp_si.h:210).
pub const FTPP_XFER_NOT_SET: i8 = -1;
/// ground FTPP_XFER_PASSIVE (ftpp_si.h:211).
pub const FTPP_XFER_PASSIVE: i8 = 0;
/// ground FTPP_XFER_ACTIVE (ftpp_si.h:212).
pub const FTPP_XFER_ACTIVE: i8 = 1;

// ---- ground ftpp_si.h — success code ----

/// ground FTPP_SUCCESS (ftpp_return_codes.h).
pub const FTPP_SUCCESS: i32 = 0;
/// ground FTPP_NONFATAL_ERR (ftpp_return_codes.h).
pub const FTPP_NONFATAL_ERR: i32 = 1;
/// ground FTPP_INVALID_PROTO (ftpp_return_codes.h).
pub const FTPP_INVALID_PROTO: i32 = 3;

// ---- ground ftpp_si.h:286-:294 — FTPP_SI_INPUT ----

/// ground FTPP_SI_INPUT (ftpp_si.h:286-:294) — session-inspection input.
#[derive(Debug, Default)]
pub struct FtppSiInput {
    /// ground FTPP_SI_INPUT.sip.
    pub sip: SfIp,
    /// ground FTPP_SI_INPUT.dip.
    pub dip: SfIp,
    /// ground FTPP_SI_INPUT.sport.
    pub sport: u16,
    /// ground FTPP_SI_INPUT.dport.
    pub dport: u16,
    /// ground FTPP_SI_INPUT.pdir (FTPP_SI_* mode).
    pub pdir: u8,
    /// ground FTPP_SI_INPUT.pproto (FTPP_SI_PROTO_* tag).
    pub pproto: u8,
}

// ---- ground ftp_client.h:38-:60 — FTP_CLIENT_REQ / FTP_CLIENT ----

/// ground FTP_CLIENT_REQ (ftp_client.h:38-:54) — client request pipeline state.
/// Deviation: ground holds raw const char* pointers into the packet buffer; the
/// Rust seat carries byte offsets into the buffer (see pp_ftp.rs).
#[derive(Debug, Default)]
pub struct FtpRequest {
    /// ground FTP_CLIENT_REQ.cmd_line (ftp_client.h:40).
    pub cmd_line: Option<Vec<u8>>,
    /// ground FTP_CLIENT_REQ.cmd_line_size (ftp_client.h:41).
    pub cmd_line_size: u32,
    /// ground FTP_CLIENT_REQ.cmd_begin (ftp_client.h:43) — offset into packet.
    pub cmd_begin: Option<usize>,
    /// ground FTP_CLIENT_REQ.cmd_end (ftp_client.h:44).
    pub cmd_end: Option<usize>,
    /// ground FTP_CLIENT_REQ.cmd_size (ftp_client.h:45).
    pub cmd_size: u32,
    /// ground FTP_CLIENT_REQ.param_begin (ftp_client.h:47).
    pub param_begin: Option<usize>,
    /// ground FTP_CLIENT_REQ.param_end (ftp_client.h:48).
    pub param_end: Option<usize>,
    /// ground FTP_CLIENT_REQ.param_size (ftp_client.h:49).
    pub param_size: u32,
    /// ground FTP_CLIENT_REQ.pipeline_req (ftp_client.h:51).
    pub pipeline_req: Option<usize>,
    /// ground FTP_CLIENT_REQ.param_buffer (ftp_client.h:53).
    pub param_buffer: Vec<u8>,
}

/// ground FTP_CLIENT (ftp_client.h:56-:60) — request + state fn.
#[derive(Debug, Default)]
pub struct FtpClient {
    /// ground FTP_CLIENT.request (ftp_client.h:58).
    pub request: FtpRequest,
}

// ---- ground ftp_server.h:30-:55 — FTP_SERVER_RSP / FTP_SERVER ----

/// ground FTP_SERVER_RSP (ftp_server.h:30-:55) — server response pipeline state.
#[derive(Debug, Default)]
pub struct FtpResponse {
    /// ground FTP_SERVER_RSP.rsp_line (ftp_server.h:32).
    pub rsp_line: Option<Vec<u8>>,
    /// ground FTP_SERVER_RSP.rsp_line_size (ftp_server.h:33).
    pub rsp_line_size: u32,
    /// ground FTP_SERVER_RSP.rsp_begin (ftp_server.h:35).
    pub rsp_begin: Option<usize>,
    /// ground FTP_SERVER_RSP.rsp_end (ftp_server.h:36).
    pub rsp_end: Option<usize>,
    /// ground FTP_SERVER_RSP.rsp_size (ftp_server.h:37).
    pub rsp_size: u32,
    /// ground FTP_SERVER_RSP.msg_begin (ftp_server.h:39).
    pub msg_begin: Option<usize>,
    /// ground FTP_SERVER_RSP.msg_end (ftp_server.h:40).
    pub msg_end: Option<usize>,
    /// ground FTP_SERVER_RSP.msg_size (ftp_server.h:41).
    pub msg_size: u32,
    /// ground FTP_SERVER_RSP.pipeline_req (ftp_server.h:43).
    pub pipeline_req: Option<usize>,
    /// ground FTP_SERVER_RSP.param_buffer (ftp_server.h:45).
    pub param_buffer: Vec<u8>,
    /// ground FTP_SERVER_RSP.state (ftp_server.h:46).
    pub state: i32,
}

/// ground FTP_SERVER (ftp_server.h:53-:55) — response seat.
#[derive(Debug, Default)]
pub struct FtpServer {
    /// ground FTP_SERVER.response (ftp_server.h:54).
    pub response: FtpResponse,
}

// ---- ground ftpp_si.h:144-:188 — FTP_SESSION ----

/// ground FTP_SESSION (ftpp_si.h:144-:188) — FTP control session (minimal seat).
/// Deviation: the FTP_CLIENT/FTP_SERVER members (cc:150/:155) and the data
/// channel flags ride unported ground types; see the header block.
#[derive(Debug, Default)]
pub struct FtpSession {
    /// ground FTP_SESSION.ft_ssn (ftpp_si.h:146).
    pub ft_ssn: crate::service_inspectors::ftp_telnet::telnet::FtppSiSessionProto,
    /// ground FTP_SESSION.client_conf (ftpp_si.h:157) — typed seat added for pp_ftp.
    pub client_conf: Option<Box<crate::service_inspectors::ftp_telnet::ftp_print::FtpClientProtoConf>>,
    /// ground FTP_SESSION.server_conf (ftpp_si.h:160) — typed seat added for pp_ftp.
    pub server_conf: Option<Box<crate::service_inspectors::ftp_telnet::ftp_print::FtpServerProtoConf>>,
    /// ground FTP_SESSION.client (FTP_CLIENT, ftpp_si.h:150) — added for pp_ftp.
    pub client: FtpClient,
    /// ground FTP_SESSION.server (FTP_SERVER, ftpp_si.h:155) — added for pp_ftp.
    pub server: FtpServer,
    /// ground FTP_SESSION.data_chan_state (ftpp_si.h:163).
    pub data_chan_state: i32,
    /// ground FTP_SESSION.data_chan_index (ftpp_si.h:164).
    pub data_chan_index: i32,
    /// ground FTP_SESSION.data_xfer_index (ftpp_si.h:165).
    pub data_xfer_index: i32,
    /// ground FTP_SESSION.ftp_cmd_pipe_index (ftpp_si.h:171).
    pub ftp_cmd_pipe_index: i32,
    /// ground FTP_SESSION.data_xfer_dir (ftpp_si.h:172).
    pub data_xfer_dir: bool,
    /// ground FTP_SESSION.clientIP (ftpp_si.h:173).
    pub client_ip: SfIp,
    /// ground FTP_SESSION.clientPort (ftpp_si.h:174).
    pub client_port: u16,
    /// ground FTP_SESSION.serverIP (ftpp_si.h:175).
    pub server_ip: SfIp,
    /// ground FTP_SESSION.serverPort (ftpp_si.h:176).
    pub server_port: u16,
    /// ground FTP_SESSION.mode (ftpp_si.h:177, int8_t).
    pub mode: i8,
    /// ground FTP_SESSION.filename (ftpp_si.h:180).
    pub filename: Option<Vec<u8>>,
    /// ground FTP_SESSION.path_hash (ftpp_si.h:181).
    pub path_hash: u64,
    /// ground FTP_SESSION.file_xfer_info (ftpp_si.h:182).
    pub file_xfer_info: i32,
    /// ground FTP_SESSION.flags (ftpp_si.h:183).
    pub flags: u8,
    /// ground FTP_SESSION.encr_state (ftpp_si.h:186).
    pub encr_state: i32,
    /// ground FTP_SESSION.datassn (ftpp_si.h:187) — back-ref to data session.
    pub datassn: Option<std::ptr::NonNull<()>>,
}

// ---- ground cc:84-:93 — TelnetResetsession ----

/// ground TelnetResetsession (cc:84-:93) — resets a telnet session to defaults.
pub fn telnet_reset_session(
    session: &mut crate::service_inspectors::ftp_telnet::telnet::TelnetSession,
) -> i32 {
    // ground cc:86: session->ft_ssn.proto = FTPP_SI_PROTO_TELNET.
    session.ft_ssn.proto = FTPP_SI_PROTO_TELNET;
    // ground cc:87: session->telnet_conf = nullptr.
    session.telnet_conf = None;
    // ground cc:89: session->consec_ayt = 0.
    session.consec_ayt = 0;
    // ground cc:90: session->encr_state = NO_STATE.
    session.encr_state = NO_STATE;
    FTPP_SUCCESS
}

// ---- ground cc:186-:202 — FTPGetPacketDir ----

/// ground FTPGetPacketDir (cc:186-:202, declared ftpp_si.h:296) — attempts to
/// determine the direction of an FTP packet by examining the first 3 bytes; if
/// all three are numeric, the packet is a server response.
///
/// This is the one leg in this file that maps cleanly onto the Rust Packet seat
/// (dsize -> len(), data[] -> data()).
pub fn ftp_get_packet_dir(p: &crate::protocols::packet::Packet) -> i32 {
    // ground cc:188: if (p->dsize >= 3).
    if p.len() >= 3 {
        let d = p.data();
        // ground cc:190-:192: isdigit(data[0]) && isdigit(data[1]) && isdigit(data[2]).
        if d[0].is_ascii_digit() && d[1].is_ascii_digit() && d[2].is_ascii_digit() {
            // ground cc:194: return FTPP_SI_SERVER_MODE.
            return FTPP_SI_SERVER_MODE;
        } else {
            // ground cc:198: return FTPP_SI_CLIENT_MODE.
            return FTPP_SI_CLIENT_MODE;
        }
    }
    // ground cc:201: return FTPP_SI_NO_MODE.
    FTPP_SI_NO_MODE
}

// ---- ground cc:204-:328 — FTPInitConf ----

/// ground FTPInitConf (cc:204-:328) — selects the client/server configuration
/// for this packet.
///
/// Deviation: get_ftp_client/get_ftp_server (cc:211/:214) and Packet::
/// is_from_server/is_from_client (cc:232-:233) have no Rust owners, so the conf
/// pointers keep their null defaults (the ground "no FTP traffic" case, cc:238-
/// :240) and the direction switch is reproduced but not driven by live
/// direction faces.
pub fn ftp_init_conf(
    si_input: &FtppSiInput,
    out_mode: &mut i32,
    out_client_conf: &mut Option<std::ptr::NonNull<()>>,
    out_server_conf: &mut Option<std::ptr::NonNull<()>>,
) -> i32 {
    // ground cc:238-:240: default to the no-FTP-traffic case.
    *out_mode = FTPP_SI_NO_MODE;
    *out_client_conf = None;
    *out_server_conf = None;

    // ground cc:246-:325: switch (SiInput->pdir). Reproduced; the SIP/DIP conf
    // selection legs (cc:255-:300) need get_ftp_client/get_ftp_server and
    // Packet::is_from_*, which have no Rust owners.
    match si_input.pdir as i32 {
        FTPP_SI_NO_MODE => {
            // ground cc:255-:300: both-are-servers / dip / sip cases — stubbed.
            *out_mode = FTPP_SI_NO_MODE;
        }
        FTPP_SI_CLIENT_MODE => {
            // ground cc:304-:310: packet is from client --> dest is server.
            *out_mode = FTPP_SI_CLIENT_MODE;
        }
        FTPP_SI_SERVER_MODE => {
            // ground cc:312-:318: packet is from server --> src is server.
            *out_mode = FTPP_SI_SERVER_MODE;
        }
        _ => {
            // ground cc:320-:324: default — no mode.
            *out_mode = FTPP_SI_NO_MODE;
        }
    }

    // ground cc:327: return iRet (FTPP_SUCCESS).
    FTPP_SUCCESS
}

// ---- ground cc:339-:346 — FTPFreesession ----

/// ground FTPFreesession (cc:339-:346, declared ftpp_si.h:190) — frees the data
/// associated with a session.
pub fn ftp_free_session(ssn: &mut FtpSession) {
    // ground cc:342: ftp_unlink_datassn(ssn) — clears the data-session back-ref.
    // Deviation: Rust drops the raw pointer with the struct; nothing to free.
    ssn.datassn = None;
    // ground cc:344-:345: if (ssn->filename) snort_free(ssn->filename).
    ssn.filename = None;
}

// ---- ground cc:354-:380 — FTPDataDirection ----

/// ground FTPDataDirection (cc:354-:380, declared ftpp_si.h:302) — returns true
/// if the packet is from the "sending" host, false if from the "receiving" host.
///
/// Deviation: Stream::get_packet_direction (cc:356) and Packet::
/// is_from_application_client/is_from_client have no Rust owners, and the Rust
/// FtpDataSession seat carries no `mode` field, so the direction legs are
/// stubbed to the ground "no direction" default (cc:379).
pub fn ftp_data_direction(
    _ftpdata: &crate::service_inspectors::ftp_telnet::ftp_data::FtpDataSession,
) -> bool {
    // ground cc:356-:377: mode/is_from_* direction legs — no Rust owners.
    // ground cc:379: return false.
    false
}

// ---- ground cc:396-:420 — FTPResetsession ----

/// ground FTPResetsession (cc:396-:420) — resets an FTP session to defaults.
pub fn ftp_reset_session(ssn: &mut FtpSession) -> i32 {
    // ground cc:398: Ftpsession->ft_ssn.proto = FTPP_SI_PROTO_FTP.
    ssn.ft_ssn.proto = FTPP_SI_PROTO_FTP;

    // ground cc:400-:403: server.response/client.request pipeline clears —
    // Deviation: the FTP_CLIENT/FTP_SERVER seats are empty; stubbed.

    // ground cc:405-:406: client_conf/server_conf = nullptr.
    ssn.client_conf = None;
    ssn.server_conf = None;

    // ground cc:408: encr_state = NO_STATE.
    ssn.encr_state = NO_STATE;
    // ground cc:409: clientIP.clear().
    ssn.client_ip.clear();
    // ground cc:410: clientPort = 0.
    ssn.client_port = 0;
    // ground cc:411: serverIP.clear().
    ssn.server_ip.clear();
    // ground cc:412: serverPort = 0.
    ssn.server_port = 0;
    // ground cc:413: mode = FTPP_XFER_NOT_SET.
    ssn.mode = FTPP_XFER_NOT_SET;
    // ground cc:414: data_chan_state = NO_STATE.
    ssn.data_chan_state = NO_STATE;
    // ground cc:415: data_chan_index = -1.
    ssn.data_chan_index = -1;
    // ground cc:416: data_xfer_index = -1.
    ssn.data_xfer_index = -1;
    // ground cc:417: ftp_cmd_pipe_index = 0.
    ssn.ftp_cmd_pipe_index = 0;

    FTPP_SUCCESS
}

// ---- ground cc:527-:555 — SetSiInput ----

/// ground SetSiInput (cc:527-:555, declared ftpp_si.h:309) — sets the source/
/// destination IP and port pairs to determine the direction of the connection.
///
/// Deviation: Packet::ptrs.ip_api (cc:529-:532), Packet::flow +
/// Stream::is_midstream (cc:537) and Packet::is_from_server/is_from_client
/// (cc:541-:545) have no Rust owners, so the sip/dip/sport/dport copy and the
/// direction legs are stubbed to the no-determination default.
pub fn set_si_input(si_input: &mut FtppSiInput) -> i32 {
    // ground cc:529-:532: sip/dip/sport/dport copy — no Rust owner; the seat
    // keeps its defaults.

    // ground cc:537-:552: pdir determination (is_midstream / is_from_server /
    // is_from_client) — no Rust owners.
    // ground cc:539/:551: default to FTPP_SI_NO_MODE.
    si_input.pdir = FTPP_SI_NO_MODE as u8;

    // ground cc:554: return FTPP_SUCCESS.
    FTPP_SUCCESS
}
