// ftp_data - ported from service_inspectors/ftp_telnet/ftp_data.cc (348 L)
// Original: 348 lines, md5: e07acc56a7c0f1369186af6597af1ab7 @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses THREAD_LOCAL ProfileStats/SimpleStats; Rust has no ThreadLocal owner.
// - ground uses FileFlows::get_file_flows(p->flow) returning a raw pointer; Rust
//   FileFlows exists (file_api/file_flows.rs:275) with file_process (:1096),
//   set_sig_gen_state (:1297), set_file_name (:1201), get_file_flows (:1471),
//   but the ground call shape (pointer into flow data) has no Rust equivalent.
// - ground FTP_DATA_SESSION/FtpDataFlowData ride ftp_data.h/ftpp_si.h (unported);
//   Rust carries minimal seats.
// - ground FTPDataDirection has no Rust owner; direction checks are deferred.
// - ground DataBus::publish / OpportunisticTlsEvent have no Rust owners.
// - ground InspectApi table has no Rust owner; the api block is a comment seat.
// - ground snort_free has no Rust owner; the destructor free is deferred.

/// ground fd_svc_name (cc:50) — "ftp-data".
pub const FD_SVC_NAME: &str = "ftp-data";

/// ground s_help (cc:47-:48) — "FTP data channel handler".
pub const FTP_DATA_HELP: &str = "FTP data channel handler";

/// ground FTPDATA_FLG_FLUSH (ftpp_si.h) — re-export from ftpdata_splitter.
pub use crate::service_inspectors::ftp_telnet::ftpdata_splitter::FTPDATA_FLG_FLUSH;

/// ground FTPDATA_FLG_REST (ftpp_si.h) — session reset flag (unported, placeholder).
pub const FTPDATA_FLG_REST: u32 = 0x02;

/// ground FTPDATA_FLG_STOP (ftpp_si.h) — stop flag (unported, placeholder).
pub const FTPDATA_FLG_STOP: u32 = 0x04;

/// ground FTPDATA_FLG_FILENAME_SET (ftpp_si.h) — filename-set flag (unported, placeholder).
pub const FTPDATA_FLG_FILENAME_SET: u32 = 0x08;

/// ground FTPP_FILE_UNKNOWN (ftpp_si.h) — unknown file transfer info (unported, placeholder).
pub const FTPP_FILE_UNKNOWN: i32 = 0;

/// ground FTPP_FILE_IGNORE (ftpp_si.h) — ignored file transfer info (unported, placeholder).
pub const FTPP_FILE_IGNORE: i32 = -1;

/// ground FTP_DATA_SESSION (ftpp_si.h) — FTP data session (minimal seat).
#[derive(Debug, Default)]
pub struct FtpDataSession {
    pub proto: i32,
    pub packet_flags: u32,
    pub position: u32,
    pub direction: i32,
    pub path_hash: u64,
    pub filename: Option<Vec<u8>>,
    pub file_xfer_info: i32,
    pub data_chan: bool,
    pub mss_changed: bool,
}

/// ground FtpDataFlowData (ftp_data.h) — FTP data flow data (minimal seat).
/// ground cc:207-:230: inspector_id, session, in_tls, eof_handled.
#[derive(Debug, Default)]
pub struct FtpDataFlowData {
    pub session: FtpDataSession,
    pub in_tls: bool,
    pub eof_handled: bool,
}

/// cc:59-:123 `FTPDataProcess(Packet*, FTP_DATA_SESSION*, const uint8_t*, uint16_t)`
/// — process FTP data channel.
/// ground: `set_file_data(...); if (REST) { block_again; drop; return; } file_flows->file_process(...); ...`
/// Deviation: FileFlows pointer-from-flow has no Rust equivalent; the process is a no-op.
pub fn ftp_data_process(
    _pkt: &crate::protocols::packet::Packet,
    _data_ssn: &mut FtpDataSession,
    _file_data: &[u8],
    _data_length: u16,
) {
    // Process deferred (no Rust FileFlows-from-flow owner).
}

/// cc:125-:201 `SnortFTPData(Packet* p)` — main FTP data entry.
/// ground: `if (!p->flow) return -1; ... if (!data_ssn or STOP) return 0; ... SnortFTPData body ...`
/// Deviation: FtpDataFlowData-from-flow has no Rust owner; the entry returns 0.
pub fn snort_ftp_data(_pkt: &crate::protocols::packet::Packet) -> i32 {
    // Entry deferred (no Rust flow-data owner).
    0
}

/// ground FtpDataFlowData::handle_expected (cc:232-:248) — set service + publish TLS event.
/// ground: `p->flow->set_service(p, fd_svc_name); ... DataBus::publish(...)`
/// Deviation: DataBus/OpportunisticTlsEvent have no Rust owners; the handler is a no-op.
pub fn handle_expected(_pkt: &crate::protocols::packet::Packet) {
    // Handler deferred (no Rust DataBus owner).
}

/// ground FtpDataFlowData::handle_eof (cc:250-:263) — handle end of file.
/// ground: `initFilePosition(...); finalFilePosition(...); eof_handled = true; ...`
/// Deviation: finalFilePosition has no Rust owner; the handler is a no-op.
pub fn handle_eof(_pkt: &crate::protocols::packet::Packet) {
    // Handler deferred (no Rust file-position owner).
}

/// ground FtpData class (cc:274-:288) — FTP data inspector.
#[derive(Debug, Default)]
pub struct FtpData {
    // Deviation: ground embeds Inspector base; Rust carries a minimal seat.
}

impl FtpData {
    /// ground FtpData::eval(Packet*) (cc:274-:283) — evaluate packet.
    /// ground: `assert(p->has_tcp_data()); SnortFTPData(p); ++fdstats.total_packets;`
    /// Deviation: Packet::has_tcp_data has no Rust owner; the eval is a no-op.
    pub fn eval(&mut self, _pkt: &crate::protocols::packet::Packet) {
        // Eval deferred (no Rust Packet owner).
    }

    /// ground FtpData::get_splitter(bool to_server) (cc:285-:288) — get stream splitter.
    /// ground: `return new FtpDataSplitter(to_server);`
    /// Deviation: ground passes to_server; Rust FtpDataSplitter::new takes min: u32 (e296f92).
    pub fn get_splitter(&self) -> crate::service_inspectors::ftp_telnet::ftpdata_splitter::FtpDataSplitter {
        crate::service_inspectors::ftp_telnet::ftpdata_splitter::FtpDataSplitter::new(1448)
    }
}

// ground fd_api (cc:322-:348) — FTP data inspector API table.
// ground: `{ { PT_INSPECTOR, sizeof(InspectApi), INSAPI_VERSION, 0, API_RESERVED, API_OPTIONS,
//             FTP_DATA_NAME, s_help, mod_ctor, mod_dtor }, IT_SERVICE, PROTO_BIT__PDU, ... }`
// Deviation: InspectApi has no Rust owner; the api block is a comment seat.