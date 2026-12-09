// telnet - ported from service_inspectors/ftp_telnet/telnet.cc (296 L)
// Original: 296 lines, md5: 629ce26779eec2538cd000f324e12a24 @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses THREAD_LOCAL ProfileStats/TelnetStats; Rust has no ThreadLocal owner.
// - ground uses DetectionEngine::acquire_alt_buffer; Rust DetectionEngine has no owner.
// - ground uses DataBus::publish; Rust DataBus has no owner.
// - ground uses ConfigLogger::log_value/log_flag; Rust ConfigLogger has no owner.
// - ground TELNET_SESSION rides ftpp_si.h (unported); Rust carries a minimal seat.
// - ground normalize_telnet/TelnetsessionInspection/reset_telnet_buffer have no Rust owners.

/// ground FTP_TELNET_SESSION (ftpp_si.h:75-:79) — session back-structure.
#[derive(Debug, Default)]
pub struct FtppSiSessionProto {
    /// ground FTP_TELNET_SESSION.proto.
    pub proto: i32,
    /// ground FTP_TELNET_SESSION.fallback.
    pub fallback: bool,
}

/// ground TELNET_SESSION (ftpp_si.h:87-:98) — telnet session (minimal seat).
#[derive(Debug, Default)]
pub struct TelnetSession {
    /// ground TELNET_SESSION.ft_ssn (ftpp_si.h:89).
    pub ft_ssn: FtppSiSessionProto,
    pub telnet_conf: Option<std::ptr::NonNull<()>>,
    pub consec_ayt: i32,
    pub encr_state: i32,
}

/// ground TEL_NAME (telnet_module.h) — "telnet".
pub const TEL_NAME: &str = "telnet";

/// ground TEL_HELP (telnet_module.h) — "telnet inspection and normalization".
pub const TEL_HELP: &str = "telnet inspection and normalization";

/// ground TelnetStats::total_packets (telnet.h) — total packets counter.
/// Note: This is a placeholder; ground uses THREAD_LOCAL which Rust has no owner for.
#[derive(Debug, Default)]
pub struct TelnetStats {
    pub total_packets: u64,
}

/// cc:46-:63 `TelnetCheckConfigs(SnortConfig*, void* pData)` — check telnet configurations.
/// ground: `if (ayt_threshold > 0 && !normalize) { ParseWarning(...); } if (detect_encrypted && !normalize) { ParseWarning(...); } return 0;`
/// Deviation: ParseWarning has no Rust owner; the check returns 0.
pub fn telnet_check_configs(
    _sc: &(),
    _telnet_config: &crate::service_inspectors::ftp_telnet::telnet_module::TelnetProtoConf,
) -> i32 {
    // Check deferred (no Rust owner).
    0
}

/// cc:65-:96 `SnortTelnet(const TELNET_PROTO_CONF*, TELNET_SESSION*, Packet*, int iInspectMode)`
/// — telnet inspection.
/// ground: `if (!Telnetsession) return FTPP_NONFATAL_ERR; if (encr_state && !check_encrypted_data) return FTPP_SUCCESS; ...`
/// Deviation: DetectionEngine::acquire_alt_buffer/normalize_telnet have no Rust owners; the inspection is a no-op.
pub fn snort_telnet(
    _telnet_config: &crate::service_inspectors::ftp_telnet::telnet_module::TelnetProtoConf,
    _telnet_session: &Option<TelnetSession>,
    _pkt: &crate::protocols::packet::Packet,
    _i_inspect_mode: i32,
) -> i32 {
    // Inspection deferred (no Rust owners).
    0
}

/// cc:98-:170 `snort_telnet(TELNET_PROTO_CONF* GlobalConf, Packet* p)` — main telnet inspection entry.
/// ground: `SetSiInput(&SiInput, p); if (p->flow) { ... } if (GlobalConf == nullptr) return 0; ...`
/// Deviation: SetSiInput/TelnetsessionInspection have no Rust owners; the entry is a no-op.
pub fn snort_telnet_main(
    _global_conf: &Option<crate::service_inspectors::ftp_telnet::telnet_module::TelnetProtoConf>,
    _pkt: &crate::protocols::packet::Packet,
) -> i32 {
    // Entry deferred (no Rust owners).
    0
}

/// ground Telnet class (telnet.cc:172-220) — telnet inspector.
/// Deviation: ground uses Inspector base; Rust carries a minimal seat.
#[derive(Debug)]
pub struct Telnet {
    pub config: Option<crate::service_inspectors::ftp_telnet::telnet_module::TelnetProtoConf>,
}

impl Telnet {
    /// ground Telnet(TELNET_PROTO_CONF*) — constructor.
    pub fn new(config: Option<crate::service_inspectors::ftp_telnet::telnet_module::TelnetProtoConf>) -> Self {
        Self { config }
    }

    /// ground Telnet::configure(SnortConfig*) — configure inspector.
    /// ground: `return !TelnetCheckConfigs(sc, config);`
    pub fn configure(&self) -> bool {
        // Config deferred (no Rust owner).
        true
    }

    /// ground Telnet::show(const SnortConfig*) const — show configuration.
    /// ground: `ConfigLogger::log_value("ayt_attack_thresh", ...); ConfigLogger::log_flag(...);`
    /// Deviation: ConfigLogger has no Rust owner; the show is a no-op.
    pub fn show(&self) {
        // Show deferred (no Rust owner).
    }

    /// ground Telnet::eval(Packet*) — evaluate packet.
    /// ground: `assert(p->has_tcp_data()); ++tnstats.total_packets; snort_telnet(config, p);`
    /// Deviation: DetectionEngine has no Rust owner; the eval is a no-op.
    pub fn eval(&mut self, _pkt: &crate::protocols::packet::Packet) {
        // Eval deferred (no Rust owner).
    }

    /// ground Telnet::clear(Packet*) — clear packet.
    /// ground: `reset_telnet_buffer(p);`
    /// Deviation: reset_telnet_buffer has no Rust owner; the clear is a no-op.
    pub fn clear(&mut self, _pkt: &crate::protocols::packet::Packet) {
        // Clear deferred (no Rust owner).
    }
}