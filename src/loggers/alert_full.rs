// alert_full - ported from loggers/alert_full.cc (261 L)
// Original: 261 lines, md5: aeb583ad6b9e2a7e564eb0fbf56e5e97 @ fe29cbe7403a
//
// "output event with full packet dump" logger.
//
// Deviations (documented):
// - ground calls 9 Log* functions from log/log_text.h (LogPriorityData,
//   LogAppID, LogTimeStamp, Log2ndHeader, LogIPHeader, LogTCPHeader,
//   LogUDPHeader, LogICMPHeader, LogXrefs). DEV-034 (Phase 1): LogPriorityData
//   is now ported (log/log_text.rs) and wired into alert() behind has_ip. The
//   remaining 8 stay deferred with ground cites (log_text.rs is 1,275 L, not a
//   stub — the header previously mis-stated this).
// - ground p->context->conf->alert_interface() and output_datalink() are
//   not in Rust; the caller supplies these as parameters.
// - ground THREAD_LOCAL TextLog* full_log -> owned by FullLogger.
// - ground LOG_BUFFER (4*K_BYTES) -> constant here.

use crate::events::event::Event;
use crate::framework::logger::{LogApi, OUTPUT_TYPE_FLAG_ALERT};
use crate::framework::value::Value;
use crate::framework::base_api::{BaseApi, PlugType};
use crate::log::text_log::TextLog;
use crate::utils::cfmt::Arg;

/// S_NAME - ground: alert_full.cc:52 `#define S_NAME "alert_full"`
pub const S_NAME: &str = "alert_full";

/// F_NAME - ground: alert_full.cc:53 `#define F_NAME S_NAME ".txt"`
pub const F_NAME: &str = "alert_full.txt";

/// s_help - ground: alert_full.cc:70-71 `#define s_help "output event with full packet dump"`
pub const S_HELP: &str = "output event with full packet dump";

/// LOG_BUFFER - ground: alert_full.cc:55 `#define LOG_BUFFER (4*K_BYTES)`
pub const LOG_BUFFER: usize = 4 * 1024;

/// FullModuleConfig - ground: alert_full.cc:73-90 (class FullModule : public Module)
///
/// ground: bool file = false; size_t limit = 0;
#[derive(Debug, Default)]
pub struct FullModuleConfig {
    /// ground: bool file = false (alert_full.cc:86)
    pub file: bool,

    /// ground: size_t limit = 0 (alert_full.cc:87)
    pub limit: usize,
}

impl FullModuleConfig {
    /// ground: FullModule() : Module(S_NAME, s_help, s_params) { } (alert_full.cc:78)
    pub fn new() -> Self {
        Self::default()
    }

    /// ground: bool FullModule::set(const char*, Value& v, SnortConfig*) (alert_full.cc:92-101)
    pub fn set(&mut self, v: &Value) -> bool {
        if v.is("file") {
            // ground :94-95: if ( v.is("file") ) file = v.get_bool();
            self.file = v.get_bool();
        } else if v.is("limit") {
            // ground :97-98: else if ( v.is("limit") ) limit = v.get_size() * 1024 * 1024;
            self.limit = v.get_size() as usize * 1024 * 1024;
        }
        true  // ground :100
    }

    /// ground: bool FullModule::begin(const char*, int, SnortConfig*) (alert_full.cc:103-108)
    pub fn begin(&mut self) -> bool {
        self.file = false;  // ground :105
        self.limit = 0;     // ground :106
        true                 // ground :107
    }
}

/// FullLogger - ground: alert_full.cc:115-127 (class FullLogger : public Logger)
///
/// ground: string file; unsigned long limit;
pub struct FullLogger {
    /// ground: string file (alert_full.cc:126)
    pub file: String,

    /// ground: unsigned long limit (alert_full.cc:126)
    pub limit: u64,

    /// ground: static THREAD_LOCAL TextLog* full_log (alert_full.cc:50)
    /// Rust: owned by the logger instance.
    full_log: Option<TextLog>,
}

impl FullLogger {
    /// ground: FullLogger::FullLogger(FullModule* m)
    ///   : file(m->file ? F_NAME : "stdout"), limit(m->limit) { }
    /// (alert_full.cc:129-132)
    pub fn new(m: &FullModuleConfig) -> Self {
        Self {
            file: if m.file { F_NAME.to_string() } else { "stdout".to_string() },
            limit: m.limit as u64,
            full_log: None,
        }
    }

    /// ground: void FullLogger::open() { full_log = TextLog_Init(file.c_str(), LOG_BUFFER, limit); }
    /// (alert_full.cc:134-137)
    ///
    /// Rust: TextLog_Init needs max_buf, max_file, ThreadState, NamingConfig,
    /// LogEngine, Clock, sink args; the ground call site uses a 3-arg overload.
    /// This method records the intent; wiring lands with the logger-world harness.
    pub fn open(&mut self) {
        // ground: full_log = TextLog_Init(file.c_str(), LOG_BUFFER, limit);
        // Rust: deferred to the world shim
    }

    /// ground: void FullLogger::close() { if ( full_log ) TextLog_Term(full_log); }
    /// (alert_full.cc:139-142)
    pub fn close(&mut self) {
        // ground: if ( full_log ) TextLog_Term(full_log);
        self.full_log = None;
    }

    /// ground: void FullLogger::alert(Packet* p, const char* msg, const Event& event)
    /// (alert_full.cc:144-201)
    ///
    /// Rust signature: packet data + msg + event + caller-supplied flags +
    /// the TextLog world threading (txt/now/engine) the landed Log* printers
    /// need. packet_number, has_ip, is_fragment, type, etc. are not in the
    /// Rust Packet struct; the caller supplies them as parameters.
    ///
    /// DEV-034 (Phase 1): the `LogPriorityData` leg (ground :167) now lands —
    /// `crate::log::log_text::log_priority_data` is ported (log_text.rs). The
    /// remaining Log* legs (LogAppID/LogTimeStamp/Log2ndHeader/LogIPHeader/
    /// LogTCPHeader/LogUDPHeader/LogICMPHeader/LogXrefs) stay deferred with
    /// ground cites; only the has_ip-gated priority line fires here.
    #[allow(clippy::too_many_arguments)]
    pub fn alert(
        &mut self,
        _pkt_data: &[u8],
        msg: Option<&str>,
        event: &Event,
        _alert_interface: bool,
        _input_spec: Option<&str>,
        _output_datalink: bool,
        has_ip: bool,
        _is_fragment: bool,
        _pkt_type: &str,  // "IP", "TCP", "UDP", "ICMP", "OTHER"
        txt: &mut TextLog,
        now: &mut crate::log::text_log::Clock,
        engine: &mut crate::log::messages::LogEngine,
    ) {
        // ground :146: TextLog_Puts(full_log, "[**] ");
        let _ = txt.write("[**] ", 5, now, engine);

        // ground :148-150:
        //   uint32_t gid, sid, rev;
        //   event.get_sig_ids(gid, sid, rev);
        //   TextLog_Print(full_log, "[%u:%u:%u] ", gid, sid, rev);
        let (gid, sid, rev) = event.get_sig_ids();
        let _ = txt.print(
            "[%u:%u:%u] ",
            &[
                Arg::U(gid as u64),
                Arg::U(sid as u64),
                Arg::U(rev as u64),
            ],
            now,
            engine,
        );

        // ground :152-156:
        //   if (p->context->conf->alert_interface())
        //   {
        //       const char* iface = SFDAQ::get_input_spec();
        //       TextLog_Print(full_log, " <%s> ", iface);
        //   }
        // Rust: alert_interface + input_spec supplied by caller
        if _alert_interface {
            if let Some(iface) = _input_spec {
                let _ = txt.print(" <%s> ", &[Arg::S(Some(iface.into()))], now, engine);
            }
        }

        // ground :158-164:
        //   if (msg != nullptr)
        //   {
        //       TextLog_Puts(full_log, msg);
        //       TextLog_Puts(full_log, " [**]\n");
        //   }
        //   else
        //       TextLog_Puts(full_log, "[**]\n");
        match msg {
            Some(m) => {
                let _ = txt.write(m, m.len() as i64, now, engine);
                let _ = txt.write(" [**]\n", 6, now, engine);
            }
            None => {
                let _ = txt.write("[**]\n", 6, now, engine);
            }
        }

        // ground :166-170:
        //   if (p->has_ip())
        //   {
        //       LogPriorityData(full_log, event);
        //       TextLog_NewLine(full_log);
        //       if ( LogAppID(full_log, p) )
        //           TextLog_NewLine(full_log);
        //   }
        // DEV-034 (Phase 1): LogPriorityData lands (log_text.rs). LogAppID
        // stays deferred (needs the AppID API, unified2.cc:170-185 family).
        if has_ip {
            crate::log::log_text::log_priority_data(txt, event, now, engine);
            let _ = txt.putc(b'\n' as u8, now, engine);
            // ground :168-169: if ( LogAppID(full_log, p) ) TextLog_NewLine;
            // LogAppID NOT PORTED — deferred (AppID API not in Rust Packet).
        }

        // ground :172-173:
        //   LogTimeStamp(full_log, p);  // NOT WIRED
        //   TextLog_Putc(full_log, ' ');
        // DEV-034: log_time_stamp LANDED (log_text.rs) as a reusable primitive.
        // Wiring here is BLOCKED: the alert() path carries raw pkt_data + Event,
        // NOT the decoded Packet (act_alert::exec receives Option<&[u8]>, not
        // Packet*). Ground FullLogger::alert reads p->pkth->ts; Rust has no
        // Packet seat on this path. See the PACKET-THREADING note below.
        let _ = txt.putc(b' ' as u8, now, engine);

        // ground :175-200:
        //   if (p->has_ip())
        //   {
        //       if (p->context->conf->output_datalink())
        //           Log2ndHeader(full_log, p);  // NOT WIRED
        //
        //       LogIPHeader(full_log, p);  // log_ip_header LANDED (log_text.rs)
        //
        //       if (!(p->is_fragment()))
        //       {
        //           switch (p->type())
        //           {
        //           case PktType::TCP: LogTCPHeader(full_log, p); break;  // NOT WIRED
        //           case PktType::UDP: LogUDPHeader(full_log, p); break;  // NOT WIRED
        //           case PktType::ICMP: LogICMPHeader(full_log, p); break;  // NOT WIRED
        //           default: break;
        //           }
        //       }
        //       LogXrefs(full_log, event);  // NOT WIRED (needs event xrefs seat)
        //   }
        // DEV-034 (Phase 1, alert portion): the header printers
        //   log_tcp_header / log_udp_header / log_icmp_header / log_time_stamp
        // LANDED in log_text.rs as ground-cited reusable primitives, and
        // log_ip_header was already landed. They are NOT wired into this alert()
        // body because the Rust alert path (act_alert::exec -> IpsAction::alert
        // -> alert_full::alert) threads only raw pkt_data + Event, NOT the
        // decoded Packet (ground reads p->ptrs.tcph/udph/icmph + p->pkth). The
        // PACKET-THREADING refactor (action->logger Packet seat) is the blocker;
        // until it lands these stay primitives. Log2ndHeader + LogXrefs remain
        // deferred (2nd-header link-layer seat / event xrefs seat not landed).

        // ground :201: TextLog_Puts(full_log, "\n");
        let _ = txt.write("\n", 1, now, engine);
        // ground :202: TextLog_Flush(full_log);
        let _ = txt.flush(now, engine);
    }
}

/// full_api - ground: alert_full.cc:216-230 (static LogApi full_api)
pub fn full_api() -> LogApi {
    let base = BaseApi::new(PlugType::PtLogger);
    // ground :219-227: PT_LOGGER, sizeof(LogApi), LOGAPI_VERSION, 0,
    //   API_RESERVED, API_OPTIONS, S_NAME, s_help, mod_ctor, mod_dtor
    LogApi::new(base, OUTPUT_TYPE_FLAG_ALERT)
}

/// alert_full[] - ground: alert_full.cc:236-239 (or snort_plugins[] under BUILDING_SO)
pub fn alert_full_apis() -> Vec<BaseApi> {
    vec![full_api().base]
}
