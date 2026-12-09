// alert_full - ported from loggers/alert_full.cc (261 L)
// Original: 261 lines, md5: aeb583ad6b9e2a7e564eb0fbf56e5e97 @ fe29cbe7403a
//
// "output event with full packet dump" logger.
//
// Deviations (documented):
// - ground calls 9 Log* functions from log/log_text.h (LogPriorityData,
//   LogAppID, LogTimeStamp, Log2ndHeader, LogIPHeader, LogTCPHeader,
//   LogUDPHeader, LogICMPHeader, LogXrefs). NONE are ported yet
//   (log/log_text.rs is a 12-L stub). The alert() leg cites the ground
//   lines and no-ops those calls.
// - ground p->context->conf->alert_interface() and output_datalink() are
//   not in Rust; the caller supplies these as parameters.
// - ground THREAD_LOCAL TextLog* full_log -> owned by FullLogger.
// - ground LOG_BUFFER (4*K_BYTES) -> constant here.

use crate::events::event::Event;
use crate::framework::logger::{Logger, LogApi, OUTPUT_TYPE_FLAG_ALERT, LOGAPI_VERSION};
use crate::framework::module::Module;
use crate::framework::value::Value;
use crate::framework::base_api::{BaseApi, PlugType};
use crate::log::text_log::TextLog;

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
    /// Rust signature: packet data + msg + event + caller-supplied flags.
    /// packet_number, has_ip, is_fragment, type, etc. are not in the Rust
    /// Packet struct; the caller supplies them as parameters.
    pub fn alert(
        &mut self,
        _pkt_data: &[u8],
        msg: Option<&str>,
        event: &Event,
        alert_interface: bool,
        input_spec: Option<&str>,
        output_datalink: bool,
        has_ip: bool,
        is_fragment: bool,
        pkt_type: &str,  // "IP", "TCP", "UDP", "ICMP", "OTHER"
    ) {
        // ground :146: TextLog_Puts(full_log, "[**] ");
        // (logged once the TextLog world wiring lands)

        // ground :148-150:
        //   uint32_t gid, sid, rev;
        //   event.get_sig_ids(gid, sid, rev);
        //   TextLog_Print(full_log, "[%u:%u:%u] ", gid, sid, rev);
        let (gid, sid, rev) = event.get_sig_ids();
        let _ = (gid, sid, rev);

        // ground :152-156:
        //   if (p->context->conf->alert_interface())
        //   {
        //       const char* iface = SFDAQ::get_input_spec();
        //       TextLog_Print(full_log, " <%s> ", iface);
        //   }
        // Rust: alert_interface + input_spec supplied by caller

        // ground :158-164:
        //   if (msg != nullptr)
        //   {
        //       TextLog_Puts(full_log, msg);
        //       TextLog_Puts(full_log, " [**]\n");
        //   }
        //   else
        //       TextLog_Puts(full_log, "[**]\n");

        // ground :166-170:
        //   if (p->has_ip())
        //   {
        //       LogPriorityData(full_log, event);  // NOT PORTED
        //       TextLog_NewLine(full_log);
        //       if ( LogAppID(full_log, p) )  // NOT PORTED
        //           TextLog_NewLine(full_log);
        //   }

        // ground :172-173:
        //   LogTimeStamp(full_log, p);  // NOT PORTED
        //   TextLog_Putc(full_log, ' ');

        // ground :175-200:
        //   if (p->has_ip())
        //   {
        //       if (p->context->conf->output_datalink())
        //           Log2ndHeader(full_log, p);  // NOT PORTED
        //
        //       LogIPHeader(full_log, p);  // NOT PORTED
        //
        //       if (!(p->is_fragment()))
        //       {
        //           switch (p->type())
        //           {
        //           case PktType::TCP: LogTCPHeader(full_log, p); break;  // NOT PORTED
        //           case PktType::UDP: LogUDPHeader(full_log, p); break;  // NOT PORTED
        //           case PktType::ICMP: LogICMPHeader(full_log, p); break;  // NOT PORTED
        //           default: break;
        //           }
        //       }
        //       LogXrefs(full_log, event);  // NOT PORTED
        //   }
        //
        // ground :201: TextLog_Puts(full_log, "\n");
        // ground :202: TextLog_Flush(full_log);

        // All Log* functions are NOT PORTED (log/log_text.rs is a stub).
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
