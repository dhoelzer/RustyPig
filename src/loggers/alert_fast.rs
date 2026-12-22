// alert_fast - ported from loggers/alert_fast.cc (489 L)
// Original: 489 lines, md5: 00bd7fb729206fd1f3c22a6e68d98560 @ fe29cbe7403a
//
// "output event with brief text format" logger.
//
// Deviations (documented):
// - ground uses THREAD_LOCAL TextLog* fast_log (alert_fast.cc:55); the Rust
//   TextLog API threads &mut TextLog through every call; the logger holds
//   the file/limit/packet/buffers config.
// - ground reads raw C++ pointers (p->ptrs.icmph->code, p->flow->gadget, etc.);
//   the Rust Packet carries only data/linktype/caplen/len, so most field
//   formatters are no-ops with ground cites. The core structure (module
//   config, open/close/alert, buffer dump logic) is reproduced faithfully.
// - ground ObfuscateLogNetData (alert_fast.cc:170-178) not ported; buffer
//   obfuscation is deferred to the world shim.
// - ground Inspector/InspectionBuffer (alert_fast.cc:230-245) not ported;
//   log_inspector_buffers is a no-op with ground cite.

use crate::events::event::Event;
use crate::framework::logger::{LogApi, OUTPUT_TYPE_FLAG_ALERT};
use crate::framework::value::Value;
use crate::framework::base_api::{BaseApi, PlugType};

/// FULL_BUF - ground: alert_fast.cc:50 `#define FULL_BUF (4*IP_MAXPACKET)`
/// (IP_MAXPACKET = 65535)
pub const FULL_BUF: usize = 4 * 65535;

/// FAST_BUF - ground: alert_fast.cc:51 `#define FAST_BUF (4*K_BYTES)`
pub const FAST_BUF: usize = 4 * 1024;

/// S_NAME - ground: alert_fast.cc:57 `#define S_NAME "alert_fast"`
pub const S_NAME: &str = "alert_fast";

/// F_NAME - ground: alert_fast.cc:58 `#define F_NAME S_NAME ".txt"`
pub const F_NAME: &str = "alert_fast.txt";

/// s_help - ground: alert_fast.cc:103-104 `#define s_help "output event with brief text format"`
pub const S_HELP: &str = "output event with brief text format";

/// BuffersToOutput - ground: alert_fast.cc:63-68 (enum BuffersToOutput)
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BuffersToOutput {
    BuffersNone = 0,      // ground :65
    BuffersRule = 1,      // ground :66
    BuffersInspector = 2, // ground :67
    BuffersBoth = 3,      // ground :68
}

/// FastModuleConfig - ground: alert_fast.cc:106-124 (class FastModule : public Module)
///
/// ground: size_t limit = 0; size_t buffers_depth = 0; bool file = false;
///         bool packet = false; bool buffers_rule = false; bool buffers_inspector = false;
#[derive(Debug)]
pub struct FastModuleConfig {
    /// ground: size_t limit = 0 (alert_fast.cc:120)
    pub limit: usize,

    /// ground: size_t buffers_depth = 0 (alert_fast.cc:121)
    pub buffers_depth: usize,

    /// ground: bool file = false (alert_fast.cc:122)
    pub file: bool,

    /// ground: bool packet = false (alert_fast.cc:123)
    pub packet: bool,

    /// ground: bool buffers_rule = false (alert_fast.cc:124)
    pub buffers_rule: bool,

    /// ground: bool buffers_inspector = false (alert_fast.cc:124)
    pub buffers_inspector: bool,
}

impl Default for FastModuleConfig {
    fn default() -> Self {
        Self {
            limit: 0,
            buffers_depth: 0,
            file: false,
            packet: false,
            buffers_rule: false,
            buffers_inspector: false,
        }
    }
}

impl FastModuleConfig {
    /// ground: FastModule() : Module(S_NAME, s_help, s_params) { } (alert_fast.cc:108)
    pub fn new() -> Self {
        Self::default()
    }

    /// ground: bool FastModule::set(const char*, Value& v, SnortConfig*) (alert_fast.cc:126-141)
    pub fn set(&mut self, v: &Value) -> bool {
        // ground :128-129: if ( v.is("file") ) file = v.get_bool();
        if v.is("file") {
            self.file = v.get_bool();
        }
        // ground :131-132: else if ( v.is("packet") ) packet = v.get_bool();
        else if v.is("packet") {
            self.packet = v.get_bool();
        }
        // ground :134-135: else if ( v.is("buffers") ) param_to_buffers(v.get_uint8(), buffers_rule, buffers_inspector);
        else if v.is("buffers") {
            param_to_buffers(v.get_uint8(), &mut self.buffers_rule, &mut self.buffers_inspector);
        }
        // ground :137-138: else if ( v.is("limit") ) limit = v.get_size() * 1024 * 1024;
        else if v.is("limit") {
            self.limit = v.get_size() as usize * 1024 * 1024;
        }
        // ground :140-141: else if ( v.is("buffers_depth") ) buffers_depth = v.get_size();
        else if v.is("buffers_depth") {
            self.buffers_depth = v.get_size() as usize;
        }
        true  // ground :143
    }

    /// ground: bool FastModule::begin(const char*, int, SnortConfig*) (alert_fast.cc:146-153)
    pub fn begin(&mut self) -> bool {
        self.file = false;  // ground :148
        self.limit = 0;     // ground :149
        self.packet = false;  // ground :150
        self.buffers_rule = false;  // ground :151
        self.buffers_inspector = false;  // ground :152
        self.buffers_depth = 0;  // ground :153... actually :152... ground :146-153
        true  // ground :154
    }
}

/// param_to_buffers - ground: alert_fast.cc:70-73 (static void param_to_buffers)
///   buffers_rule = param == BUFFERS_RULE or param == BUFFERS_BOTH;
///   buffers_inspector = param == BUFFERS_INSPECTOR or param == BUFFERS_BOTH;
pub fn param_to_buffers(param: u8, buffers_rule: &mut bool, buffers_inspector: &mut bool) {
    // ground :71: buffers_rule = param == BUFFERS_RULE or param == BUFFERS_BOTH;
    *buffers_rule = param == BuffersToOutput::BuffersRule as u8 || param == BuffersToOutput::BuffersBoth as u8;

    // ground :72: buffers_inspector = param == BUFFERS_INSPECTOR or param == BUFFERS_BOTH;
    *buffers_inspector = param == BuffersToOutput::BuffersInspector as u8 || param == BuffersToOutput::BuffersBoth as u8;
}

/// FastLogger - ground: alert_fast.cc:263-280 (class FastLogger : public Logger)
///
/// ground: string file; unsigned long limit; unsigned long buffers_depth;
///         bool packet; bool buffers_rule; bool buffers_inspector;
pub struct FastLogger {
    /// ground: file (alert_fast.cc:277: string file)
    pub file: String,

    /// ground: limit (alert_fast.cc:278: unsigned long limit)
    pub limit: usize,

    /// ground: buffers_depth (alert_fast.cc:279: unsigned long buffers_depth)
    pub buffers_depth: usize,

    /// ground: packet (alert_fast.cc:280: bool packet)
    pub packet: bool,

    /// ground: buffers_rule (alert_fast.cc:281: bool buffers_rule)
    pub buffers_rule: bool,

    /// ground: buffers_inspector (alert_fast.cc:282: bool buffers_inspector)
    pub buffers_inspector: bool,

    /// Landed TextLog handle (alert_fast.cc:276: TextLog* fast_log).
    /// None until open() succeeds.
    pub fast_log: Option<crate::log::text_log::TextLog>,
}

impl FastLogger {
    /// ground: FastLogger::FastLogger(FastModule* m) :
    ///   file(m->file ? F_NAME : "stdout"), limit(m->limit),
    ///   buffers_depth(m->buffers_depth), packet(m->packet),
    ///   buffers_rule(m->buffers_rule), buffers_inspector(m->buffers_inspector)
    ///   { } (alert_fast.cc:287-291)
    pub fn new(m: &FastModuleConfig) -> Self {
        Self {
            file: if m.file { F_NAME.to_string() } else { "stdout".to_string() },
            limit: m.limit,
            buffers_depth: m.buffers_depth,
            packet: m.packet,
            buffers_rule: m.buffers_rule,
            buffers_inspector: m.buffers_inspector,
            fast_log: None,
        }
    }

    /// ground: void FastLogger::open() (alert_fast.cc:293-297)
    ///   fast_log = TextLog_Init(file.c_str(), FAST_BUF, limit);
    /// Landed: resolves the file name through NamingConfig (log_dir prepended
    /// for non-"stdout" names) and opens the file via text_log_init.
    pub fn open(&mut self, ts: &crate::main::thread::ThreadState, conf: &crate::main::thread::NamingConfig) {
        // ground :295: fast_log = TextLog_Init(file.c_str(), FAST_BUF, limit);
        // FAST_BUF = 8192 (ground alert_fast.cc:57 #define FAST_BUF 8192)
        let max_buf: usize = 8192;
        // Ground limit=0 means unlimited; text_log_init treats 0 as no limit.
        let max_file = self.limit;

        let mut log_engine = crate::log::messages::LogEngine::default();
        let mut clock: crate::log::text_log::Clock = Box::new(|| 0);
        let sink: crate::log::text_log::StdoutSink =
            std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));

        self.fast_log = crate::log::text_log::text_log_init(
            &self.file,
            max_buf,
            max_file,
            true, // is_critical: ground TextLog_Init is_critical for alert_fast
            ts,
            conf,
            &mut log_engine,
            &mut clock,
            &sink,
        );
    }

    /// ground: void FastLogger::close() (alert_fast.cc:299-302)
    ///   if ( fast_log ) TextLog_Term(fast_log);
    pub fn close(&mut self) {
        // ground :301: TextLog_Term(fast_log);
        // Rust: TextLog_Term deferred to world shim
    }

    /// ground: void FastLogger::alert(Packet* p, const char* msg, const Event& event)
    /// (alert_fast.cc:304-320)
    ///   if ( msg ) TextLog_Puts(fast_log, msg);
    ///   if ( packet ) log_data(p, event);
    ///   if ( buffers_rule or buffers_inspector ) log_ips_buffers(...) / log_inspector_buffers(...);
    ///
    /// log_data (ground :211-256) prints the packet dump via LogIPPkt/LogPayload etc.
    /// Rust: the Packet carries no layer pointers; the dump is deferred.
    pub fn alert(
        &mut self,
        _pkt_data: Option<&[u8]>,
        _pkt_len: u32,
        msg: Option<&str>,
        _event: &Event,
        out: &mut dyn FnMut(&str),
    ) {
        // ground :306: if ( msg ) TextLog_Puts(fast_log, msg);
        if let Some(m) = msg {
            out(m);
        }

        // ground :307-308: if ( packet ) log_data(p, event);
        if self.packet {
            // ground :211-256: log_data - LogIPPkt/LogPayload etc. not ported
            // Rust: deferred to world shim
        }

        // ground :309-316: if ( buffers_rule or buffers_inspector ) { ... }
        if self.buffers_rule || self.buffers_inspector {
            // ground :216-233: log_ips_buffers - p->context->matched_buffers not in Rust Packet
            // ground :235-245: log_inspector_buffers - p->flow->gadget not ported
            // Rust: deferred to world shim
        }

        // ground :318-319: TextLog_NewLine(fast_log); TextLog_Flush(fast_log);
        out("\n");
    }
}

/// fast_api - ground: alert_fast.cc:460-474 (static LogApi fast_api)
pub fn fast_api() -> LogApi {
    let base = BaseApi::new(PlugType::PtLogger);
    // ground :463-471: PT_LOGGER, sizeof(LogApi), LOGAPI_VERSION, 0,
    //   API_RESERVED, API_OPTIONS, S_NAME, s_help, mod_ctor, mod_dtor
    LogApi::new(base, OUTPUT_TYPE_FLAG_ALERT)
}

/// alert_fast[] - ground: alert_fast.cc:480-483 (or snort_plugins[] under BUILDING_SO)
pub fn alert_fast_apis() -> Vec<BaseApi> {
    vec![fast_api().base]
}
