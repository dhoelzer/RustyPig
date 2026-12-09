// unified2 - ported from loggers/unified2.cc (1141 L)
// Original: 1141 lines, md5: a2db1d7fbec6542308bff544c1bbe450 @ fe29cbe7403a
//
// "output event in unified2 binary format" logger.
//
// Deviations (documented):
// - ground uses THREAD_LOCAL U2 u2 (unified2.cc:80) with raw FILE* stream
//   (unified2.cc:75); the Rust port models the struct but the file IO is
//   deferred to the world shim.
// - ground Unified2Write (unified2.cc:102-115) writes binary records via
//   fwrite; the Rust port records intent but does not write.
// - ground reads raw C++ pointers (p->flow->gadget, p->ptrs.icmph->code, etc.);
//   the Rust Packet carries only data/linktype/caplen/len, so most record
//   fields are defaults with ground cites.
// - ground Obfuscator (unified2.cc:156-168) not ported; obfuscation is
//   deferred to the world shim.
// - ground AppID API (unified2.cc:170-185) not ported; app_id dispatch is
//   deferred.
// - ground Stream (unified2.cc:187-200) not ported; stream event logging is
//   deferred.

use crate::events::event::Event;
use crate::framework::logger::{Logger, LogApi, OUTPUT_TYPE_FLAG_ALERT, LOGAPI_VERSION};
use crate::framework::value::Value;
use crate::framework::base_api::{BaseApi, PlugType};

/// S_NAME - ground: unified2.cc:58 `#define S_NAME "unified2"`
pub const S_NAME: &str = "unified2";

/// F_NAME - ground: unified2.cc:59 `#define F_NAME S_NAME ".log"`
pub const F_NAME: &str = "unified2.log";

/// s_help - ground: unified2.cc:1090-1091 `#define s_help "output event in unified2 binary format"`
pub const S_HELP: &str = "output event in unified2 binary format";

/// Unified2Config - ground: unified2.cc:62-66 (struct Unified2Config)
#[derive(Debug)]
pub struct Unified2Config {
    /// ground: size_t limit (unified2.cc:64)
    pub limit: usize,

    /// ground: int nostamp (unified2.cc:65)
    pub nostamp: bool,

    /// ground: bool legacy_events (unified2.cc:66)
    pub legacy_events: bool,
}

impl Default for Unified2Config {
    fn default() -> Self {
        Self {
            limit: 0,
            nostamp: false,
            legacy_events: false,
        }
    }
}

impl Unified2Config {
    /// ground: Unified2Module() : Module(S_NAME, s_help, s_params) { } (unified2.cc:1093)
    pub fn new() -> Self {
        Self::default()
    }

    /// ground: bool Unified2Module::set(const char*, Value& v, SnortConfig*) (unified2.cc:1105-1129)
    pub fn set(&mut self, v: &mut Value) -> bool {
        // ground :1107-1108: if ( v.is("legacy") ) legacy_events = v.get_bool();
        if v.is("legacy") {
            self.legacy_events = v.get_bool();
        }
        // ground :1110-1111: else if ( v.is("limit") ) limit = v.get_size() * 1024 * 1024;
        else if v.is("limit") {
            self.limit = v.get_size() as usize * 1024 * 1024;
        }
        // ground :1113-1114: else if ( v.is("nostamp") ) nostamp = v.get_bool();
        else if v.is("nostamp") {
            self.nostamp = v.get_bool();
        }
        true  // ground :1128
    }

    /// ground: bool Unified2Module::begin(const char*, int, SnortConfig*) (unified2.cc:1131-1138)
    pub fn begin(&mut self) -> bool {
        self.legacy_events = false;  // ground :1133
        self.limit = 0;  // ground :1134
        self.nostamp = false;  // ground :1135
        true  // ground :1136
    }
}

/// U2 - ground: unified2.cc:68-76 (struct U2)
#[derive(Debug)]
pub struct U2 {
    /// ground: FILE* stream (unified2.cc:70)
    /// Rust: deferred to world shim; records intent.
    pub stream_open: bool,

    /// ground: unsigned int current (unified2.cc:71)
    pub current: u32,

    /// ground: int base_proto (unified2.cc:72)
    pub base_proto: i32,

    /// ground: time_t timestamp (unified2.cc:73)
    pub timestamp: i64,

    /// ground: char filepath[STD_BUF] (unified2.cc:74)
    pub filepath: String,
}

impl Default for U2 {
    fn default() -> Self {
        Self {
            stream_open: false,
            current: 0,
            base_proto: 0,
            timestamp: 0,
            filepath: F_NAME.to_string(),
        }
    }
}

/// Unified2Logger - ground: unified2.cc:1140-1155 (class Unified2Logger : public Logger)
///
/// ground: Unified2Config config;
pub struct Unified2Logger {
    /// ground: config (unified2.cc:1153: Unified2Config config)
    pub config: Unified2Config,

    /// ground: U2 u2 (unified2.cc:80: static THREAD_LOCAL U2 u2;)
    /// Rust: the THREAD_LOCAL becomes an owned field.
    pub u2: U2,
}

impl Unified2Logger {
    /// ground: Unified2Logger(Unified2Module* m) : config(*static_cast<Unified2Config*>(m)) { }
    /// (unified2.cc:1157-1159)
    pub fn new(m: &Unified2Config) -> Self {
        Self {
            config: Unified2Config {
                limit: m.limit,
                nostamp: m.nostamp,
                legacy_events: m.legacy_events,
            },
            u2: U2::default(),
        }
    }

    /// ground: void Unified2Logger::open() (unified2.cc:1161-1164)
    ///   Unified2InitFile(&config);
    /// Rust: file IO deferred; records intent.
    pub fn open(&mut self) {
        // ground :1163: Unified2InitFile(&config);
        // Rust: deferred to world shim
    }

    /// ground: void Unified2Logger::close() (unified2.cc:1166-1169)
    ///   fclose(u2.stream);
    /// Rust: file IO deferred; records intent.
    pub fn close(&mut self) {
        // ground :1168: fclose(u2.stream);
        // Rust: deferred to world shim
    }

    /// ground: void Unified2Logger::alert(Packet* p, const char* msg, const Event& event)
    /// (unified2.cc:1171-1175)
    ///   Unified2Write(p, msg, event);
    /// Rust: the binary record writer is deferred; the structure is recorded.
    pub fn alert(
        &mut self,
        pkt_data: Option<&[u8]>,
        pkt_len: u32,
        msg: Option<&str>,
        event: &Event,
        out: &mut dyn FnMut(&str),
    ) {
        // ground :1173: Unified2Write(p, msg, event);
        // Rust: the binary record writer is deferred to the world shim

        // The ground writer (unified2.cc:102-115) calls:
        //   Unified2Event event_record = { ... };
        //   fwrite(&event_record, 1, sizeof(event_record), u2.stream);
        //   if ( packet ) Unified2WritePacket(p);
        //   if ( config.legacy_events ) Unified2WriteLegacy(p, msg, event);
        // Rust: all deferred.

        // Record intent
        out("[unified2 binary record - deferred to world shim]\n");
    }

    /// ground: void Unified2Logger::reset(const char*, SnortConfig*) (unified2.cc:1177-1180)
    ///   Unified2RotateFile(&config);
    /// Rust: file IO deferred; records intent.
    pub fn reset(&mut self) {
        // ground :1179: Unified2RotateFile(&config);
        // Rust: deferred to world shim
    }
}

/// unified2_api - ground: unified2.cc:1182-1196 (static LogApi unified2_api)
pub fn unified2_api() -> LogApi {
    let base = BaseApi::new(PlugType::PtLogger);
    // ground :1185-1193: PT_LOGGER, sizeof(LogApi), LOGAPI_VERSION, 0,
    //   API_RESERVED, API_OPTIONS, S_NAME, s_help, mod_ctor, mod_dtor
    LogApi::new(base, OUTPUT_TYPE_FLAG_ALERT)
}

/// unified2[] - ground: unified2.cc:1199-1202 (or snort_plugins[] under BUILDING_SO)
pub fn unified2_apis() -> Vec<BaseApi> {
    vec![unified2_api().base]
}
