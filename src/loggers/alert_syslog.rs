// alert_syslog - ported from loggers/alert_syslog.cc (349 L)
// Original: 349 lines, md5: a7cc5410965baa4574811f4e6330bbb9 @ fe29cbe7403a
//
// "output event to syslog" logger.
//
// Deviations (documented):
// - ground uses the C syslog(3) API; Rust writes through an injected sink
//   (impl Write) so the harness can capture output. The facility/level
//   mapping is reproduced exactly.
// - ground IP obfuscation (ObfuscateIpToText), sfip_ntop, InetBuf are NOT
//   ported yet. The alert() leg cites the ground lines and no-ops those.
// - ground PigPen::open_syslog()/close_syslog() are NOT ported. The
//   constructor leg cites the ground lines and no-ops.
// - ground packet/IP fields are not in the Rust Packet; alert() logs the
//   event portion only (gid/sid/rev/msg/class/priority).

use std::io::Write;

use crate::events::event::Event;
use crate::framework::logger::{Logger, LogApi, OUTPUT_TYPE_FLAG_ALERT, LOGAPI_VERSION};
use crate::framework::value::Value;
use crate::framework::base_api::{BaseApi, PlugType};

/// s_name - ground: alert_syslog.cc:46 `#define s_name "alert_syslog"`
pub const S_NAME: &str = "alert_syslog";

/// s_help - ground: alert_syslog.cc:126-127 `#define s_help "output event to syslog"`
pub const S_HELP: &str = "output event to syslog";

/// syslog_facilities - ground: alert_syslog.cc:49-52
pub const SYSLOG_FACILITIES: &str = "auth | authpriv | daemon | user | local0 | local1 | local2 | local3 | local4 | local5 | local6 | local7";

/// syslog_levels - ground: alert_syslog.cc:75-76
pub const SYSLOG_LEVELS: &str = "emerg | alert | crit | err | warning | notice | info | debug";

/// syslog_options - ground: alert_syslog.cc:86-92
pub const SYSLOG_OPTIONS: &str = "cons | ndelay | perror | pid";

// LOG_* constants - ground uses <syslog.h>; values are platform-specific.
// Linux/glibc values (ground builds on Linux):
pub const LOG_AUTH: u8 = 4;
pub const LOG_AUTHPRIV: u8 = 10;  // ground :43-45: falls back to LOG_AUTH if undefined
pub const LOG_DAEMON: u8 = 3;
pub const LOG_USER: u8 = 1;
pub const LOG_LOCAL0: u8 = 16;
pub const LOG_LOCAL1: u8 = 17;
pub const LOG_LOCAL2: u8 = 18;
pub const LOG_LOCAL3: u8 = 19;
pub const LOG_LOCAL4: u8 = 20;
pub const LOG_LOCAL5: u8 = 21;
pub const LOG_LOCAL6: u8 = 22;
pub const LOG_LOCAL7: u8 = 23;

pub const LOG_EMERG: u8 = 0;
pub const LOG_ALERT: u8 = 1;
pub const LOG_CRIT: u8 = 2;
pub const LOG_ERR: u8 = 3;
pub const LOG_WARNING: u8 = 4;
pub const LOG_NOTICE: u8 = 5;
pub const LOG_INFO: u8 = 6;
pub const LOG_DEBUG: u8 = 7;

// syslog option bits (Linux/glibc)
pub const LOG_CONS: u32 = 1 << 1;   // 2
pub const LOG_NDELAY: u32 = 1 << 3; // 8
pub const LOG_PID: u32 = 1 << 0;    // 1
pub const LOG_PERROR: u32 = 1 << 4; // 16 (guarded by #ifdef in ground)

/// get_facility - ground: alert_syslog.cc:54-69 (static int get_facility(unsigned fac))
pub fn get_facility(fac: u8) -> u8 {
    match fac {
        0 => LOG_AUTH,      // ground :56: case 0: return LOG_AUTH;
        1 => LOG_AUTHPRIV,  // ground :57: case 1: return LOG_AUTHPRIV;
        2 => LOG_DAEMON,    // ground :58: case 2: return LOG_DAEMON;
        3 => LOG_USER,      // ground :59: case 3: return LOG_USER;
        4 => LOG_LOCAL0,    // ground :60: case 4: return LOG_LOCAL0;
        5 => LOG_LOCAL1,    // ground :61: case 5: return LOG_LOCAL1;
        6 => LOG_LOCAL2,    // ground :62: case 6: return LOG_LOCAL2;
        7 => LOG_LOCAL3,    // ground :63: case 7: return LOG_LOCAL3;
        8 => LOG_LOCAL4,    // ground :64: case 8: return LOG_LOCAL4;
        9 => LOG_LOCAL5,    // ground :65: case 9: return LOG_LOCAL5;
        10 => LOG_LOCAL6,   // ground :66: case 10: return LOG_LOCAL6;
        11 => LOG_LOCAL7,   // ground :67: case 11: return LOG_LOCAL7;
        _ => 0,             // ground :68: return 0;
    }
}

/// get_level - ground: alert_syslog.cc:78-90 (static int get_level(unsigned lvl))
pub fn get_level(lvl: u8) -> u8 {
    match lvl {
        0 => LOG_EMERG,   // ground :80: case 0: return LOG_EMERG;
        1 => LOG_ALERT,   // ground :81: case 1: return LOG_ALERT;
        2 => LOG_CRIT,    // ground :82: case 2: return LOG_CRIT;
        3 => LOG_ERR,     // ground :83: case 3: return LOG_ERR;
        4 => LOG_WARNING, // ground :84: case 4: return LOG_WARNING;
        5 => LOG_NOTICE,  // ground :85: case 5: return LOG_NOTICE;
        6 => LOG_INFO,    // ground :86: case 6: return LOG_INFO;
        7 => LOG_DEBUG,   // ground :87: case 7: return LOG_DEBUG;
        _ => 0,           // ground :88: return 0;
    }
}

/// get_options - ground: alert_syslog.cc:93-109 (static int get_options(const char* s))
pub fn get_options(s: &str) -> u32 {
    let mut opts = 0u32;

    // ground :96-97: if ( strstr(s, "cons") ) opts |= LOG_CONS;
    if s.contains("cons") {
        opts |= LOG_CONS;
    }

    // ground :99-100: if ( strstr(s, "ndelay") ) opts |= LOG_NDELAY;
    if s.contains("ndelay") {
        opts |= LOG_NDELAY;
    }

    // ground :102-105: #ifdef LOG_PERROR if ( strstr(s, "perror") ) opts |= LOG_PERROR;
    // Linux/glibc always defines LOG_PERROR, so the guard is satisfied.
    if s.contains("perror") {
        opts |= LOG_PERROR;
    }

    // ground :107-108: if ( strstr(s, "pid") ) opts |= LOG_PID;
    if s.contains("pid") {
        opts |= LOG_PID;
    }

    opts  // ground :109... note: strstr on "cons" also matches inside other tokens; reproduced as-is
}

/// SyslogModule - ground: alert_syslog.cc:129-141 (class SyslogModule : public Module)
///
/// ground: int facility = 0; int level = 0; int options = 0;
#[derive(Debug, Default)]
pub struct SyslogModuleConfig {
    /// ground: int facility = 0 (alert_syslog.cc:138)
    pub facility: u8,

    /// ground: int level = 0 (alert_syslog.cc:139)
    pub level: u8,

    /// ground: int options = 0 (alert_syslog.cc:140)
    pub options: u32,
}

impl SyslogModuleConfig {
    /// ground: SyslogModule() : Module(s_name, s_help, s_params) { } (alert_syslog.cc:131)
    pub fn new() -> Self {
        Self::default()
    }

    /// ground: bool SyslogModule::set(const char*, Value& v, SnortConfig*) (alert_syslog.cc:143-155)
    pub fn set(&mut self, v: &Value) -> bool {
        if v.is("facility") {
            // ground :145-146: facility = get_facility(v.get_uint8());
            self.facility = get_facility(v.get_uint8());
        } else if v.is("level") {
            // ground :148-149: level = get_level(v.get_uint8());
            self.level = get_level(v.get_uint8());
        } else if v.is("options") {
            // ground :151-152: options = get_options(v.get_string());
            let s = std::str::from_utf8(v.get_string()).unwrap_or("");
            self.options = get_options(s);
        }
        true  // ground :154
    }

    /// ground: bool SyslogModule::begin(const char*, int, SnortConfig*) (alert_syslog.cc:157-163)
    pub fn begin(&mut self) -> bool {
        self.facility = LOG_AUTH;  // ground :159: facility = LOG_AUTH;
        self.level = LOG_INFO;     // ground :160: level = LOG_INFO;
        self.options = 0;          // ground :161: options = 0;
        true                       // ground :162
    }

    /// ground: bool SyslogModule::end(const char*, int, SnortConfig* sc) (alert_syslog.cc:165-170)
    ///
    /// ground: if ( sc->daemon_mode() ) options |= LOG_PID;
    pub fn end(&mut self, daemon_mode: bool) -> bool {
        if daemon_mode {
            self.options |= LOG_PID;  // ground :167
        }
        true  // ground :169
    }
}

/// SyslogLogger - ground: alert_syslog.cc:232-241 (class SyslogLogger : public Logger)
///
/// ground: int priority;
pub struct SyslogLogger {
    /// ground: int priority (alert_syslog.cc:239)
    pub priority: u8,
}

impl SyslogLogger {
    /// ground: SyslogLogger::SyslogLogger(const SyslogModule* m)
    /// { priority = m->facility | m->level; PigPen::open_syslog(); }
    /// (alert_syslog.cc:243-247)
    ///
    /// Rust: PigPen::open_syslog() is NOT ported (framework/pig_pen.rs is a stub).
    pub fn new(m: &SyslogModuleConfig) -> Self {
        // ground :245: priority = m->facility | m->level;
        // ground :246: PigPen::open_syslog();  // NOT PORTED
        Self {
            priority: m.facility | m.level,
        }
    }

    /// ground: SyslogLogger::~SyslogLogger() { PigPen::close_syslog(); } (alert_syslog.cc:249-252)
    /// Rust: PigPen::close_syslog() NOT ported; Drop would no-op.

    /// ground: void SyslogLogger::alert(Packet* p, const char* msg, const Event& event)
    /// (alert_syslog.cc:254-257) - delegates to AlertSyslog (ground :176-230).
    ///
    /// AlertSyslog builds event_string:
    ///   "[gid:sid:rev]" + " msg"|" ALERT" + " [Classification: cls]"? + " [Priority: N]"?
    /// then (if packet has valid IP) appends "<iface>", "{proto}", " src[:sp] -> dst[:dp]".
    /// The IP/proto/interface portion is NOT ported (no Rust Packet ptrs).
    pub fn alert(&mut self, msg: Option<&str>, event: &Event, out: &mut impl Write) {
        // ground :179-182:
        //   char event_string[STD_BUF]; event_string[0] = '\0';
        //   uint32_t gid, sid, rev; event.get_sig_ids(gid, sid, rev);
        //   SnortSnprintfAppend(event_string, ..., "[%u:%u:%u]", gid, sid, rev);
        let (gid, sid, rev) = event.get_sig_ids();
        let mut event_string = format!("[{gid}:{sid}:{rev}]");

        // ground :184-187:
        //   if (msg != nullptr)
        //       SnortSnprintfAppend(event_string, ..., " %s", msg);
        //   else
        //       SnortSnprintfAppend(event_string, ..., " ALERT");
        match msg {
            Some(m) => event_string.push_str(&format!(" {m}")),
            None => event_string.push_str(" ALERT"),
        }

        // ground :189-190:
        //   if (auto cls = event.get_class_type())
        //       SnortSnprintfAppend(event_string, ..., " [Classification: %s]", cls);
        if let Some(cls) = event.get_class_type() {
            event_string.push_str(&format!(" [Classification: {cls}]"));
        }

        // ground :192-193:
        //   if (event.get_priority() != 0)
        //       SnortSnprintfAppend(event_string, ..., " [Priority: %u]", event.get_priority());
        if event.get_priority() != 0 {
            event_string.push_str(&format!(" [Priority: {}]", event.get_priority()));
        }

        // ground :195-199:
        //   if (!p or !p->ptrs.ip_api.is_valid())
        //   { syslog(priority, "%s", event_string); return; }
        // Rust: no packet ptrs -> log the event portion only.

        // ground :201-229: iface/proto/IP append logic - NOT PORTED
        //   SFDAQ::get_input_spec, PigPen::get_protocol_name, ObfuscateIpToText,
        //   sfip_ntop, InetBuf

        // ground :229: syslog(priority, "%s", event_string);
        let _ = writeln!(out, "{event_string}");
    }
}

/// syslog_api - ground: alert_syslog.cc:273-287 (static LogApi syslog_api)
pub fn syslog_api() -> LogApi {
    let base = BaseApi::new(PlugType::PtLogger);
    // ground :276-284: PT_LOGGER, sizeof(LogApi), LOGAPI_VERSION, 0,
    //   API_RESERVED, API_OPTIONS, s_name, s_help, mod_ctor, mod_dtor
    LogApi::new(base, OUTPUT_TYPE_FLAG_ALERT)
}

/// alert_syslog[] - ground: alert_syslog.cc:293-296 (or snort_plugins[] under BUILDING_SO)
pub fn alert_syslog_apis() -> Vec<BaseApi> {
    vec![syslog_api().base]
}
