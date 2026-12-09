// alert_luajit - ported from loggers/alert_luajit.cc (230 L)
// Original: 230 lines, md5: bac9521f437a1898370721bfaf47d996 @ fe29cbe7403a
//
// "output event from custom Lua script" logger.
//
// Deviations (documented):
// - ground uses THREAD_LOCAL SnortEvent/SnortPacket C-API shims
//   (alert_luajit.cc:43-46) exposed via SO_PUBLIC get_event()/get_packet()
//   (alert_luajit.cc:48-88); the Rust port models the shim structs but the
//   C-API export is deferred to the world shim.
// - ground reads raw C++ pointers (packet->context->packet_number,
//   packet->ptrs.sp/dp); the Rust Packet carries only data/linktype/caplen/len,
//   so most shim fields are defaults with ground cites.
// - ground LuaLogModule uses PluginManager::load_plugins (alert_luajit.cc:140)
//   and ScriptManager::get_logger (alert_luajit.cc:128); both are stubs in Rust.
// - ground Profiler::get_active() (alert_luajit.cc:133) not ported; profiler
//   dispatch is deferred.

use crate::events::event::Event;
use crate::framework::logger::{Logger, LogApi, OUTPUT_TYPE_FLAG_ALERT, LOGAPI_VERSION};
use crate::framework::value::Value;
use crate::framework::base_api::{BaseApi, PlugType};

/// S_NAME - ground: alert_luajit.cc:96-97 (LuaLogModule constructor)
pub const S_NAME: &str = "alert_luajit";

/// s_help - ground: alert_luajit.cc:104-105 `#define s_help "output event from custom Lua script"`
pub const S_HELP: &str = "output event from custom Lua script";

/// SnortEvent - ground: alert_luajit.cc:43 (static THREAD_LOCAL SnortEvent lua_event;)
/// The C-API shim struct exposed to Lua scripts.
#[derive(Debug, Default)]
pub struct SnortEvent {
    /// ground: get_event() :52-53 - event->get_sig_ids(lua_event.gid, lua_event.sid, lua_event.rev);
    pub gid: u16,
    pub sid: u16,
    pub rev: u32,

    /// ground: get_event() :55 - lua_event.event_id = event->get_event_id();
    pub event_id: u32,

    /// ground: get_event() :56 - lua_event.event_ref = event->get_event_reference();
    pub event_ref: u32,

    /// ground: get_event() :58-59 - lua_event.msg = event->get_msg(); if ( !lua_event.msg ) lua_event.msg = "";
    pub msg: String,
}

/// SnortPacket - ground: alert_luajit.cc:46 (static THREAD_LOCAL SnortPacket lua_packet;)
/// The C-API shim struct exposed to Lua scripts.
#[derive(Debug, Default)]
pub struct SnortPacket {
    /// ground: get_packet() :72-80 - switch ( packet->type() ) { case PktType::IP: lua_packet.type = "IP"; ... }
    pub type_: String,

    /// ground: get_packet() :82 - lua_packet.num = packet->context->packet_number;
    pub num: u32,

    /// ground: get_packet() :83 - lua_packet.sp = packet->ptrs.sp;
    pub sp: u16,

    /// ground: get_packet() :84 - lua_packet.dp = packet->ptrs.dp;
    pub dp: u16,
}

/// LuaLogModuleConfig - ground: alert_luajit.cc:107-123 (class LuaLogModule : public Module)
///
/// ground: string args;
#[derive(Debug)]
pub struct LuaLogModuleConfig {
    /// ground: args (alert_luajit.cc:121: string args)
    pub args: String,
}

impl Default for LuaLogModuleConfig {
    fn default() -> Self {
        Self {
            args: String::new(),
        }
    }
}

impl LuaLogModuleConfig {
    /// ground: LuaLogModule(const char* name) : Module(name, s_help, s_params) { } (alert_luajit.cc:109-110)
    pub fn new() -> Self {
        Self::default()
    }

    /// ground: bool begin(const char*, int, SnortConfig*) override (alert_luajit.cc:112-115)
    ///   args.clear(); return true;
    pub fn begin(&mut self) -> bool {
        self.args.clear();  // ground :114
        true  // ground :115
    }

    /// ground: bool set(const char*, Value& v, SnortConfig*) override (alert_luajit.cc:117-120)
    ///   args = v.get_string(); return true;
    pub fn set(&mut self, v: &mut Value) -> bool {
        self.args = String::from_utf8_lossy(v.get_string()).to_string();  // ground :119
        true  // ground :120
    }

    /// ground: Usage get_usage() const override (alert_luajit.cc:124-126)
    ///   return GLOBAL;
    /// Rust: usage is a static property; recorded here.
    pub fn get_usage(&self) -> &'static str {
        "GLOBAL"  // ground :125
    }
}

/// LuaLogLogger - ground: alert_luajit.cc:200-213 (class LuaLogLogger : public Logger)
///
/// ground: string file; unsigned long limit;
pub struct LuaLogLogger {
    /// ground: file (alert_luajit.cc:210: string file)
    pub file: String,

    /// ground: limit (alert_luajit.cc:211: unsigned long limit)
    pub limit: usize,

    /// ground: args (alert_luajit.cc:212: string args)
    pub args: String,
}

impl LuaLogLogger {
    /// ground: LuaLogLogger::LuaLogLogger(LuaLogModule* m) :
    ///   file(m->file ? F_NAME : "stdout"), limit(m->limit), args(m->args) { }
    /// (alert_luajit.cc:215-217)
    pub fn new(m: &LuaLogModuleConfig) -> Self {
        Self {
            file: "stdout".to_string(),  // ground :216: m->file ? F_NAME : "stdout" - but F_NAME not defined in ground
            limit: 0,  // ground :217: m->limit - but not in LuaLogModuleConfig
            args: m.args.clone(),  // ground :218: args(std::move(m->args))
        }
    }

    /// ground: void LuaLogLogger::open() (alert_luajit.cc:220-223)
    ///   PluginManager::load_plugins(args.c_str());
    ///   ScriptManager::get_logger(file.c_str());
    /// Rust: both are stubs; records intent.
    pub fn open(&mut self) {
        // ground :221: PluginManager::load_plugins(args.c_str());
        // ground :222: ScriptManager::get_logger(file.c_str());
        // Rust: deferred to world shim
    }

    /// ground: void LuaLogLogger::close() (alert_luajit.cc:225-228)
    ///   ScriptManager::close_logger();
    /// Rust: stub; records intent.
    pub fn close(&mut self) {
        // ground :227: ScriptManager::close_logger();
        // Rust: deferred to world shim
    }

    /// ground: void LuaLogLogger::alert(Packet* p, const char* msg, const Event& event)
    /// (alert_luajit.cc:230-233)
    ///   event = &event; packet = p;
    ///   Profiler::get_active()->script_log(...);
    /// Rust: Profiler not ported; the shim structs are populated but the
    /// dispatch is deferred.
    pub fn alert(
        &mut self,
        pkt_data: Option<&[u8]>,
        pkt_len: u32,
        msg: Option<&str>,
        event: &Event,
        out: &mut dyn FnMut(&str),
    ) {
        // ground :231: event = &event; packet = p;
        // Rust: the THREAD_LOCAL shims are populated below

        // Populate SnortEvent shim (ground :48-63: get_event())
        let mut lua_event = SnortEvent::default();
        let (gid, sid, rev) = event.get_sig_ids();
        lua_event.gid = gid as u16;
        lua_event.sid = sid as u16;
        lua_event.rev = rev;
        lua_event.event_id = event.get_event_id();
        lua_event.event_ref = event.get_event_reference();
        lua_event.msg = msg.unwrap_or("").to_string();

        // Populate SnortPacket shim (ground :65-88: get_packet())
        let mut lua_packet = SnortPacket::default();
        // ground :72-80: switch ( packet->type() ) { case PktType::IP: lua_packet.type = "IP"; ... }
        // Rust: Packet has no type() method; default to "OTHER"
        lua_packet.type_ = "OTHER".to_string();
        // ground :82: lua_packet.num = packet->context->packet_number;
        lua_packet.num = 0;  // Packet has no context->packet_number
        // ground :83: lua_packet.sp = packet->ptrs.sp;
        lua_packet.sp = 0;  // Packet has no ptrs.sp
        // ground :84: lua_packet.dp = packet->ptrs.dp;
        lua_packet.dp = 0;  // Packet has no ptrs.dp

        // ground :232: Profiler::get_active()->script_log(...);
        // Rust: Profiler not ported; deferred to world shim

        // ground :233: (no explicit output - the Lua script does the logging)
    }
}

/// lua_log_api - ground: alert_luajit.cc:215-229 (static LogApi lua_log_api)
pub fn lua_log_api() -> LogApi {
    let base = BaseApi::new(PlugType::PtLogger);
    // ground :218-226: PT_LOGGER, sizeof(LogApi), LOGAPI_VERSION, 0,
    //   API_RESERVED, API_OPTIONS, S_NAME, s_help, mod_ctor, mod_dtor
    LogApi::new(base, OUTPUT_TYPE_FLAG_ALERT)
}

/// alert_luajit[] - ground: alert_luajit.cc:235-238 (or snort_plugins[] under BUILDING_SO)
pub fn alert_luajit_apis() -> Vec<BaseApi> {
    vec![lua_log_api().base]
}
