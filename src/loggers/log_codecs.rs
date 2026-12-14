// log_codecs - ported from loggers/log_codecs.cc (199 L)
// Original: 199 lines, md5: 66149c3c2d341cd9f98443757b996d72 @ fe29cbe7403a
//
// "log protocols in packet by layer" logger.
//
// Deviations (documented):
// - ground PacketManager::log_protocols(TextLog*, Packet*) and
//   LogNetData(TextLog*, data, len, Packet*) are NOT yet ported
//   (log/log_text.rs is a stub; packet_manager.rs has no log_protocols).
//   The log() leg cites the ground lines and no-ops those two calls.
// - ground Packet fields used here: context->packet_number, dsize, data,
//   context->conf->output_app_data(). The Rust Packet (protocols/packet.rs)
//   carries only data/linktype/caplen/len; packet_number is taken from a
//   caller-supplied counter and output_app_data() is not consulted yet.
// - THREAD_LOCAL TextLog* test_file -> the CodecLogger owns its TextLog
//   (Rust ownership replaces the C thread-local singleton).

use crate::events::event::Event;
use crate::framework::logger::{LogApi, OUTPUT_TYPE_FLAG_LOG};
use crate::framework::value::Value;
use crate::framework::base_api::{BaseApi, PlugType};
use crate::log::text_log::TextLog;

/// S_NAME - ground: log_codecs.cc:35 `#define S_NAME "log_codecs"`
pub const S_NAME: &str = "log_codecs";

/// F_NAME - ground: log_codecs.cc:36 `#define F_NAME S_NAME ".txt"`
pub const F_NAME: &str = "log_codecs.txt";

/// LOG_CODECS_HELP - ground: log_codecs.cc:37
pub const LOG_CODECS_HELP: &str = "log protocols in packet by layer";

/// ALERT_FLAG_MSG - ground: log_codecs.cc:43 `static const unsigned ALERT_FLAG_MSG = 0x01;`
pub const ALERT_FLAG_MSG: u8 = 0x01;

// ex_params - ground: log_codecs.cc:45-52
// { "file", PT_BOOL, nullptr, "false", "output to log_codecs.txt instead of stdout" },
// { "msg", PT_BOOL, nullptr, "false", "include alert msg" },
// { nullptr, PT_MAX, ... }
// Rust: the Parameter list lives in the caller-supplied Module; the two
// bool parameters are reproduced here as constants for the harness.
pub const EX_PARAMS_FILE: &str = "file";
pub const EX_PARAMS_MSG: &str = "msg";

/// LogCodecModule - ground: log_codecs.cc:57-68 (class LogCodecModule : public Module)
///
/// ground: bool print_to_file = false; uint8_t flags = 0;
#[derive(Debug, Default)]
pub struct LogCodecModuleConfig {
    /// ground: bool print_to_file = false (log_codecs.cc:67)
    pub print_to_file: bool,

    /// ground: uint8_t flags = 0 (log_codecs.cc:68)
    pub flags: u8,
}

impl LogCodecModuleConfig {
    /// ground: LogCodecModule() : Module(S_NAME, LOG_CODECS_HELP, ex_params) { }
    /// (log_codecs.cc:60)
    pub fn new() -> Self {
        Self::default()
    }

    /// ground: bool LogCodecModule::set(const char*, Value& v, SnortConfig*)
    /// (log_codecs.cc:72-84)
    pub fn set(&mut self, v: &Value) -> bool {
        if v.is(EX_PARAMS_FILE) {
            if v.get_bool() {
                self.print_to_file = true;  // ground :76-77
            }
        } else if v.is(EX_PARAMS_MSG) {
            if v.get_bool() {
                self.flags |= ALERT_FLAG_MSG;  // ground :80-81
            }
        }
        true  // ground :83
    }

    /// ground: bool LogCodecModule::begin(const char*, int, SnortConfig*)
    /// (log_codecs.cc:86-91)
    pub fn begin(&mut self) -> bool {
        self.flags = 0;                // ground :88
        self.print_to_file = false;    // ground :89
        true                            // ground :90
    }
}

/// CodecLogger - ground: log_codecs.cc:96-107 (class CodecLogger : public Logger)
///
/// ground: std::string file; uint8_t flags;
pub struct CodecLogger {
    /// ground: std::string file (log_codecs.cc:106)
    pub file: String,

    /// ground: uint8_t flags (log_codecs.cc:106)
    pub flags: u8,

    /// ground: static THREAD_LOCAL TextLog* test_file (log_codecs.cc:33)
    /// Rust: owned by the logger instance.
    test_file: Option<TextLog>,
}

impl CodecLogger {
    /// ground: CodecLogger::CodecLogger(LogCodecModule* m)
    ///   : file(m->print_to_file ? F_NAME : "stdout"), flags(m->flags) { }
    /// (log_codecs.cc:109-112)
    pub fn new(m: &LogCodecModuleConfig) -> Self {
        Self {
            file: if m.print_to_file { F_NAME.to_string() } else { "stdout".to_string() },
            flags: m.flags,
            test_file: None,
        }
    }

    /// ground: void CodecLogger::open() { test_file = TextLog_Init(file.c_str()); }
    /// (log_codecs.cc:114-117)
    ///
    /// Rust: TextLog_Init needs max_buf/max_file/thread-state args that the
    /// ground call site does not pass (C defaults via TextLog_Init overload);
    /// the caller supplies them through the world shim. This method records
    /// the intent; wiring lands with the logger-world harness.
    pub fn open(&mut self) {
        // ground: test_file = TextLog_Init(file.c_str());
        // Rust: deferred to the world shim (TextLog_Init signature needs
        // max_buf, max_file, ThreadState, NamingConfig, LogEngine, Clock, sink)
    }

    /// ground: void CodecLogger::close() { TextLog_Term(test_file); }
    /// (log_codecs.cc:119-122)
    pub fn close(&mut self) {
        // ground: TextLog_Term(test_file);
        self.test_file = None;
    }

    /// ground: void CodecLogger::log(Packet* p, const char* msg, Event* e)
    /// (log_codecs.cc:124-146)
    ///
    /// packet_number: ground reads p->context->packet_number (:126); the Rust
    /// Packet carries no context, so the caller supplies it.
    ///
    /// DEV-033: the `-L dump` parity face lands the codec log world. The
    /// sink parameter collects the formatted output (the ground writes to a
    /// TextLog; the Rust twin collects into a String buffer for the caller
    /// to flush). The `pkt` parameter is the decoded packet whose layers are
    /// walked by `PacketManager::log_protocols`.
    ///
    /// DEV-033 layer 5: `conf` is the explicit SnortConfig (the house idiom —
    /// ground reads p->context->conf->output_app_data() at :144; the Rust
    /// Packet context seat is null in the ported spine). `txt` is the opened
    /// TextLog (ground's `test_file`, opened in `open()`); `now`/`engine` are
    /// the TextLog clock + event engine needed by log_net_data.
    pub fn log(
        &mut self,
        packet_number: u64,
        pkt: &crate::protocols::packet::Packet,
        msg: Option<&str>,
        e: Option<&Event>,
        txt: &mut TextLog,
        conf: &crate::main::snort_configp::SnortConfig,
        now: &mut crate::log::text_log::Clock,
        engine: &mut crate::log::messages::LogEngine,
        sink: &mut dyn FnMut(String),
    ) {
        // ground :126: TextLog_Print(test_file, "pkt:" STDu64 "\t", p->context->packet_number);
        sink(format!("pkt:{}\t", packet_number));

        if let Some(ev) = e {
            // ground :128-132:
            //   uint32_t gid, sid, rev;
            //   e->get_sig_ids(gid, sid, rev);
            //   TextLog_Print(test_file, "    gid:%u    sid:%u    rev:%u\t", gid, sid, rev);
            let (gid, sid, rev) = ev.get_sig_ids();
            sink(format!("    gid:{}    sid:{}    rev:{}\t", gid, sid, rev));
        }

        if self.flags & ALERT_FLAG_MSG != 0 {
            if let Some(m) = msg {
                // ground :136-137: TextLog_Print(test_file, "%s\t", msg);
                sink(format!("{}\t", m));
            }
        }

        // ground :140: TextLog_NewLine(test_file);
        sink("\n".to_string());
        // ground :141: PacketManager::log_protocols(test_file, p);
        // DEV-033: the codec log world lands here. The log_protocols walk
        // prints the per-layer codec name + protocol id, then calls the
        // per-codec log() method via the CodecDispatch.log function pointer.
        // The `txt` TextLog is threaded so the IPv4/TCP option printers
        // (LogIpOptions / LogTcpOptions) write through it exactly as ground
        // does (ground passes TextLog* to every codec's log()).
        crate::protocols::packet_manager::PacketManager::log_protocols(
            pkt, sink, Some(txt), conf.obfuscate());
        // ground :142: TextLog_NewLine(test_file);
        sink("\n".to_string());

        // ground :144-145:
        //   if ( p->dsize and p->context->conf->output_app_data() )
        //       LogNetData(test_file, p->data, p->dsize, p);
        // DEV-033 layer 5: the LogNetData hex dump lands here. The payload
        // slice is the tail of the frame: ground's p->data is the post-decode
        // cursor (packet_manager.cc:422 `p->data = raw.data`), which in the
        // Rust port corresponds to &p.data[payload_offset..] where
        // payload_offset = frame_len - dsize (raw starts at the frame start
        // and shrinks by each layer's curr_lyr_len, packet_manager.rs:430).
        //
        // CONF SOURCE DEVIATION (documented, same as log_text.rs lever H):
        // ground reads p->context->conf->output_app_data(); the Rust Packet
        // context seat is null in the ported spine, so the conf is an
        // explicit parameter (the caller resolves it, typically
        // SnortConfig::get_conf()).
        if pkt.dsize != 0 && conf.output_app_data() {
            let frame_len = pkt.data.len();
            let payload_off = frame_len.saturating_sub(pkt.dsize as usize);
            let payload = &pkt.data[payload_off..];
            crate::log::log_text::log_net_data(
                txt,
                payload,
                pkt,
                conf,
                None,   // buf_name: None => get_pseudo_type(p) (ground cc:1174)
                "snort", // ins_name: ground default (cc:1180, no flow->gadget)
                now,
                engine,
            );
        }

        // ground :147: TextLog_NewLine(test_file);
        sink("\n".to_string());
    }
}

/// log_codecs_api - ground: log_codecs.cc:166-180 (static const LogApi log_codecs_api)
///
/// The BaseApi prefix fields:
///   PT_LOGGER, sizeof(LogApi), LOGAPI_VERSION, 0, API_RESERVED,
///   API_OPTIONS, S_NAME, LOG_CODECS_HELP, mod_ctor, mod_dtor
pub fn log_codecs_api() -> LogApi {
    let base = BaseApi::new(PlugType::PtLogger);
    // ground :169: sizeof(LogApi) - filled by the C layout; Rust record size
    // ground :170: LOGAPI_VERSION
    // ground :171: 0 (version)
    // ground :172: API_RESERVED (0)
    // ground :173: API_OPTIONS
    // ground :174: S_NAME
    // ground :175: LOG_CODECS_HELP
    // ground :176-177: mod_ctor, mod_dtor (function pointers - deferred)
    LogApi::new(base, OUTPUT_TYPE_FLAG_LOG)
}

/// log_codecs[] - ground: log_codecs.cc:182-185
///
/// const BaseApi* log_codecs[] = { &log_codecs_api.base, nullptr };
/// Rust: the null-terminated C array shape is folded to the single API
/// record (repo pattern: see framework/codec.rs note).
pub fn log_codecs_apis() -> Vec<BaseApi> {
    vec![log_codecs_api().base]
}
