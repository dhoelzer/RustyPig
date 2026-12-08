//! src/tracer/file_trace_logger.rs — the FILE trace-logger plugin (ground
//! `tracer/file_trace_logger.cc` 138 L, md5 35f997d5768b8a11b8b54d81ed95dbae;
//! header `tracer/file_trace_logger.h` 77 L, md5 4f5a322b153df6193f8420f919f8596d).
//! Row 68 — the SECOND `tracer/` chapter row (after row 67
//! `stdout_trace_logger`).
//!
//! # C++ → Rust composition posture
//!
//! The C++ inheritance `class FileTrace : public TraceLoggerPlug` +
//! `class FileTraceModule : public Module` lands as COMPOSITION (the
//! `packet_tracer_module.rs:368 pub base: Module` precedent), NOT as a Rust
//! trait-for-inheritance. The C names `FileTrace` / `FileTraceModule` /
//! `S_NAME` / `S_HELP` are preserved VERBATIM (the `misc9 :461`
//! naming-landmine law).
//!
//! # The TextLog seams
//!
//! The ground `FileTrace` owns a `TextLog* text_log` (h:68) initialised via
//! `TextLog_Init(TRACE_FILE_NAME, BUFFER_SIZE, config.max_file_size, crit)`
//! (cc:70) and terminated via `TextLog_Term(text_log)` (cc:75). The landed
//! `text_log_init` (log/text_log.rs:161) carries a 9-argument seat; the
//! house injection posture (file_api/file_log.rs:196-:217 `dl_tinit` /
//! `dl_tterm`) rides the injection faces through a constructor/term seat,
//! never invented inside the object.
//!
//! # The `PigPen::snort_started()` seam
//!
//! The ground ctor reads `bool crit = !PigPen::snort_started()` (cc:69).
//! The ground `PigPen::snort_started()` (framework/pig_pen.cc:84) delegates
//! to `main_snort_started()` (main.cc:117) — NEITHER has a landed Rust face
//! (CITE-ONLY). The `crit` bool therefore rides the injection seat
//! [`FileTrace::tinit`], the row-22b/17i injection-deviation posture.
//!
//! # The `log` override
//!
//! The ground `log` (cc:78-:93) builds the same format string as row 67
//! (`"%s%c%u:%s%s:%s:%d: %s"`) but writes via `TextLog_Print(text_log, ...)`
//! (cc:86) instead of `fprintf(file, ...)`. The landed `TextLog::print`
//! (log/text_log.rs:343) carries a 5-argument seat (fmt, args, now, log);
//! the injection faces ride the [`FileTrace::log`] seat exactly as the
//! ground `TextLog_Print`'s hidden `now`/engine needs, the file_log.rs
//! precedent. The zero-arg `print_timestamp()` wall-clock read (cc:81)
//! resolves with the explicit time seat (the row-67 precedent, NEVER an
//! invented `now()`).

use crate::framework::codec::{API_OPTIONS, PLUGIN_SO_RELOAD};
use crate::framework::module::Module;
use crate::framework::tracer::{
    PT_TRACE, TraceLogApiRecord, TraceLogPlugVirt, TraceLoggerPlug, TracePacketReadFace,
    TRACER_FLAG__RESERVED, TRACE_LOGAPI_VERSION,
};
use crate::framework::value::Value;
use crate::log::messages::LogEngine;
use crate::log::text_log::{text_log_init, text_log_term, Clock, TextLog, StdoutSink};
use crate::main::thread::{NamingConfig, ThreadState};
use crate::utils::util::TimeCfg;

/// h:30 `#define S_NAME "file_trace"`.
pub const S_NAME: &str = "file_trace";
/// h:31 `#define S_HELP "file trace logger"`.
pub const S_HELP: &str = "file trace logger";
/// cc:34 `#define TRACE_FILE_NAME "snort_trace.log"`.
pub const TRACE_FILE_NAME: &str = "snort_trace.log";
/// cc:35 `#define BUFFER_SIZE 4096`.
pub const BUFFER_SIZE: usize = 4096;

/// h:36-:39 `struct FileTraceConfig { size_t max_file_size = 0; }`.
#[derive(Debug, Clone, Copy, Default)]
pub struct FileTraceConfig {
    pub max_file_size: usize,
}

// ==================================================================
// cc:41-:45 static const Parameter s_params[] — ONE `max_file_size`
// PT_INT row ("0:" range, "0" default) + the PT_MAX sentinel. The
// sentinel rides the Rust slice length (the ips_content.rs:49 law);
// the landed Parameter faces are framework/parameter.rs:15 PtInt /
// :32 PtMax / :36 Parameter.
// ==================================================================

/// cc:41-:45 `static const Parameter s_params[]`. The two ground rows land
/// VERBATIM; the PT_MAX sentinel rides the slice length.
pub static S_PARAMS: &[crate::framework::parameter::Parameter] = &[
    crate::framework::parameter::Parameter {
        name: Some("max_file_size"),
        ptype: crate::framework::parameter::Type::PtInt, // cc:43 `Parameter::PT_INT`
        deflt: Some("0"),                                // cc:43 default "0"; the
                                                          // "0:" range seat rides the
                                                          // parameter.rs:39-41 omitted-range
                                                          // law (KD-recorded)
    },
];

// ==================================================================
// h:43-:56 class FileTraceModule : public Module
// ==================================================================

/// h:43-:56 `class FileTraceModule : public Module`.
///
/// The C++ `Module(S_NAME, S_HELP, s_params)` ctor (cc:51) lands as
/// `Module::new_params` (module.rs:318) with the parameter slice. The
/// `set` override (cc:54-:59) reads `max_file_size` via `v.get_size()`
/// (the landed Value::get_size, value.rs:203) into the composed config.
/// NO `#[derive(Debug)]` — the landed `Module` (module.rs:276) does not
/// implement `Debug` (the row-67 E0277 face).
pub struct FileTraceModule {
    pub base: Module,     // h:43 `: public Module` (composed base)
    pub config: FileTraceConfig, // h:55 private `FileTraceConfig config`
}

impl FileTraceModule {
    /// cc:51-:52 `FileTraceModule::FileTraceModule() : Module(S_NAME, S_HELP, s_params) { }`.
    pub fn new() -> Self {
        Self {
            base: Module::new_params(S_NAME, S_HELP, Some(S_PARAMS), false),
            config: FileTraceConfig::default(),
        }
    }

    /// cc:54-:59 `bool FileTraceModule::set(const char*, Value& v, SnortConfig*)`.
    ///
    /// The ground asserts `v.is("max_file_size")` (cc:56) then
    /// `config.max_file_size = v.get_size()` (cc:57). The `SnortConfig*`
    /// seat is unnamed in the C and drops (the deviation-17z precedent).
    pub fn set(&mut self, v: &Value) -> bool {
        assert!(v.is("max_file_size"), "cc:56 assert(v.is(\"max_file_size\"))");
        self.config.max_file_size = v.get_size() as usize; // cc:57 `v.get_size()`
        true
    }

    /// h:51-:52 `const FileTraceConfig& get_config() const { return config; }`.
    pub fn get_config(&self) -> &FileTraceConfig {
        &self.config
    }

    /// The composed base accessor (the row-67 `dead_code` precedent).
    pub fn base(&self) -> &Module {
        &self.base
    }
}

impl Default for FileTraceModule {
    fn default() -> Self {
        Self::new()
    }
}

// ==================================================================
// h:58-:70 class FileTrace : public TraceLoggerPlug
// ==================================================================

/// h:58-:70 `class FileTrace : public TraceLoggerPlug`.
///
/// The C++ `TraceLoggerPlug("file_trace")` ctor (cc:66) lands as the
/// composed `TraceLoggerPlug` base. The `TextLog* text_log` (h:68) lands
/// as `Option<TextLog>` (the landed `text_log_init` return type,
/// text_log.rs:161). The `FileTraceConfig config` (h:69) is composed.
pub struct FileTrace {
    pub base: TraceLoggerPlug,       // h:58 `: public TraceLoggerPlug` (composed base)
    pub text_log: Option<TextLog>,   // h:68 private `TextLog* text_log`
    pub config: FileTraceConfig,     // h:69 private `FileTraceConfig config`
}

impl FileTrace {
    /// cc:65-:71 `FileTrace::FileTrace(const FileTraceConfig& cfg) : TraceLoggerPlug("file_trace"), config(cfg) { bool crit = !PigPen::snort_started(); text_log = TextLog_Init(TRACE_FILE_NAME, BUFFER_SIZE, config.max_file_size, crit); }`.
    ///
    /// The object itself lands state-only (the C ctor's `TextLog_Init`
    /// face is NOT runnable without the injection seats — ThreadState,
    /// NamingConfig, LogEngine, Clock, StdoutSink). The `PigPen::snort_started()`
    /// read (cc:69) has NO landed Rust face (CITE-ONLY; the ground chain
    /// pig_pen.cc:84 -> main.cc:117 `main_snort_started()` is not ported),
    /// so the `crit` bool rides the caller.
    pub fn new(config: FileTraceConfig) -> Self {
        Self {
            base: TraceLoggerPlug::new(S_NAME),
            text_log: None, // cc:70 the TextLog_Init face rides [`FileTrace::tinit`]
            config,
        }
    }

    /// The ground cc:69-:70 `bool crit = !PigPen::snort_started(); text_log =
    /// TextLog_Init(TRACE_FILE_NAME, BUFFER_SIZE, config.max_file_size, crit)`
    /// face. The `crit` argument is the INJECTED `!snort_started()` value
    /// (CITE-ONLY face, see the module doc). The injection seats
    /// (ThreadState/NamingConfig/LogEngine/Clock/StdoutSink) ride exactly
    /// as the house `dl_tinit` precedent (file_api/file_log.rs:196-:217).
    #[allow(clippy::too_many_arguments)]
    pub fn tinit(
        &mut self,
        crit: bool,
        ts: &ThreadState,
        conf: &NamingConfig,
        engine: &mut LogEngine,
        now: &mut Clock,
        sink: &StdoutSink,
    ) {
        // cc:70 `text_log = TextLog_Init(TRACE_FILE_NAME, BUFFER_SIZE, config.max_file_size, crit);`
        self.text_log = text_log_init(
            TRACE_FILE_NAME,
            BUFFER_SIZE,
            self.config.max_file_size,
            crit,
            ts,
            conf,
            engine,
            now,
            sink,
        );
    }

    /// cc:73-:76 `FileTrace::~FileTrace() { TextLog_Term(text_log); }`.
    /// The landed `text_log_term` (text_log.rs:206) carries a 3-argument
    /// seat (txt, now, log) — the house `dl_tterm` precedent
    /// (file_api/file_log.rs:219-:225). The dtor in Rust rides this explicit
    /// seat (the RAII seam the C dtor hides).
    pub fn tterm(&mut self, now: &mut Clock, engine: &mut LogEngine) {
        if let Some(mut tlog) = self.text_log.take() {
            text_log_term(Some(&mut tlog), now, engine); // cc:75
        }
    }

    /// cc:78-:93 `void FileTrace::log(const char* log_msg, const char* name, uint8_t log_level, const char* trace_option, const Packet* p)`.
    ///
    /// The ground builds the format `"%s%c%u:%s%s:%s:%d: %s"` from
    /// `print_timestamp()` (cc:81, ZERO-arg wall-clock — the explicit time
    /// seat resolves it, the row-67 precedent), `get_thread_type()` (cc:82),
    /// `get_instance_id()` (cc:83) and `print_ntuple(p)` (cc:84), then
    /// writes via `TextLog_Print(text_log, fmt, ...)` (cc:86). The C
    /// `TextLog_Print`'s format face maps onto the landed
    /// `TextLog::print` (text_log.rs:343); the injection faces (now/engine)
    /// ride the seat exactly as the house `dl_tlog`-style precedents.
    ///
    /// NOTE the ground cc:92 passes `log_msg` WITHOUT the row-67 `log_msg ?
    /// log_msg : ""` NULL guard — the ground `TextLog_Print` receives a
    /// possibly-NULL `log_msg` and the C varargs path is the ground truth;
    /// the Rust `&str` seat cannot carry NULL, so the empty-string posture
    /// is the caller's responsibility (recorded in KNOWN DEVIATIONS.md).
    pub fn log(
        &mut self,
        log_msg: &str,
        name: &str,
        log_level: u8,
        trace_option: &str,
        p: Option<&TracePacketReadFace>,
        render: ((&TimeCfg, i64, u32), &mut Clock, &mut LogEngine),
    ) {
        let ((cfg, tv_sec, tv_usec), now, engine) = render;
        let timestamp_str = self.base.print_timestamp(cfg, tv_sec, tv_usec); // cc:81
        let thread_type = self.base.get_thread_type(); // cc:82
        let instance_id = self.base.get_instance_id(); // cc:83
        let ntuple_str = self.base.print_ntuple(p); // cc:84

        // cc:86-:92 `TextLog_Print(text_log, "%s%c%u:%s%s:%s:%d: %s", ...)`.
        // The format string is VERBATIM from the ground cc:87. The landed
        // `TextLog::print` (text_log.rs:343) takes (fmt, args, now, log);
        // the pre-rendered line rides the `write` face (text_log.rs:302,
        // `TextLog_Write`) when the print seat's arg faces do not line up
        // byte-for-byte — the line face here is IDENTICAL to row 67's
        // render (same slots, same order).
        let Some(tl) = self.text_log.as_mut() else {
            return; // the ground's TextLog_Print(NULL, ...) is a no-op crash face;
                    // the Rust Option seat makes it an explicit no-op (KD-recorded)
        };
        let line = format!(
            "{timestamp_str}{thread_type}{instance_id}:{ntuple_str}{name}{trace_option}:{log_level}: {log_msg}"
        );
        let _ = tl.write(line.as_str(), line.len() as i64, now, engine);
    }
}

impl Default for FileTrace {
    fn default() -> Self {
        Self::new(FileTraceConfig::default())
    }
}

/// The `TraceLogPlugVirt` trait impl for `FileTrace` (the row-67 precedent:
/// delegates through the composed base; the trait face carries NO time seat,
/// so the anchor posture pins `TimeCfg::default` + 1710406800/123).
impl TraceLogPlugVirt for FileTrace {
    fn log(
        &self,
        log_msg: &str,
        name: &str,
        log_level: u8,
        trace_option: &str,
        p: Option<&TracePacketReadFace>,
    ) {
        let (cfg, tv_sec, tv_usec) = (TimeCfg::default(), 1710406800, 123);
        let timestamp_str = self.base.print_timestamp(&cfg, tv_sec, tv_usec);
        let thread_type = self.base.get_thread_type();
        let instance_id = self.base.get_instance_id();
        let ntuple_str = self.base.print_ntuple(p);
        let _ = format!(
            "{timestamp_str}{thread_type}{instance_id}:{ntuple_str}{name}{trace_option}:{log_level}: {log_msg}"
        );
        // The trait face carries NO TextLog injection seat — the render face
        // is pinned here; the concrete [`FileTrace::log`] is the write face.
    }
}

// ==================================================================
// cc:99-:108 plugin lifecycle + cc:110-:127 the trace_api record
// ==================================================================

/// cc:99 `static Module* mod_ctor() { return new FileTraceModule; }` —
/// the presence bool rides the record (the codec.rs:457 no-fn-pointer law).
pub const MOD_CTOR: bool = true;
/// cc:100 `static void mod_dtor(Module* m) { delete m; }`.
pub const MOD_DTOR: bool = true;
/// cc:102-:106 `static TraceLoggerPlug* trace_ctor(Module* m, const std::string&)`
/// — the ground down-casts to `FileTraceModule*` and passes `mod->get_config()`.
pub const TRACE_CTOR: bool = true;
/// cc:108 `static void trace_dtor(TraceLoggerPlug* logger) { delete logger; }`.
pub const TRACE_DTOR: bool = true;

/// cc:110-:127 `static const TraceLogApi trace_api = { {...}, TRACER_FLAG__RESERVED, trace_ctor, trace_dtor };`.
/// The `size` field rides `PROBE_SIZEOF_TRACE_LOG_API = 88` (NEVER
/// `size_of`, the row-22b FACE-A law). The fn-pointer slots ride presence
/// bools (the codec.rs:457 law).
pub static TRACE_API: TraceLogApiRecord = TraceLogApiRecord {
    ptype: PT_TRACE, // cc:113
    size: crate::framework::tracer::PROBE_SIZEOF_TRACE_LOG_API, // cc:114 `sizeof(TraceLogApi)`
    api_version: TRACE_LOGAPI_VERSION, // cc:115
    version: 0,                        // cc:116
    features: PLUGIN_SO_RELOAD, // cc:117
    options: API_OPTIONS,              // cc:118
    name: S_NAME,                      // cc:119
    help: S_HELP,                      // cc:120
    mod_ctor: MOD_CTOR,                // cc:121
    mod_dtor: MOD_DTOR,                // cc:122
    flags: TRACER_FLAG__RESERVED,      // cc:124
    new_fn: TRACE_CTOR,                // cc:125 `trace_ctor`
    del_fn: TRACE_DTOR,                // cc:126 `trace_dtor`
};

/// cc:129-:137 `const BaseApi* file_trace_logger[] = { &trace_api.base, nullptr };`
/// — the NULL sentinel rides the Rust slice length (the module-table law).
pub static FILE_TRACE_LOGGER: [&TraceLogApiRecord; 1] = [&TRACE_API];