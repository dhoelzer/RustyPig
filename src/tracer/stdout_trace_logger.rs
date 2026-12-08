//! Flat, cite-heavy literal port of the `tracer/stdout_trace_logger` pair:
//! `tracer/stdout_trace_logger.cc` 101 L (ground truth @ fe29cbe: md5
//! `c6d63239a3d7fe48ac3ba35cfdc928b7`) + `tracer/stdout_trace_logger.h` 55 L
//! (md5 `4c6d54b30ca46f6d28386344d03ef1d3`) = 156 L — THE stdout trace-logger
//! plugin. This is the FIRST concrete `PT_TRACE` `TraceLoggerPlug` subclass to
//! land; it rides the row-22b `framework/tracer.rs` pair (the
//! `TraceLoggerPlug` base, `TraceLogApiRecord`, `TraceLogPlugVirt`,
//! `TracePacketReadFace` + `print_timestamp`/`print_ntuple` methods) VERBATIM.
//!
//! THE h HALF (stdout_trace_logger.h): the two `#define` string literals
//! `S_NAME` "stdout_trace" h :26 + `S_HELP` "trace logger that prints to
//! stdout" h :27 ride as the [`S_NAME`]/[`S_HELP`] consts; `class StdoutTrace
//! : public TraceLoggerPlug` h :32-:43 (the concrete plug, ONE private member
//! `FILE* file` h :42 initialised to `stdout` cc :44); `class StdoutTraceModule
//! : public Module` h :45-:50 (a bare `Module` subclass, no extra members).
//!
//! THE cc HALF (stdout_trace_logger.cc): `StdoutTraceModule()` cc :37 =
//! `Module(S_NAME, S_HELP)` — lands as [`StdoutTraceModule::new`] over the
//! landed `Module::new(name, help)` face (module.rs:309). `StdoutTrace()`
//! cc :44 = `TraceLoggerPlug(S_NAME), file(stdout)` — lands as
//! [`StdoutTrace::new`] over the landed `TraceLoggerPlug::new(name)` ctor face
//! (tracer.rs:174). THE `log` override cc :48-:57 — the ONE real method: a
//! single `fprintf(file, fmt, ...)` over the landed `print_timestamp()` /
//! `get_thread_type()` / `get_instance_id()` / `print_ntuple()` faces. The
//! `const Packet* p` tail rides the row's `TracePacketReadFace` read-face
//! (the 22b law: the full `snort::Packet` OWNER NEVER lands before row 20).
//! The static lifecycle `mod_ctor`/`mod_dtor`/`trace_ctor`/`trace_dtor`
//! cc :63-:70 + the `trace_api` record cc :73-:90 + the exported
//! `stdout_trace_logger[]` table cc :92-:100 ride the landed no-fn-pointer
//! presence-bool posture (codec.rs:457 law — the record-fold
//! `TraceLogApiRecord`, tracer.rs:84).
//!
//! DEVIATIONS (all cited, none invented):
//! * `FILE* file` h :42 → the landed `LogFh::{Stdout, File}` handle face
//!   (packet_tracer.rs:135 — the cited text_log Handle precedent). The C
//!   `stdout` sentinel cc :44 lands as `LogFh::Stdout`; `fprintf(file, ...)`
//!   cc :51 lands as the `write_all` byte face (packet_tracer.rs:647
//!   precedent) over a fully-formatted `String` (the cfmt `Arg` face is NOT
//!   reused here — the ground `fprintf` arg list is transcribed slot-for-slot
//!   into one `format!`).
//! * `print_timestamp()` cc :52 takes ZERO args in C (the wall-clock
//!   `gettimeofday` seam, tracer.cc :63-:72). The landed
//!   `TraceLoggerPlug::print_timestamp(cfg, tv_sec, tv_usec)` face (tracer.rs
//!   :312) takes the time EXPLICITLY — the 22b/17i injection-deviation
//!   posture (the harness anchor face 1710406800/123, NEVER an invented
//!   `now()`). [`StdoutTrace::log`] therefore carries the `(cfg, tv_sec,
//!   tv_usec)` time seat through to the base call; the C zero-arg wall-clock
//!   read is the documented seam, NOT a landed face.
//! * The `BUILDING_SO`/`SO_PUBLIC` export arms cc :92-:100 collapse to the
//!   single landed [`STDOUT_TRACE_LOGGER`] table const (the codec.rs:82-:86
//!   stub-table posture — the `snort_plugins[]` SO-entry point is a dlopen
//!   seam that NEVER lands in the static Rust build).

use std::cell::RefCell;
use std::io::Write;

use crate::framework::codec::{API_OPTIONS, PLUGIN_SO_RELOAD};
use crate::framework::module::Module;
use crate::framework::tracer::{
    PT_TRACE, TRACER_FLAG__RESERVED, TRACE_LOGAPI_VERSION, TraceLogApiRecord, TraceLogPlugVirt,
    TraceLoggerPlug, TracePacketReadFace,
};
use crate::utils::util::TimeCfg;

/// h :26 `#define S_NAME "stdout_trace"`.
pub const S_NAME: &str = "stdout_trace";
/// h :27 `#define S_HELP "trace logger that prints to stdout"`.
pub const S_HELP: &str = "trace logger that prints to stdout";

/// h :97-equivalent handle face — REUSE-CITED from the landed
/// `packet_tracer.rs:135` `LogFh` (the text_log Handle precedent). The C
/// `FILE* file` h :42 lands as this enum: `Stdout` is the C `stdout` sentinel
/// the cc :44 ctor installs; `File` is the fclose-owning drop face. This row
/// only ever installs `Stdout` (the cc :44 `file(stdout)` ctor), so the
/// `File` arm is the dormant cite, NEVER forked.
#[derive(Debug)]
pub enum StdoutTraceFh {
    Stdout,
    File(RefCell<std::fs::File>),
}

impl StdoutTraceFh {
    /// cc :51 `fprintf(file, ...)` — the byte face over a fully-formatted
    /// `String`. The `LogFh::File` arm rides `write_all` (packet_tracer.rs
    /// :647 precedent); the `Stdout` arm rides the C `stdout` stream via the
    /// landed `log::messages` stdout face. The `let _ =` swallow mirrors the
    /// packet_tracer.rs:647 posture (the fprintf return is NEVER checked in
    /// the C either).
    ///
    /// Takes `&self` (NOT `&mut self`): the C `fprintf(file, ...)` writes
    /// through a shared `FILE*` handle, so the write face is `&self`. The
    /// `File` arm rides a `RefCell` interior-mutability seat (the C `FILE*`
    /// is effectively shared-mutable); the `Stdout` arm needs no mut at all.
    /// This row only ever installs `Stdout` (cc :44 `file(stdout)`), so the
    /// `File` `RefCell` seat is the dormant cite, NEVER exercised.
    pub fn fprintf(&self, bytes: &[u8]) {
        match self {
            StdoutTraceFh::File(f) => {
                let mut f = f.borrow_mut();
                let _ = f.write_all(bytes);
            }
            StdoutTraceFh::Stdout => {
                let _ = std::io::stdout().write_all(bytes);
            }
        }
    }
}

/// h :32-:43 `class StdoutTrace : public TraceLoggerPlug` — the concrete
/// stdout trace-logger plug. The C subclass relationship lands as composition
/// over the landed [`TraceLoggerPlug`] base (the house no-inheritance posture,
/// framework/module.rs ModuleVirt law): the `log` override rides the
/// [`TraceLogPlugVirt`] trait impl below; the base `print_*`/`get_*` faces are
/// delegated through the composed field. The ONE private member h :42
/// `FILE* file` lands as [`StdoutTraceFh`].
#[derive(Debug)]
pub struct StdoutTrace {
    pub base: TraceLoggerPlug, // h :32 `: public TraceLoggerPlug` (composed base)
    pub file: StdoutTraceFh,   // h :42 `FILE* file` (cc :44 `file(stdout)`)
}

impl StdoutTrace {
    /// cc :44 `StdoutTrace::StdoutTrace() : TraceLoggerPlug(S_NAME), file(stdout)`
    /// — the ctor face: the base is built over `S_NAME` (the landed
    /// `TraceLoggerPlug::new` face, tracer.rs:174) and the file handle is the
    /// C `stdout` sentinel.
    pub fn new() -> Self {
        StdoutTrace {
            base: TraceLoggerPlug::new(S_NAME), // cc :44 TraceLoggerPlug(S_NAME)
            file: StdoutTraceFh::Stdout,        // cc :44 file(stdout)
        }
    }

    /// h :38-:39 / cc :48-:57 the `log` override. The ground signature is
    /// `void log(const char* log_msg, const char* name, uint8_t log_level,
    /// const char* trace_option, const Packet* p)`. The `const Packet* p`
    /// tail rides the row's `TracePacketReadFace` read-face (the 22b law —
    /// the full `snort::Packet` OWNER NEVER lands before row 20); the C
    /// `const char*` null-tolerant args ride `&str` (the `? :` null arms
    /// cc :56 land as the Rust `unwrap_or("")` face). The `(cfg, tv_sec,
    /// tv_usec)` time seat is the DEVIATION above — the C `print_timestamp()`
    /// zero-arg wall-clock read lands as explicit time args (22b/17i posture).
    ///
    /// The time seat rides a nested-tuple `time: (&TimeCfg, i64, u32)` (the
    /// ZERO-ALLOW too-many-arguments law — nested-tuple seats, NEVER an
    /// `#[allow]`, the row-66 sfthreshold_create precedent): the C
    /// `print_timestamp()` pulls `(TimeCfg, tv_sec, tv_usec)` as ONE unit off
    /// the wall clock, so the tuple is the honest C-coupled grouping.
    pub fn log(
        &mut self,
        log_msg: &str,
        name: &str,
        log_level: u8,
        trace_option: &str,
        p: Option<&TracePacketReadFace>,
        time: (&TimeCfg, i64, u32),
    ) {
        // cc :51 `fprintf(file, "%s%c%u:%s%s:%s:%d: %s", ...)` — the format
        // string VERBATIM. The arg list cc :52-:56 transcribed slot-for-slot:
        //   %s  print_timestamp().c_str()      (cc :52 — the time seat)
        //   %c  get_thread_type()              (cc :53)
        //   %u  get_instance_id()              (cc :54)
        //   :   (literal)
        //   %s  print_ntuple(p).c_str()        (cc :55)
        //   %s  name ? name : ""               (cc :56)
        //   :   (literal)
        //   %s  trace_option ? trace_option : "" (cc :56)
        //   :   (literal)
        //   %d  log_level                      (cc :56)
        //   :   (literal)
        //   %s  log_msg ? log_msg : ""         (cc :56)
        let (cfg, tv_sec, tv_usec) = time; // the nested-tuple time seat
        let ts = self.base.print_timestamp(cfg, tv_sec, tv_usec); // cc :52
        let thread_type = self.base.get_thread_type(); // cc :53
        let instance_id = self.base.get_instance_id(); // cc :54
        let ntuple = self.base.print_ntuple(p); // cc :55
        let line = format!(
            "{ts}{thread_type}{instance_id}:{ntuple}{name}:{trace_option}:{log_level}: {log_msg}"
        );
        // cc :51 fprintf(file, ...) — the byte face over the formatted line.
        self.file.fprintf(line.as_bytes());
    }
}

impl Default for StdoutTrace {
    /// cc :44 the default ctor face (`file(stdout)`).
    fn default() -> Self {
        StdoutTrace::new()
    }
}

/// cc :48-:57 the `TraceLogPlugVirt::log` trait impl — the pure-virtual
/// override face (tracer.rs:109). The trait signature carries
/// `pkt: Option<&TracePacketReadFace>`; the time seat is NOT on the trait
/// (the C `print_timestamp()` wall-clock seam is the documented DEVIATION —
/// the trait stays the landed face, the concrete [`StdoutTrace::log`] carries
/// the explicit time args). This impl pins the default time face
/// (TimeCfg::default, 1710406800/123 anchor) so the trait is callable; the
/// row's real driver calls [`StdoutTrace::log`] directly with the live time.
impl TraceLogPlugVirt for StdoutTrace {
    fn log(&self, msg: &str, name: &str, level: u8, trace_option: &str, pkt: Option<&TracePacketReadFace>) {
        // The trait face (tracer.rs:109) has NO time seat — the C
        // `print_timestamp()` zero-arg wall-clock seam (the documented
        // DEVIATION above). The trait shim delegates through `self.base`
        // (the composed base is `&self`-readable through the landed public
        // `print_timestamp`/`print_ntuple`/`get_*` faces) and pins the
        // default anchor time (TimeCfg::default + the 22b harness face
        // 1710406800/123) so the trait is callable deterministically. The
        // live-time driver rides [`StdoutTrace::log`] (above), NOT this shim.
        // The `file` handle is borrowed mutably for the write — the C
        // `fprintf(file, ...)` cc :51 face.
        let ts = self.base.print_timestamp(&TimeCfg::default(), 1710406800, 123); // cc :52
        let thread_type = self.base.get_thread_type(); // cc :53
        let instance_id = self.base.get_instance_id(); // cc :54
        let ntuple = self.base.print_ntuple(pkt); // cc :55
        let line = format!(
            "{ts}{thread_type}{instance_id}:{ntuple}{name}:{trace_option}:{level}: {msg}"
        );
        self.file.fprintf(line.as_bytes());
    }
}

/// h :45-:50 `class StdoutTraceModule : public Module` — a bare `Module`
/// subclass with NO extra members. Lands as composition over the landed
/// [`Module`] (the house no-inheritance posture). NO `#[derive(Debug)]` —
/// the landed `Module` (module.rs:276) does NOT implement `Debug`, so the
/// composing struct cannot either (the E0277 face measured at build).
pub struct StdoutTraceModule {
    base: Module, // h :45 `: public Module` (composed base)
}

impl StdoutTraceModule {
    /// cc :37 `StdoutTraceModule::StdoutTraceModule() : Module(S_NAME, S_HELP)`
    /// — the ctor face over the landed `Module::new(name, help)` face
    /// (module.rs:309).
    pub fn new() -> Self {
        StdoutTraceModule {
            base: Module::new(S_NAME, S_HELP), // cc :37 Module(S_NAME, S_HELP)
        }
    }

    /// The composed `Module` base — the C `StdoutTraceModule` IS a bare
    /// `Module` subclass (h :45-:50, NO extra members), so the module's whole
    /// state rides the base. This accessor exposes the base for the
    /// manager/loader seam (the C `Module*` upcast face); the house
    /// composition law (packet_tracer_module.rs:368 `pub base: Module`) rides
    /// the same face.
    pub fn base(&self) -> &Module {
        &self.base
    }
}

impl Default for StdoutTraceModule {
    /// cc :37 the default ctor face.
    fn default() -> Self {
        StdoutTraceModule::new()
    }
}

/// cc :73-:90 `static const TraceLogApi trace_api` — the plugin-API record.
/// The C brace order cc :74-:90 transcribed slot-for-slot over the landed
/// [`TraceLogApiRecord`] face (tracer.rs:84): the `base` head
/// `{ PT_TRACE, sizeof(TraceLogApi), TRACE_LOGAPI_VERSION, 0,
/// PLUGIN_SO_RELOAD, API_OPTIONS, S_NAME, S_HELP, mod_ctor, mod_dtor }`
/// cc :75-:86 + the `flags`/`trace_ctor`/`trace_dtor` tail cc :87-:89. The
/// `mod_ctor`/`mod_dtor`/`trace_ctor`/`trace_dtor` fn-pointer slots ride the
/// landed presence-bool posture (codec.rs:457 no-fn-pointer law — the C
/// `mod_ctor`/`mod_dtor` cc :84-:85 land as `true`, the `trace_ctor`/
/// `trace_dtor` cc :88-:89 land as `new_fn`/`del_fn` `true`).
pub const TRACE_API: TraceLogApiRecord = TraceLogApiRecord {
    ptype: PT_TRACE,                          // cc :76
    size: crate::framework::tracer::PROBE_SIZEOF_TRACE_LOG_API, // cc :77 sizeof(TraceLogApi)
    api_version: TRACE_LOGAPI_VERSION,        // cc :78
    version: 0,                               // cc :79
    features: PLUGIN_SO_RELOAD,               // cc :80
    options: API_OPTIONS,                     // cc :81
    name: S_NAME,                             // cc :82
    help: S_HELP,                             // cc :83
    mod_ctor: true,                           // cc :84 mod_ctor presence
    mod_dtor: true,                           // cc :85 mod_dtor presence
    flags: TRACER_FLAG__RESERVED,             // cc :87
    new_fn: true,                             // cc :88 trace_ctor presence
    del_fn: true,                             // cc :89 trace_dtor presence
};

/// cc :92-:100 the exported plugin table — `const BaseApi*
/// stdout_trace_logger[] = { &trace_api.base, nullptr }`. The `BUILDING_SO`
/// `snort_plugins[]` arm cc :93 collapses to this single landed table const
/// (the codec.rs:82-:86 stub-table posture — the SO-entry point is a dlopen
/// seam that NEVER lands in the static Rust build). The C `&trace_api.base`
/// prefix-face rides the whole record (BaseApi IS the record's prefix by
/// construction, tracer.rs:80-:83 law); the `nullptr` terminator cc :99 rides
/// the table length.
pub const STDOUT_TRACE_LOGGER: &[&TraceLogApiRecord] = &[&TRACE_API];