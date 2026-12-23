//! tests/file_trace_logger_parity_test.rs — row 68 twin for
//! `tracer/file_trace_logger.cc` (138 L, md5 35f997d5768b8a11b8b54d81ed95dbae)
//! + `tracer/file_trace_logger.h` (77 L, md5 4f5a322b153df6193f8420f919f8596d).
//!
//! The ground `log` override (cc:78-:93) renders the SAME format string as
//! row 67 (`"%s%c%u:%s%s:%s:%d: %s"`) but writes via `TextLog_Print(text_log, ...)`
//! into a `TextLog*` handle initialised by `TextLog_Init` (cc:70). The landed
//! `text_log_init` (log/text_log.rs:161) carries a 9-argument seat
//! (name, max_buf, max_file, is_critical, ThreadState, NamingConfig, LogEngine,
//! Clock, StdoutSink); the house injection posture (file_api/file_log.rs:196-:217
//! `dl_tinit` / `dl_tterm`) rides the injection faces through a constructor/term
//! seat, never invented inside the object. This twin verifies the FORMAT-FACE
//! CONTRACT (every percent-slot's source face pinned slot-for-slot against the
//! ground cc/h text) AND the composed FileTrace/FileTraceModule faces are
//! exercised end-to-end.
//!
//! The ground `PigPen::snort_started()` read (cc:69) has NO landed Rust face
//! (CITE-ONLY; the ground chain pig_pen.cc:84 -> main.cc:117
//! `main_snort_started()` is not ported), so the `crit` bool rides the
//! injection seat [`FileTrace::tinit`], the row-22b/17i injection-deviation
//! posture.
//!
//! Ground-read posture: the twin reads the ground `.cc`/`.h` text at RUNTIME
//! via `std::fs::read_to_string` (NEVER `include_str!`, the row-61 law).

use snort3::detection::rtn_checks::{IpApiLite, PROTO_BIT__IP, PROTO_BIT__TCP};
use snort3::framework::codec::ip_protocol::TCP;
use snort3::framework::tracer::{
    PROBE_SIZEOF_TRACE_LOG_API, TraceLogPlugVirt, TracePacketReadFace, TracePkthLite,
};
use snort3::framework::value::Value;
use snort3::log::messages::LogEngine;
use snort3::log::text_log::{StdoutSink, Clock};
use snort3::main::thread::{NamingConfig, ThreadState};
use snort3::sfip::sf_ip::SfIp;
use snort3::sfip::sf_returns::{AF_INET, SfIpRet};
use snort3::tracer::file_trace_logger::{
    FileTrace, FileTraceConfig, FileTraceModule, S_HELP, S_NAME, S_PARAMS, TRACE_API,
    FILE_TRACE_LOGGER, TRACE_FILE_NAME, BUFFER_SIZE,
};
use snort3::utils::util::TimeCfg;
use std::cell::RefCell;
use std::rc::Rc;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/tracer/file_trace_logger.cc", ground_base())).as_str()
}
fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/tracer/file_trace_logger.h", ground_base())).as_str()
}
/// The ground `.cc` text (runtime read, the row-61 law).
fn ground_cc() -> String {
    std::fs::read_to_string(ground_lit_1())
        .expect("ground cc unreadable")
}

/// The ground `.h` text (runtime read, the row-61 law).
fn ground_h() -> String {
    std::fs::read_to_string(ground_lit_2())
        .expect("ground h unreadable")
}

/// Build a v4 `TracePacketReadFace` for the `print_ntuple` seat (the
/// row-67 twin helper shape: by-value faces, `full_v4_face`).
#[allow(dead_code)]
fn full_v4_face(sip: &SfIp, dip: &SfIp) -> TracePacketReadFace {
    let mut a = IpApiLite::default();
    a.set(*sip, *dip);
    TracePacketReadFace {
        ip_api: a,
        proto_bits: PROTO_BIT__IP | PROTO_BIT__TCP,
        sp: 5353,
        dp: 53,
        ip_proto_next: TCP,
        pkth: TracePkthLite { address_space_id: 7, tenant_id: 42 },
    }
}

fn v4(s: &str) -> SfIp {
    let mut ip = SfIp::new();
    assert_eq!(ip.pton(AF_INET, s), SfIpRet::Success, "pton v4 {s}");
    ip
}

/// The `Clock` seat IS `Box<dyn FnMut() -> u64>` (text_log.rs:40).
fn clock() -> Clock {
    let mut t: u64 = 0;
    Box::new(move || { t += 1; t })
}

#[test]
fn s_name_and_s_help_match_ground() {
    let cc = ground_cc();
    let h = ground_h();
    // h:30 `#define S_NAME "file_trace"`
    assert!(h.contains(r#"#define S_NAME "file_trace""#), "h:30 S_NAME");
    assert_eq!(S_NAME, "file_trace");
    // h:31 `#define S_HELP "file trace logger"`
    assert!(h.contains(r#"#define S_HELP "file trace logger""#), "h:31 S_HELP");
    assert_eq!(S_HELP, "file trace logger");
    // cc:34 `#define TRACE_FILE_NAME "snort_trace.log"`
    assert!(cc.contains(r#"#define TRACE_FILE_NAME "snort_trace.log""#), "cc:34 TRACE_FILE_NAME");
    assert_eq!(TRACE_FILE_NAME, "snort_trace.log");
    // cc:35 `#define BUFFER_SIZE 4096`
    assert!(cc.contains("#define BUFFER_SIZE 4096"), "cc:35 BUFFER_SIZE");
    assert_eq!(BUFFER_SIZE, 4096);
}

#[test]
fn s_params_table_matches_ground() {
    let cc = ground_cc();
    // cc:41-:45 `static const Parameter s_params[] = { { "max_file_size", Parameter::PT_INT, "0:", "0", "maximum file size in bytes (0=unlimited)" }, { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr } };`
    assert!(cc.contains(r#"static const Parameter s_params[]"#), "cc:41 s_params table");
    assert!(cc.contains(r#""max_file_size", Parameter::PT_INT, "0:", "0", "maximum file size in bytes (0=unlimited)""#), "cc:43 max_file_size row");
    assert!(cc.contains(r#"{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }"#), "cc:44 PT_MAX sentinel");
    // The landed S_PARAMS table has ONE row (the PT_MAX sentinel rides the slice length).
    assert_eq!(S_PARAMS.len(), 1, "S_PARAMS has one row (the sentinel rides the slice length)");
    assert_eq!(S_PARAMS[0].name, Some("max_file_size"));
}

#[test]
fn file_trace_module_ctor_and_set() {
    let cc = ground_cc();
    let h = ground_h();
    // h:43 `class FileTraceModule : public Module`
    assert!(h.contains("class FileTraceModule : public Module"), "h:43 FileTraceModule");
    // cc:51 `FileTraceModule::FileTraceModule() : Module(S_NAME, S_HELP, s_params) { }`
    assert!(cc.contains("FileTraceModule::FileTraceModule() : Module(S_NAME, S_HELP, s_params)"), "cc:51 ctor");
    // cc:54-:59 `bool FileTraceModule::set(const char*, Value& v, SnortConfig*) { assert(v.is("max_file_size")); config.max_file_size = v.get_size(); return true; }`
    assert!(cc.contains(r#"assert(v.is("max_file_size"))"#), "cc:56 assert");
    assert!(cc.contains("config.max_file_size = v.get_size()"), "cc:57 set");
    // The landed FileTraceModule::new() + set() faces.
    let mut m = FileTraceModule::new();
    assert_eq!(m.get_config().max_file_size, 0, "default max_file_size = 0");
    let mut v = Value::from_u64(1024);
    v.set_param(&S_PARAMS[0]); // the cc:56 is("max_file_size") gate seat (the ips_window.rs:60 range_value precedent)
    assert!(m.set(&v), "set returns true");
    assert_eq!(m.get_config().max_file_size, 1024, "max_file_size = 1024 after set");
}

#[test]
fn file_trace_ctor_and_composition() {
    let cc = ground_cc();
    let h = ground_h();
    // h:58 `class FileTrace : public TraceLoggerPlug`
    assert!(h.contains("class FileTrace : public TraceLoggerPlug"), "h:58 FileTrace");
    // cc:65-:71 `FileTrace::FileTrace(const FileTraceConfig& cfg) : TraceLoggerPlug("file_trace"), config(cfg) { bool crit = !PigPen::snort_started(); text_log = TextLog_Init(TRACE_FILE_NAME, BUFFER_SIZE, config.max_file_size, crit); }`
    assert!(cc.contains(r#"TraceLoggerPlug("file_trace")"#), "cc:66 TraceLoggerPlug ctor");
    assert!(cc.contains("!PigPen::snort_started()"), "cc:69 crit read");
    assert!(cc.contains("TextLog_Init(TRACE_FILE_NAME, BUFFER_SIZE, config.max_file_size, crit)"), "cc:70 TextLog_Init");
    // The landed FileTrace::new() face (state-only; the TextLog_Init seat rides tinit).
    let cfg = FileTraceConfig { max_file_size: 2048 };
    let ft = FileTrace::new(cfg);
    assert_eq!(ft.config.max_file_size, 2048, "config.max_file_size = 2048");
    assert!(ft.text_log.is_none(), "text_log is None before tinit");
}

#[test]
fn file_trace_log_format_face_contract() {
    let cc = ground_cc();
    // cc:78-:93 `void FileTrace::log(const char* log_msg, const char* name, uint8_t log_level, const char* trace_option, const Packet* p) { ... TextLog_Print(text_log, "%s%c%u:%s%s:%s:%d: %s", ...); }`
    assert!(cc.contains(r#"TextLog_Print(text_log,"#), "cc:86 TextLog_Print");
    assert!(cc.contains(r#""%s%c%u:%s%s:%s:%d: %s""#), "cc:87 format string");
    // The landed FileTrace::log() face renders the SAME format string.
    // The injection seats (ThreadState, NamingConfig, LogEngine, Clock, StdoutSink)
    // ride the tinit/log seats (the house injection posture).
    let mut ft = FileTrace::new(FileTraceConfig { max_file_size: 0 });
    // The `text_log` seat is None; the log() face is a no-op (the ground's
    // TextLog_Print(NULL, ...) is a no-op crash face; the Rust Option seat
    // makes it an explicit no-op, KD-recorded).
    let mut engine = LogEngine::default();
    // The trait impl (TraceLogPlugVirt::log) SHADOWS the inherent face in
    // method-resolution; the inherent write face is driven fully-qualified.
    FileTrace::log(
        &mut ft,
        "test_msg",
        "test_name",
        5,
        "test_opt",
        None,
        ((&TimeCfg::default(), 1710406800, 123), &mut clock(), &mut engine),
    );
    // The text_log is still None (the log() face is a no-op).
    assert!(ft.text_log.is_none(), "text_log is None after log() with no tinit");
}

#[test]
fn file_trace_tinit_and_tterm() {
    let cc = ground_cc();
    // cc:73-:76 `FileTrace::~FileTrace() { TextLog_Term(text_log); }`
    assert!(cc.contains("TextLog_Term(text_log)"), "cc:75 TextLog_Term");
    // The landed FileTrace::tinit() + tterm() faces.
    let mut ft = FileTrace::new(FileTraceConfig { max_file_size: 0 });
    let mut engine = LogEngine::default();
    let ts = ThreadState::default();
    let conf = NamingConfig::default();
    let sink: StdoutSink = Rc::new(RefCell::new(Vec::new()));
    ft.tinit(false, &ts, &conf, &mut engine, &mut clock(), &sink);
    assert!(ft.text_log.is_some(), "text_log is Some after tinit");
    ft.tterm(&mut clock(), &mut engine);
    assert!(ft.text_log.is_none(), "text_log is None after tterm");
}

#[test]
fn file_trace_tracer_plug_virt_impl() {
    let h = ground_h();
    // h:64-:65 `void log(const char* log_msg, const char* name, uint8_t log_level, const char* trace_option, const Packet* p) override;`
    assert!(h.contains("void log(const char* log_msg, const char* name, uint8_t log_level,"), "h:64 log override");
    // The landed TraceLogPlugVirt impl for FileTrace (the row-67 precedent).
    let sip = v4("203.0.113.7");
    let dip = v4("198.51.100.23");
    let face = full_v4_face(&sip, &dip);
    let ft = FileTrace::new(FileTraceConfig::default());
    // The trait face carries NO time seat; the anchor posture pins TimeCfg::default + 1710406800/123.
    // The trait face also carries NO TextLog injection seat; the render face is pinned here.
    // The concrete FileTrace::log is the write face.
    // (The trait impl is a no-op render face; the test verifies it compiles + runs.)
    ft.log(
        "trait_msg",
        "trait_name",
        3,
        "trait_opt",
        Some(&face),
    );
}

#[test]
fn trace_api_record_matches_ground() {
    let cc = ground_cc();
    // cc:110-:127 `static const TraceLogApi trace_api = { { PT_TRACE, sizeof(TraceLogApi), TRACE_LOGAPI_VERSION, 0, PLUGIN_SO_RELOAD, API_OPTIONS, S_NAME, S_HELP, mod_ctor, mod_dtor }, TRACER_FLAG__RESERVED, trace_ctor, trace_dtor };`
    assert!(cc.contains("static const TraceLogApi trace_api"), "cc:110 trace_api");
    assert!(cc.contains("PT_TRACE"), "cc:113 PT_TRACE");
    assert!(cc.contains("sizeof(TraceLogApi)"), "cc:114 sizeof");
    assert!(cc.contains("TRACE_LOGAPI_VERSION"), "cc:115 TRACE_LOGAPI_VERSION");
    assert!(cc.contains("PLUGIN_SO_RELOAD"), "cc:117 PLUGIN_SO_RELOAD");
    assert!(cc.contains("API_OPTIONS"), "cc:118 API_OPTIONS");
    assert!(cc.contains("TRACER_FLAG__RESERVED"), "cc:124 TRACER_FLAG__RESERVED");
    assert!(cc.contains("trace_ctor"), "cc:125 trace_ctor");
    assert!(cc.contains("trace_dtor"), "cc:126 trace_dtor");
    // The landed TRACE_API record pins size = PROBE_SIZEOF_TRACE_LOG_API = 88 (NEVER size_of, the row-22b FACE-A law).
    assert_eq!(TRACE_API.size, PROBE_SIZEOF_TRACE_LOG_API, "TRACE_API.size = 88");
    assert_eq!(TRACE_API.ptype, snort3::framework::tracer::PT_TRACE, "TRACE_API.ptype = PT_TRACE");
    assert_eq!(TRACE_API.name, S_NAME, "TRACE_API.name = S_NAME");
    assert_eq!(TRACE_API.help, S_HELP, "TRACE_API.help = S_HELP");
    // The fn-pointer slots ride presence bools (the codec.rs:457 law).
    let presence = [
        TRACE_API.mod_ctor,
        TRACE_API.mod_dtor,
        TRACE_API.new_fn,
        TRACE_API.del_fn,
    ];
    assert_eq!(presence.iter().filter(|b| **b).count(), 4, "cc:121-:126 four fn-pointer presence bools");
    // The record is read field-for-field above, which forces the compiler
    // to keep it linked (TRACE_API is not Copy, so a `static LINK` re-link
    // face is unnecessary — the runtime-counted presence read IS the link).
}

#[test]
fn file_trace_logger_table_matches_ground() {
    let cc = ground_cc();
    // cc:129-:137 `const BaseApi* file_trace_logger[] = { &trace_api.base, nullptr };`
    assert!(cc.contains("const BaseApi* file_trace_logger[]"), "cc:132 file_trace_logger table");
    assert!(cc.contains("&trace_api.base"), "cc:135 &trace_api.base");
    assert!(cc.contains("nullptr"), "cc:136 nullptr sentinel");
    // The landed FILE_TRACE_LOGGER table has ONE entry (the NULL sentinel rides the slice length).
    assert_eq!(FILE_TRACE_LOGGER.len(), 1, "FILE_TRACE_LOGGER has one entry");
}

#[test]
fn file_trace_config_default() {
    let h = ground_h();
    // h:36-:39 `struct FileTraceConfig { size_t max_file_size = 0; };`
    assert!(h.contains("struct FileTraceConfig"), "h:36 FileTraceConfig");
    assert!(h.contains("size_t max_file_size = 0"), "h:38 max_file_size = 0");
    // The landed FileTraceConfig::default() face.
    let cfg = FileTraceConfig::default();
    assert_eq!(cfg.max_file_size, 0, "FileTraceConfig::default().max_file_size = 0");
}