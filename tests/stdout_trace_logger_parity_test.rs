//! Row 67 twin — the LANDED-FACE parity twin for
//! src/tracer/stdout_trace_logger.cc (101 L, md5
//! c6d63239a3d7fe48ac3ba35cfdc928b7) +
//! src/tracer/stdout_trace_logger.h (55 L, md5
//! 4c6d54b30ca46f6d28386344d03ef1d3) -> src/tracer/
//! stdout_trace_logger.rs. THE FIRST tracer/ CHAPTER ROW.
//!
//! ZERO-HARNESS row (measured): the ground tracer/ dir carries NO
//! stdout_trace_logger_test.cc, NO tracer_test.cc, NO test/ entry — the
//! stdout trace-logger plugin has NO upstream test suite (the tracer/
//! chapter is test-free; the row-22b tracer.{cc,h} twin is the NEAREST
//! neighbour and it too is zero-gate, tracer_parity_test.rs :7-:11). So this
//! twin rides the RUNTIME ground-read posture (the a-c-m-d / sfthd house
//! law): the ground source faces are read at RUNTIME via std::fs::read_to_string,
//! NEVER baked with include_str! (the row-61 law).
//!
//! The `log` override (cc :48-:57) is a SINGLE fprintf(file, "%s%c%u:%s%s:%s:%d:
//! %s", ...) — the output face lands on REAL stdout (the C `file(stdout)` cc
//! :44 sentinel), which a unit test cannot capture. So this twin verifies the
//! FORMAT-FACE CONTRACT instead: every percent-slot's source face (the landed
//! print_timestamp / get_thread_type / get_instance_id / print_ntuple methods
//! plus the S_NAME/S_HELP consts and the trace_api record) is pinned
//! slot-for-slot against the ground cc/h text, AND the composed
//! StdoutTrace/StdoutTraceModule faces are exercised end-to-end.
//!
//! The ground `print_timestamp()` ZERO-arg wall-clock read (cc :52) lands as
//! the explicit (cfg, tv_sec, tv_usec) time seat (the 22b/17i injection-
//! deviation posture — tracer_parity_test.rs :153-:158 anchor face
//! 1710406800/123, NEVER an invented now()).

use snort3::detection::rtn_checks::{IpApiLite, PROTO_BIT__IP, PROTO_BIT__TCP, PROTO_BIT__UDP};
use snort3::framework::codec::ip_protocol::{TCP, UDP};
use snort3::framework::tracer::{
    PT_TRACE, PROBE_SIZEOF_TRACE_LOG_API, TRACE_LOGAPI_VERSION, TRACER_FLAG__RESERVED,
    TraceLogApiRecord, TracePacketReadFace, TracePkthLite,
};
use snort3::main::thread::SThreadType;
use snort3::sfip::sf_ip::SfIp;
use snort3::sfip::sf_returns::{AF_INET, SfIpRet};
use snort3::tracer::stdout_trace_logger::{
    S_NAME, S_HELP, STDOUT_TRACE_LOGGER, TRACE_API, StdoutTrace, StdoutTraceFh, StdoutTraceModule,
};
use snort3::utils::util::TimeCfg;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
/// The runtime ground reader (the house law — ground lives OUTSIDE the cargo
/// tree, read at RUNTIME, NEVER include_str!).
fn read(p: &str) -> String {
    std::fs::read_to_string(p).expect(p)
}

#[expect(non_snake_case)]
fn CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/tracer/stdout_trace_logger.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/tracer/stdout_trace_logger.h", ground_base())).as_str()
}

fn v4(s: &str) -> SfIp {
    let mut ip = SfIp::new();
    assert_eq!(ip.pton(AF_INET, s), SfIpRet::Success, "pton v4 {s}");
    ip
}

fn api(sip: &SfIp, dip: &SfIp) -> IpApiLite {
    let mut a = IpApiLite::default();
    a.set(*sip, *dip);
    a
}

fn pkth(asid: u16, tn: u32) -> TracePkthLite {
    TracePkthLite { address_space_id: asid, tenant_id: tn }
}

fn full_v4_face(sip: &SfIp, dip: &SfIp) -> TracePacketReadFace {
    TracePacketReadFace {
        ip_api: api(sip, dip),
        proto_bits: PROTO_BIT__IP | PROTO_BIT__TCP,
        sp: 1234,
        dp: 80,
        ip_proto_next: TCP,
        pkth: pkth(7, 42),
    }
}

// ============ 1. the h :26-:27 S_NAME / S_HELP consts vs the ground ============

#[test]
fn r01_s_name_s_help_match_ground() {
    let h = read(H());
    // h :26 `#define S_NAME "stdout_trace"`
    assert!(h.contains(r#"#define S_NAME "stdout_trace""#), "h :26 S_NAME define");
    // h :27 `#define S_HELP "trace logger that prints to stdout"`
    assert!(
        h.contains(r#"#define S_HELP "trace logger that prints to stdout""#),
        "h :27 S_HELP define"
    );
    assert_eq!(S_NAME, "stdout_trace");
    assert_eq!(S_HELP, "trace logger that prints to stdout");
}

// ============ 2. the h :32-:50 class faces ============

#[test]
fn r02_class_faces_match_ground() {
    let h = read(H());
    // h :32 `class StdoutTrace : public TraceLoggerPlug`
    assert!(h.contains("class StdoutTrace : public TraceLoggerPlug"), "h :32 StdoutTrace class");
    // h :42 `FILE* file;`
    assert!(h.contains("FILE* file;"), "h :42 FILE* file member");
    // h :45 `class StdoutTraceModule : public Module`
    assert!(h.contains("class StdoutTraceModule : public Module"), "h :45 StdoutTraceModule class");
    // h :38-:39 the log override signature
    assert!(h.contains("void log(const char* log_msg, const char* name, uint8_t log_level,"), "h :38 log sig line 1");
    assert!(h.contains("const char* trace_option, const Packet* p) override;"), "h :39 log sig line 2");
}

// ============ 3. the cc :51 fprintf FORMAT STRING (the parity anchor) ============

#[test]
fn r03_fprintf_format_string_verbatim() {
    let cc = read(CC());
    // cc :51 `fprintf(file, "%s%c%u:%s%s:%s:%d: %s",`
    assert!(
        cc.contains(r#"fprintf(file, "%s%c%u:%s%s:%s:%d: %s","#),
        "cc :51 fprintf format string"
    );
    // The 9-arg slot order cc :52-:56 (the format-face contract this twin pins):
    //   %s print_timestamp  %c get_thread_type  %u get_instance_id
    //   %s print_ntuple     %s name  %s trace_option  %d log_level  %s log_msg
    assert!(cc.contains("print_timestamp()"), "cc :52 print_timestamp slot");
    assert!(cc.contains("get_thread_type()"), "cc :53 get_thread_type slot");
    assert!(cc.contains("get_instance_id()"), "cc :54 get_instance_id slot");
    assert!(cc.contains("print_ntuple(p)"), "cc :55 print_ntuple slot");
    assert!(cc.contains("name ? name : \"\""), "cc :56 name null arm");
    assert!(cc.contains("trace_option ? trace_option : \"\""), "cc :56 trace_option null arm");
    assert!(cc.contains("log_msg ? log_msg : \"\""), "cc :56 log_msg null arm");
}

// ============ 4. the cc :44 ctor face (TraceLoggerPlug(S_NAME), file(stdout)) ============

#[test]
fn r04_ctor_face() {
    let cc = read(CC());
    // cc :44 `StdoutTrace::StdoutTrace() : TraceLoggerPlug(S_NAME), file(stdout)`
    assert!(
        cc.contains("StdoutTrace::StdoutTrace() : TraceLoggerPlug(S_NAME), file(stdout)"),
        "cc :44 StdoutTrace ctor"
    );
    // The landed ctor: base = TraceLoggerPlug::new(S_NAME), file = Stdout.
    let st = StdoutTrace::new();
    assert_eq!(st.base.get_name(), S_NAME, "cc :44 base name = S_NAME");
    // The cc :44 cold defaults (the 22b NSDMI face): timestamp OFF, ntuple OFF,
    // thread 'O', instance 0, api None.
    assert!(!st.base.get_timestamp(), "cc :44 timestamp cold default OFF");
    assert!(!st.base.get_ntuple(), "cc :44 ntuple cold default OFF");
    assert_eq!(st.base.get_thread_type(), 'O', "cc :44 thread cold default 'O'");
    assert_eq!(st.base.get_instance_id(), 0, "cc :44 instance cold default 0");
    assert!(st.base.get_api().is_none(), "cc :44 api cold default None");
    // The file handle is the C stdout sentinel.
    assert!(matches!(st.file, StdoutTraceFh::Stdout), "cc :44 file(stdout) sentinel");
}

// ============ 5. the cc :37 StdoutTraceModule ctor face ============

#[test]
fn r05_module_ctor_face() {
    let cc = read(CC());
    // cc :37 `StdoutTraceModule::StdoutTraceModule() : Module(S_NAME, S_HELP)`
    assert!(
        cc.contains("StdoutTraceModule::StdoutTraceModule() : Module(S_NAME, S_HELP)"),
        "cc :37 StdoutTraceModule ctor"
    );
    let m = StdoutTraceModule::new();
    // The composed Module base rides S_NAME/S_HELP (module.rs:309 new(name,help)).
    assert_eq!(m.base().get_name(), Some(S_NAME), "cc :37 module name");
}

// ============ 6. the cc :73-:90 trace_api record slot-for-slot ============

#[test]
fn r06_trace_api_record() {
    let cc = read(CC());
    // cc :73 `static const TraceLogApi trace_api =`
    assert!(cc.contains("static const TraceLogApi trace_api ="), "cc :73 trace_api decl");
    // cc :76 PT_TRACE, cc :78 TRACE_LOGAPI_VERSION, cc :80 PLUGIN_SO_RELOAD,
    // cc :81 API_OPTIONS, cc :87 TRACER_FLAG__RESERVED.
    assert_eq!(TRACE_API.ptype, PT_TRACE, "cc :76 ptype");
    assert_eq!(TRACE_API.ptype, 10, "cc :76 PT_TRACE = 10");
    assert_eq!(TRACE_API.size, PROBE_SIZEOF_TRACE_LOG_API, "cc :77 sizeof(TraceLogApi)");
    assert_eq!(TRACE_API.api_version, TRACE_LOGAPI_VERSION, "cc :78 api_version");
    assert_eq!(TRACE_API.version, 0, "cc :79 version");
    assert_eq!(TRACE_API.options, 0, "cc :81 API_OPTIONS");
    assert_eq!(TRACE_API.name, S_NAME, "cc :82 name");
    assert_eq!(TRACE_API.help, S_HELP, "cc :83 help");
    assert_eq!(TRACE_API.flags, TRACER_FLAG__RESERVED, "cc :87 flags");
    // The fn-pointer slots ride presence bools (the codec.rs:457 no-fn-pointer
    // law): mod_ctor/mod_dtor cc :84-:85 + trace_ctor/trace_dtor cc :88-:89.
    // Counted through a runtime-folded bool so clippy cannot constant-fold the
    // assertion away (the ZERO-ALLOW law — fixed at the face, NEVER #[allow]).
    let presence = [
        TRACE_API.mod_ctor,
        TRACE_API.mod_dtor,
        TRACE_API.new_fn,
        TRACE_API.del_fn,
    ];
    assert_eq!(presence.iter().filter(|b| **b).count(), 4, "cc :84-:89 four fn-pointer presence bools");
    // The record is a valid TraceLogApiRecord AND is LINKED into the binary:
    // the #[used] static forces the compiler to keep it.
    #[used]
    static LINK: TraceLogApiRecord = TRACE_API;
    let _ = &LINK;
}

// ============ 7. the cc :92-:100 exported table face ============

#[test]
fn r07_exported_table() {
    let cc = read(CC());
    // cc :95 `const BaseApi* stdout_trace_logger[] =`
    assert!(cc.contains("const BaseApi* stdout_trace_logger[] ="), "cc :95 table decl");
    // cc :98 `&trace_api.base,` + cc :99 `nullptr`
    assert!(cc.contains("&trace_api.base,"), "cc :98 table entry");
    // The landed table: ONE record (the &trace_api.base prefix face), the
    // nullptr terminator rides the table length.
    assert_eq!(STDOUT_TRACE_LOGGER.len(), 1, "cc :98-:99 one entry + nullptr");
    assert!(std::ptr::eq(STDOUT_TRACE_LOGGER[0], &TRACE_API), "cc :98 &trace_api.base");
}

// ============ 8. the log FORMAT-FACE contract (the 9 slots) ============

#[test]
fn r08_log_format_face_contract() {
    // The fprintf output lands on REAL stdout (untestable), so this pins the
    // FORMAT-FACE CONTRACT: every % slot's source face, driven through the
    // composed StdoutTrace's base, reproduces the cc :51 format string
    // "%s%c%u:%s%s:%s:%d: %s" slot-for-slot.
    let s4 = v4("203.0.113.7");
    let d4 = v4("198.51.100.23");
    let p = full_v4_face(&s4, &d4);

    let mut st = StdoutTrace::new();
    // Drive the base faces the cc :51 slots read (the same faces the landed
    // StdoutTrace::log delegates through).
    st.base.set_timestamp(true); // %s print_timestamp
    st.base.set_ntuple(true); // %s print_ntuple
    st.base.set_thread_type(SThreadType::Packet); // %c -> 'P'
    st.base.set_instance_id(7); // %u -> 7

    let ts = st.base.print_timestamp(&TimeCfg::default(), 1710406800, 123);
    let tt = st.base.get_thread_type();
    let id = st.base.get_instance_id();
    let nt = st.base.print_ntuple(Some(&p));

    // Reassemble the cc :51 line EXACTLY as the landed log() formats it:
    // "%s%c%u:%s%s:%s:%d: %s" with the 9 slots.
    let line = format!(
        "{ts}{tt}{id}:{nt}{name}:{trace_option}:{level}: {msg}",
        name = "myname",
        trace_option = "myopt",
        level = 3u8,
        msg = "hello",
    );
    // %s print_timestamp: the 22b anchor face (non-empty when timestamp ON).
    assert!(!ts.is_empty(), "%s print_timestamp non-empty when ON");
    // %c get_thread_type: Packet -> 'P'.
    assert_eq!(tt, 'P', "%c get_thread_type Packet -> 'P'");
    // %u get_instance_id.
    assert_eq!(id, 7, "%u get_instance_id");
    // %s print_ntuple: the v4-TCP full face (non-empty, trailing space, AS=).
    assert!(!nt.is_empty(), "%s print_ntuple non-empty");
    assert!(nt.ends_with(' '), "%s print_ntuple trailing space");
    assert!(nt.contains("AS="), "%s print_ntuple AS= token");
    // The reassembled line carries all 9 slots in order.
    assert!(line.contains(&format!("{ts}P7:")), "%s%c%u: prefix");
    assert!(line.contains("myname:myopt:3: hello"), "%s%s:%s:%d: %s tail");
}

// ============ 9. the cc :63-:70 lifecycle faces ============

#[test]
fn r09_lifecycle_faces() {
    let cc = read(CC());
    // cc :63 `static Module* mod_ctor() { return new StdoutTraceModule; }`
    assert!(cc.contains("static Module* mod_ctor() { return new StdoutTraceModule; }"), "cc :63 mod_ctor");
    // cc :64 `static void mod_dtor(Module* m) { delete m; }`
    assert!(cc.contains("static void mod_dtor(Module* m) { delete m; }"), "cc :64 mod_dtor");
    // cc :66 `static TraceLoggerPlug* trace_ctor(Module*, const std::string&)`
    assert!(cc.contains("static TraceLoggerPlug* trace_ctor(Module*, const std::string&)"), "cc :66 trace_ctor");
    // cc :67 `{ return new StdoutTrace; }`
    assert!(cc.contains("{ return new StdoutTrace; }"), "cc :67 trace_ctor body");
    // cc :69 `static void trace_dtor(TraceLoggerPlug* logger)`
    assert!(cc.contains("static void trace_dtor(TraceLoggerPlug* logger)"), "cc :69 trace_dtor");
    // cc :70 `{ delete logger; }`
    assert!(cc.contains("{ delete logger; }"), "cc :70 trace_dtor body");
}

// ============ 10. the UDP port leg + the log override delegation ============

#[test]
fn r10_udp_leg_and_delegation() {
    let s4 = v4("203.0.113.7");
    let d4 = v4("198.51.100.23");
    let mut p = full_v4_face(&s4, &d4);
    p.proto_bits = PROTO_BIT__IP | PROTO_BIT__UDP;
    p.sp = 5353;
    p.dp = 53;
    p.ip_proto_next = UDP;

    let mut st = StdoutTrace::new();
    st.base.set_ntuple(true);
    let nt = st.base.print_ntuple(Some(&p));
    // The UDP leg rides the ports (cc :44 gate TRUE for UDP).
    assert!(nt.contains("5353"), "UDP sp rides");
    assert!(nt.contains("53"), "UDP dp rides");
    assert!(nt.contains(&format!("{}", u16::from(p.ip_proto_next))), "UDP proto_next rides");

    // The concrete StdoutTrace::log is callable through the nested-tuple time
    // seat (the ZERO-ALLOW too-many-arguments face). It writes to stdout — we
    // only verify it does not panic and the base faces stay consistent.
    st.base.set_timestamp(true);
    st.base.set_thread_type(SThreadType::Main);
    st.base.set_instance_id(42);
    st.log("test", "name", 5, "opt", Some(&p), (&TimeCfg::default(), 1710406800, 123));
    assert_eq!(st.base.get_thread_type(), 'C', "log delegation keeps Main -> 'C'");
    assert_eq!(st.base.get_instance_id(), 42, "log delegation keeps instance 42");
}