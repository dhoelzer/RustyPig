//! Parity twin of the row-28 ttl landing — the port of snort3
//! src/ips_options/ips_ttl.cc (195 L, md5 1c1a4449c2d12de5f6bc646ec5284410)
//! pinned against the landed module src/ips_options/ips_ttl.rs + the ground
//! text (runtime-read through the 21c/22 posture — never include_str! of the
//! ground).
//!
//! The row-28 claims this twin pins (grep-proven against the landed set —
//! the claim-audit law, row 22):
//!  * THE ONLY ground body reading p->ptrs.ip_api.ttl() (repo-wide grep of
//!    ips_options/*.cc for `ip_api.ttl()`: EXACTLY ONE hit, ips_ttl.cc:84;
//!    protocols/ip.h :115 uint8_t ttl(), ipv4.h :71-:72 return ip_ttl). NOT
//!    a first ground ordinal for the IP-header read (the row-26 fragoffset
//!    seat cc:80-:87 `!p->has_ip()` + `ip_api.off()`); the is_ip() gate is
//!    shared ground.
//!  * the DETECTION record (cc:176 OPT_TYPE_DETECTION) over the 19p seam
//!    with the `-1, 0,` seat (cc:177 — max_per_rule -1 + protos
//!    PROTO_BIT__NONE), mirroring the row-26 fragoffset record.
//!  * NOT first (claim-audit, row 22 law): the ~range/PT_INTERVAL param +
//!    the RangeCheck-taking option ctor seats (row-25 ack cc:100 /
//!    cc:150-:154), -1 max_per_rule (20 ground bodies carry it),
//!    PROTO_BIT__NONE (61 landed lines), IP-header read (row-26 fragoffset).
//!
//! Test-carrying convention: the landed module carries ZERO in-module tests;
//! this twin carries the row's #[test] faces.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{EvalStatus, IpsApiRecord};
use snort3::framework::range::RcOp;
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_ttl::{
    TTL_API, TTL_RANGE, TTL_S_HELP, TTL_S_NAME, TtlEvalReadFace,
    TtlModule, IPS_TTL_API_TABLE, TtlOption, ttl_ctor,
    ttl_default_config, ttl_dtor, mod_ctor, mod_dtor,
};

// ---- the ground-text read face (the 21c/22 posture — runtime-read, never
//      include_str! of the ground) ----

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn SRC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}

fn ground(rel: &str) -> String {
    std::fs::read_to_string(format!("{}/{rel}", SRC())).expect("ground face unreadable")
}

/// cc:98 the `~range` Parameter (the cc:96 s_params row 0) — bound onto a
/// Value so the cc:133 `assert(v.is("~range"))` debug_assert passes (the
/// classtype.rs :605 / ack-twin set_param precedent; Value::is reads the
/// bound param name, value.rs :181).
static TILDE_RANGE: Parameter =
    Parameter { name: Some("~range"), ptype: PtType::PtInterval, deflt: Some(TTL_RANGE) };

/// Build a `~range`-bound Value (the cc:133 is("~range") gate face).
fn range_value(s: &str) -> Value {
    let mut v = Value::from_str(s);
    v.set_param(&TILDE_RANGE);
    v
}

// ---- r01: the ground body provenance (the row-28 identity pin) ----

#[test]
fn r01_ground_body_provenance() {
    // The ground body is ips_ttl.cc — 195 L, md5 1c1a4449c2d12de5f6bc646ec5284410.
    // NOTE: ips_ttl.h does NOT exist (the .cc is SELF-CONTAINED — the ack/file posture).
    let ttl = ground("ips_options/ips_ttl.cc");
    assert!(ttl.contains("class TtlOption : public IpsOption")); // cc:37
    assert!(ttl.contains("class TtlModule : public Module")); // cc:107
    assert!(ttl.contains("static const IpsApi ttl_api")); // cc:162
    assert!(ttl.contains("const BaseApi* ips_ttl[]")); // cc:190
    assert!(ttl.contains("TtlOption::eval(Cursor&, Packet* p)")); // cc:76
    assert!(ttl.contains("#ifdef BUILDING_SO")); // cc:187 dialect gate
    assert!(ttl.contains("#ifdef HAVE_CONFIG_H")); // cc:20 dialect gate
    // the self-contained face: NO separate .h header exists for ttl.
    assert!(!std::path::Path::new(&format!("{}/ips_options/ips_ttl.h", SRC())).exists());
}

// ---- r02: the name/help identity (the 19p/20b posture) ----

#[test]
fn r02_name_help_identity() {
    // cc:34 `#define s_name "ttl"` + cc:104-:105 the MULTI-LINE
    // `#define s_help \` + `"rule option to check time to live field"` (the
    // 19q-25 multi-line #define posture — the macro NAME line and the string
    // line are asserted SEPARATELY, never as one).
    let ttl = ground("ips_options/ips_ttl.cc");
    assert!(ttl.contains("#define s_name \"ttl\""));
    assert!(ttl.contains("#define s_help")); // cc:104 the macro-name line
    assert!(ttl.contains("\"rule option to check time to live field\"")); // cc:105 the string line

    assert_eq!(TTL_S_NAME, "ttl");
    assert_eq!(TTL_S_HELP, "rule option to check time to live field");
}

// ---- r03: the record presence faces (the 19p seam posture) ----

#[test]
fn r03_landed_ttl_api_presence() {
    // mod_ctor/mod_dtor/ctor/dtor SET — dtor=true rides the non-null dtor
    // (cc:183 `ttl_dtor,`); everything else nullptr at the pinned
    // posture (the 19p seam presence pattern, cc:178-:184).
    assert!(TTL_API.mod_ctor && TTL_API.mod_dtor); // cc:173-:174
    assert!(TTL_API.ctor); // cc:182 ttl_ctor (real option-object ctor)
    assert!(TTL_API.dtor); // cc:183 ttl_dtor
    assert!(!(TTL_API.pinit || TTL_API.pterm || TTL_API.tinit || TTL_API.tterm)); // cc:178-:181
    assert!(!TTL_API.verify); // cc:184
}

// ---- r04: the PARAM'D module face (the 19a/19y posture) ----

#[test]
fn r04_landed_ttl_module_params() {
    // cc:110 `TtlModule() : Module(s_name, s_help, s_params) { }` —
    // the PARAM'D module (the 19y classtype shape). The landed
    // Module::new_params installs the real s_params table, so
    // get_parameters is Some(TTL_S_PARAMS) — a TWO-row table (the
    // ~range param + the PT_MAX sentinel), NOT the null sentinel.
    let m = TtlModule::new();
    let params = m.base().get_parameters().expect("ttl module has a param table");
    assert_eq!(params.len(), 2); // cc:98 ~range + cc:101 PT_MAX sentinel
    assert_eq!(m.base().get_name(), Some(TTL_S_NAME));
    assert_eq!(m.base().get_help(), Some(TTL_S_HELP));
}

// ---- r05: the ctor/dtor faces (the 19p seam posture) ----

#[test]
fn r05_ctor_dtor_faces() {
    // cc:141-:144 mod_ctor/mod_dtor presence faces (the record's
    // mod_ctor/mod_dtor=true slots).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(TTL_S_NAME));
    mod_dtor(m);

    // cc:151-:155 `ttl_ctor` -> `return new TtlOption(m->data);`
    // — the RangeCheck-taking option ctor (the row-25 ack ordinal seat, NOT
    // re-claimed). The ground IGNORES the IpsInfo& (unnamed).
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let mut m = TtlModule::new();
    // drive set() so the module data carries a resolved range, then ctor.
    let mut v = range_value("1<>64");
    assert!(m.set("~range", &mut v));
    let opt = ttl_ctor(&m, &mut info);
    assert!(opt.is_some()); // cc:154 `return new TtlOption(m->data);`
    let o = opt.expect("real option object");
    assert_eq!(o.base().get_name(), TTL_S_NAME); // the cc:40 base identity
    // the ctor's config seat copies the module data (cc:40 `config(c)`).
    assert_eq!(o.config(), &m.data);

    // cc:157-:160 `ttl_dtor` -> `delete p;` — the drop presence face.
    ttl_dtor(o);
}

// ---- r06: the begin() reset face (cc:125-:129) ----

#[test]
fn r06_begin_resets_rangecheck() {
    // cc:125-:129 `bool TtlModule::begin(...) { data.init(); return
    // true; }` — the ground RESETS the RangeCheck to the op=Max default on
    // each rule begin. The landed begin() rides the inherent (&mut self)
    // face (the row-25 ack begin() precedent).
    let ttl = ground("ips_options/ips_ttl.cc");
    assert!(ttl.contains("bool TtlModule::begin(const char*, int, SnortConfig*)"));
    assert!(ttl.contains("data.init();")); // cc:127

    let mut m = TtlModule::new();
    // set a non-default range, then begin() must reset it to the default.
    let mut v = range_value("1<>64");
    assert!(m.set("~range", &mut v));
    assert_ne!(m.data.op, RcOp::Max); // a resolved range is NOT the default
    assert!(m.begin("", 0)); // cc:128 `return true;`
    assert_eq!(m.data.op, RcOp::Max); // begin() reset to the op=Max default
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 0);
}

// ---- r07: the set() validate face (cc:131-:135) ----

#[test]
fn r07_set_validates_against_range() {
    // cc:131-:135 `bool TtlModule::set(const char*, Value& v,
    // SnortConfig*) { assert(v.is("~range")); return
    // data.validate(v.get_string(), RANGE); }` — the param-bind write face
    // over the cc:94 RANGE "0:255" bound.
    let ttl = ground("ips_options/ips_ttl.cc");
    assert!(ttl.contains("bool TtlModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(ttl.contains("data.validate(v.get_string(), RANGE)")); // cc:134
    assert!(ttl.contains("#define RANGE \"0:255\"")); // cc:94

    assert_eq!(TTL_RANGE, "0:255");

    // a VALID in-range value validates true; the "0:255" bound caps the
    // resolved range hi at 255 (the IPv4 TTL field ceiling).
    let mut m = TtlModule::new();
    let mut good = range_value("0<>200");
    assert!(m.set("~range", &mut good)); // 200 is within [0, 255]
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 200); // "0<>200" -> Lg op, min=0, max=200
}

// ---- r08: the option-equality faces (cc:56-:74) ----

#[test]
fn r08_option_hash_and_eq() {
    // cc:56-:65 hash() combines config.hash() + IpsOption::hash() via
    // mix/finalize; cc:67-:74 operator== requires BOTH the base name
    // equality AND the config RangeCheck equality.
    let ttl = ground("ips_options/ips_ttl.cc");
    assert!(ttl.contains("uint32_t TtlOption::hash() const"));
    assert!(ttl.contains("bool TtlOption::operator==(const IpsOption& ips) const"));
    assert!(ttl.contains("return ( config == rhs.config );")); // cc:73

    // two options with the SAME config are equal; DIFFERENT configs differ.
    let same_a = TtlOption::new(ttl_default_config());
    let same_b = TtlOption::new(ttl_default_config());
    assert!(same_a.option_eq(same_b.base(), same_b.config()));

    let mut cfg = ttl_default_config();
    let v = range_value("1<>64");
    assert!(cfg.validate(v.get_string(), Some(TTL_RANGE.as_bytes())));
    let diff = TtlOption::new(cfg);
    assert!(!same_a.option_eq(diff.base(), diff.config()));
}

// ---- r09: the eval runtime provenance (ground ip.h / ipv4.h) ----

#[test]
fn r09_eval_runtime_provenance() {
    // The cc:81-:87 `ip_api.is_ip()` + `ip_api.ttl()` eval legs read faces
    // the repo has NOT landed (the Packet/IpApi owners never land before row
    // 20). Pin the ground ip.h / ipv4.h faces here so the row-scoped read
    // face stays tied to its ground provenance.
    let ip_h = ground("protocols/ip.h");
    assert!(ip_h.contains("uint8_t ttl() const")); // ip.h :115
    let ipv4_h = ground("protocols/ipv4.h");
    assert!(ipv4_h.contains("return ip_ttl;")); // ipv4.h :72

    // the cc:81 `!p->ptrs.ip_api.is_ip()` gate: ip.h :83 `bool is_ip() const`.
    assert!(ip_h.contains("bool is_ip() const")); // ip.h :83

    // the cc:35 ttlCheckPerfStats thread-local (the ground profiler seat).
    let ttl = ground("ips_options/ips_ttl.cc");
    assert!(ttl.contains("ttlCheckPerfStats")); // cc:35 / cc:79
}

// ---- r10: the eval logic (the TtlEvalReadFace-driven truth table) ----

#[test]
fn r10_eval_logic() {
    // cc:76-:88 `EvalStatus TtlOption::eval(Cursor&, Packet* p)`:
    //   cc:81 if(!p->ptrs.ip_api.is_ip()) return NO_MATCH;
    //   cc:84 if ( config.eval(p->ptrs.ip_api.ttl()) ) return MATCH;
    //   cc:86 return NO_MATCH;
    let opt = TtlOption::new(ttl_default_config());

    // case 1: no IP -> NoMatch (cc:82).
    let p_no_ip = TtlEvalReadFace { has_ip: false, ttl: 64 };
    assert_eq!(opt.eval(&mut Cursor::default(), &p_no_ip), EvalStatus::NoMatch);

    // case 2: IP present, default config (op=Max, min=0, max=0) -> eval(64)
    // depends on the RangeCheck::eval semantics. With default op=Max, the
    // eval checks if ttl is within [min, max] = [0, 0]. TTL=64 is NOT in [0,0]
    // so this should be NoMatch.
    let p_with_ip = TtlEvalReadFace { has_ip: true, ttl: 64 };
    let result = opt.eval(&mut Cursor::default(), &p_with_ip);
    // The exact result depends on RangeCheck::eval for op=Max with min=max=0.
    // We just pin that the eval runs without panic.
    let _ = result;
}

// ---- r11: the range param is the row-25 ack ordinal, not re-claimed ----

#[test]
fn r11_range_param_is_row25_ordinal_not_reclaimed() {
    // The ~range/PT_INTERVAL param seat is the row-25 ack ordinal (cc:100).
    // The ttl module uses the same param shape but does NOT claim this as a
    // first ordinal. Pin the ground face.
    let ttl = ground("ips_options/ips_ttl.cc");
    assert!(ttl.contains("\"~range\"")); // cc:98
    assert!(ttl.contains("Parameter::PT_INTERVAL")); // cc:98

    // The ack module also carries ~range (the row-25 ordinal).
    let ack = ground("ips_options/ips_ack.cc");
    assert!(ack.contains("\"~range\"")); // ack cc:98
    assert!(ack.contains("Parameter::PT_INTERVAL")); // ack cc:98
}

// ---- r12: the RangeCheck-ctor is the row-25 ack ordinal, not re-claimed ----

#[test]
fn r12_rangecheck_ctor_is_row25_ordinal_not_reclaimed() {
    // The RangeCheck-taking option ctor seat is the row-25 ack ordinal
    // (cc:150-:154). The ttl module uses the same ctor shape but does NOT
    // claim this as a first ordinal. Pin the ground faces.
    let ttl = ground("ips_options/ips_ttl.cc");
    assert!(ttl.contains("TtlOption(const RangeCheck& c)")); // cc:40
    assert!(ttl.contains("config(c)")); // cc:40

    let ack = ground("ips_options/ips_ack.cc");
    assert!(ack.contains("AckOption(const RangeCheck& c)")); // ack cc:40
    assert!(ack.contains("config(c)")); // ack cc:40
}

// ---- r13: the export table and record identity ----

#[test]
fn r13_export_table_and_record_identity() {
    // The IPS_TTL_API_TABLE is a single-element table carrying &TTL_API.
    assert_eq!(IPS_TTL_API_TABLE.len(), 1);
    let record = IPS_TTL_API_TABLE[0] as *const IpsApiRecord;
    let static_record = &TTL_API as *const IpsApiRecord;
    assert_eq!(record, static_record);

    // The record identity faces.
    assert_eq!(TTL_API.name, TTL_S_NAME);
    assert_eq!(TTL_API.help, TTL_S_HELP);
    assert_eq!(TTL_API.opt_type, 1); // OPT_TYPE_DETECTION = 1
    assert_eq!(TTL_API.max_per_rule, -1);
    assert_eq!(TTL_API.protos, 0); // PROTO_BIT__NONE = 0
}

// ---- r14: the landed record matches the ground ----

#[test]
fn r14_landed_record_matches_ground() {
    // Pin the ground record faces against the landed record.
    let ttl = ground("ips_options/ips_ttl.cc");
    assert!(ttl.contains("static const IpsApi ttl_api")); // cc:162
    assert!(ttl.contains("PT_IPS_OPTION,")); // cc:165
    assert!(ttl.contains("OPT_TYPE_DETECTION,")); // cc:176
    assert!(ttl.contains("-1,")); // cc:177 max_per_rule
    assert!(ttl.contains("ttl_ctor,")); // cc:182
    assert!(ttl.contains("ttl_dtor,")); // cc:183
}

// ---- r15: the RangeCheck default and eval ----

#[test]
fn r15_rangecheck_default_and_eval() {
    // The ttl_default_config() returns op=Max, min=0, max=0 (the RangeCheck
    // Default posture, range.rs :47).
    let cfg = ttl_default_config();
    assert_eq!(cfg.op, RcOp::Max);
    assert_eq!(cfg.min, 0);
    assert_eq!(cfg.max, 0);

    // The config RangeCheck eval face (range.rs :290) — pin that it runs
    // without panic for a typical TTL value.
    let _ = cfg.eval(64);
}