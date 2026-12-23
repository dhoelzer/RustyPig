//! Parity twin of the row-33 id landing — the port of snort3
//! src/ips_options/ips_id.cc (198 L, md5
//! 15a88d71c662e9bb597c7f78d18bc40a) pinned against the landed module
//! src/ips_options/ips_id.rs + the ground text (runtime-read through the
//! 21c/22 posture — never include_str! of the ground).
//!
//! The row-33 claims this twin pins (all grep-proven against the landed set
//! — the claim-audit law, row 22):
//!  * THE ONLY ground body whose eval runs `config.eval(p->ptrs.ip_api.id())`
//!    (repo-wide grep of ips_options/*.cc for `config.eval(p->ptrs.ip_api
//!    .id())`: EXACTLY ONE hit, ips_id.cc:83 — ip.h :58 `uint32_t id() const;`,
//!    ip.cc :176-:189 the resolver). The cc:80 `!p->has_ip()` gate is NOT a
//!    first: fragbits (cc:320) and fragoffset (cc:80) gate the same way. The
//!    IP-header READ seat is the row-26 fragoffset ordinal (the FIRST
//!    LANDED/ported body to read the IP header at packet runtime) — NOT
//!    re-claimed here.
//!  * the DETECTION record (cc:179 OPT_TYPE_DETECTION) over the 19p seam
//!    with max_per_rule -1 (cc:180 `-1, 0,`, UNLIMITED per-rule id checks) +
//!    protos 0 (cc:180 `0,` — PROTO_BIT__NONE, the 20b/fragoffset/dsize
//!    zero-mask posture).
//!  * NOT first (claim-audit, row 22 law): the has_ip gate (fragbits cc:320
//!    / fragoffset cc:80), the IP-header read (row-26 fragoffset),
//!    ~range/PT_INTERVAL param (row-25 ack cc:97), RangeCheck-ctor (row-25
//!    ack cc:154-:157), -1 max_per_rule (20 ground bodies), API_OPTIONS seat.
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
use snort3::ips_options::ips_id::{
    id_ctor, id_default_config, id_dtor, mod_ctor, mod_dtor, IdEvalReadFace, IpIdModule,
    IpIdOption, IPS_ID_API_TABLE, ID_API, ID_RANGE, ID_S_HELP, ID_S_NAME,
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

/// cc:97 the `~range` Parameter (the s_params row 0) — bound onto a Value so
/// the cc:132 `assert(v.is("~range"))` debug_assert passes (the classtype.rs
/// :605 set_param precedent; Value::is reads the bound param name, value.rs
/// :181). The row-25 ack twin's TILDE_RANGE helper, re-declared for this row.
static TILDE_RANGE: Parameter =
    Parameter { name: Some("~range"), ptype: PtType::PtInterval, deflt: Some(ID_RANGE) };

/// Build a `~range`-bound Value (the cc:132 is("~range") gate face).
fn range_value(s: &str) -> Value {
    let mut v = Value::from_str(s);
    v.set_param(&TILDE_RANGE);
    v
}

// ---- r01: the ground body provenance (the row-33 identity pin) ----

#[test]
fn r01_ground_body_provenance() {
    // The ground body is ips_id.cc — 198 L, md5
    // 15a88d71c662e9bb597c7f78d18bc40a. NOTE: ips_id.h does NOT exist
    // (the .cc is SELF-CONTAINED — unlike vba_data/file_meta). Pin the
    // identity faces the ground text carries.
    let id = ground("ips_options/ips_id.cc");
    assert!(id.contains("class IpIdOption : public IpsOption")); // cc:37
    assert!(id.contains("class IpIdModule : public Module")); // cc:106
    assert!(id.contains("static const IpsApi id_api")); // cc:165
    assert!(id.contains("const BaseApi* ips_id[]")); // cc:193
    assert!(id.contains("IpIdOption::eval(Cursor&, Packet* p)")); // cc:76
    assert!(id.contains("#ifdef BUILDING_SO")); // cc:190 dialect gate
    assert!(id.contains("#ifdef HAVE_CONFIG_H")); // cc:20 dialect gate
    // the self-contained face: NO separate .h header exists for id.
    assert!(!std::path::Path::new(&format!("{}/ips_options/ips_id.h", SRC())).exists());
    // the cc:35 thread-local face: `static THREAD_LOCAL ProfileStats
    // ipIdPerfStats;` — the profiler seat (no RuleProfile Rust owner).
    assert!(id.contains("static THREAD_LOCAL ProfileStats ipIdPerfStats;")); // cc:35
}

// ---- r02: the name/help identity (the 19p/20b posture) ----

#[test]
fn r02_name_help_identity() {
    // cc:33 `#define s_name "id"` + cc:103-:104 the MULTI-LINE
    // `#define s_help \` + `"rule option to check the IP ID field"` (the
    // 19q-32 multi-line #define posture — the macro NAME line and the string
    // line are asserted SEPARATELY, never as one).
    let id = ground("ips_options/ips_id.cc");
    assert!(id.contains("#define s_name \"id\""));
    assert!(id.contains("#define s_help")); // cc:103 the macro-name line
    assert!(id.contains("\"rule option to check the IP ID field\"")); // cc:104 the string line

    assert_eq!(ID_S_NAME, "id");
    assert_eq!(ID_S_HELP, "rule option to check the IP ID field");
}

// ---- r03: the record presence faces (the 19p seam posture) ----

#[test]
fn r03_landed_id_api_presence() {
    // mod_ctor/mod_dtor/ctor/dtor SET — dtor=true rides the non-null dtor
    // (cc:186 `id_dtor,`); everything else nullptr at the pinned posture
    // (the 19p seam presence pattern, cc:181-:187).
    assert!(ID_API.mod_ctor && ID_API.mod_dtor); // cc:176-:177
    assert!(ID_API.ctor); // cc:185 id_ctor (real option-object ctor)
    assert!(ID_API.dtor); // cc:186 id_dtor
    assert!(!(ID_API.pinit || ID_API.pterm || ID_API.tinit || ID_API.tterm)); // cc:181-:184
    assert!(!ID_API.verify); // cc:187
}

// ---- r04: the PARAM'D module face (the 19a/19y posture) ----

#[test]
fn r04_landed_id_module_params() {
    // cc:109 `IpIdModule() : Module(s_name, s_help, s_params)` — the PARAM'D
    // module (the 19y classtype shape). The landed Module::new_params
    // installs the real s_params table, so get_parameters is
    // Some(ID_S_PARAMS) — a TWO-row table (the ~range param + the PT_MAX
    // sentinel), NOT the null sentinel.
    let m = IpIdModule::new();
    let params = m.base().get_parameters().expect("id module has a param table");
    assert_eq!(params.len(), 2); // cc:97 ~range + cc:100 PT_MAX sentinel
    assert_eq!(m.base().get_name(), Some(ID_S_NAME));
    assert_eq!(m.base().get_help(), Some(ID_S_HELP));
}

// ---- r05: the ctor/dtor faces (the 19p seam posture) ----

#[test]
fn r05_ctor_dtor_faces() {
    // cc:140-:148 mod_ctor/mod_dtor presence faces (the record's
    // mod_ctor/mod_dtor=true slots).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(ID_S_NAME));
    mod_dtor(m);

    // cc:154-:158 `id_ctor` -> `return new IpIdOption(m->data);` — the
    // RangeCheck-taking option ctor (the row-25 ack ordinal seat, NOT
    // re-claimed). The ground IGNORES the IpsInfo& (unnamed).
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let mut m = IpIdModule::new();
    // drive set() so the module data carries a resolved range, then ctor.
    let mut v = range_value("0<>5000");
    assert!(m.set("~range", &mut v));
    let opt = id_ctor(&m, &mut info);
    assert!(opt.is_some()); // cc:157 `return new IpIdOption(m->data);`
    let o = opt.expect("real option object");
    assert_eq!(o.base().get_name(), ID_S_NAME); // the cc:40 base identity
    // the ctor's config seat copies the module data (cc:40 `config(c)`).
    assert_eq!(o.config(), &m.data);

    // cc:160-:163 `id_dtor` -> `delete p;` — the drop presence face.
    id_dtor(o);
}

// ---- r06: the begin() reset face (cc:124-:128) ----

#[test]
fn r06_begin_resets_rangecheck() {
    // cc:124-:128 `bool IpIdModule::begin(...) { data.init(); return true; }`
    // — the ground RESETS the RangeCheck to the op=Max default on each rule
    // begin. The landed begin() rides the inherent (&mut self) face (the
    // 20a enable.rs :213 begin() precedent).
    let id = ground("ips_options/ips_id.cc");
    assert!(id.contains("bool IpIdModule::begin(const char*, int, SnortConfig*)"));
    assert!(id.contains("data.init();")); // cc:126

    let mut m = IpIdModule::new();
    // set a non-default range, then begin() must reset it to the default.
    let mut v = range_value("0<>5000");
    assert!(m.set("~range", &mut v));
    assert_ne!(m.data.op, RcOp::Max); // a resolved range is NOT the default
    assert!(m.begin("", 0)); // cc:127 `return true;`
    assert_eq!(m.data.op, RcOp::Max); // begin() reset to the op=Max default
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 0);
}

// ---- r07: the set() validate face (cc:130-:134, the OPEN-ENDED "0:" bound) ----

#[test]
fn r07_set_validates_against_range() {
    // cc:130-:134 `bool IpIdModule::set(const char*, Value& v,
    // SnortConfig*) { assert(v.is("~range")); return
    // data.validate(v.get_string(), RANGE); }` — the param-bind write face
    // over the cc:93 RANGE "0:" bound (the OPEN-ENDED ack posture: min=0,
    // NO ceiling — the u32 id field carries no useful upper bound, so it
    // diverges from dsize "0:65535" / fragoffset "0:8192").
    let id = ground("ips_options/ips_id.cc");
    assert!(id.contains("bool IpIdModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(id.contains("data.validate(v.get_string(), RANGE)")); // cc:133
    assert!(id.contains("#define RANGE \"0:\"")); // cc:93

    assert_eq!(ID_RANGE, "0:");

    // a VALID in-range value validates true; the resolved range carries the
    // bounds. The OPEN-ENDED "0:" bound means min=0 with NO upper check.
    let mut m = IpIdModule::new();
    let mut good = range_value("0<>5000");
    assert!(m.set("~range", &mut good)); // 5000 is within [0, ...)
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 5000); // "0<>5000" -> Lg op, min=0, max=5000

    // with NO ceiling, a huge id value still validates (the id-specific
    // OPEN-ENDED posture — contrast dsize "0:65535" which FAILS 0<>99999).
    let mut huge = range_value("0<>4294967295");
    assert!(m.set("~range", &mut huge)); // u32 ceiling — still within "0:"
    assert_eq!(m.data.max, 4294967295);
}

// ---- r08: the option-equality faces (cc:67-:74) ----

#[test]
fn r08_option_hash_and_eq() {
    // cc:56-:65 hash() combines config.hash() + IpsOption::hash() via
    // mix/finalize; cc:67-:74 operator== requires BOTH the base name equality
    // AND the config RangeCheck equality.
    let id = ground("ips_options/ips_id.cc");
    assert!(id.contains("uint32_t IpIdOption::hash() const"));
    assert!(id.contains("bool IpIdOption::operator==(const IpsOption& ips) const"));
    assert!(id.contains("return ( config == rhs.config );")); // cc:73 (PARATHIZED — ground-verified)

    // two options with the SAME config are equal; DIFFERENT configs differ.
    let same_a = IpIdOption::new(id_default_config());
    let same_b = IpIdOption::new(id_default_config());
    assert!(same_a.option_eq(same_b.base(), same_b.config()));
    // the hash faces are deterministic (same config => same hash).
    assert_eq!(same_a.hash(), same_b.hash());

    let mut cfg = id_default_config();
    let v = range_value("0<>5000");
    assert!(cfg.validate(v.get_string(), Some(ID_RANGE.as_bytes())));
    let diff = IpIdOption::new(cfg);
    assert!(!same_a.option_eq(diff.base(), diff.config()));
}

// ---- r09: the eval runtime provenance (ground packet.h/ip.h faces) ----

#[test]
fn r09_eval_runtime_provenance() {
    // The cc:80-:83 eval legs read faces the repo has NOT landed (the Packet
    // / IpApi owners never land before row 20). Pin the ground packet.h /
    // ip.h / ip.cc faces here so the row-scoped read face stays tied to its
    // ground provenance.
    let packet_h = ground("protocols/packet.h");
    assert!(packet_h.contains("bool has_ip() const")); // packet.h :193 the gate face
    assert!(packet_h.contains("{ return ptrs.ip_api.is_ip(); }")); // packet.h :194

    let ip_h = ground("protocols/ip.h");
    assert!(ip_h.contains("uint32_t id() const;")); // ip.h :58 the u32 id face

    let ip_cc = ground("protocols/ip.cc");
    assert!(ip_cc.contains("uint32_t IpApi::id() const")); // ip.cc :176 the resolver
    // ip.cc :176-:189: IAT_4 reads IP4Hdr::id(), IAT_6 reads the inner
    // IP6Frag::id(), else 0 — pin the resolver branch faces.
    assert!(ip_cc.contains("return (uint32_t)((const IP4Hdr*)iph)->id();"));
    assert!(ip_cc.contains("const IP6Frag* const frag_hdr = layer::get_inner_ip6_frag();"));

    // the cc:80 gate is `if (!p->has_ip())` and the cc:83 eval runs
    // `config.eval(p->ptrs.ip_api.id())` — pin the ground lines.
    let id = ground("ips_options/ips_id.cc");
    assert!(id.contains("if (!p->has_ip())")); // cc:80
    assert!(id.contains("config.eval(p->ptrs.ip_api.id())")); // cc:83
}

// ---- r10: THE HEADLINE PIN — the ONLY eval body running config.eval(ip_api.id()) ----

#[test]
fn r10_only_body_running_config_eval_id() {
    // THE ONLY ground body whose eval runs `config.eval(p->ptrs.ip_api.id())`:
    // cc:83. The has_ip gate is NOT a first (fragbits cc:320 / fragoffset
    // cc:80 gate the same way — claim-audit law, row 22).
    let id = ground("ips_options/ips_id.cc");
    assert!(id.contains("if ( config.eval(p->ptrs.ip_api.id()) )")); // cc:83 the id eval
    assert!(id.contains("return MATCH;")); // cc:84
    assert!(id.contains("return NO_MATCH;")); // cc:81/86

    // the shared-gate faces (the NOT-a-first claim-audit pins).
    let fragbits = ground("ips_options/ips_fragbits.cc");
    assert!(fragbits.contains("if ( !p->has_ip() )")); // fragbits cc:320
    let fragoffset = ground("ips_options/ips_fragoffset.cc");
    assert!(fragoffset.contains("if (!p->has_ip())")); // fragoffset cc:80

    // the landed eval rides the IdEvalReadFace: a no-IP packet => NO_MATCH
    // (the gate); an IP packet whose id is in-range => MATCH; out-of-range
    // => NO_MATCH.
    let mut cfg = id_default_config();
    let v = range_value("0<>5000");
    assert!(cfg.validate(v.get_string(), Some(ID_RANGE.as_bytes())));
    let opt = IpIdOption::new(cfg);
    let mut cursor = Cursor::default();

    // !has_ip => NO_MATCH (cc:80-:81 the gate).
    let no_ip = IdEvalReadFace { has_ip: false, id: 300 };
    assert!(matches!(opt.eval(&mut cursor, &no_ip), EvalStatus::NoMatch));

    // has_ip, id in-range => MATCH (cc:83-:84).
    let clean = IdEvalReadFace { has_ip: true, id: 300 };
    assert!(matches!(opt.eval(&mut cursor, &clean), EvalStatus::Match));

    // has_ip, id out-of-range => NO_MATCH (cc:86).
    let big = IdEvalReadFace { has_ip: true, id: 6000 };
    assert!(matches!(opt.eval(&mut cursor, &big), EvalStatus::NoMatch));
}

// ---- r11: the ~range/PT_INTERVAL param seat — row-25 ordinal, NOT reclaimed ----

#[test]
fn r11_range_param_is_row25_ordinal_not_reclaimed() {
    // The `~range` / PT_INTERVAL param seat is the row-25 ack ordinal (cc:97
    // — PT_INTERVAL appears in NO landed param table pre-row-25). id lands
    // the SAME param shape (cc:97) but does NOT claim the first ordinal.
    let id = ground("ips_options/ips_id.cc");
    assert!(id.contains("\"~range\", Parameter::PT_INTERVAL, RANGE, nullptr,")); // cc:97
    assert!(id.contains("static const Parameter s_params[]")); // cc:95

    // the landed param table: row 0 is the ~range PT_INTERVAL param with the
    // cc:93 RANGE "0:" default; row 1 is the PT_MAX sentinel.
    let m = IpIdModule::new();
    let params = m.base().get_parameters().expect("id module has a param table");
    assert_eq!(params.len(), 2);
    let p0 = &params[0];
    assert_eq!(p0.name, Some("~range"));
    assert_eq!(p0.ptype, snort3::framework::parameter::Type::PtInterval);
    assert_eq!(p0.deflt, Some(ID_RANGE)); // cc:97 `RANGE` = "0:" (OPEN-ENDED)
    let p1 = &params[1];
    assert_eq!(p1.name, None); // cc:100 sentinel
    assert_eq!(p1.ptype, snort3::framework::parameter::Type::PtMax);
}

// ---- r12: the RangeCheck-ctor seat — row-25 ordinal, NOT reclaimed ----

#[test]
fn r12_rangecheck_ctor_is_row25_ordinal_not_reclaimed() {
    // THE FIRST landed option ctor taking the module's RangeCheck is the
    // row-25 ack ordinal (cc:154-:158 `return new IpIdOption(m->data);`).
    // id lands the SAME ctor shape (cc:154-:158) but does NOT claim the
    // first ordinal.
    let id = ground("ips_options/ips_id.cc");
    assert!(id.contains("static IpsOption* id_ctor(Module* p, IpsInfo&)")); // cc:154
    assert!(id.contains("return new IpIdOption(m->data);")); // cc:157
    assert!(id.contains("RangeCheck config;")); // cc:49 the option seat
    assert!(id.contains("IpIdOption(const RangeCheck& c) : IpsOption(s_name), config(c)")); // cc:40

    // the landed ctor carries the module data copy through config().
    let mut m = IpIdModule::new();
    let mut v = range_value("0<>5000");
    assert!(m.set("~range", &mut v));
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let o = id_ctor(&m, &mut info).expect("real option object");
    assert_eq!(o.config(), &m.data); // the config seat copies the module data
    assert_eq!(o.config().min, 0);
    assert_eq!(o.config().max, 5000);
}

// ---- r13: the record identity — the divergent seats vs the fleet ----

#[test]
fn r13_export_table_and_record_identity() {
    // cc:190-:198 the `const BaseApi* ips_id[]` export (the #else arm;
    // the BUILDING_SO arm folds to the same face) — the 19p IpsApiTable
    // deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_ID_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_ID_API_TABLE[0], &ID_API));

    let id = ground("ips_options/ips_id.cc");
    let rec: &IpsApiRecord = &ID_API;
    assert_eq!(rec.name, "id");

    // (a) opt_type: DETECTION (cc:179) — the record seat.
    assert_eq!(ID_API.opt_type, 1); // OPT_TYPE_DETECTION
    assert!(id.contains("OPT_TYPE_DETECTION,"));

    // (b) max_per_rule: -1 (cc:180 `-1, 0,`) — UNLIMITED per-rule id checks.
    assert_eq!(ID_API.max_per_rule, -1);
    assert!(id.contains("-1, 0,"));

    // (c) protos: PROTO_BIT__NONE (cc:180 `0,`) — 0x000000, the 20b
    // raw_data zero-mask posture (id is protocol-agnostic).
    assert_eq!(ID_API.protos, snort3::detection::rtn_checks::PROTO_BIT__NONE);
    assert_eq!(ID_API.protos, 0x000000);

    // divergence vs the row-30 icode / row-31 itype siblings: those ride the
    // SHARED ICMP mask (PROTO_BIT__ICMP); id rides PROTO_BIT__NONE (0).
    // CONVERGENCE vs the row-32 dsize / row-26 fragoffset siblings: those
    // also ride PROTO_BIT__NONE (0) + -1 max_per_rule.
    use snort3::ips_options::ips_icode::ICODE_API;
    use snort3::ips_options::ips_itype::ITYPE_API;
    assert_ne!(ID_API.protos, ICODE_API.protos); // NONE vs ICMP mask
    assert_ne!(ID_API.protos, ITYPE_API.protos); // NONE vs ICMP mask
    assert_eq!(ID_API.max_per_rule, ICODE_API.max_per_rule); // both -1
    assert_eq!(ID_API.max_per_rule, ITYPE_API.max_per_rule); // both -1

    use snort3::ips_options::ips_dsize::DSIZE_API;
    use snort3::ips_options::ips_fragoffset::FRAGOFFSET_API;
    assert_eq!(ID_API.protos, DSIZE_API.protos); // both NONE
    assert_eq!(ID_API.protos, FRAGOFFSET_API.protos); // both NONE
    assert_eq!(ID_API.max_per_rule, DSIZE_API.max_per_rule); // both -1
    assert_eq!(ID_API.max_per_rule, FRAGOFFSET_API.max_per_rule); // both -1
}

// ---- r14: the record-vs-ground slot identity (cc:165-:188) ----

#[test]
fn r14_landed_record_matches_ground() {
    // cc:165-:188 the record head — pinned field-for-field against the ground
    // text + the landed record.
    let id = ground("ips_options/ips_id.cc");
    assert!(id.contains("PT_IPS_OPTION,")); // cc:168
    assert!(id.contains("sizeof(IpsApi),")); // cc:169 (probe pin, NOT Rust size_of)
    assert!(id.contains("IPSAPI_VERSION,")); // cc:170
    assert!(id.contains("API_OPTIONS,")); // cc:173
    assert!(id.contains("s_name,")); // cc:174
    assert!(id.contains("s_help,")); // cc:175
    assert!(id.contains("mod_ctor,")); // cc:176
    assert!(id.contains("mod_dtor")); // cc:177

    // the landed record slots (the 19p seam constants).
    assert_eq!(ID_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(ID_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(ID_API.size, 136); // the sizeof(IpsApi) probe pin
    assert_eq!(ID_API.version, 0); // cc:171
    assert_eq!(ID_API.max_per_rule, -1); // cc:180

    // the export-table name identity (cc:193 `const BaseApi* ips_id[]`)
    assert!(id.contains("const BaseApi* ips_id[]"));
    assert_eq!(ID_API.name, "id");
}

// ---- r15: the RangeCheck default + eval semantics (framework/range) ----

#[test]
fn r15_rangecheck_default_and_eval() {
    // The cc:121 `RangeCheck data;` member default-constructs to the
    // op=Max/min=0/max=0 posture (range.rs :47); the cc:83 `config.eval(...)`
    // rides the landed RangeCheck::eval(i64) face (range.rs :290).
    let range_h = ground("framework/range.h");
    assert!(range_h.contains("bool eval(int64_t) const")); // range.h :56
    assert!(range_h.contains("void init();")); // range.h :52

    // the default config: op=Max, eval => false (a bare "0:" bound is unset).
    let def = id_default_config();
    assert_eq!(def.op, RcOp::Max);
    assert_eq!(def.min, 0);
    assert_eq!(def.max, 0);
    assert!(!def.eval(3)); // RcOp::Max => false (range.rs :300)

    // a resolved range evaluates correctly: [0,5000] accepts 300, rejects 6000.
    let mut cfg = id_default_config();
    let v = range_value("0<>5000");
    assert!(cfg.validate(v.get_string(), Some(ID_RANGE.as_bytes())));
    assert!(cfg.eval(300));
    assert!(!cfg.eval(6000));

    // the u32 id widens losslessly into the i64 eval face (the cc:83
    // u32 -> int64_t ground call): a large u32 value strictly inside the
    // "0<>4294967295" range evals true against an OPEN-ENDED "0:" bound.
    // NOTE: Lg is STRICT-between (min < c < max), so the ceiling value
    // itself does NOT eval true (the standing Lg lesson) — test strictly
    // inside.
    let mut cfg2 = id_default_config();
    let v2 = range_value("0<>4294967295");
    assert!(cfg2.validate(v2.get_string(), Some(ID_RANGE.as_bytes())));
    assert!(cfg2.eval(4000000000u32 as i64)); // strictly inside the u32 range
    assert!(cfg2.eval(1u32 as i64)); // the low seat, strictly inside
    assert!(!cfg2.eval(4294967295u32 as i64)); // the ceiling itself: Lg is STRICT (excluded)
}