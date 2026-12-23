//! Parity twin of the row-26 fragoffset landing — the port of snort3
//! src/ips_options/ips_fragoffset.cc (195 L, md5
//! 1bce9022d591ad3946c5c00d2db8542b) pinned against the landed module
//! src/ips_options/ips_fragoffset.rs + the ground text (runtime-read
//! through the 21c/22 posture — never include_str! of the ground).
//!
//! The row-26 claims this twin pins (grep-proven against the landed set —
//! the claim-audit law, row 22):
//!  * THE FIRST LANDED/ported option body to read the IP header at packet
//!    runtime (cc:80-:87 `!p->has_ip()` + `p->ptrs.ip_api.off()` — repo-wide
//!    grep: `ip_api.off()` appears in EXACTLY ONE ground body,
//!    ips_fragoffset.cc; NO prior landed body reads p->ptrs.ip_api). NOT a
//!    first ground ordinal: ground ips_fragbits.cc / ips_id.cc also gate on
//!    p->has_ip() (ips_id.cc reads ip_api.id()), both DETECTION.
//!  * the DETECTION record (cc:176 OPT_TYPE_DETECTION) over the 19p seam
//!    with the `-1, 0,` seat (cc:177 — max_per_rule -1 + protos
//!    PROTO_BIT__NONE), mirroring the row-25 ack record's -1 seat but with
//!    the NONE protos mask (NOT the ack TCP mask).
//!  * NOT first (claim-audit, row 22 law): the ~range/PT_INTERVAL param +
//!    the RangeCheck-taking option ctor seats (row-25 ack cc:100 /
//!    cc:150-:154), -1 max_per_rule (20 ground bodies carry it),
//!    PROTO_BIT__NONE (6 landed records), API_OPTIONS seat.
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
use snort3::ips_options::ips_fragoffset::{
    FRAGOFFSET_API, FRAGOFFSET_RANGE, FRAGOFFSET_S_HELP, FRAGOFFSET_S_NAME, FragOffsetEvalReadFace,
    FragOffsetModule, IPS_FRAGOFFSET_API_TABLE, FragOffsetOption, fragoffset_ctor,
    fragoffset_default_config, fragoffset_dtor, mod_ctor, mod_dtor,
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
    Parameter { name: Some("~range"), ptype: PtType::PtInterval, deflt: Some(FRAGOFFSET_RANGE) };

/// Build a `~range`-bound Value (the cc:133 is("~range") gate face).
fn range_value(s: &str) -> Value {
    let mut v = Value::from_str(s);
    v.set_param(&TILDE_RANGE);
    v
}

// ---- r01: the ground body provenance (the row-26 identity pin) ----

#[test]
fn r01_ground_body_provenance() {
    // The ground body is ips_fragoffset.cc — 195 L, md5
    // 1bce9022d591ad3946c5c00d2db8542b. NOTE: ips_fragoffset.h does NOT
    // exist (the .cc is SELF-CONTAINED — the ack/file posture). Pin the
    // identity faces the ground text carries.
    let fo = ground("ips_options/ips_fragoffset.cc");
    assert!(fo.contains("class FragOffsetOption : public IpsOption")); // cc:37
    assert!(fo.contains("class FragOffsetModule : public Module")); // cc:107
    assert!(fo.contains("static const IpsApi fragoffset_api")); // cc:162
    assert!(fo.contains("const BaseApi* ips_fragoffset[]")); // cc:190
    assert!(fo.contains("FragOffsetOption::eval(Cursor&, Packet* p)")); // cc:76
    assert!(fo.contains("#ifdef BUILDING_SO")); // cc:187 dialect gate
    assert!(fo.contains("#ifdef HAVE_CONFIG_H")); // cc:20 dialect gate
    // the self-contained face: NO separate .h header exists for fragoffset.
    assert!(!std::path::Path::new(&format!("{}/ips_options/ips_fragoffset.h", SRC())).exists());
}

// ---- r02: the name/help identity (the 19p/20b posture) ----

#[test]
fn r02_name_help_identity() {
    // cc:33 `#define s_name "fragoffset"` + cc:104-:105 the MULTI-LINE
    // `#define s_help \` + `"rule option to test IP frag offset"` (the
    // 19q-25 multi-line #define posture — the macro NAME line and the string
    // line are asserted SEPARATELY, never as one).
    let fo = ground("ips_options/ips_fragoffset.cc");
    assert!(fo.contains("#define s_name \"fragoffset\""));
    assert!(fo.contains("#define s_help")); // cc:104 the macro-name line
    assert!(fo.contains("\"rule option to test IP frag offset\"")); // cc:105 the string line

    assert_eq!(FRAGOFFSET_S_NAME, "fragoffset");
    assert_eq!(FRAGOFFSET_S_HELP, "rule option to test IP frag offset");
}

// ---- r03: the record presence faces (the 19p seam posture) ----

#[test]
fn r03_landed_fragoffset_api_presence() {
    // mod_ctor/mod_dtor/ctor/dtor SET — dtor=true rides the non-null dtor
    // (cc:183 `fragoffset_dtor,`); everything else nullptr at the pinned
    // posture (the 19p seam presence pattern, cc:178-:184).
    assert!(FRAGOFFSET_API.mod_ctor && FRAGOFFSET_API.mod_dtor); // cc:173-:174
    assert!(FRAGOFFSET_API.ctor); // cc:182 fragoffset_ctor (real option-object ctor)
    assert!(FRAGOFFSET_API.dtor); // cc:183 fragoffset_dtor
    assert!(!(FRAGOFFSET_API.pinit || FRAGOFFSET_API.pterm || FRAGOFFSET_API.tinit || FRAGOFFSET_API.tterm)); // cc:178-:181
    assert!(!FRAGOFFSET_API.verify); // cc:184
}

// ---- r04: the PARAM'D module face (the 19a/19y posture) ----

#[test]
fn r04_landed_fragoffset_module_params() {
    // cc:110 `FragOffsetModule() : Module(s_name, s_help, s_params) { }` —
    // the PARAM'D module (the 19y classtype shape). The landed
    // Module::new_params installs the real s_params table, so
    // get_parameters is Some(FRAGOFFSET_S_PARAMS) — a TWO-row table (the
    // ~range param + the PT_MAX sentinel), NOT the null sentinel.
    let m = FragOffsetModule::new();
    let params = m.base().get_parameters().expect("fragoffset module has a param table");
    assert_eq!(params.len(), 2); // cc:98 ~range + cc:101 PT_MAX sentinel
    assert_eq!(m.base().get_name(), Some(FRAGOFFSET_S_NAME));
    assert_eq!(m.base().get_help(), Some(FRAGOFFSET_S_HELP));
}

// ---- r05: the ctor/dtor faces (the 19p seam posture) ----

#[test]
fn r05_ctor_dtor_faces() {
    // cc:141-:144 mod_ctor/mod_dtor presence faces (the record's
    // mod_ctor/mod_dtor=true slots).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(FRAGOFFSET_S_NAME));
    mod_dtor(m);

    // cc:151-:155 `fragoffset_ctor` -> `return new FragOffsetOption(m->data);`
    // — the RangeCheck-taking option ctor (the row-25 ack ordinal seat, NOT
    // re-claimed). The ground IGNORES the IpsInfo& (unnamed).
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let mut m = FragOffsetModule::new();
    // drive set() so the module data carries a resolved range, then ctor.
    let mut v = range_value("100<>200");
    assert!(m.set("~range", &mut v));
    let opt = fragoffset_ctor(&m, &mut info);
    assert!(opt.is_some()); // cc:154 `return new FragOffsetOption(m->data);`
    let o = opt.expect("real option object");
    assert_eq!(o.base().get_name(), FRAGOFFSET_S_NAME); // the cc:40 base identity
    // the ctor's config seat copies the module data (cc:40 `config(c)`).
    assert_eq!(o.config(), &m.data);

    // cc:157-:160 `fragoffset_dtor` -> `delete p;` — the drop presence face.
    fragoffset_dtor(o);
}

// ---- r06: the begin() reset face (cc:125-:129) ----

#[test]
fn r06_begin_resets_rangecheck() {
    // cc:125-:129 `bool FragOffsetModule::begin(...) { data.init(); return
    // true; }` — the ground RESETS the RangeCheck to the op=Max default on
    // each rule begin. The landed begin() rides the inherent (&mut self)
    // face (the row-25 ack begin() precedent).
    let fo = ground("ips_options/ips_fragoffset.cc");
    assert!(fo.contains("bool FragOffsetModule::begin(const char*, int, SnortConfig*)"));
    assert!(fo.contains("data.init();")); // cc:127

    let mut m = FragOffsetModule::new();
    // set a non-default range, then begin() must reset it to the default.
    let mut v = range_value("100<>200");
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
    // cc:131-:135 `bool FragOffsetModule::set(const char*, Value& v,
    // SnortConfig*) { assert(v.is("~range")); return
    // data.validate(v.get_string(), RANGE); }` — the param-bind write face
    // over the cc:94 RANGE "0:8192" bound.
    let fo = ground("ips_options/ips_fragoffset.cc");
    assert!(fo.contains("bool FragOffsetModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(fo.contains("data.validate(v.get_string(), RANGE)")); // cc:134
    assert!(fo.contains("#define RANGE \"0:8192\"")); // cc:94

    assert_eq!(FRAGOFFSET_RANGE, "0:8192");

    // a VALID in-range value validates true; the "0:8192" bound caps the
    // resolved range hi at 8192 (the IP fragment-offset field ceiling).
    let mut m = FragOffsetModule::new();
    let mut good = range_value("0<>500");
    assert!(m.set("~range", &mut good)); // 500 is within [0, 8192]
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 500); // "0<>500" -> Lg op, min=0, max=500
}

// ---- r08: the option-equality faces (cc:56-:74) ----

#[test]
fn r08_option_hash_and_eq() {
    // cc:56-:65 hash() combines config.hash() + IpsOption::hash() via
    // mix/finalize; cc:67-:74 operator== requires BOTH the base name
    // equality AND the config RangeCheck equality.
    let fo = ground("ips_options/ips_fragoffset.cc");
    assert!(fo.contains("uint32_t FragOffsetOption::hash() const"));
    assert!(fo.contains("bool FragOffsetOption::operator==(const IpsOption& ips) const"));
    assert!(fo.contains("return config == rhs.config;")); // cc:73

    // two options with the SAME config are equal; DIFFERENT configs differ.
    let same_a = FragOffsetOption::new(fragoffset_default_config());
    let same_b = FragOffsetOption::new(fragoffset_default_config());
    assert!(same_a.option_eq(same_b.base(), same_b.config()));

    let mut cfg = fragoffset_default_config();
    let v = range_value("100<>200");
    assert!(cfg.validate(v.get_string(), Some(FRAGOFFSET_RANGE.as_bytes())));
    let diff = FragOffsetOption::new(cfg);
    assert!(!same_a.option_eq(diff.base(), diff.config()));
}

// ---- r09: the eval runtime provenance (ground ip.cc / packet.h) ----

#[test]
fn r09_eval_runtime_provenance() {
    // The cc:80-:87 `p->has_ip()` + `ip_api.off()` eval legs read faces the
    // repo has NOT landed (the Packet/IpApi owners never land before row 20).
    // Pin the ground ip.h / ip.cc faces here so the row-scoped read face
    // stays tied to its ground provenance.
    let ip_h = ground("protocols/ip.h");
    assert!(ip_h.contains("uint16_t off() const")); // ip.h :56
    let ip_cc = ground("protocols/ip.cc");
    assert!(ip_cc.contains("uint16_t IpApi::off() const")); // ip.cc :192

    // the cc:80 `!p->has_ip()` gate: packet.h :193 `has_ip() =
    // ptrs.ip_api.is_ip()`; packet.h :168 declares `DecodeData ptrs;` (the
    // ptrs seat that carries ip_api, framework/decode_data.h :176).
    let packet_h = ground("protocols/packet.h");
    assert!(packet_h.contains("bool has_ip() const")); // packet.h :193
    assert!(packet_h.contains("DecodeData ptrs;")); // packet.h :168 the ptrs seat
    let decode_h = ground("framework/decode_data.h");
    assert!(decode_h.contains("ip_api")); // decode_data.h :176 the ip_api member
}

// ---- r10: THE HEADLINE PIN — the FIRST IP-header eval (cc:80-:87) ----

#[test]
fn r10_first_ip_header_eval() {
    // THE FIRST LANDED/ported option body to read the IP header at packet
    // runtime: cc:80-:87 `if (!p->has_ip()) return NO_MATCH; if
    // ( !config.eval(p->ptrs.ip_api.off()) ) return NO_MATCH; return MATCH;`.
    // NO prior landed body reads p->ptrs.ip_api; `ip_api.off()` appears in
    // EXACTLY ONE ground body (ips_fragoffset.cc — repo-wide grep). NOT a
    // first ground ordinal: ground ips_fragbits.cc / ips_id.cc also gate on
    // p->has_ip(), both DETECTION (claim-audit law, row 22).
    let fo = ground("ips_options/ips_fragoffset.cc");
    assert!(fo.contains("if (!p->has_ip())")); // cc:80
    assert!(fo.contains("config.eval(p->ptrs.ip_api.off())")); // cc:84
    assert!(fo.contains("return MATCH;")); // cc:87

    // the landed eval rides the FragOffsetEvalReadFace: no ip => NO_MATCH;
    // an ip whose off() is in-range => MATCH; out-of-range => NO_MATCH.
    let mut cfg = fragoffset_default_config();
    let v = range_value("100<>200");
    assert!(cfg.validate(v.get_string(), Some(FRAGOFFSET_RANGE.as_bytes())));
    let opt = FragOffsetOption::new(cfg);
    let mut cursor = Cursor::default();

    // no ip => NO_MATCH (cc:80-:81).
    let no_ip = FragOffsetEvalReadFace { has_ip: false, off: 150 };
    assert!(matches!(opt.eval(&mut cursor, &no_ip), EvalStatus::NoMatch));

    // ip present, off in-range => MATCH (cc:84-:87).
    let in_range = FragOffsetEvalReadFace { has_ip: true, off: 150 };
    assert!(matches!(opt.eval(&mut cursor, &in_range), EvalStatus::Match));

    // ip present, off out-of-range => NO_MATCH (cc:84-:85).
    let out_range = FragOffsetEvalReadFace { has_ip: true, off: 999 };
    assert!(matches!(opt.eval(&mut cursor, &out_range), EvalStatus::NoMatch));
}

// ---- r11: the ~range/PT_INTERVAL param seat — the row-25 ack ordinal ----

#[test]
fn r11_range_param_is_row25_ordinal_not_reclaimed() {
    // The ~range/PT_INTERVAL param seat is the ROW-25 ack ordinal (cc:98
    // here vs ack cc:100) — NOT re-claimed by row 26. The landed param
    // table mirrors the ack shape: row 0 ~range PT_INTERVAL over the cc:94
    // RANGE "0:8192" default; row 1 the PT_MAX sentinel.
    let fo = ground("ips_options/ips_fragoffset.cc");
    assert!(fo.contains("\"~range\", Parameter::PT_INTERVAL, RANGE, nullptr,")); // cc:98
    assert!(fo.contains("static const Parameter s_params[]")); // cc:96

    let m = FragOffsetModule::new();
    let params = m.base().get_parameters().expect("fragoffset module has a param table");
    assert_eq!(params.len(), 2);
    let p0 = &params[0];
    assert_eq!(p0.name, Some("~range"));
    assert_eq!(p0.ptype, snort3::framework::parameter::Type::PtInterval);
    assert_eq!(p0.deflt, Some(FRAGOFFSET_RANGE)); // cc:98 `RANGE` = "0:8192"
    let p1 = &params[1];
    assert_eq!(p1.name, None); // cc:101 sentinel
    assert_eq!(p1.ptype, snort3::framework::parameter::Type::PtMax);
}

// ---- r12: the RangeCheck-ctor seat — the row-25 ack ordinal ----

#[test]
fn r12_rangecheck_ctor_is_row25_ordinal_not_reclaimed() {
    // The RangeCheck-taking option ctor is the ROW-25 ack ordinal (cc:151
    // here vs ack cc:150-:154) — NOT re-claimed. The ctor's `config` seat
    // (cc:49 `RangeCheck config;`) copies the module data (cc:40 `config(c)`).
    let fo = ground("ips_options/ips_fragoffset.cc");
    assert!(fo.contains("static IpsOption* fragoffset_ctor(Module* p, IpsInfo&)")); // cc:151
    assert!(fo.contains("return new FragOffsetOption(m->data);")); // cc:154
    assert!(fo.contains("RangeCheck config;")); // cc:49 the option seat
    assert!(fo.contains("FragOffsetOption(const RangeCheck& c) : IpsOption(s_name), config(c)")); // cc:40

    // the landed ctor carries the module data copy through config().
    let mut m = FragOffsetModule::new();
    let mut v = range_value("10<>20");
    assert!(m.set("~range", &mut v));
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let o = fragoffset_ctor(&m, &mut info).expect("real option object");
    assert_eq!(o.config(), &m.data); // the config seat copies the module data
    assert_eq!(o.config().min, 10);
    assert_eq!(o.config().max, 20);
}

// ---- r13: the record identity — the `-1, 0,` seat vs the ack record ----

#[test]
fn r13_export_table_and_record_identity() {
    // cc:190-:195 the `const BaseApi* ips_fragoffset[]` export (the #else
    // arm; the BUILDING_SO arm folds to the same face) — the 19p
    // IpsApiTable deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_FRAGOFFSET_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_FRAGOFFSET_API_TABLE[0], &FRAGOFFSET_API));

    let fo = ground("ips_options/ips_fragoffset.cc");
    let rec: &IpsApiRecord = &FRAGOFFSET_API;
    assert_eq!(rec.name, "fragoffset");

    // (a) opt_type: DETECTION (cc:176) — the record seat.
    assert_eq!(FRAGOFFSET_API.opt_type, 1); // OPT_TYPE_DETECTION
    assert!(fo.contains("OPT_TYPE_DETECTION,"));

    // (b) max_per_rule: -1 (cc:177 `-1, 0,`) — UNLIMITED per-rule
    //     fragoffsets (the row-25 ack posture, NOT a first: 20 ground
    //     bodies carry -1).
    assert_eq!(FRAGOFFSET_API.max_per_rule, -1);
    assert!(fo.contains("-1, 0,")); // cc:177

    // (c) protos: PROTO_BIT__NONE (cc:177 `0,`) — the 20a/20b zero-pair
    //     posture, NOT the ack PROTO_BIT__TCP mask.
    assert_eq!(FRAGOFFSET_API.protos, snort3::detection::rtn_checks::PROTO_BIT__NONE);
    assert_eq!(FRAGOFFSET_API.protos, 0);

    // divergence vs the row-25 ack DETECTION sibling: ack rides
    // PROTO_BIT__TCP (0x2); fragoffset rides PROTO_BIT__NONE (0). The
    // max_per_rule MATCHES (both -1).
    use snort3::ips_options::ips_ack::ACK_API;
    assert_ne!(FRAGOFFSET_API.protos, ACK_API.protos); // NONE vs TCP
    assert_eq!(FRAGOFFSET_API.max_per_rule, ACK_API.max_per_rule); // both -1
}

// ---- r14: the record-vs-ground slot identity (cc:162-:184) ----

#[test]
fn r14_landed_record_matches_ground() {
    // cc:162-:184 the record head — pinned field-for-field against the
    // ground text + the landed record.
    let fo = ground("ips_options/ips_fragoffset.cc");
    assert!(fo.contains("PT_IPS_OPTION,")); // cc:165
    assert!(fo.contains("sizeof(IpsApi),")); // cc:166 (probe pin, NOT Rust size_of)
    assert!(fo.contains("IPSAPI_VERSION,")); // cc:167
    assert!(fo.contains("API_OPTIONS,")); // cc:170
    assert!(fo.contains("s_name,")); // cc:171
    assert!(fo.contains("s_help,")); // cc:172
    assert!(fo.contains("mod_ctor,")); // cc:173
    assert!(fo.contains("mod_dtor")); // cc:174

    // the landed record slots (the 19p seam constants).
    assert_eq!(FRAGOFFSET_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(FRAGOFFSET_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(FRAGOFFSET_API.size, 136); // the sizeof(IpsApi) probe pin
    assert_eq!(FRAGOFFSET_API.version, 0); // cc:168
    assert_eq!(FRAGOFFSET_API.max_per_rule, -1); // cc:177 the ack-postured seat

    // the export-table name identity (cc:190 `const BaseApi* ips_fragoffset[]`)
    assert!(fo.contains("const BaseApi* ips_fragoffset[]"));
    assert_eq!(FRAGOFFSET_API.name, "fragoffset");
}

// ---- r15: the RangeCheck default + eval semantics (framework/range) ----

#[test]
fn r15_rangecheck_default_and_eval() {
    // The cc:122 `RangeCheck data;` member default-constructs to the
    // op=Max/min=0/max=0 posture (range.rs :47); the cc:84
    // `config.eval(p->ptrs.ip_api.off())` rides the landed RangeCheck::eval
    // (i64) face (range.rs :290) — the ground u16 off() widens losslessly.
    let range_h = ground("framework/range.h");
    assert!(range_h.contains("bool eval(int64_t) const")); // range.h :56
    assert!(range_h.contains("void init();")); // range.h :59

    // the default config: op=Max, eval => false (an unset bound never matches).
    let def = fragoffset_default_config();
    assert_eq!(def.op, RcOp::Max);
    assert_eq!(def.min, 0);
    assert_eq!(def.max, 0);
    assert!(!def.eval(150)); // RcOp::Max => false (range.rs :300)

    // a resolved range evaluates correctly: [100,200] accepts 150, rejects 999.
    let mut cfg = fragoffset_default_config();
    let v = range_value("100<>200");
    assert!(cfg.validate(v.get_string(), Some(FRAGOFFSET_RANGE.as_bytes())));
    assert!(cfg.eval(150));
    assert!(!cfg.eval(999));
}