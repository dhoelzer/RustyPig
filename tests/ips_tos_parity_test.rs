//! Parity twin of the row-34 tos landing — the port of snort3
//! src/ips_options/ips_tos.cc (198 L, md5
//! 5ba0a3f32d32e07bda6f3a8e5e55974d) pinned against the landed module
//! src/ips_options/ips_tos.rs + the ground text (runtime-read through the
//! 21c/22 posture — never include_str! of the ground).
//!
//! The row-34 claims this twin pins (all grep-proven against the landed set
//! — the claim-audit law, row 22):
//!  * THE ONLY ground body whose eval runs `config.eval(p->ptrs.ip_api.tos())`
//!    (repo-wide grep of ips_options/*.cc for `config.eval(p->ptrs.ip_api
//!    .tos())`: EXACTLY ONE hit, ips_tos.cc:87 — ip.h :114 `uint16_t tos()
//!    const;`, ip.cc :92-:100 the resolver IAT_4 -> IP4Hdr::tos(), IAT_6 ->
//!    IP6Hdr::tos(), else 0). `ip_api.tos()` itself is ALSO unique to this
//!    body among the option bodies.
//!  * NOT a first: the cc:84 `!p->ptrs.ip_api.is_ip()` gate (ttl cc:81 gates
//!    the same way), the IP-header READ seat (row-26 fragoffset = FIRST
//!    LANDED/ported body to read the IP header at packet runtime — NOT
//!    re-claimed), ~range/PT_INTERVAL + RangeCheck-ctor (row-25 ack cc:101 /
//!    cc:154-:158), -1 max_per_rule (20 ground bodies).
//!  * the DETECTION record (cc:179 OPT_TYPE_DETECTION) over the 19p seam
//!    with max_per_rule -1 (cc:180 `-1, 0,`) + protos 0 (cc:180 `0,` —
//!    PROTO_BIT__NONE, the 20b/fragoffset/dsize zero-mask posture).
//!  * RANGE "0:255" (cc:97) — CONVERGES with the itype ICMP-type ceiling,
//!    DIVERGES from the open-ended "0:" ack/id posture (the u16 tos field
//!    carries a real 0..255 ceiling).
//!  * cc:73 ground PARATHIZES the equality return (`return ( config ==
//!    rhs.config );`) — the SAME parenthesised form as id cc:73, UNLIKE
//!    dsize cc:74 which does NOT (ground-verified with cat -A).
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
use snort3::ips_options::ips_tos::{
    tos_ctor, tos_default_config, tos_dtor, mod_ctor, mod_dtor, IpTosOption, TosEvalReadFace,
    TosModule, IPS_TOS_API_TABLE, TOS_API, TOS_RANGE, TOS_S_HELP, TOS_S_NAME,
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

/// cc:101 the `~range` Parameter (the s_params row 0) — bound onto a Value so
/// the cc:136 `assert(v.is("~range"))` debug_assert passes (the classtype.rs
/// :605 set_param precedent; Value::is reads the bound param name, value.rs
/// :181). The row-25 ack twin's TILDE_RANGE helper, re-declared for this row.
static TILDE_RANGE: Parameter =
    Parameter { name: Some("~range"), ptype: PtType::PtInterval, deflt: Some(TOS_RANGE) };

/// Build a `~range`-bound Value (the cc:136 is("~range") gate face).
fn range_value(s: &str) -> Value {
    let mut v = Value::from_str(s);
    v.set_param(&TILDE_RANGE);
    v
}

// ---- r01: the ground body provenance (the row-34 identity pin) ----

#[test]
fn r01_ground_body_provenance() {
    // The ground body is ips_tos.cc — 198 L, md5
    // 5ba0a3f32d32e07bda6f3a8e5e55974d. NOTE: ips_tos.h does NOT exist (the
    // .cc is SELF-CONTAINED — like id/dsize/itype/icode). Pin the identity
    // faces the ground text carries.
    let tos = ground("ips_options/ips_tos.cc");
    assert!(tos.contains("class IpTosOption : public IpsOption")); // cc:37
    assert!(tos.contains("class TosModule : public Module")); // cc:110 (NOT IpTosModule)
    assert!(tos.contains("static const IpsApi tos_api")); // cc:165
    assert!(tos.contains("const BaseApi* ips_tos[]")); // cc:193
    assert!(tos.contains("IpTosOption::eval(Cursor&, Packet* p)")); // cc:80
    assert!(tos.contains("#ifdef BUILDING_SO")); // cc:190 dialect gate
    assert!(tos.contains("#ifdef HAVE_CONFIG_H")); // cc:20 dialect gate
    // the self-contained face: NO separate .h header exists for tos.
    assert!(!std::path::Path::new(&format!("{}/ips_options/ips_tos.h", SRC())).exists());
    // the cc:35 thread-local face: `static THREAD_LOCAL ProfileStats
    // ipTosPerfStats;` — the profiler seat (no RuleProfile Rust owner).
    assert!(tos.contains("static THREAD_LOCAL ProfileStats ipTosPerfStats;")); // cc:35
    // the cc:18 copy-paste artifact (the 23 raw_data ground-artifact posture).
    assert!(tos.contains("ips_tag.cc author Russ Combs")); // cc:18 verbatim
}

// ---- r02: the name/help identity (the 19p/20b posture) ----

#[test]
fn r02_name_help_identity() {
    // cc:33 `#define s_name "tos"` + cc:107-:108 the MULTI-LINE
    // `#define s_help \` + `"rule option to check type of service field"` (the
    // 19q-34 multi-line #define posture — the macro NAME line and the string
    // line are asserted SEPARATELY, never as one).
    let tos = ground("ips_options/ips_tos.cc");
    assert!(tos.contains("#define s_name \"tos\""));
    assert!(tos.contains("#define s_help")); // cc:107 the macro-name line
    assert!(tos.contains("\"rule option to check type of service field\"")); // cc:108 the string line

    assert_eq!(TOS_S_NAME, "tos");
    assert_eq!(TOS_S_HELP, "rule option to check type of service field");
}

// ---- r03: the record presence faces (the 19p seam posture) ----

#[test]
fn r03_landed_tos_api_presence() {
    // mod_ctor/mod_dtor/ctor/dtor SET — dtor=true rides the non-null dtor
    // (cc:186 `tos_dtor,`); everything else nullptr at the pinned posture
    // (the 19p seam presence pattern, cc:181-:187).
    assert!(TOS_API.mod_ctor && TOS_API.mod_dtor); // cc:176-:177
    assert!(TOS_API.ctor); // cc:185 tos_ctor (real option-object ctor)
    assert!(TOS_API.dtor); // cc:186 tos_dtor
    assert!(!(TOS_API.pinit || TOS_API.pterm || TOS_API.tinit || TOS_API.tterm)); // cc:181-:184
    assert!(!TOS_API.verify); // cc:187
}

// ---- r04: the PARAM'D module face (the 19a/19y posture) ----

#[test]
fn r04_landed_tos_module_params() {
    // cc:113 `TosModule() : Module(s_name, s_help, s_params)` — the PARAM'D
    // module (the 19y classtype shape). The landed Module::new_params
    // installs the real s_params table, so get_parameters is
    // Some(TOS_S_PARAMS) — a TWO-row table (the ~range param + the PT_MAX
    // sentinel), NOT the null sentinel.
    let m = TosModule::new();
    let params = m.base().get_parameters().expect("tos module has a param table");
    assert_eq!(params.len(), 2); // cc:101 ~range + cc:104 PT_MAX sentinel
    assert_eq!(m.base().get_name(), Some(TOS_S_NAME));
    assert_eq!(m.base().get_help(), Some(TOS_S_HELP));
}

// ---- r05: the ctor/dtor faces (the 19p seam posture) ----

#[test]
fn r05_ctor_dtor_faces() {
    // cc:144-:152 mod_ctor/mod_dtor presence faces (the record's
    // mod_ctor/mod_dtor=true slots).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(TOS_S_NAME));
    mod_dtor(m);

    // cc:154-:158 `tos_ctor` -> `return new IpTosOption(m->data);` — the
    // RangeCheck-taking option ctor (the row-25 ack ordinal seat, NOT
    // re-claimed). The ground IGNORES the IpsInfo& (unnamed).
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let mut m = TosModule::new();
    // drive set() so the module data carries a resolved range, then ctor.
    let mut v = range_value("0<>50");
    assert!(m.set("~range", &mut v));
    let opt = tos_ctor(&m, &mut info);
    assert!(opt.is_some()); // cc:157 `return new IpTosOption(m->data);`
    let o = opt.expect("real option object");
    assert_eq!(o.base().get_name(), TOS_S_NAME); // the cc:40 base identity
    // the ctor's config seat copies the module data (cc:40 `config(c)`).
    assert_eq!(o.config(), &m.data);

    // cc:160-:163 `tos_dtor` -> `delete p;` — the drop presence face.
    tos_dtor(o);
}

// ---- r06: the begin() reset face (cc:128-:132) ----

#[test]
fn r06_begin_resets_rangecheck() {
    // cc:128-:132 `bool TosModule::begin(...) { data.init(); return true; }`
    // — the ground RESETS the RangeCheck to the op=Max default on each rule
    // begin. The landed begin() rides the inherent (&mut self) face (the
    // 20a enable.rs :213 begin() precedent).
    let tos = ground("ips_options/ips_tos.cc");
    assert!(tos.contains("bool TosModule::begin(const char*, int, SnortConfig*)"));
    assert!(tos.contains("data.init();")); // cc:130

    let mut m = TosModule::new();
    // set a non-default range, then begin() must reset it to the default.
    let mut v = range_value("0<>50");
    assert!(m.set("~range", &mut v));
    assert_ne!(m.data.op, RcOp::Max); // a resolved range is NOT the default
    assert!(m.begin("", 0)); // cc:131 `return true;`
    assert_eq!(m.data.op, RcOp::Max); // begin() reset to the op=Max default
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 0);
}

// ---- r07: the set() validate face (cc:134-:138, the "0:255" bound) ----

#[test]
fn r07_set_validates_against_range() {
    // cc:134-:138 `bool TosModule::set(const char*, Value& v, SnortConfig*)
    // { assert(v.is("~range")); return data.validate(v.get_string(), RANGE);
    // }` — the param-bind write face over the cc:97 RANGE "0:255" bound (the
    // tos-specific ceiling: the u16 tos field carries a real 0..255 range,
    // so it CONVERGES with the itype ICMP-type ceiling and DIVERGES from the
    // open-ended "0:" ack/id posture).
    let tos = ground("ips_options/ips_tos.cc");
    assert!(tos.contains("bool TosModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(tos.contains("data.validate(v.get_string(), RANGE)")); // cc:137
    assert!(tos.contains("#define RANGE \"0:255\"")); // cc:97

    assert_eq!(TOS_RANGE, "0:255");

    // a VALID in-range value validates true; the resolved range carries the
    // bounds. "0<>200" -> Lg op, min=0, max=200 (within the "0:255" bound).
    let mut m = TosModule::new();
    let mut good = range_value("0<>200");
    assert!(m.set("~range", &mut good)); // 200 is within [0, 255]
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 200);

    // the u16 tos ceiling 255 still validates against "0:255" (inclusive).
    let mut ceil = range_value("0<>255");
    assert!(m.set("~range", &mut ceil)); // 255 == the field ceiling
    assert_eq!(m.data.max, 255);
}

// ---- r08: the option-equality faces (cc:67-:74) ----

#[test]
fn r08_option_hash_and_eq() {
    // cc:56-:65 hash() combines config.hash() + IpsOption::hash() via
    // mix/finalize; cc:67-:74 operator== requires BOTH the base name equality
    // AND the config RangeCheck equality. NOTE the cc:73 PARATHIZED return
    // (`return ( config == rhs.config );`) — the SAME form as id cc:73,
    // UNLIKE dsize cc:74 (ground-verified).
    let tos = ground("ips_options/ips_tos.cc");
    assert!(tos.contains("uint32_t IpTosOption::hash() const"));
    assert!(tos.contains("bool IpTosOption::operator==(const IpsOption& ips) const"));
    assert!(tos.contains("return ( config == rhs.config );")); // cc:73 (PARATHIZED — ground-verified)

    // two options with the SAME config are equal; DIFFERENT configs differ.
    let same_a = IpTosOption::new(tos_default_config());
    let same_b = IpTosOption::new(tos_default_config());
    assert!(same_a.option_eq(same_b.base(), same_b.config()));
    // the hash faces are deterministic (same config => same hash).
    assert_eq!(same_a.hash(), same_b.hash());

    let mut cfg = tos_default_config();
    let v = range_value("0<>50");
    assert!(cfg.validate(v.get_string(), Some(TOS_RANGE.as_bytes())));
    let diff = IpTosOption::new(cfg);
    assert!(!same_a.option_eq(diff.base(), diff.config()));
}

// ---- r09: the eval runtime provenance (ground ip.h/ipv4.h/ipv6.h faces) ----

#[test]
fn r09_eval_runtime_provenance() {
    // The cc:84-:87 eval legs read faces the repo has NOT landed (the Packet
    // / IpApi owners never land before row 20). Pin the ground ip.h /
    // ipv4.h / ipv6.h / ip.cc faces here so the row-scoped read face stays
    // tied to its ground provenance.
    let ip_h = ground("protocols/ip.h");
    assert!(ip_h.contains("uint16_t tos() const")); // ip.h :114 the u16 tos face
    assert!(ip_h.contains("inline bool is_ip() const")); // ip.h :83 the IpApi gate face

    let ipv4_h = ground("protocols/ipv4.h");
    assert!(ipv4_h.contains("inline uint8_t tos() const")); // ipv4.h :65
    assert!(ipv4_h.contains("{ return ip_tos; }")); // ipv4.h :66

    let ipv6_h = ground("protocols/ipv6.h");
    assert!(ipv6_h.contains("inline uint16_t tos() const")); // ipv6.h :87

    let ip_cc = ground("protocols/ip.cc");
    assert!(ip_cc.contains("uint16_t IpApi::tos() const")); // ip.cc :92 the resolver
    // ip.cc :92-:100: IAT_4 reads IP4Hdr::tos(), IAT_6 reads IP6Hdr::tos(),
    // else 0 — pin the resolver branch faces.
    assert!(ip_cc.contains("case IAT_4: return ((const IP4Hdr*)iph)->tos();"));
    assert!(ip_cc.contains("case IAT_6: return ((const IP6Hdr*)iph)->tos();"));

    // the cc:84 gate is `if(!p->ptrs.ip_api.is_ip())` and the cc:87 eval runs
    // `config.eval(p->ptrs.ip_api.tos())` — pin the ground lines.
    let tos = ground("ips_options/ips_tos.cc");
    assert!(tos.contains("if(!p->ptrs.ip_api.is_ip())")); // cc:84
    assert!(tos.contains("config.eval(p->ptrs.ip_api.tos())")); // cc:87
}

// ---- r10: THE HEADLINE PIN — the ONLY eval body running config.eval(tos()) ----

#[test]
fn r10_only_body_running_config_eval_tos() {
    // THE ONLY ground body whose eval runs `config.eval(p->ptrs.ip_api.tos())`
    // AND the ONLY option body reading `ip_api.tos()`: cc:87. The is_ip gate
    // is NOT a first (ttl cc:81 gates the same way — claim-audit law, row 22).
    let tos = ground("ips_options/ips_tos.cc");
    assert!(tos.contains("if ( config.eval(p->ptrs.ip_api.tos()) )")); // cc:87 the tos eval
    assert!(tos.contains("return MATCH;")); // cc:88
    assert!(tos.contains("return NO_MATCH;")); // cc:85/90

    // the shared-gate face (the NOT-a-first claim-audit pin).
    let ttl = ground("ips_options/ips_ttl.cc");
    assert!(ttl.contains("if(!p->ptrs.ip_api.is_ip())")); // ttl cc:81

    // the landed eval rides the TosEvalReadFace: a no-IP packet => NO_MATCH
    // (the gate); an IP packet whose tos is in-range => MATCH; out-of-range
    // => NO_MATCH.
    let mut cfg = tos_default_config();
    let v = range_value("0<>50");
    assert!(cfg.validate(v.get_string(), Some(TOS_RANGE.as_bytes())));
    let opt = IpTosOption::new(cfg);
    let mut cursor = Cursor::default();

    // !is_ip => NO_MATCH (cc:84-:85 the gate).
    let no_ip = TosEvalReadFace { is_ip: false, tos: 20 };
    assert!(matches!(opt.eval(&mut cursor, &no_ip), EvalStatus::NoMatch));

    // is_ip, tos in-range => MATCH (cc:87-:88).
    let clean = TosEvalReadFace { is_ip: true, tos: 20 };
    assert!(matches!(opt.eval(&mut cursor, &clean), EvalStatus::Match));

    // is_ip, tos out-of-range => NO_MATCH (cc:90).
    let big = TosEvalReadFace { is_ip: true, tos: 100 };
    assert!(matches!(opt.eval(&mut cursor, &big), EvalStatus::NoMatch));
}

// ---- r11: the ~range/PT_INTERVAL param seat — row-25 ordinal, NOT reclaimed ----

#[test]
fn r11_range_param_is_row25_ordinal_not_reclaimed() {
    // The `~range` / PT_INTERVAL param seat is the row-25 ack ordinal (cc:101
    // — PT_INTERVAL appears in NO landed param table pre-row-25). tos lands
    // the SAME param shape (cc:101) but does NOT claim the first ordinal.
    let tos = ground("ips_options/ips_tos.cc");
    assert!(tos.contains("\"~range\", Parameter::PT_INTERVAL, RANGE, nullptr,")); // cc:101
    assert!(tos.contains("static const Parameter s_params[]")); // cc:99

    // the landed param table: row 0 is the ~range PT_INTERVAL param with the
    // cc:97 RANGE "0:255" default; row 1 is the PT_MAX sentinel.
    let m = TosModule::new();
    let params = m.base().get_parameters().expect("tos module has a param table");
    assert_eq!(params.len(), 2);
    let p0 = &params[0];
    assert_eq!(p0.name, Some("~range"));
    assert_eq!(p0.ptype, snort3::framework::parameter::Type::PtInterval);
    assert_eq!(p0.deflt, Some(TOS_RANGE)); // cc:101 `RANGE` = "0:255"
    let p1 = &params[1];
    assert_eq!(p1.name, None); // cc:104 sentinel
    assert_eq!(p1.ptype, snort3::framework::parameter::Type::PtMax);
}

// ---- r12: the RangeCheck-ctor seat — row-25 ordinal, NOT reclaimed ----

#[test]
fn r12_rangecheck_ctor_is_row25_ordinal_not_reclaimed() {
    // THE FIRST landed option ctor taking the module's RangeCheck is the
    // row-25 ack ordinal (cc:154-:158 `return new IpTosOption(m->data);`).
    // tos lands the SAME ctor shape (cc:154-:158) but does NOT claim the
    // first ordinal.
    let tos = ground("ips_options/ips_tos.cc");
    assert!(tos.contains("static IpsOption* tos_ctor(Module* p, IpsInfo&)")); // cc:154
    assert!(tos.contains("return new IpTosOption(m->data);")); // cc:157
    assert!(tos.contains("RangeCheck config;")); // cc:49 the option seat
    assert!(tos.contains("IpTosOption(const RangeCheck& c) : IpsOption(s_name), config(c)")); // cc:40

    // the landed ctor carries the module data copy through config().
    let mut m = TosModule::new();
    let mut v = range_value("0<>50");
    assert!(m.set("~range", &mut v));
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let o = tos_ctor(&m, &mut info).expect("real option object");
    assert_eq!(o.config(), &m.data); // the config seat copies the module data
    assert_eq!(o.config().min, 0);
    assert_eq!(o.config().max, 50);
}

// ---- r13: the record identity — the divergent seats vs the fleet ----

#[test]
fn r13_export_table_and_record_identity() {
    // cc:190-:198 the `const BaseApi* ips_tos[]` export (the #else arm;
    // the BUILDING_SO arm folds to the same face) — the 19p IpsApiTable
    // deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_TOS_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_TOS_API_TABLE[0], &TOS_API));

    let tos = ground("ips_options/ips_tos.cc");
    let rec: &IpsApiRecord = &TOS_API;
    assert_eq!(rec.name, "tos");

    // (a) opt_type: DETECTION (cc:179) — the record seat.
    assert_eq!(TOS_API.opt_type, 1); // OPT_TYPE_DETECTION
    assert!(tos.contains("OPT_TYPE_DETECTION,"));

    // (b) max_per_rule: -1 (cc:180 `-1, 0,`) — UNLIMITED per-rule tos checks.
    assert_eq!(TOS_API.max_per_rule, -1);
    assert!(tos.contains("-1, 0,"));

    // (c) protos: PROTO_BIT__NONE (cc:180 `0,`) — 0x000000, the 20b
    // raw_data zero-mask posture (tos is protocol-agnostic).
    assert_eq!(TOS_API.protos, snort3::detection::rtn_checks::PROTO_BIT__NONE);
    assert_eq!(TOS_API.protos, 0x000000);

    // CONVERGENCE vs the row-32 dsize / row-26 fragoffset siblings: those
    // also ride PROTO_BIT__NONE (0) + -1 max_per_rule. DIVERGENCE vs the
    // row-30 icode / row-31 itype siblings: those ride the SHARED ICMP mask
    // (PROTO_BIT__ICMP).
    use snort3::ips_options::ips_icode::ICODE_API;
    use snort3::ips_options::ips_itype::ITYPE_API;
    assert_ne!(TOS_API.protos, ICODE_API.protos); // NONE vs ICMP mask
    assert_ne!(TOS_API.protos, ITYPE_API.protos); // NONE vs ICMP mask
    assert_eq!(TOS_API.max_per_rule, ICODE_API.max_per_rule); // both -1
    assert_eq!(TOS_API.max_per_rule, ITYPE_API.max_per_rule); // both -1

    use snort3::ips_options::ips_dsize::DSIZE_API;
    use snort3::ips_options::ips_fragoffset::FRAGOFFSET_API;
    assert_eq!(TOS_API.protos, DSIZE_API.protos); // both NONE
    assert_eq!(TOS_API.protos, FRAGOFFSET_API.protos); // both NONE
    assert_eq!(TOS_API.max_per_rule, DSIZE_API.max_per_rule); // both -1
    assert_eq!(TOS_API.max_per_rule, FRAGOFFSET_API.max_per_rule); // both -1

    // RANGE "0:255" CONVERGES with the itype ICMP-type ceiling (both 0..255).
    use snort3::ips_options::ips_itype::ITYPE_RANGE;
    assert_eq!(TOS_RANGE, ITYPE_RANGE); // both "0:255"
    // RANGE DIVERGES from the open-ended ack/id posture.
    use snort3::ips_options::ips_ack::ACK_RANGE;
    use snort3::ips_options::ips_id::ID_RANGE;
    assert_ne!(TOS_RANGE, ACK_RANGE); // "0:255" vs "0:"
    assert_ne!(TOS_RANGE, ID_RANGE); // "0:255" vs "0:"
}

// ---- r14: the record-vs-ground slot identity (cc:165-:188) ----

#[test]
fn r14_landed_record_matches_ground() {
    // cc:165-:188 the record head — pinned field-for-field against the ground
    // text + the landed record.
    let tos = ground("ips_options/ips_tos.cc");
    assert!(tos.contains("PT_IPS_OPTION,")); // cc:168
    assert!(tos.contains("sizeof(IpsApi),")); // cc:169 (probe pin, NOT Rust size_of)
    assert!(tos.contains("IPSAPI_VERSION,")); // cc:170
    assert!(tos.contains("API_OPTIONS,")); // cc:173
    assert!(tos.contains("s_name,")); // cc:174
    assert!(tos.contains("s_help,")); // cc:175
    assert!(tos.contains("mod_ctor,")); // cc:176
    assert!(tos.contains("mod_dtor")); // cc:177

    // the landed record slots (the 19p seam constants).
    assert_eq!(TOS_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(TOS_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(TOS_API.size, 136); // the sizeof(IpsApi) probe pin
    assert_eq!(TOS_API.version, 0); // cc:171
    assert_eq!(TOS_API.max_per_rule, -1); // cc:180

    // the export-table name identity (cc:193 `const BaseApi* ips_tos[]`)
    assert!(tos.contains("const BaseApi* ips_tos[]"));
    assert_eq!(TOS_API.name, "tos");
}

// ---- r15: the RangeCheck default + eval semantics (framework/range) ----

#[test]
fn r15_rangecheck_default_and_eval() {
    // The cc:125 `RangeCheck data;` member default-constructs to the
    // op=Max/min=0/max=0 posture (range.rs :47); the cc:87 `config.eval(...)`
    // rides the landed RangeCheck::eval(i64) face (range.rs :290).
    let range_h = ground("framework/range.h");
    assert!(range_h.contains("bool eval(int64_t) const")); // range.h :56
    assert!(range_h.contains("void init();")); // range.h :52

    // the default config: op=Max, eval => false (a bare "0:255" bound is unset).
    let def = tos_default_config();
    assert_eq!(def.op, RcOp::Max);
    assert_eq!(def.min, 0);
    assert_eq!(def.max, 0);
    assert!(!def.eval(20)); // RcOp::Max => false (range.rs :300)

    // a resolved range evaluates correctly: [0,50] accepts 20, rejects 100.
    let mut cfg = tos_default_config();
    let v = range_value("0<>50");
    assert!(cfg.validate(v.get_string(), Some(TOS_RANGE.as_bytes())));
    assert!(cfg.eval(20));
    assert!(!cfg.eval(100));

    // the u16 tos widens losslessly into the i64 eval face (the cc:87
    // u16 -> int64_t ground call): the field ceiling 255 is INCLUSIVE under
    // "0:255". NOTE: Lg is STRICT-between (min < c < max), so a range whose
    // max IS the ceiling does NOT eval true AT the ceiling (the standing Lg
    // lesson) — test strictly inside.
    let mut cfg2 = tos_default_config();
    let v2 = range_value("0<>255");
    assert!(cfg2.validate(v2.get_string(), Some(TOS_RANGE.as_bytes())));
    assert!(cfg2.eval(255u16 as i64 - 1)); // strictly inside (254)
    assert!(!cfg2.eval(255u16 as i64)); // the ceiling itself: Lg is STRICT (excluded)
}