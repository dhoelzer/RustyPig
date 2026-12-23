//! Row 19u parity twin — the FIFTH body of the ips_options fleet campaign
//! and the FOURTH (final) member of the four-way 122-L tie. Rows 19q/19r/
//! 19s/19t landed the first four bodies; this row lands ground
//! ips_options/ips_target.cc (122 L, md5 347c1b427455d4f1f5f8a06333a15840)
//! ported to src/ips_options/ips_target.rs — the TARGET_API record, the
//! TargetModule ctor + set() write seat, the s_params sentinel, the export
//! table, AND the set_target instantiator static (src/framework/
//! ips_option.rs, ground framework/ips_option.cc :159-:160) — the
//! set_gid/set_rev/set_sid twin, but the structurally DIFFERENT body of the
//! tie (a bool arg, an enum-numeric seat, the src_ip ? TARGET_SRC :
//! TARGET_DST selection).
//!
//! The row's headline pin (r08) is the FOURTH behavioral pin of the
//! campaign: target_ctor (cc:82-:87) writes through a constructed
//! OtnHandle and the sigInfo.target mutation is observed — with the
//! src_ip=true arm writing TARGET_SRC(1) and the src_ip=false arm writing
//! TARGET_DST(2) (the ground ternary cc:160), and the gid/sid/rev seats
//! proven untouched. The set() calls ride the INHERENT TargetModule::set
//! UFCS form (the 19r method-resolution lesson: the ModuleVirt::set &self
//! trait default would otherwise shadow the inherent &mut self write at
//! the call site). The Target constants ride detection/treenodes.rs
//! (ground signature.h :91-:92).
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride this twin.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::treenodes::{OptTreeNode, GID_DEFAULT, TARGET_DST, TARGET_MAX, TARGET_NONE, TARGET_SRC};
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{IpsApiRecord, IpsOption, RuleOptType};
use snort3::framework::module::ModuleVirt;
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_target::{
    mod_ctor, target_ctor, IPS_TARGET_API_TABLE, TARGET_API, TARGET_S_HELP, TARGET_S_NAME, TARGET_S_PARAMS,
    TargetModule, PLUGIN_SO_RELOAD,
};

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

// ---- the ground body provenance (content pins) ----

#[test]
fn r01_ground_body_provenance() {
    let target = ground("ips_options/ips_target.cc");

    // the name + help identity (cc:30, cc:44-:45)
    assert!(target.contains("#define s_name \"target\""));
    assert!(target.contains("rule option to indicate target of attack"));

    // the s_params table (cc:36-:42): the positional `~` ENUM row + the
    // PT_MAX sentinel
    assert!(target.contains("static const Parameter s_params[]"));
    assert!(target.contains("{ \"~\", Parameter::PT_ENUM, \"src_ip | dst_ip\", nullptr,"));
    assert!(target.contains("{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }"));

    // the module class + the DETECT usage override (cc:47-:54)
    assert!(target.contains("class TargetModule : public Module"));
    assert!(target.contains("Usage get_usage() const override"));
    assert!(target.contains("return DETECT;"));

    // the set() write seat (cc:60-:65) — the src_ip bool + the ternary read
    assert!(target.contains("bool TargetModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(target.contains("assert(v.is(\"~\"));"));
    assert!(target.contains("target = v.get_uint8() ? false : true;"));

    // the IpsInfo-CONSUMING option ctor (cc:82-:87)
    assert!(target.contains("static IpsOption* target_ctor(Module* p, IpsInfo& info)"));
    assert!(target.contains("IpsOption::set_target(info, m->target);"));
    assert!(target.contains("return nullptr;"));

    // the record + the export table (cc:89-:122)
    assert!(target.contains("static const IpsApi target_api ="));
    assert!(target.contains("OPT_TYPE_META,"));
    assert!(target.contains("PROTO_BIT__NONE"));
    assert!(target.contains("const BaseApi* ips_target[]"));
}

// ---- the landed record: TARGET_API field-for-field vs the ground target_api ----

#[test]
fn r02_landed_target_api_record() {
    // The landed TARGET_API static (ips_target.rs) IS the ground target_api
    // (cc:89-:112) — pinned here against the real face, not a reconstruction.
    assert_eq!(TARGET_API.ptype, 3); // PT_IPS_OPTION (base_api.h:76)
    assert_eq!(TARGET_API.size, 136); // sizeof(IpsApi) probe pin (base_api.h:77)
    assert_eq!(TARGET_API.api_version, 1900548); // IPSAPI_VERSION (base_api.h:78)
    assert_eq!(TARGET_API.version, 0); // base_api.h:79
    assert_eq!(TARGET_API.features, PLUGIN_SO_RELOAD); // PLUGIN_SO_RELOAD (base_api.h:80)
    assert_eq!(TARGET_API.options, 0); // API_OPTIONS (base_api.h:81)
    assert_eq!(TARGET_API.name, TARGET_S_NAME); // s_name (base_api.h:82)
    assert_eq!(TARGET_API.help, TARGET_S_HELP); // s_help (base_api.h:83)
    assert_eq!(TARGET_API.opt_type, RuleOptType::OptTypeMeta as u32); // OPT_TYPE_META=2
    assert_eq!(TARGET_API.max_per_rule, 1); // cc:104 `1,` — one target per rule
    assert_eq!(TARGET_API.protos, 0); // PROTO_BIT__NONE (ips_option.h:184)
}

// ---- the landed record: the presence-bool pattern ----

#[test]
fn r03_landed_target_api_presence() {
    // mod_ctor/mod_dtor/ctor SET; everything else nullptr at the pinned
    // posture (the 19p seam presence pattern, cc:100-:111).
    assert!(TARGET_API.mod_ctor && TARGET_API.mod_dtor); // cc:100-:101
    assert!(TARGET_API.ctor); // cc:109 target_ctor (the REAL write face)
    assert!(!(TARGET_API.pinit || TARGET_API.pterm || TARGET_API.tinit || TARGET_API.tterm)); // cc:105-:108
    assert!(!TARGET_API.dtor); // cc:110
    assert!(!TARGET_API.verify); // cc:111
}

// ---- the landed s_params table ----

#[test]
fn r04_landed_s_params() {
    // cc:36-:42: the positional `~` ENUM row + the PT_MAX sentinel.
    assert_eq!(TARGET_S_PARAMS.len(), 2);

    let row0 = &TARGET_S_PARAMS[0];
    assert_eq!(row0.name, Some("~")); // cc:38
    assert_eq!(row0.ptype, PtType::PtEnum); // cc:38 PT_ENUM

    let sentinel = &TARGET_S_PARAMS[1];
    assert_eq!(sentinel.name, None); // cc:41 nullptr
    assert_eq!(sentinel.ptype, PtType::PtMax); // cc:41 PT_MAX
}

// ---- the landed module ctor face ----

#[test]
fn r05_landed_target_module_ctor() {
    // cc:47-:54 `class TargetModule : public Module` over
    // `Module(s_name, s_help, s_params)` (cc:50); cc:57 `bool target =
    // false` default.
    let m = TargetModule::new();
    let base = m.base();

    assert_eq!(base.get_name(), Some(TARGET_S_NAME)); // cc:50 s_name
    assert_eq!(base.get_help(), Some(TARGET_S_HELP)); // cc:50 s_help
    assert!(!base.is_list()); // cc:50 is_list defaults false
    assert!(!m.target); // cc:57 `bool target = false;`
    // cc:50 s_params — pinned field-wise (Parameter carries no PartialEq)
    let landed = base.get_parameters().expect("params present");
    assert_eq!(landed.len(), TARGET_S_PARAMS.len());
    for (l, g) in landed.iter().zip(TARGET_S_PARAMS.iter()) {
        assert_eq!(l.name, g.name);
        assert_eq!(l.ptype as u32, g.ptype as u32);
        assert_eq!(l.deflt, g.deflt);
    }
    // the identity face: the ctor passed the same static table through
    assert!(landed.as_ptr() == TARGET_S_PARAMS.as_ptr());
}

// ---- the landed module usage override ----

#[test]
fn r06_landed_target_module_usage() {
    // cc:53-:54 `Usage get_usage() const override { return DETECT; }` —
    // DETECT=3 (module.h:216 enum order, pinned at the 18d home).
    let m = TargetModule::new();
    assert_eq!(m.get_usage(), 3);
}

// ---- the set() write seat (cc:60-:65) — the module-level behavioral pin ----

#[test]
fn r07_landed_target_module_set() {
    // cc:60-:65 `bool TargetModule::set(const char*, Value& v, SnortConfig*)
    // { assert(v.is("~")); target = v.get_uint8() ? false : true; return
    // true; }`. The cc:63 read is a ZERO-TEST (get_uint8() ? false : true
    // == get_uint8() == 0).
    let mut m = TargetModule::new();

    // bind the `~` ENUM parameter onto the Value (the C v.set(&pp) posture,
    // flog_parity_test.rs :297 precedent — a local static rides the
    // &'static Parameter face set_param needs). The enum range-sequence
    // face rides Value::from_u64 (the mpls twin :104 precedent).
    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtEnum, deflt: None };
    // cc:63 `v.get_uint8() ? false : true` — a NONZERO uint8 (1) maps to
    // false (src_ip), a ZERO uint8 maps to true (dst_ip).
    let mut v = Value::from_u64(1); // nonzero -> target=false (src_ip)
    v.set_param(&TILDE);
    assert!(v.is("~")); // cc:62 assert(v.is("~"))

    // the UFCS form (the 19r method-resolution lesson): the ModuleVirt::set
    // &self trait default would otherwise shadow the inherent &mut self
    assert!(TargetModule::set(&mut m, "~", &mut v)); // cc:64 `return true;`
    assert!(!m.target); // cc:63 `v.get_uint8() ? false : true;` -> 1 is nonzero -> false

    // the ZERO arm: get_uint8()==0 -> true (dst_ip)
    let mut v0 = Value::from_u64(0);
    v0.set_param(&TILDE);
    assert!(TargetModule::set(&mut m, "~", &mut v0));
    assert!(m.target); // cc:63 -> 0 -> true
}

// ---- THE HEADLINE PIN: target_ctor -> set_target -> sigInfo.target write (cc:82-:87) ----

#[test]
fn r08_landed_target_ctor_writes_siginfo() {
    // cc:82-:87 `static IpsOption* target_ctor(Module* p, IpsInfo& info)` —
    // the IpsInfo-CONSUMING ctor (the 19r gid_ctor / 19s rev_ctor / 19t
    // sid_ctor twin). The ground body casts p to TargetModule*, calls
    // IpsOption::set_target(info, m->target) (framework/ips_option.cc
    // :159-:160 `info.otn->sigInfo.target = (src_ip ? TARGET_SRC :
    // TARGET_DST);`), then `return nullptr;` (cc:86).
    //
    // THE STRUCTURAL DIFFERENCE of the tie: the arg is a bool (src_ip), and
    // the write is the enum-numeric seat (TARGET_SRC=1 / TARGET_DST=2).
    // Set the module's target seat first (the set() face), then drive
    // target_ctor through a constructed OtnHandle and observe the
    // sigInfo.target mutation under BOTH arms.
    let mut m = TargetModule::new();
    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtEnum, deflt: None };

    // ARM 1: target=false (src_ip) -> the ctor writes TARGET_SRC(1)
    let mut v = Value::from_u64(1); // nonzero -> target=false (src_ip)
    v.set_param(&TILDE);
    assert!(TargetModule::set(&mut m, "~", &mut v));
    assert!(!m.target); // cc:57 seat: false (src_ip)

    let otn: snort3::detection::treenodes::OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    assert_eq!(otn.borrow().sigInfo.target, TARGET_NONE); // pre-write = 0 (treenodes.rs :75)
    assert_eq!(otn.borrow().sigInfo.gid, GID_DEFAULT); // the gid seat untouched
    assert_eq!(otn.borrow().sigInfo.sid, 0); // the sid seat untouched
    assert_eq!(otn.borrow().sigInfo.rev, 0); // the rev seat untouched

    let info = IpsInfo::new(otn.clone(), None);

    // THE WRITE: target_ctor drives set_target through the carrier
    let opt = target_ctor(&m, &info);
    // cc:86 `return nullptr;` — the option INSTANCE is absent (META writer)
    assert!(opt.is_none());
    // cc:85 -> ips_option.cc:160 `info.otn->sigInfo.target = (src_ip ?
    // TARGET_SRC : TARGET_DST);` — src_ip=false -> TARGET_DST(2). OBSERVED.
    assert_eq!(otn.borrow().sigInfo.target, TARGET_DST);
    // the target write did NOT disturb the gid/sid/rev seats (the
    // set_gid/set_sid/set_rev faces are independent — each writes a
    // DIFFERENT SigInfo field)
    assert_eq!(otn.borrow().sigInfo.gid, GID_DEFAULT);
    assert_eq!(otn.borrow().sigInfo.sid, 0);
    assert_eq!(otn.borrow().sigInfo.rev, 0);

    // ARM 2: target=true (dst_ip) -> the ctor writes TARGET_SRC... wait —
    // the ground set_target arg is `src_ip` (the module target bool IS the
    // src_ip face: cc:85 passes m->target, cc:160 selects src_ip ? SRC :
    // DST). A target=true seat -> src_ip=true -> TARGET_SRC(1). Re-drive
    // over a fresh otn.
    let mut m2 = TargetModule::new();
    let mut v2 = Value::from_u64(0); // zero -> target=true (dst_ip seat)
    v2.set_param(&TILDE);
    assert!(TargetModule::set(&mut m2, "~", &mut v2));
    assert!(m2.target); // cc:57 seat: true
    let otn2: snort3::detection::treenodes::OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let info2 = IpsInfo::new(otn2.clone(), None);
    assert!(target_ctor(&m2, &info2).is_none());
    // m2.target=true -> src_ip=true -> TARGET_SRC(1)
    assert_eq!(otn2.borrow().sigInfo.target, TARGET_SRC);
}

// ---- the set_target instantiator static face (ips_option.cc :159-:160) ----

#[test]
fn r09_set_target_instantiator_static() {
    // The landed IpsOption::set_target static (framework/ips_option.rs) is
    // the ground ips_option.cc :159-:160 body. Drive it directly over a
    // carrier and observe the sigInfo.target write under BOTH arms (the
    // friend-write face).
    let otn: snort3::detection::treenodes::OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let info = IpsInfo::new(otn.clone(), None);

    assert_eq!(otn.borrow().sigInfo.target, TARGET_NONE); // pre-write = 0 (treenodes.rs :75)
    IpsOption::set_target(&info, true); // cc:159-:160 src_ip=true
    assert_eq!(otn.borrow().sigInfo.target, TARGET_SRC); // cc:160 `= TARGET_SRC;`
    IpsOption::set_target(&info, false); // cc:159-:160 src_ip=false
    assert_eq!(otn.borrow().sigInfo.target, TARGET_DST); // cc:160 `= TARGET_DST;`

    // the ground body is the one-line ternary write; the landed face matches
    // the ips_option.cc provenance
    let opt_cc = ground("framework/ips_option.cc");
    assert!(opt_cc.contains("void IpsOption::set_target(const IpsInfo& info, bool src_ip)"));
    assert!(opt_cc.contains("{ info.otn->sigInfo.target = (src_ip ? TARGET_SRC : TARGET_DST); }"));
}

// ---- the Target face (ground signature.h :91-:92) ----

#[test]
fn r10_target_enum_constants() {
    // The Target face landed in detection/treenodes.rs mirrors the ground
    // enum signature.h :91-:92 `{ TARGET_NONE, TARGET_SRC, TARGET_DST,
    // TARGET_MAX = TARGET_DST }` — the C ordinals 0/1/2 + the MAX alias.
    assert_eq!(TARGET_NONE, 0); // signature.h:92 TARGET_NONE (first enumerator)
    assert_eq!(TARGET_SRC, 1); // signature.h:92 TARGET_SRC
    assert_eq!(TARGET_DST, 2); // signature.h:92 TARGET_DST
    assert_eq!(TARGET_MAX, TARGET_DST); // signature.h:92 `TARGET_MAX = TARGET_DST`

    // the ground provenance carries the enum face
    let sig_h = ground("detection/signature.h");
    assert!(sig_h.contains("enum Target"));
    assert!(sig_h.contains("TARGET_NONE, TARGET_SRC, TARGET_DST"));
    assert!(sig_h.contains("TARGET_MAX = TARGET_DST"));
}

// ---- the mod_ctor presence face ----

#[test]
fn r11_ctor_faces() {
    // cc:71-:74 mod_ctor() returns a TargetModule (the record's mod_ctor=true).
    let _module = mod_ctor();
    // the record slot rides ctor=true (the fn EXISTS with a real body)
    assert!(TARGET_API.ctor);
}

// ---- the export table shape ----

#[test]
fn r12_export_table() {
    // cc:114-:122 the `const BaseApi* ips_target[]` export — the 19p
    // IpsApiTable deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_TARGET_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_TARGET_API_TABLE[0], &TARGET_API));
}

// ---- the record type identity (the seam REUSE face) ----

#[test]
fn r13_record_type_is_the_seam_and_matches_the_tie() {
    // The landed TARGET_API is the 19p seam IpsApiRecord (REUSE, not a new
    // type) — the field order is the seam's — and its slots match the 19r/
    // 19s/19t tie records EXACTLY except name/help (closing the four-way
    // tie: all four share max_per_rule=1, OPT_TYPE_META, ctor=true).
    let rec: &IpsApiRecord = &TARGET_API;
    assert_eq!(rec.name, "target");
    assert_eq!(rec.opt_type, 2);

    use snort3::ips_options::ips_gid::GID_API;
    use snort3::ips_options::ips_rev::REV_API;
    use snort3::ips_options::ips_sid::SID_API;
    // the shared tie record-shape slots
    assert_eq!(TARGET_API.max_per_rule, GID_API.max_per_rule);
    assert_eq!(TARGET_API.opt_type, GID_API.opt_type);
    assert_eq!(TARGET_API.ctor, GID_API.ctor);
    assert_eq!(TARGET_API.features, GID_API.features);
    assert_eq!(TARGET_API.size, GID_API.size);
    assert_eq!(TARGET_API.max_per_rule, REV_API.max_per_rule);
    assert_eq!(TARGET_API.opt_type, REV_API.opt_type);
    assert_eq!(TARGET_API.max_per_rule, SID_API.max_per_rule);
    assert_eq!(TARGET_API.opt_type, SID_API.opt_type);
    // the name/help DO differ (the tie's only record-slot divergence)
    assert_ne!(TARGET_API.name, GID_API.name);
    assert_ne!(TARGET_API.name, REV_API.name);
    assert_ne!(TARGET_API.name, SID_API.name);
    assert_ne!(TARGET_API.help, GID_API.help);
    assert_ne!(TARGET_API.help, REV_API.help);
    assert_ne!(TARGET_API.help, SID_API.help);
}