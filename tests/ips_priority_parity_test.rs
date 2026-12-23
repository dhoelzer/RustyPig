//! Row 19w parity twin — the SEVENTH body of the ips_options fleet campaign.
//! Rows 19q-19v landed the first six bodies; this row lands ground
//! ips_options/ips_priority.cc (123 L, md5 6270047c517507ad532ab23ecb788737)
//! ported to src/ips_options/ips_priority.rs — the PRIORITY_API record,
//! the PriorityModule ctor + set() write seat, the s_params sentinel, the
//! export table, AND the set_priority instantiator static (src/framework/
//! ips_option.rs, ground framework/ips_option.cc :77-:78) — the
//! set_gid/set_rev/set_sid/set_target/set_message family, but the
//! FIRST PT_INT body after the tie: the param is PT_INT (cc:39, ground
//! range "1:max31") and the set() read face is v.get_int32() (cc:64),
//! an i32 read into the u32 seat (the ground `uint32_t priority` seat,
//! signature.h :109 — a two's-complement reinterpret carried as `as u32`).
//!
//! The row's headline pin (r08) is the campaign's SIXTH behavioral pin:
//! priority_ctor (cc:83-:88) writes through a constructed OtnHandle and the
//! sigInfo.priority mutation is observed, with the gid/sid/rev/target/
//! message seats proven untouched. The set() calls ride the INHERENT
//! PriorityModule::set UFCS form (the 19r method-resolution lesson: the
//! ModuleVirt::set &self trait default would otherwise shadow the
//! inherent &mut self write at the call site). The int param binds via
//! Value::from_u64 (the 19s/19t/19u numeric face; get_int32 coerces the
//! u64 seat via str: Vec -> the i32 face).
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride this twin.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::treenodes::{OptTreeNode, GID_DEFAULT, TARGET_NONE};
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{IpsApiRecord, IpsOption, RuleOptType};
use snort3::framework::module::ModuleVirt;
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_priority::{
    mod_ctor, priority_ctor, IPS_PRIORITY_API_TABLE, PRIORITY_API, PRIORITY_S_HELP, PRIORITY_S_NAME,
    PRIORITY_S_PARAMS, PriorityModule, PLUGIN_SO_RELOAD,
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
    let pri = ground("ips_options/ips_priority.cc");

    // the name + help identity (cc:31, cc:45-:46)
    assert!(pri.contains("#define s_name \"priority\""));
    assert!(pri.contains("rule option for prioritizing events"));

    // the s_params table (cc:37-:43): the positional `~` INT row + the
    // PT_MAX sentinel (ground range "1:max31" at cc:39 — deferred row)
    assert!(pri.contains("static const Parameter s_params[]"));
    assert!(pri.contains("{ \"~\", Parameter::PT_INT, \"1:max31\", nullptr,"));
    assert!(pri.contains("{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }"));

    // the module class + the DETECT usage override (cc:48-:55)
    assert!(pri.contains("class PriorityModule : public Module"));
    assert!(pri.contains("Usage get_usage() const override"));
    assert!(pri.contains("return DETECT;"));

    // the set() write seat (cc:61-:66) — the i32 read face
    assert!(pri.contains("bool PriorityModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(pri.contains("assert(v.is(\"~\"));"));
    assert!(pri.contains("priority = v.get_int32();"));

    // the IpsInfo-CONSUMING option ctor (cc:83-:88)
    assert!(pri.contains("static IpsOption* priority_ctor(Module* p, IpsInfo& info)"));
    assert!(pri.contains("IpsOption::set_priority(info, m->priority);"));
    assert!(pri.contains("return nullptr;"));

    // the record + the export table (cc:90-:123)
    assert!(pri.contains("static const IpsApi priority_api ="));
    assert!(pri.contains("OPT_TYPE_META,"));
    assert!(pri.contains("PROTO_BIT__NONE"));
    assert!(pri.contains("const BaseApi* ips_priority[]"));
}

// ---- the landed record: PRIORITY_API field-for-field vs the ground priority_api ----

#[test]
fn r02_landed_priority_api_record() {
    // The landed PRIORITY_API static (ips_priority.rs) IS the ground
    // priority_api (cc:90-:113) — pinned here against the real face, not a
    // reconstruction.
    assert_eq!(PRIORITY_API.ptype, 3); // PT_IPS_OPTION (base_api.h:76)
    assert_eq!(PRIORITY_API.size, 136); // sizeof(IpsApi) probe pin (base_api.h:77)
    assert_eq!(PRIORITY_API.api_version, 1900548); // IPSAPI_VERSION (base_api.h:78)
    assert_eq!(PRIORITY_API.version, 0); // base_api.h:79
    assert_eq!(PRIORITY_API.features, PLUGIN_SO_RELOAD); // PLUGIN_SO_RELOAD (base_api.h:80)
    assert_eq!(PRIORITY_API.options, 0); // API_OPTIONS (base_api.h:81)
    assert_eq!(PRIORITY_API.name, PRIORITY_S_NAME); // s_name (base_api.h:82)
    assert_eq!(PRIORITY_API.help, PRIORITY_S_HELP); // s_help (base_api.h:83)
    assert_eq!(PRIORITY_API.opt_type, RuleOptType::OptTypeMeta as u32); // OPT_TYPE_META=2
    assert_eq!(PRIORITY_API.max_per_rule, 1); // cc:105 `1,` — one priority per rule
    assert_eq!(PRIORITY_API.protos, 0); // PROTO_BIT__NONE (ips_option.h:184)
}

// ---- the landed record: the presence-bool pattern ----

#[test]
fn r03_landed_priority_api_presence() {
    // mod_ctor/mod_dtor/ctor SET; everything else nullptr at the pinned
    // posture (the 19p seam presence pattern, cc:101-:112).
    assert!(PRIORITY_API.mod_ctor && PRIORITY_API.mod_dtor); // cc:101-:102
    assert!(PRIORITY_API.ctor); // cc:110 priority_ctor (the REAL write face)
    assert!(!(PRIORITY_API.pinit || PRIORITY_API.pterm || PRIORITY_API.tinit || PRIORITY_API.tterm)); // cc:106-:109
    assert!(!PRIORITY_API.dtor); // cc:111
    assert!(!PRIORITY_API.verify); // cc:112
}

// ---- the landed s_params table ----

#[test]
fn r04_landed_s_params() {
    // cc:37-:43: the positional `~` INT row + the PT_MAX sentinel.
    assert_eq!(PRIORITY_S_PARAMS.len(), 2);

    let row0 = &PRIORITY_S_PARAMS[0];
    assert_eq!(row0.name, Some("~")); // cc:39
    assert_eq!(row0.ptype, PtType::PtInt); // cc:39 PT_INT

    let sentinel = &PRIORITY_S_PARAMS[1];
    assert_eq!(sentinel.name, None); // cc:42 nullptr
    assert_eq!(sentinel.ptype, PtType::PtMax); // cc:42 PT_MAX
}

// ---- the landed module ctor face ----

#[test]
fn r05_landed_priority_module_ctor() {
    // cc:48-:55 `class PriorityModule : public Module` over
    // `Module(s_name, s_help, s_params)` (cc:51); cc:58
    // `uint32_t priority = 0;` inits 0.
    let m = PriorityModule::new();
    let base = m.base();

    assert_eq!(base.get_name(), Some(PRIORITY_S_NAME)); // cc:51 s_name
    assert_eq!(base.get_help(), Some(PRIORITY_S_HELP)); // cc:51 s_help
    assert!(!base.is_list()); // cc:51 is_list defaults false
    assert_eq!(m.priority, 0); // cc:58 `uint32_t priority = 0;`
    // cc:51 s_params — pinned field-wise (Parameter carries no PartialEq)
    let landed = base.get_parameters().expect("params present");
    assert_eq!(landed.len(), PRIORITY_S_PARAMS.len());
    for (l, g) in landed.iter().zip(PRIORITY_S_PARAMS.iter()) {
        assert_eq!(l.name, g.name);
        assert_eq!(l.ptype as u32, g.ptype as u32);
        assert_eq!(l.deflt, g.deflt);
    }
    // the identity face: the ctor passed the same static table through
    assert!(landed.as_ptr() == PRIORITY_S_PARAMS.as_ptr());
}

// ---- the landed module usage override ----

#[test]
fn r06_landed_priority_module_usage() {
    // cc:54-:55 `Usage get_usage() const override { return DETECT; }` —
    // DETECT=3 (module.h:216 enum order, pinned at the 18d home).
    let m = PriorityModule::new();
    assert_eq!(m.get_usage(), 3);
}

// ---- the set() write seat (cc:61-:66) — the module-level behavioral pin ----

#[test]
fn r07_landed_priority_module_set() {
    // cc:61-:66 `bool PriorityModule::set(const char*, Value& v,
    // SnortConfig*) { assert(v.is("~")); priority = v.get_int32();
    // return true; }`. The cc:64 read is an i32 (get_int32) into the u32
    // seat — the landed ride casts `as u32`.
    let mut m = PriorityModule::new();

    // bind the `~` INT parameter onto the Value (the C v.set(&pp) posture,
    // flog_parity_test.rs :297 precedent — a local static rides the
    // &'static Parameter face set_param needs). The numeric value rides
    // Value::from_u64 (the 19s/19t/19u numeric face).
    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtInt, deflt: None };
    let mut v = Value::from_u64(31); // the ground range "1:max31" top edge
    v.set_param(&TILDE);
    assert!(v.is("~")); // cc:63 assert(v.is("~"))

    // the UFCS form (the 19r method-resolution lesson): the ModuleVirt::set
    // &self trait default would otherwise shadow the inherent &mut self
    assert!(PriorityModule::set(&mut m, "~", &mut v)); // cc:65 `return true;`
    assert_eq!(m.priority, 31); // cc:64 `priority = v.get_int32();`
}

// ---- THE HEADLINE PIN: priority_ctor -> set_priority -> sigInfo.priority write (cc:83-:88) ----

#[test]
fn r08_landed_priority_ctor_writes_siginfo() {
    // cc:83-:88 `static IpsOption* priority_ctor(Module* p, IpsInfo& info)` —
    // the IpsInfo-CONSUMING ctor (the 19r/19s/19t/19u/19v twins). The
    // ground body casts p to PriorityModule*, calls IpsOption::
    // set_priority(info, m->priority) (framework/ips_option.cc :77-:78
    // `info.otn->sigInfo.priority = pri;`), then `return nullptr;` (cc:87).
    let mut m = PriorityModule::new();
    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtInt, deflt: None };

    // set the module priority seat first (the set() face)
    let mut v = Value::from_u64(5);
    v.set_param(&TILDE);
    assert!(PriorityModule::set(&mut m, "~", &mut v));
    assert_eq!(m.priority, 5); // cc:58 seat

    let otn: snort3::detection::treenodes::OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    assert_eq!(otn.borrow().sigInfo.gid, GID_DEFAULT); // pre-write defaults
    assert_eq!(otn.borrow().sigInfo.sid, 0);
    assert_eq!(otn.borrow().sigInfo.rev, 0);
    assert_eq!(otn.borrow().sigInfo.target, TARGET_NONE);
    assert!(otn.borrow().sigInfo.message.is_empty());
    assert_eq!(otn.borrow().sigInfo.priority, 0); // cc:58/ground :109 pre-write 0

    let info = IpsInfo::new(otn.clone(), None);

    // THE WRITE: priority_ctor drives set_priority through the carrier
    let opt = priority_ctor(&m, &info);
    // cc:87 `return nullptr;` — the option INSTANCE is absent (META writer)
    assert!(opt.is_none());
    // cc:86 -> ips_option.cc:78 `info.otn->sigInfo.priority = pri;` — the
    // u32 priority seat now carries 5. OBSERVED.
    assert_eq!(otn.borrow().sigInfo.priority, 5);
    // the priority write did NOT disturb the other SigInfo seats (the
    // set_gid/set_sid/set_rev/set_target/set_message faces are
    // independent — each writes a DIFFERENT SigInfo field)
    assert_eq!(otn.borrow().sigInfo.gid, GID_DEFAULT);
    assert_eq!(otn.borrow().sigInfo.sid, 0);
    assert_eq!(otn.borrow().sigInfo.rev, 0);
    assert_eq!(otn.borrow().sigInfo.target, TARGET_NONE);
    assert!(otn.borrow().sigInfo.message.is_empty());
}

// ---- the set_priority instantiator static face (ips_option.cc :77-:78) ----

#[test]
fn r09_set_priority_instantiator_static() {
    // The landed IpsOption::set_priority static (framework/ips_option.rs)
    // is the ground ips_option.cc :77-:78 body. Drive it directly over a
    // carrier and observe the sigInfo.priority write (the friend-write
    // face).
    let otn: snort3::detection::treenodes::OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let info = IpsInfo::new(otn.clone(), None);

    assert_eq!(otn.borrow().sigInfo.priority, 0); // pre-write 0
    IpsOption::set_priority(&info, 42); // cc:77-:78
    assert_eq!(otn.borrow().sigInfo.priority, 42); // cc:78 `= pri;`

    // the ground body is the one-line u32 assignment; the landed face
    // matches the ips_option.cc provenance
    let opt_cc = ground("framework/ips_option.cc");
    assert!(opt_cc.contains("void IpsOption::set_priority(const IpsInfo& info, uint32_t pri)"));
    assert!(opt_cc.contains("{ info.otn->sigInfo.priority = pri; }"));
}

// ---- the numeric seat face (ground signature.h :109) ----

#[test]
fn r10_numeric_seat_provenance() {
    // The ground SigInfo.priority seat is `uint32_t priority = 0;`
    // (signature.h :109), pinned here against the ground header face.
    let sig_h = ground("detection/signature.h");
    assert!(sig_h.contains("uint32_t priority = 0;"));
    // the landed Rust seat (detection/treenodes.rs :65) is a u32 inits 0
    let tn = std::fs::read_to_string("/opt/data/snort3-rust/src/detection/treenodes.rs").unwrap();
    assert!(tn.contains("pub priority: u32,"));
}

// ---- the mod_ctor presence face ----

#[test]
fn r11_ctor_faces() {
    // cc:72-:75 mod_ctor() returns a PriorityModule (the record's
    // mod_ctor=true).
    let _module = mod_ctor();
    // the record slot rides ctor=true (the fn EXISTS with a real body)
    assert!(PRIORITY_API.ctor);
}

// ---- the export table shape ----

#[test]
fn r12_export_table() {
    // cc:115-:123 the `const BaseApi* ips_priority[]` export — the 19p
    // IpsApiTable deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_PRIORITY_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_PRIORITY_API_TABLE[0], &PRIORITY_API));
}

// ---- the record type identity (the seam REUSE face) ----

#[test]
fn r13_record_type_is_the_seam_and_matches_the_fleet() {
    // The landed PRIORITY_API is the 19p seam IpsApiRecord (REUSE, not a
    // new type) — the field order is the seam's — and its slots match the
    // 19r/19s/19t/19u/19v records EXACTLY except name/help (the fleet
    // shares max_per_rule=1, OPT_TYPE_META, ctor=true across the first
    // seven bodies).
    let rec: &IpsApiRecord = &PRIORITY_API;
    assert_eq!(rec.name, "priority");
    assert_eq!(rec.opt_type, 2);

    use snort3::ips_options::ips_gid::GID_API;
    use snort3::ips_options::ips_msg::MSG_API;
    use snort3::ips_options::ips_rev::REV_API;
    use snort3::ips_options::ips_sid::SID_API;
    use snort3::ips_options::ips_target::TARGET_API;
    // the shared fleet record-shape slots
    assert_eq!(PRIORITY_API.max_per_rule, GID_API.max_per_rule);
    assert_eq!(PRIORITY_API.opt_type, GID_API.opt_type);
    assert_eq!(PRIORITY_API.ctor, GID_API.ctor);
    assert_eq!(PRIORITY_API.features, GID_API.features);
    assert_eq!(PRIORITY_API.size, GID_API.size);
    assert_eq!(PRIORITY_API.max_per_rule, REV_API.max_per_rule);
    assert_eq!(PRIORITY_API.max_per_rule, SID_API.max_per_rule);
    assert_eq!(PRIORITY_API.max_per_rule, TARGET_API.max_per_rule);
    assert_eq!(PRIORITY_API.max_per_rule, MSG_API.max_per_rule);
    assert_eq!(PRIORITY_API.opt_type, TARGET_API.opt_type);
    // the name/help DO differ (the fleet's only record-slot divergence)
    assert_ne!(PRIORITY_API.name, GID_API.name);
    assert_ne!(PRIORITY_API.name, REV_API.name);
    assert_ne!(PRIORITY_API.name, SID_API.name);
    assert_ne!(PRIORITY_API.name, TARGET_API.name);
    assert_ne!(PRIORITY_API.name, MSG_API.name);
    assert_ne!(PRIORITY_API.help, GID_API.help);
    assert_ne!(PRIORITY_API.help, REV_API.help);
    assert_ne!(PRIORITY_API.help, SID_API.help);
    assert_ne!(PRIORITY_API.help, TARGET_API.help);
    assert_ne!(PRIORITY_API.help, MSG_API.help);
}