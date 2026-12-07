//! Row 20a parity twin — the ELEVENTH body of the ips_options fleet campaign.
//! Rows 19q-19z landed the first ten bodies; this row lands ground
//! ips_options/ips_enable.cc (129 L, md5 40d25ec7eac766638cdb65d2abcd9482)
//! ported to src/ips_options/ips_enable.rs — the ENABLE_API record, the
//! EnableModule ctor (the THREE-arg Module::new_params face over the
//! "~enable" PT_ENUM param table), the begin()/set() write ladders, the
//! enable_ctor (the FIRST set_enabled instantiator) and the export table.
//!
//! THE CAMPAIGN'S HEADLINE DIFFERENCES of 20a: (a) the FIRST WRITE INTO the
//! otn node's OWN enable seat (NOT SigInfo — 19q-19y all wrote SigInfo
//! seats): enable_ctor -> IpsOption::set_enabled -> otn set_enabled + the
//! FIRST-alloc rule_states leg; (b) the FIRST set_* static THAT ALLOCATES
//! (the ground `new RuleStateMap` at ips_option.cc :111, over the pub
//! sc.rule_states seat snort_configp.rs :493); (c) the FIRST IpsOption::
//! Enable tri-state (NO=0/YES=1/INHERIT=2, ips_option.h :123) mapped onto
//! the landed main::policy::Enable (Disabled/Enabled/InheritEnable,
//! policy.rs :84-:89) through EnableOption::to_policy; (d) the FIRST
//! begin() override among the landed bodies (cc:62-:66 forces the member
//! to YES); (e) the FIRST "~enable" tilde-parameter (cc:39 — the 19q-19y
//! tilde params were all the bare "~"); (f) the FIRST null dtor after
//! 19z's non-null dtor (cc:117 `nullptr,`); (g) the FIRST REAL module ctor
//! (mod_ctor cc:79-:82) — 19z's js_data_ctor was the first REAL OPTION ctor,
//! 20a's mod_ctor is the first REAL MODULE ctor.
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride this twin.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{IpsApiRecord, IpsOption};
use snort3::framework::module::ModuleVirt;
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_enable::{
    ENABLE_API, ENABLE_S_HELP, ENABLE_S_NAME, EnableModule, EnableOption, IPS_ENABLE_API_TABLE,
    PLUGIN_SO_RELOAD, enable_ctor, mod_ctor,
};
use snort3::main::policy::Enable;
use snort3::main::snort_configp::SnortConfig;

fn otn() -> OtnHandle {
    Rc::new(RefCell::new(OptTreeNode::new()))
}

#[test]
fn r01_landed_names_match_ground() {
    assert_eq!(ENABLE_S_NAME, "enable"); // cc:31
    assert_eq!(
        ENABLE_S_HELP,
        "stub rule option to enable or disable full rule"
    ); // cc:45-:46
}

#[test]
fn r02_landed_param_table_matches_ground() {
    let m = EnableModule::new();
    let base = m.base();
    let landed = base.get_parameters().expect("params present");
    assert_eq!(landed.len(), 2); // cc:37-:43 + the PT_MAX sentinel
                              // cc:39 `{ "~enable", PT_ENUM, "no | yes | inherit", "yes", ... }`
    assert_eq!(landed[0].name, Some("~enable")); // cc:39 — the FIRST "~enable" tilde face
    assert_eq!(landed[0].ptype, snort3::framework::parameter::Type::PtEnum);
    assert_eq!(landed[0].deflt, Some("yes")); // cc:39 default "yes"
                                              // cc:42 `{ nullptr, PT_MAX, ... }`
    assert_eq!(landed[1].name, None);
    assert_eq!(landed[1].ptype, snort3::framework::parameter::Type::PtMax);
    assert_eq!(landed[1].deflt, None);
}

#[test]
fn r03_landed_module_ctor_face() {
    let m = EnableModule::new();
    let base = m.base();
    assert_eq!(base.get_name(), Some(ENABLE_S_NAME)); // cc:51 s_name
    assert_eq!(base.get_help(), Some(ENABLE_S_HELP)); // cc:51 s_help
    // cc:59 `IpsOption::Enable enable = IpsOption::NO;` — the member default
    assert_eq!(m.enable, EnableOption::No);
}

#[test]
fn r04_landed_begin_forces_yes() {
    // cc:62-:66 `begin(...) { enable = IpsOption::YES; return true; }` —
    // the FIRST begin() override among the landed bodies: a no-arg-value
    // begin that FORCES the member to YES.
    let mut m = EnableModule::new();
    assert_eq!(m.enable, EnableOption::No); // the cc:59 member default
    // UFCS law: a plain `m.begin(...)` autoref-steps to &EnableModule
    // FIRST, where the ModuleVirt::begin(&self) default (module.rs :141)
    // wins over the inherent &mut self — the write seat must ride UFCS
    // (the 19r UFCS precedent).
    assert!(EnableModule::begin(&mut m, "", 0)); // cc:65 `return true;`
    assert_eq!(m.enable, EnableOption::Yes); // cc:64 `enable = IpsOption::YES;`
}

#[test]
fn r05_landed_set_reads_uint8_cast() {
    // cc:68-:73 `set(...) { assert(v.is("~enable")); enable =
    // IpsOption::Enable(v.get_uint8()); return true; }` — the inherent
    // write seat. The cc:71 u8 cast rides the EnableOption ground ordinal
    // (No=0/Yes=1/Inherit=2). The debug_assert(v.is("~enable")) face is a
    // debug-only guard; the landed set() reads the u8 regardless. Pin the
    // three ground arms.
    let mut m = EnableModule::new();

    // bind the "~enable" ENUM parameter onto the Value (the C v.set(&pp)
    // posture — the 19u target twin :183-:188 precedent: a local static
    // rides the &'static Parameter face set_param needs; the cc:70
    // assert(v.is("~enable")) debug_assert face requires the bound name).
    static TILDE_ENABLE: Parameter = Parameter {
        name: Some("~enable"),
        ptype: PtType::PtEnum,
        deflt: None,
    };
    // arm YES (1) — cc:123 `YES` = 1
    let mut v1 = Value::from_u64(1);
    v1.set_param(&TILDE_ENABLE);
    assert!(v1.is("~enable")); // cc:70 assert(v.is("~enable"))
    assert_eq!(v1.get_uint8(), 1);
    EnableModule::set(&mut m, "", &mut v1); // UFCS law (19r precedent)
    assert_eq!(m.enable, EnableOption::Yes);
    // arm INHERIT (2) — cc:123 `INHERIT` = 2
    let mut v2 = Value::from_u64(2);
    v2.set_param(&TILDE_ENABLE);
    EnableModule::set(&mut m, "", &mut v2);
    assert_eq!(m.enable, EnableOption::Inherit);
    // arm NO (0) — cc:123 `NO` = 0
    let mut v0 = Value::from_u64(0);
    v0.set_param(&TILDE_ENABLE);
    EnableModule::set(&mut m, "", &mut v0);
    assert_eq!(m.enable, EnableOption::No);
}

#[test]
fn r06_landed_enableoption_tri_state_and_map() {
    // cc:123 `enum Enable { NO, YES, INHERIT };` — the ground tri-state.
    assert_eq!(EnableOption::No.code(), 0);
    assert_eq!(EnableOption::Yes.code(), 1);
    assert_eq!(EnableOption::Inherit.code(), 2);
    // cc:113-:120 the ground `switch (ie)` map: NO→DISABLED, INHERIT→
    // INHERIT_ENABLE, default (YES)→ENABLED — onto the landed policy::
    // Enable face.
    assert_eq!(EnableOption::No.to_policy(), Enable::Disabled);
    assert_eq!(EnableOption::Inherit.to_policy(), Enable::InheritEnable);
    assert_eq!(EnableOption::Yes.to_policy(), Enable::Enabled);
    // the landed Default = the ground NO arm
    assert_eq!(EnableOption::default(), EnableOption::No);
}

#[test]
fn r07_landed_module_get_usage_detect() {
    // cc:55-:56 `Usage get_usage() const override { return DETECT; }`
    let m = EnableModule::new();
    assert_eq!(<EnableModule as ModuleVirt>::get_usage(&m), 3); // C_USAGE_DETECT
}

#[test]
fn r08_landed_mod_ctor_returns_module() {
    // cc:79-:82 `static Module* mod_ctor() { return new EnableModule; }`
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(ENABLE_S_NAME));
    assert_eq!(m.enable, EnableOption::No); // the cc:59 member default
}

#[test]
fn r09_landed_enable_ctor_writes_otn_enable_seat() {
    // cc:89-:94 `enable_ctor(...) { const EnableModule* m = ...;
    // IpsOption::set_enabled(info, m->enable); return nullptr; }` — the
    // FIRST set_enabled instantiator: writes the otn node's OWN enable
    // seat (NOT SigInfo) and returns nullptr (NO option instance).
    let sc = Some(SnortConfig::new(Some("r09")));
    let handle = otn();
    let mut i = IpsInfo::new(handle.clone(), sc);
    let m = EnableModule::new();
    // member default NO -> policy DISABLED
    let opt = enable_ctor(&m, &mut i);
    assert!(opt.is_none()); // cc:93 `return nullptr;`
    assert_eq!(handle.borrow().enable, Enable::Disabled); // treenodes.h :225-:226
    // the FIRST-alloc rule_states leg (cc:110-:111)
    let sc_ref = i.sc.as_ref().expect("sc present");
    assert!(sc_ref.rule_states.is_some()); // the Some(RuleStateMapFace) alloc
    assert!(sc_ref.rule_states.is_some()); // the Some(RuleStateMapFace) alloc (unit face carries no data)
}

#[test]
fn r10_landed_enable_ctor_no_arm_vs_inherit_arm() {
    // the ground map (cc:113-:120): NO→DISABLED, INHERIT→INHERIT_ENABLE,
    // default (YES)→ENABLED — pinned through enable_ctor for all three.
    let sc = Some(SnortConfig::new(Some("r10")));
    let handle = otn();
    let mut i = IpsInfo::new(handle.clone(), sc);
    // NO arm (member default)
    let m_no = EnableModule::new();
    enable_ctor(&m_no, &mut i);
    assert_eq!(handle.borrow().enable, Enable::Disabled);
    // INHERIT arm
    let mut m_inh = EnableModule::new();
    m_inh.enable = EnableOption::Inherit;
    enable_ctor(&m_inh, &mut i);
    assert_eq!(handle.borrow().enable, Enable::InheritEnable);
    // YES arm (the cc:64 begin face)
    let mut m_yes = EnableModule::new();
    EnableModule::begin(&mut m_yes, "", 0); // forces YES (UFCS law)
    enable_ctor(&m_yes, &mut i);
    assert_eq!(handle.borrow().enable, Enable::Enabled);
}

#[test]
fn r11_landed_set_enabled_static_allocs_once() {
    // the ground cc:110-:111 `if ( !info.sc->rule_states ) info.sc->
    // rule_states = new RuleStateMap;` — the alloc is GATED on rule_states
    // being null; a second call must NOT re-alloc (the unit face is
    // Copy, so the pin is that the seat stays Some after two calls).
    let sc = Some(SnortConfig::new(Some("r11")));
    let handle = otn();
    let mut i = IpsInfo::new(handle.clone(), sc);
    IpsOption::set_enabled(&mut i, Enable::Disabled);
    assert!(i.sc.as_ref().expect("sc").rule_states.is_some());
    IpsOption::set_enabled(&mut i, Enable::Enabled);
    assert!(i.sc.as_ref().expect("sc").rule_states.is_some());
    assert_eq!(handle.borrow().enable, Enable::Enabled); // the otn write
}

#[test]
fn r12_landed_record_matches_ground() {
    // cc:96-:119 the IpsApi record. DIVERGENCES vs 19q-19z: opt_type
    // OPT_TYPE_META=*** (cc:110); max_per_rule 1 (cc:111); protos
    // PROTO_BIT__NONE (cc:111); ctor=true (cc:116 enable_ctor); dtor=FALSE
    // (cc:117 `nullptr,` — the FIRST null dtor after 19z's non-null);
    // verify=false (cc:118).
    assert_eq!(ENABLE_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(ENABLE_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(ENABLE_API.api_version, snort3::framework::ips_option::IPSAPI_VERSION);
    assert_eq!(ENABLE_API.version, 0);
    assert_eq!(ENABLE_API.features, PLUGIN_SO_RELOAD);
    assert_eq!(ENABLE_API.options, 0); // cc:104 API_OPTIONS = 0
    assert_eq!(ENABLE_API.name, ENABLE_S_NAME);
    assert_eq!(ENABLE_API.help, ENABLE_S_HELP);
    assert!(ENABLE_API.mod_ctor); // cc:107
    assert!(ENABLE_API.mod_dtor); // cc:108
    assert_eq!(ENABLE_API.opt_type, 2); // cc:110 OPT_TYPE_META = 2
    assert_eq!(ENABLE_API.max_per_rule, 1); // cc:111 `1,`
    assert_eq!(ENABLE_API.protos, 0); // cc:111 PROTO_BIT__NONE
    assert!(!ENABLE_API.pinit); // cc:112 nullptr
    assert!(!ENABLE_API.pterm); // cc:113 nullptr
    assert!(!ENABLE_API.tinit); // cc:114 nullptr
    assert!(!ENABLE_API.tterm); // cc:115 nullptr
    assert!(ENABLE_API.ctor); // cc:116 enable_ctor
    assert!(!ENABLE_API.dtor); // cc:117 nullptr — the FIRST null dtor after 19z
    assert!(!ENABLE_API.verify); // cc:118 nullptr
}

#[test]
fn r13_landed_record_is_meta_not_detection() {
    // 20a is a META body (cc:110 OPT_TYPE_META=***); the ONLY DETECTION
    // record of the fleet is 19z's JS_DATA_API (opt_type=1). Pin 20a
    // against the 19z record + the ten predecessor META records.
    use snort3::ips_options::ips_js_data::JS_DATA_API;
    assert_eq!(ENABLE_API.opt_type, 2); // META
    assert_ne!(ENABLE_API.opt_type, JS_DATA_API.opt_type); // NOT the DETECTION record
    assert_eq!(JS_DATA_API.opt_type, 1); // the 19z DETECTION record
    // 20a is the FIRST null dtor after 19z: 19z dtor=true, 20a dtor=false
    assert!(JS_DATA_API.dtor);
    assert!(!ENABLE_API.dtor);
    // 20a is a REAL module ctor (mod_ctor=true) AND a real ctor fn
    // (ctor=true) — the 19q-19y nullptr-ctor bodies had ctor=false
    assert!(ENABLE_API.ctor);
    assert!(ENABLE_API.mod_ctor);
}

#[test]
fn r14_landed_export_table() {
    // cc:121-:129 `ips_enable[] = { &enable_api.base, nullptr }`
    assert_eq!(IPS_ENABLE_API_TABLE.len(), 1);
    assert!(std::ptr::eq(
        IPS_ENABLE_API_TABLE[0],
        &ENABLE_API as *const IpsApiRecord
    ));
}