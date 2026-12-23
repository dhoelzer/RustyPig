//! Row 54 parity twin — the FIFTH body of the ips_options fleet campaign
//! row-54 leg: ground src/ips_options/ips_tag.cc (197 L, md5
//! 76aabc036c4ff6fc9f42f7775e25005c) ported to src/ips_options/ips_tag.rs.
//! This is the META rule-body option that logs additional packets for a
//! session or host — the set() ladder writes a TagData, get_data() drains
//! it, and tag_ctor hands it to IpsOption::set_tag (framework/ips_option.cc
//! :156-:157). The companion detection/tag.rs already landed TagData + the
//! TAG_SESSION/TAG_HOST/TAG_HOST_SRC/TAG_HOST_DST/TAG_METRIC_* constants;
//! THIS twin pins the rule-option module that CONSUMES them.
//!
//! The row's headline pin (r08) is the behavioral set() ladder: the `~`
//! ENUM switch (0=session, 1=host_src, 2=host_dst, default=false) plus the
//! three metric knobs (packets/seconds/bytes) OR the TAG_METRIC_* bit and
//! set the count/seconds/bytes via get_uint32(). The set() calls ride the
//! INHERENT TagModule::set UFCS form (the 19r method-resolution lesson: the
//! ModuleVirt::set &self trait default would otherwise shadow the inherent
//! &mut self write at the call site). The tag_ctor pin (r09) proves the
//! get_data() drain + the None return (the option-instance face).
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride this twin.

use snort3::detection::tag::{
    TagData, TAG_HOST, TAG_HOST_DST, TAG_HOST_SRC, TAG_METRIC_BYTES, TAG_METRIC_PACKETS,
    TAG_METRIC_SECONDS, TAG_METRIC_UNLIMITED, TAG_SESSION,
};
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::RuleOptType;
use snort3::framework::module::ModuleVirt;
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_tag::{
    mod_ctor, tag_ctor, IPS_TAG_API_TABLE, PLUGIN_SO_RELOAD, TAG_API, TAG_S_HELP, TAG_S_NAME,
    TAG_S_PARAMS, TagModule,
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
    let tag = ground("ips_options/ips_tag.cc");

    // the name + help identity (cc:33, cc:56-:57)
    assert!(tag.contains("#define s_name \"tag\""));
    assert!(tag.contains("rule option to log additional packets"));

    // the s_params table (cc:39-:54): the positional `~` ENUM row + the
    // three INT metric knobs + the PT_MAX sentinel
    assert!(tag.contains("static const Parameter s_params[]"));
    assert!(tag.contains("{ \"~\", Parameter::PT_ENUM, \"session|host_src|host_dst\", nullptr,"));
    assert!(tag.contains("{ \"packets\", Parameter::PT_INT, \"1:max32\", nullptr,"));
    assert!(tag.contains("{ \"seconds\", Parameter::PT_INT, \"1:max32\", nullptr,"));
    assert!(tag.contains("{ \"bytes\", Parameter::PT_INT, \"1:max32\", nullptr,"));
    assert!(tag.contains("{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }"));

    // the module class + the DETECT usage override (cc:59-:76)
    assert!(tag.contains("class TagModule : public Module"));
    assert!(tag.contains("Usage get_usage() const override"));
    assert!(tag.contains("return DETECT;"));

    // the set() write seat (cc:103-:140) — the `~` enum switch + metric knobs
    assert!(tag.contains("bool TagModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(tag.contains("switch (v.get_uint8())"));
    assert!(tag.contains("tag->tag_type = TAG_SESSION;"));
    assert!(tag.contains("tag->tag_direction = TAG_HOST_SRC;"));
    assert!(tag.contains("tag->tag_direction = TAG_HOST_DST;"));
    assert!(tag.contains("tag->tag_metric |= TAG_METRIC_PACKETS;"));
    assert!(tag.contains("tag->tag_packets = v.get_uint32();"));
    assert!(tag.contains("tag->tag_seconds = v.get_uint32();"));
    assert!(tag.contains("tag->tag_bytes = v.get_uint32();"));

    // the begin()/end() faces (cc:85-:99) — calloc + metric-default
    assert!(tag.contains("tag = (TagData*)snort_calloc(sizeof(*tag));"));
    assert!(tag.contains("tag->tag_metric = TAG_METRIC_UNLIMITED;"));

    // the IpsInfo-CONSUMING option ctor (cc:156-:161)
    assert!(tag.contains("static IpsOption* tag_ctor(Module* p, IpsInfo& info)"));
    assert!(tag.contains("IpsOption::set_tag(info, m->get_data());"));
    assert!(tag.contains("return nullptr;"));

    // the record + the export table (cc:163-:197)
    assert!(tag.contains("static const IpsApi tag_api ="));
    assert!(tag.contains("OPT_TYPE_META,"));
    assert!(tag.contains("PLUGIN_SO_RELOAD,"));
    assert!(tag.contains("API_OPTIONS,"));
    assert!(tag.contains("SO_PUBLIC const BaseApi* snort_plugins[]"));
    assert!(tag.contains("const BaseApi* ips_tag[]"));
    assert!(tag.contains("&tag_api.base,"));
}

// ---- the landed module name/help identity ----

#[test]
fn r02_landed_name_help_identity() {
    // cc:33 `#define s_name "tag"` + cc:56-:57 `#define s_help
    // "rule option to log additional packets"`
    assert_eq!(TAG_S_NAME, "tag");
    assert_eq!(TAG_S_HELP, "rule option to log additional packets");
}

// ---- the landed s_params table (cc:39-:54) ----

#[test]
fn r03_landed_s_params() {
    // the 5-row table: `~` ENUM + packets/seconds/bytes INT + PT_MAX sentinel
    assert_eq!(TAG_S_PARAMS.len(), 5);

    // cc:41 the `~` ENUM row
    assert_eq!(TAG_S_PARAMS[0].name, Some("~"));
    assert!(matches!(TAG_S_PARAMS[0].ptype, PtType::PtEnum));

    // cc:44/:47/:50 the three INT metric knobs
    assert_eq!(TAG_S_PARAMS[1].name, Some("packets"));
    assert!(matches!(TAG_S_PARAMS[1].ptype, PtType::PtInt));
    assert_eq!(TAG_S_PARAMS[2].name, Some("seconds"));
    assert!(matches!(TAG_S_PARAMS[2].ptype, PtType::PtInt));
    assert_eq!(TAG_S_PARAMS[3].name, Some("bytes"));
    assert!(matches!(TAG_S_PARAMS[3].ptype, PtType::PtInt));

    // cc:53 the PT_MAX sentinel
    assert_eq!(TAG_S_PARAMS[4].name, None);
    assert!(matches!(TAG_S_PARAMS[4].ptype, PtType::PtMax));
}

// ---- the landed module ctor (cc:62-:63) ----

#[test]
fn r04_landed_tag_module_ctor() {
    // cc:62-:63 `TagModule() : Module(s_name, s_help, s_params) { tag =
    // nullptr; }` — the ctor over the three statics + the None seat.
    let m = TagModule::new();
    assert_eq!(m.base().get_name(), Some(TAG_S_NAME));
    assert_eq!(m.base().get_help(), Some(TAG_S_HELP));
    assert!(m.tag.is_none()); // cc:63 `tag = nullptr;` -> None
}

// ---- the landed usage face (cc:71-:72) ----

#[test]
fn r05_landed_tag_module_usage() {
    // cc:71-:72 `Usage get_usage() const override { return DETECT; }` —
    // DETECT=3 (module.h:216 enum order, pinned at the 18d home).
    let m = TagModule::new();
    assert_eq!(<TagModule as ModuleVirt>::get_usage(&m), 3);
}

// ---- THE HEADLINE PIN: the set() ladder (cc:103-:140) ----

#[test]
fn r06_landed_tag_module_set_enum_switch() {
    // cc:105-:123 the `~` ENUM switch: case 0 -> TAG_SESSION, case 1 ->
    // TAG_HOST + TAG_HOST_SRC, case 2 -> TAG_HOST + TAG_HOST_DST, default
    // -> return false. The begin() calloc face must run first (the ground
    // `tag` is non-null at set()).
    let mut m = TagModule::new();
    assert!(TagModule::begin(&mut m, "~", 0)); // cc:85-:91 calloc
    assert!(m.tag.is_some());

    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtEnum, deflt: None };

    // ARM 0: case 0 -> TAG_SESSION (cc:109-:111)
    let mut v0 = Value::from_u64(0);
    v0.set_param(&TILDE);
    assert!(TagModule::set(&mut m, "~", &mut v0));
    let t = m.tag.unwrap();
    assert_eq!(t.tag_type, TAG_SESSION);

    // ARM 1: case 1 -> TAG_HOST + TAG_HOST_SRC (cc:112-:115)
    let mut m1 = TagModule::new();
    assert!(TagModule::begin(&mut m1, "~", 0));
    let mut v1 = Value::from_u64(1);
    v1.set_param(&TILDE);
    assert!(TagModule::set(&mut m1, "~", &mut v1));
    let t1 = m1.tag.unwrap();
    assert_eq!(t1.tag_type, TAG_HOST);
    assert_eq!(t1.tag_direction, TAG_HOST_SRC);

    // ARM 2: case 2 -> TAG_HOST + TAG_HOST_DST (cc:116-:119)
    let mut m2 = TagModule::new();
    assert!(TagModule::begin(&mut m2, "~", 0));
    let mut v2 = Value::from_u64(2);
    v2.set_param(&TILDE);
    assert!(TagModule::set(&mut m2, "~", &mut v2));
    let t2 = m2.tag.unwrap();
    assert_eq!(t2.tag_type, TAG_HOST);
    assert_eq!(t2.tag_direction, TAG_HOST_DST);

    // DEFAULT: return false (cc:120-:121)
    let mut m3 = TagModule::new();
    assert!(TagModule::begin(&mut m3, "~", 0));
    let mut v3 = Value::from_u64(99); // out-of-range enum -> default arm
    v3.set_param(&TILDE);
    assert!(!TagModule::set(&mut m3, "~", &mut v3));
}

#[test]
fn r07_landed_tag_module_set_metric_knobs() {
    // cc:124-:138 the three metric arms: packets ORs TAG_METRIC_PACKETS +
    // sets tag_packets via get_uint32(); seconds ORs TAG_METRIC_SECONDS +
    // sets tag_seconds; bytes ORs TAG_METRIC_BYTES + sets tag_bytes.
    let mut m = TagModule::new();
    assert!(TagModule::begin(&mut m, "packets", 0));

    static PACKETS: Parameter =
        Parameter { name: Some("packets"), ptype: PtType::PtInt, deflt: None };
    let mut vp = Value::from_u64(42);
    vp.set_param(&PACKETS);
    assert!(TagModule::set(&mut m, "packets", &mut vp));
    let t = m.tag.unwrap();
    assert_eq!(t.tag_metric & TAG_METRIC_PACKETS, TAG_METRIC_PACKETS);
    assert_eq!(t.tag_packets, 42);

    // the seconds knob (cc:129-:133)
    static SECONDS: Parameter =
        Parameter { name: Some("seconds"), ptype: PtType::PtInt, deflt: None };
    let mut vs = Value::from_u64(30);
    vs.set_param(&SECONDS);
    assert!(TagModule::set(&mut m, "seconds", &mut vs));
    let t2 = m.tag.unwrap();
    assert_eq!(t2.tag_metric & TAG_METRIC_SECONDS, TAG_METRIC_SECONDS);
    assert_eq!(t2.tag_seconds, 30);

    // the bytes knob (cc:134-:138)
    static BYTES: Parameter =
        Parameter { name: Some("bytes"), ptype: PtType::PtInt, deflt: None };
    let mut vb = Value::from_u64(1024);
    vb.set_param(&BYTES);
    assert!(TagModule::set(&mut m, "bytes", &mut vb));
    let t3 = m.tag.unwrap();
    assert_eq!(t3.tag_metric & TAG_METRIC_BYTES, TAG_METRIC_BYTES);
    assert_eq!(t3.tag_bytes, 1024);
}

#[test]
fn r08_landed_tag_module_begin_end_faces() {
    // cc:85-:91 begin(): calloc-if-null. cc:93-:99 end(): when no metric
    // knob was set (tag_metric == 0), default to TAG_METRIC_UNLIMITED.
    let mut m = TagModule::new();
    assert!(TagModule::begin(&mut m, "~", 0));
    assert!(m.tag.is_some());
    // a fresh calloc'd TagData has tag_metric == 0
    assert_eq!(m.tag.unwrap().tag_metric, 0);

    // end() with no metric set -> TAG_METRIC_UNLIMITED (0x08)
    assert!(TagModule::end(&mut m, "~", 0));
    assert_eq!(m.tag.unwrap().tag_metric, TAG_METRIC_UNLIMITED);

    // end() with a metric ALREADY set -> untouched (no override)
    let mut m2 = TagModule::new();
    assert!(TagModule::begin(&mut m2, "packets", 0));
    static PACKETS: Parameter =
        Parameter { name: Some("packets"), ptype: PtType::PtInt, deflt: None };
    let mut vp = Value::from_u64(5);
    vp.set_param(&PACKETS);
    assert!(TagModule::set(&mut m2, "packets", &mut vp));
    assert!(TagModule::end(&mut m2, "packets", 0));
    // tag_metric == TAG_METRIC_PACKETS, NOT overridden to UNLIMITED
    assert_eq!(m2.tag.unwrap().tag_metric, TAG_METRIC_PACKETS);
}

// ---- THE HEADLINE PIN: tag_ctor -> get_data() drain -> None (cc:156-:161) ----

#[test]
fn r09_landed_tag_ctor_drains_and_returns_none() {
    // cc:156-:161 `static IpsOption* tag_ctor(Module* p, IpsInfo& info)` —
    // the ground casts p to TagModule*, calls IpsOption::set_tag(info,
    // m->get_data()) (framework/ips_option.cc :156-:157), then `return
    // nullptr;` (cc:160). The set_tag leg is NOT landed (the OptTreeNode.tag
    // seat is Option<()>, a placeholder — detection/tag.rs :1283-:1288
    // posture), so it rides a cited no-op; the twin pins the get_data()
    // drain + the None return.
    let mut m = TagModule::new();
    assert!(TagModule::begin(&mut m, "~", 0));
    // set the `~` seat so get_data() drains a non-null TagData
    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtEnum, deflt: None };
    let mut v = Value::from_u64(0); // case 0 -> TAG_SESSION
    v.set_param(&TILDE);
    assert!(TagModule::set(&mut m, "~", &mut v));

    let otn: snort3::detection::treenodes::OtnHandle =
        std::rc::Rc::new(std::cell::RefCell::new(snort3::detection::treenodes::OptTreeNode::new()));
    let info = IpsInfo::new(otn, None);

    // tag_ctor drains the tag seat (get_data) and returns None (the
    // option-instance face, cc:160 `return nullptr;`)
    let result = tag_ctor(&mut m, &info);
    assert!(result.is_none()); // cc:160 nullptr -> None

    // the get_data() drain: the seat is now None (the ground nullptr)
    assert!(m.tag.is_none());
}

#[test]
fn r10_landed_get_data_drain_face() {
    // cc:78-:83 `TagData* TagModule::get_data() { TagData* tmp = tag; tag
    // = nullptr; return tmp; }` — the drain face. A non-null seat returns
    // Some(TagData) and resets to None; a None seat returns None.
    let mut m = TagModule::new();
    assert!(m.get_data().is_none()); // None seat -> None (ground nullptr)

    assert!(TagModule::begin(&mut m, "~", 0));
    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtEnum, deflt: None };
    let mut v = Value::from_u64(1); // case 1 -> TAG_HOST + TAG_HOST_SRC
    v.set_param(&TILDE);
    assert!(TagModule::set(&mut m, "~", &mut v));

    let drained = m.get_data();
    assert!(drained.is_some());
    let td = drained.unwrap();
    assert_eq!(td.tag_type, TAG_HOST);
    assert_eq!(td.tag_direction, TAG_HOST_SRC);
    assert!(m.tag.is_none()); // the seat reset to None (cc:81)
}

// ---- the landed record (cc:163-:186) ----

#[test]
fn r11_landed_tag_api_record() {
    // the record slots mirror the target_api record posture (19p seam).
    assert_eq!(TAG_API.opt_type, RuleOptType::OptTypeMeta as u32); // cc:177 OPT_TYPE_META=***
    assert_eq!(TAG_API.max_per_rule, 1); // cc:178 `1,` — one tag per rule
    assert_eq!(TAG_API.protos, 0); // cc:178 PROTO_BIT__NONE = 0
    assert_eq!(TAG_API.features, PLUGIN_SO_RELOAD); // cc:170
    assert_eq!(TAG_API.options, 0); // cc:171 API_OPTIONS = 0
    assert_eq!(TAG_API.name, TAG_S_NAME);
    assert_eq!(TAG_API.help, TAG_S_HELP);
    assert!(TAG_API.ctor); // cc:183 tag_ctor (the real write face)
    assert!(TAG_API.mod_ctor);
    assert!(TAG_API.mod_dtor);
    assert!(!TAG_API.dtor);
    assert!(!TAG_API.verify);
}

// ---- the landed ctor/dtor faces (cc:146-:154) ----

#[test]
fn r12_ctor_faces() {
    // cc:146-:149 `static Module* mod_ctor() { return new TagModule; }` +
    // cc:151-:154 `static void mod_dtor(Module* m) { delete m; }` — the
    // presence faces (the 19p seam posture).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(TAG_S_NAME));
    mod_dtor_noop(&m);
}

fn mod_dtor_noop(_m: &TagModule) {}

// ---- the landed export table (cc:188-:197) ----

#[test]
fn r13_export_table() {
    // cc:188-:197 the export table — the trailing nullptr terminator rides
    // the slice length (the 18c CodecTable posture). The ground row is
    // `&tag_api.base`; the Rust face carries the whole record (seam).
    assert_eq!(IPS_TAG_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_TAG_API_TABLE[0], &TAG_API));
}

// ---- the landed tag constants (detection/tag.rs home) ----

#[test]
fn r14_tag_constants() {
    // the TAG_* constants ride detection/tag.rs (ground detection/tag.h).
    assert_eq!(TAG_SESSION, 1);
    assert_eq!(TAG_HOST, 2);
    assert_eq!(TAG_HOST_SRC, 3);
    assert_eq!(TAG_HOST_DST, 4);
    assert_eq!(TAG_METRIC_SECONDS, 0x01);
    assert_eq!(TAG_METRIC_PACKETS, 0x02);
    assert_eq!(TAG_METRIC_BYTES, 0x04);
    assert_eq!(TAG_METRIC_UNLIMITED, 0x08);
}

// ---- the landed PLUGIN_SO_RELOAD feature bit ----

#[test]
fn r15_plugin_so_reload_bit() {
    // cc:170 `PLUGIN_SO_RELOAD,` — the only feature bit the tag record sets.
    assert_eq!(PLUGIN_SO_RELOAD, 0x1);
}

// ---- the TagData default face (cc:88 calloc) ----

#[test]
fn r16_tag_data_default_face() {
    // cc:88 `tag = (TagData*)snort_calloc(sizeof(*tag));` — the calloc
    // zero seat rides TagData::default().
    let td = TagData::default();
    assert_eq!(td.tag_type, 0);
    assert_eq!(td.tag_metric, 0);
    assert_eq!(td.tag_direction, 0);
    assert_eq!(td.tag_seconds, 0);
    assert_eq!(td.tag_packets, 0);
    assert_eq!(td.tag_bytes, 0);
}