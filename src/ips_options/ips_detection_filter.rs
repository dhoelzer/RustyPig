//! Port of snort3 src/ips_options/ips_detection_filter.cc (138 L, md5
//! a4b708938acd0ba5ed65ad65ad4f0dab0c4d) — the THIRTEENTH body of the
//! ips_options fleet campaign (rows 19q-20c landed the first TWELVE: rem,
//! gid, rev, sid, target, msg, priority, soid, classtype, js_data, enable,
//! pkt_data, metadata). The detection_filter body rides the 20a enable
//! META-record shape (opt_type OPT_TYPE_META cc:123, ctor present, dtor
//! nullptr cc:130-:131) and the 19s sid / 19w priority get_uint32 param
//! shape, and diverges from ALL THIRTEEN in SIX seats:
//!
//! * the FIRST named (non-positional, non-wildcard) PT_ENUM parameter of
//!   the fleet (cc:42 `{ "track", Parameter::PT_ENUM, "by_src | by_dst",
//!   nullptr, ...}` — 20a's "~enable" and 19u's "~" PT_ENUM params were
//!   POSITIONAL; this is the first NAMED enum);
//! * the FIRST PT_ENUM param READ by NAME in a set() ladder (cc:76-:77
//!   `if ( v.is("track") ) trk_src = v.get_uint8() == 0;` — 20a/19u read
//!   their enums through the positional assert, never a named is() leg);
//! * the FIRST THREE-branch set() ladder of the fleet (cc:74-:86
//!   track/count/seconds — 20a's enable was the first TWO-write ladder);
//! * the FIRST set_detection_filter static of the fleet (ground
//!   ips_option.cc :99-:106 — builds the landed ThdxFace (main/modules.rs
//!   :1276, the C `THDX_STRUCT thdx = {}` face) with THD_TYPE_DETECT +
//!   THD_TRK_SRC/DST (modules.rs :1304/:1308-:1309), then calls the
//!   NOT-landed detection_filter_create (filters/detection_filter.cc :75)
//!   and writes the otn detection_filter seat (treenodes.rs :298
//!   `Option<()>` = THD_NODE*));
//! * the FIRST set_* static that CONSUMES a config face (cc:105 reads
//!   `info.sc->detection_filter_config` — snort_config.h :296; the landed
//!   IpsInfo.sc Option seat, ips_info.rs :50, carries it; the never-read
//!   posture of the 19r-20b rows is BROKEN here, faithfully);
//! * the FIRST API_RESERVED (0) features slot of the fleet (cc:116 — all
//!   TWELVE prior bodies rode PLUGIN_SO_RELOAD 0x1; base_api.h :48
//!   `#define API_RESERVED 0`, the pre-PLUGIN_ reserved-field name the
//!   ground cc:116 still spells).
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:21-:23) — a DEVIATION
//! (the Rust tree has no config.h; the 19q-20c posture). NO BUILDING_SO
//! gate in this file (unlike 20c) — the export table cc:134-:138 rides the
//! #else shape only.
//!
//! DEVIATIONS (row 20d):
//! * the cc:63-:64 `ProfileStats* get_profile() const override { return
//!   &detectionFilterPerfStats; }` rides the landed bool seat as TRUE
//!   (the 19z js_data / 20b pkt_data posture — the cc:38 thread-local
//!   detectionFilterPerfStats has NO landed Rust owner and is NEVER forked,
//!   cite-never-carry);
//! * the cc:105 `detection_filter_create(info.sc->detection_filter_config,
//!   &thdx)` call rides the cite-only NOT-landed seam posture
//!   (main/modules.rs :1016-:1029 sfthreshold_create precedent: "a
//!   NOT-landed provider NEVER invents a SUCCESS or a FAILURE — the 0
//!   posture rides"; filters/* NOT landed, detection_filter_create has NO
//!   landed Rust owner, so the create call is CITED and the otn seat rides
//!   the 0/None posture — the twin drives the create legs on the mock);
//! * the cc:70-:71 members `bool trk_src = false; uint32_t count = 0,
//!   seconds = 0;` ride the bare landed seats (no wrapper types — the 20c
//!   bare-bool posture);
//! * the cc:102-:107 detection_filter_ctor returns nullptr (cc:106) — the
//!   20a/20c nullptr-ctor posture (NO option instance); the otn write rides
//!   the landed IpsOption::set_detection_filter static (ips_option.rs);
//! * Usage::DETECT rides the 18d landed const (codec_module.rs
//!   C_USAGE_DETECT=3), NEVER re-authored (the module.h:216 cite lives
//!   THERE, one-home law).

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__NONE;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, PT_IPS_OPTION,
    RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;

/// cc:34 `#define s_name "detection_filter"` — the module/option name
/// identity.
pub const DETECTION_FILTER_S_NAME: &str = "detection_filter";

/// cc:54-:55 `#define s_help "rule option to require multiple hits before a
/// rule generates an event"`.
pub const DETECTION_FILTER_S_HELP: &str =
    "rule option to require multiple hits before a rule generates an event";

/// base_api.h :48 `#define API_RESERVED 0` — cc:116 the features slot of the
/// detection_filter record. The FIRST API_RESERVED (0) features slot of the
/// fleet: all TWELVE prior bodies rode PLUGIN_SO_RELOAD 0x1 (cc:110 of their
/// ground); the ground cc:116 still spells the pre-PLUGIN_ reserved-field
/// name, whose value is 0 (base_api.h :46-:48 "the reserved field is now
/// called features ... #define API_RESERVED 0").
pub const API_RESERVED: u64 = 0;

/// cc:40-:52 `static const Parameter s_params[]` — the FIRST NAMED (non-
/// positional, non-wildcard) PT_ENUM parameter of the fleet (cc:42
/// `{ "track", Parameter::PT_ENUM, "by_src | by_dst", nullptr, ... }`),
/// followed by the 19s sid / 19w priority PT_INT count/seconds shape. The
/// range + help slots stay deferred with the 19q-20c posture (parameter.rs
/// :40-:41); the PT_ENUM / PT_INT types ride the landed Type enum
/// (parameter.rs :22 / :15). The sentinel row matches module.rs NULL_PARAMS
/// (name None, ptype PtMax, deflt None).
pub static DETECTION_FILTER_S_PARAMS: [Parameter; 4] = [
    // cc:42-:43 `{ "track", Parameter::PT_ENUM, "by_src | by_dst", nullptr,
    //        "track hits by source or destination IP address" }`
    Parameter {
        name: Some("track"), // cc:42 the FIRST NAMED PT_ENUM param of the fleet
        ptype: PtType::PtEnum,
        deflt: None, // cc:42 `nullptr` (default) — help deferred
    },
    // cc:45-:46 `{ "count", Parameter::PT_INT, "1:max32", nullptr,
    //        "hits in interval before allowing the rule to fire" }`
    Parameter {
        name: Some("count"),
        ptype: PtType::PtInt,
        deflt: None, // cc:45 `nullptr` (default) — help deferred
    },
    // cc:48-:49 `{ "seconds", Parameter::PT_INT, "1:max32", nullptr,
    //        "length of interval to count hits" }`
    Parameter {
        name: Some("seconds"),
        ptype: PtType::PtInt,
        deflt: None, // cc:48 `nullptr` (default) — help deferred
    },
    // cc:51 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:57-:72 `class DetectionFilterModule : public Module` — the
/// embedded-base face (post-19a posture): the ground ctor is the THREE-arg
/// face (s_name, s_help, s_params) over Module::new_params (ips_target.rs
/// :97 precedent); the set() ladder rides the inherent face; the cc:70-:71
/// members `bool trk_src = false; uint32_t count = 0, seconds = 0;` are the
/// module's write seats (set() writes them cc:76-:83, detection_filter_ctor
/// reads them cc:105). (No derive(Debug): the ground Module base does not
/// carry a Debug face — the no-Debug-derive law.)
pub struct DetectionFilterModule {
    base: Module,
    /// cc:70 `bool trk_src = false;` — the track-source write seat. The
    /// ground member is a bare bool; the landed face keeps the bare bool
    /// (the 20c bare-bool posture, no wrapper type).
    pub trk_src: bool,
    /// cc:71 `uint32_t count = 0` — the count write seat (the 19s sid /
    /// 19w priority u32 seat shape).
    pub count: u32,
    /// cc:71 `uint32_t ... seconds = 0` — the seconds write seat.
    pub seconds: u32,
}

impl DetectionFilterModule {
    /// cc:60 `DetectionFilterModule() : Module(s_name, s_help, s_params)
    /// { }` — the ground three-arg ctor; the cc:70-:71 member defaults are
    /// false / 0 / 0.
    pub fn new() -> DetectionFilterModule {
        DetectionFilterModule {
            base: Module::new_params(
                DETECTION_FILTER_S_NAME,
                DETECTION_FILTER_S_HELP,
                Some(&DETECTION_FILTER_S_PARAMS),
                false,
            ),
            trk_src: false, // cc:70 `= false`
            count: 0,       // cc:71 `= 0`
            seconds: 0,     // cc:71 `= 0`
        }
    }

    /// the embedded-base read face (the 19q-20c base() posture — the twin
    /// reads name/params through it).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:74-:86 `bool DetectionFilterModule::set(const char*, Value& v,
    /// SnortConfig*)` — the FIRST THREE-branch set() ladder of the fleet and
    /// the FIRST NAMED PT_ENUM param READ by name (cc:76-:77
    /// `if ( v.is("track") ) trk_src = v.get_uint8() == 0;`). The ground
    /// ignores the fqn (the `_fqn` underscore seat) and the SnortConfig (the
    /// third arg is unnamed — NO config read here, unlike 20c's set); the
    /// cc:77 `v.get_uint8() == 0` leg rides the landed u8 seat exactly as the
    /// ground spells it (the 19u target `? false : true` == 0 posture). The
    /// count/seconds legs ride v.get_uint32() (the 19s sid / 19w priority
    /// seat). This set() MUTATES the cc:70-:71 members, so it rides the
    /// inherent (&mut self) face — the landed ModuleVirt::set is a &self
    /// face that CANNOT carry a mutable write (module.rs :142 law; the
    /// cd_mpls.rs :266 precedent).
    pub fn set(&mut self, _fqn: &str, v: &mut Value) -> bool {
        if v.is("track") {
            // cc:77 `trk_src = v.get_uint8() == 0;`
            self.trk_src = v.get_uint8() == 0;
        } else if v.is("count") {
            // cc:80 `count = v.get_uint32();`
            self.count = v.get_uint32();
        } else if v.is("seconds") {
            // cc:83 `seconds = v.get_uint32();`
            self.seconds = v.get_uint32();
        }
        true // cc:85 `return true;`
    }
}

/// clippy new_without_default: the cc:60 ctor has no arguments, so the
/// Default impl IS the ctor (ground `DetectionFilterModule() : Module(...)`).
impl Default for DetectionFilterModule {
    fn default() -> DetectionFilterModule {
        DetectionFilterModule::new()
    }
}

impl ModuleVirt for DetectionFilterModule {
    /// cc:66-:67 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:63-:64 `ProfileStats* get_profile() const override { return
    /// &detectionFilterPerfStats; }` — the ground returns a NON-NULL pointer
    /// to the cc:38 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:38 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE — the 19z js_data / 20b
    /// pkt_data posture.
    fn get_profile(&self) -> bool {
        true
    }
}

/// cc:92-:95 `static Module* mod_ctor() { return new DetectionFilterModule; }`
/// — lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> DetectionFilterModule {
    DetectionFilterModule::new()
}

/// cc:97-:100 `static void mod_dtor(Module* m) { delete m; }` — the drop
/// face (the Rust drop owns it; the record's mod_dtor=true slot).
pub fn mod_dtor(_m: DetectionFilterModule) {}

/// cc:102-:107 `static IpsOption* detection_filter_ctor(Module* p, IpsInfo&
/// info) { const DetectionFilterModule* m = static_cast<...>(p);
/// IpsOption::set_detection_filter(info, m->trk_src, m->count, m->seconds);
/// return nullptr; }` — the FIRST set_detection_filter instantiator AND the
/// FIRST set_* static that CONSUMES a config face (the static reads
/// info.sc->detection_filter_config). Casts p to DetectionFilterModule*,
/// passes the three cc:70-:71 members to the landed
/// IpsOption::set_detection_filter static, returns nullptr (cc:106 — NO
/// option instance; the 20a/20c nullptr-ctor posture).
pub fn detection_filter_ctor(p: &DetectionFilterModule, info: &mut IpsInfo) -> Option<IpsOption> {
    // cc:105 `IpsOption::set_detection_filter(info, m->trk_src, m->count, m->seconds);`
    IpsOption::set_detection_filter(info, p.trk_src, p.count, p.seconds);
    None // cc:106 `return nullptr;`
}

// ============================================================================
// cc:109-:132 `static const IpsApi detection_filter_api` — the record over
// the 19p seam. Base-head slots ride the landed constants: PT_IPS_OPTION=***
// (ips_option.rs), the sizeof probe pin 136 (IPSAPI_SIZEOF_IPS_API, NEVER
// Rust size_of), IPSAPI_VERSION=*** ((29<<16)|4), version 0, features
// API_RESERVED=0 (cc:116 — the FIRST API_RESERVED slot of the fleet, all
// TWELVE prior bodies rode PLUGIN_SO_RELOAD 0x1), options API_OPTIONS=***
// (codec.rs :433 one-home).
// ============================================================================

/// cc:109-:132 the detection_filter_api record — the FOURTH IpsApiRecord
/// META instance (after 20a enable, 19y classtype, 20c metadata) and the
/// FIRST API_RESERVED (0) features slot. It rides the 20a enable META shape
/// (opt_type OPT_TYPE_META cc:123, ctor=true cc:129, dtor=nullptr cc:130)
/// and diverges in TWO seats: max_per_rule 1 (cc:124 `1,` — the ground
/// names the limit ONE, 20c rode 0) and the config-consuming ctor write
/// seat (detection_filter_ctor -> set_detection_filter reads the config).
/// The protos seat rides PROTO_BIT__NONE (cc:124 `PROTO_BIT__NONE` spelled
/// out — the ground names the constant instead of writing 0).
pub static DETECTION_FILTER_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION, // cc:112 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API, // cc:113 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION, // cc:114 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                 // cc:115 `0,`
    features: API_RESERVED,     // cc:116 `API_RESERVED,` = 0 (FIRST of fleet)
    options: 0,                 // cc:117 `API_OPTIONS,` = 0 (codec.rs :433)
    name: DETECTION_FILTER_S_NAME, // cc:118 `s_name,`
    help: DETECTION_FILTER_S_HELP, // cc:119 `s_help,`
    mod_ctor: true,             // cc:120 `mod_ctor,`
    mod_dtor: true,             // cc:121 `mod_dtor`
    opt_type: RuleOptType::OptTypeMeta as u32, // cc:123 `OPT_TYPE_META,` = 2
    max_per_rule: 1,                                // cc:124 `1,` (20c rode 0)
    protos: PROTO_BIT__NONE,                        // cc:124 `PROTO_BIT__NONE,`
    pinit: false, // cc:125 nullptr
    pterm: false, // cc:126 nullptr
    tinit: false, // cc:127 nullptr
    tterm: false, // cc:128 nullptr
    ctor: true,   // cc:129 `detection_filter_ctor,` (config-consuming write)
    dtor: false,  // cc:130 nullptr
    verify: false, // cc:131 nullptr
};

/// cc:134-:138 the export table — the `const BaseApi* ips_detection_filter[]`
/// face (this file has NO BUILDING_SO arm, unlike 20c — the #else shape
/// only). The 19p IpsApiTable deviation: the trailing nullptr terminator
/// rides the slice length (the 18c CodecTable posture, codec.rs :470; the
/// PluginManager walk is not in this row). The ground row is
/// `&detection_filter_api.base` (the BaseApi head); the Rust face carries
/// the whole record (the seam flattened the head, 19p). Declared in the
/// codec-instance shape (cd_default.rs :96).
pub const IPS_DETECTION_FILTER_API_TABLE: IpsApiTable = &[&DETECTION_FILTER_API];