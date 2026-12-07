//! Port of snort3 src/ips_options/ips_tag.cc (197 L, md5
//! 76aabc036c4ff6fc9f42f7775e25005c) — the row-54 member of the
//! ips_options fleet campaign: the META rule-body option that logs
//! additional packets for a session or host. The companion data face
//! (detection/tag.rs) already landed TagData + the TAG_SESSION/TAG_HOST/
//! TAG_HOST_SRC/TAG_HOST_DST/TAG_METRIC_* constants; THIS row is the
//! rule-option module that CONSUMES them — the set() ladder writes a
//! TagData, get_data() drains it, and tag_ctor hands it to
//! IpsOption::set_tag (framework/ips_option.cc :156-:157
//! `info.otn->tag = td;`).
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:21-:23) and
//! #ifdef BUILDING_SO (cc:188-:192) — both carry as DEVIATIONS (the Rust
//! tree has no config.h and no SO build face; the export table rides the
//! #else arm shape, cc:191-:196), the same posture as the target/flow rows.
//!
//! DEVIATIONS (row 54):
//! * the set() / begin() / end() / get_data() faces MUTATE the cc:75
//!   `TagData* tag` member, so they ride the INHERENT &mut self faces
//!   (the 19r posture — ModuleVirt::set is a &self face that CANNOT
//!   carry a mutable write, sfdaq_module.rs :204 law; cd_mpls.rs :266
//!   precedent). get_usage rides the ModuleVirt trait face (it is &self).
//! * the cc:88 `tag = (TagData*)snort_calloc(sizeof(*tag));` rides as
//!   TagData::default() — the landed TagData is a Copy/Default struct,
//!   the calloc+zero face is the Rust default face (the snort_alloc ->
//!   Vec/default posture of the base64 row).
//! * the cc:78-:83 get_data() drain (tmp = tag; tag = nullptr; return
//!   tmp) rides Option::take() — the ground nullptr is Rust None.
//! * the cc:159 IpsOption::set_tag(info, m->get_data()) face is NOT
//!   landed on the IpsOption base (the landed OptTreeNode.tag seat is
//!   Option<()>, treenodes.rs :299, a deliberate PLACEHOLDER outside the
//!   write surface — detection/tag.rs :1283-:1288 posture). The set_tag
//!   leg rides a CITED no-op comment; the twin pins the tag_ctor None
//!   return (the option-instance face, cc:160) through it.
//! * the s_params[] range+help slots ("session|host_src|host_dst", cc:41;
//!   "1:max32", cc:44/:47/:50; the help strings) are GROUND 5-field rows
//!   whose range/help slots the landed Parameter (16c) does not carry
//!   (name/ptype/deflt only) — the deferred-row posture of 19q-19u; the
//!   PT_ENUM/PT_INT types DO ride the landed Type enum (parameter.rs).
//! * Usage::DETECT rides the 18d landed const (codec_module.rs
//!   C_USAGE_DETECT), NEVER re-authored (the module.h cite lives THERE,
//!   one-home law).
//!
//! Row-54 cursor/type face: the tag option carries NO cursor write face
//! (the ground has no get_cursor_type override; the base CAT_NONE rides).

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__NONE;
use crate::detection::tag::{
    TagData, TAG_HOST, TAG_HOST_DST, TAG_HOST_SRC, TAG_METRIC_BYTES, TAG_METRIC_PACKETS,
    TAG_METRIC_SECONDS, TAG_METRIC_UNLIMITED, TAG_SESSION,
};
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, PT_IPS_OPTION,
    RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;

/// cc:33 `#define s_name "tag"` — the module/option name identity.
pub const TAG_S_NAME: &str = "tag";

/// cc:56-:57 `#define s_help "rule option to log additional packets"`.
pub const TAG_S_HELP: &str = "rule option to log additional packets";

/// cc:39-:54 `static const Parameter s_params[]` — the positional `~`
/// ENUM (range "session|host_src|host_dst", cc:41) + the three INT metric
/// knobs (packets/seconds/bytes, range "1:max32", cc:44/:47/:50) over the
/// PT_MAX sentinel. The ground rows are 5-field (name/type/range/
/// default/help); the landed Parameter (16c) carries name/ptype/deflt
/// only — the range+help slots stay deferred (deviation row 19u posture).
/// The sentinel row matches module.rs NULL_PARAMS (name None, ptype
/// PtMax, deflt None).
pub static TAG_S_PARAMS: [Parameter; 5] = [
    // cc:41-:42 `{ "~", Parameter::PT_ENUM, "session|host_src|host_dst", nullptr,
    //   "log all packets in session or all packets to or from host" }`
    Parameter {
        name: Some("~"),
        ptype: PtType::PtEnum,
        deflt: None, // cc:41 `nullptr` (default)
    },
    // cc:44-:45 `{ "packets", Parameter::PT_INT, "1:max32", nullptr, "tag this many packets" }`
    Parameter {
        name: Some("packets"),
        ptype: PtType::PtInt,
        deflt: None,
    },
    // cc:47-:48 `{ "seconds", Parameter::PT_INT, "1:max32", nullptr, "tag for this many seconds" }`
    Parameter {
        name: Some("seconds"),
        ptype: PtType::PtInt,
        deflt: None,
    },
    // cc:50-:51 `{ "bytes", Parameter::PT_INT, "1:max32", nullptr, "tag for this many bytes" }`
    Parameter {
        name: Some("bytes"),
        ptype: PtType::PtInt,
        deflt: None,
    },
    // cc:53 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:59-:76 `class TagModule : public Module` — the embedded-base face
/// (the post-19a posture). The cc:75 `TagData* tag;` member is the set()
/// write seat, the begin() calloc seat, the end() metric-default seat, and
/// the get_data() drain seat. The ground `TagData* tag = nullptr` NSDMI
/// (cc:63 `tag = nullptr;`) rides Option::None. (No derive(Debug): the
/// ground Module base does not carry a Debug face; the tag seat is
/// twin-pinned.)
pub struct TagModule {
    base: Module,
    /// cc:75 `TagData* tag;` — the set()/begin()/end() write seat, drained
    /// by get_data(). Ground nullptr rides None.
    pub tag: Option<TagData>,
}

impl TagModule {
    /// cc:62-:63 `TagModule() : Module(s_name, s_help, s_params) { tag =
    /// nullptr; }` — the ground ctor over the three statics; the cc:63
    /// `tag = nullptr` rides None.
    pub fn new() -> TagModule {
        TagModule {
            base: Module::new_params(TAG_S_NAME, TAG_S_HELP, Some(&TAG_S_PARAMS), false),
            tag: None, // cc:63 `tag = nullptr;`
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:78-:83 `TagData* TagModule::get_data() { TagData* tmp = tag;
    /// tag = nullptr; return tmp; }` — the drain face: take the TagData,
    /// reset the seat to None (the ground nullptr), return it. The ground
    /// returns a raw TagData* (null when unset); the landed face rides
    /// Option<TagData> (None = the ground nullptr).
    pub fn get_data(&mut self) -> Option<TagData> {
        let tmp = self.tag; // cc:80 `TagData* tmp = tag;`
        self.tag = None; // cc:81 `tag = nullptr;`
        tmp // cc:82 `return tmp;`
    }

    /// cc:85-:91 `bool TagModule::begin(const char*, int, SnortConfig*)
    /// { if ( !tag ) tag = (TagData*)snort_calloc(sizeof(*tag)); return
    /// true; }` — the calloc-if-null face. The snort_calloc zero seat
    /// rides TagData::default() (the landed Copy/Default struct; the
    /// snort_alloc -> default posture of the base64 row).
    pub fn begin(&mut self, _name: &str, _num: i32) -> bool {
        if self.tag.is_none() {
            // cc:87-:88 `if ( !tag ) tag = (TagData*)snort_calloc(sizeof(*tag));`
            self.tag = Some(TagData::default());
        }
        true // cc:90
    }

    /// cc:93-:99 `bool TagModule::end(const char*, int, SnortConfig*)
    /// { if ( !tag->tag_metric ) tag->tag_metric = TAG_METRIC_UNLIMITED;
    /// return true; }` — the metric-default face: when no metric knob was
    /// set (tag_metric == 0), default to TAG_METRIC_UNLIMITED (0x08).
    pub fn end(&mut self, _name: &str, _num: i32) -> bool {
        // cc:95-:96 `if ( !tag->tag_metric ) tag->tag_metric = TAG_METRIC_UNLIMITED;`
        // — the metric-default face: when no metric knob was set
        // (tag_metric == 0), default to TAG_METRIC_UNLIMITED (0x08). The
        // ground `tag` is never-null at end() (begin() calloc'd it); the
        // Option seat is the landed null face, so the metric write rides
        // as_mut + map (the two-condition guard rides a single if-let over
        // the Option, then a map on the value — no nested if block).
        self.tag = self.tag.map(|mut t| {
            if t.tag_metric == 0 {
                t.tag_metric = TAG_METRIC_UNLIMITED;
            }
            t
        });
        true // cc:98
    }

    /// cc:103-:140 `bool TagModule::set(const char*, Value& v, SnortConfig*)`
    /// — the param-bind write face. The ground const char* arg is UNREAD
    /// (the is() binding face); the SnortConfig* param UNNAMED (never-read
    /// posture). The cc:107 switch reads v.get_uint8() for the `~` enum
    /// (0=session, 1=host_src, 2=host_dst, default=false); the three
    /// metric arms OR the TAG_METRIC_* bit and set the count/seconds/bytes
    /// via get_uint32().
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        if v.is("~") {
            // cc:105-:123 the `~` enum switch
            match v.get_uint8() {
                0 => {
                    // cc:109-:111 `tag->tag_type = TAG_SESSION;`
                    if let Some(t) = self.tag.as_mut() {
                        t.tag_type = TAG_SESSION;
                    }
                }
                1 => {
                    // cc:112-:115 `tag->tag_type = TAG_HOST;
                    //   tag->tag_direction = TAG_HOST_SRC;`
                    if let Some(t) = self.tag.as_mut() {
                        t.tag_type = TAG_HOST;
                        t.tag_direction = TAG_HOST_SRC;
                    }
                }
                2 => {
                    // cc:116-:119 `tag->tag_type = TAG_HOST;
                    //   tag->tag_direction = TAG_HOST_DST;`
                    if let Some(t) = self.tag.as_mut() {
                        t.tag_type = TAG_HOST;
                        t.tag_direction = TAG_HOST_DST;
                    }
                }
                _ => return false, // cc:120-:121 `default: return false;`
            }
        } else if v.is("packets") {
            // cc:124-:128 `tag->tag_metric |= TAG_METRIC_PACKETS;
            //   tag->tag_packets = v.get_uint32();`
            if let Some(t) = self.tag.as_mut() {
                t.tag_metric |= TAG_METRIC_PACKETS;
                t.tag_packets = v.get_uint32();
            }
        } else if v.is("seconds") {
            // cc:129-:133 `tag->tag_metric |= TAG_METRIC_SECONDS;
            //   tag->tag_seconds = v.get_uint32();`
            if let Some(t) = self.tag.as_mut() {
                t.tag_metric |= TAG_METRIC_SECONDS;
                t.tag_seconds = v.get_uint32();
            }
        } else if v.is("bytes") {
            // cc:134-:138 `tag->tag_metric |= TAG_METRIC_BYTES;
            //   tag->tag_bytes = v.get_uint32();`
            if let Some(t) = self.tag.as_mut() {
                t.tag_metric |= TAG_METRIC_BYTES;
                t.tag_bytes = v.get_uint32();
            }
        }
        true // cc:139
    }
}

/// clippy new_without_default: the cc:62 ctor has no arguments, so the
/// Default impl IS the ctor (ground `TagModule() : Module(...)`).
impl Default for TagModule {
    fn default() -> TagModule {
        TagModule::new()
    }
}

impl ModuleVirt for TagModule {
    /// cc:71-:72 `Usage get_usage() const override { return DETECT; }`
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }
    // cc:65-:67 `bool set(...)`, `bool begin(...)`, `bool end(...)`
    // override do NOT ride the ModuleVirt trait face: the ground faces
    // MUTATE the cc:75 `tag` member, and the landed ModuleVirt faces are
    // &self that CANNOT carry a mutable write (sfdaq_module.rs :204 law;
    // the flags :150 precedent). All write/read seats ride the INHERENT
    // &mut self faces above — the trait defaults are never reached by the
    // tag write path.
}

/// cc:146-:149 `static Module* mod_ctor() { return new TagModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> TagModule {
    TagModule::new()
}

/// cc:151-:154 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: TagModule) {}

/// cc:156-:161 `static IpsOption* tag_ctor(Module* p, IpsInfo& info)` —
/// the ground casts p to TagModule*, calls IpsOption::set_tag(info,
/// m->get_data()) (framework/ips_option.cc :156-:157 `info.otn->tag =
/// td;`), then returns nullptr (the option instance is absent — tag is a
/// META rule-body writer, not a packet option). The set_tag leg is NOT
/// landed on the IpsOption base (the landed OptTreeNode.tag seat is
/// Option<()>, treenodes.rs :299, a deliberate PLACEHOLDER — detection/
/// tag.rs :1283-:1288 posture), so it rides a CITED no-op; the twin pins
/// the None return (cc:160) + the get_data() drain through the module.
pub fn tag_ctor(p: &mut TagModule, _info: &IpsInfo) -> Option<IpsOption> {
    let _drained = p.get_data(); // cc:159 `IpsOption::set_tag(info, m->get_data());`
    // cc:159 set_tag leg — IpsOption::set_tag NOT landed (OptTreeNode.tag
    // is Option<()>, a placeholder outside the write surface); cited no-op.
    None // cc:160 `return nullptr;` — the option-instance face
}

// ============================================================================
// cc:163-:186 `static const IpsApi tag_api` — the record over the 19p
// seam (framework/ips_option.rs :117-:187). Base-head slots ride the
// landed constants: PT_IPS_OPTION, the sizeof probe pin 136
// (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:170 the only feature bit the
/// tag record sets (0x1 per the 18c codec posture; the per-file declaration
/// precedent, ips_target.rs :188 / ips_flow.rs :627).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:163-:186 the tag_api record — mirrors the target_api record (max_
/// per_rule 1, cc:178 `1, PROTO_BIT__NONE,` — one tag per rule; ctor=true
/// with a real write body, tag_ctor). opt_type rides RuleOptType::
/// OptTypeMeta (the ground OPT_TYPE_META=*** arm, cc:177).
pub static TAG_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                  // cc:166 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,           // cc:167 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,           // cc:168 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                            // cc:169 `0,`
    features: PLUGIN_SO_RELOAD,            // cc:170 `PLUGIN_SO_RELOAD,`
    options: 0,                            // cc:171 `API_OPTIONS,` = 0 (codec.rs :433)
    name: TAG_S_NAME,                      // cc:172 `s_name,`
    help: TAG_S_HELP,                      // cc:173 `s_help,`
    mod_ctor: true,                        // cc:174 `mod_ctor,`
    mod_dtor: true,                        // cc:175 `mod_dtor`
    opt_type: RuleOptType::OptTypeMeta as u32, // cc:177 `OPT_TYPE_META,` = 2
    max_per_rule: 1,                       // cc:178 `1,` — one tag per rule
    protos: PROTO_BIT__NONE,               // cc:178 `PROTO_BIT__NONE,` = 0
    pinit: false,                          // cc:179-:182 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                            // cc:183 `tag_ctor,` (the real write face)
    dtor: false,                           // cc:184 `nullptr`
    verify: false,                         // cc:185 `nullptr`
};

/// cc:188-:196 the export table — the BUILDING_SO arm (cc:188-:189
/// `SO_PUBLIC const BaseApi* snort_plugins[]`) and the #else arm (cc:190-
/// :192 `const BaseApi* ips_tag[]`) BOTH fold to the same ground-shape
/// face: the 19p IpsApiTable deviation — the trailing nullptr terminator
/// rides the slice length (the 18c CodecTable posture, codec.rs :470).
/// The ground row is `&tag_api.base` (the BaseApi head); the Rust face
/// carries the whole record (the seam flattened the head, 19p).
pub const IPS_TAG_API_TABLE: IpsApiTable = &[&TAG_API];