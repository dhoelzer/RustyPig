//! Port of snort3 src/ips_options/ips_js_data.cc (128 L, md5
//! 7521e74581b5cf0edbde3872ee76c64e) — the TENTH body of the ips_options
//! fleet campaign (rows 19q-19y landed the first nine: rem, gid, rev, sid,
//! target, msg, priority, soid, classtype). js_data is the FIRST DETECTION
//! body of the fleet (cc:109 `OPT_TYPE_DETECTION` = 1, not the META=***
//! arm every predecessor rode), the FIRST body whose ctor returns a REAL
//! option object (cc:89-:90 `js_data_ctor` -> `return new JSDataOption;` —
//! 19q-19y all returned nullptr), the FIRST with a non-null dtor (cc:92-:93
//! `js_data_dtor` -> `delete opt;`), the FIRST parameter-less module (cc:41
//! `JSDataModule() : Module(s_name, s_help)` — no params table) and the
//! FIRST with a non-zero proto mask (cc:110 `PROTO_BIT__TCP`).
//!
//! The eval face (cc:61-:76) is the campaign's FIRST packet-runtime body: it
//! reads the flow's gadget JS inspection buffer. The full snort::Packet /
//! Flow / Gadget / InspectionBuffer / get_fp_buf / IBT_JS_DATA / RuleProfile
//! owners are NOT landed (the Packet OWNER NEVER lands before row 20 —
//! tracer.rs :133 "cite-never-carry, NEVER forked"), so the eval rides a
//! row-scoped read face (JsDataEvalReadFace) declared in THIS file on the
//! tracer.rs :134 TracePacketReadFace precedent.
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and
//! #ifdef BUILDING_SO (cc:120-:124) — both carry as DEVIATIONS (the Rust
//! tree has no config.h and no SO build face; the export table rides the
//! #else arm shape, cc:122-:127), the same posture as rows 19q-19y.
//!
//! DEVIATIONS (row 19z):
//! * the cc:61-:76 eval packet-runtime faces (p->flow, p->flow->gadget,
//!   gadget->get_fp_buf(IBT_JS_DATA,...), InspectionBuffer, RuleProfile)
//!   are NOT landed — the eval rides JsDataEvalReadFace (row-scoped read
//!   face, tracer.rs :133-:134 precedent); the cc:63 `RuleProfile
//!   profile(js_data_profile_stats);` profiler seat rides as a no-op cite
//!   (no RuleProfile Rust type);
//! * the cc:36 `static THREAD_LOCAL ProfileStats js_data_profile_stats;`
//!   has NO landed owner (the profiler layer is data-free, 18a posture), so
//!   the cc:46-:47 `get_profile()` override (ground returns a NON-NULL
//!   pointer) rides the landed bool seat (module.rs :218 TRUE==non-null) as
//!   TRUE;
//! * the cc:58 `get_pdu_section(bool)` ground body IGNORES its arg; the
//!   landed face takes `_to_server` and returns section_to_flag(PS_BODY)
//!   (the PS_BODY=3 arm, pdu_section.rs :8-:13);
//! * the cc:71 `c.set(s_name, buf.data, buf.len)` ground call uses the
//!   cursor.h :86 `ext = false` default; the landed Cursor::set
//!   (cursor.rs :48) takes (s, b, ext) and rides ext=false;
//! * Usage::DETECT rides the 18d landed const (codec_module.rs
//!   C_USAGE_DETECT=3), NEVER re-authored (the module.h:216 cite lives
//!   THERE, one-home law).

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__TCP;
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    CursorActionType, EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API,
    IPSAPI_VERSION, OptionType, PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::pdu_section::{PduSection, SectionFlags, section_to_flag};

/// cc:33 `static constexpr const char* s_name = "js_data";` — the
/// module/option name identity.
pub const JS_DATA_S_NAME: &str = "js_data";

/// cc:34 `static constexpr const char* s_help "rule option to set detection
/// cursor to normalized JavaScript data"`.
pub const JS_DATA_S_HELP: &str = "rule option to set detection cursor to normalized JavaScript data";

// ============================================================================
// cc:61-:76 the eval packet-runtime READ face (row-scoped, tracer.rs
// :133-:134 precedent). The full snort::Packet OWNER NEVER lands before row
// 20 — cite-never-carry, NEVER forked. The eval reads exactly three gates
// off the packet: the flow-presence bit, the gadget-presence bit, and the
// JS inspection buffer the gadget fills (get_fp_buf(IBT_JS_DATA,...)).
// ============================================================================

/// inspector.h :54-:69 `struct InspectionBuffer` — the cc:66 buf.data /
/// buf.len pair (inspector.h :66-:67). NOT the full owner; the bytes the
/// gadget fills ride as an owned copy (the C raw pointer is NOT forked).
#[derive(Debug, Default)]
pub struct JsDataBuffer {
    pub data: Vec<u8>, // inspector.h :66 `const uint8_t* data;`
    pub len: usize,    // inspector.h :67 `unsigned len;`
}

/// The row-scoped packet READ face the cc:61-:76 eval touches. has_flow /
/// has_gadget carry the cc:66 `!p->flow or !p->flow->gadget` gate;
/// has_js_buf carries the cc:69 `get_fp_buf(buf.IBT_JS_DATA, p, buf)` bool
/// return; js_buf carries the InspectionBuffer the gadget fills.
#[derive(Debug, Default)]
pub struct JsDataEvalReadFace {
    pub has_flow: bool,       // cc:66 `p->flow` (packet.h :132 Flow* flow)
    pub has_gadget: bool,     // cc:66 `p->flow->gadget` (flow.h :530 Inspector* gadget)
    pub has_js_buf: bool,     // cc:69 get_fp_buf(IBT_JS_DATA, ...) return
    pub js_buf: JsDataBuffer, // cc:69 the InspectionBuffer the gadget fills
}

/// cc:38-:48 `class JSDataModule : public Module` — the FIRST PARAMETER-LESS
/// module of the fleet (the 19q-19y bodies all ride Module::new_params with a
/// params table; cc:41 `JSDataModule() : Module(s_name, s_help) { }` has
/// none). The parameter-less ctor rides Module::new (module.rs :309).
pub struct JsDataModule {
    base: Module,
}

impl JsDataModule {
    /// cc:41 `JSDataModule() : Module(s_name, s_help) { }` — the ground ctor.
    pub fn new() -> JsDataModule {
        JsDataModule {
            base: Module::new(JS_DATA_S_NAME, JS_DATA_S_HELP),
        }
    }

    /// the base-module seat (the 19q-19y base() posture).
    pub fn base(&self) -> &Module {
        &self.base
    }
}

/// clippy new_without_default: the cc:41 ctor has no arguments, so the
/// Default impl IS the ctor (ground `JSDataModule() : Module(...)`).
impl Default for JsDataModule {
    fn default() -> JsDataModule {
        JsDataModule::new()
    }
}

impl ModuleVirt for JsDataModule {
    /// cc:43-:44 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:46-:47 `ProfileStats* get_profile() const override { return
    /// &js_data_profile_stats; }` — the ground returns a NON-NULL pointer to
    /// the cc:36 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:36 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE.
    fn get_profile(&self) -> bool {
        true
    }
}

/// cc:50-:77 `class JSDataOption : public IpsOption` — the FIRST body whose
/// ctor returns a REAL option object (cc:89-:90). The ground overrides three
/// IpsOption virtuals (get_cursor_type cc:55-:56, get_pdu_section cc:58-:59,
/// eval cc:61-:76); the landed IpsOption (ips_option.rs :56-:66) is a plain
/// struct with INHERENT methods and NO trait virtuals, so the overrides ride
/// as inherent faces on this struct. The cc:53 `JSDataOption() :
/// IpsOption(s_name)` base init (name=s_name, type=RULE_OPTION_TYPE_OTHER
/// default) rides the embedded IpsOption identity.
pub struct JsDataOption {
    base: IpsOption, // cc:53 `IpsOption(s_name)` — name=js_data, type=OTHER
}

impl JsDataOption {
    /// cc:53 `JSDataOption() : IpsOption(s_name) { }` — the ground ctor; the
    /// 1-arg IpsOption base uses the RULE_OPTION_TYPE_OTHER default
    /// (ips_option.h :158).
    pub fn new() -> JsDataOption {
        JsDataOption {
            base: IpsOption::new(JS_DATA_S_NAME, OptionType::Other),
        }
    }

    /// the base-option seat (the 19q-19y base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:55-:56 `CursorActionType get_cursor_type() const override { return
    /// CAT_SET_FAST_PATTERN; }` — the FIRST body to override the cursor type
    /// off the CatNone base (ips_option.rs base face).
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatSetFastPattern
    }

    /// cc:58-:59 `section_flags get_pdu_section(bool) const override { return
    /// section_to_flag(PS_BODY); }` — the ground body IGNORES its bool arg;
    /// the landed face takes `_to_server` and rides the PS_BODY=3 arm.
    pub fn get_pdu_section(&self, _to_server: bool) -> SectionFlags {
        section_to_flag(PduSection::PsBody)
    }

    /// cc:61-:76 `EvalStatus eval(Cursor& c, Packet* p) override` — the
    /// campaign's FIRST packet-runtime eval. The Packet/Flow/Gadget owners
    /// are NOT landed (row 20 law), so the runtime legs ride the
    /// JsDataEvalReadFace; the cc:63 RuleProfile seat is a no-op cite.
    pub fn eval(&self, c: &mut Cursor, p: &JsDataEvalReadFace) -> EvalStatus {
        // cc:63 `RuleProfile profile(js_data_profile_stats);` — profiler
        // seat NOT landed (no RuleProfile Rust type; cc:36 thread-local has
        // no owner), rides as a no-op cite.
        if !p.has_flow || !p.has_gadget {
            // cc:66 `if (!p->flow or !p->flow->gadget)`
            return EvalStatus::NoMatch; // cc:67 `return NO_MATCH;`
        }
        if p.has_js_buf {
            // cc:69 `if (p->flow->gadget->get_fp_buf(buf.IBT_JS_DATA, p, buf))`
            c.set(
                JS_DATA_S_NAME,
                &p.js_buf.data,
                false, // cc:71 `c.set(s_name, buf.data, buf.len);` (ext=false, cursor.h :86)
            );
            return EvalStatus::Match; // cc:72 `return MATCH;`
        }
        EvalStatus::NoMatch // cc:75 `return NO_MATCH;`
    }
}

/// clippy new_without_default: the cc:53 ctor has no arguments, so the
/// Default impl IS the ctor (ground `JSDataOption() : IpsOption(s_name)`).
impl Default for JsDataOption {
    fn default() -> JsDataOption {
        JsDataOption::new()
    }
}

/// cc:83-:84 `static Module* mod_ctor() { return new JSDataModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls through
/// a fn pointer in the Rust tree; the ctor face is the record's mod_ctor=true
/// slot).
pub fn mod_ctor() -> JsDataModule {
    JsDataModule::new()
}

/// cc:86-:87 `static void mod_dtor(Module* m) { delete m; }` — the delete
/// face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: JsDataModule) {}

/// cc:89-:90 `static IpsOption* js_data_ctor(Module*, IpsInfo&) { return new
/// JSDataOption; }` — THE FIRST ctor of the fleet to return a REAL option
/// object (19q-19y all returned nullptr). The ground IGNORES both args
/// (unnamed) and news a JSDataOption; the landed face returns
/// Some(JsDataOption::new()); the record slot rides ctor=true.
pub fn js_data_ctor(_m: &JsDataModule, _info: &mut IpsInfo) -> Option<JsDataOption> {
    Some(JsDataOption::new())
}

/// cc:92-:93 `static void js_data_dtor(IpsOption* opt) { delete opt; }` —
/// THE FIRST non-null dtor of the fleet (19q-19y all had dtor=false / two
/// nullptrs). The ground deletes the option; the landed face is the drop
/// presence seat.
pub fn js_data_dtor(_opt: JsDataOption) {}

// ============================================================================
// cc:95-:118 `static const IpsApi js_data_api` — the record over the 19p
// seam (framework/ips_option.rs). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin 136
// (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:102 the only feature bit the
/// js_data record sets (0x1 per the 18c codec posture; the 19q-19y per-file
/// declaration precedent, ips_rem.rs / ips_gid.rs / ... / ips_classtype.rs).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:95-:118 the js_data_api record — the TENTH IpsApiRecord instance and
/// the FIRST DETECTION-type record (cc:109 `OPT_TYPE_DETECTION` = 1). It
/// diverges from the 19r-19y records in FOUR seats: opt_type DETECTION (not
/// META=*** max_per_rule 0 (cc:110 `0,` — no per-rule limit, vs 1); protos
/// PROTO_BIT__TCP (cc:110, the FIRST non-zero proto mask); and dtor TRUE
/// (cc:116 `js_data_dtor,` — the FIRST non-null dtor). ctor=true rides the
/// FIRST REAL option-object ctor (js_data_ctor).
pub static JS_DATA_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:98 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:99 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:100 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:101 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:102 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:103 `API_OPTIONS,` = 0 (codec.rs :433)
    name: JS_DATA_S_NAME,                           // cc:104 `s_name,`
    help: JS_DATA_S_HELP,                           // cc:105 `s_help,`
    mod_ctor: true,                                 // cc:106 `mod_ctor,`
    mod_dtor: true,                                 // cc:107 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:109 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                                // cc:110 `0,` — no per-rule limit
    protos: PROTO_BIT__TCP,                         // cc:110 `PROTO_BIT__TCP,` = 0x2 (FIRST non-zero)
    pinit: false,                                   // cc:111-:114 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:115 `js_data_ctor,` (FIRST REAL option-object ctor)
    dtor: true,                                     // cc:116 `js_data_dtor,` — FIRST non-null dtor
    verify: false,                                  // cc:117 `nullptr`
};

/// cc:120-:128 the export table — the BUILDING_SO arm (cc:120-:121 `SO_PUBLIC
/// const BaseApi* snort_plugins[]`) and the #else arm (cc:122-:123 `const
/// BaseApi* ips_js_data[]`) BOTH fold to the same ground-shape face: the 19p
/// IpsApiTable deviation — the trailing nullptr terminator rides the slice
/// length (the 18c CodecTable posture, codec.rs :470; the PluginManager walk
/// is not in this row). The ground row is `&js_data_api.base` (the BaseApi
/// head); the Rust face carries the whole record (the seam flattened the
/// head, 19p). Declared in the codec-instance shape (cd_default.rs :96).
pub const IPS_JS_DATA_API_TABLE: IpsApiTable = &[&JS_DATA_API];