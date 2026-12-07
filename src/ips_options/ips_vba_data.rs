//! Port of snort3 src/ips_options/ips_vba_data.cc (190 L, md5
//! e92bae27741e8fac28b719d376f57b89) — the TWENTIETH body of the ips_options
//! fleet campaign (the 19 landed bodies + row 20d detection_filter + row 22
//! file_meta + row 23 raw_data). vba_data is the FIRST DETECTION body that
//! carries a MODULE DESTRUCTOR (cc:65-:78 `~VbaDataModule() override` — the
//! FIRST of the fleet: no landed module owns ANY Drop/dtor face), the FIRST
//! and ONLY body to carry the TRACE-OPTION faces (cc:83-:84 `set_trace`,
//! cc:87-:91 `get_trace_options` — ips_vba_data.h is the ONLY ground header in
//! the whole fleet that declares them; no landed port module carries trace
//! faces), and the FIRST to own a MODULE-LEVEL LiteralSearch lifecycle
//! (cc:53-:63 `end()` sets up a LiteralSearch over the "ATTRIBUT" pattern;
//! only row 22 file_meta has an end(), and it owns no searcher).
//!
//! The record (cc:118-:141) is a DETECTION record over the 19p seam that
//! diverges from the 19r-19y records in THREE seats: opt_type DETECTION
//! (cc:132 `OPT_TYPE_DETECTION` = 1), features API_RESERVED (cc:125, the
//! detection_filter posture = 0, NOT the PLUGIN_SO_RELOAD=0x1 the META bodies
//! ride), and protos PROTO_BIT__TCP (cc:133, the js_data non-zero-mask
//! posture = 0x2).
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and #ifdef
//! UNIT_TEST (cc:152-:190) — both carry as DEVIATIONS (the Rust tree has no
//! config.h; the ground UNIT_TEST block rides the row twin, the test-carrying
//! convention). The export table (cc:143-:147) has NO #ifdef BUILDING_SO arm
//! (unlike js_data/pkt_data) — it is the bare `const BaseApi* ips_vba_data[]`
//! shape, which the 19p IpsApiTable deviation folds to the slice.
//!
//! DEVIATIONS (row 24):
//! * the cc:38-:51 eval packet-runtime faces (p->flow, p->flow->gadget,
//!   gadget->get_fp_buf(IBT_VBA,...), InspectionBuffer, RuleProfile) are NOT
//!   landed (the Packet OWNER NEVER lands before row 20 — tracer.rs :133
//!   "cite-never-carry, NEVER forked"); the eval rides VbaDataEvalReadFace
//!   (row-scoped read face, the 19z JsDataEvalReadFace precedent). The
//!   cc:40 `RuleProfile profile(vba_data_profile_stats);` profiler seat rides
//!   as a no-op cite (no RuleProfile Rust type).
//! * the cc:30 `THREAD_LOCAL const Trace* vba_data_trace` and the cc:32-:33
//!   `LiteralSearch::Handle*`/`const LiteralSearch*` file-scope globals have
//!   NO landed owner; the end() LiteralSearch setup rides an inherent
//!   `(&mut self)` face over a module-owned searcher slot (the ModuleVirt
//!   mutable-write law), NOT a re-authored hyperscan Handle.
//! * the cc:32 `LiteralSearch::setup()`/`instantiate(h, "ATTRIBUT", 8, true)`
//!   hyperscan handle lifecycle is DROPPED (boyer_moore_search.rs :12 "Handle
//!   (hyperscan scratch) is dropped"); the port rides helpers::
//!   boyer_moore_search::instantiate(b"ATTRIBUT", true) (no_case=true, cc:60).
//! * the cc:83-:84 `set_trace` / cc:87-:91 `get_trace_options` overrides ride
//!   the ModuleVirt `(&self)` trait defaults (module.rs :158/:161); the ground
//!   get_trace_options returns a non-null TraceOption*, the landed bool seat
//!   (module.rs :161 TRUE==non-null) rides TRUE (base is false==nullptr).
//! * Usage::DETECT rides the 18d landed const (codec_module.rs
//!   C_USAGE_DETECT=3), NEVER re-authored (the module.h:216 cite lives THERE,
//!   one-home law).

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
use crate::helpers::boyer_moore_search::{LiteralSearchImpl, instantiate};

/// cc:28 (ips_vba_data.h) `#define s_name "vba_data"` — the module/option
/// name identity.
pub const VBA_DATA_S_NAME: &str = "vba_data";

/// cc:29-:31 (ips_vba_data.h) the MULTI-LINE `#define s_help \` +
/// `"rule option to set the detection cursor to the MS Office Visual Basic
/// for Applications macros buffer"` — the module help identity (the 19q-22
/// multi-line #define posture; the macro-name line and the string line are
/// separate).
pub const VBA_DATA_S_HELP: &str =
    "rule option to set the detection cursor to the MS Office Visual Basic for Applications macros buffer";

/// codec.rs :425 `API_RESERVED` = 0 — cc:125 the only feature bit the
/// vba_data record sets (the detection_filter cc:116 posture, NOT the
/// PLUGIN_SO_RELOAD=0x1 the META bodies ride).
pub const API_RESERVED: u64 = 0;

/// the cc:60 "ATTRIBUT" pattern the module's end() instantiates a
/// LiteralSearch over (8 bytes, no_case=true).
pub const VBA_SEARCH_PATTERN: &[u8] = b"ATTRIBUT";

/// cc:45-:46 (the eval) `InspectionBuffer buf;` + `get_fp_buf(buf.IBT_VBA,
/// p, buf)` — the VBA macro inspection buffer the flow's gadget fills. The
/// full Packet/Flow/Gadget/InspectionBuffer/get_fp_buf/IBT_VBA owners are NOT
/// landed (row 20 law), so the runtime legs ride this row-scoped read face
/// (the 19z JsDataEvalReadFace precedent, tracer.rs :133-:134).
pub struct VbaDataEvalReadFace {
    /// cc:42 `p->flow` presence bit.
    pub has_flow: bool,
    /// cc:42 `p->flow->gadget` presence bit (flow.h :530 Inspector* gadget).
    pub has_gadget: bool,
    /// cc:46 `get_fp_buf(buf.IBT_VBA, p, buf)` bool return.
    pub has_vba_buf: bool,
    /// cc:45-:46 the InspectionBuffer the gadget fills (cc:49 buf.data/len);
    /// the C raw pointer is NOT forked, rides as an owned copy.
    pub vba_buf: VbaDataBuffer,
}

/// cc:45 `InspectionBuffer` data/len legs (the cc:49 `buf.data`/`buf.len`
/// the eval sets the cursor from).
#[derive(Clone, Debug, Default)]
pub struct VbaDataBuffer {
    pub data: Vec<u8>,
}

// ============================================================================
// the option face (cc:35-:51, ips_vba_data.h :39-:51)
// ============================================================================

/// cc:39-:51 (ips_vba_data.h) `class VbaDataOption : public snort::IpsOption`
/// — the ground overrides THREE IpsOption virtuals (get_cursor_type cc:35-:36,
/// get_pdu_section ips_vba_data.h :48-:49, eval cc:38-:51). The landed
/// IpsOption (ips_option.rs :56-:66) is a plain struct with INHERENT methods
/// and NO trait virtuals, so the overrides ride as inherent faces on this
/// struct. The cc:42 (ips_vba_data.h) `VbaDataOption() : IpsOption(s_name)`
/// base init (name=s_name, type=RULE_OPTION_TYPE_OTHER default) rides the
/// embedded IpsOption identity.
pub struct VbaDataOption {
    base: IpsOption, // cc:42 (ips_vba_data.h) `IpsOption(s_name)` — name=vba_data, type=OTHER
}

impl VbaDataOption {
    /// cc:42 (ips_vba_data.h) `VbaDataOption() : IpsOption(s_name) { }` — the
    /// ground ctor; the 1-arg IpsOption base uses the RULE_OPTION_TYPE_OTHER
    /// default (ips_option.h :158).
    pub fn new() -> VbaDataOption {
        VbaDataOption {
            base: IpsOption::new(VBA_DATA_S_NAME, OptionType::Other),
        }
    }

    /// the base-option seat (the 19q-19y base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:35-:36 `CursorActionType VbaDataOption::get_cursor_type() const
    /// { return CAT_SET_FAST_PATTERN; }` — the 19z js_data cursor posture (NOT
    /// a first: 19z was the FIRST CAT_SET_FAST_PATTERN override).
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatSetFastPattern
    }

    /// ips_vba_data.h :48-:49 `section_flags get_pdu_section(bool) const
    /// override { return section_to_flag(snort::PS_BODY); }` — the ground body
    /// IGNORES its bool arg; the landed face takes `_to_server` and rides the
    /// PS_BODY=3 arm (the 19z js_data posture).
    pub fn get_pdu_section(&self, _to_server: bool) -> SectionFlags {
        section_to_flag(PduSection::PsBody)
    }

    /// cc:38-:51 `EvalStatus eval(Cursor& c, Packet* p)` — the VBA macro eval.
    /// The Packet/Flow/Gadget owners are NOT landed (row 20 law), so the
    /// runtime legs ride the VbaDataEvalReadFace; the cc:40 RuleProfile seat
    /// is a no-op cite. The gate ladder mirrors the 19z js_data shape:
    /// flow+gadget presence, then the get_fp_buf bool, then the c.set.
    pub fn eval(&self, c: &mut Cursor, p: &VbaDataEvalReadFace) -> EvalStatus {
        // cc:40 `RuleProfile profile(vba_data_profile_stats);` — profiler
        // seat NOT landed (no RuleProfile Rust type), rides as a no-op cite.
        if !p.has_flow || !p.has_gadget {
            // cc:42 `if (!p->flow or !p->flow->gadget)`
            return EvalStatus::NoMatch; // cc:43 `return NO_MATCH;`
        }
        if p.has_vba_buf {
            // cc:46 `get_fp_buf(buf.IBT_VBA, p, buf)` succeeded
            c.set(
                VBA_DATA_S_NAME,
                &p.vba_buf.data,
                false, // cc:49 `c.set(s_name, buf.data, buf.len);` (ext=false, cursor.h :86)
            );
            return EvalStatus::Match; // cc:50 `return MATCH;`
        }
        EvalStatus::NoMatch // cc:47 `return NO_MATCH;`
    }
}

/// clippy new_without_default: the cc:42 (ips_vba_data.h) ctor has no
/// arguments, so the Default impl IS the ctor (ground
/// `VbaDataOption() : IpsOption(s_name)`).
impl Default for VbaDataOption {
    fn default() -> VbaDataOption {
        VbaDataOption::new()
    }
}

// ============================================================================
// the module face (cc:53-:91, ips_vba_data.h :52-:70)
// ============================================================================

/// cc:52-:70 (ips_vba_data.h) `class VbaDataModule : public snort::Module` —
/// the PARAMETER-LESS module (cc:55 (ips_vba_data.h)
/// `VbaDataModule() : Module(s_name, s_help) { }`). The FIRST module to carry
/// a DESTRUCTOR (cc:56 (ips_vba_data.h) `~VbaDataModule() override;` — the
/// cc:65-:78 body deletes the module-owned searcher + handle), the FIRST and
/// ONLY to carry the TRACE-OPTION faces (set_trace cc:83-:84,
/// get_trace_options cc:87-:91), and the FIRST to own a module-level
/// LiteralSearch lifecycle (the end() cc:53-:63).
pub struct VbaDataModule {
    base: Module,
    /// the cc:33 file-scope `const LiteralSearch* searcher` the end() owns
    /// (the port drops the hyperscan Handle, boyer_moore_search.rs :12; the
    /// searcher rides a module-owned slot under the ModuleVirt mutable-write
    /// law). None until end() instantiates it.
    searcher: Option<LiteralSearchImpl>,
}

impl VbaDataModule {
    /// cc:55 (ips_vba_data.h) `VbaDataModule() : Module(s_name, s_help) { }`
    /// — the ground ctor; the parameter-less Module::new (module.rs :309).
    pub fn new() -> VbaDataModule {
        VbaDataModule {
            base: Module::new(VBA_DATA_S_NAME, VBA_DATA_S_HELP),
            searcher: None,
        }
    }

    /// the base-module seat (the 19q-19y base() posture).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:53-:63 `bool VbaDataModule::end(const char*, int, SnortConfig*)` —
    /// the SECOND end() of the fleet (row 22 file_meta cc:127-:131 was the
    /// FIRST) and the FIRST to own a module-level LiteralSearch. The ground
    /// instantiates a LiteralSearch over the "ATTRIBUT" pattern (cc:59-:60,
    /// 8 bytes, no_case=true) into the file-scope `searcher`/`search_handle`
    /// globals. The port drops the hyperscan Handle (boyer_moore_search.rs
    /// :12) and rides the helpers::boyer_moore_search::instantiate face; the
    /// searcher rides a module-owned slot (the ModuleVirt mutable-write law —
    /// a ground mutable-write rides an inherent `(&mut self)` face, the 22
    /// file_meta precedent).
    pub fn end(&mut self) -> bool {
        if self.searcher.is_none() {
            // cc:58-:60 `if (!searcher) searcher = LiteralSearch::instantiate(
            //   search_handle, (const uint8_t*)"ATTRIBUT", 8, true);`
            self.searcher = Some(instantiate(VBA_SEARCH_PATTERN, true)); // no_case=true, cc:60
        }
        true // cc:62 `return true;`
    }

    /// the cc:33 file-scope `const LiteralSearch* searcher` read face — the
    /// module-owned searcher slot (None until end() runs).
    pub fn searcher(&self) -> Option<&LiteralSearchImpl> {
        self.searcher.as_ref()
    }
}

/// clippy new_without_default: the cc:55 (ips_vba_data.h) ctor has no
/// arguments, so the Default impl IS the ctor (ground
/// `VbaDataModule() : Module(...)`).
impl Default for VbaDataModule {
    fn default() -> VbaDataModule {
        VbaDataModule::new()
    }
}

impl ModuleVirt for VbaDataModule {
    /// cc:68-:69 (ips_vba_data.h) `Usage get_usage() const override { return
    /// DETECT; }` — rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:80-:81 `ProfileStats* VbaDataModule::get_profile() const { return
    /// &vbaDataPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:33 thread-local. ProfileStats has NO landed Rust owner (the profiler
    /// layer is data-free, 18a posture), so the pointer face rides the landed
    /// bool seat (module.rs :218 TRUE==non-null) as TRUE.
    fn get_profile(&self) -> bool {
        true
    }

    /// cc:83-:84 `void VbaDataModule::set_trace(const Trace* trace) const
    /// { vba_data_trace = trace; }` — the FIRST set_trace override of the
    /// fleet (ips_vba_data.h :65 declares it; no other ground header in the
    /// fleet does). The cc:30 `vba_data_trace` global has NO landed owner (the
    /// Trace type stays unported, 18a TraceToken posture), so the override
    /// rides the ModuleVirt `(&self)` trait default (module.rs :158) as a
    /// no-op — the ground writes a thread-local the port does not fork.
    fn set_trace(&self, _trace_present: bool) {}

    /// cc:87-:91 `const TraceOption* VbaDataModule::get_trace_options() const`
    /// — the FIRST and ONLY trace-options override of the fleet (ips_vba_data.h
    /// :67 declares it). The ground returns a non-null static TraceOption*;
    /// the landed bool seat (module.rs :161 TRUE==non-null) rides TRUE (the
    /// base is false==nullptr).
    fn get_trace_options(&self) -> bool {
        true
    }
}

/// cc:98-:101 `static Module* mod_ctor() { return new VbaDataModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls through a
/// fn pointer in the Rust tree; the ctor face is the record's mod_ctor=true
/// slot).
pub fn mod_ctor() -> VbaDataModule {
    VbaDataModule::new()
}

/// cc:103-:106 `static void mod_dtor(Module* m) { delete m; }` — the delete
/// face; rides the record's mod_dtor=true presence slot. NOTE: the module's
/// OWN destructor (cc:65-:78) is a SEPARATE face — this mod_dtor is the
/// record's delete seat, the ~VbaDataModule is the C++ object destructor.
pub fn mod_dtor(_m: VbaDataModule) {}

/// cc:108-:111 `static IpsOption* vba_data_ctor(Module*, IpsInfo&) { return
/// new VbaDataOption; }` — a real option-object ctor (the 19z js_data / 20b
/// pkt_data posture). The ground IGNORES both args (unnamed); the landed face
/// returns Some(VbaDataOption::new()); the record slot rides ctor=true.
pub fn vba_data_ctor(_m: &VbaDataModule, _info: &mut IpsInfo) -> Option<VbaDataOption> {
    Some(VbaDataOption::new())
}

/// cc:113-:116 `static void vba_data_dtor(IpsOption* opt) { delete opt; }` —
/// the non-null dtor (the 19z js_data posture). The ground deletes the
/// option; the landed face is the drop presence seat.
pub fn vba_data_dtor(_opt: VbaDataOption) {}

// ============================================================================
// cc:118-:141 `static const IpsApi vba_data_api` — the record over the 19p
// seam (framework/ips_option.rs). Base-head slots ride the landed constants:
// PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin 136
// (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features API_RESERVED=0, options API_OPTIONS=***
// (codec.rs :433 one-home).
// ============================================================================

/// cc:118-:141 the vba_data_api record — the DETECTION record over the 19p
/// seam. It diverges from the 19r-19y records in THREE seats: opt_type
/// DETECTION (cc:132 `OPT_TYPE_DETECTION` = 1), features API_RESERVED (cc:125
/// `API_RESERVED,` = 0, the detection_filter posture — NOT the PLUGIN_SO_RELOAD
/// =0x1 the META bodies ride), and protos PROTO_BIT__TCP (cc:133 `0,
/// PROTO_BIT__TCP,` = 0x2, the js_data non-zero-mask posture). ctor=true rides
/// the real option-object ctor (vba_data_ctor cc:138); dtor=true (cc:139
/// `vba_data_dtor,`).
pub static VBA_DATA_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:121 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:122 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:123 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:124 `0,`
    features: API_RESERVED,                         // cc:125 `API_RESERVED,` = 0 (detection_filter posture)
    options: 0,                                     // cc:126 `API_OPTIONS,` = 0 (codec.rs :433)
    name: VBA_DATA_S_NAME,                          // cc:127 `s_name,`
    help: VBA_DATA_S_HELP,                          // cc:128 `s_help,`
    mod_ctor: true,                                 // cc:129 `mod_ctor,`
    mod_dtor: true,                                 // cc:130 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:132 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                                // cc:133 first `0,` — no per-rule limit
    protos: PROTO_BIT__TCP,                         // cc:133 `PROTO_BIT__TCP,` = 0x2 (js_data posture)
    pinit: false,                                   // cc:134-:137 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:138 `vba_data_ctor,` (real option-object ctor)
    dtor: true,                                     // cc:139 `vba_data_dtor,` — non-null dtor
    verify: false,                                  // cc:140 `nullptr`
};

/// cc:143-:147 the export table — the BARE `const BaseApi* ips_vba_data[]`
/// shape (NO #ifdef BUILDING_SO arm, unlike js_data/pkt_data). The 19p
/// IpsApiTable deviation folds the trailing nullptr terminator into the slice
/// length (the 18c CodecTable posture, codec.rs :470). The ground row is
/// `&vba_data_api.base` (the BaseApi head); the Rust face carries the whole
/// record (the seam flattened the head, 19p).
pub const IPS_VBA_DATA_API_TABLE: IpsApiTable = &[&VBA_DATA_API];