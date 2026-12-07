//! Port of snort3 src/ips_options/ips_pkt_data.cc (135 L, md5
//! e4014a7d78cb2bbe316f3318b54fe7f5) — the ELEVENTH body of the ips_options
//! fleet campaign (rows 19q-20a landed the first ten: rem, gid, rev, sid,
//! target, msg, priority, soid, classtype, js_data, enable). pkt_data rides
//! the 19z js_data DETECTION-record shape (cc:115 `OPT_TYPE_DETECTION` = 1,
//! ctor + non-null dtor, real option object) and the 20a enable parameter-less
//! module shape, and diverges from BOTH in four seats:
//!
//! * the FIRST body to override the cursor type to CAT_SET_RAW (cc:41-:42 —
//!   19z js_data overrode it to CAT_SET_FAST_PATTERN, the 19q-19y/20a bodies
//!   all rode the CatNone base);
//! * the FIRST body whose eval calls `c.reset(p)` (cc:54) — a Packet-RUNTIME
//!   leg (the ground reset reads the flow gadget's alt-buffer or the packet
//!   data + detect limit), so it rides the 19z JsDataEvalReadFace precedent:
//!   a row-scoped PktDataEvalReadFace declared in THIS file (the Packet OWNER
//!   NEVER lands before row 20 — tracer.rs :133 "cite-never-carry, NEVER
//!   forked");
//! * the FIRST zero proto mask on a DETECTION record (cc:116 `0, 0,` — both
//!   max_per_rule AND protos zero; 19z js_data rode PROTO_BIT__TCP, the
//!   first non-zero mask);
//! * the FIRST non-null dtor after 20a's null-dtor interlude (cc:96-:99
//!   `pkt_data_dtor` -> `delete p;` — 20a enable rode dtor=false).
//!
//! The cc:34 `static THREAD_LOCAL ProfileStats pktDataPerfStats;` has NO
//! landed owner (the profiler layer is data-free, 18a posture), so the cc:52
//! `RuleProfile profile(pktDataPerfStats);` seat rides as a no-op cite and
//! the cc:70-:71 `get_profile()` override (ground returns a NON-NULL pointer)
//! rides the landed bool seat (module.rs :218 TRUE==non-null) as TRUE — the
//! 19z js_data posture verbatim.
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and #ifdef
//! BUILDING_SO (cc:126-:130) — both carry as DEVIATIONS (the Rust tree has
//! no config.h and no SO build face; the export table rides the #else arm
//! shape, cc:128-:134), the same posture as rows 19q-20a.
//!
//! DEVIATIONS (row 20b):
//! * the cc:50-:56 eval packet-runtime faces (c.reset(p) -> p->flow->gadget
//!   alt-buffer / p->data / p->get_detect_limit()) are NOT landed — the eval
//!   rides PktDataEvalReadFace (row-scoped read face, 19z JsDataEvalReadFace
//!   / tracer.rs :133-:134 precedent); the cc:52 RuleProfile seat rides as a
//!   no-op cite (no RuleProfile Rust type);
//! * the cc:34 `static THREAD_LOCAL ProfileStats pktDataPerfStats;` has NO
//!   landed owner, so get_profile() rides the bool seat as TRUE (19z
//!   posture);
//! * the cc:54 `c.reset(p)` ground body (cursor.cc :120-:135: the
//!   alt-buffer-or-pkt_data two-leg set) rides the landed Cursor::set face
//!   (cursor.rs :48) over the read face's bytes — the reset's two legs
//!   collapse to the single landed set(s, b, ext) face (the ground's 4-arg
//!   set overload with pos_file does NOT exist in the repo Cursor);
//! * the cc:46-:47 `get_pdu_section(bool)` ground body IGNORES its arg; the
//!   landed face takes `_to_server` and returns section_to_flag(PS_BODY)
//!   (the PS_BODY=3 arm, pdu_section.rs :8-:13) — the 19z posture verbatim;
//! * Usage::DETECT rides the 18d landed const (codec_module.rs
//!   C_USAGE_DETECT=3), NEVER re-authored (the module.h:216 cite lives
//!   THERE, one-home law).

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__NONE;
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    CursorActionType, EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API,
    IPSAPI_VERSION, OptionType, PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::pdu_section::{PduSection, SectionFlags, section_to_flag};

/// cc:32 `#define s_name "pkt_data"` — the module/option name identity.
pub const PKT_DATA_S_NAME: &str = "pkt_data";

/// cc:62-:63 `#define s_help "rule option to set the detection cursor to the
/// normalized packet data"`.
pub const PKT_DATA_S_HELP: &str =
    "rule option to set the detection cursor to the normalized packet data";

// ============================================================================
// cc:50-:56 the eval packet-runtime READ face (row-scoped, 19z
// JsDataEvalReadFace / tracer.rs :133-:134 precedent). The full snort::Packet
// OWNER NEVER lands before row 20 — cite-never-carry, NEVER forked. The
// ground cc:54 `c.reset(p)` reads the flow gadget's alt-buffer (cursor.cc
// :120-:135: get_alt_buffer leg) or, failing that, the packet data + detect
// limit; the read face carries exactly the bytes the reset leg touches.
// ============================================================================

/// The row-scoped packet READ face the cc:50-:56 eval touches. has_alt_buf
/// carries the cursor.cc :121-:126 `p->flow and p->flow->gadget` +
/// `get_alt_buffer(p).len` gate; alt_buf carries the DataPointer bytes the
/// gadget fills; data carries the cc:133 `p->data` bytes; from_server /
/// from_client carry the cc:133 `p->packet_flags & (PKT_FROM_SERVER |
/// PKT_FROM_CLIENT)` direction bits (packet.h :55-:56).
#[derive(Debug, Default)]
pub struct PktDataEvalReadFace {
    pub has_alt_buf: bool,     // cursor.cc :121-:126 alt-buffer leg gate
    pub alt_buf: Vec<u8>,      // cursor.cc :125 DetectionEngine::get_alt_buffer(p) bytes
    pub data: Vec<u8>,         // cc:133 `p->data`
    pub detect_limit: usize,   // cc:133 `p->get_detect_limit()`
    pub from_server: bool,     // cc:133 PKT_FROM_SERVER (0x00000040)
    pub from_client: bool,     // cc:133 PKT_FROM_CLIENT (0x00000080)
}

/// cc:65-:75 `class PktDataModule : public Module` — the parameter-less module
/// (the 20a enable shape; cc:68 `PktDataModule() : Module(s_name, s_help) { }`
/// has no params table). The parameter-less ctor rides Module::new (module.rs
/// :309). The cc:34 `static THREAD_LOCAL ProfileStats pktDataPerfStats;` has
/// NO landed owner (18a data-free profiler posture).
pub struct PktDataModule {
    base: Module,
}

impl PktDataModule {
    /// cc:68 `PktDataModule() : Module(s_name, s_help) { }` — the ground ctor.
    pub fn new() -> PktDataModule {
        PktDataModule {
            base: Module::new(PKT_DATA_S_NAME, PKT_DATA_S_HELP),
        }
    }

    /// the base-module seat (the 19q-20a base() posture).
    pub fn base(&self) -> &Module {
        &self.base
    }
}

/// clippy new_without_default: the cc:68 ctor has no arguments, so the
/// Default impl IS the ctor (ground `PktDataModule() : Module(...)`).
impl Default for PktDataModule {
    fn default() -> PktDataModule {
        PktDataModule::new()
    }
}

impl ModuleVirt for PktDataModule {
    /// cc:73-:74 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:70-:71 `ProfileStats* get_profile() const override { return
    /// &pktDataPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:34 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:34 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE — the 19z js_data posture.
    fn get_profile(&self) -> bool {
        true
    }
}

/// cc:36-:48 `class PktDataOption : public IpsOption` — rides the 19z
/// js_data real-option-object shape (ctor returns a REAL object, cc:91-:94).
/// The ground overrides three IpsOption virtuals (get_cursor_type cc:41-:42,
/// get_pdu_section cc:46-:47, eval cc:50-:56); the landed IpsOption
/// (ips_option.rs :56-:66) is a plain struct with INHERENT methods and NO
/// trait virtuals, so the overrides ride as inherent faces on this struct.
/// The cc:39 `PktDataOption() : IpsOption(s_name)` base init (name=s_name,
/// type=RULE_OPTION_TYPE_OTHER default) rides the embedded IpsOption identity.
pub struct PktDataOption {
    base: IpsOption, // cc:39 `IpsOption(s_name)` — name=pkt_data, type=OTHER
}

impl PktDataOption {
    /// cc:39 `PktDataOption() : IpsOption(s_name) { }` — the ground ctor; the
    /// 1-arg IpsOption base uses the RULE_OPTION_TYPE_OTHER default
    /// (ips_option.h :158).
    pub fn new() -> PktDataOption {
        PktDataOption {
            base: IpsOption::new(PKT_DATA_S_NAME, OptionType::Other),
        }
    }

    /// the base-option seat (the 19q-20a base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:41-:42 `CursorActionType get_cursor_type() const override { return
    /// CAT_SET_RAW; }` — the FIRST body to override the cursor type to
    /// CAT_SET_RAW (19z js_data overrode it to CAT_SET_FAST_PATTERN).
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatSetRaw
    }

    /// cc:46-:47 `section_flags get_pdu_section(bool) const override { return
    /// section_to_flag(PS_BODY); }` — the ground body IGNORES its bool arg;
    /// the landed face takes `_to_server` and rides the PS_BODY=3 arm (the
    /// 19z posture verbatim).
    pub fn get_pdu_section(&self, _to_server: bool) -> SectionFlags {
        section_to_flag(PduSection::PsBody)
    }

    /// cc:50-:56 `EvalStatus eval(Cursor& c, Packet* p) override` — the
    /// SECOND packet-runtime eval of the fleet (after 19z js_data). The
    /// Packet owner is NOT landed (row 20 law), so the cc:54 `c.reset(p)`
    /// runtime leg rides the PktDataEvalReadFace; the cc:52 RuleProfile seat
    /// is a no-op cite. The ground reset (cursor.cc :120-:135) sets the
    /// cursor to the alt-buffer bytes when the gadget has them, else to the
    /// packet data; both legs collapse to the single landed Cursor::set face
    /// (cursor.rs :48) over the read face's bytes.
    pub fn eval(&self, c: &mut Cursor, p: &PktDataEvalReadFace) -> EvalStatus {
        // cc:52 `RuleProfile profile(pktDataPerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:34 thread-local has no
        // owner), rides as a no-op cite.
        // cc:54 `c.reset(p);` — the alt-buffer-or-pkt_data two-leg reset
        // (cursor.cc :120-:135). The landed face rides the read face's
        // bytes: the alt-buffer leg when the gadget filled it, else the
        // packet data. The ground set's 4-arg pos_file overload does NOT
        // exist in the repo Cursor; the landed 3-arg set(s, b, ext) face
        // (cursor.rs :48) carries ext=false (the reset's ext=true is the
        // deviation rider — the repo Cursor has no extensible re-eval face).
        let (name, bytes): (&str, &[u8]) = if p.has_alt_buf && !p.alt_buf.is_empty() {
            ("alt_data", &p.alt_buf) // cursor.cc :125 `set("alt_data", ...)`
        } else {
            (PKT_DATA_S_NAME, &p.data) // cursor.cc :133 `set("pkt_data", ...)`
        };
        c.set(name, bytes, false);
        EvalStatus::Match // cc:55 `return MATCH;`
    }
}

/// clippy new_without_default: the cc:39 ctor has no arguments, so the
/// Default impl IS the ctor (ground `PktDataOption() : IpsOption(s_name)`).
impl Default for PktDataOption {
    fn default() -> PktDataOption {
        PktDataOption::new()
    }
}

/// cc:81-:84 `static Module* mod_ctor() { return new PktDataModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls through
/// a fn pointer in the Rust tree; the ctor face is the record's mod_ctor=true
/// slot).
pub fn mod_ctor() -> PktDataModule {
    PktDataModule::new()
}

/// cc:86-:89 `static void mod_dtor(Module* m) { delete m; }` — the delete
/// face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: PktDataModule) {}

/// cc:91-:94 `static IpsOption* pkt_data_ctor(Module*, IpsInfo&) { return new
/// PktDataOption; }` — the ground IGNORES both args (unnamed) and news a
/// PktDataOption; the landed face returns Some(PktDataOption::new()); the
/// record slot rides ctor=true (the 19z js_data real-option-object posture).
pub fn pkt_data_ctor(_m: &PktDataModule, _info: &mut IpsInfo) -> Option<PktDataOption> {
    Some(PktDataOption::new())
}

/// cc:96-:99 `static void pkt_data_dtor(IpsOption* p) { delete p; }` — the
/// non-null dtor (the 19z js_data posture; 20a enable rode dtor=false). The
/// ground deletes the option; the landed face is the drop presence seat.
pub fn pkt_data_dtor(_opt: PktDataOption) {}

// ============================================================================
// cc:101-:124 `static const IpsApi pkt_data_api` — the record over the 19p
// seam (framework/ips_option.rs). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin 136
// (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:108 the only feature bit the
/// pkt_data record sets (0x1 per the 18c codec posture; the 19q-20a per-file
/// declaration precedent, ips_rem.rs / ips_gid.rs / ... / ips_enable.rs).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:101-:124 the pkt_data_api record — the TWELFTH IpsApiRecord instance.
/// It rides the 19z js_data DETECTION shape (opt_type DETECTION, ctor +
/// non-null dtor, real option object) and diverges in TWO seats: protos
/// PROTO_BIT__NONE (cc:116 `0,` — the FIRST ZERO proto mask on a DETECTION
/// record; 19z js_data rode PROTO_BIT__TCP) and the cc:116 `0, 0,` pair
/// (max_per_rule 0 AND protos 0). ctor=true rides the real option-object
/// ctor (pkt_data_ctor); dtor=true rides pkt_data_dtor.
pub static PKT_DATA_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:104 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:105 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:106 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:107 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:108 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:109 `API_OPTIONS,` = 0 (codec.rs :433)
    name: PKT_DATA_S_NAME,                          // cc:110 `s_name,`
    help: PKT_DATA_S_HELP,                          // cc:111 `s_help,`
    mod_ctor: true,                                 // cc:112 `mod_ctor,`
    mod_dtor: true,                                 // cc:113 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:115 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                                // cc:116 `0,` — no per-rule limit
    protos: PROTO_BIT__NONE,                        // cc:116 `0,` — NONE=0x000000 (FIRST zero mask on DETECTION)
    pinit: false,                                   // cc:117-:120 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:121 `pkt_data_ctor,` (real option-object ctor)
    dtor: true,                                     // cc:122 `pkt_data_dtor,`
    verify: false,                                  // cc:123 `nullptr`
};

/// cc:126-:134 the export table — the BUILDING_SO arm (cc:126-:127 `SO_PUBLIC
/// const BaseApi* snort_plugins[]`) and the #else arm (cc:128-:129 `const
/// BaseApi* ips_pkt_data[]`) BOTH fold to the same ground-shape face: the 19p
/// IpsApiTable deviation — the trailing nullptr terminator rides the slice
/// length (the 18c CodecTable posture, codec.rs :470; the PluginManager walk
/// is not in this row). The ground row is `&pkt_data_api.base` (the BaseApi
/// head); the Rust face carries the whole record (the seam flattened the
/// head, 19p). Declared in the codec-instance shape (cd_default.rs :96).
pub const IPS_PKT_DATA_API_TABLE: IpsApiTable = &[&PKT_DATA_API];