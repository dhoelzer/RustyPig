//! Port of snort3 src/ips_options/ips_raw_data.cc (132 L, md5
//! e9abdcaf2786ddad614668dde9e866bd) — the NINETEENTH body of the ips_options
//! fleet campaign (row 23, campaign row 20, BODY 19/60). raw_data rides the
//! 20b pkt_data DETECTION-record shape (cc:112 `OPT_TYPE_DETECTION` = 1,
//! cc:113 `0, 0,` max_per_rule/protos pair, ctor + non-null dtor, real option
//! object, CAT_SET_RAW cursor cc:41-:42) and the 20a enable parameter-less
//! module shape (cc:65 `RawDataModule() : Module(s_name, s_help) { }`), and
//! diverges in these seats:
//!
//! * the SIMPLEST eval of the fleet (cc:47-:53): a single unconditional
//!   `c.set(s_name, p->data, p->dsize)` (cc:51) + `return MATCH` (cc:52) —
//!   no gate, no branch. 19z js_data and 21b file_data gate on NO_MATCH;
//!   20b pkt_data carries the two-leg reset; raw_data carries neither.
//! * the only eval whose c.set argument is the packet's OWN payload pointer
//!   directly (cc:51 `p->data`, packet.h :165) with its own length (cc:51
//!   `p->dsize`, packet.h :166 uint16_t) — NOT a reset-derived buffer (20b),
//!   NOT a gadget inspection buffer (19z), NOT reassembled file data (21b).
//! * the only CAT_SET_RAW body that does NOT override get_pdu_section (it
//!   rides the IpsOption base default; 20b pkt_data overrides it to PS_BODY).
//!
//! GROUND ARTIFACT: the cc:18 author comment reads "ips_priority.cc author
//! Russ Combs" — a copy-paste carry-over; the file is ips_raw_data.cc.
//! Recorded, NOT corrected (the ground is the authority).
//!
//! The cc:34 `static THREAD_LOCAL ProfileStats rawDataPerfStats;` has NO
//! landed owner (the profiler layer is data-free, 18a posture), so the cc:49
//! `RuleProfile profile(rawDataPerfStats);` seat rides as a no-op cite and
//! the cc:67-:68 `get_profile()` override (ground returns a NON-NULL pointer)
//! rides the landed bool seat (module.rs :218 TRUE==non-null) as TRUE — the
//! 19z/20b posture verbatim.
//!
//! The Packet OWNER never lands before row 20 (tracer.rs :133
//! "cite-never-carry, NEVER forked"), so the cc:44 `eval(Cursor&, Packet*)`
//! runtime leg rides the row-scoped RawDataEvalReadFace declared in THIS file.
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride tests/ips_raw_data_parity_test.rs.

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__NONE;
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    CursorActionType, EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API,
    IPSAPI_VERSION, OptionType, PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};

/// cc:32 `#define s_name "raw_data"` — the module/option name identity.
pub const RAW_DATA_S_NAME: &str = "raw_data";

/// cc:59-:60 `#define s_help \` + `"rule option to set the detection cursor to the
/// raw packet data"` — the module help identity (the multi-line #define
/// posture; the macro-name line and the string line are separate).
pub const RAW_DATA_S_HELP: &str = "rule option to set the detection cursor to the raw packet data";

/// Row-scoped eval read face (the 19z JsDataEvalReadFace / 20b
/// PktDataEvalReadFace / 21b FileDataEvalReadFace precedent). The ground
/// cc:44 `eval(Cursor&, Packet*)` reads the Packet OWNER, which NEVER lands
/// before row 20 (tracer.rs :133 "cite-never-carry, NEVER forked"), so the
/// two cc:51 read legs ride this face:
///
/// * `data` — cc:51 `p->data` (packet.h :165 `const uint8_t* data`), the
///   packet payload pointer. The cc:51 `p->dsize` length leg (packet.h :166
///   `uint16_t dsize`, "packet payload size") rides as `data.len()`: the
///   port's Vec length IS the payload size, so no separate seat is needed.
pub struct RawDataEvalReadFace {
    pub data: Vec<u8>, // cc:51 `p->data` (packet.h :165); p->dsize rides as data.len()
}

/// cc:62-:72 `class RawDataModule : public Module` — the parameter-less module
/// (the 20a enable / 19z js_data / 20b pkt_data shape; cc:65
/// `RawDataModule() : Module(s_name, s_help) { }` has no params table). The
/// parameter-less ctor rides Module::new (module.rs :309). The cc:34
/// `static THREAD_LOCAL ProfileStats rawDataPerfStats;` has NO landed owner
/// (18a data-free profiler posture).
pub struct RawDataModule {
    base: Module,
}

impl RawDataModule {
    /// cc:65 `RawDataModule() : Module(s_name, s_help) { }` — the ground ctor.
    pub fn new() -> RawDataModule {
        RawDataModule {
            base: Module::new(RAW_DATA_S_NAME, RAW_DATA_S_HELP),
        }
    }

    /// the base-module seat (the 19q-20a base() posture).
    pub fn base(&self) -> &Module {
        &self.base
    }
}

/// clippy new_without_default: the cc:65 ctor has no arguments, so the
/// Default impl IS the ctor (ground `RawDataModule() : Module(...)`).
impl Default for RawDataModule {
    fn default() -> RawDataModule {
        RawDataModule::new()
    }
}

impl ModuleVirt for RawDataModule {
    /// cc:70-:71 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const (codec_module.rs C_USAGE_DETECT=3), NEVER
    /// re-authored (the module.h:216 cite lives THERE, one-home law).
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:67-:68 `ProfileStats* get_profile() const override { return
    /// &rawDataPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:34 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:34 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE — the 19z/20b posture.
    fn get_profile(&self) -> bool {
        true
    }
}

/// cc:36-:45 `class RawDataOption : public IpsOption` — rides the 19z js_data
/// / 20b pkt_data real-option-object shape (ctor returns a REAL object,
/// cc:88-:91). The ground overrides TWO IpsOption virtuals (get_cursor_type
/// cc:41-:42, eval cc:44); the landed IpsOption (ips_option.rs :56-:66) is a
/// plain struct with INHERENT methods and NO trait virtuals, so the overrides
/// ride as inherent faces on this struct. NOTE: raw_data does NOT override
/// get_pdu_section (the only CAT_SET_RAW body that rides the base default;
/// 20b pkt_data overrides it to PS_BODY). The cc:39
/// `RawDataOption() : IpsOption(s_name)` base init (name=s_name,
/// type=RULE_OPTION_TYPE_OTHER default, ips_option.h :158) rides the embedded
/// IpsOption identity.
pub struct RawDataOption {
    base: IpsOption, // cc:39 `IpsOption(s_name)` — name=raw_data, type=OTHER
}

impl RawDataOption {
    /// cc:39 `RawDataOption() : IpsOption(s_name) { }` — the ground ctor; the
    /// 1-arg IpsOption base uses the RULE_OPTION_TYPE_OTHER default
    /// (ips_option.h :158).
    pub fn new() -> RawDataOption {
        RawDataOption {
            base: IpsOption::new(RAW_DATA_S_NAME, OptionType::Other),
        }
    }

    /// the base-option seat (the 19q-20a base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:41-:42 `CursorActionType get_cursor_type() const override { return
    /// CAT_SET_RAW; }` — the 20b pkt_data posture (NOT a first: 20b was the
    /// FIRST CAT_SET_RAW override; 19z js_data / 21b file_data rode
    /// CAT_SET_FAST_PATTERN).
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatSetRaw
    }

    /// cc:47-:53 `EvalStatus eval(Cursor& c, Packet* p) override` — the
    /// SIMPLEST eval of the fleet: a single unconditional c.set + return
    /// MATCH, no gate, no branch (19z js_data / 21b file_data gate on
    /// NO_MATCH; 20b pkt_data carries the two-leg reset). The Packet OWNER
    /// is NOT landed (row 20 law), so the cc:51 read legs ride the
    /// row-scoped RawDataEvalReadFace.
    pub fn eval(&self, c: &mut Cursor, p: &RawDataEvalReadFace) -> EvalStatus {
        // cc:49 `RuleProfile profile(rawDataPerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:34 thread-local has no
        // owner), rides as a no-op cite.
        // cc:51 `c.set(s_name, p->data, p->dsize);` — the 3-arg set overload
        // (cursor.h :86 `void set(const char* s, const uint8_t* b, unsigned
        // n, bool ext = false)`), ext defaults FALSE. The landed 3-arg
        // set(s, b, ext) face (cursor.rs :48) rides ext=false; p->dsize
        // rides as p.data.len() (the Vec length IS the payload size).
        c.set(RAW_DATA_S_NAME, &p.data, false);
        EvalStatus::Match // cc:52 `return MATCH;`
    }
}

/// clippy new_without_default: the cc:39 ctor has no arguments, so the
/// Default impl IS the ctor (ground `RawDataOption() : IpsOption(s_name)`).
impl Default for RawDataOption {
    fn default() -> RawDataOption {
        RawDataOption::new()
    }
}

/// cc:78-:81 `static Module* mod_ctor() { return new RawDataModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls through
/// a fn pointer in the Rust tree; the ctor face is the record's mod_ctor=true
/// slot).
pub fn mod_ctor() -> RawDataModule {
    RawDataModule::new()
}

/// cc:83-:86 `static void mod_dtor(Module* m) { delete m; }` — the delete
/// face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: RawDataModule) {}

/// cc:88-:91 `static IpsOption* raw_data_ctor(Module*, IpsInfo&) { return new
/// RawDataOption; }` — the ground IGNORES both args (unnamed) and news a
/// RawDataOption; the landed face returns Some(RawDataOption::new()); the
/// record slot rides ctor=true (the 19z/20b real-option-object posture).
pub fn raw_data_ctor(_m: &RawDataModule, _info: &mut IpsInfo) -> Option<RawDataOption> {
    Some(RawDataOption::new())
}

/// cc:93-:96 `static void raw_data_dtor(IpsOption* p) { delete p; }` — the
/// non-null dtor (the 19z/20b posture; 20a enable rode dtor=false). The
/// ground deletes the option; the landed face is the drop presence seat.
pub fn raw_data_dtor(_opt: RawDataOption) {}

// ============================================================================
// cc:98-:121 `static const IpsApi raw_data_api` — the record over the 19p
// seam (framework/ips_option.rs). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin 136
// (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:105 the only feature bit the
/// raw_data record sets (0x1 per the 18c codec posture; the 19q-20b per-file
/// declaration precedent, ips_rem.rs / ips_gid.rs / ... / ips_pkt_data.rs).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:98-:121 the raw_data_api record — the RIDES the 20b pkt_data DETECTION
/// shape (opt_type DETECTION cc:112, ctor + non-null dtor cc:118-:119, real
/// option object, the cc:113 `0, 0,` max_per_rule/protos pair) and diverges
/// in NO record seat (the divergence lives in the OPTION faces above, not the
/// record). ctor=true rides the real option-object ctor (raw_data_ctor);
/// dtor=true rides raw_data_dtor.
pub static RAW_DATA_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:101 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:102 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:103 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:104 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:105 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:106 `API_OPTIONS,` = 0 (codec.rs :433)
    name: RAW_DATA_S_NAME,                          // cc:107 `s_name,`
    help: RAW_DATA_S_HELP,                          // cc:108 `s_help,`
    mod_ctor: true,                                 // cc:109 `mod_ctor,`
    mod_dtor: true,                                 // cc:110 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:112 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                                // cc:113 `0,` — no per-rule limit
    protos: PROTO_BIT__NONE,                        // cc:113 `0,` — NONE=0x000000 (the 20b zero-mask posture)
    pinit: false,                                   // cc:114-:117 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:118 `raw_data_ctor,` (real option-object ctor)
    dtor: true,                                     // cc:119 `raw_data_dtor,`
    verify: false,                                  // cc:120 `nullptr`
};

/// cc:123-:131 the export table — the BUILDING_SO arm (cc:123-:124 `SO_PUBLIC
/// const BaseApi* snort_plugins[]`) and the #else arm (cc:126 `const
/// BaseApi* ips_raw_data[]`) BOTH fold to the same ground-shape face: the 19p
/// IpsApiTable deviation — the trailing nullptr terminator (cc:130) rides the
/// slice length (the 18c CodecTable posture, codec.rs :470; the PluginManager
/// walk is not in this row). The ground row is `&raw_data_api.base` (the
/// BaseApi head); the Rust face carries the whole record (the seam flattened
/// the head, 19p). Declared in the codec-instance shape (cd_default.rs :96).
pub const IPS_RAW_DATA_API_TABLE: IpsApiTable = &[&RAW_DATA_API];