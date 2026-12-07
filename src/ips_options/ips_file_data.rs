//! Port of snort3 src/ips_options/ips_file_data.cc (151 L, md5
//! 86598e5c4df50f2be87636e46091b6af) — the SEVENTEENTH body of the
//! ips_options fleet campaign (rows 19q-21a landed the first sixteen).
//! file_data rides the 20b pkt_data DETECTION shape (cc:131
//! `OPT_TYPE_DETECTION` = 1, ctor + non-null dtor, real option object,
//! parameter-less module) and diverges in THREE seats:
//!
//! * the FIRST body whose eval reads FILE DATA (cc:62 `DetectionEngine::
//!   get_file_data(p->context, sid, drop_sse, no_sse)` — the IpsContext
//!   file_data / file_data_id / file_data_drop_sse / file_data_no_sse /
//!   file_pos seats; ground detection_engine.cc :334-:342 — the packet
//!   data is NOT the source, the reassembled file data is);
//! * the FIRST body to use the 5-ARG `c.set(s_name, sid, dp.data, dp.len,
//!   !no_sse)` overload (cc:67 — cursor.h :101 `set(const char* s,
//!   uint64_t id, const uint8_t* b, unsigned n, bool ext)`: the cursor
//!   buffer id carries the context file-data id and ext rides `!no_sse`);
//! * the FIRST `set_pos_file` (cc:68 — cursor.h :155 `file_pos = n`) and
//!   `set_accumulation` (cc:69 — cursor.h :161) seat pair of the fleet —
//!   the re-eval legs that place the cursor inside the FILE data and mark
//!   the accumulation state.
//!
//! The cursor type returns to CAT_SET_FAST_PATTERN (cc:43 — the 19z js_data
//! posture; 20b overrode to CAT_SET_RAW, the 19q-20a bodies rode CatNone).
//! The cc:57 `RuleProfile profile(fileDataPerfStats);` seat rides as a
//! no-op cite (no RuleProfile Rust type; the cc:35 thread-local has no
//! landed owner, 18a data-free profiler posture), and the cc:86-:87
//! `get_profile()` override (ground returns a NON-NULL pointer) rides the
//! landed bool seat (module.rs :218 TRUE==non-null) as TRUE — the 19z/20b
//! posture verbatim.
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:21-:23) and #ifdef
//! BUILDING_SO (cc:142-:146) — both carry as DEVIATIONS (the Rust tree has
//! no config.h and no SO build face; the export table rides the #else arm
//! shape, cc:144-:150), the same posture as rows 19q-21a.
//!
//! DEVIATIONS (row 21b):
//! * the cc:55-:71 eval packet-runtime faces (`DetectionEngine::
//!   get_file_data` over `p->context`) are NOT landed as a runtime chain —
//!   the eval rides FileDataEvalReadFace (row-scoped read face, the 19z
//!   JsDataEvalReadFace / 20b PktDataEvalReadFace / tracer.rs :133-:134
//!   cite-never-carry precedent): the face carries the five context
//!   seats (sid, has_data, len, drop_sse, no_sse, file_pos);
//! * the cc:67 5-arg `c.set(s_name, sid, dp.data, dp.len, !no_sse)` rides
//!   the landed 3-arg Cursor::set (cursor.rs :48) over the read face's
//!   bytes with ext = !no_sse — the repo Cursor has NO buffer-id seat on
//!   its set face (the cc:67 `sid` id leg rides the read face's sid field
//!   as a cite; the landed set does not store it);
//! * the cc:68 `c.set_pos_file(p->context->file_pos)` and cc:69
//!   `c.set_accumulation(drop_sse)` seats have NO landed Cursor face (the
//!   repo Cursor carries a file_pos FIELD at cursor.rs :24 but no setter,
//!   and no accumulation seat), so both legs ride as no-op cites on the
//!   read face;
//! * the cc:57 RuleProfile seat rides as a no-op cite (no RuleProfile Rust
//!   type; the cc:35 thread-local has no owner), so get_profile() rides
//!   the bool seat as TRUE (19z/20b posture);
//! * the cc:48 `get_pdu_section(bool)` ground body IGNORES its arg; the
//!   landed face takes `_to_server` and returns section_to_flag(PS_BODY)
//!   (the PS_BODY=3 arm, pdu_section.rs :12) — the 19z/20b posture
//!   verbatim;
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

/// cc:33 `#define s_name "file_data"` — the module/option name identity.
pub const FILE_DATA_S_NAME: &str = "file_data";

/// cc:78-:79 the multi-line `#define s_help \` + `"rule option to set
/// detection cursor to file data"` — the identity string (the ground
/// macro spans two lines; the twin pins the macro line and the string
/// line SEPARATELY, the 21a multi-line-#define law).
pub const FILE_DATA_S_HELP: &str = "rule option to set detection cursor to file data";

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:124 the only feature bit the
/// file_data record sets (0x1 per the 18c codec posture; the 19q-21a
/// per-file declaration precedent).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

// ============================================================================
// cc:55-:71 `IpsOption::EvalStatus FileDataOption::eval(Cursor& c,
// Packet* p)` — the THIRD packet-runtime eval of the fleet (after 19z
// js_data cc:58-:75 and 20b pkt_data cc:50-:56) and the FIRST to read
// FILE data. The Packet owner is NOT landed (row 20 law), so the eval
// rides the row-scoped FileDataEvalReadFace (the 19z/20b precedent).
// ============================================================================

/// the row-scoped read face (19z JsDataEvalReadFace / 20b
/// PktDataEvalReadFace / tracer.rs :133-:134 precedent): carries the
/// five IpsContext seats the cc:59-:62 eval reads — the cc:59 `sid`
/// (file_data_id), the cc:62 `dp.data` presence/bytes, the cc:62 `dp.len`,
/// the cc:60 `drop_sse` (file_data_drop_sse), the cc:61 `no_sse`
/// (file_data_no_sse) and the cc:68 `p->context->file_pos`.
#[derive(Debug, Default)]
pub struct FileDataEvalReadFace {
    /// cc:59 `uint64_t sid;` — the cc:337 `id = c->file_data_id;` leg
    /// (the read face's cite seat; the landed 3-arg Cursor::set has no
    /// buffer-id parameter, so the id rides here as a cite).
    pub sid: u64,
    /// cc:62 `dp.data` — the IpsContext file_data bytes (None = the
    /// ground cc:158 `DataPointer(nullptr, 0)` face).
    pub data: Option<Vec<u8>>,
    /// cc:62 `dp.len` — the file-data length (the cc:64 `!dp.len` gate).
    pub len: u32,
    /// cc:60 `drop_sse` — the file_data_drop_sse seat (cc:338
    /// `drop_sse = c->file_data_drop_sse;`); rides the cc:69
    /// `set_accumulation(drop_sse)` cite.
    pub drop_sse: bool,
    /// cc:61 `no_sse` — the file_data_no_sse seat (cc:339
    /// `no_sse = c->file_data_no_sse;`); rides the cc:67 `!no_sse` ext
    /// leg.
    pub no_sse: bool,
    /// cc:68 `p->context->file_pos` (ips_context.h :163 `unsigned
    /// file_pos = 0;`) — rides the cc:68 `set_pos_file` cite.
    pub file_pos: u32,
}

// ============================================================================
// cc:37-:49 `class FileDataOption : public IpsOption` — rides the 19z/20b
// real-option-object shape (ctor returns a REAL object, cc:107-:110). The
// ground overrides three IpsOption virtuals (get_cursor_type cc:42-:43,
// get_pdu_section cc:47-:48, eval cc:45); the landed IpsOption
// (ips_option.rs :56-:66) is a plain struct with INHERENT methods and NO
// trait virtuals, so the overrides ride as inherent faces on this struct.
// The cc:40 `FileDataOption() : IpsOption(s_name)` base init (name=s_name,
// type=RULE_OPTION_TYPE_OTHER default) rides the embedded IpsOption
// identity.
// ============================================================================

pub struct FileDataOption {
    base: IpsOption, // cc:40 `IpsOption(s_name)` — name=file_data, type=OTHER
}

impl FileDataOption {
    /// cc:40 `FileDataOption() : IpsOption(s_name) { }` — the ground ctor;
    /// the 1-arg IpsOption base uses the RULE_OPTION_TYPE_OTHER default
    /// (ips_option.h :158).
    pub fn new() -> FileDataOption {
        FileDataOption {
            base: IpsOption::new(FILE_DATA_S_NAME, OptionType::Other),
        }
    }

    /// the base-option seat (the 19q-21a base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:42-:43 `CursorActionType get_cursor_type() const override {
    /// return CAT_SET_FAST_PATTERN; }` — the cursor type RETURNS to
    /// CAT_SET_FAST_PATTERN (the 19z js_data posture; 20b overrode to
    /// CAT_SET_RAW, the 19q-20a bodies rode CatNone).
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatSetFastPattern
    }

    /// cc:47-:48 `section_flags get_pdu_section(bool) const override {
    /// return section_to_flag(PS_BODY); }` — the ground body IGNORES its
    /// bool arg; the landed face takes `_to_server` and rides the
    /// PS_BODY=3 arm (the 19z/20b posture verbatim).
    pub fn get_pdu_section(&self, _to_server: bool) -> SectionFlags {
        section_to_flag(PduSection::PsBody)
    }

    /// cc:55-:71 `EvalStatus eval(Cursor& c, Packet* p) override` — the
    /// THIRD packet-runtime eval of the fleet and the FIRST to read FILE
    /// data. The cc:57 RuleProfile seat rides as a no-op cite (no
    /// RuleProfile Rust type). The cc:62 get_file_data leg rides the read
    /// face's seats; the cc:64 `!dp.data || !dp.len` gate is the FIRST
    /// data-presence gate of the fleet (19z/20b gates rode
    /// flow/gadget/alt-buffer legs). The cc:67 5-arg c.set rides the
    /// landed 3-arg set face with ext = !no_sse; the cc:68-:69
    /// set_pos_file / set_accumulation legs have no landed Cursor face and
    /// ride as no-op cites on the read face.
    pub fn eval(&self, c: &mut Cursor, p: &FileDataEvalReadFace) -> EvalStatus {
        // cc:57 `RuleProfile profile(fileDataPerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:35 thread-local has no
        // owner), rides as a no-op cite.
        // cc:62 `DataPointer dp = DetectionEngine::get_file_data(p->
        // context, sid, drop_sse, no_sse);` — the file-data read face
        // (ground detection_engine.cc :337-:342: id = file_data_id,
        // drop_sse = file_data_drop_sse, no_sse = file_data_no_sse,
        // return file_data).
        let data: &[u8] = p.data.as_deref().unwrap_or(&[]);
        // cc:64-:65 `if ( !dp.data || !dp.len ) return NO_MATCH;` — the
        // FIRST data-presence gate of the fleet: both the bytes presence
        // AND the length must be non-zero.
        if data.is_empty() || p.len == 0 {
            return EvalStatus::NoMatch; // cc:65 `return NO_MATCH;`
        }
        // cc:67 `c.set(s_name, sid, dp.data, dp.len, !no_sse);` — the
        // FIRST 5-ARG set overload of the fleet (cursor.h :101). The
        // landed Cursor has ONLY the 3-arg set(s, b, ext) face
        // (cursor.rs :48), so the cc:67 `sid` buffer-id leg rides the
        // read face's sid field as a cite (the landed set does not store
        // an id) and ext rides !no_sse.
        c.set(FILE_DATA_S_NAME, data, !p.no_sse);
        // cc:68 `c.set_pos_file(p->context->file_pos);` + cc:69
        // `c.set_accumulation(drop_sse);` — the FIRST file_pos/
        // accumulation seat pair of the fleet; NO landed Cursor face
        // (cursor.rs :24 carries the file_pos FIELD but no setter; no
        // accumulation seat), so both legs ride as no-op cites on the
        // read face.
        let _ = (p.file_pos, p.drop_sse);
        EvalStatus::Match // cc:71 `return MATCH;`
    }
}

/// clippy new_without_default: the cc:40 ctor has no arguments, so the
/// Default impl IS the ctor (ground `FileDataOption() : IpsOption(...)`).
impl Default for FileDataOption {
    fn default() -> FileDataOption {
        FileDataOption::new()
    }
}

// ============================================================================
// cc:81-:91 `class FileDataModule : public Module` — the parameter-less
// module (the 20a enable / 20b pkt_data shape; cc:84 `FileDataModule() :
// Module(s_name, s_help) { }` has no params table). The parameter-less
// ctor rides Module::new (module.rs :309). The cc:35 `static THREAD_LOCAL
// ProfileStats fileDataPerfStats;` has NO landed owner (18a data-free
// profiler posture).
// ============================================================================

pub struct FileDataModule {
    base: Module,
}

impl FileDataModule {
    /// cc:84 `FileDataModule() : Module(s_name, s_help) { }` — the ground
    /// ctor.
    pub fn new() -> FileDataModule {
        FileDataModule {
            base: Module::new(FILE_DATA_S_NAME, FILE_DATA_S_HELP),
        }
    }

    /// the base-module seat (the 19q-21a base() posture).
    pub fn base(&self) -> &Module {
        &self.base
    }
}

/// clippy new_without_default: the cc:84 ctor has no arguments, so the
/// Default impl IS the ctor (ground `FileDataModule() : Module(...)`).
impl Default for FileDataModule {
    fn default() -> FileDataModule {
        FileDataModule::new()
    }
}

impl ModuleVirt for FileDataModule {
    /// cc:89-:90 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:86-:87 `ProfileStats* get_profile() const override { return
    /// &fileDataPerfStats; }` — the ground returns a NON-NULL pointer to
    /// the cc:35 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:35 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE — the 19z/20b posture.
    fn get_profile(&self) -> bool {
        true
    }
}

// ============================================================================
// cc:97-:113 the api-method faces.
// ============================================================================

/// cc:97-:100 `static Module* mod_ctor() { return new FileDataModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> FileDataModule {
    FileDataModule::new()
}

/// cc:102-:105 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: FileDataModule) {}

/// cc:107-:110 `static IpsOption* file_data_ctor(Module*, IpsInfo&) {
/// return new FileDataOption; }` — the ground IGNORES both args (unnamed)
/// and news a FileDataOption; the landed face returns Some(
/// FileDataOption::new()); the record slot rides ctor=true (the 19z/20b
/// real-option-object posture).
pub fn file_data_ctor(_m: &FileDataModule, _info: &mut IpsInfo) -> Option<FileDataOption> {
    Some(FileDataOption::new())
}

/// cc:112-:115 `static void file_data_dtor(IpsOption* p) { delete p; }` —
/// the non-null dtor (the 19z/20b posture). The ground deletes the
/// option; the landed face is the drop presence seat.
pub fn file_data_dtor(_opt: FileDataOption) {}

// ============================================================================
// cc:117-:140 `static const IpsApi file_data_api =` — the record over the
// 19p seam (framework/ips_option.rs). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin 136
// (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (base_api.h :78, 29<<16|4), version 0, features PLUGIN_SO_RELOAD=0x1
// (base_api.h :80), options API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// cc:117-:140 the file_data_api record — the SEVENTEENTH IpsApiRecord
/// instance of the fleet (the 16 landed records + this one). It rides the
/// 20b pkt_data DETECTION shape (opt_type DETECTION, ctor + non-null
/// dtor, real option object) with the cc:132 `0, 0,` pair (max_per_rule 0
/// AND protos 0=PROTO_BIT__NONE — the 20b zero-pair posture) and the cc:43
/// CAT_SET_FAST_PATTERN cursor type. ctor=true rides the real
/// option-object ctor (file_data_ctor); dtor=true rides file_data_dtor.
pub static FILE_DATA_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                         // cc:120 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                  // cc:121 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                  // cc:122 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                   // cc:123 `0,`
    features: PLUGIN_SO_RELOAD,                   // cc:124 `PLUGIN_SO_RELOAD,`
    options: 0,                                   // cc:125 `API_OPTIONS,` = 0 (codec.rs :433)
    name: FILE_DATA_S_NAME,                       // cc:126 `s_name,`
    help: FILE_DATA_S_HELP,                       // cc:127 `s_help,`
    mod_ctor: true,                               // cc:128 `mod_ctor,`
    mod_dtor: true,                               // cc:129 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:131 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                              // cc:132 first `0,` — no per-rule limit
    protos: PROTO_BIT__NONE,                      // cc:132 second `0,` — NONE=0x000000 (20b posture)
    pinit: false,                                 // cc:133-:136 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                   // cc:137 `file_data_ctor,` (real option-object ctor)
    dtor: true,                                   // cc:138 `file_data_dtor,`
    verify: false,                                // cc:139 `nullptr`
};

/// cc:142-:151 the export table — the BUILDING_SO arm (cc:142-:143
/// `SO_PUBLIC const BaseApi* snort_plugins[]`) and the #else arm (cc:144-
/// :145 `const BaseApi* ips_file_data[]`) BOTH fold to the same
/// ground-shape face: the 19p IpsApiTable deviation — the trailing nullptr
/// terminator rides the slice length (the 18c CodecTable posture,
/// codec.rs :470; the PluginManager walk is not in this row). The ground
/// row is `&file_data_api.base` (the BaseApi head); the Rust face carries
/// the whole record (the seam flattened the head, 19p). Declared in the
/// codec-instance shape (cd_default.rs :96).
pub const IPS_FILE_DATA_API_TABLE: IpsApiTable = &[&FILE_DATA_API];