//! Port of snort3 src/ips_options/ips_ber_data.cc (211 L, md5
//! 89c49a09dc7cc4abfc36bddfd3f246b9) — the THIRTY-SECOND body of the
//! ips_options fleet campaign. ber_data is the FIRST landed option body to
//! ride a BER TLV decode: eval (cc:85-:105) builds the landed BerReader
//! (helpers/ber.rs) over the cursor, `read_uncapped(c.start(), e)` (cc:92),
//! checks the element type (cc:95), bounds-checks `e.header_length >
//! c.length()` (cc:98), then advances the cursor with `c.add_pos(e.header_length)`
//! (cc:101) and returns MATCH. THE ONLY ground body whose hash seat reads the
//! option's own `type` member (cc:64 `uint32_t a = type, b =
//! IpsOption::hash(), c = 0;` — repo-wide grep of ips_options/*.cc: EXACTLY
//! ONE hit). THE ONLY ground option body calling `c.add_pos(e.header_length)`
//! (cc:101 — the other add_pos(e.header_length) hits are service_inspectors
//! mms code, not option bodies; the sibling ber_skip body cc:110 advances
//! `e.total_length` instead). THE FIRST landed get_cursor_type override to
//! ride CAT_ADJUST (cc:51-:52 — all 8 ground CAT_ADJUST bodies are still
//! unlanded: ber_data/ber_skip/byte_extract/byte_jump/content/hash/pcre/regex).
//!
//! NOT a first: is_relative override (15 ground bodies); BerReader +
//! read_uncapped (the sibling ber_skip body cc:96 uses the same face);
//! CAT_ADJUST get_cursor_type (8 ground bodies, none landed before this row);
//! literal-true is_relative (3 ground bodies: ber_data cc:46-:47, ber_skip
//! cc:46-:47, replace cc:94-:95); PT_INT param with "0:255" default (cc:113;
//! the sibling ber_skip body cc:122 rides the same default). RANGE absent —
//! ber_data carries NO ~range param (the single ~type param cc:113-:114).
//!
//! NOTE: ips_ber_data.h does NOT exist (the .cc is SELF-CONTAINED). The
//! option class is `BerDataOption` (cc:37) and the module class is
//! `BerDataModule` (cc:122) — the ground names them literally; the landed
//! faces carry the SAME names. The cc:148 `assert(v.is("~type"))` rides the
//! landed debug_assert posture (ips_ack.cc:132 precedent). protos seat 0
//! (PROTO_BIT__NONE — cc:193 `0, 0,`), max_per_rule 0 (cc:193 `0,`), opt_type
//! DETECTION (cc:192). The add_pos face (cursor.h :141-:144) is landed with
//! this row (the Rust Cursor had no add_pos; ground `bool add_pos(unsigned
//! n) { current_pos += n; return !(current_pos > buf_size); }`). Twin 15/15
//! (r01-r15), clippy 0/0.

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, IpsApiRecord, IpsApiTable, IpsOption, PT_IPS_OPTION,
    RuleOptType, EvalStatus,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{mix, finalize};
use crate::helpers::ber::{BerElement, BerReader};
use crate::detection::rtn_checks::PROTO_BIT__NONE;

// ============================================================================
// cc:33 `#define s_name "ber_data"`
// ============================================================================

/// cc:33 `#define s_name "ber_data"`.
pub const BER_DATA_S_NAME: &str = "ber_data";

// ============================================================================
// cc:119-:120 `#define s_help \` + `"rule option to move to the data for a
// specified BER element"`
// ============================================================================

/// cc:119-:120 `#define s_help \` + `"rule option to move to the data for a
/// specified BER element"`.
pub const BER_DATA_S_HELP: &str = "rule option to move to the data for a specified BER element";

// ============================================================================
// cc:111-:117 `static const Parameter s_params[]` — TWO rows: the single
// `~type` INT param (cc:113-:114, default "0:255" — the u8 BER tag ceiling)
// and the PT_MAX sentinel (cc:116). ber_data carries NO ~range param. The
// landed Parameter face (framework/parameter.rs, 16c) carries name/ptype/deflt
// only — the help slot stays deferred (deviation row 26).
// ============================================================================

/// cc:113 the `~type` param default (the u8 BER element-type ceiling).
pub const BER_DATA_TYPE_RANGE: &str = "0:255";

pub static BER_DATA_S_PARAMS: [Parameter; 2] = [
    // cc:113-:114 `{ "~type", Parameter::PT_INT, "0:255", nullptr,
    //        "move to the data for the specified BER element type" }`
    Parameter {
        name: Some("~type"),
        ptype: PtType::PtInt,
        deflt: Some(BER_DATA_TYPE_RANGE), // cc:113 `"0:255"` (default) — help deferred
    },
    // cc:116 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:122-:138 `class BerDataModule : public Module` — the embedded-base face
// (the 19a posture). The ground `BerDataModule() : Module(s_name, s_help,
// s_params)` (cc:125) rides Module::new_params; the cc:137 `uint32_t type =
// 0;` member is the set() write seat / ctor read seat.
// ============================================================================

pub struct BerDataModule {
    base: Module,
    /// cc:137 `uint32_t type = 0;` — the begin()/set() write seat the
    /// ber_data_ctor reads (the BER element type the option copies).
    pub r#type: u32,
}

impl BerDataModule {
    /// cc:125 `BerDataModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:137 `type` defaults 0.
    pub fn new() -> BerDataModule {
        BerDataModule {
            base: Module::new_params(BER_DATA_S_NAME, BER_DATA_S_HELP, Some(&BER_DATA_S_PARAMS), false),
            r#type: 0, // cc:137 `uint32_t type = 0;`
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:137 the type read seat (the twin pins the ctor copy through this face).
    pub fn ber_type(&self) -> u32 {
        self.r#type
    }

    /// cc:140-:144 `bool BerDataModule::begin(const char*, int,
    /// SnortConfig*) { type = 0; return true; }` — the ground RESETS the
    /// type member on each rule begin. The ground ignores all three args;
    /// the landed face ignores them too.
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.r#type = 0; // cc:142 `type = 0;`
        true // cc:143 `return true;`
    }

    /// cc:146-:151 `bool BerDataModule::set(const char*, Value& v,
    /// SnortConfig*) { assert(v.is("~type")); type = v.get_uint32(); return
    /// true; }` — the SINGLE-PARAM dispatch face (the ~type INT write). The
    /// ground const char* arg is UNREAD; the SnortConfig* param UNNAMED
    /// (never-read posture). The cc:148 `assert(v.is("~type"))` rides the
    /// landed debug_assert posture (ips_ack.cc:132 precedent). The cc:149
    /// `v.get_uint32()` rides the landed Value::get_uint32 face (value.rs :238).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~type"), "ips_ber_data.cc:148 C assert(v.is(\"~type\"))");
        self.r#type = v.get_uint32(); // cc:149 `type = v.get_uint32();`
        true // cc:150 `return true;`
    }
}

/// clippy new_without_default: the cc:125 ctor has no arguments, so the
/// Default impl IS the ctor (ground `BerDataModule() : Module(...)`).
impl Default for BerDataModule {
    fn default() -> BerDataModule {
        BerDataModule::new()
    }
}

impl ModuleVirt for BerDataModule {
    /// cc:133-:134 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:130-:131 `ProfileStats* get_profile() const override { return
    /// &berDataPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:35 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:35 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE (the js_data :139 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:127-:128 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:137 `type`
    // member, and the landed ModuleVirt::set is a &self face that CANNOT
    // carry a mutable write (sfdaq_module.rs :204 law; the cd_mpls.rs :266
    // precedent). Both write seats ride the INHERENT faces above — the trait
    // defaults are never reached by the ber_data write path.
}

// ============================================================================
// cc:37-:56 `class BerDataOption : public IpsOption` — the option whose ctor
// takes the module's type (cc:40 `BerDataOption(uint32_t t) :
// IpsOption(s_name) { type = t; }`). The ground overrides hash (cc:62),
// operator== (cc:72), is_relative (cc:46 → literal true), get_cursor_type
// (cc:51 → CAT_ADJUST), and eval (cc:85). The landed IpsOption
// (ips_option.rs :56-:66) is a plain struct with INHERENT methods and NO
// trait virtuals, so the overrides ride as inherent faces on this struct.
// ============================================================================

pub struct BerDataOption {
    base: IpsOption, // cc:40 `IpsOption(s_name)` — name=ber_data, type=OTHER
    r#type: u32,     // cc:55 `uint32_t type;` — the ctor's `t` copy
}

impl BerDataOption {
    /// cc:40-:41 `BerDataOption(uint32_t t) : IpsOption(s_name) { type = t;
    /// }` — the ground ctor; the 1-arg IpsOption base uses the
    /// RULE_OPTION_TYPE_OTHER default (ips_option.h :158).
    pub fn new(t: u32) -> BerDataOption {
        let mut opt = BerDataOption {
            base: IpsOption::new(BER_DATA_S_NAME, crate::framework::ips_option::OptionType::Other),
            r#type: 0,
        };
        opt.r#type = t; // cc:41 `type = t;`
        opt
    }

    /// the base-option seat (the 19q-25 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:55 the type read seat (the twin pins the ctor's `t` copy through this face).
    pub fn ber_type(&self) -> u32 {
        self.r#type
    }

    /// cc:46-:47 `bool is_relative() override { return true; }` — the
    /// ground virtual override, literal TRUE (ONE of only 3 ground bodies
    /// returning literal true: ber_data, ber_skip, replace). The landed
    /// IpsOption base has NO is_relative face (fp_create.rs :1737-:1738
    /// walked face), so this rides as an inherent face on BerDataOption.
    pub fn is_relative(&self) -> bool {
        true // cc:47 `return true;`
    }

    /// cc:51-:52 `CursorActionType get_cursor_type() const override { return
    /// CAT_ADJUST; }` — the ground overrides the base CatNone face to
    /// CAT_ADJUST (the cursor-ADJUST action: the option MOVES the cursor past
    /// the BER header). THE FIRST landed CAT_ADJUST override (all 8 ground
    /// CAT_ADJUST bodies were unlanded before this row). The landed face
    /// rides the landed CursorActionType enum (ips_option.rs :27 CatAdjust).
    pub fn get_cursor_type(&self) -> crate::framework::ips_option::CursorActionType {
        crate::framework::ips_option::CursorActionType::CatAdjust // cc:52 `return CAT_ADJUST;`
    }

    /// cc:62-:70 `uint32_t BerDataOption::hash() const { uint32_t a = type,
    /// b = IpsOption::hash(), c = 0; mix(a,b,c); finalize(a,b,c); return c;
    /// }` — the ground combines the option's OWN type member with the
    /// IpsOption base hash via the ground mix/finalize faces. NOTE the cc:64
    /// `uint32_t a = type,` — the type member rides the a seat (NOT the base
    /// hash like the ack/dsize/id/tos bodies), and `c = 0` rides the c seat
    /// (NOT the relative flag like bufferlen cc:70). Repo-wide grep of
    /// ips_options/*.cc: EXACTLY ONE body reads its own type member into the
    /// hash a-seat.
    pub fn hash(&self) -> u32 {
        let mut a = self.r#type;       // cc:64 `a = type`
        let mut b = self.base.hash();  // cc:64 `b = IpsOption::hash()`
        let mut c = 0;                 // cc:64 `c = 0`
        mix(&mut a, &mut b, &mut c);       // cc:66 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c);  // cc:67 `finalize(a,b,c);`
        c // cc:69 `return c;`
    }

    /// cc:72-:83 `bool BerDataOption::operator==(const IpsOption& ips) const
    /// { if ( !IpsOption::operator==(ips) ) return false; const
    /// BerDataOption& rhs = static_cast<const BerDataOption&>(ips); if ( type
    /// != rhs.type ) return false; return true; }` — the ground requires the
    /// IpsOption base name equality AND the type member equality. NOTE the
    /// cc:79-:80 `if ( type != rhs.type ) return false; return true;` form —
    /// a SEPARATE if-statement equality check (NOT a parenthesised compound
    /// like id/tos cc:73 or bufferlen cc:83). The landed face rides
    /// IpsOption::option_eq (ips_option.rs :92) + the type u32 compare.
    pub fn option_eq(&self, other: &IpsOption, other_type: u32) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:74-:75 `if ( !IpsOption::operator==(ips) ) return false;`
        }
        self.r#type == other_type // cc:79-:82 `if ( type != rhs.type ) return false; return true;`
    }

    /// cc:85-:105 `IpsOption::EvalStatus BerDataOption::eval(Cursor& c,
    /// Packet*)` — the BER TLV decode face. The Packet* arg is UNNAMED
    /// (never-read). The cc:87 RuleProfile seat is a no-op cite. THE HEADLINE
    /// FACE: cc:89 `BerReader ber(c);` + cc:90 `BerElement e;` + cc:92
    /// `if ( !ber.read_uncapped(c.start(), e) ) return NO_MATCH;` — the
    /// landed BerReader (helpers/ber.rs) decodes the TLV header at the
    /// cursor's current position. cc:95 `if ( e.type != type ) return
    /// NO_MATCH;` — the element-type gate. cc:98 `if ( e.header_length >
    /// c.length() ) return NO_MATCH;` — the bounds check against the
    /// remaining cursor length. cc:101 `if ( !c.add_pos(e.header_length) )
    /// return NO_MATCH;` — the bounds-checked cursor advance past the BER
    /// header (the add_pos face landed with this row, cursor.h :141-:144).
    /// cc:104 `return MATCH;`.
    pub fn eval(&self, c: &mut Cursor, _p: &()) -> EvalStatus {
        // cc:87 `RuleProfile profile(berDataPerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:35 thread-local has no
        // owner), rides as a no-op cite.
        let mut ber = BerReader::new(c); // cc:89 `BerReader ber(c);`
        let mut e = BerElement::default(); // cc:90 `BerElement e;`

        if !ber.read_uncapped(c.start(), &mut e) {
            // cc:92 `if ( !ber.read_uncapped(c.start(), e) ) return NO_MATCH;`
            return EvalStatus::NoMatch;
        }

        if e.r#type != self.r#type {
            // cc:95 `if ( e.type != type ) return NO_MATCH;`
            return EvalStatus::NoMatch;
        }

        if e.header_length > c.length() as u64 {
            // cc:98 `if ( e.header_length > c.length() ) return NO_MATCH;`
            return EvalStatus::NoMatch;
        }

        if !c.add_pos(e.header_length as usize) {
            // cc:101 `if ( !c.add_pos(e.header_length) ) return NO_MATCH;`
            return EvalStatus::NoMatch;
        }

        EvalStatus::Match // cc:104 `return MATCH;`
    }
}

/// cc:157-:160 `static Module* mod_ctor() { return new BerDataModule; }` —
/// lands as a presence face per the 19p seam posture.
pub fn mod_ctor() -> BerDataModule {
    BerDataModule::new()
}

/// cc:162-:165 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: BerDataModule) {}

/// cc:167-:171 `static IpsOption* ber_data_ctor(Module* p, IpsInfo&)` — the
/// type-taking option ctor. The ground casts p to BerDataModule*, then
/// `return new BerDataOption(m->type);` (cc:170). The ground IGNORES the
/// IpsInfo& (unnamed). The landed face returns Some(BerDataOption) carrying
/// a COPY of the module's type member; the record slot rides ctor=true.
pub fn ber_data_ctor(p: &BerDataModule, _info: &mut IpsInfo) -> Option<BerDataOption> {
    Some(BerDataOption::new(p.r#type)) // cc:170 `return new BerDataOption(m->type);`
}

/// cc:173-:176 `static void ber_data_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn ber_data_dtor(_opt: BerDataOption) {}

// ============================================================================
// cc:178-:201 `static const IpsApi ber_data_api` — the record over the 19p seam.
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:185 the only feature bit the
/// ber_data record sets (0x1 per the 18c codec posture; the 19q-35 per-file
/// declaration precedent).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:178-:201 the ber_data_api record — the THIRTY-SECOND IpsApiRecord
/// instance. It mirrors the row-35 bufferlen record in the PROTO_BIT__NONE
/// protos seat (cc:193 `0, 0,`) and rides max_per_rule 0 (cc:193 `0,` — the
/// COMMON seat; bufferlen cc:192 was the -5 outlier). opt_type DETECTION
/// (cc:192), dtor TRUE (cc:199 `ber_data_dtor,`) match the 20a-35 DETECTION
/// records.
pub static BER_DATA_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:181 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:182 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:183 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:184 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:185 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:186 `API_OPTIONS,` = 0 (codec.rs :433)
    name: BER_DATA_S_NAME,                          // cc:187 `s_name,`
    help: BER_DATA_S_HELP,                          // cc:188 `s_help,`
    mod_ctor: true,                                 // cc:189 `mod_ctor,`
    mod_dtor: true,                                 // cc:190 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:192 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                                // cc:193 `0,` — the common seat
    protos: PROTO_BIT__NONE,                        // cc:193 `0,` = PROTO_BIT__NONE = 0
    pinit: false,                                   // cc:194-:197 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:198 `ber_data_ctor,`
    dtor: true,                                     // cc:199 `ber_data_dtor,`
    verify: false,                                  // cc:200 `nullptr`
};

/// cc:203-:211 the export table — the BUILDING_SO arm and the #else arm
/// BOTH fold to the same ground-shape face: the 19p IpsApiTable deviation.
pub const IPS_BER_DATA_API_TABLE: IpsApiTable = &[&BER_DATA_API];