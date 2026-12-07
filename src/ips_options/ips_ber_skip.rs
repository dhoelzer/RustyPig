//! Port of snort3 src/ips_options/ips_ber_skip.cc (228 L, md5
//! de4bf63a41f35983a82ae6f40ad436fd) — the THIRTY-FIFTH body of the
//! ips_options fleet campaign. ber_skip is the SIBLING of the row-36
//! ber_data body: it reads the SAME BER TLV header via BerReader::
//! read_uncapped (cc:93-:96) and rides the SAME CAT_ADJUST override
//! (cc:51-:52), but it skips WHOLE elements — `add_pos(e.total_length)`
//! (cc:110, the FULL header+payload advance, NOT ber_data's cc:101
//! `e.header_length`) — and it gains an `optional` flag (cc:56, ctor cc:40
//! `BerSkipOption(uint32_t t, bool o)`) that makes a MISSING type a MATCH
//! (cc:99-:105: `e.type != type` -> if optional MATCH else NO_MATCH).
//! THE FIRST landed option body to carry a PT_IMPLIED param (the 14 ground
//! bodies hold it — base64/bufferlen/byte_extract/byte_jump/byte_math/
//! byte_test/content/cvs/flow/hash/isdataat/regex/ber_skip/so — and NONE
//! landed before this row); ber_skip is ALSO the ONLY landed option body
//! whose `optional` member reads the param (grep: only ber_skip + regex
//! bodies hold `optional`, regex unlanded). THE ONLY option body calling
//! `add_pos(e.total_length)` (the row-36 seat was `add_pos(e.header_length)`
//! — ber_data cc:101; ber_skip cc:110 is the full-length twin).
//! Option class BerSkipOption (cc:37), module class BerSkipModule (cc:133).
//! No ground header artifact (ips_ber_skip.h does NOT exist).
use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, IpsApiRecord, IpsApiTable, IpsOption, PT_IPS_OPTION,
    RuleOptType, CursorActionType, EvalStatus,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{mix, finalize};
use crate::helpers::ber::{BerReader, BerElement};

// ============================================================================
// cc:33 `#define s_name "ber_skip"`
// ============================================================================

/// cc:33 `#define s_name "ber_skip"`.
pub const BER_SKIP_S_NAME: &str = "ber_skip";

// ============================================================================
// cc:131 `#define s_help "rule option to skip BER element"`
// ============================================================================

/// cc:131 `#define s_help "rule option to skip BER element"`.
pub const BER_SKIP_S_HELP: &str = "rule option to skip BER element";

// ============================================================================
// cc:120-:129 `static const Parameter s_params[]` — the ~type INT row
// (cc:122-:123, default "0:255"), the optional PT_IMPLIED row (cc:125-:126),
// + the PT_MAX sentinel (cc:128). THE FIRST landed PT_IMPLIED param in the
// fleet (the 14 ground bodies hold it; none landed before this row).
// ============================================================================

pub static BER_SKIP_S_PARAMS: [Parameter; 3] = [
    // cc:122-:123 `{ "~type", Parameter::PT_INT, "0:255", nullptr,
    //        "BER element type to skip" }`
    Parameter {
        name: Some("~type"),
        ptype: PtType::PtInt,
        deflt: Some("0:255"),
    },
    // cc:125-:126 `{ "optional", Parameter::PT_IMPLIED, nullptr, nullptr,
    //        "match even if the specified BER type is not found" }`
    Parameter {
        name: Some("optional"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    // cc:128 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:133-:150 `class BerSkipModule : public Module` — the embedded-base face
// (the 19a posture). The ground `BerSkipModule() : Module(s_name, s_help,
// s_params)` (cc:136); the cc:148-:149 members are the set() write seats.
// ============================================================================

pub struct BerSkipModule {
    base: Module,
    /// cc:148 `uint32_t type = 0;` — the set() write seat the ctor reads.
    pub r#type: u32,
    /// cc:149 `bool optional = false;` — the set() write seat the ctor reads.
    pub optional: bool,
}

impl BerSkipModule {
    /// cc:136 `BerSkipModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; the cc:148-:149 members ride their
    /// declared defaults (type=0, optional=false).
    pub fn new() -> BerSkipModule {
        BerSkipModule {
            base: Module::new_params(BER_SKIP_S_NAME, BER_SKIP_S_HELP, Some(&BER_SKIP_S_PARAMS), false),
            r#type: 0,        // cc:148 `uint32_t type = 0;`
            optional: false,  // cc:149 `bool optional = false;`
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:152-:157 `bool BerSkipModule::begin(const char*, int, SnortConfig*)
    /// { type = 0; optional = false; return true; }` — the ground RESETS both
    /// members on each rule begin. The ground ignores all three args; the
    /// landed face ignores them too.
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.r#type = 0;          // cc:154 `type = 0;`
        self.optional = false;    // cc:155 `optional = false;`
        true                      // cc:156 `return true;`
    }

    /// cc:159-:168 `bool BerSkipModule::set(const char*, Value& v,
    /// SnortConfig*) { if ( v.is("~type") ) type = v.get_uint32(); else if (
    /// v.is("optional") ) optional = true; return true; }` — the TWO-param
    /// write: ~type rides the landed get_uint32 face (the ber_data cc:150
    /// precedent), optional rides the PT_IMPLIED flag face. The ground const
    /// char* arg is UNREAD; the SnortConfig* param UNNAMED. The ground ALWAYS
    /// returns true (cc:167) — no assert (UNLIKE ber_data cc:149).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        if v.is("~type") {
            self.r#type = v.get_uint32(); // cc:162 `type = v.get_uint32();`
        } else if v.is("optional") {
            self.optional = true; // cc:165 `optional = true;`
        }
        true // cc:167 `return true;`
    }
}

/// clippy new_without_default: the cc:136 ctor has no arguments, so the
/// Default impl IS the ctor (ground `BerSkipModule() : Module(...)`).
impl Default for BerSkipModule {
    fn default() -> BerSkipModule {
        BerSkipModule::new()
    }
}

impl ModuleVirt for BerSkipModule {
    /// cc:144-:145 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:141-:142 `ProfileStats* get_profile() const override { return
    /// &berSkipPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:35 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:35 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE (the js_data :139 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:138-:139 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:148-:149
    // members, and the landed ModuleVirt::set is a &self face that CANNOT
    // carry a mutable write (sfdaq_module.rs :204 law; the cd_mpls.rs :266
    // precedent). Both write seats ride the INHERENT faces above — the trait
    // defaults are never reached by the ber_skip write path.
}

// ============================================================================
// cc:37-:57 `class BerSkipOption : public IpsOption` — the option whose ctor
// takes BOTH the type AND the optional flag (cc:40 `BerSkipOption(uint32_t t,
// bool o) : IpsOption(s_name) { type = t; optional = o; }`). The ground
// overrides hash (cc:63), operator== (cc:73), is_relative (cc:46-:47,
// LITERAL TRUE), eval (cc:89), get_cursor_type (cc:51-:52, CAT_ADJUST).
// ============================================================================

pub struct BerSkipOption {
    base: IpsOption,   // cc:40 `IpsOption(s_name)` — name=ber_skip, type=OTHER
    r#type: u32,       // cc:55 `uint32_t type;` — the ctor's `t` copy
    optional: bool,    // cc:56 `bool optional;` — the ctor's `o` copy
}

impl BerSkipOption {
    /// cc:40-:41 `BerSkipOption(uint32_t t, bool o) : IpsOption(s_name)
    /// { type = t; optional = o; }` — the ground ctor; the 1-arg IpsOption
    /// base uses the RULE_OPTION_TYPE_OTHER default (ips_option.h :158).
    pub fn new(t: u32, o: bool) -> BerSkipOption {
        BerSkipOption {
            base: IpsOption::new(BER_SKIP_S_NAME, crate::framework::ips_option::OptionType::Other),
            r#type: t,      // cc:41 `type = t;`
            optional: o,    // cc:41 `optional = o;`
        }
    }

    /// the base-option seat (the 19q-25 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:55 the type read seat (the twin pins the ctor's `t` copy).
    pub fn ber_type(&self) -> u32 {
        self.r#type
    }

    /// cc:56 the optional read seat (the twin pins the ctor's `o` copy).
    pub fn is_optional(&self) -> bool {
        self.optional
    }

    /// cc:46-:47 `bool is_relative() override { return true; }` — the
    /// ground returns LITERAL TRUE (the ber_data cc:46-:47 shape; the 3
    /// ground bodies hold it — ber_data/ber_skip/replace).
    pub fn is_relative(&self) -> bool {
        true // cc:47 `return true;`
    }

    /// cc:51-:52 `CursorActionType get_cursor_type() const override { return
    /// CAT_ADJUST; }` — the ground returns the CAT_ADJUST enum (the ber_data
    /// cc:51-:52 shape; the landed CursorActionType face carries it).
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatAdjust // cc:52 `return CAT_ADJUST;`
    }

    /// cc:63-:71 `uint32_t BerSkipOption::hash() const { uint32_t a = type,
    /// b = optional, c = IpsOption::hash(); mix(a,b,c); finalize(a,b,c);
    /// return c; }` — the ground combines the type, the optional flag, AND
    /// the IpsOption base hash via the ground mix/finalize faces. NOTE the
    /// cc:65 seat shape — `a = type, b = optional, c = IpsOption::hash()`
    /// (UNIQUE among landed bodies: ber_data cc:64 was `a = type, b =
    /// IpsOption::hash(), c = 0`; the ber_skip seat rides the optional flag
    /// on the b seat and the BASE hash on the c seat — grep-proven: only
    /// ber_skip + regex bodies hold `optional`, regex unlanded).
    pub fn hash(&self) -> u32 {
        let mut a = self.r#type;                       // cc:65 `a = type`
        let mut b = self.optional as u32;              // cc:65 `b = optional` (bool->uint32)
        let mut c = self.base.hash();                  // cc:65 `c = IpsOption::hash()`
        mix(&mut a, &mut b, &mut c);                   // cc:67 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c);              // cc:68 `finalize(a,b,c);`
        c                                              // cc:70 `return c;`
    }

    /// cc:73-:87 `bool BerSkipOption::operator==(const IpsOption& ips) const
    /// { if ( !IpsOption::operator==(ips) ) return false; const
    /// BerSkipOption& rhs = ...; if ( type != rhs.type ) return false; if (
    /// optional != rhs.optional ) return false; return true; }` — the ground
    /// requires the IpsOption base name equality AND the type AND the
    /// optional flag. NOTE the SEPARATE-IF shape (cc:80-:84) — the SAME
    /// shape as ber_data cc:77-:82, NOT the direct parenthesised return of
    /// the RangeCheck bodies.
    pub fn option_eq(&self, other: &IpsOption, other_type: u32, other_optional: bool) -> bool {
        if !self.base.option_eq(other) {
            // cc:75-:76 `if ( !IpsOption::operator==(ips) ) return false;`
            return false;
        }
        if self.r#type != other_type {
            // cc:80-:81 `if ( type != rhs.type ) return false;`
            return false;
        }
        if self.optional != other_optional {
            // cc:83-:84 `if ( optional != rhs.optional ) return false;`
            return false;
        }
        true // cc:86 `return true;`
    }

    /// cc:89-:114 `IpsOption::EvalStatus BerSkipOption::eval(Cursor& c,
    /// Packet*)` — the BER-skip eval. The Packet* arg is UNNAMED (never-read);
    /// the Cursor& rides the landed Cursor face. cc:93-:96 the BerReader
    /// reads the header (the ber_data cc:91-:94 shape); cc:96
    /// `if ( !ber.read_uncapped(c.start(), e) ) return NO_MATCH;` — the
    /// decode gate. cc:99-:105 THE HEADLINE FACE: `if ( e.type != type ) { if
    /// ( optional ) return MATCH; else return NO_MATCH; }` — the OPTIONAL
    /// flag makes a MISSING type a MATCH (UNIQUE among landed bodies). cc:107
    /// `if ( e.total_length > c.length() ) return NO_MATCH;` — the
    /// FULL-length bound (UNLIKE ber_data's cc:98 `e.header_length >
    /// c.length()`). cc:110 `if ( !c.add_pos(e.total_length) ) return NO_MATCH;`
    /// — the FULL header+payload advance (the row-36 seat was
    /// `add_pos(e.header_length)`; ber_skip cc:110 is the full-length twin —
    /// grep-proven: the ONLY `add_pos(e.total_length)` caller in ips_options).
    /// cc:113 `return MATCH;`.
    pub fn eval(&self, c: &mut Cursor) -> EvalStatus {
        // cc:91 `RuleProfile profile(berSkipPerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:35 thread-local has no
        // owner), rides as a no-op cite.
        let mut ber = BerReader::new(c);               // cc:93 `BerReader ber(c);`
        let mut e = BerElement::default();             // cc:94 `BerElement e;`

        if !ber.read_uncapped(c.start(), &mut e) {
            // cc:96 `if ( !ber.read_uncapped(c.start(), e) )`
            return EvalStatus::NoMatch; // cc:97 `return NO_MATCH;`
        }

        if e.r#type != self.r#type {
            // cc:99 `if ( e.type != type )`
            if self.optional {
                // cc:101 `if ( optional )`
                return EvalStatus::Match; // cc:102 `return MATCH;`
            } else {
                // cc:103 `else`
                return EvalStatus::NoMatch; // cc:104 `return NO_MATCH;`
            }
        }

        if e.total_length > c.length() as u64 {
            // cc:107 `if ( e.total_length > c.length() )`
            return EvalStatus::NoMatch; // cc:108 `return NO_MATCH;`
        }

        if !c.add_pos(e.total_length as usize) {
            // cc:110 `if ( !c.add_pos(e.total_length) )` — THE FULL advance
            return EvalStatus::NoMatch; // cc:111 `return NO_MATCH;`
        }

        EvalStatus::Match // cc:113 `return MATCH;`
    }
}

// ============================================================================
// cc:174-:177 `static Module* mod_ctor() { return new BerSkipModule; }` —
// lands as a presence face per the 19p seam posture.
// ============================================================================

/// cc:174-:177 `static Module* mod_ctor() { return new BerSkipModule; }`.
pub fn mod_ctor() -> BerSkipModule {
    BerSkipModule::new()
}

/// cc:179-:182 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: BerSkipModule) {}

/// cc:184-:188 `static IpsOption* ber_skip_ctor(Module* p, IpsInfo&)` — the
/// type+optional-taking option ctor. The ground casts p to BerSkipModule*,
/// then `return new BerSkipOption(m->type, m->optional);` (cc:187). The
/// ground IGNORES the IpsInfo& (unnamed). The landed face returns
/// Some(BerSkipOption) carrying copies of the module's members; the record
/// slot rides ctor=true.
pub fn ber_skip_ctor(p: &BerSkipModule, _info: &mut IpsInfo) -> Option<BerSkipOption> {
    Some(BerSkipOption::new(p.r#type, p.optional)) // cc:187 `return new BerSkipOption(m->type, m->optional);`
}

/// cc:190-:193 `static void ber_skip_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn ber_skip_dtor(_opt: BerSkipOption) {}

// ============================================================================
// cc:195-:218 `static const IpsApi ber_skip_api` — the record over the 19p seam.
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:202 the only feature bit the
/// ber_skip record sets (0x1 per the 18c codec posture; the 19q-38 per-file
/// declaration precedent).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:195-:218 the ber_skip_api record — the THIRTY-FIFTH IpsApiRecord
/// instance. The cc:210 `0, 0,` seat (max_per_rule 0 + protos 0 — the SAME
/// seat ber_data cc:193 / ack / dsize / flow landed). opt_type DETECTION
/// (cc:209), dtor TRUE (cc:216 `ber_skip_dtor,`).
pub static BER_SKIP_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                            // cc:198 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                     // cc:199 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                     // cc:200 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                      // cc:201 `0,`
    features: PLUGIN_SO_RELOAD,                      // cc:202 `PLUGIN_SO_RELOAD,`
    options: 0,                                      // cc:203 `API_OPTIONS,` = 0 (codec.rs :433)
    name: BER_SKIP_S_NAME,                           // cc:204 `s_name,`
    help: BER_SKIP_S_HELP,                           // cc:205 `s_help,`
    mod_ctor: true,                                  // cc:206 `mod_ctor,`
    mod_dtor: true,                                  // cc:207 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32,  // cc:209 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                                 // cc:210 `0,` — no per-rule cap
    protos: 0,                                       // cc:210 `0,` — no protocol mask
    pinit: false,                                    // cc:211-:214 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                      // cc:215 `ber_skip_ctor,`
    dtor: true,                                      // cc:216 `ber_skip_dtor,`
    verify: false,                                   // cc:217 `nullptr`
};

/// cc:220-:228 the export table — the BUILDING_SO arm and the #else arm
/// BOTH fold to the same ground-shape face: the 19p IpsApiTable deviation.
pub const BER_SKIP_API_TABLE: IpsApiTable = &[&BER_SKIP_API];