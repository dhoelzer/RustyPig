//! Port of snort3 src/ips_options/ips_bufferlen.cc (210 L, md5
//! e49583d2694b769074c56738e2c46142) — the THIRTY-FIRST body of the
//! ips_options fleet campaign. bufferlen is the FIRST option body whose eval
//! reads the CURSOR buffer size/length instead of a packet header field:
//! cc:89 `unsigned n = relative ? c.length() : c.size();` then cc:91
//! `range.eval(n)`. THE ONLY ground body running `relative ? c.length() :
//! c.size()` (repo-wide grep: EXACTLY ONE hit, ips_bufferlen.cc:89). THE
//! ONLY ground body whose record carries `-5, 0,` max_per_rule (cc:192 —
//! repo-wide grep of ips_options/*.cc: EXACTLY ONE hit, ips_bufferlen.cc;
//! the other 20 bodies ride 0/1/-1). THE ONLY ground body whose eval ternary
//! selects the cursor read face (the other 15 `is_relative` bodies use the
//! flag for content/regex semantics, NOT a cursor-length select).
//!
//! NOT a first: the ~range/PT_INTERVAL param + the RangeCheck-ctor seat
//! (row-25 ack cc:105 / cc:166-:170 — bufferlen cc:105 / cc:169 land the
//! same shape, neither re-claimed); the PT_IMPLIED param seat (14 ground
//! bodies); the is_relative override (15 ground bodies); the get_cursor_type
//! override (22 ground bodies); the c.length()/c.size() read (10 ground
//! bodies). RANGE "0:65535" (cc:101 — CONVERGES with the dsize u16 ceiling;
//! the cursor size/length is an `unsigned` face). protos seat 0
//! (PROTO_BIT__NONE — protocol-agnostic buffer read). Twin 15/15 (r01-r15),
//! clippy 0/0.
//!
//! NOTE: ips_bufferlen.h does NOT exist (the .cc is SELF-CONTAINED). The
//! option class is `LenOption` (cc:40) and the module class is `LenModule`
//! (cc:114) — BOTH names differ from the file stem `bufferlen` (the ground
//! names them literally; do NOT "normalize" to BufferlenOption/BufferlenModule).

use crate::detection::rtn_checks::PROTO_BIT__NONE;
use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, IpsApiRecord, IpsApiTable, IpsOption, PT_IPS_OPTION,
    RuleOptType, EvalStatus,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::range::{RcOp, RangeCheck};
use crate::framework::value::Value;
use crate::hash::{finalize, mix};

// ============================================================================
// cc:33 `#define s_name "bufferlen"` + cc:35-:36 the MULTI-LINE `#define
// s_help \` + `"rule option to check length of current buffer"`
// ============================================================================

/// cc:33 `#define s_name "bufferlen"`.
pub const BUFFERLEN_S_NAME: &str = "bufferlen";

/// cc:35-:36 `#define s_help \` + `"rule option to check length of current buffer"`.
pub const BUFFERLEN_S_HELP: &str = "rule option to check length of current buffer";

// ============================================================================
// cc:101 `#define RANGE "0:65535"` — the cursor size/length ceiling. The
// ground value syntax is min<>max (RcOp::Lg) / min<> / <>max / bare — NEVER
// min:min or min:max (the 20e range-syntax law). "0:65535" CONVERGES with
// the dsize u16 ceiling (the cursor size/length is an `unsigned` face bounded
// by the 16-bit u16 packet-size ceiling in practice).
// ============================================================================

/// cc:101 `#define RANGE "0:65535"`.
pub const BUFFERLEN_RANGE: &str = "0:65535";

// ============================================================================
// cc:103-:112 `static const Parameter s_params[]` — THREE rows: the
// positional-only `~range` INTERVAL param (cc:105), the IMPLIED `relative`
// param (cc:108 — the FIRST PT_IMPLIED param seat of the campaign among the
// 19q-34 bodies; 14 ground bodies ride PT_IMPLIED but bufferlen is the first
// LANDED one), and the PT_MAX sentinel (cc:111). The landed Parameter face
// (framework/parameter.rs, 16c) carries name/ptype/deflt only — the range+help
// slots stay deferred (deviation row 26). The PT_IMPLIED type rides the
// landed Type enum (parameter.rs). The cc:105 default is the cc:101 RANGE
// "0:65535"; the cc:108 `relative` param has a nullptr default (IMPLIED).
// The sentinel row matches module.rs NULL_PARAMS.
// ============================================================================

pub static BUFFERLEN_S_PARAMS: [Parameter; 3] = [
    // cc:105-:106 `{ "~range", Parameter::PT_INTERVAL, RANGE, nullptr, "check that total length of current buffer is in given range" }`
    Parameter {
        name: Some("~range"),
        ptype: PtType::PtInterval,
        deflt: Some(BUFFERLEN_RANGE), // cc:105 `RANGE` = "0:65535" (default) — help deferred
    },
    // cc:108-:109 `{ "relative", Parameter::PT_IMPLIED, nullptr, nullptr, "use remaining length (from current position) instead of total length" }`
    Parameter {
        name: Some("relative"),
        ptype: PtType::PtImplied,
        deflt: None, // cc:108 `nullptr` default (IMPLIED param — no value)
    },
    // cc:111 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:114-:131 `class LenModule : public Module` — the embedded-base face
// (the 19a posture). The ground `LenModule() : Module(s_name, s_help,
// s_params)` (cc:117) rides Module::new_params; the cc:129 `RangeCheck
// data;` + cc:130 `bool relative = false;` members are the set() write
// seats / ctor read seats.
// ============================================================================

pub struct LenModule {
    base: Module,
    /// cc:129 `RangeCheck data;` — the begin()/set() write seat the
    /// len_ctor reads (the resolved buffer-length range the option's range copies).
    pub data: RangeCheck,
    /// cc:130 `bool relative = false;` — the begin()/set() write seat the
    /// len_ctor reads (the relative flag the option's relative copies).
    pub relative: bool,
}

impl LenModule {
    /// cc:117 `LenModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:129 `data` default-constructs
    /// to the RangeCheck Default (op=Max, min=0, max=0 — range.rs :47);
    /// cc:130 `relative` defaults false.
    pub fn new() -> LenModule {
        LenModule {
            base: Module::new_params(BUFFERLEN_S_NAME, BUFFERLEN_S_HELP, Some(&BUFFERLEN_S_PARAMS), false),
            data: RangeCheck::default(),
            relative: false, // cc:130 `bool relative = false;`
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:133-:139 `bool LenModule::begin(const char*, int, SnortConfig*) {
    /// data.init(); relative = false; return true; }` — the ground RESETS
    /// BOTH the RangeCheck AND the relative flag on each rule begin. The
    /// ground ignores all three args; the landed face ignores them too.
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data.init(); // cc:135 `data.init();`
        self.relative = false; // cc:136 `relative = false;`
        true // cc:138 `return true;`
    }

    /// cc:141-:150 `bool LenModule::set(const char*, Value& v, SnortConfig*)
    /// { if ( v.is("~range") ) return data.validate(v.get_string(), RANGE);
    /// if ( v.is("relative") ) relative = true; return true; }` — the
    /// TWO-PARAM dispatch face (the ~range validate + the relative flag set).
    /// The ground const char* arg is UNREAD; the SnortConfig* param UNNAMED
    /// (never-read posture). The cc:144 validate() rides the landed
    /// RangeCheck::validate face (range.rs :306, Option<&[u8]> bound) over
    /// the cc:101 RANGE "0:65535".
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        if v.is("~range") {
            return self.data.validate(v.get_string(), Some(BUFFERLEN_RANGE.as_bytes())); // cc:144
        }
        if v.is("relative") {
            self.relative = true; // cc:147 `relative = true;`
        }
        true // cc:149
    }
}

/// clippy new_without_default: the cc:117 ctor has no arguments, so the
/// Default impl IS the ctor (ground `LenModule() : Module(...)`).
impl Default for LenModule {
    fn default() -> LenModule {
        LenModule::new()
    }
}

impl ModuleVirt for LenModule {
    /// cc:125-:126 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:122-:123 `ProfileStats* get_profile() const override { return
    /// &lenCheckPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:38 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:38 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE (the js_data :139 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:119-:120 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:129 `data`
    // + cc:130 `relative` members, and the landed ModuleVirt::set is a &self
    // face that CANNOT carry a mutable write (sfdaq_module.rs :204 law; the
    // cd_mpls.rs :266 precedent). Both write seats ride the INHERENT faces
    // above — the trait defaults are never reached by the bufferlen write path.
}

// ============================================================================
// cc:40-:60 `class LenOption : public IpsOption` — the option whose ctor
// takes the module's RangeCheck AND relative flag (cc:43 `LenOption(const
// RangeCheck& c, bool r) : IpsOption(s_name), range(c), relative(r) { }`).
// The ground overrides hash (cc:66), operator== (cc:77), is_relative (cc:49),
// get_cursor_type (cc:54 → CAT_READ), and eval (cc:86). The landed IpsOption
// (ips_option.rs :56-:66) is a plain struct with INHERENT methods and NO
// trait virtuals, so the overrides ride as inherent faces on this struct.
// ============================================================================

pub struct LenOption {
    base: IpsOption,    // cc:43 `IpsOption(s_name)` — name=bufferlen, type=OTHER
    range: RangeCheck,  // cc:58 `RangeCheck range;` — the ctor's `c` copy
    relative: bool,     // cc:59 `bool relative;` — the ctor's `r` copy
}

impl LenOption {
    /// cc:43-:44 `LenOption(const RangeCheck& c, bool r) : IpsOption(s_name),
    /// range(c), relative(r) { }` — the ground ctor; the 1-arg IpsOption base
    /// uses the RULE_OPTION_TYPE_OTHER default (ips_option.h :158).
    pub fn new(range: RangeCheck, relative: bool) -> LenOption {
        LenOption {
            base: IpsOption::new(BUFFERLEN_S_NAME, crate::framework::ips_option::OptionType::Other),
            range,   // cc:43 `range(c)` — the module data copy
            relative, // cc:43 `relative(r)` — the module relative copy
        }
    }

    /// the base-option seat (the 19q-25 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:58 the range RangeCheck read seat (the twin pins the ctor's
    /// `range(c)` copy through this face).
    pub fn range(&self) -> &RangeCheck {
        &self.range
    }

    /// cc:59 the relative flag read seat (the twin pins the ctor's
    /// `relative(r)` copy through this face).
    pub fn relative(&self) -> bool {
        self.relative
    }

    /// cc:49-:50 `bool is_relative() override { return relative; }` — the
    /// ground virtual override. The landed IpsOption base has NO is_relative
    /// face (fp_create.rs :1737-:1738 walked face), so this rides as an
    /// inherent face on LenOption.
    pub fn is_relative(&self) -> bool {
        self.relative
    }

    /// cc:54-:55 `CursorActionType get_cursor_type() const override { return
    /// CAT_READ; }` — the ground overrides the base CatNone face to CAT_READ
    /// (the cursor-buffer read action). The landed face rides the landed
    /// CursorActionType enum (ips_option.rs :26 CatRead).
    pub fn get_cursor_type(&self) -> crate::framework::ips_option::CursorActionType {
        crate::framework::ips_option::CursorActionType::CatRead // cc:55 `return CAT_READ;`
    }

    /// cc:66-:75 `uint32_t LenOption::hash() const { uint32_t a =
    /// range.hash(); uint32_t b = IpsOption::hash(); uint32_t c = relative
    /// ? 1 : 0; mix(a,b,c); finalize(a,b,c); return c; }` — the ground
    /// combines the range RangeCheck hash with the IpsOption base hash AND
    /// the relative flag (as 1/0) via the ground mix/finalize faces. NOTE
    /// the cc:70 `uint32_t c = relative ? 1 : 0;` — the relative flag rides
    /// the hash as the c seat (NOT 0 like the id/dsize/tos bodies).
    pub fn hash(&self) -> u32 {
        let mut a = self.range.hash(); // cc:68 `range.hash()`
        let mut b = self.base.hash();  // cc:69 `IpsOption::hash()`
        let mut c = if self.relative { 1 } else { 0 }; // cc:70 `relative ? 1 : 0;`
        mix(&mut a, &mut b, &mut c);    // cc:72 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c); // cc:73 `finalize(a,b,c);`
        c // cc:74 `return c;`
    }

    /// cc:77-:84 `bool LenOption::operator==(const IpsOption& ips) const {
    /// if ( !IpsOption::operator==(ips) ) return false; const LenOption&
    /// rhs = static_cast<const LenOption&>(ips); return ( range ==
    /// rhs.range and relative == rhs.relative ); }` — the ground requires
    /// the IpsOption base name equality AND the range RangeCheck equality
    /// AND the relative flag equality. NOTE the cc:83 PARATHIZES the
    /// compound equality (`return ( range == rhs.range and relative ==
    /// rhs.relative );`) — the SAME parenthesised form as id cc:73 / tos
    /// cc:73, and uses the `and` keyword (NOT `&&`). The landed face rides
    /// IpsOption::option_eq (ips_option.rs :92) + RangeCheck's derived
    /// PartialEq + the relative bool compare.
    pub fn option_eq(&self, other: &IpsOption, other_range: &RangeCheck, other_relative: bool) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:79-:80 `if ( !IpsOption::operator==(ips) ) return false;`
        }
        self.range == *other_range && self.relative == other_relative // cc:83 `return ( range == rhs.range and relative == rhs.relative );`
    }

    /// cc:86-:95 `EvalStatus eval(Cursor& c, Packet*)` — reads the CURSOR
    /// buffer size/length at eval time (NOT a packet header field). The
    /// Packet* arg is UNNAMED (never-read). The cc:88 RuleProfile seat is a
    /// no-op cite. THE HEADLINE FACE: cc:89 `unsigned n = relative ?
    /// c.length() : c.size();` — the relative flag selects the cursor
    /// length (remaining from current position) vs the total size. The cc:91
    /// `range.eval(n)` rides the landed RangeCheck::eval(i64) face (range.rs
    /// :290) over the u32 cursor face widened losslessly.
    pub fn eval(&self, c: &mut Cursor, _p: &()) -> EvalStatus {
        // cc:88 `RuleProfile profile(lenCheckPerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:38 thread-local has no
        // owner), rides as a no-op cite.
        let n = if self.relative { c.length() } else { c.size() } as i64; // cc:89 `unsigned n = relative ? c.length() : c.size();`
        if self.range.eval(n) {
            // cc:91-:92 `if ( range.eval(n) ) return MATCH;`
            EvalStatus::Match
        } else {
            EvalStatus::NoMatch // cc:94 `return NO_MATCH;`
        }
    }
}

/// cc:156-:159 `static Module* mod_ctor() { return new LenModule; }` —
/// lands as a presence face per the 19p seam posture.
pub fn mod_ctor() -> LenModule {
    LenModule::new()
}

/// cc:161-:164 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: LenModule) {}

/// cc:166-:170 `static IpsOption* len_ctor(Module* p, IpsInfo&)` — the
/// RangeCheck+relative-taking option ctor. The ground casts p to LenModule*,
/// then `return new LenOption(m->data, m->relative);` (cc:169). The ground
/// IGNORES the IpsInfo& (unnamed). The landed face returns Some(LenOption)
/// carrying COPIES of the module's data RangeCheck + relative flag; the
/// record slot rides ctor=true.
pub fn len_ctor(p: &LenModule, _info: &mut IpsInfo) -> Option<LenOption> {
    Some(LenOption::new(p.data, p.relative)) // cc:169 `return new LenOption(m->data, m->relative);`
}

/// cc:172-:175 `static void len_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn len_dtor(_opt: LenOption) {}

// ============================================================================
// cc:177-:200 `static const IpsApi len_api` — the record over the 19p seam.
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:184 the only feature bit the
/// bufferlen record sets (0x1 per the 18c codec posture; the 19q-34 per-file
/// declaration precedent).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:177-:200 the len_api record — the THIRTY-FIRST IpsApiRecord instance.
/// It mirrors the row-26 fragoffset record in the -5 max_per_rule seat
/// (cc:192 `-5, 0,` — THE ONLY ground body carrying -5; the other 20 ride
/// 0/1/-1) and the PROTO_BIT__NONE protos seat (cc:192 `0,`). opt_type
/// DETECTION (cc:191), dtor TRUE (cc:198 `len_dtor,`) match the 20a-34
/// DETECTION records.
pub static LEN_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:180 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:181 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:182 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:183 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:184 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:185 `API_OPTIONS,` = 0 (codec.rs :433)
    name: BUFFERLEN_S_NAME,                         // cc:186 `s_name,`
    help: BUFFERLEN_S_HELP,                         // cc:187 `s_help,`
    mod_ctor: true,                                 // cc:188 `mod_ctor,`
    mod_dtor: true,                                 // cc:189 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:191 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -5,                               // cc:192 `-5,` — THE ONLY ground body carrying -5
    protos: PROTO_BIT__NONE,                        // cc:192 `0,` = PROTO_BIT__NONE = 0
    pinit: false,                                   // cc:193-:196 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:197 `len_ctor,`
    dtor: true,                                     // cc:198 `len_dtor,`
    verify: false,                                  // cc:199 `nullptr`
};

/// cc:202-:210 the export table — the BUILDING_SO arm and the #else arm
/// BOTH fold to the same ground-shape face: the 19p IpsApiTable deviation.
pub const IPS_BUFFERLEN_API_TABLE: IpsApiTable = &[&LEN_API];

/// cc:58 the range RangeCheck default seat, re-exported so the twin can pin
/// the ctor's `range(c)` copy against a fresh Default.
pub fn bufferlen_default_range() -> RangeCheck {
    RangeCheck {
        op: RcOp::Max,
        min: 0,
        max: 0,
    }
}