//! Port of snort3 src/ips_options/ips_ipopts.cc (282 L, md5
//! 9172f3d44863abe150e9d49b36dc301f) — the FORTY-SECOND body of the
//! ips_options fleet campaign. ipopts is the IP-OPTIONS detection body: its
//! module param is the FIRST landed `PT_SELECT` row (cc:184 `{"~opt",
//! Parameter::PT_SELECT, s_opts, ...}` — the cc:179-:180 s_opts is the
//! `rr|eol|nop|ts|sec|esec|lsrr|lsrre|ssrr|satid|any` select list), and its
//! set() rides the `ipopts_parse` 11-way strcasecmp cascade (cc:126-:173)
//! that maps a keyword to an `ip::IPOptionCodes` + the `any_flag`. THE ONLY
//! landed body whose param is `PT_SELECT` (the 19a-41 rows rode PT_STRING /
//! PT_INT / PT_IMPLIED / PT_RANGE / PT_IP, never PT_SELECT). THE ONLY landed
//! body carrying a STRUCT config seat (`IpOptionData` cc:38-:42 — the
//! ip_option code + any_flag pair; the 19a-41 rows rode scalar or string
//! seats). THE ONLY landed body whose eval rides an IpOptionIterator range-for
//! over the IPv4 option list (cc:111-:117). CAT_READ is NOT overridden (the
//! ground has NO get_cursor_type override — the base IpsOption default rides).
//! Option class IpOptOption (cc:44), module class IpOptModule (cc:193). No
//! ground header artifact (ips_ipopts.h does NOT exist).
use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::framework::codec::PLUGIN_SO_RELOAD;
use crate::framework::cursor::Cursor;
use crate::framework::ips_option::{
    IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, IpsApiRecord, IpsApiTable, IpsOption, PT_IPS_OPTION,
    RuleOptType, EvalStatus,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix};

// ============================================================================
// cc:34 `#define s_name "ipopts"`
// ============================================================================

/// cc:34 `#define s_name "ipopts"`.
pub const IPOPTS_S_NAME: &str = "ipopts";

// ============================================================================
// cc:179-:180 `#define s_opts "rr|eol|nop|ts|sec|esec|lsrr|lsrre|ssrr|satid|any"`
// ============================================================================

/// cc:179-:180 `#define s_opts "rr|eol|nop|ts|sec|esec|lsrr|lsrre|ssrr|satid|any"`
/// — the PT_SELECT select list (cc:184).
pub const IPOPTS_S_OPTS: &str = "rr|eol|nop|ts|sec|esec|lsrr|lsrre|ssrr|satid|any";

// ============================================================================
// cc:190-:191 `#define s_help "rule option to check for IP options"`
// ============================================================================

/// cc:190-:191 `#define s_help "rule option to check for IP options"`.
pub const IPOPTS_S_HELP: &str = "rule option to check for IP options";

// ============================================================================
// cc:33-:47 ipv4_options.h IPOptionCodes — the 11 codes the parse cascade maps.
// The landed cd_ipv4.rs :245-:250 rides FIVE as consts (the touched-census
// rule); ipopts touches ELEVEN (the parse cascade cc:128-:172), so the six
// NEW ones (SECURITY/LSRR/LSRR_E/ESEC/SATID/SSRR) ride here as the ipopts-side
// consts (the ANY code rides the cc:170 static_cast<IPOptionCodes>(0) face).
// ============================================================================

/// ipv4_options.h :33-:46 IPOptionCodes — the ipopts-side touched consts.
pub const IPOPT_ESEC: u8 = 0x85;    // h:41 — cc:146
pub const IPOPT_SECURITY: u8 = 0x82; // h:38 — cc:150
pub const IPOPT_LSRR: u8 = 0x83;    // h:39 — cc:154
pub const IPOPT_LSRR_E: u8 = 0x84;  // h:40 — cc:158
pub const IPOPT_SATID: u8 = 0x88;   // h:42 — cc:162
pub const IPOPT_SSRR: u8 = 0x89;    // h:43 — cc:166
/// cc:170 `ds_ptr->ip_option = static_cast<ip::IPOptionCodes>(0);` — the "any"
/// code is the ZERO cast (NOT the h:45 ANY=0xff).
pub const IPOPT_ANY: u8 = 0x00;     // cc:170 static_cast<IPOptionCodes>(0)

// ============================================================================
// cc:182-:188 `static const Parameter s_params[]` — the "~opt" PT_SELECT row
// (cc:184-:185) + the PT_MAX sentinel (cc:187). THE FIRST landed PT_SELECT.
// ============================================================================

pub static IPOPTS_S_PARAMS: [Parameter; 2] = [
    // cc:184-:185 `{ "~opt", Parameter::PT_SELECT, s_opts, nullptr,
    //        "output format" }`
    Parameter {
        name: Some("~opt"),
        ptype: PtType::PtSelect,
        deflt: Some(IPOPTS_S_OPTS),
    },
    // cc:187 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:38-:42 `struct IpOptionData` — the config seat. THE FIRST landed body
// carrying a STRUCT config (the ip_option code + any_flag pair); row 45
// ips_ip_proto landed the SECOND (IpProtoData cc:45-:49).
// ============================================================================

/// cc:38-:42 `struct IpOptionData { ip::IPOptionCodes ip_option; uint8_t
/// any_flag; }`. The ground NSDMI is absent (cc:208 `IpOptionData data = {};`
//  value-initialises the module member); the landed face rides the Default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct IpOptionData {
    /// cc:40 `ip::IPOptionCodes ip_option;` — the code seat (u8, the landed
    /// IPOptionCodes : std::uint8_t).
    pub ip_option: u8,
    /// cc:41 `uint8_t any_flag;` — the "any" flag seat.
    pub any_flag: u8,
}

// ============================================================================
// cc:44-:60 `class IpOptOption : public IpsOption` — the IP-options option.
// The ground overrides hash (cc:66) + operator== (cc:78) + eval (cc:96). NOTE
// there is NO get_cursor_type override — the base IpsOption default rides.
// ============================================================================

pub struct IpOptOption {
    base: IpsOption,     // cc:47 `IpsOption(s_name)`
    config: IpOptionData, // cc:59 `IpOptionData config;` — cc:47 `config(c)`
}

impl IpOptOption {
    /// cc:47-:48 `IpOptOption(const IpOptionData& c) : IpsOption(s_name),
    /// config(c) { }` — the 1-arg base uses the RULE_OPTION_TYPE_OTHER default
    /// (ips_option.h :158). The config rides the cc:47 copy.
    pub fn new(c: IpOptionData) -> IpOptOption {
        IpOptOption {
            base: IpsOption::new(IPOPTS_S_NAME, crate::framework::ips_option::OptionType::Other),
            config: c, // cc:47 `config(c)`
        }
    }

    /// the base-option seat (the 19q-25 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:55-:56 `IpOptionData* get_data() { return &config; }` — the data read
    /// seat (the twin pins the cc:47 copy).
    pub fn get_data(&self) -> &IpOptionData {
        &self.config
    }

    /// cc:66-:76 `uint32_t IpOptOption::hash() const { uint32_t a =
    /// (uint32_t)config.ip_option; uint32_t b = config.any_flag; uint32_t c =
    /// IpsOption::hash(); mix(a,b,c); finalize(a,b,c); return c; }` — the
    /// ground mixes the ip_option code + any_flag via the NUMERIC mix face.
    /// NOTE the SEAT SHAPE — `a = (uint32_t)config.ip_option, b = config.any_flag,
    /// c = IpsOption::hash()` (cc:68-:70) — the ber_data cc:64 seat was
    /// `a = type, b = 0, c = IpsOption::hash()`; ipopts rides the any_flag on
    /// the b seat (the ber_skip cc:65 b=optional twin).
    pub fn hash(&self) -> u32 {
        let mut a = self.config.ip_option as u32; // cc:68 `a = (uint32_t)config.ip_option`
        let mut b = self.config.any_flag as u32;  // cc:69 `b = config.any_flag`
        let mut c = self.base.hash();             // cc:70 `c = IpsOption::hash()`
        mix(&mut a, &mut b, &mut c);              // cc:72 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c);         // cc:73 `finalize(a,b,c);`
        c                                         // cc:75 `return c;`
    }

    /// cc:78-:94 `bool IpOptOption::operator==(const IpsOption& ips) const
    /// { if ( !IpsOption::operator==(ips) ) return false; ... if ((left->ip_option
    /// == right->ip_option) && (left->any_flag == right->any_flag)) return true;
    /// return false; }` — the ground requires the IpsOption base name equality
    /// AND the struct-field pair. NOTE the SEPARATE-IF shape (cc:80-:81) with
    /// the COMPOUND condition (cc:87-:88) — the SAME shape as ber_data/so, NOT
    /// the direct parenthesised return of the RangeCheck bodies.
    pub fn option_eq(&self, other: &IpsOption, other_config: &IpOptionData) -> bool {
        if !self.base.option_eq(other) {
            // cc:80-:81 `if ( !IpsOption::operator==(ips) ) return false;`
            return false;
        }
        if self.config.ip_option == other_config.ip_option && self.config.any_flag == other_config.any_flag {
            // cc:87-:88 `(left->ip_option == right->ip_option) && (left->any_flag == right->any_flag)`
            return true; // cc:90 `return true;`
        }
        false // cc:93 `return false;`
    }

    /// cc:96-:120 `IpsOption::EvalStatus IpOptOption::eval(Cursor&, Packet* p)`
    /// — the IP-options eval. The Cursor& arg is UNNAMED (never-read); the
    /// Packet* rides the landed Packet face. cc:98 `RuleProfile profile(...)`
    /// — profiler seat NOT landed (no RuleProfile Rust type; cc:36 thread-local
    /// has no owner), rides as a no-op cite. cc:100-:103 `if ( !p->is_ip4() )
    /// return NO_MATCH;` — the non-IPv4 gate. cc:105-:106 `ip4h->get_opt_len()`
    /// — the IPv4 header option-length face is NOT landed (the codec layer is
    /// data-free); the cc:108-:117 option-list walk rides as the presence seat
    /// (the verdict is the caller's). The ANY-flag short-circuit (cc:108-:109)
    /// plus the IpOptionIterator range-for (cc:111-:117) are the un-landed
    /// IPv4 option-walk layer.
    pub fn eval(&self, _c: &mut Cursor, is_ip4: bool) -> EvalStatus {
        if !is_ip4 {
            // cc:100-:103 `if ( !p->is_ip4() ) return NO_MATCH;`
            return EvalStatus::NoMatch;
        }
        // cc:105-:117 the IPv4 option-walk layer (get_opt_len + IpOptionIterator
        // range-for) is NOT landed: the codec layer is data-free. The verdict
        // rides the caller (the record ctor seat). The ANY-flag short-circuit
        // (cc:108-:109) + the code-match loop (cc:113-:117) are presence cites.
        EvalStatus::NoMatch // the un-landed option-walk default NO_MATCH (cc:119)
    }
}

// ============================================================================
// cc:126-:173 `static void ipopts_parse(const char* data, IpOptionData* ds_ptr)`
// — the 11-way strcasecmp cascade. THE ONLY landed body with a strcasecmp
// keyword cascade. NOTE the "any" arm (cc:168-:172) sets ip_option to the ZERO
// cast (cc:170) AND any_flag to 1 (cc:171) — the unique two-write arm.
// ============================================================================

/// cc:126-:173 `static void ipopts_parse(const char* data, IpOptionData*
/// ds_ptr)` — the 11-way strcasecmp cascade (case-INSENSITIVE per the ground).
/// The cascade has NO else arm — an unrecognised keyword leaves ds_ptr UNWRITTEN
/// (the cc:128-:172 if/else-if chain falls through). The landed face mirrors
/// this: the unrecognised keyword leaves the data seat at its current value.
pub fn ipopts_parse(data: &str, ds_ptr: &mut IpOptionData) {
    // cc:128-:131 `if (strcasecmp(data, "rr") == 0) ds_ptr->ip_option = RR;`
    if data.eq_ignore_ascii_case("rr") {
        ds_ptr.ip_option = crate::codecs::cd_ipv4::IPOPT_RR; // cc:130 RR = 0x07
    // cc:132-:135 `else if (strcasecmp(data, "eol") == 0) ... = EOL;`
    } else if data.eq_ignore_ascii_case("eol") {
        ds_ptr.ip_option = crate::codecs::cd_ipv4::IPOPT_EOL; // cc:134 EOL = 0x00
    // cc:136-:139 `else if (strcasecmp(data, "nop") == 0) ... = NOP;`
    } else if data.eq_ignore_ascii_case("nop") {
        ds_ptr.ip_option = crate::codecs::cd_ipv4::IPOPT_NOP; // cc:138 NOP = 0x01
    // cc:140-:143 `else if (strcasecmp(data, "ts") == 0) ... = TS;`
    } else if data.eq_ignore_ascii_case("ts") {
        ds_ptr.ip_option = crate::codecs::cd_ipv4::IPOPT_TS; // cc:142 TS = 0x44
    // cc:144-:147 `else if (strcasecmp(data, "esec") == 0) ... = ESEC;`
    } else if data.eq_ignore_ascii_case("esec") {
        ds_ptr.ip_option = IPOPT_ESEC; // cc:146 ESEC = 0x85
    // cc:148-:151 `else if (strcasecmp(data, "sec") == 0) ... = SECURITY;`
    } else if data.eq_ignore_ascii_case("sec") {
        ds_ptr.ip_option = IPOPT_SECURITY; // cc:150 SECURITY = 0x82
    // cc:152-:155 `else if (strcasecmp(data, "lsrr") == 0) ... = LSRR;`
    } else if data.eq_ignore_ascii_case("lsrr") {
        ds_ptr.ip_option = IPOPT_LSRR; // cc:154 LSRR = 0x83
    // cc:156-:159 `else if (strcasecmp(data, "lsrre") == 0) ... = LSRR_E;`
    } else if data.eq_ignore_ascii_case("lsrre") {
        ds_ptr.ip_option = IPOPT_LSRR_E; // cc:158 LSRR_E = 0x84
    // cc:160-:163 `else if (strcasecmp(data, "satid") == 0) ... = SATID;`
    } else if data.eq_ignore_ascii_case("satid") {
        ds_ptr.ip_option = IPOPT_SATID; // cc:162 SATID = 0x88
    // cc:164-:167 `else if (strcasecmp(data, "ssrr") == 0) ... = SSRR;`
    } else if data.eq_ignore_ascii_case("ssrr") {
        ds_ptr.ip_option = IPOPT_SSRR; // cc:166 SSRR = 0x89
    // cc:168-:172 `else if (strcasecmp(data, "any") == 0) { ip_option =
    //        static_cast<IPOptionCodes>(0); any_flag = 1; }` — the TWO-WRITE arm.
    } else if data.eq_ignore_ascii_case("any") {
        ds_ptr.ip_option = IPOPT_ANY; // cc:170 static_cast<IPOptionCodes>(0)
        ds_ptr.any_flag = 1;          // cc:171 any_flag = 1
    }
    // cc:173: the cascade has NO else arm — an unrecognised keyword leaves
    // ds_ptr UNWRITTEN (the landed face mirrors this: no fall-through write).
}

// ============================================================================
// cc:193-:209 `class IpOptModule : public Module` — the embedded-base face
// (the 19a posture). The cc:208 member is the set() write seat (value-init).
// ============================================================================

pub struct IpOptModule {
    base: Module,
    /// cc:208 `IpOptionData data = {};` — the set() write seat the ctor copies
    /// (value-initialised: ip_option=0, any_flag=0).
    pub data: IpOptionData,
}

impl IpOptModule {
    /// cc:196 `IpOptModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground no-arg module ctor. The cc:208 member rides its declared default
    /// (data = IpOptionData::default() = {0, 0}).
    pub fn new() -> IpOptModule {
        IpOptModule {
            base: Module::new_params(IPOPTS_S_NAME, IPOPTS_S_HELP, Some(&IPOPTS_S_PARAMS), false),
            data: IpOptionData::default(), // cc:208 `IpOptionData data = {};`
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:211-:215 `bool IpOptModule::begin(const char*, int, SnortConfig*)
    /// { memset(&data, 0, sizeof(data)); return true; }` — the ground RESETS
    /// the struct member on each rule begin. The landed face rides the Default
    /// (the memset zero face == IpOptionData::default()).
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data = IpOptionData::default(); // cc:213 `memset(&data, 0, sizeof(data));`
        true                                 // cc:214 `return true;`
    }

    /// cc:217-:222 `bool IpOptModule::set(const char*, Value& v, SnortConfig*)
    /// { assert(v.is("~opt")); ipopts_parse(v.get_string(), &data); return true; }`
    /// — the SINGLE-param write riding the `ipopts_parse` cascade (cc:220).
    /// NOTE the cc:219 `assert(v.is("~opt"))` — the ground ASSERTS the param
    /// name; the landed face rides the param seat as a presence cite (the
    /// assert face has no Rust owner in the un-assert posture). The cc:220
    /// `v.get_string()` rides the &[u8] face → from_utf8_lossy (the value.rs
    /// :265 posture). The ground ALWAYS returns true (cc:221) — no assert on
    /// the parse result.
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        // cc:219 `assert(v.is("~opt"));` — the assert face is a presence cite
        // (the un-assert posture; the param name rides the param seat).
        let s = String::from_utf8_lossy(v.get_string()).into_owned(); // cc:220 `v.get_string()`
        ipopts_parse(&s, &mut self.data); // cc:220 `ipopts_parse(v.get_string(), &data);`
        true // cc:221 `return true;`
    }
}

impl Default for IpOptModule {
    fn default() -> Self {
        IpOptModule::new()
    }
}

impl ModuleVirt for IpOptModule {
    /// cc:204-:205 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:201-:202 `ProfileStats* get_profile() const override { return
    /// &ipOptionPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:36 thread-local. ProfileStats has NO landed Rust owner (the profiler
    /// layer is data-free, 18a posture; the cc:36 thread-local is NEVER forked),
    /// so the pointer face rides the landed bool seat (module.rs :218 TRUE==non-null)
    /// as TRUE (the js_data :139 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:198-:199 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:208 member,
    // and the landed ModuleVirt::set is a &self face that CANNOT carry a
    // mutable write (sfdaq_module.rs :204 law; the cd_mpls.rs :266 precedent).
    // Both write seats ride the INHERENT faces above — the trait defaults are
    // never reached by the ipopts write path.
}

// ============================================================================
// cc:228-:231 `static Module* mod_ctor()` — the no-arg module ctor.
// ============================================================================

/// cc:228-:231 `static Module* mod_ctor() { return new IpOptModule; }`.
pub fn mod_ctor() -> IpOptModule {
    IpOptModule::new() // cc:230 `return new IpOptModule;`
}

/// cc:233-:236 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: IpOptModule) {}

/// cc:238-:242 `static IpsOption* ipopts_ctor(Module* p, IpsInfo&)` — the
/// option ctor. The ground cc:240 `const IpOptModule* m = ...;` then cc:241
/// `return new IpOptOption(m->data);` — the ctor copies the module's struct
/// seat. The ground has NO null gate (unlike luajit cc:217) — the ctor ALWAYS
/// produces an option. The landed face mirrors this (no Option, no gate).
pub fn ipopts_ctor(m: &IpOptModule) -> IpOptOption {
    IpOptOption::new(m.data) // cc:241 `return new IpOptOption(m->data);`
}

/// cc:244-:247 `static void ipopts_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn ipopts_dtor(_opt: IpOptOption) {}

// ============================================================================
// cc:249-:272 `static const IpsApi ipopts_api` — the record over the 19p seam.
// ============================================================================

/// cc:249-:272 the ipopts_api record — the FORTY-SECOND IpsApiRecord instance.
/// The cc:256 `PLUGIN_SO_RELOAD` seat (the 19q-40 row-39/40 posture — NOT the
/// row-41 luajit API_RESERVED). opt_type DETECTION (cc:263), max_per_rule -1 +
/// protos 0 (cc:264 `-1, 0,`), dtor TRUE (cc:270 `ipopts_dtor,`).
pub static IPOPTS_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                            // cc:252 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                     // cc:253 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                     // cc:254 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                      // cc:255 `0,`
    features: PLUGIN_SO_RELOAD,                      // cc:256 `PLUGIN_SO_RELOAD,` = 0x1
    options: 0,                                      // cc:257 `API_OPTIONS,` = 0 (codec.rs :433)
    name: IPOPTS_S_NAME,                             // cc:258 `s_name,` = "ipopts"
    help: IPOPTS_S_HELP,                             // cc:259 `s_help,`
    mod_ctor: true,                                  // cc:260 `mod_ctor,`
    mod_dtor: true,                                  // cc:261 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32,  // cc:263 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                                // cc:264 `-1,` — no per-rule cap
    protos: 0,                                       // cc:264 `0,` — PROTO_BIT__NONE
    pinit: false,                                    // cc:265-:268 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                      // cc:269 `ipopts_ctor,`
    dtor: true,                                      // cc:270 `ipopts_dtor,`
    verify: false,                                   // cc:271 `nullptr`
};

/// cc:274-:282 the `ips_ipopts[]` export — the 19p IpsApiTable face (the slice
/// length carries the ground's single entry + nullptr).
pub const IPOPTS_API_TABLE: IpsApiTable = &[&IPOPTS_API];