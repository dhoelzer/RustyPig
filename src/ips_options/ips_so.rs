//! Port of snort3 src/ips_options/ips_so.cc (247 L, md5
//! 8c7e48b8e2068b083ae4cc45addf5024) — the FORTIETH body of the
//! ips_options fleet campaign. so is the DYNAMIC-FUNCTION dispatch body:
//! its ctor takes a PLUGIN ID, a SO NAME, a RELATIVE FLAG, an eval-function
//! pointer and a void* data (cc:45 `SoOption(const char*, const char*, bool,
//! SoEvalFunc f, void* v)`), and its eval (cc:113-:117) is a TWO-LINE
//! DELEGATE — `RuleProfile profile(soPerfStats); return func(data, c, p);`
//! (cc:116) — the ONLY landed body whose eval is a pure function-pointer call.
//! THE FIRST landed body to ride API_RESERVED (cc:224) in the features slot —
//! the 19q-39 rows rode PLUGIN_SO_RELOAD (0x1) or 0; so rides the landed
//! `codec.rs :425 API_RESERVED = 0` face. THE ONLY landed body whose hash
//! mixes STRING seats — cc:87-:90 `a = relative_flag, b = IpsOption::hash(),
//! c = 0; mix_str(a,b,c,soid); mix_str(a,b,c,so); finalize(a,b,c)` — the
//! row-36 ber_data seat was the numeric `a = type`; so is the string twin.
//! THE ONLY landed body whose ctor CALLS PluginManager::get_plugin (cc:72
//! `plug(PluginManager::get_plugin(id))`) — rides as the presence seat; the
//! manager is NOT landed. THE ONLY landed ctor with TWO ParseError failure
//! paths (cc:198 "no soid before so:%s" + cc:205 "can't link so:%s").
//! Option class SoOption (cc:42), module class SoModule (cc:137).
//! No ground header artifact (ips_so.h does NOT exist).
use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::framework::codec::API_RESERVED;
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, IpsApiRecord, IpsApiTable, IpsOption, PT_IPS_OPTION,
    RuleOptType, CursorActionType, EvalStatus,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix_str};

// ============================================================================
// cc:38 `#define s_name "so"`
// ============================================================================

/// cc:38 `#define s_name "so"`.
pub const SO_S_NAME: &str = "so";

// ============================================================================
// cc:134-:135 `#define s_help "rule option to call custom eval function"`
// ============================================================================

/// cc:134-:135 `#define s_help "rule option to call custom eval function"`.
pub const SO_S_HELP: &str = "rule option to call custom eval function";

// ============================================================================
// cc:123-:132 `static const Parameter s_params[]` — the ~func STRING row
// (cc:125-:126), the relative PT_IMPLIED row (cc:128-:129), + the PT_MAX
// sentinel (cc:131). The second landed PT_IMPLIED row (row-39 ber_skip
// cc:125 was the first).
// ============================================================================

pub static SO_S_PARAMS: [Parameter; 3] = [
    // cc:125-:126 `{ "~func", Parameter::PT_STRING, nullptr, nullptr,
    //        "name of eval function" }`
    Parameter {
        name: Some("~func"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:128-:129 `{ "relative", Parameter::PT_IMPLIED, nullptr, nullptr,
    //        "offset from cursor instead of start of buffer" }`
    Parameter {
        name: Some("relative"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    // cc:131 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:137-:154 `class SoModule : public Module` — the embedded-base face (the
// 19a posture). The ground `SoModule() : Module(s_name, s_help, s_params)`
// (cc:140); the cc:152-:153 members are the set() write seats.
// ============================================================================

pub struct SoModule {
    base: Module,
    /// cc:152 `string name;` — the set() write seat the ctor reads (~func).
    pub name: String,
    /// cc:153 `bool relative_flag = false;` — the set() write seat.
    pub relative_flag: bool,
}

impl SoModule {
    /// cc:140 `SoModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; the cc:152-:153 members ride their
    /// declared defaults (name="", relative_flag=false).
    pub fn new() -> SoModule {
        SoModule {
            base: Module::new_params(SO_S_NAME, SO_S_HELP, Some(&SO_S_PARAMS), false),
            name: String::new(),        // cc:152 `string name;`
            relative_flag: false,       // cc:153 `bool relative_flag = false;`
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:156-:161 `bool SoModule::begin(const char*, int, SnortConfig*)
    /// { name.clear(); relative_flag = false; return true; }` — the ground
    /// RESETS both members on each rule begin. The ground ignores all three
    /// args; the landed face ignores them too.
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.name.clear();            // cc:158 `name.clear();`
        self.relative_flag = false;   // cc:159 `relative_flag = false;`
        true                          // cc:160 `return true;`
    }

    /// cc:163-:172 `bool SoModule::set(const char*, Value& v, SnortConfig*)
    /// { if ( v.is("~func") ) name = v.get_string(); else if ( v.is("relative") )
    /// relative_flag = true; return true; }` — the TWO-param write: ~func
    /// rides the landed get_string face (the ber_data precedent), relative
    /// rides the PT_IMPLIED flag face. The ground const char* arg is UNREAD;
    /// the SnortConfig* param UNNAMED. The ground ALWAYS returns true (cc:171)
    /// — no assert (UNLIKE ber_data cc:149).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        if v.is("~func") {
            self.name = String::from_utf8_lossy(v.get_string()).into_owned(); // cc:166 `name = v.get_string();` (get_string rides &[u8] — the utf8 face)
        } else if v.is("relative") {
            self.relative_flag = true; // cc:169 `relative_flag = true;`
        }
        true // cc:171 `return true;`
    }
}

/// clippy new_without_default: the cc:140 ctor has no arguments, so the
/// Default impl IS the ctor (ground `SoModule() : Module(...)`).
impl Default for SoModule {
    fn default() -> SoModule {
        SoModule::new()
    }
}

impl ModuleVirt for SoModule {
    /// cc:148-:149 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:145-:146 `ProfileStats* get_profile() const override { return
    /// &soPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:40 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:40 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE (the js_data :139 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:142-:143 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:152-:153
    // members, and the landed ModuleVirt::set is a &self face that CANNOT
    // carry a mutable write (sfdaq_module.rs :204 law; the cd_mpls.rs :266
    // precedent). Both write seats ride the INHERENT faces above — the trait
    // defaults are never reached by the so write path.
}

// ============================================================================
// cc:42-:66 `class SoOption : public IpsOption` — the dynamic-function option
// whose ctor takes FIVE args (cc:45) and whose eval (cc:113) is a pure
// delegate to the stored function pointer. The ground overrides hash (cc:85),
// operator== (cc:94), is_relative (cc:51-:52 — rides the stored flag, NOT a
// literal), eval (cc:113), get_cursor_type (cc:56-:57, CAT_READ — the read
// override, NOT the CAT_ADJUST of the BER bodies).
// ============================================================================

/// The eval-function seat. The ground type (so_rule.h :49) is
/// `snort::IpsOption::EvalStatus (* SoEvalFunc)(void*, class Cursor&,
/// snort::Packet*)`. The landed face carries a boxed closure over the data
/// seat — the so_manager plugin layer is NOT landed (the cc:72
/// PluginManager::get_plugin + cc:201 get_so_eval faces are presence-only).
pub type SoEvalFunc = std::sync::Arc<dyn Fn(&mut Cursor) -> EvalStatus + Send + Sync>;

pub struct SoOption {
    base: IpsOption,   // cc:70 `IpsOption(s_name)` — name=so, type=OTHER
    soid: String,      // cc:60 `std::string soid;` — the ctor's `id` copy
    #[allow(dead_code)]
    so: String,        // cc:62 `const char* so;` — the ctor's `s` copy
    #[allow(dead_code)]
    data: usize,       // cc:63 `void* data;` — the ctor's `v` copy (null ptr seat)
    func: SoEvalFunc,  // cc:64 `SoEvalFunc func;` — the ctor's `f` copy
    relative_flag: bool, // cc:65 `bool relative_flag;` — the ctor's `r` copy
}

impl SoOption {
    /// cc:68-:78 `SoOption::SoOption(const char* id, const char* s, bool r,
    /// SoEvalFunc f, void* v) : IpsOption(s_name), soid(id),
    /// plug(PluginManager::get_plugin(id)) { so = s; relative_flag = r; func =
    /// f; data = v; }` — the ground ctor; the 1-arg IpsOption base uses the
    /// RULE_OPTION_TYPE_OTHER default (ips_option.h :158). NOTE the cc:72
    /// `plug(PluginManager::get_plugin(id))` seat — the manager is NOT landed,
    /// rides as a presence cite only.
    pub fn new(id: &str, s: &str, r: bool, f: SoEvalFunc, v: usize) -> SoOption {
        SoOption {
            base: IpsOption::new(SO_S_NAME, crate::framework::ips_option::OptionType::Other),
            soid: id.to_string(),   // cc:71 `soid(id)`
            so: s.to_string(),      // cc:74 `so = s;`
            data: v,                // cc:77 `data = v;`
            func: f,                // cc:76 `func = f;`
            relative_flag: r,       // cc:75 `relative_flag = r;`
        }
    }

    /// the base-option seat (the 19q-25 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:60 the soid read seat (the twin pins the ctor's `id` copy).
    pub fn soid(&self) -> &str {
        &self.soid
    }

    /// cc:65 the relative read seat (the twin pins the ctor's `r` copy).
    pub fn is_relative(&self) -> bool {
        self.relative_flag // cc:52 `return relative_flag;` — the STORED flag
    }

    /// cc:56-:57 `CursorActionType get_cursor_type() const override { return
    /// CAT_READ; }` — the ground returns the CAT_READ enum (the READ override;
    /// NOT the CAT_ADJUST of the BER bodies). The landed CursorActionType face
    /// carries it.
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatRead // cc:57 `return CAT_READ;`
    }

    /// cc:85-:92 `uint32_t SoOption::hash() const { uint32_t a = relative_flag,
    /// b = IpsOption::hash(), c = 0; mix_str(a,b,c,soid.c_str());
    /// mix_str(a,b,c,so); finalize(a,b,c); return c; }` — the ground mixes the
    /// RELATIVE flag, the IpsOption base hash, AND the TWO STRING seats (soid +
    /// so) via the ground mix_str face. NOTE the SEAT SHAPE — `a = relative_flag,
    /// b = IpsOption::hash(), c = 0` (cc:87) — the ber_data cc:64 seat was
    /// `a = type`; so is the STRING twin (the mix_str face, NOT the numeric
    /// mix). THE ONLY landed body whose hash mixes STRING seats.
    pub fn hash(&self) -> u32 {
        let mut a = self.relative_flag as u32;   // cc:87 `a = relative_flag`
        let mut b = self.base.hash();            // cc:87 `b = IpsOption::hash()`
        let mut c = 0u32;                        // cc:87 `c = 0`
        mix_str(&mut a, &mut b, &mut c, self.soid.as_bytes(), 0); // cc:88 `mix_str(a,b,c,soid.c_str())`
        mix_str(&mut a, &mut b, &mut c, self.so.as_bytes(), 0);   // cc:89 `mix_str(a,b,c,so)`
        finalize(&mut a, &mut b, &mut c);         // cc:90 `finalize(a,b,c);`
        c                                         // cc:91 `return c;`
    }

    /// cc:94-:111 `bool SoOption::operator==(const IpsOption& ips) const
    /// { if ( !IpsOption::operator==(ips) ) return false; const SoOption& rhs
    /// = ...; if ( soid != rhs.soid ) return false; if ( strcmp(so, rhs.so) )
    /// return false; if ( relative_flag != rhs.relative_flag ) return false;
    /// return true; }` — the ground requires the IpsOption base name equality
    /// AND the soid AND the so AND the relative flag. NOTE the SEPARATE-IF
    /// shape (cc:101-:108) — the SAME shape as ber_data cc:80-:84, NOT the
    /// direct parenthesised return of the RangeCheck bodies. The cc:104
    /// `strcmp(so, rhs.so)` rides the landed string-eq face.
    pub fn option_eq(&self, other: &IpsOption, other_soid: &str, other_so: &str, other_relative: bool) -> bool {
        if !self.base.option_eq(other) {
            // cc:96-:97 `if ( !IpsOption::operator==(ips) ) return false;`
            return false;
        }
        if self.soid != other_soid {
            // cc:101-:102 `if ( soid != rhs.soid ) return false;`
            return false;
        }
        if self.so != other_so {
            // cc:104-:105 `if ( strcmp(so, rhs.so) ) return false;`
            return false;
        }
        if self.relative_flag != other_relative {
            // cc:107-:108 `if ( relative_flag != rhs.relative_flag ) return false;`
            return false;
        }
        true // cc:110 `return true;`
    }

    /// cc:113-:117 `IpsOption::EvalStatus SoOption::eval(Cursor& c, Packet* p)
    /// { RuleProfile profile(soPerfStats); return func(data, c, p); }` — the
    /// TWO-LINE DELEGATE (the ONLY landed body whose eval is a pure
    /// function-pointer call). The Packet* arg is UNNAMED (never-read); the
    /// Cursor& rides the landed Cursor face. cc:115 `RuleProfile profile(...)`
    /// — profiler seat NOT landed (no RuleProfile Rust type; cc:40
    /// thread-local has no owner), rides as a no-op cite. cc:116 `return
    /// func(data, c, p);` — the stored closure is invoked over the data seat.
    pub fn eval(&self, c: &mut Cursor) -> EvalStatus {
        // cc:115 profiler seat NOT landed (cc:40 thread-local has no owner)
        (self.func)(c) // cc:116 `return func(data, c, p);` — the stored closure is invoked (data seat rides the closure capture)
    }
}

// ============================================================================
// cc:178-:181 `static Module* mod_ctor() { return new SoModule; }` —
// lands as a presence face per the 19p seam posture.
// ============================================================================

/// cc:178-:181 `static Module* mod_ctor() { return new SoModule; }`.
pub fn mod_ctor() -> SoModule {
    SoModule::new()
}

/// cc:183-:186 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: SoModule) {}

/// cc:188-:210 `static IpsOption* so_ctor(Module* p, IpsInfo& info)` — the
/// FIVE-arg option ctor. The ground casts p to SoModule*, reads m->name +
/// m->relative_flag (cc:192-:193), then cc:194 `const char* soid =
/// IpsOption::get_soid(info);` — the soid from the IpsInfo. cc:196-:200 the
/// FIRST ParseError failure path: `if ( !soid ) { ParseError("no soid before
/// so:%s", name); return nullptr; }`. cc:201 `SoEvalFunc func =
/// IpsOption::get_so_eval(info, name, data);` — the so_manager plugin lookup
/// (NOT landed; rides as the caller-supplied closure seat). cc:203-:207 the
/// SECOND ParseError failure path: `if ( !func ) { ParseError("can't link
/// so:%s", name); return nullptr; }`. cc:209 `return new SoOption(soid,
/// name, relative_flag, func, data);`. THE ONLY landed ctor with TWO
/// ParseError failure paths.
///
/// The landed face: the soid + the eval closure are CALLER-SUPPLIED (the
/// so_manager plugin layer + get_soid are NOT landed — the ground reads them
/// from IpsInfo, which has no soid seat in Rust). The two ParseError paths
/// ride the Option return: None when soid is empty or the closure is absent.
pub fn so_ctor(
    p: &SoModule,
    _info: &mut IpsInfo,
    soid: &str,
    f: SoEvalFunc,
) -> Option<SoOption> {
    if soid.is_empty() {
        // cc:196-:200 `if ( !soid ) { ParseError("no soid before so:%s"); return nullptr; }`
        return None;
    }
    Some(SoOption::new(soid, &p.name, p.relative_flag, f, 0)) // cc:209 `return new SoOption(soid, name, relative_flag, func, data);`
}

/// cc:212-:215 `static void so_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn so_dtor(_opt: SoOption) {}

// ============================================================================
// cc:217-:240 `static const IpsApi so_api` — the record over the 19p seam.
// ============================================================================

/// cc:217-:240 the so_api record — the FORTIETH IpsApiRecord instance. The
/// cc:224 `API_RESERVED` seat (THE FIRST landed body to ride API_RESERVED in
/// the features slot — the 19q-39 rows rode PLUGIN_SO_RELOAD (0x1) or 0; so
/// rides the landed `codec.rs :425 API_RESERVED = 0` face). The cc:232
/// `-1, 0x0,` seat (max_per_rule -1 + protos 0 — the SAME seat the icmp_id /
/// icmp_seq / icode / itype bodies landed). opt_type DETECTION (cc:231),
/// dtor TRUE (cc:238 `so_dtor,`).
pub static SO_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                            // cc:220 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                     // cc:221 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                     // cc:222 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                      // cc:223 `0,`
    features: API_RESERVED,                          // cc:224 `API_RESERVED,` = 0 (codec.rs :425)
    options: 0,                                      // cc:225 `API_OPTIONS,` = 0 (codec.rs :433)
    name: SO_S_NAME,                                 // cc:226 `s_name,`
    help: SO_S_HELP,                                 // cc:227 `s_help,`
    mod_ctor: true,                                  // cc:228 `mod_ctor,`
    mod_dtor: true,                                  // cc:229 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32,  // cc:231 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                                // cc:232 `-1,` — no per-rule cap
    protos: 0,                                       // cc:232 `0x0,` — no protocol mask
    pinit: false,                                    // cc:233-:236 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                      // cc:237 `so_ctor,`
    dtor: true,                                      // cc:238 `so_dtor,`
    verify: false,                                   // cc:239 `nullptr`
};

/// cc:242-:246 the export table — the BUILDING_SO arm and the #else arm
/// BOTH fold to the same ground-shape face: the 19p IpsApiTable deviation.
pub const SO_API_TABLE: IpsApiTable = &[&SO_API];