//! Port of snort3 src/ips_options/ips_luajit.cc (254 L, md5
//! 8d10fe9048e9a73de4f4a46886311555) — the FORTY-FIRST body of the
//! ips_options fleet campaign. luajit is the LUA-SCRIPT detection body: its
//! module ctor takes a PLUGIN KEY (cc:75 `LuaJitModule(const char* name) :
//! Module(name, s_help, s_params)`), its set() rides the QUOTED-STRING face
//! (cc:101 `args = v.get_unquoted_string();`), and its option ctor (cc:131)
//! builds a per-thread Lua state vector. THE ONLY landed body whose module
//! ctor TAKES A NAME argument (cc:75 — the 19a-40 module ctors were all
//! no-arg; luajit rides the PluginManager::get_current_plugin key cc:203).
//! THE ONLY landed body riding the "~" BARE-KEY param (cc:63 `{"~",
//! Parameter::PT_STRING, ...}` — the row-40 so cc:125 was `~func`, the named
//! twin; the bare `~` is UNIQUE). THE ONLY landed body whose hash mixes the
//! CONFIG STRING seat via mix_str (cc:153 `mix_str(a,b,c,config.c_str())` —
//! the row-40 so cc:88-:89 mixed TWO string seats soid+so; luajit mixes ONE
//! config seat). THE ONLY landed body with a FREE-FUNCTION export shape —
//! cc:254 `const IpsApi* ips_luajit = &ips_lua_api;` (a POINTER, NOT the
//! `const BaseApi* ips_x[]` array of the 19p-40 rows). CAT_READ override
//! cc:121 (the READ seat, shared with row-40 so). The record cc:238 rides
//! the "tbd" NAME + cc:239 help + cc:244 `-1, PROTO_BIT__TCP,` seat.
//! Option class LuaJitOption (cc:109), module class LuaJitModule (cc:72).
//! No ground header artifact (ips_luajit.h does NOT exist).
use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__TCP;
use crate::framework::codec::API_RESERVED;
use crate::framework::cursor::Cursor;
use crate::framework::ips_option::{
    IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, IpsApiRecord, IpsApiTable, IpsOption, PT_IPS_OPTION,
    RuleOptType, CursorActionType, EvalStatus,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix_str};

// ============================================================================
// cc:43 `#define opt_eval "eval"` — the Lua global the eval fetches.
// ============================================================================

/// cc:43 `#define opt_eval "eval"`.
pub const LUAJIT_OPT_EVAL: &str = "eval";

// ============================================================================
// cc:69-:70 `#define s_help "rule option for detecting with Lua scripts"`
// ============================================================================

/// cc:69-:70 `#define s_help "rule option for detecting with Lua scripts"`.
pub const LUAJIT_S_HELP: &str = "rule option for detecting with Lua scripts";

// ============================================================================
// cc:61-:67 `static const Parameter s_params[]` — the "~" BARE-KEY STRING row
// (cc:63-:64) + the PT_MAX sentinel (cc:66). THE ONLY landed body with the
// bare "~" param (the row-40 so cc:125 was the named `~func`).
// ============================================================================

pub static LUAJIT_S_PARAMS: [Parameter; 2] = [
    // cc:63-:64 `{ "~", Parameter::PT_STRING, nullptr, nullptr,
    //        "LuaJIT arguments" }`
    Parameter {
        name: Some("~"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:66 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:72-:89 `class LuaJitModule : public Module` — the embedded-base face
// (the 19a posture). THE ONLY landed module ctor that TAKES A NAME argument:
// cc:75 `LuaJitModule(const char* name) : Module(name, s_help, s_params)`.
// The cc:88 member is the set() write seat.
// ============================================================================

pub struct LuaJitModule {
    base: Module,
    /// cc:88 `std::string args;` — the set() write seat the ctor reads (~).
    pub args: String,
}

impl LuaJitModule {
    /// cc:75-:76 `LuaJitModule(const char* name) : Module(name, s_help,
    /// s_params) { }` — the ground ctor TAKES the name; the 19a-40 module
    /// ctors were all no-arg. The cc:88 member rides its declared default
    /// (args="").
    pub fn new(name: &str) -> LuaJitModule {
        // The ground cc:75 rides `Module(name, s_help, s_params)` — the base
        // stores the char* verbatim (h:274). The landed base field is
        // &'static str (module.rs :279), so the runtime key leaks into 'static
        // (the snort_strdup cc:133 posture; the leak is the 19p string-seat
        // deviation — the module dtor never frees the base name).
        LuaJitModule {
            base: Module::new_params(
                Box::leak(name.to_string().into_boxed_str()),
                LUAJIT_S_HELP,
                Some(&LUAJIT_S_PARAMS),
                false,
            ),
            args: String::new(), // cc:88 `std::string args;`
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:91-:95 `bool LuaJitModule::begin(const char*, int, SnortConfig*)
    /// { args.clear(); return true; }` — the ground RESETS the member on each
    /// rule begin. The ground ignores all three args; the landed face ignores
    /// them too.
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.args.clear(); // cc:93 `args.clear();`
        true               // cc:94 `return true;`
    }

    /// cc:97-:103 `bool LuaJitModule::set(const char*, Value& v, SnortConfig*)
    /// { args = v.get_unquoted_string(); return true; }` — the SINGLE-param
    /// write riding the QUOTED-STRING face (cc:101 `args =
    /// v.get_unquoted_string();` — strips enclosing quotes; the row-40 so
    /// cc:166 was the plain get_string). The ground const char* arg is UNREAD;
    /// the SnortConfig* param UNNAMED. The ground ALWAYS returns true (cc:102)
    /// — no assert.
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        self.args = v.get_unquoted_string(); // cc:101 `args = v.get_unquoted_string();`
        true // cc:102 `return true;`
    }
}

impl ModuleVirt for LuaJitModule {
    /// cc:84-:85 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:81-:82 `ProfileStats* get_profile() const override { return
    /// &luaIpsPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:41 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:41 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE (the js_data :139 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:78-:79 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:88 member,
    // and the landed ModuleVirt::set is a &self face that CANNOT carry a
    // mutable write (sfdaq_module.rs :204 law; the cd_mpls.rs :266 precedent).
    // Both write seats ride the INHERENT faces above — the trait defaults are
    // never reached by the luajit write path.
}

// ============================================================================
// cc:109-:129 `class LuaJitOption : public IpsOption` — the Lua-script option
// whose ctor takes a name + chunk + module (cc:112) and whose eval (cc:171)
// fetches the Lua global `eval` + pcalls it. The ground overrides hash (cc:150),
// operator== (cc:158), eval (cc:171), get_cursor_type (cc:120-:121, CAT_READ).
// ============================================================================

pub struct LuaJitOption {
    base: IpsOption,   // cc:133 `IpsOption((my_name = snort_strdup(name)))` — name=the key
    config: String,    // cc:126 `std::string config;` — "args = { " + mod->args + "}"
    name: String,      // cc:128 `char* my_name;` — the snort_strdup'd key (cc:133)
}

impl LuaJitOption {
    /// cc:131-:143 `LuaJitOption::LuaJitOption(const char* name,
    /// std::string& chunk, LuaJitModule* mod) : IpsOption((my_name =
    /// snort_strdup(name))), config("args = { " + mod->args + "}")` — the
    /// ground ctor; the 1-arg IpsOption base uses the RULE_OPTION_TYPE_OTHER
    /// default (ips_option.h :158). NOTE the cc:133 config BUILD — the ground
    /// wraps the module's args in an `args = { ... }` Lua table literal. The
    /// cc:135-:142 per-thread Lua state vector (states.reserve + emplace_back
    /// plus init_chunk) is the LuaJIT plugin layer — NOT landed (rides as a
    /// presence cite; the states vector has no Rust owner).
    pub fn new(name: &str, mod_args: &str) -> LuaJitOption {
        LuaJitOption {
            base: IpsOption::new(leak_name(name), crate::framework::ips_option::OptionType::Other),
            config: format!("args = {{ {} }}", mod_args), // cc:133 `config("args = { " + mod->args + "}")`
            name: name.to_string(),                       // cc:128/133 `my_name = snort_strdup(name)`
        }
    }

    /// the base-option seat (the 19q-25 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:126 the config read seat (the twin pins the cc:133 build).
    pub fn config(&self) -> &str {
        &self.config
    }

    /// cc:128 the name read seat (the twin pins the cc:133 snort_strdup).
    pub fn my_name(&self) -> &str {
        &self.name
    }

    /// cc:120-:121 `CursorActionType get_cursor_type() const override { return
    /// CAT_READ; }` — the ground returns the CAT_READ enum (the READ seat,
    /// shared with row-40 so cc:57). The landed CursorActionType face carries it.
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatRead // cc:121 `return CAT_READ;`
    }

    /// cc:150-:156 `uint32_t LuaJitOption::hash() const { uint32_t a =
    /// IpsOption::hash(), b = 0, c = 0; mix_str(a,b,c,config.c_str());
    /// finalize(a,b,c); return c; }` — the ground mixes the IpsOption base
    /// hash AND the CONFIG STRING seat via the ground mix_str face. NOTE the
    /// SEAT SHAPE — `a = IpsOption::hash(), b = 0, c = 0` (cc:152) — the row-40
    /// so cc:87 seat was `a = relative_flag, b = IpsOption::hash(), c = 0`;
    /// luajit rides the BASE hash on the a seat and mixes ONE config string.
    /// THE ONLY landed body whose hash mixes a single CONFIG seat.
    pub fn hash(&self) -> u32 {
        let mut a = self.base.hash();            // cc:152 `a = IpsOption::hash()`
        let mut b = 0u32;                        // cc:152 `b = 0`
        let mut c = 0u32;                        // cc:152 `c = 0`
        mix_str(&mut a, &mut b, &mut c, self.config.as_bytes(), 0); // cc:153 `mix_str(a,b,c,config.c_str())`
        finalize(&mut a, &mut b, &mut c);         // cc:154 `finalize(a,b,c);`
        c                                         // cc:155 `return c;`
    }

    /// cc:158-:169 `bool LuaJitOption::operator==(const IpsOption& ips) const
    /// { if ( !IpsOption::operator==(ips) ) return false; const LuaJitOption&
    /// rhs = ...; if ( config != rhs.config ) return false; return true; }` —
    /// the ground requires the IpsOption base name equality AND the config
    /// string. NOTE the SEPARATE-IF shape (cc:165-:166) — the SAME shape as
    /// ber_data/so, NOT the direct parenthesised return of the RangeCheck bodies.
    pub fn option_eq(&self, other: &IpsOption, other_config: &str) -> bool {
        if !self.base.option_eq(other) {
            // cc:160-:161 `if ( !IpsOption::operator==(ips) ) return false;`
            return false;
        }
        if self.config != other_config {
            // cc:165-:166 `if ( config != rhs.config ) return false;`
            return false;
        }
        true // cc:168 `return true;`
    }

    /// cc:171-:195 `IpsOption::EvalStatus LuaJitOption::eval(Cursor& c,
    /// Packet*)` — the Lua-script eval. The Packet* arg is UNNAMED (never-read);
    /// the Cursor& rides the landed Cursor face. cc:173 `RuleProfile profile(...)`
    /// — profiler seat NOT landed (no RuleProfile Rust type; cc:41 thread-local
    /// has no owner), rides as a no-op cite. cc:175 `cursor = &c;` — the
    /// thread-local cursor seat (cc:45) is NOT landed. cc:178-:193 the Lua
    /// state vector (states[get_instance_id()] + ManageStack + lua_getglobal +
    /// lua_pcall + lua_toboolean) is the LuaJIT plugin layer — NOT landed; the
    /// eval rides as the presence seat (the verdict is the caller's closure).
    pub fn eval(&self, _c: &mut Cursor) -> EvalStatus {
        // cc:173-:193 the LuaJIT plugin layer is NOT landed: the cc:45
        // thread-local cursor, the cc:127 states vector, the cc:179 ManageStack,
        // and the cc:181-:193 lua_getglobal/lua_pcall/lua_toboolean faces all
        // have NO Rust owner. The verdict rides the caller (the record ctor seat).
        EvalStatus::NoMatch // the un-landed Lua eval default NO_MATCH (cc:193)
    }
}

/// cc:133 `my_name = snort_strdup(name)` — the ground snort_dups the key into
/// a `char*`. The landed face rides a leaked &'static str (the snort_free cc:147
/// dtor face has no Rust owner; the leak posture is the 19p string-seat deviation).
fn leak_name(name: &str) -> &'static str {
    Box::leak(name.to_string().into_boxed_str())
}

// ============================================================================
// cc:201-:205 `static Module* mod_ctor()` — the KEY-TAKING module ctor. The
// ground cc:203 `const char* key = PluginManager::get_current_plugin();` then
// cc:204 `return new LuaJitModule(key);`. THE ONLY landed mod_ctor that reads
// a plugin key. The manager is NOT landed; the key rides the caller seat.
// ============================================================================

/// cc:201-:205 `static Module* mod_ctor() { const char* key =
/// PluginManager::get_current_plugin(); return new LuaJitModule(key); }`.
pub fn mod_ctor(key: &str) -> LuaJitModule {
    LuaJitModule::new(key) // cc:204 `return new LuaJitModule(key);`
}

/// cc:207-:210 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: LuaJitModule) {}

/// cc:212-:222 `static IpsOption* opt_ctor(Module* m, struct IpsInfo&)` — the
/// chunk-taking option ctor. The ground cc:214 `const char* key =
/// IpsManager::get_option_keyword();` then cc:215 `std::string* chunk =
/// ScriptManager::get_chunk(key);` then cc:217-:218 `if ( !chunk ) return
/// nullptr;` — the chunk-null gate. cc:220-:221 `LuaJitModule* mod = ...;
/// return new LuaJitOption(key, *chunk, mod);`. The IpsManager + ScriptManager
/// faces are NOT landed; the key + chunk ride the caller seat.
pub fn opt_ctor(m: &LuaJitModule, chunk: &str) -> Option<LuaJitOption> {
    if chunk.is_empty() {
        // cc:217-:218 `if ( !chunk ) return nullptr;`
        return None;
    }
    // cc:220-:221 `LuaJitModule* mod = ...; return new LuaJitOption(key, *chunk, mod);`
    // — the key rides the module's stored name seat (Option<&'static str>,
    // module.rs :279/:307); the None seat can't occur (the ctor always sets it).
    Some(LuaJitOption::new(m.base.get_name().unwrap_or(""), &m.args))
}

/// cc:224-:227 `static void opt_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn opt_dtor(_opt: LuaJitOption) {}

// ============================================================================
// cc:229-:252 `const IpsApi ips_lua_api` — the record over the 19p seam.
// ============================================================================

/// cc:229-:252 the ips_lua_api record — the FORTY-FIRST IpsApiRecord instance.
/// The cc:236 `API_RESERVED` seat (shared with row-40 so cc:224). The cc:238
/// `"tbd"` NAME (THE ONLY landed record riding a LITERAL "tbd" name — the
/// 19p-40 rows rode the s_name static) + cc:239 help. The cc:244 `-1,
/// PROTO_BIT__TCP,` seat (max_per_rule -1 + protos TCP — the SAME TCP mask the
/// row-1 ack cc:176 landed). opt_type DETECTION (cc:243), dtor TRUE (cc:250
/// `opt_dtor,`).
pub static LUAJIT_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                            // cc:232 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                     // cc:233 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                     // cc:234 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                      // cc:235 `0,`
    features: API_RESERVED,                          // cc:236 `API_RESERVED,` = 0 (codec.rs :425)
    options: 0,                                      // cc:237 `API_OPTIONS,` = 0 (codec.rs :433)
    name: "tbd",                                     // cc:238 `"tbd",` — THE ONLY landed literal-tbd name
    help: "Lua JIT script for IPS rule option",      // cc:239 `"Lua JIT script for IPS rule option",`
    mod_ctor: true,                                  // cc:240 `mod_ctor,`
    mod_dtor: true,                                  // cc:241 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32,  // cc:243 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                                // cc:244 `-1,` — no per-rule cap
    protos: PROTO_BIT__TCP,                          // cc:244 `PROTO_BIT__TCP,` = 0x2
    pinit: false,                                    // cc:245-:248 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                      // cc:249 `opt_ctor,`
    dtor: true,                                      // cc:250 `opt_dtor,`
    verify: false,                                   // cc:251 `nullptr`
};

/// cc:254 `const IpsApi* ips_luajit = &ips_lua_api;` — THE ONLY landed export
/// that is a POINTER, NOT the `const BaseApi* ips_x[]` array of the 19p-40
/// rows. The landed face folds to the 19p IpsApiTable deviation (the slice
/// length carries the ground's single entry + nullptr).
pub const LUAJIT_API_TABLE: IpsApiTable = &[&LUAJIT_API];