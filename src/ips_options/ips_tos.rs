//! Port of snort3 src/ips_options/ips_tos.cc (198 L, md5
//! 5ba0a3f32d32e07bda6f3a8e5e55974d) — the THIRTIETH body of the
//! ips_options fleet campaign. tos mirrors the row-28 ttl shape over the
//! framework RangeCheck helper and reads the IP TOS field at packet runtime
//! (cc:87 `p->ptrs.ip_api.tos()`), where ttl read the IP TTL field. THE ONLY
//! ground body to read `p->ptrs.ip_api.tos()` (repo-wide grep of
//! ips_options/*.cc for `ip_api.tos()`: EXACTLY ONE hit, ips_tos.cc:87;
//! protocols/ip.h :114 `uint16_t tos() const`, ip.cc :92-:100 the resolver —
//! IAT_4 reads IP4Hdr::tos(), IAT_6 the IP6Hdr::tos(), else 0). THE ONLY
//! ground body whose eval runs `config.eval(p->ptrs.ip_api.tos())` through
//! RangeCheck (same grep: EXACTLY ONE hit, ips_tos.cc:87). The cc:84
//! `!p->ptrs.ip_api.is_ip()` gate is SHARED ground (ttl cc:81 gates the same
//! way) — NOT a first; the IP-header READ seat is the row-26 fragoffset
//! ordinal — NOT re-claimed. The `~range` / PT_INTERVAL param + the
//! RangeCheck-taking option ctor are also row-25 ack ordinals (cc:101 /
//! cc:154-:158) — NOT re-claimed. Record cc:179 DETECTION + cc:180 `-1, 0,`
//! protos NONE (the fragoffset/dsize/zero-pair posture). RANGE "0:255"
//! (cc:97, the tos-specific bound — shared with the itype ICMP-type ceiling).
//! Twin 15/15 (r01-r15), clippy 0/0.
//!
//! NOTE: ips_tos.h does NOT exist (the .cc is SELF-CONTAINED). The ground
//! cc:18 comment reads `ips_tag.cc author Russ Combs` — a copy-paste artifact
//! preserved verbatim (the 23 raw_data ground-artifact posture). The module
//! class is `TosModule` (cc:110) — NOT `IpTosModule` (the ground names it
//! literally; the IpTos* prefix stays on the OPTION class only, cc:37).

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
// cc:33 `#define s_name "tos"` + cc:107-:108 the MULTI-LINE `#define s_help`
// ============================================================================

/// cc:33 `#define s_name "tos"`.
pub const TOS_S_NAME: &str = "tos";

/// cc:107-:108 `#define s_help \` + `"rule option to check type of service field"`.
pub const TOS_S_HELP: &str = "rule option to check type of service field";

// ============================================================================
// cc:97 `#define RANGE "0:255"` — the tos-specific bound. The ground value
// syntax is min<>max (RcOp::Lg) / min<> / <>max / bare — NEVER min:min or
// min:max (the 20e range-syntax law). "0:255" is a BOUND (valid for set()),
// not a value. The u16 tos() field (ip.h :114) carries the 0..255 ceiling,
// so this CONVERGES with the itype ICMP-type ceiling but DIVERGES from the
// open-ended "0:" ack/id posture.
// ============================================================================

/// cc:97 `#define RANGE "0:255"`.
pub const TOS_RANGE: &str = "0:255";

// ============================================================================
// cc:99-:105 `static const Parameter s_params[]` — the positional-only
// `~range` INTERVAL parameter (cc:101) over the PT_MAX sentinel. The
// PT_INTERVAL param seat is the row-25 ack ordinal (cc:101) — NOT
// re-claimed. The ground rows are 5-field
// (name/type/range/default/help); the landed Parameter face
// (framework/parameter.rs, 16c) carries name/ptype/deflt only — the
// range+help slots stay deferred (deviation row 26). The PT_INTERVAL type
// rides the landed Type enum (parameter.rs :16). The cc:101 default is the
// cc:97 RANGE "0:255". The sentinel row matches module.rs NULL_PARAMS
// (name None, ptype PtMax, deflt None).
// ============================================================================

pub static TOS_S_PARAMS: [Parameter; 2] = [
    // cc:101-:102 `{ "~range", Parameter::PT_INTERVAL, RANGE, nullptr, "check if IP TOS is in given range" }`
    Parameter {
        name: Some("~range"),
        ptype: PtType::PtInterval,
        deflt: Some(TOS_RANGE), // cc:101 `RANGE` = "0:255" (default) — help deferred
    },
    // cc:104 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// EvalReadFace — the row-scoped packet read face the cc:84-:90 eval touches.
// The full snort::Packet / IpApi owners are NOT landed (the Packet OWNER
// NEVER lands before row 20 — tracer.rs :133 "cite-never-carry, NEVER
// forked"), so the eval rides a row-scoped read face: the cc:84
// `!p->ptrs.ip_api.is_ip()` gate and the cc:87 `ip_api.tos()` u16.
// ============================================================================

/// The row-scoped packet READ face the cc:84-:90 eval touches. is_ip
/// carries the cc:84 `if(!p->ptrs.ip_api.is_ip())` gate (protocols/ip.h :83
/// `inline bool is_ip() const` on IpApi — the ground calls the IpApi seat,
/// NOT packet.h :202's Packet::is_ip wrapper; the landed
/// packet_constraints.rs :48 cite posture `iat==IAT_4||iat==IAT_6`, NEVER
/// forked); tos carries the cc:87 `p->ptrs.ip_api.tos()` resolved u16
/// (protocols/ip.h :114 `uint16_t tos() const`, ip.cc :92-:100 the resolver).
#[derive(Debug, Default)]
pub struct TosEvalReadFace {
    pub is_ip: bool,  // cc:84 `p->ptrs.ip_api.is_ip()` (protocols/ip.h :83)
    pub tos: u16,     // cc:87 `p->ptrs.ip_api.tos()` (protocols/ip.h :114, u16)
}

// ============================================================================
// cc:110-:126 `class TosModule : public Module` — the embedded-base face
// (the 19a posture). The ground `TosModule() : Module(s_name, s_help,
// s_params)` (cc:113) rides Module::new_params; the cc:125 `RangeCheck
// data;` member is the set() write seat / ctor read seat. (No derive(Debug):
// the ground Module base does not carry a Debug face; the data seat is
// twin-pinned.)
// ============================================================================

pub struct TosModule {
    base: Module,
    /// cc:125 `RangeCheck data;` — the begin()/set() write seat the
    /// tos_ctor reads (the resolved TOS range the option's config copies).
    pub data: RangeCheck,
}

impl TosModule {
    /// cc:113 `TosModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:125 `data` default-constructs
    /// to the RangeCheck Default (op=Max, min=0, max=0 — range.rs :47).
    pub fn new() -> TosModule {
        TosModule {
            base: Module::new_params(TOS_S_NAME, TOS_S_HELP, Some(&TOS_S_PARAMS), false),
            data: RangeCheck::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:128-:132 `bool TosModule::begin(const char*, int, SnortConfig*) {
    /// data.init(); return true; }` — the ground RESETS the RangeCheck to
    /// the op=Max default on each rule begin. The ground ignores all three
    /// args; the landed face ignores them too (the _fqn/_idx underscore
    /// seats). (The row-25 ack begin() precedent — a begin() that writes a
    /// member; here the write is RangeCheck::init.)
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data.init(); // cc:130 `data.init();`
        true // cc:131 `return true;`
    }

    /// cc:134-:138 `bool TosModule::set(const char*, Value& v, SnortConfig*)
    /// { assert(v.is("~range")); return data.validate(v.get_string(),
    /// RANGE); }` — the param-bind write face. The ground const char* arg is
    /// UNREAD (the is()~range binding face); the SnortConfig* param UNNAMED
    /// (never-read posture). The assert rides debug_assert (the cd_geneve.rs
    /// :585 C-assert posture); the cc:137 validate() rides the landed
    /// RangeCheck::validate face (range.rs :306, Option<&[u8]> bound) over
    /// the cc:97 RANGE "0:255".
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~range"), "ips_tos.cc:136 C assert(v.is(\"~range\"))");
        self.data.validate(v.get_string(), Some(TOS_RANGE.as_bytes())) // cc:137
    }
}

/// clippy new_without_default: the cc:113 ctor has no arguments, so the
/// Default impl IS the ctor (ground `TosModule() : Module(...)`).
impl Default for TosModule {
    fn default() -> TosModule {
        TosModule::new()
    }
}

impl ModuleVirt for TosModule {
    /// cc:121-:122 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:118-:119 `ProfileStats* get_profile() const override { return
    /// &ipTosPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:35 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:35 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE (the js_data :139 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:115-:116 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:125 `data`
    // member, and the landed ModuleVirt::set is a &self face that CANNOT
    // carry a mutable write (sfdaq_module.rs :204 law; the cd_mpls.rs :266
    // precedent). Both write seats ride the INHERENT faces above — the trait
    // defaults are never reached by the tos write path.
}

// ============================================================================
// cc:37-:50 `class IpTosOption : public IpsOption` — the option whose ctor
// takes the module's RangeCheck (cc:40 `IpTosOption(const RangeCheck& c) :
// IpsOption(s_name), config(c) { }`). The RangeCheck-ctor seat is the
// row-25 ack ordinal (cc:154-:158) — NOT re-claimed. The ground overrides
// hash (cc:56), operator== (cc:67), and eval (cc:80); the landed IpsOption
// (ips_option.rs :56-:66) is a plain struct with INHERENT methods and NO
// trait virtuals, so the overrides ride as inherent faces on this struct.
// ============================================================================

pub struct IpTosOption {
    base: IpsOption,    // cc:40 `IpsOption(s_name)` — name=tos, type=OTHER
    config: RangeCheck, // cc:49 `RangeCheck config;` — the ctor's `c` copy
}

impl IpTosOption {
    /// cc:40-:41 `IpTosOption(const RangeCheck& c) : IpsOption(s_name),
    /// config(c) { }` — the ground ctor; the 1-arg IpsOption base uses the
    /// RULE_OPTION_TYPE_OTHER default (ips_option.h :158).
    pub fn new(config: RangeCheck) -> IpTosOption {
        IpTosOption {
            base: IpsOption::new(TOS_S_NAME, crate::framework::ips_option::OptionType::Other),
            config, // cc:40 `config(c)` — the module data copy
        }
    }

    /// the base-option seat (the 19q-25 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:49 the config RangeCheck read seat (the twin pins the ctor's
    /// `config(c)` copy through this face).
    pub fn config(&self) -> &RangeCheck {
        &self.config
    }

    /// cc:56-:65 `uint32_t IpTosOption::hash() const { uint32_t a =
    /// config.hash(); uint32_t b = IpsOption::hash(); uint32_t c = 0;
    /// mix(a,b,c); finalize(a,b,c); return c; }` — the ground combines the
    /// config RangeCheck hash with the IpsOption base hash via the ground
    /// mix/finalize faces (hash_key_operations.h). The landed faces:
    /// RangeCheck::hash (range.rs :344) + IpsOption::hash (ips_option.rs
    /// :83) + crate::hash::mix/finalize.
    pub fn hash(&self) -> u32 {
        let mut a = self.config.hash(); // cc:58 `config.hash()`
        let mut b = self.base.hash();   // cc:59 `IpsOption::hash()`
        let mut c = 0u32;               // cc:60 `uint32_t c = 0;`
        mix(&mut a, &mut b, &mut c);    // cc:62 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c); // cc:63 `finalize(a,b,c);`
        c // cc:64 `return c;`
    }

    /// cc:67-:74 `bool IpTosOption::operator==(const IpsOption& ips) const {
    /// if ( !IpsOption::operator==(ips) ) return false; const IpTosOption&
    /// rhs = static_cast<const IpTosOption&>(ips); return ( config ==
    /// rhs.config ); }` — the ground requires BOTH the IpsOption base name
    /// equality AND the config RangeCheck equality. NOTE the ground cc:73
    /// PARATHIZES the equality return (`return ( config == rhs.config );`)
    /// — the SAME parenthesised form as id cc:73, UNLIKE dsize cc:74 which
    /// does NOT (ground-verified with cat -A, the row-32 r08 lesson). The
    /// landed face rides IpsOption::option_eq (ips_option.rs :92) +
    /// RangeCheck's derived PartialEq (range.rs :11). The ground
    /// static_cast down-cast is NOT forked (the landed face takes the base
    /// option + its config).
    pub fn option_eq(&self, other: &IpsOption, other_config: &RangeCheck) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:69-:70 `if ( !IpsOption::operator==(ips) ) return false;`
        }
        self.config == *other_config // cc:73 `return ( config == rhs.config );` (the GROUND parenthesises the return)
    }

    /// cc:80-:91 `EvalStatus eval(Cursor&, Packet* p)` — reads the IP TOS
    /// field at packet runtime. The Packet / IpApi owners are NOT landed
    /// (row 20 law), so the runtime legs ride the TosEvalReadFace; the cc:82
    /// RuleProfile seat is a no-op cite. The cc:84 `!p->ptrs.ip_api.is_ip()`
    /// gate is SHARED ground (ttl cc:81 gates the same way) — NOT a first;
    /// the IP-header READ seat is the row-26 fragoffset ordinal — NOT
    /// re-claimed.
    pub fn eval(&self, _c: &mut Cursor, p: &TosEvalReadFace) -> EvalStatus {
        // cc:82 `RuleProfile profile(ipTosPerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:35 thread-local has no
        // owner), rides as a no-op cite.
        if !p.is_ip {
            // cc:84 `if(!p->ptrs.ip_api.is_ip())`
            return EvalStatus::NoMatch; // cc:85 `return NO_MATCH;`
        }
        let tos = p.tos as i64; // cc:87 `p->ptrs.ip_api.tos()` (u16 -> int64_t)
        if self.config.eval(tos) {
            // cc:87-:88 `if ( config.eval(...) ) return MATCH;`
            EvalStatus::Match
        } else {
            EvalStatus::NoMatch // cc:90 `return NO_MATCH;`
        }
    }
}

/// cc:144-:147 `static Module* mod_ctor() { return new TosModule; }` —
/// lands as a presence face per the 19p seam posture.
pub fn mod_ctor() -> TosModule {
    TosModule::new()
}

/// cc:149-:152 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: TosModule) {}

/// cc:154-:158 `static IpsOption* tos_ctor(Module* p, IpsInfo&)` — the
/// RangeCheck-taking option ctor (the row-25 ack ordinal seat, NOT
/// re-claimed). The ground casts p to TosModule*, then `return new
/// IpTosOption(m->data);` (cc:157). The ground IGNORES the IpsInfo&
/// (unnamed). The landed face returns Some(IpTosOption) carrying a COPY of
/// the module's data RangeCheck; the record slot rides ctor=true.
pub fn tos_ctor(p: &TosModule, _info: &mut IpsInfo) -> Option<IpTosOption> {
    Some(IpTosOption::new(p.data)) // cc:157 `return new IpTosOption(m->data);`
}

/// cc:160-:163 `static void tos_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn tos_dtor(_opt: IpTosOption) {}

// ============================================================================
// cc:165-:188 `static const IpsApi tos_api` — the record over the 19p seam.
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:172 the only feature bit the
/// tos record sets (0x1 per the 18c codec posture; the 19q-33 per-file
/// declaration precedent).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:165-:188 the tos_api record — the THIRTIETH IpsApiRecord instance.
/// It mirrors the row-26 fragoffset record in the -1 max_per_rule seat
/// (cc:180 `-1,` — UNLIMITED per-rule TOSs) and the PROTO_BIT__NONE protos
/// seat (cc:180 `0,`). opt_type DETECTION (cc:179), dtor TRUE (cc:186
/// `tos_dtor,`) match the 20a-33 DETECTION records.
pub static TOS_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:168 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:169 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:170 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:171 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:172 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:173 `API_OPTIONS,` = 0 (codec.rs :433)
    name: TOS_S_NAME,                               // cc:174 `s_name,`
    help: TOS_S_HELP,                               // cc:175 `s_help,`
    mod_ctor: true,                                 // cc:176 `mod_ctor,`
    mod_dtor: true,                                 // cc:177 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:179 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                               // cc:180 `-1,` — UNLIMITED per-rule TOSs
    protos: PROTO_BIT__NONE,                        // cc:180 `0,` = PROTO_BIT__NONE = 0
    pinit: false,                                   // cc:181-:184 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:185 `tos_ctor,`
    dtor: true,                                     // cc:186 `tos_dtor,`
    verify: false,                                  // cc:187 `nullptr`
};

/// cc:190-:198 the export table — the BUILDING_SO arm and the #else arm
/// BOTH fold to the same ground-shape face: the 19p IpsApiTable deviation.
pub const IPS_TOS_API_TABLE: IpsApiTable = &[&TOS_API];

/// cc:49 the config RangeCheck default seat, re-exported so the twin can pin
/// the ctor's `config(c)` copy against a fresh Default.
pub fn tos_default_config() -> RangeCheck {
    RangeCheck {
        op: RcOp::Max,
        min: 0,
        max: 0,
    }
}