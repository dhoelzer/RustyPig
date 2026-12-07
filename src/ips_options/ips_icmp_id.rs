//! Port of snort3 src/ips_options/ips_icmp_id.cc (224 L, md5
//! 73703b8f504cbd4c8c3a1f25fab0e710) — the THIRTY-THIRD body of the
//! ips_options fleet campaign. icmp_id is the FIRST landed option body to
//! gate eval on the ICMP TYPE before reading the ID field: eval (cc:100-:117)
//! checks `p->ptrs.icmph` (cc:104), then the cc:107-:110 four-way TYPE gate —
//! ICMP_ECHO (8) / ICMP_ECHOREPLY (0) OR the icmp::Icmp6Types::ECHO_REQUEST
//! (128) / ECHO_REPLY (129) casts — before `ntohs(p->ptrs.icmph->s_icmp_id)`
//! (cc:112, the idseq.id u16 at icmp4.h :155) rides config.eval (cc:113).
//! THE ONLY landed option body carrying BOTH a u16 ID seat AND the four-way
//! type gate (the sibling icmp_seq body cc:112-:117 shares the shape but has
//! not landed yet; icode/itype gate nothing — they read the resolved code/type
//! directly). NOT a first: RangeCheck + ~range/PT_INTERVAL param (the 19r-35
//! seat; RANGE "0:65535" cc:123 — the u16 ceiling, same as bufferlen
//! cc:101); `-1, PROTO_BIT__ICMP,` record seat (cc:206 — ack/dsize/icode/
//! itype already landed it); is_relative ABSENT (the base face rides); the
//! hash c=0 seat (icode cc:84 / itype precedent). RANGE "0:65535" rides the
//! landed RangeCheck validate/set range face (row 35 posture: the VALUE
//! syntax is "min<>max" for a single value; the RANGE default keeps ":").
use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__ICMP;
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, IpsApiRecord, IpsApiTable, IpsOption, PT_IPS_OPTION,
    RuleOptType, EvalStatus,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::range::RangeCheck;
use crate::framework::value::Value;
use crate::hash::{mix, finalize};

// ============================================================================
// cc:57 `#define s_name "icmp_id"`
// ============================================================================

/// cc:57 `#define s_name "icmp_id"`.
pub const ICMP_ID_S_NAME: &str = "icmp_id";

// ============================================================================
// cc:133-:134 `#define s_help \` + `"rule option to check ICMP ID"`
// ============================================================================

/// cc:133-:134 `#define s_help \` + `"rule option to check ICMP ID"`.
pub const ICMP_ID_S_HELP: &str = "rule option to check ICMP ID";

// ============================================================================
// cc:123 `#define RANGE "0:65535"` — the u16 ID ceiling (same RANGE as
// bufferlen cc:101; icmp_seq cc:137 will ride the same value).
// ============================================================================

/// cc:123 the `~range` param default (the u16 ID ceiling).
pub const ICMP_ID_RANGE: &str = "0:65535";

// ============================================================================
// cc:125-:131 `static const Parameter s_params[]` — the ~range INTERVAL row
// (cc:127-:128, default RANGE) + the PT_MAX sentinel (cc:130). The landed
// Parameter face (framework/parameter.rs, 16c) carries name/ptype/deflt only.
// ============================================================================

pub static ICMP_ID_S_PARAMS: [Parameter; 2] = [
    // cc:127-:128 `{ "~range", Parameter::PT_INTERVAL, RANGE, nullptr,
    //        "check if ICMP ID is in given range" }`
    Parameter {
        name: Some("~range"),
        ptype: PtType::PtInterval,
        deflt: Some(ICMP_ID_RANGE), // cc:127 `RANGE` default
    },
    // cc:130 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:94-:104 the row-scoped packet READ face (the icode/itype posture — the
// ground touches `p->ptrs.icmph` three faces: the cc:104 null gate, the
// cc:107-:110 type read, and the cc:112 s_icmp_id read). Declared HERE, not
// in a protocol module (src/protocols/ is NOT landed). The type face is the
// RAW icmp4 type byte (u8) — cc:107-:108 compare it to ICMP_ECHO (8) /
// ICMP_ECHOREPLY (0), and cc:109-:110 cast it to uint8_t and compare to the
// icmp6 ECHO_REQUEST (128) / ECHO_REPLY (129) enums. The id face is the
// idseq.id u16 (icmp4.h :131-:135, :155 `#define s_icmp_id
// icmp_hun.idseq.id`) — the cc:112 `ntohs(...)` network-order swap.
// ============================================================================

/// The icmp_id eval read face. icmp4.h :204-:214 ICMP_ECHOREPLY=0 /
/// ICMP_ECHO=8; icmp6.h :50-:51 ECHO_REQUEST=128 / ECHO_REPLY=129;
/// icmp4.h :155 `s_icmp_id` = idseq.id (u16, network order).
#[derive(Debug, Default)]
pub struct IcmpIdEvalReadFace {
    pub has_icmph: bool, // cc:104 `p->ptrs.icmph` null gate
    pub r#type: u8,      // cc:107-:110 the raw type byte (icmp4 u8 / icmp6 cast)
    pub id: u16,         // cc:112 `p->ptrs.icmph->s_icmp_id` (idseq.id, u16)
}

/// cc:112 `ntohs(...)` — the network-to-host u16 swap (big-endian wire order
/// -> host order). Rides the landed byte-swap face as a literal transcription.
pub fn ntohs(v: u16) -> u16 {
    v.swap_bytes() // big-endian wire -> host little-endian
}

// ============================================================================
// cc:125-:131 / cc:136-:152 `class IcmpIdModule : public Module` — the
// embedded-base face (the 19a posture). The ground `IcmpIdModule() :
// Module(s_name, s_help, s_params)` (cc:139); the cc:151 `RangeCheck data;`
// member is the set() write seat / ctor read seat.
// ============================================================================

pub struct IcmpIdModule {
    base: Module,
    /// cc:151 `RangeCheck data;` — the begin()/set() write seat the
    /// icmp_id_ctor reads (the resolved ID range the option's config copies).
    pub data: RangeCheck,
}

impl IcmpIdModule {
    /// cc:139 `IcmpIdModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; the cc:151 data member is
    /// RangeCheck::default().
    pub fn new() -> IcmpIdModule {
        IcmpIdModule {
            base: Module::new_params(ICMP_ID_S_NAME, ICMP_ID_S_HELP, Some(&ICMP_ID_S_PARAMS), false),
            data: RangeCheck::default(), // cc:151 `RangeCheck data;`
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:151 the data read seat (the twin pins the ctor copy through this face).
    pub fn range_data(&self) -> &RangeCheck {
        &self.data
    }

    /// cc:154-:158 `bool IcmpIdModule::begin(const char*, int,
    /// SnortConfig*) { data.init(); return true; }` — the ground RESETS the
    /// RangeCheck member on each rule begin. The ground ignores all three
    /// args; the landed face ignores them too.
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data = RangeCheck::default(); // cc:156 `data.init();` (RangeCheck default)
        true // cc:157 `return true;`
    }

    /// cc:160-:164 `bool IcmpIdModule::set(const char*, Value& v,
    /// SnortConfig*) { assert(v.is("~range")); return data.validate(v.get_string(),
    /// RANGE); }` — the ~range INTERVAL write. The ground const char* arg is
    /// UNREAD; the SnortConfig* param UNNAMED. The cc:162 `assert(v.is("~range"))`
    /// rides the landed debug_assert posture (ips_ack.cc:132 precedent). The
    /// cc:163 `v.get_string()` rides the landed Value face; RANGE cc:123 is
    /// the second arg (the default-range fallback).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~range"), "ips_icmp_id.cc:162 C assert(v.is(\"~range\"))");
        self.data.validate(v.get_string(), Some(ICMP_ID_RANGE.as_bytes())) // cc:163 `data.validate(v.get_string(), RANGE)`
    }
}

/// clippy new_without_default: the cc:139 ctor has no arguments, so the
/// Default impl IS the ctor (ground `IcmpIdModule() : Module(...)`).
impl Default for IcmpIdModule {
    fn default() -> IcmpIdModule {
        IcmpIdModule::new()
    }
}

impl ModuleVirt for IcmpIdModule {
    /// cc:147-:148 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:144-:145 `ProfileStats* get_profile() const override { return
    /// &icmpIdPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:59 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:59 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE (the js_data :139 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:141-:142 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:151 `data`
    // member, and the landed ModuleVirt::set is a &self face that CANNOT
    // carry a mutable write (sfdaq_module.rs :204 law; the cd_mpls.rs :266
    // precedent). Both write seats ride the INHERENT faces above — the trait
    // defaults are never reached by the icmp_id write path.
}

// ============================================================================
// cc:61-:74 `class IcmpIdOption : public IpsOption` — the option whose ctor
// takes the module's RangeCheck (cc:64 `IcmpIdOption(const RangeCheck& c) :
// IpsOption(s_name), config(c) { }`). The ground overrides hash (cc:80) and
// operator== (cc:91) and eval (cc:100). NO is_relative / get_cursor_type
// override rides (the base faces apply — UNLIKE ber_data). The landed
// IpsOption (ips_option.rs :56-:66) is a plain struct with INHERENT methods
// and NO trait virtuals.
// ============================================================================

pub struct IcmpIdOption {
    base: IpsOption,   // cc:64 `IpsOption(s_name)` — name=icmp_id, type=OTHER
    config: RangeCheck, // cc:73 `RangeCheck config;` — the ctor's `c` copy
}

impl IcmpIdOption {
    /// cc:64-:65 `IcmpIdOption(const RangeCheck& c) : IpsOption(s_name),
    /// config(c) { }` — the ground ctor; the 1-arg IpsOption base uses the
    /// RULE_OPTION_TYPE_OTHER default (ips_option.h :158).
    pub fn new(c: RangeCheck) -> IcmpIdOption {
        IcmpIdOption {
            base: IpsOption::new(ICMP_ID_S_NAME, crate::framework::ips_option::OptionType::Other),
            config: c, // cc:64 `config(c)`
        }
    }

    /// the base-option seat (the 19q-25 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:73 the config read seat (the twin pins the ctor's `c` copy).
    pub fn range_config(&self) -> &RangeCheck {
        &self.config
    }

    /// cc:80-:89 `uint32_t IcmpIdOption::hash() const { uint32_t a =
    /// config.hash(); uint32_t b = IpsOption::hash(); uint32_t c = 0;
    /// mix(a,b,c); finalize(a,b,c); return c; }` — the ground combines the
    /// RangeCheck config hash with the IpsOption base hash via the ground
    /// mix/finalize faces. NOTE the cc:82 `uint32_t a = config.hash();` —
    /// the config hash rides the a seat (the SAME a-seat shape as bufferlen
    /// cc:66 / dsize / id / tos; ber_data cc:64 was the type-member outlier).
    pub fn hash(&self) -> u32 {
        let mut a = self.config.hash(); // cc:82 `a = config.hash()`
        let mut b = self.base.hash();   // cc:83 `b = IpsOption::hash()`
        let mut c = 0;                  // cc:84 `c = 0`
        mix(&mut a, &mut b, &mut c);        // cc:86 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c);   // cc:87 `finalize(a,b,c);`
        c // cc:88 `return c;`
    }

    /// cc:91-:98 `bool IcmpIdOption::operator==(const IpsOption& ips) const
    /// { if ( !IpsOption::operator==(ips) ) return false; const
    /// IcmpIdOption& rhs = static_cast<const IcmpIdOption&>(ips); return (
    /// config == rhs.config ); }` — the ground requires the IpsOption base
    /// name equality AND the RangeCheck config equality. NOTE the cc:97
    /// `return ( config == rhs.config );` form — a DIRECT parenthesised
    /// return (the SAME shape as itype/icode, NOT the separate-if of ber_data
    /// cc:79 or the bufferlen compound).
    pub fn option_eq(&self, other: &IpsOption, other_config: &RangeCheck) -> bool {
        if !self.base.option_eq(other) {
            // cc:93-:94 `if ( !IpsOption::operator==(ips) ) return false;`
            return false;
        }
        self.config == *other_config // cc:97 `return ( config == rhs.config );`
    }

    /// cc:100-:117 `IpsOption::EvalStatus IcmpIdOption::eval(Cursor&,
    /// Packet* p)` — the ID-gated eval. The Cursor& arg is UNNAMED
    /// (never-read); the Packet* rides the IcmpIdEvalReadFace. THE HEADLINE
    /// FACE: cc:104 `if (!p->ptrs.icmph) return NO_MATCH;` — the null gate.
    /// cc:107-:110 the four-way TYPE gate — ICMP_ECHO (8) / ICMP_ECHOREPLY
    /// (0) OR the uint8_t-cast icmp6 ECHO_REQUEST (128) / ECHO_REPLY (129).
    /// cc:112 `uint16_t icmp_id = ntohs(p->ptrs.icmph->s_icmp_id);` — the
    /// idseq.id u16 (icmp4.h :155) network-order swap. cc:113 `if (
    /// config.eval( icmp_id ) ) return MATCH;`. cc:116 `return NO_MATCH;`.
    pub fn eval(&self, _c: &mut Cursor, p: &IcmpIdEvalReadFace) -> EvalStatus {
        // cc:102 `RuleProfile profile(icmpIdPerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:59 thread-local has no
        // owner), rides as a no-op cite.
        if !p.has_icmph {
            // cc:104 `if (!p->ptrs.icmph)`
            return EvalStatus::NoMatch; // cc:105 `return NO_MATCH;`
        }

        // cc:107-:110 the four-way TYPE gate: ICMP_ECHO (8) / ICMP_ECHOREPLY
        // (0) OR the uint8_t-cast icmp6 ECHO_REQUEST (128) / ECHO_REPLY (129).
        let is_echo = p.r#type == ICMP_ECHO
            || p.r#type == ICMP_ECHOREPLY
            || p.r#type == ICMP6_ECHO_REQUEST
            || p.r#type == ICMP6_ECHO_REPLY;

        if is_echo {
            let icmp_id = ntohs(p.id) as i64; // cc:112 `uint16_t icmp_id = ntohs(...)`
            if self.config.eval(icmp_id) {
                // cc:113 `if ( config.eval( icmp_id ) )`
                return EvalStatus::Match; // cc:114 `return MATCH;`
            }
        }
        EvalStatus::NoMatch // cc:116 `return NO_MATCH;`
    }
}

// ============================================================================
// ICMP type constants (ground icmp4.h :204-:214, icmp6.h :50-:51).
// ============================================================================

/// icmp4.h :205 `constexpr uint8_t ICMP_ECHOREPLY = 0;`
pub const ICMP_ECHOREPLY: u8 = 0;
/// icmp4.h :214 `constexpr uint8_t ICMP_ECHO = 8;`
pub const ICMP_ECHO: u8 = 8;
/// icmp6.h :50 `ECHO_REQUEST = 128,` (icmp::Icmp6Types)
pub const ICMP6_ECHO_REQUEST: u8 = 128;
/// icmp6.h :51 `ECHO_REPLY = 129,` (icmp::Icmp6Types)
pub const ICMP6_ECHO_REPLY: u8 = 129;

// ============================================================================
// cc:170-:173 `static Module* mod_ctor() { return new IcmpIdModule; }` —
// lands as a presence face per the 19p seam posture.
// ============================================================================

/// cc:170-:173 `static Module* mod_ctor() { return new IcmpIdModule; }`.
pub fn mod_ctor() -> IcmpIdModule {
    IcmpIdModule::new()
}

/// cc:175-:178 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: IcmpIdModule) {}

/// cc:180-:184 `static IpsOption* icmp_id_ctor(Module* p, IpsInfo&)` — the
/// RangeCheck-taking option ctor. The ground casts p to IcmpIdModule*, then
/// `return new IcmpIdOption(m->data);` (cc:183). The ground IGNORES the
/// IpsInfo& (unnamed). The landed face returns Some(IcmpIdOption) carrying
/// a COPY of the module's data member; the record slot rides ctor=true.
pub fn icmp_id_ctor(p: &IcmpIdModule, _info: &mut IpsInfo) -> Option<IcmpIdOption> {
    Some(IcmpIdOption::new(p.data)) // cc:183 `return new IcmpIdOption(m->data);`
}

/// cc:186-:189 `static void icmp_id_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn icmp_id_dtor(_opt: IcmpIdOption) {}

// ============================================================================
// cc:191-:214 `static const IpsApi icmp_id_api` — the record over the 19p seam.
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:198 the only feature bit the
/// icmp_id record sets (0x1 per the 18c codec posture; the 19q-36 per-file
/// declaration precedent).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:191-:214 the icmp_id_api record — the THIRTY-THIRD IpsApiRecord
/// instance. The cc:206 `-1, PROTO_BIT__ICMP,` seat (max_per_rule UNLIMITED
/// -1 + the icmp protocol mask — the SAME seat ack/dsize/icode/itype landed;
/// ber_data cc:193 was the `0, 0,` outlier). opt_type DETECTION (cc:205),
/// dtor TRUE (cc:212 `icmp_id_dtor,`).
pub static ICMP_ID_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                            // cc:194 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                     // cc:195 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                     // cc:196 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                      // cc:197 `0,`
    features: PLUGIN_SO_RELOAD,                      // cc:198 `PLUGIN_SO_RELOAD,`
    options: 0,                                      // cc:199 `API_OPTIONS,` = 0 (codec.rs :433)
    name: ICMP_ID_S_NAME,                            // cc:200 `s_name,`
    help: ICMP_ID_S_HELP,                            // cc:201 `s_help,`
    mod_ctor: true,                                  // cc:202 `mod_ctor,`
    mod_dtor: true,                                  // cc:203 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32,  // cc:205 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                                // cc:206 `-1,` — UNLIMITED per-rule ID checks
    protos: PROTO_BIT__ICMP,                         // cc:206 `PROTO_BIT__ICMP,` (sibling icmp mask)
    pinit: false,                                    // cc:207-:210 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                      // cc:211 `icmp_id_ctor,`
    dtor: true,                                      // cc:212 `icmp_id_dtor,`
    verify: false,                                   // cc:213 `nullptr`
};

/// cc:216-:224 the export table — the BUILDING_SO arm and the #else arm
/// BOTH fold to the same ground-shape face: the 19p IpsApiTable deviation.
pub const ICMP_ID_API_TABLE: IpsApiTable = &[&ICMP_ID_API];