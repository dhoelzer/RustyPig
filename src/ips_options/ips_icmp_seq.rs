//! Port of snort3 src/ips_options/ips_icmp_seq.cc (225 L, md5
//! 9d4c994f15a8ce5db22a376d4bd0845a) — the THIRTY-FOURTH body of the
//! ips_options fleet campaign. icmp_seq is the SIBLING of the row-37 icmp_id
//! body: a line-for-line twin that reads the SEQUENCE seat instead of the ID
//! seat. eval (cc:100-:118) checks `p->ptrs.icmph` (cc:104), runs the SAME
//! cc:107-:110 four-way TYPE gate — ICMP_ECHO (8) / ICMP_ECHOREPLY (0) OR
//! icmp::Icmp6Types::ECHO_REQUEST (128) / ECHO_REPLY (129) — then
//! `ntohs(p->ptrs.icmph->s_icmp_seq)` (cc:112, the idseq.seq u16 at
//! icmp4.h :156) rides config.eval (cc:114). NOT a first of anything: the
//! four-way type gate is SHARED with the landed icmp_id body (row 37); the
//! u16 seat is the seq twin of the landed id seat; RangeCheck +
//! ~range/PT_INTERVAL + RANGE "0:65535" (cc:124) + `-1, PROTO_BIT__ICMP,`
//! (cc:207) are the row-37 seats. The ONLY genuinely new face is the seq
//! read (s_icmp_seq) — everything else duplicates the row-37 transcription.
//! Option class IcmpSeqOption (cc:61), module class IcmpSeqModule (cc:137).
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
// cc:57 `#define s_name "icmp_seq"`
// ============================================================================

/// cc:57 `#define s_name "icmp_seq"`.
pub const ICMP_SEQ_S_NAME: &str = "icmp_seq";

// ============================================================================
// cc:134-:135 `#define s_help \` + `"rule option to check ICMP sequence number"`
// ============================================================================

/// cc:134-:135 `#define s_help \` + `"rule option to check ICMP sequence number"`.
pub const ICMP_SEQ_S_HELP: &str = "rule option to check ICMP sequence number";

// ============================================================================
// cc:124 `#define RANGE "0:65535"` — the u16 seq ceiling (same RANGE as
// icmp_id cc:123 and bufferlen cc:101).
// ============================================================================

/// cc:124 the `~range` param default (the u16 seq ceiling).
pub const ICMP_SEQ_RANGE: &str = "0:65535";

// ============================================================================
// cc:126-:132 `static const Parameter s_params[]` — the ~range INTERVAL row
// (cc:128-:129, default RANGE) + the PT_MAX sentinel (cc:131). The landed
// Parameter face (framework/parameter.rs, 16c) carries name/ptype/deflt only.
// ============================================================================

pub static ICMP_SEQ_S_PARAMS: [Parameter; 2] = [
    // cc:128-:129 `{ "~range", Parameter::PT_INTERVAL, RANGE, nullptr,
    //        "check if ICMP sequence number is in given range" }`
    Parameter {
        name: Some("~range"),
        ptype: PtType::PtInterval,
        deflt: Some(ICMP_SEQ_RANGE), // cc:128 `RANGE` default
    },
    // cc:131 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:94-:104 the row-scoped packet READ face (the row-37 posture — the
// ground touches `p->ptrs.icmph` three faces: the cc:104 null gate, the
// cc:107-:110 type read, and the cc:112 s_icmp_seq read). Declared HERE, not
// in a protocol module (src/protocols/ is NOT landed). The type face is the
// RAW icmp4 type byte (u8) — cc:107-:108 compare it to ICMP_ECHO (8) /
// ICMP_ECHOREPLY (0), and cc:109-:110 cast it to uint8_t and compare to the
// icmp6 ECHO_REQUEST (128) / ECHO_REPLY (129) enums. The seq face is the
// idseq.seq u16 (icmp4.h :131-:135, :156 `#define s_icmp_seq
// icmp_hun.idseq.seq`) — the cc:112 `ntohs(...)` network-order swap.
// ============================================================================

/// The icmp_seq eval read face. icmp4.h :204-:214 ICMP_ECHOREPLY=0 /
/// ICMP_ECHO=8; icmp6.h :50-:51 ECHO_REQUEST=128 / ECHO_REPLY=129;
/// icmp4.h :156 `s_icmp_seq` = idseq.seq (u16, network order).
#[derive(Debug, Default)]
pub struct IcmpSeqEvalReadFace {
    pub has_icmph: bool, // cc:104 `p->ptrs.icmph` null gate
    pub r#type: u8,      // cc:107-:110 the raw type byte (icmp4 u8 / icmp6 cast)
    pub seq: u16,        // cc:112 `p->ptrs.icmph->s_icmp_seq` (idseq.seq, u16)
}

/// cc:112 `ntohs(...)` — the network-to-host u16 swap (big-endian wire order
/// -> host order). Rides the landed byte-swap face as a literal transcription
/// (the row-37 icmp_id face; the seq twin shares the swap).
pub fn ntohs(v: u16) -> u16 {
    v.swap_bytes() // big-endian wire -> host little-endian
}

// ============================================================================
// cc:126-:132 / cc:137-:153 `class IcmpSeqModule : public Module` — the
// embedded-base face (the 19a posture). The ground `IcmpSeqModule() :
// Module(s_name, s_help, s_params)` (cc:140); the cc:152 `RangeCheck data;`
// member is the set() write seat / ctor read seat.
// ============================================================================

pub struct IcmpSeqModule {
    base: Module,
    /// cc:152 `RangeCheck data;` — the begin()/set() write seat the
    /// icmp_seq_ctor reads (the resolved seq range the option's config copies).
    pub data: RangeCheck,
}

impl IcmpSeqModule {
    /// cc:140 `IcmpSeqModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; the cc:152 data member is
    /// RangeCheck::default().
    pub fn new() -> IcmpSeqModule {
        IcmpSeqModule {
            base: Module::new_params(ICMP_SEQ_S_NAME, ICMP_SEQ_S_HELP, Some(&ICMP_SEQ_S_PARAMS), false),
            data: RangeCheck::default(), // cc:152 `RangeCheck data;`
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:152 the data read seat (the twin pins the ctor copy through this face).
    pub fn range_data(&self) -> &RangeCheck {
        &self.data
    }

    /// cc:155-:159 `bool IcmpSeqModule::begin(const char*, int,
    /// SnortConfig*) { data.init(); return true; }` — the ground RESETS the
    /// RangeCheck member on each rule begin. The ground ignores all three
    /// args; the landed face ignores them too.
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data = RangeCheck::default(); // cc:157 `data.init();` (RangeCheck default)
        true // cc:158 `return true;`
    }

    /// cc:161-:165 `bool IcmpSeqModule::set(const char*, Value& v,
    /// SnortConfig*) { assert(v.is("~range")); return data.validate(v.get_string(),
    /// RANGE); }` — the ~range INTERVAL write. The ground const char* arg is
    /// UNREAD; the SnortConfig* param UNNAMED. The cc:163 `assert(v.is("~range"))`
    /// rides the landed debug_assert posture (ips_ack.cc:132 precedent). The
    /// cc:164 `v.get_string()` rides the landed Value face; RANGE cc:124 is
    /// the second arg (the default-range fallback).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~range"), "ips_icmp_seq.cc:163 C assert(v.is(\"~range\"))");
        self.data.validate(v.get_string(), Some(ICMP_SEQ_RANGE.as_bytes())) // cc:164 `data.validate(v.get_string(), RANGE)`
    }
}

/// clippy new_without_default: the cc:140 ctor has no arguments, so the
/// Default impl IS the ctor (ground `IcmpSeqModule() : Module(...)`).
impl Default for IcmpSeqModule {
    fn default() -> IcmpSeqModule {
        IcmpSeqModule::new()
    }
}

impl ModuleVirt for IcmpSeqModule {
    /// cc:148-:149 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:145-:146 `ProfileStats* get_profile() const override { return
    /// &icmpSeqPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:59 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:59 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE (the js_data :139 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:142-:143 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:152 `data`
    // member, and the landed ModuleVirt::set is a &self face that CANNOT
    // carry a mutable write (sfdaq_module.rs :204 law; the cd_mpls.rs :266
    // precedent). Both write seats ride the INHERENT faces above — the trait
    // defaults are never reached by the icmp_seq write path.
}

// ============================================================================
// cc:61-:74 `class IcmpSeqOption : public IpsOption` — the option whose ctor
// takes the module's RangeCheck (cc:64 `IcmpSeqOption(const RangeCheck& c) :
// IpsOption(s_name), config(c) { }`). The ground overrides hash (cc:80) and
// operator== (cc:91) and eval (cc:100). NO is_relative / get_cursor_type
// override rides (the base faces apply — UNLIKE ber_data). The landed
// IpsOption (ips_option.rs :56-:66) is a plain struct with INHERENT methods
// and NO trait virtuals.
// ============================================================================

pub struct IcmpSeqOption {
    base: IpsOption,    // cc:64 `IpsOption(s_name)` — name=icmp_seq, type=OTHER
    config: RangeCheck, // cc:73 `RangeCheck config;` — the ctor's `c` copy
}

impl IcmpSeqOption {
    /// cc:64-:65 `IcmpSeqOption(const RangeCheck& c) : IpsOption(s_name),
    /// config(c) { }` — the ground ctor; the 1-arg IpsOption base uses the
    /// RULE_OPTION_TYPE_OTHER default (ips_option.h :158).
    pub fn new(c: RangeCheck) -> IcmpSeqOption {
        IcmpSeqOption {
            base: IpsOption::new(ICMP_SEQ_S_NAME, crate::framework::ips_option::OptionType::Other),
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

    /// cc:80-:89 `uint32_t IcmpSeqOption::hash() const { uint32_t a =
    /// config.hash(); uint32_t b = IpsOption::hash(); uint32_t c = 0;
    /// mix(a,b,c); finalize(a,b,c); return c; }` — the ground combines the
    /// RangeCheck config hash with the IpsOption base hash via the ground
    /// mix/finalize faces. NOTE the cc:82 `uint32_t a = config.hash();` —
    /// the config hash rides the a seat (the SAME a-seat shape as the row-37
    /// icmp_id cc:82 / bufferlen cc:66 / dsize / id / tos bodies).
    pub fn hash(&self) -> u32 {
        let mut a = self.config.hash(); // cc:82 `a = config.hash()`
        let mut b = self.base.hash();   // cc:83 `b = IpsOption::hash()`
        let mut c = 0;                  // cc:84 `c = 0`
        mix(&mut a, &mut b, &mut c);        // cc:86 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c);   // cc:87 `finalize(a,b,c);`
        c // cc:88 `return c;`
    }

    /// cc:91-:98 `bool IcmpSeqOption::operator==(const IpsOption& ips) const
    /// { if ( !IpsOption::operator==(ips) ) return false; const
    /// IcmpSeqOption& rhs = static_cast<const IcmpSeqOption&>(ips); return (
    /// config == rhs.config ); }` — the ground requires the IpsOption base
    /// name equality AND the RangeCheck config equality. NOTE the cc:97
    /// `return ( config == rhs.config );` form — a DIRECT parenthesised
    /// return (the SAME shape as the row-37 icmp_id cc:97 / itype / icode,
    /// NOT the separate-if of ber_data cc:79).
    pub fn option_eq(&self, other: &IpsOption, other_config: &RangeCheck) -> bool {
        if !self.base.option_eq(other) {
            // cc:93-:94 `if ( !IpsOption::operator==(ips) ) return false;`
            return false;
        }
        self.config == *other_config // cc:97 `return ( config == rhs.config );`
    }

    /// cc:100-:118 `IpsOption::EvalStatus IcmpSeqOption::eval(Cursor&,
    /// Packet* p)` — the seq-gated eval. The Cursor& arg is UNNAMED
    /// (never-read); the Packet* rides the IcmpSeqEvalReadFace. THE HEADLINE
    /// FACE: cc:104 `if (!p->ptrs.icmph) return NO_MATCH;` — the null gate.
    /// cc:107-:110 the SAME four-way TYPE gate as the row-37 icmp_id body —
    /// ICMP_ECHO (8) / ICMP_ECHOREPLY (0) OR the uint8_t-cast icmp6
    /// ECHO_REQUEST (128) / ECHO_REPLY (129). cc:112 `uint16_t icmp_seq =
    /// ntohs(p->ptrs.icmph->s_icmp_seq);` — the idseq.seq u16 (icmp4.h :156)
    /// network-order swap. cc:114 `if ( config.eval( icmp_seq ) ) return
    /// MATCH;`. cc:117 `return NO_MATCH;`.
    pub fn eval(&self, _c: &mut Cursor, p: &IcmpSeqEvalReadFace) -> EvalStatus {
        // cc:102 `RuleProfile profile(icmpSeqPerfStats);` — profiler seat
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
            let icmp_seq = ntohs(p.seq) as i64; // cc:112 `uint16_t icmp_seq = ntohs(...)`
            if self.config.eval(icmp_seq) {
                // cc:114 `if ( config.eval( icmp_seq ) )`
                return EvalStatus::Match; // cc:115 `return MATCH;`
            }
        }
        EvalStatus::NoMatch // cc:117 `return NO_MATCH;`
    }
}

// ============================================================================
// ICMP type constants (ground icmp4.h :204-:214, icmp6.h :50-:51 — the SAME
// constants as the row-37 icmp_id body; re-declared here per the per-file
// declaration posture).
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
// cc:171-:174 `static Module* mod_ctor() { return new IcmpSeqModule; }` —
// lands as a presence face per the 19p seam posture.
// ============================================================================

/// cc:171-:174 `static Module* mod_ctor() { return new IcmpSeqModule; }`.
pub fn mod_ctor() -> IcmpSeqModule {
    IcmpSeqModule::new()
}

/// cc:176-:179 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: IcmpSeqModule) {}

/// cc:181-:185 `static IpsOption* icmp_seq_ctor(Module* p, IpsInfo&)` — the
/// RangeCheck-taking option ctor. The ground casts p to IcmpSeqModule*, then
/// `return new IcmpSeqOption(m->data);` (cc:184). The ground IGNORES the
/// IpsInfo& (unnamed). The landed face returns Some(IcmpSeqOption) carrying
/// a COPY of the module's data member; the record slot rides ctor=true.
pub fn icmp_seq_ctor(p: &IcmpSeqModule, _info: &mut IpsInfo) -> Option<IcmpSeqOption> {
    Some(IcmpSeqOption::new(p.data)) // cc:184 `return new IcmpSeqOption(m->data);`
}

/// cc:187-:190 `static void icmp_seq_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn icmp_seq_dtor(_opt: IcmpSeqOption) {}

// ============================================================================
// cc:192-:215 `static const IpsApi icmp_seq_api` — the record over the 19p seam.
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:199 the only feature bit the
/// icmp_seq record sets (0x1 per the 18c codec posture; the 19q-37 per-file
/// declaration precedent).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:192-:215 the icmp_seq_api record — the THIRTY-FOURTH IpsApiRecord
/// instance. The cc:207 `-1, PROTO_BIT__ICMP,` seat (max_per_rule UNLIMITED
/// -1 + the icmp protocol mask — the SAME seat the row-37 icmp_id cc:206 /
/// ack/dsize/icode/itype landed). opt_type DETECTION (cc:206), dtor TRUE
/// (cc:213 `icmp_seq_dtor,`).
pub static ICMP_SEQ_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                            // cc:195 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                     // cc:196 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                     // cc:197 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                      // cc:198 `0,`
    features: PLUGIN_SO_RELOAD,                      // cc:199 `PLUGIN_SO_RELOAD,`
    options: 0,                                      // cc:200 `API_OPTIONS,` = 0 (codec.rs :433)
    name: ICMP_SEQ_S_NAME,                           // cc:201 `s_name,`
    help: ICMP_SEQ_S_HELP,                           // cc:202 `s_help,`
    mod_ctor: true,                                  // cc:203 `mod_ctor,`
    mod_dtor: true,                                  // cc:204 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32,  // cc:206 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                                // cc:207 `-1,` — UNLIMITED per-rule seq checks
    protos: PROTO_BIT__ICMP,                         // cc:207 `PROTO_BIT__ICMP,` (sibling icmp mask)
    pinit: false,                                    // cc:208-:211 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                      // cc:212 `icmp_seq_ctor,`
    dtor: true,                                      // cc:213 `icmp_seq_dtor,`
    verify: false,                                   // cc:214 `nullptr`
};

/// cc:217-:225 the export table — the BUILDING_SO arm and the #else arm
/// BOTH fold to the same ground-shape face: the 19p IpsApiTable deviation.
pub const ICMP_SEQ_API_TABLE: IpsApiTable = &[&ICMP_SEQ_API];