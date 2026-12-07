//! Port of snort3 src/ips_options/ips_icode.cc (196 L, md5
//! 43923b094794715771df15992ec7452b) — the TWENTY-SIXTH body of the
//! ips_options fleet campaign (rows 19q-29 landed the first twenty-five:
//! rem, gid, rev, sid, target, msg, priority, soid, classtype, js_data,
//! enable, pkt_data, metadata, detection_filter, file_meta, raw_data,
//! vba_data, ack, fragoffset, seq, ttl, window). icode mirrors the
//! row-25 ack / row-27 seq / row-29 window shape over the framework
//! RangeCheck helper and reads the ICMP CODE field (cc:85
//! `p->ptrs.icmph->code`) where ack read the ACK, seq the SEQUENCE and
//! window the WINDOW. THE ONLY ground body to read `p->ptrs.icmph->code`
//! (repo-wide grep of ips_options/*.cc: EXACTLY ONE hit, ips_icode.cc:85 —
//! icmp4.h :117 `IcmpCode code;` where IcmpCode is `enum IcmpCode :
//! std::uint8_t` at :58). The ICMP-header read seat itself is NOT a first:
//! the sibling icmp_id/icmp_seq bodies (cc:104-:112) and the sibling icode
//! type read (ips_itype.cc:85 `p->ptrs.icmph->type`) all read `p->ptrs.icmph`;
//! the `~range` / PT_INTERVAL param + the RangeCheck-taking option ctor are
//! also row-25 ack ordinals (cc:99 / cc:152-:155) — NOT re-claimed. The
//! cc:82 `!p->ptrs.icmph` null gate is SHARED ground (ips_itype.cc:82 /
//! ips_icmp_id.cc:104 / ips_icmp_seq.cc:104 / ips_icode.cc:82) — NOT a first.
//!
//! The module owns the RangeCheck member (cc:123 `RangeCheck data;`), resets
//! it in begin() (cc:126-:130 `data.init();`), validates the `~range` string
//! against the cc:95 `RANGE "0:255"` bound in set() (cc:132-:136), and the
//! option carries the resolved RangeCheck as its `config` seat (cc:50
//! `RangeCheck config;`). The option's hash()/operator== (cc:57-:75) combine
//! the config RangeCheck hash with the IpsOption base hash via the ground
//! mix/finalize faces.
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and
//! #ifdef BUILDING_SO (cc:188-:192) — both carry as DEVIATIONS (the Rust
//! tree has no config.h and no SO build face; the export table rides the
//! #else arm shape, cc:190-:195), the same posture as rows 19q-29.
//!
//! DEVIATIONS (row 30):
//! * the cc:82-:88 eval packet-runtime faces (p->ptrs.icmph, icmph->code)
//!   are NOT landed (the Packet/IcmpHeader owners are not in the port); the
//!   eval rides a row-scoped read face (IcodeEvalReadFace) declared in THIS
//!   file on the ack/seq/window EvalReadFace precedent — the face carries
//!   the icmph gate (framework/decode_data.h :168 `const snort::icmp::ICMPHdr*
//!   icmph = nullptr;` via packet.h :168 `DecodeData ptrs;`) and the
//!   resolved code u8 (icmp4.h :117, enum IcmpCode : std::uint8_t);
//! * the cc:79 `RuleProfile profile(icmpCodePerfStats);` profiler seat
//!   rides as a no-op cite (no RuleProfile Rust type; the cc:36 thread-local
//!   has no landed owner, 18a posture);
//! * the cc:116-:117 `get_profile()` override returns a NON-NULL pointer to
//!   the cc:36 thread-local; ProfileStats has NO landed Rust owner, so the
//!   pointer face rides the landed bool seat (module.rs :218 TRUE==non-null)
//!   as TRUE (the js_data :139 posture);
//! * the s_params[] row (cc:99-:100, "check if ICMP code is in given range
//!   is" — the ground help text carries a trailing "is") is a GROUND 5-field
//!   row whose range/help slots the landed Parameter (16c) does not carry
//!   (name/ptype/deflt only) — the same deferred-row posture as 19q-29; the
//!   PT_INTERVAL type rides the landed Type enum (parameter.rs :16);
//! * the cc:85 `config.eval(p->ptrs.icmph->code)` ground call passes the
//!   u8 code as an int64_t; the landed RangeCheck::eval (range.rs :290)
//!   takes i64, so the u8 widens losslessly;
//! * Usage::DETECT rides the 18d landed const (codec_module.rs
//!   C_USAGE_DETECT=3), NEVER re-authored (the module.h:216 cite lives
//!   THERE, one-home law).

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__ICMP;
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION,
    PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::range::{RcOp, RangeCheck};
use crate::framework::value::Value;
use crate::hash::{finalize, mix};

/// cc:34 `#define s_name "icode"` — the module/option name identity.
pub const ICODE_S_NAME: &str = "icode";

/// cc:105-:106 the MULTI-LINE `#define s_help \` +
/// `"rule option to check ICMP code"` (the 19q-29 multi-line
/// #define posture — the macro NAME line and the string line are separate
/// faces).
pub const ICODE_S_HELP: &str = "rule option to check ICMP code";

/// cc:95 `#define RANGE "0:255"` — the cc:99 param default and the
/// cc:135 validate() bound string; "0:255" is the u8 ICMP-code field bound
/// (the window "0:65535" / ttl "0:255" / ack "0:" posture — icode shares
/// the ttl "0:255" bound because both fields are u8).
pub const ICODE_RANGE: &str = "0:255";

// ============================================================================
// cc:82-:88 the eval packet-runtime READ face (row-scoped, the ack/seq/
// window EvalReadFace precedent). The full snort::Packet / IcmpHeader owners
// are NOT landed (the Packet OWNER NEVER lands before row 20 — tracer.rs
// :133 "cite-never-carry, NEVER forked"), so the eval rides a row-scoped
// read face: the cc:82 `!p->ptrs.icmph` gate and the cc:85 `icmph->code` u8.
// ============================================================================

/// The row-scoped packet READ face the cc:82-:88 eval touches. has_icmph
/// carries the cc:82 `if ( !p->ptrs.icmph )` gate (framework/decode_data.h
/// :168 `const snort::icmp::ICMPHdr* icmph = nullptr;` via packet.h :168
/// `DecodeData ptrs;`); code carries the cc:85 `p->ptrs.icmph->code`
/// resolved u8 (icmp4.h :117 `IcmpCode code;`, enum IcmpCode :
/// std::uint8_t at :58).
#[derive(Debug, Default)]
pub struct IcodeEvalReadFace {
    pub has_icmph: bool, // cc:82 `p->ptrs.icmph` (decode_data.h :168)
    pub code: u8,        // cc:85 `p->ptrs.icmph->code` (icmp4.h :117, u8)
}

/// cc:108-:124 `class IcodeModule : public Module` — the embedded-base face
/// (the 19a posture). The ground `IcodeModule() : Module(s_name, s_help,
/// s_params)` (cc:111) rides Module::new_params; the cc:123 `RangeCheck
/// data;` member is the set() write seat / ctor read seat. (No derive(Debug):
/// the ground Module base does not carry a Debug face; the data seat is
/// twin-pinned.)
pub struct IcodeModule {
    base: Module,
    /// cc:123 `RangeCheck data;` — the begin()/set() write seat the
    /// icode_ctor reads (the resolved code range the option's config
    /// copies).
    pub data: RangeCheck,
}

impl IcodeModule {
    /// cc:111 `IcodeModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:123 `data`
    /// default-constructs to the RangeCheck Default (op=Max, min=0, max=0 —
    /// range.rs :47).
    pub fn new() -> IcodeModule {
        IcodeModule {
            base: Module::new_params(ICODE_S_NAME, ICODE_S_HELP, Some(&ICODE_S_PARAMS), false),
            data: RangeCheck::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:126-:130 `bool IcodeModule::begin(const char*, int,
    /// SnortConfig*) { data.init(); return true; }` — the ground RESETS the
    /// RangeCheck to the op=Max default on each rule begin. The ground
    /// ignores all three args; the landed face ignores them too (the
    /// _fqn/_idx underscore seats). (The row-25 ack begin() precedent — a
    /// begin() that writes a member; here the write is RangeCheck::init.)
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data.init(); // cc:128 `data.init();`
        true // cc:129 `return true;`
    }

    /// cc:132-:136 `bool IcodeModule::set(const char*, Value& v,
    /// SnortConfig*) { assert(v.is("~range")); return
    /// data.validate(v.get_string(), RANGE); }` — the param-bind write
    /// face. The ground const char* arg is UNREAD (the is()~range binding
    /// face); the SnortConfig* param UNNAMED (never-read posture). The
    /// assert rides debug_assert (the cd_geneve.rs :585 C-assert posture);
    /// the cc:135 validate() rides the landed RangeCheck::validate face
    /// (range.rs :306, Option<&[u8]> bound) over the cc:95 RANGE "0:255".
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~range"), "ips_icode.cc:134 C assert(v.is(\"~range\"))");
        self.data.validate(v.get_string(), Some(ICODE_RANGE.as_bytes())) // cc:135
    }
}

/// clippy new_without_default: the cc:111 ctor has no arguments, so the
/// Default impl IS the ctor (ground `IcodeModule() : Module(...)`).
impl Default for IcodeModule {
    fn default() -> IcodeModule {
        IcodeModule::new()
    }
}

impl ModuleVirt for IcodeModule {
    /// cc:119-:120 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:116-:117 `ProfileStats* get_profile() const override { return
    /// &icmpCodePerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:36 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:36 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE (the js_data :139 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:113-:114 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:123 `data`
    // member, and the landed ModuleVirt::set is a &self face that CANNOT
    // carry a mutable write (sfdaq_module.rs :204 law; the cd_mpls.rs :266
    // precedent). Both write seats ride the INHERENT faces above — the trait
    // defaults are never reached by the icode write path.
}

/// cc:96-:102 `static const Parameter s_params[]` — the positional-only
/// `~range` INTERVAL parameter (cc:99) over the PT_MAX sentinel. The
/// PT_INTERVAL param seat is the row-25 ack ordinal (cc:99) — NOT
/// re-claimed. The ground rows are 5-field
/// (name/type/range/default/help); the landed Parameter face
/// (framework/parameter.rs, 16c) carries name/ptype/deflt only — the
/// range+help slots stay deferred (deviation row 30). The PT_INTERVAL type
/// rides the landed Type enum (parameter.rs :16). The cc:99 default is the
/// cc:95 RANGE "0:255". The sentinel row matches module.rs NULL_PARAMS
/// (name None, ptype PtMax, deflt None).
pub static ICODE_S_PARAMS: [Parameter; 2] = [
    // cc:99-:100 `{ "~range", Parameter::PT_INTERVAL, RANGE, nullptr, "check if ICMP code is in given range is" }`
    Parameter {
        name: Some("~range"),
        ptype: PtType::PtInterval,
        deflt: Some(ICODE_RANGE), // cc:99 `RANGE` = "0:255" (default) — help deferred
    },
    // cc:102 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:38-:51 `class IcodeOption : public IpsOption` — the option whose
/// ctor takes the module's RangeCheck (cc:41 `IcodeOption(const
/// RangeCheck& c) : IpsOption(s_name), config(c) { }`). The RangeCheck-ctor
/// seat is the row-25 ack ordinal (cc:152-:155) — NOT re-claimed. The ground
/// overrides hash (cc:57), operator== (cc:68), and eval (cc:77); the landed
/// IpsOption (ips_option.rs :56-:66) is a plain struct with INHERENT methods
/// and NO trait virtuals, so the overrides ride as inherent faces on this
/// struct. The cc:41 `IpsOption(s_name)` base init (name=icode,
/// type=OTHER default) rides the embedded IpsOption identity; the cc:50
/// `RangeCheck config;` is the resolved-range seat the eval reads.
pub struct IcodeOption {
    base: IpsOption,    // cc:41 `IpsOption(s_name)` — name=icode, type=OTHER
    config: RangeCheck, // cc:50 `RangeCheck config;` — the ctor's `c` copy
}

impl IcodeOption {
    /// cc:41-:42 `IcodeOption(const RangeCheck& c) : IpsOption(s_name),
    /// config(c) { }` — the ground ctor; the 1-arg IpsOption base uses the
    /// RULE_OPTION_TYPE_OTHER default (ips_option.h :158).
    pub fn new(config: RangeCheck) -> IcodeOption {
        IcodeOption {
            base: IpsOption::new(ICODE_S_NAME, crate::framework::ips_option::OptionType::Other),
            config, // cc:41 `config(c)` — the module data copy
        }
    }

    /// the base-option seat (the 19q-29 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:50 the config RangeCheck read seat (the twin pins the ctor's
    /// `config(c)` copy through this face).
    pub fn config(&self) -> &RangeCheck {
        &self.config
    }

    /// cc:57-:66 `uint32_t IcodeOption::hash() const { uint32_t a =
    /// config.hash(); uint32_t b = IpsOption::hash(); uint32_t c = 0;
    /// mix(a,b,c); finalize(a,b,c); return c; }` — the ground combines the
    /// config RangeCheck hash with the IpsOption base hash via the ground
    /// mix/finalize faces (hash_key_operations.h). The landed faces:
    /// RangeCheck::hash (range.rs :344) + IpsOption::hash (ips_option.rs
    /// :83) + crate::hash::mix/finalize.
    pub fn hash(&self) -> u32 {
        let mut a = self.config.hash(); // cc:59 `config.hash()`
        let mut b = self.base.hash();   // cc:60 `IpsOption::hash()`
        let mut c = 0u32;               // cc:61 `uint32_t c = 0;`
        mix(&mut a, &mut b, &mut c);    // cc:63 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c); // cc:64 `finalize(a,b,c);`
        c // cc:65 `return c;`
    }

    /// cc:68-:75 `bool IcodeOption::operator==(const IpsOption& ips)
    /// const { if ( !IpsOption::operator==(ips) ) return false; const
    /// IcodeOption& rhs = static_cast<const IcodeOption&>(ips); return
    /// ( config == rhs.config ); }` — the ground requires BOTH the IpsOption
    /// base name equality AND the config RangeCheck equality. The landed
    /// face rides IpsOption::option_eq (ips_option.rs :92) + RangeCheck's
    /// derived PartialEq (range.rs :11). The ground static_cast down-cast is
    /// NOT forked (the landed face takes the base option + its config).
    pub fn option_eq(&self, other: &IpsOption, other_config: &RangeCheck) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:70-:71 `if ( !IpsOption::operator==(ips) ) return false;`
        }
        self.config == *other_config // cc:74 `return ( config == rhs.config );`
    }

    /// cc:77-:88 `EvalStatus eval(Cursor&, Packet* p) override` — the
    /// ICMP-code eval. The ONLY ground body reading `p->ptrs.icmph->code`
    /// (repo-wide grep, EXACTLY ONE hit). The Packet / IcmpHeader owners are
    /// NOT landed (row 20 law), so the runtime legs ride the
    /// IcodeEvalReadFace; the cc:79 RuleProfile seat is a no-op cite.
    pub fn eval(&self, _c: &mut Cursor, p: &IcodeEvalReadFace) -> EvalStatus {
        // cc:79 `RuleProfile profile(icmpCodePerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:36 thread-local has no
        // owner), rides as a no-op cite.
        if !p.has_icmph {
            // cc:82 `if (!p->ptrs.icmph)`
            return EvalStatus::NoMatch; // cc:83 `return NO_MATCH;`
        }
        let code = p.code as i64; // cc:85 `p->ptrs.icmph->code` (u8 -> int64_t)
        if self.config.eval(code) {
            // cc:85-:86 `if ( config.eval(...) ) return MATCH;`
            EvalStatus::Match
        } else {
            EvalStatus::NoMatch
        }
    }
}

/// cc:141-:144 `static Module* mod_ctor() { return new IcodeModule; }`
/// — lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> IcodeModule {
    IcodeModule::new()
}

/// cc:146-:149 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: IcodeModule) {}

/// cc:151-:155 `static IpsOption* icode_ctor(Module* p, IpsInfo&)` — the
/// RangeCheck-taking option ctor (the row-25 ack ordinal seat, NOT
/// re-claimed). The ground casts p to IcodeModule*, then `return new
/// IcodeOption(m->data);` (cc:154). The ground IGNORES the IpsInfo&
/// (unnamed). The landed face returns Some(IcodeOption) carrying a COPY of
/// the module's data RangeCheck; the record slot rides ctor=true.
pub fn icode_ctor(p: &IcodeModule, _info: &mut IpsInfo) -> Option<IcodeOption> {
    Some(IcodeOption::new(p.data)) // cc:154 `return new IcodeOption(m->data);`
}

/// cc:157-:160 `static void icode_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn icode_dtor(_opt: IcodeOption) {}

// ============================================================================
// cc:162-:185 `static const IpsApi icode_api` — the record over the 19p
// seam (framework/ips_option.rs). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin 136
// (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:169 the only feature bit the
/// icode record sets (0x1 per the 18c codec posture; the 19q-29 per-file
/// declaration precedent, ips_rem.rs / ips_gid.rs / ... / ips_window.rs).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:162-:185 the icode_api record — the TWENTY-SIXTH IpsApiRecord
/// instance. It mirrors the row-25 ack / row-29 window record in the -1
/// max_per_rule seat (cc:178 `-1, PROTO_BIT__ICMP,` — UNLIMITED per-rule
/// code checks, NOT a first: 20 ground bodies carry -1; the sibling
/// icmp_id/icmp_seq/itype records already landed the PROTO_BIT__ICMP seat)
/// and DIVERGES from the window record ONLY in the read field (code vs
/// win()) and the protos seat (PROTO_BIT__ICMP vs PROTO_BIT__TCP). opt_type
/// DETECTION (cc:177), dtor TRUE (cc:183 `icode_dtor,`) match the 20a-29
/// DETECTION records.
pub static ICODE_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:165 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:166 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:167 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:168 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:169 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:170 `API_OPTIONS,` = 0 (codec.rs :433)
    name: ICODE_S_NAME,                             // cc:171 `s_name,`
    help: ICODE_S_HELP,                             // cc:172 `s_help,`
    mod_ctor: true,                                 // cc:173 `mod_ctor,`
    mod_dtor: true,                                 // cc:174 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:177 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                               // cc:178 `-1,` — UNLIMITED per-rule code checks
    protos: PROTO_BIT__ICMP,                        // cc:178 `PROTO_BIT__ICMP,` (sibling icmp mask)
    pinit: false,                                   // cc:179-:182 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:182 `icode_ctor,`
    dtor: true,                                     // cc:183 `icode_dtor,`
    verify: false,                                  // cc:184 `nullptr`
};

/// cc:187-:195 the export table — the BUILDING_SO arm (cc:187-:188 `SO_PUBLIC
/// const BaseApi* snort_plugins[]`) and the #else arm (cc:190-:191 `const
/// BaseApi* ips_icode[]`) BOTH fold to the same ground-shape face: the 19p
/// IpsApiTable deviation — the trailing nullptr terminator rides the
/// slice length (the 18c CodecTable posture, codec.rs :470; the PluginManager
/// walk is not in this row). The ground row is `&icode_api.base` (the
/// BaseApi head); the Rust face carries the whole record (the seam flattened
/// the head, 19p). Declared in the codec-instance shape (cd_default.rs :96).
pub const IPS_ICODE_API_TABLE: IpsApiTable = &[&ICODE_API];

/// cc:50 the config RangeCheck default seat, re-exported so the twin can pin
/// the ctor's `config(c)` copy against a fresh Default without re-importing
/// the framework path (the RcOp::Max default posture, range.rs :47).
pub fn icode_default_config() -> RangeCheck {
    RangeCheck {
        op: RcOp::Max,
        min: 0,
        max: 0,
    }
}