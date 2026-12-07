//! Port of snort3 src/ips_options/ips_itype.cc (196 L, md5
//! 019e612a480bf9ba23183cbbc66ec325) — the TWENTY-SEVENTH body of the
//! ips_options fleet campaign (rows 19q-30 landed the first twenty-six:
//! rem, gid, rev, sid, target, msg, priority, soid, classtype, js_data,
//! enable, pkt_data, metadata, detection_filter, file_meta, raw_data,
//! vba_data, ack, fragoffset, seq, ttl, window, icode). itype mirrors the
//! row-25 ack / row-27 seq / row-29 window / row-30 icode shape over the
//! framework RangeCheck helper and reads the ICMP TYPE field (cc:85
//! `p->ptrs.icmph->type`) where ack read the ACK, seq the SEQUENCE, window
//! the WINDOW and icode the CODE. THE ONLY ground body whose eval reads
//! `p->ptrs.icmph->type` through config.eval (repo-wide grep of
//! ips_options/*.cc: `config.eval(p->ptrs.icmph->type)` EXACTLY ONE hit,
//! ips_itype.cc:85 — icmp4.h :116 `IcmpType type;` where IcmpType is
//! `enum IcmpType : std::uint8_t` at :37). The ICMP-header read seat itself
//! is NOT a first: the sibling icmp_id/icmp_seq bodies (cc:107-:110) and
//! the sibling icode code read (ips_icode.cc:85 `p->ptrs.icmph->code`) all
//! read `p->ptrs.icmph`; the `~range` / PT_INTERVAL param + the
//! RangeCheck-taking option ctor are also row-25 ack ordinals (cc:99 /
//! cc:152-:155) — NOT re-claimed. The cc:82 `!p->ptrs.icmph` null gate is
//! SHARED ground (ips_itype.cc:82 / ips_icode.cc:82 / ips_icmp_id.cc:104 /
//! ips_icmp_seq.cc:104) — NOT a first.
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
//! #else arm shape, cc:190-:195), the same posture as rows 19q-30.
//!
//! DEVIATIONS (row 31):
//! * the cc:82-:88 eval packet-runtime faces (p->ptrs.icmph, icmph->type)
//!   are NOT landed (the Packet/IcmpHeader owners are not in the port); the
//!   eval rides a row-scoped read face (ItypeEvalReadFace) declared in THIS
//!   file on the ack/seq/window/icode EvalReadFace precedent — the face
//!   carries the icmph gate (framework/decode_data.h :168
//!   `const snort::icmp::ICMPHdr* icmph = nullptr;` via packet.h :168
//!   `DecodeData ptrs;`) and the resolved type u8 (icmp4.h :116, enum
//!   IcmpType : std::uint8_t at :37);
//! * the cc:79 `RuleProfile profile(icmpTypePerfStats);` profiler seat
//!   rides as a no-op cite (no RuleProfile Rust type; the cc:36 thread-local
//!   has no landed owner, 18a posture);
//! * the cc:116-:117 `get_profile()` override returns a NON-NULL pointer to
//!   the cc:36 thread-local; ProfileStats has NO landed Rust owner, so the
//!   pointer face rides the landed bool seat (module.rs :218 TRUE==non-null)
//!   as TRUE (the js_data :139 posture);
//! * the s_params[] row (cc:99-:101, "check if ICMP type is in given range")
//!   is a GROUND 5-field row whose range/help slots the landed Parameter
//!   (16c) does not carry (name/ptype/deflt only) — the same deferred-row
//!   posture as 19q-30; the PT_INTERVAL type rides the landed Type enum
//!   (parameter.rs :16);
//! * the cc:85 `config.eval(p->ptrs.icmph->type)` ground call passes the
//!   u8 type as an int64_t; the landed RangeCheck::eval (range.rs :290)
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

/// cc:34 `#define s_name "itype"` — the module/option name identity.
pub const ITYPE_S_NAME: &str = "itype";

/// cc:105-:106 the MULTI-LINE `#define s_help \` +
/// `"rule option to check ICMP type"` (the 19q-30 multi-line
/// #define posture — the macro NAME line and the string line are separate
/// faces).
pub const ITYPE_S_HELP: &str = "rule option to check ICMP type";

/// cc:95 `#define RANGE "0:255"` — the cc:99 param default and the
/// cc:135 validate() bound string; "0:255" is the u8 ICMP-type field bound
/// (the icode "0:255" bound because both fields are u8 — the window
/// "0:65535" / ack "0:" posture — itype shares the icode "0:255" bound
/// because both are ICMP u8 fields).
pub const ITYPE_RANGE: &str = "0:255";

// ============================================================================
// cc:82-:88 the eval packet-runtime READ face (row-scoped, the ack/seq/
// window/icode EvalReadFace precedent). The full snort::Packet / IcmpHeader
// owners are NOT landed (the Packet OWNER NEVER lands before row 20 —
// tracer.rs :133 "cite-never-carry, NEVER forked"), so the eval rides a
// row-scoped read face: the cc:82 `!p->ptrs.icmph` gate and the cc:85
// `icmph->type` u8.
// ============================================================================

/// The row-scoped packet READ face the cc:82-:88 eval touches. has_icmph
/// carries the cc:82 `if ( !p->ptrs.icmph )` gate (framework/decode_data.h
/// :168 `const snort::icmp::ICMPHdr* icmph = nullptr;` via packet.h :168
/// `DecodeData ptrs;`); type carries the cc:85 `p->ptrs.icmph->type`
/// resolved u8 (icmp4.h :116 `IcmpType type;`, enum IcmpType :
/// std::uint8_t at :37).
#[derive(Debug, Default)]
pub struct ItypeEvalReadFace {
    pub has_icmph: bool, // cc:82 `p->ptrs.icmph` (decode_data.h :168)
    pub type_: u8,       // cc:85 `p->ptrs.icmph->type` (icmp4.h :116, u8)
}

/// cc:108-:124 `class ItypeModule : public Module` — the embedded-base face
/// (the 19a posture). The ground `ItypeModule() : Module(s_name, s_help,
/// s_params)` (cc:111) rides Module::new_params; the cc:123 `RangeCheck
/// data;` member is the set() write seat / ctor read seat. (No derive(Debug):
/// the ground Module base does not carry a Debug face; the data seat is
/// twin-pinned.)
pub struct ItypeModule {
    base: Module,
    /// cc:123 `RangeCheck data;` — the begin()/set() write seat the
    /// itype_ctor reads (the resolved type range the option's config
    /// copies).
    pub data: RangeCheck,
}

impl ItypeModule {
    /// cc:111 `ItypeModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:123 `data`
    /// default-constructs to the RangeCheck Default (op=Max, min=0, max=0 —
    /// range.rs :47).
    pub fn new() -> ItypeModule {
        ItypeModule {
            base: Module::new_params(ITYPE_S_NAME, ITYPE_S_HELP, Some(&ITYPE_S_PARAMS), false),
            data: RangeCheck::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:126-:130 `bool ItypeModule::begin(const char*, int,
    /// SnortConfig*) { data.init(); return true; }` — the ground RESETS the
    /// RangeCheck to the op=Max default on each rule begin. The ground
    /// ignores all three args; the landed face ignores them too (the
    /// _fqn/_idx underscore seats). (The row-25 ack begin() precedent — a
    /// begin() that writes a member; here the write is RangeCheck::init.)
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data.init(); // cc:128 `data.init();`
        true // cc:129 `return true;`
    }

    /// cc:132-:136 `bool ItypeModule::set(const char*, Value& v,
    /// SnortConfig*) { assert(v.is("~range")); return
    /// data.validate(v.get_string(), RANGE); }` — the param-bind write
    /// face. The ground const char* arg is UNREAD (the is()~range binding
    /// face); the SnortConfig* param UNNAMED (never-read posture). The
    /// assert rides debug_assert (the cd_geneve.rs :585 C-assert posture);
    /// the cc:135 validate() rides the landed RangeCheck::validate face
    /// (range.rs :306, Option<&[u8]> bound) over the cc:95 RANGE "0:255".
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~range"), "ips_itype.cc:134 C assert(v.is(\"~range\"))");
        self.data.validate(v.get_string(), Some(ITYPE_RANGE.as_bytes())) // cc:135
    }
}

/// clippy new_without_default: the cc:111 ctor has no arguments, so the
/// Default impl IS the ctor (ground `ItypeModule() : Module(...)`).
impl Default for ItypeModule {
    fn default() -> ItypeModule {
        ItypeModule::new()
    }
}

impl ModuleVirt for ItypeModule {
    /// cc:119-:120 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:116-:117 `ProfileStats* get_profile() const override { return
    /// &icmpTypePerfStats; }` — the ground returns a NON-NULL pointer to the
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
    // defaults are never reached by the itype write path.
}

/// cc:97-:103 `static const Parameter s_params[]` — the positional-only
/// `~range` INTERVAL parameter (cc:99-:100) over the PT_MAX sentinel
/// (cc:102). The PT_INTERVAL param seat is the row-25 ack ordinal (cc:99) —
/// NOT re-claimed. The ground rows are 5-field
/// (name/type/range/default/help); the landed Parameter face
/// (framework/parameter.rs, 16c) carries name/ptype/deflt only — the
/// range+help slots stay deferred (deviation row 31). The PT_INTERVAL type
/// rides the landed Type enum (parameter.rs :16). The cc:99 default is the
/// cc:95 RANGE "0:255". The sentinel row matches module.rs NULL_PARAMS
/// (name None, ptype PtMax, deflt None).
pub static ITYPE_S_PARAMS: [Parameter; 2] = [
    // cc:99-:100 `{ "~range", Parameter::PT_INTERVAL, RANGE, nullptr, "check if ICMP type is in given range" }`
    Parameter {
        name: Some("~range"),
        ptype: PtType::PtInterval,
        deflt: Some(ITYPE_RANGE), // cc:99 `RANGE` = "0:255" (default) — help deferred
    },
    // cc:102 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:38-:51 `class IcmpTypeOption : public IpsOption` — the option whose
/// ctor takes the module's RangeCheck (cc:41 `IcmpTypeOption(const
/// RangeCheck& c) : IpsOption(s_name), config(c) { }`). The RangeCheck-ctor
/// seat is the row-25 ack ordinal (cc:152-:155) — NOT re-claimed. The ground
/// overrides hash (cc:57), operator== (cc:68), and eval (cc:77); the landed
/// IpsOption (ips_option.rs :56-:66) is a plain struct with INHERENT methods
/// and NO trait virtuals, so the overrides ride as inherent faces on this
/// struct. The cc:41 `IpsOption(s_name)` base init (name=itype,
/// type=OTHER default) rides the embedded IpsOption identity; the cc:50
/// `RangeCheck config;` is the resolved-range seat the eval reads.
pub struct IcmpTypeOption {
    base: IpsOption,    // cc:41 `IpsOption(s_name)` — name=itype, type=OTHER
    config: RangeCheck, // cc:50 `RangeCheck config;` — the ctor's `c` copy
}

impl IcmpTypeOption {
    /// cc:41-:42 `IcmpTypeOption(const RangeCheck& c) : IpsOption(s_name),
    /// config(c) { }` — the ground ctor; the 1-arg IpsOption base uses the
    /// RULE_OPTION_TYPE_OTHER default (ips_option.h :158).
    pub fn new(config: RangeCheck) -> IcmpTypeOption {
        IcmpTypeOption {
            base: IpsOption::new(ITYPE_S_NAME, crate::framework::ips_option::OptionType::Other),
            config, // cc:41 `config(c)` — the module data copy
        }
    }

    /// the base-option seat (the 19q-30 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:50 the config RangeCheck read seat (the twin pins the ctor's
    /// `config(c)` copy through this face).
    pub fn config(&self) -> &RangeCheck {
        &self.config
    }

    /// cc:57-:66 `uint32_t IcmpTypeOption::hash() const { uint32_t a =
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

    /// cc:68-:75 `bool IcmpTypeOption::operator==(const IpsOption& ips)
    /// const { if ( !IpsOption::operator==(ips) ) return false; const
    /// IcmpTypeOption& rhs = static_cast<const IcmpTypeOption&>(ips); return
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
    /// ICMP-type eval. THE ONLY ground body whose eval reads
    /// `p->ptrs.icmph->type` through config.eval (repo-wide grep, EXACTLY
    /// ONE hit). The Packet / IcmpHeader owners are NOT landed (row 20
    /// law), so the runtime legs ride the ItypeEvalReadFace; the cc:79
    /// RuleProfile seat is a no-op cite.
    pub fn eval(&self, _c: &mut Cursor, p: &ItypeEvalReadFace) -> EvalStatus {
        // cc:79 `RuleProfile profile(icmpTypePerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:36 thread-local has no
        // owner), rides as a no-op cite.
        if !p.has_icmph {
            // cc:82 `if (!p->ptrs.icmph)`
            return EvalStatus::NoMatch; // cc:83 `return NO_MATCH;`
        }
        let type_ = p.type_ as i64; // cc:85 `p->ptrs.icmph->type` (u8 -> int64_t)
        if self.config.eval(type_) {
            // cc:85-:86 `if ( config.eval(...) ) return MATCH;`
            EvalStatus::Match
        } else {
            EvalStatus::NoMatch
        }
    }
}

/// cc:141-:144 `static Module* mod_ctor() { return new ItypeModule; }`
/// — lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> ItypeModule {
    ItypeModule::new()
}

/// cc:146-:149 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: ItypeModule) {}

/// cc:151-:155 `static IpsOption* itype_ctor(Module* p, IpsInfo&)` — the
/// RangeCheck-taking option ctor (the row-25 ack ordinal seat, NOT
/// re-claimed). The ground casts p to ItypeModule*, then `return new
/// IcmpTypeOption(m->data);` (cc:154). The ground IGNORES the IpsInfo&
/// (unnamed). The landed face returns Some(IcmpTypeOption) carrying a COPY
/// of the module's data RangeCheck; the record slot rides ctor=true.
pub fn itype_ctor(p: &ItypeModule, _info: &mut IpsInfo) -> Option<IcmpTypeOption> {
    Some(IcmpTypeOption::new(p.data)) // cc:154 `return new IcmpTypeOption(m->data);`
}

/// cc:157-:160 `static void itype_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn itype_dtor(_opt: IcmpTypeOption) {}

// ============================================================================
// cc:162-:185 `static const IpsApi itype_api` — the record over the 19p
// seam (framework/ips_option.rs). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin 136
// (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:170 the only feature bit the
/// itype record sets (0x1 per the 18c codec posture; the 19q-30 per-file
/// declaration precedent, ips_rem.rs / ips_gid.rs / ... / ips_icode.rs).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:162-:185 the itype_api record — the TWENTY-SEVENTH IpsApiRecord
/// instance. It mirrors the row-25 ack / row-29 window / row-30 icode
/// record in the -1 max_per_rule seat (cc:178 `-1, PROTO_BIT__ICMP,` —
/// UNLIMITED per-rule type checks, NOT a first: 20 ground bodies carry -1;
/// the sibling icmp_id/icmp_seq/icode records already landed the
/// PROTO_BIT__ICMP seat) and DIVERGES from the icode record ONLY in the
/// read field (type vs code) — the protos seat is SHARED (both ICMP).
/// opt_type DETECTION (cc:177), dtor TRUE (cc:184 `itype_dtor,`) match the
/// 20a-30 DETECTION records.
pub static ITYPE_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:166 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:167 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:168 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:169 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:170 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:171 `API_OPTIONS,` = 0 (codec.rs :433)
    name: ITYPE_S_NAME,                             // cc:172 `s_name,`
    help: ITYPE_S_HELP,                             // cc:173 `s_help,`
    mod_ctor: true,                                 // cc:174 `mod_ctor,`
    mod_dtor: true,                                 // cc:175 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:177 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                               // cc:178 `-1,` — UNLIMITED per-rule type checks
    protos: PROTO_BIT__ICMP,                        // cc:178 `PROTO_BIT__ICMP,` (sibling icmp mask)
    pinit: false,                                   // cc:179-:182 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:183 `itype_ctor,`
    dtor: true,                                     // cc:184 `itype_dtor,`
    verify: false,                                  // cc:185 `nullptr`
};

/// cc:187-:196 the export table — the BUILDING_SO arm (cc:188-:189 `SO_PUBLIC
/// const BaseApi* snort_plugins[]`) and the #else arm (cc:191 `const
/// BaseApi* ips_itype[]`) BOTH fold to the same ground-shape face: the 19p
/// IpsApiTable deviation — the trailing nullptr terminator (cc:195) rides the
/// slice length (the 18c CodecTable posture, codec.rs :470; the PluginManager
/// walk is not in this row). The ground row is `&itype_api.base` (cc:194 —
/// the BaseApi head); the Rust face carries the whole record (the seam
/// flattened the head, 19p). Declared in the codec-instance shape
/// (cd_default.rs :96).
pub const IPS_ITYPE_API_TABLE: IpsApiTable = &[&ITYPE_API];

/// cc:50 the config RangeCheck default seat, re-exported so the twin can pin
/// the ctor's `config(c)` copy against a fresh Default without re-importing
/// the framework path (the RcOp::Max default posture, range.rs :47).
pub fn itype_default_config() -> RangeCheck {
    RangeCheck {
        op: RcOp::Max,
        min: 0,
        max: 0,
    }
}