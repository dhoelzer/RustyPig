//! Port of snort3 src/ips_options/ips_seq.cc (195 L, md5
//! 17625fe218d6b7a61aaf6d2b8f7c26f9) — the TWENTY-THIRD body of the
//! ips_options fleet campaign (rows 19q-19y + 20a-26 landed the first
//! twenty-two: rem, gid, rev, sid, target, msg, priority, soid, classtype,
//! js_data, enable, pkt_data, metadata, detection_filter, file_meta,
//! raw_data, vba_data, ack, fragoffset). seq mirrors the row-25 ack shape
//! over the framework RangeCheck helper and reads the TCP SEQUENCE field
//! (cc:84 `p->ptrs.tcph->seq()`) where ack read the ACK field. THE ONLY
//! ground body to read `p->ptrs.tcph->seq()` (repo-wide grep of
//! ips_options/*.cc: EXACTLY ONE hit, ips_seq.cc:84 — cc:116-:117 tcp.h
//! `seq()` = ntohl(th_seq)). The TCP-header read seat itself is the row-25
//! ack ordinal (cc:84-:88 `p->ptrs.tcph->ack()`) — NOT re-claimed here; the
//! `~range` / PT_INTERVAL param + the RangeCheck-taking option ctor are
//! also row-25 ack ordinals (cc:100 / cc:150-:154) — NOT re-claimed.
//!
//! The module owns the RangeCheck member (cc:122 `RangeCheck data;`), resets
//! it in begin() (cc:125-:129 `data.init();`), validates the `~range` string
//! against the cc:94 `RANGE "0:"` bound in set() (cc:131-:135), and the
//! option carries the resolved RangeCheck as its `config` seat (cc:50
//! `RangeCheck config;`). The option's hash()/operator== (cc:57-:75) combine
//! the config RangeCheck hash with the IpsOption base hash via the ground
//! mix/finalize faces.
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and
//! #ifdef BUILDING_SO (cc:187-:191) — both carry as DEVIATIONS (the Rust
//! tree has no config.h and no SO build face; the export table rides the
//! #else arm shape, cc:190-:195), the same posture as rows 19q-26.
//!
//! DEVIATIONS (row 27):
//! * the cc:81-:87 eval packet-runtime faces (p->ptrs.tcph, tcph->seq())
//!   are NOT landed (the Packet/TcpHeader owners are not in the port); the
//!   eval rides a row-scoped read face (SeqEvalReadFace) declared in THIS
//!   file on the ack EvalReadFace precedent — the face carries the tcph
//!   gate (decode_data.h :166 `const snort::tcp::TCPHdr* tcph = nullptr;`
//!   via packet.h :168 `DecodeData ptrs;`) and the resolved seq() u32;
//! * the cc:79 `RuleProfile profile(tcpSeqPerfStats);` profiler seat
//!   rides as a no-op cite (no RuleProfile Rust type; the cc:36 thread-local
//!   has no landed owner, 18a posture);
//! * the cc:115-:116 `get_profile()` override returns a NON-NULL pointer to
//!   the cc:36 thread-local; ProfileStats has NO landed Rust owner, so the
//!   pointer face rides the landed bool seat (module.rs :218 TRUE==non-null)
//!   as TRUE (the js_data :139 posture);
//! * the s_params[] row (cc:98-:99, "check if TCP sequence number is in
//!   given range") is a GROUND 5-field row whose range/help slots the landed
//!   Parameter (16c) does not carry (name/ptype/deflt only) — the same
//!   deferred-row posture as 19q-26; the PT_INTERVAL type rides the landed
//!   Type enum (parameter.rs :16);
//! * the cc:84 `config.eval(p->ptrs.tcph->seq())` ground call passes the
//!   u32 seq() as an int64_t; the landed RangeCheck::eval (range.rs :290)
//!   takes i64, so the u32 widens losslessly;
//! * Usage::DETECT rides the 18d landed const (codec_module.rs
//!   C_USAGE_DETECT=3), NEVER re-authored (the module.h:216 cite lives
//!   THERE, one-home law).

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__TCP;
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

/// cc:34 `#define s_name "seq"` — the module/option name identity.
pub const SEQ_S_NAME: &str = "seq";

/// cc:104-:105 the MULTI-LINE `#define s_help \` +
/// `"rule option to check TCP sequence number"` (the 19q-26 multi-line
/// #define posture — the macro NAME line and the string line are separate
/// faces).
pub const SEQ_S_HELP: &str = "rule option to check TCP sequence number";

/// cc:94 `#define RANGE "0:"` — the cc:98 param default and the cc:134
/// validate() bound string (a bare "0:" means min=0, max=unbounded-hi —
/// the same open-bound posture as the row-25 ack RANGE).
pub const SEQ_RANGE: &str = "0:";

// ============================================================================
// cc:81-:87 the eval packet-runtime READ face (row-scoped, the ack
// EvalReadFace precedent). The full snort::Packet / TcpHeader owners are NOT
// landed (the Packet OWNER NEVER lands before row 20 — tracer.rs :133
// "cite-never-carry, NEVER forked"), so the eval rides a row-scoped read
// face: the cc:81 `!p->ptrs.tcph` gate and the cc:84 `tcph->seq()` u32.
// ============================================================================

/// The row-scoped packet READ face the cc:81-:87 eval touches. has_tcph
/// carries the cc:81 `if ( !p->ptrs.tcph )` gate (decode_data.h :166
/// `const snort::tcp::TCPHdr* tcph = nullptr;` via packet.h :168
/// `DecodeData ptrs;`); seq carries the cc:84 `p->ptrs.tcph->seq()`
/// resolved u32 (tcp.h :116-:117 `seq()` = ntohl(th_seq)).
#[derive(Debug, Default)]
pub struct SeqEvalReadFace {
    pub has_tcph: bool, // cc:81 `p->ptrs.tcph` (decode_data.h :166)
    pub seq: u32,       // cc:84 `p->ptrs.tcph->seq()` (tcp.h :117 ntohl(th_seq))
}

/// cc:107-:123 `class SeqModule : public Module` — the embedded-base face
/// (the 19a posture). The ground `SeqModule() : Module(s_name, s_help,
/// s_params)` (cc:110) rides Module::new_params; the cc:122 `RangeCheck
/// data;` member is the set() write seat / ctor read seat. (No derive(Debug):
/// the ground Module base does not carry a Debug face; the data seat is
/// twin-pinned.)
pub struct SeqModule {
    base: Module,
    /// cc:122 `RangeCheck data;` — the begin()/set() write seat the
    /// seq_ctor reads (the resolved seq range the option's config copies).
    pub data: RangeCheck,
}

impl SeqModule {
    /// cc:110 `SeqModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:122 `data`
    /// default-constructs to the RangeCheck Default (op=Max, min=0, max=0 —
    /// range.rs :47).
    pub fn new() -> SeqModule {
        SeqModule {
            base: Module::new_params(SEQ_S_NAME, SEQ_S_HELP, Some(&SEQ_S_PARAMS), false),
            data: RangeCheck::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:125-:129 `bool SeqModule::begin(const char*, int,
    /// SnortConfig*) { data.init(); return true; }` — the ground RESETS the
    /// RangeCheck to the op=Max default on each rule begin. The ground
    /// ignores all three args; the landed face ignores them too (the
    /// _fqn/_idx underscore seats). (The row-25 ack begin() precedent — a
    /// begin() that writes a member; here the write is RangeCheck::init.)
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data.init(); // cc:127 `data.init();`
        true // cc:128 `return true;`
    }

    /// cc:131-:135 `bool SeqModule::set(const char*, Value& v,
    /// SnortConfig*) { assert(v.is("~range")); return
    /// data.validate(v.get_string(), RANGE); }` — the param-bind write
    /// face. The ground const char* arg is UNREAD (the is()~range binding
    /// face); the SnortConfig* param UNNAMED (never-read posture). The
    /// assert rides debug_assert (the cd_geneve.rs :585 C-assert posture);
    /// the cc:134 validate() rides the landed RangeCheck::validate face
    /// (range.rs :306, Option<&[u8]> bound) over the cc:94 RANGE "0:".
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~range"), "ips_seq.cc:133 C assert(v.is(\"~range\"))");
        self.data.validate(v.get_string(), Some(SEQ_RANGE.as_bytes())) // cc:134
    }
}

/// clippy new_without_default: the cc:110 ctor has no arguments, so the
/// Default impl IS the ctor (ground `SeqModule() : Module(...)`).
impl Default for SeqModule {
    fn default() -> SeqModule {
        SeqModule::new()
    }
}

impl ModuleVirt for SeqModule {
    /// cc:118-:119 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:115-:116 `ProfileStats* get_profile() const override { return
    /// &tcpSeqPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:36 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:36 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE (the js_data :139 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:112-:113 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:122 `data`
    // member, and the landed ModuleVirt::set is a &self face that CANNOT
    // carry a mutable write (sfdaq_module.rs :204 law; the cd_mpls.rs :266
    // precedent). Both write seats ride the INHERENT faces above — the trait
    // defaults are never reached by the seq write path.
}

/// cc:96-:102 `static const Parameter s_params[]` — the positional-only
/// `~range` INTERVAL parameter (cc:98) over the PT_MAX sentinel. The
/// PT_INTERVAL param seat is the row-25 ack ordinal (cc:100) — NOT
/// re-claimed. The ground rows are 5-field
/// (name/type/range/default/help); the landed Parameter face
/// (framework/parameter.rs, 16c) carries name/ptype/deflt only — the
/// range+help slots stay deferred (deviation row 27). The PT_INTERVAL type
/// rides the landed Type enum (parameter.rs :16). The cc:98 default is the
/// cc:94 RANGE "0:". The sentinel row matches module.rs NULL_PARAMS
/// (name None, ptype PtMax, deflt None).
pub static SEQ_S_PARAMS: [Parameter; 2] = [
    // cc:98-:99 `{ "~range", Parameter::PT_INTERVAL, RANGE, nullptr, "check if TCP sequence number is in given range" }`
    Parameter {
        name: Some("~range"),
        ptype: PtType::PtInterval,
        deflt: Some(SEQ_RANGE), // cc:98 `RANGE` = "0:" (default) — help deferred
    },
    // cc:101 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:38-:51 `class TcpSeqOption : public IpsOption` — the option whose
/// ctor takes the module's RangeCheck (cc:41 `TcpSeqOption(const
/// RangeCheck& c) : IpsOption(s_name), config(c) { }`). The RangeCheck-ctor
/// seat is the row-25 ack ordinal (cc:150-:154) — NOT re-claimed. The ground
/// overrides hash (cc:57), operator== (cc:68), and eval (cc:77); the landed
/// IpsOption (ips_option.rs :56-:66) is a plain struct with INHERENT methods
/// and NO trait virtuals, so the overrides ride as inherent faces on this
/// struct. The cc:41 `IpsOption(s_name)` base init (name=seq,
/// type=OTHER default) rides the embedded IpsOption identity; the cc:50
/// `RangeCheck config;` is the resolved-range seat the eval reads.
pub struct TcpSeqOption {
    base: IpsOption,    // cc:41 `IpsOption(s_name)` — name=seq, type=OTHER
    config: RangeCheck, // cc:50 `RangeCheck config;` — the ctor's `c` copy
}

impl TcpSeqOption {
    /// cc:41-:42 `TcpSeqOption(const RangeCheck& c) : IpsOption(s_name),
    /// config(c) { }` — the ground ctor; the 1-arg IpsOption base uses the
    /// RULE_OPTION_TYPE_OTHER default (ips_option.h :158).
    pub fn new(config: RangeCheck) -> TcpSeqOption {
        TcpSeqOption {
            base: IpsOption::new(SEQ_S_NAME, crate::framework::ips_option::OptionType::Other),
            config, // cc:41 `config(c)` — the module data copy
        }
    }

    /// the base-option seat (the 19q-26 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:50 the config RangeCheck read seat (the twin pins the ctor's
    /// `config(c)` copy through this face).
    pub fn config(&self) -> &RangeCheck {
        &self.config
    }

    /// cc:57-:66 `uint32_t TcpSeqOption::hash() const { uint32_t a =
    /// config.hash(); uint32_t b = IpsOption::hash(); uint32_t c = 0;
    /// mix(a,b,c); finalize(a,b,c); return c; }` — the ground combines the
    /// config RangeCheck hash with the IpsOption base hash via the ground
    /// mix/finalize faces (hash_key_operations.h). The landed faces:
    /// RangeCheck::hash (range.rs :344) + IpsOption::hash (ips_option.rs
    /// :83) + crate::hash::mix/finalize.
    pub fn hash(&self) -> u32 {
        let mut a = self.config.hash(); // cc:59 `config.hash()`
        let mut b = self.base.hash();   // cc:60 `IpsOption::hash()`
        let mut c = 0u32;           // cc:61 `uint32_t c = 0;`
        mix(&mut a, &mut b, &mut c);     // cc:63 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c); // cc:64 `finalize(a,b,c);`
        c // cc:65 `return c;`
    }

    /// cc:68-:75 `bool TcpSeqOption::operator==(const IpsOption& ips)
    /// const { if ( !IpsOption::operator==(ips) ) return false; const
    /// TcpSeqOption& rhs = static_cast<const TcpSeqOption&>(ips); return
    /// config == rhs.config; }` — the ground requires BOTH the IpsOption
    /// base name equality AND the config RangeCheck equality. The landed
    /// face rides IpsOption::option_eq (ips_option.rs :92) + RangeCheck's
    /// derived PartialEq (range.rs :11). The ground static_cast down-cast is
    /// NOT forked (the landed face takes the base option + its config).
    pub fn option_eq(&self, other: &IpsOption, other_config: &RangeCheck) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:70-:71 `if ( !IpsOption::operator==(ips) ) return false;`
        }
        self.config == *other_config // cc:74 `return config == rhs.config;`
    }

    /// cc:77-:88 `EvalStatus eval(Cursor&, Packet* p) override` — the
    /// TCP-sequence eval. The ONLY ground body reading `p->ptrs.tcph->seq()`
    /// (repo-wide grep, EXACTLY ONE hit). The Packet / TcpHeader owners are
    /// NOT landed (row 20 law), so the runtime legs ride the
    /// SeqEvalReadFace; the cc:79 RuleProfile seat is a no-op cite.
    pub fn eval(&self, _c: &mut Cursor, p: &SeqEvalReadFace) -> EvalStatus {
        // cc:79 `RuleProfile profile(tcpSeqPerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:36 thread-local has no
        // owner), rides as a no-op cite.
        if !p.has_tcph {
            // cc:81 `if (!p->ptrs.tcph)`
            return EvalStatus::NoMatch; // cc:82 `return NO_MATCH;`
        }
        let seq = p.seq as i64; // cc:84 `p->ptrs.tcph->seq()` (u32 -> int64_t)
        if self.config.eval(seq) {
            // cc:84-:85 `if ( config.eval(...) ) return MATCH;`
            EvalStatus::Match
        } else {
            EvalStatus::NoMatch
        }
    }
}

/// cc:141-:144 `static Module* mod_ctor() { return new SeqModule; }`
/// — lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> SeqModule {
    SeqModule::new()
}

/// cc:146-:149 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: SeqModule) {}

/// cc:151-:155 `static IpsOption* seq_ctor(Module* p, IpsInfo&)` — the
/// RangeCheck-taking option ctor (the row-25 ack ordinal seat, NOT
/// re-claimed). The ground casts p to SeqModule*, then `return new
/// TcpSeqOption(m->data);` (cc:154). The ground IGNORES the IpsInfo&
/// (unnamed). The landed face returns Some(TcpSeqOption) carrying a COPY of
/// the module's data RangeCheck; the record slot rides ctor=true.
pub fn seq_ctor(p: &SeqModule, _info: &mut IpsInfo) -> Option<TcpSeqOption> {
    Some(TcpSeqOption::new(p.data)) // cc:154 `return new TcpSeqOption(m->data);`
}

/// cc:157-:160 `static void seq_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn seq_dtor(_opt: TcpSeqOption) {}

// ============================================================================
// cc:162-:185 `static const IpsApi seq_api` — the record over the 19p
// seam (framework/ips_option.rs). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin 136
// (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:169 the only feature bit the
/// seq record sets (0x1 per the 18c codec posture; the 19q-26 per-file
/// declaration precedent, ips_rem.rs / ips_gid.rs / ... / ips_ack.rs /
/// ips_fragoffset.rs).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:162-:185 the seq_api record — the TWENTY-THIRD IpsApiRecord
/// instance. It mirrors the row-25 ack record in the -1 max_per_rule seat
/// (cc:177 `-1, PROTO_BIT__TCP,` — UNLIMITED per-rule seqs, NOT a first:
/// 20 ground bodies carry -1; the ack record already landed both seats) and
/// DIVERGES from the ack record ONLY in the read field (seq() vs ack()) —
/// the protos seat matches ack (PROTO_BIT__TCP). opt_type DETECTION (cc:176),
/// dtor TRUE (cc:183 `seq_dtor,`) match the 20a-26 DETECTION records.
pub static SEQ_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:165 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:166 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:167 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:168 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:169 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:170 `API_OPTIONS,` = 0 (codec.rs :433)
    name: SEQ_S_NAME,                               // cc:171 `s_name,`
    help: SEQ_S_HELP,                               // cc:172 `s_help,`
    mod_ctor: true,                                 // cc:173 `mod_ctor,`
    mod_dtor: true,                                 // cc:174 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:176 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                               // cc:177 `-1,` — UNLIMITED per-rule seqs
    protos: PROTO_BIT__TCP,                         // cc:177 `PROTO_BIT__TCP,` (same mask as ack)
    pinit: false,                                   // cc:178-:181 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:182 `seq_ctor,`
    dtor: true,                                     // cc:183 `seq_dtor,`
    verify: false,                                  // cc:184 `nullptr`
};

/// cc:187-:195 the export table — the BUILDING_SO arm (cc:187-:188 `SO_PUBLIC
/// const BaseApi* snort_plugins[]`) and the #else arm (cc:190-:191 `const
/// BaseApi* ips_seq[]`) BOTH fold to the same ground-shape face: the 19p
/// IpsApiTable deviation — the trailing nullptr terminator rides the
/// slice length (the 18c CodecTable posture, codec.rs :470; the PluginManager
/// walk is not in this row). The ground row is `&seq_api.base` (the
/// BaseApi head); the Rust face carries the whole record (the seam flattened
/// the head, 19p). Declared in the codec-instance shape (cd_default.rs :96).
pub const IPS_SEQ_API_TABLE: IpsApiTable = &[&SEQ_API];

/// cc:50 the config RangeCheck default seat, re-exported so the twin can pin
/// the ctor's `config(c)` copy against a fresh Default without re-importing
/// the framework path (the RcOp::Max default posture, range.rs :47).
pub fn seq_default_config() -> RangeCheck {
    RangeCheck {
        op: RcOp::Max,
        min: 0,
        max: 0,
    }
}