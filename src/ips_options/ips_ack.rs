//! Port of snort3 src/ips_options/ips_ack.cc (194 L, md5
//! 15d71d2b76ca41481d673e5310084ebb) — the TWENTY-FIRST body of the
//! ips_options fleet campaign (rows 19q-19y + 20a-24 landed the first twenty:
//! rem, gid, rev, sid, target, msg, priority, soid, classtype, js_data,
//! enable, pkt_data, metadata, detection_filter, file_meta, raw_data,
//! vba_data). ack is the SMALLEST remaining DETECTION body of the fleet and
//! the FIRST body of the campaign to ride the framework RangeCheck helper:
//! THE FIRST `~range` / PT_INTERVAL PARAMETER landed in the port (cc:100
//! `{ "~range", Parameter::PT_INTERVAL, RANGE, nullptr, ... }` — PT_INTERVAL
//! appears in NO landed param table pre-row-25), THE FIRST option ctor that
//! takes the module's RangeCheck (`m->data`, cc:150-:154 `return new
//! TcpAckOption(m->data);`), and THE FIRST landed body that reads the TCP
//! header at packet runtime (cc:84-:88 `p->ptrs.tcph->ack()` — the FIRST
//! LANDED/ported option to read the TCP header; NO prior landed body reads
//! p->ptrs.tcph — js_data/vba_data/pkt_data read the flow gadget buffer.
//! NOT a first ground ordinal: the ground bodies ips_flags.cc / ips_seq.cc /
//! ips_window.cc also read p->ptrs.tcph, all DETECTION).
//!
//! The module owns the RangeCheck member (cc:121 `RangeCheck data;`), resets
//! it in begin() (cc:124-:128 `data.init();`), validates the `~range` string
//! against the cc:96 `RANGE "0:"` bound in set() (cc:130-:134), and the
//! option carries the resolved RangeCheck as its `config` seat (cc:56
//! `RangeCheck config;`). The option's hash()/operator== (cc:77-:90) combine
//! the config RangeCheck hash with the IpsOption base hash via the ground
//! mix/finalize faces.
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and
//! #ifdef BUILDING_SO (cc:186-:190) — both carry as DEVIATIONS (the Rust
//! tree has no config.h and no SO build face; the export table rides the
//! #else arm shape, cc:189-:194), the same posture as rows 19q-24.
//!
//! DEVIATIONS (row 25):
//! * the cc:80-:89 eval packet-runtime faces (p->ptrs.tcph, tcph->ack())
//!   are NOT landed (the Packet/TcpHeader owners are not in the port); the
//!   eval rides a row-scoped read face (AckEvalReadFace) declared in THIS
//!   file on the js_data/vba_data EvalReadFace precedent — the face carries
//!   the has_tcph gate and the resolved ack u32;
//! * the cc:82 `RuleProfile profile(tcpAckPerfStats);` profiler seat rides
//!   as a no-op cite (no RuleProfile Rust type; the cc:36 thread-local has
//!   no landed owner, 18a posture);
//! * the cc:114-:115 `get_profile()` override returns a NON-NULL pointer to
//!   the cc:36 thread-local; ProfileStats has NO landed Rust owner, so the
//!   pointer face rides the landed bool seat (module.rs :218 TRUE==non-null)
//!   as TRUE (the js_data :139 posture);
//! * the s_params[] row (cc:100-:101, "check if TCP ack value is ...") is a
//!   GROUND 5-field row whose range/help slots the landed Parameter (16c)
//!   does not carry (name/ptype/deflt only) — the same deferred-row posture
//!   as 19q-24; the PT_INTERVAL type DOES ride the landed Type enum
//!   (parameter.rs :16);
//! * the cc:88 `config.eval(ack)` ground call passes the u32 ack() as an
//!   int64_t; the landed RangeCheck::eval (range.rs :290) takes i64, so the
//!   u32 widens losslessly;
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

/// cc:32 `#define s_name "ack"` — the module/option name identity.
pub const ACK_S_NAME: &str = "ack";

/// cc:34-:35 `#define s_help "rule option to match on TCP ack numbers"`.
pub const ACK_S_HELP: &str = "rule option to match on TCP ack numbers";

/// cc:96 `#define RANGE "0:"` — the cc:100 param default and the cc:133
/// validate() bound string (a bare "0:" means min=0, max=unbounded-hi).
pub const ACK_RANGE: &str = "0:";

// ============================================================================
// cc:80-:89 the eval packet-runtime READ face (row-scoped, js_data/vba_data
// EvalReadFace precedent). The full snort::Packet / TcpHeader owners are NOT
// landed (the Packet OWNER NEVER lands before row 20 — tracer.rs :133
// "cite-never-carry, NEVER forked"), so the eval rides a row-scoped read
// face: the cc:84 `!p->ptrs.tcph` gate and the cc:88 `tcph->ack()` u32.
// ============================================================================

/// The row-scoped packet READ face the cc:80-:89 eval touches. has_tcph
/// carries the cc:84 `if ( !p->ptrs.tcph )` gate; ack carries the cc:88
/// `p->ptrs.tcph->ack()` resolved u32 (tcp.h :119-:120 `ntohl(th_ack)`).
#[derive(Debug, Default)]
pub struct AckEvalReadFace {
    pub has_tcph: bool, // cc:84 `p->ptrs.tcph` (packet.h :136 TcpHeader* tcph)
    pub ack: u32,       // cc:88 `p->ptrs.tcph->ack()` (tcp.h :120 ntohl(th_ack))
}

/// cc:106-:122 `class AckModule : public Module` — the embedded-base face
/// (the 19a posture). The ground `AckModule() : Module(s_name, s_help,
/// s_params)` (cc:109) rides Module::new_params; the cc:121 `RangeCheck
/// data;` member is the set() write seat / ctor read seat. (No derive(Debug):
/// the ground Module base does not carry a Debug face; the data seat is
/// twin-pinned.)
pub struct AckModule {
    base: Module,
    /// cc:121 `RangeCheck data;` — the begin()/set() write seat the
    /// ack_ctor reads (the resolved ack range the option's config copies).
    pub data: RangeCheck,
}

impl AckModule {
    /// cc:109 `AckModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:121 `data` default-constructs
    /// to the RangeCheck Default (op=Max, min=0, max=0 — range.rs :47).
    pub fn new() -> AckModule {
        AckModule {
            base: Module::new_params(ACK_S_NAME, ACK_S_HELP, Some(&ACK_S_PARAMS), false),
            data: RangeCheck::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:124-:128 `bool AckModule::begin(const char*, int, SnortConfig*)
    /// { data.init(); return true; }` — the ground RESETS the RangeCheck to
    /// the op=Max default on each rule begin. The ground ignores all three
    /// args; the landed face ignores them too (the _fqn/_idx underscore
    /// seats). (The 20a enable.rs :213 begin() precedent — a begin() that
    /// writes a member; here the write is RangeCheck::init.)
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data.init(); // cc:126 `data.init();`
        true // cc:127 `return true;`
    }

    /// cc:130-:134 `bool AckModule::set(const char*, Value& v,
    /// SnortConfig*) { assert(v.is("~range")); return
    /// data.validate(v.get_string(), RANGE); }` — the param-bind write
    /// face. The ground const char* arg is UNREAD (the is()~range binding
    /// face); the SnortConfig* param UNNAMED (never-read posture). The
    /// assert rides debug_assert (the cd_geneve.rs :585 C-assert posture);
    /// the cc:133 validate() rides the landed RangeCheck::validate face
    /// (range.rs :306, Option<&[u8]> bound) over the cc:96 RANGE "0:".
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~range"), "ips_ack.cc:132 C assert(v.is(\"~range\"))");
        self.data.validate(v.get_string(), Some(ACK_RANGE.as_bytes())) // cc:133
    }
}

/// clippy new_without_default: the cc:109 ctor has no arguments, so the
/// Default impl IS the ctor (ground `AckModule() : Module(...)`).
impl Default for AckModule {
    fn default() -> AckModule {
        AckModule::new()
    }
}

impl ModuleVirt for AckModule {
    /// cc:117-:118 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:114-:115 `ProfileStats* get_profile() const override { return
    /// &tcpAckPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:36 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:36 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE (the js_data :139 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:111-:112 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:121 `data`
    // member, and the landed ModuleVirt::set is a &self face that CANNOT
    // carry a mutable write (sfdaq_module.rs :204 law; the cd_mpls.rs :266
    // precedent). Both write seats ride the INHERENT faces above — the trait
    // defaults are never reached by the ack write path.
}

/// cc:98-:104 `static const Parameter s_params[]` — the positional-only
/// `~range` INTERVAL parameter (cc:100) over the PT_MAX sentinel. THE FIRST
/// PT_INTERVAL param landed in the port. The ground rows are 5-field
/// (name/type/range/default/help); the landed Parameter face
/// (framework/parameter.rs, 16c) carries name/ptype/deflt only — the
/// range+help slots stay deferred (deviation row 25). The PT_INTERVAL type
/// rides the landed Type enum (parameter.rs :16). The cc:100 default is the
/// cc:96 RANGE "0:". The sentinel row matches module.rs NULL_PARAMS (name
/// None, ptype PtMax, deflt None).
pub static ACK_S_PARAMS: [Parameter; 2] = [
    // cc:100-:101 `{ "~range", Parameter::PT_INTERVAL, RANGE, nullptr, "check if TCP ack value is ..." }`
    Parameter {
        name: Some("~range"),
        ptype: PtType::PtInterval,
        deflt: Some(ACK_RANGE), // cc:100 `RANGE` = "0:" (default) — help deferred
    },
    // cc:103 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:40-:57 `class TcpAckOption : public IpsOption` — the option whose ctor
/// takes the module's RangeCheck (cc:44 `TcpAckOption(const RangeCheck& c)
/// : IpsOption(s_name), config(c) { }`). THE FIRST landed option ctor that
/// takes the module's RangeCheck member. The ground overrides hash (cc:77),
/// operator== (cc:82), and eval (cc:80); the landed IpsOption (ips_option.rs
/// :56-:66) is a plain struct with INHERENT methods and NO trait virtuals,
/// so the overrides ride as inherent faces on this struct. The cc:44
/// `IpsOption(s_name)` base init (name=ack, type=OTHER default) rides the
/// embedded IpsOption identity; the cc:56 `RangeCheck config;` is the
/// resolved-range seat the eval reads.
pub struct TcpAckOption {
    base: IpsOption,   // cc:44 `IpsOption(s_name)` — name=ack, type=OTHER
    config: RangeCheck, // cc:56 `RangeCheck config;` — the ctor's `c` copy
}

impl TcpAckOption {
    /// cc:44-:45 `TcpAckOption(const RangeCheck& c) : IpsOption(s_name),
    /// config(c) { }` — the ground ctor; the 1-arg IpsOption base uses the
    /// RULE_OPTION_TYPE_OTHER default (ips_option.h :158). THE FIRST landed
    /// option ctor taking the module's RangeCheck.
    pub fn new(config: RangeCheck) -> TcpAckOption {
        TcpAckOption {
            base: IpsOption::new(ACK_S_NAME, crate::framework::ips_option::OptionType::Other),
            config, // cc:44 `config(c)` — the module data copy
        }
    }

    /// the base-option seat (the 19q-24 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:59-:60 the config RangeCheck read seat (the twin pins the ctor's
    /// `config(c)` copy through this face).
    pub fn config(&self) -> &RangeCheck {
        &self.config
    }

    /// cc:77-:80 `uint32_t TcpAckOption::hash() const { uint32_t a =
    /// config.hash(); uint32_t b = IpsOption::hash(); uint32_t c = 0;
    /// mix(a,b,c); finalize(a,b,c); return c; }` — the ground combines the
    /// config RangeCheck hash with the IpsOption base hash via the ground
    /// mix/finalize faces (hash_key_operations.h). The landed faces:
    /// RangeCheck::hash (range.rs :344) + IpsOption::hash (ips_option.rs
    /// :83) + crate::hash::mix/finalize.
    pub fn hash(&self) -> u32 {
        let mut a = self.config.hash(); // cc:78 `config.hash()`
        let mut b = self.base.hash();   // cc:79 `IpsOption::hash()`
        let mut c = 0u32;           // cc:79 `uint32_t c = 0;`
        mix(&mut a, &mut b, &mut c);     // cc:80 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c); // cc:81 `finalize(a,b,c);`
        c // cc:81 `return c;`
    }

    /// cc:82-:88 `bool TcpAckOption::operator==(const IpsOption& ips) const
    /// { if ( !IpsOption::operator==(ips) ) return false; const
    /// TcpAckOption& rhs = static_cast<const TcpAckOption&>(ips); return
    /// ( config == rhs.config ); }` — the ground requires BOTH the IpsOption
    /// base name equality AND the config RangeCheck equality. The landed
    /// face rides IpsOption::option_eq (ips_option.rs :92) + RangeCheck's
    /// derived PartialEq (range.rs :11). The ground static_cast down-cast is
    /// NOT forked (the landed face takes the base option + its config).
    pub fn option_eq(&self, other: &IpsOption, other_config: &RangeCheck) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:84-:85 `if ( !IpsOption::operator==(ips) ) return false;`
        }
        self.config == *other_config // cc:88 `return ( config == rhs.config );`
    }

    /// cc:80-:89 `EvalStatus eval(Cursor&, Packet* p) override` — the FIRST
    /// landed body to read the TCP header at packet runtime. The Packet /
    /// TcpHeader owners are NOT landed (row 20 law), so the runtime legs
    /// ride the AckEvalReadFace; the cc:82 RuleProfile seat is a no-op cite.
    pub fn eval(&self, _c: &mut Cursor, p: &AckEvalReadFace) -> EvalStatus {
        // cc:82 `RuleProfile profile(tcpAckPerfStats);` — profiler seat NOT
        // landed (no RuleProfile Rust type; cc:36 thread-local has no
        // owner), rides as a no-op cite.
        if !p.has_tcph {
            // cc:84 `if ( !p->ptrs.tcph )`
            return EvalStatus::NoMatch; // cc:85 `return NO_MATCH;`
        }
        let ack = p.ack as i64; // cc:88 `auto ack = p->ptrs.tcph->ack();` (u32 -> int64_t)
        if self.config.eval(ack) {
            // cc:90 `return config.eval(ack) ? MATCH : NO_MATCH;`
            EvalStatus::Match
        } else {
            EvalStatus::NoMatch
        }
    }
}

/// cc:140-:143 `static Module* mod_ctor() { return new AckModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> AckModule {
    AckModule::new()
}

/// cc:145-:148 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: AckModule) {}

/// cc:150-:154 `static IpsOption* ack_ctor(Module* p, IpsInfo&)` — THE FIRST
/// landed option ctor that takes the module's RangeCheck. The ground casts
/// p to AckModule*, then `return new TcpAckOption(m->data);` (cc:153). The
/// ground IGNORES the IpsInfo& (unnamed). The landed face returns
/// Some(TcpAckOption) carrying a COPY of the module's data RangeCheck; the
/// record slot rides ctor=true.
pub fn ack_ctor(p: &AckModule, _info: &mut IpsInfo) -> Option<TcpAckOption> {
    Some(TcpAckOption::new(p.data)) // cc:153 `return new TcpAckOption(m->data);`
}

/// cc:156-:159 `static void ack_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn ack_dtor(_opt: TcpAckOption) {}

// ============================================================================
// cc:161-:184 `static const IpsApi ack_api` — the record over the 19p
// seam (framework/ips_option.rs). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin 136
// (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:168 the only feature bit the
/// ack record sets (0x1 per the 18c codec posture; the 19q-24 per-file
/// declaration precedent, ips_rem.rs / ips_gid.rs / ... / ips_vba_data.rs).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:161-:184 the ack_api record — the TWENTY-FIRST IpsApiRecord instance.
/// It diverges from the 20a-24 records in TWO seats: max_per_rule -1 (cc:176
/// `-1,` — UNLIMITED per-rule acks, vs the 0/1 of the 20a-24 records) and a
/// REAL param'd option ctor (ctor=true, ack_ctor taking the module RangeCheck).
/// opt_type DETECTION (cc:175), protos PROTO_BIT__TCP (cc:176), dtor TRUE
/// (cc:182 `ack_dtor,`) match the 20a-24 DETECTION records.
pub static ACK_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:164 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:165 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:166 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:167 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:168 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:169 `API_OPTIONS,` = 0 (codec.rs :433)
    name: ACK_S_NAME,                               // cc:170 `s_name,`
    help: ACK_S_HELP,                               // cc:171 `s_help,`
    mod_ctor: true,                                 // cc:172 `mod_ctor,`
    mod_dtor: true,                                 // cc:173 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:175 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                               // cc:176 `-1,` — UNLIMITED per-rule acks
    protos: PROTO_BIT__TCP,                         // cc:176 `PROTO_BIT__TCP,` = 0x2
    pinit: false,                                   // cc:177-:180 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:181 `ack_ctor,` (FIRST RangeCheck-taking ctor)
    dtor: true,                                     // cc:182 `ack_dtor,`
    verify: false,                                  // cc:183 `nullptr`
};

/// cc:186-:194 the export table — the BUILDING_SO arm (cc:186-:187 `SO_PUBLIC
/// const BaseApi* snort_plugins[]`) and the #else arm (cc:189-:190 `const
/// BaseApi* ips_ack[]`) BOTH fold to the same ground-shape face: the 19p
/// IpsApiTable deviation — the trailing nullptr terminator rides the slice
/// length (the 18c CodecTable posture, codec.rs :470; the PluginManager walk
/// is not in this row). The ground row is `&ack_api.base` (the BaseApi
/// head); the Rust face carries the whole record (the seam flattened the
/// head, 19p). Declared in the codec-instance shape (cd_default.rs :96).
pub const IPS_ACK_API_TABLE: IpsApiTable = &[&ACK_API];

/// cc:56 the config RangeCheck default seat, re-exported so the twin can pin
/// the ctor's `config(c)` copy against a fresh Default without re-importing
/// the framework path (the RcOp::Max default posture, range.rs :47).
pub fn ack_default_config() -> RangeCheck {
    RangeCheck {
        op: RcOp::Max,
        min: 0,
        max: 0,
    }
}