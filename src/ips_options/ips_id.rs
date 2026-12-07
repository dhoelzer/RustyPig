//! Port of snort3 src/ips_options/ips_id.cc (198 L, md5
//! 15a88d71c662e9bb597c7f78d18bc40a) — the TWENTY-NINTH body of the
//! ips_options fleet campaign (rows 19q-32 landed the first twenty-eight:
//! rem, gid, rev, sid, target, msg, priority, soid, classtype, js_data,
//! enable, pkt_data, metadata, detection_filter, file_meta, raw_data,
//! vba_data, ack, fragoffset, seq, ttl, window, icode, itype, dsize). id
//! mirrors the row-25 ack / row-26 fragoffset / row-32 dsize shape over the
//! framework RangeCheck helper and reads the IP IDENTIFICATION field
//! (cc:83 `config.eval(p->ptrs.ip_api.id())`) where fragoffset read the frag
//! OFFSET and dsize read the PAYLOAD SIZE. THE ONLY ground body whose eval
//! runs the IP id through config.eval (repo-wide grep of ips_options/*.cc
//! for `config.eval(p->ptrs.ip_api.id())`: EXACTLY ONE hit, ips_id.cc:83 —
//! ip.h :58 `uint32_t id() const;`, ip.cc :176-:189 the resolver). The
//! cc:80 `!p->has_ip()` gate is SHARED ground (fragbits cc:320 + fragoffset
//! cc:80 gate the same way) — NOT a first; the IP-header READ seat is the
//! row-26 fragoffset ordinal (the FIRST LANDED/ported body to read the IP
//! header at packet runtime) — NOT re-claimed. The `~range` / PT_INTERVAL
//! param + the RangeCheck-taking option ctor are row-25 ack ordinals (cc:97 /
//! cc:154-:157) — NOT re-claimed. The -1 max_per_rule seat (cc:180 `-1, 0,`)
//! is SHARED ground (20 bodies carry -1); the protos seat is 0 (cc:180 `0,`
//! — PROTO_BIT__NONE, the 20b/fragoffset zero-mask posture) — NOT a first.
//!
//! The module owns the RangeCheck member (cc:121 `RangeCheck data;`), resets
//! it in begin() (cc:124-:128 `data.init();`), validates the `~range` string
//! against the cc:93 `RANGE "0:"` (the OPEN-ENDED ack posture — min only, no
//! ceiling) bound in set() (cc:130-:134), and the option carries the resolved
//! RangeCheck as its `config` seat (cc:49 `RangeCheck config;`). The option's
//! hash()/operator== (cc:56-:74) combine the config RangeCheck hash with the
//! IpsOption base hash via the ground mix/finalize faces.
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and
//! #ifdef BUILDING_SO (cc:190-:194) — both carry as DEVIATIONS (the Rust
//! tree has no config.h and no SO build face; the export table rides the
//! #else arm shape, cc:193-:198), the same posture as rows 19q-32.
//!
//! DEVIATIONS (row 33):
//! * the cc:80-:86 eval packet-runtime faces (p->has_ip(), ip_api.id()) are
//!   NOT landed (the Packet/IpApi owners are not in the port); the eval rides
//!   a row-scoped read face (IdEvalReadFace) declared in THIS file on the
//!   ack/fragoffset EvalReadFace precedent — the face carries the has_ip gate
//!   (packet.h :193 `has_ip() = ptrs.ip_api.is_ip()`; the landed
//!   packet_constraints.rs :48 cite posture `iat==IAT_4||iat==IAT_6`) and the
//!   resolved id() u32 (ip.cc :176-:189 — IAT_4 reads IP4Hdr::id(), IAT_6
//!   reads the inner IP6Frag::id(), else 0);
//! * the cc:78 `RuleProfile profile(ipIdPerfStats);` profiler seat rides as
//!   a no-op cite (no RuleProfile Rust type; the cc:35 thread-local has no
//!   landed owner, 18a posture);
//! * the cc:114-:115 `get_profile()` override returns a NON-NULL pointer to
//!   the cc:35 thread-local; ProfileStats has NO landed Rust owner, so the
//!   pointer face rides the landed bool seat (module.rs :218 TRUE==non-null)
//!   as TRUE (the js_data :139 posture);
//! * the s_params[] row (cc:97-:98, "check if the IP ID is in the given
//!   range") is a GROUND 5-field row whose range/help slots the landed
//!   Parameter (16c) does not carry (name/ptype/deflt only) — the same
//!   deferred-row posture as 19q-32; the PT_INTERVAL type rides the landed
//!   Type enum (parameter.rs :16);
//! * the cc:83 `config.eval(p->ptrs.ip_api.id())` ground call passes the
//!   u32 id() as an int64_t; the landed RangeCheck::eval (range.rs :290)
//!   takes i64, so the u32 widens losslessly;
//! * Usage::DETECT rides the 18d landed const (codec_module.rs
//!   C_USAGE_DETECT=3), NEVER re-authored (the module.h:216 cite lives
//!   THERE, one-home law).

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__NONE;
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

/// cc:33 `#define s_name "id"` — the module/option name identity.
pub const ID_S_NAME: &str = "id";

/// cc:103-:104 the MULTI-LINE `#define s_help \` +
/// `"rule option to check the IP ID field"` (the 19q-32 multi-line
/// #define posture — the macro NAME line and the string line are separate
/// faces).
pub const ID_S_HELP: &str = "rule option to check the IP ID field";

/// cc:93 `#define RANGE "0:"` — the cc:97 param default and the cc:133
/// validate() bound string; "0:" is the OPEN-ENDED ack posture (min=0, no
/// ceiling — the IP id field is u32, so there is no useful upper bound; the
/// dsize "0:65535" / fragoffset "0:8192" posture diverges because those
/// fields carry field ceilings).
pub const ID_RANGE: &str = "0:";

// ============================================================================
// cc:80-:86 the eval packet-runtime READ face (row-scoped, the ack/fragoffset
// EvalReadFace precedent). The full snort::Packet / IpApi owners are NOT
// landed (the Packet OWNER NEVER lands before row 20 — tracer.rs :133
// "cite-never-carry, NEVER forked"), so the eval rides a row-scoped read
// face: the cc:80 `!p->has_ip()` gate and the cc:83 `ip_api.id()` u32.
// ============================================================================

/// The row-scoped packet READ face the cc:80-:86 eval touches. has_ip
/// carries the cc:80 `if (!p->has_ip())` gate (packet.h :193
/// `has_ip() = ptrs.ip_api.is_ip()`; the landed packet_constraints.rs :48
/// cite posture `iat==IAT_4||iat==IAT_6`, NEVER forked); id carries the cc:83
/// `p->ptrs.ip_api.id()` resolved u32 (ip.cc :176-:189 — IAT_4 reads
/// IP4Hdr::id(), IAT_6 reads the inner IP6Frag::id(), else 0).
#[derive(Debug, Default)]
pub struct IdEvalReadFace {
    pub has_ip: bool, // cc:80 `p->has_ip()` (packet.h :193)
    pub id: u32,      // cc:83 `p->ptrs.ip_api.id()` (ip.cc :176, u32)
}

/// cc:106-:122 `class IpIdModule : public Module` — the embedded-base face
/// (the 19a posture). The ground `IpIdModule() : Module(s_name, s_help,
/// s_params)` (cc:109) rides Module::new_params; the cc:121 `RangeCheck
/// data;` member is the set() write seat / ctor read seat. (No derive(Debug):
/// the ground Module base does not carry a Debug face; the data seat is
/// twin-pinned.)
pub struct IpIdModule {
    base: Module,
    /// cc:121 `RangeCheck data;` — the begin()/set() write seat the
    /// id_ctor reads (the resolved IP-id range the option's config copies).
    pub data: RangeCheck,
}

impl IpIdModule {
    /// cc:109 `IpIdModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:121 `data`
    /// default-constructs to the RangeCheck Default (op=Max, min=0, max=0 —
    /// range.rs :47).
    pub fn new() -> IpIdModule {
        IpIdModule {
            base: Module::new_params(ID_S_NAME, ID_S_HELP, Some(&ID_S_PARAMS), false),
            data: RangeCheck::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:124-:128 `bool IpIdModule::begin(const char*, int, SnortConfig*)
    /// { data.init(); return true; }` — the ground RESETS the RangeCheck to
    /// the op=Max default on each rule begin. The ground ignores all three
    /// args; the landed face ignores them too (the _fqn/_idx underscore
    /// seats). (The row-25 ack begin() precedent — a begin() that writes a
    /// member; here the write is RangeCheck::init.)
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data.init(); // cc:126 `data.init();`
        true // cc:127 `return true;`
    }

    /// cc:130-:134 `bool IpIdModule::set(const char*, Value& v,
    /// SnortConfig*) { assert(v.is("~range")); return
    /// data.validate(v.get_string(), RANGE); }` — the param-bind write face.
    /// The ground const char* arg is UNREAD (the is()~range binding face);
    /// the SnortConfig* param UNNAMED (never-read posture). The assert rides
    /// debug_assert (the cd_geneve.rs :585 C-assert posture); the cc:133
    /// validate() rides the landed RangeCheck::validate face (range.rs :306,
    /// Option<&[u8]> bound) over the cc:93 RANGE "0:".
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~range"), "ips_id.cc:132 C assert(v.is(\"~range\"))");
        self.data.validate(v.get_string(), Some(ID_RANGE.as_bytes())) // cc:133
    }
}

/// clippy new_without_default: the cc:109 ctor has no arguments, so the
/// Default impl IS the ctor (ground `IpIdModule() : Module(...)`).
impl Default for IpIdModule {
    fn default() -> IpIdModule {
        IpIdModule::new()
    }
}

impl ModuleVirt for IpIdModule {
    /// cc:117-:118 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:114-:115 `ProfileStats* get_profile() const override { return
    /// &ipIdPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:35 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:35 thread-local is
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
    // defaults are never reached by the id write path.
}

/// cc:95-:101 `static const Parameter s_params[]` — the positional-only
/// `~range` INTERVAL parameter (cc:97-:98) over the PT_MAX sentinel (cc:100).
/// The PT_INTERVAL param seat is the row-25 ack ordinal (cc:97) — NOT
/// re-claimed. The ground rows are 5-field (name/type/range/default/help);
/// the landed Parameter face (framework/parameter.rs, 16c) carries
/// name/ptype/deflt only — the range+help slots stay deferred (deviation row
/// 33). The PT_INTERVAL type rides the landed Type enum (parameter.rs :16).
/// The cc:97 default is the cc:93 RANGE "0:" (the OPEN-ENDED ack posture).
/// The sentinel row matches module.rs NULL_PARAMS (name None, ptype PtMax,
/// deflt None).
pub static ID_S_PARAMS: [Parameter; 2] = [
    // cc:97-:98 `{ "~range", Parameter::PT_INTERVAL, RANGE, nullptr, "check if the IP ID is in the given range" }`
    Parameter {
        name: Some("~range"),
        ptype: PtType::PtInterval,
        deflt: Some(ID_RANGE), // cc:97 `RANGE` = "0:" (default) — help deferred
    },
    // cc:100 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:37-:50 `class IpIdOption : public IpsOption` — the option whose ctor
/// takes the module's RangeCheck (cc:40 `IpIdOption(const RangeCheck& c) :
/// IpsOption(s_name), config(c) { }`). The RangeCheck-ctor seat is the
/// row-25 ack ordinal (cc:154-:157) — NOT re-claimed. The ground overrides
/// hash (cc:56), operator== (cc:67), and eval (cc:76); the landed IpsOption
/// (ips_option.rs :56-:66) is a plain struct with INHERENT methods and NO
/// trait virtuals, so the overrides ride as inherent faces on this struct.
/// The cc:40 `IpsOption(s_name)` base init (name=id, type=OTHER default)
/// rides the embedded IpsOption identity; the cc:49 `RangeCheck config;` is
/// the resolved-range seat the eval reads.
pub struct IpIdOption {
    base: IpsOption,    // cc:40 `IpsOption(s_name)` — name=id, type=OTHER
    config: RangeCheck, // cc:49 `RangeCheck config;` — the ctor's `c` copy
}

impl IpIdOption {
    /// cc:40-:41 `IpIdOption(const RangeCheck& c) : IpsOption(s_name),
    /// config(c) { }` — the ground ctor; the 1-arg IpsOption base uses the
    /// RULE_OPTION_TYPE_OTHER default (ips_option.h :158).
    pub fn new(config: RangeCheck) -> IpIdOption {
        IpIdOption {
            base: IpsOption::new(ID_S_NAME, crate::framework::ips_option::OptionType::Other),
            config, // cc:40 `config(c)` — the module data copy
        }
    }

    /// the base-option seat (the 19q-32 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:49 the config RangeCheck read seat (the twin pins the ctor's
    /// `config(c)` copy through this face).
    pub fn config(&self) -> &RangeCheck {
        &self.config
    }

    /// cc:56-:65 `uint32_t IpIdOption::hash() const { uint32_t a =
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

    /// cc:67-:74 `bool IpIdOption::operator==(const IpsOption& ips) const {
    /// if ( !IpsOption::operator==(ips) ) return false; const IpIdOption&
    /// rhs = static_cast<const IpIdOption&>(ips); return config ==
    /// rhs.config; }` — the ground requires BOTH the IpsOption base name
    /// equality AND the config RangeCheck equality. The landed face rides
    /// IpsOption::option_eq (ips_option.rs :92) + RangeCheck's derived
    /// PartialEq (range.rs :11). The ground static_cast down-cast is NOT
    /// forked (the landed face takes the base option + its config).
    /// cc:73 `return ( config == rhs.config );`
    pub fn option_eq(&self, other: &IpsOption, other_config: &RangeCheck) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:69-:70 `if ( !IpsOption::operator==(ips) ) return false;`
        }
        self.config == *other_config // cc:73 `return ( config == rhs.config );` (the GROUND parenthesises the return)
    }

    /// cc:76-:87 `EvalStatus eval(Cursor&, Packet* p) override` — the
    /// IP-id eval. THE ONLY ground body whose eval runs
    /// `config.eval(p->ptrs.ip_api.id())` (repo-wide grep, EXACTLY ONE hit).
    /// The Packet / IpApi owners are NOT landed (row 20 law), so the runtime
    /// legs ride the IdEvalReadFace; the cc:78 RuleProfile seat is a no-op
    /// cite. The cc:80 `!p->has_ip()` gate is SHARED ground (fragbits cc:320
    /// and fragoffset cc:80 gate the same way) — NOT a first; the IP-header
    /// READ seat is the row-26 fragoffset ordinal — NOT re-claimed.
    pub fn eval(&self, _c: &mut Cursor, p: &IdEvalReadFace) -> EvalStatus {
        // cc:78 `RuleProfile profile(ipIdPerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:35 thread-local has no
        // owner), rides as a no-op cite.

        if !p.has_ip {
            // cc:80 `if (!p->has_ip())`
            return EvalStatus::NoMatch; // cc:81 `return NO_MATCH;`
        }

        let id = p.id as i64; // cc:83 `p->ptrs.ip_api.id()` (u32 -> int64_t)
        if self.config.eval(id) {
            // cc:83-:84 `if ( config.eval(...) ) return MATCH;`
            EvalStatus::Match
        } else {
            EvalStatus::NoMatch
        }
    }
}

/// cc:140-:143 `static Module* mod_ctor() { return new IpIdModule; }`
/// — lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> IpIdModule {
    IpIdModule::new()
}

/// cc:145-:148 `static void mod_dtor(Module* m) { delete m; }` — the delete
/// face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: IpIdModule) {}

/// cc:154-:158 `static IpsOption* id_ctor(Module* p, IpsInfo&)` — the
/// RangeCheck-taking option ctor (the row-25 ack ordinal seat, NOT
/// re-claimed). The ground casts p to IpIdModule*, then `return new
/// IpIdOption(m->data);` (cc:157). The ground IGNORES the IpsInfo&
/// (unnamed). The landed face returns Some(IpIdOption) carrying a COPY of
/// the module's data RangeCheck; the record slot rides ctor=true.
pub fn id_ctor(p: &IpIdModule, _info: &mut IpsInfo) -> Option<IpIdOption> {
    Some(IpIdOption::new(p.data)) // cc:157 `return new IpIdOption(m->data);`
}

/// cc:160-:163 `static void id_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn id_dtor(_opt: IpIdOption) {}

// ============================================================================
// cc:165-:188 `static const IpsApi id_api` — the record over the 19p
// seam (framework/ips_option.rs). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin 136
// (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:172 the only feature bit the
/// id record sets (0x1 per the 18c codec posture; the 19q-32 per-file
/// declaration precedent, ips_rem.rs / ips_gid.rs / ... / ips_dsize.rs).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:165-:188 the id_api record — the TWENTY-NINTH IpsApiRecord instance.
/// It mirrors the row-25 ack / row-26 fragoffset / row-32 dsize record in
/// the -1 max_per_rule seat (cc:180 `-1, 0,` — UNLIMITED per-rule id checks,
/// NOT a first: 20 ground bodies carry -1) and the protos seat 0 (cc:180
/// `0,` — PROTO_BIT__NONE, the 20a/20b/fragoffset/dsize zero-mask posture).
/// opt_type DETECTION (cc:179), dtor TRUE (cc:186 `id_dtor,`) match the
/// 20a-32 DETECTION records.
pub static ID_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:168 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:169 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:170 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:171 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:172 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:173 `API_OPTIONS,` = 0 (codec.rs :433)
    name: ID_S_NAME,                                // cc:174 `s_name,`
    help: ID_S_HELP,                                // cc:175 `s_help,`
    mod_ctor: true,                                 // cc:176 `mod_ctor,`
    mod_dtor: true,                                 // cc:177 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:179 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                               // cc:180 `-1,` — UNLIMITED per-rule id checks
    protos: PROTO_BIT__NONE,                        // cc:180 `0,` — NONE=0x000000 (zero-mask posture)
    pinit: false,                                   // cc:181-:184 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:185 `id_ctor,`
    dtor: true,                                     // cc:186 `id_dtor,`
    verify: false,                                  // cc:187 `nullptr`
};

/// cc:190-:198 the export table — the BUILDING_SO arm (cc:190-:191 `SO_PUBLIC
/// const BaseApi* snort_plugins[]`) and the #else arm (cc:192-:193 `const
/// BaseApi* ips_id[]`) BOTH fold to the same ground-shape face: the 19p
/// IpsApiTable deviation — the trailing nullptr terminator (cc:197) rides the
/// slice length (the 18c CodecTable posture, codec.rs :470; the PluginManager
/// walk is not in this row). The ground row is `&id_api.base` (cc:196 —
/// the BaseApi head); the Rust face carries the whole record (the seam
/// flattened the head, 19p). Declared in the codec-instance shape
/// (cd_default.rs :96).
pub const IPS_ID_API_TABLE: IpsApiTable = &[&ID_API];

/// cc:49 the config RangeCheck default seat, re-exported so the twin can pin
/// the ctor's `config(c)` copy against a fresh Default without re-importing
/// the framework path (the RcOp::Max default posture, range.rs :47).
pub fn id_default_config() -> RangeCheck {
    RangeCheck {
        op: RcOp::Max,
        min: 0,
        max: 0,
    }
}