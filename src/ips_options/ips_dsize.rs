//! Port of snort3 src/ips_options/ips_dsize.cc (198 L, md5
//! 0c5c7b81beab51e801a04edf1dd96a14) — the TWENTY-EIGHTH body of the
//! ips_options fleet campaign (rows 19q-31 landed the first twenty-seven:
//! rem, gid, rev, sid, target, msg, priority, soid, classtype, js_data,
//! enable, pkt_data, metadata, detection_filter, file_meta, raw_data,
//! vba_data, ack, fragoffset, seq, ttl, window, icode, itype). dsize mirrors
//! the row-25 ack / row-27 seq / row-29 window / row-30 icode / row-31 itype
//! shape over the framework RangeCheck helper and reads the packet PAYLOAD
//! SIZE (cc:87 `config.eval(p->dsize)`) where ack read the ACK, seq the
//! SEQUENCE, window the WINDOW, icode the CODE and itype the TYPE. THE ONLY
//! ground body whose eval runs the payload size through config.eval
//! (repo-wide grep of ips_options/*.cc for `config.eval(p->dsize)`: EXACTLY
//! ONE hit, ips_dsize.cc:87 — packet.h :166 `uint16_t dsize = 0;` the packet
//! payload size). The p->dsize read seat itself is NOT a first: raw_data
//! (cc:51 `c.set(s_name, p->data, p->dsize)`), cvs (cc:147
//! `CvsDecode(p->data, p->dsize, ...)`), rpc (cc:166/cc:169 `p->dsize >= 28`
//! / `>= 24`) and replace (cc:187 `at >= p->data + p->dsize`) all read
//! p->dsize for BUFFER bounds / decode legs — NONE runs it through
//! RangeCheck::eval; the dsize body is the FIRST + ONLY config.eval(p->dsize).
//! The cc:84 REBUILT_STREAM/is_pdu_start fake-packet gate is ALSO dsize-
//! unique among the option bodies (ips_flow.cc:163 reads PKT_REBUILT_STREAM
//! ALONE for the stream leg — no is_pdu_start() pairing; the cc:324
//! is_pdu_start() face is the packet.h `bool is_pdu_start() const { return
//! (packet_flags & PKT_PDU_HEAD) != 0; }`). The ~range / PT_INTERVAL param +
//! the RangeCheck-taking option ctor are row-25 ack ordinals (cc:101 /
//! cc:154-:157) — NOT re-claimed. The -1 max_per_rule seat (cc:180 `-1, 0,`)
//! is SHARED ground (20 bodies carry -1); the protos seat is 0 (cc:180 `0,`
//! — PROTO_BIT__NONE, the 20b raw_data zero-mask posture) — NOT a first.
//!
//! The module owns the RangeCheck member (cc:125 `RangeCheck data;`), resets
//! it in begin() (cc:128-:132 `data.init();`), validates the `~range` string
//! against the cc:97 `RANGE "0:65535"` bound in set() (cc:134-:138), and the
//! option carries the resolved RangeCheck as its `config` seat (cc:50
//! `RangeCheck config;`). The option's hash()/operator== (cc:57-:75) combine
//! the config RangeCheck hash with the IpsOption base hash via the ground
//! mix/finalize faces.
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and
//! #ifdef BUILDING_SO (cc:190-:194) — both carry as DEVIATIONS (the Rust
//! tree has no config.h and no SO build face; the export table rides the
//! #else arm shape, cc:193-:198), the same posture as rows 19q-31.
//!
//! DEVIATIONS (row 32):
//! * the cc:84-:90 eval packet-runtime faces (p->packet_flags,
//!   p->is_pdu_start(), p->dsize) are NOT landed (the Packet owner is not in
//!   the port); the eval rides a row-scoped read face (DsizeEvalReadFace)
//!   declared in THIS file on the ack/seq/window/icode/itype EvalReadFace
//!   precedent — the face carries the packet_flags + is_pdu_start() fake-
//!   packet gate (packet.h :136 `uint64_t packet_flags = 0;` + :324
//!   is_pdu_start() over :58 PKT_PDU_HEAD) and the resolved payload size u16
//!   (packet.h :166 `uint16_t dsize = 0;`);
//! * the cc:80 `RuleProfile profile(dsizePerfStats);` profiler seat rides as
//!   a no-op cite (no RuleProfile Rust type; the cc:35 thread-local has no
//!   landed owner, 18a posture);
//! * the cc:118-:119 `get_profile()` override returns a NON-NULL pointer to
//!   the cc:35 thread-local; ProfileStats has NO landed Rust owner, so the
//!   pointer face rides the landed bool seat (module.rs :218 TRUE==non-null)
//!   as TRUE (the js_data :139 posture);
//! * the s_params[] row (cc:101-:102, "check if packet payload size is in the
//!   given range") is a GROUND 5-field row whose range/help slots the landed
//!   Parameter (16c) does not carry (name/ptype/deflt only) — the same
//!   deferred-row posture as 19q-31; the PT_INTERVAL type rides the landed
//!   Type enum (parameter.rs :16);
//! * the cc:87 `config.eval(p->dsize)` ground call passes the u16 payload
//!   size as an int64_t; the landed RangeCheck::eval (range.rs :290) takes
//!   i64, so the u16 widens losslessly;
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

/// cc:33 `#define s_name "dsize"` — the module/option name identity.
pub const DSIZE_S_NAME: &str = "dsize";

/// cc:107-:108 the MULTI-LINE `#define s_help \` +
/// `"rule option to test payload size"` (the 19q-31 multi-line
/// #define posture — the macro NAME line and the string line are separate
/// faces).
pub const DSIZE_S_HELP: &str = "rule option to test payload size";

/// cc:97 `#define RANGE "0:65535"` — the cc:101 param default and the
/// cc:137 validate() bound string; "0:65535" is the u16 payload-size field
/// bound (the window "0:65535" bound because both are u16 — the ack "0:" /
/// icode/itype "0:255" posture).
pub const DSIZE_RANGE: &str = "0:65535";

// ============================================================================
// cc:84-:90 the eval packet-runtime READ face (row-scoped, the ack/seq/
// window/icode/itype EvalReadFace precedent). The full snort::Packet owner
// is NOT landed (the Packet OWNER NEVER lands before row 20 — tracer.rs
// :133 "cite-never-carry, NEVER forked"), so the eval rides a row-scoped
// read face: the cc:84 packet_flags/is_pdu_start() fake-packet gate and the
// cc:87 p->dsize payload size u16.
// ============================================================================

/// The row-scoped packet READ face the cc:84-:90 eval touches. packet_flags
/// carries the cc:84 `p->packet_flags & PKT_REBUILT_STREAM` leg (packet.h
/// :136 `uint64_t packet_flags = 0;` + :48 `#define PKT_REBUILT_STREAM
/// 0x00000002`); is_pdu_start carries the cc:84 `!p->is_pdu_start()` leg
/// (packet.h :324 `bool is_pdu_start() const { return (packet_flags &
/// PKT_PDU_HEAD) != 0; }`, :58 PKT_PDU_HEAD=0x100); dsize carries the cc:87
/// `p->dsize` resolved payload size (packet.h :166 `uint16_t dsize = 0;`).
#[derive(Debug, Default)]
pub struct DsizeEvalReadFace {
    pub packet_flags: u64,   // cc:84 `p->packet_flags` (packet.h :136)
    pub is_pdu_start: bool,  // cc:84 `p->is_pdu_start()` (packet.h :324)
    pub dsize: u16,          // cc:87 `p->dsize` (packet.h :166, u16)
}

/// packet.h :48 `#define PKT_REBUILT_STREAM 0x00000002` — the cc:84 gate bit.
pub const PKT_REBUILT_STREAM: u64 = 0x00000002;
/// packet.h :58 `#define PKT_PDU_HEAD 0x00000100` — the cc:324 is_pdu_start()
/// gate bit.
pub const PKT_PDU_HEAD: u64 = 0x00000100;

/// cc:110-:126 `class DsizeModule : public Module` — the embedded-base face
/// (the 19a posture). The ground `DsizeModule() : Module(s_name, s_help,
/// s_params)` (cc:113) rides Module::new_params; the cc:125 `RangeCheck
/// data;` member is the set() write seat / ctor read seat. (No derive(Debug):
/// the ground Module base does not carry a Debug face; the data seat is
/// twin-pinned.)
pub struct DsizeModule {
    base: Module,
    /// cc:125 `RangeCheck data;` — the begin()/set() write seat the
    /// dsize_ctor reads (the resolved payload-size range the option's config
    /// copies).
    pub data: RangeCheck,
}

impl DsizeModule {
    /// cc:113 `DsizeModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:125 `data`
    /// default-constructs to the RangeCheck Default (op=Max, min=0, max=0 —
    /// range.rs :47).
    pub fn new() -> DsizeModule {
        DsizeModule {
            base: Module::new_params(DSIZE_S_NAME, DSIZE_S_HELP, Some(&DSIZE_S_PARAMS), false),
            data: RangeCheck::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:128-:132 `bool DsizeModule::begin(const char*, int, SnortConfig*)
    /// { data.init(); return true; }` — the ground RESETS the RangeCheck to
    /// the op=Max default on each rule begin. The ground ignores all three
    /// args; the landed face ignores them too (the _fqn/_idx underscore
    /// seats). (The row-25 ack begin() precedent — a begin() that writes a
    /// member; here the write is RangeCheck::init.)
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data.init(); // cc:130 `data.init();`
        true // cc:131 `return true;`
    }

    /// cc:134-:138 `bool DsizeModule::set(const char*, Value& v,
    /// SnortConfig*) { assert(v.is("~range")); return
    /// data.validate(v.get_string(), RANGE); }` — the param-bind write face.
    /// The ground const char* arg is UNREAD (the is()~range binding face);
    /// the SnortConfig* param UNNAMED (never-read posture). The assert rides
    /// debug_assert (the cd_geneve.rs :585 C-assert posture); the cc:137
    /// validate() rides the landed RangeCheck::validate face (range.rs :306,
    /// Option<&[u8]> bound) over the cc:97 RANGE "0:65535".
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~range"), "ips_dsize.cc:136 C assert(v.is(\"~range\"))");
        self.data.validate(v.get_string(), Some(DSIZE_RANGE.as_bytes())) // cc:137
    }
}

/// clippy new_without_default: the cc:113 ctor has no arguments, so the
/// Default impl IS the ctor (ground `DsizeModule() : Module(...)`).
impl Default for DsizeModule {
    fn default() -> DsizeModule {
        DsizeModule::new()
    }
}

impl ModuleVirt for DsizeModule {
    /// cc:121-:122 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:118-:119 `ProfileStats* get_profile() const override { return
    /// &dsizePerfStats; }` — the ground returns a NON-NULL pointer to the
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
    // defaults are never reached by the dsize write path.
}

/// cc:98-:105 `static const Parameter s_params[]` — the positional-only
/// `~range` INTERVAL parameter (cc:101-:102) over the PT_MAX sentinel
/// (cc:104). The PT_INTERVAL param seat is the row-25 ack ordinal (cc:101) —
/// NOT re-claimed. The ground rows are 5-field (name/type/range/default/help);
/// the landed Parameter face (framework/parameter.rs, 16c) carries
/// name/ptype/deflt only — the range+help slots stay deferred (deviation row
/// 32). The PT_INTERVAL type rides the landed Type enum (parameter.rs :16).
/// The cc:101 default is the cc:97 RANGE "0:65535". The sentinel row matches
/// module.rs NULL_PARAMS (name None, ptype PtMax, deflt None).
pub static DSIZE_S_PARAMS: [Parameter; 2] = [
    // cc:101-:102 `{ "~range", Parameter::PT_INTERVAL, RANGE, nullptr, "check if packet payload size is in the given range" }`
    Parameter {
        name: Some("~range"),
        ptype: PtType::PtInterval,
        deflt: Some(DSIZE_RANGE), // cc:101 `RANGE` = "0:65535" (default) — help deferred
    },
    // cc:104 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:37-:51 `class DsizeOption : public IpsOption` — the option whose ctor
/// takes the module's RangeCheck (cc:40 `DsizeOption(const RangeCheck& c) :
/// IpsOption(s_name), config(c) { }`). The RangeCheck-ctor seat is the
/// row-25 ack ordinal (cc:154-:157) — NOT re-claimed. The ground overrides
/// hash (cc:57), operator== (cc:68), and eval (cc:78); the landed IpsOption
/// (ips_option.rs :56-:66) is a plain struct with INHERENT methods and NO
/// trait virtuals, so the overrides ride as inherent faces on this struct.
/// The cc:40 `IpsOption(s_name)` base init (name=dsize, type=OTHER default)
/// rides the embedded IpsOption identity; the cc:50 `RangeCheck config;` is
/// the resolved-range seat the eval reads.
pub struct DsizeOption {
    base: IpsOption,    // cc:40 `IpsOption(s_name)` — name=dsize, type=OTHER
    config: RangeCheck, // cc:50 `RangeCheck config;` — the ctor's `c` copy
}

impl DsizeOption {
    /// cc:40-:41 `DsizeOption(const RangeCheck& c) : IpsOption(s_name),
    /// config(c) { }` — the ground ctor; the 1-arg IpsOption base uses the
    /// RULE_OPTION_TYPE_OTHER default (ips_option.h :158).
    pub fn new(config: RangeCheck) -> DsizeOption {
        DsizeOption {
            base: IpsOption::new(DSIZE_S_NAME, crate::framework::ips_option::OptionType::Other),
            config, // cc:40 `config(c)` — the module data copy
        }
    }

    /// the base-option seat (the 19q-31 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:50 the config RangeCheck read seat (the twin pins the ctor's
    /// `config(c)` copy through this face).
    pub fn config(&self) -> &RangeCheck {
        &self.config
    }

    /// cc:57-:66 `uint32_t DsizeOption::hash() const { uint32_t a =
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

    /// cc:68-:75 `bool DsizeOption::operator==(const IpsOption& ips) const {
    /// if ( !IpsOption::operator==(ips) ) return false; const DsizeOption&
    /// rhs = static_cast<const DsizeOption&>(ips); return config ==
    /// rhs.config; }` — the ground requires BOTH the IpsOption base name
    /// equality AND the config RangeCheck equality. The landed face rides
    /// IpsOption::option_eq (ips_option.rs :92) + RangeCheck's derived
    /// PartialEq (range.rs :11). The ground static_cast down-cast is NOT
    /// forked (the landed face takes the base option + its config).
    /// cc:74 `return config == rhs.config;`
    pub fn option_eq(&self, other: &IpsOption, other_config: &RangeCheck) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:70-:71 `if ( !IpsOption::operator==(ips) ) return false;`
        }
        self.config == *other_config // cc:74 `return ( config == rhs.config );`
    }

    /// cc:78-:91 `EvalStatus eval(Cursor&, Packet* p) override` — the
    /// payload-size eval. THE ONLY ground body whose eval runs
    /// `config.eval(p->dsize)` (repo-wide grep, EXACTLY ONE hit). The Packet
    /// owner is NOT landed (row 20 law), so the runtime legs ride the
    /// DsizeEvalReadFace; the cc:80 RuleProfile seat is a no-op cite.
    pub fn eval(&self, _c: &mut Cursor, p: &DsizeEvalReadFace) -> EvalStatus {
        // cc:80 `RuleProfile profile(dsizePerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:35 thread-local has no
        // owner), rides as a no-op cite.

        // cc:82-:85 `/* fake packet dsizes are always wrong (unless they
        // are PDUs) */ if ((p->packet_flags & PKT_REBUILT_STREAM) &&
        // !p->is_pdu_start()) return NO_MATCH;` — the fake-packet gate.
        let rebuilt_stream = (p.packet_flags & PKT_REBUILT_STREAM) != 0;
        if rebuilt_stream && !p.is_pdu_start {
            return EvalStatus::NoMatch; // cc:85 `return NO_MATCH;`
        }

        let dsize = p.dsize as i64; // cc:87 `p->dsize` (u16 -> int64_t)
        if self.config.eval(dsize) {
            // cc:87-:88 `if ( config.eval(...) ) return MATCH;`
            EvalStatus::Match
        } else {
            EvalStatus::NoMatch
        }
    }
}

/// cc:144-:147 `static Module* mod_ctor() { return new DsizeModule; }`
/// — lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> DsizeModule {
    DsizeModule::new()
}

/// cc:149-:152 `static void mod_dtor(Module* m) { delete m; }` — the delete
/// face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: DsizeModule) {}

/// cc:154-:158 `static IpsOption* dsize_ctor(Module* p, IpsInfo&)` — the
/// RangeCheck-taking option ctor (the row-25 ack ordinal seat, NOT
/// re-claimed). The ground casts p to DsizeModule*, then `return new
/// DsizeOption(m->data);` (cc:157). The ground IGNORES the IpsInfo&
/// (unnamed). The landed face returns Some(DsizeOption) carrying a COPY of
/// the module's data RangeCheck; the record slot rides ctor=true.
pub fn dsize_ctor(p: &DsizeModule, _info: &mut IpsInfo) -> Option<DsizeOption> {
    Some(DsizeOption::new(p.data)) // cc:157 `return new DsizeOption(m->data);`
}

/// cc:160-:163 `static void dsize_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn dsize_dtor(_opt: DsizeOption) {}

// ============================================================================
// cc:165-:188 `static const IpsApi dsize_api` — the record over the 19p
// seam (framework/ips_option.rs). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin 136
// (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:172 the only feature bit the
/// dsize record sets (0x1 per the 18c codec posture; the 19q-31 per-file
/// declaration precedent, ips_rem.rs / ips_gid.rs / ... / ips_itype.rs).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:165-:188 the dsize_api record — the TWENTY-EIGHTH IpsApiRecord
/// instance. It mirrors the row-25 ack / row-30 icode / row-31 itype record
/// in the -1 max_per_rule seat (cc:180 `-1, 0,` — UNLIMITED per-rule payload
/// size checks, NOT a first: 20 ground bodies carry -1) and DIVERGES from
/// the icode/itype records in the protos seat (cc:180 `0,` — PROTO_BIT__NONE,
/// the 20b raw_data zero-mask posture, NOT the shared ICMP/TCP mask).
/// opt_type DETECTION (cc:179), dtor TRUE (cc:186 `dsize_dtor,`) match the
/// 20a-31 DETECTION records.
pub static DSIZE_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:168 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:169 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:170 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:171 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:172 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:173 `API_OPTIONS,` = 0 (codec.rs :433)
    name: DSIZE_S_NAME,                             // cc:174 `s_name,`
    help: DSIZE_S_HELP,                             // cc:175 `s_help,`
    mod_ctor: true,                                 // cc:176 `mod_ctor,`
    mod_dtor: true,                                 // cc:177 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:179 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                               // cc:180 `-1,` — UNLIMITED per-rule size checks
    protos: PROTO_BIT__NONE,                        // cc:180 `0,` — NONE=0x000000 (20b zero-mask posture)
    pinit: false,                                   // cc:181-:184 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:185 `dsize_ctor,`
    dtor: true,                                     // cc:186 `dsize_dtor,`
    verify: false,                                  // cc:187 `nullptr`
};

/// cc:190-:198 the export table — the BUILDING_SO arm (cc:190-:191 `SO_PUBLIC
/// const BaseApi* snort_plugins[]`) and the #else arm (cc:192-:193 `const
/// BaseApi* ips_dsize[]`) BOTH fold to the same ground-shape face: the 19p
/// IpsApiTable deviation — the trailing nullptr terminator (cc:197) rides the
/// slice length (the 18c CodecTable posture, codec.rs :470; the PluginManager
/// walk is not in this row). The ground row is `&dsize_api.base` (cc:196 —
/// the BaseApi head); the Rust face carries the whole record (the seam
/// flattened the head, 19p). Declared in the codec-instance shape
/// (cd_default.rs :96).
pub const IPS_DSIZE_API_TABLE: IpsApiTable = &[&DSIZE_API];

/// cc:50 the config RangeCheck default seat, re-exported so the twin can pin
/// the ctor's `config(c)` copy against a fresh Default without re-importing
/// the framework path (the RcOp::Max default posture, range.rs :47).
pub fn dsize_default_config() -> RangeCheck {
    RangeCheck {
        op: RcOp::Max,
        min: 0,
        max: 0,
    }
}