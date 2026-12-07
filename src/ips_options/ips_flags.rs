//! Row 49: ips_flags.cc (434 L, md5 5f9c7e5a37ac3dfd225dc8dc92010664) ->
//! ips_options/ips_flags.rs. THE TCP-CONTROL-FLAGS detection body.
//!
//! Ground faces pinned (ips_flags.cc cc:1-434):
//!   * s_name "flags" (cc:51); s_help "rule option to test TCP control
//!     flags" (cc:338-:339).
//!   * the four mode macros M_NORMAL 0 / M_ALL 1 / M_ANY 2 / M_NOT 3
//!     (cc:37-:40) and the eight flag bits R_FIN 0x01 / R_SYN 0x02 /
//!     R_RST 0x04 / R_PSH 0x08 / R_ACK 0x10 / R_URG 0x20 / R_ECE 0x40 /
//!     R_CWR 0x80 (cc:42-:49 — the ECN/CWR RFC-3168 seats).
//!   * config seat `TcpFlagCheckData` (cc:55-:60 — mode u8 + tcp_flags u8 +
//!     tcp_mask u8) = the SIXTH landed STRUCT config (rows 42/45/46/47/48
//!     ipopts/ip_proto/isdataat/rpc/base64 first..fifth).
//!   * hash (cc:81-:91): a = config.mode; b = config.tcp_flags |
//!     (config.tcp_mask << 8); c = IpsOption::hash(); mix(a,b,c);
//!     finalize(a,b,c); return c. ONE mix pass, c = the BASE hash (not a
//!     config seat) — the base-hash seat rides as c directly (NO post-mix
//!     add). NO mix_str.
//!   * operator== (cc:93-:110): base gate (cc:95) + the left->/right->
//!     compound (mode && tcp_flags && tcp_mask, cc:102-:104).
//!   * eval (cc:112-:163): the cc:118 `!p->ptrs.tcph` gate; the cc:125
//!     `th_flags & (0xFF ^ tcp_mask)` resolve; the FOUR-WAY mode switch
//!     (M_NORMAL ==, M_ALL all-set, M_NOT none-set, M_ANY any-set, cc:129-
//!     :156). Packet/TcpHeader owners NOT landed (KNOWN DEVIATIONS :642) —
//!     the runtime legs ride the cited `FlagsEvalReadFace`.
//!   * flags_parse_test (cc:169-:255): the flag-letter cascade (f/s/r/p/a/u
//!     plus '0' clears, '1'/'c'/'C' CWR, '2'/'e'/'E' ECE) + the THREE mode
//!     modifiers: '!' M_NOT / '*' M_ANY / '+' M_ALL, plus the cc:245
//!     ParseError bad-flag leg.
//!   * flags_parse_mask (cc:257-:321): the SAME letter cascade into
//!     tcp_mask, WITHOUT the '0' clear arm and WITHOUT the mode modifiers
//!     (the cc:315 ParseError bad-flag leg).
//!   * s_params (cc:327-:336): "~test_flags" PT_STRING + "~mask_flags"
//!     PT_STRING + PT_MAX sentinel.
//!   * FlagsModule (cc:341-:357): begin memsets the seat (cc:361); set()
//!     dispatches the two parse cascades (cc:367-:371); get_profile ->
//!     tcpFlagsPerfStats (cc:349-:350); get_usage -> DETECT (cc:352-:353).
//!   * flags_api (cc:401-:424): PT_IPS_OPTION, PLUGIN_SO_RELOAD,
//!     API_OPTIONS, OPT_TYPE_DETECTION, `-1, PROTO_BIT__TCP,` (cc:416 —
//!     the SECOND -1 seat of the fleet after row 47 rpc cc:338), ctor/dtor.
//!   * NO ground header (ips_flags.h ABSENT).
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION,
    PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix};
use crate::detection::rtn_checks::PROTO_BIT__TCP;
use crate::codecs::codec_module::C_USAGE_DETECT;

// ============================================================================
// cc:37-:40 the four mode macros.
// ============================================================================

/// cc:37 `#define M_NORMAL  0` — the default mode (cc:180).
pub const M_NORMAL: u8 = 0;
/// cc:38 `#define M_ALL     1` — the '+' modifier (all specified set).
pub const M_ALL: u8 = 1;
/// cc:39 `#define M_ANY     2` — the '*' modifier (any specified set).
pub const M_ANY: u8 = 2;
/// cc:40 `#define M_NOT     3` — the '!' modifier (none specified set).
pub const M_NOT: u8 = 3;

// ============================================================================
// cc:42-:49 the eight TCP flag bits (the ECN/CWR RFC-3168 seats ride the
// high nibble).
// ============================================================================

/// cc:42 `#define R_FIN          0x01`
pub const R_FIN: u8 = 0x01;
/// cc:43 `#define R_SYN          0x02`
pub const R_SYN: u8 = 0x02;
/// cc:44 `#define R_RST          0x04`
pub const R_RST: u8 = 0x04;
/// cc:45 `#define R_PSH          0x08`
pub const R_PSH: u8 = 0x08;
/// cc:46 `#define R_ACK          0x10`
pub const R_ACK: u8 = 0x10;
/// cc:47 `#define R_URG          0x20`
pub const R_URG: u8 = 0x20;
/// cc:48 `#define R_ECE          0x40  /* ECN echo, RFC 3168 */`
pub const R_ECE: u8 = 0x40;
/// cc:49 `#define R_CWR          0x80  /* Congestion Window Reduced, RFC 3168 */`
pub const R_CWR: u8 = 0x80;

/// cc:51 `#define s_name "flags"`
pub const FLAGS_S_NAME: &str = "flags";

/// cc:338-:339 `#define s_help \ "rule option to test TCP control flags"`
pub const FLAGS_S_HELP: &str = "rule option to test TCP control flags";

// ============================================================================
// cc:55-:60 `struct TcpFlagCheckData` — the SIXTH landed STRUCT config.
// ============================================================================

/// cc:55-:60 `struct TcpFlagCheckData { uint8_t mode; uint8_t tcp_flags;
/// uint8_t tcp_mask; }` — the SIXTH landed STRUCT config (rows 42/45/46/47/48
/// ipopts/ip_proto/isdataat/rpc/base64 first..fifth). Default == the cc:356
/// `TcpFlagCheckData data = {};` + cc:361 memset zero face.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpFlagCheckData {
    /// cc:57 `uint8_t mode;` — the M_* selector (cc:180 default M_NORMAL).
    pub mode: u8,
    /// cc:58 `uint8_t tcp_flags;` — the tested flag bits.
    pub tcp_flags: u8,
    /// cc:59 `uint8_t tcp_mask; /* Mask to take away from the flags check */`
    pub tcp_mask: u8,
}

// ============================================================================
// cc:112-:163 the eval packet-runtime READ face (the ack/js_data/vba_data
// EvalReadFace precedent — the Packet/TcpHeader owners are NOT landed,
// KNOWN DEVIATIONS :642).
// ============================================================================

/// The row-scoped packet READ face the cc:112-:163 eval touches. has_tcph
/// carries the cc:118 `if (!p->ptrs.tcph)` gate; th_flags carries the
/// cc:125 `p->ptrs.tcph->th_flags` u8 seat (tcp.h :86 `uint8_t th_flags;`).
#[derive(Debug, Default)]
pub struct FlagsEvalReadFace {
    /// cc:118 `p->ptrs.tcph` (packet.h TcpHeader* — the null gate).
    pub has_tcph: bool,
    /// cc:125 `p->ptrs.tcph->th_flags` (tcp.h :86 the raw flags u8).
    pub th_flags: u8,
}

// ============================================================================
// cc:62-:75 `class TcpFlagOption : public IpsOption` — the option.
// ============================================================================

/// cc:62-:75 `class TcpFlagOption : public IpsOption` — the config-seat
/// option. The ground ctor (cc:65-:66 `TcpFlagOption(const TcpFlagCheckData&
/// c) : IpsOption(s_name), config(c) { }`) rides the embedded IpsOption
/// identity; the cc:74 `TcpFlagCheckData config;` is the eval read seat.
pub struct TcpFlagOption {
    base: IpsOption, // cc:65 `IpsOption(s_name)` — name=flags, type=OTHER
    config: TcpFlagCheckData, // cc:74 `TcpFlagCheckData config;` — the ctor copy
}

impl TcpFlagOption {
    /// cc:65-:66 `TcpFlagOption(const TcpFlagCheckData& c) : IpsOption(s_name),
    /// config(c) { }` — the ground ctor; the 1-arg IpsOption base uses the
    /// RULE_OPTION_TYPE_OTHER default (the ack :231 posture).
    pub fn new(config: TcpFlagCheckData) -> TcpFlagOption {
        TcpFlagOption {
            base: IpsOption::new(FLAGS_S_NAME, crate::framework::ips_option::OptionType::Other),
            config, // cc:65 `config(c)` — the module data copy
        }
    }

    /// the base-option seat (the 19q-24 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// the config seat read face (the twin pins the ctor's `config(c)` copy).
    pub fn config(&self) -> &TcpFlagCheckData {
        &self.config
    }

    /// cc:81-:91 `uint32_t TcpFlagOption::hash() const { uint32_t a =
    /// config.mode; uint32_t b = config.tcp_flags | (config.tcp_mask << 8);
    /// uint32_t c = IpsOption::hash(); mix(a,b,c); finalize(a,b,c); return c; }`
    /// — ONE mix pass; c = the BASE IpsOption hash DIRECTLY (the base-hash
    /// seat rides as c, NOT a config seat — NO post-mix add, unlike row 47
    /// rpc's two-mix + post-mix-add shape). NO mix_str.
    pub fn hash(&self) -> u32 {
        let mut a = self.config.mode as u32; // cc:83 `uint32_t a = config.mode;`
        // cc:84 `uint32_t b = config.tcp_flags | (config.tcp_mask << 8);`
        let mut b = (self.config.tcp_flags as u32) | ((self.config.tcp_mask as u32) << 8);
        let mut c = self.base.hash(); // cc:85 `uint32_t c = IpsOption::hash();`
        mix(&mut a, &mut b, &mut c); // cc:87 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c); // cc:88 `finalize(a,b,c);`
        c // cc:90 `return c;`
    }

    /// cc:93-:110 `bool TcpFlagOption::operator==(const IpsOption& ips) const
    /// { if ( !IpsOption::operator==(ips) ) return false; ... if
    /// ((left->mode == right->mode) && (left->tcp_flags == right->tcp_flags)
    /// && (left->tcp_mask == right->tcp_mask)) return true; return false; }`
    /// — the base name gate + the left->/right-> compound (the ground
    /// static_cast down-cast is NOT forked; the landed face takes the base
    /// option + its config, the ack :271 posture).
    pub fn option_eq(&self, other: &IpsOption, other_config: &TcpFlagCheckData) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:95-:96 `if ( !IpsOption::operator==(ips) ) return false;`
        }
        // cc:102-:104 the left->/right-> compound.
        self.config.mode == other_config.mode // cc:102
            && self.config.tcp_flags == other_config.tcp_flags // cc:103
            && self.config.tcp_mask == other_config.tcp_mask // cc:104
    }

    /// cc:112-:163 `EvalStatus eval(Cursor&, Packet* p) override` — the
    /// TCP-FLAGS eval. The Packet/TcpHeader owners are NOT landed, so the
    /// runtime legs ride the FlagsEvalReadFace; the cc:114 RuleProfile seat
    /// is a no-op cite (the ack :283 posture).
    pub fn eval(&self, _c: &mut Cursor, p: &FlagsEvalReadFace) -> EvalStatus {
        // cc:114 `RuleProfile profile(tcpFlagsPerfStats);` — profiler seat
        // NOT landed (the ack :283 cite posture).
        if !p.has_tcph {
            // cc:118 `if (!p->ptrs.tcph)` — the error-appeared gate.
            return EvalStatus::NoMatch; // cc:119 `return NO_MATCH;`
        }
        let flagptr = &self.config; // cc:124 `const TcpFlagCheckData* flagptr = &config;`
        // cc:125 `uint8_t tcp_flags = p->ptrs.tcph->th_flags & (0xFF ^
        // flagptr->tcp_mask);`
        let tcp_flags = p.th_flags & (0xFFu8 ^ flagptr.tcp_mask);

        // cc:127-:160 the FOUR-WAY mode switch.
        match flagptr.mode {
            M_NORMAL => {
                // cc:129-:134 `case M_NORMAL: if (flagptr->tcp_flags ==
                // tcp_flags) /* only these set */ return MATCH; break;`
                if flagptr.tcp_flags == tcp_flags {
                    return EvalStatus::Match; // cc:132
                }
            }
            M_ALL => {
                // cc:136-:142 `case M_ALL: /* all set */ if ((flagptr->
                // tcp_flags & tcp_flags) == flagptr->tcp_flags) return MATCH;`
                if (flagptr.tcp_flags & tcp_flags) == flagptr.tcp_flags {
                    return EvalStatus::Match; // cc:140
                }
            }
            M_NOT => {
                // cc:144-:149 `case M_NOT: if ((flagptr->tcp_flags &
                // tcp_flags) == 0) /* none set */ return MATCH;`
                if (flagptr.tcp_flags & tcp_flags) == 0 {
                    return EvalStatus::Match; // cc:147
                }
            }
            M_ANY => {
                // cc:151-:156 `case M_ANY: if ((flagptr->tcp_flags &
                // tcp_flags) != 0) /* something set */ return MATCH;`
                if (flagptr.tcp_flags & tcp_flags) != 0 {
                    return EvalStatus::Match; // cc:154
                }
            }
            _ => {} // cc:158-:159 `default: /* Should never see this */ break;`
        }

        EvalStatus::NoMatch // cc:162 `return NO_MATCH;`
    }
}

// ============================================================================
// cc:169-:255 `static void flags_parse_test(const char* rule,
// TcpFlagCheckData* idx)` — the TEST-flags cascade.
// ============================================================================

/// cc:169-:255 `flags_parse_test` — the flag-letter cascade into
/// tcp_flags, PLUS the THREE mode modifiers ('!' M_NOT / '*' M_ANY / '+'
/// M_ALL) and the '0' clear arm. The cc:180 `idx->mode = M_NORMAL;` default
/// rides first; the cc:245 ParseError bad-flag leg rides the landed
/// messages::parse_error face (the cc:193/:199/:208 isdataat ParseError
/// posture — presence cite, no throw). Returns () in the ground; the landed
/// face returns the bool the set() arms ignore (the parse-error leg is the
/// only divergence).
pub fn flags_parse_test(rule: &str, idx: &mut TcpFlagCheckData) {
    // cc:180 `idx->mode = M_NORMAL; /* this is the default, unless
    // overridden */`
    idx.mode = M_NORMAL;
    for &f in rule.as_bytes() {
        match f {
            b'f' | b'F' => idx.tcp_flags |= R_FIN, // cc:186-:189
            b's' | b'S' => idx.tcp_flags |= R_SYN, // cc:191-:194
            b'r' | b'R' => idx.tcp_flags |= R_RST, // cc:196-:199
            b'p' | b'P' => idx.tcp_flags |= R_PSH, // cc:201-:204
            b'a' | b'A' => idx.tcp_flags |= R_ACK, // cc:206-:209
            b'u' | b'U' => idx.tcp_flags |= R_URG, // cc:211-:214
            b'0' => idx.tcp_flags = 0, // cc:216-:218 (the CLEAR arm)
            b'1' | b'c' | b'C' => idx.tcp_flags |= R_CWR, // cc:220-:224
            b'2' | b'e' | b'E' => idx.tcp_flags |= R_ECE, // cc:226-:230
            b'!' => idx.mode = M_NOT, // cc:232-:235 (not)
            b'*' => idx.mode = M_ANY, // cc:236-:239 (star or any)
            b'+' => idx.mode = M_ALL, // cc:240-:243 (plus or all)
            _ => {
                // cc:244-:250 `default: ParseError("bad TCP flag = '%c'" ...);
                // return;` — the ParseError face is UN-LANDED (only the
                // private NullParseError file_config.rs :138); the ground's
                // early-return leg rides as a presence cite (the row-44/45/46
                // isdataat :193/:199/:208 posture) — the seat keeps the
                // flags accumulated up to the bad byte, matching the
                // ground's early return.
                return;
            }
        }
    }
}

// ============================================================================
// cc:257-:321 `static void flags_parse_mask(const char* rule,
// TcpFlagCheckData* idx)` — the MASK-flags cascade.
// ============================================================================

/// cc:257-:321 `flags_parse_mask` — the SAME letter cascade into tcp_mask,
/// WITHOUT the '0' clear arm and WITHOUT the mode modifiers ('!'/'*'/'+'
/// are NOT valid mask chars — they fall to the cc:315 ParseError leg). The
/// cc:315 ParseError bad-flag leg rides the landed messages::parse_error
/// face.
pub fn flags_parse_mask(rule: &str, idx: &mut TcpFlagCheckData) {
    for &f in rule.as_bytes() {
        match f {
            b'f' | b'F' => idx.tcp_mask |= R_FIN, // cc:273-:276
            b's' | b'S' => idx.tcp_mask |= R_SYN, // cc:278-:281
            b'r' | b'R' => idx.tcp_mask |= R_RST, // cc:283-:286
            b'p' | b'P' => idx.tcp_mask |= R_PSH, // cc:288-:291
            b'a' | b'A' => idx.tcp_mask |= R_ACK, // cc:293-:296
            b'u' | b'U' => idx.tcp_mask |= R_URG, // cc:298-:301
            b'1' | b'c' | b'C' => idx.tcp_mask |= R_CWR, // cc:303-:307
            b'2' | b'e' | b'E' => idx.tcp_mask |= R_ECE, // cc:309-:313
            _ => {
                // cc:314-:316 `default: ParseError("bad TCP flag = '%c'.
                // Valid options: UAPRSFCE", *fptr); return;` — the ParseError
                // face is UN-LANDED (the row-44/45/46 presence-cite posture);
                // the early-return leg leaves the seat untouched.
                return;
            }
        }
    }
}

// ============================================================================
// cc:327-:336 `static const Parameter s_params[]`.
// ============================================================================

/// cc:327-:336 `static const Parameter s_params[]` — the TWO PT_STRING
/// params + the PT_MAX sentinel. The ground rows are 5-field
/// (name/type/range/default/help); the landed Parameter face carries
/// name/ptype/deflt only (the row-25 ack deviation posture).
pub static FLAGS_S_PARAMS: [Parameter; 3] = [
    // cc:329-:330 `{ "~test_flags", Parameter::PT_STRING, nullptr, nullptr, "these flags are tested" }`
    Parameter {
        name: Some("~test_flags"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:332-:333 `{ "~mask_flags", Parameter::PT_STRING, nullptr, nullptr, "these flags are don't cares" }`
    Parameter {
        name: Some("~mask_flags"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:335 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:341-:374 `class FlagsModule : public Module`.
// ============================================================================

/// cc:341-:357 `class FlagsModule : public Module` — the embedded-base face
/// (the 19a posture). The ground ctor (cc:344 `FlagsModule() : Module(s_name,
/// s_help, s_params) { }`) rides Module::new_params; the cc:356
/// `TcpFlagCheckData data = {};` member is the set() write seat / ctor read
/// seat. (No derive(Debug): the ground Module base carries no Debug face;
/// the data seat is twin-pinned.)
pub struct FlagsModule {
    base: Module,
    /// cc:356 `TcpFlagCheckData data = {};` — the begin()/set() write seat
    /// the flags_ctor reads (the resolved flag config the option copies).
    pub data: TcpFlagCheckData,
}

impl FlagsModule {
    /// cc:344 `FlagsModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:356 `data` default-constructs
    /// to the TcpFlagCheckData zero face.
    pub fn new() -> FlagsModule {
        FlagsModule {
            base: Module::new_params(FLAGS_S_NAME, FLAGS_S_HELP, Some(&FLAGS_S_PARAMS), false),
            data: TcpFlagCheckData::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:359-:363 `bool FlagsModule::begin(const char*, int, SnortConfig*)
    /// { memset(&data, 0, sizeof(data)); return true; }` — the ground RESETS
    /// the seat on each rule begin. The ground ignores all three args; the
    /// landed face ignores them too (the _fqn/_idx underscore seats).
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data = TcpFlagCheckData::default(); // cc:361 `memset(&data, 0, sizeof(data));`
        true // cc:362 `return true;`
    }

    /// cc:365-:374 `bool FlagsModule::set(const char*, Value& v,
    /// SnortConfig*) { if ( v.is("~test_flags") ) flags_parse_test(v.
    /// get_string(), &data); else if ( v.is("~mask_flags") ) flags_parse_mask
    /// (v.get_string(), &data); return true; }` — the param-bind write face.
    /// The ground const char* arg is UNREAD; the SnortConfig* param UNNAMED.
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        if v.is("~test_flags") {
            // cc:367-:368 `if ( v.is("~test_flags") ) flags_parse_test(...)`
            flags_parse_test(&String::from_utf8_lossy(v.get_string()), &mut self.data);
        } else if v.is("~mask_flags") {
            // cc:370-:371 `else if ( v.is("~mask_flags") ) flags_parse_mask(...)`
            flags_parse_mask(&String::from_utf8_lossy(v.get_string()), &mut self.data);
        }
        true // cc:373 `return true;`
    }
}

/// clippy new_without_default: the cc:344 ctor has no arguments, so the
/// Default impl IS the ctor.
impl Default for FlagsModule {
    fn default() -> FlagsModule {
        FlagsModule::new()
    }
}

impl ModuleVirt for FlagsModule {
    /// cc:352-:353 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:349-:350 `ProfileStats* get_profile() const override { return
    /// &tcpFlagsPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:53 thread-local. ProfileStats has NO landed Rust owner (the 18a
    /// posture), so the pointer face rides the landed bool seat as TRUE (the
    /// ack :174 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:346-:347 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:356 `data`
    // member, and the landed ModuleVirt::set is a &self face that CANNOT
    // carry a mutable write (the ack :177-:182 posture). Both write seats
    // ride the INHERENT faces above.
}

// ============================================================================
// cc:62-:75 the option (declared above the parse faces; re-exported here for
// the twin's import clarity is NOT needed — the option type lives at the top).
// ============================================================================

// ============================================================================
// cc:380-:399 the api ctor/dtor faces.
// ============================================================================

/// cc:380-:383 `static Module* mod_ctor() { return new FlagsModule; }` — the
/// presence face per the 19p seam posture.
pub fn mod_ctor() -> FlagsModule {
    FlagsModule::new()
}

/// cc:385-:388 `static void mod_dtor(Module* m) { delete m; }` — the delete
/// face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: FlagsModule) {}

/// cc:390-:394 `static IpsOption* flags_ctor(Module* p, IpsInfo&)` — the
/// ground casts p to FlagsModule*, then `return new TcpFlagOption(m->data);`
/// (cc:393). The ground IGNORES the IpsInfo& (unnamed). The landed face
/// returns Some(TcpFlagOption) carrying a COPY of the module's data; the
/// record slot rides ctor=true.
pub fn flags_ctor(p: &FlagsModule, _info: &mut IpsInfo) -> Option<TcpFlagOption> {
    Some(TcpFlagOption::new(p.data)) // cc:393 `return new TcpFlagOption(m->data);`
}

/// cc:396-:399 `static void flags_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn flags_dtor(_opt: TcpFlagOption) {}

// ============================================================================
// cc:401-:424 `static const IpsApi flags_api`.
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:408 the only feature bit the
/// flags record sets (0x1 per the 18c codec posture).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:401-:424 the flags_api record — the DIVERGENT seat vs the 20a-24
/// DETECTION records: max_per_rule -1 (cc:416 `-1,` — THE SECOND -1 seat of
/// the fleet after row 47 rpc cc:338) + protos PROTO_BIT__TCP (cc:416).
/// opt_type DETECTION (cc:415), PLUGIN_SO_RELOAD (cc:408), API_OPTIONS
/// (cc:409), ctor+dtor TRUE (cc:421-:422).
pub static FLAGS_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:404 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:405 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:406 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:407 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:408 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:409 `API_OPTIONS,` = 0 (codec.rs :433)
    name: FLAGS_S_NAME,                             // cc:410 `s_name,`
    help: FLAGS_S_HELP,                             // cc:411 `s_help,`
    mod_ctor: true,                                 // cc:412 `mod_ctor,`
    mod_dtor: true,                                 // cc:413 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:415 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                               // cc:416 `-1,` — SECOND -1 seat (row 47 rpc first)
    protos: PROTO_BIT__TCP,                         // cc:416 `PROTO_BIT__TCP,` = 0x2
    pinit: false,                                   // cc:417-:420 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:421 `flags_ctor,`
    dtor: true,                                     // cc:422 `flags_dtor,`
    verify: false,                                  // cc:423 `nullptr`
};

/// cc:426-:434 the export table — the BUILDING_SO arm (cc:426-:427 `SO_PUBLIC
/// const BaseApi* snort_plugins[]`) and the #else arm (cc:429-:430 `const
/// BaseApi* ips_flags[]`) BOTH fold to the same ground-shape face: the 19p
/// IpsApiTable deviation (the 18c CodecTable posture). Declared in the
/// codec-instance shape.
pub const IPS_FLAGS_API_TABLE: IpsApiTable = &[&FLAGS_API];