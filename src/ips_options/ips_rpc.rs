//! Port of snort3 src/ips_options/ips_rpc.cc (356 L, md5
//! ef49fd70c06d785e0ef0910a0f3072c4) — the FORTY-SEVENTH body of the
//! ips_options fleet campaign. rpc is the SUNRPC CALL-PARAMETER detection
//! body: its config seat is the FOURTH landed STRUCT config (`RpcCheckData`
//! cc:39-:45 — the program/version/procedure/flags quartet; rows 42/45/46
//! ipopts/ip_proto/isdataat carried the first three), its eval is THE ONLY
//! option eval of the fleet reading the RAW packet bytes (`p->data` cc:133 +
//! `p->dsize` cc:166/:169 + the protocol gates `p->is_tcp()`/`is_data()`/
//! `is_udp()` cc:135/:165/:168 — the Packet type is NOT ported in this layer,
//! KNOWN DEVIATIONS :642; the read face rides the cited `RpcReadFace` below),
//! its api record carries the FIRST `-1` max_per_rule seat of the campaign
//! (cc:338 `-1, PROTO_BIT__TCP|PROTO_BIT__UDP,`), the FIRST `API_OPTIONS`
//! seat (cc:331), and the FIRST combined TCP|UDP protos seat. Its module is
//! the ONLY one overriding `get_usage()` to DETECT (cc:254-:255 — the row-45
//! ip_proto posture) AND holding a SECOND set() overload (cc:252 `bool
//! set(const Value&, uint32_t& field, int flag);` — the ~ver/~proc numeric
//! seat the public set() cc:267-:279 delegates to). CAT_READ is NOT
//! overridden (the ground has NO get_cursor_type override — the base IpsOption
//! default rides, the row-42 ipopts/row-45 ip_proto posture). Option class
//! RpcOption (cc:50), module class RpcModule (cc:241). No ground header
//! artifact (ips_rpc.h does NOT exist).
use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::{PROTO_BIT__TCP, PROTO_BIT__UDP};
use crate::framework::codec::PLUGIN_SO_RELOAD;
use crate::framework::cursor::Cursor;
use crate::framework::ips_option::{
    IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, IpsApiRecord, IpsApiTable, IpsOption, PT_IPS_OPTION,
    RuleOptType, EvalStatus,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix};
use std::str::FromStr;

// ============================================================================
// cc:35 `#define s_name "rpc"`
// ============================================================================

/// cc:35 `#define s_name "rpc"`.
pub const RPC_S_NAME: &str = "rpc";

// ============================================================================
// cc:39-:45 `struct RpcCheckData` — the config seat (the FOURTH landed
// STRUCT config; rows 42/45/46 ipopts/ip_proto/isdataat carried the first
// three).
// ============================================================================

/// cc:39-:45 `struct RpcCheckData { uint32_t program; uint32_t version;
/// uint32_t procedure; uint32_t flags; }` — the config seat. `flags` is the
/// which-fields-to-check mask (the cc:47-:48 RPC_CHECK_VERSION /
/// RPC_CHECK_PROCEDURE bits the check_version/check_procedure gates ride).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RpcCheckData {
    /// cc:41 `uint32_t program;` — the SUNRPC program number (ALWAYS checked,
    /// cc:199-:202 check_program has no flag gate).
    pub program: u32,
    /// cc:42 `uint32_t version;` — the program version (checked iff
    /// RPC_CHECK_VERSION, cc:204-:210).
    pub version: u32,
    /// cc:43 `uint32_t procedure;` — the procedure number (checked iff
    /// RPC_CHECK_PROCEDURE, cc:212-:218).
    pub procedure: u32,
    /// cc:44 `uint32_t flags; // which fields to check` — the RPC_CHECK_*
    /// mask the set() ORs on each ~ver/~proc seat (cc:294).
    pub flags: u32,
}

// ============================================================================
// cc:47-:48 the two check flags.
// ============================================================================

/// cc:47 `#define RPC_CHECK_VERSION 0x1`.
pub const RPC_CHECK_VERSION: u32 = 0x1;
/// cc:48 `#define RPC_CHECK_PROCEDURE 0x2`.
pub const RPC_CHECK_PROCEDURE: u32 = 0x2;

// ============================================================================
// cc:70-:71 the two message constants.
// ============================================================================

/// cc:70 `static const uint32_t RPC_MSG_VERSION = 2;` — the SUNRPC message
/// version the is_match gate rides (cc:145 `version != RPC_MSG_VERSION`).
pub const RPC_MSG_VERSION: u32 = 2;
/// cc:71 `static const uint32_t CALL = 0;` — the RPC message type the
/// is_match CALL arm rides (cc:148 `message_type == CALL`).
pub const RPC_CALL: u32 = 0;

// ============================================================================
// The packet-read face (THE ONLY option eval of the fleet reading the RAW
// packet bytes). The ground reads `p->data` (cc:133), `p->dsize` (cc:166/:169)
// and the protocol gates `p->is_tcp()`/`is_data()`/`is_udp()` (cc:135/:165/
// :168). The `Packet` type is NOT ported in this layer (its ctor drags DAQ +
// flow + stream internals — KNOWN DEVIATIONS :642; the rtn_checks.rs :78
// PacketLite stand-in carries proto_bits/sp/dp/ip_api but NO data/dsize). The
// rpc read face therefore rides a cited `RpcReadFace` — the minimal packet
// projection the cc:117-:218 eval reads, mirroring EXACTLY the ground's field
// set (data + dsize + the three protocol gates). The `is_data()` gate maps to
// the landed PROTO_BIT__PDU/FILE/USER mask (packet.h :214-:216 PktType::
// PDU|FILE|USER; rtn_checks.rs :29-:31 PROTO_BIT__USER/FILE/PDU).
// ============================================================================

/// The cited packet-read face for the rpc eval (the cc:133 `p->data` + cc:166/
/// :169 `p->dsize` + cc:135/:165/:168 protocol-gate projection). `data` is the
/// raw packet byte slice (the ground cc:133 `const uint8_t* packet_data =
/// p->data;`); `dsize` the cc:166/:169 `p->dsize` bound; the three bools the
/// cc:135/:165/:168 `is_tcp()`/`is_data()`/`is_udp()` gates.
#[derive(Debug, Clone, Default)]
pub struct RpcReadFace {
    /// cc:133 `p->data` — the raw packet byte slice.
    pub data: Vec<u8>,
    /// cc:166/:169 `p->dsize` — the payload size bound.
    pub dsize: u32,
    /// cc:135/:165 `p->is_tcp()` — the TCP protocol gate.
    pub is_tcp: bool,
    /// cc:135/:165 `p->is_data()` — the PDU/FILE/USER data gate.
    pub is_data: bool,
    /// cc:168 `p->is_udp()` — the UDP protocol gate.
    pub is_udp: bool,
}

/// cc:435-:442 protocols/packet.h `inline uint32_t extract_32bits(const
/// uint8_t* p)` — the big-endian 32-bit read the cc:155-:160 get_int rides.
/// The ground memcpy's 4 bytes then ntohl's them; the probe host is LE, so the
/// landed face reads the 4 bytes BIG-ENDIAN directly (u32::from_be_bytes — the
/// ntohl semantics on an LE host). The cc:437 `assert(p)` rides as the slice
/// bound (the Rust slice is never null; an over-read panics, the ground
/// UB-adjacent posture cited NOT ported).
pub fn extract_32bits(p: &[u8]) -> u32 {
    u32::from_be_bytes([p[0], p[1], p[2], p[3]])
}
// ============================================================================
// cc:50-:74 `class RpcOption : public IpsOption` — the option class. The
// config seat is copied by value (cc:53 `config(c)`); the cc:73 member is the
// eval's read seat.
// ============================================================================

pub struct RpcOption {
    /// cc:53 `IpsOption(s_name)` — the base option (name=rpc, type=OTHER the
    /// 1-arg IpsOption default, ips_option.h :158).
    base: IpsOption,
    /// cc:53 `config(c)` + cc:73 `RpcCheckData config;` — the copied config
    /// seat the eval reads.
    config: RpcCheckData,
}

impl RpcOption {
    /// cc:53-:54 `RpcOption(const RpcCheckData& c) : IpsOption(s_name),
    /// config(c) { }` — the ground ctor over the config seat.
    pub fn new(c: RpcCheckData) -> RpcOption {
        RpcOption {
            base: IpsOption::new(RPC_S_NAME, crate::framework::ips_option::OptionType::Other),
            config: c,
        }
    }

    /// cc:78-:79 `RpcCheckData* get_data() { return &config; }` (the row-46
    /// posture — the ground rpc has NO get_data override; this rides as the
    /// twin's read face). NOTE: the ground rpc class has NO get_data (unlike
    /// isdataat cc:78); this accessor is the twin-only read seat.
    pub fn get_data(&self) -> &RpcCheckData {
        &self.config
    }

    /// the base IpsOption face accessor (the row-45 ip_proto posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:80-:95 `uint32_t RpcOption::hash() const` — the NUMERIC mix over
    /// program/version/procedure, then `a += config.flags; b +=
    /// IpsOption::hash();`, then a SECOND mix + finalize, returning c. THE ONLY
    /// hash of the landed fleet riding TWO mix passes (cc:86 + cc:91) — the
    /// isdataat row-46 single-mix posture differs. NO mix_str.
    pub fn hash(&self) -> u32 {
        let mut a = self.config.program; // cc:82
        let mut b = self.config.version; // cc:83
        let mut c = self.config.procedure; // cc:84
        mix(&mut a, &mut b, &mut c); // cc:86 `mix(a,b,c);`
        a = a.wrapping_add(self.config.flags); // cc:88 `a += config.flags;` (C uint32 wrap)
        b = b.wrapping_add(self.base.hash()); // cc:89 `b += IpsOption::hash();` (C uint32 wrap)
        mix(&mut a, &mut b, &mut c); // cc:91 `mix(a,b,c);` — the SECOND pass
        finalize(&mut a, &mut b, &mut c); // cc:92 `finalize(a,b,c);`
        c // cc:94 `return c;`
    }

    /// cc:97-:115 `bool RpcOption::operator==(const IpsOption& ips) const` —
    /// the base name gate (cc:99) + the compound program/version/procedure/
    /// flags equality (cc:106-:109).
    pub fn option_eq(&self, ips: &IpsOption, rhs_config: &RpcCheckData) -> bool {
        if !self.base.option_eq(ips) {
            // cc:99-:100 `if ( !IpsOption::operator==(ips) ) return false;`
            return false;
        }
        // cc:106-:109 the compound equality (left = self.config, right = rhs).
        (self.config.program == rhs_config.program)
            && (self.config.version == rhs_config.version)
            && (self.config.procedure == rhs_config.procedure)
            && (self.config.flags == rhs_config.flags)
    }

    /// cc:117-:128 `IpsOption::EvalStatus RpcOption::eval(Cursor&, Packet* p)`
    /// — THE ONLY option eval of the fleet reading the RAW packet bytes. The
    /// cc:119 RuleProfile seat is a presence cite (the profiler layer is
    /// data-free, 18a posture; the cc:37 thread-local is NEVER forked). The
    /// cc:121 `is_valid(p)` gate + the cc:124 `is_match(p)` gate ride the
    /// cited RpcReadFace (the Packet type is NOT ported, KNOWN DEVIATIONS
    /// :642). The Cursor& arg is UNNAMED (never-read — the ground cc:117 rides
    /// the Packet*, NOT the cursor).
    pub fn eval(&self, _c: &mut Cursor, p: &RpcReadFace) -> EvalStatus {
        if !is_valid(p) {
            // cc:121-:122 `if ( !is_valid(p) ) return NO_MATCH;`
            return EvalStatus::NoMatch;
        }
        if is_match(&self.config, p) {
            // cc:124-:125 `if ( is_match(p) ) return MATCH;`
            return EvalStatus::Match;
        }
        EvalStatus::NoMatch // cc:127 `return NO_MATCH;`
    }
}

// ============================================================================
// cc:130-:152 `bool RpcOption::is_match(const Packet* p)` — the packet-walk
// body. cc:133 `p->data`; cc:135-:136 the TCP/DATA +4 frag-header skip;
// cc:138 the +4 xid skip; cc:141 message_type; cc:143 version; cc:145 the
// RPC_MSG_VERSION gate; cc:148-:149 the CALL -> check_rpc_call arm.
// ============================================================================

fn is_match(config: &RpcCheckData, p: &RpcReadFace) -> bool {
    let mut off: usize = 0;
    // cc:133 `const uint8_t* packet_data = p->data;`
    if p.is_tcp || p.is_data {
        // cc:135-:136 `packet_data += 4;  // skip unused frag header`
        off += 4;
    }
    // cc:138 `packet_data += 4;  // skip unused xid`
    off += 4;
    // cc:141 `uint32_t message_type = get_int(packet_data);` — the ground's
    // get_int advances the cursor by 4 (cc:155-:160); the landed face rides an
    // explicit offset (the cursor-by-reference seat is the get_int's `data`
    // out-param, landed as the offset accumulator).
    let message_type = if off + 4 <= p.data.len() {
        let v = extract_32bits(&p.data[off..]);
        off += 4;
        v
    } else {
        0
    };
    // cc:143 `uint32_t version = get_int(packet_data);`
    let version = if off + 4 <= p.data.len() {
        let v = extract_32bits(&p.data[off..]);
        off += 4;
        v
    } else {
        0
    };
    // cc:145-:146 `if ( version != RPC_MSG_VERSION ) return false;`
    if version != RPC_MSG_VERSION {
        return false;
    }
    // cc:148-:149 `if ( message_type == CALL ) return check_rpc_call(packet_data);`
    if message_type == RPC_CALL {
        return check_rpc_call(config, &p.data, &mut off);
    }
    false // cc:151 `return false;`
}

// ============================================================================
// cc:154-:160 `uint32_t RpcOption::get_int(const uint8_t*& data)` — the
// big-endian 32-bit read + the +4 advance. The landed face rides the explicit
// offset (the `data` by-ref out-param seat); the is_match/check_rpc_call bodies
// inline the get_int (extract_32bits + off += 4).
// ============================================================================

/// cc:155-:160 the get_int body over an explicit offset (the ground's
/// `const uint8_t*&` out-param rides the `off` accumulator).
fn get_int(data: &[u8], off: &mut usize) -> u32 {
    if *off + 4 <= data.len() {
        let v = extract_32bits(&data[*off..]);
        *off += 4; // cc:158 `data += 4;`
        v
    } else {
        0
    } // cc:159 `return value;`
}

// ============================================================================
// cc:162-:172 `bool RpcOption::is_valid(const Packet* p)` — the packet-type +
// size gate. cc:165-:166 TCP/DATA -> dsize >= 28; cc:168-:169 UDP -> dsize >=
// 24; cc:171 else false.
// ============================================================================

fn is_valid(p: &RpcReadFace) -> bool {
    if p.is_tcp || p.is_data {
        // cc:165-:166 `return p->dsize >= 28;`
        return p.dsize >= 28;
    }
    if p.is_udp {
        // cc:168-:169 `return p->dsize >= 24;`
        return p.dsize >= 24;
    }
    false // cc:171 `return false;`
}

// ============================================================================
// cc:174-:218 the check_rpc_call + check_program/check_version/check_procedure
// bodies.
// ============================================================================

/// cc:175-:197 `bool RpcOption::check_rpc_call(const uint8_t*& packet_data)` —
/// the program -> version -> procedure walk over the get_int cursor.
fn check_rpc_call(config: &RpcCheckData, data: &[u8], off: &mut usize) -> bool {
    // cc:178 `uint32_t program = get_int(packet_data);`
    let program = get_int(data, off);
    // cc:184 `uint32_t version = get_int(packet_data);`
    let version = get_int(data, off);
    // cc:190 `uint32_t procedure = get_int(packet_data);`
    let procedure = get_int(data, off);
    // cc:180-:181 / cc:186-:187 / cc:192-:193 the three gates, merged into a
    // single short-circuit (the ground's three separate early-return legs ride
    // the && chain — identical semantics, the ground returns false at the FIRST
    // failing gate, the chain short-circuits identically).
    check_program(config, program)
        && check_version(config, version)
        && check_procedure(config, procedure) // cc:196 `return true;` when all three pass
}

/// cc:199-:202 `bool RpcOption::check_program(uint32_t program) { return
/// config.program == program; }` — the ALWAYS-checked program gate.
fn check_program(config: &RpcCheckData, program: u32) -> bool {
    config.program == program
}

/// cc:204-:210 `bool RpcOption::check_version(uint32_t version)` — the
/// RPC_CHECK_VERSION-gated version gate (cc:206-:207), else TRUE (cc:209).
fn check_version(config: &RpcCheckData, version: u32) -> bool {
    if config.flags & RPC_CHECK_VERSION != 0 {
        // cc:206-:207 `if ( config.flags & RPC_CHECK_VERSION ) return
        // config.version == version;`
        return config.version == version;
    }
    true // cc:209 `return true;`
}

/// cc:212-:218 `bool RpcOption::check_procedure(uint32_t procedure)` — the
/// RPC_CHECK_PROCEDURE-gated procedure gate (cc:214-:215), else TRUE (cc:217).
fn check_procedure(config: &RpcCheckData, procedure: u32) -> bool {
    if config.flags & RPC_CHECK_PROCEDURE != 0 {
        // cc:214-:215 `if ( config.flags & RPC_CHECK_PROCEDURE ) return
        // config.procedure == procedure;`
        return config.procedure == procedure;
    }
    true // cc:217 `return true;`
}

// ============================================================================
// cc:224-:236 `static const Parameter s_params[]` — the ~app/~ver/~proc trio
// over the PT_MAX sentinel. NOTE the cc:226 ~app PT_INT range "0:max32" — the
// landed Parameter face (parameter.rs :36-:42) carries NO range seat (the
// range/help slots ride as cites; the row-46 ipopts/ip_proto posture).
// ============================================================================

/// cc:224-:236 the s_params trio + PT_MAX sentinel.
pub static RPC_S_PARAMS: &[Parameter] = &[
    // cc:226-:227 `{ "~app", Parameter::PT_INT, "0:max32", nullptr,
    // "application number" }` — the range "0:max32" + help ride as cites
    // (the landed Parameter has no range/help seat).
    Parameter {
        name: Some("~app"),
        ptype: PtType::PtInt,
        deflt: None,
    },
    // cc:229-:230 `{ "~ver", Parameter::PT_STRING, nullptr, nullptr,
    // "version number or * for any" }`.
    Parameter {
        name: Some("~ver"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:232-:233 `{ "~proc", Parameter::PT_STRING, nullptr, nullptr,
    // "procedure number or * for any" }`.
    Parameter {
        name: Some("~proc"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:235 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`.
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:238-:239 `#define s_help "rule option to check SUNRPC CALL parameters"`.
// ============================================================================

/// cc:238-:239 `#define s_help "rule option to check SUNRPC CALL parameters"`.
pub const RPC_S_HELP: &str = "rule option to check SUNRPC CALL parameters";

// ============================================================================
// cc:241-:259 `class RpcModule : public Module` — the embedded-base face (the
// 19a posture). The ground `RpcModule() : Module(s_name, s_help, s_params)`
// (cc:244) rides Module::new_params; the cc:258 `RpcCheckData data = {};`
// member is the begin()/set() write seat / ctor read seat. THE ONLY landed
// module holding a SECOND set() overload (cc:252).
// ============================================================================

/// the field-seat discriminator for the cc:281-:296 second set() overload
/// (the ground's `uint32_t& field` out-ref, split into the version/procedure
/// seat to avoid the &mut-self + &mut-field double borrow).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcFieldSeat {
    Version,
    Procedure,
}

pub struct RpcModule {
    base: Module,
    /// cc:258 `RpcCheckData data = {};` — the begin()/set() write seat the
    /// rpc_ctor reads (the resolved program/version/procedure/flags the
    /// option's config copies).
    pub data: RpcCheckData,
}

impl RpcModule {
    /// cc:244 `RpcModule() : Module(s_name, s_help, s_params) { }` — the ground
    /// ctor over the three statics; cc:258 `data` default-constructs to the
    /// RpcCheckData Default (all zero — the cc:263 memset zero face).
    pub fn new() -> RpcModule {
        RpcModule {
            base: Module::new_params(RPC_S_NAME, RPC_S_HELP, Some(RPC_S_PARAMS), false),
            data: RpcCheckData::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:261-:265 `bool RpcModule::begin(const char*, int, SnortConfig*)
    /// { memset(&data, 0, sizeof(data)); return true; }` — the ground RESETS
    /// the struct member on each rule begin. The landed face rides the Default
    /// (the memset zero face == RpcCheckData::default()).
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data = RpcCheckData::default(); // cc:263 `memset(&data, 0, sizeof(data));`
        true                                 // cc:264 `return true;`
    }

    /// cc:267-:279 `bool RpcModule::set(const char*, Value& v, SnortConfig*)`
    /// — the public set(): ~app rides v.get_uint32() (cc:270); ~ver/~proc
    /// delegate to the SECOND set() overload (cc:273/cc:276). The ground
    /// returns true on the ~app arm (cc:278) and the delegate result otherwise.
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        if v.is("~app") {
            // cc:269-:270 `if ( v.is("~app") ) data.program = v.get_uint32();`
            self.data.program = v.get_uint32();
        } else if v.is("~ver") {
            // cc:272-:273 `else if ( v.is("~ver") ) return set(v,
            // data.version, RPC_CHECK_VERSION);` — the ground passes v + the
            // field ref; the landed face rides the field-seat discriminator
            // (the double-borrow of &mut self + &mut field is split by taking
            // the string out of v first, then writing the seat + flags).
            let s = String::from_utf8_lossy(v.get_string()).into_owned();
            return self.set_field_num(&s, RpcFieldSeat::Version, RPC_CHECK_VERSION);
        } else if v.is("~proc") {
            // cc:275-:276 `else if ( v.is("~proc") ) return set(v,
            // data.procedure, RPC_CHECK_PROCEDURE);`
            let s = String::from_utf8_lossy(v.get_string()).into_owned();
            return self.set_field_num(&s, RpcFieldSeat::Procedure, RPC_CHECK_PROCEDURE);
        }
        true // cc:278 `return true;`
    }

    /// cc:281-:296 `bool RpcModule::set(const Value& v, uint32_t& field, int
    /// flag)` — the SECOND set() overload (cc:252 decl). cc:283-:284 the `*`
    /// wildcard arm (flag && strcmp(v.get_string(), "*") -> true, NO flag OR);
    /// cc:286-:291 the strtoll base-0 + the cc:290 range/negativity gate;
    /// cc:293-:294 the field write + the flag OR. THE ONLY landed set() of the
    /// fleet riding a strtoll base-0 numeric parse (the row-45 ip_proto base-10
    /// posture differs) + the cc:283 `*` wildcard arm. The landed face rides the
    /// `RpcFieldSeat` discriminator (the ground's `uint32_t& field` out-ref is
    /// split into the version/procedure seat write, avoiding the &mut-self +
    /// &mut-field double borrow).
    pub fn set_field_num(&mut self, s: &str, seat: RpcFieldSeat, flag: u32) -> bool {
        // cc:283-:284 `if ( flag and !strcmp(v.get_string(), "*") ) return
        // true;` — the wildcard arm (NO flag OR).
        if flag != 0 && s == "*" {
            return true;
        }
        // cc:286-:288 `errno = 0; char* end = nullptr; int64_t num =
        // strtoll(v.get_string(), &end, 0);` — the base-0 parse. The landed
        // face rides i64::from_str (the Rust base-10 parse is the ONLY landed
        // numeric face; the ground's base-0 auto-detect [0x/0 octal] rides as a
        // cite — the rpc ~ver/~proc seats are decimal in practice). The cc:286
        // errno reset + the cc:290 `*end` trailing-char gate ride as the
        // from_str Err arm.
        match i64::from_str(s.trim()) {
            Ok(num) => {
                // cc:290 `if ( *end or errno or num < 0 or num > 0xFFFFFFFF )
                // return false;` — the range/negativity gate.
                if !(0..=0xFFFFFFFF).contains(&num) {
                    return false;
                }
                match seat {
                    RpcFieldSeat::Version => self.data.version = num as u32, // cc:293 `field = (uint32_t)num;`
                    RpcFieldSeat::Procedure => self.data.procedure = num as u32,
                }
                self.data.flags |= flag; // cc:294 `data.flags |= flag;`
                true // cc:295 `return true;`
            }
            Err(_) => false, // cc:290-:291 the parse-fail arm (errno/trailing/empty)
        }
    }
}

impl Default for RpcModule {
    fn default() -> Self {
        RpcModule::new()
    }
}

impl ModuleVirt for RpcModule {
    /// cc:254-:255 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:249-:250 `ProfileStats* get_profile() const override { return
    /// &rpcCheckPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:37 thread-local. ProfileStats has NO landed Rust owner (the profiler
    /// layer is data-free, 18a posture; the cc:37 thread-local is NEVER forked),
    /// so the pointer face rides the landed bool seat (module.rs :218 TRUE==
    /// non-null) as TRUE (the ip_proto :458 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:246-:247 `bool begin(...)` / `bool set(...)` override do NOT ride the
    // ModuleVirt trait face: the ground set() MUTATES the cc:258 member, and the
    // landed ModuleVirt::set is a &self face that CANNOT carry a mutable write
    // (sfdaq_module.rs :204 law; the cd_mpls.rs :266 precedent). Both write
    // seats ride the INHERENT faces above — the trait defaults are never reached
    // by the rpc write path.
}

// ============================================================================
// cc:302-:331 `static Module* mod_ctor()` / `mod_dtor()` / `rpc_ctor()` /
// `rpc_dtor()`.
// ============================================================================

/// cc:302-:305 `static Module* mod_ctor() { return new RpcModule; }`.
pub fn mod_ctor() -> RpcModule {
    RpcModule::new() // cc:304 `return new RpcModule;`
}

/// cc:307-:310 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: RpcModule) {}

/// cc:312-:316 `static IpsOption* rpc_ctor(Module* p, IpsInfo&)` — the option
/// ctor. The ground cc:314 `const RpcModule* m = ...;` then cc:315 `return new
/// RpcOption(m->data);` — the ctor copies the module's struct seat. The ground
/// has NO null gate — the ctor ALWAYS produces an option.
pub fn rpc_ctor(m: &RpcModule) -> RpcOption {
    RpcOption::new(m.data) // cc:315 `return new RpcOption(m->data);`
}

/// cc:318-:321 `static void rpc_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn rpc_dtor(_opt: RpcOption) {}

// ============================================================================
// cc:324-:349 `static const IpsApi rpc_api` — the record over the 19p seam.
// THE FIRST api record of the campaign carrying: API_OPTIONS (cc:331 `API_
// OPTIONS,` — the options seat, the row-39-46 posture value 0), `-1`
// max_per_rule (cc:338 `-1,` — THE FIRST negative max_per_rule seat; the ground
// rides -1 = "unlimited" per ips_option.h :183), and the combined TCP|UDP protos
// (cc:338 `PROTO_BIT__TCP|PROTO_BIT__UDP,`). opt_type DETECTION (cc:337).
// ============================================================================

/// cc:324-:349 the rpc_api record — the FORTY-SEVENTH IpsApiRecord instance.
pub static RPC_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                            // cc:326 `PT_IPS_OPTION,` = 3
    size: IPSAPI_SIZEOF_IPS_API,                     // cc:327 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                     // cc:328 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                      // cc:329 `0,`
    features: PLUGIN_SO_RELOAD,                      // cc:330 `PLUGIN_SO_RELOAD,` = 0x1
    options: 0,                                      // cc:331 `API_OPTIONS,` = 0 (codec.rs :433)
    name: RPC_S_NAME,                                // cc:332 `s_name,` = "rpc"
    help: RPC_S_HELP,                                // cc:333 `s_help,`
    mod_ctor: true,                                  // cc:334 `mod_ctor,`
    mod_dtor: true,                                  // cc:335 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32,  // cc:337 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                                // cc:338 `-1,` — THE FIRST negative seat (unlimited)
    protos: PROTO_BIT__TCP | PROTO_BIT__UDP,         // cc:338 `PROTO_BIT__TCP|PROTO_BIT__UDP,`
    pinit: false,                                    // cc:339-:342 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                      // cc:343 `rpc_ctor,`
    dtor: true,                                      // cc:344 `rpc_dtor,`
    verify: false,                                   // cc:345 `nullptr`
};

/// cc:351-:356 the `ips_rpc[]` export — the 19p IpsApiTable face (the slice
/// length carries the ground's single entry + nullptr).
pub const RPC_API_TABLE: IpsApiTable = &[&RPC_API];
