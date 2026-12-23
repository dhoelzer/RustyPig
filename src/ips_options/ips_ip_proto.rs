//! Port of snort3 src/ips_options/ips_ip_proto.cc (306 L, md5
//! 5de3921374af03c15606f6b81d72f71e) — the FORTY-FIFTH body of the
//! ips_options fleet campaign. ip_proto is the IP-PROTOCOL-NUMBER detection
//! body: its config seat is the SECOND landed STRUCT config (`IpProtoData`
//! cc:45-:49 — the `protocol` + `comparison_flag` pair; row 42 ipopts cc:38-:42
//! carried the FIRST), its record carries the FIRST non-zero PROTO_BIT__IP
//! protos seat of the campaign (cc:288 `0, PROTO_BIT__IP,` — the 19q-44 rows
//! rode PROTO_BIT__NONE 0 / PROTO_BIT__TCP / PROTO_BIT__ICMP / PROTO_BIT__UDP
//! only), and its eval is the FIRST four-way COMPARISON switch of the fleet
//! (cc:110-:135 — EQUAL / NOT_EQUAL / GREATER_THAN / LESS_THAN over
//! `p->get_ip_proto_next()`, cc:108). THE ONLY ground body calling
//! `getprotobyname` (repo-wide fleet grep: EXACTLY ONE hit, ips_ip_proto.cc
//! :188), THE ONLY one calling `SnortStrtoul` (EXACTLY ONE, cc:176), and THE
//! ONLY one reading `p->get_ip_proto_next()` in an option eval (EXACTLY ONE,
//! cc:108). CAT_READ is NOT overridden (the ground has NO get_cursor_type
//! override — the base IpsOption default rides, the row-42 ipopts posture).
//! Option class IpProtoOption (cc:51), module class IpProtoModule (cc:217).
//! No ground header artifact (ips_ip_proto.h does NOT exist).
use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__IP;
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

// ============================================================================
// cc:36 `#define s_name "ip_proto"`
// ============================================================================

/// cc:36 `#define s_name "ip_proto"`.
pub const IP_PROTO_S_NAME: &str = "ip_proto";

// ============================================================================
// cc:40-:43 the four comparison flags — the switch seat the eval rides.
// ============================================================================

/// cc:40 `#define IP_PROTO__EQUAL 0`.
pub const IP_PROTO__EQUAL: u8 = 0;
/// cc:41 `#define IP_PROTO__NOT_EQUAL 1`.
pub const IP_PROTO__NOT_EQUAL: u8 = 1;
/// cc:42 `#define IP_PROTO__GREATER_THAN 2`.
pub const IP_PROTO__GREATER_THAN: u8 = 2;
/// cc:43 `#define IP_PROTO__LESS_THAN 3`.
pub const IP_PROTO__LESS_THAN: u8 = 3;

// ============================================================================
// protocols/packet.h :120 `constexpr uint16_t NUM_IP_PROTOS = 256;` — the
// numeric bound the cc:177 ERANGE/range gate and the cc:190 name gate both
// ride. NOT landed in the port before this row (repo-wide grep: ZERO hits
// pre-landing); the ground value 256 rides as the landed const.
// ============================================================================

/// protocols/packet.h :120 `constexpr uint16_t NUM_IP_PROTOS = 256;`.
pub const NUM_IP_PROTOS: u16 = 256;

// ============================================================================
// cc:214-:215 `#define s_help "rule option to check the IP protocol number"`
// ============================================================================

/// cc:214-:215 `#define s_help "rule option to check the IP protocol number"`.
pub const IP_PROTO_S_HELP: &str = "rule option to check the IP protocol number";

// ============================================================================
// cc:206-:212 `static const Parameter s_params[]` — the "~proto" PT_STRING row
// (cc:208-:209) + the PT_MAX sentinel (cc:211).
// ============================================================================

pub static IP_PROTO_S_PARAMS: [Parameter; 2] = [
    // cc:208-:209 `{ "~proto", Parameter::PT_STRING, nullptr, nullptr,
    //        "[!|>|<] name or number" }`
    Parameter {
        name: Some("~proto"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:211 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:45-:49 `struct IpProtoData` — the config seat. THE SECOND landed body
// carrying a STRUCT config (row 42 ipopts cc:38-:42 carried the FIRST).
// ============================================================================

/// cc:45-:49 `struct IpProtoData { IpProtocol protocol; uint8_t
/// comparison_flag; }`. The ground cc:232 NSDMI is `IpProtoData data = {};`
/// (value-init); the landed face rides the Default (both seats zero — the
/// cc:237 memset zero face).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct IpProtoData {
    /// cc:47 `IpProtocol protocol;` — the protocol seat (u8, the landed
    /// IpProtocol : std::uint8_t face, codec.rs :94-:125).
    pub protocol: u8,
    /// cc:48 `uint8_t comparison_flag;` — the four-way comparison seat
    /// (cc:40-:43).
    pub comparison_flag: u8,
}

// ============================================================================
// cc:86-:90 the eval packet-runtime READ face (row-scoped, the ack/fragoffset
// EvalReadFace precedent; row 33 IdEvalReadFace, row 37 IcmpIdEvalReadFace).
// The full snort::Packet owner is NOT landed (the Packet OWNER NEVER lands
// before row 20 — tracer.rs :133 "cite-never-carry, NEVER forked"), so the
// eval rides a row-scoped read face: the cc:108 `p->get_ip_proto_next()` u8.
// ============================================================================

/// The row-scoped packet READ face the cc:103-:139 eval touches. proto_next
/// carries the cc:108 `const IpProtocol ip_proto = p->get_ip_proto_next();`
/// resolved u8 (packet.h :144 `IpProtocol ip_proto_next =
/// IpProtocol::PROTO_NOT_SET;`, getter :278-:279 `get_ip_proto_next() const {
/// return ip_proto_next; }`). The landed IpProtocol face is codec.rs :94-:125
/// (u8 alias + PROTO_NOT_SET 255); the detectable-packet trait
/// (fp_detect.rs :600-:615) carries NO proto-next accessor, so the seat rides
/// the read face (the row-33/37 posture).
#[derive(Debug, Default)]
pub struct IpProtoEvalReadFace {
    /// cc:108 `p->get_ip_proto_next()` (packet.h :278-:279; the u8 IpProtocol).
    pub proto_next: u8,
}

// ============================================================================
// cc:51-:67 `class IpProtoOption : public IpsOption` — the IP-protocol option.
// The ground overrides hash (cc:73) + operator== (cc:85) + eval (cc:103).
// NOTE there is NO get_cursor_type override — the base IpsOption default rides.
// ============================================================================

pub struct IpProtoOption {
    base: IpsOption,    // cc:54 `IpsOption(s_name)`
    config: IpProtoData, // cc:66 `IpProtoData config;` — cc:54 `config(c)`
}

impl IpProtoOption {
    /// cc:54-:55 `IpProtoOption(const IpProtoData& c) : IpsOption(s_name),
    /// config(c) { }` — the 1-arg base uses the RULE_OPTION_TYPE_OTHER default
    /// (ips_option.h :158). The config rides the cc:54 copy.
    pub fn new(c: IpProtoData) -> IpProtoOption {
        IpProtoOption {
            base: IpsOption::new(IP_PROTO_S_NAME, crate::framework::ips_option::OptionType::Other),
            config: c, // cc:54 `config(c)`
        }
    }

    /// the base-option seat (the 19q-25 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:62-:63 `IpProtoData* get_data() { return &config; }` — the data read
    /// seat (the twin pins the cc:54 copy).
    pub fn get_data(&self) -> &IpProtoData {
        &self.config
    }

    /// cc:73-:83 `uint32_t IpProtoOption::hash() const { uint32_t a =
    /// to_utype(config.protocol); uint32_t b = config.comparison_flag; uint32_t
    /// c = IpsOption::hash(); mix(a,b,c); finalize(a,b,c); return c; }` — the
    /// ground mixes the protocol + comparison_flag via the NUMERIC mix face
    /// (NO mix_str: this is the ipopts cc:66-:76 seat shape, the NUMERIC twin
    /// of the row-40 so / row-41 luajit / row-43 file_type STRING seats).
    /// NOTE the SEAT SHAPE — `a = to_utype(protocol), b = comparison_flag,
    /// c = IpsOption::hash()` (cc:75-:77).
    pub fn hash(&self) -> u32 {
        let mut a = self.config.protocol as u32; // cc:75 `a = to_utype(config.protocol)`
        let mut b = self.config.comparison_flag as u32; // cc:76 `b = config.comparison_flag`
        let mut c = self.base.hash();             // cc:77 `c = IpsOption::hash()`
        mix(&mut a, &mut b, &mut c);              // cc:79 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c);         // cc:80 `finalize(a,b,c);`
        c                                         // cc:82 `return c;`
    }

    /// cc:85-:101 `bool IpProtoOption::operator==(const IpsOption& ips) const
    /// { if ( !IpsOption::operator==(ips) ) return false; ... if ((left->protocol
    /// == right->protocol) && (left->comparison_flag == right->comparison_flag))
    /// return true; return false; }` — the ground requires the IpsOption base
    /// name equality AND the struct-field pair. NOTE the SEPARATE-IF shape
    /// (cc:87-:88) with the COMPOUND condition (cc:94-:95) — the SAME shape as
    /// the row-42 ipopts cc:78-:94 twin.
    pub fn option_eq(&self, other: &IpsOption, other_config: &IpProtoData) -> bool {
        if !self.base.option_eq(other) {
            // cc:87-:88 `if ( !IpsOption::operator==(ips) ) return false;`
            return false;
        }
        if self.config.protocol == other_config.protocol
            && self.config.comparison_flag == other_config.comparison_flag
        {
            // cc:94-:95 `(left->protocol == right->protocol) && (left->comparison_flag == right->comparison_flag)`
            return true; // cc:97 `return true;`
        }
        false // cc:100 `return false;`
    }

    /// cc:103-:139 `IpsOption::EvalStatus IpProtoOption::eval(Cursor&, Packet* p)`
    /// — the IP-protocol eval. The Cursor& arg is UNNAMED (never-read); the
    /// Packet* rides the row-scoped read face (the cc:108 `p->get_ip_proto_next()`
    /// u8). cc:105 `RuleProfile profile(ipProtoPerfStats);` — profiler seat NOT
    /// landed (no RuleProfile Rust type; cc:38 thread-local has no owner), rides
    /// as a no-op cite. cc:107 `const IpProtoData* ipd = &config;` — the config
    /// read seat. cc:110-:135 the FOUR-WAY comparison switch: EQUAL (cc:112-:116)
    /// / NOT_EQUAL (cc:118-:122) / GREATER_THAN (cc:124-:128) / LESS_THAN
    /// (cc:130-:134), each returning MATCH on hit and falling through to the
    /// cc:138 NO_MATCH otherwise.
    pub fn eval(&self, _c: &mut Cursor, p: &IpProtoEvalReadFace) -> EvalStatus {
        let ip_proto = p.proto_next; // cc:108 `const IpProtocol ip_proto = p->get_ip_proto_next();`
        match self.config.comparison_flag {
            IP_PROTO__EQUAL => {
                // cc:112-:116 `case IP_PROTO__EQUAL: if (ip_proto == ipd->protocol)
                // return MATCH; break;`
                if ip_proto == self.config.protocol {
                    return EvalStatus::Match; // cc:114 `return MATCH;`
                }
            }
            IP_PROTO__NOT_EQUAL => {
                // cc:118-:122 `case IP_PROTO__NOT_EQUAL: if (ip_proto != ipd->protocol)
                // return MATCH; break;`
                if ip_proto != self.config.protocol {
                    return EvalStatus::Match; // cc:120 `return MATCH;`
                }
            }
            IP_PROTO__GREATER_THAN => {
                // cc:124-:128 `case IP_PROTO__GREATER_THAN: if (ip_proto > ipd->protocol)
                // return MATCH; break;`
                if ip_proto > self.config.protocol {
                    return EvalStatus::Match; // cc:126 `return MATCH;`
                }
            }
            IP_PROTO__LESS_THAN => {
                // cc:130-:134 `case IP_PROTO__LESS_THAN: if (ip_proto < ipd->protocol)
                // return MATCH; break;`
                if ip_proto < self.config.protocol {
                    return EvalStatus::Match; // cc:132 `return MATCH;`
                }
            }
            _ => {}
        }
        // cc:137-:138 `/* if the test isn't successful, this function *must*
        // return 0 */ return NO_MATCH;`
        EvalStatus::NoMatch
    }
}

// ============================================================================
// cc:145-:200 `static void ip_proto_parse(const char* data, IpProtoData* ds_ptr)`
// — the comparison-prefix cascade + the number-or-name resolution. NOTE the
// THREE-WAY prefix cascade (cc:150-:168 `!`/`>`/`<`/else EQUAL) and the
// TWO-WAY numeric-or-name resolution (cc:171-:199 isdigit -> SnortStrtoul +
// the ERANGE/range gate, else -> getprotobyname + the p_proto < NUM_IP_PROTOS
// gate). Both ParseError failure legs (cc:179-:181 + cc:196-:197) ride as
// presence cites (the ParseError face is NOT landed — only the private
// NullParseError file_config.rs :138).
// ============================================================================

/// cc:145-:200 `static void ip_proto_parse(const char* data, IpProtoData* ds_ptr)`
/// — the comparison-prefix cascade + the number-or-name resolution. The
/// cc:147-:148 leading-isspace skip rides the util_cstring.rs :200-:230
/// isspace face. The cc:176 `SnortStrtoul(data, &endptr, 10)` rides the
/// landed Value::strtoul face (value.rs :329). The cc:177 `(errno == ERANGE)
/// || (ip_proto >= NUM_IP_PROTOS)` gate rides the landed ERANGE posture
/// (parse_ports.rs :208 `val = u64::MAX; // ERANGE: strtoul returns ULONG_MAX`
/// — the saturating-model face). The cc:188 `getprotobyname(data)` name
/// resolution rides the landed libc proto-name face (the ground protoent
/// p_proto seat; the provider resolves through libc::getprotobyname). Both
/// ParseError legs (cc:179-:181 + cc:196-:197) ride as presence cites.
pub fn ip_proto_parse(data: &str, ds_ptr: &mut IpProtoData) {
    // cc:147-:148 `while (isspace((int)*data)) data++;` — the leading-space skip.
    let mut bytes = data.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() && (bytes[start] as char).is_ascii_whitespace() {
        start += 1;
    }
    bytes = &bytes[start..];

    // cc:150-:168 the comparison-prefix cascade.
    let mut rest = bytes;
    if rest.first() == Some(&b'!') {
        // cc:150-:154 `if (*data == '!') { ds_ptr->comparison_flag =
        // IP_PROTO__NOT_EQUAL; data++; }`
        ds_ptr.comparison_flag = IP_PROTO__NOT_EQUAL;
        rest = &rest[1..];
    } else if rest.first() == Some(&b'>') {
        // cc:155-:159 `else if (*data == '>') { ds_ptr->comparison_flag =
        // IP_PROTO__GREATER_THAN; data++; }`
        ds_ptr.comparison_flag = IP_PROTO__GREATER_THAN;
        rest = &rest[1..];
    } else if rest.first() == Some(&b'<') {
        // cc:160-:164 `else if (*data == '<') { ds_ptr->comparison_flag =
        // IP_PROTO__LESS_THAN; data++; }`
        ds_ptr.comparison_flag = IP_PROTO__LESS_THAN;
        rest = &rest[1..];
    } else {
        // cc:165-:168 `else { ds_ptr->comparison_flag = IP_PROTO__EQUAL; }`
        ds_ptr.comparison_flag = IP_PROTO__EQUAL;
    }

    // cc:170-:199 the number-or-name resolution.
    if rest.first().is_some_and(|&c| c.is_ascii_digit()) {
        // cc:171-:185 `if (isdigit((int)*data)) { ... SnortStrtoul ... }`.
        // cc:176 `ip_proto = SnortStrtoul(data, &endptr, 10);` — the ground
        // uses EXPLICIT base 10 (util_cstring.h :70-:77 `strtoul(nptr, endptr,
        // base)`), NOT the auto-detecting Value::strtoul (value.rs :329 detects
        // 0x/0-prefixed bases). The literal base-10 accumulation rides the
        // parse_ports.rs :200-:215 ERANGE posture (u64::MAX saturate on overflow).
        let mut ip_proto: u64 = 0;
        for &d in rest {
            if !d.is_ascii_digit() {
                break;
            }
            let d = (d - b'0') as u64;
            match ip_proto.checked_mul(10).and_then(|x| x.checked_add(d)) {
                Some(v) => ip_proto = v,
                None => {
                    ip_proto = u64::MAX; // ERANGE: strtoul returns ULONG_MAX (parse_ports.rs :208)
                    break;
                }
            }
        }
        // cc:177 `if ((errno == ERANGE) || (ip_proto >= NUM_IP_PROTOS))` —
        // the ERANGE-or-range gate. The ParseError leg (cc:179-:181) rides as
        // a presence cite (the ParseError face un-landed).
        if ip_proto >= NUM_IP_PROTOS as u64 {
            // cc:179-:181 `ParseError("invalid protocol number for 'ip_proto'
            // rule option.  Value must be between 0 and 255."); return;`
            return;
        }
        ds_ptr.protocol = ip_proto as u8; // cc:184 `ds_ptr->protocol = (IpProtocol)ip_proto;`
    } else {
        // cc:186-:199 `else { const struct protoent* pt = getprotobyname(data);
        // ... }` — the name resolution. The ground protoent p_proto seat rides
        // the landed libc proto-name face (the provider resolves through
        // libc::getprotobyname). The ParseError leg (cc:196-:197) rides as a
        // presence cite.
        let name = String::from_utf8_lossy(rest).into_owned();
        match getprotobyname(&name) {
            Some(p_proto) if p_proto < NUM_IP_PROTOS as u32 => {
                ds_ptr.protocol = p_proto as u8; // cc:192 `ds_ptr->protocol = (IpProtocol)pt->p_proto;`
            }
            _ => {
                // cc:196-:197 `ParseError("invalid protocol name for \"ip_proto\"
                // rule option: '%s'.", data); return;` — the ParseError face
                // un-landed (only the private NullParseError file_config.rs :138);
                // the ground's early-return is a no-op here (protocol stays at
                // its current value — the unparseable-name fall-through).
            }
        }
    }
}

// ============================================================================
// The cc:188 `getprotobyname(data)` seat: the provider now rides the REAL
// libc face — `libc::getprotobyname` resolves the protocol name through the
// system resolver (the ground protoent p_proto is an int, netdb.h). The
// landed face models the OBSERVABLE body (Some(p_proto) on a resolvable
// name, None otherwise).
// ============================================================================

/// The cc:188 `getprotobyname(data)` name-resolution seat. The ground reads
/// `pt->p_proto` from the C-library protoent (`struct protoent { char
/// *p_name; char **p_aliases; int p_proto; }`; netdb.h) and gates on
/// `p_proto < NUM_IP_PROTOS` (cc:190). The provider now rides the REAL libc
/// face: `libc::getprotobyname(name)` resolves the protocol name to its
/// number via the system resolver (netdb). The landed face models the
/// OBSERVABLE body: Some(p_proto) on a resolvable name with a non-negative
/// p_proto, None on a null result, an interior-NUL name, or a negative
/// p_proto (never a valid protocol). The cc:190 NUM_IP_PROTOS gate rides in
/// ip_proto_parse, mirroring the ground.
pub fn getprotobyname(name: &str) -> Option<u32> {
    // cc:188 `const protoent* pt = getprotobyname(data);` — the name seat.
    // CString::new fails on an interior NUL; the ground would resolve up to
    // the NUL, the port declines the input (None = the ParseError arm).
    let cstr = std::ffi::CString::new(name).ok()?;
    // cc:188-:190: the libc resolver call + the p_proto read. A null
    // result or a negative p_proto is not a valid protocol.
    let p_proto = unsafe {
        let pt = libc::getprotobyname(cstr.as_ptr());
        if pt.is_null() {
            return None;
        }
        (*pt).p_proto
    };
    if p_proto < 0 {
        return None;
    }
    Some(p_proto as u32) // cc:192 `ds_ptr->protocol = (IpProtocol)pt->p_proto;`
}

// ============================================================================
// cc:217-:233 `class IpProtoModule : public Module` — the embedded-base face
// (the 19a posture). The ground `IpProtoModule() : Module(s_name, s_help,
// s_params)` (cc:220) rides Module::new_params; the cc:232 `IpProtoData data =
// {};` member is the set() write seat / ctor read seat.
// ============================================================================

pub struct IpProtoModule {
    base: Module,
    /// cc:232 `IpProtoData data = {};` — the begin()/set() write seat the
    /// ip_proto_ctor reads (the resolved protocol + comparison_flag the option's
    /// config copies).
    pub data: IpProtoData,
}

impl IpProtoModule {
    /// cc:220 `IpProtoModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:232 `data` default-constructs to
    /// the IpProtoData Default (protocol=0, comparison_flag=0 — the cc:237
    /// memset zero face).
    pub fn new() -> IpProtoModule {
        IpProtoModule {
            base: Module::new_params(IP_PROTO_S_NAME, IP_PROTO_S_HELP, Some(&IP_PROTO_S_PARAMS), false),
            data: IpProtoData::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:235-:239 `bool IpProtoModule::begin(const char*, int, SnortConfig*)
    /// { memset(&data, 0, sizeof(data)); return true; }` — the ground RESETS
    /// the struct member on each rule begin. The landed face rides the Default
    /// (the memset zero face == IpProtoData::default()).
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data = IpProtoData::default(); // cc:237 `memset(&data, 0, sizeof(data));`
        true                                 // cc:238 `return true;`
    }

    /// cc:241-:246 `bool IpProtoModule::set(const char*, Value& v, SnortConfig*)
    /// { assert(v.is("~proto")); ip_proto_parse(v.get_string(), &data); return
    /// true; }` — the SINGLE-param write riding the `ip_proto_parse` cascade
    /// (cc:244). NOTE the cc:243 `assert(v.is("~proto"))` — the ground ASSERTS
    /// the param name; the landed face rides the param seat as a presence cite
    /// (the assert face has no Rust owner in the un-assert posture). The cc:244
    /// `v.get_string()` rides the &[u8] face → from_utf8_lossy (the value.rs
    /// :265 posture). The ground ALWAYS returns true (cc:245) — no assert on
    /// the parse result.
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        // cc:243 `assert(v.is("~proto"));` — the assert face is a presence cite
        // (the un-assert posture; the param name rides the param seat).
        let s = String::from_utf8_lossy(v.get_string()).into_owned(); // cc:244 `v.get_string()`
        ip_proto_parse(&s, &mut self.data); // cc:244 `ip_proto_parse(v.get_string(), &data);`
        true // cc:245 `return true;`
    }
}

impl Default for IpProtoModule {
    fn default() -> Self {
        IpProtoModule::new()
    }
}

impl ModuleVirt for IpProtoModule {
    /// cc:228-:229 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:225-:226 `ProfileStats* get_profile() const override { return
    /// &ipProtoPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:38 thread-local. ProfileStats has NO landed Rust owner (the profiler
    /// layer is data-free, 18a posture; the cc:38 thread-local is NEVER forked),
    /// so the pointer face rides the landed bool seat (module.rs :218 TRUE==non-null)
    /// as TRUE (the js_data :139 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:222-:223 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:232 member,
    // and the landed ModuleVirt::set is a &self face that CANNOT carry a
    // mutable write (sfdaq_module.rs :204 law; the cd_mpls.rs :266 precedent).
    // Both write seats ride the INHERENT faces above — the trait defaults are
    // never reached by the ip_proto write path.
}

// ============================================================================
// cc:252-:255 `static Module* mod_ctor()` — the no-arg module ctor.
// ============================================================================

/// cc:252-:255 `static Module* mod_ctor() { return new IpProtoModule; }`.
pub fn mod_ctor() -> IpProtoModule {
    IpProtoModule::new() // cc:254 `return new IpProtoModule;`
}

/// cc:257-:260 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: IpProtoModule) {}

/// cc:262-:266 `static IpsOption* ip_proto_ctor(Module* p, IpsInfo&)` — the
/// option ctor. The ground cc:264 `const IpProtoModule* m = ...;` then cc:265
/// `return new IpProtoOption(m->data);` — the ctor copies the module's struct
/// seat. The ground has NO null gate (unlike luajit cc:217) — the ctor ALWAYS
/// produces an option. The landed face mirrors this (no Option, no gate).
pub fn ip_proto_ctor(m: &IpProtoModule) -> IpProtoOption {
    IpProtoOption::new(m.data) // cc:265 `return new IpProtoOption(m->data);`
}

/// cc:268-:271 `static void ip_proto_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn ip_proto_dtor(_opt: IpProtoOption) {}

// ============================================================================
// cc:273-:296 `static const IpsApi ip_proto_api` — the record over the 19p seam.
// ============================================================================

/// cc:273-:296 the ip_proto_api record — the FORTY-FIFTH IpsApiRecord instance.
/// The cc:280 `PLUGIN_SO_RELOAD` seat (the 19q-44 row-39/40 posture — NOT the
/// row-41 luajit API_RESERVED). opt_type DETECTION (cc:287), max_per_rule 0 +
/// protos PROTO_BIT__IP (cc:288 `0, PROTO_BIT__IP,` — the FIRST non-zero
/// PROTO_BIT__IP protos seat of the campaign), dtor TRUE (cc:294 `ip_proto_dtor,`).
pub static IP_PROTO_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                            // cc:276 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                     // cc:277 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                     // cc:278 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                      // cc:279 `0,`
    features: PLUGIN_SO_RELOAD,                      // cc:280 `PLUGIN_SO_RELOAD,` = 0x1
    options: 0,                                      // cc:281 `API_OPTIONS,` = 0 (codec.rs :433)
    name: IP_PROTO_S_NAME,                           // cc:282 `s_name,` = "ip_proto"
    help: IP_PROTO_S_HELP,                           // cc:283 `s_help,`
    mod_ctor: true,                                  // cc:284 `mod_ctor,`
    mod_dtor: true,                                  // cc:285 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32,  // cc:287 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                                 // cc:288 `0,` — no per-rule cap
    protos: PROTO_BIT__IP,                           // cc:288 `PROTO_BIT__IP,` = 0x000001
    pinit: false,                                    // cc:289-:292 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                      // cc:293 `ip_proto_ctor,`
    dtor: true,                                      // cc:294 `ip_proto_dtor,`
    verify: false,                                   // cc:295 `nullptr`
};

/// cc:298-:306 the `ips_ip_proto[]` export — the 19p IpsApiTable face (the slice
/// length carries the ground's single entry + nullptr).
pub const IP_PROTO_API_TABLE: IpsApiTable = &[&IP_PROTO_API];