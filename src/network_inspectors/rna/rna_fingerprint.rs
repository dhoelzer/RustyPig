// rna_fingerprint helpers - ported from network_inspectors/rna/rna_fingerprint.h
// (the FpElement parsing body rides from network_inspectors/rna/rna_fingerprint.cc,
// production span cc:36-138; the cc:140-195 catch2 TEST_CASE is `#ifdef UNIT_TEST`,
// NOT production — its expectations re-derive in tests/rna_fingerprint_parity_test.rs)

// Ground-faithful C enum variant names preserved (house precedent:
// src/sfrt/sfrt.rs:47 `#![allow(non_camel_case_types)] // ground-faithful
// C enum variant names preserved`) — the C49/C53 faces ride the same
// SCREAMING_CASE law; the FpType enum (C55) keeps the ground's
// FP_TYPE_*-derived names verbatim (h:46-62).
#![allow(non_camel_case_types)]

use crate::framework::value::Value;

/// Ground macro h:30 `#define FP_SYN_KEY "SYN"` — the SYN_MATCH prefix
/// key compared at cc:88-:101 (`strlen >= 3 && strncmp(data, "SYN", 3)`).
pub const FP_SYN_KEY: &str = "SYN";
/// Ground macro h:31 `#define FP_RANDOM_KEY "R"` — the RANDOM key
/// (cc:102-:107, `strlen >= 1 && strncmp(data, "R", 1)`).
pub const FP_RANDOM_KEY: &str = "R";
/// Ground macro h:32 `#define FP_DONT_CARE_KEY "X"` — the DONT_CARE key
/// (cc:108-:113).
pub const FP_DONT_CARE_KEY: &str = "X";
/// Ground macro h:33 `#define FP_SYN_TS_KEY "TS"` — the SYNTS key
/// (cc:114-:119).
pub const FP_SYN_TS_KEY: &str = "TS";

/// Ground `enum FpElementType` (rna_fingerprint.h:81-90). Explicit
/// discriminants mirror the C values; note the C enum has NO zero member
/// — INVALID is -1 and RANGE is 1 (INCREMENT..SYNTS are implicit
/// 2..6, pinned explicitly here).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum FpElementType {
    /// h:83 `INVALID = -1` — the default/unset type (h:104 NSDMI).
    INVALID = -1,
    /// h:84 `RANGE = 1` — the union's `range` leg is live.
    RANGE = 1,
    /// h:85 `INCREMENT` (= 2) — the `+N` form (cc:81-:87).
    INCREMENT = 2,
    /// h:86 `SYN_MATCH` (= 3) — the `SYN` / `SYN-N` form (cc:88-:101).
    SYN_MATCH = 3,
    /// h:87 `RANDOM` (= 4) — the `R` key (cc:102-:107); value untouched.
    RANDOM = 4,
    /// h:88 `DONT_CARE` (= 5) — the `X` key (cc:108-:113); value untouched.
    DONT_CARE = 5,
    /// h:89 `SYNTS` (= 6) — the `TS` key (cc:114-:119); value untouched.
    SYNTS = 6,
}

/// Ground `class SO_PUBLIC FpElement` (rna_fingerprint.h:92-:117).
///
/// UNION representation (documented deviation, brief §0): the ground
/// stores `union { int value; struct { int min; int max; } range; } d`
/// (h:105-113) — `value` and `range.min` are BOTH at offset 0, they
/// ALIAS: a write to `d.range.min` clobbers `d.value`. The port rides
/// the explicit 3-field form (`value`, `range_min`, `range_max`, all
/// default 0) instead of a real `#[repr(C)] pub union` (the
/// pub_sub/ssh_events.rs:127 precedent): this representation is fully
/// safe code, and the aliasing is mirrored by construction — the
/// RANGE parse branch sets `value = range_min` exactly as the C write
/// to `d.range.min` clobbers `d.value` at the same offset. Concretely:
/// "10" -> value=10/min=10/max=10; "1-20" -> value=1/min=1/max=20.
/// (The ground catch2's literal `fpe.d.value = 0` lines for the RANGE
/// cases, cc:150/158, are DEAD — overwritten by the subsequent
/// `d.range.min = ...` write at the same offset; not copied.)
///
/// The C field named `type` (h:104) rides as `r#type` — `type` is a
/// Rust keyword; house precedent: framework/ips_option.rs:61.
// NOTE: PartialEq rides as a manual impl below (mirroring the ground's
// custom `operator==` cc:49-70) — NOT derived, since a derived impl
// would compare ALL fields structurally instead.
#[derive(Debug, Clone, Copy)]
pub struct FpElement {
    /// h:104 `FpElementType type = FpElementType::INVALID;`
    pub r#type: FpElementType,
    /// h:107 the `d.value` arm (aliases `d.range.min` at offset 0).
    pub value: i32,
    /// h:110 `d.range.min` (aliases `d.value` at offset 0).
    pub range_min: i32,
    /// h:111 `d.range.max` (offset 4).
    pub range_max: i32,
}

impl FpElement {
    /// Ground default ctor h:96 `FpElement() = default;` plus the
    /// NSDMI initializers: type = INVALID (h:104), `d = {}` (h:113,
    /// all-zero union).
    pub fn new() -> Self {
        Self {
            r#type: FpElementType::INVALID,
            value: 0,
            range_min: 0,
            range_max: 0,
        }
    }

    /// Ground string ctor cc:37-40: `type(FpElementType::INVALID)` then
    /// `parse_value(str)`. (The ground's `operator=(const
    /// std::string&)` cc:42-47 — resets type and reparses WITHOUT
    /// clearing the union — is outside the unit-10 scope; `from_str`
    /// covers the ctor path on a fresh element.)
    pub fn from_str(s: &str) -> Self {
        let mut v = Self::new();
        v.parse_value(s);
        v
    }

    /// Ground `parse_value` cc:72-138 — mirrored exactly, including the
    /// if/else-if order ('+' / SYN / R / X / TS / strchr('-') RANGE /
    /// whole-string RANGE). Note the ground resets ONLY `type` here
    /// (cc:76); the union bytes keep their prior contents on the
    /// RANDOM/DONT_CARE/SYNTS legs ("value untouched" — on a fresh
    /// `from_str` element that means they stay 0).
    fn parse_value(&mut self, s: &str) {
        self.r#type = FpElementType::INVALID;

        let data = s.as_bytes();
        // cc:79: skip leading isspace — the C isspace set (space, \t,
        // \n, \v, \f, \r); see is_c_isspace below.
        let mut i = 0usize;
        while i < data.len() && is_c_isspace(data[i]) {
            i += 1;
        }

        // cc:81-87: '+' prefix -> INCREMENT, value = strtol(rest).
        if i < data.len() && data[i] == b'+' {
            self.r#type = FpElementType::INCREMENT;
            i += 1;
            self.value = c_strtol(&data[i..]);
            return;
        }

        // cc:88-101: "SYN" prefix (strlen >= 3 && strncmp) ->
        // SYN_MATCH; advance 3; if the next char != '-' then value = 0,
        // else value = strtol(rest-after-'-').
        if data[i..].starts_with(FP_SYN_KEY.as_bytes()) {
            self.r#type = FpElementType::SYN_MATCH;
            i += FP_SYN_KEY.len();
            if i >= data.len() || data[i] != b'-' {
                self.value = 0;
                return;
            }
            i += 1;
            self.value = c_strtol(&data[i..]);
            return;
        }

        // cc:102-107: "R" prefix -> RANDOM (value untouched).
        if data[i..].starts_with(FP_RANDOM_KEY.as_bytes()) {
            self.r#type = FpElementType::RANDOM;
            return;
        }

        // cc:108-113: "X" prefix -> DONT_CARE (value untouched).
        if data[i..].starts_with(FP_DONT_CARE_KEY.as_bytes()) {
            self.r#type = FpElementType::DONT_CARE;
            return;
        }

        // cc:114-119: "TS" prefix -> SYNTS (value untouched). Order
        // preserved: "TS" does not start with "R" or "X", and "SYN"
        // does not collide, so the ground's sequence is collision-free.
        if data[i..].starts_with(FP_SYN_TS_KEY.as_bytes()) {
            self.r#type = FpElementType::SYNTS;
            return;
        }

        // cc:121-129: strchr(data, '-') -> RANGE "left-right" (the
        // ground comment: "this converts \"-1\" to [0,1], in agreement
        // with snort 2"). left = substr before the FIRST '-',
        // right = substr after it.
        if let Some(rel) = data[i..].iter().position(|&c| c == b'-') {
            self.r#type = FpElementType::RANGE;
            let left = &data[i..i + rel];
            let right = &data[i + rel + 1..];
            self.range_min = c_strtol(left);
            self.range_max = c_strtol(right);
            // ALIASING (h:105-113): `d.value` and `d.range.min` share
            // offset 0 — the C write to range.min clobbers d.value, so
            // after a RANGE parse the ground's d.value EQUALS
            // d.range.min. Mirrored by value = range_min.
            self.value = self.range_min;
        } else {
            // cc:130-135: no '-' -> RANGE [whole, whole].
            self.r#type = FpElementType::RANGE;
            let v = c_strtol(&data[i..]);
            self.range_min = v;
            self.range_max = v;
            self.value = v; // aliasing, as above
        }

        // cc:137 `assert(v.type != FpElementType::INVALID);` — in Rust
        // this is unreachable (every branch above sets a non-INVALID
        // type); mirrored as a debug_assert placed exactly where the C
        // assert sits — on the fall-through path only (the early-return
        // legs never reach the C assert either).
        debug_assert!(self.r#type != FpElementType::INVALID);
    }
}

/// Ground `operator==` cc:49-70: false if the types differ; RANGE
/// compares value AND min AND max; SYN_MATCH/INCREMENT compare value
/// only; every other same-type pair is true (value ignored).
impl PartialEq for FpElement {
    fn eq(&self, other: &Self) -> bool {
        if self.r#type != other.r#type {
            return false;
        }
        match self.r#type {
            FpElementType::RANGE => {
                self.value == other.value
                    && self.range_min == other.range_min
                    && self.range_max == other.range_max
            }
            FpElementType::SYN_MATCH | FpElementType::INCREMENT => self.value == other.value,
            _ => true,
        }
    }
}

/// Ground `enum UserAgentInfoType` (rna_fingerprint.h:121-127) — plain
/// enum, no virtuals, no subclasses. Implicit C values 0..3.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum UserAgentInfoType {
    /// h:123 `OS_INFO` (= 0) — the RawFingerprint default (h:145).
    OS_INFO,
    /// h:124 `DEVICE_INFO` (= 1).
    DEVICE_INFO,
    /// h:125 `JAIL_BROKEN_INFO` (= 2).
    JAIL_BROKEN_INFO,
    /// h:126 `JAIL_BROKEN_HOST` (= 3).
    JAIL_BROKEN_HOST,
}

/// Ground `class RawFingerprint` (rna_fingerprint.h:129-:179) — a plain
/// struct: no virtuals, no subclasses. Every field rides the h's NSDMI
/// default; `clear()` mirrors h:157-178 field-for-field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFingerprint {
    /// h:133 `uint32_t fpid = 0;`
    pub fpid: u32,
    /// h:134 `uint32_t fp_type = 0;`
    pub fp_type: u32,
    /// h:135 `std::string fpuuid;` -> ""
    pub fpuuid: String,
    /// h:136 `uint8_t ttl = 0;`
    pub ttl: u8,
    /// h:138 `std::string tcp_window;`
    pub tcp_window: String,
    /// h:139 `std::string mss;`
    pub mss: String,
    /// h:140 `std::string id;`
    pub id: String,
    /// h:141 `std::string topts;`
    pub topts: String,
    /// h:142 `std::string ws;`
    pub ws: String,
    /// h:143 `bool df = false;`
    pub df: bool,
    /// h:145 `UserAgentInfoType ua_type = OS_INFO;`
    pub ua_type: UserAgentInfoType,
    /// h:146 `std::vector<std::string> user_agent;` -> []
    pub user_agent: Vec<String>,
    /// h:147 `std::string host_name;`
    pub host_name: String,
    /// h:148 `std::string device;`
    pub device: String,
    /// h:150 `std::string dhcp55;`
    pub dhcp55: String,
    /// h:151 `std::string dhcp60;`
    pub dhcp60: String,
    /// h:153 `uint16_t smb_major = 0;`
    pub smb_major: u16,
    /// h:154 `uint16_t smb_minor = 0;`
    pub smb_minor: u16,
    /// h:155 `uint32_t smb_flags = 0;`
    pub smb_flags: u32,
}

impl Default for RawFingerprint {
    /// The h:133-155 NSDMI defaults, field for field.
    fn default() -> Self {
        Self {
            fpid: 0,
            fp_type: 0,
            fpuuid: String::new(),
            ttl: 0,
            tcp_window: String::new(),
            mss: String::new(),
            id: String::new(),
            topts: String::new(),
            ws: String::new(),
            df: false,
            ua_type: UserAgentInfoType::OS_INFO,
            user_agent: Vec::new(),
            host_name: String::new(),
            device: String::new(),
            dhcp55: String::new(),
            dhcp60: String::new(),
            smb_major: 0,
            smb_minor: 0,
            smb_flags: 0,
        }
    }
}

impl RawFingerprint {
    pub fn new() -> Self {
        Self::default()
    }

    /// h:157-178 `clear()`: reset every field to its NSDMI default,
    /// field for field (the ground lists each assignment explicitly).
    pub fn clear(&mut self) {
        self.fpid = 0;
        self.fp_type = 0;
        self.fpuuid.clear();
        self.ttl = 0;
        self.tcp_window.clear();
        self.mss.clear();
        self.id.clear();
        self.topts.clear();
        self.ws.clear();
        self.df = false;
        self.ua_type = UserAgentInfoType::OS_INFO;
        self.user_agent.clear();
        self.host_name.clear();
        self.device.clear();
        self.dhcp55.clear();
        self.dhcp60.clear();
        self.smb_major = 0;
        self.smb_minor = 0;
        self.smb_flags = 0;
    }
}

/// Ground nested `enum FpFingerprint::FpType` (rna_fingerprint.h:44-62)
/// — ALL 16 values, explicit discriminants h:46-61 verbatim. Ground
/// shape WINS: the C enum lives nested in `class FpFingerprint`; the
/// Rust enum is its flat module-level twin (Rust enums cannot nest).
///
/// SHAPE DECISION (C55): one `#[repr(u32)]` enum is the SINGLE canonical
/// home for every FP_TYPE_* value. The three face-local flat consts
/// ([`crate::network_inspectors::rna::rna_fingerprint_udp::FP_TYPE_DHCP`],
/// [`crate::network_inspectors::rna::rna_fingerprint_ua::FP_TYPE_MOBILE`],
/// [`crate::network_inspectors::rna::rna_fingerprint_ua::FP_TYPE_USERAGENT`])
/// keep riding their face homes (their twins import them BY NAME — the
/// C49/C53 landing pins must not move) but are DELEGATED value-for-value:
/// each const's initializer is `FpType::X as u32`, so the base enum is
/// the single source of truth and the faces carry alias-only consts.
/// `#[repr(u32)]` keeps the enum usable where a `u32 fp_type` is needed:
/// cast with `as u32` (the fp_type field stays u32, ground h:66).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[repr(u32)]
pub enum FpType {
    /// h:46 `FP_TYPE_DERIVED = 0` — the default (h:66 NSDMI).
    DERIVED = 0,
    /// h:47 `FP_TYPE_SERVER = 1`.
    SERVER = 1,
    /// h:48 `FP_TYPE_CLIENT = 2`.
    CLIENT = 2,
    /// h:49 `FP_TYPE_SMB = 3`.
    SMB = 3,
    /// h:50 `FP_TYPE_DHCP = 4`.
    DHCP = 4,
    /// h:51 `FP_TYPE_USER = 5`.
    USER = 5,
    /// h:52 `FP_TYPE_SCAN = 6`.
    SCAN = 6,
    /// h:53 `FP_TYPE_APP = 7`.
    APP = 7,
    /// h:54 `FP_TYPE_CONFLICT = 8`.
    CONFLICT = 8,
    /// h:55 `FP_TYPE_MOBILE = 9`.
    MOBILE = 9,
    /// h:56 `FP_TYPE_SERVER6 = 10`.
    SERVER6 = 10,
    /// h:57 `FP_TYPE_CLIENT6 = 11`.
    CLIENT6 = 11,
    /// h:58 `FP_TYPE_DHCP6 = 12`.
    DHCP6 = 12,
    /// h:59 `FP_TYPE_USERAGENT = 13`.
    USERAGENT = 13,
    /// h:60 `FP_TYPE_CPE = 14`.
    CPE = 14,
    /// h:61 `FP_TYPE_DEVICEINFO = 15`.
    DEVICEINFO = 15,
    /// h:62 `MAX_FP_TYPES = 16` — the sentinel/count (NOT a variant;
    /// ground lists it inside the enum so it casts like the rest).
    MAX_FP_TYPES = 16,
}

/// Ground `class FpFingerprint` (rna_fingerprint.h:40-79) — the BASE
/// class the five C48/C49/C52/C53/C54 faces flattened (CITED-DEV debt,
/// now retired: those faces MAY flatten-embed THIS struct or use it
/// directly; their choice, their unit — no subclassing substrate is
/// attempted here). Plain struct: the ground's virtual dtor (h:71) is a
/// NO-OP in Rust (Drop is automatic and non-dispatching for a concrete
/// struct — documented, not ported); the ground's virtual `clear()`
/// (h:73-78) rides as a plain method (no vtable dispatch needed for a
/// standalone struct).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpFingerprint {
    /// h:65 `uint32_t fpid = 0;` (NSDMI).
    pub fpid: u32,
    /// h:66 `uint32_t fp_type = 0;` (NSDMI; u32 per the ground — see
    /// [`FpType`]: cast variants with `as u32` to feed this field).
    pub fp_type: u32,
    /// h:67 `std::string fpuuid;` -> "" (default-constructed).
    pub fpuuid: String,
    /// h:68 `uint8_t ttl = 0;` (NSDMI).
    pub ttl: u8,
}

impl Default for FpFingerprint {
    /// The h:65-68 NSDMI defaults, field for field.
    fn default() -> Self {
        Self {
            fpid: 0,
            fp_type: 0,
            fpuuid: String::new(),
            ttl: 0,
        }
    }
}

impl FpFingerprint {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ground h:73-78 `virtual void clear()` — reset all four fields
    /// (fpid, fp_type, fpuuid, ttl) field-for-field, in the ground's
    /// assignment order. The ground's `virtual` is a no-op here
    /// (documented at the struct doc above).
    pub fn clear(&mut self) {
        self.fpid = 0;
        self.fp_type = 0;
        self.fpuuid.clear();
        self.ttl = 0;
    }
}

/// C `isspace()` set (glibc): space, \t, \n, \v, \f, \r. NOTE: Rust's
/// `char::is_ascii_whitespace` EXCLUDES \v (0x0B); the ground's skip
/// loop (cc:79) uses the C set, which INCLUDES it — hence the explicit
/// byte match. (Inputs past ASCII never reach a strtol leg in the
/// twin's clean-decimal domain; the C `isspace(*data)` signed-char
/// edge is out of scope.)
fn is_c_isspace(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
}

/// The ground's `strtol(tok, nullptr, 10)` leg, stored into the C
/// `int` fields (h:107/110/111).
///
/// Rides the house `Value::strtol_tok` (framework/value.rs:326 — C
/// strtol semantics: skip ws, optional sign, saturation at
/// LONG_MIN/MAX, `(false, 0)` on empty or trailing junk). Documented
/// divergences (brief §0):
/// - BASE: the ground uses base-10; `strtol_tok` is base-0 (auto
///   hex/octal, value.rs:401-412). They AGREE on all clean decimal
///   inputs ("10", "+20", "1", "20") — the twin's inputs — but would
///   DIVERGE on a leading-zero input like "010" (base-0 -> octal 8,
///   base-10 -> 10). No new base-10 parser is added.
/// - TRAILING JUNK: C strtol with a null endptr parses the leading
///   digits and ignores the rest ("20-30" -> 20); `strtol_tok` returns
///   `(false, 0)` when it does not consume the whole token -> 0 here.
///   Latent for inputs like a multi-dash RANGE right leg; the twin's
///   inputs are clean.
/// - EMPTY/no digits: C strtol -> 0; `strtol_tok` -> `(false, 0)` ->
///   0. Agrees (this is what makes the ground's "-1" -> [0,1]
///   conversion, cc:121, ride verbatim).
/// The `as i32` truncation mirrors the C `long` -> `int` assignment
/// (two's-complement wrap on gcc/x86-64); exact for the clean decimal
/// domain.
fn c_strtol(tok: &[u8]) -> i32 {
    // tok is a byte slice of a &str (s.as_bytes()), so the UTF-8
    // conversion cannot fail; the fallback keeps the leg total.
    let Ok(t) = std::str::from_utf8(tok) else {
        return 0;
    };
    let (_, v) = Value::strtol_tok(t);
    v as i32
}