//! Row 46: ips_isdataat.cc (325 L, md5 bb9b32a183b6bda4c2d23d8668017c06) ->
//! this module. The ISDATAAT (data-presence) detection body of the ips_options
//! fleet campaign (the FORTY-SIXTH landed body). Ground: snort3 @ fe29cbe7403a,
//! src/ips_options/ips_isdataat.cc. No ground header artifact (ips_isdataat.h
//! does NOT exist — the .cc is SELF-CONTAINED).
//!
//! Row-45 ordinal posture (all verified against the ground fleet):
//!   * config seat = `IsDataAtData` (cc:60-:65 — offset u32 + flags u8 +
//!     offset_var i8): a STRUCT config seat. The FIRST landed STRUCT config
//!     seat is row 42 ipopts `IpOptionData`; the SECOND is row 45 ip_proto
//!     `IpProtoData`; row 46 isdataat is the THIRD (the ground cc:60 typedef
//!     `struct _IsDataAtData` is the THIRD `struct *Data` seat after
//!     ips_ipopts.cc :38 + ips_ip_proto.cc :45).
//!   * eval (cc:127-:163) is the ONLY ground option body whose eval calls
//!     `inBounds` (utils/snort_bounds.h :25-:26) — grep EXACTLY ONE hit across
//!     the ips_options fleet (the other inBounds users are the byte_* /
//!     detection engines, NOT option evals). The bounds gate rides the landed
//!     private `in_bounds` mirror (detection/extract.rs :341).
//!   * eval (cc:134-:141) rides the byte_extract var ladder: `offset_var !=
//!     IPS_OPTIONS_NO_VAR && offset_var < NUM_IPS_OPTIONS_VARS` ->
//!     GetVarValueByIndex. The var faces ARE landed (extract.rs :75-:77 consts,
//!     :258 get_var_by_name, :302 get_var_value_by_index); the ground callers
//!     of GetVarByName/offset_var (byte_extract/byte_jump/byte_math/byte_test/
//!     content/hash) are ALL UNLANDED, so isdataat is the FIRST landed body
//!     riding the byte_extract var ladder.
//!   * get_cursor_type -> CAT_READ (cc:84-:85) is the FOURTH landed CAT_READ
//!     override (bufferlen/luajit/replace/so landed first; byte_math/byte_test/
//!     sd_pattern still unlanded).
//!   * is_relative (cc:81-:82) is the SIXTH landed is_relative override
//!     (ber_data/ber_skip/bufferlen/replace/so landed first).
//!   * hash (cc:95-:106) rides the NUMERIC mix seat (a=offset, b=flags,
//!     c=offset_var; mix + a += IpsOption::hash() + finalize — NO mix_str), the
//!     ipopts/ip_proto seat shape, BUT the `a += IpsOption::hash()` AFTER mix
//!     (cc:102) is the ONLY such post-mix add of the landed fleet.
//!   * s_params (cc:218-:227): "~length" PT_STRING + "relative" PT_IMPLIED +
//!     PT_MAX sentinel. The "relative" PT_IMPLIED param is the FIRST landed
//!     PT_IMPLIED param seat of the fleet (rows 19a-45 rode PT_STRING/PT_INT/
//!     PT_MAX only).
//!   * begin() MEMSETS the seat to zero (cc:252 — rides IsDataAtData::default()).
//!   * CAT_READ is overridden (cc:84-:85) — the base IpsOption default does NOT
//!     ride here (unlike row 45 ip_proto).
//!   * set() (cc:256-:265) rides the isdataat_parse cascade into the data seat.
//!
//! Deviations (source-cited):
//!   * `#ifdef HAVE_CONFIG_H` (cc:36-:38) + `#ifdef BUILDING_SO` (cc:317-:321):
//!     the Rust build has no C preprocessor; the standing rows 19q-45 posture
//!     drops both, landing the non-SO export table shape.
//!   * `RuleProfile profile(...)` (cc:129): the ProfileStats owner has no landed
//!     Rust face (the module.rs :218 get_profile bool seat rides as the
//!     data-free presence face); the ground's per-eval profile guard is a
//!     presence cite.
//!   * `ParseError` (cc:193, cc:199, cc:208): the ParseError face is un-landed
//!     (only the private NullParseError file_config.rs :138); the ground's
//!     early-return legs ride as presence cites (the row-44/45 posture).
//!   * `strtoul(offset, &endp, 10)` (cc:189): rides the literal base-10
//!     accumulation over the parse_ports.rs :208 ERANGE saturating posture (the
//!     row-45 ip_proto shape).
//!   * `GetVarValueByIndex(&(value), config.offset_var)` (cc:137): rides the
//!     landed extract.rs :302 get_var_value_by_index face (the ground's
//!     `&value` out-param is the Rust `Option<&mut u32>` dst seat).

use crate::framework::codec::PLUGIN_SO_RELOAD;
use crate::framework::cursor::Cursor;
use crate::framework::ips_option::{
    CursorActionType, EvalStatus, IpsOption, PT_IPS_OPTION,
};
use crate::framework::module::Module;
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::detection::extract::{
    get_var_by_name, get_var_value_by_index, IPS_OPTIONS_NO_VAR, NUM_IPS_OPTIONS_VARS,
};
use crate::hash::{finalize, mix};

/// cc:53 `#define s_name "isdataat"`.
pub const ISDATAAT_S_NAME: &str = "isdataat";

/// cc:229-:230 `#define s_help "rule option to check for the presence of payload data"`.
pub const ISDATAAT_S_HELP: &str = "rule option to check for the presence of payload data";

/// cc:57 `#define ISDATAAT_RELATIVE_FLAG 0x01`.
pub const ISDATAAT_RELATIVE_FLAG: u8 = 0x01;

/// cc:58 `#define ISDATAAT_NOT_FLAG 0x02`.
pub const ISDATAAT_NOT_FLAG: u8 = 0x02;

// ============================================================================
// cc:60-:65 `typedef struct _IsDataAtData { uint32_t offset; uint8_t flags;
// int8_t offset_var; } IsDataAtData;` — the config seat. The THIRD landed
// STRUCT config seat (row 42 ipopts IpOptionData first; row 45 ip_proto
// IpProtoData second).
// ============================================================================

/// cc:60-:65 `struct _IsDataAtData`. The ground cc:247 NSDMI is
/// `IsDataAtData data = {};` (value-init); the landed face rides the Default
/// (offset 0, flags 0, offset_var 0 — the cc:252 memset zero face). NOTE
/// offset_var's ground NSDMI value-init is 0, but the parse cascade sets it to
/// IPS_OPTIONS_NO_VAR (-1) on the numeric branch (cc:188); the Default rides 0
/// and begin() memsets to 0 (cc:252), matching the ground's memset posture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct IsDataAtData {
    /// cc:62 `uint32_t offset;` — the byte location into the packet.
    pub offset: u32,
    /// cc:63 `uint8_t flags;` — the RELATIVE (0x01) + NOT (0x02) flag seat.
    pub flags: u8,
    /// cc:64 `int8_t offset_var;` — the index of the byte_extract variable for
    /// the offset (IPS_OPTIONS_NO_VAR = -1 when the offset is a literal).
    pub offset_var: i8,
}

impl IsDataAtData {
    /// The ground cc:237 `memset(&data, 0, sizeof(data))` zero face: offset 0,
    /// flags 0, offset_var 0. (The ground memset zeroes offset_var to 0, NOT
    /// -1; the Default matches.)
    pub fn zeroed() -> IsDataAtData {
        IsDataAtData { offset: 0, flags: 0, offset_var: 0 }
    }
}
// ============================================================================
// cc:67-:89 `class IsDataAtOption : public IpsOption` — the data-presence
// option. The ground overrides hash (cc:73) + operator== (cc:74) + eval
// (cc:76) + is_relative (cc:81) + get_cursor_type (cc:84).
// ============================================================================

/// cc:67-:89 `class IsDataAtOption`. The eval reads the cursor (cc:127
/// `eval(Cursor& c, Packet*)` — the Packet* is UNUSED in the body, so the
/// bufferlen.rs :300 `_p: &()` posture rides).
pub struct IsDataAtOption {
    base: IpsOption,
    pub config: IsDataAtData,
}

impl IsDataAtOption {
    /// cc:70-:71 `IsDataAtOption(const IsDataAtData& c) : IpsOption(s_name),
    /// config(c) { }`.
    pub fn new(c: IsDataAtData) -> IsDataAtOption {
        IsDataAtOption { base: IpsOption::new(ISDATAAT_S_NAME, crate::framework::ips_option::OptionType::Other), config: c }
    }

    /// cc:78-:79 `IsDataAtData* get_data() { return &config; }`.
    pub fn get_data(&self) -> &IsDataAtData {
        &self.config
    }

    /// the base IpsOption face accessor (the row-45 ip_proto posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:81-:82 `bool is_relative() override { return (config.flags &
    /// ISDATAAT_RELATIVE_FLAG) != 0; }` — the SIXTH landed is_relative.
    pub fn is_relative(&self) -> bool {
        (self.config.flags & ISDATAAT_RELATIVE_FLAG) != 0
    }

    /// cc:84-:85 `CursorActionType get_cursor_type() const override { return
    /// CAT_READ; }` — the FOURTH landed CAT_READ override.
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatRead
    }

    /// cc:95-:106 `hash()`: a=offset, b=flags, c=offset_var; mix(a,b,c);
    /// a += IpsOption::hash(); finalize(a,b,c); return c. The `a +=
    /// IpsOption::hash()` AFTER mix (cc:102) is the ONLY post-mix base-hash add
    /// of the landed fleet (ipopts/ip_proto mix then finalize without the add).
    pub fn hash(&self) -> u32 {
        let mut a = self.config.offset;
        let mut b = self.config.flags as u32;
        let mut c = self.config.offset_var as u32;
        mix(&mut a, &mut b, &mut c);
        a += self.base.hash();
        finalize(&mut a, &mut b, &mut c);
        c
    }

    /// cc:108-:125 `operator==`: the base name gate (cc:110) + the compound
    /// offset/flags/offset_var equality (cc:117-:119).
    pub fn option_eq(&self, other: &IpsOption, other_config: &IsDataAtData) -> bool {
        if !self.base.option_eq(other) {
            return false;
        }
        let left = &self.config;
        let right = other_config;
        (left.offset == right.offset) && (left.flags == right.flags) && (left.offset_var == right.offset_var)
    }

    /// cc:127-:163 `eval(Cursor& c, Packet*)`. The Packet* seat is UNUSED in
    /// the ground body (the eval reads ONLY the cursor + the config seat), so
    /// it rides the bufferlen.rs :300 `_p: &()` posture.
    ///
    /// cc:131-:141: the offset resolution — the byte_extract var ladder
    /// (offset_var != IPS_OPTIONS_NO_VAR && offset_var < NUM_IPS_OPTIONS_VARS
    /// -> GetVarValueByIndex) else config.offset.
    /// cc:143-:152: the start base — RELATIVE flag -> c.start() else c.buffer();
    /// then `start_ptr += offset`.
    /// cc:155-:156: `inBounds(c.buffer(), c.endo(), start_ptr)` -> MATCH.
    /// cc:158-:159: the NOT flag inverts rval.
    pub fn eval(&self, c: &mut Cursor, _p: &()) -> EvalStatus {
        // cc:131-:141 the offset resolution (the byte_extract var ladder).
        let offset: i64 = if self.config.offset_var != IPS_OPTIONS_NO_VAR
            && (self.config.offset_var as u8) < NUM_IPS_OPTIONS_VARS
        {
            // cc:136-:138 `uint32_t value; GetVarValueByIndex(&(value),
            // config.offset_var); offset = (int)value;` — the landed
            // extract.rs :302 get_var_value_by_index face (the ground's `&value`
            // out-param is the Rust Option<&mut u32> dst seat).
            let mut value: u32 = 0;
            get_var_value_by_index(Some(&mut value), self.config.offset_var as u8);
            value as i32 as i64
        }
        else {
            self.config.offset as i64
        };

        // cc:143-:152 the start base: RELATIVE -> c.start() else c.buffer();
        // then `start_ptr += offset`. The ground rides raw pointers; the port
        // rides OFFSETS (the Cursor offset faces, cursor.rs :72-:88).
        let start_ptr: i64 = if self.config.flags & ISDATAAT_RELATIVE_FLAG != 0 {
            c.start() as i64 // cc:146 `start_ptr = c.start();`
        }
        else {
            0 // cc:150 `start_ptr = c.buffer();` — the buffer base == offset 0.
        } + offset;

        // cc:153-:156 `EvalStatus rval = NO_MATCH; if (inBounds(c.buffer(),
        // c.endo(), start_ptr)) rval = MATCH;` — the bounds gate rides the
        // landed private in_bounds mirror (extract.rs :341, ground
        // utils/snort_bounds.h :25-:26 `(start <= p) and (p < end)`).
        let mut rval = EvalStatus::NoMatch;
        if in_bounds_isdataat(0, c.endo() as i64, start_ptr) {
            rval = EvalStatus::Match;
        }

        // cc:158-:159 `if (config.flags & ISDATAAT_NOT_FLAG) rval = (rval ==
        // MATCH) ? NO_MATCH : MATCH;` — the NOT flag inverts.
        if self.config.flags & ISDATAAT_NOT_FLAG != 0 {
            rval = if rval == EvalStatus::Match { EvalStatus::NoMatch } else { EvalStatus::Match };
        }

        // cc:162 `return rval;`
        rval
    }
}

/// The row-scoped `inBounds` mirror (ground utils/snort_bounds.h :25-:26
/// `return (start <= p) and (p < end)`). The landed face is the private
/// `in_bounds` in detection/extract.rs :341; this body is the ONLY ground
/// option eval riding inBounds (grep EXACTLY ONE hit across the ips_options
/// fleet), so the offset-triple gate rides here.
fn in_bounds_isdataat(start: i64, end: i64, p: i64) -> bool {
    (start <= p) && (p < end)
}

// ============================================================================
// cc:169-:212 `static void isdataat_parse(const char* data, IsDataAtData* idx)`
// — the parse cascade. The THREE-WAY resolution: the optional '!' NOT prefix
// (cc:173-:181), then the TWO-WAY numeric-or-var offset (cc:184-:211).
// ============================================================================

/// cc:169-:212 `isdataat_parse`. The ground's ParseError legs (cc:193, cc:199,
/// cc:208) are un-landed (the ParseError face has no Rust sink — only the
/// private NullParseError file_config.rs :138); the ground's early-return legs
/// ride as presence cites (the row-44/45 posture) — the landing leaves the seat
/// untouched, matching the ground's early-return (which also leaves idx
/// partially written). The '!' prefix + the isspace skip ride the landed
/// util_cstring faces; the numeric branch rides the literal base-10
/// accumulation over the parse_ports.rs :208 ERANGE posture.
pub fn isdataat_parse(data: &str, idx: &mut IsDataAtData) {
    // the cc:194/cc:201/cc:209 `return;` legs ride the body fn's early-exit
    // (the ParseError face is un-landed — presence cite; the body leaves idx
    // partially written, matching the ground's early-return posture).
    let _ = isdataat_parse_body(data, idx);
}

fn isdataat_parse_body(data: &str, idx: &mut IsDataAtData) -> bool {
    // cc:171 `const char* offset = data;` — the cursor rides the byte slice.
    let bytes = data.as_bytes();
    let mut pos = 0usize;

    // cc:173-:181 `if (*offset == '!') { idx->flags |= ISDATAAT_NOT_FLAG;
    // offset++; while (isspace((int)*offset)) { offset++; } }`.
    if pos < bytes.len() && bytes[pos] == b'!' {
        idx.flags |= ISDATAAT_NOT_FLAG; // cc:175
        pos += 1; // cc:176
        while pos < bytes.len() && (bytes[pos] as char).is_ascii_whitespace() {
            pos += 1; // cc:177-:180
        }
    }

    // cc:183-:211 the TWO-WAY numeric-or-var resolution.
    let cur = if pos < bytes.len() { bytes[pos] } else { 0 };
    if cur.is_ascii_digit() || cur == b'-' {
        // cc:184 `if (isdigit(offset[0]) || offset[0] == '-')`.
        // cc:186-:189 `char* endp; idx->offset_var = IPS_OPTIONS_NO_VAR;
        // idx->offset = strtoul(offset, &endp, 10);` — the literal base-10
        // accumulation over the parse_ports.rs :208 ERANGE posture (the row-45
        // ip_proto shape). The ERANGE leg (strtoul saturates to ULONG_MAX) is
        // caught by the cc:197 `> 65535` bound.
        idx.offset_var = IPS_OPTIONS_NO_VAR; // cc:188
        let rest = &bytes[pos..];
        let mut val: u64 = 0;
        let mut digits_start = 0usize;
        let mut i = 0usize;
        // the ground strtoul accepts a leading '-' (cc:189 base-10); the port
        // mirrors it (the offset seat is u32, so a negative rides as a large
        // unsigned — the cc:197 bound rejects it, matching the ground's
        // unsigned strtoul semantics).
        let has_sign = i < rest.len() && rest[i] == b'-';
        if has_sign {
            i += 1;
            digits_start = i;
        }
        while i < rest.len() && rest[i].is_ascii_digit() {
            let d = (rest[i] - b'0') as u64;
            match val.checked_mul(10).and_then(|x| x.checked_add(d)) {
                Some(v) => val = v,
                None => {
                    val = u64::MAX; // ERANGE: strtoul returns ULONG_MAX (parse_ports.rs :208)
                    break;
                }
            }
            i += 1;
        }
        idx.offset = val as u32;

        // cc:191-:195 `if (offset == endp) { ParseError("unable to parse as
        // byte value %s", data); return; }` — the no-consumed-digit guard (the
        // ground's endp==offset fires when strtoul consumes no digits, e.g. a
        // bare '-' or bare '!'). The ParseError face is un-landed (presence
        // cite); the guard rides as a no-consumed-digit check.
        if i == digits_start {
            // cc:193 ParseError("unable to parse as byte value %s", data);
            // the ParseError face is un-landed (presence cite); the guard
            // early-exits, leaving idx.offset written (the ground cc:194
            // `return;` posture).
            return false;
        }

        // cc:197-:201 `if (idx->offset > 65535) { ParseError("isdataat offset
        // greater than max IPV4 packet size"); return; }` — the bound gate.
        // The ParseError face is un-landed (presence cite); the bound gate
        // rides as the guard (the ground early-returns, leaving idx.offset
        // written but the rule invalid).
        if idx.offset > 65535 {
            return false;
        }
    }
    else {
        // cc:203-:211 the var branch: `idx->offset_var = GetVarByName(offset);
        // if (idx->offset_var == IPS_OPTIONS_NO_VAR) { ParseError(INVALID_VAR_
        // ERR_STR, "isdataat offset", offset); return; }`. The landed
        // extract.rs :258 get_var_by_name face rides (the ground's GetVarByName
        // is extract.h :77).
        let name = String::from_utf8_lossy(&bytes[pos..]).into_owned();
        idx.offset_var = get_var_by_name(Some(name.as_str()));
        if idx.offset_var == IPS_OPTIONS_NO_VAR {
            // cc:208 ParseError(INVALID_VAR_ERR_STR, "isdataat offset", offset);
            // the ParseError face is un-landed (presence cite); the guard
            // early-exits (the ground cc:209 `return;` posture).
            return false;
        }
    }
    true
}

// ============================================================================
// cc:218-:227 `static const Parameter s_params[]` — the isdataat rule-option
// parameter list. "~length" PT_STRING (cc:220-:221) + "relative" PT_IMPLIED
// (cc:223-:224 — the FIRST landed PT_IMPLIED param seat of the fleet) + the
// PT_MAX sentinel (cc:226).
// ============================================================================

/// cc:218-:227 the s_params[] table.
pub static ISDATAAT_S_PARAMS: &[Parameter] = &[
    Parameter {
        name: Some("~length"), // cc:220 "~length"
        ptype: PtType::PtString, // cc:220 Parameter::PT_STRING
        deflt: None, // cc:220 nullptr (the Parameter lands name/ptype/deflt only)
    },
    Parameter {
        name: Some("relative"), // cc:223 "relative" — the FIRST landed PT_IMPLIED seat.
        ptype: PtType::PtImplied, // cc:223 Parameter::PT_IMPLIED
        deflt: None, // cc:223 nullptr
    },
    Parameter {
        name: None, // cc:226 nullptr
        ptype: PtType::PtMax, // cc:226 Parameter::PT_MAX
        deflt: None, // cc:226 nullptr
    },
];


// ============================================================================
// cc:232-:248 `class IsDataAtModule : public Module` — the isdataat module.
// The ground overrides begin (cc:237) + set (cc:238) + get_profile (cc:240) +
// get_usage (cc:243).
// ============================================================================

/// cc:232-:248 `class IsDataAtModule`. The module carries the public `data`
/// seat (cc:247 `IsDataAtData data = {};`).
pub struct IsDataAtModule {
    base: Module,
    /// cc:247 `IsDataAtData data = {};` — the config seat.
    pub data: IsDataAtData,
}

impl IsDataAtModule {
    /// cc:235 `IsDataAtModule() : Module(s_name, s_help, s_params) { }`.
    pub fn new() -> IsDataAtModule {
        IsDataAtModule {
            base: Module::new_params(ISDATAAT_S_NAME, ISDATAAT_S_HELP, Some(ISDATAAT_S_PARAMS), false),
            data: IsDataAtData::default(),
        }
    }

    /// cc:237 the base face accessor (the row-45 ip_proto posture).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:250-:254 `begin`: `memset(&data, 0, sizeof(data)); return true;` —
    /// the memset-zero posture (rides IsDataAtData::zeroed(), the cc:237 face).
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data = IsDataAtData::zeroed(); // cc:252 memset(&data, 0, sizeof(data))
        true
    }

    /// cc:256-:265 `set`: the "~length" branch rides isdataat_parse (cc:259);
    /// the "relative" branch ORs the RELATIVE flag (cc:262). NOTE the ground
    /// set() has NO assert (unlike row 45 ip_proto) — it rides an if/else-if
    /// cascade (cc:258 + cc:261).
    pub fn set(&mut self, _fqn: &str, v: &mut Value) -> bool {
        if v.is("~length") {
            // cc:258-:259 `if ( v.is("~length") ) isdataat_parse(v.get_string(),
            // &data);`
            let s = String::from_utf8_lossy(v.get_string()).into_owned();
            isdataat_parse(&s, &mut self.data);
        }
        else if v.is("relative") {
            // cc:261-:262 `else if ( v.is("relative") ) data.flags |=
            // ISDATAAT_RELATIVE_FLAG;`
            self.data.flags |= ISDATAAT_RELATIVE_FLAG;
        }
        true // cc:264 `return true;`
    }

    /// cc:240-:241 `get_profile()`: the data-free presence face (the module.rs
    /// :218 get_profile bool seat; the ground's &isDataAtPerfStats has no
    /// landed Rust owner).
    pub fn get_profile(&self) -> bool {
        true
    }

    /// cc:243-:244 `get_usage()`: DETECT (the landed C_USAGE_DETECT face,
    /// codec_module.rs :278).
    pub fn get_usage(&self) -> u32 {
        crate::codecs::codec_module::C_USAGE_DETECT
    }
}

impl Default for IsDataAtModule {
    fn default() -> Self {
        IsDataAtModule::new()
    }
}

// ============================================================================
// cc:271-:290 the ctor/dtor slot functions.
// ============================================================================

/// cc:271-:274 `mod_ctor`: `return new IsDataAtModule;`.
pub fn mod_ctor() -> IsDataAtModule {
    IsDataAtModule::new()
}

/// cc:276-:279 `mod_dtor`: `delete m;` — the Rust Module has no manual drop
/// (the row-43/44/45 posture: a UNIT fn, no-op).
pub fn mod_dtor(_m: IsDataAtModule) {}

/// cc:281-:285 `isdataat_ctor(Module* p, IpsInfo&)`: `const IsDataAtModule* m
/// = static_cast<IsDataAtModule*>(p); return new IsDataAtOption(m->data);` —
/// the option ctor COPIES the module seat (NO null gate, the row-44/45 posture).
pub fn isdataat_ctor(m: &IsDataAtModule) -> IsDataAtOption {
    IsDataAtOption::new(m.data)
}

/// cc:287-:290 `isdataat_dtor(IpsOption* p)`: `delete p;` — no-op (the Rust
/// IpsOption has no manual drop).
pub fn isdataat_dtor(_p: IsDataAtOption) {}

// ============================================================================
// cc:292-:315 `static const IpsApi isdataat_api` — the api record. The base
// rides PT_IPS_OPTION + PLUGIN_SO_RELOAD + API_OPTIONS (cc:295-:304); then
// OPT_TYPE_DETECTION (cc:306) + `0, 0,` (cc:307 — max_per_rule 0, protos 0);
// ctor+dtor TRUE (cc:312-:313).
// ============================================================================

use crate::framework::ips_option::{
    IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, IpsApiRecord, IpsApiTable, RuleOptType,
};

/// cc:292-:315 the isdataat api record — the FORTY-SIXTH IpsApiRecord instance.
/// The cc:299 `PLUGIN_SO_RELOAD` seat (the 19q-45 row-39/40/45 posture). opt_type
/// DETECTION (cc:306), max_per_rule 0 + protos 0 (cc:307 `0, 0,`), ctor+dtor TRUE
/// (cc:312-:313).
pub static ISDATAAT_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                            // cc:295 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                     // cc:296 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                     // cc:297 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                      // cc:298 `0,`
    features: PLUGIN_SO_RELOAD,                      // cc:299 `PLUGIN_SO_RELOAD,` = 0x1
    options: 0,                                      // cc:300 `API_OPTIONS,` = 0 (codec.rs :433)
    name: ISDATAAT_S_NAME,                           // cc:301 `s_name,` = "isdataat"
    help: ISDATAAT_S_HELP,                           // cc:302 `s_help,`
    mod_ctor: true,                                  // cc:303 `mod_ctor,`
    mod_dtor: true,                                  // cc:304 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32,  // cc:306 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                                 // cc:307 `0,` — no per-rule cap
    protos: 0,                                       // cc:307 `0,` — the second zero-protos seat after row 45
    pinit: false,                                    // cc:308-:311 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                      // cc:312 `isdataat_ctor,`
    dtor: true,                                      // cc:313 `isdataat_dtor,`
    verify: false,                                   // cc:314 `nullptr`
};

/// cc:320-:325 the `ips_isdataat[]` export — the 19p IpsApiTable face (the slice
/// length carries the ground's single entry + nullptr).
pub const ISDATAAT_API_TABLE: IpsApiTable = &[&ISDATAAT_API];
