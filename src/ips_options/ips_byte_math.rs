// Port of snort3 ips_options/ips_byte_math.cc — the `byte_math` rule
// option that performs mathematical operations on an extracted value
// and a specified value or existing variable.
//
// Original: Copyright (C) 2015-2026 Cisco and/or its affiliates.
//
// Ground: src/ips_options/ips_byte_math.cc (1621 L @ fe29cbe7403a,
// md5 51c97a63bc5530defea8b297d6a331c0). NO ground header. The module
// face is ByteMathModule (the ground class name); the option face is
// ByteMathOption over ByteMathData.
//
// The byte-extraction substrate is the crate's detection/extract.rs
// (ByteData, extract_data, GetVarValueByIndex, SetVarValueByIndex,
// numBytesInBitmask, set_byte_order, IPS_OPTIONS_NO_VAR,
// NUM_IPS_OPTIONS_VARS, MAX_BYTES_TO_GRAB) — all landed faces,
// borrowed verbatim (the row-60/61/62 posture).
//
// The ground module tail cc:551-:1621 is the CATCH unit-test block
// (#ifdef UNIT_TEST); the Rust twin replaces it (the row-59/60/61/62
// posture).

use crate::detection::extract::{
    add_var_name_to_list, extract_data, get_var_by_name,
    get_var_value_by_index, num_bytes_in_bitmask, set_byte_order, set_var_value_by_index,
    ByteData, ExtractCursor, ExtractPacketView, ENDIAN_BIG, ENDIAN_FUNC, ENDIAN_LITTLE,
    IPS_OPTIONS_NO_VAR, MAX_BYTES_TO_GRAB, NUM_IPS_OPTIONS_VARS,
};
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    CursorActionType, EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, OptionType,
};
use crate::framework::module::Module;
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix};
use crate::log::messages::LogEngine;
use crate::utils::cfmt::Arg;

/// cc:46 `#define s_name "byte_math"`.
pub const S_NAME: &str = "byte_math";

/// cc:48-:50 `#define s_help "rule option to perform mathematical
/// operations on extracted value and a specified value or existing
/// variable"`.
pub const S_HELP: &str = "rule option to perform mathematical operations on extracted value and a specified value or existing variable";

// ---------------------------------------------------------------------------
// cc:52-:60 enum BM_Oper.
// ---------------------------------------------------------------------------

/// cc:52-:60 `enum BM_Oper // must match the exact order in Parameter
/// table - i.e "+|-|*|/|<<|>>" { BM_PLUS, BM_MINUS, BM_MULTIPLY,
/// BM_DIVIDE, BM_LEFT_SHIFT, BM_RIGHT_SHIFT }`. The seat rides a raw
/// u32 newtype (the row-62 posture): the C casts `(BM_Oper)
/// v.get_uint8()` in set() (cc:356) with NO range gate, so the raw
/// seat carries whatever the enum table resolves to; the named
/// constants ride the six landed arms and the cc:212-:259 calc switch
/// has NO default arm (an unknown oper falls through to `return MATCH`
//  with the value untouched — the C posture).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct BmOper(pub u32);

/// cc:54 `BM_PLUS = 0,`
pub const BM_PLUS: BmOper = BmOper(0);
/// cc:55 `BM_MINUS,`
pub const BM_MINUS: BmOper = BmOper(1);
/// cc:56 `BM_MULTIPLY,`
pub const BM_MULTIPLY: BmOper = BmOper(2);
/// cc:57 `BM_DIVIDE,`
pub const BM_DIVIDE: BmOper = BmOper(3);
/// cc:58 `BM_LEFT_SHIFT,`
pub const BM_LEFT_SHIFT: BmOper = BmOper(4);
/// cc:59 `BM_RIGHT_SHIFT`
pub const BM_RIGHT_SHIFT: BmOper = BmOper(5);

// ---------------------------------------------------------------------------
// cc:64-:72 struct ByteMathData : public ByteData.
// ---------------------------------------------------------------------------

/// cc:64-:72 `struct ByteMathData : public ByteData { uint32_t
/// rvalue; BM_Oper oper; int8_t offset_var; int8_t result_var;
/// int8_t rvalue_var; char* result_name; };`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ByteMathData {
    /// ByteData base (extract.h :42-:52): base, bitmask_val,
    /// bytes_to_extract, offset, endianness, relative_flag,
    /// string_convert_flag.
    pub base_data: ByteData,
    /// cc:66 `uint32_t rvalue;`
    pub rvalue: u32,
    /// cc:67 `BM_Oper oper;`
    pub oper: BmOper,
    /// cc:68 `int8_t offset_var;`
    pub offset_var: i8,
    /// cc:69 `int8_t result_var;`
    pub result_var: i8,
    /// cc:70 `int8_t rvalue_var;`
    pub rvalue_var: i8,
    /// cc:71 `char* result_name;` — the owned name seat (the C raw
    /// pointer has no Rust analogue; the String copy rides the cite,
    /// the row-61 name precedent). NOTE: the C seat is a RAW pointer
    /// that starts NULL (the cc:343 memset) — the Rust `String::new()`
    /// empty seat rides the "result variable missing" gate via
    /// is_empty() (the row-61 posture).
    pub result_name: String,
}

impl ByteMathData {
    /// the ByteData base read face (the row-60/61/62 `base()`
    /// precedent) — the extract_data substrate takes the `&ByteData`
    /// seat.
    pub fn base(&self) -> &ByteData {
        &self.base_data
    }

    /// the ByteData base mutable face — the set_byte_order legs and
    /// the parse_base/parse_endian seats write through it.
    pub fn base_mut(&mut self) -> &mut ByteData {
        &mut self.base_data
    }
}

// ---------------------------------------------------------------------------
// cc:267-:279 parse_base / parse_endian.
// ---------------------------------------------------------------------------

/// cc:267-:272 `static void parse_base(uint8_t value, ByteMathData&
/// idx) { assert(value <= 2); static const uint32_t base[] = { 16,
/// 10, 8 }; idx.base = base[value]; }`. The C assert rides the
/// debug_assert (the row-60/61/62 posture); the C indexes base[]
/// unchecked past 2 (UB), so the Rust face clamps the read at the
/// table length (the legal-input behavior is byte-identical).
pub fn parse_base(value: u8, idx: &mut ByteMathData) {
    debug_assert!(value <= 2, "cc:269 assert(value <= 2)"); // cc:269
    static BASE: [u32; 3] = [16, 10, 8]; // cc:270
    idx.base_data.base = BASE[value as usize % BASE.len()]; // cc:271
}

/// cc:274-:279 `static void parse_endian(uint8_t value, ByteMathData&
/// idx) { assert(value <= 1); static const uint8_t endian[] = {
/// ENDIAN_BIG, ENDIAN_LITTLE }; set_byte_order(idx.endianness,
/// endian[value], "byte_math"); }`.
pub fn parse_endian(value: u8, idx: &mut ByteMathData) {
    debug_assert!(value <= 1, "cc:276 assert(value <= 1)"); // cc:276
    static ENDIAN: [u8; 2] = [ENDIAN_BIG, ENDIAN_LITTLE]; // cc:277
    set_byte_order(
        &mut idx.base_data.endianness,
        ENDIAN[value as usize % ENDIAN.len()],
        S_NAME,
    ); // cc:278
}

// ---------------------------------------------------------------------------
// cc:74-:98 class ByteMathOption : public IpsOption.
// ---------------------------------------------------------------------------

/// cc:74-:98 `class ByteMathOption : public IpsOption`. The C dtor
/// (cc:81-:82 `~ByteMathOption() { snort_free(config.result_name); }`)
/// rides Rust Drop — the owned String seat frees with the instance.
pub struct ByteMathOption {
    /// The base IpsOption face (name + type).
    base: IpsOption,
    /// cc:96 `const ByteMathData config;` — the per-instance data
    /// seat.
    config: ByteMathData,
}

impl ByteMathOption {
    /// cc:77-:79 ctor — `ByteMathOption(const ByteMathData& c) :
    /// IpsOption(s_name), config(c) { }`. The ground IpsOption ctor is
    /// the one-arg form; the crate's IpsOption::new is two-arg, so the
    /// port rides OptionType::Other (the row-60/61/62 precedent).
    pub fn new(config: ByteMathData) -> ByteMathOption {
        ByteMathOption {
            base: IpsOption::new(S_NAME, OptionType::Other),
            config,
        }
    }

    /// cc:100-:127 `uint32_t hash() const`. The C `mix(a,b,c)` /
    /// `finalize(a,b,c)` seats ride the landed hash faces; the C
    /// `(uint32_t)config.rvalue_var << 24 | ...` bit-pack rides the
    /// explicit shifts (NOTE: rvalue_var is int8_t — the C cast is a
    /// sign-extend then truncate, which the i8-as-u32 cast reproduces
    /// only for the low 8 bits; the C `(uint32_t)(int8_t)x << 24`
    /// keeps the sign-extended high bits, so the port rides the
    /// sign-extend cast the C makes). The C returns c.
    pub fn hash(&self) -> u32 {
        let mut a = self.config.base_data.bytes_to_extract; // cc:102
        let mut b = self.config.rvalue; // cc:103
        let mut c = self.config.oper.0; // cc:104

        mix(&mut a, &mut b, &mut c); // cc:106

        a = a.wrapping_add(self.config.base_data.offset as u32); // cc:108
        // cc:109-:112: b += ((uint32_t)config.rvalue_var << 24 |
        // (uint32_t)config.offset_var << 16 | (uint32_t)config.result_var << 8 |
        // config.endianness);
        let rv = self.config.rvalue_var as u32;
        let ov = self.config.offset_var as u32;
        let sv = self.config.result_var as u32;
        b = b.wrapping_add(rv << 24 | ov << 16 | sv << 8 | self.config.base_data.endianness as u32);

        c = c.wrapping_add(self.config.base_data.base); // cc:113

        mix(&mut a, &mut b, &mut c); // cc:115

        a = a.wrapping_add(self.config.base_data.bitmask_val); // cc:117
        b = b.wrapping_add(if self.config.base_data.relative_flag { 1 } else { 0 }); // cc:118
        c = c.wrapping_add(if self.config.base_data.string_convert_flag { 1 } else { 0 }); // cc:119

        mix(&mut a, &mut b, &mut c); // cc:121

        a = a.wrapping_add(self.base.hash()); // cc:123 IpsOption::hash()

        finalize(&mut a, &mut b, &mut c); // cc:125

        c // cc:126 (the C returns c)
    }

    /// cc:129-:155 `bool operator==(const IpsOption& ips) const`. The
    /// base name gate + the twelve-field equality (NOTE: the ground
    /// operator== does NOT compare result_name — the row-62 twelve-field
    /// posture minus cmp_value plus the three var seats). The landed
    /// two-arg face (the row-60/61/62 posture; IpsOption has NO
    /// downcast_ref).
    pub fn option_eq(&self, other: &IpsOption, other_config: &ByteMathData) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:131-:132
        }
        // cc:138-:149: the twelve-field equality.
        self.config.base_data.bytes_to_extract == other_config.base_data.bytes_to_extract
            && self.config.rvalue == other_config.rvalue
            && self.config.oper == other_config.oper
            && self.config.base_data.offset == other_config.base_data.offset
            && self.config.base_data.relative_flag == other_config.base_data.relative_flag
            && self.config.base_data.string_convert_flag == other_config.base_data.string_convert_flag
            && self.config.base_data.endianness == other_config.base_data.endianness
            && self.config.base_data.base == other_config.base_data.base
            && self.config.base_data.bitmask_val == other_config.base_data.bitmask_val
            && self.config.rvalue_var == other_config.rvalue_var
            && self.config.offset_var == other_config.offset_var
            && self.config.result_var == other_config.result_var
    }

    /// cc:87-:88 `bool is_relative() override { return
    /// config.relative_flag; }`.
    pub fn is_relative(&self) -> bool {
        self.config.base_data.relative_flag
    }

    /// cc:161-:206 `IpsOption::EvalStatus eval(Cursor& c, Packet* p)`.
    /// The ground reads the rvalue/offset variable seats through
    /// GetVarValueByIndex (the crate get_var_value_by_index face),
    /// builds the local extract_config copy with the resolved offset,
    /// rides extract_data, then calc, then SetVarValueByIndex(value,
    /// config.result_var). NOTE: the ground eval does NOT move the
    /// cursor (CAT_READ).
    pub fn eval(
        &self,
        _c: &mut Cursor,
        p: Option<&ExtractPacketView>,
        ec: &ExtractCursor,
    ) -> EvalStatus {
        // cc:166-:174: rvalue seat — variable or literal. The C gate
        // is `config.rvalue_var >= 0 and config.rvalue_var <
        // NUM_IPS_OPTIONS_VARS`; the DIVIDE-by-zero guard rides the
        // var arm (cc:170-:171).
        let rvalue: u32 = if self.config.rvalue_var >= 0
            && (self.config.rvalue_var as u32) < NUM_IPS_OPTIONS_VARS as u32
        {
            let mut val: u32 = 0;
            get_var_value_by_index(Some(&mut val), self.config.rvalue_var as u8);
            if val == 0 && self.config.oper == BM_DIVIDE {
                // cc:170-:171: if (rvalue == 0 and oper == BM_DIVIDE)
                // return NO_MATCH;
                return EvalStatus::NoMatch;
            }
            val
        } else {
            self.config.rvalue // cc:174
        };

        // cc:176-:189: offset seat — variable or literal. The C reads
        // the var seat as uint32_t then casts to int32_t (the
        // comment at cc:179-:183 documents the sign-cast posture).
        let offset: i32 = if self.config.offset_var >= 0
            && (self.config.offset_var as u32) < NUM_IPS_OPTIONS_VARS as u32
        {
            let mut extract_offset: u32 = 0;
            get_var_value_by_index(Some(&mut extract_offset), self.config.offset_var as u8);
            extract_offset as i32 // cc:186 (the C int32_t cast)
        } else {
            self.config.base_data.offset // cc:189
        };

        // cc:191-:192: ByteMathData extract_config = config;
        // extract_config.offset = offset;
        let mut extract_config = self.config.base_data;
        extract_config.offset = offset;

        // cc:194-:195: uint32_t value = 0; int bytes_read =
        // extract_data(extract_config, c, p, value);
        let mut value: u32 = 0;
        let bytes_read = extract_data(&extract_config, ec, p, &mut value);

        // cc:197-:198: if (bytes_read == NO_MATCH) return NO_MATCH;
        if bytes_read == EvalStatus::NoMatch as i32 {
            return EvalStatus::NoMatch;
        }

        // cc:200-:201: if (calc(value, rvalue) == NO_MATCH) return
        // NO_MATCH;
        if calc(&self.config.oper, &mut value, rvalue) == EvalStatus::NoMatch as i32 {
            return EvalStatus::NoMatch;
        }

        // cc:203: SetVarValueByIndex(value, config.result_var);
        set_var_value_by_index(value, self.config.result_var as u8);

        EvalStatus::Match // cc:205
    }

    /// cc:92-:93 `CursorActionType get_cursor_type() const override {
    /// return CAT_READ; }`.
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatRead
    }

    /// cc:87 base read face — the C `ByteMathOption : public IpsOption`
    /// inherits the base name/type seat; the Rust face exposes the base
    /// struct so the twin can pin the name face (the row-60/61/62
    /// precedent).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }
}

// ---------------------------------------------------------------------------
// cc:208-:261 ByteMathOption::calc.
// ---------------------------------------------------------------------------

/// cc:208-:261 `int ByteMathOption::calc(uint32_t& value, const
/// uint32_t rvalue)`. The C switch has NO default arm: an unknown
/// oper falls through the switch and returns MATCH with the value
/// untouched (the row-62 raw-switch posture). The C `assert(rvalue !=
/// 0)` (cc:246) rides the debug_assert; the `if (!rvalue) return
/// NO_MATCH;` guard (cc:247-:248) rides the literal seat. The C
/// wrap-around guards (`value + rvalue < value`, `value < rvalue`,
/// the multiply round-trip) ride the wrapping_add/wrapping_mul faces
/// with the C comparison order preserved.
pub fn calc(oper: &BmOper, value: &mut u32, rvalue: u32) -> i32 {
    // cc:212-:259: switch (config.oper)
    match oper.0 {
        0 => {
            // cc:214-:223 BM_PLUS: if (value + rvalue < value) return
            // NO_MATCH; else value += rvalue;
            if value.wrapping_add(rvalue) < *value {
                EvalStatus::NoMatch as i32 // cc:217
            } else {
                *value = value.wrapping_add(rvalue); // cc:221
                EvalStatus::Match as i32
            }
        }
        1 => {
            // cc:224-:233 BM_MINUS: if (value < rvalue) return
            // NO_MATCH; else value -= rvalue;
            if *value < rvalue {
                EvalStatus::NoMatch as i32 // cc:227
            } else {
                *value = value.wrapping_sub(rvalue); // cc:231
                EvalStatus::Match as i32
            }
        }
        2 => {
            // cc:234-:244 BM_MULTIPLY: if (value != 0 and rvalue != 0
            // and (((value * rvalue) / rvalue) != value)) return
            // NO_MATCH; else value *= rvalue;
            if *value != 0
                && rvalue != 0
                && ((*value).wrapping_mul(rvalue) / rvalue != *value)
            {
                EvalStatus::NoMatch as i32 // cc:238
            } else {
                *value = value.wrapping_mul(rvalue); // cc:242
                EvalStatus::Match as i32
            }
        }
        3 => {
            // cc:245-:250 BM_DIVIDE: assert(rvalue != 0); if (!rvalue)
            // return NO_MATCH; value /= rvalue;
            debug_assert!(rvalue != 0, "cc:246 assert(rvalue != 0)");
            match value.checked_div(rvalue) {
                // cc:247-:248: if (!rvalue) return NO_MATCH;
                None => EvalStatus::NoMatch as i32,
                Some(q) => {
                    *value = q; // cc:249 value /= rvalue;
                    EvalStatus::Match as i32
                }
            }
        }
        4 => {
            // cc:252-:254 BM_LEFT_SHIFT: value <<= rvalue;
            *value = value.wrapping_shl(rvalue);
            EvalStatus::Match as i32
        }
        5 => {
            // cc:256-:258 BM_RIGHT_SHIFT: value >>= rvalue;
            *value = value.wrapping_shr(rvalue);
            EvalStatus::Match as i32
        }
        // The C switch has NO default arm: an unknown oper falls
        // through to `return MATCH` with the value untouched (the C
        // posture; the raw-u32 seat carries the out-of-range value).
        _ => EvalStatus::Match as i32,
    }
}

// ---------------------------------------------------------------------------
// cc:285-:318 s_params[] table.
// ---------------------------------------------------------------------------

/// cc:285-:318 `static const Parameter s_params[]`. The PT_MAX
/// sentinel rides the Rust slice length (the row-60/61/62 posture).
/// The `bytes`/`bitmask` seats ride PtInt; `oper`/`endian`/`string`
/// ride PtEnum; `offset`/`rvalue`/`result` ride PtString; `relative`/
/// `dce` ride PtImplied. The C range strings ("1:10", "+|-|*|/|<<|>>",
/// "big|little", "hex|dec|oct", "0x1:0xFFFFFFFF") have no landed
/// Parameter range face, so they ride the presence cite (the
/// row-60/61/62 posture).
pub static S_PARAMS: &[Parameter] = &[
    Parameter {
        name: Some("bytes"), // cc:287 PT_INT "1:10"
        ptype: PtType::PtInt,
        deflt: None,
    },
    Parameter {
        name: Some("offset"), // cc:290 PT_STRING
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("oper"), // cc:293 PT_ENUM "+|-|*|/|<<|>>"
        ptype: PtType::PtEnum,
        deflt: None,
    },
    Parameter {
        name: Some("rvalue"), // cc:296 PT_STRING
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("result"), // cc:299 PT_STRING
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("relative"), // cc:302 PT_IMPLIED
        ptype: PtType::PtImplied,
        deflt: None,
    },
    Parameter {
        name: Some("endian"), // cc:305 PT_ENUM "big|little"
        ptype: PtType::PtEnum,
        deflt: None,
    },
    Parameter {
        name: Some("dce"), // cc:308 PT_IMPLIED
        ptype: PtType::PtImplied,
        deflt: None,
    },
    Parameter {
        name: Some("string"), // cc:311 PT_ENUM "hex|dec|oct"
        ptype: PtType::PtEnum,
        deflt: None,
    },
    Parameter {
        name: Some("bitmask"), // cc:314 PT_INT "0x1:0xFFFFFFFF"
        ptype: PtType::PtInt,
        deflt: None,
    },
];

// ---------------------------------------------------------------------------
// cc:320-:339 class ByteMathModule : public Module.
// ---------------------------------------------------------------------------

/// cc:320-:339 `class ByteMathModule : public Module`. The embedded
/// Module seat (name/help/params) + the cc:336 `ByteMathData data{};`
/// seat + the cc:337-:338 rvalue_var/off_var variable-name seats. The
/// Module face does NOT implement Default (the row-60 law), so the
/// Default impl is hand-written (the row-61/62 precedent).
pub struct ByteMathModule {
    /// the embedded Module base (name/help/params).
    base: Module,
    /// cc:336 `ByteMathData data{};` — the per-rule data seat.
    data: ByteMathData,
    /// cc:337 `string rvalue_var;` — the rvalue variable-name seat.
    rvalue_var: String,
    /// cc:338 `string off_var;` — the offset variable-name seat.
    off_var: String,
}

impl Default for ByteMathModule {
    /// cc:323 ctor — `ByteMathModule() : Module(s_name, s_help,
    /// s_params) { }`. The C `data = {}` zero-init rides Default.
    fn default() -> Self {
        ByteMathModule {
            base: Module::new_params(S_NAME, S_HELP, Some(S_PARAMS), false),
            data: ByteMathData::default(),
            rvalue_var: String::new(),
            off_var: String::new(),
        }
    }
}

impl ByteMathModule {
    /// cc:323 ctor — `ByteMathModule() : Module(s_name, s_help,
    /// s_params) { }`.
    pub fn new() -> ByteMathModule {
        ByteMathModule {
            base: Module::new_params(S_NAME, S_HELP, Some(S_PARAMS), false),
            data: ByteMathData::default(),
            rvalue_var: String::new(),
            off_var: String::new(),
        }
    }

    /// the embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this
    /// seat (the row-60/61/62 precedent).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:336 `ByteMathData data{};` read face — the twin builds the
    /// option seat through this accessor (the row-60/61/62 precedent).
    /// The ground `byte_math_ctor` copies `m->data` into the option;
    /// the Rust face returns a copy of the seat.
    pub fn get_data(&self) -> ByteMathData {
        self.data.clone()
    }

    /// cc:337 `string rvalue_var;` read face — the twin pins the
    /// variable-name seats (the row-60/61/62 precedent).
    pub fn get_rvalue_var(&self) -> &str {
        &self.rvalue_var
    }

    /// cc:338 `string off_var;` read face.
    pub fn get_off_var(&self) -> &str {
        &self.off_var
    }

    /// cc:341-:347 `bool begin(const char*, int, SnortConfig*)` — the
    /// C `memset(&data, 0, sizeof(data)); rvalue_var.clear();
    /// off_var.clear(); return true;`. The memset rides Default.
    pub fn begin(&mut self) -> bool {
        self.data = ByteMathData::default(); // cc:343 memset
        self.rvalue_var.clear(); // cc:344
        self.off_var.clear(); // cc:345
        true // cc:346
    }

    /// cc:350-:399 `bool set(const char*, Value& v, SnortConfig*)`.
    /// The ten-arm dispatch. The C `v.strtoul(n)` / `v.strtol(n)`
    /// seats ride the crate Value strtoul/strtol faces (value.rs
    /// :323-:334). The C `data.oper = (BM_Oper)v.get_uint8();` (cc:356)
    /// rides the raw-u32 seat cast. The C `data.result_name =
    /// snort_strdup(v.get_string());` (cc:396) rides the owned String
    /// seat (the row-61 name precedent).
    pub fn set(&mut self, v: &mut Value, _m: &mut LogEngine) -> bool {
        if v.is("bytes") {
            self.data.base_data.bytes_to_extract = v.get_uint8() as u32; // cc:353
        } else if v.is("oper") {
            self.data.oper = BmOper(v.get_uint8() as u32); // cc:356 (BM_Oper) cast
        } else if v.is("rvalue") {
            // cc:358-:369: unsigned long n; if (v.strtoul(n)) { if (n
            // == 0) return false; data.rvalue = n; } else rvalue_var
            // = v.get_string();
            let (ok, n) = v.strtoul();
            if ok {
                if n == 0 {
                    return false; // cc:364
                }
                self.data.rvalue = n as u32; // cc:365
            } else {
                self.rvalue_var = String::from_utf8_lossy(v.get_string()).into_owned(); // cc:368
            }
        } else if v.is("offset") {
            // cc:370-:377: long n; if (v.strtol(n)) data.offset = n;
            // else off_var = v.get_string();
            let (ok, n) = v.strtol();
            if ok {
                self.data.base_data.offset = n as i32; // cc:374
            } else {
                self.off_var = String::from_utf8_lossy(v.get_string()).into_owned(); // cc:376
            }
        } else if v.is("relative") {
            self.data.base_data.relative_flag = true; // cc:379
        } else if v.is("dce") {
            // cc:382: set_byte_order(data.endianness, ENDIAN_FUNC,
            // "byte_math");
            set_byte_order(&mut self.data.base_data.endianness, ENDIAN_FUNC, S_NAME);
        } else if v.is("string") {
            // cc:384-:388: data.string_convert_flag = true;
            // parse_base(v.get_uint8(), data);
            self.data.base_data.string_convert_flag = true;
            parse_base(v.get_uint8(), &mut self.data);
        } else if v.is("endian") {
            parse_endian(v.get_uint8(), &mut self.data); // cc:390
        } else if v.is("bitmask") {
            self.data.base_data.bitmask_val = v.get_uint32(); // cc:393
        } else if v.is("result") {
            // cc:396: data.result_name = snort_strdup(v.get_string());
            self.data.result_name = String::from_utf8_lossy(v.get_string()).into_owned();
        }

        true // cc:398 return true
    }

    /// cc:449-:481 `bool end(const char*, int, SnortConfig*)`. The C
    /// resolves rvalue_var/off_var through GetVarByName on the
    /// IPS_OPTIONS_NO_VAR leg; then the endianness default + the
    /// ByteMathVerify gates ride the landed faces.
    pub fn end(&mut self, m: &mut LogEngine) -> bool {
        // cc:451-:462: rvalue_var resolution.
        if self.rvalue_var.is_empty() {
            self.data.rvalue_var = IPS_OPTIONS_NO_VAR; // cc:452
        } else {
            self.data.rvalue_var = get_var_by_name(Some(&self.rvalue_var)); // cc:455 GetVarByName

            if self.data.rvalue_var == IPS_OPTIONS_NO_VAR {
                // cc:459: ParseError(INVALID_VAR_ERR_STR, "byte_math",
                // rvalue_var.c_str()); return false;
                m.parse_error(
                    "%s uses an undefined rule option variable (%s)",
                    &[
                        Arg::S(Some("byte_math".into())),
                        Arg::S(Some(self.rvalue_var.as_str().into())),
                    ],
                );
                return false;
            }
        }

        // cc:464-:475: off_var resolution.
        if self.off_var.is_empty() {
            self.data.offset_var = IPS_OPTIONS_NO_VAR; // cc:465
        } else {
            self.data.offset_var = get_var_by_name(Some(&self.off_var)); // cc:468

            if self.data.offset_var == IPS_OPTIONS_NO_VAR {
                // cc:472: ParseError(INVALID_VAR_ERR_STR, "byte_math",
                // off_var.c_str()); return false;
                m.parse_error(
                    "%s uses an undefined rule option variable (%s)",
                    &[
                        Arg::S(Some("byte_math".into())),
                        Arg::S(Some(self.off_var.as_str().into())),
                    ],
                );
                return false;
            }
        }

        // cc:477-:478: if (!data.endianness) data.endianness =
        // ENDIAN_BIG;
        if self.data.base_data.endianness == 0 {
            self.data.base_data.endianness = ENDIAN_BIG;
        }

        // cc:480: return ByteMathVerify(&data);
        byte_math_verify(&mut self.data, m)
    }

    /// cc:329-:330 `ProfileStats* get_profile() const override {
    /// return &byteMathPerfStats; }` — the ground `static THREAD_LOCAL
    /// ProfileStats byteMathPerfStats;` (cc:62) is the no-op profiler
    /// alias when ENABLE_RULE_PROFILER is off (the row-59/60/61/62
    /// posture); the seat rides the presence cite, NOT a landed
    /// profiler subsystem.
    pub fn get_profile(&self) -> Option<()> {
        None
    }

    /// cc:332-:333 `Usage get_usage() const override { return DETECT;
    /// }` — the rule-option-type seat (OPT_TYPE_DETECTION), carried on
    /// the api record below (the ground cc:530 `OPT_TYPE_DETECTION`).
    pub fn get_usage(&self) -> u32 {
        crate::framework::ips_option::RuleOptType::OptTypeDetection as u32
    }
}

// ---------------------------------------------------------------------------
// cc:402-:447 ByteMathVerify.
// ---------------------------------------------------------------------------

/// cc:402-:447 `static bool ByteMathVerify(ByteMathData* data)`. The
/// five gates: (1) the missing result name, (2) the digit-leading
/// result name, (3) the shift-rvalue > 32 gate, (4) the
/// shift-bytes_to_extract > 4 gate, (5) the bytes_to_extract >
/// MAX_BYTES_TO_GRAB without string prefix gate, and (6) the
/// numBytesInBitmask gate. The C ParseError legs ride the LogEngine
/// seat (the row-60/61/62 posture).
pub fn byte_math_verify(data: &mut ByteMathData, m: &mut LogEngine) -> bool {
    // cc:404-:408: if (!data->result_name) { ParseError("result
    // variable missing"); return false; }
    if data.result_name.is_empty() {
        m.parse_error("result variable missing", &[]);
        return false;
    }

    // cc:410-:415: if (isdigit(data->result_name[0])) { ParseError(...
    // "Variable names must start with a letter."); return false; }
    if data.result_name.as_bytes()[0].is_ascii_digit() {
        m.parse_error(
            "byte_math rule option has a name which starts with a digit. Variable names must start with a letter.",
            &[],
        );
        return false;
    }

    // cc:417-:423: if (((oper == BM_LEFT_SHIFT) or (oper ==
    // BM_RIGHT_SHIFT)) and (data->rvalue > 32)) { ParseError("Number of
    // bits in rvalue input [%u] should be less than 32 bits for
    // operator", data->rvalue); return false; }
    if (data.oper == BM_LEFT_SHIFT || data.oper == BM_RIGHT_SHIFT) && data.rvalue > 32 {
        m.parse_error(
            "Number of bits in rvalue input [{}] should be less than 32 bits for operator",
            &[Arg::U(data.rvalue as u64)],
        );
        return false;
    }

    // cc:425-:431: if (((oper == BM_LEFT_SHIFT) or (oper ==
    // BM_RIGHT_SHIFT)) and (data->bytes_to_extract > 4)) {
    // ParseError("for operators << and >> valid bytes_to_extract input
    // range is 1 to 4 bytes"); return false; }
    if (data.oper == BM_LEFT_SHIFT || data.oper == BM_RIGHT_SHIFT)
        && data.base_data.bytes_to_extract > 4
    {
        m.parse_error(
            "for operators << and  >> valid bytes_to_extract input range is 1 to 4 bytes",
            &[],
        );
        return false;
    }

    // cc:433-:438: if (data->bytes_to_extract > MAX_BYTES_TO_GRAB and
    // !data->string_convert_flag) { ParseError("byte_math rule option
    // cannot extract more than %d bytes without valid string prefix.",
    // MAX_BYTES_TO_GRAB); return false; }
    if data.base_data.bytes_to_extract > MAX_BYTES_TO_GRAB
        && !data.base_data.string_convert_flag
    {
        m.parse_error(
            "byte_math rule option cannot extract more than {} bytes without valid string prefix.",
            &[Arg::U(MAX_BYTES_TO_GRAB as u64)],
        );
        return false;
    }

    // cc:440-:444: if (numBytesInBitmask(data->bitmask_val) >
    // data->bytes_to_extract) { ParseError("Number of bytes in
    // \"bitmask\" value is greater than bytes to extract."); return
    // false; }
    if (num_bytes_in_bitmask(data.base_data.bitmask_val) as u32)
        > data.base_data.bytes_to_extract
    {
        m.parse_error(
            "Number of bytes in \"bitmask\" value is greater than bytes to extract.",
            &[],
        );
        return false;
    }

    true // cc:446
}

// ---------------------------------------------------------------------------
// cc:487-:549 the module/option ctors + the byte_math_api record + export.
// ---------------------------------------------------------------------------

/// cc:487-:490 `static Module* mod_ctor() { return new ByteMathModule;
/// }`
pub fn mod_ctor() -> ByteMathModule {
    ByteMathModule::new()
}

/// cc:492-:495 `static void mod_dtor(Module* m) { delete m; }` — rides
/// Drop.
pub fn mod_dtor(_m: ByteMathModule) {}

/// cc:497-:509 `static IpsOption* byte_math_ctor(Module* p, IpsInfo&)`
/// — the C registers the variable name through AddVarNameToList
/// (data.result_name); on IPS_OPTIONS_NO_VAR it ParseErrors "Rule has
/// more than %d variables." and returns nullptr. The C IGNORES the
/// IpsInfo& (unnamed); the Rust face carries the seat. The ctor
/// returns the registered option seat (the Rust nullptr leg rides the
/// Option; the row-61 posture).
pub fn byte_math_ctor(p: &ByteMathModule, _info: &IpsInfo, m: &mut LogEngine) -> Option<ByteMathOption> {
    // cc:502: data.result_var = AddVarNameToList(data.result_name);
    let mut data = p.get_data();
    data.result_var = add_var_name_to_list(&data.result_name);

    // cc:503-:507: if (data.result_var == IPS_OPTIONS_NO_VAR) {
    // ParseError("Rule has more than %d variables.",
    // NUM_IPS_OPTIONS_VARS); return nullptr; }
    if data.result_var == IPS_OPTIONS_NO_VAR {
        m.parse_error(
            "Rule has more than {} variables.",
            &[Arg::U(NUM_IPS_OPTIONS_VARS as u64)],
        );
        return None;
    }

    // cc:508: return new ByteMathOption(m->data);
    Some(ByteMathOption::new(data))
}

/// cc:511-:514 `static void byte_math_dtor(IpsOption* p) { delete p;
/// }` — rides Drop.
pub fn byte_math_dtor(_p: ByteMathOption) {}

/// cc:516-:539 `static const IpsApi byte_math_api`. The crate
/// IpsApiRecord face: PT_IPS_OPTION, IPSAPI_SIZEOF_IPS_API,
/// IPSAPI_VERSION, version=0, features=PLUGIN_SO_RELOAD=0x1 (cc:523),
/// options=API_OPTIONS=0 (cc:524), name, help, mod_ctor/mod_dtor
/// presence bools, opt_type=OPT_TYPE_DETECTION (cc:530), max_per_rule=0,
/// protos=0 (cc:531), then the pinit/pterm/tinit/tterm presence false +
/// ctor/dtor presence true + verify=false.
pub fn byte_math_api() -> IpsApiRecord {
    IpsApiRecord {
        ptype: crate::framework::ips_option::PT_IPS_OPTION,
        size: crate::framework::ips_option::IPSAPI_SIZEOF_IPS_API,
        api_version: crate::framework::ips_option::IPSAPI_VERSION,
        version: 0,
        features: 1, // cc:523 PLUGIN_SO_RELOAD = 0x1
        options: 0,  // cc:524 API_OPTIONS = 0
        name: S_NAME,
        help: S_HELP,
        mod_ctor: true, // cc:527 `mod_ctor,`
        mod_dtor: true, // cc:528 `mod_dtor`
        opt_type: crate::framework::ips_option::RuleOptType::OptTypeDetection as u32, // cc:530 OPT_TYPE_DETECTION = 1
        max_per_rule: 0, // cc:531 `0,`
        protos: 0,       // cc:531 `0,`
        pinit: false,    // cc:532 `nullptr,`
        pterm: false,    // cc:533 `nullptr,`
        tinit: false,    // cc:534 `nullptr,`
        tterm: false,    // cc:535 `nullptr,`
        ctor: true,      // cc:536 `byte_math_ctor,`
        dtor: true,      // cc:537 `byte_math_dtor,`
        verify: false,   // cc:538 `nullptr`
    }
}

/// cc:541-:549 the BUILDING_SO export table — rides the IpsApiTable
/// face (the row-60/61/62 posture). The C `extern "C" const BaseApi*
/// snort_plugins[] = { &byte_math_api.base, nullptr };` folds to the
/// static slice (the trailing nullptr rides the slice length).
pub static BYTE_MATH_API: IpsApiRecord = IpsApiRecord {
    ptype: crate::framework::ips_option::PT_IPS_OPTION,
    size: crate::framework::ips_option::IPSAPI_SIZEOF_IPS_API,
    api_version: crate::framework::ips_option::IPSAPI_VERSION,
    version: 0,
    features: 1,
    options: 0,
    name: S_NAME,
    help: S_HELP,
    mod_ctor: true,
    mod_dtor: true,
    opt_type: crate::framework::ips_option::RuleOptType::OptTypeDetection as u32,
    max_per_rule: 0,
    protos: 0,
    pinit: false,
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,
    dtor: true,
    verify: false,
};

pub static BYTE_MATH_API_TABLE: IpsApiTable = &[&BYTE_MATH_API];
