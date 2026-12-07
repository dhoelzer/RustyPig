// Port of snort3 ips_options/ips_byte_jump.cc — the `byte_jump`
// detection-cursor-move rule option.
//
// Original: Copyright (C) 2014-2026 Cisco and/or its affiliates.
// Copyright (C) 2002-2013 Sourcefire, Inc.
//
// Ground: src/ips_options/ips_byte_jump.cc (1158 L @ fe29cbe7403a,
// md5 6d2b9208). NO ground header. The module face is ByteJumpModule;
// the option face is ByteJumpOption over ByteJumpData.
//
// The byte-extraction substrate is the crate's detection/extract.rs
// (ByteData, set_cursor_bounds, data_extraction, GetVarValueByIndex,
// numBytesInBitmask, set_byte_order, MAX_BYTES_TO_GRAB,
// INVALID_VAR_ERR_STR) — all landed faces, borrowed verbatim.

use crate::detection::extract::{
    data_extraction, get_var_by_name, get_var_value_by_index, num_bytes_in_bitmask,
    set_byte_order, set_cursor_bounds, ByteData, ExtractCursor, ExtractPacketView,
    ENDIAN_BIG, ENDIAN_FUNC, ENDIAN_LITTLE, INVALID_VAR_ERR_STR, IPS_OPTIONS_NO_VAR,
    MAX_BYTES_TO_GRAB, NUM_IPS_OPTIONS_VARS,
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
use std::borrow::Cow;

/// cc:95 `#define s_name "byte_jump"`.
pub const S_NAME: &str = "byte_jump";

/// cc:332-:333 `#define s_help "rule option to move the detection cursor"`.
pub const S_HELP: &str = "rule option to move the detection cursor";

// ---------------------------------------------------------------------------
// cc:97-:106 struct ByteJumpData : public ByteData.
// ---------------------------------------------------------------------------

/// cc:97-:106 `struct ByteJumpData : public ByteData`. The C `bool`
/// flag seats (relative_flag, string_convert_flag) ride the landed
/// ByteData `bool` face; the three new flag seats are `bool` too
/// (the C `bool` members), and the `int8_t` var seats ride `i8`
/// (the C `int8_t`). The `uint32_t multiplier` and `int32_t
/// post_offset` ride `u32`/`i32`. The struct is `Copy`-clean (all
/// scalar) so the cc:223 `ByteJumpData extract_config = config;` copy
/// is a plain field copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ByteJumpData {
    /// ByteData base (cc:42-:51 extract.h): base, bitmask_val,
    /// bytes_to_extract, offset, endianness, relative_flag,
    /// string_convert_flag.
    pub base_data: ByteData,
    /// cc:99 `uint32_t multiplier;`
    pub multiplier: u32,
    /// cc:100 `int32_t post_offset;`
    pub post_offset: i32,
    /// cc:101 `int8_t offset_var;`
    pub offset_var: i8,
    /// cc:102 `int8_t post_offset_var;`
    pub post_offset_var: i8,
    /// cc:103 `bool align_flag;`
    pub align_flag: bool,
    /// cc:104 `bool from_beginning_flag;`
    pub from_beginning_flag: bool,
    /// cc:105 `bool from_end_flag;`
    pub from_end_flag: bool,
}

impl ByteJumpData {
    /// The ByteData base seat (the cc:196 `(ByteJumpData*)&config`
    /// upcast face — the extract substrate reads the base fields).
    pub fn base(&self) -> &ByteData {
        &self.base_data
    }

    /// The ByteData base seat (mutable).
    pub fn base_mut(&mut self) -> &mut ByteData {
        &mut self.base_data
    }
}

// ---------------------------------------------------------------------------
// cc:277-:330 the s_params[] table.
// ---------------------------------------------------------------------------

/// cc:277-:330 `static const Parameter s_params[]`. The crate Parameter
/// carries (name, ptype, deflt); the C args/expected/help columns ride
/// the twin (the registry face). The cc:329 `{ nullptr, PT_MAX, ... }`
/// sentinel rides the Rust slice length (the ips_content.rs :52-:55
/// posture).
pub static S_PARAMS: &[Parameter] = &[
    Parameter {
        name: Some("~count"),
        ptype: PtType::PtInt,
        deflt: None,
    },
    Parameter {
        name: Some("~offset"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("relative"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    Parameter {
        name: Some("from_beginning"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    Parameter {
        name: Some("from_end"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    Parameter {
        name: Some("multiplier"),
        ptype: PtType::PtInt,
        deflt: Some("1"),
    },
    Parameter {
        name: Some("align"),
        ptype: PtType::PtInt,
        deflt: Some("0"),
    },
    Parameter {
        name: Some("post_offset"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("big"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    Parameter {
        name: Some("little"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    Parameter {
        name: Some("dce"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    Parameter {
        name: Some("string"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    Parameter {
        name: Some("hex"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    Parameter {
        name: Some("oct"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    Parameter {
        name: Some("dec"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    Parameter {
        name: Some("bitmask"),
        ptype: PtType::PtInt,
        deflt: None,
    },
];

// ---------------------------------------------------------------------------
// cc:335-:355 class ByteJumpModule.
// ---------------------------------------------------------------------------

/// cc:335-:355 `class ByteJumpModule : public Module`. The C
/// `data.multiplier = 1;` ctor seat rides the Default impl below.
pub struct ByteJumpModule {
    /// the embedded Module base (name/help/params).
    base: Module,
    /// cc:352 `ByteJumpData data = {};` — the per-rule data seat.
    data: ByteJumpData,
    /// cc:353 `string var;` — the ~offset variable name seat.
    var: String,
    /// cc:354 `string post_var;` — the post_offset variable name seat.
    post_var: String,
}

impl Default for ByteJumpModule {
    /// cc:338-:339 ctor — `ByteJumpModule() : Module(s_name, s_help,
    /// s_params) { data.multiplier = 1; }`. The C `data = {}` zero-init
    /// rides Default; the `multiplier = 1` seat rides new().
    fn default() -> Self {
        ByteJumpModule {
            base: Module::new_params(S_NAME, S_HELP, Some(S_PARAMS), false),
            data: ByteJumpData::default(),
            var: String::new(),
            post_var: String::new(),
        }
    }
}

impl ByteJumpModule {
    /// cc:338-:339 ctor — `ByteJumpModule() : Module(s_name, s_help,
    /// s_params) { data.multiplier = 1; }`. The C `data = {}` zero-init
    /// rides Rust Default; the `multiplier = 1` seat rides here.
    pub fn new() -> ByteJumpModule {
        let mut m = ByteJumpModule {
            base: Module::new_params(S_NAME, S_HELP, Some(S_PARAMS), false),
            data: ByteJumpData::default(),
            var: String::new(),
            post_var: String::new(),
        };
        m.data.multiplier = 1; // cc:339
        m
    }

    /// the embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat
    /// (the ips_content.rs :703-:709 precedent).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:352 `ByteJumpData data = {};` read face — the twin builds the
    /// option seat through this accessor (the ips_content.rs :714-:716
    /// precedent). The ground `byte_jump_ctor` copies `m->data` into the
    /// option; the Rust face returns a copy of the seat.
    pub fn get_data(&self) -> ByteJumpData {
        self.data
    }

    /// cc:345-:346 `ProfileStats* get_profile() const override { return
    /// &byteJumpPerfStats; }` — the ground cc:93 `static THREAD_LOCAL
    /// ProfileStats byteJumpPerfStats;` is the no-op profiler alias when
    /// ENABLE_RULE_PROFILER is off (the row-59 posture); the seat rides
    /// the presence cite, NOT a landed profiler subsystem.
    pub fn get_profile(&self) -> Option<()> {
        None
    }

    /// cc:348-:349 `Usage get_usage() const override { return DETECT; }`
    /// — the rule-option-type seat (OPT_TYPE_DETECTION), carried on the
    /// api record below (the ground's cc:525 `OPT_TYPE_DETECTION`).
    pub fn get_usage(&self) -> u32 {
        crate::framework::ips_option::RuleOptType::OptTypeDetection as u32
    }

    /// cc:357-:364 `bool begin(const char*, int, SnortConfig*)` — the C
    /// `memset(&data, 0, sizeof(data)); var.clear(); post_var.clear();
    /// data.multiplier = 1; return true;`. The memset rides Default.
    pub fn begin(&mut self) -> bool {
        self.data = ByteJumpData::default(); // cc:359 memset
        self.var.clear(); // cc:360
        self.post_var.clear(); // cc:361
        self.data.multiplier = 1; // cc:362
        true // cc:363
    }

    /// cc:366-:419 `bool end(const char*, int, SnortConfig*)`. The C
    /// ParseError seats ride the crate messages faces (the pcre.rs :323
    /// posture); each ParseError arm returns false (the return-false leg
    /// rides; the log leg rides the LogEngine seat).
    pub fn end(&mut self, m: &mut LogEngine) -> bool {
        // cc:368-:379: the ~offset variable resolution.
        if self.var.is_empty() {
            self.data.offset_var = IPS_OPTIONS_NO_VAR; // cc:369
        } else {
            self.data.offset_var =
                get_var_by_name(Some(self.var.as_str())); // cc:372 GetVarByName
            if self.data.offset_var == IPS_OPTIONS_NO_VAR {
                // cc:376-:377 `ParseError(INVALID_VAR_ERR_STR,
                // "byte_jump", var.c_str()); return false;`
                m.parse_error(
                    INVALID_VAR_ERR_STR,
                    &[
                        Arg::S(Some(Cow::Borrowed(S_NAME))),
                        Arg::S(Some(Cow::Borrowed(self.var.as_str()))),
                    ],
                );
                return false;
            }
        }

        // cc:380-:391: the post_offset variable resolution.
        if self.post_var.is_empty() {
            self.data.post_offset_var = IPS_OPTIONS_NO_VAR; // cc:381
        } else {
            self.data.post_offset_var =
                get_var_by_name(Some(self.post_var.as_str())); // cc:384
            if self.data.post_offset_var == IPS_OPTIONS_NO_VAR {
                // cc:388-:389 `ParseError(INVALID_VAR_ERR_STR,
                // "byte_jump", post_var.c_str()); return false;`
                m.parse_error(
                    INVALID_VAR_ERR_STR,
                    &[
                        Arg::S(Some(Cow::Borrowed(S_NAME))),
                        Arg::S(Some(Cow::Borrowed(self.post_var.as_str()))),
                    ],
                );
                return false;
            }
        }

        // cc:392-:393: if (!data.endianness) data.endianness =
        // ENDIAN_BIG;
        if self.data.base_data.endianness == 0 {
            self.data.base_data.endianness = ENDIAN_BIG;
        }

        // cc:395-:399: the from_beginning+from_end gate.
        if self.data.from_beginning_flag && self.data.from_end_flag {
            // cc:397-:398 `ParseError("from_beginning and from_end
            // options together in a rule\n"); return false;`
            m.parse_error(
                "from_beginning and from_end options together in a rule\n",
                &[],
            );
            return false;
        }

        // cc:401-:407: the bitmask vs bytes_to_extract gate.
        if self.data.base_data.bitmask_val != 0
            && (num_bytes_in_bitmask(self.data.base_data.bitmask_val) as u32)
                > self.data.base_data.bytes_to_extract
        {
            // cc:404-:406 `ParseError("Number of bytes in \"bitmask\"
            // value is greater than bytes to extract."); return false;`
            m.parse_error(
                "Number of bytes in \"bitmask\" value is greater than bytes to extract.",
                &[],
            );
            return false;
        }

        // cc:409-:416: the MAX_BYTES_TO_GRAB gate.
        if self.data.base_data.bytes_to_extract > MAX_BYTES_TO_GRAB
            && !self.data.base_data.string_convert_flag
        {
            // cc:412-:415 `ParseError("byte_jump rule option cannot
            // extract more than %d bytes without valid string prefix.",
            // MAX_BYTES_TO_GRAB); return false;`
            m.parse_error(
                "byte_jump rule option cannot extract more than 4 bytes without valid string prefix.",
                &[],
            );
            return false;
        }

        true // cc:418
    }

    /// cc:421-:484 `bool set(const char*, Value& v, SnortConfig*)`. The
    /// C `v.get_string()` seat rides the crate Value::get_string (a byte
    /// slice); the `v.strtol(n)` seat rides the crate Value::strtol.
    pub fn set(&mut self, v: &mut Value) -> bool {
        if v.is("~count") {
            // cc:423-:424: data.bytes_to_extract = v.get_uint8();
            self.data.base_data.bytes_to_extract = v.get_uint8() as u32;
        } else if v.is("~offset") {
            // cc:426-:433: strtol -> offset, else var = get_string();
            let (ok, n) = v.strtol();
            if ok {
                self.data.base_data.offset = n as i32; // cc:430
            } else {
                self.var = String::from_utf8_lossy(v.get_string()).into_owned(); // cc:432
            }
        } else if v.is("relative") {
            // cc:434-:435: data.relative_flag = 1;
            self.data.base_data.relative_flag = true;
        } else if v.is("from_beginning") {
            // cc:437-:438: data.from_beginning_flag = 1;
            self.data.from_beginning_flag = true;
        } else if v.is("align") {
            // cc:440-:441: data.align_flag = 1;
            self.data.align_flag = true;
        } else if v.is("multiplier") {
            // cc:443-:444: data.multiplier = v.get_uint16();
            self.data.multiplier = v.get_uint16() as u32;
        } else if v.is("post_offset") {
            // cc:446-:453: strtol -> post_offset, else post_var =
            // get_string();
            let (ok, n) = v.strtol();
            if ok {
                self.data.post_offset = n as i32; // cc:450
            } else {
                self.post_var = String::from_utf8_lossy(v.get_string()).into_owned(); // cc:452
            }
        } else if v.is("big") {
            // cc:454-:455: set_byte_order(data.endianness, ENDIAN_BIG,
            // "byte_jump");
            set_byte_order(&mut self.data.base_data.endianness, ENDIAN_BIG, S_NAME);
        } else if v.is("little") {
            // cc:457-:458: set_byte_order(data.endianness, ENDIAN_LITTLE,
            // "byte_jump");
            set_byte_order(&mut self.data.base_data.endianness, ENDIAN_LITTLE, S_NAME);
        } else if v.is("dce") {
            // cc:460-:461: set_byte_order(data.endianness, ENDIAN_FUNC,
            // "byte_jump");
            set_byte_order(&mut self.data.base_data.endianness, ENDIAN_FUNC, S_NAME);
        } else if v.is("string") {
            // cc:463-:467: string_convert_flag = 1; base = 10;
            self.data.base_data.string_convert_flag = true;
            self.data.base_data.base = 10;
        } else if v.is("dec") {
            // cc:468-:469: data.base = 10;
            self.data.base_data.base = 10;
        } else if v.is("hex") {
            // cc:471-:472: data.base = 16;
            self.data.base_data.base = 16;
        } else if v.is("oct") {
            // cc:474-:475: data.base = 8;
            self.data.base_data.base = 8;
        } else if v.is("from_end") {
            // cc:477-:478: data.from_end_flag = 1;
            self.data.from_end_flag = true;
        } else if v.is("bitmask") {
            // cc:480-:481: data.bitmask_val = v.get_uint32();
            self.data.base_data.bitmask_val = v.get_uint32();
        }

        true // cc:483
    }
}

// ---------------------------------------------------------------------------
// cc:108-:271 class ByteJumpOption.
// ---------------------------------------------------------------------------

/// cc:108-:126 `class ByteJumpOption : public IpsOption`. The C
/// `ByteJumpData config` seat rides the owned ByteJumpData.
pub struct ByteJumpOption {
    /// The base IpsOption face (name + type).
    base: IpsOption,
    /// cc:125 `ByteJumpData config;` — the per-instance data seat.
    config: ByteJumpData,
}

impl ByteJumpOption {
    /// cc:111 ctor — `ByteJumpOption(const ByteJumpData& c) :
    /// IpsOption(s_name), config(c) { }`. The ground IpsOption ctor is
    /// the one-arg form (`IpsOption(const char* s)` defaults the type to
    /// RULE_OPTION_TYPE_OTHER); the crate's IpsOption::new is two-arg, so
    /// the port rides OptionType::Other (the ground's default type seat).
    pub fn new(config: ByteJumpData) -> ByteJumpOption {
        ByteJumpOption {
            base: IpsOption::new(S_NAME, OptionType::Other),
            config,
        }
    }

    /// cc:132-:160 `uint32_t hash() const`. The C `a += (relative_flag <<
    /// 24 | string_convert_flag << 16 | from_beginning_flag << 8 |
    /// align_flag)` bit-pack rides the explicit shifts; the `b += offset_var
    /// << 8 | post_offset_var` pack rides the same. The C int8_t var seats
    /// cast to uint32_t ride the `as u32` casts.
    pub fn hash(&self) -> u32 {
        let mut a = self.config.base_data.bytes_to_extract; // cc:134
        let mut b = self.config.base_data.offset as u32; // cc:135
        let mut c = self.config.base_data.base; // cc:136

        mix(&mut a, &mut b, &mut c); // cc:138

        // cc:140-:143: a += (relative_flag << 24 | string_convert_flag << 16
        // | from_beginning_flag << 8 | align_flag);
        a = a.wrapping_add(
            ((self.config.base_data.relative_flag as u32) << 24)
                | ((self.config.base_data.string_convert_flag as u32) << 16)
                | ((self.config.from_beginning_flag as u32) << 8)
                | (self.config.align_flag as u32),
        );
        b = b.wrapping_add(self.config.base_data.endianness as u32); // cc:144
        c = c.wrapping_add(self.config.multiplier); // cc:145

        mix(&mut a, &mut b, &mut c); // cc:147

        a = a.wrapping_add(self.config.post_offset as u32); // cc:149
        // cc:150-:152: b += from_end_flag << 16 | (uint32_t)offset_var << 8
        // | post_offset_var;
        b = b.wrapping_add(
            ((self.config.from_end_flag as u32) << 16)
                | ((self.config.offset_var as u32) << 8)
                | (self.config.post_offset_var as u32),
        );
        c = c.wrapping_add(self.config.base_data.bitmask_val); // cc:153

        mix(&mut a, &mut b, &mut c); // cc:155
        a = a.wrapping_add(self.base.hash()); // cc:156 IpsOption::hash()

        finalize(&mut a, &mut b, &mut c); // cc:158

        c // cc:159 (the C returns c)
    }

    /// cc:162-:190 `bool operator==(const IpsOption& ips) const`. The base
    /// name gate + the fourteen-field equality. The landed two-arg face
    /// (the ips_content.rs :958 posture; IpsOption has NO downcast_ref).
    pub fn option_eq(&self, other: &IpsOption, other_config: &ByteJumpData) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:164-:165
        }
        // cc:171-:184: the fourteen-field equality.
        self.config.base_data.bytes_to_extract == other_config.base_data.bytes_to_extract
            && self.config.base_data.offset == other_config.base_data.offset
            && self.config.offset_var == other_config.offset_var
            && self.config.base_data.relative_flag == other_config.base_data.relative_flag
            && self.config.base_data.string_convert_flag
                == other_config.base_data.string_convert_flag
            && self.config.from_beginning_flag == other_config.from_beginning_flag
            && self.config.align_flag == other_config.align_flag
            && self.config.base_data.endianness == other_config.base_data.endianness
            && self.config.base_data.base == other_config.base_data.base
            && self.config.multiplier == other_config.multiplier
            && self.config.post_offset == other_config.post_offset
            && self.config.base_data.bitmask_val == other_config.base_data.bitmask_val
            && self.config.from_end_flag == other_config.from_end_flag
            && self.config.post_offset_var == other_config.post_offset_var
    }

    /// cc:116-:117 `CursorActionType get_cursor_type() const override
    /// { return CAT_ADJUST; }`
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatAdjust
    }

    /// cc:119-:120 `bool is_relative() override { return
    /// (config.relative_flag == 1); }`
    pub fn is_relative(&self) -> bool {
        self.config.base_data.relative_flag
    }

    /// cc:192-:271 `EvalStatus eval(Cursor& c, Packet* p)`. The C
    /// `RuleProfile profile(byteJumpPerfStats)` seat is NOT landed (the
    /// row-59 no-op-profiler cite). The C Packet* seat rides the landed
    /// ExtractPacketView seam (the crate's packet-view face). The owned
    /// seat is borrowed immutably (eval is the detection-time read face;
    /// the config is read-only here).
    ///
    /// The C pointer triple (start_ptr, base_ptr, end_ptr) rides the
    /// crate's signed offset-window ExtractBounds (the extract.rs :229-:236
    /// posture); the cc:263 `(base_ptr - start_ptr)` seat rides the offset
    /// difference. The C `c.set_pos(pos)` returns bool; the crate Cursor
    /// set_pos returns () (the row-59 deviation), so the bounds check
    /// rides the explicit `pos > c.size()` arm below.
    pub fn eval(
        &self,
        c: &mut Cursor,
        p: Option<&ExtractPacketView>,
        ec: &ExtractCursor,
    ) -> EvalStatus {
        // cc:202-:211: GetVarValueByIndex(&extract_offset, offset_var),
        // else offset = bjd->offset. The C `offset = 0` init rides the
        // if-expression (the clippy needless_late_init posture).
        let offset: i32 = if self.config.offset_var >= 0
            && (self.config.offset_var as u8) < NUM_IPS_OPTIONS_VARS
        {
            let mut extract_offset: u32 = 0;
            get_var_value_by_index(Some(&mut extract_offset), self.config.offset_var as u8);
            extract_offset as i32 // cc:206
        } else {
            self.config.base_data.offset // cc:210
        };

        // cc:212-:222: the post_offset_var arm.
        let post_offset: i32 = if self.config.post_offset_var >= 0
            && (self.config.post_offset_var as u8) < NUM_IPS_OPTIONS_VARS
        {
            let mut extract_post_offset: u32 = 0;
            get_var_value_by_index(
                Some(&mut extract_post_offset),
                self.config.post_offset_var as u8,
            );
            extract_post_offset as i32 // cc:217
        } else {
            self.config.post_offset // cc:221
        };

        // cc:223-:224: ByteJumpData extract_config = config;
        // extract_config.offset = offset;
        let mut extract_config = self.config;
        extract_config.base_data.offset = offset;

        // cc:225-:226: set_cursor_bounds(extract_config, c, start_ptr,
        // base_ptr, end_ptr). The crate face takes the ExtractCursor.
        let bounds = set_cursor_bounds(extract_config.base(), ec);

        // cc:228-:229: uint32_t jump = 0; int32_t payload_bytes_grabbed
        // = 0;
        let mut jump: u32 = 0;
        let mut payload_bytes_grabbed: i32 = 0;

        // cc:231-:252: the bytes_to_extract extraction arm.
        if self.config.base_data.bytes_to_extract != 0 {
            // cc:233-:234: data_extraction(extract_config, p, jump,
            // start_ptr, base_ptr, end_ptr).
            payload_bytes_grabbed = data_extraction(
                extract_config.base(),
                p,
                ec,
                &mut jump,
                bounds,
            );

            // cc:236-:239: if (NO_MATCH == payload_bytes_grabbed) return
            // NO_MATCH;
            if payload_bytes_grabbed == EvalStatus::NoMatch as i32 {
                return EvalStatus::NoMatch;
            }

            // cc:241-:242: if (bjd->multiplier) jump *= bjd->multiplier;
            if self.config.multiplier != 0 {
                jump = jump.wrapping_mul(self.config.multiplier);
            }

            // cc:245-:251: align on 32-bit boundaries (round up).
            // The aligned jump rides the cc:265 `pos += jump +
            // post_offset` seat below (a live store in C; the Rust
            // borrow checker sees it as dead only because the pos seat
            // now reads it — keep both in sync).
            if self.config.align_flag && !jump.is_multiple_of(4) {
                jump = jump.wrapping_add(4 - (jump % 4));
            }
        }

        // cc:254-:263: the pos computation.
        let pos: usize = if self.config.from_beginning_flag {
            0 // cc:257
        } else if self.config.from_end_flag {
            c.size() // cc:260
        } else {
            // cc:263: pos = (base_ptr - start_ptr) + payload_bytes_grabbed;
            // The crate window: base_ptr == bounds.ptr, start_ptr ==
            // bounds.start; the difference is the offset seat.
            (bounds.ptr - bounds.start) as usize + payload_bytes_grabbed as usize
        };

        // cc:265: pos += jump + post_offset;
        // The C adds a possibly-negative post_offset (int32_t) and the
        // extracted jump to the unsigned pos. Rust signed arithmetic:
        // a negative post_offset moves the cursor backward; a negative
        // result is out of bounds (the C wraps, but a wrapped pos below
        // the buffer start can never satisfy set_pos's bounds check).
        let signed_pos = (pos as i64)
            .wrapping_add(jump as i64)
            .wrapping_add(post_offset as i64);
        if signed_pos < 0 {
            // A backward jump below the buffer start is out of bounds.
            return EvalStatus::NoMatch;
        }
        let pos = signed_pos as u64;

        // cc:267-:268: if (!c.set_pos(pos)) return NO_MATCH;
        // The crate Cursor::set_pos returns () (row-59 deviation), so the
        // bounds check rides here: set_pos fails when pos > buf_size.
        if pos > c.size() as u64 {
            return EvalStatus::NoMatch;
        }
        c.set_pos(pos as usize);

        EvalStatus::Match // cc:270
    }

    /// cc:125 read face (the twin pins the config seat).
    pub fn get_data(&self) -> &ByteJumpData {
        &self.config
    }

    /// cc:125 mutable seat (the twin drives the signed post_offset face for
    /// the cc:265 negative-pos leg; the get_data precedent, mutable).
    pub fn get_data_mut(&mut self) -> &mut ByteJumpData {
        &mut self.config
    }

    /// cc:108-:111 base read face — the C `ByteJumpOption : public
    /// IpsOption` inherits the base name/type seat; the Rust face exposes
    /// the base struct so the twin can pin the name face (the
    /// ips_content.rs :707-:709 base() precedent, over the Module seat).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }
}

// ---------------------------------------------------------------------------
// cc:490-:544 the module/option ctors + the byte_jump_api record + export.
// ---------------------------------------------------------------------------

/// cc:490-:493 `static Module* mod_ctor() { return new ByteJumpModule; }`
pub fn mod_ctor() -> ByteJumpModule {
    ByteJumpModule::new()
}

/// cc:495-:498 `static void mod_dtor(Module* m) { delete m; }` — rides
/// Drop.
pub fn mod_dtor(_m: ByteJumpModule) {}

/// cc:500-:504 `static IpsOption* byte_jump_ctor(Module* p, IpsInfo&)` —
/// the C takes the module's data seat and wraps it in a ByteJumpOption.
/// The C IGNORES the IpsInfo& (unnamed); the Rust face carries the seat.
pub fn byte_jump_ctor(p: &ByteJumpModule, _info: &IpsInfo) -> ByteJumpOption {
    ByteJumpOption::new(p.data)
}

/// cc:506-:509 `static void byte_jump_dtor(IpsOption* p) { delete p; }` —
/// rides Drop.
pub fn byte_jump_dtor(_p: ByteJumpOption) {}

/// cc:511-:534 `static const IpsApi byte_jump_api`. The crate
/// IpsApiRecord face: PT_IPS_OPTION, IPSAPI_SIZEOF_IPS_API,
/// IPSAPI_VERSION, version=0, features=PLUGIN_SO_RELOAD=0x1 (cc:518 —
/// NOTE: byte_jump uses PLUGIN_SO_RELOAD, like pcre; content uses
/// PLUGIN_DEFAULT=0x0), options=API_OPTIONS=0, name, help,
/// mod_ctor/mod_dtor presence bools, opt_type=OPT_TYPE_DETECTION,
/// max_per_rule=0, protos=0, then the pinit/pterm/tinit/tterm presence
/// false + ctor/dtor presence true + verify=false.
pub fn byte_jump_api() -> IpsApiRecord {
    IpsApiRecord {
        ptype: crate::framework::ips_option::PT_IPS_OPTION,
        size: crate::framework::ips_option::IPSAPI_SIZEOF_IPS_API,
        api_version: crate::framework::ips_option::IPSAPI_VERSION,
        version: 0,
        features: 1, // cc:518 PLUGIN_SO_RELOAD = 0x1
        options: 0,  // cc:519 API_OPTIONS = 0
        name: S_NAME,
        help: S_HELP,
        mod_ctor: true, // cc:522 `mod_ctor,`
        mod_dtor: true, // cc:523 `mod_dtor`
        opt_type: crate::framework::ips_option::RuleOptType::OptTypeDetection as u32, // cc:525 OPT_TYPE_DETECTION = 1
        max_per_rule: 0, // cc:526 `0,`
        protos: 0,       // cc:526 `0,`
        pinit: false,    // cc:527 `nullptr,`
        pterm: false,    // cc:528 `nullptr,`
        tinit: false,    // cc:529 `nullptr,`
        tterm: false,    // cc:530 `nullptr,`
        ctor: true,      // cc:531 `byte_jump_ctor,`
        dtor: true,      // cc:532 `byte_jump_dtor,`
        verify: false,   // cc:533 `nullptr`
    }
}

/// cc:536-:544 the BUILDING_SO export table — rides the IpsApiTable face
/// (the ips_content.rs :1085 posture). The C `extern "C" const BaseApi*
/// snort_plugins[] = { &byte_jump_api.base, nullptr };` folds to the
/// static slice (the trailing nullptr rides the slice length).
pub static BYTE_JUMP_API: IpsApiRecord = IpsApiRecord {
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

pub static BYTE_JUMP_API_TABLE: IpsApiTable = &[&BYTE_JUMP_API];

// keep the unused-import guard off the extract constants that ride only
// as presence cites (the twin pins them).
#[allow(unused_imports)]
use crate::detection::extract::{ENDIAN_LITTLE as _ENDIAN_LITTLE_SEAT};