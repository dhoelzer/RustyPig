// Port of snort3 ips_options/ips_byte_test.cc — the `byte_test` rule
// option that converts data to an integer and compares it against a
// value or variable (with opcode).
//
// Original: Copyright (C) 2014-2026 Cisco and/or its affiliates.
// Copyright (C) 2002-2013 Sourcefire, Inc.
//
// Ground: src/ips_options/ips_byte_test.cc (1200 L @ fe29cbe7403a,
// md5 3c771f86). NO ground header. The module face is ByteTestModule
// (the ground class name); the option face is ByteTestOption over
// ByteTestData.
//
// The byte-extraction substrate is the crate's detection/extract.rs
// (ByteData, extract_data, GetVarValueByIndex, numBytesInBitmask,
// set_byte_order, IPS_OPTIONS_NO_VAR, NUM_IPS_OPTIONS_VARS) — all
// landed faces, borrowed verbatim.
//
// The ground module tail cc:611-:1200 is the CATCH unit-test block
// (#ifdef UNIT_TEST); the Rust twin replaces it (the row-59/60/61
// posture).

use crate::detection::extract::{
    extract_data, get_var_by_name, get_var_value_by_index, num_bytes_in_bitmask,
    set_byte_order, ByteData, ExtractCursor, ExtractPacketView, ENDIAN_BIG, ENDIAN_FUNC,
    ENDIAN_LITTLE, IPS_OPTIONS_NO_VAR, NUM_IPS_OPTIONS_VARS,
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

/// cc:117 `#define s_name "byte_test"`.
pub const S_NAME: &str = "byte_test";

/// cc:424-:425 `#define s_help "rule option to convert data to integer
/// and compare"`.
pub const S_HELP: &str = "rule option to convert data to integer and compare";

// ---------------------------------------------------------------------------
// cc:119-:128 enum ByteTestOper.
// ---------------------------------------------------------------------------

/// cc:119-:128 `enum ByteTestOper { CHECK_EQ, CHECK_LT, CHECK_GT,
/// CHECK_LTE, CHECK_GTE, CHECK_AND, CHECK_XOR };`. The seat rides a raw
/// u32 (the ground unit tests cc:666-:672 construct out-of-range
/// `ByteTestOper(7)` deliberately, so the closed-enum seat cannot carry
/// them): the named constants below ride the seven landed arms, and the
/// out-of-range posture rides `raw_check` (the C switch has no default
/// arm, so an unknown opcode leaves success=false before the not_flag
/// flip).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct ByteTestOper(pub u32);

/// cc:121 `CHECK_EQ,`
pub const CHECK_EQ: ByteTestOper = ByteTestOper(0);
/// cc:122 `CHECK_LT,`
pub const CHECK_LT: ByteTestOper = ByteTestOper(1);
/// cc:123 `CHECK_GT,`
pub const CHECK_GT: ByteTestOper = ByteTestOper(2);
/// cc:124 `CHECK_LTE,`
pub const CHECK_LTE: ByteTestOper = ByteTestOper(3);
/// cc:125 `CHECK_GTE,`
pub const CHECK_GTE: ByteTestOper = ByteTestOper(4);
/// cc:126 `CHECK_AND,`
pub const CHECK_AND: ByteTestOper = ByteTestOper(5);
/// cc:127 `CHECK_XOR`
pub const CHECK_XOR: ByteTestOper = ByteTestOper(6);

// ---------------------------------------------------------------------------
// cc:130-:137 struct ByteTestData : public ByteData.
// ---------------------------------------------------------------------------

/// cc:130-:137 `struct ByteTestData : public ByteData { uint32_t
/// cmp_value; ByteTestOper opcode; bool not_flag; int8_t cmp_value_var;
/// int8_t offset_var; };`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ByteTestData {
    /// ByteData base (extract.h :42-:52): base, bitmask_val,
    /// bytes_to_extract, offset, endianness, relative_flag,
    /// string_convert_flag.
    pub base_data: ByteData,
    /// cc:132 `uint32_t cmp_value;`
    pub cmp_value: u32,
    /// cc:133 `ByteTestOper opcode;`
    pub opcode: ByteTestOper,
    /// cc:134 `bool not_flag;`
    pub not_flag: bool,
    /// cc:135 `int8_t cmp_value_var;`
    pub cmp_value_var: i8,
    /// cc:136 `int8_t offset_var;`
    pub offset_var: i8,
}

impl ByteTestData {
    /// the ByteData base read face (the row-60/61 `base()` precedent) —
    /// the extract_data substrate takes the `&ByteData` seat.
    pub fn base(&self) -> &ByteData {
        &self.base_data
    }

    /// the ByteData base mutable face — the set_byte_order legs and the
    /// cc:497-:546 string/base seats write through it.
    pub fn base_mut(&mut self) -> &mut ByteData {
        &mut self.base_data
    }
}

// ---------------------------------------------------------------------------
// cc:143-:185 byte_test_check.
// ---------------------------------------------------------------------------

/// cc:143-:185 `static inline bool byte_test_check(ByteTestOper op,
/// uint32_t val, uint32_t cmp, bool not_flag)`. The seven-opcode switch;
/// the not_flag flip rides the tail. The C switch has NO default arm, so
/// an out-of-range opcode leaves success=false (the ground unit test
/// cc:662-:672 pins this posture).
pub fn byte_test_check(op: ByteTestOper, val: u32, cmp: u32, not_flag: bool) -> bool {
    // cc:146: bool success = false;
    let mut success = false;

    // cc:148-:177: the seven-arm switch. The C switch has NO default
    // arm, so an out-of-range opcode (the ground unit tests cc:666-:672
    // pin ByteTestOper(7)) leaves success=false before the not_flag
    // flip.
    match op.0 {
        0 => success = val == cmp, // cc:150-:151 CHECK_EQ
        1 => success = val < cmp,  // cc:154-:155 CHECK_LT
        2 => success = val > cmp,  // cc:158-:159 CHECK_GT
        3 => success = val <= cmp, // cc:162-:163 CHECK_LTE
        4 => success = val >= cmp, // cc:166-:167 CHECK_GTE
        5 => success = (val & cmp) > 0, // cc:170-:171 CHECK_AND
        6 => success = (val ^ cmp) > 0, // cc:174-:175 CHECK_XOR
        _ => {} // the C falls through with success=false
    }

    if not_flag {
        // cc:179-:182: if (not_flag) success = !success;
        success = !success;
    }

    success // cc:184
}

// ---------------------------------------------------------------------------
// cc:187-:205 class ByteTestOption : public IpsOption.
// ---------------------------------------------------------------------------

/// cc:187-:205 `class ByteTestOption : public IpsOption`. The ground has
/// no dtor override (the config is scalar-only), so the Rust seat drops
/// cleanly.
pub struct ByteTestOption {
    /// The base IpsOption face (name + type).
    base: IpsOption,
    /// cc:204 `ByteTestData config;` — the per-instance data seat.
    config: ByteTestData,
}

impl ByteTestOption {
    /// cc:190 ctor — `ByteTestOption(const ByteTestData& c) :
    /// IpsOption(s_name), config(c) { }`. The ground IpsOption ctor is
    /// the one-arg form (`IpsOption(const char* s)` defaults the type to
    /// RULE_OPTION_TYPE_OTHER); the crate's IpsOption::new is two-arg, so
    /// the port rides OptionType::Other (the row-60/61 precedent).
    pub fn new(config: ByteTestData) -> ByteTestOption {
        ByteTestOption {
            base: IpsOption::new(S_NAME, OptionType::Other),
            config,
        }
    }

    /// cc:211-:239 `uint32_t hash() const`. The C `b += config.not_flag ?
    /// (1 << 24) : 0;` etc. bit-pack rides the explicit shifts; the C
    /// `a += IpsOption::hash()` seat rides the base hash face; the C
    /// returns c.
    pub fn hash(&self) -> u32 {
        let mut a = self.config.base_data.bytes_to_extract; // cc:213
        let mut b = self.config.cmp_value; // cc:214
        let mut c = self.config.opcode.0; // cc:215

        mix(&mut a, &mut b, &mut c); // cc:217

        a = a.wrapping_add(self.config.base_data.offset as u32); // cc:219
        b = b.wrapping_add(if self.config.not_flag { 1 << 24 } else { 0 }); // cc:220
        b = b.wrapping_add(if self.config.base_data.relative_flag { 1 << 16 } else { 0 }); // cc:221
        b = b.wrapping_add(if self.config.base_data.string_convert_flag { 1 << 8 } else { 0 }); // cc:222
        b = b.wrapping_add(self.config.base_data.endianness as u32); // cc:223
        c = c.wrapping_add(self.config.base_data.base); // cc:224

        mix(&mut a, &mut b, &mut c); // cc:226

        a = a.wrapping_add(self.config.cmp_value_var as u32); // cc:228
        b = b.wrapping_add(self.config.offset_var as u32); // cc:229
        c = c.wrapping_add(self.config.base_data.bitmask_val); // cc:230

        mix(&mut a, &mut b, &mut c); // cc:232
        a = a.wrapping_add(self.base.hash()); // cc:233 IpsOption::hash()

        mix(&mut a, &mut b, &mut c); // cc:235

        finalize(&mut a, &mut b, &mut c); // cc:236

        c // cc:238 (the C returns c)
    }

    /// cc:241-:267 `bool operator==(const IpsOption& ips) const`. The base
    /// name gate + the twelve-field equality. The landed two-arg face (the
    /// row-60/61 posture; IpsOption has NO downcast_ref).
    pub fn option_eq(&self, other: &IpsOption, other_config: &ByteTestData) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:243-:244
        }
        // cc:250-:261: the twelve-field equality.
        self.config.base_data.bytes_to_extract == other_config.base_data.bytes_to_extract
            && self.config.cmp_value == other_config.cmp_value
            && self.config.opcode == other_config.opcode
            && self.config.base_data.offset == other_config.base_data.offset
            && self.config.not_flag == other_config.not_flag
            && self.config.base_data.relative_flag == other_config.base_data.relative_flag
            && self.config.base_data.string_convert_flag == other_config.base_data.string_convert_flag
            && self.config.base_data.endianness == other_config.base_data.endianness
            && self.config.base_data.base == other_config.base_data.base
            && self.config.cmp_value_var == other_config.cmp_value_var
            && self.config.offset_var == other_config.offset_var
            && self.config.base_data.bitmask_val == other_config.base_data.bitmask_val
    }

    /// cc:195-:196 `bool is_relative() override { return
    /// config.relative_flag; }`.
    pub fn is_relative(&self) -> bool {
        self.config.base_data.relative_flag
    }

    /// cc:269-:310 `EvalStatus eval(Cursor& c, Packet* p)`. The ground
    /// reads the cmp/offset variable seats through GetVarValueByIndex
    /// (the crate get_var_value_by_index face), builds the local
    /// extract_config copy with the resolved offset, rides extract_data,
    /// then byte_test_check. NOTE: the ground eval does NOT move the
    /// cursor (CAT_READ).
    pub fn eval(
        &self,
        _c: &mut Cursor,
        p: Option<&ExtractPacketView>,
        ec: &ExtractCursor,
    ) -> EvalStatus {
        // cc:273: const ByteTestData* btd = (ByteTestData*)&config;
        let btd = &self.config;

        // cc:274-:284: cmp_value seat — variable or literal. The ground
        // gate is `btd->cmp_value_var >= 0 and btd->cmp_value_var <
        // NUM_IPS_OPTIONS_VARS`; the ground unit tests cc:866-:870 pin
        // the var-index posture (var 3 with an empty value table reads
        // 0 -> NO_MATCH).
        let cmp_value: u32 = if btd.cmp_value_var >= 0
            && (btd.cmp_value_var as u32) < NUM_IPS_OPTIONS_VARS as u32
        {
            let mut val: u32 = 0;
            get_var_value_by_index(Some(&mut val), btd.cmp_value_var as u8);
            val // cc:281
        } else {
            btd.cmp_value // cc:284
        };

        // cc:286-:295: offset seat — variable or literal. NOTE: the C
        // `offset = 0;` init (cc:286) rides the else arm (cc:295) as the
        // literal seat; the var arm casts the read to int32_t.
        let offset: i32 = if btd.offset_var >= 0
            && (btd.offset_var as u32) < NUM_IPS_OPTIONS_VARS as u32
        {
            let mut val: u32 = 0;
            get_var_value_by_index(Some(&mut val), btd.offset_var as u8);
            val as i32 // cc:292 (the C int32_t cast)
        } else {
            btd.base_data.offset // cc:295
        };

        // cc:297-:298: ByteTestData extract_config = *btd;
        // extract_config.offset = offset;
        let mut extract_config = btd.base_data;
        extract_config.offset = offset;

        // cc:300-:301: uint32_t value = 0; int32_t
        // payload_bytes_grabbed = extract_data(extract_config, c, p, value);
        let mut value: u32 = 0;
        let payload_bytes_grabbed = extract_data(&extract_config, ec, p, &mut value);

        // cc:303-:304: if (payload_bytes_grabbed == NO_MATCH) return
        // NO_MATCH;
        if payload_bytes_grabbed == EvalStatus::NoMatch as i32 {
            return EvalStatus::NoMatch;
        }

        // cc:306-:307: if (byte_test_check(btd->opcode, value, cmp_value,
        // btd->not_flag)) return MATCH;
        if byte_test_check(btd.opcode, value, cmp_value, btd.not_flag) {
            return EvalStatus::Match;
        }

        EvalStatus::NoMatch // cc:309
    }

    /// cc:200-:201 `CursorActionType get_cursor_type() const override {
    /// return CAT_READ; }`.
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatRead
    }

    /// cc:87 base read face — the C `ByteTestOption : public IpsOption`
    /// inherits the base name/type seat; the Rust face exposes the base
    /// struct so the twin can pin the name face (the row-60/61 precedent).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }
}

// ---------------------------------------------------------------------------
// cc:316-:374 parse_operator.
// ---------------------------------------------------------------------------

/// cc:316-:374 `static void parse_operator(const char* oper,
/// ByteTestData& idx)`. The C walks the operator string: `!` sets
/// not_flag; the `<`/`=`/`>`/`&`/`^` arms set the opcode; a lone `!`
/// with nothing after it leaves CHECK_EQ; a trailing character or an
/// unknown head rides ParseError("byte_test unknown operator (%s)").
/// The Rust face rides the LogEngine seat for the ParseError legs (the
/// row-60/61 posture).
pub fn parse_operator(oper: &str, idx: &mut ByteTestData, m: &mut LogEngine) {
    // The ground walks a const char* with cptr++/cptr--; the Rust seat
    // rides a signed offset over the same bytes, with the C semantics:
    // reading past the NUL terminators is UB, so the port clamps reads
    // at the terminator (the C reads past NUL only for malformed input;
    // the clamp keeps the legal-input behavior byte-identical).
    let bytes = oper.as_bytes();
    let mut pos: isize = 0;

    // cc:320-:324: if (*cptr == '!') { idx.not_flag = true; cptr++; }
    if pos < bytes.len() as isize && bytes[pos as usize] == b'!' {
        idx.not_flag = true;
        pos += 1;
    }

    // cc:326-:329: if (idx.not_flag and strlen(cptr) == 0) idx.opcode =
    // CHECK_EQ;
    if idx.not_flag && pos >= bytes.len() as isize {
        idx.opcode = CHECK_EQ; // cc:328
    } else {
        // cc:333-:368: the opcode switch over *cptr.
        let head = if pos < bytes.len() as isize {
            bytes[pos as usize]
        } else {
            0 // the C reads the NUL terminator here
        };
        match head {
            b'<' => {
                idx.opcode = CHECK_LT; // cc:336
                pos += 1; // cc:337
                if pos < bytes.len() as isize && bytes[pos as usize] == b'=' {
                    idx.opcode = CHECK_LTE; // cc:339
                } else {
                    pos -= 1; // cc:341
                }
            }
            b'=' => {
                idx.opcode = CHECK_EQ; // cc:345
            }
            b'>' => {
                idx.opcode = CHECK_GT; // cc:349
                pos += 1; // cc:350
                if pos < bytes.len() as isize && bytes[pos as usize] == b'=' {
                    idx.opcode = CHECK_GTE; // cc:352
                } else {
                    pos -= 1; // cc:354
                }
            }
            b'&' => {
                idx.opcode = CHECK_AND; // cc:358
            }
            b'^' => {
                idx.opcode = CHECK_XOR; // cc:362
            }
            _ => {
                // cc:365-:367: default: ParseError("byte_test unknown
                // operator (%s)", oper); return;
                m.parse_error(
                    "byte_test unknown operator ({})",
                    &[Arg::S(Some(oper.into()))],
                );
                return;
            }
        }

        pos += 1; // cc:370
        if pos < bytes.len() as isize {
            // cc:371-:372: if (strlen(cptr)) ParseError("byte_test unknown
            // operator (%s)", oper);
            m.parse_error(
                "byte_test unknown operator ({})",
                &[Arg::S(Some(oper.into()))],
            );
        }
    }
}

// ---------------------------------------------------------------------------
// cc:380-:422 s_params[] table.
// ---------------------------------------------------------------------------

/// cc:380-:422 `static const Parameter s_params[]`. The PT_MAX sentinel
/// rides the Rust slice length (the row-60/61 posture). The `~count`/
/// `bitmask` seats ride PtInt; `~operator`/`~compare`/`~offset` ride
/// PtString; the flag seats ride PtImplied. The C range strings ("1:10",
/// "0x1:0xFFFFFFFF") have no landed Parameter range face, so they ride
/// the presence cite (the row-60/61 posture).
pub static S_PARAMS: &[Parameter] = &[
    Parameter {
        name: Some("~count"),
        ptype: PtType::PtInt,
        deflt: None,
    },
    Parameter {
        name: Some("~operator"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("~compare"),
        ptype: PtType::PtString,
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
// cc:427-:446 class ByteTestModule : public Module.
// ---------------------------------------------------------------------------

/// cc:427-:446 `class ByteTestModule : public Module`. The embedded Module
/// seat (name/help/params) + the cc:443 `ByteTestData data = {};` seat +
/// the cc:444-:445 cmp_var/off_var variable-name seats. The Module face
/// does NOT implement Default (the row-60 law), so the Default impl is
/// hand-written (the row-61 precedent).
pub struct ByteTestModule {
    /// the embedded Module base (name/help/params).
    base: Module,
    /// cc:443 `ByteTestData data = {};` — the per-rule data seat.
    data: ByteTestData,
    /// cc:444 `string cmp_var;` — the compare variable-name seat.
    cmp_var: String,
    /// cc:445 `string off_var;` — the offset variable-name seat.
    off_var: String,
}

impl Default for ByteTestModule {
    /// cc:430 ctor — `ByteTestModule() : Module(s_name, s_help, s_params)
    /// { }`. The C `data = {}` zero-init rides Default.
    fn default() -> Self {
        ByteTestModule {
            base: Module::new_params(S_NAME, S_HELP, Some(S_PARAMS), false),
            data: ByteTestData::default(),
            cmp_var: String::new(),
            off_var: String::new(),
        }
    }
}

impl ByteTestModule {
    /// cc:430 ctor — `ByteTestModule() : Module(s_name, s_help, s_params)
    /// { }`.
    pub fn new() -> ByteTestModule {
        ByteTestModule {
            base: Module::new_params(S_NAME, S_HELP, Some(S_PARAMS), false),
            data: ByteTestData::default(),
            cmp_var: String::new(),
            off_var: String::new(),
        }
    }

    /// the embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat
    /// (the row-60/61 precedent).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:443 `ByteTestData data = {};` read face — the twin builds the
    /// option seat through this accessor (the row-60/61 precedent). The
    /// ground `byte_test_ctor` copies `m->data` into the option; the
    /// Rust face returns a copy of the seat.
    pub fn get_data(&self) -> ByteTestData {
        self.data.clone()
    }

    /// cc:448-:454 `bool begin(const char*, int, SnortConfig*)` — the C
    /// `memset(&data, 0, sizeof(data)); cmp_var.clear(); off_var.clear();
    /// return true;`. The memset rides Default.
    pub fn begin(&mut self) -> bool {
        self.data = ByteTestData::default(); // cc:450 memset
        self.cmp_var.clear(); // cc:451
        self.off_var.clear(); // cc:452
        true // cc:453
    }

    /// cc:456-:493 `bool end(const char*, int, SnortConfig*)`. The C
    /// resolves off_var/cmp_var through GetVarByName on the
    /// IPS_OPTIONS_NO_VAR leg; then the endianness default + the
    /// bitmask gate ride the landed faces.
    pub fn end(&mut self, m: &mut LogEngine) -> bool {
        // cc:458-:469: off_var resolution.
        if self.off_var.is_empty() {
            self.data.offset_var = IPS_OPTIONS_NO_VAR; // cc:459
        } else {
            self.data.offset_var = get_var_by_name(Some(&self.off_var)); // cc:462 GetVarByName

            if self.data.offset_var == IPS_OPTIONS_NO_VAR {
                // cc:464-:468: ParseError(INVALID_VAR_ERR_STR, "byte_test",
                // off_var.c_str()); return false;
                m.parse_error(
                    "%s uses an undefined rule option variable (%s)",
                    &[
                        Arg::S(Some("byte_test".into())),
                        Arg::S(Some(self.off_var.as_str().into())),
                    ],
                );
                return false;
            }
        }

        // cc:470-:481: cmp_var resolution.
        if self.cmp_var.is_empty() {
            self.data.cmp_value_var = IPS_OPTIONS_NO_VAR; // cc:471
        } else {
            self.data.cmp_value_var = get_var_by_name(Some(&self.cmp_var)); // cc:474

            if self.data.cmp_value_var == IPS_OPTIONS_NO_VAR {
                // cc:476-:480: ParseError(INVALID_VAR_ERR_STR, "byte_test",
                // cmp_var.c_str()); return false;
                m.parse_error(
                    "%s uses an undefined rule option variable (%s)",
                    &[
                        Arg::S(Some("byte_test".into())),
                        Arg::S(Some(self.cmp_var.as_str().into())),
                    ],
                );
                return false;
            }
        }

        // cc:482-:483: if (!data.endianness) data.endianness = ENDIAN_BIG;
        if self.data.base_data.endianness == 0 {
            self.data.base_data.endianness = ENDIAN_BIG;
        }

        // cc:485-:490: numBytesInBitmask(bitmask_val) > bytes_to_extract.
        if (num_bytes_in_bitmask(self.data.base_data.bitmask_val) as u32)
            > self.data.base_data.bytes_to_extract
        {
            // cc:487-:489: ParseError("Number of bytes in \"bitmask\"
            // value is greater than bytes to extract."); return false;
            m.parse_error(
                "Number of bytes in \"bitmask\" value is greater than bytes to extract.",
                &[],
            );
            return false;
        }

        true // cc:492
    }

    /// cc:495-:549 `bool set(const char*, Value& v, SnortConfig*)`. The
    /// thirteen-arm dispatch. The C `v.strtoul(n)` / `v.strtol(n)` seats
    /// ride the crate Value strtoul/strtol faces (value.rs :322-:332).
    pub fn set(&mut self, v: &mut Value, m: &mut LogEngine) -> bool {
        if v.is("~count") {
            self.data.base_data.bytes_to_extract = v.get_uint8() as u32; // cc:498
        } else if v.is("~operator") {
            // cc:500-:501: parse_operator(v.get_string(), data);
            let oper = String::from_utf8_lossy(v.get_string()).into_owned();
            parse_operator(&oper, &mut self.data, m);
        } else if v.is("~compare") {
            // cc:503-:510: unsigned long n; if (v.strtoul(n)) data.cmp_value
            // = n; else cmp_var = v.get_string();
            let (ok, n) = v.strtoul();
            if ok {
                self.data.cmp_value = n as u32; // cc:507
            } else {
                self.cmp_var = String::from_utf8_lossy(v.get_string()).into_owned(); // cc:509
            }
        } else if v.is("~offset") {
            // cc:511-:518: long n; if (v.strtol(n)) data.offset = n; else
            // off_var = v.get_string();
            let (ok, n) = v.strtol();
            if ok {
                self.data.base_data.offset = n as i32; // cc:515
            } else {
                self.off_var = String::from_utf8_lossy(v.get_string()).into_owned(); // cc:517
            }
        } else if v.is("relative") {
            self.data.base_data.relative_flag = true; // cc:520
        } else if v.is("big") {
            // cc:522-:523: set_byte_order(data.endianness, ENDIAN_BIG,
            // "byte_test");
            set_byte_order(&mut self.data.base_data.endianness, ENDIAN_BIG, S_NAME);
        } else if v.is("little") {
            set_byte_order(
                &mut self.data.base_data.endianness,
                ENDIAN_LITTLE,
                S_NAME,
            ); // cc:525-:526
        } else if v.is("dce") {
            set_byte_order(
                &mut self.data.base_data.endianness,
                ENDIAN_FUNC,
                S_NAME,
            ); // cc:528-:529
        } else if v.is("string") {
            // cc:531-:535: data.string_convert_flag = true; data.base = 10;
            self.data.base_data.string_convert_flag = true;
            self.data.base_data.base = 10;
        } else if v.is("dec") {
            self.data.base_data.base = 10; // cc:536-:537
        } else if v.is("hex") {
            self.data.base_data.base = 16; // cc:539-:540
        } else if v.is("oct") {
            self.data.base_data.base = 8; // cc:542-:543
        } else if v.is("bitmask") {
            self.data.base_data.bitmask_val = v.get_uint32(); // cc:545-:546
        }

        true // cc:548 return true
    }

    /// cc:436-:437 `ProfileStats* get_profile() const override { return
    /// &byteTestPerfStats; }` — the ground `static THREAD_LOCAL
    /// ProfileStats byteTestPerfStats;` (cc:115) is the no-op profiler
    /// alias when ENABLE_RULE_PROFILER is off (the row-59/60/61 posture);
    /// the seat rides the presence cite, NOT a landed profiler subsystem.
    pub fn get_profile(&self) -> Option<()> {
        None
    }

    /// cc:439-:440 `Usage get_usage() const override { return DETECT; }`
    /// — the rule-option-type seat (OPT_TYPE_DETECTION), carried on the
    /// api record below (the ground cc:590 `OPT_TYPE_DETECTION`).
    pub fn get_usage(&self) -> u32 {
        crate::framework::ips_option::RuleOptType::OptTypeDetection as u32
    }
}

// ---------------------------------------------------------------------------
// cc:555-:609 the module/option ctors + the byte_test_api record + export.
// ---------------------------------------------------------------------------

/// cc:555-:558 `static Module* mod_ctor() { return new ByteTestModule; }`
pub fn mod_ctor() -> ByteTestModule {
    ByteTestModule::new()
}

/// cc:560-:563 `static void mod_dtor(Module* m) { delete m; }` — rides
/// Drop.
pub fn mod_dtor(_m: ByteTestModule) {}

/// cc:565-:569 `static IpsOption* byte_test_ctor(Module* p, IpsInfo&)` —
/// the C copies `m->data` into a fresh ByteTestOption. The C IGNORES the
/// IpsInfo& (unnamed); the Rust face carries the seat. NOTE: unlike
/// byte_extract, byte_test registers NO variable name (no
/// AddVarNameToList leg), so the ctor never returns nullptr.
pub fn byte_test_ctor(p: &ByteTestModule, _info: &IpsInfo) -> ByteTestOption {
    // cc:568: return new ByteTestOption(m->data);
    ByteTestOption::new(p.get_data())
}

/// cc:571-:574 `static void byte_test_dtor(IpsOption* p) { delete p; }`
/// — rides Drop.
pub fn byte_test_dtor(_p: ByteTestOption) {}

/// cc:576-:599 `static const IpsApi byte_test_api`. The crate
/// IpsApiRecord face: PT_IPS_OPTION, IPSAPI_SIZEOF_IPS_API,
/// IPSAPI_VERSION, version=0, features=PLUGIN_SO_RELOAD=0x1 (cc:583 —
/// NOTE: byte_test uses PLUGIN_SO_RELOAD, like pcre/byte_jump/
/// byte_extract), options=API_OPTIONS=0, name, help, mod_ctor/mod_dtor
/// presence bools, opt_type=OPT_TYPE_DETECTION, max_per_rule=0, protos=0,
/// then the pinit/pterm/tinit/tterm presence false + ctor/dtor presence
/// true + verify=false.
pub fn byte_test_api() -> IpsApiRecord {
    IpsApiRecord {
        ptype: crate::framework::ips_option::PT_IPS_OPTION,
        size: crate::framework::ips_option::IPSAPI_SIZEOF_IPS_API,
        api_version: crate::framework::ips_option::IPSAPI_VERSION,
        version: 0,
        features: 1, // cc:583 PLUGIN_SO_RELOAD = 0x1
        options: 0,  // cc:584 API_OPTIONS = 0
        name: S_NAME,
        help: S_HELP,
        mod_ctor: true, // cc:587 `mod_ctor,`
        mod_dtor: true, // cc:588 `mod_dtor`
        opt_type: crate::framework::ips_option::RuleOptType::OptTypeDetection as u32, // cc:590 OPT_TYPE_DETECTION = 1
        max_per_rule: 0, // cc:591 `0,`
        protos: 0,       // cc:591 `0,`
        pinit: false,    // cc:592 `nullptr,`
        pterm: false,    // cc:593 `nullptr,`
        tinit: false,    // cc:594 `nullptr,`
        tterm: false,    // cc:595 `nullptr,`
        ctor: true,      // cc:596 `byte_test_ctor,`
        dtor: true,      // cc:597 `byte_test_dtor,`
        verify: false,   // cc:598 `nullptr`
    }
}

/// cc:601-:609 the BUILDING_SO export table — rides the IpsApiTable face
/// (the row-60/61 posture). The C `extern "C" const BaseApi*
/// snort_plugins[] = { &byte_test_api.base, nullptr };` folds to the
/// static slice (the trailing nullptr rides the slice length).
pub static BYTE_TEST_API: IpsApiRecord = IpsApiRecord {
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

pub static BYTE_TEST_API_TABLE: IpsApiTable = &[&BYTE_TEST_API];