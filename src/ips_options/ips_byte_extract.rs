// Port of snort3 ips_options/ips_byte_extract.cc — the `byte_extract`
// rule option that converts data to an integer variable.
//
// Original: Copyright (C) 2014-2026 Cisco and/or its affiliates.
// Copyright (C) 2002-2013 Sourcefire, Inc.
//
// Ground: src/ips_options/ips_byte_extract.cc (1167 L @ fe29cbe7403a,
// md5 db1d75f8). NO ground header. The module face is ExtractModule
// (the ground class name); the option face is ByteExtractOption over
// ByteExtractData.
//
// The byte-extraction substrate is the crate's detection/extract.rs
// (ByteData, extract_data, SetVarValueByIndex, AddVarNameToList,
// numBytesInBitmask, set_byte_order, MAX_BYTES_TO_GRAB, PARSELEN,
// IPS_OPTIONS_NO_VAR, NUM_IPS_OPTIONS_VARS) — all landed faces,
// borrowed verbatim.
//
// The eval cursor move: the ground set_pos returns bool; the crate
// Cursor::set_pos returns () (the row-59 deviation), so the bounds
// check rides the eval tail (the row-60 posture). The relative_flag
// seat rides add_pos (which returns bool).

use crate::detection::extract::{
    add_var_name_to_list, extract_data, num_bytes_in_bitmask, set_byte_order,
    set_var_value_by_index, ByteData, ExtractCursor, ExtractPacketView, ENDIAN_BIG,
    ENDIAN_FUNC, ENDIAN_LITTLE, IPS_OPTIONS_NO_VAR, MAX_BYTES_TO_GRAB,
    NUM_IPS_OPTIONS_VARS, PARSELEN,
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

/// cc:46 `#define s_name "byte_extract"`.
pub const S_NAME: &str = "byte_extract";

/// cc:48-:49 `#define s_help "rule option to convert data to an integer
/// variable"`.
pub const S_HELP: &str = "rule option to convert data to an integer variable";

// ---------------------------------------------------------------------------
// cc:51-:57 struct ByteExtractData : public ByteData.
// ---------------------------------------------------------------------------

/// cc:51-:57 `struct ByteExtractData : public ByteData { uint32_t
/// multiplier; uint8_t align; int8_t var_number; char* name; };`. The C
/// `char* name` seat is owned by the option dtor (`snort_free`); the
/// Rust seat rides an owned `String` (the ownership posture; the C raw
/// pointer has no Rust analogue, so the copy rides a String with a
/// cite). The struct is scalar-only so it is Copy-clean except for the
/// String seat — the derive omits Copy and the ground cc:223-style copy
/// rides the explicit clone.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ByteExtractData {
    /// ByteData base (extract.h :42-:52): base, bitmask_val,
    /// bytes_to_extract, offset, endianness, relative_flag,
    /// string_convert_flag.
    pub base_data: ByteData,
    /// cc:53 `uint32_t multiplier;`
    pub multiplier: u32,
    /// cc:54 `uint8_t align;`
    pub align: u8,
    /// cc:55 `int8_t var_number;`
    pub var_number: i8,
    /// cc:56 `char* name;` — the owned name seat (the C raw pointer
    /// has no Rust analogue; the String copy rides the cite).
    pub name: String,
}

impl ByteExtractData {
    /// the ByteData base read face (the row-60 `base()` precedent) —
    /// the extract_data substrate takes the `&ByteData` seat.
    pub fn base(&self) -> &ByteData {
        &self.base_data
    }

    /// the ByteData base mutable face — the set_byte_order legs and the
    /// cc:370-:380 string/base seats write through it.
    pub fn base_mut(&mut self) -> &mut ByteData {
        &mut self.base_data
    }
}

// ---------------------------------------------------------------------------
// cc:59-:83 class ByteExtractOption : public IpsOption.
// ---------------------------------------------------------------------------

/// cc:59-:83 `class ByteExtractOption : public IpsOption`. The ground
/// dtor frees the name seat; the Rust seat rides Drop (the owned String
/// drops with the option — no manual free).
pub struct ByteExtractOption {
    /// The base IpsOption face (name + type).
    base: IpsOption,
    /// cc:82 `ByteExtractData config;` — the per-instance data seat.
    config: ByteExtractData,
}

impl ByteExtractOption {
    /// cc:61-:63 ctor — `ByteExtractOption(const ByteExtractData& c) :
    /// IpsOption(s_name), config(c) { }`. The ground IpsOption ctor is
    /// the one-arg form (`IpsOption(const char* s)` defaults the type to
    /// RULE_OPTION_TYPE_OTHER); the crate's IpsOption::new is two-arg, so
    /// the port rides OptionType::Other (the row-60 precedent).
    pub fn new(config: ByteExtractData) -> ByteExtractOption {
        ByteExtractOption {
            base: IpsOption::new(S_NAME, OptionType::Other),
            config,
        }
    }

    /// cc:89-:113 `uint32_t hash() const`. The C `a += (relative_flag <<
    /// 24 | string_convert_flag << 16 | align << 8 | endianness)` bit-pack
    /// rides the explicit shifts; the `c += var_number` seat rides the
    /// `as u32` cast (the C int8_t widens).
    pub fn hash(&self) -> u32 {
        let mut a = self.config.base_data.bytes_to_extract; // cc:91
        let mut b = self.config.base_data.offset as u32; // cc:92
        let mut c = self.config.base_data.base; // cc:93

        mix(&mut a, &mut b, &mut c); // cc:95

        // cc:97-:100: a += (relative_flag << 24 | string_convert_flag << 16
        // | align << 8 | endianness);
        a = a.wrapping_add(
            ((self.config.base_data.relative_flag as u32) << 24)
                | ((self.config.base_data.string_convert_flag as u32) << 16)
                | ((self.config.align as u32) << 8)
                | (self.config.base_data.endianness as u32),
        );
        b = b.wrapping_add(self.config.multiplier); // cc:101

        mix(&mut a, &mut b, &mut c); // cc:103

        c = c.wrapping_add(self.config.var_number as u32); // cc:104
        a = a.wrapping_add(self.config.base_data.bitmask_val); // cc:106
        b = b.wrapping_add(self.base.hash()); // cc:107 IpsOption::hash()

        mix(&mut a, &mut b, &mut c); // cc:109

        finalize(&mut a, &mut b, &mut c); // cc:111

        c // cc:113 (the C returns c)
    }

    /// cc:115-:139 `bool operator==(const IpsOption& ips) const`. The base
    /// name gate + the ten-field equality. The landed two-arg face (the
    /// row-60 posture; IpsOption has NO downcast_ref).
    pub fn option_eq(&self, other: &IpsOption, other_config: &ByteExtractData) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:117-:118
        }
        // cc:124-:136: the ten-field equality.
        self.config.base_data.bytes_to_extract == other_config.base_data.bytes_to_extract
            && self.config.base_data.offset == other_config.base_data.offset
            && self.config.base_data.relative_flag == other_config.base_data.relative_flag
            && self.config.base_data.string_convert_flag
                == other_config.base_data.string_convert_flag
            && self.config.align == other_config.align
            && self.config.base_data.endianness == other_config.base_data.endianness
            && self.config.base_data.base == other_config.base_data.base
            && self.config.multiplier == other_config.multiplier
            && self.config.var_number == other_config.var_number
            && self.config.base_data.bitmask_val == other_config.base_data.bitmask_val
    }

    /// cc:71-:72 `CursorActionType get_cursor_type() const override {
    /// return CAT_ADJUST; }`.
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatAdjust
    }

    /// cc:74-:75 `bool is_relative() override { return (config.
    /// relative_flag == 1); }`.
    pub fn is_relative(&self) -> bool {
        self.config.base_data.relative_flag
    }

    /// cc:141-:162 `EvalStatus eval(Cursor& c, Packet* p)`. The C
    /// `extract_data(config, c, p, value)` rides the crate
    /// extract_data(setting, c: &ExtractCursor, p, result_var). The
    /// cursor-move tail: the relative_flag seat rides add_pos (bool),
    /// the set_pos seat returns () (the row-59 deviation) so the bounds
    /// check rides here (the row-60 posture).
    pub fn eval(
        &self,
        c: &mut Cursor,
        p: Option<&ExtractPacketView>,
        ec: &ExtractCursor,
    ) -> EvalStatus {
        // cc:145-:146: uint32_t value = 0; int bytes_read =
        // extract_data(config, c, p, value);
        let mut value: u32 = 0;
        let bytes_read = extract_data(self.config.base(), ec, p, &mut value);

        // cc:148-:149: if (bytes_read == NO_MATCH) return NO_MATCH;
        if bytes_read == EvalStatus::NoMatch as i32 {
            return EvalStatus::NoMatch;
        }

        // cc:151: value *= config.multiplier;
        let mut value = value.wrapping_mul(self.config.multiplier);

        // cc:153: apply_alignment(value);
        Self::apply_alignment(&self.config, &mut value);

        // cc:155: SetVarValueByIndex(value, config.var_number);
        set_var_value_by_index(value, self.config.var_number as u8);

        // cc:157-:159: auto result = config.relative_flag
        //     ? c.add_pos(config.offset + bytes_read)
        //     : c.set_pos(config.offset + bytes_read);
        // The crate Cursor::set_pos returns () (the row-59 deviation), so
        // the bounds check rides here: set_pos fails when the position
        // exceeds the buffer size (the row-60 posture).
        let target = self.config.base_data.offset as i64 + bytes_read as i64;
        if target < 0 {
            // A backward move below the buffer start is out of bounds
            // (the C wraps unsigned; a wrapped position can never satisfy
            // the set_pos bounds check).
            return EvalStatus::NoMatch;
        }
        let result = if self.config.base_data.relative_flag {
            // cc:158: c.add_pos(config.offset + bytes_read)
            c.add_pos(target as usize)
        } else {
            // cc:159: c.set_pos(config.offset + bytes_read) — the ()
            // face; the bounds check rides the guard below.
            c.set_pos(target as usize);
            target as usize <= c.size()
        };

        // cc:161: return result ? MATCH : NO_MATCH;
        if result {
            EvalStatus::Match
        } else {
            EvalStatus::NoMatch
        }
    }

    /// cc:164-:178 `void apply_alignment(uint32_t& value)`. The align ==
    /// 4 and align == 2 arms round the value up to the next 4-/2-byte
    /// boundary. The C `value = value + 4 - (value % 4)` rides the
    /// wrapping arithmetic (the u32 overflow posture).
    fn apply_alignment(config: &ByteExtractData, value: &mut u32) {
        if config.align == 4 && !value.is_multiple_of(4) {
            let v = *value;
            *value = v.wrapping_add(4 - (v % 4)); // cc:168
        } else if config.align == 2 && !value.is_multiple_of(2) {
            let v = *value;
            *value = v.wrapping_add(2 - (v % 2)); // cc:172
        }
    }

    /// cc:87 base read face — the C `ByteExtractOption : public
    /// IpsOption` inherits the base name/type seat; the Rust face exposes
    /// the base struct so the twin can pin the name face (the row-60
    /// precedent, over the Module seat).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }
}

// ---------------------------------------------------------------------------
// cc:182-:242 ByteExtractVerify.
// ---------------------------------------------------------------------------

/// cc:182-:242 `static bool ByteExtractVerify(const ByteExtractData*
/// data)`. The eight ParseError arms; the crate parse_error face is a
/// Messages/LogEngine method (the row-60 posture), so the log legs ride
/// the LogEngine seat and the return-false legs ride.
pub fn byte_extract_verify(data: &ByteExtractData, m: &mut LogEngine) -> bool {
    // cc:184-:189: bytes_to_extract > MAX_BYTES_TO_GRAB and
    // !string_convert_flag.
    if data.base_data.bytes_to_extract > MAX_BYTES_TO_GRAB
        && !data.base_data.string_convert_flag
    {
        m.parse_error(
            "byte_extract rule option cannot extract more than {} bytes.",
            &[Arg::U(MAX_BYTES_TO_GRAB as u64)],
        );
        return false;
    }

    // cc:191-:196: bytes_to_extract > PARSELEN and string_convert_flag.
    if data.base_data.bytes_to_extract > PARSELEN && data.base_data.string_convert_flag {
        m.parse_error(
            "byte_extract rule cannot process more than {} bytes for string extraction.",
            &[Arg::U(PARSELEN as u64)],
        );
        return false;
    }

    // cc:198-:203: align not in {0, 2, 4}.
    if data.align != 0 && data.align != 2 && data.align != 4 {
        m.parse_error(
            "byte_extract rule option has an invalid argument to 'align'. Valid arguments are '2' and '4'.",
            &[],
        );
        return false;
    }

    // cc:205-:210: negative offset without relative.
    if data.base_data.offset < 0 && !data.base_data.relative_flag {
        m.parse_error(
            "byte_extract rule option has a negative offset, but does not use the 'relative' option.",
            &[],
        );
        return false;
    }

    // cc:212-:215: name must be present.
    if data.name.is_empty() {
        m.parse_error(
            "byte_extract rule option must include variable name.",
            &[],
        );
        return false;
    }

    // cc:217-:222: name must not start with a digit.
    if data.name.as_bytes()[0].is_ascii_digit() {
        m.parse_error(
            "byte_extract rule option has a name which starts with a digit. Variable names must start with a letter.",
            &[],
        );
        return false;
    }

    // cc:224-:231: base set without string_convert_flag.
    if data.base_data.base != 0 && !data.base_data.string_convert_flag {
        m.parse_error(
            "byte_extract rule option has a string conversion type (dec, hex, or oct) without the \"string\" argument.",
            &[],
        );
        return false;
    }

    // cc:233-:237: numBytesInBitmask(bitmask_val) > bytes_to_extract.
    if (num_bytes_in_bitmask(data.base_data.bitmask_val) as u32)
        > data.base_data.bytes_to_extract
    {
        m.parse_error(
            "Number of bytes in \"bitmask\" value is greater than bytes to extract.",
            &[],
        );
        return false;
    }

    true // cc:240
}

// ---------------------------------------------------------------------------
// cc:246-:291 s_params[] table.
// ---------------------------------------------------------------------------

/// cc:246-:291 `static const Parameter s_params[]`. The PT_MAX sentinel
/// rides the Rust slice length (the row-60 posture). The `~count`/
/// `~offset`/`multiplier`/`align`/`bitmask` seats ride PtInt; `~name`
/// rides PtString; the flag seats ride PtImplied. The C range strings
/// ("1:10", "-65535:65535", etc.) have no landed Parameter range face,
/// so they ride the presence cite (the row-60 posture).
pub static S_PARAMS: &[Parameter] = &[
    Parameter {
        name: Some("~count"),
        ptype: PtType::PtInt,
        deflt: None,
    },
    Parameter {
        name: Some("~offset"),
        ptype: PtType::PtInt,
        deflt: None,
    },
    Parameter {
        name: Some("~name"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("relative"),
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
        name: Some("dec"),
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
        name: Some("bitmask"),
        ptype: PtType::PtInt,
        deflt: None,
    },
];

// ---------------------------------------------------------------------------
// cc:293-:310 class ExtractModule : public Module.
// ---------------------------------------------------------------------------

/// cc:293-:310 `class ExtractModule : public Module`. The embedded Module
/// seat (name/help/params) + the cc:309 `ByteExtractData data{}` seat.
/// The Module face does NOT implement Default (the row-60 law), so the
/// Default impl is hand-written (the ContentModule :691-:701 precedent).
pub struct ExtractModule {
    /// the embedded Module base (name/help/params).
    base: Module,
    /// cc:309 `ByteExtractData data{};` — the per-rule data seat.
    data: ByteExtractData,
}

impl Default for ExtractModule {
    /// cc:295 ctor — `ExtractModule() : Module(s_name, s_help, s_params)
    /// { data.multiplier = 1; }`. The C `data = {}` zero-init rides
    /// Default; the `multiplier = 1` seat rides new().
    fn default() -> Self {
        ExtractModule {
            base: Module::new_params(S_NAME, S_HELP, Some(S_PARAMS), false),
            data: ByteExtractData::default(),
        }
    }
}

impl ExtractModule {
    /// cc:295 ctor — `ExtractModule() : Module(s_name, s_help, s_params)
    /// { data.multiplier = 1; }`. The C `data = {}` zero-init rides Rust
    /// Default; the `multiplier = 1` seat rides here.
    pub fn new() -> ExtractModule {
        let mut m = ExtractModule {
            base: Module::new_params(S_NAME, S_HELP, Some(S_PARAMS), false),
            data: ByteExtractData::default(),
        };
        m.data.multiplier = 1; // cc:295
        m
    }

    /// the embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat
    /// (the row-60 precedent).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:309 `ByteExtractData data{};` read face — the twin builds the
    /// option seat through this accessor (the row-60 precedent). The
    /// ground `byte_extract_ctor` copies `m->data` into the option; the
    /// Rust face returns a copy of the seat.
    pub fn get_data(&self) -> ByteExtractData {
        self.data.clone()
    }

    /// cc:313-:317 `bool begin(const char*, int, SnortConfig*)` — the C
    /// `memset(&data, 0, sizeof(data)); data.multiplier = 1; return
    /// true;`. The memset rides Default.
    pub fn begin(&mut self) -> bool {
        self.data = ByteExtractData::default(); // cc:314 memset
        self.data.multiplier = 1; // cc:315
        true // cc:316
    }

    /// cc:319-:323 `bool end(const char*, int, SnortConfig*)` — the C
    /// `if (!data.endianness) data.endianness = ENDIAN_BIG; return
    /// ByteExtractVerify(&data);`.
    pub fn end(&mut self, m: &mut LogEngine) -> bool {
        // cc:320-:321: if (!data.endianness) data.endianness =
        // ENDIAN_BIG;
        if self.data.base_data.endianness == 0 {
            self.data.base_data.endianness = ENDIAN_BIG;
        }
        // cc:322: return ByteExtractVerify(&data);
        byte_extract_verify(&self.data, m)
    }

    /// cc:326-:386 `bool set(const char*, Value& v, SnortConfig*)`. The
    /// thirteen-arm dispatch. The C `snort_strdup(v.get_string())` rides
    /// the owned String copy (the get_string face returns &[u8]; the
    /// String::from_utf8_lossy copy rides the cite).
    pub fn set(&mut self, v: &mut Value) -> bool {
        if v.is("~count") {
            self.data.base_data.bytes_to_extract = v.get_uint8() as u32; // cc:328
        } else if v.is("~offset") {
            self.data.base_data.offset = v.get_int32(); // cc:331
        } else if v.is("~name") {
            // cc:334: data.name = snort_strdup(v.get_string());
            self.data.name = String::from_utf8_lossy(v.get_string()).into_owned();
        } else if v.is("relative") {
            self.data.base_data.relative_flag = true; // cc:337
        } else if v.is("align") {
            self.data.align = v.get_uint8(); // cc:340
        } else if v.is("multiplier") {
            self.data.multiplier = v.get_uint16() as u32; // cc:343
        } else if v.is("big") {
            // cc:346: set_byte_order(data.endianness, ENDIAN_BIG,
            // "byte_extract");
            set_byte_order(&mut self.data.base_data.endianness, ENDIAN_BIG, S_NAME);
        } else if v.is("little") {
            set_byte_order(
                &mut self.data.base_data.endianness,
                ENDIAN_LITTLE,
                S_NAME,
            ); // cc:349
        } else if v.is("dce") {
            set_byte_order(
                &mut self.data.base_data.endianness,
                ENDIAN_FUNC,
                S_NAME,
            ); // cc:352
        } else if v.is("string") {
            // cc:355-:357: data.string_convert_flag = 1; data.base = 10;
            self.data.base_data.string_convert_flag = true;
            self.data.base_data.base = 10;
        } else if v.is("dec") {
            self.data.base_data.base = 10; // cc:360
        } else if v.is("hex") {
            self.data.base_data.base = 16; // cc:362
        } else if v.is("oct") {
            self.data.base_data.base = 8; // cc:364
        } else if v.is("bitmask") {
            self.data.base_data.bitmask_val = v.get_uint32(); // cc:367
        }

        true // cc:369 return true
    }

    /// cc:301-:302 `ProfileStats* get_profile() const override { return
    /// &byteExtractPerfStats; }` — the ground `static ProfileStats
    /// byteExtractPerfStats;` is the no-op profiler alias when
    /// ENABLE_RULE_PROFILER is off (the row-59/60 posture); the seat rides
    /// the presence cite, NOT a landed profiler subsystem.
    pub fn get_profile(&self) -> Option<()> {
        None
    }

    /// cc:304-:305 `Usage get_usage() const override { return DETECT; }`
    /// — the rule-option-type seat (OPT_TYPE_DETECTION), carried on the
    /// api record below (the ground cc:424 `OPT_TYPE_DETECTION`).
    pub fn get_usage(&self) -> u32 {
        crate::framework::ips_option::RuleOptType::OptTypeDetection as u32
    }
}

// ---------------------------------------------------------------------------
// cc:379-:446 the module/option ctors + the byte_extract_api record +
// export.
// ---------------------------------------------------------------------------

/// cc:379-:382 `static Module* mod_ctor() { return new ExtractModule; }`
pub fn mod_ctor() -> ExtractModule {
    ExtractModule::new()
}

/// cc:384-:387 `static void mod_dtor(Module* m) { delete m; }` — rides
/// Drop.
pub fn mod_dtor(_m: ExtractModule) {}

/// cc:389-:402 `static IpsOption* byte_extract_ctor(Module* p,
/// IpsInfo&)` — the C registers the variable name through
/// AddVarNameToList(data.name); on IPS_OPTIONS_NO_VAR it ParseErrors
/// "Rule has more than %d variables." and returns nullptr. The C IGNORES
/// the IpsInfo& (unnamed); the Rust face carries the seat. The ctor
/// returns the registered option seat (the Rust nullptr leg rides the
/// Option).
pub fn byte_extract_ctor(p: &ExtractModule, _info: &IpsInfo, m: &mut LogEngine) -> Option<ByteExtractOption> {
    // cc:394: data.var_number = AddVarNameToList(data.name);
    let mut data = p.data.clone();
    data.var_number = add_var_name_to_list(&data.name);

    // cc:396-:400: if (data.var_number == IPS_OPTIONS_NO_VAR) {
    // ParseError("Rule has more than %d variables.",
    // NUM_IPS_OPTIONS_VARS); return nullptr; }
    if data.var_number == IPS_OPTIONS_NO_VAR {
        m.parse_error(
            "Rule has more than {} variables.",
            &[Arg::U(NUM_IPS_OPTIONS_VARS as u64)],
        );
        return None;
    }

    // cc:401: return new ByteExtractOption(data);
    Some(ByteExtractOption::new(data))
}

/// cc:405-:407 `static void byte_extract_dtor(IpsOption* p) { delete p; }`
/// — rides Drop.
pub fn byte_extract_dtor(_p: ByteExtractOption) {}

/// cc:410-:433 `static const IpsApi byte_extract_api`. The crate
/// IpsApiRecord face: PT_IPS_OPTION, IPSAPI_SIZEOF_IPS_API,
/// IPSAPI_VERSION, version=0, features=PLUGIN_SO_RELOAD=0x1 (cc:419 —
/// NOTE: byte_extract uses PLUGIN_SO_RELOAD, like pcre/byte_jump;
/// content uses PLUGIN_DEFAULT=0x0), options=API_OPTIONS=0, name, help,
/// mod_ctor/mod_dtor presence bools, opt_type=OPT_TYPE_DETECTION,
/// max_per_rule=0, protos=0, then the pinit/pterm/tinit/tterm presence
/// false + ctor/dtor presence true + verify=false.
pub fn byte_extract_api() -> IpsApiRecord {
    IpsApiRecord {
        ptype: crate::framework::ips_option::PT_IPS_OPTION,
        size: crate::framework::ips_option::IPSAPI_SIZEOF_IPS_API,
        api_version: crate::framework::ips_option::IPSAPI_VERSION,
        version: 0,
        features: 1, // cc:419 PLUGIN_SO_RELOAD = 0x1
        options: 0,  // cc:420 API_OPTIONS = 0
        name: S_NAME,
        help: S_HELP,
        mod_ctor: true, // cc:422 `mod_ctor,`
        mod_dtor: true, // cc:423 `mod_dtor`
        opt_type: crate::framework::ips_option::RuleOptType::OptTypeDetection as u32, // cc:424 OPT_TYPE_DETECTION = 1
        max_per_rule: 0, // cc:425 `0,`
        protos: 0,       // cc:425 `0,`
        pinit: false,    // cc:426 `nullptr,`
        pterm: false,    // cc:427 `nullptr,`
        tinit: false,    // cc:428 `nullptr,`
        tterm: false,    // cc:429 `nullptr,`
        ctor: true,      // cc:430 `byte_extract_ctor,`
        dtor: true,      // cc:431 `byte_extract_dtor,`
        verify: false,   // cc:432 `nullptr`
    }
}

/// cc:436-:446 the BUILDING_SO export table — rides the IpsApiTable face
/// (the row-60 posture). The C `extern "C" const BaseApi* snort_plugins[]
/// = { &byte_extract_api.base, nullptr };` folds to the static slice (the
/// trailing nullptr rides the slice length).
pub static BYTE_EXTRACT_API: IpsApiRecord = IpsApiRecord {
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

pub static BYTE_EXTRACT_API_TABLE: IpsApiTable = &[&BYTE_EXTRACT_API];