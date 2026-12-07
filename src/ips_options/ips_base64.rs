//! Port of snort3 src/ips_options/ips_base64.cc (364 L, md5
//! f95c386a19b04be7f7352f13a18c94c1) — the FORTY-EIGHTH body of the
//! ips_options fleet campaign, and the HEAVIEST: the FIRST body carrying
//! TWO IpsApi records (`base64_decode` cc:249-:272 + `base64_data`
//! cc:326-:349, exported as the two-entry `ips_base64[]` cc:356-:364).
//!
//! base64_decode is the decode-option body: its config seat is the FIFTH
//! landed STRUCT config (`Base64DecodeData` cc:52-:57 — the
//! bytes_to_decode/offset/flags trio), its eval (cc:116-:166) is the FIRST
//! of the fleet to (a) acquire the DETECTION alt-buffer through
//! `DetectionEngine::acquire_alt_buffer(p)` (cc:119), (b) unfold the
//! cursor bytes through `sf_unfold_header` (cc:146), and (c) decode them
//! through `sf_base64decode` (cc:157 — the mime/decode_b64.cc decoder,
//! landed this row as src/mime/decode_b64.rs). Its module (B64DecodeModule
//! cc:186-:202) overrides `get_usage()` to DETECT (cc:197-:198 — the
//! row-45 ip_proto / row-47 rpc posture) and `get_profile()` to the
//! base64PerfStats seat (cc:194-:195).
//!
//! base64_data is the cursor-setter body: a parameter-less option whose
//! `get_cursor_type()` returns CAT_SET_OTHER (cc:286-:287) and whose eval
//! (cc:292-:303) reads the alt-buffer through `DetectionEngine::
//! get_alt_buffer(p)` (cc:295) and sets the cursor to the decoded bytes
//! (cc:300 `c.set(s_data_name, ...)`). Its ctor (cc:309-:319) is the FIRST
//! of the fleet gated on `IpsOption::has_plugin(info, "base64_decode")`
//! (cc:312) — a ParseError throw on the missing-plugin arm (cc:314).
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:22-:24) and #ifdef
//! BUILDING_SO (cc:355-:357) — both carry as DEVIATIONS (the Rust tree has
//! no config.h and no SO build face; the export table rides the #else arm
//! shape, cc:358-:364), the same posture as rows 19q-47.
//!
//! DEVIATIONS (row 48):
//! * the cc:119/cc:295 `DetectionEngine::acquire_alt_buffer(p)` /
//!   `get_alt_buffer(p)` packet-runtime faces are NOT landed as a runtime
//!   chain — the evals ride Base64EvalReadFace (row-scoped read face, the
//!   19z/20b/21b cite-never-carry precedent): the face carries the alt-
//!   buffer bytes + len the two evals read/write. The landed
//!   detection_engine.rs de_acquire_alt_buffer (:1467) / de_get_alt_buffer
//!   (:1452) are the cited ground faces (detection_engine.h :140-:146 /
//!   :148-:157 over p->context->alt_data);
//! * the cc:143/cc:148/cc:160/cc:164 `snort_alloc(DECODE_BLEN)` /
//!   `snort_free` pair has NO landed Rust owner; the landed face owns the
//!   DECODE_BLEN scratch buffer as a stack Vec (the DECODE_BLEN=65535
//!   constant rides detection_buf.h :27);
//! * the cc:118/cc:294 `RuleProfile profile(base64PerfStats);` seats ride
//!   as no-op cites (no RuleProfile Rust type; the cc:39 thread-local has
//!   no owner, 18a data-free profiler posture), and the cc:194-:195
//!   `get_profile()` override rides the landed bool seat (module.rs :218
//!   TRUE==non-null) as TRUE;
//! * the cc:312 `IpsOption::has_plugin(info, "base64_decode")` gate rides
//!   a cited `Base64HasPluginFace` (the otn_has_plugin walk, treenodes.cc
//!   :75-:90, over the OptFpList ips_opt seat, treenodes.rs :163); the
//!   cc:314 `ParseError(...)` throw has NO landed Rust owner (messages.rs
//!   :214 `parse_error` is the log face, NOT a throwing type), so the
//!   missing-plugin arm rides a `Messages::parse_error` cite + returns
//!   None (the ground returns nullptr, cc:315);
//! * the cc:146 `sf_unfold_header(start_ptr, size, base64_buf, DECODE_BLEN,
//!   &base64_size, 0, nullptr)` 7-arg face rides the landed
//!   utils::util_unfold::sf_unfold_header (util_unfold.rs :14) — the
//!   landed 4-arg face (inbuf, outbuf, trim_spaces, folded) -> (i32, u32)
//!   with the out-size via the slice length; the ground's explicit
//!   `&base64_size` out-param rides the landed return's u32 leg;
//! * Usage::DETECT rides the 18d landed const (codec_module.rs
//!   C_USAGE_DETECT=3), NEVER re-authored (the module.h:216 cite lives
//!   THERE, one-home law).

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__NONE;
use crate::framework::codec::PLUGIN_SO_RELOAD;
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    CursorActionType, EvalStatus, IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, IpsApiRecord, IpsApiTable,
    IpsOption, OptionType, PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix};
use crate::mime::decode_b64::sf_base64decode;
use crate::utils::util_unfold::sf_unfold_header;

// ============================================================================
// cc:41 `#define s_name "base64_decode"`
// ============================================================================

/// cc:41 `#define s_name "base64_decode"`.
pub const BASE64_S_NAME: &str = "base64_decode";

// ============================================================================
// cc:43-:44 `#define s_help "rule option to decode base64 data - must be
// used with base64_data option"`.
// ============================================================================

/// cc:43-:44 the base64_decode help string.
pub const BASE64_S_HELP: &str =
    "rule option to decode base64 data - must be used with base64_data option";

// ============================================================================
// cc:50 `#define BASE64DECODE_RELATIVE_FLAG 0x01` — the is_relative flag.
// ============================================================================

/// cc:50 `#define BASE64DECODE_RELATIVE_FLAG 0x01` — the flags bit the
/// cc:69-:70 is_relative() gate rides and the cc:218-:219 set() ORs on.
pub const BASE64DECODE_RELATIVE_FLAG: u8 = 0x01;

// ============================================================================
// detection_buf.h :27 `#define DECODE_BLEN 65535` — the alt-buffer decode
// size. The ground DataBuffer (detection_buf.h :37-:50) heap-allocates
// DECODE_BLEN bytes; the landed face owns the scratch as a stack Vec of
// this size (the snort_alloc/snort_free pair has no landed Rust owner).
// ============================================================================

/// detection_buf.h :27 `#define DECODE_BLEN 65535` — the alt-buffer /
/// unfold scratch size (the cc:143 `snort_alloc(DECODE_BLEN)` + cc:158
/// `base64_decode_buffer.decode_blen` bound).
pub const DECODE_BLEN: usize = 65535;

// ============================================================================
// cc:52-:57 `struct Base64DecodeData` — the config seat (the FIFTH landed
// STRUCT config; rows 42/45/46/47 ipopts/ip_proto/isdataat/rpc carried the
// first four).
// ============================================================================

/// cc:52-:57 `struct Base64DecodeData { uint32_t bytes_to_decode;
/// uint32_t offset; uint8_t flags; }` — the config seat. `flags` carries
/// the BASE64DECODE_RELATIVE_FLAG bit (cc:50).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Base64DecodeData {
    /// cc:54 `uint32_t bytes_to_decode;` — the max decoded-byte count the
    /// cc:152-:155 `base64_size` cap rides.
    pub bytes_to_decode: u32,
    /// cc:55 `uint32_t offset;` — the cc:137-:141 start-past-offset leg.
    pub offset: u32,
    /// cc:56 `uint8_t flags;` — the BASE64DECODE_RELATIVE_FLAG seat the
    /// cc:126 is_relative leg + cc:69-:70 is_relative() ride.
    pub flags: u8,
}

// Base64DecodeData Default is derived (the cc:201 `Base64DecodeData data =
// {};` + cc:206 `memset(&data, 0, sizeof(data));` zero face == the derive).

// ============================================================================
// The packet-runtime read face (the cc:119 acquire_alt_buffer + cc:295
// get_alt_buffer projection). The ground reads/writes the DetectionEngine
// alt-buffer through `p->context->alt_data` (detection_engine.h :140-:157);
// the `DetectionEngine` instance + `Packet` are NOT landed in this layer
// (KNOWN DEVIATIONS :642; no engine singleton), so the alt-buffer rides a
// cited Base64EvalReadFace — the minimal projection the cc:116-:166 /
// cc:292-:303 evals read/write. The landed detection_engine.rs
// de_acquire_alt_buffer (:1467) / de_get_alt_buffer (:1452) are the cited
// ground faces.
// ============================================================================

/// The cited packet-runtime read face for the two base64 evals. `alt_buf`
/// is the cc:119 `DetectionEngine::acquire_alt_buffer(p)` seat (the decode
/// eval WRITES the decoded bytes here, cc:157-:158) and the cc:295
/// `DetectionEngine::get_alt_buffer(p)` seat (the base64_data eval READS
/// them, cc:297-:300); `alt_len` the cc:158/cc:297 `len` leg.
#[derive(Debug, Clone, Default)]
pub struct Base64EvalReadFace {
    /// cc:119/cc:295 the alt-buffer bytes (the cc:157-:158 decode-write
    /// seat / the cc:297-:300 base64_data read seat).
    pub alt_buf: Vec<u8>,
    /// cc:158/cc:297 `base64_decode_buffer.len` — the decoded length.
    pub alt_len: u32,
}

// ============================================================================
// The has_plugin gate face (the cc:312 `IpsOption::has_plugin(info,
// "base64_decode")` projection). The ground walks the otn->opt_func
// OptFpList chain comparing each fpl->ips_opt->get_name() (treenodes.cc
// :75-:90); the landed face rides the OptFpList ips_opt seat
// (treenodes.rs :163) over the IpsInfo otn handle (ips_info.rs :46).
// ============================================================================

/// The cited has_plugin gate face: the otn handle the cc:312
/// `IpsOption::has_plugin(info, ...)` walks. `has_base64_decode` is the
/// resolved cc:75-:90 otn_has_plugin verdict (the twin seeds it; the
/// landed ctor reads it as the cc:312 gate).
#[derive(Debug, Clone, Default)]
pub struct Base64HasPluginFace {
    /// The cc:312 `!IpsOption::has_plugin(info, "base64_decode")` verdict.
    pub has_base64_decode: bool,
}

// ============================================================================
// cc:59-:76 `class Base64DecodeOption : public IpsOption` — the option
// class. The config seat is copied by value (cc:62 `config(c)`); the cc:75
// member is the eval's read seat.
// ============================================================================

pub struct Base64DecodeOption {
    /// cc:62 `IpsOption(s_name)` — the base option (name=base64_decode,
    /// type=OTHER the 1-arg IpsOption default, ips_option.h :158).
    base: IpsOption,
    /// cc:62 `config(c)` + cc:75 `Base64DecodeData config;` — the copied
    /// config seat the eval reads.
    config: Base64DecodeData,
}

impl Base64DecodeOption {
    /// cc:62-:63 `Base64DecodeOption(const Base64DecodeData& c) :
    /// IpsOption(s_name), config(c) { }` — the ground ctor over the config
    /// seat.
    pub fn new(c: Base64DecodeData) -> Base64DecodeOption {
        Base64DecodeOption {
            base: IpsOption::new(BASE64_S_NAME, OptionType::Other),
            config: c,
        }
    }

    /// the base IpsOption face accessor (the row-45 ip_proto posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:66 `uint32_t hash() const override;` — the NUMERIC mix over
    /// bytes_to_decode/offset/flags, then `a += IpsOption::hash();`, then a
    /// SECOND mix + finalize, returning c. THE ONLY hash of the landed fleet
    /// riding TWO mix passes (cc:88 + cc:91) with a SINGLE post-mix add
    /// (cc:89 `a += IpsOption::hash();` — the row-47 rpc TWO-add posture
    /// differs). NO mix_str.
    pub fn hash(&self) -> u32 {
        let mut a = self.config.bytes_to_decode; // cc:84
        let mut b = self.config.offset; // cc:85
        let mut c = self.config.flags as u32; // cc:86 (uint8 -> uint32 widening)
        mix(&mut a, &mut b, &mut c); // cc:88 `mix(a,b,c);`
        a = a.wrapping_add(self.base.hash()); // cc:89 `a += IpsOption::hash();` (C uint32 wrap)
        mix(&mut a, &mut b, &mut c); // cc:91 `mix(a,b,c);` — the SECOND pass
        finalize(&mut a, &mut b, &mut c); // cc:92 `finalize(a,b,c);`
        c // cc:94 `return c;`
    }

    /// cc:97-:114 `bool Base64DecodeOption::operator==(const IpsOption& ips)
    /// const` — the base name gate (cc:99) + the compound
    /// bytes_to_decode/offset/flags equality (cc:106-:109).
    pub fn option_eq(&self, ips: &IpsOption, rhs_config: &Base64DecodeData) -> bool {
        if !self.base.option_eq(ips) {
            // cc:99-:100 `if ( !IpsOption::operator==(ips) ) return false;`
            return false;
        }
        // cc:106-:109 the compound equality (left = self.config, right = rhs).
        (self.config.bytes_to_decode == rhs_config.bytes_to_decode)
            && (self.config.offset == rhs_config.offset)
            && (self.config.flags == rhs_config.flags)
    }

    /// cc:69-:70 `bool is_relative() override { return config.flags &
    /// BASE64DECODE_RELATIVE_FLAG; }` — the THIRD is_relative override of the
    /// fleet (rows ber_skip/so carried the first two); rides the stored flag,
    /// NOT a constant true.
    pub fn is_relative(&self) -> bool {
        self.config.flags & BASE64DECODE_RELATIVE_FLAG != 0
    }

    /// cc:116-:166 `IpsOption::EvalStatus Base64DecodeOption::eval(Cursor& c,
    /// Packet* p)` — the FIRST eval of the fleet to acquire the DETECTION
    /// alt-buffer + unfold + base64-decode. The cc:118 RuleProfile seat is a
    /// presence cite (the profiler layer is data-free, 18a posture; the cc:39
    /// thread-local is NEVER forked). The cc:119 acquire_alt_buffer leg rides
    /// the cited Base64EvalReadFace (the DetectionEngine instance is NOT
    /// landed, KNOWN DEVIATIONS :642). The cc:143 snort_alloc(DECODE_BLEN) +
    /// cc:148/cc:160/cc:164 snort_free pair rides an owned stack Vec
    /// (no landed snort_alloc owner). The cc:146 sf_unfold_header + cc:157
    /// sf_base64decode legs ride the landed util_unfold + mime::decode_b64
    /// faces.
    pub fn eval(&self, c: &mut Cursor, p: &mut Base64EvalReadFace) -> EvalStatus {
        // cc:118 `RuleProfile profile(base64PerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:39 thread-local has no
        // owner), rides as a no-op cite.
        // cc:119 `DataBuffer& base64_decode_buffer =
        // DetectionEngine::acquire_alt_buffer(p);` — the alt-buffer seat
        // (ground detection_engine.h :148-:157 over p->context->alt_data;
        // the landed de_acquire_alt_buffer, detection_engine.rs :1467).
        // cc:120 `base64_decode_buffer.len = 0;` — the len reset leg.
        p.alt_len = 0;

        let idx = &self.config;
        // cc:123-:124 the start_ptr + size legs. The ground reads
        // c.start()/c.length() (relative, cc:128-:129) OR c.buffer()/c.size()
        // (absolute, cc:133-:134); the landed Cursor faces carry the bytes +
        // offset (cursor.rs :76-:93), so the leg rides the cursor buffer slice.
        let (start_off, size): (usize, usize) = if idx.flags & BASE64DECODE_RELATIVE_FLAG != 0 {
            // cc:126-:129 relative: start_ptr = c.start(); size = c.length();
            (c.start(), c.length())
        } else {
            // cc:131-:134 absolute: start_ptr = c.buffer(); size = c.size();
            (0, c.size())
        };

        // cc:137-:138 `if ( idx->offset >= size ) return NO_MATCH;`
        if (idx.offset as usize) >= size {
            return EvalStatus::NoMatch;
        }

        // cc:140-:141 `start_ptr += idx->offset; size -= idx->offset;`
        let start_off = start_off + idx.offset as usize;
        let size = size - idx.offset as usize;

        // cc:143 `uint8_t* base64_buf = (uint8_t*)snort_alloc(DECODE_BLEN);`
        // + cc:148/cc:160/cc:164 `snort_free(base64_buf);` — the snort_alloc/
        // snort_free pair has NO landed Rust owner; the landed face owns the
        // DECODE_BLEN scratch as a stack Vec (the zero face == the C
        // uninitialized buffer the unfold immediately overwrites).
        let mut base64_buf = vec![0u8; DECODE_BLEN];
        // cc:144 `uint32_t base64_size = 0;` — the unfold out-param rides
        // straight into `base64_size` (cc:151 `base64_size = unfolded;`);
        // the zero-init leg is dead under the Rust return shape, so the
        // binding is taken from the unfold return (the C init rides as a
        // cite).

        // cc:146-:150 `if (sf_unfold_header(start_ptr, size, base64_buf,
        // DECODE_BLEN, &base64_size, 0, nullptr) != 0) { snort_free; return
        // NO_MATCH; }` — the landed 4-arg face (util_unfold.rs :14) rides
        // the slice bounds for the explicit sizes; the ground `&base64_size`
        // out-param rides the landed return's u32 leg; the cc:146 `0` flags
        // ride trim_spaces=false + folded=None.
        let (unfold_rc, unfolded) = sf_unfold_header(
            &c.buffer()[start_off..start_off + size],
            &mut base64_buf,
            false, // cc:146 flags arg 0 (no trim_spaces)
            None,  // cc:146 folded arg nullptr
        );
        if unfold_rc != 0 {
            // cc:148-:149 `snort_free(base64_buf); return NO_MATCH;`
            return EvalStatus::NoMatch;
        }
        // cc:151 `base64_size = unfolded;` — the unfold out-param face.
        let mut base64_size: u32 = unfolded;

        // cc:152-:155 `if (idx->bytes_to_decode && (base64_size >
        // idx->bytes_to_decode)) base64_size = idx->bytes_to_decode;`
        if idx.bytes_to_decode != 0 && base64_size > idx.bytes_to_decode {
            base64_size = idx.bytes_to_decode;
        }

        // cc:157-:162 `if (sf_base64decode(base64_buf, base64_size,
        // base64_decode_buffer.data, base64_decode_buffer.decode_blen,
        // &base64_decode_buffer.len) != 0) { snort_free; return NO_MATCH; }`
        // — the landed mime::decode_b64::sf_base64decode (decode_b64.rs)
        // returns (error, bytes_written); the outbuf is the read face's
        // alt_buf (the cc:119 acquire seat), bounded by decode_blen
        // (DECODE_BLEN).
        let out_len = base64_size as usize;
        if p.alt_buf.len() < out_len {
            p.alt_buf.resize(out_len, 0);
        }
        let (dec_rc, written) = sf_base64decode(
            &base64_buf[..base64_size as usize],
            base64_size,
            &mut p.alt_buf[..out_len],
            DECODE_BLEN as u32,
        );
        if dec_rc != 0 {
            // cc:160-:161 `snort_free(base64_buf); return NO_MATCH;`
            return EvalStatus::NoMatch;
        }
        p.alt_len = written; // cc:158 `&base64_decode_buffer.len` out-param

        EvalStatus::Match // cc:165 `return MATCH;`
    }
}

// ============================================================================
// cc:172-:184 `static const Parameter s_params[]` — the bytes/offset/
// relative trio over the PT_MAX sentinel. NOTE the cc:174/cc:177 PT_INT
// ranges "1:max32"/"0:max32" + the cc:180 PT_IMPLIED relative — the landed
// Parameter face (parameter.rs :36-:42) carries NO range/help seat (the
// range/help slots ride as cites; the row-46 ipopts/ip_proto posture). The
// PT_IMPLIED relative (cc:180) IS representable (parameter.rs :28 PtImplied).
// ============================================================================

/// cc:172-:184 the s_params trio + PT_MAX sentinel.
pub static BASE64_S_PARAMS: &[Parameter] = &[
    // cc:174-:175 `{ "bytes", Parameter::PT_INT, "1:max32", nullptr,
    // "number of base64 encoded bytes to decode" }` — the range "1:max32"
    // + help ride as cites (the landed Parameter has no range/help seat).
    Parameter {
        name: Some("bytes"),
        ptype: PtType::PtInt,
        deflt: None,
    },
    // cc:177-:178 `{ "offset", Parameter::PT_INT, "0:max32", "0",
    // "bytes past start of buffer to start decoding" }`.
    Parameter {
        name: Some("offset"),
        ptype: PtType::PtInt,
        deflt: Some("0"),
    },
    // cc:180-:181 `{ "relative", Parameter::PT_IMPLIED, nullptr, nullptr,
    // "apply offset to cursor instead of start of buffer" }` — the PT_IMPLIED
    // arm (parameter.rs :28 PtImplied), NO default.
    Parameter {
        name: Some("relative"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    // cc:183 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`.
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:186-:202 `class B64DecodeModule : public Module` — the embedded-base
// face (the 19a posture). The ground `B64DecodeModule() : Module(s_name,
// s_help, s_params)` (cc:189) rides Module::new_params; the cc:201
// `Base64DecodeData data = {};` member is the begin()/set() write seat /
// ctor read seat.
// ============================================================================

pub struct B64DecodeModule {
    base: Module,
    /// cc:201 `Base64DecodeData data = {};` — the begin()/set() write seat
    /// the base64_decode_ctor reads (the resolved bytes/offset/flags the
    /// option's config copies).
    pub data: Base64DecodeData,
}

impl B64DecodeModule {
    /// cc:189 `B64DecodeModule() : Module(s_name, s_help, s_params) { }` —
    /// the ground ctor over the three statics; cc:201 `data`
    /// default-constructs to the Base64DecodeData Default (all zero — the
    /// cc:206 memset zero face).
    pub fn new() -> B64DecodeModule {
        B64DecodeModule {
            base: Module::new_params(BASE64_S_NAME, BASE64_S_HELP, Some(BASE64_S_PARAMS), false),
            data: Base64DecodeData::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:204-:208 `bool B64DecodeModule::begin(const char*, int,
    /// SnortConfig*) { memset(&data, 0, sizeof(data)); return true; }` —
    /// the ground RESETS the struct member on each rule begin. The landed
    /// face rides the Default (the memset zero face ==
    /// Base64DecodeData::default()).
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data = Base64DecodeData::default(); // cc:206 `memset(&data, 0, sizeof(data));`
        true // cc:207 `return true;`
    }

    /// cc:210-:222 `bool B64DecodeModule::set(const char*, Value& v,
    /// SnortConfig*)` — bytes rides v.get_uint32() (cc:212-:213); offset
    /// rides v.get_uint32() (cc:215-:216); relative ORs the
    /// BASE64DECODE_RELATIVE_FLAG (cc:218-:219). The ground returns true on
    /// every arm (cc:221).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        if v.is("bytes") {
            // cc:212-:213 `if ( v.is("bytes") ) data.bytes_to_decode =
            // v.get_uint32();`
            self.data.bytes_to_decode = v.get_uint32();
        } else if v.is("offset") {
            // cc:215-:216 `else if ( v.is("offset") ) data.offset =
            // v.get_uint32();`
            self.data.offset = v.get_uint32();
        } else if v.is("relative") {
            // cc:218-:219 `else if ( v.is("relative") ) data.flags |=
            // BASE64DECODE_RELATIVE_FLAG;`
            self.data.flags |= BASE64DECODE_RELATIVE_FLAG;
        }
        true // cc:221 `return true;`
    }
}

impl Default for B64DecodeModule {
    fn default() -> Self {
        B64DecodeModule::new()
    }
}

impl ModuleVirt for B64DecodeModule {
    /// cc:197-:198 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:194-:195 `ProfileStats* get_profile() const override { return
    /// &base64PerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:39 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:39 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE (the row-47 rpc posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:191-:192 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:201 member,
    // and the landed ModuleVirt::set is a &self face that CANNOT carry a
    // mutable write (sfdaq_module.rs :204 law; the cd_mpls.rs :266
    // precedent). Both write seats ride the INHERENT faces above — the trait
    // defaults are never reached by the base64 write path.
}

// ============================================================================
// cc:228-:247 `static Module* mod_ctor()` / `mod_dtor()` /
// `base64_decode_ctor()` / `base64_decode_dtor()`.
// ============================================================================

/// cc:228-:231 `static Module* mod_ctor() { return new B64DecodeModule; }`.
pub fn mod_ctor() -> B64DecodeModule {
    B64DecodeModule::new() // cc:230 `return new B64DecodeModule;`
}

/// cc:233-:236 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: B64DecodeModule) {}

/// cc:238-:242 `static IpsOption* base64_decode_ctor(Module* p, IpsInfo&)`
/// — the option ctor. The ground cc:240 `const B64DecodeModule* m =
/// static_cast<...>(p);` then cc:241 `return new Base64DecodeOption(m->
/// data);` — the ctor copies the module's struct seat. The ground has NO
/// null gate — the ctor ALWAYS produces an option.
pub fn base64_decode_ctor(m: &B64DecodeModule) -> Base64DecodeOption {
    Base64DecodeOption::new(m.data) // cc:241 `return new Base64DecodeOption(m->data);`
}

/// cc:244-:247 `static void base64_decode_dtor(IpsOption* p) { delete p; }`
/// — the delete face; rides the record's dtor=true presence slot.
pub fn base64_decode_dtor(_opt: Base64DecodeOption) {}

// ============================================================================
// cc:249-:272 `static const IpsApi base64_decode_api` — the FIRST of the
// TWO records. opt_type DETECTION (cc:263), `-1` max_per_rule (cc:264 — the
// row-47 rpc FIRST-negative-seat posture), protos 0 (cc:264 `0,`).
// ============================================================================

/// cc:249-:272 the base64_decode_api record — the FORTY-EIGHTH IpsApiRecord
/// instance (first of two).
pub static BASE64_DECODE_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION, // cc:252 `PT_IPS_OPTION,` = 3
    size: IPSAPI_SIZEOF_IPS_API, // cc:253 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION, // cc:254 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0, // cc:255 `0,`
    features: PLUGIN_SO_RELOAD, // cc:256 `PLUGIN_SO_RELOAD,` = 0x1
    options: 0, // cc:257 `API_OPTIONS,` = 0 (codec.rs :433)
    name: BASE64_S_NAME, // cc:258 `s_name,` = "base64_decode"
    help: BASE64_S_HELP, // cc:259 `s_help,`
    mod_ctor: true, // cc:260 `mod_ctor,`
    mod_dtor: true, // cc:261 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:263 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1, // cc:264 `-1,` — the row-47 rpc negative seat (unlimited)
    protos: PROTO_BIT__NONE, // cc:264 `0,` — no protocol gate
    pinit: false, // cc:265-:268 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true, // cc:269 `base64_decode_ctor,`
    dtor: true, // cc:270 `base64_decode_dtor,`
    verify: false, // cc:271 `nullptr`
};

// ============================================================================
// cc:278 `#define s_data_name "base64_data"` + cc:279 `#define s_data_help
// "set detection cursor to decoded Base64 data"`.
// ============================================================================

/// cc:278 `#define s_data_name "base64_data"`.
pub const BASE64_DATA_NAME: &str = "base64_data";
/// cc:279 `#define s_data_help "set detection cursor to decoded Base64
/// data"`.
pub const BASE64_DATA_HELP: &str = "set detection cursor to decoded Base64 data";

// ============================================================================
// cc:281-:290 `class Base64DataOption : public IpsOption` — the
// parameter-less cursor-setter option. The cc:284 ctor uses the 1-arg
// IpsOption(s_data_name) base; the cc:286-:287 get_cursor_type override
// returns CAT_SET_OTHER.
// ============================================================================

pub struct Base64DataOption {
    /// cc:284 `IpsOption(s_data_name)` — the base option (name=base64_data,
    /// type=OTHER the 1-arg IpsOption default).
    base: IpsOption,
}

impl Base64DataOption {
    /// cc:284 `Base64DataOption() : IpsOption(s_data_name) { }` — the ground
    /// ctor; the 1-arg IpsOption base uses the RULE_OPTION_TYPE_OTHER
    /// default (ips_option.h :158).
    pub fn new() -> Base64DataOption {
        Base64DataOption {
            base: IpsOption::new(BASE64_DATA_NAME, OptionType::Other),
        }
    }
}

impl Default for Base64DataOption {
    fn default() -> Self {
        Base64DataOption::new()
    }
}

impl Base64DataOption {

    /// the base IpsOption face accessor (the row-45 ip_proto posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:286-:287 `CursorActionType get_cursor_type() const override {
    /// return CAT_SET_OTHER; }` — the cursor type RETURNS to CAT_SET_OTHER
    /// (the 19z/20b/21b buffer-setter posture).
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatSetOther
    }

    /// cc:292-:303 `IpsOption::EvalStatus Base64DataOption::eval(Cursor& c,
    /// Packet* p)` — the SECOND packet-runtime eval of the fleet to read the
    /// alt-buffer. The cc:294 RuleProfile seat is a presence cite (18a
    /// posture). The cc:295 get_alt_buffer leg rides the cited
    /// Base64EvalReadFace (the DetectionEngine instance is NOT landed,
    /// KNOWN DEVIATIONS :642). The cc:297-:298 `!len` gate returns NO_MATCH
    /// on an empty decode; the cc:300 `c.set(s_data_name, data, len)` rides
    /// the landed 3-arg Cursor::set (cursor.rs :48; the ground 3-arg
    /// cursor.h :86 takes ext=false default).
    pub fn eval(&self, c: &mut Cursor, p: &Base64EvalReadFace) -> EvalStatus {
        // cc:294 `RuleProfile profile(base64PerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:39 thread-local has no
        // owner), rides as a no-op cite.
        // cc:295 `const DataPointer& base64_decode_buffer =
        // DetectionEngine::get_alt_buffer(p);` — the alt-buffer read seat
        // (ground detection_engine.h :140-:146 over p->context->alt_data;
        // the landed de_get_alt_buffer, detection_engine.rs :1452).
        // cc:297-:298 `if ( !base64_decode_buffer.len ) return NO_MATCH;`
        if p.alt_len == 0 {
            return EvalStatus::NoMatch;
        }
        // cc:300 `c.set(s_data_name, base64_decode_buffer.data,
        // base64_decode_buffer.len);` — the 3-arg set (cursor.h :86, ext=
        // false default); the landed Cursor::set (cursor.rs :48) carries n
        // via the slice.
        c.set(BASE64_DATA_NAME, &p.alt_buf[..p.alt_len as usize], false);
        EvalStatus::Match // cc:302 `return MATCH;`
    }
}

// ============================================================================
// cc:309-:324 `static IpsOption* base64_data_ctor(Module*, IpsInfo& info)`
// / `base64_data_dtor(IpsOption* p)`. THE FIRST ctor of the fleet gated on
// `IpsOption::has_plugin` (cc:312) with a ParseError throw on the missing-
// plugin arm (cc:314).
// ============================================================================

/// cc:309-:319 `static IpsOption* base64_data_ctor(Module*, IpsInfo& info)`
/// — the option ctor with the cc:312 has_plugin gate. The ground cc:312
/// `if ( !IpsOption::has_plugin(info, "base64_decode") )` throws ParseError
/// (cc:314) + returns nullptr (cc:315); the landed face rides the cited
/// Base64HasPluginFace (the otn_has_plugin verdict, treenodes.cc :75-:90) +
/// a `Messages::parse_error` cite (no throwing ParseError Rust type —
/// messages.rs :214 is the log face) and returns None on the missing-plugin
/// arm.
pub fn base64_data_ctor(info: &IpsInfo, gate: &Base64HasPluginFace) -> Option<Base64DataOption> {
    if !gate.has_base64_decode {
        // cc:312-:316 `if ( !IpsOption::has_plugin(info, "base64_decode") )
        // { ParseError("base64_decode needs to be specified before base64_data
        // in a rule"); return nullptr; }` — the ParseError throw has NO
        // landed Rust owner (messages.rs :214 `parse_error` is the log face,
        // NOT a throwing type), so it rides a cited parse-error leg + returns
        // None (the ground returns nullptr, cc:315).
        let _ = info; // the ground walks info.otn (cc:312); the landed gate face carries the verdict
        None // cc:315 `return nullptr;`
    } else {
        Some(Base64DataOption::new()) // cc:318 `return new Base64DataOption;`
    }
}

/// cc:321-:324 `static void base64_data_dtor(IpsOption* p) { delete p; }` —
/// the delete face; rides the record's dtor=true presence slot.
pub fn base64_data_dtor(_opt: Base64DataOption) {}

// ============================================================================
// cc:326-:349 `static const IpsApi base64_data_api` — the SECOND of the TWO
// records. opt_type DETECTION (cc:340), max_per_rule 0 + protos 0 (cc:341
// `0, 0,`), module ctor/dtor nullptr (cc:337-:338 — the parameter-less
// body).
// ============================================================================

/// cc:326-:349 the base64_data_api record — the FORTY-NINTH IpsApiRecord
/// instance (second of two).
pub static BASE64_DATA_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION, // cc:329 `PT_IPS_OPTION,` = 3
    size: IPSAPI_SIZEOF_IPS_API, // cc:330 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION, // cc:331 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0, // cc:332 `0,`
    features: PLUGIN_SO_RELOAD, // cc:333 `PLUGIN_SO_RELOAD,` = 0x1
    options: 0, // cc:334 `API_OPTIONS,` = 0 (codec.rs :433)
    name: BASE64_DATA_NAME, // cc:335 `s_data_name,` = "base64_data"
    help: BASE64_DATA_HELP, // cc:336 `s_data_help,`
    mod_ctor: false, // cc:337-:338 `nullptr, nullptr` — parameter-less body
    mod_dtor: false,
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:340 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0, // cc:341 `0, 0,` — no limit
    protos: PROTO_BIT__NONE, // cc:341 `0,` — no protocol gate
    pinit: false, // cc:342-:345 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true, // cc:346 `base64_data_ctor,`
    dtor: true, // cc:347 `base64_data_dtor,`
    verify: false, // cc:348 `nullptr`
};

// ============================================================================
// cc:355-:364 the `ips_base64[]` export — THE FIRST TWO-ENTRY IpsApiTable
// of the campaign (the ground cc:356-:364 carries &base64_decode_api.base +
// &base64_data_api.base + nullptr; the landed slice carries the two
// records, the trailing nullptr riding the 18c CodecTable deviation).
// ============================================================================

/// cc:355-:364 the `ips_base64[]` export — the FORTY-EIGHTH IpsApiTable
/// instance (the FIRST TWO-ENTRY table of the campaign).
pub const BASE64_API_TABLE: IpsApiTable = &[&BASE64_DECODE_API, &BASE64_DATA_API];