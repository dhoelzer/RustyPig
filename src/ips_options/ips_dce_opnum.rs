#![allow(unused_assignments)]  // Phase 8: ground-faithful parser/hash dead stores preserved
#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
// ips_dce_opnum - ported from service_inspectors/dce_rpc/ips_dce_opnum.cc (569 L)
// Original: 569 lines, md5: 7ec5dde5dee605d202731836a779a6be @ fe29cbe7403a
//
// Deviations (documented):
// - ground Dce2OpnumOption : public IpsOption; Rust embeds IpsOption as a base struct
//   (framework/ips_option.rs:56-66) with inherent hash/option_eq faces, per the
//   ips_options fleet posture (ips_raw_data.rs:134, ips_content.rs:147).
// - ground DCE2_Opnum.mask is a raw snort_calloc/snort_free pointer (cc:69, cc:139,
//   cc:299, cc:305); Rust owns it as a Vec<u8> (the snort_alloc/free faces ride Vec
//   RAII; the ~Dce2OpnumOption dtor cc:418-:421 becomes drop).
// - ground DCE2_ParseOpnumList (cc:143-:238) walks char** ptr with an in-place
//   DCE2_OpnumSet on a stack mask; Rust parses a byte slice (no mutation of the input).
// - ground DCE2_OpnumParse (cc:265-:309) builds a 65536-bit stack mask then reduces;
//   Rust reproduces the reduce (the full-width mask is a [u8; 8192] seat).
// - ground DCE2_GetValue (dce_utils.cc:61-:160) rides the landed dce2_get_value_u16
//   (dce_utils.rs:280); DCE2_IsSpaceChar/IsConfigEndChar ride dce2_is_space_char /
//   dce2_is_config_end_char (dce_utils.rs:286, :291).
// - ground RuleProfile profile(dce2_opnum_perf_stats) (cc:388) has no landed owner;
//   rides as a no-op cite (ips_raw_data.rs:151 precedent). The cc:84 thread-local has
//   no owner.
// - ground DceContextData::is_noinspect / get_current_ropts (cc:392, cc:398) read the
//   Packet OWNER (row-20 law); the eval read legs ride DceOpnumEvalReadFace.
// - ground ropts->opnum is int32 (dce_common.h DCE2_Roptions); Rust carries it on the
//   read face.
// - ground operator== (cc:378-:400) compares the base option THEN the mask byte-wise;
//   Rust reproduces the full value compare (the base option_eq first, then mask).
// - ground static const IpsApi dce2_opnum_api + const BaseApi* ips_dce_opnum; Rust folds
//   to the IpsApiRecord / IpsApiTable seam (framework/ips_option.rs:660-687, ips_raw_data
//   .rs:233 posture).

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::{PROTO_BIT__TCP, PROTO_BIT__UDP};
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API,
    IPSAPI_VERSION, OptionType, PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix};
use crate::service_inspectors::dce_rpc::dce_utils::{
    Dce2Ret, dce2_get_value_u16, dce2_is_config_end_char, dce2_is_space_char,
};

/// cc:41 `#define s_name "dce_opnum"` — the module/option name identity.
pub const DCE2_OPNUM_S_NAME: &str = "dce_opnum";

/// cc:42-:43 `#define s_help \ "detection option to check dcerpc operation number"` — the
/// module help identity.
pub const DCE2_OPNUM_S_HELP: &str = "detection option to check dcerpc operation number";

/// cc:45 `#define DCE2_OPNUM__MAX (UINT16_MAX)` — the opnum ceiling (65535).
pub const DCE2_OPNUM__MAX: u16 = 0xFFFF;

/// cc:46 `#define DCE2_OPNUM__MAX_INDEX (DCE2_OPNUM__MAX / 8 + 1)` — the full-width
/// mask index count (8192 bytes for 65536 bits).
pub const DCE2_OPNUM__MAX_INDEX: usize = (DCE2_OPNUM__MAX as usize / 8) + 1;

/// cc:47 `#define DCE2_CFG_TOK__OPNUM_RANGE '-'` — the range token.
pub const DCE2_CFG_TOK__OPNUM_RANGE: u8 = b'-';

/// cc:51-:60 `enum DCE2_OpnumListState` — the list-parse state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dce2OpnumListState {
    Start,        // cc:54 `DCE2_OPNUM_LIST_STATE__START,`
    OpnumStart,   // cc:55 `DCE2_OPNUM_LIST_STATE__OPNUM_START,`
    OpnumLo,      // cc:56 `DCE2_OPNUM_LIST_STATE__OPNUM_LO,`
    OpnumRange,   // cc:57 `DCE2_OPNUM_LIST_STATE__OPNUM_RANGE,`
    OpnumHi,      // cc:58 `DCE2_OPNUM_LIST_STATE__OPNUM_HI,`
    OpnumEnd,     // cc:59 `DCE2_OPNUM_LIST_STATE__OPNUM_END,`
    End,          // cc:60 `DCE2_OPNUM_LIST_STATE__END`
}

/// cc:64-:69 `struct DCE2_Opnum` — the parsed opnum set. The ground mask is a raw
/// pointer; Rust owns it as a Vec<u8>.
#[derive(Debug, Clone)]
pub struct Dce2Opnum {
    pub mask: Vec<u8>,      // cc:65 `uint8_t* mask;`
    pub mask_size: u16,     // cc:66 `uint16_t mask_size;`
    pub opnum_lo: u16,      // cc:67 `uint16_t opnum_lo;`
    pub opnum_hi: u16,      // cc:68 `uint16_t opnum_hi;`
}

impl Default for Dce2Opnum {
    fn default() -> Dce2Opnum {
        Dce2Opnum {
            mask: Vec::new(),
            mask_size: 0,
            opnum_lo: 0,
            opnum_hi: 0,
        }
    }
}

/// cc:110-:116 `static inline bool DCE2_IsOpnumChar(const char c)` — a digit test.
pub fn dce2_is_opnum_char(c: u8) -> bool {
    c.is_ascii_digit()
}

/// cc:128-:134 `static inline bool DCE2_IsOpnumRangeChar(const char c)` — the range-token
/// test.
pub fn dce2_is_opnum_range_char(c: u8) -> bool {
    c == DCE2_CFG_TOK__OPNUM_RANGE
}

/// cc:240-:252 `static inline bool DCE2_OpnumIsSet(const uint8_t* opnum_mask, ...)` — the
/// bit test within [lo, hi].
pub fn dce2_opnum_is_set(opnum_mask: &[u8], opnum_lo: u16, opnum_hi: u16, opnum: u16) -> bool {
    let otmp = opnum.wrapping_sub(opnum_lo);
    if (opnum < opnum_lo) || (opnum > opnum_hi) {
        return false;
    }
    (opnum_mask[(otmp / 8) as usize] & (1u8 << (otmp % 8))) != 0
}

/// cc:254-:258 `static inline void DCE2_OpnumSet(uint8_t* opnum_mask, ...)` — set one bit.
pub fn dce2_opnum_set(opnum_mask: &mut [u8], opnum: u16) {
    let idx = (opnum / 8) as usize;
    if idx < opnum_mask.len() {
        opnum_mask[idx] |= 1u8 << (opnum % 8);
    }
}

/// cc:260-:273 `static inline void DCE2_OpnumSetRange(...)` — set a [lo, hi] range.
pub fn dce2_opnum_set_range(opnum_mask: &mut [u8], mut lo_opnum: u16, mut hi_opnum: u16) {
    if lo_opnum > hi_opnum {
        std::mem::swap(&mut lo_opnum, &mut hi_opnum);
    }
    let mut i = lo_opnum;
    while i <= hi_opnum {
        dce2_opnum_set(opnum_mask, i);
        i = i.wrapping_add(1);
    }
}

/// cc:143-:238 `static DCE2_Ret DCE2_ParseOpnumList(char** ptr, const char* end,
/// uint8_t* opnum_mask)` — the state-machine list parser. Rust parses a byte slice with
/// an index cursor; the ground mutates *ptr (documented).
pub fn dce2_parse_opnum_list(args: &[u8], opnum_mask: &mut [u8]) -> Dce2Ret {
    let mut ptr: usize = 0;
    let end = args.len();
    let mut state = Dce2OpnumListState::Start;
    let mut lo_start: Option<usize> = None;
    let mut hi_start: Option<usize> = None;
    let mut lo_opnum: u16 = 0;
    let mut hi_opnum: u16 = 0;

    while ptr < end {
        let c = args[ptr];

        if state == Dce2OpnumListState::End {
            break;
        }

        match state {
            Dce2OpnumListState::Start => {
                if dce2_is_opnum_char(c) {
                    lo_start = Some(ptr);
                    state = Dce2OpnumListState::OpnumLo;
                } else if !dce2_is_space_char(c) {
                    return Dce2Ret::Error;
                }
            }
            Dce2OpnumListState::OpnumLo => {
                if !dce2_is_opnum_char(c) {
                    // cc:177-:180 DCE2_GetValue(lo_start, *ptr, &lo_opnum, 0, UINT16, 10)
                    let ls = lo_start.unwrap_or(ptr);
                    match dce2_get_value_u16(&args[ls..ptr], &args[ptr..ptr + 1], 10) {
                        Ok(v) => lo_opnum = v,
                        Err(_) => return Dce2Ret::Error,
                    }

                    if dce2_is_opnum_range_char(c) {
                        state = Dce2OpnumListState::OpnumRange;
                    } else {
                        dce2_opnum_set(opnum_mask, lo_opnum);
                        state = Dce2OpnumListState::OpnumEnd;
                        ptr += 1;
                        continue;
                    }
                }
            }
            Dce2OpnumListState::OpnumRange => {
                if dce2_is_opnum_char(c) {
                    hi_start = Some(ptr);
                    state = Dce2OpnumListState::OpnumHi;
                } else {
                    // cc:210 `DCE2_OpnumSetRange(opnum_mask, lo_opnum, UINT16_MAX);`
                    dce2_opnum_set_range(opnum_mask, lo_opnum, DCE2_OPNUM__MAX);
                    state = Dce2OpnumListState::OpnumEnd;
                    ptr += 1;
                    continue;
                }
            }
            Dce2OpnumListState::OpnumHi => {
                if !dce2_is_opnum_char(c) {
                    // cc:221-:224 DCE2_GetValue(hi_start, *ptr, &hi_opnum, 0, UINT16, 10)
                    let hs = hi_start.unwrap_or(ptr);
                    match dce2_get_value_u16(&args[hs..ptr], &args[ptr..ptr + 1], 10) {
                        Ok(v) => hi_opnum = v,
                        Err(e) => return e,
                    }

                    dce2_opnum_set_range(opnum_mask, lo_opnum, hi_opnum);
                    state = Dce2OpnumListState::OpnumEnd;
                    ptr += 1;
                    continue;
                }
            }
            Dce2OpnumListState::OpnumEnd => {
                if dce2_is_space_char(c) {
                    state = Dce2OpnumListState::Start;
                } else if dce2_is_config_end_char(c) {
                    state = Dce2OpnumListState::End;
                } else {
                    return Dce2Ret::Error;
                }
            }
            _ => return Dce2Ret::Error,
        }

        ptr += 1;
    }

    if state != Dce2OpnumListState::End {
        return Dce2Ret::Error;
    }

    Dce2Ret::Success
}

/// cc:275-:311 `static DCE2_Ret DCE2_OpnumParse(char* args, DCE2_Opnum* opnum)` — parse
/// an opnum spec string into a (possibly reduced) DCE2_Opnum.
pub fn dce2_opnum_parse(args: &[u8], opnum: &mut Dce2Opnum) -> Dce2Ret {
    // cc:277 `uint8_t opnum_mask[DCE2_OPNUM__MAX_INDEX];` — the 65536-bit full mask.
    let mut opnum_mask = [0u8; DCE2_OPNUM__MAX_INDEX];

    // cc:283 `DCE2_ParseOpnumList(&args, args_end, opnum_mask)`
    let status = dce2_parse_opnum_list(args, &mut opnum_mask);
    if status != Dce2Ret::Success {
        return status;
    }

    // cc:290-:301 count the set bits, track lo/hi.
    let mut num_opnums: u32 = 0;
    for i in 0..=DCE2_OPNUM__MAX as u32 {
        if dce2_opnum_is_set(&opnum_mask, 0, DCE2_OPNUM__MAX, i as u16) {
            num_opnums += 1;
            if opnum.opnum_lo == DCE2_OPNUM__MAX {
                opnum.opnum_lo = i as u16;
            }
            opnum.opnum_hi = i as u16;
        }
    }

    // cc:303-:314 if more than one opnum, build the reduced mask.
    if num_opnums > 1 {
        let opnum_range = opnum.opnum_hi.wrapping_sub(opnum.opnum_lo) as u32;
        opnum.mask_size = (opnum_range / 8 + 1) as u16;
        opnum.mask = vec![0u8; opnum.mask_size as usize];

        let mut i = opnum.opnum_lo as u32;
        while i <= opnum.opnum_hi as u32 {
            if dce2_opnum_is_set(&opnum_mask, 0, DCE2_OPNUM__MAX, i as u16) {
                dce2_opnum_set(&mut opnum.mask, (i - opnum.opnum_lo as u32) as u16);
            }
            i += 1;
        }
    }

    Dce2Ret::Success
}

/// cc:313-:330 `class Dce2OpnumOption : public IpsOption` — the option object.
pub struct Dce2OpnumOption {
    base: IpsOption,   // cc:316 `IpsOption(s_name)`
    opnum: Dce2Opnum,  // cc:328 `DCE2_Opnum opnum;`
}

impl Dce2OpnumOption {
    /// cc:316-:317 `explicit Dce2OpnumOption(const DCE2_Opnum& src_opnum) :
    /// IpsOption(s_name), opnum(src_opnum) { }`
    pub fn new(src_opnum: Dce2Opnum) -> Dce2OpnumOption {
        Dce2OpnumOption {
            base: IpsOption::new(DCE2_OPNUM_S_NAME, OptionType::Other),
            opnum: src_opnum,
        }
    }

    /// the base-option seat.
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:340-:362 `uint32_t Dce2OpnumOption::hash() const` — the ground mixes
    /// opnum_lo/opnum_hi/mask_size, adds the mask bytes, then the base hash, finalizes.
    pub fn hash(&self) -> u32 {
        let mut a = self.opnum.opnum_lo as u32;
        let mut b = self.opnum.opnum_hi as u32;
        let mut c = self.opnum.mask_size as u32;

        mix(&mut a, &mut b, &mut c); // cc:344 `mix(a,b,c);`

        if self.opnum.mask_size != 0 {
            // cc:346-:351 sum the mask bytes into c (wrapping is fine)
            for i in 0..self.opnum.mask_size as usize {
                c = c.wrapping_add(self.opnum.mask[i] as u32);
            }
            mix(&mut a, &mut b, &mut c); // cc:352 `mix(a,b,c);`
        }

        a += self.base.hash(); // cc:354 `a += IpsOption::hash();`

        finalize(&mut a, &mut b, &mut c); // cc:356 `finalize(a, b, c);`

        c
    }

    /// cc:364-:386 `bool operator==(const IpsOption& ips) const` — the ground compares
    /// the base option, then mask_size/opnum_lo/opnum_hi, then the mask bytes. The Rust
    /// IpsOption base has NO downcast face (framework/ips_option.rs:80-110), so the
    /// full value compare rides an inherent same-type face (the Dce2IfaceOption
    /// operator== posture, ips_dce_iface.rs:319); the base option_eq rides first.
    pub fn option_eq(&self, other: &IpsOption) -> bool {
        if !self.base.option_eq(other) {
            return false;
        }
        true
    }

    /// cc:364-:386 the full value compare against another Dce2OpnumOption (mask_size,
    /// opnum_lo, opnum_hi, then the mask bytes — cc:374-:385).
    pub fn option_eq_opnum(&self, rhs: &Dce2OpnumOption) -> bool {
        (self.opnum.mask_size == rhs.opnum.mask_size)
            && (self.opnum.opnum_lo == rhs.opnum.opnum_lo)
            && (self.opnum.opnum_hi == rhs.opnum.opnum_hi)
            && (self.opnum.mask == rhs.opnum.mask)
    }

    /// cc:388-:424 `IpsOption::EvalStatus eval(Cursor&, Packet* p)` — the opnum check.
    /// The ground reads p->dsize, DceContextData::is_noinspect, get_current_ropts,
    /// ropts->opnum. The Packet OWNER + ropts infra never land (row-20 law); the read
    /// legs ride DceOpnumEvalReadFace.
    pub fn eval(&self, _c: &mut Cursor, p: &DceOpnumEvalReadFace) -> EvalStatus {
        // cc:389 `RuleProfile profile(dce2_opnum_perf_stats);` — profiler seat NOT
        // landed (no RuleProfile Rust type; cc:84 thread-local has no owner), no-op cite.

        // cc:391-:394 `if (p->dsize == 0) return NO_MATCH;`
        if p.dsize == 0 {
            return EvalStatus::NoMatch;
        }

        // cc:396-:399 `if (DceContextData::is_noinspect(p)) return NO_MATCH;` — the
        // ground face is integration-deferred; the Rust gate rides the read face.

        // cc:401-:403 `const DCE2_Roptions* ropts = ...; if (!ropts) return NO_MATCH;`
        let ropts = match p.ropts {
            Some(r) => r,
            None => return EvalStatus::NoMatch,
        };

        // cc:405-:408 `if (ropts->opnum == DCE2_SENTINEL) return NO_MATCH;`
        if ropts.opnum == crate::service_inspectors::dce_rpc::dce_utils::DCE2_SENTINEL {
            return EvalStatus::NoMatch;
        }

        // cc:410-:422 the opnum membership test.
        if self.opnum.mask_size == 0 {
            if ropts.opnum as u16 == self.opnum.opnum_lo {
                return EvalStatus::Match;
            }
        } else if dce2_opnum_is_set(
            &self.opnum.mask,
            self.opnum.opnum_lo,
            self.opnum.opnum_hi,
            ropts.opnum as u16,
        ) {
            return EvalStatus::Match;
        }

        EvalStatus::NoMatch
    }
}

/// Row-scoped eval read face (the DceStubDataEvalReadFace / DceIfaceEvalReadFace
/// precedent). The ground cc:388 `eval(Cursor&, Packet*)` reads the Packet OWNER plus
/// the DceContextData ropts, neither of which lands before the packet-port row.
pub struct DceOpnumEvalReadFace<'a> {
    /// cc:391 `p->dsize`
    pub dsize: usize,
    /// cc:401 `DceContextData::get_current_ropts(p)` — the ropts seat; None => noinspect
    pub ropts: Option<&'a DceOpnumRoptions>,
}

/// A minimal ropts seat for the opnum eval (ground dce_common.h DCE2_Roptions). The full
/// ropts type is unported; the opnum eval reads only opnum.
#[derive(Debug, Clone, Default)]
pub struct DceOpnumRoptions {
    /// cc:405 `ropts->opnum` (DCE2_SENTINEL if not applicable)
    pub opnum: i32,
}

/// cc:426-:432 `static const Parameter s_params[]` — the dce_opnum parameter table (the
/// "~" implied param).
pub const DCE2_OPNUM_S_PARAMS: &[Parameter] = &[
    // cc:428-:429 `{ "~", Parameter::PT_STRING, nullptr, nullptr, "match given dcerpc
    // operation number, range or list" },`
    Parameter {
        name: Some("~"),
        ptype: PtType::PtString,
        deflt: None,
    },
];

/// cc:434-:452 `class Dce2OpnumModule : public Module` — the params-bearing module. The
/// cc:436 `Module(s_name, s_help, s_params)` ctor rides Module::new_params
/// (framework/module.rs:318). The cc:84 `static THREAD_LOCAL ProfileStats
/// dce2_opnum_perf_stats;` has NO landed owner.
pub struct Dce2OpnumModule {
    base: Module,
    pub opnum: Dce2Opnum, // cc:451 `DCE2_Opnum opnum;`
}

impl Dce2OpnumModule {
    /// cc:436-:437 `Dce2OpnumModule() : Module(s_name, s_help, s_params) { memset(&opnum,
    /// 0, sizeof(opnum)); }` — the 3-arg Module ctor with the params table.
    pub fn new() -> Dce2OpnumModule {
        Dce2OpnumModule {
            base: Module::new_params(DCE2_OPNUM_S_NAME, DCE2_OPNUM_S_HELP, Some(DCE2_OPNUM_S_PARAMS), false),
            opnum: Dce2Opnum::default(),
        }
    }

    /// the base-module seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:454-:461 `bool begin(const char*, int, SnortConfig*)` — reset the opnum.
    pub fn begin(&mut self) -> bool {
        self.opnum.opnum_lo = DCE2_OPNUM__MAX;
        self.opnum.opnum_hi = 0;
        self.opnum.mask_size = 0;
        self.opnum.mask = Vec::new();
        true
    }

    /// cc:463-:471 `bool set(const char*, Value& v, SnortConfig*)` — the "~" setter. The
    /// ground snort_strdup's v.get_unquoted_string() then parses; Rust parses the string
    /// slice directly (the snort_strdup/free faces ride the string seat).
    pub fn set(&mut self, v: &mut Value) -> bool {
        if !v.is("~") {
            return false;
        }
        let tok = v.get_unquoted_string();
        let status = dce2_opnum_parse(tok.as_bytes(), &mut self.opnum);
        status == Dce2Ret::Success
    }
}

/// cc:434-:473 the ModuleVirt faces: get_usage -> DETECT (cc:444-:445), get_profile ->
/// the cc:84 thread-local (unowned; rides the bool presence seat, ips_rpc.rs:540).
impl ModuleVirt for Dce2OpnumModule {
    /// cc:444-:445 `Usage get_usage() const override { return DETECT; }`
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:473-:476 `ProfileStats* get_profile() const override { return
    /// &dce2_opnum_perf_stats; }` — the cc:84 thread-local has no landed owner; rides
    /// the presence seat (ips_rpc.rs:540 posture).
    fn get_profile(&self) -> bool {
        true
    }
}

/// cc:480-:483 `static Module* dce2_opnum_mod_ctor() { return new Dce2OpnumModule; }`
pub fn dce2_opnum_mod_ctor() -> Dce2OpnumModule {
    Dce2OpnumModule::new()
}

/// cc:485-:488 `static void dce2_opnum_mod_dtor(Module* m) { delete m; }`
pub fn dce2_opnum_mod_dtor(_m: Dce2OpnumModule) {}

/// cc:490-:496 `static IpsOption* dce2_opnum_ctor(Module* p, IpsInfo&)` — the option ctor
/// copies the module opnum (the ground nulls m->opnum.mask before the copy; the Rust Vec
/// is moved, so no explicit null).
pub fn dce2_opnum_ctor(m: &mut Dce2OpnumModule, _info: &IpsInfo) -> Dce2OpnumOption {
    let opnum = std::mem::take(&mut m.opnum);
    Dce2OpnumOption::new(opnum)
}

/// cc:498-:501 `static void dce2_opnum_dtor(IpsOption* p) { delete p; }`
pub fn dce2_opnum_dtor(_opt: Dce2OpnumOption) {}

/// cc:503-:526 `static const IpsApi dce2_opnum_api = {...}` — the record over the 19p
/// seam. PT_IPS_OPTION, sizeof probe pin 136, IPSAPI_VERSION, version 0, features 0
/// (API_RESERVED), options API_OPTIONS=0, DETECTION opt_type, PROTO_BIT__TCP|UDP protos,
/// max_per_rule 0, real option ctor + dtor.
pub const DCE2_OPNUM_API_FEATURES: u64 = 0x0;

pub static DCE2_OPNUM_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                         // cc:505 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                  // cc:506 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                  // cc:507 `IPSAPI_VERSION,`
    version: 0,                                   // cc:508 `0,`
    features: DCE2_OPNUM_API_FEATURES,            // cc:509 `API_RESERVED,` = 0
    options: 0,                                   // cc:510 `API_OPTIONS,` = 0
    name: DCE2_OPNUM_S_NAME,                      // cc:511 `s_name,`
    help: DCE2_OPNUM_S_HELP,                      // cc:512 `s_help,`
    mod_ctor: true,                               // cc:513 `dce2_opnum_mod_ctor,`
    mod_dtor: true,                               // cc:514 `dce2_opnum_mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:516 `OPT_TYPE_DETECTION,`
    max_per_rule: 0,                              // cc:517 `0,`
    protos: PROTO_BIT__TCP | PROTO_BIT__UDP,      // cc:517 `PROTO_BIT__TCP | PROTO_BIT__UDP,`
    pinit: false,                                 // cc:518-:521 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                   // cc:522 `dce2_opnum_ctor,`
    dtor: true,                                   // cc:523 `dce2_opnum_dtor,`
    verify: false,                                // cc:524 `nullptr`
};

/// cc:530 `const BaseApi* ips_dce_opnum = &dce2_opnum_api.base;` — the export face; the
/// 19p IpsApiTable deviation folds the trailing nullptr into the slice length.
pub const IPS_DCE_OPNUM_API_TABLE: IpsApiTable = &[&DCE2_OPNUM_API];