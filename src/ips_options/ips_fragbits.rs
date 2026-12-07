//! Row 51 — the ground `ips_options/ips_fragbits.cc` (451 L, md5
//! `670f3b5fc57a8cd0dc59482a5fbbbe28`, NO ground header — ips_fragbits.h
//! ABSENT) transcribed LITERALLY per the porting law (NEXT.md /
//! ORCHESTRATOR_PROMPT). The IP-fragmentation-flags detection body: checks
//! the DF / MF / RB bits of the IP header for set values. The keyword is
//! "fragbits"; the arguments are D, M, R for DF, MF, RB; the modes are '+',
//! '!', '*' for plus, not, any.
//!
//! Ground faces and their landed posture:
//!   * cc:62 `static THREAD_LOCAL ProfileStats fragBitsPerfStats;` -> no
//!     owner (profiler data-free, 18a posture); the RuleProfile seat at
//!     cc:318 rides a no-op cite; the module get_profile rides the bool seat
//!     (module.rs :218 TRUE==non-null, the id :139 posture).
//!   * cc:66-:114 `class FragBitsData` — a HELPER CLASS (NOT an IpsOption
//!     config seat; the FIRST helper-class data seat of the fleet): the
//!     cc:95 `enum MODE { NORMAL, PLUS, ANY, NOT}` -> FRAGBITS_MODE_* consts;
//!     the cc:97-:100 BITMASK 0xE000 / RESERVED 0x8000 / DONT_FRAG 0x4000 /
//!     MORE_FRAG 0x2000 static consts; the cc:103-:105 PLUS_FLAG '+' /
//!     ANY_FLAG '*' / NOT_FLAG '!' char consts; the cc:112-:113 `uint8_t
//!     mode; uint16_t frag_bits;` private seats.
//!   * cc:72-:76 `reset()` zeroes mode + frag_bits; cc:117-:139 the getters,
//!     the three set_*_bit setters, and the three set_*_mode setters.
//!   * cc:142-:169 `is_match(Packet*)` reads the ip_api off_w_flags u16
//!     (the cc:144 seat), masks it with BITMASK (cc:147), then switches on
//!     get_mode() to dispatch check_normal/check_any/check_plus/check_not
//!     (cc:172-:210).
//!   * cc:213-:261 `parse_fragbits(const char*)` — the letter cascade
//!     ('d'/'D' DF, 'm'/'M' MF, 'r'/'R' RB, '!' NOT, '*' ANY, '+' PLUS) +
//!     the cc:256 default ParseError leg. The ParseError face is UN-LANDED,
//!     so the bad leg rides a presence cite + early return (the row-44/45/
//!     46/49 posture).
//!   * cc:263 `#define s_name "fragbits"` -> FRAGBITS_S_NAME; cc:344-:345
//!     the MULTI-LINE `#define s_help \` + `"rule option to test IP frag
//!     flags"` -> FRAGBITS_S_HELP.
//!   * cc:266-:280 `class FragBitsOption : public IpsOption` — the ctor
//!     cc:269-:271 takes the FragBitsData copy; hash cc:286-:296 rides ONE
//!     mix (a=mode, b=frag_bits, c=IpsOption::hash()); operator== cc:298-
//!     :314 base gate + mode/frag_bits equality; eval cc:316-:330 gates on
//!     cc:320 `!p->has_ip()` then delegates to is_match.
//!   * cc:320 `!p->has_ip()` gate is SHARED ground (id cc:80 + fragoffset) —
//!     the has_ip seat rides the row-scoped FragBitsEvalReadFace (packet.h
//!     :193 `has_ip() = ptrs.ip_api.is_ip()`; the Packet/IpApi owners NOT
//!     landed, KNOWN DEVIATIONS :642). The cc:144 off_w_flags() u16 rides
//!     the read face's off_w_flags seat (ipv4.h :77-:78 `off_w_flags() {
//!     return ntohs(ip_off); }` — the cd_ipv4.rs :481 ip4_off_w_flags
//!     precedent).
//!   * cc:336-:342 `static const Parameter s_params[]` — the "~flags"
//!     PT_STRING param (cc:338-:339) + the cc:341 PT_MAX sentinel.
//!   * cc:347-:365 `class FragBitsModule : public Module` — the embedded-base
//!     face (19a posture); the cc:364 `FragBitsData fragBitsData;` member is
//!     the begin()/set() write seat / ctor read seat; get_fragBits_data
//!     cc:368-:371 returns a COPY of the seat; begin cc:373-:377 resets; set
//!     cc:381-:386 parses v.get_string().
//!   * cc:392-:411 mod_ctor/mod_dtor/fragbits_ctor/fragbits_dtor —
//!     fragbits_ctor cc:402-:406 reads get_fragBits_data() + builds the
//!     option.
//!   * cc:413-:440 `static const IpsApi fragbits_api` — PT_IPS_OPTION,
//!     OPT_TYPE_DETECTION, cc:431 `-1,` max_per_rule (the fleet's -1 seat
//!     after rows 25 dsize / 47 rpc / 49 flags / 50 flow) and cc:432 `0,`
//!     protos (PROTO_BIT__NONE, the 20b zero-mask posture).
//!   * cc:442-:451 the export table — the 19p IpsApiTable deviation.
//!
//! Deviations (source-cited inline; KNOWN DEVIATIONS.md :642 Packet gap):
//!   * Packet/IpApi owners NOT landed -> FragBitsEvalReadFace (has_ip +
//!     off_w_flags seats).
//!   * ParseError un-landed -> presence cite + early return.
//!   * ProfileStats/RuleProfile un-landed -> no-op cites + bool get_profile.

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__NONE;
use crate::framework::cursor::Cursor;
use crate::framework::ips_option::{
    EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION,
    PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix};

/// cc:263 `#define s_name "fragbits"` — the option/module name.
pub const FRAGBITS_S_NAME: &str = "fragbits";

/// cc:344-:345 the MULTI-LINE `#define s_help \` + `"rule option to test IP
/// frag flags"` — the module help string.
pub const FRAGBITS_S_HELP: &str = "rule option to test IP frag flags";

// ---- cc:95 `enum MODE { NORMAL, PLUS, ANY, NOT}` — the numeric mode values
//      (the landed enum rides u8 consts, the flags M_* posture). ----

/// cc:95 `NORMAL` — the default mode (cc:74 `mode = 0;`).
pub const FRAGBITS_MODE_NORMAL: u8 = 0;
/// cc:95 `PLUS` — the '+' modifier (cc:136 `mode = PLUS;`).
pub const FRAGBITS_MODE_PLUS: u8 = 1;
/// cc:95 `ANY` — the '*' modifier (cc:133 `mode = ANY;`).
pub const FRAGBITS_MODE_ANY: u8 = 2;
/// cc:95 `NOT` — the '!' modifier (cc:139 `mode = NOT;`).
pub const FRAGBITS_MODE_NOT: u8 = 3;

// ---- cc:97-:100 the static const bit-mask seat (u16) ----

/// cc:97 `static const uint16_t BITMASK = 0xE000;` — the cc:147 strip mask.
pub const FRAGBITS_BITMASK: u16 = 0xE000;
/// cc:98 `static const uint16_t RESERVED_BIT = 0x8000;` — the RB bit.
pub const FRAGBITS_RESERVED_BIT: u16 = 0x8000;
/// cc:99 `static const uint16_t DONT_FRAG_BIT = 0x4000;` — the DF bit.
pub const FRAGBITS_DONT_FRAG_BIT: u16 = 0x4000;
/// cc:100 `static const uint16_t MORE_FRAG_BIT = 0x2000;` — the MF bit.
pub const FRAGBITS_MORE_FRAG_BIT: u16 = 0x2000;

// ---- cc:103-:105 the static const mode-flag char seats ----

/// cc:103 `static const char PLUS_FLAG = '+';`.
pub const FRAGBITS_PLUS_FLAG: u8 = b'+';
/// cc:104 `static const char ANY_FLAG = '*';`.
pub const FRAGBITS_ANY_FLAG: u8 = b'*';
/// cc:105 `static const char NOT_FLAG = '!';`.
pub const FRAGBITS_NOT_FLAG: u8 = b'!';

// ============================================================================
// cc:66-:114 `class FragBitsData` — the FIRST HELPER-CLASS data seat of the
// fleet (NOT an IpsOption config seat like rows 42-50; a free-standing data
// class the module owns + the option copies). The cc:69-:70 ctor calls
// reset(); the cc:72-:76 reset() zeroes mode + frag_bits.
// ============================================================================

/// cc:66-:114 the data class; cc:112-:113 the private seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragBitsData {
    /// cc:112 `uint8_t mode;` — the FRAGBITS_MODE_* selector (cc:74 reset
    /// zeroes it; cc:84 comment "no mode for normal since it is set as the
    /// default").
    pub mode: u8,
    /// cc:113 `uint16_t frag_bits;` — the DF/MF/RB bit mask (cc:75 reset
    /// zeroes it).
    pub frag_bits: u16,
}

impl Default for FragBitsData {
    /// cc:69-:70 `FragBitsData() { reset(); }` — the ctor default-zeroes.
    fn default() -> FragBitsData {
        FragBitsData::new()
    }
}

impl FragBitsData {
    /// cc:69-:70 `FragBitsData() { reset(); }` — the ground ctor.
    pub fn new() -> FragBitsData {
        let mut d = FragBitsData { mode: 0, frag_bits: 0 };
        d.reset(); // cc:70 `{ reset(); }`
        d
    }

    /// cc:72-:76 `void reset() { mode = 0; frag_bits = 0; }` — the ground
    /// reset (the begin() write face).
    pub fn reset(&mut self) {
        self.mode = 0; // cc:74
        self.frag_bits = 0; // cc:75
    }

    /// cc:117-:118 `uint8_t get_mode() const { return mode; }`.
    pub fn get_mode(&self) -> u8 {
        self.mode // cc:118
    }

    /// cc:120-:121 `uint16_t get_frag_bits() const { return (frag_bits); }`.
    pub fn get_frag_bits(&self) -> u16 {
        self.frag_bits // cc:121
    }

    /// cc:123-:124 `void set_dont_fragment_bit() { frag_bits |=
    /// DONT_FRAG_BIT; }`.
    pub fn set_dont_fragment_bit(&mut self) {
        self.frag_bits |= FRAGBITS_DONT_FRAG_BIT; // cc:124
    }

    /// cc:126-:127 `void set_more_fragment_bit() { frag_bits |=
    /// MORE_FRAG_BIT; }`.
    pub fn set_more_fragment_bit(&mut self) {
        self.frag_bits |= FRAGBITS_MORE_FRAG_BIT; // cc:127
    }

    /// cc:129-:130 `void set_reserved_bit() { frag_bits |= RESERVED_BIT; }`.
    pub fn set_reserved_bit(&mut self) {
        self.frag_bits |= FRAGBITS_RESERVED_BIT; // cc:130
    }

    /// cc:132-:133 `void set_any_mode() { mode = ANY; }`.
    pub fn set_any_mode(&mut self) {
        self.mode = FRAGBITS_MODE_ANY; // cc:133
    }

    /// cc:135-:136 `void set_plus_mode() { mode = PLUS; }`.
    pub fn set_plus_mode(&mut self) {
        self.mode = FRAGBITS_MODE_PLUS; // cc:136
    }

    /// cc:138-:139 `void set_not_mode() { mode = NOT; }`.
    pub fn set_not_mode(&mut self) {
        self.mode = FRAGBITS_MODE_NOT; // cc:139
    }

    /// cc:142-:169 `bool is_match(Packet* p)` — the ground reads
    /// `p->ptrs.ip_api.off_w_flags()` (cc:144 u16), strips the offset with
    /// BITMASK (cc:147), then switches on get_mode() -> the four check_*
    /// faces. The Packet/IpApi owners are NOT landed, so the off_w_flags u16
    /// rides the FragBitsEvalReadFace; the cc:116 RuleProfile-equivalent is
    /// absent here (is_match carries no profile seat).
    pub fn is_match(&self, p: &FragBitsEvalReadFace) -> bool {
        let mut packet_fragbits = p.off_w_flags; // cc:144 `uint16_t packet_fragbits = p->ptrs.ip_api.off_w_flags();`
        packet_fragbits &= FRAGBITS_BITMASK; // cc:147 `packet_fragbits &= BITMASK;`

        // cc:149-:167 — the mode switch returns the check result directly
        // (the ground `bool match = ...; ... return match;` folds to the
        // block value; cc:168 `return match;`).
        match self.get_mode() {
            // cc:154-:156 `case NORMAL: match = check_normal(...); break;`
            FRAGBITS_MODE_NORMAL => self.check_normal(packet_fragbits),
            // cc:157-:159 `case ANY: match = check_any(...); break;`
            FRAGBITS_MODE_ANY => self.check_any(packet_fragbits),
            // cc:160-:162 `case PLUS: match = check_plus(...); break;`
            FRAGBITS_MODE_PLUS => self.check_plus(packet_fragbits),
            // cc:163-:165 `case NOT: match = check_not(...); break;`
            FRAGBITS_MODE_NOT => self.check_not(packet_fragbits),
            // the ground switch has no default; the landed match is
            // exhaustive over the four enum values.
            _ => false,
        }
    }

    /// cc:172-:179 `bool check_normal(const uint16_t packet_fragbits)` — all
    /// of the flags present.
    pub fn check_normal(&self, packet_fragbits: u16) -> bool {
        if self.get_frag_bits() == packet_fragbits {
            // cc:174 `if (get_frag_bits() == packet_fragbits)`
            return true; // cc:176
        }
        false // cc:178
    }

    /// cc:182-:189 `bool check_plus(const uint16_t packet_fragbits)` — the
    /// specified flags set PLUS additional '+' (the logic is the AND != 0).
    pub fn check_plus(&self, packet_fragbits: u16) -> bool {
        if (self.get_frag_bits() & packet_fragbits) != 0 {
            // cc:184 `if ( (get_frag_bits() & packet_fragbits ) != 0)`
            return true; // cc:186
        }
        false // cc:188
    }

    /// cc:193-:200 `bool check_any(const uint16_t packet_fragbits)` — any of
    /// the flags matching the ones set '*' (the logic is same as check_plus).
    pub fn check_any(&self, packet_fragbits: u16) -> bool {
        if (self.get_frag_bits() & packet_fragbits) != 0 {
            // cc:195 `if ( (get_frag_bits() & packet_fragbits ) != 0)`
            return true; // cc:197
        }
        false // cc:199
    }

    /// cc:203-:210 `bool check_not(const uint16_t packet_fragbits)` — packets
    /// that do NOT have the matching flags set '!'.
    pub fn check_not(&self, packet_fragbits: u16) -> bool {
        if (self.get_frag_bits() & packet_fragbits) == 0 {
            // cc:205 `if ( (get_frag_bits() & packet_fragbits ) == 0)`
            return true; // cc:207
        }
        false // cc:209
    }

    /// cc:213-:261 `void parse_fragbits(const char* data)` — the letter
    /// cascade. The cc:215 `assert(data)` rides the debug_assert posture; the
    /// cc:216 std::string bit_string rides a Rust str; the cc:218 length +
    /// cc:220 loop ride the byte iteration; the cc:223 isspace skip rides the
    /// b' ' arm; the cc:256 default ParseError leg rides a presence cite +
    /// early return (the ParseError face un-landed).
    pub fn parse_fragbits(&mut self, data: &str) {
        // cc:215 `assert(data)` — the C-assert face is un-landed; the
        // non-null data seat is guaranteed by the &str type, so the assert
        // rides a presence cite (the un-landed-assert posture).
        // cc:216 `std::string bit_string = data;`
        let bit_string = data.as_bytes();

        for &ch in bit_string {
            // cc:220 `for(unsigned long a = 0; a < len; a++)`
            if ch == b' ' {
                // cc:223-:224 `if( isspace( bit_string.at(a) ) ) continue;`
                // (the landed face mirrors the single-space skip the ground
                // isspace arm covers for the fragbits alphabet; tab/newline
                // ride the default ParseError leg).
                continue;
            }

            match ch {
                // cc:228-:231 `case 'd': case 'D': set_dont_fragment_bit();
                //   break;`
                b'd' | b'D' => self.set_dont_fragment_bit(),
                // cc:233-:236 `case 'm': case 'M': set_more_fragment_bit();
                //   break;`
                b'm' | b'M' => self.set_more_fragment_bit(),
                // cc:238-:241 `case 'r': case 'R': set_reserved_bit(); break;`
                b'r' | b'R' => self.set_reserved_bit(),
                // cc:243-:245 `case NOT_FLAG: set_not_mode(); break;`
                FRAGBITS_NOT_FLAG => self.set_not_mode(),
                // cc:247-:249 `case ANY_FLAG: set_any_mode(); break;`
                FRAGBITS_ANY_FLAG => self.set_any_mode(),
                // cc:251-:253 `case PLUS_FLAG: set_plus_mode(); break;`
                FRAGBITS_PLUS_FLAG => self.set_plus_mode(),
                // cc:255-:258 `default: ParseError("Bad fragbit = '%c'. Valid
                //   options are: RDM+!*", bit_string.at(a) ); return;` —
                //   ParseError un-landed, rides a presence cite + early
                //   return.
                _ => return,
            }
        }
    }
}

// ============================================================================
// cc:316-:330 the eval packet-runtime READ face (row-scoped, the id/flags
// EvalReadFace precedent). The full snort::Packet / IpApi owners are NOT
// landed (row 20 law; KNOWN DEVIATIONS.md :642), so the eval rides a
// row-scoped read face: the cc:320 has_ip gate + the cc:144 off_w_flags u16.
// ============================================================================

/// The row-scoped packet READ face the cc:142-:169 is_match + cc:316-:330
/// eval touch:
///   * has_ip carries the cc:320 `if (!p->has_ip())` gate (packet.h :193
///     `has_ip() = ptrs.ip_api.is_ip()`; the landed packet_constraints.rs
///     posture).
///   * off_w_flags carries the cc:144 `p->ptrs.ip_api.off_w_flags()` u16
///     (ipv4.h :77-:78 `off_w_flags() { return ntohs(ip_off); }` — the
///     cd_ipv4.rs :481 ip4_off_w_flags precedent).
#[derive(Debug, Default)]
pub struct FragBitsEvalReadFace {
    /// packet.h :193 `has_ip()` — the cc:320 gate seat.
    pub has_ip: bool,
    /// ipv4.h :77 `off_w_flags()` — the cc:144 u16 seat.
    pub off_w_flags: u16,
}

// ============================================================================
// cc:266-:280 `class FragBitsOption : public IpsOption` — the fragbits
// option. The ground ctor cc:269-:271 takes the FragBitsData copy
// (`this->fragBitsData = fragBitsData;`); hash cc:286-:296 (ONE mix);
// operator== cc:298-:314 (base gate + mode/frag_bits); eval cc:316-:330.
// ============================================================================

/// cc:266-:280 the option body; cc:279 `FragBitsData fragBitsData;` is the
/// ctor's copy the eval + hash read.
pub struct FragBitsOption {
    /// cc:270 `IpsOption(s_name)` — name=fragbits, type=OTHER default.
    base: IpsOption,
    /// cc:279 `FragBitsData fragBitsData;` — the ctor's copy.
    frag_bits_data: FragBitsData,
}

impl FragBitsOption {
    /// cc:269-:271 `FragBitsOption(const FragBitsData& fragBitsData) :
    /// IpsOption(s_name) { this->fragBitsData = fragBitsData; }` — the
    /// ground ctor.
    pub fn new(frag_bits_data: FragBitsData) -> FragBitsOption {
        FragBitsOption {
            base: IpsOption::new(FRAGBITS_S_NAME, crate::framework::ips_option::OptionType::Other),
            frag_bits_data, // cc:271 `this->fragBitsData = fragBitsData;`
        }
    }

    /// the base-option seat (the 19q-31 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:279 the data read seat (the twin pins the ctor's copy through this
    /// face).
    pub fn frag_bits_data(&self) -> &FragBitsData {
        &self.frag_bits_data
    }

    /// cc:286-:296 `uint32_t FragBitsOption::hash() const` — the ground
    /// builds a=fragBitsData.get_mode(), b=fragBitsData.get_frag_bits(),
    /// c=IpsOption::hash(); mix; finalize; return c. The landed faces:
    /// crate::hash::mix/finalize (hash_key_operations.rs :24/:53) +
    /// IpsOption::hash (ips_option.rs :83).
    pub fn hash(&self) -> u32 {
        let mut a = self.frag_bits_data.get_mode() as u32; // cc:288
        let mut b = self.frag_bits_data.get_frag_bits() as u32; // cc:289
        let mut c = self.base.hash(); // cc:290 `uint32_t c = IpsOption::hash();`

        mix(&mut a, &mut b, &mut c); // cc:292 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c); // cc:293 `finalize(a,b,c);`

        c // cc:295 `return c;`
    }

    /// cc:298-:314 `bool FragBitsOption::operator==(const IpsOption& ips)
    /// const` — the ground requires BOTH the IpsOption base name equality
    /// (cc:300-:301) AND the mode + frag_bits equality (cc:307-:308). The
    /// landed face rides IpsOption::option_eq (ips_option.rs :92) +
    /// FragBitsData's derived PartialEq (mode + frag_bits). The ground
    /// static_cast down-cast is NOT forked.
    pub fn option_eq(&self, other: &IpsOption, other_data: &FragBitsData) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:300-:301 `if ( !IpsOption::operator==(ips) ) return false;`
        }
        (self.frag_bits_data.get_mode() == other_data.get_mode()) // cc:307
            && (self.frag_bits_data.get_frag_bits() == other_data.get_frag_bits()) // cc:308
    }

    /// cc:316-:330 `IpsOption::EvalStatus eval(Cursor&, Packet* p)` — the
    /// fragbits eval. The Packet owner is NOT landed (row 20 law), so the
    /// runtime legs ride the FragBitsEvalReadFace; the cc:318 RuleProfile
    /// seat is a no-op cite. The cc:320 `!p->has_ip()` gate is SHARED ground
    /// (id cc:80 + fragoffset) — NOT a first ordinal (claim-audit, row 22).
    pub fn eval(&self, _c: &mut Cursor, p: &FragBitsEvalReadFace) -> EvalStatus {
        // cc:318 `RuleProfile profile(fragBitsPerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:62 thread-local has no
        // owner), rides as a no-op cite.

        if !p.has_ip {
            // cc:320-:321 `if ( !p->has_ip() ) return NO_MATCH;`
            return EvalStatus::NoMatch;
        }

        let is_match = self.frag_bits_data.is_match(p); // cc:323

        if is_match {
            // cc:325-:326 `if(is_match) return MATCH;`
            return EvalStatus::Match;
        }

        // cc:328-:329 "if the test isn't successful, this function *must*
        // return 0"
        EvalStatus::NoMatch
    }
}

// ============================================================================
// cc:336-:342 `static const Parameter s_params[]` — the "~flags" PT_STRING
// parameter over the cc:341 PT_MAX sentinel. The ground rows are 5-field
// (name/type/range/default/help); the landed Parameter face
// (framework/parameter.rs, 16c) carries name/ptype/deflt only — the range+
// help slots stay deferred (deviation row 33). The PT_STRING type rides the
// landed Type enum (parameter.rs :16); the ~flags PT_STRING seat is the
// row-49 flags ordinal (cc:330) — NOT re-claimed.
// ============================================================================

/// cc:336-:342 the "~flags" PT_STRING param + sentinel.
pub static FRAGBITS_S_PARAMS: [Parameter; 2] = [
    // cc:338-:339 `{ "~flags", Parameter::PT_STRING, nullptr, nullptr, "these flags are tested" }`
    Parameter { name: Some("~flags"), ptype: PtType::PtString, deflt: None },
    // cc:341 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter { name: None, ptype: PtType::PtMax, deflt: None },
];

// ============================================================================
// cc:347-:365 `class FragBitsModule : public Module` — the embedded-base face
// (19a posture). The ground ctor cc:350 `FragBitsModule() : Module(s_name,
// s_help, s_params)` rides Module::new_params; the cc:364 `FragBitsData
// fragBitsData;` member is the begin()/set() write seat / ctor read seat.
// ============================================================================

/// cc:347-:365 the module body. (No derive(Debug): the ground Module base
/// does not carry a Debug face; the data seat is twin-pinned.)
pub struct FragBitsModule {
    base: Module,
    /// cc:364 `FragBitsData fragBitsData;` — the begin()/set() write seat;
    /// the fragbits_ctor read seat.
    pub frag_bits_data: FragBitsData,
}

impl FragBitsModule {
    /// cc:350 `FragBitsModule() : Module(s_name, s_help, s_params) { }` —
    /// the ground ctor over the three statics; cc:364 `fragBitsData`
    /// default-constructs (cc:69 reset).
    pub fn new() -> FragBitsModule {
        FragBitsModule {
            base: Module::new_params(FRAGBITS_S_NAME, FRAGBITS_S_HELP, Some(&FRAGBITS_S_PARAMS), false),
            frag_bits_data: FragBitsData::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:368-:371 `FragBitsData FragBitsModule::get_fragBits_data() { return
    /// fragBitsData; }` — the ground returns a COPY of the cc:364 seat (the
    /// fragbits_ctor cc:405 read face).
    pub fn get_frag_bits_data(&self) -> FragBitsData {
        self.frag_bits_data // cc:370 `return fragBitsData;` (a COPY)
    }

    /// cc:373-:377 `bool FragBitsModule::begin(const char*, int, SnortConfig*)
    /// { fragBitsData.reset(); return true; }` — the ground RESETS the data
    /// seat on each rule begin (the id :124 begin() precedent — a begin()
    /// that writes a member; here the write is FragBitsData::reset).
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.frag_bits_data.reset(); // cc:375 `fragBitsData.reset();`
        true // cc:376 `return true;`
    }

    /// cc:381-:386 `bool FragBitsModule::set(const char*, Value& v,
    /// SnortConfig*) { assert(v.is("~flags"));
    /// fragBitsData.parse_fragbits(v.get_string()); return true; }` — the
    /// param-bind write face. The ground const char* arg is UNREAD (the
    /// is()~flags binding face); the SnortConfig* param UNNAMED (never-read
    /// posture). The cc:383 assert rides debug_assert (the id :132 C-assert
    /// posture); the cc:384 parse_fragbits rides the landed helper face.
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~flags"), "ips_fragbits.cc:383 C assert(v.is(\"~flags\"))");
        // cc:384 `fragBitsData.parse_fragbits(v.get_string());` — the
        // get_string() &[u8] rides the String::from_utf8_lossy face (the
        // flags-49 :408 precedent; the parse face takes &str).
        self.frag_bits_data.parse_fragbits(&String::from_utf8_lossy(v.get_string()));
        true // cc:385 `return true;`
    }
}

/// clippy new_without_default: the cc:350 ctor has no arguments, so the
/// Default impl IS the ctor.
impl Default for FragBitsModule {
    fn default() -> FragBitsModule {
        FragBitsModule::new()
    }
}

impl ModuleVirt for FragBitsModule {
    /// cc:360-:361 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:355-:356 `ProfileStats* get_profile() const override { return
    /// &fragBitsPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:62 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:62 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE (the id :139 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:352-:353 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:364
    // `fragBitsData` member, and the landed ModuleVirt faces are &self that
    // CANNOT carry a mutable write (sfdaq_module.rs :204 law; the id :150
    // precedent). Both write seats ride the INHERENT faces above — the trait
    // defaults are never reached by the fragbits write path.
}

// ============================================================================
// cc:392-:411 the ctor/dtor faces. fragbits_ctor cc:402-:406 reads
// get_fragBits_data() + builds the option; the unused IpsInfo& param is
// UNNAMED (the ground cc:402 `fragbits_ctor(Module* p, IpsInfo&)` has no
// param name).
// ============================================================================

/// cc:392-:395 `static Module* mod_ctor() { return new FragBitsModule; }` —
/// lands as a presence face per the 19p seam posture.
pub fn mod_ctor() -> FragBitsModule {
    FragBitsModule::new()
}

/// cc:397-:400 `static void mod_dtor(Module* m) { delete m; }` — the delete
/// face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: FragBitsModule) {}

/// cc:402-:406 `static IpsOption* fragbits_ctor(Module* p, IpsInfo&)` — the
/// ground reads the module's get_fragBits_data() + `return new
/// FragBitsOption( fragBitsModule->get_fragBits_data() );` (cc:405). The
/// ground IpsInfo& param is UNNAMED (never-read posture).
pub fn fragbits_ctor(p: &FragBitsModule) -> Option<FragBitsOption> {
    Some(FragBitsOption::new(p.get_frag_bits_data())) // cc:405
}

/// cc:408-:411 `static void fragbits_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn fragbits_dtor(_opt: FragBitsOption) {}

// ============================================================================
// cc:413-:440 `static const IpsApi fragbits_api` — the record over the 19p
// seam. cc:431 `-1,` max_per_rule (the fleet's -1 seat after rows 25 dsize /
// 47 rpc / 49 flags / 50 flow) and cc:432 `0,` protos (PROTO_BIT__NONE, the
// 20b zero-mask posture).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:421 the only feature bit the
/// fragbits record sets (0x1 per the 18c codec posture).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:413-:440 the fragbits_api record — mirrors the id/flow record in the
/// -1 max_per_rule seat (cc:431) and the PROTO_BIT__NONE protos seat (cc:432
/// `0,`). opt_type DETECTION (cc:430), dtor TRUE (cc:438 `fragbits_dtor,`)
/// match the 20a-50 DETECTION records.
pub static FRAGBITS_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:417 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:418 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:419 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:420 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:421 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:422 `API_OPTIONS,` = 0 (codec.rs :433)
    name: FRAGBITS_S_NAME,                          // cc:423 `s_name,`
    help: FRAGBITS_S_HELP,                          // cc:424 `s_help,`
    mod_ctor: true,                                 // cc:425 `mod_ctor,`
    mod_dtor: true,                                 // cc:426 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:430 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                               // cc:431 `-1,` — UNLIMITED per-rule fragbits checks
    protos: PROTO_BIT__NONE,                        // cc:432 `0,` — NONE=0x000000 (20b zero-mask)
    pinit: false,                                   // cc:433-:436 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:437 `fragbits_ctor,`
    dtor: true,                                     // cc:438 `fragbits_dtor,`
    verify: false,                                  // cc:439 `nullptr`
};

/// cc:442-:451 the export table — the BUILDING_SO arm (cc:443-:444
/// `SO_PUBLIC const BaseApi* snort_plugins[]`) and the #else arm (cc:445-:446
/// `const BaseApi* ips_fragbits[]`) BOTH fold to the 19p IpsApiTable
/// deviation. The ground row is `&fragbits_api.base` (cc:448); the Rust face
/// carries the whole record (the seam flattened the head, 19p).
pub const IPS_FRAGBITS_API_TABLE: IpsApiTable = &[&FRAGBITS_API];