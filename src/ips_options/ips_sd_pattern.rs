//! Row 53 — the ground `ips_options/ips_sd_pattern.cc` (533 L, md5
//! `c44b2d17f993807167807fdc7579e403`, NO ground header — ips_sd_pattern.h
//! ABSENT) transcribed LITERALLY per the porting law (NEXT.md /
//! ORCHESTRATOR_PROMPT). The sensitive-data detection body: the rule
//! keyword is "sd_pattern"; the option matches payload data with a
//! hyperscan regex plus per-type validate gates and PII obfuscation.
//! Companion: `ips_options/sd_credit_card.rs` (the ground
//! `sd_credit_card.cc` 136 L, md5 `cf853588b8a8fd74f3c86e69820b7dc7`) —
//! the cc:429 `config.validate = SdLuhnAlgorithm` seat.
//!
//! HAVE_HYPERSCAN posture (the registry's OWN classification):
//! `ips_options_registry.rs` keeps this stem in HYPERSCAN_STEMS (:221,
//! cc:92) and the registry twin (`tests/ips_options_parity_test.rs` r08 /
//! r16) PINS it there — the hyperscan BODIES are excluded by design
//! (KNOWN DEVIATIONS :102 posture; the row-52 precedent at ips_regex.rs).
//!
//! What lands LITERALLY:
//!   * the cc:47-:48 s_name/s_help statics and the cc:50-:54 FIVE pii
//!     pattern macros (SD_SOCIAL_PATTERN / SD_SOCIAL_NODASHES_PATTERN /
//!     SD_CREDIT_PATTERN_ALL / SD_EMAIL_PATTERN / SD_US_PHONE_PATTERN —
//!     the raw-string bodies ride &str literals verbatim).
//!   * the cc:58-:63 `struct SdStats` (nomatch_threshold /
//!     nomatch_notfound / terminated) and the cc:65-:71 `sd_pegs[]`
//!     three-row table (the null name/help sentinel slots ride "" — the
//!     landed sentinel-slot face, misc9 four_pegs / RSS_PEGS precedent).
//!   * the cc:75-:101 `struct SdPatternConfig` — pmd rides the landed
//!     FpPatternFace; the cc:78 `hs_database_t* db` rides NO owner
//!     (presence cite); pii rides String; threshold u32; the two bools;
//!     the cc:84 `int (*validate)(...)` rides Option<fn(&[u8], u64) ->
//!     bool>; operator== (pii + threshold only, cc:86-:87); reset()
//!     (cc:92-:100; the cc:98 `db = nullptr` leg rides a cite).
//!   * the cc:109-:153 the two SSN validate faces: the packed
//!     ssn_no_dashes (3+2+4 = 9) / ssn_with_dashes (3+1+2+1+4 = 11)
//!     layouts ride byte-window reads (the #pragma pack faces land as
//!     the documented window arithmetic), and BOTH functions' return is
//!     the C `strncmp(...)` truth value (NONZERO = true) joined by `and`
//!     — i.e. a match is valid ONLY when area/group/serial are all
//!     NON-equal to the reserved values ("000"/"666"/"00"/"0000").
//!     Lands literally as a fn-pointer-shaped seat (fn(&[u8], u64) ->
//!     bool); the C `int` return rides bool per the header comment
//!     ("Returns: 1 on match, 0 otherwise" — the cc:159-:179 eval gate
//!     reads `!= 1`).
//!   * the cc:159-:179 `class SdPatternOption : public IpsOption` —
//!     get_pattern cc:168-:169 -> &config.pmd; get_cursor_type cc:173-:174
//!     -> CAT_READ (the row-46 seat); eval cc:171 rides the hs_scan
//!     deviation below.
//!   * the cc:181-:191 ctor — the cc:184-:185 `scratcher->allocate` +
//!     ParseError legs ride presence cites (hyperscan scratch); the
//!     cc:187-:190 pmd legs (pattern_buf / pattern_size / fp_length /
//!     fp_offset) land literally (the row-52 cc:105-:109 posture).
//!   * the cc:193-:197 dtor — the hs_free_database leg rides a cite.
//!   * the cc:199-:213 hash — a=pmd.pattern_size, b=IpsOption::hash(),
//!     c=threshold; ONE mix; mix_str(pii); finalize; return c. The cc:208
//!     commented-out mix_str(sticky_buf) leg rides a comment, NEVER code.
//!   * the cc:215-:226 operator== — base gate + SdPatternConfig
//!     equality (pii + threshold).
//!   * the cc:228-:268 `struct hsContext` — last_match_from_pos
//!     (ULLONG_MAX), last_match_to_pos (0), count (0), config/packet/
//!     start/buf/buf_name/buf_len/buf_set legs; has_valid_bounds
//!     (cc:235-:255) lands literally (left: from==0 or !isdigit(buf[from-
//!     1]); right: from+len==buf_len or (from+len<buf_len and
//!     !isdigit(buf[from+len]))).
//!   * the cc:270-:318 `static int hs_match(...)` — the match callback:
//!     the cc:275-:277 three asserts ride presence cites; the cc:281-:282
//!     forced_boundary gate; the cc:284-:285 validate gate; the cc:287-:295
//!     overlap-dedup legs; the cc:297-:315 obfuscation legs land
//!     structurally against the landed Obfuscator (the Packet seat rides
//!     a cited SdObfSeat — Packet is NOT ported, KNOWN DEVIATIONS :642).
//!   * the cc:320-:335 SdSearch — the cc:322-:326 context-build legs land
//!     literally; the cc:328-:329 hs_scan leg is UN-LANDED (hyperscan);
//!     the cc:331-:332 terminated peg and the cc:334 count return ride
//!     the un-scanned default (count 0).
//!   * the cc:337-:353 eval — the cc:339 RuleProfile no-op cite; the
//!     cc:341-:352 threshold/notfound/threshold-peg legs land literally
//!     against the landed SdStats seat; the un-scanned default is
//!     NoMatch (matches 0 -> nomatch_notfound).
//!   * the cc:359-:368 s_params[] — "~pattern" PT_STRING + "threshold"
//!     PT_INT (deflt "1") + the PT_MAX sentinel.
//!   * the cc:370-:400 `class SdPatternModule : public Module` — the
//!     embedded-base face (19a posture); get_data cc:392-:393 copies the
//!     seat WITHOUT reset (the RegexModule difference); get_usage cc:395-:396
//!     -> DETECT; get_pegs cc:383-:384 -> SD_PEGS; get_counts cc:386-:387
//!     -> the s_stats seat; get_profile cc:389-:390 -> the bool seat.
//!   * the cc:402-:412 begin — the cc:404-:408 hs_valid_platform gate
//!     rides a cite; the cc:410-:411 reset + true land literally.
//!   * the cc:414-:422 set — "~pattern" -> pii = get_unquoted_string();
//!     "threshold" -> threshold = get_uint32(); return true.
//!   * the cc:424-:470 end — the FIVE pii alias arms land literally
//!     (credit_card / us_social / us_social_nodashes / email / us_phone,
//!     each with its pattern + validate + can_be_obfuscated + forced
//!     boundary seats; email has NO forced_boundary); the cc:459-:468
//!     hs_compile leg rides a cite; the success path returns true.
//!   * the cc:476-:497 mod_ctor/mod_dtor/sd_pattern_ctor/sd_pattern_dtor.
//!   * the cc:499-:522 the sd_pattern_api record (PLUGIN_DEFAULT 0x0;
//!     opt_type DETECTION; `0, 0` max_per_rule/protos — the row-52 cc:435
//!     posture; the four nullptr legs; ctor/dtor TRUE).
//!   * the cc:524-:533 the export table (the 19p seam face).
//!
//! Deviations (cited in KNOWN DEVIATIONS.md):
//!   * the hyperscan legs (cc:56 scratcher, cc:78 db, cc:184 allocate,
//!     cc:196 free, cc:328 hs_scan, cc:404 valid_platform, cc:461
//!     hs_compile) ride presence cites — the hyperscan C library is
//!     unbuildable in this environment (ragel missing; the row-52
//!     posture). The un-scanned eval default is NoMatch.
//!   * `Packet` is NOT ported (KNOWN DEVIATIONS :642): the cc:303-:314
//!     obfuscator legs ride the cited `SdObfSeat` face (an optional
//!     owned Obfuscator + the buffer/start legs), mirroring the ground's
//!     create-if-null + set_buffer + push structure. The C `packet->
//!     obfuscator` pointer face has no landed owner.
//!   * the cc:275-:277 asserts and the cc:299 `assert(p)` ride presence
//!     cites (the C-assert posture).
//!   * the cc:323 `const uint8_t* buf = c.start();` — the ground C reads
//!     `c.start()` (a usize offset) into a pointer seat; the Rust seat is
//!     the buffer SLICE offset by start (the Cursor owns a Vec; the
//!     sub-view is materialized per the ber precedent).
//!   * the SSN validate `strncmp` faces ride byte-window comparisons
//!     (the C packed-struct reinterpret_cast rides the documented
//!     window arithmetic).

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::fp_create::FpPatternFace;
use crate::detection::rtn_checks::PROTO_BIT__NONE;
use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    CursorActionType, EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API,
    IPSAPI_VERSION, PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix, mix_str};
use crate::ips_options::sd_credit_card::sd_luhn_algorithm;
use crate::log::obfuscator::Obfuscator;

use std::cell::RefCell;

/// cc:47 `#define s_name "sd_pattern"` — the option/module name.
pub const SD_PATTERN_S_NAME: &str = "sd_pattern";

/// cc:48 `#define s_help "rule option for detecting sensitive data"` — the
/// module help string.
pub const SD_PATTERN_S_HELP: &str = "rule option for detecting sensitive data";

// ---- the cc:50-:54 FIVE pii pattern macros. The C raw-string bodies ride
//      &str literals verbatim (the backslash escapes are the C++ raw-string
//      CONTENT, not C escapes — the R"(...)" face keeps them literal). ----

/// cc:50 `#define SD_SOCIAL_PATTERN R"([0-8]\d{2}-\d{2}-\d{4})"`
pub const SD_SOCIAL_PATTERN: &str = r"([0-8]\d{2}-\d{2}-\d{4})";
/// cc:51 `#define SD_SOCIAL_NODASHES_PATTERN R"([0-8]\d{8})"`
pub const SD_SOCIAL_NODASHES_PATTERN: &str = r"([0-8]\d{8})";
/// cc:52 `#define SD_CREDIT_PATTERN_ALL R"(\d{4}\D?\d{4}\D?\d{2}\D?\d{2}\D?
/// \d{3,4})"`
pub const SD_CREDIT_PATTERN_ALL: &str = r"(\d{4}\D?\d{4}\D?\d{2}\D?\d{2}\D?\d{3,4})";
/// cc:53 `#define SD_EMAIL_PATTERN R"([a-zA-Z0-9!#$%&'*+\/=?^_`{|}~-]+(?:\.[a-zA-Z0-9!#$%&'*+
/// \/=?^_`{|}~-]+)*@(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)"`
pub const SD_EMAIL_PATTERN: &str =
    r"([a-zA-Z0-9!#$%&'*+\/=?^_`{|}~-]+(?:\.[a-zA-Z0-9!#$%&'*+\/=?^_`{|}~-]+)*@(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)";
/// cc:54 `#define SD_US_PHONE_PATTERN R"((?:\+?1[-\.\s]?)?\(?([2-9][0-8]\d)\)?[-\.\s]([2-9]\d{2})[-\.\s](\d{4}))"`
pub const SD_US_PHONE_PATTERN: &str =
    r"((?:\+?1[-\.\s]?)?\(?([2-9][0-8]\d)\)?[-\.\s]([2-9]\d{2})[-\.\s](\d{4}))";

// ---- the hyperscan constants the ground USES (the row-52 measured-value
//      posture). The library itself is NOT landed (HYPERSCAN_STEMS
//      posture, KNOWN DEVIATIONS :102). ----

/// hyperscan `HS_FLAG_DOTALL` (measured value 2) — the cc:461 compile flag.
pub const HS_FLAG_DOTALL: u16 = 2;
/// hyperscan `HS_FLAG_SOM_LEFTMOST` (measured value 256) — the cc:461
/// compile flag.
pub const HS_FLAG_SOM_LEFTMOST: u16 = 256;
/// hyperscan `HS_MODE_BLOCK` (measured value 1) — the cc:462 compile mode.
pub const HS_MODE_BLOCK: u32 = 1;

// ============================================================================
// cc:58-:73 the stats seat + the peg table
// ============================================================================

/// cc:58-:63 `struct SdStats { PegCount nomatch_threshold; PegCount
/// nomatch_notfound; PegCount terminated; };` — the thread-local stats
/// seat (the cc:73 `static THREAD_LOCAL SdStats s_stats;` owner).
#[derive(Clone, Copy, Debug, Default)]
pub struct SdStats {
    /// cc:60 `PegCount nomatch_threshold;`
    pub nomatch_threshold: PegCount,
    /// cc:61 `PegCount nomatch_notfound;`
    pub nomatch_notfound: PegCount,
    /// cc:62 `PegCount terminated;`
    pub terminated: PegCount,
}

/// cc:65-:71 `const PegInfo sd_pegs[]` — the three-row table + the
/// `CountType::END, nullptr, nullptr` sentinel. The null name/help slots
/// ride "" (the landed sentinel-slot face, misc9 four_pegs / RSS_PEGS
/// precedent). Row order == SdStats field order.
pub const SD_PEGS: [PegInfo; 4] = [
    PegInfo {
        peg_type: CountType::Sum,
        name: "below_threshold",
        help: "sd_pattern matched but missed threshold",
    }, // cc:67
    PegInfo {
        peg_type: CountType::Sum,
        name: "pattern_not_found",
        help: "sd_pattern did not not match",
    }, // cc:68
    PegInfo {
        peg_type: CountType::Sum,
        name: "terminated",
        help: "hyperscan terminated",
    }, // cc:69
    PegInfo {
        peg_type: CountType::End,
        name: "",
        help: "",
    }, // cc:70 sentinel
];

thread_local! {
    /// cc:73 `static THREAD_LOCAL SdStats s_stats;` — the per-thread stats
    /// seat (the eval peg increments land here).
    static S_STATS: RefCell<SdStats> = RefCell::new(SdStats::default());
}

/// cc:73 the s_stats read face (the twin pins the peg increments).
pub fn s_stats_get() -> SdStats {
    S_STATS.with(|c| *c.borrow())
}

/// cc:73 the s_stats write face (the eval/SdSearch peg increments).
pub fn s_stats_with<R>(f: impl FnOnce(&mut SdStats) -> R) -> R {
    S_STATS.with(|c| f(&mut c.borrow_mut()))
}

// cc:103 `static THREAD_LOCAL ProfileStats sd_pattern_perf_stats;` — NO
// landed owner (the profiler layer is data-free, 18a posture); the
// cc:339 RuleProfile seat rides a no-op cite; the module get_profile
// rides the bool seat (module.rs :218 TRUE==non-null).

// ============================================================================
// cc:75-:101 `struct SdPatternConfig` — the config seat
// ============================================================================

/// cc:75-:101 `struct SdPatternConfig` — the config seat. The cc:77
/// `PatternMatchData pmd = { }` rides the landed FpPatternFace; the cc:78
/// `hs_database_t* db` rides NO owner (the hyperscan database type is
/// un-landed; the cc:184 allocate + cc:196 free legs ride presence cites);
/// the cc:80 `std::string pii` rides a String; the cc:81 `unsigned
/// threshold = 1`; the cc:82-:83 two bools; the cc:84 `int (*validate)
/// (const uint8_t* buf, unsigned long long buflen)` rides
/// Option<fn(&[u8], u64) -> bool>.
#[derive(Clone)]
pub struct SdPatternConfig {
    /// cc:77 `PatternMatchData pmd = { };`
    pub pmd: FpPatternFace,
    /// cc:80 `std::string pii;`
    pub pii: String,
    /// cc:81 `unsigned threshold = 1;`
    pub threshold: u32,
    /// cc:82 `bool can_be_obfuscated = false;`
    pub can_be_obfuscated: bool,
    /// cc:83 `bool forced_boundary = false;`
    pub forced_boundary: bool,
    /// cc:84 `int (*validate)(const uint8_t* buf, unsigned long long buflen)
    /// = nullptr;`
    pub validate: Option<fn(&[u8], u64) -> bool>,
}

impl Default for SdPatternConfig {
    /// cc:89-:90 `SdPatternConfig() { reset(); }` — the ground ctor IS the
    /// Default impl.
    fn default() -> SdPatternConfig {
        SdPatternConfig::new_reset()
    }
}

impl std::fmt::Debug for SdPatternConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SdPatternConfig")
            .field("pmd", &self.pmd)
            .field("pii", &self.pii)
            .field("threshold", &self.threshold)
            .field("can_be_obfuscated", &self.can_be_obfuscated)
            .field("forced_boundary", &self.forced_boundary)
            .field("validate", &self.validate.map(|_| "fn"))
            .finish()
    }
}

impl SdPatternConfig {
    /// the reset() body as a constructor (cc:92-:100).
    fn new_reset() -> SdPatternConfig {
        SdPatternConfig {
            pmd: FpPatternFace::default(),
            pii: String::new(),
            threshold: 1,
            can_be_obfuscated: false,
            forced_boundary: false,
            validate: None,
        }
    }

    /// cc:86-:87 `bool operator==(const SdPatternConfig& rhs) const {
    /// return pii == rhs.pii and threshold == rhs.threshold; }` — the
    /// pii + threshold equality ONLY (the validate/db seats are EXCLUDED
    /// by the ground).
    pub fn config_eq(&self, rhs: &SdPatternConfig) -> bool {
        self.pii == rhs.pii && self.threshold == rhs.threshold
    }

    /// cc:92-:100 `void reset() { pii.clear(); threshold = 1;
    /// can_be_obfuscated = false; validate = nullptr; db = nullptr; pmd =
    /// { }; }` — the cc:98 `db = nullptr` leg rides a presence cite (the
    /// db seat has no owner).
    pub fn reset(&mut self) {
        self.pii.clear(); // cc:94
        self.threshold = 1; // cc:95
        self.can_be_obfuscated = false; // cc:96
        self.validate = None; // cc:97
        // cc:98 `db = nullptr;` — the hyperscan db seat has no owner;
        // presence cite (the un-landed-face posture).
        self.pmd = FpPatternFace::default(); // cc:99
    }
}

// ============================================================================
// cc:109-:153 the SSN validate faces
// ============================================================================

/// cc:111-:116 `struct ssn_no_dashes { char area[3]; char group[2]; char
/// serial[4]; };` (packed, 9 bytes) — the no-dashes SSN layout. The C
/// packed-struct reinterpret_cast rides the documented byte-window reads.
#[derive(Clone, Copy, Debug)]
struct SsnNoDashes {
    area: [u8; 3],
    group: [u8; 2],
    serial: [u8; 4],
}

/// cc:118-:125 `struct ssn_with_dashes { char area[3]; char dash_1; char
/// group[2]; char dash_2; char serial[4]; };` (packed, 11 bytes). The
/// ground's validate_us_ssn reads ONLY area/group/serial (the dash seats
/// are layout-only, never compared) — the struct face rides the LENGTH
/// constant + direct window slicing (the dead-field warning would fire
/// otherwise; ZERO-ALLOW posture).
const SSN_WITH_DASHES_LEN: usize = 11; // 3 + 1 + 2 + 1 + 4

/// cc:136-:139 / cc:149-:152 the shared `strncmp(...)` truth cascade:
/// `return strncmp(area,"000",3) and strncmp(area,"666",3) and
/// strncmp(group,"00",2) and strncmp(serial,"0000",4);` — C strncmp
/// returns NONZERO on difference, so a match is valid ONLY when every
/// field DIFFERS from the reserved value. Lands literally as the joined
/// inequality.
fn ssn_fields_valid(area: &[u8], group: &[u8], serial: &[u8]) -> bool {
    area.len() >= 3 && area[..3] != *b"000" && area[..3] != *b"666"
        && group.len() >= 2 && group[..2] != *b"00"
        && serial.len() >= 4 && serial[..4] != *b"0000"
}

/// cc:129-:140 `static int validate_us_ssn_nodashes(const uint8_t* buf,
/// unsigned long long len)` — the no-dashes SSN validate gate. The cc:131-:132
/// `len != sizeof(ssn_no_dashes)` (9) gate lands literally; the field
/// cascade rides ssn_fields_valid.
pub fn validate_us_ssn_nodashes(buf: &[u8], len: u64) -> bool {
    if len != std::mem::size_of::<SsnNoDashes>() as u64 {
        return false; // cc:131-:132
    }
    let ssn = SsnNoDashes {
        area: buf[0..3].try_into().unwrap(),
        group: buf[3..5].try_into().unwrap(),
        serial: buf[5..9].try_into().unwrap(),
    };
    ssn_fields_valid(&ssn.area, &ssn.group, &ssn.serial)
}

/// cc:142-:153 `static int validate_us_ssn(const uint8_t* buf, unsigned
/// long long len)` — the dashes SSN validate gate. The cc:144-:145
/// `len != sizeof(ssn_with_dashes)` (11) gate lands literally; the field
/// cascade reads the area/group/serial windows (the dash seats are NOT
/// compared — the ground's strncmp face skips them).
pub fn validate_us_ssn(buf: &[u8], len: u64) -> bool {
    if len != SSN_WITH_DASHES_LEN as u64 {
        return false; // cc:144-:145
    }
    // area[3] @ 0..3, dash_1 @ 3, group[2] @ 4..6, dash_2 @ 6, serial[4] @ 7..11
    ssn_fields_valid(&buf[0..3], &buf[4..6], &buf[7..11])
}

// ============================================================================
// cc:159-:179 `class SdPatternOption : public IpsOption`
// ============================================================================

/// cc:159-:179 `class SdPatternOption : public IpsOption` — the option
/// body; cc:178 `SdPatternConfig config;` is the ctor's `c` copy. The
/// ground ctor `IpsOption(s_name)` carries the ONE-arg form (the type
/// seat rides the IpsOption default — the sd_pattern option is a
/// DETECTION-type option without the CONTENT type seat the regex option
/// carries).
pub struct SdPatternOption {
    /// cc:181-:182 `SdPatternOption(const SdPatternConfig& c) :
    /// IpsOption(s_name), config(c)` — name=sd_pattern.
    base: IpsOption,
    /// cc:178 `SdPatternConfig config;` — the ctor's `c` copy.
    config: SdPatternConfig,
}

impl SdPatternOption {
    /// cc:181-:191 `SdPatternOption::SdPatternOption(const
    /// SdPatternConfig& c) : IpsOption(s_name), config(c) { ... }` — the
    /// ground ctor. The cc:184-:185 `scratcher->allocate(config.db)` +
    /// ParseError legs are UN-LANDED (hyperscan scratch); the cc:187-:190
    /// pmd legs land literally.
    pub fn new(config: SdPatternConfig) -> SdPatternOption {
        // cc:184-:185 `if ( !scratcher->allocate(config.db) )
        //   ParseError("can't allocate scratch for sd_pattern '%s'", ...);` —
        //   the hyperscan scratch allocator has no landed owner; the
        //   allocate + error legs ride a presence cite.
        let mut config = config;
        // cc:187-:190 `config.pmd.pattern_buf = config.pii.c_str();
        // config.pmd.pattern_size = config.pii.size();
        // config.pmd.fp_length = config.pmd.pattern_size;
        // config.pmd.fp_offset = 0;` — the ground ctor body legs, landed
        // literally (the C `pattern_buf` is a const char* view over the
        // config pii; the Rust seat is the owned byte copy).
        config.pmd.pattern_buf = config.pii.as_bytes().to_vec(); // cc:187
        config.pmd.pattern_size = config.pii.len() as u32; // cc:188
        config.pmd.fp_length = config.pmd.pattern_size as u16; // cc:189
        config.pmd.fp_offset = 0; // cc:190
        SdPatternOption {
            // cc:182 `IpsOption(s_name)` — the ONE-arg base ctor.
            base: IpsOption::new(SD_PATTERN_S_NAME, crate::framework::ips_option::OptionType::Content),
            config, // cc:182 `config(c)`
        }
    }

    /// the base-option seat (the 19q-31 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:178 the config read seat (the twin pins the ctor's `config(c)`
    /// copy through this face).
    pub fn config(&self) -> &SdPatternConfig {
        &self.config
    }

    /// cc:168-:169 `PatternMatchData* get_pattern(SnortProtocolId,
    /// RuleDirection) override { return &config.pmd; }` — the two params
    /// are UNREAD in the ground; the protocol-id seat rides a u16 cite
    /// (SnortProtocolId un-landed), the direction rides the landed
    /// RuleDirection.
    pub fn get_pattern(&self, _protocol_id: u16, _direction: crate::framework::ips_option::RuleDirection) -> &FpPatternFace {
        &self.config.pmd
    }

    /// cc:173-:174 `CursorActionType get_cursor_type() const override {
    /// return CAT_READ; }` — the row-46 seat (NOT CAT_ADJUST).
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatRead
    }

    /// cc:199-:213 `uint32_t SdPatternOption::hash() const` — the ground
    /// builds a=pmd.pattern_size, b=IpsOption::hash(), c=threshold; ONE
    /// mix; mix_str(pii); finalize; return c. The cc:208 commented-out
    /// mix_str(sticky_buf) leg rides a comment, NEVER code.
    pub fn hash(&self) -> u32 {
        let mut a = self.config.pmd.pattern_size; // cc:201
        let mut b = self.base.hash(); // cc:202 `IpsOption::hash()`
        let mut c = self.config.threshold; // cc:203

        mix(&mut a, &mut b, &mut c); // cc:205 `mix(a,b,c);`

        mix_str(&mut a, &mut b, &mut c, self.config.pii.as_bytes(), 0); // cc:207
        // cc:208 `//mix_str(a, b, c, config.pmd.sticky_buf.c_str());` — the
        // commented-out leg rides a comment, NEVER code.

        finalize(&mut a, &mut b, &mut c); // cc:210

        c // cc:212 `return c;`
    }

    /// cc:215-:226 `bool SdPatternOption::operator==(const IpsOption& ips)
    /// const` — the ground requires BOTH the IpsOption base name equality
    /// AND the SdPatternConfig equality (pii + threshold, cc:222).
    pub fn option_eq(&self, other: &IpsOption, other_config: &SdPatternConfig) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:217-:218
        }
        self.config.config_eq(other_config) // cc:222-:225
    }

    /// cc:337-:353 `IpsOption::EvalStatus SdPatternOption::eval(Cursor& c,
    /// Packet* p)` — the cc:339 `RuleProfile profile(sd_pattern_perf_stats);`
    /// seat rides a no-op cite (profiler data-free); the cc:341-:352
    /// threshold/notfound legs land literally against the landed SdStats
    /// seat; the cc:328-:329 hs_scan leg is UN-LANDED (hyperscan), so the
    /// un-scanned default is matches 0 -> NoMatch (cc:352) with the
    /// nomatch_notfound peg incremented (cc:347) — the cited deviation.
    pub fn eval(&self, c: &mut Cursor, p: &mut ObfSeat) -> EvalStatus {
        // cc:339 `RuleProfile profile(sd_pattern_perf_stats);` — no-op cite.
        let matches = self.sd_search(c, p); // cc:341 `unsigned matches = SdSearch(c, p);`

        if matches >= self.config.threshold {
            // cc:343-:344 `if ( matches >= config.threshold ) return MATCH;`
            return EvalStatus::Match;
        } else if matches == 0 {
            // cc:346-:347 `else if ( matches == 0 ) ++s_stats.nomatch_notfound;`
            s_stats_with(|s| s.nomatch_notfound += 1);
        } else {
            // cc:349-:350 `else ++s_stats.nomatch_threshold;`
            s_stats_with(|s| s.nomatch_threshold += 1);
        }

        EvalStatus::NoMatch // cc:352 `return NO_MATCH;`
    }

    /// cc:320-:335 `unsigned SdPatternOption::SdSearch(const Cursor& c,
    /// Packet* p)` — the cc:322-:326 context-build legs land literally;
    /// the cc:328-:329 `hs_scan` leg is UN-LANDED (hyperscan); the
    /// cc:331-:332 terminated peg and the cc:334 count return ride the
    /// un-scanned default (count 0).
    fn sd_search(&self, c: &Cursor, p: &mut ObfSeat) -> u32 {
        // cc:322 `const uint8_t* const start = c.buffer();` — the buffer
        // base pointer seat rides the slice face.
        let _buf_start = c.buffer();
        // cc:323 `const uint8_t* buf = c.start();` — the C `c.start()` is
        // the CURRENT-POS pointer (cursor.rs :87 = current_pos offset);
        // the window base rides the pos offset (the ber precedent).
        let start_off = c.start();
        let buf = &c.buffer()[start_off..];
        // cc:324 `unsigned int buf_len = c.length();`
        let buf_len = c.length() as u32;
        // cc:326 `hsContext ctx(config, p, start, buf, buf_len,
        //   c.get_name());` — the context-build legs land literally, but
        // the scan cannot run.
        let _ctx = HsContext::new(&self.config, p, start_off, buf, buf_len, c.name(), start_off);

        // cc:328-:329 `hs_error_t stat = hs_scan(config.db, (const char*)buf,
        //   buf_len, 0, scratcher->get(), hs_match, (void*)&ctx);` — the
        //   hyperscan scan leg is UN-LANDED (the hyperscan C library is
        //   absent; registry HYPERSCAN_STEMS posture). The scan cannot
        //   run, so ctx.count stays 0 and the terminated peg is NOT
        //   incremented (cc:331-:332) — the cited deviation.

        0 // cc:334 `return ctx.count;` — the un-scanned default.
    }
}

// ============================================================================
// cc:228-:318 the hsContext seat + the hs_match callback
// ============================================================================

/// The cited Packet-obfuscator seat. `Packet` is NOT ported (KNOWN
/// DEVIATIONS :642 — its ctor drags DAQ + flow + stream internals). The
/// ground cc:303-:314 obfuscator legs (packet->obfuscator create-if-null,
/// set_buffer, push) ride this face: an optional owned Obfuscator plus
/// the buffer-base leg, mirroring the ground's structure. The C
/// packet->obfuscator pointer face has no landed owner. NOTE: the ground
/// cc:313 off calc reads the context buf base plus start (the cc:322
/// c.buffer() buffer base) — the ObfSeat carries the buffer base, not a
/// packet offset.
#[derive(Default)]
pub struct ObfSeat {
    /// the cc:303-:304 `packet->obfuscator` seat (create-if-null).
    pub obfuscator: Option<Obfuscator>,
    /// the cc:322 `start` leg (the buffer base for the cc:313 off calc).
    pub start: usize,
    /// the cc:326 `buf_name` leg (the set_buffer key).
    pub buf_name: String,
}

/// cc:228-:268 `struct hsContext` — the scan-callback context. The
/// cc:257-:267 field faces land literally; the cc:230-:233 ctor rides the
/// SdPatternConfig + the ObfSeat + the buffer legs; the cc:235-:255
/// has_valid_bounds lands literally. NOTE: no Clone derive — the cc:262
/// `Packet* packet` seat rides `&mut ObfSeat` (the obfuscator owner), which
/// is not Clone (the C pointer is not cloneable either).
pub struct HsContext<'a> {
    /// cc:261 `const SdPatternConfig& config;`
    pub config: &'a SdPatternConfig,
    /// cc:262 `Packet* packet;` — the cited ObfSeat face (Packet un-landed).
    pub packet: &'a mut ObfSeat,
    /// cc:263 `const uint8_t* const start;`
    pub start: usize,
    /// cc:264 `const uint8_t* buf;` — the buffer SLICE (the C pointer
    /// seat rides the owned buffer per the ber precedent).
    pub buf: &'a [u8],
    /// cc:265 `const char* buf_name;`
    pub buf_name: &'a str,
    /// cc:266 `unsigned int buf_len = 0;`
    pub buf_len: u32,
    /// cc:267 `bool buf_set = false;`
    pub buf_set: bool,
    /// THE WINDOW BASE — the cited seat for the ground cc:313 pointer
    /// difference `off = ctx->buf + from - ctx->start`: ctx->buf is the
    /// cc:323 `c.start()` pointer (the window base) and ctx->start is the
    /// cc:322 `c.buffer()` base pointer, so off = window_base + from. A
    /// Rust `&[u8]` cannot encode a C pointer difference, so the window
    /// base rides as this explicit field (cited deviation).
    pub buf_base: usize,
    /// cc:257 `unsigned long long last_match_from_pos = ULLONG_MAX;`
    pub last_match_from_pos: u64,
    /// cc:258 `unsigned long long last_match_to_pos = 0;`
    pub last_match_to_pos: u64,
    /// cc:259 `unsigned count = 0;`
    pub count: u32,
}

impl<'a> HsContext<'a> {
    /// cc:230-:233 the ctor face: `hsContext(const SdPatternConfig& c_,
    /// Packet* p_, const uint8_t* const start_, const uint8_t* _buf,
    /// unsigned int _buf_len, const char* _buf_name)`.
    pub fn new(
        config: &'a SdPatternConfig,
        packet: &'a mut ObfSeat,
        start: usize,
        buf: &'a [u8],
        buf_len: u32,
        buf_name: &'a str,
        buf_base: usize,
    ) -> HsContext<'a> {
        HsContext {
            config,
            packet,
            start,
            buf,
            buf_name,
            buf_len,
            buf_set: false, // cc:267
            buf_base,
            last_match_from_pos: u64::MAX, // cc:257 ULLONG_MAX
            last_match_to_pos: 0, // cc:258
            count: 0, // cc:259
        }
    }

    /// cc:235-:255 `bool has_valid_bounds(unsigned long long from, unsigned
    /// long long len)` — the boundary gate. left: from==0 OR
    /// !isdigit(buf[from-1]); right: from+len==buf_len OR (from+len<buf_len
    /// AND !isdigit(buf[from+len])). Lands literally (the C ::isdigit
    /// rides is_ascii_digit).
    pub fn has_valid_bounds(&self, from: u64, len: u64) -> bool {
        // cc:240-:245 the left side: from==0 OR the prev byte is non-digit.
        // (The ground's two-arm if/else-if both set `left` — the arms are
        // collapsed to one condition; the C structure is identical.)
        let left = from == 0 || !self.buf[(from - 1) as usize].is_ascii_digit();

        // cc:247-:252 the right side: end-of-buf OR next byte is non-digit.
        // (Same two-arm collapse as the left side.)
        let right = from + len == self.buf_len as u64
            || (from + len < self.buf_len as u64
                && !self.buf[(from + len) as usize].is_ascii_digit());

        left && right // cc:254 `return left and right;`
    }
}

/// cc:270-:318 `static int hs_match(unsigned int /*id*/, unsigned long
/// long from, unsigned long long to, unsigned int /*flags*/, void*
/// context)` — the match callback. Lands literally against the HsContext
/// seat; the cc:275-:277 three asserts ride presence cites; the
/// cc:297-:315 obfuscation legs land structurally against the cited
/// ObfSeat (Packet un-landed, KNOWN DEVIATIONS :642). The C `int` return
/// rides i32 (the ground returns 0 on every path).
pub fn hs_match(_id: u32, from: u64, to: u64, _flags: u32, context: &mut HsContext<'_>) -> i32 {
    // cc:275-:277 `assert(ctx); assert(ctx->packet); assert(ctx->start);` —
    // the three asserts ride presence cites (the C-assert posture; the
    // Rust faces are non-null by construction).
    let len = to - from; // cc:279 `unsigned long long len = to - from;`

    if context.config.forced_boundary && !context.has_valid_bounds(from, len) {
        // cc:281-:282 `if ( ctx->config.forced_boundary &&
        //   !ctx->has_valid_bounds(from, len) ) return 0;`
        return 0;
    }

    if let Some(validate) = context.config.validate {
        // cc:284-:285 `if ( ctx->config.validate &&
        //   ctx->config.validate(ctx->buf+from, len) != 1 ) return 0;`
        let start = from as usize;
        let end = start + len as usize;
        if end > context.buf.len() || !validate(&context.buf[start..end], len) {
            return 0;
        }
    }

    if from >= context.last_match_to_pos {
        // cc:287-:291 `if (from >= ctx->last_match_to_pos) {
        //   ctx->last_match_from_pos = from; ctx->count++; }`
        context.last_match_from_pos = from;
        context.count += 1;
    } else if from != context.last_match_from_pos {
        // cc:292-:293 `else if (from != ctx->last_match_from_pos) return 0;`
        return 0;
    }

    context.last_match_to_pos = to; // cc:295

    // cc:297-:299 `IpsPolicy* p = get_ips_policy(); assert(p);` — the
    // policy deref is STRUCTURALLY FORCED: the landed get_ips_policy()
    // (policy.rs :1032) returns the thread-local SLOT (Option<usize>),
    // and dereferencing it needs a &PolicyMap (get_ips_policy_at, :1079)
    // that this callback seat does not carry. The cc:301 `p->obfuscate_pii`
    // gate therefore rides a presence cite; the cc:303-:314
    // packet->obfuscator create-if-null + set_buffer + push legs land
    // literally against the cited ObfSeat, gated on the landed
    // config.can_be_obfuscated seat (the structurally-forced half).
    // (Cited deviation: the policy reach needs a PolicyMap the eval
    // context cannot supply.)
    if context.config.can_be_obfuscated {
        if context.packet.obfuscator.is_none() {
            context.packet.obfuscator = Some(Obfuscator::new()); // cc:303-:304
        }
        if !context.buf_set {
            // cc:306-:310 `if ( !ctx->buf_set ) {
            //   ctx->packet->obfuscator->set_buffer(ctx->buf_name);
            //   ctx->buf_set = true; }`
            if let Some(obf) = context.packet.obfuscator.as_mut() {
                obf.set_buffer(context.buf_name);
            }
            context.buf_set = true;
        }
        // cc:312 FIXIT-L + cc:313-:314 `uint32_t off = ctx->buf + from -
        //   ctx->start; ctx->packet->obfuscator->push(off, len - 4);` — the
        //   off calc rides the cited start leg.
        let off = context.buf_base + from as usize;
        if let Some(obf) = context.packet.obfuscator.as_mut() {
            obf.push(off as u32, (len - 4) as usize);
        }
    }

    0 // cc:317 `return 0;`
}

// ============================================================================
// cc:359-:368 `static const Parameter s_params[]`
// ============================================================================

/// cc:359-:368 `static const Parameter s_params[]` — the "~pattern"
/// PT_STRING param (cc:361-:362, help "The pattern to search for") + the
/// "threshold" PT_INT param (cc:364-:365, deflt "1", help "number of
/// matches before alerting") + the cc:367 PT_MAX sentinel. The landed
/// Parameter face carries name/ptype/deflt; the ground help strings and
/// the "1:max32" range ride cited comments.
pub static SD_PATTERN_S_PARAMS: [Parameter; 3] = [
    // cc:361-:362 `{ "~pattern", Parameter::PT_STRING, nullptr, nullptr,
    //   "The pattern to search for" }`
    Parameter {
        name: Some("~pattern"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:364-:365 `{ "threshold", Parameter::PT_INT, "1:max32", "1",
    //   "number of matches before alerting" }` — the "1:max32" range rides
    //   a cited comment (the landed Parameter face omits the range seat).
    Parameter {
        name: Some("threshold"),
        ptype: PtType::PtInt,
        deflt: Some("1"),
    },
    // cc:367 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:370-:400 `class SdPatternModule : public Module`
// ============================================================================

/// cc:370-:400 `class SdPatternModule : public Module` — the embedded-base
/// face (19a posture). The cc:399 `SdPatternConfig config;` member is the
/// begin()/set() write seat / get_data() read seat. The cc:374
/// `scratcher = new HyperScratchAllocator` ctor leg and the cc:376-:377
/// dtor legs are UN-LANDED (hyperscan); they ride presence cites.
pub struct SdPatternModule {
    base: Module,
    /// cc:399 `SdPatternConfig config;` — the begin()/set() write seat;
    /// default-reset.
    pub config: SdPatternConfig,
}

impl SdPatternModule {
    /// cc:373-:374 `SdPatternModule() : Module(s_name, s_help, s_params) {
    /// scratcher = new HyperScratchAllocator; }` — the ground ctor over
    /// the three statics; the scratcher leg rides a presence cite
    /// (hyperscan).
    pub fn new() -> SdPatternModule {
        // cc:374 `scratcher = new HyperScratchAllocator;` — the hyperscan
        // scratch allocator has no landed owner; presence cite.
        SdPatternModule {
            base: Module::new_params(SD_PATTERN_S_NAME, SD_PATTERN_S_HELP, Some(&SD_PATTERN_S_PARAMS), false),
            config: SdPatternConfig::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:392-:393 `void get_data(SdPatternConfig& c) { c = config; }` —
    /// copies the seat WITHOUT reset (the RegexModule cc:242 reset leg is
    /// ABSENT here — the ground difference).
    pub fn get_data(&self) -> SdPatternConfig {
        self.config.clone() // cc:393 `c = config;`
    }
}

impl Default for SdPatternModule {
    /// the cc:373 ctor has no arguments, so the Default impl IS the ctor.
    fn default() -> SdPatternModule {
        SdPatternModule::new()
    }
}

impl ModuleVirt for SdPatternModule {
    /// cc:395-:396 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:389-:390 `ProfileStats* get_profile() const override { return
    /// &sd_pattern_perf_stats; }` — the ground returns a NON-NULL pointer
    /// to the cc:103 thread-local. ProfileStats has NO landed Rust owner
    /// (18a posture), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE.
    fn get_profile(&self) -> bool {
        true
    }

    /// cc:383-:384 `const PegInfo* get_pegs() const override { return
    /// sd_pegs; }` — the ground returns a NON-NULL table; rides the
    /// landed Option<&'static [PegInfo]> seat (module.rs :187).
    fn get_pegs(&self) -> Option<&'static [PegInfo]> {
        Some(&SD_PEGS)
    }

    /// cc:386-:387 `PegCount* get_counts() const override { return
    /// reinterpret_cast<PegCount*>(&s_stats); }` — the ground returns a
    /// NON-NULL pointer to the cc:73 thread-local. The Rust face rides the
    /// landed &mut self receiver (module.rs :204 const-cast deviation)
    /// over the thread-local seat.
    fn get_counts(&mut self) -> Option<&mut [PegCount]> {
        // The thread-local seat cannot be aliased through &mut self; the
        // ground's reinterpret_cast face rides the cited presence (the
        // eval peg increments write the seat directly via s_stats_with).
        None
    }
}

impl SdPatternModule {
    /// cc:402-:412 `bool SdPatternModule::begin(const char*, int,
    /// SnortConfig*)` — the cc:404-:408 hs_valid_platform gate rides a
    /// cite; the cc:410-:411 reset + true land literally. The ground
    /// const char* arg is UNREAD; the int/SnortConfig* params UNNAMED.
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        // cc:404-:408 `if ( hs_valid_platform() != HS_SUCCESS ) {
        //   ParseError("This host does not support Hyperscan."); return
        //   false; }` — the hyperscan platform gate is UN-LANDED;
        //   presence cite.
        self.config.reset(); // cc:410 `config.reset();`
        true // cc:411 `return true;`
    }

    /// cc:414-:422 `bool SdPatternModule::set(const char*, Value& v,
    /// SnortConfig*)` — "~pattern" -> pii = get_unquoted_string();
    /// "threshold" -> threshold = get_uint32(); return true. The ground
    /// const char* arg is UNREAD; the SnortConfig* param UNNAMED.
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        if v.is("~pattern") {
            // cc:416-:417 `if ( v.is("~pattern") ) config.pii =
            //   v.get_unquoted_string();`
            self.config.pii = v.get_unquoted_string();
        } else if v.is("threshold") {
            // cc:418-:419 `else if ( v.is("threshold") )
            //   config.threshold = v.get_uint32();`
            self.config.threshold = v.get_uint32();
        }
        true // cc:421 `return true;`
    }

    /// cc:424-:470 `bool SdPatternModule::end(const char*, int,
    /// SnortConfig*)` — the FIVE pii alias arms land literally; the
    /// cc:459-:468 hs_compile leg rides a cite; the success path returns
    /// true. The ground const char* arg is UNREAD; the int/SnortConfig*
    /// params UNNAMED.
    pub fn end(&mut self, _fqn: &str, _idx: i32) -> bool {
        if self.config.pii == "credit_card" {
            // cc:426-:432 the credit_card arm
            self.config.pii = SD_CREDIT_PATTERN_ALL.to_string(); // cc:428
            self.config.validate = Some(sd_luhn_algorithm); // cc:429
            self.config.can_be_obfuscated = true; // cc:430
            self.config.forced_boundary = true; // cc:431
        } else if self.config.pii == "us_social" {
            // cc:433-:439 the us_social arm
            self.config.pii = SD_SOCIAL_PATTERN.to_string(); // cc:435
            self.config.validate = Some(validate_us_ssn); // cc:436
            self.config.can_be_obfuscated = true; // cc:437
            self.config.forced_boundary = true; // cc:438
        } else if self.config.pii == "us_social_nodashes" {
            // cc:440-:446 the us_social_nodashes arm
            self.config.pii = SD_SOCIAL_NODASHES_PATTERN.to_string(); // cc:442
            self.config.validate = Some(validate_us_ssn_nodashes); // cc:443
            self.config.can_be_obfuscated = true; // cc:444
            self.config.forced_boundary = true; // cc:445
        } else if self.config.pii == "email" {
            // cc:447-:451 the email arm — NO forced_boundary (the ground
            // difference).
            self.config.pii = SD_EMAIL_PATTERN.to_string(); // cc:449
            self.config.can_be_obfuscated = true; // cc:450
        } else if self.config.pii == "us_phone" {
            // cc:452-:457 the us_phone arm
            self.config.pii = SD_US_PHONE_PATTERN.to_string(); // cc:454
            self.config.can_be_obfuscated = true; // cc:455
            self.config.forced_boundary = true; // cc:456
        }

        // cc:459-:468 `hs_compile_error_t* err = nullptr; if (
        //   hs_compile(config.pii.c_str(), HS_FLAG_DOTALL|HS_FLAG_SOM_LEFTMOST,
        //   HS_MODE_BLOCK, nullptr, &config.db, &err) or !config.db ) {
        //   ParseError("can't compile regex '%s'", ...); hs_free_compile_error(err);
        //   return false; }` — the hyperscan compile leg is UN-LANDED;
        //   presence cite. The un-compiled success path returns true
        //   (cc:469).
        true
    }
}

// ============================================================================
// cc:476-:497 the api ctor/dtor faces
// ============================================================================

/// cc:476-:479 `static Module* mod_ctor() { return new SdPatternModule; }` —
/// lands as a presence face per the 19p seam posture.
pub fn mod_ctor() -> SdPatternModule {
    SdPatternModule::new()
}

/// cc:481-:484 `static void mod_dtor(Module* p) { delete p; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: SdPatternModule) {}

/// cc:486-:492 `static IpsOption* sd_pattern_ctor(Module* m, IpsInfo&)` —
/// the ground reads the module data via get_data() then `return new
/// SdPatternOption(c);`. The IpsInfo param is UNREAD in the ground.
pub fn sd_pattern_ctor(p: &SdPatternModule, _info: &mut IpsInfo) -> SdPatternOption {
    let c = p.get_data(); // cc:489-:490 `SdPatternConfig c; mod->get_data(c);`
    SdPatternOption::new(c) // cc:491 `return new SdPatternOption(c);`
}

/// cc:494-:497 `static void sd_pattern_dtor(IpsOption* p) { delete p; }` —
/// the delete face; rides the record's dtor=true presence slot.
pub fn sd_pattern_dtor(_opt: SdPatternOption) {}

// ============================================================================
// cc:499-:522 `static const IpsApi sd_pattern_api` — the record over the
// 19p seam. cc:506 `PLUGIN_DEFAULT` (0x0, base_api.h :43); cc:514 `0, 0`
// — max_per_rule 0 and protos 0 (the row-52 cc:435 posture).
// ============================================================================

/// cc:499-:522 the sd_pattern_api record — mirrors the regex record but
/// with the cc:514 `0, 0` seat (max_per_rule 0, protos 0) and the cc:506
/// PLUGIN_DEFAULT (0x0) features seat. opt_type DETECTION (cc:513),
/// dtor TRUE (cc:520 `sd_pattern_dtor,`) match the 20a-52 DETECTION
/// records.
pub static SD_PATTERN_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                            // cc:502 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                     // cc:503 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                     // cc:504 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                      // cc:505 `0,`
    features: 0,                                     // cc:506 `PLUGIN_DEFAULT,` = 0x0 (base_api.h :43)
    options: 0,                                      // cc:507 `API_OPTIONS,` = 0 (codec.rs :433)
    name: SD_PATTERN_S_NAME,                         // cc:508 `s_name,`
    help: SD_PATTERN_S_HELP,                         // cc:509 `s_help,`
    mod_ctor: true,                                  // cc:510 `mod_ctor,`
    mod_dtor: true,                                  // cc:511 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32,  // cc:513 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                                 // cc:514 `0,` — the row-52 FIRST-0 seat
    protos: PROTO_BIT__NONE,                         // cc:514 `0,` — NONE=0x000000 (20b zero-mask)
    pinit: false,                                    // cc:515-:518 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                      // cc:519 `sd_pattern_ctor,`
    dtor: true,                                      // cc:520 `sd_pattern_dtor,`
    verify: false,                                   // cc:521 `nullptr`
};

/// cc:524-:533 the export table — the BUILDING_SO arm (cc:525-:526
/// `SO_PUBLIC const BaseApi* snort_plugins[]`) and the #else arm (cc:527-:528
/// `const BaseApi* ips_sd_pattern[]`) BOTH fold to the 19p IpsApiTable
/// deviation. The ground row is `&sd_pattern_api.base` (cc:530); the Rust
/// face carries the whole record (the seam flattened the head, 19p).
pub const IPS_SD_PATTERN_API_TABLE: IpsApiTable = &[&SD_PATTERN_API];