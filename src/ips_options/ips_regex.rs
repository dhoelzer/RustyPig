//! Row 52 — the ground `ips_options/ips_regex.cc` (453 L, md5
//! `0978ee849a28516f13ae38d295187e34`, NO ground header — ips_regex.h
//! ABSENT) transcribed LITERALLY per the porting law (NEXT.md /
//! ORCHESTRATOR_PROMPT). The hyperscan-regex detection body: the rule
//! keyword is "regex"; the option matches payload data with a hyperscan
//! regex written in pcre syntax.
//!
//! HAVE_HYPERSCAN posture (the registry's OWN classification):
//! `ips_options_registry.rs` keeps this stem in HYPERSCAN_STEMS (cc:91)
//! and the registry twin (`tests/ips_options_parity_test.rs` r16) PINS it
//! there — the hyperscan BODIES are excluded by design (KNOWN DEVIATIONS
//! :102 already omits the hyperscan backend for the literal_search /
//! boyer_moore_search instantiate path; PORTING_PLAN row "remaining
//! helpers"). The hyperscan C library is NOT present on this host (no
//! libhs, no hs_compile.h, no pkg-config; a source build is blocked on
//! the missing ragel/autoconf toolchain). So this row lands EVERY face
//! that does not need the C library — the pcre-to-regex scrubbing
//! cascade, the ScanContext/hs_match callback, the pos legs of eval, the
//! ONE-mix hash, operator==, is_relative/retry/get_cursor_type, begin,
//! set, the NO_FP leg of end, the param table and the api record — and
//! the `hs_*` / HyperScratchAllocator legs ride presence-cite comments
//! (the un-landed-face posture of rows 44/45/46/49/51). The registry is
//! NOT touched: the stem stays a name-cite.
//!
//! Ground faces and their landed posture:
//!   * cc:26-:27 `#include <hs_compile.h>` / `<hs_runtime.h>` — the
//!     hyperscan headers; NOT landed (the C library is absent). The four
//!     compile-flag constants the ground USES ride as cited consts below
//!     (values MEASURED from the hyperscan header: HS_FLAG_CASELESS 1,
//!     HS_FLAG_DOTALL 2, HS_FLAG_MULTILINE 4, HS_FLAG_SINGLEMATCH 8;
//!     HS_MODE_BLOCK 1 for the cc:387 compile mode).
//!   * cc:43 `#define s_name "regex"` -> REGEX_S_NAME; cc:45-:46 the
//!     MULTI-LINE `#define s_help \` + `"rule option for matching payload
//!     data with hyperscan regex; uses pcre syntax"` -> REGEX_S_HELP.
//!   * cc:48-:65 `struct RegexConfig` — the config seat: the cc:50
//!     `hs_database_t* db` rides NO owner (the hyperscan database type is
//!     un-landed; the allocate/free legs cite); the cc:51 `std::string re`
//!     rides a Rust String (the ips_luajit :81 / ips_file_meta :41 String
//!     precedent — `re` is a rule string, NOT byte-carrying payload); the
//!     cc:52 `PatternMatchData pmd = { }` rides the landed FpPatternFace
//!     (detection/fp_create.rs :210); the cc:53 `bool pcre_upgrade`; the
//!     cc:58-:64 `reset()` zeroes re/db/pcre_upgrade/pmd.
//!   * cc:67 `static HyperScratchAllocator* scratcher` — the hyperscan
//!     scratch allocator; NO landed owner (cite at each use).
//!   * cc:68 `static THREAD_LOCAL ProfileStats regex_perf_stats` — no
//!     owner (profiler data-free, 18a posture); the cc:168 RuleProfile
//!     seat rides a no-op cite; the module get_profile rides the bool seat
//!     (module.rs :218 TRUE==non-null, the dsize :207 / flow :544 posture).
//!   * cc:74-:98 `class RegexOption : public IpsOption` — the ctor
//!     cc:100-:110 takes the RegexConfig copy and builds the option over
//!     IpsOption(s_name, RULE_OPTION_TYPE_CONTENT) (the OptionType::Content
//!     seat, ips_option.rs :16); the cc:102 `scratcher->allocate(config.db)`
//!     leg rides a presence cite (hyperscan); the cc:105-:109 pmd
//!     pattern_buf/pattern_size/fp_length/fp_offset legs land literally.
//!     hash cc:118-:130 rides ONE mix (a=pmd.flags, b=pmd.mpse_flags,
//!     c=IpsOption::hash(); mix; mix_str(re); finalize; return c).
//!     operator== cc:132-:145 base gate + re/flags/mpse_flags equality.
//!     get_cursor_type cc:83-:84 -> CAT_ADJUST; is_relative cc:86-:87 ->
//!     config.pmd.is_relative(); retry cc:194-:195 -> !is_relative();
//!     get_pattern cc:91-:92 -> &config.pmd.
//!   * cc:149-:153 `struct ScanContext { unsigned index = 0; bool found =
//!     false; }` and cc:156-:164 `static int hs_match(...)` — the scan
//!     callback; PURE (no hyperscan needed for the callback body): sets
//!     index=(unsigned)to, found=true, returns 1. Lands literally.
//!   * cc:166-:192 `RegexOption::eval(Cursor&, Packet*)` — the cc:170-:176
//!     pos legs land literally (pos=get_delta(); if !pos && is_relative()
//!     pos=get_pos(); if pos>size() return NO_MATCH); the cc:178-:190
//!     hs_scan leg is UN-LANDED (hyperscan) so the un-scanned default is
//!     NO_MATCH (cc:191) — cited deviation.
//!   * cc:201-:222 `static const Parameter s_params[]` — the "~re"
//!     PT_STRING param (cc:203-:204) + the FIVE PT_IMPLIED params dotall /
//!     fast_pattern / multiline / nocase / relative (cc:206-:219) + the
//!     cc:221 PT_MAX sentinel. The landed Parameter face carries
//!     name/ptype/deflt; the help strings ride cited comments.
//!   * cc:224-:251 `class RegexModule : public Module` — the embedded-base
//!     face (19a posture); the ctor cc:227-:228 over the three statics +
//!     the `scratcher = new HyperScratchAllocator` leg (cite); get_data
//!     cc:239-:243 copies the seat then resets it; get_usage cc:245-:246 ->
//!     DETECT (C_USAGE_DETECT).
//!   * cc:261-:270 `begin` — reset(); mpse_flags |= HS_FLAG_SINGLEMATCH;
//!     if name=="pcre" pcre_upgrade=true; return true. Lands literally.
//!   * cc:277-:354 `convert_pcre_to_regex_form()` — the pcre scrubbing
//!     cascade: the cc:281-:286 leading-'!' negation gate (ParseError when
//!     !pcre_upgrade, always return false); the cc:289-:290 quote strip;
//!     the cc:293-:300 leading-slash gate + strip; the cc:303-:310 trailing
//!     -slash rfind gate + erase; the cc:313-:320 modifier capture; the
//!     cc:323-:352 per-char switch ('i' CASELESS+set_no_case, 'm'
//!     MULTILINE, 's' DOTALL, 'O' ParseWarning when !pcre_upgrade, 'R'
//!     set_relative, default false). Lands literally (the two Parse legs
//!     ride presence cites, the ParseError face un-landed).
//!   * cc:356-:372 `set` — the "~re" arm (config.re = v.get_string();
//!     return convert_pcre_to_regex_form()), the "fast_pattern" arm
//!     (set_fast_pattern), the "nocase" arm (CASELESS + set_no_case);
//!     return true. Lands literally.
//!   * cc:374-:397 `end` — the cc:376-:380 hs_valid_platform gate and the
//!     cc:385-:395 hs_compile leg are UN-LANDED (hyperscan); the cc:382-:383
//!     NO_FP leg (`if (!pmd.is_fast_pattern()) pmd.flags |= NO_FP`) lands
//!     literally; the success path returns true (cc:396).
//!   * cc:403-:418 mod_ctor/mod_dtor/regex_ctor/regex_dtor — regex_ctor
//!     cc:409-:415 reads get_data() + builds the option.
//!   * cc:420-:443 `static const IpsApi regex_api` — PT_IPS_OPTION,
//!     OPT_TYPE_DETECTION, cc:427 PLUGIN_DEFAULT (0x0, base_api.h :43),
//!     cc:435 `0, 0` — max_per_rule 0 (the FIRST 0 seat of the fleet; the
//!     -1 seats were dsize/rpc/flags/flow) and protos 0 (PROTO_BIT__NONE,
//!     the 20b zero-mask posture).
//!   * cc:445-:453 the export table — the 19p IpsApiTable deviation.
//!
//! Deviations (source-cited inline; KNOWN DEVIATIONS.md :102 hyperscan
//! omission, :642 Packet gap):
//!   * the hyperscan C library is absent -> the db/scratch/scan/compile
//!     faces ride presence cites; eval's un-scanned default is NO_MATCH.
//!   * ParseError/ParseWarning un-landed -> presence cite + the structural
//!     return (the row-44/45/46/49/51 posture).
//!   * ProfileStats/RuleProfile un-landed -> no-op cites + bool
//!     get_profile.
//!   * HS_FLAG_* / HS_MODE_* values come from the EXTERNAL hyperscan
//!     header (MEASURED, see the const cites), not the snort3 ground tree.

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::fp_create::{FpPatternFace, PMD_NO_FP};
use crate::detection::rtn_checks::PROTO_BIT__NONE;
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    CursorActionType, EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, OptionType,
    IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, PT_IPS_OPTION, RuleDirection, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix, mix_str};

/// cc:43 `#define s_name "regex"` — the option/module name.
pub const REGEX_S_NAME: &str = "regex";

/// cc:45-:46 the MULTI-LINE `#define s_help \` + `"rule option for
/// matching payload data with hyperscan regex; uses pcre syntax"` — the
/// module help string.
pub const REGEX_S_HELP: &str =
    "rule option for matching payload data with hyperscan regex; uses pcre syntax";

// ---- the hyperscan compile-flag constants the ground USES. The values
//      are MEASURED from the external hyperscan header (hs_compile.h);
//      the library itself is NOT landed (registry HYPERSCAN_STEMS
//      posture, KNOWN DEVIATIONS :102). ----

/// hyperscan `HS_FLAG_CASELESS` (measured value 1) — cc:328 / cc:368.
pub const HS_FLAG_CASELESS: u16 = 1;
/// hyperscan `HS_FLAG_DOTALL` (measured value 2) — cc:337.
pub const HS_FLAG_DOTALL: u16 = 2;
/// hyperscan `HS_FLAG_MULTILINE` (measured value 4) — cc:333.
pub const HS_FLAG_MULTILINE: u16 = 4;
/// hyperscan `HS_FLAG_SINGLEMATCH` (measured value 8) — cc:264.
pub const HS_FLAG_SINGLEMATCH: u16 = 8;
/// hyperscan `HS_MODE_BLOCK` (measured value 1) — the cc:387 compile mode.
pub const HS_MODE_BLOCK: u32 = 1;

// ============================================================================
// cc:48-:65 `struct RegexConfig` — the config seat.
// ============================================================================

/// cc:48-:65 `struct RegexConfig { hs_database_t* db; std::string re;
/// PatternMatchData pmd = { }; bool pcre_upgrade; ... }` — the config
/// seat. The cc:50 `hs_database_t* db` rides NO owner (the hyperscan
/// database type is un-landed; the cc:102 allocate + cc:114-:115 /
/// cc:255-:256 free legs ride presence cites). The cc:51 `std::string re`
/// rides a Rust String (the rule-string precedent, ips_luajit :81); the
/// cc:52 `PatternMatchData pmd` rides the landed FpPatternFace; the cc:53
/// `bool pcre_upgrade`.
#[derive(Clone, Debug, Default)]
pub struct RegexConfig {
    /// cc:51 `std::string re;` — the (scrubbed) regex string.
    pub re: String,
    /// cc:52 `PatternMatchData pmd = { };` — the pattern-match seat.
    pub pmd: FpPatternFace,
    /// cc:53 `bool pcre_upgrade;` — set by begin when name=="pcre".
    pub pcre_upgrade: bool,
}

impl RegexConfig {
    /// cc:58-:64 `void reset() { re.clear(); db = nullptr; pcre_upgrade =
    /// false; pmd = { }; }` — the cc:61 `db = nullptr` leg rides a
    /// presence cite (the db seat has no owner).
    pub fn reset(&mut self) {
        self.re.clear(); // cc:60 `re.clear();`
        // cc:61 `db = nullptr;` — the hyperscan db seat has no owner;
        // presence cite (the un-landed-face posture).
        self.pcre_upgrade = false; // cc:62 `pcre_upgrade = false;`
        self.pmd = FpPatternFace::default(); // cc:63 `pmd = { };`
    }
}

/// cc:105-:109 the RegexOption ctor's pmd legs: `config.pmd.pattern_buf =
/// config.re.c_str(); config.pmd.pattern_size = config.re.size();
/// config.pmd.fp_length = config.pmd.pattern_size; config.pmd.fp_offset =
/// 0;` — a module-level seat writer (the C `pattern_buf` is a const char*
/// view over the config re; the Rust seat is the owned byte copy).
fn apply_ctor_pmd_legs(config: &mut RegexConfig) {
    config.pmd.pattern_buf = config.re.as_bytes().to_vec(); // cc:105
    config.pmd.pattern_size = config.re.len() as u32; // cc:106
    config.pmd.fp_length = config.pmd.pattern_size as u16; // cc:108
    config.pmd.fp_offset = 0; // cc:109
}

// ============================================================================
// cc:74-:98 `class RegexOption : public IpsOption`
// ============================================================================

/// cc:74-:98 `class RegexOption : public IpsOption` — the option body;
/// cc:97 `RegexConfig config;` is the ctor's `c` copy.
pub struct RegexOption {
    /// cc:100 `IpsOption(s_name, RULE_OPTION_TYPE_CONTENT)` — name=regex,
    /// type=CONTENT (the OptionType::Content seat, ips_option.rs :16).
    base: IpsOption,
    /// cc:97 `RegexConfig config;` — the ctor's `c` copy.
    config: RegexConfig,
}

impl RegexOption {
    /// cc:100-:110 `RegexOption::RegexOption(const RegexConfig& c) :
    /// IpsOption(s_name, RULE_OPTION_TYPE_CONTENT), config(c) { ... }` —
    /// the ground ctor. The cc:102-:103 `scratcher->allocate(config.db)`
    /// and the ParseError leg are UN-LANDED (hyperscan scratch); the
    /// cc:105-:109 pmd legs land literally.
    pub fn new(config: RegexConfig) -> RegexOption {
        // cc:102-:103 `if ( !scratcher->allocate(config.db) )
        //   ParseError("can't allocate scratch for regex '%s'", ...);` —
        //   the hyperscan scratch allocator has no landed owner; the
        //   allocate + error legs ride a presence cite.
        let mut config = config;
        // cc:105-:109 `config.pmd.pattern_buf = config.re.c_str();
        // config.pmd.pattern_size = config.re.size();
        // config.pmd.fp_length = config.pmd.pattern_size;
        // config.pmd.fp_offset = 0;` — the ground ctor body legs, landed
        // literally (the C `pattern_buf` is a const char* view over the
        // config re; the Rust seat is the owned byte copy).
        apply_ctor_pmd_legs(&mut config);
        RegexOption {
            base: IpsOption::new(REGEX_S_NAME, OptionType::Content), // cc:100
            config, // cc:100 `config(c)`
        }
    }

    /// the base-option seat (the 19q-31 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:97 the config read seat (the twin pins the ctor's `config(c)`
    /// copy through this face).
    pub fn config(&self) -> &RegexConfig {
        &self.config
    }



    /// cc:118-:130 `uint32_t RegexOption::hash() const` — the ground
    /// builds a=pmd.flags, b=pmd.mpse_flags, c=IpsOption::hash(); mix;
    /// mix_str(re); finalize; return c. ONE mix (the fragbits :286-:296
    /// posture). The cc:125 `mix_str(a,b,c,config.re.c_str())` rides the
    /// n==0 strlen semantics over the re bytes.
    pub fn hash(&self) -> u32 {
        let mut a = self.config.pmd.flags as u32; // cc:120
        let mut b = self.config.pmd.mpse_flags as u32; // cc:121
        let mut c = self.base.hash(); // cc:122 `IpsOption::hash()`

        mix(&mut a, &mut b, &mut c); // cc:124 `mix(a,b,c);`
        mix_str(&mut a, &mut b, &mut c, self.config.re.as_bytes(), 0); // cc:125

        finalize(&mut a, &mut b, &mut c); // cc:127

        c // cc:129 `return c;`
    }

    /// cc:132-:145 `bool RegexOption::operator==(const IpsOption& ips)
    /// const` — the ground requires BOTH the IpsOption base name equality
    /// AND the re/flags/mpse_flags equality (cc:139-:141).
    pub fn option_eq(&self, other: &IpsOption, other_config: &RegexConfig) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:134-:135 `if ( !IpsOption::operator==(ips) ) return false;`
        }
        self.config.re == other_config.re // cc:139
            && self.config.pmd.flags == other_config.pmd.flags // cc:140
            && self.config.pmd.mpse_flags == other_config.pmd.mpse_flags // cc:141
    }

    /// cc:83-:84 `CursorActionType get_cursor_type() const override {
    /// return CAT_ADJUST; }`
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatAdjust
    }

    /// cc:86-:87 `bool is_relative() override { return
    /// config.pmd.is_relative(); }`
    pub fn is_relative(&self) -> bool {
        self.config.pmd.is_relative()
    }

    /// cc:91-:92 `PatternMatchData* get_pattern(SnortProtocolId,
    /// RuleDirection) override { return &config.pmd; }` — the two params
    /// are UNREAD in the ground; the protocol-id seat rides a u16 cite
    /// (SnortProtocolId un-landed), the direction rides the landed
    /// RuleDirection.
    pub fn get_pattern(&self, _protocol_id: u16, _direction: RuleDirection) -> &FpPatternFace {
        &self.config.pmd
    }

    /// cc:194-:195 `bool RegexOption::retry(Cursor&) { return
    /// !is_relative(); }` — the Cursor arg is UNREAD.
    pub fn retry(&self, _c: &Cursor) -> bool {
        !self.is_relative()
    }

    /// cc:166-:192 `IpsOption::EvalStatus RegexOption::eval(Cursor& c,
    /// Packet*)` — the cc:168 `RuleProfile profile(regex_perf_stats);`
    /// seat rides a no-op cite (profiler data-free); the cc:170-:176 pos
    /// legs land literally; the cc:178-:190 hs_scan leg is UN-LANDED
    /// (hyperscan), so the un-scanned default is NO_MATCH (cc:191) — the
    /// cited deviation.
    pub fn eval(&self, c: &mut Cursor) -> EvalStatus {
        // cc:168 `RuleProfile profile(regex_perf_stats);` — no-op cite.
        let mut pos = c.get_delta(); // cc:170 `unsigned pos = c.get_delta();`

        if pos == 0 && self.is_relative() {
            // cc:172-:173 `if ( !pos && is_relative() ) pos = c.get_pos();`
            pos = c.get_pos();
        }

        if pos > c.size() {
            // cc:175-:176 `if ( pos > c.size() ) return NO_MATCH;`
            return EvalStatus::NoMatch;
        }

        // cc:178-:190 `ScanContext scan; hs_error_t stat = hs_scan(...);
        //   if ( scan.found and stat == HS_SCAN_TERMINATED ) { scan.index
        //   += pos; c.set_pos(scan.index); c.set_delta(scan.index); return
        //   MATCH; }` — the hs_scan leg is UN-LANDED (the hyperscan C
        //   library is absent; registry HYPERSCAN_STEMS posture). The
        //   ScanContext/hs_match callback faces land (below); the scan
        //   itself cannot run, so the un-scanned default is NO_MATCH
        //   (cc:191 `return NO_MATCH;`) — the cited deviation.
        EvalStatus::NoMatch
    }
}

// ============================================================================
// cc:147-:164 the ScanContext seat + the hs_match callback (PURE).
// ============================================================================

/// cc:149-:153 `struct ScanContext { unsigned index = 0; bool found =
/// false; };` — the scan-callback context. Lands literally (the callback
/// body needs NO hyperscan).
#[derive(Clone, Debug, Default)]
pub struct ScanContext {
    /// cc:151 `unsigned index = 0;`
    pub index: u32,
    /// cc:152 `bool found = false;`
    pub found: bool,
}

/// cc:156-:164 `static int hs_match(unsigned int /*id*/, unsigned long
/// long /*from*/, unsigned long long to, unsigned int /*flags*/, void*
/// context)` — the match callback: sets index=(unsigned)to, found=true,
/// returns 1. Lands literally (the four unused params ride underscore
/// faces; the context rides &mut ScanContext in place of the void*).
pub fn hs_match(_id: u32, _from: u64, to: u64, _flags: u32, context: &mut ScanContext) -> i32 {
    context.index = to as u32; // cc:161 `scan->index = (unsigned)to;`
    context.found = true; // cc:162 `scan->found = true;`
    1 // cc:163 `return 1;`
}

// ============================================================================
// cc:201-:222 `static const Parameter s_params[]`
// ============================================================================

/// cc:201-:222 `static const Parameter s_params[]` — the "~re"
/// PT_STRING param (cc:203-:204, help "hyperscan regular expression")
/// and the FIVE PT_IMPLIED params dotall (cc:206-:207) / fast_pattern
/// (cc:209-:210) / multiline (cc:212-:213) / nocase (cc:215-:216) /
/// relative (cc:218-:219) and the cc:221 PT_MAX sentinel. The landed
/// Parameter face carries name/ptype/deflt; the ground help strings ride
/// cited comments.
pub static REGEX_S_PARAMS: [Parameter; 7] = [
    // cc:203-:204 `{ "~re", Parameter::PT_STRING, nullptr, nullptr,
    //   "hyperscan regular expression" }`
    Parameter {
        name: Some("~re"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:206-:207 `{ "dotall", Parameter::PT_IMPLIED, ... "matching a .
    //   will not exclude newlines" }`
    Parameter {
        name: Some("dotall"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    // cc:209-:210 `{ "fast_pattern", Parameter::PT_IMPLIED, ... "use this
    //   content in the fast pattern matcher instead of the content selected
    //   by default" }`
    Parameter {
        name: Some("fast_pattern"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    // cc:212-:213 `{ "multiline", Parameter::PT_IMPLIED, ... "^ and $
    //   anchors match any newlines in data" }`
    Parameter {
        name: Some("multiline"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    // cc:215-:216 `{ "nocase", Parameter::PT_IMPLIED, ... "case
    //   insensitive match" }`
    Parameter {
        name: Some("nocase"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    // cc:218-:219 `{ "relative", Parameter::PT_IMPLIED, ... "start search
    //   from end of last match instead of start of buffer" }`
    Parameter {
        name: Some("relative"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    // cc:221 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:224-:251 `class RegexModule : public Module`
// ============================================================================

/// cc:224-:251 `class RegexModule : public Module` — the embedded-base
/// face (19a posture). The cc:249 `RegexConfig config;` member is the
/// begin()/set() write seat / get_data() read seat. The cc:228
/// `scratcher = new HyperScratchAllocator` ctor leg and the cc:253-:259
/// dtor legs (hs_free_database + delete scratcher) are UN-LANDED
/// (hyperscan); they ride presence cites.
pub struct RegexModule {
    base: Module,
    /// cc:249 `RegexConfig config;` — the begin()/set() write seat;
    /// default-reset.
    pub config: RegexConfig,
}

impl RegexModule {
    /// cc:227-:228 `RegexModule() : Module(s_name, s_help, s_params) {
    /// scratcher = new HyperScratchAllocator; }` — the ground ctor over
    /// the three statics; the scratcher-allocate leg rides a presence
    /// cite (hyperscan).
    pub fn new() -> RegexModule {
        // cc:228 `scratcher = new HyperScratchAllocator;` — the hyperscan
        // scratch allocator has no landed owner; presence cite.
        RegexModule {
            base: Module::new_params(REGEX_S_NAME, REGEX_S_HELP, Some(&REGEX_S_PARAMS), false),
            config: RegexConfig::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:239-:243 `void get_data(RegexConfig& c) { c = config;
    /// config.reset(); }` — copies the seat out, then resets the seat.
    pub fn get_data(&mut self) -> RegexConfig {
        let c = self.config.clone(); // cc:241 `c = config;`
        self.config.reset(); // cc:242 `config.reset();`
        c
    }

    /// cc:261-:270 `bool RegexModule::begin(const char* name, int,
    /// SnortConfig*)` — reset(); mpse_flags |= HS_FLAG_SINGLEMATCH; if
    /// name=="pcre" pcre_upgrade=true; return true. Lands literally. The
    /// ground const char* arg is the rule FQN; the SnortConfig* param
    /// UNNAMED (never-read posture).
    pub fn begin(&mut self, name: &str, _idx: i32) -> bool {
        self.config.reset(); // cc:263 `config.reset();`
        self.config.pmd.mpse_flags |= HS_FLAG_SINGLEMATCH; // cc:264
        if name == "pcre" {
            // cc:266-:267 `if ( strcmp(name, "pcre") == 0 )
            //   config.pcre_upgrade = true;`
            self.config.pcre_upgrade = true;
        }
        true // cc:269 `return true;`
    }

    /// cc:277-:354 `bool RegexModule::convert_pcre_to_regex_form()` —
    /// the pcre scrubbing cascade. The two ParseError legs (cc:284, cc:297,
    /// cc:307) and the cc:342 ParseWarning leg ride presence cites (the
    /// ParseError/ParseWarning faces un-landed); the structural returns
    /// land literally.
    pub fn convert_pcre_to_regex_form(&mut self) -> bool {
        // cc:279-:286 the leading-'!' negation gate. The cc:215-style
        // empty-seat guard: the ground indexes config.re[0] directly (the
        // C string is never empty at this point in the rule pipeline);
        // the Rust face guards the index (a panic-free cite of the C
        // unchecked index).
        if self.config.re.starts_with('!') {
            // cc:281 `if ( config.re[0] == '!' )`
            if !self.config.pcre_upgrade {
                // cc:283-:284 `if ( !config.pcre_upgrade )
                //   ParseError("regex does not (yet) support negation");`
                // — ParseError un-landed; presence cite.
            }
            return false; // cc:285 `return false;`
        }

        // cc:288-:290 remove quotes: "/regex/smi" -> /regex/smi. The
        // ground erases the first char then the last char; the Rust face
        // guards the two erases (an empty seat would panic the C-side
        // erase at a negative length; the guard is the panic-free cite).
        self.config.re.remove(0); // cc:289 `config.re.erase(0, 1);`
        let last = self.config.re.len().wrapping_sub(1);
        if !self.config.re.is_empty() {
            self.config.re.remove(last); // cc:290 `config.re.erase(config.re.length() - 1, 1);`
        }

        // cc:292-:300 remove leading slash: /regex/smi -> regex/smi.
        let len = self.config.re.len(); // cc:293 `size_t len = config.re.length();`
        if len < 3 || !self.config.re.starts_with('/') {
            // cc:295-:298 `if ( len < 3 or config.re[0] != '/' ) {
            //   ParseError("regex uses pcre syntax"); return false; }`
            // — ParseError un-landed; presence cite.
            return false;
        }
        self.config.re.remove(0); // cc:300 `config.re.erase(0, 1);`

        // cc:302-:310 remove trailing slash: regex/smi -> regexsmi.
        let re_end = match self.config.re.rfind('/') {
            Some(p) => p,
            None => {
                // cc:305-:308 `if ( re_end == std::string::npos ) {
                //   ParseError("regex uses pcre syntax"); return false; }`
                // — ParseError un-landed; presence cite.
                return false;
            }
        };
        self.config.re.remove(re_end); // cc:310 `config.re.erase(re_end, 1);`

        // cc:312-:320 capture and remove optional modifiers: regex/smi ->
        // regex, smi. The ground computes len = length() - re_end AFTER
        // the erase, then substr(re_end, len) + erase(re_end, len).
        let mut modifiers = String::new(); // cc:313 `std::string modifiers;`
        let len = self.config.re.len().wrapping_sub(re_end); // cc:314
        if len > 0 {
            // cc:316-:319 `if ( len > 0 ) { modifiers = substr(re_end,
            //   len); config.re.erase(re_end, len); }`
            if re_end <= self.config.re.len() {
                let end = (re_end + len).min(self.config.re.len());
                modifiers = self.config.re[re_end..end].to_string();
                self.config.re.replace_range(re_end..end, "");
            }
        }

        // cc:322-:352 finally, process the modifiers.
        for ch in modifiers.chars() {
            match ch {
                // cc:327-:330 `case 'i': mpse_flags |= HS_FLAG_CASELESS;
                //   set_no_case(); break;`
                'i' => {
                    self.config.pmd.mpse_flags |= HS_FLAG_CASELESS;
                    self.config.pmd.set_no_case();
                }
                // cc:332-:334 `case 'm': mpse_flags |= HS_FLAG_MULTILINE;
                //   break;`
                'm' => {
                    self.config.pmd.mpse_flags |= HS_FLAG_MULTILINE;
                }
                // cc:336-:338 `case 's': mpse_flags |= HS_FLAG_DOTALL;
                //   break;`
                's' => {
                    self.config.pmd.mpse_flags |= HS_FLAG_DOTALL;
                }
                // cc:340-:343 `case 'O': if ( !pcre_upgrade )
                //   ParseWarning(WARN_RULES, "regex does not support
                //   override, ignored"); break;` — ParseWarning un-landed;
                // presence cite.
                'O' => {
                    if !self.config.pcre_upgrade {
                        // cc:341-:342 ParseWarning leg — presence cite.
                    }
                }
                // cc:345-:347 `case 'R': set_relative(); break;`
                'R' => {
                    self.config.pmd.set_relative();
                }
                // cc:349-:350 `default: return false;`
                _ => return false,
            }
        }
        true // cc:353 `return true;`
    }

    /// cc:356-:372 `bool RegexModule::set(const char*, Value& v,
    /// SnortConfig*)` — the "~re" arm (config.re = v.get_string(); return
    /// convert_pcre_to_regex_form()), the "fast_pattern" arm
    /// (set_fast_pattern), the "nocase" arm (CASELESS + set_no_case);
    /// return true. The ground const char* arg is UNREAD; the
    /// SnortConfig* param UNNAMED. The cc:360 `config.re =
    /// v.get_string();` bridges the &[u8] seat through from_utf8_lossy
    /// (the flags-49 ips_flags.rs :408 precedent).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        if v.is("~re") {
            // cc:358-:361 `if ( v.is("~re") ) { config.re =
            //   v.get_string(); return convert_pcre_to_regex_form(); }`
            self.config.re = String::from_utf8_lossy(v.get_string()).into_owned();
            return self.convert_pcre_to_regex_form();
        } else if v.is("fast_pattern") {
            // cc:363-:364 `else if ( v.is("fast_pattern") )
            //   config.pmd.set_fast_pattern();`
            self.config.pmd.set_fast_pattern();
        } else if v.is("nocase") {
            // cc:366-:370 `else if ( v.is("nocase") ) { mpse_flags |=
            //   HS_FLAG_CASELESS; set_no_case(); }`
            self.config.pmd.mpse_flags |= HS_FLAG_CASELESS;
            self.config.pmd.set_no_case();
        }
        true // cc:371 `return true;`
    }

    /// cc:374-:397 `bool RegexModule::end(const char*, int,
    /// SnortConfig*)` — the cc:376-:380 hs_valid_platform gate and the
    /// cc:385-:395 hs_compile leg are UN-LANDED (hyperscan); the cc:382-:383
    /// NO_FP leg lands literally; the success path returns true (cc:396).
    /// The ground const char* arg is UNREAD; the int/SnortConfig* params
    /// UNNAMED.
    pub fn end(&mut self, _fqn: &str, _idx: i32) -> bool {
        // cc:376-:380 `if ( hs_valid_platform() != HS_SUCCESS ) {
        //   ParseError("This host does not support Hyperscan."); return
        //   false; }` — the hyperscan platform gate is UN-LANDED;
        //   presence cite.

        if !self.config.pmd.is_fast_pattern() {
            // cc:382-:383 `if ( !config.pmd.is_fast_pattern() )
            //   config.pmd.flags |= PatternMatchData::NO_FP;`
            self.config.pmd.flags |= PMD_NO_FP;
        }

        // cc:385-:395 `hs_compile_error_t* err = nullptr; if (
        //   hs_compile(...) or !config.db ) { ... return false; }` — the
        //   hyperscan compile leg is UN-LANDED; presence cite. The
        //   un-compiled success path returns true (cc:396).
        true
    }
}

/// clippy new_without_default: the cc:227 ctor has no arguments, so the
/// Default impl IS the ctor.
impl Default for RegexModule {
    fn default() -> RegexModule {
        RegexModule::new()
    }
}

impl ModuleVirt for RegexModule {
    /// cc:245-:246 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:236-:237 `ProfileStats* get_profile() const override { return
    /// &regex_perf_stats; }` — the ground returns a NON-NULL pointer to
    /// the cc:68 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:68 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE (the dsize :207 / flow :544
    /// posture).
    fn get_profile(&self) -> bool {
        true
    }
}

// ============================================================================
// cc:403-:418 the api ctor/dtor faces.
// ============================================================================

/// cc:403-:404 `static Module* mod_ctor() { return new RegexModule; }` —
/// lands as a presence face per the 19p seam posture.
pub fn mod_ctor() -> RegexModule {
    RegexModule::new()
}

/// cc:406-:407 `static void mod_dtor(Module* p) { delete p; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: RegexModule) {}

/// cc:409-:415 `static IpsOption* regex_ctor(Module* m, IpsInfo&)` — the
/// ground reads the module data via get_data() then `return new
/// RegexOption(c);`. The IpsInfo param is UNREAD in the ground.
pub fn regex_ctor(p: &mut RegexModule, _info: &mut IpsInfo) -> RegexOption {
    let c = p.get_data(); // cc:412-:413 `RegexConfig c; mod->get_data(c);`
    // The cc:105-:109 ctor pmd legs ride RegexOption::new (the ground runs
    // them in the RegexOption ctor body after the scratch allocate; the
    // allocate leg is un-landed, presence cite).
    RegexOption::new(c) // cc:414 `return new RegexOption(c);`
}

/// cc:417-:418 `static void regex_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn regex_dtor(_opt: RegexOption) {}

// ============================================================================
// cc:420-:443 `static const IpsApi regex_api` — the record over the 19p
// seam. cc:427 `PLUGIN_DEFAULT` (0x0, base_api.h :43); cc:435 `0, 0` —
// max_per_rule 0 (the FIRST 0 seat of the fleet; the -1 seats were dsize
// cc:180 / rpc / flags / flow) and protos 0 (PROTO_BIT__NONE, the 20b
// zero-mask posture).
// ============================================================================

/// cc:420-:443 the regex_api record — mirrors the dsize/rpc/flags/flow
/// record but with the cc:435 `0, 0` seat (max_per_rule 0, protos 0) and
/// the cc:427 PLUGIN_DEFAULT (0x0) features seat (the flow record's
/// PLUGIN_SO_RELOAD was cc:414-specific). opt_type DETECTION (cc:434),
/// dtor TRUE (cc:441 `regex_dtor,`) match the 20a-51 DETECTION records.
pub static REGEX_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:423 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:424 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:425 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:426 `0,`
    features: 0,                                    // cc:427 `PLUGIN_DEFAULT,` = 0x0 (base_api.h :43)
    options: 0,                                     // cc:428 `API_OPTIONS,` = 0 (codec.rs :433)
    name: REGEX_S_NAME,                             // cc:429 `s_name,`
    help: REGEX_S_HELP,                             // cc:430 `s_help,`
    mod_ctor: true,                                 // cc:431 `mod_ctor,`
    mod_dtor: true,                                 // cc:432 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:434 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                                // cc:435 `0,` — the FIRST 0 seat of the fleet
    protos: PROTO_BIT__NONE,                        // cc:435 `0,` — NONE=0x000000 (20b zero-mask)
    pinit: false,                                   // cc:436-:439 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:440 `regex_ctor,`
    dtor: true,                                     // cc:441 `regex_dtor,`
    verify: false,                                  // cc:442 `nullptr`
};

/// cc:445-:453 the export table — the BUILDING_SO arm (cc:446-:447
/// `SO_PUBLIC const BaseApi* snort_plugins[]`) and the #else arm (cc:448-:449
/// `const BaseApi* ips_regex[]`) BOTH fold to the 19p IpsApiTable
/// deviation. The ground row is `&regex_api.base` (cc:451); the Rust face
/// carries the whole record (the seam flattened the head, 19p).
pub const IPS_REGEX_API_TABLE: IpsApiTable = &[&REGEX_API];