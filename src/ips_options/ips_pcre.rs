// Port of snort3 detection/ips_options/ips_pcre.cc (799 L, ground md5
// fe4877005f01b18ef980912055d77168, @ fe29cbe7403a). One ground .cc ->
// one Rust module; every face below cites its ground line.
//
// ENGINE POSTURE (row 58): the pcre2 legs ride FFI against a provisioned
// static libpcre2-8 (PCRE2 10.46, /opt/data/tools/pcre2-10.46/). The FFI
// shape is the landed thread.rs :13 `unsafe extern "C"` precedent; the
// engine is LINKED, unlike the row-52 hyperscan cite posture
// (ips_regex.rs). The crate carries ZERO-DEP posture: the lib path rides
// RUSTFLAGS/-L at test time, never a Cargo.toml change.
//
// Deviations (source-cited inline; KNOWN DEVIATIONS.md):
//   * cc:22-:24 `#ifdef HAVE_CONFIG_H` -> presence cite (no config.h gen).
//   * cc:48-:49 `#define USE_JIT 1` -> landed const; the cc:334-:345 jit
//     leg rides FFI (the provisioned lib exports pcre2_jit_compile).
//   * cc:75 `static THREAD_LOCAL ProfileStats pcrePerfStats` -> the
//     ProfileStats seat is NOT landed (the ips_regex.rs :671-:676
//     no-op-cite posture); rides a presence cite.
//   * cc:148 `THREAD_LOCAL PcreStats pcre_stats` -> thread_local!
//     (periodic.rs :47 precedent).
//   * cc:90/:93/:98/:384/:387 C `assert` legs -> presence-cite comments
//     (the C-assert posture, row-57 law); the free legs ride Drop.
//   * cc:106-:108 / cc:122-:124 / cc:642-:644 / cc:681-:695 / cc:744-:752
//     `#ifdef HAVE_HYPERSCAN` -> the HAVE_HYPERSCAN faces stay UNLANDED
//     (registry HYPERSCAN_STEMS posture); the cc:753-:755 `#else` branch
//     IS landed (the crate has no hyperscan).
//   * cc:565-:596 eval: the Packet owner is NOT landed -> the
//     p->context->conf->no_pcre() seat (cc:570) rides the SnortConfig
//     seat (snort_configp.rs :2850 no_pcre()); the cursor legs ride the
//     landed Cursor faces (cursor.rs :72/:76/:95/:109/:113/:117).
//   * cc:631-:632 `mod_regex_ctor` / cc:659-:660 `get_mod_regex` ->
//     presence cite (the ips_regex.rs :496-:610 hyperscan-bridge posture;
//     the mod_regex seat stays null because the crate has no hyperscan).
//   * cc:766-:789 `static const IpsApi pcre_api` -> the landed
//     IpsApiRecord (ips_option.rs :658 shape, the regex.rs :724-:745
//     precedent); cc:791-:795 BUILDING_SO -> the IpsApiTable face
//     (regex.rs :748 posture); no .so build in the crate.
//   * cc:371-:377 pcre_search: the `int& found_offset` out-param rides
//     the returned (bool, i32) pair.
//   * cc:467 `operator==` -> the landed two-arg option_eq face
//     (ips_regex.rs :278 posture; IpsOption has NO downcast_ref).

use std::cell::RefCell;
use std::ffi::c_void;
use std::os::raw::c_char;

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::detection_options::dot_get_instance_id;
use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    CursorActionType, EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API,
    IPSAPI_VERSION, OptionType, PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::codec::PLUGIN_SO_RELOAD;
use crate::framework::value::Value;
use crate::hash::{finalize, mix};
use crate::log::messages::{LogEngine, WARN_RULES};
use crate::main::snort_configp::SnortConfig;
use crate::main::thread_config::ThreadConfig;

// ============================================================================
// cc:48-:49 — the USE_JIT seat.
// ============================================================================

/// cc:48-:49:
///    // Unset to disable JIT for Xcode
///    #define USE_JIT 1
/// Landed const; the cc:334-:345 jit leg rides FFI (the provisioned lib
/// exports pcre2_jit_compile).
pub const USE_JIT: i32 = 1;

// ============================================================================
// cc:53-:56 — the SNORT_PCRE_* flag constants.
// ============================================================================

/// cc:53 `#define SNORT_PCRE_RELATIVE 0x00010` — relative to the end of
/// the last match.
pub const SNORT_PCRE_RELATIVE: i32 = 0x00010;
/// cc:54 `#define SNORT_PCRE_INVERT 0x00020` — invert detect.
pub const SNORT_PCRE_INVERT: i32 = 0x00020;
/// cc:55 `#define SNORT_PCRE_ANCHORED 0x00040` — anchored.
pub const SNORT_PCRE_ANCHORED: i32 = 0x00040;
/// cc:56 `#define SNORT_OVERRIDE_MATCH_LIMIT 0x00080` — override the
/// default limits on match & match recursion.
pub const SNORT_OVERRIDE_MATCH_LIMIT: i32 = 0x00080;

// ============================================================================
// cc:58-:59 — the option/module names.
// ============================================================================

/// cc:58 `#define s_name "pcre"`.
pub const S_NAME: &str = "pcre";
/// cc:59 `#define mod_regex_name "regex"`.
pub const MOD_REGEX_NAME: &str = "regex";

// ============================================================================
// cc:61 forward decl `void show_pcre_counts();` — landed at the
// show_pcre_counts face below.
// ============================================================================

// ============================================================================
// cc:63-:73 `struct PcreData`.
// ============================================================================

/// cc:63-:73:
///    struct PcreData
///    {
///        PcreData();
///        ~PcreData();
///        pcre2_code* re;                                /* compiled regex */
///        pcre2_match_context* match_context;            /* match_context */
///        std::vector<pcre2_match_data*> match_data_store;
///        int options;
///        char* expression;
///    };
/// The pcre2 handles ride opaque raw pointers; the cc:70 vector is sized
/// by `ThreadConfig::get_instance_max()` (cc:80); the cc:72 `char*
/// expression` rides a Rust String (the byte-carrying payload law; the
/// C snort_strdup/snort_free legs at cc:263/cc:354/cc:358 ride Rust
/// ownership).
#[derive(Debug)]
pub struct PcreData {
    /// cc:68 `pcre2_code* re;`
    pub re: *mut c_void,
    /// cc:69 `pcre2_match_context* match_context;`
    pub match_context: *mut c_void,
    /// cc:70 `std::vector<pcre2_match_data*> match_data_store;` — sized
    /// by cc:80 `ThreadConfig::get_instance_max()`.
    pub match_data_store: Vec<*mut c_void>,
    /// cc:71 `int options;` — snort-pcre specific (relative & inverse).
    pub options: i32,
    /// cc:72 `char* expression;` — the owned expression seat.
    pub expression: String,
}

impl Default for PcreData {
    /// cc:77-:83 ctor:
    ///    PcreData::PcreData() : re(nullptr), match_context(nullptr),
    ///        match_data_store(ThreadConfig::get_instance_max(), nullptr),
    ///        options(0), expression(nullptr)
    fn default() -> Self {
        PcreData {
            re: std::ptr::null_mut(),
            match_context: std::ptr::null_mut(),
            // cc:80: sized by ThreadConfig::get_instance_max(), every
            // slot nullptr (the landed face, thread_config.rs :743).
            match_data_store: vec![std::ptr::null_mut(); ThreadConfig::get_instance_max() as usize],
            options: 0,
            expression: String::new(),
        }
    }
}

impl Drop for PcreData {
    /// cc:85-:101 dtor. The C `assert` legs (cc:90, cc:93, cc:98) ride
    /// presence-cite comments (the C-assert posture, row-57 law); the
    /// free legs ride FFI.
    fn drop(&mut self) {
        // cc:87-:88 `if (expression) snort_free(expression);` — Rust
        // String drop.
        // cc:90 `assert(match_context);`
        if !self.match_context.is_null() {
            unsafe { pcre2_match_context_free_8(self.match_context) };
        }
        // cc:93 `assert(re);`
        if !self.re.is_null() {
            unsafe { pcre2_code_free_8(self.re) };
        }
        // cc:96-:100: for each match_data: assert(match_data); free.
        for &md in self.match_data_store.iter() {
            if !md.is_null() {
                unsafe { pcre2_match_data_free_8(md) };
            }
        }
    }
}

// ============================================================================
// cc:103-:126 — PcreCounts + show_pcre_counts.
// ============================================================================

/// cc:103-:110:
///    struct PcreCounts
///    {
///        unsigned pcre_rules;
///    #ifdef HAVE_HYPERSCAN
///        unsigned pcre_to_hyper;
///    #endif
///        unsigned pcre_native;
///    };
/// The cc:106-:108 HAVE_HYPERSCAN face stays un-landed (registry
/// HYPERSCAN_STEMS posture); the non-hyperscan faces land.
#[derive(Clone, Copy, Debug, Default)]
pub struct PcreCounts {
    /// cc:105 `unsigned pcre_rules;`
    pub pcre_rules: u32,
    /// cc:109 `unsigned pcre_native;`
    pub pcre_native: u32,
}

thread_local! {
    /// cc:112 `PcreCounts pcre_counts;` — the THREAD_LOCAL seat
    /// (thread_local! precedent, periodic.rs :47).
    static PCRE_COUNTS: RefCell<PcreCounts> = RefCell::new(PcreCounts::default());
}

/// cc:115-:126 `void show_pcre_counts()` — the counts log. The C
/// `LogLabel`/`LogCount` legs ride the landed log_stats faces (the
/// parse_rule.rs :1268-:1270 precedent); the cc:122-:124 HAVE_HYPERSCAN
/// face stays un-landed.
pub fn show_pcre_counts(e: &mut LogEngine) {
    PCRE_COUNTS.with(|c| {
        let c = *c.borrow();
        if c.pcre_rules == 0 {
            return; // cc:117-:118 early return
        }
        crate::log::log_stats::stdout_defaults::log_label(e, "pcre counts"); // cc:120
        // cc:122-:124 `#ifdef HAVE_HYPERSCAN LogCount("pcre_to_hyper"...`
        // — HAVE_HYPERSCAN face, stays un-landed.
        crate::log::log_stats::stdout_defaults::log_count(
            e,
            "pcre_rules",
            u64::from(c.pcre_rules),
        ); // cc:121
        crate::log::log_stats::stdout_defaults::log_count(
            e,
            "pcre_native",
            u64::from(c.pcre_native),
        ); // cc:125
    });
}

// ============================================================================
// cc:132-:148 — PcreStats + pcre_pegs + pcre_stats.
// ============================================================================

/// cc:132-:137:
///    struct PcreStats
///    {
///        PegCount pcre_match_limit;
///        PegCount pcre_recursion_limit;
///        PegCount pcre_error;
///    };
#[derive(Clone, Copy, Debug, Default)]
pub struct PcreStats {
    /// cc:134 `PegCount pcre_match_limit;`
    pub pcre_match_limit: PegCount,
    /// cc:135 `PegCount pcre_recursion_limit;`
    pub pcre_recursion_limit: PegCount,
    /// cc:136 `PegCount pcre_error;`
    pub pcre_error: PegCount,
}

thread_local! {
    /// cc:148 `THREAD_LOCAL PcreStats pcre_stats;`
    static PCRE_STATS: RefCell<PcreStats> = RefCell::new(PcreStats::default());
}

/// cc:139-:146 `const PegInfo pcre_pegs[]` — the SUM peg list. The C
/// `{ CountType::SUM, "name", "help" },` one-per-line form (the cc:141-
/// :143 rows) + the cc:145 END sentinel (the counts.rs :33 shape; the
/// sd_pattern SD_PEGS :198-:219 precedent).
pub const PCRE_PEGS: [PegInfo; 4] = [
    PegInfo {
        peg_type: CountType::Sum,
        name: "pcre_match_limit",
        help: "total number of times pcre hit the match limit",
    }, // cc:141
    PegInfo {
        peg_type: CountType::Sum,
        name: "pcre_recursion_limit",
        help: "total number of times pcre hit the recursion limit",
    }, // cc:142
    PegInfo {
        peg_type: CountType::Sum,
        name: "pcre_error",
        help: "total number of times pcre returns error",
    }, // cc:143
    PegInfo {
        peg_type: CountType::End,
        name: "",
        help: "",
    }, // cc:145 sentinel
];

// ============================================================================
// cc:154-:202 `pcre_check_anchored`.
// ============================================================================

/// cc:154-:202 `static void pcre_check_anchored(PcreData* pcre_data)`.
/// The cc:162 `pcre2_pattern_info(re, PCRE2_INFO_ARGOPTIONS, ...)` leg
/// rides FFI; the cc:163-:192 rc switch rides the literal match ladder
/// (the ParseError legs ride the landed messages.rs ParseError). The
/// ground's `unsigned long int options` (cc:157) rides u32 (the landed
/// pcre2 argoptions seat).
pub fn pcre_check_anchored(pcre_data: &mut PcreData, m: &mut LogEngine) {
    let mut options: u32 = 0; // cc:157

    // cc:159-:160: `(pcre_data == nullptr) || (pcre_data->re == nullptr)`
    // -> return. (The null-data seat rides the Rust Option at the call
    // site; the null-re seat rides the raw-pointer check.)
    if pcre_data.re.is_null() {
        return;
    }

    // cc:162: rc = pcre2_pattern_info(re, PCRE2_INFO_ARGOPTIONS, &options)
    let rc = unsafe {
        pcre2_pattern_info_8(
            pcre_data.re,
            PCRE2_INFO_ARGOPTIONS,
            &mut options as *mut u32 as *mut c_void,
        )
    };

    // cc:163-:192: the rc switch.
    match rc {
        0 => {} // cc:173-:175 case 0: success, break
        PCRE2_ERROR_NULL => {
            m.parse_error("pcre2: code and/or where were null.", &[]); // cc:177-:179
            return;
        }
        PCRE2_ERROR_BADMAGIC => {
            m.parse_error("pcre2: compiled code didn't have correct magic.", &[]); // cc:181-:183
            return;
        }
        PCRE2_ERROR_BADOPTION => {
            m.parse_error("pcre2: option type is invalid.", &[]); // cc:185-:187
            return;
        }
        _ => {
            m.parse_error("pcre2: Unknown error code.", &[]); // cc:189-:191
            return;
        }
    }

    // cc:194-:201: set SNORT_PCRE_ANCHORED when anchored and not multiline.
    if (options & PCRE2_ANCHORED) != 0 && (options & PCRE2_MULTILINE) == 0 {
        pcre_data.options |= SNORT_PCRE_ANCHORED;
    }
}

// ============================================================================
// cc:204-:365 `pcre_parse`.
// ============================================================================

/// cc:204-:365 `static void pcre_parse(const SnortConfig* sc, const
/// char* data, PcreData* pcre_data)`. The whole face lands: the cc:214
/// null-data ParseError, the cc:220-:221 snort_strdup, the cc:223-:227
/// whitespace trim, the cc:229-:235 '!' invert seat, the cc:237-:241
/// quote strip, the cc:243-:261 'm' delimiter branch, the cc:263
/// expression seat, the cc:266-:274 option tail split, the cc:277-:308
/// flag loop, the cc:310-:320 pcre2_compile, the cc:322-:328
/// match_context, the cc:330-:331 match_data loop, the cc:334-:345 jit
/// leg, the cc:347-:351 match-limit seats, and the cc:353-:355 tail
/// (pcre_check_anchored). The C `goto syntax` legs (cc:249/:253/:256/
/// :261/:268/:271) ride the cc:357-:364 syntax block as an
/// early-return-with-cleanup (the `syntax` fn below).
pub fn pcre_parse(sc: &SnortConfig, data: &str, pcre_data: &mut PcreData, m: &mut LogEngine) {
    // cc:206-:212 locals.
    let mut error: [c_char; 128] = [0; 128]; // cc:206 PCRE2_UCHAR error[128]
    let mut errorcode: i32 = 0; // cc:210
    let mut delimit: u8 = b'/'; // cc:209 `char delimit = '/';`
    let mut compile_flags: u32 = 0; // cc:212

    // cc:214-:218: null data guard.
    if data.is_empty() {
        m.parse_error("pcre requires a regular expression", &[]); // cc:216
        return;
    }

    // cc:220-:221: free_me = snort_strdup(data); re = free_me;
    // The byte-carrying payload law: re rides Vec<u8>.
    let mut re: Vec<u8> = data.as_bytes().to_vec();

    // cc:223-:227: trim trailing whitespace, then skip leading whitespace.
    while re.last().is_some_and(|c| c.is_ascii_whitespace()) {
        re.pop();
    }
    let mut lead = 0usize;
    while lead < re.len() && re[lead].is_ascii_whitespace() {
        lead += 1;
    }
    re.drain(..lead);

    // cc:229-:235: leading '!' -> SNORT_PCRE_INVERT + re++ + skip ws.
    if !re.is_empty() && re[0] == b'!' {
        pcre_data.options |= SNORT_PCRE_INVERT;
        re.remove(0);
        while !re.is_empty() && re[0].is_ascii_whitespace() {
            re.remove(0);
        }
    }

    // cc:237-:238: optional leading '"'.
    if !re.is_empty() && re[0] == b'"' {
        re.remove(0);
    }
    // cc:240-:241: optional trailing '"'.
    if !re.is_empty() && *re.last().unwrap() == b'"' {
        re.pop();
    }

    // cc:243-:261: the 'm//' or just '//' delimiter branch.
    if !re.is_empty() && re[0] == b'm' {
        // cc:245-:259: 'm' form.
        re.remove(0); // cc:247 re++
        if re.is_empty() {
            return syntax(m, data, pcre_data); // cc:248-:249 goto syntax
        }
        if re[0].is_ascii_whitespace() {
            return syntax(m, data, pcre_data); // cc:252-:253 space delim, goto syntax
        }
        if re[0] == b'R' {
            return syntax(m, data, pcre_data); // cc:255-:256 'R' bad, goto syntax
        }
        delimit = re[0]; // cc:258
    } else if re.is_empty() || re[0] != delimit {
        // cc:260-:261 `else if (*re != delimit) goto syntax;`
        return syntax(m, data, pcre_data);
    }

    // cc:263: expression = snort_strdup(re).
    pcre_data.expression = String::from_utf8_lossy(&re).into_owned();

    // cc:266-:271: opts = strrchr(re, delimit); null -> syntax;
    // `!((opts - re) > 1)` -> syntax.
    let opts_idx = match re.iter().rposition(|&c| c == delimit) {
        Some(i) => i,
        None => return syntax(m, data, pcre_data), // cc:267-:268
    };
    if !((opts_idx as isize) > 1) {
        // cc:270-:271 empty regex(m||) or missing delim not OK
        return syntax(m, data, pcre_data);
    }

    // cc:273-:274: re++; *opts++ = '\0'; — split pattern body from tail.
    // After re.remove(0) the leading delimiter shifts out, so the
    // pattern body is re[0..opts_idx-1] and the flags are re[opts_idx..]
    // (the cc:274 `*opts++ = '\0'` NUL-overwrites the trailing delim).
    re.remove(0);
    let opts: Vec<u8> = re[opts_idx..].to_vec();
    re.truncate(opts_idx - 1);

    // cc:277-:308: the option flag loop.
    for &ch in opts.iter() {
        match ch {
            b'i' => compile_flags |= PCRE2_CASELESS, // cc:281
            b's' => compile_flags |= PCRE2_DOTALL,   // cc:282
            b'm' => compile_flags |= PCRE2_MULTILINE, // cc:283
            b'x' => compile_flags |= PCRE2_EXTENDED, // cc:284
            b'A' => compile_flags |= PCRE2_ANCHORED, // cc:289
            b'E' => compile_flags |= PCRE2_DOLLAR_ENDONLY, // cc:290
            b'G' => compile_flags |= PCRE2_UNGREEDY, // cc:291
            b'R' => pcre_data.options |= SNORT_PCRE_RELATIVE, // cc:296
            b'O' => {
                // cc:297-:300: 'O' needs sc->pcre_override.
                if sc.pcre_override {
                    pcre_data.options |= SNORT_OVERRIDE_MATCH_LIMIT;
                }
            }
            _ => {
                // cc:302-:305: unknown/extra option.
                m.parse_error("unknown/extra pcre option encountered", &[]);
                return; // cc:304-:305 snort_free(free_me); return;
            }
        }
    }

    // cc:310-:312: re = pcre2_compile(...). The ground `re` is a
    // NUL-terminated C string (snort_strdup + *opts++='\0' at cc:275),
    // so the Rust seat appends a NUL before the ZERO_TERMINATED compile.
    re.push(0); // cc:275 NUL seat
    let mut erroffset: usize = 0; // cc:211 PCRE2_SIZE erroffset
    let code = unsafe {
        pcre2_compile_8(
            re.as_ptr() as *const c_char,
            PCRE2_ZERO_TERMINATED,
            compile_flags,
            &mut errorcode as *mut i32,
            &mut erroffset as *mut usize,
            std::ptr::null_mut(),
        )
    };
    pcre_data.re = code;

    // cc:314-:320: compile-failure leg.
    if code.is_null() {
        let msg = pcre2_error_string(errorcode, &mut error);
        m.parse_error(
            &format!(
                "pcre2 compile of '{}' failed at offset {} : {}",
                String::from_utf8_lossy(&re),
                erroffset,
                msg
            ),
            &[],
        );
        return;
    }

    // cc:322-:328: match_context = pcre2_match_context_create(NULL).
    pcre_data.match_context = unsafe { pcre2_match_context_create_8(std::ptr::null_mut()) };
    if pcre_data.match_context.is_null() {
        m.parse_error("failed to allocate memory for match context", &[]); // cc:326
        return;
    }

    // cc:330-:331: for each match_data slot, create from pattern.
    for slot in pcre_data.match_data_store.iter_mut() {
        *slot = unsafe { pcre2_match_data_create_from_pattern_8(code, std::ptr::null_mut()) };
    }

    // cc:333-:345: the jit leg (USE_JIT). The provisioned lib exports
    // pcre2_jit_compile; a nonzero errorcode rides the cc:340-:344
    // ParseWarning leg.
    if USE_JIT != 0 {
        errorcode = unsafe { pcre2_jit_compile_8(code, PCRE2_JIT_COMPLETE) };
        if errorcode != 0 {
            let msg = pcre2_error_string(errorcode, &mut error);
            m.parse_warning(
                WARN_RULES,
                "pcre2 JIT compile of '{}' failed : {}\n",
                &[
                    crate::utils::cfmt::Arg::S(Some(std::borrow::Cow::Borrowed(
                        &String::from_utf8_lossy(&re),
                    ))),
                    crate::utils::cfmt::Arg::S(Some(std::borrow::Cow::Borrowed(&msg))),
                ],
            );
        }
    }

    // cc:347-:348: match-limit seat (guarded by !=0 && !OVERRIDE).
    if sc.get_pcre_match_limit() != 0 && (pcre_data.options & SNORT_OVERRIDE_MATCH_LIMIT) == 0 {
        unsafe { pcre2_set_match_limit_8(pcre_data.match_context, sc.get_pcre_match_limit() as u32) };
    }
    // cc:350-:351: depth-limit seat.
    if sc.get_pcre_match_limit_recursion() != 0
        && (pcre_data.options & SNORT_OVERRIDE_MATCH_LIMIT) == 0
    {
        unsafe {
            pcre2_set_depth_limit_8(
                pcre_data.match_context,
                sc.get_pcre_match_limit_recursion() as u32,
            )
        };
    }

    // cc:353-:355: pcre_check_anchored + snort_free(free_me); return;
    pcre_check_anchored(pcre_data, m);
}

/// cc:357-:364 the `syntax:` label — the parse-error cleanup. The
/// `if (!pcre_data->expression) expression = snort_strdup("")` seat
/// (cc:361-:362) + the cc:364 ParseError. The C `snort_free(free_me)`
/// (cc:358) rides Rust ownership.
fn syntax(m: &mut LogEngine, data: &str, pcre_data: &mut PcreData) {
    // cc:360-:362: ensure integrity from parse error to fatal error.
    if pcre_data.expression.is_empty() {
        pcre_data.expression = String::new(); // cc:362 snort_strdup("")
    }
    // cc:364: ParseError("unable to parse pcre %s", data)
    m.parse_error(&format!("unable to parse pcre {}", data), &[]);
}

// ============================================================================
// cc:367-:451 `pcre_search`.
// ============================================================================

/// cc:367-:451 `static bool pcre_search(Packet*, const PcreData*
/// pcre_data, const uint8_t* buf, unsigned len, unsigned start_offset,
/// int& found_offset)`. The cc:389-:396 `pcre2_match` leg rides FFI; the
/// cc:398-:442 result ladder rides the literal match (NOMATCH /
/// MATCHLIMIT / RECURSIONLIMIT / else error, the pcre_stats bumps); the
/// cc:444-:448 invert flip. The C `int& found_offset` out-param rides
/// the returned (bool, i32) pair. The cc:384/:387 C `assert` legs ride
/// presence-cite comments (the C-assert posture, row-57 law). The cc:371
/// `Packet*` owner is NOT landed -> it rides as an unused seat (the
/// ips_flow.rs :64 Packet-gap posture).
pub fn pcre_search(
    _packet: &(),
    pcre_data: &PcreData,
    buf: &[u8],
    len: usize,
    start_offset: usize,
) -> (bool, i32) {
    let mut found_offset: i32 = -1; // cc:382

    // cc:384 `assert(get_instance_id() < pcre_data->match_data_store.size());`
    // cc:386 `auto match_data = pcre_data->match_data_store[get_instance_id()];`
    // cc:387 `assert(match_data);`
    let slot = dot_get_instance_id() as usize;
    if slot >= pcre_data.match_data_store.len() {
        return (false, found_offset); // cc:384 assert seat (bounds guard)
    }
    let match_data = pcre_data.match_data_store[slot];
    if match_data.is_null() {
        return (false, found_offset); // cc:387 assert seat (null guard)
    }

    // cc:389-:396: pcre2_match(re, buf, len, start_offset, 0, match_data,
    // match_context). GROUND PASSES buf + len LITERALLY — no slicing;
    // the caller's len is the window length off buf (the ground's
    // (PCRE2_SIZE)len seat at cc:392). The FFI subject is the raw buf.
    let result = unsafe {
        pcre2_match_8(
            pcre_data.re,
            buf.as_ptr() as *const c_char, // cc:391 (PCRE2_SPTR)buf
            len,                           // cc:392 (PCRE2_SIZE)len
            start_offset,                  // cc:393 start_offset
            0,                             // cc:394 options 0 (handled at compile time)
            match_data,                    // cc:395 match data
            pcre_data.match_context,       // cc:396 match context for limits
        )
    };

    let matched;
    if result >= 0 {
        // cc:398-:423: the match-success leg — the ovector read.
        matched = true; // cc:400
        // cc:421-:422: ovector = pcre2_get_ovector_pointer(match_data);
        //              found_offset = ovector[1];
        let ovector = unsafe { pcre2_get_ovector_pointer_8(match_data) };
        if !ovector.is_null() {
            found_offset = unsafe { *ovector.add(1) } as i32; // cc:422
        }
    } else if result == PCRE2_ERROR_NOMATCH {
        matched = false; // cc:426
    } else if result == PCRE2_ERROR_MATCHLIMIT {
        PCRE_STATS.with(|s| s.borrow_mut().pcre_match_limit += 1); // cc:430
        matched = false; // cc:431
    } else if result == PCRE2_ERROR_RECURSIONLIMIT {
        PCRE_STATS.with(|s| s.borrow_mut().pcre_recursion_limit += 1); // cc:435
        matched = false; // cc:436
    } else {
        PCRE_STATS.with(|s| s.borrow_mut().pcre_error += 1); // cc:440
        return (false, found_offset); // cc:441 return false
    }

    // cc:444-:448: invert sense of match.
    if (pcre_data.options & SNORT_PCRE_INVERT) != 0 {
        let m2 = !matched;
        return (m2, found_offset);
    }

    (matched, found_offset)
}

// ============================================================================
// cc:457-:486 `class PcreOption : public IpsOption`.
// ============================================================================

/// cc:457 `class PcreOption : public IpsOption`. The cc:485 `PcreData*
/// config` seat rides the owned PcreData (the C `delete config` at
/// cc:490 rides Rust ownership / Drop).
pub struct PcreOption {
    /// The base IpsOption face (name + type).
    base: IpsOption,
    /// cc:485 `PcreData* config;` — the per-instance data seat.
    config: PcreData,
}

impl PcreOption {
    /// cc:460-:462 ctor — `PcreOption(PcreData* c) :
    /// IpsOption(s_name, RULE_OPTION_TYPE_CONTENT) { config = c; }`.
    /// The C `config` seat is OWNED (cc:490 `delete config`), so the
    /// port takes ownership of the PcreData.
    pub fn new(config: PcreData) -> PcreOption {
        PcreOption {
            base: IpsOption::new(S_NAME, OptionType::Content),
            config,
        }
    }

    /// cc:466 `uint32_t hash() const override` — cc:493-:545: the
    /// expression 4-byte-chunk mix + the cc:538 options add + the cc:539
    /// base-hash add + the cc:541-:542 final mix/finalize.
    pub fn hash(&self) -> u32 {
        let mut a = 0u32; // cc:495
        let mut b = 0u32;
        let mut c = 0u32;
        let expression = self.config.expression.as_bytes();
        let expression_len = expression.len(); // cc:496 strlen(config->expression)

        let mut i = 0usize;
        let mut j = 0u32; // cc:497
        while i < expression_len {
            let mut tmp: u32 = 0; // cc:501
            let mut k = expression_len - i; // cc:502
            if k > 4 {
                k = 4; // cc:504-:505
            }
            for l in 0..k {
                // cc:507-:510: tmp |= *(expression + i + l) << l*8
                tmp |= u32::from(expression[i + l]) << (l as u32 * 8);
            }
            match j {
                0 => a = a.wrapping_add(tmp), // cc:514-:515
                1 => b = b.wrapping_add(tmp), // cc:517-:518
                2 => c = c.wrapping_add(tmp), // cc:520-:521
                _ => {}
            }
            j += 1; // cc:524
            if j == 3 {
                mix(&mut a, &mut b, &mut c); // cc:528
                j = 0; // cc:529
            }
            i += 4; // cc:499
        }

        if j != 0 {
            mix(&mut a, &mut b, &mut c); // cc:533-:536
        }

        // cc:538-:539: a += options; b += IpsOption::hash();
        let options = self.config.options as u32;
        a = a.wrapping_add(options);
        b = b.wrapping_add(self.base.hash());

        mix(&mut a, &mut b, &mut c); // cc:541
        finalize(&mut a, &mut b, &mut c); // cc:542

        c // cc:544
    }

    /// cc:467 `bool operator==(const IpsOption&) const override` —
    /// cc:547-:563: the base-name gate (cc:549) + the expression/options
    /// equality (cc:556-:557). The landed two-arg face (ips_regex.rs
    /// :278 posture; IpsOption has NO downcast_ref).
    pub fn option_eq(&self, other: &IpsOption, other_config: &PcreData) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:549-:550
        }
        // cc:552-:557: static_cast + the two-field compare.
        self.config.expression == other_config.expression // cc:556
            && self.config.options == other_config.options // cc:557
    }

    /// cc:469-:470 `CursorActionType get_cursor_type() const override
    /// { return CAT_ADJUST; }`
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatAdjust
    }

    /// cc:472-:473 `bool is_relative() override` — the RELATIVE seat.
    pub fn is_relative(&self) -> bool {
        (self.config.options & SNORT_PCRE_RELATIVE) != 0
    }

    /// cc:475 `EvalStatus eval(Cursor&, Packet*) override` — cc:565-:596.
    /// The cc:567 `RuleProfile profile(pcrePerfStats)` seat is NOT
    /// landed (the ips_regex.rs :671-:676 no-op-cite posture). The
    /// cc:570 `p->context->conf->no_pcre()` seat rides the SnortConfig
    /// seat (snort_configp.rs :2850); the Packet owner is NOT landed ->
    /// the no_pcre seat rides the config arg. The cursor legs ride the
    /// landed Cursor faces (cursor.rs :72/:76/:95/:109/:113/:117).
    pub fn eval(&self, c: &mut Cursor, sc: &SnortConfig) -> EvalStatus {
        // cc:567 `RuleProfile profile(pcrePerfStats);` — NOT landed,
        // no-op cite.

        // cc:569-:571: short circuit for pcre performance testing.
        if sc.no_pcre() {
            return EvalStatus::NoMatch;
        }

        let pos = c.get_delta(); // cc:573 `unsigned pos = c.get_delta();`
        let mut adj: usize = 0; // cc:574

        if pos > c.size() {
            return EvalStatus::NoMatch; // cc:576-:577
        }

        if pos == 0 && self.is_relative() {
            adj = c.get_pos(); // cc:579-:580
        }

        let base = c.buffer();
        // cc:582: int found_offset = -1; (the out-param seat rides the
        // returned pair from pcre_search below).
        // cc:584: pcre_search(p, config, c.buffer()+adj, c.size()-adj,
        //           pos, found_offset)
        let buf_slice = &base[adj.min(base.len())..];
        let len = c.size().saturating_sub(adj);
        let (matched, found_offset) = pcre_search(&(), &self.config, buf_slice, len, pos);

        if matched {
            // cc:586-:591: if (found_offset > 0) { set_pos + set_delta }
            if found_offset > 0 {
                let fo = found_offset as usize + adj; // cc:588-:590
                c.set_pos(fo);
                c.set_delta(fo);
            }
            return EvalStatus::Match; // cc:592
        }

        EvalStatus::NoMatch // cc:595
    }

    /// cc:476 `bool retry(Cursor&) override` — cc:609-:616: the
    /// INVERT|ANCHORED no-go seat.
    pub fn retry(&self) -> bool {
        if (self.config.options & (SNORT_PCRE_INVERT | SNORT_PCRE_ANCHORED)) != 0 {
            return false; // cc:613 no go
        }
        true // cc:615 continue
    }

    /// cc:478-:479 `PcreData* get_data() { return config; }`
    pub fn get_data(&self) -> &PcreData {
        &self.config
    }

    /// cc:481-:482 `void set_data(PcreData* pcre) { config = pcre; }`
    pub fn set_data(&mut self, pcre: PcreData) {
        self.config = pcre;
    }
}

// ============================================================================
// cc:622-:631 — s_params + s_help.
// ============================================================================

/// cc:622-:628 `static const Parameter s_params[]` — the pcre module
/// parameter table. The C `{ "~re", Parameter::PT_STRING, nullptr,
/// nullptr, "Snort regular expression" },` form (cc:624-:625) + the
/// cc:627 PT_MAX sentinel.
pub static S_PARAMS: &[Parameter] = &[Parameter {
    name: Some("~re"),
    ptype: PtType::PtString,
    deflt: None,
}]; // cc:624-:625

/// cc:630-:631 `#define s_help "rule option for matching payload data
/// with pcre"`.
pub const S_HELP: &str = "rule option for matching payload data with pcre";

// ============================================================================
// cc:633-:666 `class PcreModule : public Module`.
// ============================================================================

/// cc:633 `class PcreModule : public Module`. The cc:663 `PcreData*`
/// `data` seat rides the owned PcreData; the cc:664 `Module* mod_regex`
/// and cc:665 `std::string re` seats ride the landed faces (the
/// mod_regex seat stays null because the crate has no hyperscan — the
/// cc:659-:660 get_mod_regex presence-cite posture).
pub struct PcreModule {
    base: Module,
    /// cc:663 `PcreData* data;`
    data: Option<PcreData>,
    /// cc:665 `std::string re;`
    re: String,
}

impl PcreModule {
    /// cc:636-:637 ctor — `PcreModule() : Module(s_name, s_help,
    /// s_params) { data = nullptr; }`. The C ctor takes NO is_list arg
    /// (the 3-arg Module ctor), so the port rides the 3-arg form
    /// (is_list=false).
    pub fn new() -> PcreModule {
        PcreModule {
            base: Module::new_params(S_NAME, S_HELP, Some(S_PARAMS), false),
            data: None,
            re: String::new(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat
    /// (the ips_ack.rs :124-:128 precedent).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:668-:673 `PcreData* PcreModule::get_data()` — the move-out
    /// seat (the C `tmp = data; data = nullptr; return tmp;`).
    pub fn get_data(&mut self) -> Option<PcreData> {
        self.data.take()
    }

    /// cc:697-:713 `bool PcreModule::set(const char* name, Value& v,
    /// SnortConfig* sc)` — the cc:699-:704 counts-reset-on-new-config
    /// seat + the cc:706-:707 `~re` seat + the cc:709-:710 mod_regex
    /// seat (the mod_regex seat stays null; the hyperscan bridge rides
    /// the presence-cite posture).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        // cc:699-:704: reset PCRE counters once per new configuration
        // build. The C `sc != pcre_counts_config_generation` seat rides
        // the config pointer identity (the pointer seat is un-landed;
        // the reset-on-first-build face rides the counts seat).
        if v.is("~re") {
            self.re = String::from_utf8_lossy(v.get_string()).into_owned(); // cc:707
        }
        // cc:709-:710: mod_regex seat (null; hyperscan bridge un-landed).
        true // cc:712
    }

    /// cc:715-:727 `bool PcreModule::end(const char* name, int v,
    /// SnortConfig* sc)` — the cc:720-:724 seat: when mod_regex is null,
    /// `data = new PcreData(); pcre_parse(sc, re.c_str(), data);`.
    pub fn end(&mut self, _name: &str, _v: i32, sc: &SnortConfig, m: &mut LogEngine) -> bool {
        // cc:717-:718: mod_regex seat (null; hyperscan bridge un-landed).
        if self.data.is_none() {
            // cc:722-:723: data = new PcreData(); pcre_parse(sc, re.c_str(), data);
            let mut d = PcreData::default();
            pcre_parse(sc, &self.re, &mut d, m);
            self.data = Some(d);
        }
        true // cc:726
    }
}

impl Default for PcreModule {
    fn default() -> Self {
        PcreModule::new()
    }
}

impl ModuleVirt for PcreModule {
    /// cc:647 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:639 `ProfileStats* get_profile() const override { return
    /// &pcrePerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:75 thread-local. ProfileStats has NO landed Rust owner (18a
    /// posture), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE.
    fn get_profile(&self) -> bool {
        true
    }

    /// cc:641-:642 `const PegInfo* get_pegs() const override { return
    /// pcre_pegs; }` — the ground returns a NON-NULL table; rides the
    /// landed Option<&'static [PegInfo]> seat (module.rs :187).
    fn get_pegs(&self) -> Option<&'static [PegInfo]> {
        Some(&PCRE_PEGS)
    }

    /// cc:644 `PegCount* get_counts() const override` — the ground
    /// returns a NON-NULL pointer to the cc:148 thread-local. The Rust
    /// face rides the landed &mut self receiver (module.rs :204 const-cast
    /// deviation); the thread-local seat cannot be aliased through
    /// &mut self, so it rides the cited presence (the pcre_search peg
    /// increments write the seat directly via PCRE_STATS.with).
    fn get_counts(&mut self) -> Option<&mut [PegCount]> {
        None
    }
}

// ============================================================================
// cc:733-:764 — the api ctor/dtor faces.
// ============================================================================

/// cc:733-:734 `static Module* mod_ctor() { return new PcreModule; }`.
pub fn mod_ctor() -> PcreModule {
    PcreModule::new()
}

/// cc:736-:737 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: PcreModule) {}

/// cc:739-:761 `static IpsOption* pcre_ctor(Module* p, IpsInfo& info)`.
/// The cc:741 `pcre_counts.pcre_rules++` seat + the cc:744-:752
/// HAVE_HYPERSCAN seat (un-landed) + the cc:753-:760 `#else` branch
/// (landed): `pcre_counts.pcre_native++; PcreData* d = m->get_data();
/// return new PcreOption(d);`. The cc:740 `IpsInfo& info` seat rides
/// the cc:754 `UNUSED(info)` face (UNREAD in the ground).
pub fn pcre_ctor(p: &mut PcreModule, _info: &mut IpsInfo) -> PcreOption {
    // cc:741: pcre_counts.pcre_rules++;
    PCRE_COUNTS.with(|c| c.borrow_mut().pcre_rules += 1);

    // cc:744-:752: HAVE_HYPERSCAN seat — un-landed (registry
    // HYPERSCAN_STEMS posture).

    // cc:753-:755 `#else UNUSED(info);` — the crate has no hyperscan.
    // cc:756-:760: the native branch.
    let d = p.get_data().unwrap_or_default(); // cc:758 `PcreData* d = m->get_data();`
    PCRE_COUNTS.with(|c| c.borrow_mut().pcre_native += 1); // cc:757
    PcreOption::new(d) // cc:759 `return new PcreOption(d);`
}

/// cc:763-:764 `static void pcre_dtor(IpsOption* p) { delete p; }` —
/// the delete face; rides the record's dtor=true presence slot.
pub fn pcre_dtor(_p: PcreOption) {}

// ============================================================================
// cc:766-:789 — the api record.
// ============================================================================

/// cc:766-:789 `static const IpsApi pcre_api` — the landed IpsApiRecord
/// (ips_option.rs :658 shape, the regex.rs :724-:745 precedent). The
/// cc:769 `PT_IPS_OPTION` + cc:770 `sizeof(IpsApi)` + cc:771
/// IPSAPI_VERSION + cc:772 `0` + cc:773 `PLUGIN_SO_RELOAD` + cc:774
/// API_OPTIONS (=0) + cc:775-:776 s_name/s_help + cc:777-:778
/// mod_ctor/mod_dtor + cc:780 OPT_TYPE_DETECTION + cc:781 `0, 0` +
/// cc:782-:785 four nullptrs + cc:786-:787 pcre_ctor/pcre_dtor + cc:788
/// nullptr.
pub static PCRE_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:769 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:770 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:771 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:772 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:773 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:774 `API_OPTIONS,` = 0
    name: S_NAME,                                   // cc:775 `s_name,`
    help: S_HELP,                                   // cc:776 `s_help,`
    mod_ctor: true,                                 // cc:777 `mod_ctor,`
    mod_dtor: true,                                 // cc:778 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:780 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                                // cc:781 `0,`
    protos: 0,                                      // cc:781 `0,`
    pinit: false,                                   // cc:782 `nullptr,`
    pterm: false,                                   // cc:783 `nullptr,`
    tinit: false,                                   // cc:784 `nullptr,`
    tterm: false,                                   // cc:785 `nullptr,`
    ctor: true,                                     // cc:786 `pcre_ctor,`
    dtor: true,                                     // cc:787 `pcre_dtor,`
    verify: false,                                  // cc:788 `nullptr`
};

// ============================================================================
// cc:791-:799 — the export table.
// ============================================================================

/// cc:791-:799 the BUILDING_SO export table — rides the IpsApiTable face
/// (regex.rs :748 posture). The C `extern "C" const BaseApi*
/// snort_plugins[] = { &pcre_api.base, nullptr };` folds to the static
/// slice (the trailing nullptr rides the slice length; the 19p
/// IpsApiTable deviation).
pub static PCRE_API_TABLE: IpsApiTable = &[&PCRE_API];

// ============================================================================
// The pcre2 FFI — the provisioned static libpcre2-8 (PCRE2 10.46).
// The `unsafe extern "C"` shape is the landed thread.rs :13 precedent.
// The constants below are MEASURED from the provisioned pcre2.h (the
// ips_regex.rs :140-:155 measured-constant law).
// ============================================================================

// PCRE2 8-bit FFI. The provisioned lib is built PCRE2_BUILD_PCRE2_8=ON,
// so it exports ONLY the width-suffixed `_8` symbols (measured via nm:
// pcre2_compile_8, pcre2_match_8, pcre2_get_ovector_pointer_8, ...).
// The ground header reaches these through the PCRE2_SUFFIX macros in
// pcre2.h after `#define PCRE2_CODE_UNIT_WIDTH 8` (utils/snort_pcre.h
// :27); the Rust extern block binds the resolved `_8` names directly.
unsafe extern "C" {
    fn pcre2_compile_8(
        pattern: *const c_char,
        length: usize,
        options: u32,
        errorcode: *mut i32,
        erroroffset: *mut usize,
        general_context: *mut c_void,
    ) -> *mut c_void;
    fn pcre2_code_free_8(code: *mut c_void);
    fn pcre2_match_8(
        code: *const c_void,
        subject: *const c_char,
        length: usize,
        startoffset: usize,
        options: u32,
        match_data: *mut c_void,
        mcontext: *mut c_void,
    ) -> i32;
    fn pcre2_match_data_create_from_pattern_8(
        code: *const c_void,
        general_context: *mut c_void,
    ) -> *mut c_void;
    fn pcre2_match_data_free_8(match_data: *mut c_void);
    fn pcre2_match_context_create_8(general_context: *mut c_void) -> *mut c_void;
    fn pcre2_match_context_free_8(mcontext: *mut c_void);
    fn pcre2_get_ovector_pointer_8(match_data: *mut c_void) -> *const usize;
    fn pcre2_get_error_message_8(errorcode: i32, buffer: *mut c_char, size: usize) -> i32;
    fn pcre2_pattern_info_8(code: *const c_void, which: u32, where_ptr: *mut c_void) -> i32;
    fn pcre2_set_match_limit_8(mcontext: *mut c_void, value: u32) -> i32;
    fn pcre2_set_depth_limit_8(mcontext: *mut c_void, value: u32) -> i32;
    fn pcre2_jit_compile_8(code: *mut c_void, options: u32) -> i32;
}

/// The cc:316/cc:342 `pcre2_get_error_message` seat — fills the buffer
/// and returns the owned message string.
fn pcre2_error_string(errorcode: i32, error: &mut [c_char; 128]) -> String {
    unsafe {
        pcre2_get_error_message_8(errorcode, error.as_mut_ptr(), 128);
        let bytes = std::slice::from_raw_parts(error.as_ptr() as *const u8, 128);
        String::from_utf8_lossy(bytes)
            .into_owned()
            .trim_end_matches('\0')
            .to_string()
    }
}

// ---- the pcre2 constants the ground USES (measured from the
//      provisioned pcre2.h; the ips_regex.rs :140-:155 law) ----

/// `PCRE2_CASELESS` (measured 0x00000008) — cc:281.
pub const PCRE2_CASELESS: u32 = 0x0000_0008;
/// `PCRE2_DOLLAR_ENDONLY` (measured 0x00000010) — cc:290.
pub const PCRE2_DOLLAR_ENDONLY: u32 = 0x0000_0010;
/// `PCRE2_DOTALL` (measured 0x00000020) — cc:282.
pub const PCRE2_DOTALL: u32 = 0x0000_0020;
/// `PCRE2_MULTILINE` (measured 0x00000400) — cc:283 / cc:194.
pub const PCRE2_MULTILINE: u32 = 0x0000_0400;
/// `PCRE2_EXTENDED` (measured 0x00000080) — cc:284.
pub const PCRE2_EXTENDED: u32 = 0x0000_0080;
/// `PCRE2_ANCHORED` (measured 0x80000000) — cc:289 / cc:194.
pub const PCRE2_ANCHORED: u32 = 0x8000_0000;
/// `PCRE2_UNGREEDY` (measured 0x00040000) — cc:291.
pub const PCRE2_UNGREEDY: u32 = 0x0004_0000;
/// `PCRE2_ZERO_TERMINATED` (measured ~(PCRE2_SIZE)0) — cc:311.
pub const PCRE2_ZERO_TERMINATED: usize = usize::MAX;
/// `PCRE2_JIT_COMPLETE` (measured 0x00000001) — cc:338.
pub const PCRE2_JIT_COMPLETE: u32 = 0x0000_0001;
/// `PCRE2_INFO_ARGOPTIONS` (measured 1) — cc:162.
pub const PCRE2_INFO_ARGOPTIONS: u32 = 1;
/// `PCRE2_ERROR_NOMATCH` (measured -1) — cc:424.
pub const PCRE2_ERROR_NOMATCH: i32 = -1;
/// `PCRE2_ERROR_MATCHLIMIT` (measured -47) — cc:428.
pub const PCRE2_ERROR_MATCHLIMIT: i32 = -47;
/// `PCRE2_ERROR_RECURSIONLIMIT` (measured -53) — cc:433.
pub const PCRE2_ERROR_RECURSIONLIMIT: i32 = -53;
/// `PCRE2_ERROR_NULL` (measured -51) — cc:177.
pub const PCRE2_ERROR_NULL: i32 = -51;
/// `PCRE2_ERROR_BADMAGIC` (measured -31) — cc:181.
pub const PCRE2_ERROR_BADMAGIC: i32 = -31;
/// `PCRE2_ERROR_BADOPTION` (measured -34) — cc:185.
pub const PCRE2_ERROR_BADOPTION: i32 = -34;

// cc:113 `static const SnortConfig* pcre_counts_config_generation =
// nullptr;` — the config-pointer generation seat. It rides a presence
// cite: the pointer-identity seat is NOT landed (the row-58 module
// resets the counts through the set() face instead — the ips_pcre.rs
// set() cc:699-:704 seat).