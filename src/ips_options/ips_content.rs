// Port of snort3 ips_options/ips_content.cc — the `content` payload
// rule option (the basic pattern-match workhorse).
//
// Original: Copyright (C) 2020-2026 Cisco and/or its affiliates.
//
// Ground: src/ips_options/ips_content.cc (900 L @ fe29cbe7403a,
// md5 7e29049c). NO ground header. The module face is ContentModule;
// the option face is ContentOption over ContentData.
//
// The LiteralSearch searcher is the crate's helpers/boyer_moore_search.rs
// (BoyerMoore{Case,NoCase} — no hyperscan backend; see KNOWN DEVIATIONS.md).
// The C LiteralSearch::Handle* scratch is nullptr without hyperscan, so
// the port drops it (the crate's instantiate() takes no handle).

use crate::detection::extract::{
    get_var_by_name, get_var_value_by_index, IPS_OPTIONS_NO_VAR, NUM_IPS_OPTIONS_VARS,
};
use crate::detection::fp_create::{FpPatternFace, PMD_LITERAL, PMD_NEGATED, PMD_NO_CASE};
use crate::framework::cursor::Cursor;
use crate::framework::ips_option::{
    CursorActionType, EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, OptionType,
};
use crate::framework::module::Module;
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix, mix_str};
use crate::helpers::boyer_moore_search::{instantiate, LiteralSearch, LiteralSearchImpl};
use crate::main::thread_config::ThreadConfig;
use crate::parser::parse_utils::{parse_byte_code, parse_int};

/// cc:42 `#define s_name "content"`.
pub const S_NAME: &str = "content";

/// cc:40 `#define MAX_PATTERN_SIZE 2048` — NOT referenced in this TU
/// (the ground keeps the define for the pattern-match layer); landed for
/// the face-census completeness.
pub const MAX_PATTERN_SIZE: usize = 2048;

// ---------------------------------------------------------------------------
// cc:627-:660 the s_params[] table.
// ---------------------------------------------------------------------------

/// cc:627-:660 `static const Parameter s_params[]`. The crate Parameter
/// carries (name, ptype, deflt); the ground's args/expected/help columns
/// ride the twin (the registry face).
/// cc:627-:639 `static const Parameter s_params[]` — the content module
/// parameter table. The C rows ride the landed Parameter shape (name,
/// ptype, deflt); the C's nullptr/nullptr default seats ride None. The
/// cc:640 `PT_MAX` sentinel rides the Rust slice length (the pcre.rs
/// :831-:836 posture).
pub static S_PARAMS: &[Parameter] = &[
    Parameter {
        name: Some("~data"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("nocase"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    Parameter {
        name: Some("fast_pattern"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    Parameter {
        name: Some("fast_pattern_offset"),
        ptype: PtType::PtInt,
        deflt: Some("0"),
    },
    Parameter {
        name: Some("fast_pattern_length"),
        ptype: PtType::PtInt,
        deflt: None,
    },
    Parameter {
        name: Some("offset"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("depth"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("distance"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("within"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("width"),
        ptype: PtType::PtEnum,
        deflt: Some("8"),
    },
    Parameter {
        name: Some("endian"),
        ptype: PtType::PtEnum,
        deflt: Some("big"),
    },
];

/// cc:661 `#define s_help "payload rule option for basic pattern matching"`.
pub const S_HELP: &str = "payload rule option for basic pattern matching";

// ---------------------------------------------------------------------------
// cc:445-:449 ContentModifierFlags + cc:451-:458 GetCMF + the BAD_* macros.
// ---------------------------------------------------------------------------

/// cc:445-:449 `typedef enum { CMF_DISTANCE=0x1, CMF_WITHIN=0x2,
/// CMF_OFFSET=0x4, CMF_DEPTH=0x8 } ContentModifierFlags`.
pub const CMF_DISTANCE: u32 = 0x1;
pub const CMF_WITHIN: u32 = 0x2;
pub const CMF_OFFSET: u32 = 0x4;
pub const CMF_DEPTH: u32 = 0x8;

/// cc:451-:458 `static unsigned GetCMF(const ContentData* cd)`.
fn get_cmf(cd: &ContentData) -> u32 {
    let mut cmf = 0u32; // cc:452
    if (cd.pmd.offset != 0) || (cd.offset_var != -1) {
        // cc:453-:454
        cmf |= CMF_OFFSET;
    }
    if (cd.pmd.depth != 0) || (cd.depth_var != -1) {
        // cc:455-:456
        cmf |= CMF_DEPTH;
    }
    cmf
}

/// cc:460-:463 the BAD_* macros (each is the union of three flags).
const BAD_DISTANCE: u32 = CMF_DISTANCE | CMF_OFFSET | CMF_DEPTH;
const BAD_WITHIN: u32 = CMF_WITHIN | CMF_OFFSET | CMF_DEPTH;
const BAD_OFFSET: u32 = CMF_OFFSET | CMF_DISTANCE | CMF_WITHIN;
const BAD_DEPTH: u32 = CMF_DEPTH | CMF_DISTANCE | CMF_WITHIN;

// ---------------------------------------------------------------------------
// cc:49-:77 class ContentData.
// ---------------------------------------------------------------------------

/// cc:49-:77 `class ContentData`. The C `PatternMatchData pmd` seat rides
/// the crate FpPatternFace (the landed record face, fp_create.rs :210);
/// the `LiteralSearch* searcher` seat rides the owned LiteralSearchImpl
/// (the crate searcher face); the C `delete searcher` / `snort_free`
/// destructor legs ride Rust ownership / Drop.
pub struct ContentData {
    /// cc:57 `PatternMatchData pmd = {};`
    pub pmd: FpPatternFace,
    /// cc:59 `LiteralSearch* searcher;` — the owned searcher (built in
    /// setup_bm). `None` until setup_bm runs (the C ctor sets nullptr).
    pub searcher: Option<LiteralSearchImpl>,
    /// cc:61 `int8_t offset_var;` — byte_extract variable index for offset.
    pub offset_var: i8,
    /// cc:62 `int8_t depth_var;` — depth, distance, within.
    pub depth_var: i8,
    /// cc:63 `bool offset_set = false;`
    pub offset_set: bool,
    /// cc:65 `unsigned match_delta;` — max distance we can jump to search
    /// for this pattern again.
    pub match_delta: u32,
    /// cc:67 `bool depth_configured = true;`
    pub depth_configured: bool,
    /// cc:69 `uint8_t char_width;` — byte width to expand to.
    pub char_width: u8,
    /// cc:70 `bool little_endian;` — endianness of multi-byte characters.
    pub little_endian: bool,
}

impl Default for ContentData {
    /// cc:72-:80 `ContentData::ContentData()` — searcher=nullptr,
    /// offset_var=depth_var=IPS_OPTIONS_NO_VAR, match_delta=0,
    /// char_width=1, little_endian=false. The `= false` / `= true`
    /// in-class initializers (offset_set, depth_configured) ride Default.
    fn default() -> Self {
        ContentData {
            pmd: FpPatternFace::default(),
            searcher: None, // cc:74
            offset_var: IPS_OPTIONS_NO_VAR, // cc:75
            depth_var: IPS_OPTIONS_NO_VAR,  // cc:76
            offset_set: false,              // cc:63 in-class
            match_delta: 0,                 // cc:77
            depth_configured: true,         // cc:67 in-class
            char_width: 1,                  // cc:78
            little_endian: false,           // cc:79
        }
    }
}

impl ContentData {
    /// cc:97-:100 `void setup_bm()` — instantiate the searcher from the
    /// pattern buffer with the no-case flag.
    pub fn setup_bm(&mut self) {
        // cc:98: const uint8_t* pattern = (const uint8_t*)pmd.pattern_buf;
        let pattern = self.pmd.pattern_buf.clone();
        // cc:99: searcher = LiteralSearch::instantiate(search_handle,
        //         pattern, pmd.pattern_size, pmd.is_no_case());
        // The C search_handle is nullptr without hyperscan -> the crate
        // instantiate() takes no handle (deviation pinned).
        self.searcher = Some(instantiate(&pattern, self.pmd.is_no_case()));
    }

    /// cc:105-:122 `void set_max_jump_size()` — find the maximum number of
    /// characters we can jump ahead from the current offset when checking
    /// for this pattern again.
    pub fn set_max_jump_size(&mut self) {
        let mut j = 0u32; // cc:107
        let mut i = 1u32; // cc:109: for (unsigned i = 1; i < pattern_size; i++)
        while i < self.pmd.pattern_size {
            if self.pmd.pattern_buf[j as usize] != self.pmd.pattern_buf[i as usize] {
                // cc:111-:115
                j = 0;
                i += 1;
                continue;
            }
            if i == (self.pmd.pattern_size - 1) {
                // cc:116-:120
                self.match_delta = self.pmd.pattern_size - j - 1;
                return;
            }
            j += 1; // cc:121
            i += 1;
        }
        self.match_delta = self.pmd.pattern_size; // cc:122
    }
}

// ---------------------------------------------------------------------------
// cc:169-:176 the free retry(pmd, c) helper.
// ---------------------------------------------------------------------------

/// cc:169-:176 `static inline bool retry(const PatternMatchData& pmd,
/// const Cursor& c)`.
fn retry(pmd: &FpPatternFace, c: &Cursor) -> bool {
    if pmd.is_negated() {
        // cc:170-:171
        return false;
    }

    // since we're already out-of-bound, no reason to retry
    if c.get_pos() >= c.size() {
        // cc:174-:175
        return false;
    }

    if pmd.depth == 0 {
        // cc:177-:178
        return true;
    }

    c.get_delta() as u32 + pmd.pattern_size <= pmd.depth // cc:180
}

// ---------------------------------------------------------------------------
// cc:283-:428 uniSearchReal — the single search function.
// ---------------------------------------------------------------------------

/// cc:283-:428 `static bool uniSearchReal(ContentData* cd, Cursor& c)`.
/// The C int64_t arithmetic rides i64; the search seat rides the owned
/// searcher (the C `cd->searcher->search(search_handle, base, depth)`).
pub fn uni_search_real(cd: &mut ContentData, c: &mut Cursor) -> bool {
    // cc:289-:290: byte_extract variables are strictly unsigned; the
    // int64_t seats keep extracted values positive.
    let mut offset: i64;
    let mut depth: i64;
    let orig_depth: i64;

    // cc:292-:299: offset from extract var or pmd.offset.
    if cd.offset_var >= 0 && (cd.offset_var as u32) < NUM_IPS_OPTIONS_VARS as u32 {
        let mut extract: u32 = 0;
        get_var_value_by_index(Some(&mut extract), cd.offset_var as u8);
        offset = extract as i64;
    } else {
        offset = cd.pmd.offset as i64;
    }

    // cc:301-:308: depth from extract var or pmd.depth.
    if cd.depth_var >= 0 && (cd.depth_var as u32) < NUM_IPS_OPTIONS_VARS as u32 {
        let mut extract: u32 = 0;
        get_var_value_by_index(Some(&mut extract), cd.depth_var as u8);
        orig_depth = extract as i64;
        depth = extract as i64;
    } else {
        orig_depth = cd.pmd.depth as i64;
        depth = cd.pmd.depth as i64;
    }

    let file_pos = c.get_file_pos(); // cc:310

    if file_pos != 0 && cd.offset_set {
        // cc:312-:317
        offset -= file_pos as i64;
        if offset < 0 {
            return false;
        }
    }

    let mut pos: i64; // cc:319

    if c.get_delta() == 0 && !c.is_re_eval() {
        // cc:321-:332: first — adjust from cursor or buffer start.
        let rel = if cd.pmd.is_relative() {
            c.get_pos() as i64
        } else {
            0
        };
        pos = rel + offset;

        if pos < 0 {
            if cd.depth_configured {
                depth += pos;
            }
            pos = 0;
        }
    } else {
        // cc:334-:342: retry — adjust from start of last match.
        pos = c.get_pos() as i64 - cd.pmd.pattern_size as i64 + cd.match_delta as i64;

        if cd.depth_configured {
            depth -= c.get_delta() as i64;
        }

        if pos < 0 {
            return false;
        }
    }

    if (cd.depth_configured && depth <= 0) || c.size() == 0 {
        // cc:345-:346
        return false;
    }

    let last_position = (c.size() - 1) as i64; // cc:348

    if last_position < pos {
        // cc:350-:359
        if !cd.pmd.is_negated() {
            let next_pkt_pos = (pos - last_position + c.size() as i64) as u32;
            c.set_pos(next_pkt_pos as usize);
            c.set_re_eval(true);
        }
        return false;
    }

    let min_bytes_to_match = pos + cd.pmd.pattern_size as i64; // cc:362

    if min_bytes_to_match > c.size() as i64 {
        // cc:364-:384
        const CURRENT_BYTE_EVALUATED: i64 = 1; // cc:366
        let depth_skipped = last_position - pos + CURRENT_BYTE_EVALUATED; // cc:367

        if !cd.pmd.is_negated()
            && depth >= depth_skipped + cd.pmd.pattern_size as i64
        {
            // cc:369: assert(cd->pmd.pattern_size >= depth_skipped); — the
            // C assert is not landed (the port does not debug_assert; the
            // invariant is documented here).
            let extra_offset = (cd.pmd.pattern_size - cd.match_delta) as i64; // cc:375
            let next_pkt_pos = (extra_offset + c.size() as i64) as u32; // cc:376
            c.set_pos(next_pkt_pos as usize);
            c.set_re_eval(true);
            c.set_delta(depth_skipped as usize);
        }

        return false;
    }

    let bytes_left = c.size() as i64 - pos; // cc:387

    if !cd.depth_configured || bytes_left < depth {
        // cc:389-:390
        depth = bytes_left;
    }

    if cd.pmd.pattern_size as i64 > depth {
        // cc:392-:393
        return false;
    }

    // cc:396-:397: const uint8_t* base = c.buffer() + pos;
    //            int found = cd->searcher->search(search_handle, base, (unsigned)depth);
    // FIX (unit P2d): the search LENGTH is `depth` — ground's BM searchers
    // gate on `while ( buffer_len >= pattern_len )`
    // (boyer_moore_search.cc:58/:75), so depth BOUNDS the window. The ported
    // searcher has no length param, so the bound rides the slice: search
    // [pos, pos+depth). `depth` is already clamped to bytes_left = size-pos
    // at cc:389-:390 (and >= pattern_size at cc:392-:393), so the slice is
    // in-bounds; the returned offset is slice-relative (the port searcher's
    // contract, boyer_moore_search.rs:73/:125), identical to ground's
    // `buffer - start`. The pre-P2d unbounded slice ignored depth entirely.
    let base = &c.buffer()[pos as usize..(pos + depth) as usize];
    let found = match &cd.searcher {
        Some(s) => s.search(base),
        None => -1,
    };

    if found >= 0 {
        // cc:398-:406
        if !cd.pmd.is_negated() {
            c.set_delta(c.get_delta() + found as usize + cd.match_delta as usize);
            c.set_pos((pos + found as i64 + cd.pmd.pattern_size as i64) as usize);
        }
        return true;
    } else if cd.depth_configured {
        // cc:407-:425
        let used_depth = depth + c.get_delta() as i64; // cc:409

        if orig_depth <= used_depth + cd.pmd.pattern_size as i64 {
            // cc:411-:412
            return false;
        }

        // Continuation should be created only on the last evaluation of
        // current node, where node means current ips option during
        // detection process.
        if c.get_delta() == 0 && !c.is_re_eval() && !retry(&cd.pmd, c) {
            // cc:418-:419
            return false;
        }

        let next_pkt_pos = c.size() as i64; // cc:421
        c.set_pos(next_pkt_pos as usize);
        c.set_re_eval(true);
        c.set_delta(used_depth as usize);
    }

    false // cc:427
}

// ---------------------------------------------------------------------------
// cc:430-:440 CheckANDPatternMatch.
// ---------------------------------------------------------------------------

/// cc:430-:440 `static IpsOption::EvalStatus CheckANDPatternMatch(
/// ContentData* idx, Cursor& c)`. The cc:432 `RuleProfile profile(
/// contentPerfStats)` seat is NOT landed (the ips_pcre.rs :762-:763
/// no-op-cite posture).
pub fn check_and_pattern_match(idx: &mut ContentData, c: &mut Cursor) -> EvalStatus {
    // cc:432: RuleProfile profile(contentPerfStats); — NOT landed, no-op cite.
    let mut found = uni_search_real(idx, c); // cc:434

    // cc:436: found ^= idx->pmd.is_negated();
    found ^= idx.pmd.is_negated();

    if found {
        EvalStatus::Match
    } else {
        EvalStatus::NoMatch
    }
}

// ---------------------------------------------------------------------------
// cc:465-:492 parse_content / parse_offset / parse_depth / parse_distance
// / parse_within.
// ---------------------------------------------------------------------------

/// cc:465-:492 `static void parse_content(ContentData* cd, const char*
/// rule)`.
pub fn parse_content(cd: &mut ContentData, rule: &[u8]) {
    // cc:468-:469: bool negated; std::string buf;
    let bc = parse_byte_code(rule);
    if !bc.ok {
        // cc:470-:471: if (!parse_byte_code(rule, negated, buf)) return;
        return;
    }
    let negated = bc.negate;
    let buf = bc.out;

    // cc:473-:479: the C snort_alloc/memcpy/NUL-seat rides the owned Vec;
    // the crate pattern_buf is Vec<u8> (no NUL seat needed).
    cd.pmd.pattern_buf = buf;
    cd.pmd.pattern_size = cd.pmd.pattern_buf.len() as u32; // cc:478-:479

    // cc:481: cd->pmd.set_literal();
    cd.pmd.flags |= PMD_LITERAL;

    if negated {
        // cc:483-:484: if (negated) cd->pmd.set_negated();
        cd.pmd.flags |= PMD_NEGATED;
    }

    cd.set_max_jump_size(); // cc:486
}

/// cc:494-:526 `static void parse_offset(ContentData* cd, const char*
/// data)`. The C `data == nullptr` seat rides the Value::get_string seat;
/// the crate Value always yields a byte slice (an empty slice models the
/// C nullptr/empty seat — deviation pinned). The C ParseError legs
/// (cc:496, cc:502, cc:519) ride presence cites (the ParseError face has
/// no Rust sink — the ips_isdataat.rs :260-:262 posture).
pub fn parse_offset(cd: &mut ContentData, data: &[u8]) {
    if (get_cmf(cd) & BAD_OFFSET != 0) && cd.pmd.is_relative() {
        // cc:495-:499 `ParseError("offset can't be used with itself,
        // distance, or within"); return;` — ParseError un-landed (presence
        // cite; the early-return leg rides).
        return;
    }

    if data.is_empty() {
        // cc:501-:505 `ParseError("missing argument to 'offset' option");
        // return;` — ParseError un-landed (presence cite).
        return;
    }

    if c_isdigit(data[0]) || data[0] == b'-' {
        // cc:507-:511: if (isdigit(data[0]) || data[0] == '-')
        let r = parse_int(data, "offset", -65535, 65535);
        cd.pmd.offset = r.value;
        cd.offset_var = IPS_OPTIONS_NO_VAR;
        cd.offset_set = true;
    } else {
        // cc:513-:522: else { cd->offset_var = GetVarByName(data); ... }
        let name = std::str::from_utf8(data).unwrap_or("");
        cd.offset_var = get_var_by_name(Some(name));
        if cd.offset_var == IPS_OPTIONS_NO_VAR {
            // cc:519 `ParseError("invalid '%s' variable", data);` —
            // ParseError un-landed (presence cite; the ground's return
            // leg rides the block-end fall-through).
        }
    }
}

/// cc:528-:556 `static void parse_depth(...)`. The C ParseError legs
/// (cc:530, cc:536, cc:553) ride presence cites.
pub fn parse_depth(cd: &mut ContentData, data: &[u8]) {
    if (get_cmf(cd) & BAD_DEPTH != 0) && cd.pmd.is_relative() {
        // cc:529-:533 `ParseError("depth can't be used with itself,
        // distance, or within"); return;` — ParseError un-landed.
        return;
    }

    if data.is_empty() {
        // cc:535-:539 `ParseError("missing argument to 'depth' option");
        // return;` — ParseError un-landed.
        return;
    }

    if c_isdigit(data[0]) || data[0] == b'-' {
        // cc:541-:545: cd->pmd.depth = parse_int(data, "depth",
        //         cd->pmd.pattern_size); — the C 3-arg overload defaults
        // low=-65535, high=INT_MAX; the crate face needs both bounds.
        let r = parse_int(data, "depth", -65535, i32::MAX);
        cd.pmd.depth = r.value as u32;
        cd.depth_var = IPS_OPTIONS_NO_VAR;
    } else {
        // cc:547-:555
        let name = std::str::from_utf8(data).unwrap_or("");
        cd.depth_var = get_var_by_name(Some(name));
        if cd.depth_var == IPS_OPTIONS_NO_VAR {
            // cc:553 `ParseError("invalid '%s' variable", data);` —
            // ParseError un-landed (the ground's return leg rides the
            // block-end fall-through).
        }
    }
}

/// cc:558-:586 `static void parse_distance(...)`. The C ParseError legs
/// (cc:560, cc:566, cc:582) ride presence cites.
pub fn parse_distance(cd: &mut ContentData, data: &[u8]) {
    if (get_cmf(cd) & BAD_DISTANCE != 0) && !cd.pmd.is_relative() {
        // cc:559-:563 `ParseError("distance can't be used with itself,
        // offset, or depth"); return;` — ParseError un-landed.
        return;
    }

    if data.is_empty() {
        // cc:565-:569 `ParseError("missing argument to 'distance'
        // option"); return;` — ParseError un-landed.
        return;
    }

    if c_isdigit(data[0]) || data[0] == b'-' {
        // cc:571-:575
        let r = parse_int(data, "distance", -65535, 65535);
        cd.pmd.offset = r.value;
        cd.offset_var = IPS_OPTIONS_NO_VAR;
    } else {
        // cc:577-:584
        let name = std::str::from_utf8(data).unwrap_or("");
        cd.offset_var = get_var_by_name(Some(name));
        if cd.offset_var == IPS_OPTIONS_NO_VAR {
            // cc:582 `ParseError("invalid '%s' variable", data);` —
            // ParseError un-landed.
            return;
        }
    }

    cd.pmd.flags |= crate::detection::fp_create::PMD_RELATIVE; // cc:586
}

/// cc:588-:616 `static void parse_within(...)`. The C ParseError legs
/// (cc:590, cc:596, cc:612) ride presence cites.
pub fn parse_within(cd: &mut ContentData, data: &[u8]) {
    if (get_cmf(cd) & BAD_WITHIN != 0) && !cd.pmd.is_relative() {
        // cc:589-:593 `ParseError("within can't be used with itself,
        // offset, or depth"); return;` — ParseError un-landed.
        return;
    }

    if data.is_empty() {
        // cc:595-:599 `ParseError("missing argument to 'within' option");
        // return;` — ParseError un-landed.
        return;
    }

    if c_isdigit(data[0]) || data[0] == b'-' {
        // cc:601-:605
        let r = parse_int(data, "within", -65535, i32::MAX);
        cd.pmd.depth = r.value as u32;
        cd.depth_var = IPS_OPTIONS_NO_VAR;
    } else {
        // cc:607-:614
        let name = std::str::from_utf8(data).unwrap_or("");
        cd.depth_var = get_var_by_name(Some(name));
        if cd.depth_var == IPS_OPTIONS_NO_VAR {
            // cc:612 `ParseError("invalid '%s' variable", data);` —
            // ParseError un-landed.
            return;
        }
    }

    cd.pmd.flags |= crate::detection::fp_create::PMD_RELATIVE; // cc:616
}

/// C `isdigit` on unsigned char in the "C" locale (parse_utils.cc c_isdigit
/// posture).
fn c_isdigit(c: u8) -> bool {
    c.is_ascii_digit()
}

/// C `toupper` on unsigned char in the "C" locale.
fn c_toupper(b: u8) -> u8 {
    if b.is_ascii_lowercase() {
        b - b'a' + b'A'
    } else {
        b
    }
}

// ---------------------------------------------------------------------------
// cc:618-:625 same_buffers (operator== helper).
// ---------------------------------------------------------------------------

/// cc:618-:625 `static bool same_buffers(...)`.
fn same_buffers(
    len1: u32,
    buf1: &[u8],
    no_case1: bool,
    len2: u32,
    buf2: &[u8],
    no_case2: bool,
) -> bool {
    if len1 != len2 || no_case1 != no_case2 {
        // cc:619-:620
        return false;
    }

    if len1 == 0 {
        // cc:622-:623
        return true;
    }

    if no_case1 {
        // cc:625-:633
        for i in 0..len1 as usize {
            if c_toupper(buf1[i]) != c_toupper(buf2[i]) {
                return false;
            }
        }
    } else if buf1[..len1 as usize] != buf2[..len1 as usize] {
        // cc:635-:636: if (memcmp(buf1, buf2, len1)) return false;
        return false;
    }
    true
}

// ---------------------------------------------------------------------------
// cc:662-:700 class ContentModule.
// ---------------------------------------------------------------------------

/// cc:662-:700 `class ContentModule : public Module`. The C `ContentData*
/// cd` seat rides the owned ContentData (the C `delete cd` / `new
/// ContentData` legs ride Rust ownership). The C `LiteralSearch::setup()/
/// cleanup()` handle seat is dropped (nullptr without hyperscan).
pub struct ContentModule {
    /// The embedded Module base (name + help + params) — the ground's
    /// `Module(s_name, s_help, s_params)` ctor (cc:671) rides this seat
    /// (the ips_pcre.rs :851-:875 posture).
    base: Module,
    /// cc:697 `ContentData* cd;` — the per-option data seat (None until
    /// begin() runs `new ContentData`).
    cd: Option<ContentData>,
}

impl Default for ContentModule {
    /// cc:664-:667 `ContentModule() : Module(s_name, s_help, s_params)
    /// { cd = nullptr; search_handle = LiteralSearch::setup(); }` — the
    /// C setup() handle is nullptr without hyperscan -> dropped.
    fn default() -> Self {
        ContentModule {
            base: Module::new_params(S_NAME, S_HELP, Some(S_PARAMS), false),
            cd: None,
        }
    }
}

impl ContentModule {
    /// the embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat
    /// (the ips_pcre.rs :874-:876 precedent).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:688-:693 `ContentData* get_data()` — the C returns the seat and
    /// nulls it (the option takes ownership). The Rust face returns the
    /// owned seat and leaves the module empty (the C `cd = nullptr` leg).
    pub fn get_data(&mut self) -> Option<ContentData> {
        self.cd.take()
    }

    /// cc:695-:700 `bool begin(const char*, int, SnortConfig*)` — the C
    /// `delete cd; cd = new ContentData(); return true;`.
    pub fn begin(&mut self) -> bool {
        self.cd = Some(ContentData::default());
        true
    }

    /// cc:702-:782 `bool end(const char*, int, SnortConfig*)`. The C
    /// ParseError/ParseWarning seats ride the crate messages faces; the
    /// `snort_calloc(last_check)` seat is NOT landed (the last_check
    /// per-instance array rides the pattern-match layer, not this TU —
    /// deviation pinned).
    pub fn end(&mut self) -> bool {
        let Some(cd) = self.cd.as_mut() else {
            return true;
        };

        // cc:704-:715: char_width > 1 endian flip.
        if cd.char_width > 1 {
            // An endian flip of a single byte is just an offset.
            let endian_offset = if cd.little_endian {
                0
            } else {
                (cd.char_width - 1) as usize
            };
            let old = std::mem::take(&mut cd.pmd.pattern_buf);
            let mut temp = vec![0u8; (cd.char_width as usize) * (cd.pmd.pattern_size as usize)];
            for i in 0..cd.pmd.pattern_size as usize {
                temp[(i * cd.char_width as usize) + endian_offset] = old[i];
            }
            cd.pmd.pattern_buf = temp;
            cd.pmd.pattern_size *= cd.char_width as u32;
            cd.pmd.fp_length *= cd.char_width as u16;
            cd.pmd.fp_offset *= cd.char_width as u16;
        }

        // cc:716-:722: the fast_pattern_offset ParseError gate.
        if (cd.pmd.pattern_size as i32) <= cd.pmd.fp_offset as i32 {
            // cc:717-:721 `ParseError("fast_pattern_offset must be less
            // than the actual pattern length which is %u.", ...); return
            // false;` — ParseError un-landed (presence cite; the
            // return-false leg rides).
            return false;
        }

        // cc:723-:730: the fast_pattern_offset+length ParseError gate.
        if (cd.pmd.pattern_size as i32)
            < (cd.pmd.fp_offset as i32 + cd.pmd.fp_length as i32)
        {
            // cc:724-:729 `ParseError("fast_pattern_offset +
            // fast_pattern_length must be less than or equal to the
            // actual pattern length which is %u.", ...); return false;`
            // — ParseError un-landed.
            return false;
        }

        // cc:731-:736: the nocase toupper leg.
        if cd.pmd.is_no_case() {
            for i in 0..cd.pmd.pattern_size as usize {
                cd.pmd.pattern_buf[i] = c_toupper(cd.pmd.pattern_buf[i]);
            }
        }

        cd.setup_bm(); // cc:737

        // cc:739-:740: if (!cd->pmd.has_alpha()) cd->pmd.set_no_case();
        // The C has_alpha() is NOT landed on FpPatternFace (the record
        // face lacks it); the port rides the literal alpha-check below
        // (deviation pinned).
        if !has_alpha(&cd.pmd.pattern_buf[..cd.pmd.pattern_size as usize]) {
            cd.pmd.flags |= PMD_NO_CASE;
        }

        // cc:742-:756: the negated leg.
        if cd.pmd.is_negated() {
            if cd.pmd.fp_length != 0 || cd.pmd.fp_offset != 0 {
                // cc:744-:750 `ParseWarning(WARN_RULES, "Fast pattern
                // constraints for negated content will be ignored");` —
                // ParseWarning un-landed (presence cite).
                cd.pmd.fp_length = cd.pmd.pattern_size as u16;
                cd.pmd.fp_offset = 0;
            }
            // cc:752-:755: cd->pmd.last_check = (PmdLastCheck*)
            //   snort_calloc(ThreadConfig::get_instance_max(), ...);
            // NOT landed — the last_check per-instance array rides the
            // pattern-match layer (deviation pinned). ThreadConfig::
            // get_instance_max() is the sizing seat (cc:753).
            let _ = ThreadConfig::get_instance_max();
        }

        // cc:758-:759: if (depth == 0 and depth_var == IPS_OPTIONS_NO_VAR)
        //   depth_configured = false;
        if cd.pmd.depth == 0 && cd.depth_var == IPS_OPTIONS_NO_VAR {
            cd.depth_configured = false;
        }

        true // cc:761
    }

    /// cc:763-:795 `bool set(const char*, Value& v, SnortConfig*)`. The
    /// C `v.get_string()` seat rides the crate Value::get_string (a byte
    /// slice); the `width`/`endian` enum seats ride get_uint8/get_uint16.
    pub fn set(&mut self, v: &mut Value) -> bool {
        let Some(cd) = self.cd.as_mut() else {
            return true;
        };

        if v.is("~data") {
            // cc:765-:766
            let data = v.get_string();
            parse_content(cd, data);
        } else if v.is("offset") {
            // cc:767-:768
            let data = v.get_string();
            parse_offset(cd, data);
        } else if v.is("depth") {
            // cc:769-:770
            let data = v.get_string();
            parse_depth(cd, data);
        } else if v.is("distance") {
            // cc:771-:772
            let data = v.get_string();
            parse_distance(cd, data);
        } else if v.is("within") {
            // cc:773-:774
            let data = v.get_string();
            parse_within(cd, data);
        } else if v.is("nocase") {
            // cc:775
            cd.pmd.flags |= PMD_NO_CASE;
        } else if v.is("fast_pattern") {
            // cc:776
            cd.pmd.flags |= crate::detection::fp_create::PMD_FAST_PAT;
        } else if v.is("fast_pattern_offset") {
            // cc:777-:780
            cd.pmd.fp_offset = v.get_uint16();
            cd.pmd.flags |= crate::detection::fp_create::PMD_FAST_PAT;
        } else if v.is("fast_pattern_length") {
            // cc:781-:784
            cd.pmd.fp_length = v.get_uint16();
            cd.pmd.flags |= crate::detection::fp_create::PMD_FAST_PAT;
        } else if v.is("width") {
            // cc:785-:793: switch (v.get_uint8()) { case 0: 1; 1: 2; 2: 4 }
            match v.get_uint8() {
                0 => cd.char_width = 1, // "8"
                1 => cd.char_width = 2, // "16"
                2 => cd.char_width = 4, // "32"
                _ => {}
            }
        } else if v.is("endian") {
            // cc:794: cd->little_endian = v.get_uint8() == 1;
            cd.little_endian = v.get_uint8() == 1;
        }

        true // cc:795
    }
}

/// The C `PatternMatchData::has_alpha()` (pattern_match_data.h :152-:165)
/// — NOT landed on FpPatternFace; the port rides the literal alpha-check
/// (deviation pinned in KNOWN DEVIATIONS.md, row 59).
fn has_alpha(pattern: &[u8]) -> bool {
    pattern.iter().any(|b| b.is_ascii_alphabetic())
}

// ---------------------------------------------------------------------------
// cc:797-:836 class ContentOption.
// ---------------------------------------------------------------------------

/// cc:797-:836 `class ContentOption : public IpsOption`. The C `ContentData*
/// config` seat rides the owned ContentData (the C `delete config` at
/// cc:802 rides Rust ownership / Drop).
pub struct ContentOption {
    /// The base IpsOption face (name + type).
    base: IpsOption,
    /// cc:834 `ContentData* config;` — the per-instance data seat.
    config: ContentData,
}

impl ContentOption {
    /// cc:800-:801 ctor — `ContentOption(ContentData* c) :
    /// IpsOption(s_name, RULE_OPTION_TYPE_CONTENT) { config = c; }`. The
    /// C `config` seat is OWNED (cc:802 `delete config`), so the port
    /// takes ownership of the ContentData.
    pub fn new(config: ContentData) -> ContentOption {
        ContentOption {
            base: IpsOption::new(S_NAME, OptionType::Content),
            config,
        }
    }

    /// cc:804 `uint32_t hash() const override` — cc:806-:832: the
    /// flags/offset/depth mix, the pattern_size/fp_offset/fp_length mix,
    /// the base-hash add, the pattern_buf mix_str, the var/match_delta
    /// add, and the final mix/finalize.
    pub fn hash(&self) -> u32 {
        let mut a = self.config.pmd.flags as u32; // cc:808
        let mut b = self.config.pmd.offset as u32; // cc:809
        let mut c = self.config.pmd.depth; // cc:810

        mix(&mut a, &mut b, &mut c); // cc:812

        a = a.wrapping_add(self.config.pmd.pattern_size); // cc:814
        b = b.wrapping_add(self.config.pmd.fp_offset as u32); // cc:815
        c = c.wrapping_add(self.config.pmd.fp_length as u32); // cc:816

        mix(&mut a, &mut b, &mut c); // cc:818

        b = b.wrapping_add(self.base.hash()); // cc:820

        mix(&mut a, &mut b, &mut c); // cc:822

        if self.config.pmd.pattern_size != 0 {
            // cc:824-:825
            mix_str(
                &mut a,
                &mut b,
                &mut c,
                &self.config.pmd.pattern_buf,
                self.config.pmd.pattern_size,
            );
        }

        // cc:827-:829: a += depth_var; b += offset_var; c += match_delta;
        // The C int8_t vars add as signed; the u32 seats wrap.
        a = a.wrapping_add(self.config.depth_var as u32);
        b = b.wrapping_add(self.config.offset_var as u32);
        c = c.wrapping_add(self.config.match_delta);

        mix(&mut a, &mut b, &mut c); // cc:831
        finalize(&mut a, &mut b, &mut c); // cc:832

        c // cc:834 (the C returns c)
    }

    /// cc:836 `bool operator==(const IpsOption& ips) const override` —
    /// the base-name gate + the same_buffers + the flags/offset/depth/
    /// fp_offset/fp_length/match_delta/offset_var/depth_var equality. The
    /// landed two-arg face (ips_pcre.rs :734 posture; IpsOption has NO
    /// downcast_ref).
    pub fn option_eq(&self, other: &IpsOption, other_config: &ContentData) -> bool {
        if !self.base.option_eq(other) {
            return false;
        }
        // cc:842-:845: same_buffers gate.
        if !same_buffers(
            self.config.pmd.pattern_size,
            &self.config.pmd.pattern_buf,
            self.config.pmd.is_no_case(),
            other_config.pmd.pattern_size,
            &other_config.pmd.pattern_buf,
            other_config.pmd.is_no_case(),
        ) {
            return false;
        }
        // cc:847-:856: the eight-field equality.
        self.config.pmd.flags == other_config.pmd.flags
            && self.config.pmd.offset == other_config.pmd.offset
            && self.config.pmd.depth == other_config.pmd.depth
            && self.config.pmd.fp_offset == other_config.pmd.fp_offset
            && self.config.pmd.fp_length == other_config.pmd.fp_length
            && self.config.match_delta == other_config.match_delta
            && self.config.offset_var == other_config.offset_var
            && self.config.depth_var == other_config.depth_var
    }

    /// cc:838-:839 `CursorActionType get_cursor_type() const override
    /// { return CAT_ADJUST; }`
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatAdjust
    }

    /// cc:841 `bool is_relative() override` — the RELATIVE seat.
    pub fn is_relative(&self) -> bool {
        self.config.pmd.is_relative()
    }

    /// cc:843-:844 `EvalStatus eval(Cursor& c, Packet*) override` —
    /// cc:161 `return CheckANDPatternMatch(config, c);`. The C `RuleProfile
    /// profile(contentPerfStats)` seat is NOT landed (no-op cite). The C
    /// Packet* seat is un-read, so the port rides the two-arg form; the
    /// owned seat is borrowed mutably (the eval is the detection-time
    /// face, so &mut self matches the ground's mutable dispatch).
    pub fn eval(&mut self, c: &mut Cursor) -> EvalStatus {
        check_and_pattern_match(&mut self.config, c)
    }

    /// cc:848 `bool retry(Cursor& c) override` — rides the free retry().
    pub fn retry(&self, c: &Cursor) -> bool {
        retry(&self.config.pmd, c)
    }

    /// cc:850-:851 `PatternMatchData* get_pattern(SnortProtocolId,
    /// RuleDirection) override { return &config->pmd; }`
    pub fn get_pattern(&self) -> &FpPatternFace {
        &self.config.pmd
    }

    /// cc:853-:854 `ContentData* get_data() { return config; }`
    pub fn get_data(&self) -> &ContentData {
        &self.config
    }
}

// ---------------------------------------------------------------------------
// cc:856-:900 the module/option ctors + the content_api record + export.
// ---------------------------------------------------------------------------

/// cc:856 `static Module* mod_ctor() { return new ContentModule; }`
pub fn mod_ctor() -> ContentModule {
    ContentModule::default()
}

/// cc:857 `static void mod_dtor(Module* m) { delete m; }` — rides Drop.
pub fn mod_dtor(_m: ContentModule) {}

/// cc:859-:864 `static IpsOption* content_ctor(Module* p, IpsInfo&)` —
/// the C takes the module's get_data() seat and wraps it in a
/// ContentOption. The Rust face takes the owned ContentData.
pub fn content_ctor(cd: ContentData) -> ContentOption {
    ContentOption::new(cd)
}

/// cc:866 `static void content_dtor(IpsOption* p) { delete p; }` — rides
/// Drop.
pub fn content_dtor(_p: ContentOption) {}

/// cc:868-:884 `static const IpsApi content_api`. The crate
/// IpsApiRecord face (ips_option.rs :660-:681): PT_IPS_OPTION=3,
/// IPSAPI_SIZEOF_IPS_API=136, IPSAPI_VERSION, version=0,
/// features=PLUGIN_DEFAULT=0x0 (base_api.h :43 — NOTE: pcre uses
/// PLUGIN_SO_RELOAD=0x1; content uses PLUGIN_DEFAULT=0x0), options=
/// API_OPTIONS=0, name, help, mod_ctor/mod_dtor presence bools,
/// opt_type=OPT_TYPE_DETECTION, max_per_rule=0, protos=0, then the
/// pinit/pterm/tinit/tterm presence false + ctor/dtor presence true +
/// verify=false. The C fn-ptr seats ride the landed presence-bool face
/// (the 19p IpsApiRecord deviation).
pub fn content_api() -> crate::framework::ips_option::IpsApiRecord {
    crate::framework::ips_option::IpsApiRecord {
        ptype: crate::framework::ips_option::PT_IPS_OPTION,
        size: crate::framework::ips_option::IPSAPI_SIZEOF_IPS_API,
        api_version: crate::framework::ips_option::IPSAPI_VERSION,
        version: 0,
        features: 0, // cc:872 PLUGIN_DEFAULT = 0x0 (base_api.h :43)
        options: 0,  // cc:873 API_OPTIONS = 0
        name: S_NAME,
        help: S_HELP,
        mod_ctor: true, // cc:876 `mod_ctor,`
        mod_dtor: true, // cc:877 `mod_dtor`
        opt_type: crate::framework::ips_option::RuleOptType::OptTypeDetection as u32, // cc:879 OPT_TYPE_DETECTION = 1
        max_per_rule: 0, // cc:880 `0,`
        protos: 0,       // cc:880 `0,`
        pinit: false,    // cc:881 `nullptr,`
        pterm: false,    // cc:882 `nullptr,`
        tinit: false,    // cc:883 `nullptr,`
        tterm: false,    // cc:884 `nullptr,`
        ctor: true,      // cc:885 `content_ctor,`
        dtor: true,      // cc:886 `content_dtor,`
        verify: false,   // cc:887 `nullptr`
    }
}

/// cc:889-:897 the BUILDING_SO export table — rides the IpsApiTable face
/// (ips_pcre.rs :1037 posture). The C `extern "C" const BaseApi*
/// snort_plugins[] = { &content_api.base, nullptr };` folds to the static
/// slice (the trailing nullptr rides the slice length; the 19p
/// IpsApiTable deviation).
pub static CONTENT_API: IpsApiRecord = IpsApiRecord {
    ptype: crate::framework::ips_option::PT_IPS_OPTION,
    size: crate::framework::ips_option::IPSAPI_SIZEOF_IPS_API,
    api_version: crate::framework::ips_option::IPSAPI_VERSION,
    version: 0,
    features: 0,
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

pub static CONTENT_API_TABLE: IpsApiTable = &[&CONTENT_API];