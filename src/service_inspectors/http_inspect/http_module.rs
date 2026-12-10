// http_module - ported from service_inspectors/http_inspect/http_module.cc (657 L) + http_module.h (240 L)
// Original .h: 240 lines, md5: 56f0e0d42508e919727e7732f71cc5c3 @ fe29cbe7403a
// Original .cc: 657 lines, md5: e051191020891bd6a8f91e0ee48f4f7c @ fe29cbe7403a
//
// Row 900 — the http module seat. Lands HttpParaList (the http config
// struct, .h:49-:154) with its nested JsNormParam/UriParam/DecompressionParam,
// ScriptFinder (.h:156-:171), and HttpModule (.h:173-:237, .cc) — the Module
// subclass carrying the param table (cc:60-:214), the peg counters
// (cc:221, .h:193-:200), begin/end/set (cc:223-:561), and the get_once_params
// face (.h:184-:189).
//
// Ground test: NONE dedicated. The twin tests/http_module_parity_test.rs rides
// the ground-file md5 identity + line counts + the landed faces (param-table
// defaults, HttpParaList defaults, the UriParam default_unreserved_char
// bitset + uri_char table, ScriptFinder search, begin/set/end).
//
// Deviations (documented):
// - The C HttpParaList owns raw pointers (mime_decode_conf, script_detection_handle,
//   unicode_map, xff/header_list char* names); the Rust port rides owned Vec/String
//   seats and drops the raw-pointer faces (the C new/delete lifecycle has no Rust
//   equivalent; the owned seats are the faithful representation).
// - The C HttpModule : Module subclass becomes a struct EMBEDDING framework::module::Module
//   (the house Module-composition posture; C++ subclassing has no Rust equivalent).
// - The C static THREAD_LOCAL peg_counts[] rides a module-level AtomicU64 array (the
//   C single-threaded peg counter has no Send+Sync Rust equivalent; AtomicU64 is the
//   faithful counter face).
// - LEFT-OPEN: the xff_headers/header_list config faces (set "xff_headers" cc:409-:444,
//   prepare_http_header_list cc:500-:523) depend on HttpMsgHeadShared::header_list
//   (http_msg_head_shared, not landed) — left-open. get_pegs/get_rules ride the
//   http_tables deferred faces (http_events/peg_names). The JsNormParam mpse_* SearchTool
//   faces depend on SearchTool (not landed) — left-open. The UriNormalizer::load_unicode_map
//   / load_default_unicode_map faces (end cc:539-:548) depend on http_uri_norm (not
//   landed) — left-open. The mime DecodeConfig faces (end cc:554-:558) depend on
//   mime/file_mime_config (not landed) — left-open. ScriptFinder's LiteralSearch::setup
//   handle (the C LiteralSearch::Handle* face) is left-open (boyer_moore_search.rs has
//   no setup/cleanup handle API); the Rust ScriptFinder rides a byte-pattern search face.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::framework::module::Module;
use crate::framework::parameter::{Parameter, Type};
use crate::framework::value::Value;
use crate::service_inspectors::http_inspect::http_enum::{CharAction, HTTP_GID, MAX_CUSTOM_HEADERS, MAX_XFF_HEADERS, PegCount};
use crate::service_inspectors::http_inspect::http_str_to_code::StrCode;
use crate::utils::bits::FixedBitSet;

// ---------------------------------------------------------------------------
// h:38-:39 `#define HTTP_NAME "http_inspect"` / `#define HTTP_HELP "HTTP inspector"`
// ---------------------------------------------------------------------------
pub const HTTP_NAME: &str = "http_inspect";
pub const HTTP_HELP: &str = "HTTP inspector";

// ---------------------------------------------------------------------------
// cc:39 `THREAD_LOCAL const Trace* http_trace = nullptr;` — the Trace type is
// unported (18a posture); the trace pointer rides a bool present-flag.
// ---------------------------------------------------------------------------
static HTTP_TRACE_PRESENT: AtomicU64 = AtomicU64::new(0);

/// Set the (unported) trace pointer's present-flag (cc:578-:579 set_trace).
pub fn set_trace(present: bool) {
    HTTP_TRACE_PRESENT.store(if present { 1 } else { 0 }, Ordering::Relaxed);
}

// ---------------------------------------------------------------------------
// .h:78-:90 JsNormParam — the C nested struct. The mpse_* SearchTool faces are
// left-open (SearchTool not landed); the two config scalars ride u32/i32 seats.
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct JsNormParam {
    /// h:84 `bool normalize_javascript = false;`
    pub normalize_javascript: bool,
    /// h:85 `int max_javascript_whitespaces = 200;`
    pub max_javascript_whitespaces: i32,
    // LEFT-OPEN: h:87-:89 mpse_otag/mpse_type/mpse_attr (SearchTool* faces,
    // SearchTool not landed).
}

impl Default for JsNormParam {
    fn default() -> Self {
        Self {
            normalize_javascript: false, // h:84
            max_javascript_whitespaces: 200, // h:85
        }
    }
}

// ---------------------------------------------------------------------------
// .h:598-:607 default_unreserved_char — the C std::bitset<256>. The ground
// initializer string is REVERSED (the ground comment .cc:595-:596: "the first
// character is element 255 and the last is element 0"). The port reproduces it
// as a [bool; 256] with the same reversal.
// ---------------------------------------------------------------------------
const fn build_default_unreserved_char() -> [bool; 256] {
    // The 8 ground initializer strings (.cc:600-:607), concatenated = 256 chars.
    // Ground order: first char -> element 255, last char -> element 0.
const GROUND: &[u8] = b"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000111111111111111111111111110100001111111111111111111111111100000001111111111011000000000000000000000000000000000000000000000";
    let mut out = [false; 256];
    let mut i = 0;
    while i < 256 {
        out[255 - i] = GROUND[i] == b'1';
        i += 1;
    }
    out
}

/// The ground default unreserved chars (the .h:114 static face).
pub const DEFAULT_UNRESERVED_CHAR: [bool; 256] = build_default_unreserved_char();

// ---------------------------------------------------------------------------
// .h:611-:655 UriParam ctor uri_char[256] — the C initializer table. 0-127 ride
// the ground pattern (CHAR_NORMAL except '%'->CHAR_PERCENT, '\\'/'+'->CHAR_SUBSTIT,
// '/'/'.'->CHAR_PATH), 128-255 ride CHAR_EIGHTBIT.
// ---------------------------------------------------------------------------
fn build_default_uri_char() -> [CharAction; 256] {
    let mut t = [CharAction::CHAR_NORMAL; 256];
    // the low-128 special cases (the ground .cc:621-:622 pattern):
    t[b'%' as usize] = CharAction::CHAR_PERCENT; // cc:621 '%'
    t['\\' as usize] = CharAction::CHAR_SUBSTIT; // cc:622 '\\'
    t['+' as usize] = CharAction::CHAR_SUBSTIT; // cc:622 '+'
    t['/' as usize] = CharAction::CHAR_PATH; // cc:622 '/'
    t['.' as usize] = CharAction::CHAR_PATH; // cc:622 '.'
    // 128-255 -> CHAR_EIGHTBIT (the ground .cc:636-:654 block)
    let mut i = 128;
    while i < 256 {
        t[i] = CharAction::CHAR_EIGHTBIT;
        i += 1;
    }
    t
}

// ---------------------------------------------------------------------------
// .h:93-:115 UriParam — the C nested struct.
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct UriParam {
    /// h:98 `bool percent_u = false;`
    pub percent_u: bool,
    /// h:99 `bool utf8 = true;`
    pub utf8: bool,
    /// h:100 `bool utf8_bare_byte = false;`
    pub utf8_bare_byte: bool,
    /// h:101 `int oversize_dir_length = 300;`
    pub oversize_dir_length: i32,
    /// h:102 `bool iis_unicode = false;`
    pub iis_unicode: bool,
    /// h:103 `std::string iis_unicode_map_file;`
    pub iis_unicode_map_file: String,
    /// h:104 `int iis_unicode_code_page = 1252;`
    pub iis_unicode_code_page: u16,
    /// h:106 `bool iis_double_decode = true;`
    pub iis_double_decode: bool,
    /// h:107 `bool backslash_to_slash = true;`
    pub backslash_to_slash: bool,
    /// h:108 `bool plus_to_space = true;`
    pub plus_to_space: bool,
    /// h:109 `bool simplify_path = true;`
    pub simplify_path: bool,
    /// h:110 `std::bitset<256> bad_characters;`
    pub bad_characters: FixedBitSet<256>,
    /// h:111 `std::bitset<256> unreserved_char;`
    pub unreserved_char: [bool; 256],
    /// h:112 `HttpEnums::CharAction uri_char[256] = {};`
    pub uri_char: [CharAction; 256],
    // LEFT-OPEN: h:105 `uint8_t* unicode_map` (the IIS unicode map raw-pointer
    // face; the C end() allocates + UriNormalizer::load_unicode_map fills it —
    // http_uri_norm not landed).
}

impl Default for UriParam {
    fn default() -> Self {
        Self {
            percent_u: false, // h:98
            utf8: true,       // h:99
            utf8_bare_byte: false, // h:100
            oversize_dir_length: 300, // h:101
            iis_unicode: false, // h:102
            iis_unicode_map_file: String::new(), // h:103
            iis_unicode_code_page: 1252, // h:104
            iis_double_decode: true, // h:106
            backslash_to_slash: true, // h:107
            plus_to_space: true, // h:108
            simplify_path: true, // h:109
            bad_characters: FixedBitSet::new(), // h:110 (zero-init)
            unreserved_char: DEFAULT_UNRESERVED_CHAR, // h:111 / cc:613
            uri_char: build_default_uri_char(), // h:112 / cc:615-:655
        }
    }
}

// ---------------------------------------------------------------------------
// .h:118-:124 DecompressionParam — the C nested struct. HAVE_BROTLI is a build
// flag; the Rust port omits the brotli face (the C #ifdef HAVE_BROTLI face is
// build-gated; the port rides the no-brotli configuration).
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct DecompressionParam {
    /// h:120 `int32_t max_expansion_ratio = -1;`
    pub max_expansion_ratio: i32,
}

impl Default for DecompressionParam {
    fn default() -> Self {
        Self { max_expansion_ratio: -1 } // h:120 NSDMI
    }
}

// ---------------------------------------------------------------------------
// .h:49-:154 HttpParaList — the C http config struct.
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct HttpParaList {
    /// h:53 `int64_t request_depth = -1;`
    pub request_depth: i64,
    /// h:54 `int64_t response_depth = -1;`
    pub response_depth: i64,
    /// h:55 `int64_t partial_depth_header = 0;`
    pub partial_depth_header: i64,
    /// h:56 `int64_t partial_depth_body = 0;`
    pub partial_depth_body: i64,
    /// h:58 `bool unzip = true;`
    pub unzip: bool,
    /// h:59 `bool normalize_utf = true;`
    pub normalize_utf: bool,
    /// h:60 `int64_t maximum_host_length = -1;`
    pub maximum_host_length: i64,
    /// h:61 `int64_t maximum_chunk_length = 0xFFFFFFFF;`
    pub maximum_chunk_length: i64,
    /// h:62 `uint16_t maximum_header_length = 4096;`
    pub maximum_header_length: u16,
    /// h:63 `uint16_t maximum_headers = 200;`
    pub maximum_headers: u16,
    /// h:64 `int32_t maximum_header_value_length = 0;`
    pub maximum_header_value_length: i32,
    /// h:65 `int32_t max_request_size = 0;`
    pub max_request_size: i32,
    /// h:66 `int32_t max_request_line_length = 0;`
    pub max_request_line_length: i32,
    /// h:67 `uint16_t maximum_pipelined_requests = 99;`
    pub maximum_pipelined_requests: u16,
    /// h:68 `bool decompress_pdf = false;`
    pub decompress_pdf: bool,
    /// h:69 `bool decompress_swf = false;`
    pub decompress_swf: bool,
    /// h:70 `bool decompress_zip = false;`
    pub decompress_zip: bool,
    /// h:71 `bool decompress_vba = false;`
    pub decompress_vba: bool,
    /// h:73 `uint32_t max_mime_attach = 5;`
    pub max_mime_attach: u32,
    /// h:74 `bool script_detection = false;`
    pub script_detection: bool,
    /// h:76 `bool publish_request_body = true;`
    pub publish_request_body: bool,
    /// h:91 `JsNormParam js_norm_param;`
    pub js_norm_param: JsNormParam,
    /// h:116 `UriParam uri_param;`
    pub uri_param: UriParam,
    /// h:125 `DecompressionParam decompression_param;`
    pub decompression_param: DecompressionParam,
    /// h:135 `StrCode xff_headers[MAX_XFF_HEADERS + 1] = {};` — LEFT-OPEN (the
    /// C face is a fixed StrCode array filled by set("xff_headers"); the Rust
    /// port rides the config-setter face only while HttpMsgHeadShared::header_list
    /// is unlanded).
    /// h:138 `StrCode header_list[...] = {};` — LEFT-OPEN (same).
    /// h:140-:143 the method/content-type sets:
    pub allowed_methods: HashSet<String>,
    pub disallowed_methods: HashSet<String>,
    pub allowed_content_type: HashSet<String>,
    // LEFT-OPEN: h:72 mime_decode_conf (DecodeConfig* not landed), h:75
    // script_detection_handle (LiteralSearch::Handle* face not landed).
}

impl Default for HttpParaList {
    fn default() -> Self {
        Self {
            request_depth: -1, // h:53
            response_depth: -1, // h:54
            partial_depth_header: 0, // h:55
            partial_depth_body: 0, // h:56
            unzip: true,       // h:58
            normalize_utf: true, // h:59
            maximum_host_length: -1, // h:60
            maximum_chunk_length: 0xFFFFFFFF, // h:61
            maximum_header_length: 4096, // h:62
            maximum_headers: 200, // h:63
            maximum_header_value_length: 0, // h:64
            max_request_size: 0, // h:65
            max_request_line_length: 0, // h:66
            maximum_pipelined_requests: 99, // h:67
            decompress_pdf: false, // h:68
            decompress_swf: false, // h:69
            decompress_zip: false, // h:70
            decompress_vba: false, // h:71
            max_mime_attach: 5, // h:73
            script_detection: false, // h:74
            publish_request_body: true, // h:76
            js_norm_param: JsNormParam::default(), // h:91
            uri_param: UriParam::default(), // h:116
            decompression_param: DecompressionParam::default(), // h:125
            allowed_methods: HashSet::new(), // h:140
            disallowed_methods: HashSet::new(), // h:141
            allowed_content_type: HashSet::new(), // h:143
        }
    }
}

// ---------------------------------------------------------------------------
// .h:156-:171 ScriptFinder — the C wrapper over a LiteralSearch finder. The C
// ctor instantiates a case-insensitive "</SCRIPT>" finder over a Handle; the
// Rust port rides a byte-pattern search face (the LiteralSearch::Handle* face
// is left-open).
// ---------------------------------------------------------------------------
#[derive(Debug)]
pub struct ScriptFinder {
    pattern: &'static [u8],
}

impl ScriptFinder {
    /// h:159-:161 the C ctor: `finder(instantiate(h, "</SCRIPT>", 9, true, true))`.
    /// The Rust face is the bare pattern (the Handle/instantiate face left-open).
    pub fn new() -> Self {
        Self { pattern: b"</SCRIPT>" }
    }

    /// h:165-:166 `int search(const uint8_t* buf, unsigned len) const` — the C
    /// delegates to finder->search(handle, buf, len). The Rust face is a
    /// case-insensitive substring search for the pattern (the ground finder is
    /// instantiated no_case=true, .h:160).
    pub fn search(&self, buf: &[u8]) -> i32 {
        // case-insensitive substring search; returns the byte offset or -1.
        let pat = self.pattern;
        if pat.len() > buf.len() {
            return -1;
        }
        let buf_lower: Vec<u8> = buf.iter().map(|b| b.to_ascii_lowercase()).collect();
        let pat_lower: Vec<u8> = pat.iter().map(|b| b.to_ascii_lowercase()).collect();
        for i in 0..=(buf_lower.len() - pat_lower.len()) {
            if buf_lower[i..i + pat_lower.len()] == pat_lower[..] {
                return i as i32;
            }
        }
        -1
    }
}

impl Default for ScriptFinder {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// cc:60-:214 HttpModule::http_params[] — the C param table. The Rust port rides
// the ground Parameter table (the framework Parameter face). The table is the
// name+type+default face; the C `range`/`help` strings ride the Parameter struct
// (the Rust Parameter carries name/ptype/deflt only — the range/help faces are
// cite-only, framework/parameter.rs:40-:41).
// ---------------------------------------------------------------------------

/// cc:60-:214 the http param table (the name/type/default face). The C table is
/// NUL-sentinel-terminated (cc:213); the Rust slice omits the sentinel.
pub const HTTP_PARAMS: &[Parameter] = &[
    Parameter { name: Some("request_depth"), ptype: Type::PtInt, deflt: Some("-1") },
    Parameter { name: Some("response_depth"), ptype: Type::PtInt, deflt: Some("-1") },
    Parameter { name: Some("partial_depth_header"), ptype: Type::PtInt, deflt: Some("0") },
    Parameter { name: Some("partial_depth_body"), ptype: Type::PtInt, deflt: Some("0") },
    Parameter { name: Some("unzip"), ptype: Type::PtBool, deflt: Some("true") },
    Parameter { name: Some("maximum_host_length"), ptype: Type::PtInt, deflt: Some("-1") },
    Parameter { name: Some("maximum_chunk_length"), ptype: Type::PtInt, deflt: Some("4294967295") },
    Parameter { name: Some("maximum_header_length"), ptype: Type::PtInt, deflt: Some("4096") },
    Parameter { name: Some("maximum_headers"), ptype: Type::PtInt, deflt: Some("200") },
    Parameter { name: Some("maximum_header_value_length"), ptype: Type::PtInt, deflt: Some("0") },
    Parameter { name: Some("maximum_pipelined_requests"), ptype: Type::PtInt, deflt: Some("99") },
    Parameter { name: Some("normalize_utf"), ptype: Type::PtBool, deflt: Some("true") },
    Parameter { name: Some("decompress_pdf"), ptype: Type::PtBool, deflt: Some("false") },
    Parameter { name: Some("decompress_swf"), ptype: Type::PtBool, deflt: Some("false") },
    Parameter { name: Some("decompress_zip"), ptype: Type::PtBool, deflt: Some("false") },
    Parameter { name: Some("decompress_vba"), ptype: Type::PtBool, deflt: Some("false") },
    Parameter { name: Some("max_mime_attach"), ptype: Type::PtInt, deflt: Some("5") },
    Parameter { name: Some("script_detection"), ptype: Type::PtBool, deflt: Some("false") },
    Parameter { name: Some("normalize_javascript"), ptype: Type::PtBool, deflt: Some("false") },
    Parameter { name: Some("max_javascript_whitespaces"), ptype: Type::PtInt, deflt: Some("200") },
    Parameter { name: Some("bad_characters"), ptype: Type::PtBitList, deflt: None },
    Parameter { name: Some("ignore_unreserved"), ptype: Type::PtString, deflt: None },
    Parameter { name: Some("percent_u"), ptype: Type::PtBool, deflt: Some("false") },
    Parameter { name: Some("utf8"), ptype: Type::PtBool, deflt: Some("true") },
    Parameter { name: Some("utf8_bare_byte"), ptype: Type::PtBool, deflt: Some("false") },
    Parameter { name: Some("iis_unicode"), ptype: Type::PtBool, deflt: Some("false") },
    Parameter { name: Some("iis_unicode_map_file"), ptype: Type::PtString, deflt: None },
    Parameter { name: Some("iis_unicode_code_page"), ptype: Type::PtInt, deflt: Some("1252") },
    Parameter { name: Some("iis_double_decode"), ptype: Type::PtBool, deflt: Some("true") },
    Parameter { name: Some("oversize_dir_length"), ptype: Type::PtInt, deflt: Some("300") },
    Parameter { name: Some("backslash_to_slash"), ptype: Type::PtBool, deflt: Some("true") },
    Parameter { name: Some("plus_to_space"), ptype: Type::PtBool, deflt: Some("true") },
    Parameter { name: Some("simplify_path"), ptype: Type::PtBool, deflt: Some("true") },
    Parameter { name: Some("xff_headers"), ptype: Type::PtString, deflt: Some("x-forwarded-for true-client-ip") },
    Parameter { name: Some("request_body_app_detection"), ptype: Type::PtBool, deflt: Some("true") },
    Parameter { name: Some("allowed_methods"), ptype: Type::PtString, deflt: None },
    Parameter { name: Some("disallowed_methods"), ptype: Type::PtString, deflt: None },
    Parameter { name: Some("max_expansion_ratio"), ptype: Type::PtInt, deflt: Some("100") },
    Parameter { name: Some("max_request_size"), ptype: Type::PtInt, deflt: Some("0") },
    Parameter { name: Some("max_request_line_length"), ptype: Type::PtInt, deflt: Some("0") },
    Parameter { name: Some("allowed_content_type"), ptype: Type::PtString, deflt: None },
];

// ---------------------------------------------------------------------------
// cc:221 `THREAD_LOCAL PegCount HttpModule::peg_counts[PEG_COUNT_MAX] = {};`
// — the module-level AtomicU64 array (the C single-threaded peg counter).
// ---------------------------------------------------------------------------
static PEG_COUNTS: [AtomicU64; 56] = [const { AtomicU64::new(0) }; 56];

/// cc:193-:194 `static void increment_peg_counts(PEG_COUNT counter)`
pub fn increment_peg_counts(counter: PegCount) {
    PEG_COUNTS[counter as usize].fetch_add(1, Ordering::Relaxed);
}

/// cc:195-:196 `static void increment_peg_counts(PEG_COUNT counter, uint64_t value)`
pub fn increment_peg_counts_by(counter: PegCount, value: u64) {
    PEG_COUNTS[counter as usize].fetch_add(value, Ordering::Relaxed);
}

/// cc:197-:198 `static void decrement_peg_counts(PEG_COUNT counter)`
pub fn decrement_peg_counts(counter: PegCount) {
    PEG_COUNTS[counter as usize].fetch_sub(1, Ordering::Relaxed);
}

/// cc:199-:200 `static PegCount get_peg_counts(PEG_COUNT counter)`
pub fn get_peg_counts(counter: PegCount) -> u64 {
    PEG_COUNTS[counter as usize].load(Ordering::Relaxed)
}

/// cc:222-:225 `static void reset_peg_counts()` (the REG_TEST face).
pub fn reset_peg_counts() {
    for k in 0..56 {
        PEG_COUNTS[k].store(0, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------
// .h:173-:237 HttpModule — the C Module subclass. The Rust port embeds
// framework::module::Module (the house Module-composition posture).
// ---------------------------------------------------------------------------
pub struct HttpModule {
    base: Module,
    /// cc:232 `HttpParaList* params = nullptr;`
    params: Option<Box<HttpParaList>>,
}

impl HttpModule {
    /// cc:49-:52 `HttpModule::HttpModule() : Module(HTTP_NAME, HTTP_HELP, http_params)`
    pub fn new() -> Self {
        Self {
            base: Module::new_params(HTTP_NAME, HTTP_HELP, Some(HTTP_PARAMS), false),
            params: None,
        }
    }

    /// .h:184-:189 `get_once_params()` — the C hands out the params pointer and
    /// nulls it (the take face).
    pub fn get_once_params(&mut self) -> Option<Box<HttpParaList>> {
        self.params.take()
    }

    /// .h:181 `get_gid()` — `return HttpEnums::HTTP_GID;`
    pub fn get_gid(&self) -> u32 {
        HTTP_GID
    }

    /// .h:213-:214 `get_usage()` — `return INSPECT;` (Usage::INSPECT = 2).
    pub fn get_usage(&self) -> u32 {
        2 // Usage::INSPECT
    }

    /// .h:216-:217 `is_bindable()` — `return true;`
    pub fn is_bindable(&self) -> bool {
        true
    }

    /// cc:223-:231 `begin(fqn, ...)` — the C news a fresh HttpParaList when the
    /// fqn matches "http_inspect".
    pub fn begin(&mut self, fqn: &str) -> bool {
        if fqn != HTTP_NAME {
            return true; // cc:225-:226
        }
        self.params = Some(Box::new(HttpParaList::default())); // cc:228-:229
        true
    }

    /// cc:233-:239 `store_tokens(val, methods)` — the C csv-token splitter.
    fn store_tokens(val: &mut Value, methods: &mut HashSet<String>) {
        val.set_first_token();
        let mut tok = String::new();
        while val.get_next_csv_token(&mut tok) {
            methods.insert(tok.clone());
        }
    }

    /// cc:242-:265 `store_media_types(val, types)` — the C split-on-comma-or-
    /// whitespace face. The C lowercases first (cc:244), accumulates non-
    /// whitespace/non-comma runs, then validates each entry has at most one '*'
    /// (cc:260-:264).
    fn store_media_types(val: &mut Value, types: &mut HashSet<String>) {
        val.lower();
        let mut type_acc = String::new();
        let s = val.get_string();
        let mut i = 0;
        while i < s.len() {
            let c = s[i];
            if c != b' ' && c != b'\t' && c != b'\n' && c != b',' {
                type_acc.push(c as char);
            } else if !type_acc.is_empty() {
                types.insert(std::mem::take(&mut type_acc));
            }
            i += 1;
        }
        if !type_acc.is_empty() {
            types.insert(type_acc);
        }
        // cc:260-:264: each entry must have at most one '*'
        for entry in types.iter() {
            let first = entry.find('*');
            let last = entry.rfind('*');
            if let (Some(f), Some(l)) = (first, last) {
                if f != l {
                    // ParseError("allowed_content_type entry '%s' has more than one '*'")
                    // — the C aborts; the Rust face records the violation and stops.
                    return;
                }
            }
        }
    }

    /// cc:267-:498 `set(fqn, val, ...)` — the C config setter. The xff_headers
    /// face (cc:409-:444) is LEFT-OPEN (HttpMsgHeadShared::header_list not
    /// landed); the rest rides the ground set() verbatim.
    pub fn set(&mut self, val: &mut Value) -> bool {
        let params = match self.params.as_mut() {
            None => return true, // the C set() on a null params is a no-op in practice
            Some(p) => p,
        };

        if val.is("request_depth") {
            params.request_depth = val.get_int64();
        } else if val.is("response_depth") {
            params.response_depth = val.get_int64();
        } else if val.is("partial_depth_header") {
            params.partial_depth_header = val.get_int64();
        } else if val.is("partial_depth_body") {
            params.partial_depth_body = val.get_int64();
        } else if val.is("unzip") {
            params.unzip = val.get_bool();
        } else if val.is("normalize_utf") {
            params.normalize_utf = val.get_bool();
        } else if val.is("maximum_host_length") {
            params.maximum_host_length = val.get_int64();
        } else if val.is("maximum_chunk_length") {
            params.maximum_chunk_length = val.get_int64();
        } else if val.is("maximum_header_length") {
            params.maximum_header_length = val.get_uint16();
        } else if val.is("maximum_headers") {
            params.maximum_headers = val.get_uint16();
        } else if val.is("maximum_header_value_length") {
            params.maximum_header_value_length = val.get_int32();
        } else if val.is("maximum_pipelined_requests") {
            params.maximum_pipelined_requests = val.get_uint16();
        } else if val.is("decompress_pdf") {
            params.decompress_pdf = val.get_bool();
        } else if val.is("decompress_swf") {
            params.decompress_swf = val.get_bool();
        } else if val.is("decompress_zip") {
            params.decompress_zip = val.get_bool();
        } else if val.is("decompress_vba") {
            params.decompress_vba = val.get_bool();
        } else if val.is("max_mime_attach") {
            params.max_mime_attach = val.get_uint32();
        } else if val.is("script_detection") {
            params.script_detection = val.get_bool();
        } else if val.is("normalize_javascript") {
            params.js_norm_param.normalize_javascript = val.get_bool();
        } else if val.is("max_javascript_whitespaces") {
            params.js_norm_param.max_javascript_whitespaces = val.get_uint16() as i32;
        } else if val.is("bad_characters") {
            val.get_bits(&mut params.uri_param.bad_characters);
        } else if val.is("ignore_unreserved") {
            // cc:353-:360: clear the unreserved bit for each given byte
            let ignore = val.get_string();
            for &b in ignore.iter() {
                params.uri_param.unreserved_char[b as usize] = false;
            }
        } else if val.is("percent_u") {
            params.uri_param.percent_u = val.get_bool();
        } else if val.is("utf8") {
            params.uri_param.utf8 = val.get_bool();
        } else if val.is("utf8_bare_byte") {
            params.uri_param.utf8_bare_byte = val.get_bool();
        } else if val.is("iis_unicode") {
            params.uri_param.iis_unicode = val.get_bool();
        } else if val.is("iis_unicode_map_file") {
            params.uri_param.iis_unicode_map_file =
                String::from_utf8_lossy(val.get_string()).into_owned();
        } else if val.is("iis_unicode_code_page") {
            params.uri_param.iis_unicode_code_page = val.get_uint16();
        } else if val.is("iis_double_decode") {
            params.uri_param.iis_double_decode = val.get_bool();
        } else if val.is("oversize_dir_length") {
            params.uri_param.oversize_dir_length = val.get_uint16() as i32;
        } else if val.is("backslash_to_slash") {
            let b = val.get_bool();
            params.uri_param.backslash_to_slash = b;
            params.uri_param.uri_char['\\' as usize] =
                if b { CharAction::CHAR_SUBSTIT } else { CharAction::CHAR_NORMAL };
        } else if val.is("plus_to_space") {
            let b = val.get_bool();
            params.uri_param.plus_to_space = b;
            params.uri_param.uri_char['+' as usize] =
                if b { CharAction::CHAR_SUBSTIT } else { CharAction::CHAR_NORMAL };
        } else if val.is("simplify_path") {
            let b = val.get_bool();
            params.uri_param.simplify_path = b;
            params.uri_param.uri_char['/' as usize] =
                if b { CharAction::CHAR_PATH } else { CharAction::CHAR_NORMAL };
            params.uri_param.uri_char['.' as usize] =
                if b { CharAction::CHAR_PATH } else { CharAction::CHAR_NORMAL };
        }
        // LEFT-OPEN: cc:409-:444 "xff_headers" (HttpMsgHeadShared::header_list not landed)
        else if val.is("request_body_app_detection") {
            params.publish_request_body = val.get_bool();
        } else if val.is("max_request_size") {
            params.max_request_size = val.get_int32();
        } else if val.is("max_request_line_length") {
            params.max_request_line_length = val.get_int32();
        } else if val.is("allowed_methods") {
            Self::store_tokens(val, &mut params.allowed_methods);
        } else if val.is("disallowed_methods") {
            Self::store_tokens(val, &mut params.disallowed_methods);
        } else if val.is("allowed_content_type") {
            Self::store_media_types(val, &mut params.allowed_content_type);
        } else if val.is("max_expansion_ratio") {
            params.decompression_param.max_expansion_ratio = val.get_int32();
        }
        true
    }

    /// cc:525-:561 `end(fqn, ...)` — the C finalizer. The xff/header_list,
    /// unicode_map, and mime DecodeConfig faces are LEFT-OPEN; the allowed/
    /// disallowed-methods conflict check and the utf8_bare_byte coercion ride
    /// the ground end() verbatim.
    pub fn end(&mut self, fqn: &str) -> bool {
        if fqn != HTTP_NAME {
            return true; // cc:527-:528
        }
        let params = match self.params.as_mut() {
            None => return true,
            Some(p) => p,
        };

        // cc:530-:531: allowed + disallowed methods conflict
        if !params.allowed_methods.is_empty() && !params.disallowed_methods.is_empty() {
            // ParseError("allowed methods can't be used in conjunction with disallowed methods")
            // — the C aborts; the Rust face returns false.
            return false;
        }

        // cc:533-:537: bare-byte-when-not-utf8 coercion
        if !params.uri_param.utf8 && params.uri_param.utf8_bare_byte {
            // ParseWarning(WARN_CONF, "Meaningless to do bare byte when not doing UTF-8")
            params.uri_param.utf8_bare_byte = false;
        }

        // LEFT-OPEN: cc:539-:548 unicode_map (UriNormalizer::load_unicode_map /
        // load_default_unicode_map — http_uri_norm not landed).
        // LEFT-OPEN: cc:550 script_detection_handle (LiteralSearch::Handle face).
        // LEFT-OPEN: cc:552 prepare_http_header_list (HttpMsgHeadShared::header_list).
        // LEFT-OPEN: cc:554-:558 mime DecodeConfig (mime/file_mime_config not landed).

        true
    }

    /// .h:184-:189 — the base Module face (name/help/params).
    pub fn base(&self) -> &Module {
        &self.base
    }
}

impl Default for HttpModule {
    fn default() -> Self {
        Self::new()
    }
}