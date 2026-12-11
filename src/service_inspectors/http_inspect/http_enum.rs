#![allow(non_camel_case_types)]  // Phase 8: ground-faithful C enum variant names preserved
//! Row 893 — port of snort3
//! `service_inspectors/http_inspect/http_enum.h` (547 L / 22513 B,
//! md5 `02e53503fd563c6c32797ef8570261a7` @ fe29cbe7403a) — the HTTP
//! enum-constants foundation header; C names VERBATIM (the misc9 :461
//! naming-landmine law): every enumerator of every enum rides its C
//! name + C ordinal value exactly.
//!
//! Ground test: NONE dedicated (the ground http_inspect/test/ carries
//! no http_enum test). The twin
//! tests/http_enum_parity_test.rs rides the ground-header md5 identity
//! + line counts + the enum faces + the constant faces.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 893):
//! - The h:29-:46 namespace-scope `static const` faces ride `pub const`
//!   seats (the house enum-constant convention, the row-125
//!   http_event_ids.rs precedent).
//! - The h:53-:66 `enum HTTP_RULE_OPT`, h:70-:83 `enum PEG_COUNT`,
//!   h:86-:88 `enum ScanResult`, h:90 `enum PartialFlushType`,
//!   h:93-:94 `enum ChunkState`, h:98-:100 `enum VersionId`,
//!   h:116-:132 `enum MethodId`, h:135-:136 `enum UriType`,
//!   h:139 `enum CompressId`, h:142 `enum GzipVerificationState`,
//!   h:145 `enum UriComponent`, h:148 `enum CharAction`,
//!   h:151-:155 `enum Contentcoding`, h:158-:164 `enum ContentType`,
//!   h:167 `enum TransferEncoding`, h:170 `enum Upgrade`,
//!   h:174-:188 `enum HeaderId`, h:191-:337 `enum Infraction`,
//!   h:339-:502 `enum EventSid`, h:505-:522
//!   `enum RequestLineInvalidReasonCode`, h:524-:530
//!   `enum Detail301ReasonCode` ride `#[repr(i32)]`-typed Rust enums
//!   with explicit C ordinal values (the house enum-ordinal law, the
//!   row-121 extractor_enums.rs precedent); the C implicit enumeration
//!   (no explicit `=`) is resolved to the pinned ordinal (C enum
//!   underlying type is implementation-defined int; i32 is the house
//!   width law).
//! - The h:90 `enum PartialFlushType : uint8_t` and h:505-:522
//!   `enum RequestLineInvalidReasonCode : uint8_t` and h:524-:530
//!   `enum Detail301ReasonCode : uint8_t` ride `#[repr(u8)]` (the C
//!   explicit underlying type is honored).
//! - The h:102-:113 `constexpr const char* version_id_to_str(VersionId)`
//!   rides `pub fn version_id_to_str(v: VersionId) -> Option<&'static str>`
//!   (the C nullptr default rides Rust `None`).
//! - The h:532-:543 `extern const` table faces (as_hex, token_char,
//!   scheme_char, is_sp_tab, is_cr_lf, is_sp_tab_lf, is_sp_tab_cr_lf,
//!   is_sp_tab_cr_lf_vt_ff, is_sp_tab_quote_dquote, is_print_char,
//!   is_sp_comma, VersionStrToEnum) are DEFERRED to the http_tables
//!   seat (the C definitions live in http_tables.cc:438-:709; this
//!   row declares the enum faces only, the http_tables row will land
//!   the table bodies).
//! - The h:46 `static const uint64_t FORM_REQUEST = 0x1;` rides
//!   `pub const FORM_REQUEST: u64 = 0x1;`.
//! - The h:326 `INF_GZIP_RESERVED_FLAGS = 139` and h:483
//!   `EVENT_GZIP_RESERVED_FLAGS = 288` are LIVE enumerators (not
//!   commented out); they ride their C ordinals.
//! - The commented-out retired enumerators (h:248 INF_GZIP_OVERRUN,
//!   h:346 EVENT_BASE_36, etc.) do NOT ride Rust faces (the C
//!   comments mark them retired; the ordinals are NOT reused per the
//!   C law).

// ---------------------------------------------------------------------------
// h:29-:46 namespace-scope constants
// ---------------------------------------------------------------------------

/// h:29 `static const int MAX_OCTETS = 63780;`
pub const MAX_OCTETS: i32 = 63780;
/// h:30 `static const int GZIP_BLOCK_SIZE = 2048;`
pub const GZIP_BLOCK_SIZE: i32 = 2048;
/// h:31 `static const int MAX_SECTION_STRETCH = 1460;`
pub const MAX_SECTION_STRETCH: i32 = 1460;
/// h:32 `static const int BODY_PUBLISH_DEPTH = 2000;`
pub const BODY_PUBLISH_DEPTH: i32 = 2000;
/// h:34 `static const uint32_t HTTP_GID = 119;`
pub const HTTP_GID: u32 = 119;
/// h:35 `static const int GZIP_WINDOW_BITS = 31;`
pub const GZIP_WINDOW_BITS: i32 = 31;
/// h:36 `static const uint8_t GZIP_HEADER_FLAG_OFFSET = 3;`
pub const GZIP_HEADER_FLAG_OFFSET: u8 = 3;
/// h:37 `static const uint8_t GZIP_FLAG_FEXTRA = 0x4;`
pub const GZIP_FLAG_FEXTRA: u8 = 0x4;
/// h:38 `static const uint8_t GZIP_RESERVED_FLAGS = 0xE0;` (bits 5-7)
pub const GZIP_RESERVED_FLAGS: u8 = 0xE0;
/// h:39 `static const int DEFLATE_WINDOW_BITS = 15;`
pub const DEFLATE_WINDOW_BITS: i32 = 15;
/// h:40 `static const int MAX_FIELD_NAME_LENGTH = 100;`
pub const MAX_FIELD_NAME_LENGTH: i32 = 100;
/// h:42 `static const uint8_t MAX_XFF_HEADERS = 8;`
pub const MAX_XFF_HEADERS: u8 = 8;
/// h:43 `static const uint8_t MAX_CUSTOM_HEADERS = MAX_XFF_HEADERS;`
pub const MAX_CUSTOM_HEADERS: u8 = 8;
/// h:46 `static const uint64_t FORM_REQUEST = 0x1;` (can grow into a
/// bitmap for the get_buf() form parameter)
pub const FORM_REQUEST: u64 = 0x1;

// ---------------------------------------------------------------------------
// h:53-:66 enum HTTP_RULE_OPT
// ---------------------------------------------------------------------------

/// C `enum HTTP_RULE_OPT` (h:53-:66). HTTP rule options; lower
/// numbered portion is message buffers available to clients. C names
/// VERBATIM; C ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum HttpRuleOpt {
    /// h:53 `HTTP_BUFFER_CLIENT_BODY = 2` (anchor)
    HTTP_BUFFER_CLIENT_BODY = 2,
    /// h:53 `HTTP_BUFFER_COOKIE` (3)
    HTTP_BUFFER_COOKIE = 3,
    /// h:53 `HTTP_BUFFER_HEADER` (4)
    HTTP_BUFFER_HEADER = 4,
    /// h:54 `HTTP_BUFFER_METHOD` (5)
    HTTP_BUFFER_METHOD = 5,
    /// h:54 `HTTP_BUFFER_PARAM` (6)
    HTTP_BUFFER_PARAM = 6,
    /// h:54 `HTTP_BUFFER_RAW_BODY` (7)
    HTTP_BUFFER_RAW_BODY = 7,
    /// h:54 `HTTP_BUFFER_RAW_COOKIE` (8)
    HTTP_BUFFER_RAW_COOKIE = 8,
    /// h:54-:55 `HTTP_BUFFER_RAW_HEADER` (9)
    HTTP_BUFFER_RAW_HEADER = 9,
    /// h:55 `HTTP_BUFFER_RAW_REQUEST` (10)
    HTTP_BUFFER_RAW_REQUEST = 10,
    /// h:55 `HTTP_BUFFER_RAW_STATUS` (11)
    HTTP_BUFFER_RAW_STATUS = 11,
    /// h:55 `HTTP_BUFFER_RAW_TRAILER` (12)
    HTTP_BUFFER_RAW_TRAILER = 12,
    /// h:55 `HTTP_BUFFER_RAW_URI` (13)
    HTTP_BUFFER_RAW_URI = 13,
    /// h:55-:56 `HTTP_BUFFER_STAT_CODE` (14)
    HTTP_BUFFER_STAT_CODE = 14,
    /// h:56 `HTTP_BUFFER_STAT_MSG` (15)
    HTTP_BUFFER_STAT_MSG = 15,
    /// h:56 `HTTP_BUFFER_TRAILER` (16)
    HTTP_BUFFER_TRAILER = 16,
    /// h:56 `HTTP_BUFFER_TRUE_IP` (17)
    HTTP_BUFFER_TRUE_IP = 17,
    /// h:56-:57 `HTTP_BUFFER_URI` (18)
    HTTP_BUFFER_URI = 18,
    /// h:57 `HTTP_BUFFER_VERSION` (19)
    HTTP_BUFFER_VERSION = 19,
    /// h:57 `BUFFER_JS_DATA` (20)
    BUFFER_JS_DATA = 20,
    /// h:57-:58 `BUFFER_VBA_DATA` (21)
    BUFFER_VBA_DATA = 21,
    // h:58 `HTTP__BUFFER_MAX = BUFFER_VBA_DATA` (21, sentinel): C
    // alias — rides a pub const below (Rust enums forbid duplicate
    // discriminants, E0081).
    /// h:59 `HTTP_BUFFER_DECODED_URI` (22)
    HTTP_BUFFER_DECODED_URI = 22,
    /// h:59 `HTTP_BUFFER_METHOD_STR` (23)
    HTTP_BUFFER_METHOD_STR = 23,
    /// h:59 `HTTP_BUFFER_REQUEST_SIZE` (24)
    HTTP_BUFFER_REQUEST_SIZE = 24,
    /// h:59 `HTTP_BUFFER_REQUEST_LINE_LENGTH` (25)
    HTTP_BUFFER_REQUEST_LINE_LENGTH = 25,
    /// h:60 `HTTP_BUFFER_RESPONSE_SIZE` (26)
    HTTP_BUFFER_RESPONSE_SIZE = 26,
    /// h:60 `HTTP_BUFFER_VERSION_STR` (27)
    HTTP_BUFFER_VERSION_STR = 27,
    /// h:60 `HTTP_BUFFER_USER_AGENT_STR` (28)
    HTTP_BUFFER_USER_AGENT_STR = 28,
    /// h:60 `HTTP_BUFFER_REFERER_STR` (29)
    HTTP_BUFFER_REFERER_STR = 29,
    /// h:61 `DETAIL_119_20` (30)
    DETAIL_119_20 = 30,
    /// h:61 `DETAIL_119_287` (31)
    DETAIL_119_287 = 31,
    /// h:61 `DETAIL_119_298` (32)
    DETAIL_119_298 = 32,
    /// h:61 `DETAIL_119_299` (33)
    DETAIL_119_299 = 33,
    /// h:61 `DETAIL_119_300` (34)
    DETAIL_119_300 = 34,
    /// h:61 `DETAIL_119_301` (35)
    DETAIL_119_301 = 35,
    /// h:62 `DETAIL_119_302` (36)
    DETAIL_119_302 = 36,
    /// h:62 `DETAIL_119_304` (37)
    DETAIL_119_304 = 37,
    /// h:62 `DETAIL_119_305` (38)
    DETAIL_119_305 = 38,
    /// h:62 `DETAIL_119_306` (39)
    DETAIL_119_306 = 39,
    // h:63 `HTTP__TMP_BUFFER_MAX = DETAIL_119_306` (39, sentinel): C
    // alias — rides a pub const below.
    /// h:64 `HTTP_RANGE_NUM_HDRS` (40)
    HTTP_RANGE_NUM_HDRS = 40,
    /// h:64 `HTTP_RANGE_NUM_TRAILERS` (41)
    HTTP_RANGE_NUM_TRAILERS = 41,
    /// h:64 `HTTP_VERSION_MATCH` (42)
    HTTP_VERSION_MATCH = 42,
    /// h:65 `HTTP_HEADER_TEST` (43)
    HTTP_HEADER_TEST = 43,
    /// h:65 `HTTP_TRAILER_TEST` (44)
    HTTP_TRAILER_TEST = 44,
    /// h:65 `HTTP_RANGE_NUM_COOKIES` (45)
    HTTP_RANGE_NUM_COOKIES = 45,
    /// h:65 `HTTP_RANGE_MAX_HEADER_LINE` (46)
    HTTP_RANGE_MAX_HEADER_LINE = 46,
    /// h:66 `HTTP_RANGE_MAX_TRAILER_LINE` (47)
    HTTP_RANGE_MAX_TRAILER_LINE = 47,
    /// h:66 `HTTP__MAX_RULE_OPTION` (48, sentinel)
    HTTP__MAX_RULE_OPTION = 48,
}

/// h:58 `HTTP__BUFFER_MAX = BUFFER_VBA_DATA` — C sentinel alias (pub
/// const rides the C name + value).
pub const HTTP__BUFFER_MAX: HttpRuleOpt = HttpRuleOpt::BUFFER_VBA_DATA;
/// h:63 `HTTP__TMP_BUFFER_MAX = DETAIL_119_306` — C sentinel alias (pub
/// const rides the C name + value).
pub const HTTP__TMP_BUFFER_MAX: HttpRuleOpt = HttpRuleOpt::DETAIL_119_306;

// ---------------------------------------------------------------------------
// h:70-:83 enum PEG_COUNT
// ---------------------------------------------------------------------------

/// C `enum PEG_COUNT` (h:70-:83). Peg counts; must remain
/// synchronized with HttpModule::peg_names[] in http_tables.cc. C
/// names VERBATIM; C ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum PegCount {
    /// h:70 `PEG_FLOW = 0` (anchor)
    PEG_FLOW = 0,
    /// h:70 `PEG_SCAN` (1)
    PEG_SCAN = 1,
    /// h:70 `PEG_REASSEMBLE` (2)
    PEG_REASSEMBLE = 2,
    /// h:70 `PEG_INSPECT` (3)
    PEG_INSPECT = 3,
    /// h:70 `PEG_REQUEST` (4)
    PEG_REQUEST = 4,
    /// h:70 `PEG_RESPONSE` (5)
    PEG_RESPONSE = 5,
    /// h:71 `PEG_GET` (6)
    PEG_GET = 6,
    /// h:71 `PEG_HEAD` (7)
    PEG_HEAD = 7,
    /// h:71 `PEG_POST` (8)
    PEG_POST = 8,
    /// h:71 `PEG_PUT` (9)
    PEG_PUT = 9,
    /// h:71 `PEG_DELETE` (10)
    PEG_DELETE = 10,
    /// h:71 `PEG_CONNECT` (11)
    PEG_CONNECT = 11,
    /// h:71 `PEG_OPTIONS` (12)
    PEG_OPTIONS = 12,
    /// h:71 `PEG_TRACE` (13)
    PEG_TRACE = 13,
    /// h:72 `PEG_OTHER_METHOD` (14)
    PEG_OTHER_METHOD = 14,
    /// h:72 `PEG_REQUEST_BODY` (15)
    PEG_REQUEST_BODY = 15,
    /// h:72 `PEG_CHUNKED` (16)
    PEG_CHUNKED = 16,
    /// h:72 `PEG_URI_NORM` (17)
    PEG_URI_NORM = 17,
    /// h:72 `PEG_URI_PATH` (18)
    PEG_URI_PATH = 18,
    /// h:72 `PEG_URI_CODING` (19)
    PEG_URI_CODING = 19,
    /// h:73 `PEG_CONCURRENT_SESSIONS` (20)
    PEG_CONCURRENT_SESSIONS = 20,
    /// h:73 `PEG_MAX_CONCURRENT_SESSIONS` (21)
    PEG_MAX_CONCURRENT_SESSIONS = 21,
    /// h:73 `PEG_SCRIPT_DETECTION` (22)
    PEG_SCRIPT_DETECTION = 22,
    /// h:74 `PEG_PARTIAL_INSPECT` (23)
    PEG_PARTIAL_INSPECT = 23,
    /// h:74 `PEG_PARTIAL_PUBLISH` (24)
    PEG_PARTIAL_PUBLISH = 24,
    /// h:74 `PEG_EXCESS_PARAMS` (25)
    PEG_EXCESS_PARAMS = 25,
    /// h:74 `PEG_PARAMS` (26)
    PEG_PARAMS = 26,
    /// h:74 `PEG_CUTOVERS` (27)
    PEG_CUTOVERS = 27,
    /// h:75 `PEG_SSL_SEARCH_ABND_EARLY` (28)
    PEG_SSL_SEARCH_ABND_EARLY = 28,
    /// h:76 `PEG_PIPELINED_FLOWS` (29)
    PEG_PIPELINED_FLOWS = 29,
    /// h:76 `PEG_PIPELINED_REQUESTS` (30)
    PEG_PIPELINED_REQUESTS = 30,
    /// h:76 `PEG_TOTAL_BYTES` (31)
    PEG_TOTAL_BYTES = 31,
    /// h:76 `PEG_JS_INLINE` (32)
    PEG_JS_INLINE = 32,
    /// h:76 `PEG_JS_EXTERNAL` (33)
    PEG_JS_EXTERNAL = 33,
    /// h:77 `PEG_JS_PDF` (34)
    PEG_JS_PDF = 34,
    /// h:77 `PEG_SKIP_MIME_ATTACH` (35)
    PEG_SKIP_MIME_ATTACH = 35,
    /// h:77 `PEG_COMPRESSED_GZIP` (36)
    PEG_COMPRESSED_GZIP = 36,
    /// h:77 `PEG_COMPRESSED_GZIP_FAILED` (37)
    PEG_COMPRESSED_GZIP_FAILED = 37,
    /// h:77 `PEG_COMPRESSED_DEFLATE` (38)
    PEG_COMPRESSED_DEFLATE = 38,
    /// h:78 `PEG_INCORRECT_DEFLATE_HEADER` (39)
    PEG_INCORRECT_DEFLATE_HEADER = 39,
    /// h:78 `PEG_COMPRESSED_DEFLATE_FAILED` (40)
    PEG_COMPRESSED_DEFLATE_FAILED = 40,
    /// h:78 `PEG_COMPRESSED_BROTLI` (41)
    PEG_COMPRESSED_BROTLI = 41,
    /// h:79 `PEG_COMPRESSED_BROTLI_FAILED` (42)
    PEG_COMPRESSED_BROTLI_FAILED = 42,
    /// h:79 `PEG_COMPRESSED_NOT_SUPPORTED` (43)
    PEG_COMPRESSED_NOT_SUPPORTED = 43,
    /// h:79 `PEG_COMPRESSED_UNKNOWN` (44)
    PEG_COMPRESSED_UNKNOWN = 44,
    /// h:80 `PEG_MAX_PUBLISH_DEPTH_HITS` (45)
    PEG_MAX_PUBLISH_DEPTH_HITS = 45,
    /// h:80 `PEG_HEADER_COUNT_EXCEEDED` (46)
    PEG_HEADER_COUNT_EXCEEDED = 46,
    /// h:80 `PEG_UNSAFE_HEADER_CHAR` (47)
    PEG_UNSAFE_HEADER_CHAR = 47,
    /// h:80 `PEG_MALFORMED_HEADERS` (48)
    PEG_MALFORMED_HEADERS = 48,
    /// h:81 `PEG_MAX_REQUEST_SIZE_EXCEEDED` (49)
    PEG_MAX_REQUEST_SIZE_EXCEEDED = 49,
    /// h:81 `PEG_MAX_REQUEST_LINE_EXCEEDED` (50)
    PEG_MAX_REQUEST_LINE_EXCEEDED = 50,
    /// h:81 `PEG_DISALLOWED_METHOD` (51)
    PEG_DISALLOWED_METHOD = 51,
    /// h:82 `PEG_REQUEST_LINE_NOT_VALID` (52)
    PEG_REQUEST_LINE_NOT_VALID = 52,
    /// h:82 `PEG_CONTENT_TYPE_NOT_ALLOWED` (53)
    PEG_CONTENT_TYPE_NOT_ALLOWED = 53,
    /// h:82 `PEG_MAX_HEADER_VALUE_EXCEEDED` (54)
    PEG_MAX_HEADER_VALUE_EXCEEDED = 54,
    /// h:83 `PEG_COUNT_MAX` (55, sentinel)
    PEG_COUNT_MAX = 55,
}

// ---------------------------------------------------------------------------
// h:86-:94 ScanResult / PartialFlushType / ChunkState
// ---------------------------------------------------------------------------

/// C `enum ScanResult` (h:86-:88). Result of scanning by splitter. C
/// names VERBATIM; C ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum ScanResult {
    /// h:86 `SCAN_NOT_FOUND` (C ordinal 0, the implicit anchor)
    #[default]
    SCAN_NOT_FOUND = 0,
    /// h:86 `SCAN_NOT_FOUND_ACCELERATE` (1)
    SCAN_NOT_FOUND_ACCELERATE = 1,
    /// h:87 `SCAN_NOT_FOUND_PARTIAL_PUBLISH` (2)
    SCAN_NOT_FOUND_PARTIAL_PUBLISH = 2,
    /// h:87 `SCAN_FOUND` (3)
    SCAN_FOUND = 3,
    /// h:87 `SCAN_FOUND_PIECE` (4)
    SCAN_FOUND_PIECE = 4,
    /// h:87 `SCAN_FOUND_PENDING` (5)
    SCAN_FOUND_PENDING = 5,
    /// h:88 `SCAN_DISCARD` (6)
    SCAN_DISCARD = 6,
    /// h:88 `SCAN_DISCARD_PIECE` (7)
    SCAN_DISCARD_PIECE = 7,
    /// h:88 `SCAN_ABORT` (8)
    SCAN_ABORT = 8,
}

/// C `enum PartialFlushType : uint8_t` (h:90). C names VERBATIM; C
/// implicit ordinals ride u8 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum PartialFlushType {
    /// h:90 `PF_NONE` (C ordinal 0)
    #[default]
    PF_NONE = 0,
    /// h:90 `PF_DETECT` (1)
    PF_DETECT = 1,
    /// h:90 `PF_PUBLISH` (2)
    PF_PUBLISH = 2,
}

/// C `enum ChunkState` (h:93-:94). State machine for chunk parsing. C
/// names VERBATIM; C ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum ChunkState {
    /// h:93 `CHUNK_NEWLINES` (C ordinal 0)
    #[default]
    CHUNK_NEWLINES = 0,
    /// h:93 `CHUNK_ZEROS` (1)
    CHUNK_ZEROS = 1,
    /// h:93 `CHUNK_LEADING_WS` (2)
    CHUNK_LEADING_WS = 2,
    /// h:93 `CHUNK_NUMBER` (3)
    CHUNK_NUMBER = 3,
    /// h:93 `CHUNK_TRAILING_WS` (4)
    CHUNK_TRAILING_WS = 4,
    /// h:94 `CHUNK_OPTIONS` (5)
    CHUNK_OPTIONS = 5,
    /// h:94 `CHUNK_HCRLF` (6)
    CHUNK_HCRLF = 6,
    /// h:94 `CHUNK_DATA` (7)
    CHUNK_DATA = 7,
    /// h:94 `CHUNK_DCRLF1` (8)
    CHUNK_DCRLF1 = 8,
    /// h:94 `CHUNK_DCRLF2` (9)
    CHUNK_DCRLF2 = 9,
    /// h:94 `CHUNK_BAD` (10)
    CHUNK_BAD = 10,
}

// ---------------------------------------------------------------------------
// h:98-:132 VersionId / MethodId
// ---------------------------------------------------------------------------

/// C `enum VersionId` (h:98-:100). List of possible HTTP versions. C
/// names VERBATIM; C ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum VersionId {
    /// h:98 `VERS__PROBLEMATIC = -12` (anchor)
    VERS__PROBLEMATIC = -12,
    /// h:98 `VERS__NOT_PRESENT = -11`
    VERS__NOT_PRESENT = -11,
    /// h:98 `VERS__OTHER = 1`
    VERS__OTHER = 1,
    /// h:99 `VERS_1_0` (2)
    VERS_1_0 = 2,
    /// h:99 `VERS_1_1` (3)
    VERS_1_1 = 3,
    /// h:99 `VERS_2_0` (4)
    VERS_2_0 = 4,
    /// h:99 `VERS_3_0` (5)
    VERS_3_0 = 5,
    /// h:99 `VERS_0_9` (6)
    VERS_0_9 = 6,
    // h:99-:100 `VERS__MIN = VERS__PROBLEMATIC` (-12) and
    // `VERS__MAX = VERS_0_9` (6): C aliases — ride pub consts below.
}

/// h:99 `static const VersionId VERS__MIN = VERS__PROBLEMATIC;` —
/// C sentinel alias (pub const rides the C name + value).
pub const VERS__MIN: VersionId = VersionId::VERS__PROBLEMATIC;
/// h:100 `static const VersionId VERS__MAX = VERS_0_9;` — C sentinel
/// alias (pub const rides the C name + value).
pub const VERS__MAX: VersionId = VersionId::VERS_0_9;

/// h:102-:113 `constexpr const char* version_id_to_str(VersionId
/// version)`. The C nullptr default rides Rust `None`.
pub fn version_id_to_str(version: VersionId) -> Option<&'static str> {
    match version {
        VersionId::VERS_1_0 => Some("1.0"),
        VersionId::VERS_1_1 => Some("1.1"),
        VersionId::VERS_2_0 => Some("2.0"),
        VersionId::VERS_3_0 => Some("3.0"),
        VersionId::VERS_0_9 => Some("0.9"),
        _ => None,
    }
}

/// C `enum MethodId` (h:116-:132). Every request method we have ever
/// heard of. C names VERBATIM; C ordinals ride i32 seats; the
/// WebDAV block h:126-:131 rides its C anchor `METH__WEBDAV_LOW=1000`
/// and sentinel `METH__WEBDAV_HIGH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum MethodId {
    /// h:117 `METH__NO_SOURCE = -16` (anchor)
    METH__NO_SOURCE = -16,
    /// h:117 `METH__NOT_COMPUTE = -14`
    METH__NOT_COMPUTE = -14,
    /// h:117 `METH__PROBLEMATIC = -12`
    METH__PROBLEMATIC = -12,
    /// h:118 `METH__NOT_PRESENT = -11`
    METH__NOT_PRESENT = -11,
    /// h:118 `METH__OTHER = 1`
    METH__OTHER = 1,
    /// h:118 `METH_OPTIONS` (2)
    METH_OPTIONS = 2,
    /// h:118 `METH_GET` (3)
    METH_GET = 3,
    /// h:119 `METH_HEAD` (4)
    METH_HEAD = 4,
    /// h:119 `METH_POST` (5)
    METH_POST = 5,
    /// h:119 `METH_PUT` (6)
    METH_PUT = 6,
    /// h:119 `METH_DELETE` (7)
    METH_DELETE = 7,
    /// h:119 `METH_TRACE` (8)
    METH_TRACE = 8,
    /// h:119 `METH_CONNECT` (9)
    METH_CONNECT = 9,
    /// h:120 `METH_VERSION_CONTROL` (10)
    METH_VERSION_CONTROL = 10,
    /// h:120 `METH_REPORT` (11)
    METH_REPORT = 11,
    /// h:120 `METH_CHECKOUT` (12)
    METH_CHECKOUT = 12,
    /// h:120 `METH_CHECKIN` (13)
    METH_CHECKIN = 13,
    /// h:121 `METH_UNCHECKOUT` (14)
    METH_UNCHECKOUT = 14,
    /// h:121 `METH_MKWORKSPACE` (15)
    METH_MKWORKSPACE = 15,
    /// h:121 `METH_UPDATE` (16)
    METH_UPDATE = 16,
    /// h:121 `METH_LABEL` (17)
    METH_LABEL = 17,
    /// h:121 `METH_MERGE` (18)
    METH_MERGE = 18,
    /// h:122 `METH_BASELINE_CONTROL` (19)
    METH_BASELINE_CONTROL = 19,
    /// h:122 `METH_MKACTIVITY` (20)
    METH_MKACTIVITY = 20,
    /// h:122 `METH_ORDERPATCH` (21)
    METH_ORDERPATCH = 21,
    /// h:122 `METH_ACL` (22)
    METH_ACL = 22,
    /// h:123 `METH_PATCH` (23)
    METH_PATCH = 23,
    /// h:123 `METH_BIND` (24)
    METH_BIND = 24,
    /// h:123 `METH_LINK` (25)
    METH_LINK = 25,
    /// h:123 `METH_MKCALENDAR` (26)
    METH_MKCALENDAR = 26,
    /// h:123 `METH_MKREDIRECTREF` (27)
    METH_MKREDIRECTREF = 27,
    /// h:124 `METH_REBIND` (28)
    METH_REBIND = 28,
    /// h:124 `METH_UNBIND` (29)
    METH_UNBIND = 29,
    /// h:124 `METH_UNLINK` (30)
    METH_UNLINK = 30,
    /// h:124 `METH_UPDATEREDIRECTREF` (31)
    METH_UPDATEREDIRECTREF = 31,
    /// h:126 `METH__WEBDAV_LOW = 1000` (WebDAV anchor)
    METH__WEBDAV_LOW = 1000,
    /// h:127 `METH_PROPFIND` (1001)
    METH_PROPFIND = 1001,
    /// h:127 `METH_PROPPATCH` (1002)
    METH_PROPPATCH = 1002,
    /// h:127 `METH_MKCOL` (1003)
    METH_MKCOL = 1003,
    /// h:127 `METH_COPY` (1004)
    METH_COPY = 1004,
    /// h:127 `METH_MOVE` (1005)
    METH_MOVE = 1005,
    /// h:128 `METH_LOCK` (1006)
    METH_LOCK = 1006,
    /// h:128 `METH_UNLOCK` (1007)
    METH_UNLOCK = 1007,
    /// h:128 `METH_SEARCH` (1008)
    METH_SEARCH = 1008,
    /// h:128 `METH_BCOPY` (1009)
    METH_BCOPY = 1009,
    /// h:128 `METH_BDELETE` (1010)
    METH_BDELETE = 1010,
    /// h:129 `METH_BMOVE` (1011)
    METH_BMOVE = 1011,
    /// h:129 `METH_BPROPFIND` (1012)
    METH_BPROPFIND = 1012,
    /// h:129 `METH_BPROPPATCH` (1013)
    METH_BPROPPATCH = 1013,
    /// h:129 `METH_NOTIFY` (1014)
    METH_NOTIFY = 1014,
    /// h:129 `METH_POLL` (1015)
    METH_POLL = 1015,
    /// h:130 `METH_SUBSCRIBE` (1016)
    METH_SUBSCRIBE = 1016,
    /// h:130 `METH_UNSUBSCRIBE` (1017)
    METH_UNSUBSCRIBE = 1017,
    /// h:130 `METH_X_MS_ENUMATTS` (1018)
    METH_X_MS_ENUMATTS = 1018,
    /// h:131 `METH__WEBDAV_HIGH` (1019, sentinel)
    METH__WEBDAV_HIGH = 1019,
}

// ---------------------------------------------------------------------------
// h:135-:170 UriType / CompressId / GzipVerificationState / UriComponent /
// CharAction / Contentcoding / ContentType / TransferEncoding / Upgrade
// ---------------------------------------------------------------------------

/// C `enum UriType` (h:135-:136). URI formats. C names VERBATIM; C
/// ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum UriType {
    /// h:135 `URI__NOT_COMPUTE = -14`
    URI__NOT_COMPUTE = -14,
    /// h:135 `URI__PROBLEMATIC = -12`
    URI__PROBLEMATIC = -12,
    /// h:135 `URI_ASTERISK = 2` (anchor)
    URI_ASTERISK = 2,
    /// h:135 `URI_AUTHORITY` (3)
    URI_AUTHORITY = 3,
    /// h:136 `URI_ORIGIN` (4)
    URI_ORIGIN = 4,
    /// h:136 `URI_ABSOLUTE` (5)
    URI_ABSOLUTE = 5,
}

/// C `enum CompressId` (h:139). Body compression types. C names
/// VERBATIM; C ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum CompressId {
    /// h:139 `CMP_NONE = 2` (anchor)
    CMP_NONE = 2,
    /// h:139 `CMP_GZIP` (3)
    CMP_GZIP = 3,
    /// h:139 `CMP_DEFLATE` (4)
    CMP_DEFLATE = 4,
    /// h:139 `CMP_BROTLI` (5)
    CMP_BROTLI = 5,
}

/// C `enum GzipVerificationState` (h:142). GZIP magic verification
/// state. C names VERBATIM; C ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum GzipVerificationState {
    /// h:142 `GZIP_TBD` (C ordinal 0)
    #[default]
    GZIP_TBD = 0,
    /// h:142 `GZIP_MAGIC_BAD` (1)
    GZIP_MAGIC_BAD = 1,
    /// h:142 `GZIP_MAGIC_GOOD` (2)
    GZIP_MAGIC_GOOD = 2,
    /// h:142 `GZIP_FLAGS_PROCESSED` (3)
    GZIP_FLAGS_PROCESSED = 3,
}

/// C `enum UriComponent` (h:145). Part of the URI to be provided. C
/// names VERBATIM; C ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum UriComponent {
    /// h:145 `UC_SCHEME = 1` (anchor)
    UC_SCHEME = 1,
    /// h:145 `UC_HOST` (2)
    UC_HOST = 2,
    /// h:145 `UC_PORT` (3)
    UC_PORT = 3,
    /// h:145 `UC_PATH` (4)
    UC_PATH = 4,
    /// h:145 `UC_QUERY` (5)
    UC_QUERY = 5,
    /// h:145 `UC_FRAGMENT` (6)
    UC_FRAGMENT = 6,
}

/// C `enum CharAction` (h:148). Types of character for URI scanning. C
/// names VERBATIM; C ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum CharAction {
    /// h:148 `CHAR_NORMAL = 2` (anchor)
    CHAR_NORMAL = 2,
    /// h:148 `CHAR_PERCENT` (3)
    CHAR_PERCENT = 3,
    /// h:148 `CHAR_PATH` (4)
    CHAR_PATH = 4,
    /// h:148 `CHAR_EIGHTBIT` (5)
    CHAR_EIGHTBIT = 5,
    /// h:148 `CHAR_SUBSTIT` (6)
    CHAR_SUBSTIT = 6,
}

/// C `enum Contentcoding` (h:151-:155). Content codings. C names
/// VERBATIM; C ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Contentcoding {
    /// h:151 `CONTENTCODE__OTHER = 1` (anchor)
    CONTENTCODE__OTHER = 1,
    /// h:151 `CONTENTCODE_GZIP` (2)
    CONTENTCODE_GZIP = 2,
    /// h:151 `CONTENTCODE_DEFLATE` (3)
    CONTENTCODE_DEFLATE = 3,
    /// h:152 `CONTENTCODE_COMPRESS` (4)
    CONTENTCODE_COMPRESS = 4,
    /// h:152 `CONTENTCODE_EXI` (5)
    CONTENTCODE_EXI = 5,
    /// h:152 `CONTENTCODE_PACK200_GZIP` (6)
    CONTENTCODE_PACK200_GZIP = 6,
    /// h:152 `CONTENTCODE_X_GZIP` (7)
    CONTENTCODE_X_GZIP = 7,
    /// h:153 `CONTENTCODE_X_COMPRESS` (8)
    CONTENTCODE_X_COMPRESS = 8,
    /// h:153 `CONTENTCODE_IDENTITY` (9)
    CONTENTCODE_IDENTITY = 9,
    /// h:153 `CONTENTCODE_CHUNKED` (10)
    CONTENTCODE_CHUNKED = 10,
    /// h:153 `CONTENTCODE_BR` (11)
    CONTENTCODE_BR = 11,
    /// h:154 `CONTENTCODE_BZIP2` (12)
    CONTENTCODE_BZIP2 = 12,
    /// h:154 `CONTENTCODE_LZMA` (13)
    CONTENTCODE_LZMA = 13,
    /// h:154 `CONTENTCODE_PEERDIST` (14)
    CONTENTCODE_PEERDIST = 14,
    /// h:154 `CONTENTCODE_SDCH` (15)
    CONTENTCODE_SDCH = 15,
    /// h:155 `CONTENTCODE_XPRESS` (16)
    CONTENTCODE_XPRESS = 16,
    /// h:155 `CONTENTCODE_XZ` (17)
    CONTENTCODE_XZ = 17,
}

/// C `enum ContentType` (h:158-:164). Content media-types (MIME
/// types). C names VERBATIM; C ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ContentType {
    /// h:158 `CT__OTHER = 1` (anchor)
    CT__OTHER = 1,
    /// h:158 `CT_APPLICATION_DNS` (2)
    CT_APPLICATION_DNS = 2,
    /// h:158 `CT_APPLICATION_PDF` (3)
    CT_APPLICATION_PDF = 3,
    /// h:158 `CT_APPLICATION_OCTET_STREAM` (4)
    CT_APPLICATION_OCTET_STREAM = 4,
    /// h:159 `CT_APPLICATION_JAVASCRIPT` (5)
    CT_APPLICATION_JAVASCRIPT = 5,
    /// h:159 `CT_APPLICATION_ECMASCRIPT` (6)
    CT_APPLICATION_ECMASCRIPT = 6,
    /// h:159 `CT_APPLICATION_X_JAVASCRIPT` (7)
    CT_APPLICATION_X_JAVASCRIPT = 7,
    /// h:160 `CT_APPLICATION_X_ECMASCRIPT` (8)
    CT_APPLICATION_X_ECMASCRIPT = 8,
    /// h:160 `CT_APPLICATION_XHTML_XML` (9)
    CT_APPLICATION_XHTML_XML = 9,
    /// h:160 `CT_APPLICATION_X_WWW_FORM_URLENCODED` (10)
    CT_APPLICATION_X_WWW_FORM_URLENCODED = 10,
    /// h:161 `CT_MULTIPART_FORM_DATA` (11)
    CT_MULTIPART_FORM_DATA = 11,
    /// h:162 `CT_TEXT_JAVASCRIPT` (12)
    CT_TEXT_JAVASCRIPT = 12,
    /// h:162 `CT_TEXT_JAVASCRIPT_1_0` (13)
    CT_TEXT_JAVASCRIPT_1_0 = 13,
    /// h:162 `CT_TEXT_JAVASCRIPT_1_1` (14)
    CT_TEXT_JAVASCRIPT_1_1 = 14,
    /// h:162 `CT_TEXT_JAVASCRIPT_1_2` (15)
    CT_TEXT_JAVASCRIPT_1_2 = 15,
    /// h:162 `CT_TEXT_JAVASCRIPT_1_3` (16)
    CT_TEXT_JAVASCRIPT_1_3 = 16,
    /// h:163 `CT_TEXT_JAVASCRIPT_1_4` (17)
    CT_TEXT_JAVASCRIPT_1_4 = 17,
    /// h:163 `CT_TEXT_JAVASCRIPT_1_5` (18)
    CT_TEXT_JAVASCRIPT_1_5 = 18,
    /// h:163 `CT_TEXT_ECMASCRIPT` (19)
    CT_TEXT_ECMASCRIPT = 19,
    /// h:163 `CT_TEXT_X_JAVASCRIPT` (20)
    CT_TEXT_X_JAVASCRIPT = 20,
    /// h:164 `CT_TEXT_X_ECMASCRIPT` (21)
    CT_TEXT_X_ECMASCRIPT = 21,
    /// h:164 `CT_TEXT_JSCRIPT` (22)
    CT_TEXT_JSCRIPT = 22,
    /// h:164 `CT_TEXT_LIVESCRIPT` (23)
    CT_TEXT_LIVESCRIPT = 23,
    /// h:164 `CT_TEXT_HTML` (24)
    CT_TEXT_HTML = 24,
}

/// C `enum TransferEncoding` (h:167). Transfer-Encoding header values.
/// C names VERBATIM; C ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum TransferEncoding {
    /// h:167 `TE__OTHER = 1` (anchor)
    TE__OTHER = 1,
    /// h:167 `TE_CHUNKED` (2)
    TE_CHUNKED = 2,
    /// h:167 `TE_IDENTITY` (3)
    TE_IDENTITY = 3,
}

/// C `enum Upgrade` (h:170). Upgrade header values. C names VERBATIM;
/// C ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Upgrade {
    /// h:170 `UP__OTHER = 1` (anchor)
    UP__OTHER = 1,
    /// h:170 `UP_H2C` (2)
    UP_H2C = 2,
    /// h:170 `UP_H2` (3)
    UP_H2 = 3,
    /// h:170 `UP_HTTP20` (4)
    UP_HTTP20 = 4,
}

// ---------------------------------------------------------------------------
// h:174-:188 enum HeaderId
// ---------------------------------------------------------------------------

/// C `enum HeaderId` (h:174-:188). Every header we have ever heard of.
/// When making changes here also update NormalizedHeader::header_norms
/// (the C law, h:173). C names VERBATIM; C ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum HeaderId {
    /// h:174 `HEAD__NOT_COMPUTE = -14`
    HEAD__NOT_COMPUTE = -14,
    /// h:174 `HEAD__PROBLEMATIC = -12`
    HEAD__PROBLEMATIC = -12,
    /// h:174 `HEAD__NOT_PRESENT = -11`
    HEAD__NOT_PRESENT = -11,
    /// h:174 `HEAD__OTHER = 1` (anchor)
    HEAD__OTHER = 1,
    /// h:175 `HEAD_CACHE_CONTROL` (2)
    HEAD_CACHE_CONTROL = 2,
    /// h:175 `HEAD_CONNECTION` (3)
    HEAD_CONNECTION = 3,
    /// h:175 `HEAD_DATE` (4)
    HEAD_DATE = 4,
    /// h:175 `HEAD_PRAGMA` (5)
    HEAD_PRAGMA = 5,
    /// h:175 `HEAD_TRAILER` (6)
    HEAD_TRAILER = 6,
    /// h:175 `HEAD_COOKIE` (7)
    HEAD_COOKIE = 7,
    /// h:176 `HEAD_SET_COOKIE` (8)
    HEAD_SET_COOKIE = 8,
    /// h:176 `HEAD_TRANSFER_ENCODING` (9)
    HEAD_TRANSFER_ENCODING = 9,
    /// h:176 `HEAD_UPGRADE` (10)
    HEAD_UPGRADE = 10,
    /// h:176 `HEAD_VIA` (11)
    HEAD_VIA = 11,
    /// h:176 `HEAD_WARNING` (12)
    HEAD_WARNING = 12,
    /// h:176 `HEAD_ACCEPT` (13)
    HEAD_ACCEPT = 13,
    /// h:177 `HEAD_ACCEPT_CHARSET` (14)
    HEAD_ACCEPT_CHARSET = 14,
    /// h:177 `HEAD_ACCEPT_ENCODING` (15)
    HEAD_ACCEPT_ENCODING = 15,
    /// h:177 `HEAD_ACCEPT_LANGUAGE` (16)
    HEAD_ACCEPT_LANGUAGE = 16,
    /// h:177 `HEAD_AUTHORIZATION` (17)
    HEAD_AUTHORIZATION = 17,
    /// h:178 `HEAD_EXPECT` (18)
    HEAD_EXPECT = 18,
    /// h:178 `HEAD_FROM` (19)
    HEAD_FROM = 19,
    /// h:178 `HEAD_HOST` (20)
    HEAD_HOST = 20,
    /// h:178 `HEAD_IF_MATCH` (21)
    HEAD_IF_MATCH = 21,
    /// h:178 `HEAD_IF_MODIFIED_SINCE` (22)
    HEAD_IF_MODIFIED_SINCE = 22,
    /// h:178 `HEAD_IF_NONE_MATCH` (23)
    HEAD_IF_NONE_MATCH = 23,
    /// h:179 `HEAD_IF_RANGE` (24)
    HEAD_IF_RANGE = 24,
    /// h:179 `HEAD_IF_UNMODIFIED_SINCE` (25)
    HEAD_IF_UNMODIFIED_SINCE = 25,
    /// h:179 `HEAD_MAX_FORWARDS` (26)
    HEAD_MAX_FORWARDS = 26,
    /// h:179 `HEAD_PROXY_AUTHORIZATION` (27)
    HEAD_PROXY_AUTHORIZATION = 27,
    /// h:180 `HEAD_RANGE` (28)
    HEAD_RANGE = 28,
    /// h:180 `HEAD_REFERER` (29)
    HEAD_REFERER = 29,
    /// h:180 `HEAD_TE` (30)
    HEAD_TE = 30,
    /// h:180 `HEAD_USER_AGENT` (31)
    HEAD_USER_AGENT = 31,
    /// h:180 `HEAD_ACCEPT_RANGES` (32)
    HEAD_ACCEPT_RANGES = 32,
    /// h:180 `HEAD_AGE` (33)
    HEAD_AGE = 33,
    /// h:180 `HEAD_ETAG` (34)
    HEAD_ETAG = 34,
    /// h:181 `HEAD_LOCATION` (35)
    HEAD_LOCATION = 35,
    /// h:181 `HEAD_PROXY_AUTHENTICATE` (36)
    HEAD_PROXY_AUTHENTICATE = 36,
    /// h:181 `HEAD_RETRY_AFTER` (37)
    HEAD_RETRY_AFTER = 37,
    /// h:181 `HEAD_SERVER` (38)
    HEAD_SERVER = 38,
    /// h:181 `HEAD_VARY` (39)
    HEAD_VARY = 39,
    /// h:182 `HEAD_WWW_AUTHENTICATE` (40)
    HEAD_WWW_AUTHENTICATE = 40,
    /// h:182 `HEAD_ALLOW` (41)
    HEAD_ALLOW = 41,
    /// h:182 `HEAD_CONTENT_ENCODING` (42)
    HEAD_CONTENT_ENCODING = 42,
    /// h:182 `HEAD_CONTENT_LANGUAGE` (43)
    HEAD_CONTENT_LANGUAGE = 43,
    /// h:183 `HEAD_CONTENT_LENGTH` (44)
    HEAD_CONTENT_LENGTH = 44,
    /// h:183 `HEAD_CONTENT_LOCATION` (45)
    HEAD_CONTENT_LOCATION = 45,
    /// h:183 `HEAD_CONTENT_MD5` (46)
    HEAD_CONTENT_MD5 = 46,
    /// h:183 `HEAD_CONTENT_RANGE` (47)
    HEAD_CONTENT_RANGE = 47,
    /// h:184 `HEAD_CONTENT_TYPE` (48)
    HEAD_CONTENT_TYPE = 48,
    /// h:184 `HEAD_EXPIRES` (49)
    HEAD_EXPIRES = 49,
    /// h:184 `HEAD_LAST_MODIFIED` (50)
    HEAD_LAST_MODIFIED = 50,
    /// h:184 `HEAD_X_FORWARDED_FOR` (51)
    HEAD_X_FORWARDED_FOR = 51,
    /// h:184 `HEAD_TRUE_CLIENT_IP` (52)
    HEAD_TRUE_CLIENT_IP = 52,
    /// h:185 `HEAD_X_WORKING_WITH` (53)
    HEAD_X_WORKING_WITH = 53,
    /// h:185 `HEAD_CONTENT_TRANSFER_ENCODING` (54)
    HEAD_CONTENT_TRANSFER_ENCODING = 54,
    /// h:185 `HEAD_MIME_VERSION` (55)
    HEAD_MIME_VERSION = 55,
    /// h:185 `HEAD_PROXY_AGENT` (56)
    HEAD_PROXY_AGENT = 56,
    /// h:186 `HEAD_CONTENT_DISPOSITION` (57)
    HEAD_CONTENT_DISPOSITION = 57,
    /// h:186 `HEAD_HTTP2_SETTINGS` (58)
    HEAD_HTTP2_SETTINGS = 58,
    /// h:186 `HEAD_RESTRICT_ACCESS_TO_TENANTS` (59)
    HEAD_RESTRICT_ACCESS_TO_TENANTS = 59,
    /// h:187 `HEAD_RESTRICT_ACCESS_CONTEXT` (60)
    HEAD_RESTRICT_ACCESS_CONTEXT = 60,
    /// h:187 `HEAD_ORIGIN` (61)
    HEAD_ORIGIN = 61,
    /// h:187 `HEAD_FORWARDED` (62)
    HEAD_FORWARDED = 62,
    /// h:187 `HEAD_X_FORWARDED_FROM` (63)
    HEAD_X_FORWARDED_FROM = 63,
    /// h:188 `HEAD_CLIENT_IP` (64)
    HEAD_CLIENT_IP = 64,
    /// h:188 `HEAD_XROXY_CONNECTION` (65)
    HEAD_XROXY_CONNECTION = 65,
    /// h:188 `HEAD_PROXY_CONNECTION` (66)
    HEAD_PROXY_CONNECTION = 66,
    /// h:188 `HEAD__MAX_VALUE` (67, sentinel)
    HEAD__MAX_VALUE = 67,
}

// ---------------------------------------------------------------------------
// h:191-:337 enum Infraction
// ---------------------------------------------------------------------------

/// C `enum Infraction` (h:191-:337). All the infractions we might find
/// while parsing and analyzing a message. C names VERBATIM; the C
/// ordinals ride i32 seats; the RETIRED enumerator numbers (h:248
/// `INF_GZIP_OVERRUN = 54`, "Retired. Do not reuse this number") do
/// NOT ride Rust faces — the C law forbids reuse, so the ordinals skip
/// 54, 121-123, 126-127, 131-132 exactly as the ground comments mark
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Infraction {
    /// h:193 `INF__NONE = -1`
    INF__NONE = -1,
    /// h:194 `INF_BARE_BYTE = 0`
    INF_BARE_BYTE = 0,
    /// h:195 `INF_HEAD_TOO_LONG = 1`
    INF_HEAD_TOO_LONG = 1,
    /// h:196 `INF_BAD_REQ_LINE = 2`
    INF_BAD_REQ_LINE = 2,
    /// h:197 `INF_BAD_STAT_LINE = 3`
    INF_BAD_STAT_LINE = 3,
    /// h:198 `INF_TOO_MANY_HEADERS = 4`
    INF_TOO_MANY_HEADERS = 4,
    /// h:199 `INF_BAD_HEADER = 5`
    INF_BAD_HEADER = 5,
    /// h:200 `INF_BAD_STAT_CODE = 6`
    INF_BAD_STAT_CODE = 6,
    /// h:201 `INF_VERSION_HIGHER_THAN_1 = 7`
    INF_VERSION_HIGHER_THAN_1 = 7,
    /// h:202 `INF_BAD_VERSION = 8`
    INF_BAD_VERSION = 8,
    /// h:203 `INF_ZERO_NINE_NOT_FIRST = 9`
    INF_ZERO_NINE_NOT_FIRST = 9,
    /// h:204 `INF_CODE_POINT_IN_URI = 10`
    INF_CODE_POINT_IN_URI = 10,
    /// h:205 `INF_BAD_CONTENT_LENGTH = 11`
    INF_BAD_CONTENT_LENGTH = 11,
    /// h:206 `INF_PIPELINE_OVERFLOW = 12`
    INF_PIPELINE_OVERFLOW = 12,
    /// h:207 `INF_BAD_CHUNK_SIZE = 13`
    INF_BAD_CHUNK_SIZE = 13,
    /// h:208 `INF_BAD_PHRASE = 14`
    INF_BAD_PHRASE = 14,
    /// h:209 `INF_BAD_URI = 15`
    INF_BAD_URI = 15,
    /// h:210 `INF_ZERO_NINE_REQ = 16`
    INF_ZERO_NINE_REQ = 16,
    /// h:211 `INF_ZERO_NINE_CONTINUE = 17`
    INF_ZERO_NINE_CONTINUE = 17,
    /// h:212 `INF_URI_PERCENT_UTF8_3B = 18`
    INF_URI_PERCENT_UTF8_3B = 18,
    /// h:213 `INF_URI_PERCENT_UNRESERVED = 19`
    INF_URI_PERCENT_UNRESERVED = 19,
    /// h:214 `INF_URI_PERCENT_UTF8_2B = 20`
    INF_URI_PERCENT_UTF8_2B = 20,
    /// h:215 `INF_URI_NEED_NORM_SCHEME = 21`
    INF_URI_NEED_NORM_SCHEME = 21,
    /// h:216 `INF_URI_PERCENT_OTHER = 22`
    INF_URI_PERCENT_OTHER = 22,
    /// h:217 `INF_URI_BAD_CHAR = 23`
    INF_URI_BAD_CHAR = 23,
    /// h:218 `INF_URI_8BIT_CHAR = 24`
    INF_URI_8BIT_CHAR = 24,
    /// h:219 `INF_URI_MULTISLASH = 25`
    INF_URI_MULTISLASH = 25,
    /// h:220 `INF_BACKSLASH_IN_URI = 26`
    INF_BACKSLASH_IN_URI = 26,
    /// h:221 `INF_URI_SLASH_DOT = 27`
    INF_URI_SLASH_DOT = 27,
    /// h:222 `INF_URI_SLASH_DOT_DOT = 28`
    INF_URI_SLASH_DOT_DOT = 28,
    /// h:223 `INF_URI_ROOT_TRAV = 29`
    INF_URI_ROOT_TRAV = 29,
    /// h:224 `INF_TOO_MUCH_LEADING_WS = 30`
    INF_TOO_MUCH_LEADING_WS = 30,
    /// h:225 `INF_WS_BETWEEN_MSGS = 31`
    INF_WS_BETWEEN_MSGS = 31,
    /// h:226 `INF_ENDLESS_HEADER = 32`
    INF_ENDLESS_HEADER = 32,
    /// h:227 `INF_LF_WITHOUT_CR = 33`
    INF_LF_WITHOUT_CR = 33,
    /// h:228 `INF_NOT_HTTP = 34`
    INF_NOT_HTTP = 34,
    /// h:229 `INF_NO_URI = 35`
    INF_NO_URI = 35,
    /// h:230 `INF_REQUEST_WS = 36`
    INF_REQUEST_WS = 36,
    /// h:231 `INF_REQUEST_TAB = 37`
    INF_REQUEST_TAB = 37,
    /// h:232 `INF_STATUS_WS = 38`
    INF_STATUS_WS = 38,
    /// h:233 `INF_STATUS_TAB = 39`
    INF_STATUS_TAB = 39,
    /// h:234 `INF_URI_SPACE = 40`
    INF_URI_SPACE = 40,
    /// h:235 `INF_TOO_LONG_HEADER = 41`
    INF_TOO_LONG_HEADER = 41,
    /// h:236 `INF_CR_WITHOUT_LF = 42`
    INF_CR_WITHOUT_LF = 42,
    /// h:237 `INF_CHUNK_ZEROS = 43`
    INF_CHUNK_ZEROS = 43,
    /// h:238 `INF_CHUNK_OPTIONS = 44`
    INF_CHUNK_OPTIONS = 44,
    /// h:239 `INF_CHUNK_BAD_CHAR = 45`
    INF_CHUNK_BAD_CHAR = 45,
    /// h:240 `INF_CHUNK_TOO_LARGE = 46`
    INF_CHUNK_TOO_LARGE = 46,
    /// h:241 `INF_CHUNK_BARE_LF = 47`
    INF_CHUNK_BARE_LF = 47,
    /// h:242 `INF_CHUNK_LONE_CR = 48`
    INF_CHUNK_LONE_CR = 48,
    /// h:243 `INF_CHUNK_NO_LENGTH = 49`
    INF_CHUNK_NO_LENGTH = 49,
    /// h:244 `INF_CHUNK_BAD_END = 50`
    INF_CHUNK_BAD_END = 50,
    /// h:245 `INF_PARTIAL_START = 51`
    INF_PARTIAL_START = 51,
    /// h:246 `INF_CHUNK_WHITESPACE = 52`
    INF_CHUNK_WHITESPACE = 52,
    /// h:247 `INF_HEAD_NAME_WHITESPACE = 53`
    INF_HEAD_NAME_WHITESPACE = 53,
    // h:248 `INF_GZIP_OVERRUN = 54` RETIRED — ordinal 54 NOT reused.
    /// h:249 `INF_GZIP_FAILURE = 55`
    INF_GZIP_FAILURE = 55,
    /// h:250 `INF_GZIP_EARLY_END = 56`
    INF_GZIP_EARLY_END = 56,
    /// h:251 `INF_URI_NEED_NORM_PATH = 57`
    INF_URI_NEED_NORM_PATH = 57,
    /// h:252 `INF_URI_NEED_NORM_HOST = 58`
    INF_URI_NEED_NORM_HOST = 58,
    /// h:253 `INF_URI_NEED_NORM_QUERY = 59`
    INF_URI_NEED_NORM_QUERY = 59,
    /// h:254 `INF_URI_NEED_NORM_FRAGMENT = 60`
    INF_URI_NEED_NORM_FRAGMENT = 60,
    /// h:255 `INF_URI_U_ENCODE = 61`
    INF_URI_U_ENCODE = 61,
    /// h:256 `INF_URI_UNKNOWN_PERCENT = 62`
    INF_URI_UNKNOWN_PERCENT = 62,
    /// h:257 `INF_URI_DOUBLE_DECODE = 63`
    INF_URI_DOUBLE_DECODE = 63,
    /// h:258 `INF_MULTIPLE_CONTLEN = 64`
    INF_MULTIPLE_CONTLEN = 64,
    /// h:259 `INF_BOTH_CL_AND_TE = 65`
    INF_BOTH_CL_AND_TE = 65,
    /// h:260 `INF_BAD_CODE_BODY_HEADER = 66`
    INF_BAD_CODE_BODY_HEADER = 66,
    /// h:261 `INF_BAD_TE_HEADER = 67`
    INF_BAD_TE_HEADER = 67,
    /// h:262 `INF_PADDED_TE_HEADER = 68`
    INF_PADDED_TE_HEADER = 68,
    /// h:263 `INF_OVERSIZE_DIR = 69`
    INF_OVERSIZE_DIR = 69,
    /// h:264 `INF_POST_WO_BODY = 70`
    INF_POST_WO_BODY = 70,
    /// h:265 `INF_UTF_NORM_FAIL = 71`
    INF_UTF_NORM_FAIL = 71,
    /// h:266 `INF_UTF7 = 72`
    INF_UTF7 = 72,
    /// h:267 `INF_UNSUPPORTED_ENCODING = 73`
    INF_UNSUPPORTED_ENCODING = 73,
    /// h:268 `INF_UNKNOWN_ENCODING = 74`
    INF_UNKNOWN_ENCODING = 74,
    /// h:269 `INF_STACKED_ENCODINGS = 75`
    INF_STACKED_ENCODINGS = 75,
    /// h:270 `INF_JS_OBFUSCATION_EXCD = 76`
    INF_JS_OBFUSCATION_EXCD = 76,
    /// h:271 `INF_JS_EXCESS_WS = 77`
    INF_JS_EXCESS_WS = 77,
    /// h:272 `INF_MIXED_ENCODINGS = 78`
    INF_MIXED_ENCODINGS = 78,
    /// h:273 `INF_RESPONSE_WO_REQUEST = 79`
    INF_RESPONSE_WO_REQUEST = 79,
    /// h:274 `INF_SWF_ZLIB_FAILURE = 80`
    INF_SWF_ZLIB_FAILURE = 80,
    /// h:275 `INF_SWF_LZMA_FAILURE = 81`
    INF_SWF_LZMA_FAILURE = 81,
    /// h:276 `INF_PDF_DEFL_FAILURE = 82`
    INF_PDF_DEFL_FAILURE = 82,
    /// h:277 `INF_PDF_UNSUP_COMP_TYPE = 83`
    INF_PDF_UNSUP_COMP_TYPE = 83,
    /// h:278 `INF_PDF_CASC_COMP = 84`
    INF_PDF_CASC_COMP = 84,
    /// h:279 `INF_PDF_PARSE_FAILURE = 85`
    INF_PDF_PARSE_FAILURE = 85,
    /// h:280 `INF_FILE_DECOMPR_OVERRUN = 86`
    INF_FILE_DECOMPR_OVERRUN = 86,
    /// h:281 `INF_BAD_CHAR_IN_HEADER_NAME = 87`
    INF_BAD_CHAR_IN_HEADER_NAME = 87,
    /// h:282 `INF_HEADER_WRAPPING = 88`
    INF_HEADER_WRAPPING = 88,
    /// h:283 `INF_CHUNK_BAD_SEP = 89`
    INF_CHUNK_BAD_SEP = 89,
    /// h:284 `INF_MULTIPLE_100_RESPONSES = 90`
    INF_MULTIPLE_100_RESPONSES = 90,
    /// h:285 `INF_UNEXPECTED_100_RESPONSE = 91`
    INF_UNEXPECTED_100_RESPONSE = 91,
    /// h:286 `INF_UNKNOWN_1XX_STATUS = 92`
    INF_UNKNOWN_1XX_STATUS = 92,
    /// h:287 `INF_EXPECT_WITHOUT_BODY_CL0 = 93`
    INF_EXPECT_WITHOUT_BODY_CL0 = 93,
    /// h:288 `INF_EXPECT_WITHOUT_BODY_NO_CL = 94`
    INF_EXPECT_WITHOUT_BODY_NO_CL = 94,
    /// h:289 `INF_CHUNKED_ONE_POINT_ZERO = 95`
    INF_CHUNKED_ONE_POINT_ZERO = 95,
    /// h:290 `INF_CTE_HEADER = 96`
    INF_CTE_HEADER = 96,
    /// h:291 `INF_ILLEGAL_TRAILER = 97`
    INF_ILLEGAL_TRAILER = 97,
    /// h:292 `INF_REPEATED_HEADER = 98`
    INF_REPEATED_HEADER = 98,
    /// h:293 `INF_CONTENT_ENCODING_CHUNKED = 99`
    INF_CONTENT_ENCODING_CHUNKED = 99,
    /// h:294 `INF_206_WITHOUT_RANGE = 100`
    INF_206_WITHOUT_RANGE = 100,
    /// h:295 `INF_VERSION_NOT_UPPERCASE = 101`
    INF_VERSION_NOT_UPPERCASE = 101,
    /// h:296 `INF_CHUNK_LEADING_WS = 102`
    INF_CHUNK_LEADING_WS = 102,
    /// h:297 `INF_BAD_HEADER_WHITESPACE = 103`
    INF_BAD_HEADER_WHITESPACE = 103,
    /// h:298 `INF_H2_NON_IDENTITY_TE = 104`
    INF_H2_NON_IDENTITY_TE = 104,
    /// h:299 `INF_H2_DATA_OVERRUNS_CL = 105`
    INF_H2_DATA_OVERRUNS_CL = 105,
    /// h:300 `INF_H2_DATA_UNDERRUNS_CL = 106`
    INF_H2_DATA_UNDERRUNS_CL = 106,
    /// h:301 `INF_CONNECT_REQUEST_BODY = 107`
    INF_CONNECT_REQUEST_BODY = 107,
    /// h:302 `INF_EARLY_C2S_TRAFFIC_AFTER_CONNECT = 108`
    INF_EARLY_C2S_TRAFFIC_AFTER_CONNECT = 108,
    /// h:303 `INF_200_CONNECT_RESP_WITH_CL = 109`
    INF_200_CONNECT_RESP_WITH_CL = 109,
    /// h:304 `INF_200_CONNECT_RESP_WITH_TE = 110`
    INF_200_CONNECT_RESP_WITH_TE = 110,
    /// h:305 `INF_100_CONNECT_RESP = 111`
    INF_100_CONNECT_RESP = 111,
    /// h:306 `INF_EARLY_CONNECT_RESPONSE = 112`
    INF_EARLY_CONNECT_RESPONSE = 112,
    /// h:307 `INF_MALFORMED_CD_FILENAME = 113`
    INF_MALFORMED_CD_FILENAME = 113,
    /// h:308 `INF_HTTP2_IN_HI = 114`
    INF_HTTP2_IN_HI = 114,
    /// h:309 `INF_TRUNCATED_MSG_BODY_CL = 115`
    INF_TRUNCATED_MSG_BODY_CL = 115,
    /// h:310 `INF_TRUNCATED_MSG_BODY_CHUNK = 116`
    INF_TRUNCATED_MSG_BODY_CHUNK = 116,
    /// h:311 `INF_LONG_SCHEME = 117`
    INF_LONG_SCHEME = 117,
    /// h:312 `INF_MULTIPLE_HOST_HDRS = 118`
    INF_MULTIPLE_HOST_HDRS = 118,
    /// h:313 `INF_HTTP2_SETTINGS = 119`
    INF_HTTP2_SETTINGS = 119,
    /// h:314 `INF_UPGRADE_HEADER_HTTP2 = 120`
    INF_UPGRADE_HEADER_HTTP2 = 120,
    // ordinals 121-123 retired by the C ground — NOT reused.
    /// h:315 `INF_JS_CODE_IN_EXTERNAL = 124`
    INF_JS_CODE_IN_EXTERNAL = 124,
    /// h:316 `INF_JS_SHORTENED_TAG = 125`
    INF_JS_SHORTENED_TAG = 125,
    // ordinals 126-127 retired by the C ground — NOT reused.
    /// h:317 `INF_CHUNK_OVER_MAXIMUM = 128`
    INF_CHUNK_OVER_MAXIMUM = 128,
    /// h:318 `INF_LONG_HOST_VALUE = 129`
    INF_LONG_HOST_VALUE = 129,
    /// h:319 `INF_ACCEPT_ENCODING_CONSECUTIVE_COMMAS = 130`
    INF_ACCEPT_ENCODING_CONSECUTIVE_COMMAS = 130,
    // ordinals 131-132 retired by the C ground — NOT reused.
    /// h:320 `INF_INVALID_SUBVERSION = 133`
    INF_INVALID_SUBVERSION = 133,
    /// h:321 `INF_VERSION_0 = 134`
    INF_VERSION_0 = 134,
    /// h:322 `INF_GZIP_FEXTRA = 135`
    INF_GZIP_FEXTRA = 135,
    /// h:323 `INF_METHOD_NOT_ON_ALLOWED_LIST = 136`
    INF_METHOD_NOT_ON_ALLOWED_LIST = 136,
    /// h:324 `INF_METHOD_ON_DISALLOWED_LIST = 137`
    INF_METHOD_ON_DISALLOWED_LIST = 137,
    /// h:325 `INF_PIPELINE_MAX = 138`
    INF_PIPELINE_MAX = 138,
    /// h:326 `INF_GZIP_RESERVED_FLAGS = 139`
    INF_GZIP_RESERVED_FLAGS = 139,
    /// h:327 `INF_DEFLATE_EARLY_END = 140`
    INF_DEFLATE_EARLY_END = 140,
    /// h:328 `INF_DEFLATE_FAILURE = 141`
    INF_DEFLATE_FAILURE = 141,
    /// h:329 `INF_BROTLI_EARLY_END = 142`
    INF_BROTLI_EARLY_END = 142,
    /// h:330 `INF_BROTLI_FAILURE = 143`
    INF_BROTLI_FAILURE = 143,
    /// h:331 `INF_GZIP_HIGH_EXPANSION = 144`
    INF_GZIP_HIGH_EXPANSION = 144,
    /// h:332 `INF_DEFLATE_HIGH_EXPANSION = 145`
    INF_DEFLATE_HIGH_EXPANSION = 145,
    /// h:333 `INF_BROTLI_HIGH_EXPANSION = 146`
    INF_BROTLI_HIGH_EXPANSION = 146,
    /// h:334 `INF_BROTLI_DISABLED = 147`
    INF_BROTLI_DISABLED = 147,
    /// h:335 `INF_METHOD_NOT_PRESENT = 148`
    INF_METHOD_NOT_PRESENT = 148,
    /// h:336 `INF__MAX_VALUE` (149, sentinel; C implicit ordinal)
    INF__MAX_VALUE = 149,
}

// ---------------------------------------------------------------------------
// h:339-:502 enum EventSid
// ---------------------------------------------------------------------------

/// C `enum EventSid` (h:339-:502). C names VERBATIM; the C ordinals
/// ride i32 seats; the RETIRED enumerator numbers (h:346
/// `EVENT_BASE_36 = 5`, h:358 `EVENT_PROXY_USE = 17`, h:363
/// `EVENT_CHUNK_SIZE_MISMATCH = 22`, h:364 `EVENT_INVALID_TRUEIP = 23`,
/// h:367 `EVENT_EXCEEDS_SPACES = 26`, h:368
/// `EVENT_CONSECUTIVE_SMALL_CHUNKS = 27`, h:370
/// `EVENT_MULTIPLE_TRUEIP_IN_SESSION = 29`, h:371
/// `EVENT_BOTH_TRUEIP_XFF_HDRS = 30`, h:377 `EVENT_ANOM_SERVER = 101`,
/// h:379 `EVENT_UNUSED_1 = 103`, h:382 `EVENT_DECOMPR_FAILED = 106`,
/// h:383 `EVENT_CONSECUTIVE_SMALL_CHUNKS_S = 107`, h:384
/// `EVENT_UNUSED_2 = 108`, h:402 `EVENT_VERSION_HIGHER_THAN_1 = 208`,
/// h:411 `EVENT_GZIP_OVERRUN = 216`, h:419
/// `EVENT_MISFORMATTED_HTTP = 224`, h:460-:462 `EVENT_JS_BAD_TOKEN =
/// 265` / `EVENT_JS_OPENING_TAG = 266` / `EVENT_JS_CLOSING_TAG = 267`,
/// h:465-:466 `EVENT_JS_IDENTIFIER_OVERFLOW = 270` /
/// `EVENT_JS_BRACKET_NEST_OVERFLOW = 271`, h:468 `EVENT_JS_DATA_LOST =
/// 273`, h:469 `EVENT_JS_SCOPE_NEST_OVERFLOW = 274`) do NOT ride Rust
/// faces — the C law forbids reuse of retired numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum EventSid {
    /// h:341 `EVENT__NONE = -1`
    EVENT__NONE = -1,
    /// h:342 `EVENT_ASCII = 1`
    EVENT_ASCII = 1,
    /// h:343 `EVENT_DOUBLE_DECODE = 2`
    EVENT_DOUBLE_DECODE = 2,
    /// h:344 `EVENT_U_ENCODE = 3`
    EVENT_U_ENCODE = 3,
    /// h:345 `EVENT_BARE_BYTE = 4`
    EVENT_BARE_BYTE = 4,
    // h:346 `EVENT_BASE_36 = 5` RETIRED — ordinal 5 NOT reused.
    /// h:347 `EVENT_UTF_8 = 6`
    EVENT_UTF_8 = 6,
    /// h:348 `EVENT_CODE_POINT_IN_URI = 7`
    EVENT_CODE_POINT_IN_URI = 7,
    /// h:349 `EVENT_MULTI_SLASH = 8`
    EVENT_MULTI_SLASH = 8,
    /// h:350 `EVENT_BACKSLASH_IN_URI = 9`
    EVENT_BACKSLASH_IN_URI = 9,
    /// h:351 `EVENT_SELF_DIR_TRAV = 10`
    EVENT_SELF_DIR_TRAV = 10,
    /// h:352 `EVENT_DIR_TRAV = 11`
    EVENT_DIR_TRAV = 11,
    /// h:353 `EVENT_APACHE_WS = 12`
    EVENT_APACHE_WS = 12,
    /// h:354 `EVENT_LF_WITHOUT_CR = 13`
    EVENT_LF_WITHOUT_CR = 13,
    /// h:355 `EVENT_NON_RFC_CHAR = 14`
    EVENT_NON_RFC_CHAR = 14,
    /// h:356 `EVENT_OVERSIZE_DIR = 15`
    EVENT_OVERSIZE_DIR = 15,
    /// h:357 `EVENT_LARGE_CHUNK = 16`
    EVENT_LARGE_CHUNK = 16,
    // h:358 `EVENT_PROXY_USE = 17` RETIRED — ordinal 17 NOT reused.
    /// h:359 `EVENT_WEBROOT_DIR = 18`
    EVENT_WEBROOT_DIR = 18,
    /// h:360 `EVENT_LONG_HDR = 19`
    EVENT_LONG_HDR = 19,
    /// h:361 `EVENT_MAX_HEADERS = 20`
    EVENT_MAX_HEADERS = 20,
    /// h:362 `EVENT_MULTIPLE_CONTLEN = 21`
    EVENT_MULTIPLE_CONTLEN = 21,
    // h:363-:364 ordinals 22-23 RETIRED — NOT reused.
    /// h:365 `EVENT_MULTIPLE_HOST_HDRS = 24`
    EVENT_MULTIPLE_HOST_HDRS = 24,
    /// h:366 `EVENT_LONG_HOSTNAME = 25`
    EVENT_LONG_HOSTNAME = 25,
    // h:367-:368 ordinals 26-27 RETIRED — NOT reused.
    /// h:369 `EVENT_UNBOUNDED_POST = 28`
    EVENT_UNBOUNDED_POST = 28,
    // h:370-:371 ordinals 29-30 RETIRED — NOT reused.
    /// h:372 `EVENT_UNKNOWN_METHOD = 31`
    EVENT_UNKNOWN_METHOD = 31,
    /// h:373 `EVENT_SIMPLE_REQUEST = 32`
    EVENT_SIMPLE_REQUEST = 32,
    /// h:374 `EVENT_UNESCAPED_SPACE_URI = 33`
    EVENT_UNESCAPED_SPACE_URI = 33,
    /// h:375 `EVENT_PIPELINE_MAX = 34`
    EVENT_PIPELINE_MAX = 34,
    // h:377 ordinal 101 RETIRED — NOT reused.
    /// h:378 `EVENT_INVALID_STATCODE = 102`
    EVENT_INVALID_STATCODE = 102,
    // h:379 ordinal 103 RETIRED — NOT reused.
    /// h:380 `EVENT_UTF_NORM_FAIL = 104`
    EVENT_UTF_NORM_FAIL = 104,
    /// h:381 `EVENT_UTF7 = 105`
    EVENT_UTF7 = 105,
    // h:382-:384 ordinals 106-108 RETIRED — NOT reused.
    /// h:385 `EVENT_JS_OBFUSCATION_EXCD = 109`
    EVENT_JS_OBFUSCATION_EXCD = 109,
    /// h:386 `EVENT_JS_EXCESS_WS = 110`
    EVENT_JS_EXCESS_WS = 110,
    /// h:387 `EVENT_MIXED_ENCODINGS = 111`
    EVENT_MIXED_ENCODINGS = 111,
    /// h:388 `EVENT_SWF_ZLIB_FAILURE = 112`
    EVENT_SWF_ZLIB_FAILURE = 112,
    /// h:389 `EVENT_SWF_LZMA_FAILURE = 113`
    EVENT_SWF_LZMA_FAILURE = 113,
    /// h:390 `EVENT_PDF_DEFL_FAILURE = 114`
    EVENT_PDF_DEFL_FAILURE = 114,
    /// h:391 `EVENT_PDF_UNSUP_COMP_TYPE = 115`
    EVENT_PDF_UNSUP_COMP_TYPE = 115,
    /// h:392 `EVENT_PDF_CASC_COMP = 116`
    EVENT_PDF_CASC_COMP = 116,
    /// h:393 `EVENT_PDF_PARSE_FAILURE = 117`
    EVENT_PDF_PARSE_FAILURE = 117,
    /// h:395 `EVENT_LOSS_OF_SYNC = 201`
    EVENT_LOSS_OF_SYNC = 201,
    /// h:396 `EVENT_CHUNK_ZEROS = 202`
    EVENT_CHUNK_ZEROS = 202,
    /// h:397 `EVENT_WS_BETWEEN_MSGS = 203`
    EVENT_WS_BETWEEN_MSGS = 203,
    /// h:398 `EVENT_URI_MISSING = 204`
    EVENT_URI_MISSING = 204,
    /// h:399 `EVENT_CTRL_IN_REASON = 205`
    EVENT_CTRL_IN_REASON = 205,
    /// h:400 `EVENT_IMPROPER_WS = 206`
    EVENT_IMPROPER_WS = 206,
    /// h:401 `EVENT_BAD_VERS = 207`
    EVENT_BAD_VERS = 207,
    // h:402 ordinal 208 RETIRED — NOT reused.
    /// h:404 `EVENT_BAD_HEADER = 209`
    EVENT_BAD_HEADER = 209,
    /// h:405 `EVENT_CHUNK_OPTIONS = 210`
    EVENT_CHUNK_OPTIONS = 210,
    /// h:406 `EVENT_URI_BAD_FORMAT = 211`
    EVENT_URI_BAD_FORMAT = 211,
    /// h:407 `EVENT_UNKNOWN_PERCENT = 212`
    EVENT_UNKNOWN_PERCENT = 212,
    /// h:408 `EVENT_BROKEN_CHUNK = 213`
    EVENT_BROKEN_CHUNK = 213,
    /// h:409 `EVENT_CHUNK_WHITESPACE = 214`
    EVENT_CHUNK_WHITESPACE = 214,
    /// h:410 `EVENT_HEAD_NAME_WHITESPACE = 215`
    EVENT_HEAD_NAME_WHITESPACE = 215,
    // h:411 ordinal 216 RETIRED — NOT reused.
    /// h:412 `EVENT_GZIP_FAILURE = 217`
    EVENT_GZIP_FAILURE = 217,
    /// h:413 `EVENT_ZERO_NINE_CONTINUE = 218`
    EVENT_ZERO_NINE_CONTINUE = 218,
    /// h:414 `EVENT_ZERO_NINE_NOT_FIRST = 219`
    EVENT_ZERO_NINE_NOT_FIRST = 219,
    /// h:415 `EVENT_BOTH_CL_AND_TE = 220`
    EVENT_BOTH_CL_AND_TE = 220,
    /// h:416 `EVENT_BAD_CODE_BODY_HEADER = 221`
    EVENT_BAD_CODE_BODY_HEADER = 221,
    /// h:417 `EVENT_BAD_TE_HEADER = 222`
    EVENT_BAD_TE_HEADER = 222,
    /// h:418 `EVENT_PADDED_TE_HEADER = 223`
    EVENT_PADDED_TE_HEADER = 223,
    // h:419 ordinal 224 RETIRED — NOT reused.
    /// h:420 `EVENT_UNSUPPORTED_ENCODING = 225`
    EVENT_UNSUPPORTED_ENCODING = 225,
    /// h:421 `EVENT_UNKNOWN_ENCODING = 226`
    EVENT_UNKNOWN_ENCODING = 226,
    /// h:422 `EVENT_STACKED_ENCODINGS = 227`
    EVENT_STACKED_ENCODINGS = 227,
    /// h:423 `EVENT_RESPONSE_WO_REQUEST = 228`
    EVENT_RESPONSE_WO_REQUEST = 228,
    /// h:424 `EVENT_FILE_DECOMPR_OVERRUN = 229`
    EVENT_FILE_DECOMPR_OVERRUN = 229,
    /// h:425 `EVENT_BAD_CHAR_IN_HEADER_NAME = 230`
    EVENT_BAD_CHAR_IN_HEADER_NAME = 230,
    /// h:426 `EVENT_BAD_CONTENT_LENGTH = 231`
    EVENT_BAD_CONTENT_LENGTH = 231,
    /// h:427 `EVENT_HEADER_WRAPPING = 232`
    EVENT_HEADER_WRAPPING = 232,
    /// h:428 `EVENT_CR_WITHOUT_LF = 233`
    EVENT_CR_WITHOUT_LF = 233,
    /// h:429 `EVENT_CHUNK_BAD_SEP = 234`
    EVENT_CHUNK_BAD_SEP = 234,
    /// h:430 `EVENT_CHUNK_BARE_LF = 235`
    EVENT_CHUNK_BARE_LF = 235,
    /// h:431 `EVENT_MULTIPLE_100_RESPONSES = 236`
    EVENT_MULTIPLE_100_RESPONSES = 236,
    /// h:432 `EVENT_UNEXPECTED_100_RESPONSE = 237`
    EVENT_UNEXPECTED_100_RESPONSE = 237,
    /// h:433 `EVENT_UNKNOWN_1XX_STATUS = 238`
    EVENT_UNKNOWN_1XX_STATUS = 238,
    /// h:434 `EVENT_EXPECT_WITHOUT_BODY = 239`
    EVENT_EXPECT_WITHOUT_BODY = 239,
    /// h:435 `EVENT_CHUNKED_ONE_POINT_ZERO = 240`
    EVENT_CHUNKED_ONE_POINT_ZERO = 240,
    /// h:436 `EVENT_CTE_HEADER = 241`
    EVENT_CTE_HEADER = 241,
    /// h:437 `EVENT_ILLEGAL_TRAILER = 242`
    EVENT_ILLEGAL_TRAILER = 242,
    /// h:438 `EVENT_REPEATED_HEADER = 243`
    EVENT_REPEATED_HEADER = 243,
    /// h:439 `EVENT_CONTENT_ENCODING_CHUNKED = 244`
    EVENT_CONTENT_ENCODING_CHUNKED = 244,
    /// h:440 `EVENT_206_WITHOUT_RANGE = 245`
    EVENT_206_WITHOUT_RANGE = 245,
    /// h:441 `EVENT_VERSION_NOT_UPPERCASE = 246`
    EVENT_VERSION_NOT_UPPERCASE = 246,
    /// h:442 `EVENT_BAD_HEADER_WHITESPACE = 247`
    EVENT_BAD_HEADER_WHITESPACE = 247,
    /// h:443 `EVENT_GZIP_EARLY_END = 248`
    EVENT_GZIP_EARLY_END = 248,
    /// h:444 `EVENT_EXCESS_REPEAT_PARAMS = 249`
    EVENT_EXCESS_REPEAT_PARAMS = 249,
    /// h:445 `EVENT_H2_NON_IDENTITY_TE = 250`
    EVENT_H2_NON_IDENTITY_TE = 250,
    /// h:446 `EVENT_H2_DATA_OVERRUNS_CL = 251`
    EVENT_H2_DATA_OVERRUNS_CL = 251,
    /// h:447 `EVENT_H2_DATA_UNDERRUNS_CL = 252`
    EVENT_H2_DATA_UNDERRUNS_CL = 252,
    /// h:448 `EVENT_CONNECT_REQUEST_BODY = 253`
    EVENT_CONNECT_REQUEST_BODY = 253,
    /// h:449 `EVENT_EARLY_C2S_TRAFFIC_AFTER_CONNECT = 254`
    EVENT_EARLY_C2S_TRAFFIC_AFTER_CONNECT = 254,
    /// h:450 `EVENT_200_CONNECT_RESP_WITH_CL = 255`
    EVENT_200_CONNECT_RESP_WITH_CL = 255,
    /// h:451 `EVENT_200_CONNECT_RESP_WITH_TE = 256`
    EVENT_200_CONNECT_RESP_WITH_TE = 256,
    /// h:452 `EVENT_100_CONNECT_RESP = 257`
    EVENT_100_CONNECT_RESP = 257,
    /// h:453 `EVENT_EARLY_CONNECT_RESPONSE = 258`
    EVENT_EARLY_CONNECT_RESPONSE = 258,
    /// h:454 `EVENT_MALFORMED_CD_FILENAME = 259`
    EVENT_MALFORMED_CD_FILENAME = 259,
    /// h:455 `EVENT_TRUNCATED_MSG_BODY_CL = 260`
    EVENT_TRUNCATED_MSG_BODY_CL = 260,
    /// h:456 `EVENT_TRUNCATED_MSG_BODY_CHUNK = 261`
    EVENT_TRUNCATED_MSG_BODY_CHUNK = 261,
    /// h:457 `EVENT_LONG_SCHEME = 262`
    EVENT_LONG_SCHEME = 262,
    /// h:458 `EVENT_HTTP2_UPGRADE_REQUEST = 263`
    EVENT_HTTP2_UPGRADE_REQUEST = 263,
    /// h:459 `EVENT_HTTP2_UPGRADE_RESPONSE = 264`
    EVENT_HTTP2_UPGRADE_RESPONSE = 264,
    // h:460-:462 ordinals 265-267 RETIRED — NOT reused.
    /// h:463 `EVENT_JS_CODE_IN_EXTERNAL = 268`
    EVENT_JS_CODE_IN_EXTERNAL = 268,
    /// h:464 `EVENT_JS_SHORTENED_TAG = 269`
    EVENT_JS_SHORTENED_TAG = 269,
    // h:465-:466 ordinals 270-271 RETIRED — NOT reused.
    /// h:467 `EVENT_ACCEPT_ENCODING_CONSECUTIVE_COMMAS = 272`
    EVENT_ACCEPT_ENCODING_CONSECUTIVE_COMMAS = 272,
    // h:468-:469 ordinals 273-274 RETIRED — NOT reused.
    /// h:470 `EVENT_INVALID_SUBVERSION = 275`
    EVENT_INVALID_SUBVERSION = 275,
    /// h:471 `EVENT_VERSION_0 = 276`
    EVENT_VERSION_0 = 276,
    /// h:472 `EVENT_VERSION_HIGHER_THAN_1 = 277`
    EVENT_VERSION_HIGHER_THAN_1 = 277,
    /// h:473 `EVENT_GZIP_FEXTRA = 278`
    EVENT_GZIP_FEXTRA = 278,
    /// h:474 `EVENT_BAD_STAT_LINE = 279`
    EVENT_BAD_STAT_LINE = 279,
    /// h:475 `EVENT_HEADERS_TOO_LONG = 280`
    EVENT_HEADERS_TOO_LONG = 280,
    /// h:476 `EVENT_BAD_REQ_LINE = 281`
    EVENT_BAD_REQ_LINE = 281,
    /// h:477 `EVENT_TOO_MUCH_LEADING_WS = 282`
    EVENT_TOO_MUCH_LEADING_WS = 282,
    /// h:478 `EVENT_STAT_TOO_LONG = 283`
    EVENT_STAT_TOO_LONG = 283,
    /// h:479 `EVENT_PARTIAL_START = 284`
    EVENT_PARTIAL_START = 284,
    /// h:480 `EVENT_REQ_TOO_LONG = 285`
    EVENT_REQ_TOO_LONG = 285,
    /// h:481 `EVENT_UNEXPECTED_H2_PREFACE = 286`
    EVENT_UNEXPECTED_H2_PREFACE = 286,
    /// h:482 `EVENT_DISALLOWED_METHOD = 287`
    EVENT_DISALLOWED_METHOD = 287,
    /// h:483 `EVENT_GZIP_RESERVED_FLAGS = 288`
    EVENT_GZIP_RESERVED_FLAGS = 288,
    /// h:484 `EVENT_MAX_PARTIAL_FLUSH = 289`
    EVENT_MAX_PARTIAL_FLUSH = 289,
    /// h:485 `EVENT_DEFLATE_EARLY_END = 290`
    EVENT_DEFLATE_EARLY_END = 290,
    /// h:486 `EVENT_DEFLATE_FAILURE = 291`
    EVENT_DEFLATE_FAILURE = 291,
    /// h:487 `EVENT_BROTLI_EARLY_END = 292`
    EVENT_BROTLI_EARLY_END = 292,
    /// h:488 `EVENT_BROTLI_FAILURE = 293`
    EVENT_BROTLI_FAILURE = 293,
    /// h:489 `EVENT_GZIP_HIGH_EXPANSION = 294`
    EVENT_GZIP_HIGH_EXPANSION = 294,
    /// h:490 `EVENT_DEFLATE_HIGH_EXPANSION = 295`
    EVENT_DEFLATE_HIGH_EXPANSION = 295,
    /// h:491 `EVENT_BROTLI_HIGH_EXPANSION = 296`
    EVENT_BROTLI_HIGH_EXPANSION = 296,
    /// h:492 `EVENT_BROTLI_DISABLED = 297`
    EVENT_BROTLI_DISABLED = 297,
    /// h:493 `EVENT_REQUEST_SIZE_TOO_LONG = 298`
    EVENT_REQUEST_SIZE_TOO_LONG = 298,
    /// h:494 `EVENT_REQUEST_LINE_LENGTH_TOO_LONG = 299`
    EVENT_REQUEST_LINE_LENGTH_TOO_LONG = 299,
    /// h:495 `EVENT_REQUEST_LINE_NOT_VALID = 300`
    EVENT_REQUEST_LINE_NOT_VALID = 300,
    /// h:496 `EVENT_HEADER_INVALID_CL_OR_TE = 301`
    EVENT_HEADER_INVALID_CL_OR_TE = 301,
    /// h:497 `EVENT_MAX_HEADER_VALUE_LENGTH = 302`
    EVENT_MAX_HEADER_VALUE_LENGTH = 302,
    // ordinal 303 retired by the C ground — NOT reused.
    /// h:498 `EVENT_UNSAFE_CHARACTERS_IN_HEADER = 304`
    EVENT_UNSAFE_CHARACTERS_IN_HEADER = 304,
    /// h:499 `EVENT_MALFORMED_HEADER = 305`
    EVENT_MALFORMED_HEADER = 305,
    /// h:500 `EVENT_CONTENT_TYPE_NOT_ALLOWED = 306`
    EVENT_CONTENT_TYPE_NOT_ALLOWED = 306,
    /// h:501 `EVENT__MAX_VALUE` (307, sentinel; C implicit ordinal)
    EVENT__MAX_VALUE = 307,
}

// ---------------------------------------------------------------------------
// h:505-:522 enum RequestLineInvalidReasonCode / h:524-:530
// enum Detail301ReasonCode
// ---------------------------------------------------------------------------

/// C `enum RequestLineInvalidReasonCode : uint8_t` (h:505-:522).
/// Reason codes for EVENT_REQUEST_LINE_NOT_VALID (300). C names
/// VERBATIM; the C underlying type `uint8_t` is honored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum RequestLineInvalidReasonCode {
    /// h:507 `NONE = 0` (anchor)
    #[default]
    NONE = 0,
    /// h:508 `BAD_REQUEST_TERMINATION` (1)
    BAD_REQUEST_TERMINATION = 1,
    /// h:509 `BAD_VERSION` (2)
    BAD_VERSION = 2,
    /// h:510 `IMPROPER_WS` (3)
    IMPROPER_WS = 3,
    /// h:511 `INVALID_SUBVERSION` (4)
    INVALID_SUBVERSION = 4,
    /// h:512 `METHOD_NOT_PRESENT` (5)
    METHOD_NOT_PRESENT = 5,
    /// h:513 `METHOD_NOT_UPPERCASE` (6)
    METHOD_NOT_UPPERCASE = 6,
    /// h:514 `NON_RFC_CHAR` (7)
    NON_RFC_CHAR = 7,
    /// h:515 `SIMPLE_REQUEST` (8)
    SIMPLE_REQUEST = 8,
    /// h:516 `UNESCAPED_SPACE_URI` (9)
    UNESCAPED_SPACE_URI = 9,
    /// h:517 `UNKNOWN_METHOD` (10)
    UNKNOWN_METHOD = 10,
    /// h:518 `URI_MISSING` (11)
    URI_MISSING = 11,
    /// h:519 `VERSION_HIGHER_THAN_1` (12)
    VERSION_HIGHER_THAN_1 = 12,
    /// h:520 `VERSION_MALFORMED` (13)
    VERSION_MALFORMED = 13,
    /// h:521 `VERSION_NOT_UPPERCASE` (14)
    VERSION_NOT_UPPERCASE = 14,
}

/// C `enum Detail301ReasonCode : uint8_t` (h:524-:530). C names
/// VERBATIM; the C underlying type `uint8_t` is honored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum Detail301ReasonCode {
    /// h:526 `DETAIL_301_NONE = 0` (anchor)
    #[default]
    DETAIL_301_NONE = 0,
    /// h:527 `DETAIL_301_CL_AND_TE_PRESENT` (1)
    DETAIL_301_CL_AND_TE_PRESENT = 1,
    /// h:528 `DETAIL_301_HTTPX_HAS_TE` (2)
    DETAIL_301_HTTPX_HAS_TE = 2,
    /// h:529 `DETAIL_301_NEGATIVE_CL` (3)
    DETAIL_301_NEGATIVE_CL = 3,
}

// ---------------------------------------------------------------------------
// h:532-:543 extern const table faces — DEFERRED to the http_tables seat
// ---------------------------------------------------------------------------
// The C `extern const` faces below are DEFINED in http_tables.cc:438-:709
// and land with the http_tables row (the http_tables.cc 745-L body).
// This row (893) declares the enum faces only:
//   h:532 `extern const int8_t as_hex[256];`
//   h:533 `extern const bool token_char[256];`
//   h:534 `extern const bool scheme_char[256];`
//   h:535 `extern const bool is_sp_tab[256];`
//   h:536 `extern const bool is_cr_lf[256];`
//   h:537 `extern const bool is_sp_tab_lf[256];`
//   h:538 `extern const bool is_sp_tab_cr_lf[256];`
//   h:539 `extern const bool is_sp_tab_cr_lf_vt_ff[256];`
//   h:540 `extern const bool is_sp_tab_quote_dquote[256];`
//   h:541 `extern const bool is_print_char[256];` (printable includes
//          SP, tab, CR, LF)
//   h:542 `extern const bool is_sp_comma[256];`
//   h:543 `extern const std::map<std::string, VersionId>
//          VersionStrToEnum;`



