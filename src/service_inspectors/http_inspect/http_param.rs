// http_param helpers — ported from service_inspectors/http_inspect/http_param.h
// (row 898). Ground: http_param.h 88 L (md5 be9e31087c5fc4249b69822d2fe4ef2c),
// header-only (no .cc), @ fe29cbe7403a.
//
// C HttpParam is a single URL-parameter descriptor: the raw param string, an
// uppercased copy, a nocase flag, and a LiteralSearch engine over the UPPER
// pattern. Faces (http_param.h):
//   :32-48  HttpParam(param_, nocase_, search_handle_) — ctor: assert(param.length() > 0),
//           uppercases param_upper, instantiate(handle, pattern_upper, len, true).
//   :50-53  ~HttpParam() — delete searcher.
//   :55-56  operator== — param == rhs.param && nocase == rhs.nocase.
//   :58-71  str / str_upper / c_str / length / is_nocase accessors.
//   :73-77  search_nocase(buffer, buffer_len) — searcher->search(handle, buffer, len).
//
// DEVIATIONS (documented in KNOWN DEVIATIONS.md row 898):
//  - GROUND QUIRK mirrored exactly: the ctor hardcodes instantiate(..., true)
//    (nocase ALWAYS true, http_param.h:46) even though it stores a separate
//    `nocase_` member (http_param.h:34) used ONLY by is_nocase() / operator==.
//    So search_nocase() is case-insensitive regardless of the nocase_ flag. The
//    port reproduces this verbatim: the engine is always instantiated nocase.
//  - The LiteralSearch Handle (hyperscan scratch) is dropped: with no hyperscan
//    backend it is always nullptr in C (helpers/boyer_moore_search.rs:12-13). The
//    search_handle param is therefore accepted and ignored, matching C.
//  - The C `delete searcher` in the dtor becomes Rust drop (the owned engine).

use crate::helpers::boyer_moore_search::{instantiate, LiteralSearch, LiteralSearchImpl};

/// Port of the C HttpParam class (http_param.h:29-85).
pub struct HttpParam {
    param: String,
    param_upper: String,
    nocase: bool,
    // C `snort::LiteralSearch* searcher`. The port owns the engine (C `delete`s
    // it in the dtor); instantiated nocase per the ground quirk above.
    searcher: LiteralSearchImpl,
}

impl HttpParam {
    /// C ctor (http_param.h:32-48). `search_handle` is the (dropped) hyperscan
    /// Handle* — accepted to mirror the C signature, ignored (always nullptr).
    pub fn new(param: &str, nocase: bool, _search_handle: *const ()) -> Self {
        // C assert(param.length() > 0)
        debug_assert!(!param.is_empty(), "assert(param.length() > 0)");

        let param_upper = param.to_ascii_uppercase();

        // C pattern = (const uint8_t*)param_upper.c_str(); pattern_length = len;
        // instantiate(search_handle, pattern, pattern_length, true)  <-- hardcoded true
        let searcher = instantiate(param_upper.as_bytes(), true);

        HttpParam {
            param: param.to_string(),
            param_upper,
            nocase,
            searcher,
        }
    }

    /// C operator== (http_param.h:55-56): param == rhs.param && nocase == rhs.nocase.
    /// (The searcher pointer is NOT compared, matching C.)
    pub fn eq_param(&self, rhs: &HttpParam) -> bool {
        self.param == rhs.param && self.nocase == rhs.nocase
    }

    /// C str() (http_param.h:58-59).
    pub fn str(&self) -> &str {
        &self.param
    }

    /// C str_upper() (http_param.h:61-62).
    pub fn str_upper(&self) -> &str {
        &self.param_upper
    }

    /// C length() (http_param.h:67-68).
    pub fn length(&self) -> usize {
        self.param.len()
    }

    /// C is_nocase() (http_param.h:70-71) — reads the stored flag, NOT the engine.
    pub fn is_nocase(&self) -> bool {
        self.nocase
    }

    /// C search_nocase(buffer, buffer_len) (http_param.h:73-77).
    /// C assert(searcher) — always present in the port (owned). Returns the
    /// byte offset of the first match, or -1.
    pub fn search_nocase(&self, buffer: &[u8]) -> i32 {
        self.searcher.search(buffer)
    }
}