//! `js_norm/js_config.h` (38 L / 1,505 B, md5 `68d21a8ff974a08e891f5a2a3cec1ccb`).
//!
//! JS configuration — the header-only pure-data `JSNormConfig` record.
//! Ground: `/opt/data/snort3-src/src/js_norm/js_config.h` (READ-ONLY).
//!
//! Fidelity notes / deviations:
//! - (a) `struct JSNormConfig` (h:26-:36) lands VERBATIM as `JSNormConfig`:
//!   the SIX scalar fields in C declaration order with their NSDMI faces
//!   (h:28-:33) and the TWO `std::unordered_set<std::string>` faces
//!   (h:34-:35) as `HashSet<String>` (std-only; the C unordered_set has no
//!   observable order and no landed consumer relies on iteration order).
//! - (b) Field types mirror the C widths: `int64_t bytes_depth` -> `i64`
//!   (h:28), `int32_t identifier_depth` -> `i32` (h:29), `uint8_t
//!   max_template_nesting` -> `u8` (h:30), `uint32_t max_bracket_depth` /
//!   `max_scope_depth` / `pdf_max_dictionary_depth` -> `u32` (h:31-:33).
//!   The C `= 0xffff` NSDMI on identifier_depth is exactly 65535; the
//!   Rust `DEFAULT_IDENTIFIER_DEPTH` rides the SAME value.
//! - (c) The C default-construct posture (`JSNormConfig config;` inside the
//!   ground TEST_CASEs, jsn_test.cc:54/:71/:146/:202) lands as an explicit
//!   `impl Default` reproducing the h:28-:33 NSDMI faces EXACTLY — Rust
//!   `#[derive(Default)]` runs zero-defaults (bytes_depth would be 0), so
//!   the derive is NOT used (the NSDMI law).
//! - (d) NO C++ lifetime semantics ride: the C `JSNormConfig*` pointers
//!   (js_norm_module.h:83, js_norm.h:72) are seam members; the config
//!   WRITE legs (js_norm_module.cc:137-:175 `set()`) are the module's
//!   inherent face and ride the config record as a field — this header
//!   module carries ZERO write logic of its own.
//! - (e) The ground `#include <string>` / `<unordered_set>` (h:23-:24)
//!   ride std faces only; the `JS_CONFIG_H` guard (h:20-:21/:38) has no
//!   Rust counterpart (the module system IS the guard).
//!
//! Consumers: js_norm_module.rs (the `config: JSNormConfig*` member seam,
//! h:83), main/policy.rs (the `jsn_config` seat). This landing REPLACES the
//! bare stub that js_norm_module.rs cited (module header lines 10-11,
//! 108-110): the struct face is REAL; the module's begin()/set() write legs
//! were NOT landed by THIS unit (they ride with the module row).

use std::collections::HashSet;

/// h:28 `int64_t bytes_depth = -1;` — the depth bound the normalizer
/// counts bytes against; -1 == "no limit" (the C NSDMI face).
pub const DEFAULT_BYTES_DEPTH: i64 = -1;

/// h:29 `int32_t identifier_depth = 0xffff;` — the unique-identifier cap
/// (65535).
pub const DEFAULT_IDENTIFIER_DEPTH: i32 = 0xffff;

/// h:30 `uint8_t max_template_nesting = 32;`
pub const DEFAULT_MAX_TEMPLATE_NESTING: u8 = 32;

/// h:31 `uint32_t max_bracket_depth = 256;`
pub const DEFAULT_MAX_BRACKET_DEPTH: u32 = 256;

/// h:32 `uint32_t max_scope_depth = 256;`
pub const DEFAULT_MAX_SCOPE_DEPTH: u32 = 256;

/// h:33 `uint32_t pdf_max_dictionary_depth = 32;`
pub const DEFAULT_PDF_MAX_DICTIONARY_DEPTH: u32 = 32;

/// h:26-:36 `struct JSNormConfig { ... };` — the JS normalization config
/// record: SIX scalar fields (C order) + the TWO ignore-set faces.
///
/// The C struct has NO user-declared ctor: the NSDMI faces (h:28-:33) +
/// empty-set faces (h:34-:35) ARE the default-construct posture, landed as
/// the explicit `impl Default` below (deviation (c)). Clone is NOT derived:
/// the C record is heap-owned behind `JSNormConfig*` (js_norm_module.h:83,
/// js_norm.h:72) with a `delete` leg (policy.cc:116), so a clone semantic
/// would be invented — the Rust record moves by value instead.
#[derive(Debug)]
pub struct JSNormConfig {
    /// h:28 `int64_t bytes_depth = -1;`
    pub bytes_depth: i64,
    /// h:29 `int32_t identifier_depth = 0xffff;`
    pub identifier_depth: i32,
    /// h:30 `uint8_t max_template_nesting = 32;`
    pub max_template_nesting: u8,
    /// h:31 `uint32_t max_bracket_depth = 256;`
    pub max_bracket_depth: u32,
    /// h:32 `uint32_t max_scope_depth = 256;`
    pub max_scope_depth: u32,
    /// h:33 `uint32_t pdf_max_dictionary_depth = 32;`
    pub pdf_max_dictionary_depth: u32,
    /// h:34 `std::unordered_set<std::string> ignored_ids;`
    pub ignored_ids: HashSet<String>,
    /// h:35 `std::unordered_set<std::string> ignored_props;`
    pub ignored_props: HashSet<String>,
}

impl Default for JSNormConfig
{
    /// The h:28-:33 NSDMI faces + h:34-:35 empty-set faces spelled out
    /// (deviation (c): the C NSDMI faces, NOT zero-defaults).
    fn default() -> JSNormConfig {
        JSNormConfig {
            bytes_depth: DEFAULT_BYTES_DEPTH,
            identifier_depth: DEFAULT_IDENTIFIER_DEPTH,
            max_template_nesting: DEFAULT_MAX_TEMPLATE_NESTING,
            max_bracket_depth: DEFAULT_MAX_BRACKET_DEPTH,
            max_scope_depth: DEFAULT_MAX_SCOPE_DEPTH,
            pdf_max_dictionary_depth: DEFAULT_PDF_MAX_DICTIONARY_DEPTH,
            ignored_ids: HashSet::new(),
            ignored_props: HashSet::new(),
        }
    }
}

impl JSNormConfig
{
    /// The explicit construction face — identical to [`Default::default`]
    /// (deviation (c)): the ground TEST_CASEs construct bare
    /// `JSNormConfig config;` then override individual fields,
    /// jsn_test.cc:54/:71/:146/:202/:225/:242-:244/:266/:283.
    pub fn new() -> JSNormConfig {
        JSNormConfig::default()
    }
}
