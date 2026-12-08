//! Row 85 — port of snort3
//! `network_inspectors/appid/detector_plugins/ssh_patterns.cc` (50 L /
//! 1670 B, md5 `e36d40b94b295a5fd2c0b935877c5614`) +
//! `network_inspectors/appid/detector_plugins/ssh_patterns.h` (51 L /
//! 1843 B, md5 `bf5b0e2f1f54a45bceca3489bea24741`) — ONE module for
//! the `.cc`+`.h` pair; C names VERBATIM (the misc9 :461
//! naming-landmine law): `SshPatternMatchers`, `SshPatternTable`,
//! `AppId`, every `add_ssh_pattern`/`has_pattern`/`empty`/
//! `get_appid`/`get_pattern_count` face. Row 85 opens the
//! `network_inspectors/` chapter AND the `appid/` sub-chapter AND the
//! `detector_plugins/` sub-sub-chapter (three `pub mod` lines ride
//! `src/lib.rs` + the two `mod.rs` files).
//!
//! Ground test: NONE dedicated (no ssh_patterns unit test;
//! detector_plugins/test/ carries dns/pop3/sip/smtp/http_url tests,
//! NOT ssh_patterns). The twin
//! tests/ssh_patterns_parity_test.rs rides the ground-pair md5
//! identity + line counts + the matcher faces.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 85):
//! - The h:37 C typedef `AppId` (`typedef int32_t AppId;` at
//!   application_ids.h:37) has NO Rust analog landed anywhere in the
//!   port (the row-71 buffer_data.rs:59 house raw-seat precedent); it
//!   rides `pub type AppId = i32;` as a LOCAL seat with the wall cited.
//! - The h:37 C typedef
//!   `std::unordered_map<std::string, AppId> SshPatternTable` rides
//!   `pub type SshPatternTable = std::collections::HashMap<String, AppId>;`
//!   (Rust's HashMap is the unordered_map analog; iteration order is
//!   unspecified in BOTH, so no observable deviation).
//! - The cc:18-:37 method bodies are verbatim transcriptions; the C
//!   `ssh_patterns.at(pattern)` throw-on-missing face rides
//!   `self.ssh_patterns[pattern]` (the Rust index panics on missing,
//!   the same observable posture as the C `std::out_of_range` throw).
//! - The h:24-:30 class comment ("SshPatternMatchers is a wrapper
//!   around an unordered_map which maps strings to AppIds. SSH Client
//!   Patterns are registered through a lua API...") rides verbatim in
//!   the module doc.

use std::collections::HashMap;

/// C h:37 `typedef int32_t AppId;` (application_ids.h:37) — the
/// application-id seat. UNLANDED-HOME SEAT LAW: the C typedef's home
/// (`application_ids.h`) never landed, so the typedef rides as a LOCAL
/// seat here with the wall cited (the row-71 buffer_data.rs:59
/// precedent).
pub type AppId = i32;

/// C h:37 `typedef std::unordered_map<std::string, AppId>
/// SshPatternTable;` — the pattern-to-appid map.
pub type SshPatternTable = HashMap<String, AppId>;

/// C `class SshPatternMatchers` (h:39-:49). No C base class, so the
/// struct rides STANDALONE. The h:24-:30 comment kept verbatim:
/// "SshPatternMatchers is a wrapper around an unordered_map which maps
/// strings to AppIds. SSH Client Patterns are registered through a lua
/// API, and these mappings are used by AppId to identify clients. An
/// instance of the class is held by OdpContext."
#[derive(Default)]
pub struct SshPatternMatchers {
    ssh_patterns: SshPatternTable, // h:48 `SshPatternTable ssh_patterns;`
}

impl SshPatternMatchers {
    /// cc:6-:9 `void SshPatternMatchers::add_ssh_pattern(const
    /// std::string& pattern, AppId id) { ssh_patterns[pattern] = id; }`
    /// — verbatim; the C `operator[]` insert-or-overwrite rides the
    /// Rust `HashMap::insert` face (same observable posture).
    pub fn add_ssh_pattern(&mut self, pattern: &str, id: AppId) {
        self.ssh_patterns.insert(pattern.to_string(), id);
    }

    /// cc:11-:14 `bool SshPatternMatchers::has_pattern(const
    /// std::string& pattern) const { return ssh_patterns.find(pattern)
    /// != ssh_patterns.end(); }` — verbatim.
    pub fn has_pattern(&self, pattern: &str) -> bool {
        self.ssh_patterns.contains_key(pattern)
    }

    /// cc:16-:19 `bool SshPatternMatchers::empty() const { return
    /// ssh_patterns.empty(); }` — verbatim.
    pub fn empty(&self) -> bool {
        self.ssh_patterns.is_empty()
    }

    /// cc:21-:24 `AppId SshPatternMatchers::get_appid(const
    /// std::string& pattern) const { return ssh_patterns.at(pattern); }`
    /// — the C `.at()` throw-on-missing rides the Rust index
    /// panic-on-missing (the same observable posture).
    pub fn get_appid(&self, pattern: &str) -> AppId {
        self.ssh_patterns[pattern]
    }

    /// cc:26-:29 `unsigned SshPatternMatchers::get_pattern_count() {
    /// return ssh_patterns.size(); }` — the C `unsigned` rides `usize`
    /// (the house width convention).
    pub fn get_pattern_count(&self) -> usize {
        self.ssh_patterns.len()
    }
}