//! Port of snort3
//! `network_inspectors/extractor/extractor_rate_filter.h` (44 L /
//! 1440 B / md5 `c5bdb476dc3dff5004a44aeb3d1fce96`) — the extractor
//! rate-filter seat. The h:18 author line rides verbatim:
//! `extractor_rate_filter.h author vhorbato@cisco.com`.
//!
//! FACES LANDED (config-structs unit ONLY):
//! - cc:31-:35 `struct SamplingConfig` — the THREE NSDMI defaults
//!   (threshold 25 / rate 1000 / duration 600) ride `Default`.
//!
//! DEFERRED (later units):
//! - h:40-:41 `builtin::should_log(Flow&, ...)` — the rate-filter
//!   decision face (extractor_rate_filter.cc) is a LATER unit.
//! - h:28 `class Flow;` forward decl — no face needed until then.
//!
//! Ground test: NONE dedicated (extractor/test/ carries
//! extractor_rate_filter_benchmark.cc, NOT the config face). The twin
//! tests/extractor_config_parity_test.rs rides the ground identity +
//! the SamplingConfig defaults + the landing identity of this file.

/// The C `struct SamplingConfig` (extractor_rate_filter.h :31-:35):
/// the sampling-rate face of the extractor rate filter. The three
/// NSDMI defaults (h :33-:35) ride `Default`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SamplingConfig {
    /// h :33 `uint32_t threshold = 25;`
    pub threshold: u32,
    /// h :34 `uint32_t rate = 1000;`
    pub rate: u32,
    /// h :35 `uint32_t duration = 600;`
    pub duration: u32,
}

impl Default for SamplingConfig {
    /// cc:31-:35 — the NSDMI defaults 25 / 1000 / 600.
    fn default() -> Self {
        SamplingConfig {
            threshold: 25,
            rate: 1000,
            duration: 600,
        }
    }
}
