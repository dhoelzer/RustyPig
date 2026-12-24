// snort_ml_module — the SnortMLModule class face (U77).
//
// Ground (READ-ONLY, measured): network_inspectors/snort_ml/snort_ml_module.h
// (90 L / 2,632 B, md5 837a92d26e32d7c70bfe44bc342e1e99) +
// snort_ml_module.cc (124 L / 4,373 B, md5 0161e7ebb3427437c7d9184287a2f1a0).
//
// The SnortMLModule is the policy-side config module for the snort_ml ML
// exploit detector: three PT_INT/PT_REAL params (uri_depth /
// client_body_depth / http_param_threshold), one RuleMap (SID 1), four
// SUM PegInfo faces, and an end() ParseWarning when neither depth is set.
//
// ONE-HOME / CENSUS: this file is the ONLY home of SnortMLStats,
// SnortMLConfig, SNORT_ML_GID/SID/NAME/HELP and the snort_ml param/rule/peg
// tables. The module name is SnortMLModule (ground class name) — NOT the
// stub-era SnortMlModule (renamed this unit; the old stub name is retired).
//
// DEVIATIONS (cited):
// - D-a: ground THREAD_LOCAL SnortMLStats snort_ml_stats (h:44, cc:41) and
//   THREAD_LOCAL ProfileStats snort_ml_prof (h:45, cc:42) + THREAD_LOCAL
//   Trace* snort_ml_trace (h:46, cc:31) have NO landed Rust thread-local
//   seat — the Rust twin rides a process-global zero-value seat
//   (SNORT_ML_STATS, the arp_spoof ARP_MODULE_STATS precedent) and the
//   profile/trace legs are documented no-ops (the 18a data-free posture).
// - D-b: ground end() (cc:97-104) emits ParseWarning(WARN_CONF, ...) when
//   neither depth is set; the Rust twin returns true and records the
//   warning condition as a bool the caller can read (no WARN_CONF channel
//   in the Rust log seat).
// - D-c: ground get_profile()/set_trace()/get_trace_options() faces
//   (h:77-83) are dropped (no Rust ProfileStats/Trace seat; D-a).
// - D-d: the ground set() static_asserts (cc:79-85) that Field().length()
//   fits the i32 depth range — a COMPILE-TIME C check with no Rust
//   equivalent (the Rust Value::get_int32 is already i32).

use crate::framework::counts::{CountType, PegInfo};
use crate::framework::module::Module;
use crate::framework::parameter::{Parameter, Type};
use crate::framework::value::Value;
use crate::codecs::codec_module::RuleMap;

/// h:28 `#define SNORT_ML_GID 411`.
pub const SNORT_ML_GID: u32 = 411;
/// h:29 `#define SNORT_ML_SID 1`.
pub const SNORT_ML_SID: u32 = 1;
/// h:31 `#define SNORT_ML_NAME "snort_ml"`.
pub const SNORT_ML_NAME: &str = "snort_ml";
/// h:32 `#define SNORT_ML_HELP "machine learning based exploit detector"`.
pub const SNORT_ML_HELP: &str = "machine learning based exploit detector";
/// h:37 `#define SNORT_ML_ENGINE_NAME "snort_ml_engine"` (snort_ml_engine.h).
pub const SNORT_ML_ENGINE_NAME: &str = "snort_ml_engine";
/// h:38 `#define SNORT_ML_ENGINE_HELP "configure machine learning engine settings"`.
pub const SNORT_ML_ENGINE_HELP: &str = "configure machine learning engine settings";

/// h:36-42 `struct SnortMLStats { PegCount uri_alerts; client_body_alerts;
/// uri_bytes; client_body_bytes; }` — DEVIATION (D-a): the ground is
/// THREAD_LOCAL; the Rust twin is a process-global zero-value seat.
#[derive(Default, Clone, Copy, Debug)]
pub struct SnortMLStats {
    pub uri_alerts: u64,
    pub client_body_alerts: u64,
    pub uri_bytes: u64,
    pub client_body_bytes: u64,
}

/// The process-global zero-value seat (DEVIATION D-a; the arp_spoof
/// ARP_MODULE_STATS precedent). Ground: cc:41 `THREAD_LOCAL SnortMLStats
/// snort_ml_stats;`.
pub static SNORT_ML_STATS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// h:48-53 `struct SnortMLConfig { double http_param_threshold; int32_t
/// uri_depth; int32_t client_body_depth; }`.
#[derive(Clone, Copy, Debug)]
pub struct SnortMLConfig {
    pub http_param_threshold: f64, // h:50 `double`
    pub uri_depth: i32,            // h:51 `int32_t`
    pub client_body_depth: i32,    // h:52 `int32_t`
}

impl Default for SnortMLConfig {
    fn default() -> Self {
        // h:86 `SnortMLConfig conf = {};` — value-initialised: all zero.
        SnortMLConfig {
            http_param_threshold: 0.0,
            uri_depth: 0,
            client_body_depth: 0,
        }
    }
}

/// cc:33-45 `static const Parameter snort_ml_params[]` — three params +
/// the PT_MAX sentinel. (The ground table carries constraint/default/help
/// strings; the Rust Parameter seat is range-less/name-only — the
/// norm_module_impls.rs precedent — so the constraint+help strings ride as
/// doc cites only.)
pub static SNORT_ML_PARAMS: [Parameter; 4] = [
    // cc:35-36 { "uri_depth", PT_INT, "-1:max31", "-1", ... }
    Parameter { name: Some("uri_depth"), ptype: Type::PtInt, deflt: Some("-1") },
    // cc:38-39 { "client_body_depth", PT_INT, "-1:max31", "-1", ... }
    Parameter { name: Some("client_body_depth"), ptype: Type::PtInt, deflt: Some("-1") },
    // cc:41-42 { "http_param_threshold", PT_REAL, "0:1", "0.95", ... }
    Parameter { name: Some("http_param_threshold"), ptype: Type::PtReal, deflt: Some("0.95") },
    // cc:44 { nullptr, PT_MAX, nullptr, nullptr, nullptr }
    Parameter { name: None, ptype: Type::PtMax, deflt: None },
];

/// cc:47-51 `static const RuleMap snort_ml_rules[]` — one rule + sentinel.
pub static SNORT_ML_RULES: [RuleMap; 2] = [
    // cc:49 { SNORT_ML_SID, "potential threat found in HTTP parameters via
    // Neural Network Based Exploit Detection" }
    RuleMap { sid: SNORT_ML_SID, msg: Some("potential threat found in HTTP parameters via Neural Network Based Exploit Detection") },
    // cc:50 { 0, nullptr }
    RuleMap { sid: 0, msg: None },
];

/// cc:53-60 `static const PegInfo peg_names[]` — four SUM faces + END.
pub static SNORT_ML_PEGS: [PegInfo; 5] = [
    PegInfo { peg_type: CountType::Sum, name: "uri_alerts", help: "total number of alerts triggered on HTTP URI" },
    PegInfo { peg_type: CountType::Sum, name: "client_body_alerts", help: "total number of alerts triggered on HTTP client body" },
    PegInfo { peg_type: CountType::Sum, name: "uri_bytes", help: "total number of HTTP URI bytes processed" },
    PegInfo { peg_type: CountType::Sum, name: "client_body_bytes", help: "total number of HTTP client body bytes processed" },
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

/// The `SnortMLModule` class (h:55-87). The ground ctor (cc:74-75) is
/// `Module(SNORT_ML_NAME, SNORT_ML_HELP, snort_ml_params)`.
pub struct SnortMLModule {
    /// The embedded Module base (h:55 `: public snort::Module`).
    pub base: Module,
    /// h:86 `SnortMLConfig conf = {};`
    pub conf: SnortMLConfig,
    /// DEVIATION (D-b): end() records the "neither depth set" warning
    /// condition (the ground ParseWarning leg, cc:99-101).
    pub end_warned: bool,
}

impl SnortMLModule {
    /// cc:74-75 ctor `Module(SNORT_ML_NAME, SNORT_ML_HELP, snort_ml_params)`.
    pub fn new() -> Self {
        SnortMLModule {
            base: Module::new_params(SNORT_ML_NAME, SNORT_ML_HELP, Some(&SNORT_ML_PARAMS), false),
            conf: SnortMLConfig::default(),
            end_warned: false,
        }
    }

    /// cc:77-95 `set()` — the three param branches. DEVIATION (D-d): the
    /// ground static_asserts (Field().length() fits i32) are compile-time C
    /// checks with no Rust equivalent.
    pub fn set(&mut self, v: &Value) -> bool {
        if v.is("uri_depth") {
            self.conf.uri_depth = v.get_int32(); // cc:88
        } else if v.is("client_body_depth") {
            self.conf.client_body_depth = v.get_int32(); // cc:90
        } else if v.is("http_param_threshold") {
            self.conf.http_param_threshold = v.get_real(); // cc:92
        }
        true // cc:94 `return true;`
    }

    /// cc:97-104 `end()` — DEVIATION (D-b): the ground emits
    /// ParseWarning(WARN_CONF, "Neither of snort_ml source depth is set...")
    /// when both depths are zero; the Rust twin records the condition and
    /// returns true (no WARN_CONF channel in the Rust log seat).
    pub fn end(&mut self) -> bool {
        if self.conf.uri_depth == 0 && self.conf.client_body_depth == 0 {
            self.end_warned = true; // cc:99-101 the warning condition
        }
        true // cc:103 `return true;`
    }

    /// h:63-64 `get_config() const { return conf; }` — the ground returns a
    /// CONST REF; the Rust twin returns a COPY (no lifetime seat).
    pub fn get_config(&self) -> SnortMLConfig {
        self.conf
    }

    /// h:66-67 `get_gid() const { return SNORT_ML_GID; }`.
    pub fn get_gid(&self) -> u32 {
        SNORT_ML_GID
    }

    /// cc:106-107 `get_rules() const { return snort_ml_rules; }`.
    pub fn get_rules(&self) -> &'static [RuleMap] {
        &SNORT_ML_RULES
    }

    /// cc:109-110 `get_pegs() const { return peg_names; }`.
    pub fn get_pegs(&self) -> &'static [PegInfo] {
        &SNORT_ML_PEGS
    }

    /// cc:112-113 `get_counts() const { return
    /// reinterpret_cast<PegCount*>(&snort_ml_stats); }` — DEVIATION (D-a):
    /// the ground reads the THREAD_LOCAL stats; the Rust twin has no
    /// per-thread seat, so this returns the zero-value default.
    pub fn get_counts(&self) -> SnortMLStats {
        SnortMLStats::default()
    }

    /// h:74-75 `get_usage() const { return INSPECT; }` — rides as u32 with
    /// the C_USAGE_INSPECT const (the arp_module.rs:231 precedent; the
    /// ModuleVirt trait face, codec_module.rs:276 C_USAGE_INSPECT = 2).
    pub fn get_usage(&self) -> u32 {
        crate::codecs::codec_module::C_USAGE_INSPECT
    }
}

impl Default for SnortMLModule {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ground_identity_cc_h_sc() {
        // The ground files are the cited identity (re-measured read-only).
        assert_eq!(SNORT_ML_GID, 411); // h:28
        assert_eq!(SNORT_ML_SID, 1); // h:29
        assert_eq!(SNORT_ML_NAME, "snort_ml"); // h:31
        assert_eq!(SNORT_ML_HELP, "machine learning based exploit detector"); // h:32
    }

    #[test]
    fn param_table_matches_ground() {
        // cc:33-45: three params + sentinel.
        assert_eq!(SNORT_ML_PARAMS.len(), 4);
        assert_eq!(SNORT_ML_PARAMS[0].name, Some("uri_depth"));
        assert_eq!(SNORT_ML_PARAMS[0].ptype, Type::PtInt);
        assert_eq!(SNORT_ML_PARAMS[1].name, Some("client_body_depth"));
        assert_eq!(SNORT_ML_PARAMS[1].ptype, Type::PtInt);
        assert_eq!(SNORT_ML_PARAMS[2].name, Some("http_param_threshold"));
        assert_eq!(SNORT_ML_PARAMS[2].ptype, Type::PtReal);
        assert!(SNORT_ML_PARAMS[3].name.is_none()); // cc:44 sentinel
        assert_eq!(SNORT_ML_PARAMS[3].ptype, Type::PtMax);
    }

    #[test]
    fn rule_table_matches_ground() {
        // cc:47-51: one rule + sentinel.
        assert_eq!(SNORT_ML_RULES.len(), 2);
        assert_eq!(SNORT_ML_RULES[0].sid, SNORT_ML_SID);
        assert!(SNORT_ML_RULES[0].msg.is_some());
        assert_eq!(SNORT_ML_RULES[1].sid, 0); // cc:50 sentinel
        assert!(SNORT_ML_RULES[1].msg.is_none());
    }

    #[test]
    fn peg_table_matches_ground() {
        // cc:53-60: four SUM + END.
        assert_eq!(SNORT_ML_PEGS.len(), 5);
        for i in 0..4 {
            assert_eq!(SNORT_ML_PEGS[i].peg_type, CountType::Sum);
        }
        assert_eq!(SNORT_ML_PEGS[4].peg_type, CountType::End);
    }

    #[test]
    fn set_branches() {
        let mut m = SnortMLModule::new();
        // uri_depth branch (cc:87-88) — bind the value to the param so
        // Value::is() dispatches (value.rs:165 set_param, :181 is).
        let mut v_ip = Value::from_i64(5);
        v_ip.set_param(&SNORT_ML_PARAMS[0]);
        assert!(m.set(&v_ip));
        assert_eq!(m.conf.uri_depth, 5);
        // http_param_threshold branch (cc:91-92)
        let mut v_rt = Value::from_double(0.9);
        v_rt.set_param(&SNORT_ML_PARAMS[2]);
        assert!(m.set(&v_rt));
        assert_eq!(m.conf.http_param_threshold, 0.9);
    }

    #[test]
    fn end_warns_when_both_depths_zero() {
        // cc:97-104: both zero -> warning condition (DEVIATION D-b).
        let mut m = SnortMLModule::new();
        assert!(!m.end_warned);
        assert!(m.end());
        assert!(m.end_warned);
        // one depth set -> no warning
        let mut m2 = SnortMLModule::new();
        m2.conf.uri_depth = -1;
        assert!(m2.end());
        assert!(!m2.end_warned);
    }

    #[test]
    fn ctor_carries_params() {
        // cc:74-75: the module is a TABLE (named module; module.h:117-118
        // is_table() == name != nullptr).
        let m = SnortMLModule::new();
        assert!(m.base.is_table());
        assert_eq!(m.get_gid(), SNORT_ML_GID);
        assert_eq!(m.get_usage(), crate::codecs::codec_module::C_USAGE_INSPECT);
    }

    #[test]
    fn get_config_returns_copy() {
        let mut m = SnortMLModule::new();
        m.conf.uri_depth = 100;
        let c = m.get_config();
        assert_eq!(c.uri_depth, 100);
        // the ground returns a const ref; the Rust twin a copy (D-c)
    }
}