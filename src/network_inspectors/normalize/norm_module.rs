// norm_module.rs — U79 (row 502): NormalizeModule class face.
// Ground: network_inspectors/normalize/norm_module.h 65 L / 2307 B / md5 0cd73e8800aee47d3c8a8c1502871533
//         network_inspectors/normalize/norm_module.cc 387 L / md5 05852a66fbb36f05a28511c5af9b1efb
//
// Unit 14 (norm_module_impls.rs, row 1051) landed the pure-config statics:
//   NORM_NAME / NORM_HELP / NORM_IP4_PARAMS / NORM_TCP_PARAMS / S_PARAMS /
//   allow_names / allow_codes / set_ip4 / set_tcp / set_value / begin / get_config.
// This unit lands the CLASS FACE that Unit 14 deferred: the NormalizeModule
// struct (ground h :32-:61), its ctor (cc :199-:203), and the set/begin/
// get_profile/get_pegs/get_counts/get_config/get_usage virtuals. The statics
// are NOT forked — every config leg delegates to norm_module_impls (one-home).
//
// Deviations (each cited in-line):
//   (a) get_profile -> false. Ground h :41 `ProfileStats* get_profile()`
//       returns &norm_perf_stats (h :30 extern THREAD_LOCAL). The profiler
//       layer is unported (ProfileStats is a raw-pointer fold,
//       profiler_defs.rs:59-65), so the null posture rides the ModuleVirt
//       trait face (module.rs:215-220: TRUE == non-null, base nullptr).
//   (b) get_pegs -> Some(&NORM_NAMES). Ground cc :367-:384 lazily builds the
//       static test_text/test_pegs vectors (cc :196-:197) by prefixing
//       "test_"/"test " to each norm_names entry; those C++ vectors have no
//       Rust seat. The read face rides the landed norm_names table
//       (norm_stats.rs:69) — the same posture as the arp_spoof/binder
//       module faces.
//   (c) get_counts -> None. Ground cc :386-:387 returns (PegCount*)norm_stats
//       (norm_stats.h:67 extern THREAD_LOCAL). The Rust seat is a
//       RefCell-encapsulated thread-local (norm_stats.rs:103-107); a raw
//       &mut [PegCount] borrow cannot outlive the call as a &mut slice, so
//       the None default (module.rs:196-206) rides.
//   (d) set/begin write faces are inherent (&mut self) — the ModuleVirt
//       trait faces are &self (module.rs:141/:153); the mutating legs ride
//       the inherent methods (ROW-41 law).
//   (e) get_usage -> C_USAGE_CONTEXT (== 1). Ground h :49-:50
//       `Usage get_usage() { return CONTEXT; }` (module.h:216 enum Usage).
//       This equals the ModuleVirt base default (module.rs:261-263), so the
//       trait default already carries it; the explicit override is kept for
//       the ground cite.
//   (f) ctor: ground cc :199-:203 Module(NORM_NAME, NORM_HELP, s_params) +
//       memset(&config, 0, sizeof(config)). Rust: Module::new_params +
//       NormalizerConfig::new() (norm.rs:20 — the zero seat; the struct has
//       no Default impl).
//   (g) set_value/begin take &mut Value / &str — the SnortConfig seat the
//       ground set/begin carry is unported (impls header :24-:25).

use crate::framework::counts::{PegCount, PegInfo};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::value::Value;
use crate::network_inspectors::normalize::norm::NormalizerConfig;
use crate::network_inspectors::normalize::norm_module_impls::{
    self, NORM_HELP, NORM_NAME, S_PARAMS,
};
use crate::network_inspectors::normalize::norm_stats::NORM_NAMES;

/// ground h :32 `class NormalizeModule : public snort::Module` — the
/// embedded base (cc :199-:203 `Module(NORM_NAME, NORM_HELP, s_params)`).
pub struct NormalizeModule {
    /// the snort::Module base, params = s_params (cc :167-:185).
    pub base: Module,
    /// ground h :58 `NormalizerConfig config;` — the owned config seat
    /// (cc :202 `memset(&config, 0, sizeof(config))`).
    pub config: NormalizerConfig,
}

impl NormalizeModule {
    /// ground cc :199-:203 ctor: `NormalizeModule() :
    /// Module(NORM_NAME, NORM_HELP, s_params) { memset(&config, 0,
    /// sizeof(config)); }`. is_list = false (the normalizer is a table, not
    /// a list — s_params is the table param set, cc :167-:185).
    pub fn new() -> Self {
        NormalizeModule {
            // deviation (f): new_params carries NORM_NAME / NORM_HELP / s_params.
            base: Module::new_params(NORM_NAME, NORM_HELP, Some(&S_PARAMS), false),
            // deviation (f): NormalizerConfig::new() == the memset-zero seat.
            config: NormalizerConfig::new(),
        }
    }

    /// ground cc :308-:329 `bool NormalizeModule::set(const char* fqn,
    /// Value& v, SnortConfig* sc)` — the mutating write face. Delegates to
    /// the landed norm_module_impls::set_value (one-home; deviation (g) —
    /// the SnortConfig seat is unported). ROW-41 law: this inherent
    /// (&mut self) face is the mutator; the ModuleVirt trait set (&self)
    /// is never the write path.
    pub fn set(&mut self, fqn: &str, v: &mut Value) -> bool {
        norm_module_impls::set_value(&mut self.config, fqn, v)
    }

    /// ground cc :331-:346 `bool NormalizeModule::begin(const char* fqn,
    /// int, SnortConfig*)` — the mutating begin face. Delegates to the
    /// landed norm_module_impls::begin (one-home). ROW-41 law: inherent
    /// (&mut self) face.
    pub fn begin(&mut self, fqn: &str) -> bool {
        norm_module_impls::begin(&mut self.config, fqn)
    }

    /// ground h :45-:46 `const NormalizerConfig* get_config() { return
    /// &config; }` — one-home delegate to norm_module_impls::get_config.
    pub fn get_config(&self) -> &NormalizerConfig {
        norm_module_impls::get_config(&self.config)
    }
}

impl ModuleVirt for NormalizeModule {
    /// ground h :42 `const PegInfo* get_pegs() const override;`
    /// (cc :367-:384). Deviation (b): the ground lazily builds the
    /// test_text/test_pegs static vectors (cc :196-:197); the Rust read
    /// face rides the landed norm_names table (norm_stats.rs:69).
    fn get_pegs(&self) -> Option<&'static [PegInfo]> {
        Some(&NORM_NAMES)
    }

    /// ground h :43 `PegCount* get_counts() const override;`
    /// (cc :386-:387). Deviation (c): the Rust NORM_STATS seat is a
    /// RefCell-encapsulated thread-local (norm_stats.rs:103-107); the None
    /// default (module.rs:196-206) rides.
    fn get_counts(&mut self) -> Option<&mut [PegCount]> {
        None
    }

    /// ground h :41 `ProfileStats* get_profile() const override;`
    /// (cc :214-:215 `return &norm_perf_stats`). Deviation (a): the
    /// profiler layer is unported; the null posture rides the trait face.
    fn get_profile(&self) -> bool {
        false
    }

    /// ground h :49-:50 `Usage get_usage() const override { return
    /// CONTEXT; }` (module.h:216 enum Usage). Deviation (e): equals the
    /// ModuleVirt base default (module.rs:261-263); kept for the ground cite.
    fn get_usage(&self) -> u32 {
        crate::codecs::codec_module::C_USAGE_CONTEXT
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::parameter::{Parameter, Type};
    use crate::network_inspectors::normalize::normalize::norm_flags::*;

    /// TWIN VALUE-PARAM LAW: bind a Parameter or Value::is() fails
    /// (value.rs:181-183).
    fn v_bool(param_name: &str, b: bool) -> Value {
        let mut v = Value::from_bool(b);
        let name: &'static str = Box::leak(param_name.to_string().into_boxed_str());
        let p: &'static Parameter = Box::leak(Box::new(Parameter {
            name: Some(name),
            ptype: Type::PtBool,
            deflt: None,
        }));
        v.set_param(p);
        v
    }

    #[test]
    fn ctor_base_name_and_config_zero() {
        // cc :199-:203 — Module(NORM_NAME, NORM_HELP, s_params) + memset.
        let m = NormalizeModule::new();
        assert_eq!(m.base.get_name(), Some(NORM_NAME));
        assert_eq!(m.base.get_help(), Some(NORM_HELP));
        // config starts zeroed (the memset seat).
        assert_eq!(m.config.normalizer_flags, 0);
        assert_eq!(m.config.normalizer_options, [0u8; 32]);
    }

    #[test]
    fn base_params_carry_s_params() {
        // the base carries the s_params table (cc :167-:185).
        let m = NormalizeModule::new();
        let p = m.base.get_parameters().expect("params");
        assert_eq!(p.len(), S_PARAMS.len());
        assert_eq!(p[0].name, Some("ip4"));
        assert_eq!(p[1].name, Some("tcp"));
        assert_eq!(p[2].name, Some("ip6"));
    }

    #[test]
    fn set_ip4_base_sets_flag() {
        // cc :217-:238 set_ip4 "base" -> NORM_IP4_BASE via the landed impls.
        // ROW-41 law: ModuleVirt is in scope, so the mutating set rides the
        // QUALIFIED inherent face (bare m.set() resolves to the trait
        // &self default, which no-ops).
        let mut m = NormalizeModule::new();
        let mut v = v_bool("base", true);
        assert!(NormalizeModule::set(&mut m, "normalizer.ip4.base", &mut v));
        assert!(m.config.normalizer_flags & NORM_IP4_BASE != 0);
    }

    #[test]
    fn set_tcp_base_sets_four() {
        // cc :240-:306 set_tcp "base" -> BLOCK/PAD/OPT/RSV. ROW-41 law as above.
        let mut m = NormalizeModule::new();
        let mut v = v_bool("base", true);
        assert!(NormalizeModule::set(&mut m, "normalizer.tcp.base", &mut v));
        assert!(m.config.normalizer_flags & NORM_TCP_BLOCK != 0);
        assert!(m.config.normalizer_flags & NORM_TCP_PAD != 0);
        assert!(m.config.normalizer_flags & NORM_TCP_OPT != 0);
        assert!(m.config.normalizer_flags & NORM_TCP_RSV != 0);
    }

    #[test]
    fn begin_fqn_arms() {
        // cc :331-:346 — normalizer.ip4 / normalizer.tcp arms.
        // ROW-41 law: ModuleVirt is in scope, so the mutating begin rides
        // the QUALIFIED inherent face (the bare m.begin() resolves to the
        // trait &self default).
        let mut m = NormalizeModule::new();
        assert!(NormalizeModule::begin(&mut m, "normalizer.ip4"));
        assert!(m.config.normalizer_flags & NORM_IP4_BASE != 0);
        let mut m2 = NormalizeModule::new();
        assert!(NormalizeModule::begin(&mut m2, "normalizer.tcp"));
        assert!(m2.config.normalizer_flags & NORM_TCP_BLOCK != 0);
    }

    #[test]
    fn get_config_one_home() {
        // h :45-:46 — get_config delegates to norm_module_impls::get_config.
        let m = NormalizeModule::new();
        let cfg = m.get_config();
        assert_eq!(cfg.normalizer_flags, m.config.normalizer_flags);
    }

    #[test]
    fn modulevirt_faces() {
        // deviations (a)(b)(c)(e).
        let m = NormalizeModule::new();
        // (b) get_pegs rides the norm_names table.
        assert!(m.get_pegs().is_some());
        // (a) get_profile null posture.
        assert!(!m.get_profile());
        // (e) get_usage == CONTEXT.
        assert_eq!(m.get_usage(), crate::codecs::codec_module::C_USAGE_CONTEXT);
        // (c) get_counts None.
        let mut m2 = NormalizeModule::new();
        assert!(m2.get_counts().is_none());
    }
}