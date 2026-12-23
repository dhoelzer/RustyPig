// normalize_impls.rs — Phase 3 unit 15 — normalize.cc pure-config subset.
//
// Ground: network_inspectors/normalize/normalize.cc 351 L / 10,044 B /
// md5 6917601763e37eb63e572fc43cd92fdd.
// Header: normalize.h 77 L / 3,270 B / md5 ccf0767bd47b4ecfb76de9f3103198fa.
//
// ADDITIVE module (same posture as unit 14 norm_module_impls.rs): the four
// ANY macros (h:70-:74) are unrepresentable in the landed norm_flags module
// (normalize.rs:14-:70, which pins the 23 enum constants only), so they ride
// HERE; the print helpers are landed as pure config->String faces because the
// ground logs through ConfigLogger (no global LogEngine accessor in Rust —
// same wall as unit 13 binder get_profile / unit 14 get_pegs).
//
// DEFERRED (documented wiki deviations):
//   * print_* ConfigLogger::log_flag/log_list sinks (cc :50, :74, :77, :84,
//     :102, :106, :153, :203) — Rust print_* return the composed String.
//   * get_network_policy() global (cc :66-:68, :92-:95, :231) — Rust
//     policy.rs:1020 `get_network_policy() -> Option<usize>` has no global
//     NetworkPolicy pointer; print_ip4/print_ip6 take `Option<&NetworkPolicy>`
//     and Normalizer::configure takes `&mut NetworkPolicy` by parameter.
//   * Norm_SetConfig(&config) inside configure (cc :247) — blocked: no
//     PacketManager::proto_idx seat and no normalizers[] function-pointer
//     array (norm.rs:16 marks it unimplemented).
//   * Normalize_IsEnabled/Normalize_GetMode t_flags global reads (cc :254,
//     :266) — landed as pure (t_flags, policy_mode, normal_mask) faces; the
//     thread-local seat rides BELOW so tests can drive it deterministically.

use crate::main::policy::{NetworkPolicy, PolicyMode};
use crate::network_inspectors::normalize::normalize::norm_flags::*;
use crate::network_inspectors::normalize::normalize::NormMode;
use crate::network_inspectors::normalize::norm::{norm_is_enabled, norm_enable, NormalizerConfig};

/// ground: `#define NORM_IP4_ANY (0xFF)` (normalize.h:70).
pub const NORM_IP4_ANY: u32 = 0xFF;
/// ground: `#define NORM_IP6_ANY (NORM_IP6_BASE | NORM_IP6_TTL)` (normalize.h:71).
pub const NORM_IP6_ANY: u32 = NORM_IP6_BASE | NORM_IP6_TTL;
/// ground: `#define NORM_TCP_ANY (0xFFFF000)` (normalize.h:72).
pub const NORM_TCP_ANY: u32 = 0x0FFF_F000;
/// ground: `#define NORM_TCP_TRIM_ANY (NORM_TCP_TRIM_SYN | NORM_TCP_TRIM_RST | \`
///           `NORM_TCP_TRIM_WIN | NORM_TCP_TRIM_MSS)` (normalize.h:73-:74).
pub const NORM_TCP_TRIM_ANY: u32 =
    NORM_TCP_TRIM_SYN | NORM_TCP_TRIM_RST | NORM_TCP_TRIM_WIN | NORM_TCP_TRIM_MSS;

// ground: `static THREAD_LOCAL uint32_t t_flags = 0;` (normalize.cc:38).
// Rust thread-local seat (the census counts STRING-HOLDERS, not this one);
// set/reset helpers so a twin can drive Normalize_IsEnabled deterministically.
thread_local! {
    pub static T_FLAGS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// ground: `t_flags = NORM_ALL;` (normalize.cc:317, normalize() api leg —
/// the no_tinit leg is DEFERRED: it needs the SFDAQ seat).
pub fn set_t_flags(flags: u32) {
    T_FLAGS.with(|t| t.set(flags));
}

/// ground: `t_flags &= ~NORM_IP4_TRIM;` (normalize.cc:320).
pub fn clear_t_flags(flags: u32) {
    T_FLAGS.with(|t| t.set(t.get() & !flags));
}

/// ground: `static inline std::string to_str(bool flag)` (normalize.cc:43-:46).
fn to_str(flag: bool) -> &'static str {
    if flag { "enabled" } else { "disabled" }
}

/// ground: `static void print_ip4(const NormalizerConfig* nc)` (normalize.cc:48-:74)
/// minus the two ConfigLogger::log_flag/log_list sinks (cc :51, :73).
/// Returns `None` when ip4 is disabled (the cc :53-:54 early return); the
/// `Some(String)` face is the cc :56-:71 composed opts, matching ground
/// log_list("ip4", opts) exactly.
pub fn print_ip4(nc: &NormalizerConfig, policy: Option<&NetworkPolicy>) -> Option<String> {
    let ip4 = norm_is_enabled(nc, NORM_IP4_ANY);
    if !ip4 {
        return None;
    }

    let mut opts = String::new();
    opts += "{ base = ";
    opts += to_str(norm_is_enabled(nc, NORM_IP4_BASE));
    opts += ", df = ";
    opts += to_str(norm_is_enabled(nc, NORM_IP4_DF));
    opts += ", rf = ";
    opts += to_str(norm_is_enabled(nc, NORM_IP4_RF));
    opts += ", tos = ";
    opts += to_str(norm_is_enabled(nc, NORM_IP4_TOS));
    opts += ", trim = ";
    opts += to_str(norm_is_enabled(nc, NORM_IP4_TRIM));
    opts += ", ttl = ";
    opts += to_str(norm_is_enabled(nc, NORM_IP4_TTL));

    if norm_is_enabled(nc, NORM_IP4_TTL) {
        // ground cc :66-:68 get_network_policy() — parameterized seat.
        if let Some(p) = policy {
            opts += ", min_ttl = ";
            opts += &p.min_ttl.to_string();
            opts += ", new_ttl = ";
            opts += &p.new_ttl.to_string();
        }
    }

    opts += " }";
    Some(opts)
}

/// ground: `static void print_icmp4(const NormalizerConfig* nc)` (normalize.cc:76-:79).
/// The single ConfigLogger::log_flag("icmp4", ...) sink becomes the return.
pub fn print_icmp4(nc: &NormalizerConfig) -> bool {
    norm_is_enabled(nc, NORM_ICMP4)
}

/// ground: `static void print_ip6(const NormalizerConfig* nc)` (normalize.cc:81-:102)
/// minus the ConfigLogger sinks (cc :84, :102).
pub fn print_ip6(nc: &NormalizerConfig, policy: Option<&NetworkPolicy>) -> Option<String> {
    let ip6 = norm_is_enabled(nc, NORM_IP6_ANY);
    if !ip6 {
        return None;
    }

    let mut opts = String::new();
    opts += "{ base = ";
    opts += to_str(norm_is_enabled(nc, NORM_IP6_BASE));

    if norm_is_enabled(nc, NORM_IP6_TTL) {
        if let Some(p) = policy {
            opts += ", min_ttl = ";
            opts += &p.min_ttl.to_string();
            opts += ", new_ttl = ";
            opts += &p.new_ttl.to_string();
        }
    }

    opts += " }";
    Some(opts)
}

/// ground: `static void print_icmp6(const NormalizerConfig* nc)` (normalize.cc:104-:107).
pub fn print_icmp6(nc: &NormalizerConfig) -> bool {
    norm_is_enabled(nc, NORM_ICMP6)
}

/// ground: `static std::string get_allowed_names(const NormalizerConfig* config)`
/// (normalize.cc:109-:132). Verbatim option-code map; note ground's leading
/// "sack" has NO leading space (cc :112) while every later name does.
pub fn get_allowed_names(config: &NormalizerConfig) -> String {
    use crate::network_inspectors::normalize::norm::norm_tcp_is_optional;
    let mut names = String::new();
    if norm_tcp_is_optional(config, 4) || norm_tcp_is_optional(config, 5) {
        names += "sack";
    }
    if norm_tcp_is_optional(config, 6) || norm_tcp_is_optional(config, 7) {
        names += " echo";
    }
    if norm_tcp_is_optional(config, 9) || norm_tcp_is_optional(config, 10) {
        names += " partial_order";
    }
    if norm_tcp_is_optional(config, 11)
        || norm_tcp_is_optional(config, 12)
        || norm_tcp_is_optional(config, 13)
    {
        names += " conn_count";
    }
    if norm_tcp_is_optional(config, 14) || norm_tcp_is_optional(config, 15) {
        names += " alt_checksum";
    }
    if norm_tcp_is_optional(config, 19) {
        names += " md5";
    }
    names
}

/// ground: `static std::string get_allowed_codes(const NormalizerConfig* nc)`
/// (normalize.cc:134-:149). The named_codes set (cc :136) is the twelve
/// option codes already covered by get_allowed_names.
pub fn get_allowed_codes(nc: &NormalizerConfig) -> String {
    use crate::network_inspectors::normalize::norm::norm_tcp_is_optional;
    let mut codes = String::new();
    let named_codes = [4u8, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 19];

    for opt in 2..=255u16 {
        let opt = opt as u8;
        if norm_tcp_is_optional(nc, opt) && !named_codes.contains(&opt) {
            codes += &opt.to_string();
            codes += ", ";
        }
    }

    // ground cc :145-:146: erase the trailing ", " (two chars).
    if codes.len() >= 2 {
        codes.truncate(codes.len() - 2);
    }

    codes
}

/// ground: `static void print_tcp(const NormalizerConfig* nc)` (normalize.cc:151-:204)
/// minus the ConfigLogger sinks (cc :153, :203).
pub fn print_tcp(nc: &NormalizerConfig) -> Option<String> {
    let tcp = norm_is_enabled(nc, NORM_TCP_ANY);
    if !tcp {
        return None;
    }

    let mut opts = String::new();

    opts += "{ ecn = ";
    if norm_is_enabled(nc, NORM_TCP_ECN_PKT) {
        opts += "packet";
    } else if norm_is_enabled(nc, NORM_TCP_ECN_STR) {
        opts += "stream";
    } else {
        opts += to_str(false);
    }

    opts += ", block = ";
    opts += to_str(norm_is_enabled(nc, NORM_TCP_BLOCK));
    opts += ", rsv = ";
    opts += to_str(norm_is_enabled(nc, NORM_TCP_RSV));
    opts += ", pad = ";
    opts += to_str(norm_is_enabled(nc, NORM_TCP_PAD));
    opts += ", req_urg = ";
    opts += to_str(norm_is_enabled(nc, NORM_TCP_REQ_URG));
    opts += ", req_pay = ";
    opts += to_str(norm_is_enabled(nc, NORM_TCP_REQ_PAY));
    opts += ", req_urp = ";
    opts += to_str(norm_is_enabled(nc, NORM_TCP_REQ_URP));
    opts += ", urp = ";
    opts += to_str(norm_is_enabled(nc, NORM_TCP_URP));
    opts += ", ips = ";
    opts += to_str(norm_is_enabled(nc, NORM_TCP_IPS));

    let names = get_allowed_names(nc);
    let codes = get_allowed_codes(nc);

    if !names.is_empty() {
        opts += ", allow_names = { ";
        opts += &names;
        opts += " }";
    }

    if !codes.is_empty() {
        opts += ", allow_codes = { ";
        opts += &codes;
        opts += " }";
    }

    if norm_is_enabled(nc, NORM_TCP_TRIM_ANY) {
        opts += ", trim_syn = ";
        opts += to_str(norm_is_enabled(nc, NORM_TCP_TRIM_SYN));
        opts += ", trim_rst = ";
        opts += to_str(norm_is_enabled(nc, NORM_TCP_TRIM_RST));
        opts += ", trim_win = ";
        opts += to_str(norm_is_enabled(nc, NORM_TCP_TRIM_WIN));
        opts += ", trim_mss = ";
        opts += to_str(norm_is_enabled(nc, NORM_TCP_TRIM_MSS));
    } else {
        opts += ", trim = ";
        opts += to_str(false);
    }

    opts += " }";
    Some(opts)
}

/// ground: `class Normalizer : public Inspector` (normalize.cc:206-:217) —
/// the Inspector vtable seat NEVER landed in Rust (same wall as unit 13
/// binder.cc:485), so this lands as a plain struct with the two config faces
/// (ctor cc :219-:220, configure cc :226-:248). show (cc :276-:283) and eval
/// (cc :285-:292) are DEFERRED: show needs the print sinks, eval needs the
/// Packet seat + Profile/norm_perf_stats (no Rust seat).
pub struct Normalizer {
    pub config: NormalizerConfig,
}

/// ground: `Normalizer::Normalizer(const NormalizerConfig& nc) : config(nc)`
/// (normalize.cc:219-:220). Ground copies the 36-byte struct; Rust has no
/// Copy/Clone on NormalizerConfig, so the ctor copies field-by-field.
pub fn copy_normalizer_config(nc: &NormalizerConfig) -> NormalizerConfig {
    NormalizerConfig {
        normalizer_flags: nc.normalizer_flags,
        normalizer_options: nc.normalizer_options,
    }
}

impl Normalizer {
    /// ground: `Normalizer::Normalizer(const NormalizerConfig& nc) : config(nc)`
    /// (normalize.cc:219-:220).
    pub fn new(nc: &NormalizerConfig) -> Self {
        Self { config: copy_normalizer_config(nc) }
    }

    /// ground: `bool Normalizer::configure(SnortConfig*)` (normalize.cc:226-:248)
    /// minus the Norm_SetConfig call (cc :246, DEFERRED — no proto_idx seat).
    /// `policy` is the get_network_policy() seat (cc :230) passed by parameter.
    pub fn configure(&mut self, policy: &mut NetworkPolicy) -> bool {
        // ground cc :233-:234
        if policy.new_ttl != 0 && policy.new_ttl < policy.min_ttl {
            policy.new_ttl = policy.min_ttl;
        }

        // ground cc :235-:242
        if policy.new_ttl > 1 && policy.new_ttl >= policy.min_ttl {
            if norm_is_enabled(&self.config, NORM_IP4_BASE) {
                norm_enable(&mut self.config, NORM_IP4_TTL);
            }
            if norm_is_enabled(&self.config, NORM_IP6_BASE) {
                norm_enable(&mut self.config, NORM_IP6_TTL);
            }
        }

        // ground cc :244
        policy.normal_mask = self.config.normalizer_flags;

        // ground cc :247 Norm_SetConfig(&config) — DEFERRED (no proto_idx seat).
        true
    }
}

/// ground: `bool Normalize_IsEnabled(NormFlags nf)` (normalize.cc:252-:262).
/// The three global reads (t_flags cc :254, get_inspection_policy() cc :257,
/// get_network_policy() cc :260) become parameters — no Rust globals.
pub fn normalize_is_enabled_with(
    t_flags: u32,
    policy_mode: PolicyMode,
    normal_mask: u32,
    nf: u32,
) -> bool {
    if t_flags & nf == 0 {
        return false;
    }
    if policy_mode != PolicyMode::Inline {
        return false;
    }
    normal_mask & nf != 0
}

/// ground: `NormMode Normalize_GetMode(NormFlags nf)` (normalize.cc:264-:274).
pub fn normalize_get_mode_with(
    t_flags: u32,
    policy_mode: PolicyMode,
    normal_mask: u32,
    nf: u32,
) -> NormMode {
    if normalize_is_enabled_with(t_flags, policy_mode, normal_mask, nf) {
        if policy_mode == PolicyMode::Inline {
            return NormMode::On;
        }
    }
    NormMode::Test
}

// ============================================================================
// Class A inspector campaign task 6 — the no_api registration record
// + record->BaseApi bridge + 'static nin storage + load face
// (ground normalize.cc:323-:351; the binder.rs:615-:705 template)
// ============================================================================

// Imports for the registration record (binder.rs:41-:47 precedent).
use crate::file_api::file_inspect::{
    API_OPTIONS, API_RESERVED, INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API, PT_INSPECTOR,
    InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType};
use crate::framework::decode_data::PROTO_BIT__ANY_IP;
use crate::framework::inspector::InspectorType;
// NORM_NAME/NORM_HELP ride the sibling norm_module_impls.rs:34/:37
// (norm_module.h:27-:28) — imported, never redefined.
use super::norm_module_impls::{NORM_HELP, NORM_NAME};

/// cc:323-:349 — `static const InspectApi no_api = { ... };` as the
/// landed 20-field data record: fn-pointer slots become presence bools,
/// `sizeof(InspectApi)` stays the 152 probe pin, the null faces ride
/// None/""/false (the registration-only law). NOTE the features seat is
/// API_RESERVED (cc:330, 0). The wrinkle vs the binder/perf_monitor
/// records: no_api carries NON-NULL no_tinit (cc:343), no_ctor (cc:345)
/// and no_dtor (cc:346) — so tinit/ctor/dtor ride true, the rest false.
/// The `mod_ctor`/`mod_dtor` module slots (cc:334-:335) carry no Rust
/// counterpart (R3) — documented, absent (the file_inspect.rs:484 law).
pub const NO_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR, // cc:326
    size: PROBE_SIZEOF_INSPECT_API, // cc:327 sizeof(InspectApi) -> 152 probe pin
    api_version: INSAPI_VERSION, // cc:328
    version: 0, // cc:329
    features: API_RESERVED, // cc:330 (API_RESERVED = 0)
    options: API_OPTIONS, // cc:331
    name: NORM_NAME, // cc:332 ("normalizer", norm_module.h:27)
    help: NORM_HELP, // cc:333 (norm_module.h:28)
    itype: InspectorType::Packet as u32, // cc:337 IT_PACKET (inspector.h:248)
    proto_bits: PROTO_BIT__ANY_IP, // cc:338 (decode_data.rs:76)
    buffers: None, // cc:339 nullptr
    service: "", // cc:340 nullptr -> ""
    pinit: false, // cc:341 nullptr
    pterm: false, // cc:342 nullptr
    tinit: true, // cc:343 no_tinit (NON-NULL fn pointer)
    tterm: false, // cc:344 nullptr
    ctor: true, // cc:345 no_ctor
    dtor: true, // cc:346 no_dtor
    ssn: false, // cc:347 nullptr
    reset: false, // cc:348 nullptr
};

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86; the
/// record's base prefix by construction of the C struct — ground no_api
/// base seat, cc:325-:336). Slot map: plugin_type=PT_INSPECTOR (cc:326),
/// size=the 152 probe pin (cc:327, never Rust size_of),
/// api_version=INSAPI_VERSION (cc:328), version (cc:329),
/// features=API_RESERVED (cc:330), name=NORM_NAME (cc:332),
/// help=NORM_HELP (cc:333). options: the ground seat
/// `const char* options` (base_api.h:81) fed from API_OPTIONS (cc:331, a
/// 0 constant); the Rust record stores it as u32 (file_inspect.rs:492
/// `pub options: u32`), so the head face maps it to None — the load walk
/// never dereferences the C string (register_plugin plugin_manager.rs
/// reads name/type only).
pub const fn inspector_record_to_base_api(r: &InspectApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtInspector,
        size: r.size as u32,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // cc:331 API_OPTIONS=0 -> None (see doc above)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// cc:351 `const BaseApi* nin_normalize = &no_api.base;` as 'static
/// storage: PluginManager stores the api pointer long-term
/// (plugin_manager.rs:962 `api as *const BaseApi as *const c_void` into
/// the plug map), so the load face must point at 'static storage, not a
/// call-local Vec (a stack Vec would dangle in the map). ONE real entry;
/// the ground bare pointer carries no terminator (the 19p posture).
static NIN_NORMALIZE_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&NO_API)];

/// The load face: `&[&BaseApi]` — the single cc:351 `&no_api.base`
/// head. The ground nin_normalize is a BARE POINTER (cc:351), but the
/// port's load_plugins takes a slice, so this rides a 1-element slice.
static NIN_NORMALIZE_REFS: [&'static BaseApi; 1] = [&NIN_NORMALIZE_STORAGE[0]];

/// cc:351 nin_normalize as the loader consumes it —
/// network_inspectors.cc:49-:55 the network_inspectors[] array's second
/// head (cc:52 `nin_normalize,`), fed by cc:59
/// `PluginManager::load_plugins(network_inspectors);`. ONE real head; the
/// cc:54 nullptr terminator rides the slice length (the 19p posture).
pub fn nin_normalize_api_refs() -> &'static [&'static BaseApi] {
    &NIN_NORMALIZE_REFS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_macro_values() {
        // h:70-:74
        assert_eq!(NORM_IP4_ANY, 0xFF);
        assert_eq!(NORM_IP6_ANY, 0x300); // 0x100 | 0x200
        assert_eq!(NORM_TCP_ANY, 0x0FFF_F000); // ground 0xFFFF000 (h:72)
        // ground h:73-:74: SYN|RST|WIN|MSS = 0x20000|0x40000|0x80000|0x100000
        assert_eq!(NORM_TCP_TRIM_ANY, 0x1E_0000);
    }

    #[test]
    fn to_str_faces() {
        assert_eq!(to_str(true), "enabled");
        assert_eq!(to_str(false), "disabled");
    }

    #[test]
    fn print_ip4_disabled_returns_none() {
        let nc = NormalizerConfig::new();
        assert!(print_ip4(&nc, None).is_none());
    }

    #[test]
    fn print_ip4_enabled_composes_opts() {
        let mut nc = NormalizerConfig::new();
        norm_enable(&mut nc, NORM_IP4_ANY);
        let s = print_ip4(&nc, None).unwrap();
        assert!(s.starts_with("{ base = enabled"));
        assert!(s.contains("ttl = enabled"));
        assert!(s.ends_with("}"));
        // no policy seat => no min_ttl/new_ttl segment (ground cc :66-:68)
        assert!(!s.contains("min_ttl"));
    }

    #[test]
    fn print_ip4_ttl_with_policy_seat() {
        let mut nc = NormalizerConfig::new();
        norm_enable(&mut nc, NORM_IP4_BASE | NORM_IP4_TTL);
        let mut p = NetworkPolicy::default();
        p.min_ttl = 3;
        p.new_ttl = 7;
        let s = print_ip4(&nc, Some(&p)).unwrap();
        assert!(s.contains("min_ttl = 3"));
        assert!(s.contains("new_ttl = 7"));
    }

    #[test]
    fn print_tcp_ecn_modes() {
        // disabled tcp => None (cc :151-:156 early return)
        let nc0 = NormalizerConfig::new();
        assert!(print_tcp(&nc0).is_none());

        // tcp on WITHOUT any ecn bit => "disabled" (ground cc :161-:167;
        // note NORM_TCP_ANY = 0x0FFF_F000 INCLUDES bit 12 = ECN_PKT, so
        // ground's ANY-enable also prints "packet" — matched below).
        let mut nc = NormalizerConfig::new();
        norm_enable(&mut nc, NORM_TCP_BLOCK);
        let s = print_tcp(&nc).unwrap();
        assert!(s.contains("{ ecn = disabled"));

        let mut nc2 = NormalizerConfig::new();
        norm_enable(&mut nc2, NORM_TCP_ANY);
        assert!(print_tcp(&nc2).unwrap().contains("{ ecn = packet"));

        let mut nc3 = NormalizerConfig::new();
        norm_enable(&mut nc3, NORM_TCP_BLOCK | NORM_TCP_ECN_STR);
        assert!(print_tcp(&nc3).unwrap().contains("{ ecn = stream"));
    }

    #[test]
    fn allowed_names_and_codes_roundtrip() {
        // set the six named option pairs + one unnamed code (ground
        // allow_names cc :33-:66 option codes).
        let mut nc = NormalizerConfig::new();
        for opt in [4u8, 6, 9, 11, 14, 19, 33] {
            crate::network_inspectors::normalize::norm::norm_tcp_pass_option(&mut nc, opt);
        }
        let names = get_allowed_names(&nc);
        assert_eq!(names, "sack echo partial_order conn_count alt_checksum md5");
        // 33 is unnamed => appears in codes with ", " join, trailing erased.
        assert_eq!(get_allowed_codes(&nc), "33");
    }

    #[test]
    fn configure_ttl_clamp_and_mask() {
        let mut nc = NormalizerConfig::new();
        norm_enable(&mut nc, NORM_IP4_BASE | NORM_IP6_BASE);
        let mut n = Normalizer::new(&nc);
        let mut p = NetworkPolicy::default();
        p.new_ttl = 0; // clamp branch needs new_ttl != 0 first
        p.min_ttl = 1;
        assert!(n.configure(&mut p));
        // new_ttl 0 stays 0 (cc :232 guard), mask gets the flags (cc :244)
        assert_eq!(p.new_ttl, 0);
        assert_eq!(p.normal_mask, NORM_IP4_BASE | NORM_IP6_BASE);
        // new_ttl 0 => no TTL promotion (cc :236 guard)
        assert!(!norm_is_enabled(&n.config, NORM_IP4_TTL));

        // second round: new_ttl 5 > 1 => TTL legs promote (cc :235-:242)
        let mut p2 = NetworkPolicy::default();
        p2.new_ttl = 5;
        p2.min_ttl = 1;
        assert!(n.configure(&mut p2));
        assert!(norm_is_enabled(&n.config, NORM_IP4_TTL));
        assert!(norm_is_enabled(&n.config, NORM_IP6_TTL));
    }

    #[test]
    fn is_enabled_and_mode_gates() {
        let nf = NORM_IP4_BASE;
        // t_flags gate (cc :254-:255)
        assert!(!normalize_is_enabled_with(0, PolicyMode::Inline, 0xFF, nf));
        // policy mode gate (cc :257-:258)
        assert!(!normalize_is_enabled_with(0xFF, PolicyMode::Passive, 0xFF, nf));
        // normal_mask gate (cc :260-:261)
        assert!(!normalize_is_enabled_with(0xFF, PolicyMode::Inline, 0, nf));
        // all three pass
        assert!(normalize_is_enabled_with(0xFF, PolicyMode::Inline, 0xFF, nf));
        // mode face (cc :264-:274)
        assert_eq!(
            normalize_get_mode_with(0xFF, PolicyMode::Inline, 0xFF, nf),
            NormMode::On
        );
        assert_eq!(
            normalize_get_mode_with(0xFF, PolicyMode::InlineTest, 0xFF, nf),
            NormMode::Test
        );
    }
}