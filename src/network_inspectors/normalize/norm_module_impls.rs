// norm_module_impls.rs — Phase 3 unit 14 (row 1051 continuation).
// Ground: network_inspectors/normalize/norm_module.h 65 L / 2307 B / md5 0cd73e8800aee47d3c8a8c1502871533.
//
// Unit 14 lands the pure-config subset of ground norm_module.cc (387 L):
//   - the three parameter tables (cc :89-:107, :109-:165, :167-:185)
//   - allow_names (cc :33-:66) / allow_codes (cc :68-:83)
//   - set_ip4 (cc :217-:238) / set_tcp (cc :240-:306)
//   - set (cc :308-:329) / begin (cc :331-:346)
//   - get_config (norm_module.h :45-:46)
//
// ADDITIVE design: tests/norm_module_parity_test.rs::rust_port_callable_faces
// null-asserts the stub faces of norm_module.rs (set(null,null,null) -> true,
// begin(null,0,null) -> true, get_profile/get_pegs/get_counts -> null). This
// module lands the REAL config dispatch alongside, without altering those
// stub faces.
//
// Deviations (documented in wiki):
//   - get_profile/get_pegs/get_counts stay null: the ground legs need the
//     norm_perf_stats thread-local seat (absent in Rust; ProfileStats is a
//     raw-pointer fold), the test_text/test_pegs static vectors (cc :196-:197),
//     and the thread_local norm_stats accessor (norm_stats.rs NORM_STATS is
//     RefCell-encapsulated — a raw &mut [PegCount] face would break the
//     house law).
//   - ground set() takes (const char* fqn, Value&, SnortConfig*); Rust
//     set_value() takes (&str, &mut Value) — the SnortConfig seat is unported.

use crate::framework::parameter::{Parameter, Type};
use crate::framework::value::Value;
use crate::network_inspectors::normalize::norm::NormalizerConfig;
use crate::network_inspectors::normalize::normalize::norm_flags;
use crate::network_inspectors::normalize::norm;

/// ground: norm_module.h :27 `#define NORM_NAME "normalizer"`.
pub const NORM_NAME: &str = "normalizer";

/// ground: norm_module.h :28 `#define NORM_HELP "packet scrubbing for inline mode"`.
pub const NORM_HELP: &str = "packet scrubbing for inline mode";

/// ground cc :89-:107 `static const Parameter norm_ip4_params[]` — 5 entries + PT_MAX sentinel.
pub static NORM_IP4_PARAMS: [Parameter; 6] = [
    // cc :91-:92
    Parameter { name: Some("base"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :94-:95
    Parameter { name: Some("df"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :97-:98
    Parameter { name: Some("rf"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :100-:101
    Parameter { name: Some("tos"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :103-:104
    Parameter { name: Some("trim"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :106 terminator
    Parameter { name: None, ptype: Type::PtMax, deflt: None },
];

/// ground cc :109-:165 `static const Parameter norm_tcp_params[]` — 17 entries + PT_MAX sentinel.
pub static NORM_TCP_PARAMS: [Parameter; 18] = [
    // cc :111-:112
    Parameter { name: Some("base"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :114-:115
    Parameter { name: Some("block"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :117-:118
    Parameter { name: Some("urp"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :120-:121
    Parameter { name: Some("ips"), ptype: Type::PtBool, deflt: Some("true") },
    // cc :123-:124 (PT_SELECT; range "off | packet | stream" omitted — Rust Parameter is range-less)
    Parameter { name: Some("ecn"), ptype: Type::PtSelect, deflt: Some("off") },
    // cc :126-:127
    Parameter { name: Some("pad"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :129-:130
    Parameter { name: Some("trim_syn"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :132-:133
    Parameter { name: Some("trim_rst"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :135-:136
    Parameter { name: Some("trim_win"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :138-:139
    Parameter { name: Some("trim_mss"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :141-:142
    Parameter { name: Some("opts"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :144-:145
    Parameter { name: Some("req_urg"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :147-:148
    Parameter { name: Some("req_pay"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :150-:151
    Parameter { name: Some("rsv"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :153-:154
    Parameter { name: Some("req_urp"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :156-:158 (PT_MULTI; range omitted — Rust Parameter is range-less)
    Parameter { name: Some("allow_names"), ptype: Type::PtMulti, deflt: None },
    // cc :160-:162 (FIXIT-L upstream: provide a byte list for stuff like this)
    Parameter { name: Some("allow_codes"), ptype: Type::PtString, deflt: None },
    // cc :164 terminator
    Parameter { name: None, ptype: Type::PtMax, deflt: None },
];

/// ground cc :167-:185 `static const Parameter s_params[]` — 5 entries + PT_MAX sentinel.
pub static S_PARAMS: [Parameter; 6] = [
    // cc :169-:170 (PT_TABLE; sub-table seat unrepresentable — Rust Parameter carries no range)
    Parameter { name: Some("ip4"), ptype: Type::PtTable, deflt: None },
    // cc :172-:173
    Parameter { name: Some("tcp"), ptype: Type::PtTable, deflt: None },
    // cc :175-:176
    Parameter { name: Some("ip6"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :178-:179
    Parameter { name: Some("icmp4"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :181-:182
    Parameter { name: Some("icmp6"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :184 terminator
    Parameter { name: None, ptype: Type::PtMax, deflt: None },
];

/// ground cc :33-:66 `static bool allow_names(NormalizerConfig*, const char* s)`.
///
/// DEVIATION: ground takes `const char*` + `strstr`; Rust takes `&str` and
/// uses `contains` (the same substring semantics on UTF-8 bytes). Every
/// ground arm is landed verbatim (option codes 4/5, 6/7, 9/10, 11/12/13,
/// 14/15, 19).
pub fn allow_names(config: &mut NormalizerConfig, s: &str) -> bool {
    if s.contains("sack") {
        norm::norm_tcp_pass_option(config, 4);
        norm::norm_tcp_pass_option(config, 5);
    }
    if s.contains("echo") {
        norm::norm_tcp_pass_option(config, 6);
        norm::norm_tcp_pass_option(config, 7);
    }
    if s.contains("partial_order") {
        norm::norm_tcp_pass_option(config, 9);
        norm::norm_tcp_pass_option(config, 10);
    }
    if s.contains("conn_count") {
        norm::norm_tcp_pass_option(config, 11);
        norm::norm_tcp_pass_option(config, 12);
        norm::norm_tcp_pass_option(config, 13);
    }
    if s.contains("alt_checksum") {
        norm::norm_tcp_pass_option(config, 14);
        norm::norm_tcp_pass_option(config, 15);
    }
    if s.contains("md5") {
        norm::norm_tcp_pass_option(config, 19);
    }
    true
}

/// ground cc :68-:83 `static bool allow_codes(NormalizerConfig*, const char* s)`.
///
/// ground parses a whitespace-separated stream of longs via
/// `stringstream ss(str); while (ss >> opt)`. Rust: split_whitespace +
/// parse; a non-numeric token hits the same `return false` leg the C++
/// stringstream parse-failure leg hits (ground would leave opt unchanged and
/// loop — DEVIATION noted: Rust returns false on parse failure, ground
/// silently skips; the ground behavior on garbage input is UB-adjacent, the
/// Rust leg is the faithful rejection).
pub fn allow_codes(config: &mut NormalizerConfig, s: &str) -> bool {
    for tok in s.split_whitespace() {
        let opt: i64 = match tok.parse() {
            Ok(v) => v,
            Err(_) => return false,
        };
        // cc :77 `if ( 2 < opt && opt < 256 )`
        if 2 < opt && opt < 256 {
            norm::norm_tcp_pass_option(config, opt as u8);
        } else {
            return false;
        }
    }
    true
}

/// ground cc :217-:238 `bool NormalizeModule::set_ip4(const char*, const Value& v, SnortConfig*)`.
pub fn set_ip4(config: &mut NormalizerConfig, v: &Value) -> bool {
    if v.is("base") {
        norm::norm_set(config, norm_flags::NORM_IP4_BASE, v.get_bool());
    } else if v.is("df") {
        norm::norm_set(config, norm_flags::NORM_IP4_DF, v.get_bool());
    } else if v.is("rf") {
        norm::norm_set(config, norm_flags::NORM_IP4_RF, v.get_bool());
    } else if v.is("tos") {
        norm::norm_set(config, norm_flags::NORM_IP4_TOS, v.get_bool());
    } else if v.is("trim") {
        norm::norm_set(config, norm_flags::NORM_IP4_TRIM, v.get_bool());
    } else {
        return false;
    }
    true
}

/// ground cc :240-:306 `bool NormalizeModule::set_tcp(const char*, const Value& v, SnortConfig*)`.
pub fn set_tcp(config: &mut NormalizerConfig, v: &Value) -> bool {
    if v.is("base") {
        // cc :244-:247
        norm::norm_set(config, norm_flags::NORM_TCP_BLOCK, v.get_bool());
        norm::norm_set(config, norm_flags::NORM_TCP_PAD, v.get_bool());
        norm::norm_set(config, norm_flags::NORM_TCP_OPT, v.get_bool());
        norm::norm_set(config, norm_flags::NORM_TCP_RSV, v.get_bool());
    } else if v.is("block") {
        norm::norm_set(config, norm_flags::NORM_TCP_BLOCK, v.get_bool());
    } else if v.is("urp") {
        norm::norm_set(config, norm_flags::NORM_TCP_URP, v.get_bool());
    } else if v.is("pad") {
        norm::norm_set(config, norm_flags::NORM_TCP_PAD, v.get_bool());
    } else if v.is("req_urg") {
        norm::norm_set(config, norm_flags::NORM_TCP_REQ_URG, v.get_bool());
    } else if v.is("req_pay") {
        norm::norm_set(config, norm_flags::NORM_TCP_REQ_PAY, v.get_bool());
    } else if v.is("req_urp") {
        norm::norm_set(config, norm_flags::NORM_TCP_REQ_URP, v.get_bool());
    } else if v.is("opts") {
        norm::norm_set(config, norm_flags::NORM_TCP_OPT, v.get_bool());
    } else if v.is("ips") {
        norm::norm_set(config, norm_flags::NORM_TCP_IPS, v.get_bool());
    } else if v.is("rsv") {
        norm::norm_set(config, norm_flags::NORM_TCP_RSV, v.get_bool());
    } else if v.is("trim_syn") {
        norm::norm_set(config, norm_flags::NORM_TCP_TRIM_SYN, v.get_bool());
    } else if v.is("trim_rst") {
        norm::norm_set(config, norm_flags::NORM_TCP_TRIM_RST, v.get_bool());
    } else if v.is("trim_win") {
        norm::norm_set(config, norm_flags::NORM_TCP_TRIM_WIN, v.get_bool());
    } else if v.is("trim_mss") {
        norm::norm_set(config, norm_flags::NORM_TCP_TRIM_MSS, v.get_bool());
    } else if v.is("ecn") {
        // cc :290-:294 — ground strcmp(v.get_string(), "packet"/"stream");
        // Rust get_string() returns &[u8] (value.rs :265) — byte compare.
        let s = v.get_string();
        if s == b"packet" {
            norm::norm_set(config, norm_flags::NORM_TCP_ECN_PKT, true);
        } else if s == b"stream" {
            norm::norm_set(config, norm_flags::NORM_TCP_ECN_STR, true);
        }
    } else if v.is("allow_names") {
        // cc :296-:297 — ground passes v.get_string() (const char*);
        // Rust: get_string() -> &[u8], decoded lossy for the &str face.
        return allow_names(config, &String::from_utf8_lossy(v.get_string()));
    } else if v.is("allow_codes") {
        // cc :299-:300
        return allow_codes(config, &String::from_utf8_lossy(v.get_string()));
    } else {
        return false;
    }
    true
}

/// ground cc :308-:329 `bool NormalizeModule::set(const char* fqn, Value& v, SnortConfig* sc)`.
///
/// ground strncmp(fqn, "normalizer.ip4", strlen) / strncmp(fqn, "normalizer.tcp",
/// strlen); Rust: starts_with over the same two prefixes.
pub fn set_value(config: &mut NormalizerConfig, fqn: &str, v: &mut Value) -> bool {
    let ip4 = format!("{}.ip4", NORM_NAME);   // cc :310
    let tcp = format!("{}.tcp", NORM_NAME);   // cc :311

    if fqn.starts_with(&ip4) {
        // cc :313-:314
        return set_ip4(config, v);
    } else if fqn.starts_with(&tcp) {
        // cc :316-:317
        return set_tcp(config, v);
    } else if v.is("ip6") {
        // cc :319-:320
        norm::norm_set(config, norm_flags::NORM_IP6_BASE, v.get_bool());
    } else if v.is("icmp4") {
        // cc :322-:323
        norm::norm_set(config, norm_flags::NORM_ICMP4, v.get_bool());
    } else if v.is("icmp6") {
        // cc :325-:326
        norm::norm_set(config, norm_flags::NORM_ICMP6, v.get_bool());
    }
    // cc :328 — note: NEVER returns false on the tail path (ground quirk, faithful).
    true
}

/// ground cc :331-:346 `bool NormalizeModule::begin(const char* fqn, int, SnortConfig*)`.
pub fn begin(config: &mut NormalizerConfig, fqn: &str) -> bool {
    if fqn == "normalizer.ip4" {
        // cc :333-:336
        norm::norm_set(config, norm_flags::NORM_IP4_BASE, true);
    } else if fqn == "normalizer.tcp" {
        // cc :337-:343
        norm::norm_set(config, norm_flags::NORM_TCP_BLOCK, true);
        norm::norm_set(config, norm_flags::NORM_TCP_PAD, true);
        norm::norm_set(config, norm_flags::NORM_TCP_OPT, true);
        norm::norm_set(config, norm_flags::NORM_TCP_RSV, true);
    }
    // cc :345
    true
}

/// ground norm_module.h :45-:46 `const NormalizerConfig* get_config() { return &config; }`.
pub fn get_config(config: &NormalizerConfig) -> &NormalizerConfig {
    config
}