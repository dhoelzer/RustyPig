//! extractor-config twin — extractor config-structs unit for the
//! network_inspectors/extractor config faces.
//! Ground (READ-ONLY, re-measured at test time):
//!   network_inspectors/extractor/extractor.h
//!     137 L / 3896 B / md5 8679447f41e0905351f0e23ad124e3e3
//!   network_inspectors/extractor/extractor_rate_filter.h
//!     44 L / 1440 B / md5 c5bdb476dc3dff5004a44aeb3d1fce96
//!   network_inspectors/extractor/extractor.cc (the clear() body, cc:97-:104)
//!     406 L / 11075 B / md5 ba156010d6027e2a3b44c920fa196010
//!
//! House convention: the std-only MD5 block below is spliced verbatim
//! from tests/extractor_enums_parity_test.rs (the house-md5 law: no md5
//! crate, the twins carry their own helper).
//!
//! Landing identity pin (post-write measurement):
//!   src/network_inspectors/extractor/extractor_config.rs
//!     205 L / 8898 B / md5 b465af872132b2041e006035510c82b4
//!   src/network_inspectors/extractor/extractor_rate_filter.rs
//!     43 L / 1646 B / md5 a297273399a554abe9ed1c3accf08e22

use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn read(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
}

fn md5_hex(bytes: &[u8]) -> String {
    // house std-only MD5 (no md5 crate; the house-md5 law)
    fn md5_rust(input: &[u8]) -> [u8; 16] {
        let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
        let mut msg = input.to_vec();
        let bit_len = (msg.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        for chunk in msg.chunks(64) {
            let mut m = [0u32; 16];
            for i in 0..16 {
                m[i] = u32::from_le_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                b = b
                    .wrapping_add(
                        a
                            .wrapping_add(f)
                            .wrapping_add(K[i])
                            .wrapping_add(m[g])
                            .rotate_left(S[i]),
                    );
                a = tmp;
            }
            s[0] = s[0].wrapping_add(a);
            s[1] = s[1].wrapping_add(b);
            s[2] = s[2].wrapping_add(c);
            s[3] = s[3].wrapping_add(d);
        }
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
        }
        out
    }
    md5_rust(bytes)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

const GROUND_H_REL: &str = "network_inspectors/extractor/extractor.h";
const GROUND_RF_REL: &str = "network_inspectors/extractor/extractor_rate_filter.h";
const GROUND_CC_REL: &str = "network_inspectors/extractor/extractor.cc";
const GROUND_H_MD5: &str = "8679447f41e0905351f0e23ad124e3e3";
const GROUND_RF_MD5: &str = "c5bdb476dc3dff5004a44aeb3d1fce96";
const GROUND_CC_MD5: &str = "ba156010d6027e2a3b44c920fa196010";

const LANDING_CONFIG_REL: &str = "src/network_inspectors/extractor/extractor_config.rs";
const LANDING_RF_REL: &str = "src/network_inspectors/extractor/extractor_rate_filter.rs";
const LANDING_CONFIG_MD5: &str = "b465af872132b2041e006035510c82b4";
const LANDING_RF_MD5: &str = "4a66c9400e655c6fb32fd4c0ae946117";

// ---------------------------------------------------------------------
// Ground identity pins (bytes + lines + md5) — extractor.h,
// extractor_rate_filter.h, extractor.cc (the clear() body source).
// ---------------------------------------------------------------------

#[test]
fn ground_identity_pins() {
    let base_str = format!("{}/src", ground_base());
    let base = Path::new(&base_str);

    // extractor.h — 137 L / 3896 B / md5 8679447f41e0905351f0e23ad124e3e3
    let b = read(&base.join(GROUND_H_REL));
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 137);
    assert_eq!(b.len(), 3896);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), GROUND_H_MD5, "ground extractor.h md5");
    let s = String::from_utf8_lossy(&b);
    // the config faces ride verbatim in the ground (h:39-:78)
    assert!(s.contains("class ServiceConfig"), "ServiceConfig class");
    assert!(s.contains("ServiceConfig() : service(ServiceType::ANY), tenant_id(0) {}"), "h:42 ctor");
    assert!(s.contains("struct ExtractorConfig"), "ExtractorConfig struct");
    assert!(s.contains("FormatType formatting = FormatType::CSV;"), "h:54 NSDMI");
    assert!(s.contains("TimeType time_formatting = TimeType::UNIX;"), "h:56 NSDMI");
    assert!(s.contains("bool pick_by_default = true;"), "h:57 NSDMI");
    assert!(s.contains("static const PegInfo extractor_pegs[]"), "h:61 peg table");
    assert!(s.contains("\"total events processed by extractor\""), "h:63 help verbatim");
    assert!(s.contains("struct ExtractorStats"), "h:67 stats struct");
    assert!(s.contains("extern THREAD_LOCAL ExtractorStats extractor_stats;"), "h:74 seat");
    assert!(s.contains("extern THREAD_LOCAL snort::ProfileStats extractor_perf_stats;"), "h:75 seat");

    // extractor_rate_filter.h — 44 L / 1440 B / md5 c5bdb476dc3dff5004a44aeb3d1fce96
    let b = read(&base.join(GROUND_RF_REL));
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 44);
    assert_eq!(b.len(), 1440);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), GROUND_RF_MD5, "ground extractor_rate_filter.h md5");
    let s = String::from_utf8_lossy(&b);
    // cc:31-:35 the SamplingConfig face rides verbatim
    assert!(s.contains("struct SamplingConfig"), "SamplingConfig struct");
    assert!(s.contains("uint32_t threshold = 25;"), "h:33 NSDMI");
    assert!(s.contains("uint32_t rate = 1000;"), "h:34 NSDMI");
    assert!(s.contains("uint32_t duration = 600;"), "h:35 NSDMI");

    // extractor.cc — 406 L / 11075 B / md5 ba156010d6027e2a3b44c920fa196010
    let b = read(&base.join(GROUND_CC_REL));
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 406);
    assert_eq!(b.len(), 11075);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), GROUND_CC_MD5, "ground extractor.cc md5");
    let s = String::from_utf8_lossy(&b);
    // cc:97-:104 the clear() body rides verbatim
    assert!(s.contains("void ServiceConfig::clear()"), "cc:97 clear face");
    assert!(s.contains("service = ServiceType::ANY;"), "cc:99");
    assert!(s.contains("sampling = SamplingConfig{ };"), "cc:103");
}

// ---------------------------------------------------------------------
// Landing identity pins — extractor_config.rs, extractor_rate_filter.rs
// ---------------------------------------------------------------------

#[test]
fn landing_identity_pins() {
    let base = Path::new("/opt/data/snort3-rust");

    // extractor_config.rs — 205 L / 8898 B / md5 b465af872132b2041e006035510c82b4
    let b = read(&base.join(LANDING_CONFIG_REL));
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 205);
    assert_eq!(b.len(), 8898);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), LANDING_CONFIG_MD5, "landing extractor_config.rs md5");

    // Re-pinned by orchestrator 2026-12-24 (unit 8 grew extractor_rate_filter.rs
    // from the 43 L stub to the full builtin rate-filter port, cc:38-:147).
    // extractor_rate_filter.rs — 391 L / 19066 B / md5
    // 4a66c9400e655c6fb32fd4c0ae946117 (the pre-unit-8 identity 43 L /
    // 1646 B / a297273399a554abe9ed1c3accf08e22 is stale).
    let b = read(&base.join(LANDING_RF_REL));
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 391);
    assert_eq!(b.len(), 19066);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), LANDING_RF_MD5, "landing extractor_rate_filter.rs md5");
}

// ---------------------------------------------------------------------
// SamplingConfig defaults — h:33-:35 (25 / 1000 / 600)
// ---------------------------------------------------------------------

#[test]
fn sampling_config_defaults() {
    use snort3::network_inspectors::extractor::extractor_rate_filter::SamplingConfig;
    let s = SamplingConfig::default();
    assert_eq!(s.threshold, 25);
    assert_eq!(s.rate, 1000);
    assert_eq!(s.duration, 600);
}

// ---------------------------------------------------------------------
// ServiceConfig — h:39-:50 default ctor face + cc:97-:104 clear() face
// ---------------------------------------------------------------------

#[test]
fn service_config_defaults_and_clear() {
    use snort3::network_inspectors::extractor::extractor_config::ServiceConfig;
    use snort3::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};

    // h:42 ctor: service(ANY) + tenant_id(0); h:47-:49 empty vecs +
    // default sampling (25/1000/600 via the sibling seat)
    let sc = ServiceConfig::new();
    assert_eq!(sc.service.value(), ServiceValue::Any);
    assert_eq!(sc.tenant_id, 0);
    assert!(sc.on_events.is_empty());
    assert!(sc.fields.is_empty());
    assert_eq!(sc.sampling.threshold, 25);
    assert_eq!(sc.sampling.rate, 1000);
    assert_eq!(sc.sampling.duration, 600);
    assert_eq!(ServiceConfig::default(), sc, "Default == new()");

    // cc:97-:104 clear(): reset to the default face (order-verbatim)
    let mut dirty = ServiceConfig {
        service: ServiceType::from_value(ServiceValue::Http),
        tenant_id: 7,
        on_events: vec!["one".to_string()],
        fields: vec!["two".to_string()],
        sampling: snort3::network_inspectors::extractor::extractor_rate_filter::SamplingConfig {
            threshold: 1,
            rate: 2,
            duration: 3,
        },
    };
    dirty.clear();
    assert_eq!(dirty, ServiceConfig::new(), "clear() == the default face");
    assert_eq!(dirty.service.value(), ServiceValue::Any);
    assert_eq!(dirty.tenant_id, 0);
    assert!(dirty.on_events.is_empty());
    assert!(dirty.fields.is_empty());
}

// ---------------------------------------------------------------------
// ExtractorConfig — h:52-:59 NSDMI face
// ---------------------------------------------------------------------

#[test]
fn extractor_config_defaults() {
    use snort3::network_inspectors::extractor::extractor_config::ExtractorConfig;
    use snort3::network_inspectors::extractor::extractor_enums::{
        FormatType, FormatValue, TimeType, TimeValue,
    };
    let cfg = ExtractorConfig::default();
    assert_eq!(cfg.formatting.value(), FormatValue::Csv); // h:54 CSV
    assert_eq!(cfg.output_conn, ""); // h:55 empty string
    assert_eq!(cfg.time_formatting.value(), TimeValue::Unix); // h:56 UNIX
    assert!(cfg.pick_by_default); // h:57 true
    assert!(cfg.protocols.is_empty()); // h:58 empty vec
    // the Default face is NOT the zero-value face: pick_by_default rides true
    assert_ne!(
        FormatType::default().value(),
        FormatType::from_value(FormatValue::Max).value()
    );
    assert_eq!(TimeType::default().c_str(), "unix");
}

// ---------------------------------------------------------------------
// EXTRACTOR_PEGS — h:61-:65 (sentinel omitted per the MEM_PEGS
// precedent; ONE row, total_events/Sum/verbatim help)
// ---------------------------------------------------------------------

#[test]
fn extractor_pegs_table() {
    use snort3::framework::counts::{CountType, PegInfo};
    use snort3::network_inspectors::extractor::extractor_config::EXTRACTOR_PEGS;
    assert_eq!(EXTRACTOR_PEGS.len(), 1, "the sentinel is omitted per house precedent");
    let peg: &PegInfo = &EXTRACTOR_PEGS[0];
    assert_eq!(peg.peg_type, CountType::Sum);
    assert_eq!(peg.name, "total_events");
    assert_eq!(peg.help, "total events processed by extractor");
}

// ---------------------------------------------------------------------
// ExtractorStats + the h:74-:75 thread-local seats
// ---------------------------------------------------------------------

#[test]
fn extractor_stats_and_thread_local_seats() {
    use snort3::network_inspectors::extractor::extractor_config::{
        extractor_perf_stats_snapshot, extractor_stats_snapshot, extractor_stats_with,
        ExtractorStats,
    };
    // the record face: one PegCount slot, zero-init Default
    let zero = ExtractorStats::default();
    assert_eq!(zero.total_events, 0);

    // the seat read face: zero at first access (the C++ zero-init
    // definition posture)
    assert_eq!(extractor_stats_snapshot().total_events, 0);

    // the seat write face: the C++ `extractor_stats.total_events++`
    // legs ride the closure face
    extractor_stats_with(|s| s.total_events += 1);
    assert_eq!(extractor_stats_snapshot().total_events, 1);

    // the ProfileStats seat: zeroed default (profiler_defs.rs:78)
    let ps = extractor_perf_stats_snapshot();
    assert!(ps.time.is_null());
    assert!(ps.memory.is_null());
}
