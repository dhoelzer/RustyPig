//! Row 98 parity twin: service_inspectors/rpc_decode/rpc_module.{cc,h} ->
//! src/service_inspectors/rpc_decode/rpc_module.rs. Reads the ground at
//! RUNTIME (the row-61 law — never include_str! the ground); house
//! std-only MD5 block spliced from tests/norm_stats_parity_test.rs (the
//! house-md5 law).

use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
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

fn ground(rel: &str) -> Vec<u8> {
    let p = Path::new(ground_lit_1()).join(rel);
    read(&p)
}

const CC_REL: &str = "service_inspectors/rpc_decode/rpc_module.cc";
const H_REL: &str = "service_inspectors/rpc_decode/rpc_module.h";

/// the ground pair identity pins (re-measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_pair_identity() {
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    assert_eq!(cc.len(), 3185, "rpc_module.cc byte count");
    assert_eq!(cc.iter().filter(|b| **b == b'\n').count(), 90, "rpc_module.cc wc -l");
    assert!(cc.ends_with(b"\n"), "rpc_module.cc trailing newline");
    assert_eq!(
        md5_hex(&cc),
        "a78e884b67417de1b244c847c448eea4",
        "rpc_module.cc md5"
    );
    assert_eq!(h.len(), 2029, "rpc_module.h byte count");
    assert_eq!(h.iter().filter(|b| **b == b'\n').count(), 61, "rpc_module.h wc -l");
    assert!(h.ends_with(b"\n"), "rpc_module.h trailing newline");
    assert_eq!(
        md5_hex(&h),
        "7fc452bdba05e3ccd4e3253e6b8ae102",
        "rpc_module.h md5"
    );
}

/// cc:63-:64 the module name/help string defines.
#[test]
fn module_name_help() {
    use snort3::service_inspectors::rpc_decode::rpc_module::{RPC_DECODE_HELP, RPC_DECODE_NAME};
    assert_eq!(RPC_DECODE_NAME, "rpc_decode");
    assert_eq!(RPC_DECODE_HELP, "RPC inspector");
}

/// cc:29-:40 the six RPC rule message strings VERBATIM.
#[test]
fn rule_strings_verbatim() {
    use snort3::service_inspectors::rpc_decode::rpc_module::*;
    assert_eq!(RPC_FRAG_TRAFFIC_STR, "fragmented RPC records");
    assert_eq!(RPC_MULTIPLE_RECORD_STR, "multiple RPC records");
    assert_eq!(RPC_LARGE_FRAGSIZE_STR, "large RPC record fragment");
    assert_eq!(RPC_INCOMPLETE_SEGMENT_STR, "incomplete RPC segment");
    assert_eq!(RPC_ZERO_LENGTH_FRAGMENT_STR, "zero-length RPC fragment");
    assert_eq!(RPC_INSPECT_DEPTH_EXCEEDED_STR, "RPC record exceeds inspection depth");
}

/// cc:47-:57 the rule table: SIX entries + the { 0, nullptr } terminator.
#[test]
fn rule_table() {
    use snort3::service_inspectors::rpc_decode::rpc_module::*;
    let rules = RpcDecodeModule::get_rules();
    assert_eq!(rules.len(), 7);
    assert_eq!(rules[0].sid, RPC_FRAG_TRAFFIC);
    assert_eq!(rules[0].msg, Some(RPC_FRAG_TRAFFIC_STR));
    assert_eq!(rules[6].sid, 0);
    assert_eq!(rules[6].msg, None);
}

/// cc:66-:75 the peg table: FIVE entries (the END terminator cc:74 is NOT
/// an array row — the row-81 dce_http precedent drops it from the Rust
/// table; the C walks to the END sentinel).
#[test]
fn peg_table() {
    use snort3::framework::counts::CountType;
    use snort3::service_inspectors::rpc_decode::rpc_module::*;
    let pegs = RpcDecodeModule::get_pegs();
    assert_eq!(pegs.len(), 5);
    assert_eq!(pegs[0].peg_type, CountType::Sum);
    assert_eq!(pegs[0].name, "total_packets");
    assert_eq!(pegs[1].peg_type, CountType::Now);
    assert_eq!(pegs[2].peg_type, CountType::Max);
    assert_eq!(pegs[3].peg_type, CountType::Sum);
    assert_eq!(pegs[4].peg_type, CountType::Sum);
}

/// h:27/:46-:47/:54-:55/:57-:58 the GID + usage + bindable faces.
#[test]
fn gid_usage_bindable() {
    use snort3::service_inspectors::rpc_decode::rpc_module::*;
    assert_eq!(GID_RPC_DECODE, 106);
    assert_eq!(RpcDecodeModule::get_gid(), 106);
    assert_eq!(RpcDecodeModule::get_usage(), snort3::codecs::codec_module::C_USAGE_INSPECT);
    assert!(RpcDecodeModule::is_bindable());
}

/// cc:77-:78 the three-arg Module ctor: the seat carries the name/help
/// through the landed Module::new_params face.
#[test]
fn module_ctor_and_params() {
    use snort3::framework::parameter::Type;
    use snort3::service_inspectors::rpc_decode::rpc_module::*;
    let _m = RpcDecodeModule::new(); // the seat constructs through Module::new_params
    assert!(RPC_PARAMS.len() == 1); // the EMPTY param table = ONE PT_MAX terminator row
    assert!(RPC_PARAMS[0].ptype == Type::PtMax);
    assert!(RPC_PARAMS[0].name.is_none());
    assert!(RPC_PARAMS[0].deflt.is_none());
}

/// cc:86-:87 the get_counts reinterpret lands as the owned flattened
/// array (the row-81 dce_http precedent).
#[test]
fn counts_flatten() {
    use snort3::service_inspectors::rpc_decode::rpc_module::*;
    let stats = RpcStats {
        total_packets: 1,
        concurrent_sessions: 2,
        max_concurrent_sessions: 3,
        oversized_records: 4,
        partial_flushes: 5,
    };
    assert_eq!(RpcDecodeModule::get_counts(&stats), [1, 2, 3, 4, 5]);
}

/// cc:89-:90 the get_profile face rides the row-18a data-free token.
#[test]
fn profile_token_seat() {
    use snort3::service_inspectors::rpc_decode::rpc_module::*;
    let t: &'static ProfileStatsToken = RpcDecodeModule::get_profile();
    assert!(std::ptr::eq(t, &RPC_DECODE_PERF_STATS));
}
