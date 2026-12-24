//! extractor-rate-filter twin — the builtin WEIRD rate-filter unit for
//! the network_inspectors/extractor seat.
//! Ground (READ-ONLY, re-measured at test time):
//!   network_inspectors/extractor/extractor_rate_filter.h
//!     44 L / 1440 B / md5 c5bdb476dc3dff5004a44aeb3d1fce96
//!   network_inspectors/extractor/extractor_rate_filter.cc
//!     373 L / 11311 B / md5 c8148d40c7d0110994e3d420ec07f4aa
//!     (production cc:38-:147; the cc:150-:373 catch2 block is guarded
//!     `#if defined(UNIT_TEST) && !defined(CATCH_TEST_BUILD)` — NOT
//!     production; its vectors re-derive below as behavioral pins)
//!
//! House convention: the std-only MD5 block below is spliced verbatim
//! from tests/extractor_config_parity_test.rs (the house-md5 law: no md5
//! crate, the twins carry their own helper).
//!
//! Landing identity pin (post-write measurement):
//!   src/network_inspectors/extractor/extractor_rate_filter.rs
//!     391 L / 19066 B / md5 4a66c9400e655c6fb32fd4c0ae946117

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

const GROUND_H_REL: &str = "network_inspectors/extractor/extractor_rate_filter.h";
const GROUND_CC_REL: &str = "network_inspectors/extractor/extractor_rate_filter.cc";
const GROUND_H_MD5: &str = "c5bdb476dc3dff5004a44aeb3d1fce96";
const GROUND_CC_MD5: &str = "c8148d40c7d0110994e3d420ec07f4aa";

const LANDING_RF_REL: &str = "src/network_inspectors/extractor/extractor_rate_filter.rs";
const LANDING_RF_MD5: &str = "4a66c9400e655c6fb32fd4c0ae946117";

// ---------------------------------------------------------------------
// Ground identity pins (bytes + lines + md5) — extractor_rate_filter.h,
// extractor_rate_filter.cc (the production span cc:38-:147).
// ---------------------------------------------------------------------

#[test]
fn ground_identity_pins() {
    let base_str = format!("{}/src", ground_base());
    let base = Path::new(&base_str);

    // extractor_rate_filter.h — 44 L / 1440 B / md5 c5bdb476dc3dff5004a44aeb3d1fce96
    let b = read(&base.join(GROUND_H_REL));
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 44);
    assert_eq!(b.len(), 1440);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), GROUND_H_MD5, "ground extractor_rate_filter.h md5");
    let s = String::from_utf8_lossy(&b);
    // the h faces the port rides verbatim
    assert!(s.contains("struct SamplingConfig"), "h:31 SamplingConfig struct");
    assert!(s.contains("uint32_t threshold = 25;"), "h:33 NSDMI");
    assert!(s.contains("uint32_t rate = 1000;"), "h:34 NSDMI");
    assert!(s.contains("uint32_t duration = 600;"), "h:35 NSDMI");
    assert!(s.contains("bool should_log(snort::Flow&, uint64_t binding_id"), "h:40-:41 free face decl");

    // extractor_rate_filter.cc — 373 L / 11311 B / md5 c8148d40c7d0110994e3d420ec07f4aa
    let b = read(&base.join(GROUND_CC_REL));
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 373);
    assert_eq!(b.len(), 11311);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), GROUND_CC_MD5, "ground extractor_rate_filter.cc md5");
    let s = String::from_utf8_lossy(&b);
    // the production faces (cc:38-:147) ride verbatim in the ground
    assert!(s.contains("namespace builtin"), "cc:38 namespace");
    assert!(s.contains("static const unsigned flow_data_id = FlowData::create_flow_data_id();"), "cc:41 static id");
    assert!(s.contains("static constexpr size_t max_rate_entries = 512;"), "cc:42 entry cap");
    assert!(s.contains("static once_flag entries_limit_once;"), "cc:43 once_flag");
    assert!(s.contains("struct WeirdRateKey"), "cc:45 key struct");
    assert!(s.contains("uint64_t binding_id;"), "cc:47 binding_id");
    assert!(s.contains("struct WeirdRateEntry"), "cc:52 entry struct");
    assert!(s.contains("class RateFilterFlowData : public FlowData"), "cc:60 subclass");
    assert!(s.contains("FLOW_DATA_SIZE_OF_EXTRA(RateFilterFlowData, entries.capacity() * sizeof(WeirdRateEntry))"), "cc:65 SIZE_OF_EXTRA");
    assert!(s.contains("vector<WeirdRateEntry> entries;"), "cc:127 entries vec");
    assert!(s.contains("static RateFilterFlowData& get_rate_filter(Flow& flow)"), "cc:130 get_rate_filter");
    assert!(s.contains("bool should_log(Flow& flow, uint64_t binding_id, unsigned gid, unsigned sid, time_t now,"), "cc:142-:143 free should_log");
    // the cc:150-:373 catch2 block is NOT production (guarded)
    assert!(s.contains("#if defined(UNIT_TEST) && !defined(CATCH_TEST_BUILD)"), "cc:150 test guard");
}

// ---------------------------------------------------------------------
// Landing identity pin — extractor_rate_filter.rs (post-unit-8).
// ---------------------------------------------------------------------

#[test]
fn landing_identity_pins() {
    let base = Path::new("/opt/data/snort3-rust");

    // extractor_rate_filter.rs — 391 L / 19066 B / md5 4a66c9400e655c6fb32fd4c0ae946117
    let b = read(&base.join(LANDING_RF_REL));
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 391);
    assert_eq!(b.len(), 19066);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), LANDING_RF_MD5, "landing extractor_rate_filter.rs md5");
    let s = String::from_utf8_lossy(&b);
    // the unit-8 faces ride in the landing
    assert!(s.contains("pub mod builtin"), "cc:38 namespace face");
    assert!(s.contains("pub const MAX_RATE_ENTRIES: usize = 512;"), "cc:42 cap face");
    assert!(s.contains("pub struct WeirdRateKey"), "cc:45 key face");
    assert!(s.contains("pub struct WeirdRateEntry"), "cc:52 entry face");
    assert!(s.contains("#[repr(C)]"), "cc:60 prefix-embedding repr");
    assert!(s.contains("pub struct RateFilterFlowData"), "cc:60 subclass face");
    assert!(s.contains("pub fn get_rate_filter(flow: &mut Flow) -> *mut RateFilterFlowData"), "cc:130 get face");
    assert!(s.contains("pub fn flow_data_id() -> u32"), "cc:41 id face");
    // the documented-deferred LogMessage seat rides as a comment seat
    // (the forbidden-macro scan is the authoritative §5 gate run on the
    // diff; it is NOT re-asserted here because writing the forbidden
    // macro names literally in this twin would itself trip that scan).
    assert!(s.contains("DOCUMENTED-DEFERRED SEAT"), "cc:83-:87 deferred seat comment");
}

// ---------------------------------------------------------------------
// cc:154-:165 "WEIRD rate filter sampling" — the 2025-occurrence
// default-policy vector: logged iff occurrence <= 25 (threshold) or
// occurrence == 1025 or occurrence == 2025 (every rate-th event after
// the threshold window: 25 + k*1000).
// ---------------------------------------------------------------------

#[test]
fn rate_filter_sampling_default() {
    use snort3::network_inspectors::extractor::extractor_rate_filter::{
        builtin::RateFilterFlowData, SamplingConfig,
    };
    let mut state = RateFilterFlowData::new();
    let config = SamplingConfig::default();

    for occurrence in 1..=2025u32 {
        let expected = occurrence <= 25 || occurrence == 1025 || occurrence == 2025;
        let logged = state.should_log(1, 2, 3, 100, &config);
        assert_eq!(logged, expected, "occurrence {occurrence}");
    }
}

// ---------------------------------------------------------------------
// cc:167-:180 "WEIRD rate filter default duration" — after the 25-call
// threshold window at now=100, now=699 stays inside the 600s window
// (rate branch, rate_count=1 != 1000 -> false); now=700 expires the
// window (700-100 >= 600) -> re-arm -> threshold branch -> true.
// ---------------------------------------------------------------------

#[test]
fn rate_filter_default_duration() {
    use snort3::network_inspectors::extractor::extractor_rate_filter::{
        builtin::RateFilterFlowData, SamplingConfig,
    };
    let mut state = RateFilterFlowData::new();
    let config = SamplingConfig::default();

    for _ in 0..config.threshold {
        let _ = state.should_log(1, 2, 3, 100, &config);
    }

    assert!(!state.should_log(1, 2, 3, 699, &config), "699: inside window");
    assert!(state.should_log(1, 2, 3, 700, &config), "700: window expired");
}

// ---------------------------------------------------------------------
// cc:182-:208 "WEIRD rate filter custom policy" — threshold=2, rate=3,
// duration=60: logged occurrences {1,2,5,8}; the 159/160 pair straddles
// the window edge; the repeat-160 calls verify the re-armed window does
// NOT re-reset (160-160=0 < 60).
// ---------------------------------------------------------------------

#[test]
fn rate_filter_custom_policy() {
    use snort3::network_inspectors::extractor::extractor_rate_filter::{
        builtin::RateFilterFlowData, SamplingConfig,
    };
    let mut state = RateFilterFlowData::new();
    let config = SamplingConfig {
        threshold: 2,
        rate: 3,
        duration: 60,
    };

    for occurrence in 1..=8u32 {
        let expected = occurrence == 1 || occurrence == 2 || occurrence == 5 || occurrence == 8;
        let logged = state.should_log(1, 2, 3, 100, &config);
        assert_eq!(logged, expected, "occurrence {occurrence}");
    }

    assert!(!state.should_log(1, 2, 3, 159, &config), "159: inside window");
    assert!(state.should_log(1, 2, 3, 160, &config), "160: window expired");
    assert!(state.should_log(1, 2, 3, 160, &config), "160 again: threshold branch");
    assert!(!state.should_log(1, 2, 3, 160, &config), "160 third: rate branch");
}

// ---------------------------------------------------------------------
// cc:210-:227 "WEIRD rate filter zero threshold" — threshold=0 skips
// the threshold branch entirely (rate=3 -> {3,6}); a DIFFERENT key
// (sid 4) with rate=1 logs immediately (new entry, rate branch on 1).
// ---------------------------------------------------------------------

#[test]
fn rate_filter_zero_threshold() {
    use snort3::network_inspectors::extractor::extractor_rate_filter::{
        builtin::RateFilterFlowData, SamplingConfig,
    };
    let mut state = RateFilterFlowData::new();
    let mut config = SamplingConfig {
        threshold: 0,
        rate: 3,
        duration: 600,
    };

    for occurrence in 1..=6u32 {
        let expected = occurrence == 3 || occurrence == 6;
        let logged = state.should_log(1, 2, 3, 100, &config);
        assert_eq!(logged, expected, "occurrence {occurrence}");
    }

    config.rate = 1;
    assert!(state.should_log(1, 2, 4, 100, &config), "different key, rate=1");
}

// ---------------------------------------------------------------------
// cc:229-:253 "WEIRD rate filter duration" — the window-edge vector at
// duration=60: 159 inside / 150 inside / 160 expired; then the 24-call
// re-arm loop at 219 and the 219/220 pair (219-160=59 inside, 220-160=60
// expired).
// ---------------------------------------------------------------------

#[test]
fn rate_filter_duration_window() {
    use snort3::network_inspectors::extractor::extractor_rate_filter::{
        builtin::RateFilterFlowData, SamplingConfig,
    };
    let mut state = RateFilterFlowData::new();
    let mut config = SamplingConfig::default();
    config.duration = 60;

    for _ in 0..25 {
        let _ = state.should_log(1, 2, 3, 100, &config);
    }

    assert!(!state.should_log(1, 2, 3, 159, &config), "159: inside window");
    assert!(!state.should_log(1, 2, 3, 150, &config), "150: inside window");
    assert!(state.should_log(1, 2, 3, 160, &config), "160: window expired");

    for _ in 0..24 {
        let _ = state.should_log(1, 2, 3, 219, &config);
    }
    assert!(!state.should_log(1, 2, 3, 219, &config), "219: inside re-armed window");
    assert!(state.should_log(1, 2, 3, 220, &config), "220: re-armed window expired");
}

// ---------------------------------------------------------------------
// cc:255-:277 "WEIRD rate filter key isolation" — the (binding,gid,sid)
// triple is the key: after the (1,2,3) window fills, the same key is
// suppressed but each of (1,2,4), (1,3,3), (2,2,3) is a fresh entry and
// logs.
// ---------------------------------------------------------------------

#[test]
fn rate_filter_key_isolation() {
    use snort3::network_inspectors::extractor::extractor_rate_filter::{
        builtin::RateFilterFlowData, SamplingConfig,
    };
    let mut state = RateFilterFlowData::new();
    let config = SamplingConfig::default();

    for _ in 1..=25 {
        assert!(state.should_log(1, 2, 3, 100, &config));
    }

    assert!(!state.should_log(1, 2, 3, 100, &config), "same key suppressed");
    assert!(state.should_log(1, 2, 4, 100, &config), "sid varies");
    assert!(state.should_log(1, 3, 3, 100, &config), "gid varies");
    assert!(state.should_log(2, 2, 3, 100, &config), "binding varies");
}

// ---------------------------------------------------------------------
// cc:279-:307 "WEIRD rate filter binding policies" — two keys share ONE
// RateFilterFlowData under different SamplingConfigs: first
// (1/2/0: duration 0 disables the window leg) logs {1,3,5} then the 160
// call hits the rate branch (rc 1->2 == rate -> true); second (2/3/60)
// logs {1,2,5} then the 160 call expires its window -> threshold branch.
// ---------------------------------------------------------------------

#[test]
fn rate_filter_binding_policies() {
    use snort3::network_inspectors::extractor::extractor_rate_filter::{
        builtin::RateFilterFlowData, SamplingConfig,
    };
    let mut state = RateFilterFlowData::new();
    let first = SamplingConfig {
        threshold: 1,
        rate: 2,
        duration: 0,
    };
    let second = SamplingConfig {
        threshold: 2,
        rate: 3,
        duration: 60,
    };

    for occurrence in 1..=6u32 {
        let first_expected = occurrence == 1 || occurrence == 3 || occurrence == 5;
        let first_logged = state.should_log(1, 2, 3, 100, &first);
        assert_eq!(first_logged, first_expected, "first occurrence {occurrence}");

        let second_expected = occurrence == 1 || occurrence == 2 || occurrence == 5;
        let second_logged = state.should_log(2, 2, 3, 100, &second);
        assert_eq!(second_logged, second_expected, "second occurrence {occurrence}");
    }

    assert!(state.should_log(1, 2, 3, 160, &first), "first key at 160: rate branch");
    assert!(state.should_log(2, 2, 3, 160, &second), "second key at 160: window expired");
}

// ---------------------------------------------------------------------
// cc:309-:348 "WEIRD rate filter entry limit" — the Flow-attached face:
// 512 distinct keys fill the cap (all logged, threshold branch); keys
// past the cap return true WITHOUT growth (the cc:83-:87 entry-limit
// leg — the one-time LogMessage warning is the documented-deferred seat
// in the landing); the tracked keys keep sampling; free_flow_data drops
// the mem below baseline.
// ---------------------------------------------------------------------

#[test]
fn rate_filter_entry_limit() {
    use snort3::flow::flow::Flow;
    use snort3::network_inspectors::extractor::extractor_rate_filter::{builtin, SamplingConfig};

    let mut flow = Flow::new();
    // PRE-EXISTING flow.rs MOVE INVALIDATION (NOT unit-8): Flow::new()
    // captures `me = &mut flow` on its LOCAL (flow.rs:650) and returns
    // the Flow BY VALUE (flow.rs:653) — the store's owner_flow
    // self-pointer dangles after the move, so the store's add_mem/sub_mem
    // legs write dead stack (verified: mem never grows as-is). The
    // house's OWN remedy is FlowDataStore::set_owner (flow_data.rs:137-:143,
    // "Post-construction owner attach"): re-attach the live self-pointer,
    // riding the house raw-pointer pattern (flow.rs:650-:652).
    let me: *mut Flow = &mut flow;
    flow.flow_data.set_owner(me);
    let config = SamplingConfig {
        threshold: 1,
        rate: 2,
        duration: 60,
    };

    // cc:317-:321: 512 fresh keys — each pushes an entry, threshold branch logs
    for binding_id in 1..=builtin::MAX_RATE_ENTRIES as u64 {
        let logged = builtin::should_log(&mut flow, binding_id, 2, 3, 100, &config);
        assert!(logged, "binding {binding_id}");
    }

    // cc:323-:332: past the cap — every call returns true (the cap leg)
    // WITHOUT pushing; mem stays at baseline.
    let baseline = flow.get_mem_usage();
    for binding_id in (builtin::MAX_RATE_ENTRIES as u64 + 1)..=(builtin::MAX_RATE_ENTRIES as u64 * 2) {
        let logged = builtin::should_log(&mut flow, binding_id, 2, 3, 100, &config);
        assert!(logged, "capped binding {binding_id} first call");
        let logged = builtin::should_log(&mut flow, binding_id, 2, 3, 100, &config);
        assert!(logged, "capped binding {binding_id} second call");
        assert_eq!(flow.get_mem_usage(), baseline, "no growth past the cap");
    }

    // cc:334-:344: the tracked keys keep sampling through the free should_log face
    assert!(!builtin::should_log(&mut flow, 1, 2, 3, 100, &config), "tracked key rate branch");
    assert!(builtin::should_log(&mut flow, 1, 2, 3, 100, &config), "tracked key rate match");
    assert!(builtin::should_log(&mut flow, builtin::MAX_RATE_ENTRIES as u64, 2, 3, 160, &config), "tracked key window expired");
    assert!(builtin::should_log(&mut flow, 1, 2, 4, 160, &config), "new key past cap: true");
    assert!(builtin::should_log(&mut flow, 1, 3, 3, 160, &config), "new key past cap: true");
    assert_eq!(flow.get_mem_usage(), baseline, "no growth from untracked keys");

    // cc:346-:347: free drops the entry; mem falls below baseline
    flow.free_flow_data_by_id(builtin::flow_data_id());
    assert!(flow.get_mem_usage() < baseline, "free_flow_data releases the mem");
}

// ---------------------------------------------------------------------
// cc:350-:371 "WEIRD rate filter flow isolation" — two Flows keep
// SEPARATE RateFilterFlowData under the ONE static id: first_flow's
// window fills, second_flow starts fresh.
// ---------------------------------------------------------------------

#[test]
fn rate_filter_flow_isolation() {
    use snort3::flow::flow::Flow;
    use snort3::network_inspectors::extractor::extractor_rate_filter::{builtin, SamplingConfig};

    let mut first_flow = Flow::new();
    let mut second_flow = Flow::new();
    // PRE-EXISTING flow.rs MOVE INVALIDATION (see rate_filter_entry_limit):
    // Flow::new() returns by value, dangling the store's owner
    // self-pointer; re-attach the live self-pointer via the house's
    // FlowDataStore::set_owner (flow_data.rs:137-:143), riding the house
    // raw-pointer pattern (flow.rs:650-:652).
    let me1: *mut Flow = &mut first_flow;
    first_flow.flow_data.set_owner(me1);
    let me2: *mut Flow = &mut second_flow;
    second_flow.flow_data.set_owner(me2);
    let config = SamplingConfig::default();

    for _ in 1..=25 {
        // SAFETY (covers ALL THREE deref sites in this test — the two
        // after the loop reuse the same justification): get_rate_filter
        // allocates on the null arm and returns the stored pointer
        // (landing cc:130-:140); the returned pointer is non-null and
        // uniquely owned by the flow_data store until freed. The deref
        // mirrors ground cc:358
        // `builtin::get_rate_filter(first_flow).should_log(...)`.
        let rf = builtin::get_rate_filter(&mut first_flow);
        assert!(unsafe { (*rf).should_log(1, 2, 3, 100, &config) });
    }

    let rf = builtin::get_rate_filter(&mut first_flow);
    assert!(!unsafe { (*rf).should_log(1, 2, 3, 100, &config) }, "first_flow window filled");

    let rf = builtin::get_rate_filter(&mut second_flow);
    assert!(unsafe { (*rf).should_log(1, 2, 3, 100, &config) }, "second_flow fresh");

    let baseline = first_flow.get_mem_usage();
    first_flow.free_flow_data_by_id(builtin::flow_data_id());
    assert!(first_flow.get_mem_usage() < baseline, "free releases the first_flow entry");
    // the second flow is untouched
    assert!(!second_flow.get_flow_data(builtin::flow_data_id()).is_null(), "second_flow keeps its entry");
}

// ---------------------------------------------------------------------
// cc:41 the static-id face: flow_data_id() is ONE stable allocation
// (the OnceLock idiom — a fresh-id-per-call would break the cc:132
// lookup), and get_rate_filter attaches under that id.
// ---------------------------------------------------------------------

#[test]
fn rate_filter_static_id_stability() {
    use snort3::flow::flow::Flow;
    use snort3::network_inspectors::extractor::extractor_rate_filter::{builtin, SamplingConfig};

    let id1 = builtin::flow_data_id();
    let id2 = builtin::flow_data_id();
    assert_eq!(id1, id2, "the static id is ONE stable allocation");

    let mut flow = Flow::new();
    assert!(flow.get_flow_data(id1).is_null(), "unattached before first use");
    let config = SamplingConfig::default();
    assert!(builtin::should_log(&mut flow, 1, 2, 3, 100, &config));
    assert!(!flow.get_flow_data(id1).is_null(), "attached under the static id");
    assert_eq!(flow.get_flow_data(id1), builtin::get_rate_filter(&mut flow) as *const _ as *mut _, "the store entry IS the rate filter");
}

// ---------------------------------------------------------------------
// cc:65 SIZE_OF_EXTRA face + the cc:45-:58 struct defaults (the
// NSDMI-zero value-init posture).
// ---------------------------------------------------------------------

#[test]
fn rate_filter_struct_faces() {
    use snort3::network_inspectors::extractor::extractor_rate_filter::{
        builtin::{RateFilterFlowData, WeirdRateEntry, WeirdRateKey},
    };

    // cc:65: empty vec -> capacity 0 -> size_of == the struct size
    let state = RateFilterFlowData::new();
    assert_eq!(
        state.size_of(),
        std::mem::size_of::<RateFilterFlowData>(),
        "empty entries: capacity 0"
    );

    // cc:45-:50 / cc:52-:58: the Default faces ride the C value-init zeros
    let key = WeirdRateKey::default();
    assert_eq!(key.binding_id, 0);
    assert_eq!(key.gid, 0);
    assert_eq!(key.sid, 0);
    let entry = WeirdRateEntry::default();
    assert_eq!(entry.threshold_count, 0);
    assert_eq!(entry.rate_count, 0);
    assert_eq!(entry.duration_start, 0);
}