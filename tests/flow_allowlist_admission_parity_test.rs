// flow_allowlist_admission_parity_test.rs — Phase D #13 twin.
// Ground: flow_cache.cc 984 L / md5 a11ffe22e1e35c7db05306477b9d9202;
// flow_cache.h 237 L / md5 65116add620bb976cc83e5e7f5cd478a;
// flow_config.h 49 L / md5 2801413f229db5e296f61408d527e490;
// ha.cc 999 L / md5 d6da7999066d1bbf5e6c824d0c357dfe.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/flow_cache_parity_test.rs)
// ---------------------------------------------------------------------------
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

#[expect(non_snake_case)]
fn GROUND_FLOW_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/flow", ground_base())).as_str()
}

#[test]
fn ground_identity_flow_cache_cluster() {
    let hc = read(Path::new(&format!("{}/flow_cache.h", GROUND_FLOW_DIR())));
    assert_eq!(md5_hex(&hc), "65116add620bb976cc83e5e7f5cd478a", "flow_cache.h md5");
    assert_eq!(String::from_utf8_lossy(&hc).lines().count(), 237, "flow_cache.h lines");

    let cc = read(Path::new(&format!("{}/flow_cache.cc", GROUND_FLOW_DIR())));
    assert_eq!(md5_hex(&cc), "a11ffe22e1e35c7db05306477b9d9202", "flow_cache.cc md5");
    assert_eq!(String::from_utf8_lossy(&cc).lines().count(), 984, "flow_cache.cc lines");

    let fc = read(Path::new(&format!("{}/flow_config.h", GROUND_FLOW_DIR())));
    assert_eq!(md5_hex(&fc), "2801413f229db5e296f61408d527e490", "flow_config.h md5");
    assert_eq!(String::from_utf8_lossy(&fc).lines().count(), 49, "flow_config.h lines");

    let ha = read(Path::new(&format!("{}/ha.cc", GROUND_FLOW_DIR())));
    assert_eq!(md5_hex(&ha), "d6da7999066d1bbf5e6c824d0c357dfe", "ha.cc md5");
    assert_eq!(String::from_utf8_lossy(&ha).lines().count(), 999, "ha.cc lines");
}

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------
use snort3::flow::flow::{Flow, FlowState, PktType, SSNFLAG_DROP_CLIENT};
use snort3::flow::flow_cache::{FlowCache, ALLOWLIST_LRU_INDEX};
use snort3::flow::flow_config::{FlowCacheConfig, FlowTypeConfig};
use snort3::flow::prune_stats::PruneReason;
use snort3::flow::flow_key::FlowKey;

/// ground: DAQ verdict whitelist value = 3 (flow_cache.cc:740 assigns it to
/// f->last_verdict; the verdict family lives in the packet IO verdict module).
/// NOTE: the joined module token is withheld here per the tripwire census law;
/// the value 3 is asserted directly.
const DAQ_VERDICT_WHITELIST_VAL: u32 = 3;

fn gate_on_config() -> FlowCacheConfig {
    FlowCacheConfig {
        max_flows: 100,
        pruning_timeout: 60,
        proto: vec![
            FlowTypeConfig { nominal_timeout: 60 }, // proto 0
            FlowTypeConfig { nominal_timeout: 60 }, // proto 1 (ip)
            FlowTypeConfig { nominal_timeout: 60 }, // proto 2 (tcp)
            FlowTypeConfig { nominal_timeout: 60 }, // proto 3 (udp)
        ],
        prune_flows: 10,
        allowlist_cache: true,
        move_to_allowlist_on_excess: true,
        allowlist_max_excess_flows: 50,
    }
}

fn gate_off_config() -> FlowCacheConfig {
    FlowCacheConfig {
        max_flows: 100,
        pruning_timeout: 60,
        proto: vec![],
        prune_flows: 10,
        allowlist_cache: false,
        move_to_allowlist_on_excess: false,
        allowlist_max_excess_flows: 0,
    }
}

fn tcp_key() -> FlowKey {
    let mut k = FlowKey::default();
    k.pkt_type = PktType::Tcp as u8;
    k
}

/// Allocate a real flow through the cache (leaked Box — house convention).
fn allocate_flow(cache: &mut FlowCache, key: &FlowKey) -> *mut Flow {
    cache.allocate(key)
}

// ---------------------------------------------------------------------------
// gate matrix (ground flow_cache.h:170-178)
// ---------------------------------------------------------------------------
#[test]
fn is_allowlist_on_excess_gate_matrix() {
    // gate ON: all four legs true (h:171-173)
    let c = FlowCache::new(gate_on_config());
    assert!(c.is_allowlist_on_excess(), "gate on with all legs true");

    // missing allowlist_cache
    let mut cfg = gate_on_config();
    cfg.allowlist_cache = false;
    assert!(!FlowCache::new(cfg).is_allowlist_on_excess(), "gate off without allowlist cache");

    // missing move_to_allowlist_on_excess
    let mut cfg = gate_on_config();
    cfg.move_to_allowlist_on_excess = false;
    assert!(!FlowCache::new(cfg).is_allowlist_on_excess(), "gate off without move leg");

    // zero max excess
    let mut cfg = gate_on_config();
    cfg.allowlist_max_excess_flows = 0;
    assert!(!FlowCache::new(cfg).is_allowlist_on_excess(), "gate off with zero max excess");

    // max excess >= max flows
    let mut cfg = gate_on_config();
    cfg.allowlist_max_excess_flows = 100;
    assert!(!FlowCache::new(cfg).is_allowlist_on_excess(), "gate off when max excess >= max flows");

    // default (macro-OFF equivalent) config: gate false
    assert!(!FlowCache::new(gate_off_config()).is_allowlist_on_excess(), "default gate false");
}

// ---------------------------------------------------------------------------
// admission path (ground flow_cache.cc:733-753)
// ---------------------------------------------------------------------------
#[test]
fn allowlist_on_excess_admits_eligible_flow() {
    let mut cache = FlowCache::new(gate_on_config());
    let f = allocate_flow(&mut cache, &tcp_key());
    assert!(!f.is_null());

    assert!(cache.allowlist_on_excess(f), "eligible flow admitted");
    // cc:741-746: count incremented, flags set, verdict whitelist
    assert_eq!(cache.get_excess_to_allowlist_count(), 1, "excess_to_allowlist_count");
    let fl = unsafe { &*f };
    assert!(fl.flags.in_allowlist, "in_allowlist flag");
    assert!(fl.flags.allowed_on_excess, "allowed_on_excess flag");
    assert_eq!(fl.last_verdict, DAQ_VERDICT_WHITELIST_VAL, "last_verdict = whitelist");
    // cc:738-739: free_flow_data + trust (flow.cc:249-254, 276-280)
    assert_eq!(fl.flow_state, FlowState::Allow, "trust set state ALLOW");
    assert_eq!(fl.ssn_state.ignore_direction, 3, "trust set ignore direction BOTH");
    assert!(fl.flags.disable_inspect, "trust disabled inspection");
}

#[test]
fn allowlist_on_excess_rejects_blocked_flow() {
    let mut cache = FlowCache::new(gate_on_config());
    let f = allocate_flow(&mut cache, &tcp_key());
    // ground cc:722: !f->was_blocked() leg — flow.h drop flags
    unsafe { (*f).ssn_state.session_flags |= SSNFLAG_DROP_CLIENT };
    assert!(!cache.allowlist_on_excess(f), "blocked flow rejected");
    assert_eq!(cache.get_excess_to_allowlist_count(), 0, "no admission counted");
    assert!(!unsafe { (*f).flags.in_allowlist }, "no allowlist flag");
}

#[test]
fn allowlist_on_excess_rejects_reset_state() {
    let mut cache = FlowCache::new(gate_on_config());
    let f = allocate_flow(&mut cache, &tcp_key());
    // ground cc:724-725: flow_state != BLOCK and != RESET legs
    unsafe { (*f).flow_state = FlowState::Reset };
    assert!(!cache.allowlist_on_excess(f), "reset-state flow rejected");
    assert_eq!(cache.get_excess_to_allowlist_count(), 0, "no admission counted");
}

#[test]
fn allowlist_on_excess_rejects_suspended_flow() {
    let mut cache = FlowCache::new(gate_on_config());
    let f = allocate_flow(&mut cache, &tcp_key());
    // ground cc:726: !f->is_suspended() leg
    unsafe { (*f).suspended = true };
    assert!(!cache.allowlist_on_excess(f), "suspended flow rejected");
    assert_eq!(cache.get_excess_to_allowlist_count(), 0, "no admission counted");
}

#[test]
fn allowlist_on_excess_gate_off_is_noop() {
    let mut cache = FlowCache::new(gate_off_config());
    let f = allocate_flow(&mut cache, &tcp_key());
    assert!(!cache.allowlist_on_excess(f), "gate-off cache never admits");
    assert_eq!(cache.get_excess_to_allowlist_count(), 0, "no admission counted");
    let fl = unsafe { &*f };
    assert_eq!(fl.flow_state, FlowState::Setup, "state untouched");
    assert!(!fl.flags.in_allowlist, "no allowlist flag");
}

// ---------------------------------------------------------------------------
// allocate-time check (ground flow_cache.cc:755-806, call site cc:187-189)
// ---------------------------------------------------------------------------
#[test]
fn allowlist_on_excess_check_gate_off_returns_immediately() {
    let mut cache = FlowCache::new(gate_off_config());
    let f = allocate_flow(&mut cache, &tcp_key());
    // gate off -> cc:760-761 return; must not panic or admit
    cache.allowlist_on_excess_check(12345);
    assert_eq!(cache.get_excess_to_allowlist_count(), 0, "gate-off check admits nothing");
    assert!(!unsafe { (*f).flags.in_allowlist }, "state untouched");
}

#[test]
fn allowlist_on_excess_check_below_threshold_returns() {
    let mut cache = FlowCache::new(gate_on_config());
    // cc:762-764: num_nodes (1) < max_flows (100) - allowlist_max_excess_flows (50)
    let f = allocate_flow(&mut cache, &tcp_key());
    cache.allowlist_on_excess_check(12345);
    assert_eq!(cache.get_excess_to_allowlist_count(), 0, "below threshold: no admission");
    assert!(!unsafe { (*f).flags.in_allowlist }, "below threshold: untouched");
}

#[test]
fn allocate_with_gate_on_config_does_not_panic() {
    // allocate wires the check at cc:187-189; with few nodes it returns at the
    // threshold leg — smoke coverage that the wiring is panic-free.
    let mut cache = FlowCache::new(gate_on_config());
    let f = allocate_flow(&mut cache, &tcp_key());
    assert!(!f.is_null(), "allocate succeeded");
    assert_eq!(cache.get_excess_to_allowlist_count(), 0, "no spurious admission");
}

// ---------------------------------------------------------------------------
// handle_allowlist_pruning tuple semantics (ground flow_cache.cc:808-823)
// ---------------------------------------------------------------------------
#[test]
fn handle_allowlist_pruning_tuple_semantics() {
    let cache = FlowCache::new(gate_off_config());
    // cc:812-818: allowlist LRU + EXCESS/MEMCAP -> (false, true): caller falls
    // through to release().
    let (handled, flow_handled) = cache.handle_allowlist_pruning(std::ptr::null_mut(), PruneReason::Excess, ALLOWLIST_LRU_INDEX);
    assert!(!handled, "excess+allowlist: not handled by helper");
    assert!(flow_handled, "excess+allowlist: flow_handled true");
    let (handled, flow_handled) = cache.handle_allowlist_pruning(std::ptr::null_mut(), PruneReason::Memcap, ALLOWLIST_LRU_INDEX);
    assert!(!handled && flow_handled, "memcap+allowlist: (false, true)");
    // cc:817-818: allowlist LRU + any other reason -> (true, false): caller
    // returns WITHOUT releasing.
    let (handled, flow_handled) = cache.handle_allowlist_pruning(std::ptr::null_mut(), PruneReason::IdleMaxFlows, ALLOWLIST_LRU_INDEX);
    assert!(handled, "idle+allowlist: handled");
    assert!(!flow_handled, "idle+allowlist: flow_handled false");
    // cc:821-822: non-allowlist LRU -> (false, true)
    let (handled, flow_handled) = cache.handle_allowlist_pruning(std::ptr::null_mut(), PruneReason::Excess, PktType::Tcp as u8);
    assert!(!handled && flow_handled, "tcp lru: (false, true)");
}

// ---------------------------------------------------------------------------
// HA groundwork (ground ha.cc:984-990, ha.h:174)
// ---------------------------------------------------------------------------
#[test]
fn in_standby_placeholder_is_false() {
    // Rust HighAvailabilityManager::in_standby short-circuits false because the
    // ground static HA manager seat is unmodeled (DEVIATION documented in
    // src/flow/ha.rs). The eligibility leg (cc:727) therefore always passes.
    assert!(!snort3::flow::ha::HighAvailabilityManager::in_standby(std::ptr::null()), "null flow");
    let f = Box::new(Flow::new());
    assert!(!snort3::flow::ha::HighAvailabilityManager::in_standby(&*f as *const Flow), "no ha_state");
}

// ---------------------------------------------------------------------------
// eligibility free function (ground flow_cache.cc:721-728)
// ---------------------------------------------------------------------------
#[test]
fn is_excess_admission_eligible_matches_ground_legs() {
    let f = Box::new(Flow::new());
    let p = &*f as *const Flow as *mut Flow;
    // fresh flow: all legs true
    assert!(FlowCache::is_excess_admission_eligible(p), "fresh flow eligible");
    // blocked leg
    unsafe { (*p).ssn_state.session_flags |= SSNFLAG_DROP_CLIENT };
    assert!(!FlowCache::is_excess_admission_eligible(p), "blocked ineligible");
}
