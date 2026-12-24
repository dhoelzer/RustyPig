//! data_bus parity test — the DataBus in-process pub/sub core (Unit 33).
//!
//! Ground: snort3 src/framework/data_bus.h (140 L / 4332 B, md5
//! 660e23764fa763498136435f0fb0815c) + src/framework/data_bus.cc (233 L /
//! 6375 B, md5 82e1b7a89b53b01f50a34a74ca006837).
//! Author: Russ Combs <rucombs@cisco.com>
//!
//! Covers the landed core: init (intrinsic publisher id == 1), get_id
//! (sequential allocation + advance by num_events), valid, _subscribe
//! (vector-indexed + sorted order), and _publish (live-gated dispatch with
//! the dead-handler skip peg). The policy-lookup legs ride as seams.
//!
//! House pattern: std-only md5 block (trace_parser_parity_test.rs).

#![allow(non_camel_case_types)]

use snort3::framework::data_bus::{BareDataEvent, BaseDataHandler, DataBus, DataEvent, DataHandler, DefaultDataEvent, PubKey};
use snort3::framework::reload_survivor_subscriptions::RSS_STATS;
use std::sync::atomic::Ordering;

// ---------------------------------------------------------------------------
// helpers — std-only md5 (house pattern from trace_parser_parity_test)
// ---------------------------------------------------------------------------

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/framework/data_bus.h", ground_base())).as_str()
}
fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/framework/data_bus.cc", ground_base())).as_str()
}
const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];
const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

fn md5_hex(input: &[u8]) -> String {
    let mut msg = input.to_vec();
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut state = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        let [mut a, mut b, mut c, mut d] = state;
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
            let sum = a
                .wrapping_add(f)
                .wrapping_add(K[i])
                .wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = tmp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }
    state
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .map(|b| format!("{:02x}", b))
        .collect()
}

fn read_bytes(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn md5_of(path: &str) -> String {
    md5_hex(&read_bytes(path))
}

// ---------------------------------------------------------------------------
// 1. GROUND IDENTITY (md5 pinned)
// ---------------------------------------------------------------------------

#[test]
fn ground_header_identity() {
    let path = ground_lit_1();
    let bytes = read_bytes(path);
    assert_eq!(
        md5_hex(&bytes),
        "660e23764fa763498136435f0fb0815c",
        "data_bus.h drifted — re-read before continuing"
    );
    assert_eq!(bytes.len(), 4332);
}

#[test]
fn ground_cc_identity() {
    let path = ground_lit_2();
    let bytes = read_bytes(path);
    assert_eq!(
        md5_hex(&bytes),
        "82e1b7a89b53b01f50a34a74ca006837",
        "data_bus.cc drifted — re-read before continuing"
    );
    assert_eq!(bytes.len(), 6375);
}

// ---------------------------------------------------------------------------
// 2. init + get_id + valid (the sequential publisher-id core)
// ---------------------------------------------------------------------------

#[test]
fn init_returns_one() {
    // cc :91-:96 init registers the intrinsic publisher key and asserts
    // id == 1. The counter is per-thread; the FIRST publisher on a fresh
    // thread gets id 1.
    let id = DataBus::init();
    assert_eq!(id, 1, "cc :94 the intrinsic publisher must get id 1");
}

#[test]
fn get_id_is_sequential_and_memoized() {
    // cc :98-:108 get_id allocates a sequential id on first sight, then
    // memoizes. The counter advanced past num_events on first insert.
    let name_a = "u33_pub_a".to_string();
    let name_b = "u33_pub_b".to_string();
    let key_a = PubKey { publisher: name_a.as_ptr() as *const i8, num_events: 3 };
    let key_b = PubKey { publisher: name_b.as_ptr() as *const i8, num_events: 2 };

    let id_a = DataBus::get_id(&key_a);
    let id_a2 = DataBus::get_id(&key_a);
    // memoized: same key -> same id
    assert_eq!(id_a, id_a2, "cc :107 the memoized id is stable");

    let id_b = DataBus::get_id(&key_b);
    // key_a.num_events == 3, so key_b got id_a + 3 (sequential advance).
    assert_eq!(id_b, id_a + 3, "cc :105 next_event advances by num_events");
}

#[test]
fn valid_pub_id() {
    // h :110-:111 static bool valid(unsigned pub_id) { return pub_id != 0; }
    assert!(!DataBus::valid(0));
    assert!(DataBus::valid(1));
    assert!(DataBus::valid(42));
}

// ---------------------------------------------------------------------------
// 3. _subscribe + _publish (the vector-indexed registry + live dispatch)
// ---------------------------------------------------------------------------

#[test]
fn subscribe_then_publish_dispatches() {
    // cc :196-:208 _subscribe inserts into pub_sub[pid+eid]; cc :216-:233
    // _publish dispatches to live handlers. Dispatch must not panic.
    let mut bus = DataBus::new();
    let name = "u33_sub_pub".to_string();
    let key = PubKey { publisher: name.as_ptr() as *const i8, num_events: 1 };
    let pid = DataBus::get_id(&key);

    let h = Box::into_raw(Box::new(BaseDataHandler::new("u33_h".as_ptr() as *const i8)));
    bus.subscribe_by_id(pid, 0, h);

    let mut e = DefaultDataEvent::default();
    bus.publish_by_id(pid, 0, &mut e, std::ptr::null_mut());

    unsafe {
        drop(Box::from_raw(h));
    }
}

#[test]
fn subscribe_sorts_by_order() {
    // cc :207 std::sort(subs.begin(), subs.end(), compare);
    // compare (cc :185-:194): both ordered -> a.order < b.order; only a -> true.
    let mut bus = DataBus::new();
    let name = "u33_sort_pub".to_string();
    let key = PubKey { publisher: name.as_ptr() as *const i8, num_events: 1 };
    let pid = DataBus::get_id(&key);

    // insert out-of-order handlers
    let h_unord = Box::into_raw(Box::new(BaseDataHandler::new("u33_u".as_ptr() as *const i8))); // order 0 (last)
    let h_first = {
        let mut h = BaseDataHandler::new("u33_f".as_ptr() as *const i8);
        h.order = 1; // order 1 (first)
        Box::into_raw(Box::new(h))
    };

    bus.subscribe_by_id(pid, 0, h_unord);
    bus.subscribe_by_id(pid, 0, h_first);

    // after the sort, the order-1 handler must be first
    let subs = bus.subscribers(pid, 0);
    assert_eq!(subs.len(), 2);
    unsafe {
        assert_eq!(
            (*subs[0]).order(), 1,
            "cc :207 the order-1 handler sorts first"
        );
        assert_eq!((*subs[1]).order(), 0);
    }

    unsafe {
        drop(Box::from_raw(h_unord));
        drop(Box::from_raw(h_first));
    }
}

#[test]
fn subscribers_of_unreached_index_is_empty() {
    // cc :220-:222 not all instances are full size — an index beyond the
    // registry reads as empty (the read twin of the publish guard).
    let bus = DataBus::new();
    assert!(bus.subscribers(123, 456).is_empty());
}

#[test]
fn publish_to_missing_index_is_noop() {
    // cc :220-:222 not all instances are full size; if idx >= size, return.
    let mut bus = DataBus::new();
    let mut e = DefaultDataEvent::default();
    // publish to an index far beyond any registry — must not panic
    bus.publish_by_id(999, 999, &mut e, std::ptr::null_mut());
}

#[test]
fn publish_skips_dead_handlers() {
    // cc :226-:232 for each handler: if live -> handle; else skip-peg.
    // A dead handler must NOT be dispatched and must bump the skip peg.
    let mut bus = DataBus::new();
    let name = "u33_dead_pub".to_string();
    let key = PubKey { publisher: name.as_ptr() as *const i8, num_events: 1 };
    let pid = DataBus::get_id(&key);

    let h = Box::into_raw(Box::new(BaseDataHandler::new("u33_d".as_ptr() as *const i8)));
    // mark dead
    unsafe {
        (*h).set_live(false);
    }
    bus.subscribe_by_id(pid, 0, h);

    let skips_before = RSS_STATS.dead_handler_skips.load(Ordering::Relaxed);
    let mut e = DefaultDataEvent::default();
    bus.publish_by_id(pid, 0, &mut e, std::ptr::null_mut());
    let skips_after = RSS_STATS.dead_handler_skips.load(Ordering::Relaxed);
    assert_eq!(skips_after, skips_before + 1, "cc :231 dead handler bumps the skip peg");

    unsafe {
        drop(Box::from_raw(h));
    }
}

#[test]
fn data_event_base_defaults() {
    // h :53-:67 the base DataEvent returns nullptr for packet/data faces.
    let e = DefaultDataEvent;
    assert!(e.get_packet().is_null());
    assert!(e.get_data().is_null());
    let mut len = 7;
    assert!(e.get_data_with_len(&mut len).is_null());
    assert_eq!(len, 0, "cc :66 the base get_data_with_len sets len to 0");
}

#[test]
fn bare_data_event_new() {
    // h :73-:77 BareDataEvent is a final class, no additional fields.
    let _b = BareDataEvent::new();
}