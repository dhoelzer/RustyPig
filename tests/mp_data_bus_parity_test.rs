// tests/mp_data_bus_parity_test.rs — Unit 32 parity suite for the MPDataBus
// in-process pub/sub core. Ground: framework/mp_data_bus.h (224 L, md5
// 924b57040b11b89cd8d874d3a1ec9dee) + framework/mp_data_bus.cc (596 L, md5
// 772b96ed01b4d4dc0d4d03ef2866f4c2).
//
// The house std-only MD5 block is spliced verbatim from the existing suite
// (no `md5` crate in Cargo.toml — the house-md5 law).

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house std-only MD5 block (spliced from the prior mp_data_bus suite)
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
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/framework", ground_base())).as_str()
}

use snort3::framework::data_bus::{DataEvent, DataHandler, DefaultDataEvent};
use snort3::framework::data_bus::BaseDataHandler;
use snort3::framework::mp_data_bus::{
    MPDataBus, MPDataBusStats, MPEventInfo, MPHelperFunctions, MP_DATABUS_PEGS, PubSubKey,
};

// ---------------------------------------------------------------------------
// ground identity (read-only)
// ---------------------------------------------------------------------------

#[test]
fn ground_header_identity() {
    let path = format!("{}/mp_data_bus.h", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "924b57040b11b89cd8d874d3a1ec9dee", "mp_data_bus.h md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 224, "mp_data_bus.h line count");
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/mp_data_bus.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "772b96ed01b4d4dc0d4d03ef2866f4c2", "mp_data_bus.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 596, "mp_data_bus.cc line count");
}

// ---------------------------------------------------------------------------
// MPDataBusStats (h :62-:82)
// ---------------------------------------------------------------------------

#[test]
fn stats_default_is_all_zero() {
    // h :62-:82 the ctor zeroes all five PegCount fields.
    let s = MPDataBusStats::default();
    assert_eq!(s.total_messages_sent, 0);
    assert_eq!(s.total_messages_received, 0);
    assert_eq!(s.total_messages_dropped, 0);
    assert_eq!(s.total_messages_published, 0);
    assert_eq!(s.total_messages_delivered, 0);
}

#[test]
fn mp_databus_pegs_table() {
    // h :84-:91 five SUM pegs (END sentinel dropped per house pattern).
    assert_eq!(MP_DATABUS_PEGS.len(), 5, "five SUM pegs");
    assert_eq!(MP_DATABUS_PEGS[0].name, "total_messages_sent");
    assert_eq!(MP_DATABUS_PEGS[1].name, "total_messages_received");
    assert_eq!(MP_DATABUS_PEGS[2].name, "total_messages_dropped");
    assert_eq!(MP_DATABUS_PEGS[3].name, "total_messages_published");
    assert_eq!(MP_DATABUS_PEGS[4].name, "total_messages_delivered");
}

// ---------------------------------------------------------------------------
// valid (h :143-:145)
// ---------------------------------------------------------------------------

#[test]
fn valid_pub_id() {
    // h :143-:145 return pub_id != 0.
    assert!(!MPDataBus::valid(0));
    assert!(MPDataBus::valid(1));
    assert!(MPDataBus::valid(9999));
}

// ---------------------------------------------------------------------------
// get_id (cc :127-:140) + get_name_from_id (cc :142-:150)
// ---------------------------------------------------------------------------

#[test]
fn get_id_is_stable_and_memoized() {
    // cc :127-:140 hash(publisher) % 10000, memoized in mp_pub_ids.
    let id1 = MPDataBus::get_id("test_publisher_alpha");
    let id2 = MPDataBus::get_id("test_publisher_alpha");
    assert_eq!(id1, id2, "cc :139 the same publisher maps to the same id");
    assert!(id1 < 10000, "cc :130 the id is mod 10000");
}

#[test]
fn get_name_from_id_roundtrips() {
    // cc :142-:150 reverse lookup over mp_pub_ids.
    let name = "roundtrip_pub_u32";
    let id = MPDataBus::get_id(name);
    let found = MPDataBus::get_name_from_id(id);
    assert_eq!(found.as_deref(), Some(name), "cc :144-:149 the name round-trips");
}

#[test]
fn get_name_from_unregistered_id_returns_option() {
    // cc :150 return nullptr when no publisher maps to the id. The face is
    // Option<String>; a never-registered id yields None.
    let result = MPDataBus::get_name_from_id(u32::MAX);
    assert!(result.is_none(), "cc :150 an unregistered id returns None");
}

// ---------------------------------------------------------------------------
// _subscribe / _unsubscribe / _publish (cc :352-:410, :362-:386)
// ---------------------------------------------------------------------------

#[test]
fn subscribe_then_publish_dispatches() {
    // cc :352-:360 _subscribe inserts; cc :362-:386 _publish dispatches.
    let mut bus = MPDataBus::new();
    let mut handler = BaseDataHandler::new(std::ptr::null());
    handler.order = 1;
    let handler_ptr: *mut dyn DataHandler = &mut handler;

    bus.subscribe_raw(1, 100, handler_ptr);

    // The subscriber map now has one entry for (1, 100).
    assert!(bus.mp_pub_sub.contains_key(&PubSubKey(1, 100)));
    assert_eq!(bus.mp_pub_sub[&PubSubKey(1, 100)].len(), 1);

    // _publish to (1, 100) returns true (a subscriber exists).
    let mut event = DefaultDataEvent::default();
    let ok = bus.publish_raw(1, 100, &mut event, std::ptr::null_mut());
    assert!(ok, "cc :379 _publish returns true when subscribers exist");
}

#[test]
fn publish_to_unknown_key_returns_false() {
    // cc :365-:370 no subscribers -> log + return false.
    let mut bus = MPDataBus::new();
    let mut event = DefaultDataEvent::default();
    let ok = bus.publish_raw(42, 999, &mut event, std::ptr::null_mut());
    assert!(!ok, "cc :369 _publish returns false with no subscribers");
}

#[test]
fn subscribe_sorts_by_order() {
    // cc :359 std::sort(subs.begin(), subs.end(), compare);
    // compare (cc :328-:338): both non-zero -> ascending; non-zero before zero.
    let mut bus = MPDataBus::new();
    let mut h_zero = BaseDataHandler::new(std::ptr::null());
    h_zero.order = 0;
    let mut h_two = BaseDataHandler::new(std::ptr::null());
    h_two.order = 2;
    let mut h_one = BaseDataHandler::new(std::ptr::null());
    h_one.order = 1;

    // Insert out of order: zero, two, one.
    bus.subscribe_raw(2, 200, &mut h_zero);
    bus.subscribe_raw(2, 200, &mut h_two);
    bus.subscribe_raw(2, 200, &mut h_one);

    let subs = &bus.mp_pub_sub[&PubSubKey(2, 200)];
    assert_eq!(subs.len(), 3);
    // SAFETY: the handlers outlive this scope; read order only.
    let orders: Vec<u32> = unsafe { subs.iter().map(|&h| (*h).order()).collect() };
    // compare: order 1 and 2 both non-zero -> 1 < 2; order 0 goes last.
    assert_eq!(orders, vec![1, 2, 0], "cc :359 sorted: non-zero ascending, zero last");
}

#[test]
fn unsubscribe_removes_handler_and_prunes_empty() {
    // cc :388-:410 find + erase; erase the map entry when the SubList empties.
    let mut bus = MPDataBus::new();
    let mut handler = BaseDataHandler::new(std::ptr::null());
    handler.order = 0;
    let handler_ptr: *mut dyn DataHandler = &mut handler;

    bus.subscribe_raw(3, 300, handler_ptr);
    assert!(bus.mp_pub_sub.contains_key(&PubSubKey(3, 300)));

    bus.unsubscribe_raw(3, 300, handler_ptr);
    // cc :407-:409 the SubList emptied -> the map entry is erased.
    assert!(
        !bus.mp_pub_sub.contains_key(&PubSubKey(3, 300)),
        "cc :408 the empty SubList prunes the map entry"
    );
}

#[test]
fn unsubscribe_unknown_key_is_noop() {
    // cc :391-:396 no subscribers found -> return.
    let mut bus = MPDataBus::new();
    let mut handler = BaseDataHandler::new(std::ptr::null());
    // Should not panic.
    bus.unsubscribe_raw(99, 999, &mut handler);
    assert!(bus.mp_pub_sub.is_empty());
}

// ---------------------------------------------------------------------------
// receive_message (cc :184-:206) + stats
// ---------------------------------------------------------------------------

#[test]
fn receive_message_increments_stats() {
    // cc :184-:206 _publish + per-pub stats.
    let mut bus = MPDataBus::new();
    let mut handler = BaseDataHandler::new(std::ptr::null());
    handler.order = 0;
    bus.subscribe_raw(7, 700, &mut handler);

    let event = DefaultDataEvent::default();
    let info = MPEventInfo::new(&event as *const dyn DataEvent, 700, 7);
    bus.receive_message(&info);

    // cc :196 mp_pub_stats[pub_id].total_messages_received++
    let stats = bus.mp_pub_stats.get(&7).expect("cc :196 per-pub stats created");
    assert_eq!(stats.total_messages_received, 1, "cc :196 received incremented");
    // cc :197-:199 pub_res true -> delivered++.
    assert_eq!(stats.total_messages_delivered, 1, "cc :198 delivered incremented");
}

#[test]
fn sum_stats_aggregates_per_pub() {
    // cc :222-:236 aggregate mp_pub_stats -> mp_global_stats.
    let mut bus = MPDataBus::new();
    bus.mp_pub_stats.insert(
        1,
        MPDataBusStats {
            total_messages_received: 5,
            total_messages_delivered: 3,
            ..Default::default()
        },
    );
    bus.mp_pub_stats.insert(
        2,
        MPDataBusStats {
            total_messages_received: 7,
            total_messages_sent: 2,
            ..Default::default()
        },
    );

    bus.sum_stats();
    // cc :232-:238 accumulate.
    assert_eq!(bus.mp_global_stats.total_messages_received, 12, "5 + 7");
    assert_eq!(bus.mp_global_stats.total_messages_delivered, 3);
    assert_eq!(bus.mp_global_stats.total_messages_sent, 2);
}

#[test]
fn get_stats_copy_sums_then_copies() {
    // cc :212-:220 sum_stats + return the global copy.
    let mut bus = MPDataBus::new();
    bus.mp_pub_stats.insert(
        1,
        MPDataBusStats {
            total_messages_received: 4,
            ..Default::default()
        },
    );
    let copy = bus.get_stats_copy();
    assert_eq!(copy.total_messages_received, 4);
}

#[test]
fn reset_stats_zeroes_everything() {
    // cc :238-:246 zero all per-pub + global stats.
    let mut bus = MPDataBus::new();
    bus.mp_pub_stats.insert(
        1,
        MPDataBusStats {
            total_messages_received: 9,
            total_messages_sent: 3,
            ..Default::default()
        },
    );
    bus.mp_global_stats.total_messages_received = 99;

    bus.reset_stats();
    // cc :241-:254 zero each per-pub + the global.
    assert_eq!(bus.mp_global_stats, MPDataBusStats::default());
    for (_, s) in bus.mp_pub_stats.iter() {
        assert_eq!(*s, MPDataBusStats::default(), "cc :241-:247 each per-pub zeroed");
    }
}

// ---------------------------------------------------------------------------
// init (cc :66-:78) — the max_procs<=1 fast path
// ---------------------------------------------------------------------------

#[test]
fn init_single_proc_returns_one() {
    // cc :68-:71 if (max_procs <= 1) return 1.
    assert_eq!(MPDataBus::init(1), 1, "cc :70 single-process fast path");
    assert_eq!(MPDataBus::init(0), 1, "cc :70 max_procs <= 1");
    // The multi-proc path returns 0 (the transport leg rides as a seam).
    assert_eq!(MPDataBus::init(4), 0, "cc :86 multi-proc path (transport seam)");
}

// ---------------------------------------------------------------------------
// MPEventInfo + MPHelperFunctions constructors
// ---------------------------------------------------------------------------

#[test]
fn mp_event_info_ctor() {
    // h :106-:108 MPEventInfo(e, t, id).
    let event = DefaultDataEvent::default();
    let info = MPEventInfo::new(&event as *const dyn DataEvent, 42, 7);
    assert_eq!(info.pub_id, 7);
    assert_eq!(info.event_type, 42);
    assert!(!info.event.is_null());
}

#[test]
fn mp_helper_functions_ctor() {
    // h :115-:116 MPHelperFunctions(s, d).
    let helpers = MPHelperFunctions::new(std::ptr::null(), std::ptr::null());
    assert!(helpers.serializer.is_null());
    assert!(helpers.deserializer.is_null());
}

// ---------------------------------------------------------------------------
// new() / Default
// ---------------------------------------------------------------------------

#[test]
fn new_bus_is_empty() {
    // h :128 / cc :52-:56 the default ctor.
    let bus = MPDataBus::new();
    assert!(bus.mp_pub_sub.is_empty());
    assert!(bus.mp_pub_stats.is_empty());
    assert_eq!(bus.mp_global_stats, MPDataBusStats::default());
    assert!(!bus.enable_debug.load(std::sync::atomic::Ordering::Relaxed));
}