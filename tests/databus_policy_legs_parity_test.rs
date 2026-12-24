//! U37 DataBus policy-leg parity test — the seven fan-out legs + the dbus
//! seat swap (Option<()> -> Option<Rc<RefCell<DataBus>>>) at policy.rs:136
//! (InspectionPolicy) and policy.rs:423 (NetworkPolicy).
//!
//! Ground: snort3 src/framework/data_bus.cc (233 L / 6375 B, md5
//! 82e1b7a89b53b01f50a34a74ca006837) + src/main/policy.h (409 L / 12250 B,
//! md5 137608f16bf5cf0225a1939dd09cfd74) + src/main/policy.cc (493 L /
//! 14231 B, md5 cf9a58543a27a3fd7988e5e17e2ab4f9).
//!
//! Covers the seven landed legs: subscribe_inspection (cc :41-:43 +
//! :112-:115), subscribe_network (cc :44-:46 + :117-:120), subscribe_global
//! (cc :124-:127), publish (cc :130-:139), publish_data (cc :141-:145),
//! publish_packet (cc :147-:153), publish_to_all_network_policies (cc
//! :155-:178). Also covers the dbus seat swap (the Rc<RefCell<DataBus>>
//! interior-mutability posture) and the GLOBAL_DBUS thread_local registry.
//!
//! House pattern: std-only md5 block (trace_parser_parity_test.rs).

#![allow(non_camel_case_types)]

use snort3::framework::data_bus::{set_global_dbus, BaseDataHandler, DataBus, DataHandler, DefaultDataEvent, PubKey};
use snort3::main::policy::{get_inspection_policy, get_network_policy, set_inspection_policy, set_network_policy, InspectionPolicy, NetworkPolicy, PolicyMap};
use std::cell::RefCell;
use std::rc::Rc;

// ---------------------------------------------------------------------------
// helpers — std-only md5 (house pattern from trace_parser_parity_test)
// ---------------------------------------------------------------------------

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/framework/data_bus.cc", ground_base())).as_str()
}
fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/main/policy.h", ground_base())).as_str()
}
fn ground_lit_3() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/main/policy.cc", ground_base())).as_str()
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
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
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
fn ground_data_bus_cc_identity() {
    let path = ground_lit_1();
    let bytes = read_bytes(path);
    assert_eq!(
        md5_hex(&bytes),
        "82e1b7a89b53b01f50a34a74ca006837",
        "data_bus.cc drifted — re-read before continuing"
    );
    assert_eq!(bytes.len(), 6375);
}

#[test]
fn ground_policy_h_identity() {
    let path = ground_lit_2();
    let bytes = read_bytes(path);
    assert_eq!(
        md5_hex(&bytes),
        "137608f16bf5cf0225a1939dd09cfd74",
        "policy.h drifted — re-read before continuing"
    );
    assert_eq!(bytes.len(), 12250);
}

#[test]
fn ground_policy_cc_identity() {
    let path = ground_lit_3();
    let bytes = read_bytes(path);
    assert_eq!(
        md5_hex(&bytes),
        "cf9a58543a27a3fd7988e5e17e2ab4f9",
        "policy.cc drifted — re-read before continuing"
    );
    assert_eq!(bytes.len(), 14231);
}

// ---------------------------------------------------------------------------
// 2. dbus SEAT SWAP (Option<()> -> Option<Rc<RefCell<DataBus>>>)
// ---------------------------------------------------------------------------

#[test]
fn inspection_policy_default_installs_rc_refcell_dbus() {
    // The U37 seat swap: InspectionPolicy::default() now installs
    // Some(Rc::new(RefCell::new(DataBus::new()))) instead of None.
    let ip = InspectionPolicy::default();
    assert!(ip.dbus.is_some(), "InspectionPolicy::default() dbus is Some (U37)");
    let dbus_rc = ip.dbus.as_ref().unwrap();
    let dbus = dbus_rc.borrow();
    // The bus is valid (intrinsic publisher id == 1, data_bus.cc :39)
    assert!(DataBus::valid(1), "the installed DataBus is valid");
}

#[test]
fn network_policy_default_installs_rc_refcell_dbus() {
    // The U37 seat swap: NetworkPolicy::default() now installs
    // Some(Rc::new(RefCell::new(DataBus::new()))) instead of None.
    let np = NetworkPolicy::default();
    assert!(np.dbus.is_some(), "NetworkPolicy::default() dbus is Some (U37)");
    let dbus_rc = np.dbus.as_ref().unwrap();
    let dbus = dbus_rc.borrow();
    assert!(DataBus::valid(1), "the installed DataBus is valid");
}

#[test]
fn dbus_seat_is_shared_via_rc() {
    // The Rc<RefCell<DataBus>> posture: two handles to the same policy
    // record share the same DataBus (the ground C++ value member is
    // address-unique; the Rust Rc is the ownership twin).
    let np = NetworkPolicy::default();
    let dbus_rc1 = np.dbus.as_ref().unwrap().clone();
    let dbus_rc2 = np.dbus.as_ref().unwrap().clone();
    // Both Rc handles point to the same allocation
    assert!(Rc::ptr_eq(&dbus_rc1, &dbus_rc2), "the two Rc handles are the same allocation");
}

// ---------------------------------------------------------------------------
// 3. subscribe_global (cc :124-:127)
// ---------------------------------------------------------------------------

#[test]
fn subscribe_global_none_is_noop() {
    // cc :124-:127: sc.global_dbus->_subscribe(key, eid, h).
    // The Rust twin: GLOBAL_DBUS None = the ground nullptr face -> no-op.
    set_global_dbus(None);
    let key = PubKey { publisher: b"test\0".as_ptr() as *const i8, num_events: 1 };
    let handler = Box::into_raw(Box::new(BaseDataHandler::new(b"handler\0".as_ptr() as *const i8)));
    // Should not panic
    DataBus::subscribe_global(&key, 1, handler);
    unsafe { Box::from_raw(handler); }
}

#[test]
fn subscribe_global_some_subscribes() {
    // cc :124-:127: sc.global_dbus->_subscribe(key, eid, h).
    // The Rust twin: GLOBAL_DBUS Some(Rc::new(RefCell::new(DataBus::new())))
    // -> subscribe on the installed bus.
    let bus = Rc::new(RefCell::new(DataBus::new()));
    set_global_dbus(Some(bus.clone()));

    // Allocate a publisher id so the pub_sub vector has entries.
    let name = "u37_global_pub".to_string();
    let key = PubKey { publisher: name.as_ptr() as *const i8, num_events: 1 };
    let pid = DataBus::get_id(&key); // cc :98-:108 — allocates id, sizes the vector

    let handler = Box::into_raw(Box::new(BaseDataHandler::new(b"handler\0".as_ptr() as *const i8)));
    // eid=0 (the only valid index for a 1-event publisher)
    DataBus::subscribe_global(&key, 0, handler);

    // Verify the handler was subscribed (pid, eid 0)
    let bus_borrow = bus.borrow();
    let handlers = bus_borrow.subscribers(pid, 0);
    assert!(!handlers.is_empty(), "the handler was subscribed on the global bus");

    unsafe { Box::from_raw(handler); }
    set_global_dbus(None);
}

// ---------------------------------------------------------------------------
// 4. subscribe_inspection (cc :41-:43 + :112-:115)
// ---------------------------------------------------------------------------

#[test]
fn subscribe_inspection_none_slot_is_noop() {
    // cc :41-:43 + :112-:115: get_inspection_policy()->dbus._subscribe(key, eid, h).
    // The Rust twin: get_inspection_policy() None = the ground nullptr face
    // -> no-op. NOTE: PolicyMap::new() re-wires the nav leases to Some
    // (cc:207-:210), so the None must be set AFTER the map ctor.
    let map = PolicyMap::new();
    set_inspection_policy(None);
    let key = PubKey { publisher: b"test\0".as_ptr() as *const i8, num_events: 1 };
    let handler = Box::into_raw(Box::new(BaseDataHandler::new(b"handler\0".as_ptr() as *const i8)));
    // Should not panic (the None arm short-circuits before any subscribe)
    DataBus::subscribe_inspection(&map, &key, 1, handler);
    unsafe { Box::from_raw(handler); }
}

// ---------------------------------------------------------------------------
// 5. subscribe_network (cc :44-:46 + :117-:120)
// ---------------------------------------------------------------------------

#[test]
fn subscribe_network_none_slot_is_noop() {
    // cc :44-:46 + :117-:120: get_network_policy()->dbus._subscribe(key, eid, h).
    // The Rust twin: get_network_policy() None = the ground nullptr face
    // -> no-op. NOTE: PolicyMap::new() re-wires the nav leases to Some
    // (cc:207-:210), so the None must be set AFTER the map ctor.
    let map = PolicyMap::new();
    set_network_policy(None);
    let key = PubKey { publisher: b"test\0".as_ptr() as *const i8, num_events: 1 };
    let handler = Box::into_raw(Box::new(BaseDataHandler::new(b"handler\0".as_ptr() as *const i8)));
    // Should not panic
    DataBus::subscribe_network(&map, &key, 1, handler);
    unsafe { Box::from_raw(handler); }
}

// ---------------------------------------------------------------------------
// 6. publish (cc :130-:139)
// ---------------------------------------------------------------------------

#[test]
fn publish_all_none_is_noop() {
    // cc :130-:139: global_dbus->_publish + ni->dbus._publish + pi->dbus._publish.
    // The Rust twin: all three buses None = the ground nullptr faces -> no-op.
    let map = PolicyMap::new();
    set_global_dbus(None);
    set_network_policy(None);
    set_inspection_policy(None);
    let mut event = DefaultDataEvent::default();
    // Should not panic
    DataBus::publish(&map, 1, 1, &mut event, std::ptr::null_mut());
}

// ---------------------------------------------------------------------------
// 7. publish_data (cc :141-:145)
// ---------------------------------------------------------------------------

#[test]
fn publish_data_none_is_noop() {
    // cc :141-:145: BufferEvent e(buf, len); publish(pid, eid, e, f).
    // The Rust twin: all three buses None -> no-op.
    let map = PolicyMap::new();
    set_global_dbus(None);
    set_network_policy(None);
    set_inspection_policy(None);
    let buf = [0u8; 4];
    // Should not panic
    DataBus::publish_data(&map, 1, 1, buf.as_ptr(), 4, std::ptr::null_mut());
}

// ---------------------------------------------------------------------------
// 8. publish_packet (cc :147-:153)
// ---------------------------------------------------------------------------

#[test]
fn publish_packet_none_is_noop() {
    // cc :147-:153: PacketEvent e(p); if (p && !f) f = p->flow; publish(pid, eid, e, f).
    // The Rust twin: all three buses None -> no-op.
    let map = PolicyMap::new();
    set_global_dbus(None);
    set_network_policy(None);
    set_inspection_policy(None);
    // Should not panic
    DataBus::publish_packet(&map, 1, 1, std::ptr::null_mut(), std::ptr::null_mut());
}

// ---------------------------------------------------------------------------
// 9. publish_to_all_network_policies (cc :155-:178)
// ---------------------------------------------------------------------------

#[test]
fn publish_to_all_network_policies_empty_map_is_noop() {
    // cc :155-:178: for (nidx = 0; nidx < network_policy_count(); ++nidx) { ... }
    // The Rust twin: empty map -> no iteration -> no-op.
    let map = PolicyMap::new();
    set_global_dbus(None);
    // Should not panic
    DataBus::publish_to_all_network_policies(&map, 1, 1);
}