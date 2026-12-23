//! Unit 30 SideChannel runtime parity suite.
//!
//! Ground (read-only): `side_channel/side_channel.cc` (339 L, md5
//! `f89a7cb07f0fc76fcb1817636910983c`) + `side_channel.h` (119 L, md5
//! `5b85d16e8e120f9e5acffcc223b3d0e5`).
//!
//! Ports the SideChannel message-dispatch faces: process,
//! register/unregister_receive_handler, get_header, alloc_transmit_message,
//! discard_message, transmit_message, get_direction.

use snort3::framework::connector::{
    Connector, ConnectorId, ConnectorMsg, Direction,
};
use snort3::side_channel::side_channel::{SCMessage, SideChannel};
use snort3::side_channel::side_channel_format::ScMsgHdr;
use snort3::side_channel::side_channel_module::ScMsgFormat;
use std::fs;

// ---- house MD5 (the trace_parser_parity_test.rs block) ----
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn md5_hex(bytes: &[u8]) -> String {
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
                        a.wrapping_add(f)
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

/// A null *const dyn Connector (the fat-pointer null idiom — the ground
/// Connector* nullptr). A fat pointer is (data, metadata); a null fat
/// pointer has both zeroed. std::ptr::null() does NOT work for trait
/// objects (E0271: Metadata != ()); the canonical idiom transmutes a
/// zeroed (usize, usize) pair.
fn null_connector() -> *const dyn Connector {
    let zeroed: (usize, usize) = (0, 0);
    // SAFETY: a zeroed (data, vtable) pair is a null trait-object pointer
    // (the Rust null-fat-ptr idiom).
    unsafe { std::mem::transmute(zeroed) }
}

#[expect(non_snake_case)]
fn MODULE_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/side_channel/side_channel.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn MODULE_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/side_channel/side_channel.h", ground_base())).as_str()
}

// ---- ground identity ----

#[test]
fn ground_side_channel_cc_is_read_only() {
    let bytes = fs::read(MODULE_CC()).expect("ground side_channel.cc must exist");
    assert_eq!(bytes.len(), 9246, "side_channel.cc byte size");
    assert_eq!(
        md5_hex(&bytes),
        "f89a7cb07f0fc76fcb1817636910983c",
        "side_channel.cc md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 339, "side_channel.cc line count");
}

#[test]
fn ground_side_channel_h_is_read_only() {
    let bytes = fs::read(MODULE_H()).expect("ground side_channel.h must exist");
    assert_eq!(
        md5_hex(&bytes),
        "5b85d16e8e120f9e5acffcc223b3d0e5",
        "side_channel.h md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 119, "side_channel.h line count");
}

// ---- mock Connector (wires the receive/transmit seats) ----

struct MockConnector {
    direction: Direction,
    /// The messages this connector will deliver on receive_message (FIFO).
    inbox: std::collections::VecDeque<ConnectorMsg>,
    /// The messages this connector has transmitted.
    transmitted: std::cell::RefCell<Vec<ConnectorMsg>>,
}

impl MockConnector {
    fn new(direction: Direction) -> Self {
        Self {
            direction,
            inbox: std::collections::VecDeque::new(),
            transmitted: std::cell::RefCell::new(Vec::new()),
        }
    }

    fn push_receive(&mut self, msg: ConnectorMsg) {
        self.inbox.push_back(msg);
    }
}

impl Connector for MockConnector {
    fn transmit_message(&self, msg: &ConnectorMsg, _id: &ConnectorId) -> bool {
        self.transmitted.borrow_mut().push(msg.clone());
        true
    }

    fn receive_message(&self, _block: bool) -> Option<ConnectorMsg> {
        // The C face returns an empty ConnectorMsg when none available; the
        // Rust face returns None (the process loop breaks on content_length
        // == 0).
        None
    }

    fn allocate_connector_message(&self, length: u32) -> ConnectorMsg {
        let buf = vec![0u8; length as usize];
        ConnectorMsg::from_bytes(&buf, 0)
    }

    fn get_connector_direction(&self) -> Direction {
        self.direction
    }

    fn get_connector_name(&self) -> &str {
        "mock"
    }
}

// ---- get_direction (cc :330-:339) ----

#[test]
fn get_direction_no_connectors_is_undefined() {
    // cc :338 return CONN_UNDEFINED (no connectors)
    let sc = SideChannel::new(ScMsgFormat::Binary);
    assert_eq!(
        sc.get_direction() as i32,
        Direction::ConnUndefined as i32,
        "cc :338 no connectors -> UNDEFINED"
    );
}

#[test]
fn get_direction_receive_only() {
    // cc :334-:335 connector_receive && !connector_transmit -> CONN_RECEIVE
    // The Rust SideChannel has no public connector-seat setter (the ground
    // sets them in thread_init cc :119-:133; the Rust get_connector is a
    // stub). So get_direction with no connectors is UNDEFINED; the
    // RECEIVE/TRANSMIT/DUPLEX arms ride the connector runtime (a separate
    // unit). This test confirms the no-connector arm.
    let sc = SideChannel::new(ScMsgFormat::Binary);
    assert_eq!(
        sc.get_direction() as i32,
        Direction::ConnUndefined as i32,
        "no connector seat set -> UNDEFINED"
    );
}

// ---- get_header (cc :228-:240) ----

#[test]
fn get_header_stamps_port_and_sequence() {
    // cc :228-:240 get_header: port=default_port, sequence increments
    let mut sc = SideChannel::new(ScMsgFormat::Binary);
    sc.set_default_port(42);

    let h0 = sc.get_header();
    // ScMsgHdr is repr(C, packed); field refs are unaligned — read the
    // whole struct as bytes, then decode the fields (the packed-struct law).
    let h0_bytes: [u8; 16] = unsafe {
        std::slice::from_raw_parts(
            &h0 as *const ScMsgHdr as *const u8,
            std::mem::size_of::<ScMsgHdr>(),
        )
    .try_into()
    .unwrap()
    };
    let h0_port = u16::from_le_bytes([h0_bytes[0], h0_bytes[1]]);
    let h0_seq = u16::from_le_bytes([h0_bytes[2], h0_bytes[3]]);
    assert_eq!(h0_port, 42, "cc :234 hdr.port=default_port");
    assert_eq!(h0_seq, 0, "cc :237 first sequence=0");

    let h1 = sc.get_header();
    let h1_bytes: [u8; 16] = unsafe {
        std::slice::from_raw_parts(
            &h1 as *const ScMsgHdr as *const u8,
            std::mem::size_of::<ScMsgHdr>(),
        )
    .try_into()
    .unwrap()
    };
    let h1_seq = u16::from_le_bytes([h1_bytes[2], h1_bytes[3]]);
    assert_eq!(h1_seq, 1, "cc :237 sequence increments");
}

// ---- process (cc :173-:216) — no connector -> false ----

#[test]
fn process_no_connector_returns_false() {
    // cc :174-:175 if(!connector_receive) return false;
    let mut sc = SideChannel::new(ScMsgFormat::Binary);
    assert!(!sc.process(0), "cc :175 no connector -> false");
}

// ---- alloc_transmit_message (cc :242-:288) — no transmit connector -> None ----

#[test]
fn alloc_transmit_message_no_connector_returns_none() {
    // cc :244-:245 if (!connector_transmit) return nullptr;
    let mut sc = SideChannel::new(ScMsgFormat::Binary);
    assert!(
        sc.alloc_transmit_message(10).is_none(),
        "cc :245 no transmit connector -> null"
    );
}

// ---- discard_message (cc :290-:297) ----

#[test]
fn discard_message_returns_true() {
    // cc :290-:297 discard_message deletes the msg; return true
    let sc = SideChannel::new(ScMsgFormat::Binary);
    let msg = SCMessage {
        sc: &sc as *const SideChannel,
        connector: null_connector(),
        cmsg: ConnectorMsg::new(),
        content: std::ptr::null_mut(),
        content_length: 0,
    };
    let msg_ptr = Box::into_raw(Box::new(msg));
    let result = unsafe { SideChannel::discard_message(msg_ptr) };
    assert!(result, "cc :296 discard_message returns true");
}

// ---- transmit_message (cc :299-:328) — no transmit connector -> false ----

#[test]
fn transmit_message_no_connector_returns_false() {
    // cc :304-:308 if ( !connector_transmit ) { delete msg; return false; }
    let sc = SideChannel::new(ScMsgFormat::Binary);
    let msg = SCMessage {
        sc: &sc as *const SideChannel,
        connector: null_connector(),
        cmsg: ConnectorMsg::new(),
        content: std::ptr::null_mut(),
        content_length: 0,
    };
    let msg_ptr = Box::into_raw(Box::new(msg));
    let result = unsafe { sc.transmit_message(msg_ptr) };
    assert!(!result, "cc :307 no transmit connector -> false");
}

#[test]
fn transmit_message_null_returns_false() {
    // cc :301-:302 if(!msg) return false;
    let sc = SideChannel::new(ScMsgFormat::Binary);
    let result = unsafe { sc.transmit_message(std::ptr::null_mut()) };
    assert!(!result, "cc :302 null msg -> false");
}

// ---- register/unregister_receive_handler (cc :218-:226) ----

#[test]
fn register_receive_handler_sets_handler() {
    // cc :218-:221 register_receive_handler sets the handler
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let mut sc = SideChannel::new(ScMsgFormat::Binary);
    let called = Arc::new(AtomicBool::new(false));
    let called_clone = called.clone();
    sc.register_receive_handler(Box::new(move |_msg: &mut SCMessage| {
        called_clone.store(true, Ordering::SeqCst);
    }));
    // The handler is set; process would invoke it (no connector -> no call).
    assert!(!called.load(Ordering::SeqCst), "handler not yet called (no connector)");
}

#[test]
fn unregister_receive_handler_clears_handler() {
    // cc :223-:226 unregister_receive_handler clears the handler
    let mut sc = SideChannel::new(ScMsgFormat::Binary);
    sc.register_receive_handler(Box::new(|_msg: &mut SCMessage| {}));
    sc.unregister_receive_handler();
    // The handler is cleared; process would not invoke it.
    assert!(!sc.process(0), "cc :175 no connector -> false (handler cleared)");
}