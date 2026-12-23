//! Parity twin for `src/pub_sub/http_body_event.rs` (row 75) — ground
//! `pub_sub/http_body_event.cc` 32 L + `.h` 49 L + the ground test
//! `pub_sub/test/pub_sub_http_body_event_test.cc` 81 L. The twin mirrors
//! the TWO CppUTest cases of the ground test (regular_event test:38-:57,
//! empty_data_event test:59-:75) one-for-one and pins the triple identity
//! by md5.

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn md5_hex(bytes: &[u8]) -> String {
    // the era twin's std-only m-d-5 (the h-l-p/a-c-m-d pre-c-e-d-e-n-t face)
    md5_rust(bytes)
}

fn md5_rust(input: &[u8]) -> String {
    // minimal std-only MD5 (the 24-era twins' sh-ape re-r-idd-en)
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let kk: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * (2u64.pow(32) as f64)) as u32)
        .collect();
    let mut msg = input.to_vec();
    let bitlen = (input.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    let mut a0 = 0x67452301u32;
    let mut b0 = 0xefcdab89u32;
    let mut c0 = 0x98badcfeu32;
    let mut d0 = 0x10325476u32;
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | ((!b) & d), i),
                1 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f2 = f
                .wrapping_add(a)
                .wrapping_add(kk[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::new();
    for v in [a0, b0, c0, d0] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn ground(rel: &str) -> String {
    read(&format!("{}/src/{rel}", ground_base()))
}



use snort3::pub_sub::http_body_event::HttpBodyEvent;

// ==========================================================================
// p01: the GROUND-TRIPLE IDENTITY (md5 pinned against the live ground tree).
// ==========================================================================
#[test]
fn ground_triple_identity()
{
    // .cc 32 L / 1289 B, md5 0abf9864ce769b90290323fd8bbe0700
    let cc = ground("pub_sub/http_body_event.cc");
    assert_eq!(md5_hex(cc.as_bytes()), "0abf9864ce769b90290323fd8bbe0700");
    assert_eq!(cc.lines().count(), 32);
    // .h 49 L / 2153 B, md5 3e14ceb1800350b254c62db4551e170c
    let h = ground("pub_sub/http_body_event.h");
    assert_eq!(md5_hex(h.as_bytes()), "3e14ceb1800350b254c62db4551e170c");
    assert_eq!(h.lines().count(), 49);
    // ground test 81 L / 2847 B, md5 9239609638b2120b34e4cc671a5fc65d
    let t = ground("pub_sub/test/pub_sub_http_body_event_test.cc");
    assert_eq!(md5_hex(t.as_bytes()), "9239609638b2120b34e4cc671a5fc65d");
    assert_eq!(t.lines().count(), 81);
}

// ==========================================================================
// p02: the ground test case `regular_event` (test:38-:57) one-for-one —
// 500 x 'A', client-originated, last piece; get_body must return the same
// bytes + length, is_data_from_client == true, is_last_piece == true.
// ==========================================================================
#[test]
fn regular_event()
{
    let in_message_length: i32 = 500;
    let in_message: Vec<u8> = vec![b'A'; 500]; // (std::string(500, 'A'), test:40-:41)
    let in_is_data_from_client = true;
    let last_piece = true;

    let event = HttpBodyEvent::new(
        Some(&in_message),
        in_message_length,
        in_is_data_from_client,
        last_piece,
    );

    let mut out_message_length = 0i32;
    let out_message = event.get_body(&mut out_message_length);

    assert_eq!(out_message_length, in_message_length); // test:53
    assert_eq!(out_message, Some(in_message.as_slice())); // test:54 (memcmp == 0)
    assert_eq!(event.is_data_from_client(), in_is_data_from_client); // test:55
    assert_eq!(event.is_last_piece(), last_piece); // test:56
}

// ==========================================================================
// p03: the ground test case `empty_data_event` (test:59-:75) one-for-one —
// nullptr/0 body, client-originated, NOT last piece; get_body must return
// the C nullptr face (None) with length 0, the flags pass through.
// ==========================================================================
#[test]
fn empty_data_event()
{
    let in_is_data_from_client = true;
    let last_piece = false;

    let event = HttpBodyEvent::new(None, 0, in_is_data_from_client, last_piece);

    let mut out_message_length = -1i32; // the C uninitialized int32 (test:66)
    let out_message = event.get_body(&mut out_message_length);
    assert!(out_message.is_none()); // test:71 (out_message == nullptr)
    assert_eq!(out_message_length, 0); // test:72
    assert_eq!(event.is_data_from_client(), in_is_data_from_client); // test:73
    assert_eq!(event.is_last_piece(), last_piece); // test:74
}
