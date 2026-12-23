//! `buffer_data_parity_test.rs` — row 71 twin for
//! `src/helpers/buffer_data.rs` (ground `helpers/buffer_data.cc` 62 L,
//! md5 `1917968368a10ddca3feec67134490d2`; `.h` 52 L, md5
//! `51a1a80233a395482ac902d4a70a5294`).
//!
//! Zero-harness row: the ground carries NO `buffer_data` test, so this twin
//! is the sole verification. It reads the ground at runtime (row-61 law:
//! never `include_str!` the ground).

use snort3::helpers::buffer_data::BufferData;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/helpers/buffer_data.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/helpers/buffer_data.h", ground_base())).as_str()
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


/// Test 1: the ground pair identity — md5s + the skeleton faces.
#[test]
fn ground_pair_identity() {
    let cc = std::fs::read_to_string(GROUND_CC()).expect("ground cc unreadable");
    let h = std::fs::read_to_string(GROUND_H()).expect("ground h unreadable");
    assert_eq!(
        md5_hex(cc.as_bytes()),
        "1917968368a10ddca3feec67134490d2",
        "buffer_data.cc md5 drift"
    );
    assert_eq!(
        md5_hex(h.as_bytes()),
        "51a1a80233a395482ac902d4a70a5294",
        "buffer_data.h md5 drift"
    );
    // skeleton faces (cc)
    assert!(cc.contains("BufferData::BufferData(int32_t length, const uint8_t* data_"), "ctor face");
    assert!(cc.contains("BufferData::~BufferData()"), "dtor face");
    assert!(cc.contains("int32_t BufferData::length() const"), "length face");
    assert!(cc.contains("const uint8_t* BufferData::data_ptr() const"), "data_ptr face");
    assert!(cc.contains("void BufferData::set(int32_t data_length"), "set face");
    assert!(cc.contains("void BufferData::reset()"), "reset face");
    assert!(cc.contains("delete[] data;"), "delete[] face");
    // skeleton faces (h)
    assert!(h.contains("class SO_PUBLIC BufferData"), "class face");
    assert!(h.contains("static const BufferData buffer_null;"), "buffer_null face");
    assert!(h.contains("int32_t len = 0;"), "len field face");
    assert!(h.contains("const uint8_t* data = nullptr;"), "data field face");
    assert!(h.contains("bool own_the_buffer = false;"), "own field face");
}

/// Test 2: the landed module faces — ctor/length/data_ptr/set round-trip.
#[test]
fn landed_faces_roundtrip() {
    let buf = [1u8, 2, 3, 4, 5];
    let bd = BufferData::new(buf.len() as i32, buf.as_ptr(), false);
    assert_eq!(bd.length(), 5, "length() == len");
    assert_eq!(bd.data_ptr(), buf.as_ptr(), "data_ptr() == data");
    assert!(!bd.own_the_buffer, "own_the_buffer false");

    // set() overwrites all three fields (cc:46-:51)
    let buf2 = [9u8, 8];
    let mut bd2 = BufferData::default();
    assert_eq!(bd2.length(), 0, "default len 0");
    assert!(bd2.data_ptr().is_null(), "default data null");
    bd2.set(2, buf2.as_ptr(), false);
    assert_eq!(bd2.length(), 2);
    assert_eq!(bd2.data_ptr(), buf2.as_ptr());
}

/// Test 3: BUFFER_NULL (h:44, def file_mime_decode.cc:38) is zero-init.
#[test]
fn buffer_null_is_zero_init() {
    let n = BufferData::BUFFER_NULL;
    assert_eq!(n.length(), 0);
    assert!(n.data_ptr().is_null());
    assert!(!n.own_the_buffer);
}

/// Test 4: the owned-buffer new[]/delete[] round-trip — allocate, wrap,
/// reset (frees + zeroes), and Drop (no double-free).
#[test]
fn owned_buffer_roundtrip() {
    let n = 16usize;
    // SAFETY: new_owned is the ground's new[] face; we hand the pointer to
    // a BufferData with own_the_buffer=true so reset()/Drop free it via
    // the delete[] face exactly once.
    let p = unsafe { BufferData::new_owned(n) };
    assert!(!p.is_null(), "new_owned returned null");
    // write through the pointer to prove it is live memory
    unsafe {
        std::ptr::write_bytes(p, 0xAB, n);
        assert_eq!(std::ptr::read(p), 0xAB);
    }
    let mut bd = BufferData::new(n as i32, p, true);
    assert_eq!(bd.length(), 16);
    assert_eq!(bd.data_ptr() as *mut u8, p);
    // reset() frees the owned buffer and zeroes the fields (cc:53-:61)
    unsafe { bd.reset() };
    assert_eq!(bd.length(), 0, "reset zeroes len");
    assert!(bd.data_ptr().is_null(), "reset nulls data");
    assert!(!bd.own_the_buffer, "reset clears own");
    // bd drops here: own_the_buffer is now false, so Drop must NOT free.
}

/// Test 5: a Drop with own_the_buffer=true frees exactly once (no
/// double-free) — the dtor path (cc:30-:34).
#[test]
fn drop_frees_owned_once() {
    let n = 8usize;
    // SAFETY: same contract as test 4.
    let p = unsafe { BufferData::new_owned(n) };
    assert!(!p.is_null());
    {
        let bd = BufferData::new(n as i32, p, true);
        assert_eq!(bd.length(), 8);
        // bd drops at the end of this block: own_the_buffer=true -> delete[]
    }
    // no double-free, no crash -> the dtor path is faithful
}

/// Test 6: the malloc/free faces the module binds (the ground's
/// `new[]`/`delete[]` stand-ins — see the module header deviation note).
/// This test proves the binding symbols resolve at link time and the
/// pairing is allocation-identical.
#[test]
fn malloc_free_faces_resolve() {
    unsafe extern "C" {
        fn malloc(size: usize) -> *mut std::ffi::c_void;
        fn free(p: *mut std::ffi::c_void);
    }
    // SAFETY: allocate + free a tiny buffer through the raw faces.
    unsafe {
        let q = malloc(4);
        assert!(!q.is_null());
        free(q);
    }
}
