//! U60 parity: `memory/heap_interface.h` `HeapInterface` (heap_interface.h:30-54).
//!
//! Ground identity: heap_interface.h 58 L md5 bb7f2cc2ff75e7f0a6c25f7154cf84d4.
//!
//! `HeapInterface` is a pure-virtual interface class — the abstract heap-stats
//! face. The Rust twin models it as the `HeapInterface` trait (uint64_t& out-params
//! become return tuples) plus the `get_instance()` opaque seat.

use std::fs;
use std::path::Path;
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| ground_base()).as_str()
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
use snort3::memory::heap_interface::{HeapInterface, heap_get_instance, heap_set_instance};

fn ground(rel: &str) -> String {
    let p = Path::new(ground_lit_1()).join(rel);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}
const H: &str = "src/memory/heap_interface.h";

// A mock heap-interface impl for the trait-shape test.
struct MockHeap {
    epoch: u64,
    total: u64,
    alloc: u64,
    dealloc: u64,
}

impl HeapInterface for MockHeap {
    fn main_init(&mut self) {}
    fn thread_init(&mut self) {}
    fn get_process_total(&mut self, _bump_epoch: bool) -> (u64, u64) {
        (self.epoch, self.total)
    }
    fn get_thread_allocs(&mut self) -> (u64, u64) {
        (self.alloc, self.dealloc)
    }
}

#[test]
fn ground_heap_interface_shape() {
    // heap_interface.h:30-54: class HeapInterface { pure-virtual main_init,
    // thread_init, get_process_total, get_thread_allocs; default-empty
    // get_debug_stats/print_stats/get_aux_counts/profile_config/dump_profile/
    // show_profile_config; static get_instance(); }.
    let s = ground(H);
    let body: String = s.lines().skip(29).take(25).collect();
    assert!(body.contains("class HeapInterface"), "class decl");
    assert!(body.contains("virtual void main_init() = 0"), "main_init pure");
    assert!(body.contains("virtual void thread_init() = 0"), "thread_init pure");
    assert!(body.contains("get_process_total"), "get_process_total");
    assert!(body.contains("get_thread_allocs"), "get_thread_allocs");
    assert!(body.contains("static HeapInterface* get_instance()"), "get_instance");
}

#[test]
fn ground_identity() {
    let h = ground(H);
    assert_eq!(md5_hex(h.as_bytes()), "bb7f2cc2ff75e7f0a6c25f7154cf84d4", "heap_interface.h md5");
}

#[test]
fn heap_interface_trait_default_stats_zero() {
    // The ground's default-empty get_debug_stats/get_aux_counts zero their
    // out-params; the Rust trait default impls return the zero tuples.
    let mut m = MockHeap { epoch: 0, total: 0, alloc: 0, dealloc: 0 };
    assert_eq!(m.get_debug_stats(), (0, 0, 0, 0), "default debug stats zero");
    assert_eq!(m.get_aux_counts(), (0, 0, 0, 0), "default aux counts zero");
}

#[test]
fn heap_interface_trait_get_process_total() {
    let mut m = MockHeap { epoch: 7, total: 42, alloc: 0, dealloc: 0 };
    assert_eq!(m.get_process_total(true), (7, 42), "process total round-trips");
}

#[test]
fn heap_interface_trait_get_thread_allocs() {
    let mut m = MockHeap { epoch: 0, total: 0, alloc: 100, dealloc: 25 };
    assert_eq!(m.get_thread_allocs(), (100, 25), "thread allocs round-trip");
}

#[test]
fn heap_get_instance_null_initially() {
    // The seat is null until a concrete allocator registers (test order: this
    // runs against a fresh seat only if no other test set it; we set+reset here).
    heap_set_instance(std::ptr::null_mut());
    assert!(heap_get_instance().is_null(), "seat null after reset");
}

#[test]
fn heap_set_get_instance_round_trip() {
    let mut m = MockHeap { epoch: 0, total: 0, alloc: 0, dealloc: 0 };
    let ptr = &mut m as *mut MockHeap as *mut std::os::raw::c_void;
    heap_set_instance(ptr);
    assert_eq!(heap_get_instance(), ptr, "seat round-trips");
    // reset for other tests
    heap_set_instance(std::ptr::null_mut());
}
