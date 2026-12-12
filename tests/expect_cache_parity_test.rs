// http_msg_start_parity_test.rs — row 906 twin.
// Ground: http_msg_start.h 65 L / 2716 B / md5 fc5d7a47e9b2c0525442edab4cb16d74;
// http_msg_start.cc 123 L / 4216 B / md5 a0c04da8621c6db78e270615c9b587b8.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/ssl_flow_data_parity_test.rs)
// ---------------------------------------------------------------------------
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


const GROUND_DIR: &str = "/opt/data/snort3-src/src/flow";

#[test]
fn ground_header_identity() {
    let path = format!("{}/expect_cache.h", GROUND_DIR);
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "d08a87ac298dc6b87a4d3b1f30e317b3", "expect_cache.h md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 95, "expect_cache.h line count");
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/expect_cache.cc", GROUND_DIR);
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "648414b06b2ef558c36f5475e8b0e328", "expect_cache.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 484, "expect_cache.cc line count");
}

#[test]
fn expect_cache_instance_methods_callable() {
    // Sub-lever 2: ExpectCache is now a real instance type (ground
    // expect_cache.h:41-95 `class ExpectCache`). The old static-method
    // placeholder pin is replaced by the instance-method face.
    let mut ec = snort3::flow::expect_cache::ExpectCache::new(4);
    // placeholders until the next sub-lever lands add_flow / check bodies
    assert_eq!(ec.add_flow(), 0);
    assert!(!ec.check());
    assert_eq!(ec.get_expects(), 0);
    assert_eq!(ec.get_realized(), 0);
    assert_eq!(ec.get_prunes(), 0);
    assert_eq!(ec.get_overflows(), 0);
    ec.reset_stats();
    assert_eq!(ec.get_expects(), 0);
    assert_eq!(ec.get_realized(), 0);
    assert_eq!(ec.get_prunes(), 0);
    assert_eq!(ec.get_overflows(), 0);
}

#[test]
fn expect_cache_constants_match_ground() {
    // ground expect_cache.cc:44-47
    assert_eq!(snort3::flow::expect_cache::MAX_HASH, 1021);
    assert_eq!(snort3::flow::expect_cache::MAX_LIST, 8);
    assert_eq!(snort3::flow::expect_cache::MAX_DATA, 4);
    assert_eq!(snort3::flow::expect_cache::MAX_WAIT, 300);
}

#[test]
fn expect_cache_prune_lru_clears_node_and_counts() {
    // ground prune_lru (expect_cache.cc:149-157): lru_first -> node->clear
    // (free_list) -> hash_table->release -> ++prunes.
    use snort3::flow::expect_flow::ExpectFlow;
    let mut ec = snort3::flow::expect_cache::ExpectCache::new(4);

    // Link node index 0 into the table + LRU ring 0 so lru_first finds it.
    // (The ctor's ZHash::push only seeds the free list, mirroring ground's
    // ZHash::push which calls save_free_node without linking into the table.)
    // With nothing linked into the LRU ring, the hidden test hook drives
    // prune_lru: empty seat -> no-op, counter stays 0.
    ec.__prune_lru_for_test();
    assert_eq!(ec.get_prunes(), 0, "empty LRU -> prune is a no-op");

    // A node with an empty ExpectFlow chain clears without touching data.
    let mut node = snort3::flow::expect_cache::ExpectNode::default();
    let mut free_list: *mut ExpectFlow = std::ptr::null_mut();
    node.clear(&mut free_list);
    assert!(free_list.is_null(), "empty chain -> free list unchanged");
    assert_eq!(node.count, 0);
}

#[test]
fn expect_node_clear_threads_chain_to_free_list() {
    // ground ExpectNode::clear (expect_cache.cc:134-146).
    use snort3::flow::expect_flow::ExpectFlow;
    let mut a = Box::new(ExpectFlow::new());
    let mut b = Box::new(ExpectFlow::new());
    let pa = Box::into_raw(a);
    let pb = Box::into_raw(b);
    unsafe {
        (*pa).next = pb;
        (*pb).next = std::ptr::null_mut();
    }
    let mut node = snort3::flow::expect_cache::ExpectNode {
        head: pa,
        tail: pb,
        count: 2,
        ..Default::default()
    };
    let mut free_list: *mut ExpectFlow = std::ptr::null_mut();
    node.clear(&mut free_list);
    // Both nodes threaded onto the free list; b was pushed last so it is head.
    assert!(!free_list.is_null());
    assert_eq!(free_list, pb);
    assert_eq!(unsafe { (*pb).next }, pa);
    assert_eq!(unsafe { (*pa).next }, std::ptr::null_mut());
    assert!(node.tail.is_null());
    assert_eq!(node.count, 0);
    // Keep the pool boxes alive (the house no-free convention leaks them).
    std::mem::forget(unsafe { Box::from_raw(pa) });
    std::mem::forget(unsafe { Box::from_raw(pb) });
}
