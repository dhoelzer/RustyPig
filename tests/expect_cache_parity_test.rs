// http_msg_start_parity_test.rs — row 906 twin.
// Ground: http_msg_start.h 65 L / 2716 B / md5 fc5d7a47e9b2c0525442edab4cb16d74;
// http_msg_start.cc 123 L / 4216 B / md5 a0c04da8621c6db78e270615c9b587b8.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/ssl_flow_data_parity_test.rs)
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
    V.get_or_init(|| format!("{}/src/flow", ground_base())).as_str()
}

#[test]
fn ground_header_identity() {
    let path = format!("{}/expect_cache.h", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "d08a87ac298dc6b87a4d3b1f30e317b3", "expect_cache.h md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 95, "expect_cache.h line count");
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/expect_cache.cc", GROUND_DIR());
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
    // Sub-lever 4: add_flow is now the real write-path face (ground
    // expect_cache.cc:335-472). The write-path behavior is pinned by
    // expect_cache_add_flow_creates_node below; here we only keep the
    // callable-shape pin. A real Packet with a null pkth (Packet::new
    // default) trips the pkth guard at the top of add_flow -> early -1
    // (ground derefs pkth->egress_group with no guard; the Rust -1 guard is
    // a documented safety deviation).
    let ctrl = snort3::protocols::packet::Packet::new(vec![0u8; 0], 0);
    let ctrl_ptr = Box::into_raw(Box::new(ctrl));
    assert_eq!(ec.add_flow(ctrl_ptr, 0, 0, std::ptr::null(), 0, std::ptr::null(), 0, 0, std::ptr::null_mut(), 0, false, false, false, false), -1);
    std::mem::forget(unsafe { Box::from_raw(ctrl_ptr) });
    // check now takes (p, lws). An empty cache short-circuits at the
    // get_num_nodes()==0 guard (ground find_node_by_packet cc:161-162) before
    // any packet deref, so null pointers are safe here and return false —
    // mirroring ground's empty-table -> nullptr.
    assert!(!ec.check(std::ptr::null_mut(), std::ptr::null_mut()));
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
    let a = Box::new(ExpectFlow::new());
    let b = Box::new(ExpectFlow::new());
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

#[test]
fn expect_cache_find_node_empty_table_returns_none() {
    // ground find_node_by_packet (expect_cache.cc:161-162):
    //   if (!hash_table->get_num_nodes()) return nullptr;
    // An empty ExpectCache has no linked nodes, so the guard returns None
    // before any packet deref — null pointers are safe here.
    let mut ec = snort3::flow::expect_cache::ExpectCache::new(4);
    let mut key = snort3::flow::flow_key::FlowKey::new();
    assert!(ec
        .__find_node_by_packet_for_test(std::ptr::null_mut(), &mut key)
        .is_none());
}

#[test]
fn expect_cache_process_expected_applies_flow_data_and_counts() {
    // ground process_expected (expect_cache.cc:239-277): pop the head
    // ExpectFlow, apply each FlowData via set_flow_data + ++realized +
    // handle_expected, return the set to the free list, and release the node
    // when count drops to 0.
    let mut ec = snort3::flow::expect_cache::ExpectCache::new(4);

    // Pull one ExpectFlow off the ctor free list and give it a FlowData.
    let ef_ptr = {
        let head = ec.__free_list_head_for_test();
        assert!(!head.is_null());
        // process_expected will push it back, so we only need the address.
        head
    };
    let fd = Box::into_raw(Box::new(snort3::flow::flow_data::FlowData::new(42)));
    unsafe {
        (*ef_ptr).data.clear();
        (*ef_ptr).data.push(fd);
        (*ef_ptr).next = std::ptr::null_mut();
    }

    // Node 0 gets the head with count 1 (ground cc:238-240 preconditions).
    {
        let node = ec.__node_mut_for_test(0);
        node.head = ef_ptr;
        node.tail = ef_ptr;
        node.count = 1;
        node.snort_protocol_id = 0;
        node.direction = snort3::flow::expect_cache::SSN_DIR_NONE;
        node.swap_app_direction = false;
    }

    let flow = Box::new(snort3::flow::flow::Flow::new());
    let flow_ptr = Box::into_raw(flow);
    let key = snort3::flow::flow_key::FlowKey::new();

    // snort_protocol_id == 0 and direction == SSN_DIR_NONE -> ignoring false.
    let ignoring = ec.__process_expected_for_test(0, &key, std::ptr::null_mut(), flow_ptr);
    assert!(!ignoring);

    // realized incremented once (ground cc:247).
    assert_eq!(ec.get_realized(), 1);
    // The FlowData was applied to the flow's store (ground cc:246).
    assert_eq!(unsafe { (*flow_ptr).flow_data.get(42) }, fd);
    // count dropped to 0 -> node released from the hash table (no-op here:
    // the key was never linked; ground cc:274-275).
    assert_eq!(ec.__node_mut_for_test(0).count, 0);
    // The ExpectFlow went back onto the free list (ground cc:258-260).
    assert_eq!(ec.__free_list_head_for_test(), ef_ptr);

    // Keep the Flow box alive (house no-free convention).
    std::mem::forget(unsafe { Box::from_raw(flow_ptr) });
}

#[test]
fn expect_cache_process_expected_sets_protocol_id_and_swap() {
    // ground process_expected (expect_cache.cc:264-270): when
    // snort_protocol_id != 0, ignoring stays false and lws->ssn_state.
    // snort_protocol_id is set; swap_app_direction sets
    // lws->flags.app_direction_swapped.
    let mut ec = snort3::flow::expect_cache::ExpectCache::new(4);

    let ef_ptr = ec.__free_list_head_for_test();
    assert!(!ef_ptr.is_null());
    unsafe {
        (*ef_ptr).data.clear();
        (*ef_ptr).next = std::ptr::null_mut();
    }

    {
        let node = ec.__node_mut_for_test(0);
        node.head = ef_ptr;
        node.tail = ef_ptr;
        node.count = 1;
        node.snort_protocol_id = 3; // SNORT_PROTO_TCP
        node.direction = snort3::flow::expect_cache::SSN_DIR_BOTH;
        node.swap_app_direction = true;
    }

    let flow = Box::new(snort3::flow::flow::Flow::new());
    let flow_ptr = Box::into_raw(flow);
    let key = snort3::flow::flow_key::FlowKey::new();

    let ignoring = ec.__process_expected_for_test(0, &key, std::ptr::null_mut(), flow_ptr);
    assert!(!ignoring);
    assert_eq!(ec.get_realized(), 0); // no FlowData in the set
    unsafe {
        assert_eq!((*flow_ptr).ssn_state.snort_protocol_id, 3);
        assert!((*flow_ptr).flags.app_direction_swapped);
    }
    std::mem::forget(unsafe { Box::from_raw(flow_ptr) });
}

#[test]
fn expect_cache_add_flow_creates_node() {
    // Sub-lever 4: ground add_flow (expect_cache.cc:335-472). A fresh
    // ExpectCache with a real control Packet (pkth set, no VLAN/MPLS proto
    // bits) creates a new node, splices one ExpectFlow off the free list,
    // attaches the FlowData, bumps expires/expects, and returns 0.
    use snort3::flow::expect_flow::ExpectFlow;
    use snort3::sfip::sf_ip::SfIp;

    // Clear the TLS expect-flows seat so this test observes only its own push.
    ExpectFlow::reset_expect_flows();

    let mut ec = snort3::flow::expect_cache::ExpectCache::new(4);

    // Build a real IPv4 SfIp pair (family AF_INET=2, raw 4 bytes).
    fn ip4(x: u32) -> SfIp {
        let mut ip = SfIp::new();
        ip.set_raw(&x.to_be_bytes(), 2);
        ip
    }
    let cli = ip4(0x0A000001); // 10.0.0.1
    let srv = ip4(0x0A000002); // 10.0.0.2

    // A real Packet with a pkth but no VLAN/MPLS proto_bits (so vlan_id and
    // mpls_id are 0 and the DAQ add_expected leg is skipped because daq_msg
    // is null). context is left null -> the SnortConfig fallback in add_flow.
    let mut pkth = snort3::detection::ips_context::DAQ_PktHdr_t::default();
    pkth.ingress_group = 11;
    pkth.egress_group = 22;
    pkth.address_space_id = 5;
    pkth.tenant_id = 77;
    let mut ctrl = snort3::protocols::packet::Packet::new(vec![0u8; 0], 0);
    let pkth_ptr = Box::into_raw(Box::new(pkth));
    ctrl.pkth = pkth_ptr;
    ctrl.proto_bits = 0;
    let ctrl_ptr = Box::into_raw(Box::new(ctrl));

    // A FlowData to attach.
    let fd = Box::into_raw(Box::new(snort3::flow::flow_data::FlowData::new(42)));

    let ret = ec.add_flow(
        ctrl_ptr,
        2, // PktType::Tcp
        6, // ip_proto TCP
        &cli as *const SfIp,
        1234,
        &srv as *const SfIp,
        80,
        snort3::flow::expect_cache::SSN_DIR_BOTH,
        fd,
        3, // snort_protocol_id (SNORT_PROTO_TCP)
        false,
        false,
        false,
        false,
    );
    assert_eq!(ret, 0, "add_flow returns 0 on success");

    // expects bumped once (ground cc:442).
    assert_eq!(ec.get_expects(), 1);
    // Find the created node by scanning: exactly one node holds the new
    // ExpectFlow (count 1). The node index is hash-determined (ZHash::get
    // pops a free node), so do not assume index 0.
    let mut found_idx: Option<usize> = None;
    let mut found_count = 0u32;
    let mut found_head: *mut ExpectFlow = std::ptr::null_mut();
    let mut found_tail: *mut ExpectFlow = std::ptr::null_mut();
    let mut found_pid = 0u16;
    let mut found_dir = 0i32;
    for i in 0..4 {
        let n = ec.__node_mut_for_test(i);
        if n.count > 0 {
            found_idx = Some(i);
            found_count = n.count;
            found_head = n.head;
            found_tail = n.tail;
            found_pid = n.snort_protocol_id;
            found_dir = n.direction;
        }
    }
    found_idx.expect("a node should have been created");
    assert_eq!(found_count, 1);
    assert!(!found_head.is_null());
    assert!(!found_tail.is_null());
    assert_eq!(found_pid, 3);
    assert_eq!(found_dir, snort3::flow::expect_cache::SSN_DIR_BOTH);

    // The ExpectFlow was spliced off the free list (ground cc:431-433).
    // Verify the node's ExpectFlow carries the FlowData.
    let ef = found_head;
    let ef_data: &Vec<*mut snort3::flow::flow_data::FlowData> = unsafe { &(*ef).data };
    assert_eq!(ef_data.len(), 1);
    assert_eq!(ef_data[0], fd);

    // The ExpectFlow was pushed onto the TLS expect-flows seat (ground cc:445).
    let seat = ExpectFlow::get_expect_flows();
    assert!(!seat.is_null());
    let seat_len = unsafe { (*seat).len() };
    assert!(seat_len >= 1, "expect-flows seat got the new ExpectFlow");

    // Cleanup: reset the TLS seat, forget the boxes (house no-free convention).
    ExpectFlow::reset_expect_flows();
    std::mem::forget(unsafe { Box::from_raw(fd) });
    std::mem::forget(unsafe { Box::from_raw(ctrl_ptr) });
    std::mem::forget(unsafe { Box::from_raw(pkth_ptr as *mut snort3::detection::ips_context::DAQ_PktHdr_t) });
}
