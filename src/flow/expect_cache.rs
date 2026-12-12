//! `flow/expect_cache.h` (95 L / md5 `d08a87ac298dc6b87a4d3b1f30e317b3`) —
//! the `ExpectCache` class. The method BODIES live in `flow/expect_cache.cc`
//! (484 L / md5 `648414b06b2ef558c36f5475e8b0e328`).
//!
//! Ground: `/opt/data/snort3-src/src/flow/expect_cache.h`.
//!
//! Sub-lever 2 lands the REAL instance type: the `ExpectNode` struct
//! (expect_cache.cc:118-131), its `clear` (cc:134-146), the ctor
//! (cc:283-306), the private `prune_lru` (cc:149-157), and the counter
//! getters / `reset_stats` (h:57-68). `add_flow` (cc:335-473) and `check`
//! (cc:474-483) remain placeholders — they need the `Packet`/`Flow`/`SfIp`
//! wiring plus the `find_node_by_packet` / `process_expected` legs that land
//! with the next sub-lever.
//!
//! MEMORY MODEL (documented deviation):
//! ground pushes raw `ExpectNode*` pointers into the ZHash and casts
//! `get_user_data()` results back. The Rust port stores the nodes in a
//! stable `Vec<ExpectNode>` and pushes each node's INDEX as the ZHash
//! payload (`ZHash::push_key`); lookups recover the node by index. Ground's
//! `hash_table->push(nodes + i)` (cc:289) becomes `push_key(zero_key, i)`:
//! ground's `ZHash::push` (zhash.cc) allocates the node with an inline
//! zero-initialized key blob, so every pre-pushed node shares the all-zero
//! key; the Rust port mirrors that with `FlowKey::default().to_bytes()`.
//! The `ExpectFlow` pool mirrors ground's `new ExpectFlow[max*MAX_LIST]`
//! (cc:295-301): the entries are boxed individually (`Vec<Box<ExpectFlow>>`)
//! so raw pointers into them stay valid, threaded through the free list via
//! the `next` field.

use crate::flow::expect_flow::ExpectFlow;
use crate::flow::flow_data::FlowData;
use crate::flow::flow_key::FlowKey;
use crate::hash::zhash::ZHash;
use crate::protocols::packet::Packet;

/// `#define SSN_DIR_NONE 0x00` (ground stream/stream.h:56).
pub const SSN_DIR_NONE: i32 = 0;
/// `#define SSN_DIR_FROM_CLIENT 0x01` (ground stream/stream.h:57).
pub const SSN_DIR_FROM_CLIENT: i32 = 1;
/// `#define SSN_DIR_FROM_SERVER 0x02` (ground stream/stream.h:58).
pub const SSN_DIR_FROM_SERVER: i32 = 2;
/// `#define SSN_DIR_BOTH 0x03` (ground stream/stream.h:59).
pub const SSN_DIR_BOTH: i32 = 3;

/// `#define MAX_HASH 1021` (expect_cache.cc:44, "Reasonably small, and prime").
pub const MAX_HASH: i32 = 1021;
/// `#define MAX_LIST 8` (expect_cache.cc:45).
pub const MAX_LIST: usize = 8;
/// `#define MAX_DATA 4` (expect_cache.cc:46).
pub const MAX_DATA: usize = 4;
/// `#define MAX_WAIT 300` (expect_cache.cc:47).
pub const MAX_WAIT: i64 = 300;
/// The single LRU ring the ExpectCache ZHash uses. Ground's 1-arg
/// `hash_table->lru_first()` / `release()` calls default `type = 0`
/// (zhash.h:42, xhash.h:62).
const EXPECT_LRU_TYPE: u8 = 0;
/// ZHash key size: `sizeof(FlowKey)` in ground; Rust `FlowKey::to_bytes()`
/// is a fixed `[u8; 64]`.
const FLOW_KEY_SIZE: u32 = 64;

/// `struct ExpectNode` (expect_cache.cc:118-131).
#[derive(Debug)]
pub struct ExpectNode {
    /// `time_t expires = 0` (cc:119).
    pub expires: i64,
    /// `bool reversed_key = false` (cc:120).
    pub reversed_key: bool,
    /// `int direction = 0` (cc:121).
    pub direction: i32,
    /// `bool swap_app_direction = false` (cc:122).
    pub swap_app_direction: bool,
    /// `unsigned count = 0` (cc:123).
    pub count: u32,
    /// `SnortProtocolId snort_protocol_id = UNKNOWN_PROTOCOL_ID` (cc:124).
    pub snort_protocol_id: u16,
    /// `ExpectFlow* head = nullptr` (cc:126).
    pub head: *mut ExpectFlow,
    /// `ExpectFlow* tail = nullptr` (cc:127).
    pub tail: *mut ExpectFlow,
}

impl Default for ExpectNode {
    fn default() -> Self {
        Self {
            expires: 0,
            reversed_key: false,
            direction: 0,
            swap_app_direction: false,
            count: 0,
            snort_protocol_id: 0,
            head: std::ptr::null_mut(),
            tail: std::ptr::null_mut(),
        }
    }
}

impl ExpectNode {
    /// `void clear(ExpectFlow*& list)` (expect_cache.cc:134-146).
    ///
    /// Walks the node's `ExpectFlow` chain, clears each entry's data, and
    /// threads the emptied nodes onto the free list.
    pub fn clear(&mut self, free_list: &mut *mut ExpectFlow) {
        let mut head = self.head;
        while !head.is_null() {
            let p = head;
            let next = unsafe { (*p).next };
            unsafe {
                (*p).clear();
                (*p).next = *free_list;
            }
            *free_list = p;
            head = next;
        }
        self.tail = std::ptr::null_mut();
        self.count = 0;
    }
}

/// `class ExpectCache` (expect_cache.h:41-95).
pub struct ExpectCache {
    /// `class ZHash* hash_table` (expect_cache.h:84).
    hash_table: ZHash,
    /// `ExpectNode* nodes` (expect_cache.h:85) — `new ExpectNode[max]` (cc:287).
    nodes: Vec<ExpectNode>,
    /// `snort::ExpectFlow* pool` (expect_cache.h:86) — `new ExpectFlow[max]`
    /// after `max *= MAX_LIST` (cc:295-296). Rust keeps the boxes here so the
    /// raw `*mut ExpectFlow` pointers (free list, node head/tail) stay valid.
    _pool: Vec<Box<ExpectFlow>>,
    /// `snort::ExpectFlow* free_list` (expect_cache.h:87).
    free_list: *mut ExpectFlow,
    /// `unsigned long expects` (expect_cache.h:89).
    expects: u64,
    /// `unsigned long realized` (expect_cache.h:90).
    realized: u64,
    /// `unsigned long prunes` (expect_cache.h:91).
    prunes: u64,
    /// `unsigned long overflows` (expect_cache.h:92).
    overflows: u64,
}

impl ExpectCache {
    /// `ExpectCache(uint32_t max)` (expect_cache.h:43, cc:283-306).
    ///
    /// Builds the ZHash (`-MAX_HASH` forces the abs-size path without bumping
    /// up), allocates the node array and pushes each node under its (zeroed)
    /// key, preallocates the `max * MAX_LIST` ExpectFlow pool onto the free
    /// list. The `packet_expect_flows` seat is owned by the `expect_flow`
    /// module's thread-local (ground allocates it here, cc:304-305; the Rust
    /// seat starts empty, which is equivalent for the reset/empty paths).
    pub fn new(max: u32) -> Self {
        // ground cc:285: hash_table = new ZHash(-MAX_HASH, sizeof(FlowKey));
        // ZHash::new(rows, key_len, lru_count, recycle). Ground's ZHash ctor
        // defaults lru_count = 1 (zhash.h:30) and recycle = true.
        let mut hash_table = ZHash::new(-MAX_HASH, FLOW_KEY_SIZE, 1, true);

        let mut nodes: Vec<ExpectNode> = Vec::with_capacity(max as usize);
        for _ in 0..max {
            nodes.push(ExpectNode::default());
        }

        // ground cc:288-289: for (i) hash_table->push(nodes + i);
        // Rust: ZHash::push mirrors ground's ZHash::push (zhash.cc) — it
        // allocates a free-list node with a zeroed inline key and stores the
        // payload (the node INDEX) in `data`; it does NOT link into the table.
        for i in 0..nodes.len() {
            hash_table.push(i);
        }

        // ground cc:295-301: max *= MAX_LIST; pool = new ExpectFlow[max];
        // free_list = nullptr; for (i) { p->next = free_list; free_list = p; }
        let pool_max = (max as usize) * MAX_LIST;
        let mut _pool: Vec<Box<ExpectFlow>> = Vec::with_capacity(pool_max);
        let mut free_list: *mut ExpectFlow = std::ptr::null_mut();
        for _ in 0..pool_max {
            let boxed = Box::new(ExpectFlow::new());
            let ptr = Box::into_raw(boxed);
            unsafe {
                (*ptr).next = free_list;
            }
            free_list = ptr;
            _pool.push(unsafe { Box::from_raw(ptr) });
        }
        // NOTE: the boxes above are re-owned by _pool; the raw `ptr` values
        // threaded through free_list point at the same heap allocations
        // (Box::into_raw then Box::from_raw preserves the address).

        ExpectCache {
            hash_table,
            nodes,
            _pool,
            free_list,
            expects: 0,
            realized: 0,
            prunes: 0,
            overflows: 0,
        }
    }

    /// ground `~ExpectCache()` (cc:308-315): the Rust Drop tears the ZHash,
    /// the node arena and the pool down with the struct; the ground dtor also
    /// deletes the `packet_expect_flows` vector — the Rust seat is owned by
    /// the thread-local and outlives a single cache (documented deviation).

    /// Add flow (expect_cache.h:48-52, cc:335-473).
    ///
    /// PLACEHOLDER — lands with the next sub-lever. The real face needs the
    /// `Packet`/`SfIp`/`FlowKey::init` wiring, the node lookup, the tail
    /// dedupe, the free-list pull, and the `packet_expect_flows` push plus
    /// the blocked `DataBus::publish` leg.
    pub fn add_flow(&mut self) -> i32 {
        0
    }

    /// Check (expect_cache.h:54, cc:474-483).
    ///
    /// Builds the FlowKey off the packet, finds the matching node, and — on
    /// a hit — applies the first pending ExpectFlow set to `lws`. Returns
    /// `ignoring` (ground cc:482: the `process_expected` return).
    pub fn check(&mut self, p: *mut Packet, lws: *mut crate::flow::flow::Flow) -> bool {
        let mut key = FlowKey::new();
        let Some(node_idx) = self.find_node_by_packet(p, &mut key) else {
            return false;
        };
        self.process_expected(node_idx, &key, p, lws)
    }

    /// `unsigned long get_expects()` (expect_cache.h:57).
    pub fn get_expects(&self) -> u64 {
        self.expects
    }

    /// `unsigned long get_realized()` (expect_cache.h:59).
    pub fn get_realized(&self) -> u64 {
        self.realized
    }

    /// `unsigned long get_prunes()` (expect_cache.h:60).
    pub fn get_prunes(&self) -> u64 {
        self.prunes
    }

    /// `unsigned long get_overflows()` (expect_cache.h:62).
    pub fn get_overflows(&self) -> u64 {
        self.overflows
    }

    /// `void reset_stats()` (expect_cache.h:63-68).
    pub fn reset_stats(&mut self) {
        self.expects = 0;
        self.realized = 0;
        self.prunes = 0;
        self.overflows = 0;
    }

    /// `void prune_lru()` (expect_cache.cc:149-157). PRIVATE in ground; the
    /// Rust face keeps it private to mirror that.
    fn prune_lru(&mut self) {
        // ground cc:152: ExpectNode* node = hash_table->lru_first();
        // Rust: the ZHash payload IS the node index.
        let Some(node_idx) = self.hash_table.lru_first(EXPECT_LRU_TYPE) else {
            // ground asserts(node); the seat is empty -> nothing to prune.
            return;
        };
        // ground cc:153: node->clear(free_list);
        {
            let node = &mut self.nodes[node_idx];
            node.clear(&mut self.free_list);
        }
        // ground cc:155: hash_table->release();
        self.hash_table.release(EXPECT_LRU_TYPE);
        // ground cc:156: ++prunes;
        self.prunes += 1;
    }

    /// Number of nodes currently held in the hash table
    /// (`hash_table->get_num_nodes()`, xhash.h:79-81).
    pub fn num_nodes(&self) -> u64 {
        self.hash_table.get_node_count(EXPECT_LRU_TYPE)
    }

    /// Test-only hook to drive the private `prune_lru` from the twin.
    #[doc(hidden)]
    pub fn __prune_lru_for_test(&mut self) {
        self.prune_lru();
    }

    /// Test-only hook to drive the private `find_node_by_packet` from the
    /// twin (ground cc:159-237). Returns the node index (or None).
    #[doc(hidden)]
    pub fn __find_node_by_packet_for_test(
        &mut self,
        p: *mut Packet,
        key: &mut FlowKey,
    ) -> Option<usize> {
        self.find_node_by_packet(p, key)
    }

    /// Test-only hook to drive the private `process_expected` from the twin
    /// (ground cc:239-277). Returns `ignoring`.
    #[doc(hidden)]
    pub fn __process_expected_for_test(
        &mut self,
        node_idx: usize,
        key: &FlowKey,
        p: *mut Packet,
        lws: *mut crate::flow::flow::Flow,
    ) -> bool {
        self.process_expected(node_idx, key, p, lws)
    }

    /// Mutable access to node `idx` for the twin (test-only; the arena seat
    /// is private).
    #[doc(hidden)]
    pub fn __node_mut_for_test(&mut self, idx: usize) -> &mut ExpectNode {
        &mut self.nodes[idx]
    }

    /// The free-list head for the twin (test-only; the seat is private).
    #[doc(hidden)]
    pub fn __free_list_head_for_test(&self) -> *mut ExpectFlow {
        self.free_list
    }

    // ------------------------------------------------------------------
    // Read path (sub-lever 3)
    // ------------------------------------------------------------------

    /// ground `ExpectNode* find_node_by_packet(Packet* p, FlowKey& key)`
    /// (expect_cache.cc:159-237). PRIVATE in ground; Rust keeps it private.
    ///
    /// Builds the key off the packet, then walks the ground lookup order:
    ///   1. full match
    ///   2. zeroed source port (or port_h when reversed)
    ///   3. zeroed destination port (or port_l when reversed)
    /// A matched node with no pending flows, or past its expiry, is cleared
    /// and released (returns None). Direction mismatch returns None.
    ///
    /// DEVIATION: ground returns `ExpectNode*`; Rust returns the node INDEX
    /// (usize) into `self.nodes` (the node-handle convention documented at
    /// the module head).
    fn find_node_by_packet(&mut self, p: *mut Packet, key: &mut FlowKey) -> Option<usize> {
        // ground cc:161-162: if (!hash_table->get_num_nodes()) return nullptr;
        if self.hash_table.get_num_nodes() == 0 {
            return None;
        }
        let pkt = unsafe { &*p };

        // ground cc:164-165: const SfIp* srcIP = p->ptrs.ip_api.get_src();
        // DEVIATION: ground derefs a possibly-null pointer; Rust guards.
        let Some(src_ip) = pkt.ptrs.ip_api.get_src() else {
            return None;
        };
        let Some(dst_ip) = pkt.ptrs.ip_api.get_dst() else {
            return None;
        };

        // ground cc:166: vlanId = (proto_bits & PROTO_BIT__VLAN) ? get_vlan_layer(p)->vid() : 0;
        // DEVIATION: Rust get_vlan_layer returns raw Layer bytes; vid() =
        // ntohs(vth_pri_cfi_vlan) & 0x0FFF (vlan.h:40-41).
        let vlan_id: u16 = if pkt.proto_bits & crate::framework::decode_data::PROTO_BIT__VLAN != 0 {
            match pkt.get_vlan_layer() {
                Some(start) => {
                    let vth = unsafe { (start as *const u16).read_unaligned() };
                    vth.swap_bytes() & 0x0FFF
                }
                None => 0,
            }
        } else {
            0
        };
        // ground cc:167: mplsId = (proto_bits & PROTO_BIT__MPLS) ? p->ptrs.mplsHdr.label : 0;
        let mpls_id: u32 = if pkt.proto_bits & crate::framework::decode_data::PROTO_BIT__MPLS != 0 {
            pkt.ptrs.mpls_hdr.label
        } else {
            0
        };
        // ground cc:168-169: PktType type = p->type(); IpProtocol ip_proto = p->get_ip_proto_next();
        let pkt_type = pkt.ptrs.get_pkt_type() as u8;
        let ip_proto = pkt.get_ip_proto_next();

        // ground cc:171-172: key.init(p->context->conf, type, ip_proto, srcIP,
        //   p->ptrs.sp, dstIP, p->ptrs.dp, vlanId, mplsId, *p->pkth);
        // DEVIATION: Rust init_from_pkthdr takes &DAQ_PktHdr_t, not *.
        if pkt.pkth.is_null() {
            return None;
        }
        let conf = unsafe { (*pkt.context).conf as *const std::os::raw::c_void };
        let reversed_key = key.init_from_pkthdr(
            conf,
            pkt_type,
            ip_proto,
            src_ip as *const crate::sfip::sf_ip::SfIp,
            pkt.ptrs.sp,
            dst_ip as *const crate::sfip::sf_ip::SfIp,
            pkt.ptrs.dp,
            vlan_id,
            mpls_id,
            unsafe { &*pkt.pkth },
        );
        // ground cc:173: key.flags.tunnel_encapsulated = p->is_tunnel_encapsulated();
        key.flags.tunnel_encapsulated = pkt.is_tunnel_encapsulated();

        // ground cc:183: node = hash_table->get_user_data(&key);
        let key_bytes = key.to_bytes();
        let mut node_idx = self.hash_table.get_user_data(&key_bytes, EXPECT_LRU_TYPE, true);

        // ground cc:185-209: partial-port fallback (full -> zeroed src port
        // -> zeroed dst port).
        if node_idx.is_none() {
            let (port1, port2);
            if reversed_key {
                port1 = 0;
                port2 = key.port_h;
                key.port_h = 0;
            } else {
                port1 = key.port_l;
                port2 = 0;
                key.port_l = 0;
            }
            let kb = key.to_bytes();
            node_idx = self.hash_table.get_user_data(&kb, EXPECT_LRU_TYPE, true);
            if node_idx.is_none() {
                key.port_l = port1;
                key.port_h = port2;
                let kb2 = key.to_bytes();
                node_idx = self.hash_table.get_user_data(&kb2, EXPECT_LRU_TYPE, true);
                if node_idx.is_none() {
                    return None;
                }
            }
        }
        let node_idx = node_idx?;

        // ground cc:211-219: no pending flows or past expiry -> clear + release.
        let (head_null, expired) = {
            let node = &self.nodes[node_idx];
            (
                node.head.is_null(),
                !pkt.pkth.is_null() && unsafe { (*pkt.pkth).ts_sec } > node.expires,
            )
        };
        if head_null || expired {
            if !head_null {
                let node = &mut self.nodes[node_idx];
                node.clear(&mut self.free_list);
            }
            let kb = key.to_bytes();
            self.hash_table.release_node_key(&kb, EXPECT_LRU_TYPE);
            return None;
        }

        // ground cc:221-231: direction check.
        let direction = self.nodes[node_idx].direction;
        let node_reversed = self.nodes[node_idx].reversed_key;
        match direction {
            SSN_DIR_BOTH => {}
            SSN_DIR_FROM_CLIENT | SSN_DIR_FROM_SERVER => {
                if node_reversed != reversed_key {
                    return None;
                }
            }
            _ => {}
        }

        Some(node_idx)
    }

    /// ground `bool process_expected(ExpectNode* node, const FlowKey& key,
    /// Packet* p, Flow* lws)` (expect_cache.cc:239-277). PRIVATE in ground.
    ///
    /// Pulls the first pending ExpectFlow set off the node, applies every
    /// FlowData to `lws` via `set_flow_data` + `handle_expected`, returns the
    /// set to the free list, updates `realized`, and releases the node when
    /// the count drops to 0. Returns `ignoring`.
    fn process_expected(
        &mut self,
        node_idx: usize,
        key: &FlowKey,
        p: *mut Packet,
        lws: *mut crate::flow::flow::Flow,
    ) -> bool {
        // ground cc:234: assert(node->count && node->head);
        debug_assert!(self.nodes[node_idx].count > 0 && !self.nodes[node_idx].head.is_null());

        // ground cc:238-240: node->count--; head = node->head; node->head = head->next;
        self.nodes[node_idx].count -= 1;
        let head = self.nodes[node_idx].head;
        self.nodes[node_idx].head = unsafe { (*head).next };

        // ground cc:242-251: for_each(head->data) { lws->set_flow_data(fd);
        //   ++realized; fd->handle_expected(p); }
        // DEVIATION: ground's lambda captures `this` for `realized`; Rust
        // increments the counter between the two per-entry calls (the
        // borrow-checker forces explicit sequencing — GROUND-ALIASING LAW).
        let data: &mut Vec<*mut FlowData> = unsafe { &mut (*head).data };
        for &fd in data.iter() {
            unsafe {
                (*lws).set_flow_data(fd);
            }
            self.realized += 1;
            unsafe {
                (*fd).handle_expected(p as *mut std::os::raw::c_void);
            }
        }

        // ground cc:252-254: head->data.clear(); head->next = free_list; free_list = head;
        data.clear();
        unsafe {
            (*head).next = self.free_list;
        }
        self.free_list = head;

        // ground cc:257-267: ignoring = !snort_protocol_id && direction != 0;
        // else set lws->ssn_state.snort_protocol_id / flags.app_direction_swapped.
        let (snort_protocol_id, direction, swap_app_direction) = {
            let node = &self.nodes[node_idx];
            (node.snort_protocol_id, node.direction, node.swap_app_direction)
        };
        let mut ignoring = false;
        if snort_protocol_id == 0 {
            ignoring = direction != SSN_DIR_NONE;
        } else {
            unsafe {
                (*lws).ssn_state.snort_protocol_id = snort_protocol_id;
                if swap_app_direction {
                    (*lws).flags.app_direction_swapped = true;
                }
            }
        }

        // ground cc:269: if (!node->count) hash_table->release_node(&key);
        if self.nodes[node_idx].count == 0 {
            let kb = key.to_bytes();
            self.hash_table.release_node_key(&kb, EXPECT_LRU_TYPE);
        }

        ignoring
    }
}