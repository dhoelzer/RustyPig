// Port of snort3 hash/zhash.{h,cc}: the "zero copy" hash used by the flow
// layer. Nodes carry user payloads (`void*`), are pre-allocated onto a free
// list (push/pop) and adopted into the table on first `get(key)`.
#![allow(dead_code)]

use super::xhash::{HashOps, XHash};

pub struct ZHash {
    inner: XHash,
}

impl ZHash {
    /// C `ZHash(int nrows, int key_len, uint8_t lru_count, bool recycle)`
    /// followed by `initialize(new FlowHashKeyOps(nrows))`. The plain
    /// constructor uses the standard jenkins ops (the flow-specific ops are
    /// supplied via `with_ops`, mirroring how the C++ tests stub
    /// FlowHashKeyOps::do_hash).
    pub fn new(rows: i32, key_len: u32, lru_count: u8, recycle: bool) -> ZHash {
        ZHash::with_ops(rows, key_len, lru_count, recycle, None)
    }

    pub fn with_ops(
        rows: i32,
        key_len: u32,
        lru_count: u8,
        recycle: bool,
        ops: Option<Box<dyn HashOps>>,
    ) -> ZHash {
        let mut zh = ZHash {
            inner: XHash::new_uninitialized(rows, key_len, lru_count),
        };
        match ops {
            Some(o) => zh.inner.initialize_with_ops(o),
            None => zh.inner.initialize(),
        }
        zh.inner.anr_enabled = false;
        zh.inner.recycle_nodes = recycle;
        zh
    }

    pub fn get(&mut self, key: &[u8], typ: u8) -> Option<usize> {
        assert!((typ as u32) < self.inner.num_lru_caches as u32);
        let mut index = 0usize;
        let node = self.inner.find_node_row_pub(key, &mut index);
        if let Some(n) = node {
            return Some(self.inner.nodes[n].data);
        }

        let node = self.inner.get_free_node_pub()?;

        self.inner.nodes[node].key.clear();
        self.inner.nodes[node].key.extend_from_slice(key);
        self.inner.nodes[node].rindex = index;
        self.inner.link_node_pub(node);
        self.inner.lru_caches[typ as usize].insert(&mut self.inner.nodes, node);
        self.inner.num_nodes += 1;
        Some(self.inner.nodes[node].data)
    }

    pub fn remove(&mut self, typ: u8) -> Option<usize> {
        assert!((typ as u32) < self.inner.num_lru_caches as u32);
        let node = self.inner.lru_caches[typ as usize].get_current_node();
        assert!(node.is_some());
        let Some(node) = node else {
            unreachable!()
        };
        let pv = self.inner.nodes[node].data;

        self.inner.unlink_node_pub(node);
        self.inner.lru_caches[typ as usize].remove_node(&mut self.inner.nodes, node);
        self.inner.num_nodes -= 1;
        self.inner.free_node_mem_pub(node);
        Some(pv)
    }

    /// C push(void* p): allocate a node, attach the payload, park it on the
    /// free list. `data` (payload handle) stands in for the returned
    /// inline key pointer, which carries no observable identity here.
    pub fn push(&mut self, p: usize) {
        assert!(self.inner.mem_allocator.allocate());
        self.inner.nodes.push(super::hash_defs::XHashNode {
            key: vec![0u8; self.inner.keysize as usize],
            data: p,
            ..Default::default()
        });
        let node = self.inner.nodes.len() - 1;
        self.inner.save_free_node_pub(node);
    }

    /// Key-aware insert for FlowCache. Ground `ZHash::push(Flow*)` calls
    /// `XHash::push(void* key, void* data)` which hashes the inline key and
    /// links the node into the bucket chain. The Rust `ZHash::push` above is
    /// a test-stub that stores a zeroed key; this method is the faithful path
    /// that FlowCache uses. Delegates to `XHash::insert(key, payload)`.
    /// Returns the node's payload handle (the Flow pointer as usize) on
    /// success, or None on nomem/dup.
    pub fn push_key(&mut self, key: &[u8], payload: usize) -> Option<usize> {
        let status = self.inner.insert(key, payload);
        if status == super::hash_key_operations::HASH_OK || status == super::hash_key_operations::HASH_INTABLE {
            self.inner.get_user_data_cursor()
        } else {
            None
        }
    }

    pub fn pop(&mut self) -> Option<usize> {
        let node = self.inner.get_free_node_pub()?;
        let pv = self.inner.nodes[node].data;
        self.inner.free_node_mem_pub(node);
        Some(pv)
    }

    pub fn get_node_count(&self, typ: u8) -> u64 {
        self.inner.lru_caches[typ as usize].get_node_count()
    }

    pub fn lru_first(&mut self, typ: u8) -> Option<usize> {
        let node = self.inner.lru_caches[typ as usize].get_lru_node();
        node.map(|n| self.inner.nodes[n].data)
    }
    pub fn lru_next(&mut self, typ: u8) -> Option<usize> {
        let node = self.inner.lru_caches[typ as usize].get_next_lru_node(&self.inner.nodes);
        node.map(|n| self.inner.nodes[n].data)
    }
    pub fn lru_current(&self, typ: u8) -> Option<usize> {
        let node = self.inner.lru_caches[typ as usize].get_current_node();
        node.map(|n| self.inner.nodes[n].data)
    }
    pub fn lru_touch(&mut self, typ: u8) {
        let node = self.inner.lru_caches[typ as usize].get_current_node();
        assert!(node.is_some());
        self.inner.lru_caches[typ as usize].touch(&mut self.inner.nodes, node.unwrap());
    }

    // pass-through accessors the C ZHash inherits from XHash
    pub fn get_num_nodes(&mut self) -> u32 {
        self.inner.get_num_nodes()
    }
    /// ground: `bool full() const { return !fhead; }` (xhash.h:71).
    /// True when the hash table has no free nodes (the free list head is null).
    pub fn full(&self) -> bool {
        self.inner.full()
    }
    pub fn get_num_free_nodes(&mut self) -> u32 {
        self.inner.get_num_free_nodes()
    }
    pub fn get_mem_used(&self) -> u64 {
        self.inner.get_mem_used()
    }

    // ---- pass-throughs inherited from XHash (ground zhash.h inherits
    //      `: public XHash`; these are the methods FlowCache/FlowControl
    //      reach through ZHash) ----

    /// C `Flow* XHash::get_user_data(const void* key, uint8_t typ, bool touch)`
    /// (xhash.cc:308). Returns the payload (`usize`) or null.
    pub fn get_user_data(&mut self, key: &[u8], typ: u8, touch: bool) -> Option<usize> {
        self.inner.get_user_data(key, typ, touch)
    }

    /// C `void XHash::touch_last_found(uint8_t lru_idx)` (xhash.cc:410).
    /// Touches the last-found node in the given LRU cache.
    pub fn touch_last_found(&mut self, lru_idx: u8) {
        self.inner.touch_last_found(lru_idx)
    }

    /// C `void XHash::release(uint8_t type)` (xhash.cc:411). Releases the
    /// current (most recently touched/found) node in the given LRU cache.
    pub fn release(&mut self, typ: u8) {
        self.inner.release(typ)
    }

    /// C `bool XHash::release_node(const void* key, uint8_t typ)`
    /// (xhash.cc:349). Releases the node for the given key, recycling or
    /// freeing it per the recycle_nodes flag. Rust `release_node_key` returns
    /// an i32 status (ground returns bool); callers treat nonzero as success.
    pub fn release_node_key(&mut self, key: &[u8], typ: u8) -> i32 {
        self.inner.release_node_key(key, typ)
    }

    /// C `bool XHash::switch_lru_cache(const void* key, uint8_t old_type,
    /// uint8_t new_type)` (xhash.cc:566). Moves the node for `key` from one
    /// LRU cache to another.
    pub fn switch_lru_cache(&mut self, key: &[u8], old_type: u8, new_type: u8) -> bool {
        self.inner.switch_lru_cache(key, old_type, new_type)
    }

    /// C `FlowHashKeyOps::do_hash` is defined in flow/flow_key.cc (bob-jenkins
    /// mix over the FlowKey words) but is *stubbed* in zhash_test.cc as the
    /// unfinalized seed/scale/hardener accumulation. This struct pins the
    /// test-stub variant, which is what the ported test vectors replay.
    pub fn flow_test_ops(seed: u32, scale: u32, hardener: u32) -> Box<dyn HashOps> {
        Box::new(FlowTestOps {
            seed,
            scale,
            hardener,
        })
    }
}

#[derive(Debug)]
struct FlowTestOps {
    seed: u32,
    scale: u32,
    hardener: u32,
}
impl HashOps for FlowTestOps {
    fn do_hash(&self, key: &[u8]) -> u32 {
        // zhash_test.cc stub, verbatim:
        //   unsigned hash = seed; while (len) { hash *= scale; hash += *k++; len--; }
        //   return hash ^ hardener;
        let mut hash = self.seed;
        for k in key.iter() {
            hash = hash.wrapping_mul(self.scale);
            hash = hash.wrapping_add(*k as u32);
        }
        hash ^ self.hardener
    }
}
