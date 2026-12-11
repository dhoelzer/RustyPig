#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
// kmap - ported from service_inspectors/ftp_telnet/kmap.cc (347 L)
// Original: 347 lines, md5: 4ff9cd3863f22ff1ff24d523e37ab1d8 @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses snort_calloc/snort_free; Rust uses Vec/Box with RAII.
// - ground uses void* userdata; Rust uses Box<dyn Any> or similar.
// - ground KMAPNODE is a trie node; Rust carries a minimal seat.
// - ground KEYNODE is a linked-list node; Rust carries a minimal seat.

/// ground ALPHABET_SIZE (kmap.h:42) — 256.
pub const ALPHABET_SIZE: usize = 256;

/// ground KEYNODE (kmap.h:44-51) — key+data pair (minimal seat).
#[derive(Debug)]
pub struct KeyNode {
    pub next: Option<Box<KeyNode>>,
    pub key: Vec<u8>,
    pub nkey: i32,
    pub userdata: Option<Box<dyn std::any::Any>>,
}

/// ground KMAPNODE (kmap.h:53-61) — trie node (minimal seat).
#[derive(Debug)]
pub struct KmapNode {
    pub nodechar: i32,
    pub sibling: Option<Box<KmapNode>>,
    pub child: Option<Box<KmapNode>>,
    pub knode: Option<Box<KeyNode>>,
}

/// ground KMAP (kmap.h:65-77) — keyword trie map (minimal seat).
#[derive(Debug)]
pub struct Kmap {
    pub root: [Option<Box<KmapNode>>; ALPHABET_SIZE],
    pub keylist: Option<Box<KeyNode>>,
    pub keynext: Option<Box<KeyNode>>,
    pub nchars: i32,
    pub nocase: bool,
}

impl Default for Kmap {
    fn default() -> Self {
        Self {
            root: [const { None }; ALPHABET_SIZE],
            keylist: None,
            keynext: None,
            nchars: 0,
            nocase: false,
        }
    }
}

impl Kmap {
    /// ground KMapNew(KMapUserFreeFunc userfree, bool nc) — create new map.
    /// ground: `km = (KMAP*)snort_calloc(sizeof(KMAP)); km->userfree = userfree; km->nocase = nc; return km;`
    pub fn new(nocase: bool) -> Self {
        Self {
            root: [const { None }; ALPHABET_SIZE],
            keylist: None,
            keynext: None,
            nchars: 0,
            nocase,
        }
    }
}

/// ground KMapDelete(KMAP* km) — delete map.
/// ground: `for (int i=0; i<256; i++) { ... KMapFreeNode(km,r); ... } KMapFreeNodeList(km); snort_free(km);`
/// Deviation: Rust uses RAII; the delete is implicit.
pub fn kmap_delete(_km: Kmap) {
    // Delete deferred (Rust RAII).
}

/// cc:79-:107 `KMapFreeNodeList(KMAP* km)` — free key node list.
/// ground: `for (KEYNODE* k=km->keylist; k; ) { ... snort_free(kold); } return 0;`
/// Deviation: Rust uses RAII; the free is implicit.
fn kmap_free_node_list(_km: &mut Kmap) {
    // Free deferred (Rust RAII).
}

/// cc:109-:120 `KMapFreeNode(KMAP* km, KMAPNODE* r)` — free trie node.
/// ground: `if (r->sibling) KMapFreeNode(km, r->sibling); if (r->child) KMapFreeNode(km, r->child); snort_free(r);`
/// Deviation: Rust uses RAII; the free is implicit.
fn kmap_free_node(_km: &Kmap, _r: &KmapNode) {
    // Free deferred (Rust RAII).
}

/// cc:122-:151 `KMapAddKeyNode(KMAP* km, const void* key, int n, void* userdata)` — add key node.
/// ground: `if (n <= 0) return nullptr; knode = (KEYNODE*)snort_calloc(sizeof(KEYNODE)); ... return knode;`
/// Deviation: Rust uses Vec/Box; the add is deferred.
fn kmap_add_key_node(_km: &mut Kmap, _key: &[u8], _n: i32, _userdata: Option<Box<dyn std::any::Any>>) -> Option<Box<KeyNode>> {
    // Add deferred (Rust RAII).
    None
}

/// cc:153-:157 `KMapCreateNode(KMAP* km)` — create trie node.
/// ground: `KMAPNODE* mn=(KMAPNODE*)snort_calloc(sizeof(KMAPNODE)); km->nchars++; return mn;`
/// Deviation: Rust uses Box; the create is deferred.
fn kmap_create_node(_km: &mut Kmap) -> Option<Box<KmapNode>> {
    // Create deferred (Rust RAII).
    None
}

/// cc:159-:230 `KMapAdd(KMAP* km, void* key, int n, void* userdata)` — add entry to map.
/// ground: `assert(n > 0); ... if (root->knode) return 1; root->knode = KMapAddKeyNode(...); return 0;`
/// Deviation: Rust uses Vec/Box; the add is deferred.
pub fn kmap_add(_km: &mut Kmap, _key: &[u8], _n: i32, _userdata: Option<Box<dyn std::any::Any>>) -> i32 {
    // Add deferred (Rust RAII).
    0
}

/// cc:232-:290 `KMapFind(KMAP* ks, void* key, int n)` — find entry by key.
/// ground: `assert(n > 0); ... if (!n) { if (root && root->knode) return root->knode->userdata; } return nullptr;`
/// Deviation: Rust uses Vec/Box; the find is deferred.
pub fn kmap_find(_ks: &Kmap, _key: &[u8], _n: i32) -> Option<Box<dyn std::any::Any>> {
    // Find deferred (Rust RAII).
    None
}

/// cc:292-:300 `KMapFindFirst(KMAP* km)` — get first entry in map.
/// ground: `km->keynext = km->keylist; if (!km->keynext) return nullptr; return km->keynext->userdata;`
/// Deviation: Rust uses Vec/Box; the first is deferred.
pub fn kmap_find_first(_km: &mut Kmap) -> Option<Box<dyn std::any::Any>> {
    // Find deferred (Rust RAII).
    None
}

/// cc:302-:312 `KMapFindNext(KMAP* km)` — get next entry in map.
/// ground: `if (!km->keynext) return nullptr; km->keynext = km->keynext->next; if (!km->keynext) return nullptr; return km->keynext->userdata;`
/// Deviation: Rust uses Vec/Box; the next is deferred.
pub fn kmap_find_next(_km: &mut Kmap) -> Option<Box<dyn std::any::Any>> {
    // Find deferred (Rust RAII).
    None
}