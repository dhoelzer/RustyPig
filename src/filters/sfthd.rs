//! Row 64 — port of ground `src/filters/sfthd.cc` (883 L, md5
//! `c303eed84e0194f388af8438f1000b9e`) and its header `src/filters/sfthd.h`
//! (266 L, md5 `803d069b6464737ebe7a6cb2afb6b589`).
//!
//! The thresholding CORE of the `filters/` chapter: local (per-hash) and
//! global (per-policy-map) threshold/limit/suppress/detect objects, the
//! THD_STRUCT ip-node hashes, and the ThresholdObjects GHash-of-node-lists
//! registry.  Every `sfthd_*` prototype from `sfthd.h:226-266` is carried
//! except `sfthd_show_objects` (deliberate omission — `#ifdef THD_DEBUG`
//! body reads members that do not exist in the header: `sfthd_array` vs
//! `sfthd_vector`, `ip_address.ntoa()`, `.bits`, `ip_mask`; its own
//! prototype `int sfthd_show_objects(THD_STRUCT*)` at `sfthd.h:263` does
//! not even match its body signature `int sfthd_show_objects(ThresholdObjects*)`
//! — the ground does not compile it; cited in KNOWN DEVIATIONS).
//!
//! STRUCT LAYOUT (compiled sizeof probe against the ground's exact packed
//! struct definitions, 2026-12-07):
//!
//! ```text
//! SfIp              = 18   (packed union ip8[16] + int16_t family)
//! THD_IP_NODE_KEY   = 28   (int thd_id; PolicyId policyId; SfIp ip; u16 padding)
//! THD_IP_GNODE_KEY  = 32   (u32 gen_id; u32 sig_id; PolicyId policyId; SfIp ip; u16 padding)
//! THD_IP_NODE       = 24   (u32 count; u32 prev; time_t tstart; time_t tlast)
//! tThdItemKey       = 8    (PolicyId policyId; u32 sig_id)
//! local : memcap 52 (mincap)  allocation_size 108 (= 56 + 28 + 24)
//! global: memcap 56 (mincap)  allocation_size 112 (= 56 + 32 + 24)
//! ```
//!
//! PAYLOAD CONVENTION: the landed `XHash` stores a `usize` arena index as
//! the node payload (xhash.rs :299-305, the TagCache precedent at
//! tag.rs :321-380), NOT an inline `memcpy`'d `THD_IP_NODE` blob.  The
//! ground's `insert(&key, &data)` + `get_user_data()` mutation dance is
//! re-expressed as: insert carries the initial `THD_IP_NODE` into the
//! arena; the `HASH_INTABLE` arm reads the arena node under the parked
//! cursor and increments its count in place (mirroring the ground's
//! `sfthd_ip_node->count++` through the node pointer).
//!
//! MUTEX ASYMMETRY PRESERVED: `sfthd_test_local` holds the hash mutex
//! across its insert (ground cc:629 `std::lock_guard<std::mutex>
//! lock(sfthd_hash_mutex);`); `sfthd_test_global` does NOT take the lock
//! (ground cc:652-722, verified verbatim).  In Rust the mutex rides as a
//! `&Mutex` parameter on the local path only, exactly mirroring the C
//! call-site asymmetry.
//!
//! `sfvar_free` does NOT exist in the landed tree: the landed `SfIpVar`
//! owns its node vectors, so dropping the variable IS the free.  Ground
//! `sfthd_node_free` (cc:126-138) and `sfthd_objs_free` (cc:142-175) call
//! `sfvar_free` three times; the Rust equivalents drop the `SfIpVar`
//! (documented deviation).
//!
//! `sfthd_create_threshold`'s `SnortConfig*` parameter is unused in the
//! ground body (neither `sfthd_create_threshold_local` nor
//! `sfthd_create_threshold_global` dereferences it); the landed tree has
//! no `SnortConfig` type, so the parameter rides as `()` and is named
//! `sc` at the call sites of the twin (documented deviation).

use std::collections::HashMap;

use crate::framework::counts::PegCount;
use crate::hash::{GHash, XHash, HASH_INTABLE, HASH_NOMEM, HASH_OK};
use crate::sfip::sf_ip::SfIp;
use crate::sfip::sf_ipvar::{sfvar_ip_in, SfIpVar};
use crate::utils::sflsq::{ListCursor, SfList};

// ============================================================================
// constants (sfthd.h:51-85)
// ============================================================================

/// sfthd.h:51 `#define THD_MAX_GENID 8129`
pub const THD_MAX_GENID: u32 = 8129;
/// sfthd.h:52 `#define THD_GEN_ID_1_ROWS 4096`
pub const THD_GEN_ID_1_ROWS: i32 = 4096;
/// sfthd.h:53 `#define THD_GEN_ID_ROWS 512`
pub const THD_GEN_ID_ROWS: i32 = 512;
/// sfthd.h:55 `#define THD_NO_THRESHOLD (-1)`
pub const THD_NO_THRESHOLD: i32 = -1;
/// sfthd.h:57 `#define THD_TOO_MANY_THDOBJ (-15)`
pub const THD_TOO_MANY_THDOBJ: i32 = -15;
/// sfthd.h:75 `#define THD_PRIORITY_SUPPRESS 1000000`
pub const THD_PRIORITY_SUPPRESS: i32 = 1_000_000;

/// sfthd.h:62-69 threshold object types.
pub const THD_TYPE_LIMIT: i32 = 0;
pub const THD_TYPE_THRESHOLD: i32 = 1;
pub const THD_TYPE_BOTH: i32 = 2;
pub const THD_TYPE_SUPPRESS: i32 = 3;
pub const THD_TYPE_DETECT: i32 = 4;

/// sfthd.h:80-85 tracking selects src or dst ip.
pub const THD_TRK_NONE: i32 = 0;
pub const THD_TRK_SRC: i32 = 1;
pub const THD_TRK_DST: i32 = 2;

/// sfthd.h:67 `typedef unsigned int PolicyId;`
pub type PolicyId = u32;

// --- struct sizes (compiled sizeof probe, see module doc) -------------------

/// `sizeof(THD_IP_NODE_KEY)` = 28.
pub const SIZEOF_THD_IP_NODE_KEY: u32 = 28;
/// `sizeof(THD_IP_GNODE_KEY)` = 32.
pub const SIZEOF_THD_IP_GNODE_KEY: u32 = 32;
/// `sizeof(THD_IP_NODE)` = 24.
pub const SIZEOF_THD_IP_NODE: u32 = 24;
/// `sizeof(tThdItemKey)` = 8.
pub const SIZEOF_TTHDITEMKEY: u32 = 8;

// ============================================================================
// key / node encodings
// ============================================================================

/// sfip helper: the landed `SfIp` is 18 bytes (packed union ip8[16] +
/// i16 family).  The ground memcpy's the whole 18-byte `SfIp` into the
/// key; here the same 18 bytes ride as `ip8` bytes followed by the i16
/// family LE bytes, then the trailing `padding` u16 (always 0 in the
/// ground: `key.padding = 0` at cc:616 / cc:692).
///
/// Field order inside the ground key structs:
/// - `THD_IP_NODE_KEY`  = thd_id(i32, 4) | policyId(u32, 4) | ip(18) | padding(u16, 2)  = 28
/// - `THD_IP_GNODE_KEY` = gen_id(u32, 4) | sig_id(u32, 4) | policyId(u32, 4) | ip(18) | padding(u16, 2) = 32
pub fn encode_thd_ip_node_key(thd_id: i32, policy_id: PolicyId, ip: &SfIp) -> [u8; SIZEOF_THD_IP_NODE_KEY as usize] {
    let mut k = [0u8; SIZEOF_THD_IP_NODE_KEY as usize];
    k[0..4].copy_from_slice(&thd_id.to_le_bytes());
    k[4..8].copy_from_slice(&policy_id.to_le_bytes());
    k[8..24].copy_from_slice(&ip.ip8);
    k[24..26].copy_from_slice(&ip.family.to_le_bytes());
    // k[26..28] = padding = 0 (ground sets key.padding = 0)
    k
}

pub fn encode_thd_ip_gnode_key(
    gen_id: u32,
    sig_id: u32,
    policy_id: PolicyId,
    ip: &SfIp,
) -> [u8; SIZEOF_THD_IP_GNODE_KEY as usize] {
    let mut k = [0u8; SIZEOF_THD_IP_GNODE_KEY as usize];
    k[0..4].copy_from_slice(&gen_id.to_le_bytes());
    k[4..8].copy_from_slice(&sig_id.to_le_bytes());
    k[8..12].copy_from_slice(&policy_id.to_le_bytes());
    k[12..28].copy_from_slice(&ip.ip8);
    k[28..30].copy_from_slice(&ip.family.to_le_bytes());
    // k[30..32] = padding = 0
    k
}

/// sfthd.h:180-184 `typedef struct tThdItemKey { PolicyId policyId;
/// unsigned sig_id; }` — policyId FIRST, then sig_id.  sizeof = 8.
pub fn encode_tthditemkey(policy_id: PolicyId, sig_id: u32) -> [u8; SIZEOF_TTHDITEMKEY as usize] {
    let mut k = [0u8; SIZEOF_TTHDITEMKEY as usize];
    k[0..4].copy_from_slice(&policy_id.to_le_bytes());
    k[4..8].copy_from_slice(&sig_id.to_le_bytes());
    k
}

/// sfthd.h:93-99 `struct THD_IP_NODE { unsigned count; unsigned prev;
/// time_t tstart; time_t tlast; }` — sizeof 24.
#[derive(Clone, Copy, Debug, Default)]
pub struct ThdIpNode {
    pub count: u32,
    pub prev: u32,
    pub tstart: i64,
    pub tlast: i64,
}

/// The persistent per-key counter for one XHash node.  The landed
/// `XHash` stores a single `usize` payload per node (xhash.rs `insert`
/// takes `payload: usize`; `XHashNode.data: usize`), NOT a datasize
/// blob, and `sfthd_test_local`/`sfthd_test_global` receive only the
/// `XHash*` — so the ground's inline `THD_IP_NODE data` /
/// `get_user_data()` counters ride in side arenas owned by the caller
/// (`sfthd_test_local`'s `counters` argument), keyed by the XHash node
/// handle.  Cited deviation (module doc; tag.rs arena precedent).
#[derive(Clone, Copy, Debug, Default)]
pub struct ThdCounter {
    pub count: u32,
    pub prev: u32,
    pub tstart: i64,
    pub tlast: i64,
}

/// sfthd.h:131-142 `struct THD_NODE` — field order is load-bearing:
/// `sfthd_create_threshold` (cc:414) uses aggregate initialisation
/// `{ thd_objs->count++, gen_id, sig_id, tracking, type, priority,
/// count, seconds, ip_address }`, so the Rust struct MUST declare the
/// fields in exactly this order.
#[derive(Clone, Debug)]
pub struct ThdNode {
    pub thd_id: i32,
    pub gen_id: u32,
    pub sig_id: u32,
    pub tracking: i32,
    pub type_: i32,
    pub priority: i32,
    pub count: i32,
    pub seconds: u64,
    pub ip_address: Option<SfIpVar>,
}

impl Default for ThdNode {
    /// Ground default member initialisers (sfthd.h:131-142): every field 0
    /// / nullptr.  `sfthd_create_rule_threshold` (cc:198-209) leaves
    /// `gen_id`/`sig_id` at their default (0) and assigns only thd_id,
    /// tracking, type, count, seconds.
    fn default() -> Self {
        ThdNode {
            thd_id: 0,
            gen_id: 0,
            sig_id: 0,
            tracking: 0,
            type_: 0,
            priority: 0,
            count: 0,
            seconds: 0,
            ip_address: None,
        }
    }
}

/// sfthd.h:153-163 `struct THD_ITEM { PolicyId policyId; unsigned gen_id;
/// unsigned sig_id; SF_LIST* sfthd_node_list; }`.
///
/// DEVIATION (cited): ground stores `THD_NODE*` pointers directly in the
/// `SF_LIST` as `void*` ndata.  The landed `SfList<T>` is `impl<T: Copy>`
/// (it mirrors C's `NODE_DATA = void*` payload semantics), and `ThdNode`
/// owns an `Option<SfIpVar>` so it is NOT `Copy`.  The list therefore
/// carries `usize` handles into `ThdItem::nodes`, an arena owned by the
/// item — the same heap-node-vs-list split the ground has, and the same
/// handle convention the landed `GHash<D>` payload uses (module doc).
pub struct ThdItem {
    pub policy_id: PolicyId,
    pub gen_id: u32,
    pub sig_id: u32,
    /// The `THD_NODE` arena.  Ground heap-allocates each node.
    pub nodes: Vec<ThdNode>,
    /// sfthd.h `SF_LIST* sfthd_node_list` — handles into `nodes`.
    pub node_list: SfList<usize>,
}

// ============================================================================
// sfthd.h:186-196  THD_STRUCT  /  :198-215  ThresholdObjects
// ============================================================================

/// sfthd.h:186-196 `struct THD_STRUCT { snort::XHash* ip_nodes;
/// snort::XHash* ip_gnodes; }`.
pub struct ThdStruct {
    pub ip_nodes: XHash,
    pub ip_gnodes: Option<XHash>,
}

/// sfthd.h:198-215 `struct ThresholdObjects` — `sfthd_vector` is
/// `std::vector<GHash*>` (proved by sfthd.h:202 + `sfthd_objs_free`
/// `delete hash` + `sfthd_create_threshold_local` `new GHash(...)`), so
/// the landed vector holds `GHash<usize>` where the payload is the
/// `ThdItem` handle index into the items arena (module doc).
pub struct ThresholdObjects {
    pub count: i32,
    /// one GHash per gen_id; `None` = nullptr seat (ground resizes with
    /// `nullptr`).
    pub sfthd_vector: Vec<Option<GHash<usize>>>,
    /// one unordered_map per policy_id: gen_id -> THD_NODE.
    pub sfthd_gvector: Vec<std::collections::HashMap<u32, ThdNode>>,
    /// sfthd.h:214 `PolicyId numPoliciesAllocated = 0;` — never read or
    /// written by any function in sfthd.cc; carried for layout parity.
    pub num_policies_allocated: PolicyId,
    /// The THD_ITEM arena.  Ground stores `THD_ITEM*` pointers as GHash
    /// payloads; the landed GHash payload is `usize` (a handle), so the
    /// items live here and the payload is the arena index.  Cited
    /// deviation.
    pub items: Vec<ThdItem>,
}

impl Default for ThresholdObjects {
    /// Ground member initialisers (sfthd.h:199-215): count = 0, empty
    /// vectors, numPoliciesAllocated = 0.
    fn default() -> Self {
        ThresholdObjects {
            count: 0,
            sfthd_vector: Vec::new(),
            sfthd_gvector: Vec::new(),
            num_policies_allocated: 0,
            items: Vec::new(),
        }
    }
}

/// sfthd.h:217-221 `struct EventFilterStats { PegCount
/// xhash_nomem_peg_local = 0; PegCount xhash_nomem_peg_global = 0; }`.
/// The landed `XHashStats` has no nomem counter (xhash.rs :34-38), so
/// the sfthd module owns this thread-local (module doc).
#[derive(Clone, Copy, Debug, Default)]
pub struct EventFilterStats {
    pub xhash_nomem_peg_local: PegCount,
    pub xhash_nomem_peg_global: PegCount,
}

thread_local! {
    /// Ground `event_filter_stats` (sfthd.h:217-221; the ground declares
    /// it extern in the filter subsystem).  Pegged at cc:636 (local
    /// NOMEM) and cc:703 (global NOMEM).
    pub static EVENT_FILTER_STATS: std::cell::RefCell<EventFilterStats> =
        std::cell::RefCell::new(EventFilterStats::default());
}

/// Read both nomem pegs (parity-twin surface).
pub fn event_filter_stats() -> EventFilterStats {
    EVENT_FILTER_STATS.with(|s| *s.borrow())
}

/// sfthd.h:43 `static std::mutex sfthd_hash_mutex;` — a translation-unit
/// static in the ground; a module-level static here.  Taken ONLY on the
/// local path (`sfthd_test_local`, ground cc:619); `sfthd_test_global`
/// does NOT lock (ground cc:652-722 verified verbatim — the asymmetry is
/// preserved; module doc).
static SFTHD_HASH_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

// ============================================================================
// sfthd.cc:47-56  sfthd_new_hash  (+ :71-78 local_new, :81-88 global_new)
// ============================================================================

/// sfthd.cc:47-56:
/// ```cpp
/// XHash* sfthd_new_hash(unsigned nbytes, size_t key, size_t data)
/// {
///     size_t size = key + data; int nrows;
///     if ( nbytes < size ) nbytes = size;
///     nrows = nbytes / size;
///     return new XHash(nrows, key, data, nbytes);
/// }
/// ```
/// The landed `XHash::new(rows, keysize, datasize, memcap,
/// num_lru_caches)` takes `num_lru_caches` explicitly; the ground call
/// site uses the defaulted `1` (xhash.h:52-53).
pub fn sfthd_new_hash(nbytes: u64, key: u32, data: u32) -> XHash {
    let size = (key as u64) + (data as u64);
    // if ( nbytes < size ) nbytes = size;
    let nbytes = if nbytes < size { size } else { nbytes };
    let nrows = (nbytes / size) as i32;
    XHash::new(nrows, key, data, nbytes, 1)
}

/// sfthd.cc:71-78 `sfthd_local_new(bytes)` =
/// `sfthd_new_hash(bytes, sizeof(THD_IP_NODE_KEY), sizeof(THD_IP_NODE))`.
pub fn sfthd_local_new(bytes: u32) -> XHash {
    sfthd_new_hash(bytes as u64, SIZEOF_THD_IP_NODE_KEY, SIZEOF_THD_IP_NODE)
}

/// sfthd.cc:81-88 `sfthd_global_new(bytes)` =
/// `sfthd_new_hash(bytes, sizeof(THD_IP_GNODE_KEY), sizeof(THD_IP_NODE))`.
pub fn sfthd_global_new(bytes: u32) -> XHash {
    sfthd_new_hash(bytes as u64, SIZEOF_THD_IP_GNODE_KEY, SIZEOF_THD_IP_NODE)
}

// ============================================================================
// sfthd.cc:91-118  sfthd_new   /   :184-196  sfthd_free
// ============================================================================

/// sfthd.cc:91-118:
/// ```cpp
/// THD_STRUCT* sfthd_new(unsigned lbytes, unsigned gbytes)
/// {
///     THD_STRUCT* thd = (THD_STRUCT*)snort_calloc(sizeof(THD_STRUCT));
///     thd->ip_nodes = sfthd_local_new(lbytes);
///     if ( !thd->ip_nodes ) { snort_free(thd); return nullptr; }
///     if ( gbytes == 0 ) return thd;
///     thd->ip_gnodes = sfthd_global_new(gbytes);
///     if ( !thd->ip_gnodes ) { delete thd->ip_nodes; snort_free(thd); return nullptr; }
///     return thd;
/// }
/// ```
/// The landed `XHash` constructor cannot fail (its allocator records
/// NOMEM on first `allocate()`, it does not return nullptr), so the two
/// `!thd->...` arms are structurally unreachable; the gbytes == 0 early
/// return IS reachable and is carried.  Cited deviation.
pub fn sfthd_new(lbytes: u32, gbytes: u32) -> ThdStruct {
    let ip_nodes = sfthd_local_new(lbytes);
    if gbytes == 0 {
        return ThdStruct {
            ip_nodes,
            ip_gnodes: None,
        };
    }
    ThdStruct {
        ip_nodes,
        ip_gnodes: Some(sfthd_global_new(gbytes)),
    }
}

/// sfthd.cc:184-196 `sfthd_free` — dropping the `ThdStruct` drops both
/// XHashes in Rust; the fn exists for twin-surface parity.
pub fn sfthd_free(thd: ThdStruct) {
    drop(thd);
}

// ============================================================================
// sfthd.cc:121-124  sfthd_objs_new   /   :126-140  node free
// ============================================================================

/// sfthd.cc:121-124 `ThresholdObjects* sfthd_objs_new() { return new
/// ThresholdObjects; }`.
pub fn sfthd_objs_new() -> ThresholdObjects {
    ThresholdObjects::default()
}

/// sfthd.cc:126-138 `sfthd_node_free(THD_NODE*)` — ground frees
/// `ip_address` via `sfvar_free` then `delete sfthd_node`.  The landed
/// `SfIpVar` owns its node vectors, so dropping the variable IS the
/// free (module doc — cited deviation: no `sfvar_free` exists).  The
/// null-argument arm is structural in Rust (no null `ThdNode`).
pub fn sfthd_node_free(sfthd_node: ThdNode) {
    // Ground: sfvar_free(node->ip_address); delete node.  Dropping the
    // ThdNode drops its owned Option<SfIpVar> first, then the node —
    // the same two frees, in the same order, structurally.
    drop(sfthd_node);
}

/// sfthd.cc:139-140 `static void sfthd_node_free(void* node)` — the
/// C-style void* trampoline; in Rust the typed fn above IS the target.
/// Kept as an alias so the twin's call sites read like the ground's.
pub fn sfthd_node_free_void(node: ThdNode) {
    sfthd_node_free(node);
}

/// sfthd.cc:177-182 `static void sfthd_item_free(void* item)` — ground:
/// `sflist_free_all(i->sfthd_node_list, sfthd_node_free); delete i;`.
/// The landed `SfList::free_all` walks head-to-tail calling the callback
/// per node, then the list drops.
pub fn sfthd_item_free(item: ThdItem) {
    // Ground: sflist_free_all(i->sfthd_node_list, sfthd_node_free); delete i.
    // The landed list carries usize arena handles (module doc), so there
    // is no per-node callback to run; the THD_NODEs ride in item.nodes and
    // are dropped with the item — each node's owned ip_address freed once.
    drop(item);
}

// ============================================================================
// sfthd.cc:142-175  sfthd_objs_free
// ============================================================================

/// sfthd.cc:142-175:
/// ```cpp
/// void sfthd_objs_free(ThresholdObjects* thd_objs)
/// {
///     if ( thd_objs == nullptr ) return;
///     for ( const auto* hash : thd_objs->sfthd_vector ) { if ( hash ) delete hash; }
///     std::set<sfip_var_t*> deleted_ip_vars;
///     for (auto& policy_map : thd_objs->sfthd_gvector)
///         for (auto& gen_id_and_node : policy_map) {
///             THD_NODE* node = gen_id_and_node.second.get();
///             if ( node ) { auto ip_deleted = deleted_ip_vars.insert(node->ip_address);
///                           if ( ip_deleted.second ) sfvar_free(node->ip_address); }
///         }
///         policy_map.clear();
///     delete thd_objs;
/// }
/// ```
/// The ground's `deleted_ip_vars` set dedups shared `sfip_var_t*`
/// pointers before `sfvar_free`.  In Rust each `ThdNode` owns its
/// `Option<SfIpVar>` (moved in, never aliased), so the dedup set is
/// structurally unnecessary — dropping each map's nodes frees each
/// variable exactly once.  Cited deviation.  The nullptr guard is
/// structural (Rust has no null reference).
pub fn sfthd_objs_free(thd_objs: ThresholdObjects) {
    // for ( const auto* hash : thd_objs->sfthd_vector ) { if ( hash ) delete hash; }
    // per-policy maps: each THD_NODE dropped, freeing its owned ip_address.
    // In Rust, dropping the ThresholdObjects drops sfthd_vector (the
    // GHash values), sfthd_gvector (every ThdNode and its owned
    // ip_address), and the items arena — each exactly once.  The
    // ground's deleted_ip_vars dedup set is structurally unnecessary
    // under ownership (module doc).  The nullptr guard is structural
    // (Rust has no null reference).
    drop(thd_objs);
}

// ============================================================================
// sfthd.cc:198-209  sfthd_create_rule_threshold
// ============================================================================

/// sfthd.cc:198-209:
/// ```cpp
/// THD_NODE* sfthd_create_rule_threshold(int id, int tracking, int type,
///                                       int count, unsigned int seconds)
/// {
///     THD_NODE* sfthd_node = new THD_NODE();
///     sfthd_node->thd_id = id;  sfthd_node->tracking = tracking;
///     sfthd_node->type = type;  sfthd_node->count = count;
///     sfthd_node->seconds = seconds;
///     return sfthd_node;
/// }
/// ```
/// `gen_id`/`sig_id` stay at their default member init (0) — only the
/// five assigned fields are set (module doc).
pub fn sfthd_create_rule_threshold(id: i32, tracking: i32, type_: i32, count: i32, seconds: u32) -> ThdNode {
    // Aggregate initialisation in the load-bearing field order (module
    // doc): gen_id/sig_id stay at their default member init (0).
    ThdNode {
        thd_id: id,
        gen_id: 0,
        sig_id: 0,
        tracking,
        type_,
        priority: 0,
        count,
        seconds: seconds as u64,
        ip_address: None,
    }
}
// ============================================================================
// sfthd.cc:241-337  sfthd_create_threshold_local
// ============================================================================

/// sfthd.cc:241-337:
/// ```cpp
/// static int sfthd_create_threshold_local(
///     SnortConfig*, ThresholdObjects* thd_objs, THD_NODE* config, PolicyId policy_id)
/// {
///     if ( thd_objs == nullptr or config == nullptr ) return -1;
///     if ( config->gen_id >= THD_MAX_GENID ) return -1;
///     if ( thd_objs->sfthd_vector.size() <= config->gen_id )
///         thd_objs->sfthd_vector.resize(config->gen_id + 1, nullptr);
///     auto& sfthd_hash = thd_objs->sfthd_vector[config->gen_id];
///     if ( sfthd_hash == nullptr ) {
///         int nrows = (config->gen_id == 1) ? THD_GEN_ID_1_ROWS : THD_GEN_ID_ROWS;
///         sfthd_hash = new GHash(nrows, sizeof(tThdItemKey), false, sfthd_item_free);
///     }
///     tThdItemKey key; key.sig_id = config->sig_id; key.policyId = policy_id;
///     THD_ITEM* sfthd_item = static_cast<THD_ITEM*>(sfthd_hash->find(&key));
///     if ( !sfthd_item ) {
///         sfthd_item = new THD_ITEM{ policy_id, config->gen_id, config->sig_id, sflist_new() };
///         if ( sfthd_item->sfthd_node_list == nullptr ) { delete sfthd_item; return -4; }
///         if ( sfthd_hash->insert(&key, sfthd_item) != HASH_OK ) {
///             sflist_free_all(sfthd_item->sfthd_node_list, sfthd_node_free);
///             delete sfthd_item; return -5; }
///     }
///     if ( sfthd_item->sfthd_node_list->count > 0 ) {
///         const THD_NODE* p;
///         if ( !sfthd_item->sfthd_node_list->tail ) return -10;
///         p = static_cast<THD_NODE*>(sfthd_item->sfthd_node_list->tail->ndata);
///         if ( p )
///             if ( p->type != THD_TYPE_SUPPRESS and config->type != THD_TYPE_SUPPRESS )
///                 return THD_TOO_MANY_THDOBJ;
///     }
///     THD_NODE* sfthd_node = new THD_NODE(*config);
///     if ( config->priority >= THD_PRIORITY_SUPPRESS ) sfthd_node->priority = THD_PRIORITY_SUPPRESS - 1;
///     if ( sfthd_item->sfthd_node_list->count > 0 ) {
///         SF_LNODE* lnode;
///         for ( auto ndata = sflist_first(sfthd_item->sfthd_node_list, &lnode);
///              ndata != nullptr; ndata = sflist_next(&lnode) ) {
///             const THD_NODE* sfthd_n = static_cast<THD_NODE*>(ndata);
///             if ( sfthd_node->priority > sfthd_n->priority )
///             { sflist_add_before(sfthd_item->sfthd_node_list, lnode, sfthd_node); return 0; }
///             if ( lnode->next == nullptr )
///             { sflist_add_tail(sfthd_item->sfthd_node_list, sfthd_node); return 0; }
///         }
///         delete sfthd_node; return -11;
///     } else
///         sflist_add_head(sfthd_item->sfthd_node_list, sfthd_node);
///     return 0;
/// }
/// ```
/// DEVIATIONS:
/// - `SnortConfig*` rides as `()` (module doc).
/// - The landed `SfList` fields are all private; the ground's `->tail` /
///   `lnode->next` access is re-expressed via `first()` / `next()` cursor
///   walk.  The `-10` paranoid arm is unreachable in the Rust model
///   (SfList fields are private; the cursor walk cannot produce a null
///   tail).  Cited deviation.
/// - `ThdItem::nodes` arena + `SfList<usize>` handles (module doc).
/// - `GHash<usize>` payload is the `ThdItem` arena index (module doc).
pub fn sfthd_create_threshold_local(
    _sc: (),
    thd_objs: &mut ThresholdObjects,
    config: &ThdNode,
    policy_id: PolicyId,
) -> i32 {
    // if ( thd_objs == nullptr or config == nullptr ) return -1;
    // Structural in Rust: no null references.

    if config.gen_id >= THD_MAX_GENID {
        return -1;
    }

    // if ( thd_objs->sfthd_vector.size() <= config->gen_id )
    //     thd_objs->sfthd_vector.resize(config->gen_id + 1, nullptr);
    let gen_idx = config.gen_id as usize;
    while thd_objs.sfthd_vector.len() <= gen_idx {
        thd_objs.sfthd_vector.push(None);
    }

    // auto& sfthd_hash = thd_objs->sfthd_vector[config->gen_id];
    // if ( sfthd_hash == nullptr ) { ... new GHash ... }
    if thd_objs.sfthd_vector[gen_idx].is_none() {
        let nrows = if config.gen_id == 1 { THD_GEN_ID_1_ROWS } else { THD_GEN_ID_ROWS };
        thd_objs.sfthd_vector[gen_idx] = Some(GHash::new(nrows, SIZEOF_TTHDITEMKEY, false, true));
    }
    // Safe: we just ensured Some(...) above.
    let sfthd_hash = thd_objs.sfthd_vector[gen_idx].as_mut().unwrap();

    // tThdItemKey key; key.sig_id = config->sig_id; key.policyId = policy_id;
    let key = encode_tthditemkey(policy_id, config.sig_id);

    // THD_ITEM* sfthd_item = static_cast<THD_ITEM*>(sfthd_hash->find(&key));
    // if ( !sfthd_item ) { ... new THD_ITEM ... insert ... }
    // Landed GHash::find returns Option<usize> (the arena handle).
    let item_handle: usize = match sfthd_hash.find(&key) {
        Some(h) => h,
        None => {
            // sfthd_item = new THD_ITEM{ policy_id, config->gen_id, config->sig_id, sflist_new() };
            let new_item = ThdItem {
                policy_id,
                gen_id: config.gen_id,
                sig_id: config.sig_id,
                nodes: Vec::new(),
                node_list: SfList::new(),
            };
            thd_objs.items.push(new_item);
            let new_handle = thd_objs.items.len() - 1;

            // if ( sfthd_hash->insert(&key, sfthd_item) != HASH_OK ) { ... return -5; }
            // Landed GHash::insert returns (i32, Option<u32>).  NOTE: the
            // ground's GHash has NO NOMEM path, so insert can only return
            // HASH_OK or HASH_INTABLE (the latter impossible here — the
            // find above missed); the -5 arm is transcribed but
            // structurally unreachable.  It leaks the pushed item (the
            // ground's `delete sfthd_item` on the hash-owned pointer is
            // un-reachable under the landed split-ownership model);
            // cited in KNOWN DEVIATIONS.
            let (status, _) = sfthd_hash.insert(&key, new_handle);
            if status != HASH_OK {
                return -5;
            }
            new_handle
        }
    };

    // if ( sfthd_item->sfthd_node_list->count > 0 ) { ... }
    // Landed SfList::count() returns i32.
    let item = &thd_objs.items[item_handle];
    if item.node_list.count() > 0 {
        // const THD_NODE* p; if ( !...tail ) return -10;
        // DEVIATION: SfList fields are private; the cursor walk cannot
        // produce a null tail.  The -10 arm is unreachable in the Rust
        // model.  Cited deviation.
        // p = static_cast<THD_NODE*>(sfthd_item->sfthd_node_list->tail->ndata);
        // if ( p ) if ( p->type != THD_TYPE_SUPPRESS and config->type != THD_TYPE_SUPPRESS )
        //     return THD_TOO_MANY_THDOBJ;
        // Re-express via cursor: walk to the last node using first() once, then next().
        let mut cursor = ListCursor::default();
        let mut last_handle: Option<usize> = None;
        if let Some(&h) = item.node_list.first(&mut cursor) {
            last_handle = Some(h);
            while let Some(&next_h) = item.node_list.next(&mut cursor) {
                last_handle = Some(next_h);
            }
        }
        if let Some(h) = last_handle {
            let p = &item.nodes[h];
            if p.type_ != THD_TYPE_SUPPRESS && config.type_ != THD_TYPE_SUPPRESS {
                return THD_TOO_MANY_THDOBJ;
            }
        }
    }

    // THD_NODE* sfthd_node = new THD_NODE(*config);
    let mut sfthd_node = config.clone();

    // if ( config->priority >= THD_PRIORITY_SUPPRESS ) sfthd_node->priority = THD_PRIORITY_SUPPRESS - 1;
    if config.priority >= THD_PRIORITY_SUPPRESS {
        sfthd_node.priority = THD_PRIORITY_SUPPRESS - 1;
    }

    // if ( sfthd_item->sfthd_node_list->count > 0 ) { ... priority walk ... }
    let item = &mut thd_objs.items[item_handle];
    if item.node_list.count() > 0 {
        // for ( auto ndata = sflist_first(..., &lnode); ndata != nullptr; ndata = sflist_next(&lnode) )
        let mut cursor = ListCursor::default();
        if let Some(&first_h) = item.node_list.first(&mut cursor) {
            let mut cur_h = first_h;
            loop {
                let higher = item.nodes[cur_h].priority;
                if sfthd_node.priority > higher {
                    // sflist_add_before(sfthd_item->sfthd_node_list, lnode, sfthd_node);
                    item.nodes.push(sfthd_node);
                    let new_handle = item.nodes.len() - 1;
                    item.node_list.add_before(cursor, new_handle);
                    return 0;
                }
                // Check if we're at the tail by trying next()
                match item.node_list.next(&mut cursor) {
                    Some(&next_h) => {
                        cur_h = next_h;
                    }
                    None => {
                        // lnode->next == nullptr → add_tail
                        item.nodes.push(sfthd_node);
                        let new_handle = item.nodes.len() - 1;
                        item.node_list.add_tail(new_handle);
                        return 0;
                    }
                }
            }
        }
        // delete sfthd_node; return -11;
        return -11;
    } else {
        // sflist_add_head(sfthd_item->sfthd_node_list, sfthd_node);
        item.nodes.push(sfthd_node);
        let new_handle = item.nodes.len() - 1;
        item.node_list.add_head(new_handle);
    }

    0
}

// ============================================================================
// sfthd.cc:340-361  sfthd_create_threshold_global
// ============================================================================

/// sfthd.cc:340-361:
/// ```cpp
/// static int sfthd_create_threshold_global(
///     SnortConfig*, ThresholdObjects* thd_objs, THD_NODE* config, PolicyId policy_id)
/// {
///     if ( thd_objs == nullptr or config == nullptr or config->gen_id >= THD_MAX_GENID )
///         return -1;
///     if ( thd_objs->sfthd_gvector.size() <= policy_id )
///         thd_objs->sfthd_gvector.resize(policy_id + 1);
///     auto& map = thd_objs->sfthd_gvector[policy_id];
///     if ( config->gen_id == 0 and map.find(0) != map.end() )
///         map.erase(config->gen_id);
///     if ( map.find(config->gen_id) != map.end() )
///         return THD_TOO_MANY_THDOBJ;
///     map.emplace(config->gen_id, std::make_unique<THD_NODE>(*config));
///     return 0;
/// }
/// ```
pub fn sfthd_create_threshold_global(
    _sc: (),
    thd_objs: &mut ThresholdObjects,
    config: &ThdNode,
    policy_id: PolicyId,
) -> i32 {
    // if ( thd_objs == nullptr or config == nullptr or config->gen_id >= THD_MAX_GENID )
    //     return -1;
    // Structural in Rust: no null references.
    if config.gen_id >= THD_MAX_GENID {
        return -1;
    }

    // if ( thd_objs->sfthd_gvector.size() <= policy_id )
    //     thd_objs->sfthd_gvector.resize(policy_id + 1);
    let pol_idx = policy_id as usize;
    while thd_objs.sfthd_gvector.len() <= pol_idx {
        thd_objs.sfthd_gvector.push(HashMap::new());
    }

    // auto& map = thd_objs->sfthd_gvector[policy_id];
    let map = &mut thd_objs.sfthd_gvector[pol_idx];

    // if ( config->gen_id == 0 and map.find(0) != map.end() )
    //     map.erase(config->gen_id);
    if config.gen_id == 0 && map.contains_key(&0) {
        map.remove(&0);
    }

    // if ( map.find(config->gen_id) != map.end() )
    //     return THD_TOO_MANY_THDOBJ;
    if map.contains_key(&config.gen_id) {
        return THD_TOO_MANY_THDOBJ;
    }

    // map.emplace(config->gen_id, std::make_unique<THD_NODE>(*config));
    map.insert(config.gen_id, config.clone());

    0
}

// ============================================================================
// sfthd.cc:392-425  sfthd_create_threshold
// ============================================================================

/// sfthd.cc:392-425:
/// ```cpp
/// int sfthd_create_threshold(
///     SnortConfig* sc, ThresholdObjects* thd_objs, unsigned gen_id, unsigned sig_id,
///     int tracking, int type, int priority, int count, unsigned seconds,
///     sfip_var_t* ip_address, PolicyId policy_id)
/// {
///     if ( thd_objs == nullptr ) return -1;
///     if ( thd_objs->sfthd_gvector.size() <= policy_id )
///         thd_objs->sfthd_gvector.resize(policy_id + 1);
///     if ( thd_objs->sfthd_vector.size() <= gen_id )
///         thd_objs->sfthd_vector.resize(gen_id + 1, nullptr);
///     THD_NODE sfthd_node { thd_objs->count++, gen_id, sig_id, tracking, type, priority,
///                           count, seconds, ip_address };
///     if ( sig_id == 0 )
///         return sfthd_create_threshold_global(sc, thd_objs, &sfthd_node, policy_id);
///     if ( gen_id == 0 ) return -1;
///     return sfthd_create_threshold_local(sc, thd_objs, &sfthd_node, policy_id);
/// }
/// ```
/// DEVIATIONS:
/// - `SnortConfig*` rides as `()` (module doc).
/// - `sfip_var_t*` rides as `Option<SfIpVar>` (the landed `ThdNode`
///   owns its `Option<SfIpVar>`; the ground's raw pointer is moved in).
///
/// The ground's 11-arg face (cc:392-400) rides as nested-tuple seats —
/// the zero-allow `too_many_arguments` fix used across the fleet.
/// Seat order: sc, thd_objs, (gen_id, sig_id), (tracking, type_,
/// priority), (count, seconds), (ip_address, policy_id).
pub fn sfthd_create_threshold(
    sc: (),
    thd_objs: &mut ThresholdObjects,
    ids: (u32, u32),
    trk_typ_pri: (i32, i32, i32),
    cnt_sec: (i32, u32),
    ip_pol: (Option<SfIpVar>, PolicyId),
) -> i32 {
    let (gen_id, sig_id) = ids;
    let (tracking, type_, priority) = trk_typ_pri;
    let (count, seconds) = cnt_sec;
    let (ip_address, policy_id) = ip_pol;
    // if ( thd_objs == nullptr ) return -1;
    // Structural in Rust.

    // if ( thd_objs->sfthd_gvector.size() <= policy_id )
    //     thd_objs->sfthd_gvector.resize(policy_id + 1);
    let pol_idx = policy_id as usize;
    while thd_objs.sfthd_gvector.len() <= pol_idx {
        thd_objs.sfthd_gvector.push(HashMap::new());
    }

    // if ( thd_objs->sfthd_vector.size() <= gen_id )
    //     thd_objs->sfthd_vector.resize(gen_id + 1, nullptr);
    let gen_idx = gen_id as usize;
    while thd_objs.sfthd_vector.len() <= gen_idx {
        thd_objs.sfthd_vector.push(None);
    }

    // THD_NODE sfthd_node { thd_objs->count++, gen_id, sig_id, tracking, type, priority,
    //                       count, seconds, ip_address };
    // Field order is load-bearing (module doc; ThdNode struct comment).
    let sfthd_node = ThdNode {
        thd_id: thd_objs.count,
        gen_id,
        sig_id,
        tracking,
        type_,
        priority,
        count,
        seconds: seconds as u64,
        ip_address,
    };
    thd_objs.count += 1; // thd_objs->count++

    // if ( sig_id == 0 )
    //     return sfthd_create_threshold_global(sc, thd_objs, &sfthd_node, policy_id);
    if sig_id == 0 {
        return sfthd_create_threshold_global(sc, thd_objs, &sfthd_node, policy_id);
    }

    // if ( gen_id == 0 ) return -1;
    if gen_id == 0 {
        return -1;
    }

    // return sfthd_create_threshold_local(sc, thd_objs, &sfthd_node, policy_id);
    sfthd_create_threshold_local(sc, thd_objs, &sfthd_node, policy_id)
}

// ============================================================================
// sfthd.cc:428-435  sfthd_test_rule
// ============================================================================

/// sfthd.cc:428-435:
/// ```cpp
/// int sfthd_test_rule(XHash* rule_hash, THD_NODE* sfthd_node,
///     const SfIp* sip, const SfIp* dip, long curtime, PolicyId policy_id)
/// {
///     if ( rule_hash == nullptr or sfthd_node == nullptr )
///         return 0;
///     int status = sfthd_test_local(rule_hash, sfthd_node, sip, dip, curtime, policy_id);
///     return (status < -1) ? 1 : status;
/// }
/// ```
/// DEVIATIONS:
/// - Null checks are structural in Rust (no null references).
/// - `counters` arena rides as a parameter (module doc — the landed
///   `XHash` payload is `usize`, not an inline `THD_IP_NODE` blob).
pub fn sfthd_test_rule(
    local_hash: &mut XHash,
    sfthd_node: &ThdNode,
    ips: (&SfIp, &SfIp),
    curtime: i64,
    policy_id: PolicyId,
    counters: &mut Vec<ThdCounter>,
) -> i32 {
    // if ( rule_hash == nullptr or sfthd_node == nullptr ) return 0;
    // Structural in Rust: no null references.

    // int status = sfthd_test_local(...);
    let status = sfthd_test_local(local_hash, sfthd_node, ips, curtime, policy_id, counters);

    // return (status < -1) ? 1 : status;
    if status < -1 {
        1
    } else {
        status
    }
}

// ============================================================================
// sfthd.cc:438-452  sfthd_test_suppress
// ============================================================================

/// sfthd.cc:438-452:
/// ```cpp
/// static inline int sfthd_test_suppress(THD_NODE* sfthd_node, const SfIp* ip)
/// {
///     if ( !sfthd_node->ip_address or sfvar_ip_in(sfthd_node->ip_address, ip) )
///     {
///         /* Don't log, and stop looking */
///         return -1;
///     }
///     return 1; /* Keep looking for other suppressors */
/// }
/// ```
pub fn sfthd_test_suppress(sfthd_node: &ThdNode, ip: &SfIp) -> i32 {
    // if ( !sfthd_node->ip_address or sfvar_ip_in(sfthd_node->ip_address, ip) )
    //   return -1;
    // The landed `ThdNode.ip_address` is `Option<SfIpVar>`; `None` mirrors
    // the ground's nullptr.  `sfvar_ip_in` takes `&SfIpVar`.
    if sfthd_node.ip_address.is_none() {
        return -1;
    }
    if sfvar_ip_in(sfthd_node.ip_address.as_ref().unwrap(), ip) {
        return -1;
    }

    // return 1; /* Keep looking for other suppressors */
    1
}

// ============================================================================
// sfthd.cc:455-556  sfthd_test_non_suppress
// ============================================================================

/// sfthd.cc:455-556: the five type arms (DETECT / LIMIT / THRESHOLD / BOTH /
/// fallback), each comparing the parked counter against `sfthd_node->count`
/// and `->seconds` and resetting on window expiry.  The ground's inline
/// `THD_IP_NODE* sfthd_ip_node` rides as `&mut ThdCounter` (module doc).
pub fn sfthd_test_non_suppress(
    sfthd_node: &ThdNode,
    sfthd_ip_node: &mut ThdCounter,
    curtime: i64,
) -> i32 {
    // uint64_t dt;

    if sfthd_node.type_ == THD_TYPE_DETECT {
        // dt = curtime - sfthd_ip_node->tstart;
        let dt = (curtime - sfthd_ip_node.tstart) as u64;

        // if ( dt >= sfthd_node->seconds ) { reset }
        if dt >= sfthd_node.seconds {
            sfthd_ip_node.tstart = curtime;
            // if ( (uint64_t)(curtime - tlast) > seconds ) prev = 0; else prev = count - 1;
            if (curtime - sfthd_ip_node.tlast) as u64 > sfthd_node.seconds {
                sfthd_ip_node.prev = 0;
            } else {
                sfthd_ip_node.prev = sfthd_ip_node.count.wrapping_sub(1);
            }
            sfthd_ip_node.count = 1;
        }
        sfthd_ip_node.tlast = curtime;

        // if ( (int)count > sfthd_node->count or (int)prev > sfthd_node->count )
        //   return 0; /* Log it, stop looking */
        if (sfthd_ip_node.count as i32) > sfthd_node.count
            || (sfthd_ip_node.prev as i32) > sfthd_node.count
        {
            return 0;
        }

        // return -2; /* Don't log yet, don't keep looking */
        return -2;
    }

    if sfthd_node.type_ == THD_TYPE_LIMIT {
        let dt = (curtime - sfthd_ip_node.tstart) as u64;

        // if ( dt >= seconds ) { tstart = curtime; count = 1; }
        if dt >= sfthd_node.seconds {
            sfthd_ip_node.tstart = curtime;
            sfthd_ip_node.count = 1;
        }

        // if ( (int)count <= sfthd_node->count ) return 0;
        if (sfthd_ip_node.count as i32) <= sfthd_node.count {
            return 0;
        }

        // return -2;
        return -2;
    } else if sfthd_node.type_ == THD_TYPE_THRESHOLD {
        let dt = (curtime - sfthd_ip_node.tstart) as u64;

        // if ( dt >= seconds ) { tstart = curtime; count = 1; }
        if dt >= sfthd_node.seconds {
            sfthd_ip_node.tstart = curtime;
            sfthd_ip_node.count = 1;
        }

        // if ( (int)count >= sfthd_node->count ) { count = 0; tstart = curtime; return 0; }
        if (sfthd_ip_node.count as i32) >= sfthd_node.count {
            sfthd_ip_node.count = 0;
            sfthd_ip_node.tstart = curtime;
            return 0;
        }

        // return -2; /* don't log yet */
        return -2;
    } else if sfthd_node.type_ == THD_TYPE_BOTH {
        let dt = (curtime - sfthd_ip_node.tstart) as u64;

        // if ( dt >= seconds ) { tstart = curtime; count = 1; return -2; }
        if dt >= sfthd_node.seconds {
            sfthd_ip_node.tstart = curtime;
            sfthd_ip_node.count = 1;
            return -2;
        } else {
            // if ( (int)count >= sfthd_node->count ) { ... }
            if (sfthd_ip_node.count as i32) >= sfthd_node.count {
                // if ( (int)count > sfthd_node->count ) return -2;
                if (sfthd_ip_node.count as i32) > sfthd_node.count {
                    return -2;
                }
                // return 0; /* Log it, stop looking */
                return 0;
            } else {
                // return -2; /* Block it from logging */
                return -2;
            }
        }
    }

    // return 0; /* should not get here, so log it just to be safe */
    0
}

// ============================================================================
// sfthd.cc:558-646  sfthd_test_local
// ============================================================================

/// sfthd.cc:558-646: find/test/add an event against a single threshold
/// object.  The ground's `std::lock_guard<std::mutex> lock(sfthd_hash_mutex);`
/// (cc:619) rides as a module-level static `Mutex` taken on the local path
/// only (module doc — mutex asymmetry preserved; `sfthd_test_global` does
/// NOT lock).  The ground's inline `THD_IP_NODE data` +
/// `get_user_data()` mutation dance is re-expressed via the `counters`
/// arena keyed by the XHash node handle (module doc — cited deviation).
pub fn sfthd_test_local(
    local_hash: &mut XHash,
    sfthd_node: &ThdNode,
    ips: (&SfIp, &SfIp),
    curtime: i64,
    policy_id: PolicyId,
    counters: &mut Vec<ThdCounter>,
) -> i32 {
    let (sip, dip) = ips;
    // -1 means don't do any limit or thresholding
    // if ( sfthd_node->count == THD_NO_THRESHOLD ) return 0;
    if sfthd_node.count == THD_NO_THRESHOLD {
        return 0;
    }

    // Get The correct IP
    // if ( sfthd_node->tracking == THD_TRK_SRC ) ip = sip; else ip = dip;
    let ip = if sfthd_node.tracking == THD_TRK_SRC {
        sip
    } else {
        dip
    };

    // Check for and test Suppression of this event to this IP
    // if ( sfthd_node->type == THD_TYPE_SUPPRESS )
    //     return sfthd_test_suppress(sfthd_node, ip);
    if sfthd_node.type_ == THD_TYPE_SUPPRESS {
        return sfthd_test_suppress(sfthd_node, ip);
    }

    // Go on and do standard thresholding

    // Set up the key
    // key.policyId = policy_id; key.ip = *ip; key.thd_id = sfthd_node->thd_id; key.padding = 0;
    let key = encode_thd_ip_node_key(sfthd_node.thd_id, policy_id, ip);

    /* Set up a new data element */
    // data.count = 1; data.prev = 0; data.tstart = data.tlast = curtime;
    let data = ThdCounter {
        count: 1,
        prev: 0,
        tstart: curtime,
        tlast: curtime,
    };

    // std::lock_guard<std::mutex> lock(sfthd_hash_mutex);
    let lock_guard = SFTHD_HASH_MUTEX.lock().unwrap();

    // int status = local_hash->insert((void*)&key, &data);
    // Landed XHash::insert takes `payload: usize` (arena index).  Push a
    // CLONE of the initial counter into the arena; the payload is its
    // index.  The clone is kept for the HASH_OK stack-copy arm below.
    // On the INTABLE arm the pushed slot is orphaned (the existing node
    // keeps its original payload) — arena growth is internal, never
    // observed by the ground's return codes (cited in KNOWN DEVIATIONS).
    counters.push(data); // ThdCounter is Copy (module doc)
    let payload_idx = counters.len() - 1;
    let status = local_hash.insert(&key, payload_idx);

    if status == HASH_INTABLE {
        /* Already in the table */
        // sfthd_ip_node = (THD_IP_NODE*)local_hash->get_user_data();
        // sfthd_ip_node->count++;
        // Landed: get_user_data_cursor() reads the payload of the node
        // under the parked cursor (insert sets self.cursor on INTABLE).
        let hnode = local_hash.get_user_data_cursor().unwrap();
        counters[hnode].count = counters[hnode].count.wrapping_add(1);

        // return sfthd_test_non_suppress(sfthd_node, sfthd_ip_node, curtime);
        // C++ order: the return value expression evaluates, THEN the
        // lock_guard destructor runs.  Same order here.
        let result = sfthd_test_non_suppress(sfthd_node, &mut counters[hnode], curtime);
        drop(lock_guard);
        return result;
    } else if status == HASH_NOMEM {
        // event_filter_stats.xhash_nomem_peg_local++;
        // return 1;
        EVENT_FILTER_STATS.with(|s| s.borrow_mut().xhash_nomem_peg_local += 1);
        return 1;
    } else if status != HASH_OK {
        // /* hash error */ return 1;
        return 1;
    }

    // else { /* Was not in the table - it was added */ }
    // The ground's `sfthd_ip_node = &data` is a STACK COPY; mutations by
    // sfthd_test_non_suppress are discarded (the hash node keeps its
    // insert-time copy).  Mirror with the local `data` binding.

    // return sfthd_test_non_suppress(sfthd_node, sfthd_ip_node, curtime);
    // C++ order: the return value expression evaluates, THEN the
    // lock_guard destructor runs.  Same order here.
    let mut target = data;
    let result = sfthd_test_non_suppress(sfthd_node, &mut target, curtime);
    drop(lock_guard);
    result
}

// ============================================================================
// sfthd.cc:652-722  sfthd_test_global
// ============================================================================

/// sfthd.cc:652-722: the global twin of `sfthd_test_local`.  NO mutex is
/// taken here (ground cc:652-722 verified verbatim — the asymmetry is
/// preserved; module doc).  Same counter-arena re-expression.
pub fn sfthd_test_global(
    global_hash: &mut XHash,
    sfthd_node: &ThdNode,
    sig_id: u32,
    ips: (&SfIp, &SfIp),
    curtime: i64,
    policy_id: PolicyId,
    counters: &mut Vec<ThdCounter>,
) -> i32 {
    let (sip, dip) = ips;
    // /* -1 means don't do any limit or thresholding */
    // if ( sfthd_node->count == THD_NO_THRESHOLD) return 0;
    if sfthd_node.count == THD_NO_THRESHOLD {
        return 0;
    }

    /* Get The correct IP */
    // if (sfthd_node->tracking == THD_TRK_SRC) ip = sip; else ip = dip;
    let ip = if sfthd_node.tracking == THD_TRK_SRC {
        sip
    } else {
        dip
    };

    /* Check for and test Suppression of this event to this IP */
    // if ( sfthd_node->type == THD_TYPE_SUPPRESS )
    //     return sfthd_test_suppress(sfthd_node, ip);
    if sfthd_node.type_ == THD_TYPE_SUPPRESS {
        return sfthd_test_suppress(sfthd_node, ip);
    }

    /* Go on and do standard thresholding */

    /* Set up the key */
    // key.ip = *ip; key.gen_id = sfthd_node->gen_id; key.sig_id = sig_id;
    // key.policyId = policy_id; key.padding = 0;
    let key = encode_thd_ip_gnode_key(sfthd_node.gen_id, sig_id, policy_id, ip);

    /* Set up a new data element */
    let data = ThdCounter {
        count: 1,
        prev: 0,
        tstart: curtime,
        tlast: curtime,
    };

    /* Check for any Permanent sig_id objects for this gen_id or add this one */
    // int status = global_hash->insert((void*)&key, &data);
    // Landed XHash::insert takes `payload: usize` (arena index).  Push a
    // CLONE; keep `data` for the HASH_OK stack-copy arm.
    counters.push(data); // ThdCounter is Copy (module doc)
    let payload_idx = counters.len() - 1;
    let status = global_hash.insert(&key, payload_idx);

    if status == HASH_INTABLE {
        /* Already in the table */
        // sfthd_ip_node = (THD_IP_NODE*)global_hash->get_user_data();
        // sfthd_ip_node->count++;
        let hnode = global_hash.get_user_data_cursor().unwrap();
        counters[hnode].count = counters[hnode].count.wrapping_add(1);

        // return sfthd_test_non_suppress(sfthd_node, sfthd_ip_node, curtime);
        return sfthd_test_non_suppress(sfthd_node, &mut counters[hnode], curtime);
    } else if status == HASH_NOMEM {
        // event_filter_stats.xhash_nomem_peg_global++;
        // return 1;
        EVENT_FILTER_STATS.with(|s| s.borrow_mut().xhash_nomem_peg_global += 1);
        return 1;
    } else if status != HASH_OK {
        // /* hash error */ return 1;
        return 1;
    }

    // else { /* Was not in the table - it was added */ }
    // The ground's `sfthd_ip_node = &data` is a STACK COPY; mutations by
    // sfthd_test_non_suppress are discarded (the hash node keeps its
    // insert-time copy).  Mirror with the local `data` binding.

    // return sfthd_test_non_suppress(sfthd_node, sfthd_ip_node, curtime);
    let mut target = data;
    sfthd_test_non_suppress(sfthd_node, &mut target, curtime)
}

// ============================================================================
// sfthd.cc:743-805  sfthd_test_threshold
// ============================================================================

/// sfthd.cc:743-805: test an event against the whole threshold database.
/// Local (per-gen_id GHash of node lists) first, then the global
/// (per-policy map) fallback to `gen_id == 0`.  The ground's
/// `SF_LNODE* cursor` walk is re-expressed via the landed
/// `SfList::first`/`next` cursor protocol; the `THD_ITEM*` GHash payload
/// is the `ThdItem` arena handle (module doc).
pub fn sfthd_test_threshold(
    thd_objs: &ThresholdObjects,
    thd: &mut ThdStruct,
    ids: (u32, u32),
    ips: (&SfIp, &SfIp),
    curtime: i64,
    policy_id: PolicyId,
    counters: &mut Vec<ThdCounter>,
) -> i32 {
    let (gen_id, sig_id) = ids;
    // if ( thd_objs == nullptr or thd == nullptr or gen_id >= THD_MAX_GENID )
    //     return 0;
    // Null checks structural; the gen_id arm is carried.
    if gen_id >= THD_MAX_GENID {
        return 0;
    }

    // Check if the gen_id exists in sfthd_vector
    // if ( gen_id < thd_objs->sfthd_vector.size() ) { ... }
    if (gen_id as usize) < thd_objs.sfthd_vector.len() {
        // GHash* sfthd_hash = thd_objs->sfthd_vector[gen_id];
        // if ( sfthd_hash != nullptr ) { ... }
        if let Some(sfthd_hash) = thd_objs.sfthd_vector[gen_id as usize].as_ref() {
            // tThdItemKey key = { policy_id, sig_id };
            // const THD_ITEM* sfthd_item = static_cast<THD_ITEM*>(sfthd_hash->find(&key));
            let key = encode_tthditemkey(policy_id, sig_id);
            // Landed GHash::find returns Option<usize> (the arena handle).
            if let Some(item_handle) = sfthd_hash.find(&key) {
                // if ( sfthd_item != nullptr and sfthd_item->sfthd_node_list != nullptr )
                let item = &thd_objs.items[item_handle];
                // for ( THD_NODE* sfthd_node = sflist_first(...); ... != nullptr;
                //      sfthd_node = sflist_next(&cursor) )
                let mut cursor = ListCursor::default();
                if let Some(&h) = item.node_list.first(&mut cursor) {
                    let mut cur_handle = h;
                    loop {
                        // int status = sfthd_test_local(thd->ip_nodes, sfthd_node, ...);
                        let sfthd_node = &item.nodes[cur_handle];
                        let status = sfthd_test_local(
                            &mut thd.ip_nodes,
                            sfthd_node,
                            ips,
                            curtime,
                            policy_id,
                            counters,
                        );
                        // if ( status <= 0 ) return (status < -1) ? 1 : status;
                        if status <= 0 {
                            return if status < -1 { 1 } else { status };
                        }
                        // sfthd_node = sflist_next(&cursor);
                        match item.node_list.next(&mut cursor) {
                            Some(&next_h) => {
                                cur_handle = next_h;
                            }
                            None => break,
                        }
                    }
                }
            }
        }
    }

    // Global threshold test
    // if (policy_id < thd_objs->sfthd_gvector.size()) { ... }
    if (policy_id as usize) < thd_objs.sfthd_gvector.len() {
        // auto& g_thd_map = thd_objs->sfthd_gvector[policy_id];
        let g_thd_map = &thd_objs.sfthd_gvector[policy_id as usize];

        // auto it = g_thd_map.find(gen_id);
        // if ( gen_id != 0 and it == g_thd_map.end() ) it = g_thd_map.find(0);
        let mut it = g_thd_map.get(&gen_id);
        if gen_id != 0 && it.is_none() {
            it = g_thd_map.get(&0);
        }

        // if ( it != g_thd_map.end() ) { ... }
        if let Some(g_thd_node) = it {
            // THD_NODE* g_thd_node = it->second.get();
            // if ( g_thd_node != nullptr ) { ... }
            // int status = sfthd_test_global(thd->ip_gnodes, g_thd_node, sig_id, ...);
            if let Some(ip_gnodes) = thd.ip_gnodes.as_mut() {
                let status = sfthd_test_global(
                    ip_gnodes,
                    g_thd_node,
                    sig_id,
                    ips,
                    curtime,
                    policy_id,
                    counters,
                );
                // if ( status <= 0 ) return (status < -1) ? 1 : status;
                if status <= 0 {
                    return if status < -1 { 1 } else { status };
                }
            }
        }
    }

    // return 0; // Default to loggable if no blocking action is found
    0
}
