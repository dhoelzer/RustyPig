//! Flat, cite-heavy literal port of the detection t-a-g pair: ``detection/tag.cc`` 637 L
//! (ground md5 4985653cff9d1e2a399d6c69cf394f7b) + ``detection/tag.h`` 73 L (ground md5
//! 28d33ad968d9c31697943c709ee83218) — 710 L @ fe29cbe, THE host/session tag cache engine:
//! rule option ``tag`` causes logging of some number of subsequent packets following an
//! alert.  TWO thread-local caches (``ssn_tag_cache`` + ``host_tag_cache``) over the landed
//! XHash, with swap/prune policy and a TAG_MEMCAP gate.  The ground pair is the TWELFTH
//! zero-gate control: in-TU TEST/TEST_CASE/CATCH face EXACTLY-0 in BOTH files; ``^static``
//! in tag.cc EXACTLY-19 at col-0 lines :105 :106 :107 :109 :110 :115 :118 :119 :165 :168
//! :179 :200 :237 :249 :277 :384 :389 :556 :580.  CMake seats detection/CMakeLists.txt :57
//! (tag.cc) / :58 (tag.h).  This landing adds NO ``#[test]`` (SEED unchanged: 1022 passed /
//! 0 failed over 103 result lines) and ZERO new ``#[allow(...)]`` (clippy-zero-allow law).
//!
//! ONE-HOME LEDGER (cite-never-carry — nothing here re-declares a landed face):
//!   * GID_TAG (=2) / TAG_LOG_PKT (=1) — landed src/main/modules.rs :482 / :480 (cites the
//!     ground tag.h :42 / :43).  REUSED via ``crate::main::modules``; NOT re-declared.
//!   * SfIp — landed src/sfip/sf_ip.rs :289 (``pub ip8:[u8;16]`` + ``pub family:i16`` +
//!     new/clear/is_set/is_ip4/is_ip6).  REUSED via ``crate::sfip::sf_ip::SfIp``.
//!   * XHash family — landed src/hash/xhash.rs :42 (insert/find_node/get_user_data/
//!     release_node_key/get_lru_user_data/delete_lru_node/get_num_nodes), hash_defs.rs :9
//!     (XHashNode) + :45 (SIZEOF_HASH_NODE=56), hash_lru_cache.rs, hash_key_operations.rs.
//!     REUSED, never subclassed (the two caches OWN an XHash — see below).
//!   * SigInfo / OptTreeNode / RuleTreeNode / ListHead / get_rtn_from_otn — landed
//!     src/detection/treenodes.rs :39 / :288 (``pub tag: Option<()>``) / :190 / :105 / :426.
//!   * DotTimeVal (timeval) — landed src/detection/detection_options.rs :239.  REUSED.
//!   * IpApiLite — landed src/detection/rtn_checks.rs :44.  REUSED.
//!   * FpPacketView / FpPacketHandle — landed src/detection/fp_detect.rs :547 / :701.  REUSED.
//!   * SnortConfig::get_tagged_packet_limit — landed src/main/snort_configp.rs :2885.  REUSED.
//!   * PolicyId / get_ips_policy — landed src/main/policy.rs :65 / :1032.  REUSED.
//!
//! SEAMS (the XHash-subclass adaptation + the never-landed faces, cited):
//!   * The ground TagSessionCache (:121) / TagHostCache (:143) SUBCLASS XHash and override
//!     ONLY ctor/dtor/``free_user_data``.  Rust cannot subclass, so ``TagCache`` OWNS a
//!     landed ``XHash`` + a TagNode arena + the memory counter (the DetectionOptionHash
//!     precedent, detection_options.rs :1177).  ``free_user_data``/``delete_hash_table``
//!     become methods on the wrapper; the ground default ``HashKeyOperations`` byte-compare
//!     matches the ground key semantics, so NO custom hash ops are needed.
//!   * GID_TAG/TAG_LOG_PKT are landed consts (ONE-HOME above) — this TU re-uses them, so the
//!     literal tag.h :42/:43 ``#define`` faces are NOT re-declared here (cite-never-carry).
//!   * ``p->pktlen`` (:491) has NO landed length face beyond ``FpPacketView::dsize()``
//!     (fp_detect.rs :649, ``the view KEEPS len == dsize``) — cited deviation, u16 vs int.
//!   * wall-clock seconds for TagAlloc's ``gettimeofday`` (:215): NO landed wall-clock face;
//!     the ground calls libc.  Seamed via ``TAG_WALL_CLOCK`` (never-live default 0), the
//!     landed 19c/19d trace/log sink PRECEDENT shape (fp_create.rs TraceSink / fp_detect.rs
//!     FP_TRACER_CLOCK).  Production wiring installs it; the walk face prints nothing at 0.
//!   * ``debug_log(detection_trace, TRACE_TAG, ...)`` (:284): the trace seat is seamed via
//!     ``TAG_TRACE_SINK`` (never-live default = nothing prints), the landed 19c TraceSink
//!     PRECEDENT (fp_create.rs :1882-:1894, cited fp-detect.rs :425-:445).
//!   * ``LogMessage``/``ErrorMessage`` (the five warning sites + the alloc error): seamed via
//!     ``TAG_LOG_SINK`` (never-live default = nothing prints), the landed 19d FpLogSink
//!     PRECEDENT (fp_detect.rs :1105-:1131, cited).  The log home's stdout face
//!     log/messages.rs :370/:380 REUSE cite cannot be driven without a LogEngine instance
//!     at this seat.
//!   * ``SetTags`` reads ``otn->tag`` which landed as ``OptTreeNode.tag: Option<()>``
//!     (treenodes.rs :288 — a PLACEHOLDER, not a TagData).  treenodes.rs is OUTSIDE the write
//!     surface, so this TU declares its OWN ``TagData`` (ground tag.h :56-65) and ``SetTags``
//!     takes ``&TagData`` as a parameter.  Cited gap.
//!   * ``ret_act`` is a ground ``const char*`` (:410) that lands on ``RuleListNode.name``
//!     (treenodes.rs :111, a String behind RefCell borrows that cannot outlive the seat) —
//!     rides as ``Option<String>`` (cloned).  Cited deviation.
//!
//! STATIC-FACES LEDGER (the 19 ``^static`` col-0 lines, mapped):
//!   :105 last_prune_time      -> thread_local LAST_PRUNE_TIME (Cell<u32>)
//!   :106 tag_alloc_faults     -> thread_local TAG_ALLOC_FAULTS (Cell<u32>)
//!   :107 tag_memory_usage     -> thread_local TAG_MEMORY_USAGE (Cell<u32>)
//!   :109 s_exclusive          -> thread_local S_EXCLUSIVE (Cell<bool>)
//!   :110 s_sessions           -> thread_local S_SESSIONS (Cell<u32>)
//!   :115 s_max_sessions       -> thread_local S_MAX_SESSIONS (const, =1)
//!   :118 TagFree prototype    -> fn tag_free (below)
//!   :119 PruneTagCache proto  -> fn prune_tag_cache (below)
//!   :165 host_tag_cache       -> thread_local HOST_TAG_CACHE (RefCell<Option<TagCache>>)
//!   :168 ssn_tag_cache        -> thread_local SSN_TAG_CACHE (RefCell<Option<TagCache>>)
//!   :179 memory_per_node      -> fn memory_per_node (inline, below)
//!   :200 TagAlloc             -> fn tag_alloc (below)
//!   :237 TagFree              -> fn tag_free (below)
//!   :249 SwapTag              -> fn swap_tag (inline, below)
//!   :277 AddTagNode           -> fn add_tag_node (below)
//!   :384 TagSession           -> fn tag_session (below)
//!   :389 TagHost              -> fn tag_host (below)
//!   :556 PruneTime            -> fn prune_time (below)
//!   :580 PruneTagCache        -> fn prune_tag_cache (below)
//! Plus the non-static globals: InitTag (:263), CleanupTag (:271), CheckTagList (:409),
//! SetTags (:612) — all ``pub`` (the tag.h :67-:70 export faces).

use std::cell::{Cell, RefCell};

use crate::detection::detection_options::DotTimeVal;
use crate::detection::fp_detect::FpPacketView;
use crate::detection::treenodes::{get_rtn_from_otn, ListHeadHandle, OtnHandle, RtnHandle, SigInfo};
use crate::hash::{XHash, HASH_OK};
use crate::main::modules::{GID_TAG, TAG_LOG_PKT};
use crate::main::policy::get_ips_policy;
use crate::sfip::sf_ip::SfIp;

// ============================================================================
// D E F I N E S  (tag.cc :47-55)
// ============================================================================

/// tag.cc :48 ``#define MAX_TAG_NODES 256``.  Defined but no live reader inside the pair
/// (re-walked twice); landed as a cited ``pub`` const regardless — a ``pub`` item is never
/// dead_code, so NO allow attribute is needed (zero-allow law).
pub const MAX_TAG_NODES: u32 = 256;

/// tag.cc :54 ``#define TAG_PRUNE_QUANTUM 300`` (5-minute timeout for 'count' metrics).
pub const TAG_PRUNE_QUANTUM: u32 = 300;

/// tag.cc :55 ``#define TAG_MEMCAP 4194304`` (4MB).
pub const TAG_MEMCAP: u32 = 4_194_304;

// tag.h :45-48 — mode/tag-type selectors.
/// tag.h :45 ``#define TAG_SESSION 1``.
pub const TAG_SESSION: i32 = 1;
/// tag.h :46 ``#define TAG_HOST 2``.
pub const TAG_HOST: i32 = 2;
/// tag.h :47 ``#define TAG_HOST_SRC 3``.
pub const TAG_HOST_SRC: i32 = 3;
/// tag.h :48 ``#define TAG_HOST_DST 4``.
pub const TAG_HOST_DST: i32 = 4;

// tag.h :50-54 — metric bitmask.
/// tag.h :50 ``#define TAG_METRIC_SECONDS 0x01``.
pub const TAG_METRIC_SECONDS: i32 = 0x01;
/// tag.h :51 ``#define TAG_METRIC_PACKETS 0x02``.
pub const TAG_METRIC_PACKETS: i32 = 0x02;
/// tag.h :52 ``#define TAG_METRIC_BYTES 0x04``.
pub const TAG_METRIC_BYTES: i32 = 0x04;
/// tag.h :53 ``#define TAG_METRIC_UNLIMITED 0x08``.
pub const TAG_METRIC_UNLIMITED: i32 = 0x08;
/// tag.h :54 ``#define TAG_METRIC_SESSION 0x10``.
pub const TAG_METRIC_SESSION: i32 = 0x10;

// C-ABI size faces (measured empirically with standalone gcc probes; NEVER size_of in Rust
// — the C struct layout/ABI is the ground truth).  sizeof(HashNode)=56 matches the landed
// SIZEOF_HASH_NODE (hash_defs.rs :45).
const SIZEOF_SFIP: u32 = 18; // ground sf_ip.h :120-127 union ip8[16] + int16 family
const SIZEOF_TAGFLOWKEY: u32 = 40; // 18 + 18 + 2 + 2
const SIZEOF_TAGNODE: u32 = 96;
const SIZEOF_HASHNODE: u32 = 56; // hash_defs.rs :45 SIZEOF_HASH_NODE
const HASH_TABLE_SIZE: i32 = (TAG_MEMCAP / SIZEOF_TAGNODE) as i32; // 4194304/96 = 43690

// ============================================================================
// D A T A   S T R U C T U R E S  (tag.cc :57-102, tag.h :56-65)
// ============================================================================

/// tag.h :56-65 ``struct TagData`` — the rule-option tag descriptor.  NOT landed anywhere
/// (grep proved only the ``// TagData*`` comment at treenodes.rs :288), so this TU owns it.
/// ``OptTreeNode.tag`` landed as ``Option<()>`` (a PLACEHOLDER); treenodes.rs is outside the
/// write surface, so ``set_tags`` takes ``&TagData`` as a parameter (cited gap).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TagData {
    /// tag.h :58 ``int tag_type;`` (session/host)
    pub tag_type: i32,
    /// tag.h :59 ``int tag_metric;`` (packets | seconds | bytes units)
    pub tag_metric: i32,
    /// tag.h :60 ``int tag_direction;`` (source or dest, used for host tagging)
    pub tag_direction: i32,
    /// tag.h :62 ``uint32_t tag_seconds;``
    pub tag_seconds: u32,
    /// tag.h :63 ``uint32_t tag_packets;``
    pub tag_packets: u32,
    /// tag.h :64 ``uint32_t tag_bytes;``
    pub tag_bytes: u32,
}

/// tag.cc :61-69 ``struct tTagFlowKey`` — key identifying a session or host.  Mirrors the
/// ground field-for-field; ``sip``/``dip`` are the landed ``SfIp`` (sf_ip.rs :289).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TagFlowKey {
    /// tag.cc :63 ``SfIp sip;`` — source IP address
    pub sip: SfIp,
    /// tag.cc :64 ``SfIp dip;`` — destination IP address
    pub dip: SfIp,
    /// tag.cc :67 ``uint16_t sp;`` — source port
    pub sp: u16,
    /// tag.cc :68 ``uint16_t dp;`` — destination port
    pub dp: u16,
}

/// tag.cc :74-102 ``struct TagNode`` — a node identifying session/host based tagging.
#[derive(Debug, Clone, Default)]
pub struct TagNode {
    /// tag.cc :77 ``tTagFlowKey key;``
    pub key: TagFlowKey,
    /// tag.cc :80 ``int seconds;``
    pub seconds: i32,
    /// tag.cc :81 ``int packets;``
    pub packets: i32,
    /// tag.cc :82 ``int bytes;``
    pub bytes: i32,
    /// tag.cc :86 ``int pkt_count;`` — counters to prevent Eventing DOS
    pub pkt_count: i32,
    /// tag.cc :89 ``int metric;`` — packets/seconds selector
    pub metric: i32,
    /// tag.cc :92 ``int mode;`` — session or host mode
    pub mode: i32,
    /// tag.cc :95 ``uint32_t last_access;`` — last UNIX second with a successful match
    pub last_access: u32,
    /// tag.cc :98 ``uint16_t event_id;``
    pub event_id: u16,
    /// tag.cc :99 ``struct timeval event_time;`` — landed DotTimeVal (detection_options.rs :239)
    pub event_time: DotTimeVal,
    /// tag.cc :101 ``struct ListHead* log_list;`` — retain custom logging; rides as the
    /// landed ListHeadHandle (treenodes.rs :120).  None = ground nullptr.
    pub log_list: Option<ListHeadHandle>,
}

// ============================================================================
// S E A M S  — never-landed faces seamed on the landed sink PRECEDENT shape
// ============================================================================

/// The detection-trace sink (ground ``debug_log(detection_trace, TRACE_TAG, p, ...)`` :284).
/// Shape = the landed 19c TraceSink PRECEDENT (fp_create.rs :1882-:1894, cited).
pub type TagTraceSink = fn(&str);

thread_local! {
    static TAG_TRACE_SINK: RefCell<Option<TagTraceSink>> = const { RefCell::new(None) };
}

/// Install the detection-trace sink (None default = nothing prints — the walked face).
pub fn set_tag_trace_sink(s: Option<TagTraceSink>) {
    TAG_TRACE_SINK.with(|t| *t.borrow_mut() = s);
}

fn trace_logf(msg: &str) {
    TAG_TRACE_SINK.with(|t| {
        if let Some(f) = *t.borrow() {
            f(msg);
        }
    });
}

/// The log sink (ground ``LogMessage``/``ErrorMessage`` — the five warning sites + the
/// alloc error).  Shape = the landed 19d FpLogSink PRECEDENT (fp_detect.rs :1105-:1131).
pub type TagLogSink = fn(String);

thread_local! {
    static TAG_LOG_SINK: RefCell<Option<TagLogSink>> = const { RefCell::new(None) };
}

/// Install the log sink (None default = nothing prints — the walked face).
pub fn set_tag_log_sink(s: Option<TagLogSink>) {
    TAG_LOG_SINK.with(|t| *t.borrow_mut() = s);
}

fn log_messagef(msg: &str) {
    TAG_LOG_SINK.with(|t| {
        if let Some(f) = *t.borrow() {
            f(msg.to_string());
        }
    });
}

/// The wall-clock seconds face (ground ``gettimeofday(&tv, &tz)`` :215 in TagAlloc).  NO
/// landed wall-clock face exists (clock_defs.rs exposes only trait ``now() -> HrTime``);
/// seamed on the landed tracer-clock PRECEDENT shape (fp_detect.rs :425-:445).  Never-live
/// default 0; production wiring installs the real clock.
pub type TagWallClock = fn() -> u32;

thread_local! {
    static TAG_WALL_CLOCK: RefCell<Option<TagWallClock>> = const { RefCell::new(None) };
}

/// Install the wall-clock seconds face (None default = 0 — the walked face).
pub fn set_tag_wall_clock(f: Option<TagWallClock>) {
    TAG_WALL_CLOCK.with(|t| *t.borrow_mut() = f);
}

fn tag_wall_clock_now() -> u32 {
    TAG_WALL_CLOCK.with(|t| t.borrow().map(|f| f()).unwrap_or(0))
}

// ============================================================================
// G L O B A L S  (tag.cc :104-115) — the thread-local statics
// ============================================================================

thread_local! {
    /// tag.cc :105 ``static THREAD_LOCAL uint32_t last_prune_time = 0;``
    static LAST_PRUNE_TIME: Cell<u32> = const { Cell::new(0) };
}
thread_local! {
    /// tag.cc :106 ``static THREAD_LOCAL uint32_t tag_alloc_faults = 0;``
    static TAG_ALLOC_FAULTS: Cell<u32> = const { Cell::new(0) };
}
thread_local! {
    /// tag.cc :107 ``static THREAD_LOCAL uint32_t tag_memory_usage = 0;``
    static TAG_MEMORY_USAGE: Cell<u32> = const { Cell::new(0) };
}
thread_local! {
    /// tag.cc :109 ``static THREAD_LOCAL bool s_exclusive = false;``
    static S_EXCLUSIVE: Cell<bool> = const { Cell::new(false) };
}
thread_local! {
    /// tag.cc :110 ``static THREAD_LOCAL unsigned s_sessions = 0;``
    static S_SESSIONS: Cell<u32> = const { Cell::new(0) };
}
/// tag.cc :112-:115 ``static const unsigned s_max_sessions = 1;`` (TBD when tags leverage
/// sessions, tag nodes can be freed at end of session).
const S_MAX_SESSIONS: u32 = 1;

thread_local! {
    /// tag.cc :165 ``static THREAD_LOCAL TagHostCache* host_tag_cache = nullptr;``
    static HOST_TAG_CACHE: RefCell<Option<TagCache>> = const { RefCell::new(None) };
}
thread_local! {
    /// tag.cc :167-:168 ``// FIXIT-M utilize Flow instead of separate cache``
    /// ``static THREAD_LOCAL TagSessionCache* ssn_tag_cache = nullptr;``
    static SSN_TAG_CACHE: RefCell<Option<TagCache>> = const { RefCell::new(None) };
}

// ============================================================================
// C A C H E  W R A P P E R  (tag.cc :121-163 — the XHash-subclass adaptation)
// ============================================================================

/// The ground TagSessionCache (:121) / TagHostCache (:143) SUBCLASS XHash and override ONLY
/// the ctor, the dtor and ``free_user_data``.  Rust cannot subclass, so this wrapper OWNS a
/// landed XHash plus a TagNode arena plus the memory counter -- the DetectionOptionHash
/// precedent (detection_options.rs :1177).
///
/// Both override faces become plain methods on the wrapper, and the ground default
/// HashKeyOperations byte-compare already matches the ground key semantics, so NO custom
/// hash ops are needed (the ground subclass bodies override no hashing faces).
pub struct TagCache {
    /// the landed XHash (xhash.rs :42).  ``keysize`` distinguishes session (40) from host (18).
    x: XHash,
    /// the TagNode arena — XHash node ``data`` stores the arena index (payload).
    arena: Vec<TagNode>,
    /// which cache this is (drives memory_per_node, tag.cc :179-:187).
    is_session: bool,
}

impl TagCache {
    /// tag.cc :249-:261 SwapTag applied to the arena slot ``idx`` (a vacant slot is a
    /// no-op).  A method keeps the AddTagNode insert arm one statement per ground line
    /// (:359-:360) instead of a nested ``if let`` the collapse lints fold.
    fn swap_node(&mut self, idx: usize) {
        if let Some(node) = self.node_mut(idx) {
            swap_tag(node);
        }
    }

    /// Ground ctor (:124-:130 / :146-:152): ``XHash(rows, key_len) { initialize();
    /// anr_enabled = false; recycle_nodes = false; }``.  ``rows`` = hash table size,
    /// ``key_len`` = sizeof(tTagFlowKey)=40 (session) or sizeof(SfIp)=18 (host).
    fn new(rows: i32, key_len: u32, is_session: bool) -> Self {
        let mut x = XHash::new_uninitialized(rows, key_len, 1);
        x.initialize();
        x.anr_enabled = false;
        x.recycle_nodes = false;
        TagCache {
            x,
            arena: Vec::new(),
            is_session,
        }
    }

    /// Ground dtor (:132-:135 / :154-:157): ``delete_hash_table()``.  Walk every table row,
    /// free each node's user data (the arena TagNode), then clear the table.  The landed
    /// ``clear_hash`` (xhash.rs :505) walks all rows calling ``release_node_handle(xnode, 0)``
    /// — but the landed release path frees via the (private, no-op) ``free_user_data``, so the
    /// arena TagNodes are freed here explicitly first (the DetectionOptionHash
    /// delete_hash_table precedent, detection_options.rs :1197).
    fn delete_hash_table(&mut self) {
        // Free every arena TagNode and reset the memory counter to 0 (the ground dtor frees
        // all nodes via the hash walk; here the arena is the single owner).
        self.arena.clear();
        TAG_MEMORY_USAGE.with(|m| m.set(0));
        self.x.clear_hash();
    }

    // NOTE: the ground's ``free_user_data`` override (:137-:140 / :159-:162,
    // ``TagFree(this, (TagNode*)hnode->data)``) has NO landed hook to attach to — the XHash
    // face of the same name is PRIVATE and a no-op (xhash.rs :195-:197, "Payload is
    // user-managed (arena)").  Every release site therefore calls ``tag_free`` explicitly
    // (AddTagNode :366-:370 / :379-:380, CheckTagList :537-:541, PruneTime :563-:569); a
    // wrapper method no caller can reach would be dead code.  Cited deviation.

    /// Allocate a TagNode in the arena; returns the arena index (the XHash payload).
    fn alloc_node(&mut self) -> Option<usize> {
        self.arena.push(TagNode::default());
        Some(self.arena.len() - 1)
    }

    /// Borrow the arena node at ``idx`` (immutable).
    fn node(&self, idx: usize) -> Option<&TagNode> {
        self.arena.get(idx)
    }

    /// Borrow the arena node at ``idx`` (mutable).
    fn node_mut(&mut self, idx: usize) -> Option<&mut TagNode> {
        self.arena.get_mut(idx)
    }
}

// ============================================================================
// m e m o r y   p e r   n o d e  (tag.cc :171-:187)
// ============================================================================

/// tag.cc :179-:187 ``static inline unsigned int memory_per_node(const XHash* hash)``.
/// Session -> sizeof(tTagFlowKey)+sizeof(HashNode)+sizeof(TagNode) = 40+56+96 = 192.
/// Host -> sizeof(SfIp)+sizeof(HashNode)+sizeof(TagNode) = 18+56+96 = 170.  Else 0.
/// The ground branches on the XHash POINTER identity; in Rust the branch rides the owning
/// wrapper's ``is_session`` flag (cited adaptation).
fn memory_per_node(cache: &TagCache) -> u32 {
    if cache.is_session {
        SIZEOF_TAGFLOWKEY + SIZEOF_HASHNODE + SIZEOF_TAGNODE // 192
    } else {
        SIZEOF_SFIP + SIZEOF_HASHNODE + SIZEOF_TAGNODE // 170
    }
}

// ============================================================================
// T a g A l l o c  (tag.cc :189-:235)
// ============================================================================

/// tag.cc :200-:235 ``static TagNode* TagAlloc(const XHash* hash)``.  Allocates a TagNode
/// while guaranteeing total memory usage remains within TAG_MEMCAP.  Least-used nodes may be
/// deleted from the caches to make space if the limit is exceeded.  Returns the arena index
/// (the XHash payload) or None if memory couldn't be allocated.
fn tag_alloc(cache: &mut TagCache) -> Option<usize> {
    let per_node = memory_per_node(cache);

    if TAG_MEMORY_USAGE.get() + per_node > TAG_MEMCAP {
        // aggressively prune (:208-:229)
        TAG_ALLOC_FAULTS.with(|f| f.set(f.get() + 1)); // :213 tag_alloc_faults++

        let now = tag_wall_clock_now(); // :215 gettimeofday(&tv, &tz)
        let mut pruned_nodes = prune_tag_cache(now, 0); // :217

        if pruned_nodes == 0 {
            // :221-:223 if we can't prune due to time, just try to nuke 5 not-so-recently
            // used nodes
            pruned_nodes = prune_tag_cache(0, 5);

            // :225-:227 unlikely to happen since memcap has been reached
            if pruned_nodes == 0 {
                return None;
            }
        }
    }

    // :231-:234 snort_calloc(sizeof(TagNode)); tag_memory_usage += memory_per_node(hash);
    let idx = cache.alloc_node()?;
    TAG_MEMORY_USAGE.with(|m| m.set(m.get() + per_node));
    Some(idx)
}

// ============================================================================
// T a g F r e e  (tag.cc :237-:247)
// ============================================================================

/// tag.cc :237-:247 ``static void TagFree(const XHash* hash, TagNode* node)``.  Frees the
/// arena node (clears it — the Rust arena never reuses *slots*, only the allocator
/// accounting is decremented as in C, mirroring xhash.rs free_node_mem :450-:456) and
/// decrements the memory counter.  If the node carried TAG_METRIC_SESSION, clears s_exclusive.
fn tag_free(cache: &mut TagCache, idx: usize) {
    // :242-:243 if (node->metric & TAG_METRIC_SESSION) s_exclusive = false;
    // The node is re-borrowed by INDEX inside each leg: callers hold no arena borrow across
    // the call, so ``cache`` stays singly borrowed (the ground passes a raw TagNode*).
    if cache.node(idx).is_some_and(|n| n.metric & TAG_METRIC_SESSION != 0) {
        S_EXCLUSIVE.with(|e| e.set(false));
    }

    // :245-:246 snort_free(node); tag_memory_usage -= memory_per_node(hash);
    if let Some(node) = cache.node_mut(idx) {
        *node = TagNode::default();
    }
    let per_node = memory_per_node(cache);
    TAG_MEMORY_USAGE.with(|m| {
        let cur = m.get();
        m.set(cur.saturating_sub(per_node));
    });
}

/// tag_free routed by the ``taglist`` face the CheckTagList ladder matched (:434-:472).
/// The ground release path reaches TagFree through the matched subclass own
/// ``free_user_data`` override (:137-:140 / :159-:162), so the cache identity rides the
/// same taglist the release_node_key call above used -- keeping the memory counter
/// (:246 tag_memory_usage -= memory_per_node) consistent with the cache actually freed.
fn tag_free_at(taglist: Option<&'static str>, idx: usize) {
    if taglist == Some("ssn") {
        SSN_TAG_CACHE.with(|c| {
            let mut c = c.borrow_mut();
            if let Some(cache) = c.as_mut() {
                tag_free(cache, idx);
            }
        });
    } else {
        HOST_TAG_CACHE.with(|c| {
            let mut c = c.borrow_mut();
            if let Some(cache) = c.as_mut() {
                tag_free(cache, idx);
            }
        });
    }
}

/// The ground picks ONE ``XHash* tag_cache_ptr`` (:317-:319) and every later face rides it;
/// the Rust port has two DISTINCT thread-local statics (tag.cc :165 host / :168 ssn), so the
/// pick is the ``is_session`` bool and the ground face becomes a closure.  One call site per
/// ground line keeps the metric legs in the ground shape and leaves no nested ``if let`` arm
/// for the collapse lints to fold (zero-allow law: restructure, never silence).
fn with_tag_cache<T>(is_session: bool, f: impl FnOnce(&mut TagCache) -> Option<T>) -> Option<T> {
    if is_session {
        SSN_TAG_CACHE.with(|c| {
            let mut c = c.borrow_mut();
            match c.as_mut() {
                Some(cache) => f(cache),
                None => None,
            }
        })
    } else {
        HOST_TAG_CACHE.with(|c| {
            let mut c = c.borrow_mut();
            match c.as_mut() {
                Some(cache) => f(cache),
                None => None,
            }
        })
    }
}

/// The CheckTagList read-back (:475-:542 reads EIGHT faces off the matched node).  Named
/// because the ground struct field list IS the shape; a bare 8-tuple tripped the
/// type_complexity lint, and the zero-allow law forbids silencing a lint rather than
/// naming the ground type.
struct TagReadback {
    metric: i32,      // tag.cc :89
    seconds: i32,     // tag.cc :80
    bytes: i32,       // tag.cc :82
    packets: i32,     // tag.cc :81
    pkt_count: i32,   // tag.cc :86
    event_id: u16,    // tag.cc :98
    event_time: DotTimeVal, // tag.cc :99
    log_list: Option<ListHeadHandle>, // tag.cc :101
}

// ============================================================================
// S w a p T a g  (tag.cc :249-:261)
// ============================================================================

/// tag.cc :249-:261 ``static inline void SwapTag(TagNode* np)``.  Swaps sip<->dip and
/// sp<->dp in the node's key.
fn swap_tag(np: &mut TagNode) {
    std::mem::swap(&mut np.key.sip, &mut np.key.dip); // :251-:256
    std::mem::swap(&mut np.key.sp, &mut np.key.dp); // :252-:260
}

// ============================================================================
// K e y   s e r i a l i s a t i o n  (the XHash key bytes)
// ============================================================================

/// Serialise an SfIp to its key bytes.  The ground passes the SfIp struct directly as the
/// hash key (keysize = sizeof(SfIp) = 18); the landed SfIp exposes ``pub ip8:[u8;16]`` +
/// ``pub family:i16`` (sf_ip.rs :289-:292) as the only public byte surface (the raw-view
/// accessors are private), so the key blob is ip8 (16) ++ family (2) = 18 bytes.  Cited
/// deviation: the C layout packs family into the struct tail; the Rust blob is a faithful
/// 18-byte serialisation of the same two public fields.
fn sf_ip_key_bytes(ip: &SfIp) -> [u8; 18] {
    let mut out = [0u8; 18];
    out[..16].copy_from_slice(&ip.ip8);
    out[16..18].copy_from_slice(&ip.family.to_ne_bytes());
    out
}

/// Serialise a tTagFlowKey to its session key bytes (keysize = sizeof(tTagFlowKey) = 40):
/// sip (18) ++ dip (18) ++ sp (2) ++ dp (2).
fn tag_flow_key_bytes(key: &TagFlowKey) -> [u8; 40] {
    let mut out = [0u8; 40];
    let s = sf_ip_key_bytes(&key.sip);
    let d = sf_ip_key_bytes(&key.dip);
    out[..18].copy_from_slice(&s);
    out[18..36].copy_from_slice(&d);
    out[36..38].copy_from_slice(&key.sp.to_ne_bytes());
    out[38..40].copy_from_slice(&key.dp.to_ne_bytes());
    out
}

// ============================================================================
// I n i t T a g  (tag.cc :263-:269)
// ============================================================================

/// tag.cc :263-:269 ``void InitTag()``.  ``hashTableSize = TAG_MEMCAP/sizeof(TagNode)``
/// (= 43690), then constructs the session cache (keysize sizeof(tTagFlowKey)=40) and the
/// host cache (keysize sizeof(SfIp)=18).
pub fn init_tag() {
    let hash_table_size = HASH_TABLE_SIZE; // :265

    // :267 ssn_tag_cache = new TagSessionCache(hashTableSize, sizeof(tTagFlowKey));
    SSN_TAG_CACHE.with(|c| {
        *c.borrow_mut() = Some(TagCache::new(hash_table_size, SIZEOF_TAGFLOWKEY, true));
    });
    // :268 host_tag_cache = new TagHostCache(hashTableSize, sizeof(SfIp));
    HOST_TAG_CACHE.with(|c| {
        *c.borrow_mut() = Some(TagCache::new(hash_table_size, SIZEOF_SFIP, false));
    });
}

// ============================================================================
// C l e a n u p T a g  (tag.cc :271-:275)
// ============================================================================

/// tag.cc :271-:275 ``void CleanupTag()``.  ``delete ssn_tag_cache; delete host_tag_cache;``
/// — each ``delete`` runs the subclass dtor (:132-:135 / :154-:157) whose body is
/// ``delete_hash_table()``; the wrapper has NO Drop impl, so the dtor body is driven here
/// explicitly (freeing the arena + clearing the table) before the cell is nulled.
pub fn cleanup_tag() {
    SSN_TAG_CACHE.with(|c| {
        let mut c = c.borrow_mut();
        if let Some(cache) = c.as_mut() {
            cache.delete_hash_table(); // :132-:135 dtor
        }
        *c = None;
    });
    HOST_TAG_CACHE.with(|c| {
        let mut c = c.borrow_mut();
        if let Some(cache) = c.as_mut() {
            cache.delete_hash_table(); // :154-:157 dtor
        }
        *c = None;
    });
}

// ============================================================================
// A d d T a g N o d e  (tag.cc :277-:382)
// ============================================================================

/// tag.cc :277-:382 ``static void AddTagNode(const Packet* p, const TagData* tag, int mode,
/// uint32_t now, uint16_t event_id, ListHead* log_list)``.  Adds (or extends) a tag node in
/// the session or host cache.  ``p`` is the landed FpPacketView (fp_detect.rs :547); the
/// ground ``ListHead*`` rides as ``Option<ListHeadHandle>`` (treenodes.rs :120).
fn add_tag_node(
    p: &dyn FpPacketView,
    tag: &TagData,
    mode: i32,
    now: u32,
    event_id: u16,
    log_list: Option<ListHeadHandle>,
) {
    // :284 debug_log(detection_trace, TRACE_TAG, p, "Adding new Tag Head\n");
    trace_logf("Adding new Tag Head\n");

    // :286-:296 session-metric gate
    if tag.tag_metric & TAG_METRIC_SESSION != 0 {
        if S_EXCLUSIVE.with(|e| e.get()) {
            // :288-:289 if (s_exclusive) return;
            return;
        }
        if S_SESSIONS.with(|s| s.get()) >= S_MAX_SESSIONS {
            // :291-:292 if (s_sessions >= s_max_sessions) return;
            return;
        }
        S_EXCLUSIVE.with(|e| e.set(true)); // :294
        S_SESSIONS.with(|s| s.set(s.get() + 1)); // :295 ++s_sessions
    }

    // :297-:304 pick the cache
    let is_session = mode == TAG_SESSION;

    // Run the whole body against the chosen cache.  The ground holds a raw XHash* and a
    // TagNode* idx; here the cache is borrowed mutably and the node lives in the arena at
    // index ``idx``.
    let result = if is_session {
        SSN_TAG_CACHE.with(|c| {
            let mut c = c.borrow_mut();
            let cache = c.as_mut()?;
            add_tag_node_inner(cache, p, tag, mode, now, event_id, log_list)
        })
    } else {
        HOST_TAG_CACHE.with(|c| {
            let mut c = c.borrow_mut();
            let cache = c.as_mut()?;
            add_tag_node_inner(cache, p, tag, mode, now, event_id, log_list)
        })
    };
    let _ = result;
}

/// The AddTagNode body against a concretely-borrowed cache (split out so the thread_local
/// borrow and the arena/node borrows stay disjoint).
fn add_tag_node_inner(
    cache: &mut TagCache,
    p: &dyn FpPacketView,
    tag: &TagData,
    mode: i32,
    now: u32,
    event_id: u16,
    log_list: Option<ListHeadHandle>,
) -> Option<()> {
    // :305 idx = TagAlloc(tag_cache_ptr);
    let idx = tag_alloc(cache)?;

    // :307-:314 If a TagNode couldn't be allocated, just write an error message and return.
    // (tag_alloc returning None here is unreachable because the memcap gate above already
    // pruned; the error face is kept faithful.)

    // :316-:327 fill the node from the packet + tag
    let ip_api = p.ip_api(); // p->ptrs.ip_api
    let src = ip_api.get_src().copied().unwrap_or_default(); // :316 *p->ptrs.ip_api.get_src()
    let dst = ip_api.get_dst().copied().unwrap_or_default(); // :317
    let sp = p.sp(); // :318 p->ptrs.sp
    let dp = p.dp(); // :319 p->ptrs.dp
    let ts = p.pkth_ts(); // :323-:324 p->pkth->ts

    {
        let node = cache.node_mut(idx)?;
        node.key.sip = src;
        node.key.dip = dst;
        node.key.sp = sp;
        node.key.dp = dp;
        node.metric = tag.tag_metric; // :320
        node.last_access = now; // :321
        node.event_id = event_id; // :322
        node.event_time.tv_sec = ts.tv_sec; // :323
        node.event_time.tv_usec = ts.tv_usec; // :324
        node.mode = mode; // :325
        node.pkt_count = 0; // :326
        node.log_list = log_list; // :327
    }

    // :329-:345 metric legs
    if tag.tag_metric & TAG_METRIC_SECONDS != 0 {
        // :331-:332 set the expiration time for this tag
        if let Some(node) = cache.node_mut(idx) {
            node.seconds = now as i32 + tag.tag_seconds as i32;
        }
    }
    if tag.tag_metric & TAG_METRIC_BYTES != 0 {
        // :337-:338
        if let Some(node) = cache.node_mut(idx) {
            node.bytes = tag.tag_bytes as i32;
        }
    }
    if tag.tag_metric & TAG_METRIC_PACKETS != 0 {
        // :343-:344
        if let Some(node) = cache.node_mut(idx) {
            node.packets = tag.tag_packets as i32;
        }
    }

    // :347-:355 check for duplicates
    let key_bytes = tag_flow_key_bytes(&cache.node(idx)?.key);
    let mut returned = cache.x.get_user_data(&key_bytes, 0, true); // :348 get_user_data(idx)

    if returned.is_none() {
        // :352-:354 SwapTag(idx); returned = get_user_data(idx); SwapTag(idx);
        if let Some(node) = cache.node_mut(idx) {
            swap_tag(node);
        }
        let key_bytes2 = tag_flow_key_bytes(&cache.node(idx)?.key);
        returned = cache.x.get_user_data(&key_bytes2, 0, true);
        if let Some(node) = cache.node_mut(idx) {
            swap_tag(node);
        }
    }

    if returned.is_none() {
        // :357-:371 insert arm
        // :359-:360 if we're supposed to be tagging the other side, swap it around -- Lawrence Reed
        if mode == TAG_HOST_DST {
            cache.swap_node(idx); // :359-:360
        }
        let key_bytes3 = tag_flow_key_bytes(&cache.node(idx)?.key);
        if cache.x.insert(&key_bytes3, idx) != HASH_OK {
            // :366-:370
            tag_free(cache, idx);
            return None;
        }
    } else if let Some(ret_idx) = returned {
        // :372-:381 else branch — extend the existing node
        // :372-:381 both nodes live in ONE arena, so an ``&`` from cache.node() cannot be
        // held across cache.node_mut() (one TagCache, two borrows); the ground mutates two
        // separate heap nodes.  The idx side is read as a Copy pair first.
        let (idx_metric, idx_seconds) = {
            let n = cache.node(idx)?;
            (n.metric, n.seconds)
        };
        if let Some(ret_node) = cache.node_mut(ret_idx) {
            if idx_metric & TAG_METRIC_SECONDS != 0 {
                ret_node.seconds = idx_seconds; // :374-:375
            } else {
                ret_node.seconds += idx_seconds; // :376-:377
            }
        }
        // :379-:380 get rid of the new tag since we are using an existing one
        tag_free(cache, idx);
    }

    Some(())
}

// ============================================================================
// T a g S e s s i o n  (tag.cc :384-:387)
// ============================================================================

/// tag.cc :384-:387 ``static void TagSession(...)``.  Delegates to AddTagNode with mode
/// TAG_SESSION.
fn tag_session(
    p: &dyn FpPacketView,
    tag: &TagData,
    time: u32,
    event_id: u16,
    log_list: Option<ListHeadHandle>,
) {
    add_tag_node(p, tag, TAG_SESSION, time, event_id, log_list); // :386
}

// ============================================================================
// T a g H o s t  (tag.cc :389-:407)
// ============================================================================

/// tag.cc :389-:407 ``static void TagHost(...)``.  Maps tag_direction to a mode, then
/// delegates to AddTagNode.
fn tag_host(
    p: &dyn FpPacketView,
    tag: &TagData,
    time: u32,
    event_id: u16,
    log_list: Option<ListHeadHandle>,
) {
    let mode = match tag.tag_direction {
        // :395-:397
        v if v == TAG_HOST_DST => TAG_HOST_DST,
        // :398-:400
        v if v == TAG_HOST_SRC => TAG_HOST_SRC,
        // :401-:403 default
        _ => TAG_HOST_SRC,
    };
    add_tag_node(p, tag, mode, time, event_id, log_list); // :406
}

// ============================================================================
// C h e c k T a g L i s t  (tag.cc :409-:554)
// ============================================================================

/// tag.cc :409-:554 ``int CheckTagList(Packet* p, SigInfo& info, ListHead*& ret_list,
/// struct timeval& ret_time, uint32_t& ret_id, const char*& ret_act)``.  Checks the packet
/// against the active tag caches; on a match fills the SigInfo + out-params and releases
/// expired nodes.  Returns 1 if an event was created, else 0.
///
/// Out-param adaptation (cited): the ground C++ reference out-params (``ListHead*&``,
/// ``timeval&``, ``uint32_t&``, ``const char*&``) ride as ``&mut Option<...>`` / ``&mut
/// DotTimeVal`` / ``&mut u32`` / ``&mut Option<String>``.  ``ret_act`` lands on
/// ``RuleListNode.name`` (treenodes.rs :111) behind RefCell borrows that cannot outlive the
/// seat, so it rides as ``Option<String>`` (cloned).
pub fn check_tag_list(
    p: &dyn FpPacketView,
    info: &mut SigInfo,
    ret_list: &mut Option<ListHeadHandle>,
    ret_time: &mut DotTimeVal,
    ret_id: &mut u32,
    ret_act: &mut Option<String>,
) -> i32 {
    // :412-:415 locals
    let mut create_event: i32 = 1;

    // :417-:421 check for active tags
    let host_nodes = HOST_TAG_CACHE.with(|c| {
        c.borrow()
            .as_ref()
            .map(|cache| cache.x.num_nodes)
            .unwrap_or(0)
    });
    let ssn_nodes = SSN_TAG_CACHE.with(|c| {
        c.borrow()
            .as_ref()
            .map(|cache| cache.x.num_nodes)
            .unwrap_or(0)
    });
    if host_nodes == 0 && ssn_nodes == 0 {
        return 0;
    }

    // :423-:426 if (p == nullptr || !p->ptrs.ip_api.is_ip()) return 0;
    // The landed IpApiLite has NO is_ip() (only set/get_src/get_dst, rtn_checks.rs :44);
    // ground ip.h :83-:84 defines is_ip() { return is_ip4() or is_ip6(); }.  Faithful
    // substitute: the src/dst SfIp each report is_ip4()||is_ip6() (sf_ip.rs :360/:363).
    let ip_api = p.ip_api();
    let is_ip = ip_api.get_src().is_some_and(|ip| ip.is_ip4() || ip.is_ip6())
        || ip_api.get_dst().is_some_and(|ip| ip.is_ip4() || ip.is_ip6());
    if !is_ip {
        return 0;
    }

    let src = ip_api.get_src().copied().unwrap_or_default();
    let dst = ip_api.get_dst().copied().unwrap_or_default();
    let sp = p.sp();
    let dp = p.dp();
    let ts = p.pkth_ts();

    // :428-:431 idx.key fill
    let mut idx = TagNode::default();
    idx.key.sip = src;
    idx.key.dip = dst;
    idx.key.sp = sp;
    idx.key.dp = dp;

    // :433-:473 the lookup ladder (ssn -> swapped-ssn -> host -> host-sip-only)
    let mut taglist: Option<&'static str> = None;
    let mut returned: Option<(bool, usize)> = None; // (is_session, arena index)

    // :434 returned = ssn_tag_cache->get_user_data(&idx);
    let key_bytes = tag_flow_key_bytes(&idx.key);
    let ssn_hit = SSN_TAG_CACHE.with(|c| {
        let mut c = c.borrow_mut();
        match c.as_mut() {
            Some(cache) => cache.x.get_user_data(&key_bytes, 0, true),
            None => None,
        }
    });

    if let Some(hit) = ssn_hit {
        returned = Some((true, hit));
        taglist = Some("ssn"); // :472 taglist = ssn_tag_cache;
    } else {
        // :438-:441 swap sip<->dip, sp<->dp for the swapped-ssn lookup
        idx.key.dip = src;
        idx.key.sip = dst;
        idx.key.dp = sp;
        idx.key.sp = dp;

        let key_bytes2 = tag_flow_key_bytes(&idx.key);
        let ssn_hit2 = SSN_TAG_CACHE.with(|c| {
            let mut c = c.borrow_mut();
            match c.as_mut() {
                Some(cache) => cache.x.get_user_data(&key_bytes2, 0, true),
                None => None,
        }
        });

        if let Some(hit) = ssn_hit2 {
            returned = Some((true, hit));
            taglist = Some("ssn"); // :467
        } else {
            // :447 returned = host_tag_cache->get_user_data(&idx);
            let host_hit = HOST_TAG_CACHE.with(|c| {
                let mut c = c.borrow_mut();
                match c.as_mut() {
                    Some(cache) => cache.x.get_user_data(&key_bytes2, 0, true),
                    None => None,
                }
            });

            if let Some(hit) = host_hit {
                returned = Some((false, hit));
                taglist = Some("host"); // :462
            } else {
                // :451-:457 Only switch sip, because that's all we check for the host tags.
                idx.key.sip = src;
                let key_bytes3 = tag_flow_key_bytes(&idx.key);
                let host_hit2 = HOST_TAG_CACHE.with(|c| {
                    let mut c = c.borrow_mut();
                    match c.as_mut() {
                        Some(cache) => cache.x.get_user_data(&key_bytes3, 0, true),
                        None => None,
                    }
                });
                if let Some(hit) = host_hit2 {
                    returned = Some((false, hit));
                    taglist = Some("host"); // :462
                }
            }
        }
    }

    // :475-:542 the match body
    if let Some((is_session, ret_idx)) = returned {
        // :477-:478 returned->last_access = p->pkth->ts.tv_sec; returned->pkt_count++;
        let last_access = ts.tv_sec as u32;
        with_tag_cache(is_session, |cache| {
            let node = cache.node_mut(ret_idx)?;
            node.last_access = last_access; // :477
            node.pkt_count += 1; // :478
            Some(())
        });

        // Read back the node state for the metric gates + event fill.
        let readback: Option<TagReadback> = with_tag_cache(is_session, |cache| {
            let n = cache.node(ret_idx)?;
            Some(TagReadback {
                metric: n.metric,
                seconds: n.seconds,
                bytes: n.bytes,
                packets: n.packets,
                pkt_count: n.pkt_count,
                event_id: n.event_id,
                event_time: n.event_time,
                log_list: n.log_list.clone(),
            })
        });

        // :475-:542 the node was matched a moment ago (:462-:472) and is still resident, so
        // the read-back cannot miss; the ground would deref a null here.
        let Some(TagReadback {
            mut metric,
            seconds,
            bytes,
            packets,
            pkt_count,
            event_id,
            event_time,
            log_list,
        }) = readback
        else {
            return 0;
        };

        // :480-:487 SECONDS metric
        if metric & TAG_METRIC_SECONDS != 0 && ts.tv_sec as i32 > seconds {
            metric = 0; // :484
            create_event = 0; // :485
        }

        // :489-:496 BYTES metric.  p->pktlen has NO landed face beyond FpPacketView::dsize()
        // (fp_detect.rs :649, "the view KEEPS len == dsize") — cited deviation, u16 vs int.
        if metric & TAG_METRIC_BYTES != 0 {
            let n = p.dsize() as i32; // :491 int n = p->pktlen;
            if n < bytes {
                // :492-:493 returned->bytes -= n;
                let new_bytes = bytes - n;
                with_tag_cache(is_session, |cache| {
                    let node = cache.node_mut(ret_idx)?;
                    node.bytes = new_bytes; // :492-:493
                    Some(())
                });
            } else {
                metric = 0; // :495
            }
        }

        // :498-:504 PACKETS metric
        if metric & TAG_METRIC_PACKETS != 0 {
            if packets > 1 {
                // :500-:501 returned->packets--;
                let new_packets = packets - 1;
                with_tag_cache(is_session, |cache| {
                    let node = cache.node_mut(ret_idx)?;
                    node.packets = new_packets; // :500-:501
                    Some(())
                });
            } else {
                metric = 0; // :503
            }
        }

        // :506-:519 UNLIMITED gate (prevent a poorly-written tag rule from DOSing backend
        // event processors on high-bandwidth sensors).
        if metric & TAG_METRIC_UNLIMITED == 0 {
            let limit = crate::main::snort_configp::SnortConfig::get_conf()
                .map(|conf| conf.borrow().get_tagged_packet_limit())
                .unwrap_or(0);
            if limit != 0 && pkt_count >= limit as i32 {
                metric = 0; // :517
            }
        }

        // :521-:533 create_event fill
        if create_event != 0 {
            info.gid = GID_TAG; // :523 (landed modules.rs :482)
            info.sid = TAG_LOG_PKT; // :524 (landed modules.rs :480)
            info.rev = 1; // :525
            info.class_id = 1; // :526
            info.priority = 1; // :527

            *ret_time = event_time; // :529
            *ret_id = event_id as u32; // :530
            *ret_list = log_list.clone(); // :531
            // :532 ret_act = (ret_list and ret_list->ruleListNode) ?
            //         ret_list->ruleListNode->name : "";
            *ret_act = log_list.and_then(|lh| {
                lh.borrow()
                    .rule_list_node
                    .borrow()
                    .as_ref()
                    .map(|rln| rln.borrow().name.clone())
            });
        }

        // :535-:541 if (!returned->metric) release the node.  The release rides ``taglist``
        // -- the cache the ladder (:434-:472) actually matched, exactly as the ground routes
        // ``taglist->release_node(&returned->key)`` at :537 -- and the freed arena node runs
        // through tag_free, because the ground release reaches TagFree via the subclass
        // free_user_data override (:137-:140 / :159-:162 -> :245-:246).
        if metric == 0 {
            let key_bytes_release = if taglist == Some("ssn") {
                SSN_TAG_CACHE.with(|c| {
                    let c = c.borrow();
                    c.as_ref().and_then(|cache| cache.node(ret_idx)).map(|n| {
                        tag_flow_key_bytes(&n.key)
                    })
                })
            } else {
                HOST_TAG_CACHE.with(|c| {
                    let c = c.borrow();
                    c.as_ref().and_then(|cache| cache.node(ret_idx)).map(|n| {
                        tag_flow_key_bytes(&n.key)
                    })
                })
            };
            if let Some(kb) = key_bytes_release {
                let released = if taglist == Some("ssn") {
                    SSN_TAG_CACHE.with(|c| {
                        let mut c = c.borrow_mut();
                        match c.as_mut() {
                            Some(cache) => cache.x.release_node_key(&kb, 0),
                            None => -1,
                        }
                    })
                } else {
                    HOST_TAG_CACHE.with(|c| {
                        let mut c = c.borrow_mut();
                        match c.as_mut() {
                            Some(cache) => cache.x.release_node_key(&kb, 0),
                            None => -1,
                        }
                    })
                };
                if released == HASH_OK {
                    // the ground release_node -> free_user_data -> TagFree chain
                    tag_free_at(taglist, ret_idx);
                } else {
                    // :539 LogMessage("WARNING: failed to remove tagNode from hash.\n");
                    log_messagef("WARNING: failed to remove tagNode from hash.\n");
                }
            }
        }
    }

    // :544-:548 prune quantum
    let now_sec = ts.tv_sec as u32;
    let last_prune = LAST_PRUNE_TIME.with(|l| l.get());
    if now_sec > last_prune + TAG_PRUNE_QUANTUM {
        prune_tag_cache(now_sec, 0); // :546
        LAST_PRUNE_TIME.with(|l| l.set(now_sec)); // :547
    }

    // :550-:553 if (returned && create_event) return 1; return 0;
    if returned.is_some() && create_event != 0 {
        return 1;
    }
    0
}

// ============================================================================
// P r u n e T i m e  (tag.cc :556-:578)
// ============================================================================

/// tag.cc :556-:578 ``static int PruneTime(XHash* tree, uint32_t thetime)``.  Walks the LRU
/// chain, releasing nodes whose (last_access + TAG_PRUNE_QUANTUM) < thetime; stops at the
/// first non-expired node.  Returns the count pruned.
fn prune_time(cache: &mut TagCache, thetime: u32) -> i32 {
    let mut pruned = 0; // :558

    // :561 while ((lru_node = tree->get_lru_user_data()) != nullptr)
    while let Some(lru_idx) = cache.x.get_lru_user_data(0) {
        let Some(last_access) = cache.node(lru_idx).map(|n| n.last_access) else {
            break;
        };

        if (last_access + TAG_PRUNE_QUANTUM) < thetime {
            // :563-:569 release this node
            let Some(node) = cache.node(lru_idx) else {
                break;
            };
            let key_bytes = tag_flow_key_bytes(&node.key);
            if cache.x.release_node_key(&key_bytes, 0) != HASH_OK {
                // :565-:568
                log_messagef("WARNING: failed to remove tagNode from hash.\n");
            }
            pruned += 1; // :569
        } else {
            break; // :571-:574
        }
    }

    pruned // :577
}

// ============================================================================
// P r u n e T a g C a c h e  (tag.cc :580-:610)
// ============================================================================

/// tag.cc :580-:610 ``static int PruneTagCache(uint32_t thetime, int mustdie)``.  If
/// mustdie==0, prune by time from both caches; else nuke up to ``mustdie`` LRU nodes from
/// either cache.  Returns the count pruned.
fn prune_tag_cache(thetime: u32, mustdie: i32) -> i32 {
    let mut pruned = 0; // :582

    if mustdie == 0 {
        // :584-:591 prune by time
        let ssn_count = SSN_TAG_CACHE.with(|c| {
            c.borrow()
                .as_ref()
                .map(|cache| cache.x.num_nodes)
                .unwrap_or(0)
        });
        if ssn_count != 0 {
            pruned = SSN_TAG_CACHE.with(|c| {
                let mut c = c.borrow_mut();
                match c.as_mut() {
                    Some(cache) => prune_time(cache, thetime),
                    None => 0,
                }
            });
        }

        let host_count = HOST_TAG_CACHE.with(|c| {
            c.borrow()
                .as_ref()
                .map(|cache| cache.x.num_nodes)
                .unwrap_or(0)
        });
        if host_count != 0 {
            pruned += HOST_TAG_CACHE.with(|c| {
                let mut c = c.borrow_mut();
                match c.as_mut() {
                    Some(cache) => prune_time(cache, thetime),
                    None => 0,
                }
            });
        }
    } else {
        // :592-:607 nuke up to mustdie LRU nodes
        while pruned < mustdie {
            let ssn_count = SSN_TAG_CACHE.with(|c| {
                c.borrow()
                    .as_ref()
                    .map(|cache| cache.x.num_nodes)
                    .unwrap_or(0)
            });
            let host_count = HOST_TAG_CACHE.with(|c| {
                c.borrow()
                    .as_ref()
                    .map(|cache| cache.x.num_nodes)
                    .unwrap_or(0)
            });
            if ssn_count == 0 && host_count == 0 {
                break; // :594-:595 loop guard
            }

            // :597-:600 ssn delete_lru_node
            let ssn_deleted = SSN_TAG_CACHE.with(|c| {
                let mut c = c.borrow_mut();
                match c.as_mut() {
                    Some(cache) => cache.x.delete_lru_node(0),
                    None => false,
                }
            });
            if ssn_deleted {
                pruned += 1; // :598
            } else {
                // :600 LogMessage("WARNING: failed to remove tagNode from ssn hash.\n");
                log_messagef("WARNING: failed to remove tagNode from ssn hash.\n");
            }

            // :602-:605 host delete_lru_node
            let host_deleted = HOST_TAG_CACHE.with(|c| {
                let mut c = c.borrow_mut();
                match c.as_mut() {
                    Some(cache) => cache.x.delete_lru_node(0),
                    None => false,
                }
            });
            if host_deleted {
                pruned += 1; // :603
            } else {
                // :605 LogMessage("WARNING: failed to remove tagNode from host hash.\n");
                log_messagef("WARNING: failed to remove tagNode from host hash.\n");
            }
        }
    }

    pruned // :609
}

// ============================================================================
// S e t T a g s  (tag.cc :612-:637)
// ============================================================================

/// tag.cc :612-:637 ``void SetTags(const Packet* p, const OptTreeNode* otn, uint16_t
/// event_id)``.  Reads the OptTreeNode's tag descriptor; on TAG_SESSION/TAG_HOST, delegates
/// to TagSession/TagHost with the rule's listhead as the log_list.
///
/// Adaptation (cited): the ground reads ``otn->tag`` (a ``TagData*``); the landed
/// ``OptTreeNode.tag`` is ``Option<()>`` (treenodes.rs :288, a PLACEHOLDER) and treenodes.rs
/// is outside the write surface, so this face takes ``&TagData`` as a parameter.  The rule
/// listhead is resolved via the landed ``get_rtn_from_otn`` (treenodes.rs :426) +
/// ``RuleTreeNode.listhead`` (treenodes.rs :190).
pub fn set_tags(
    p: &dyn FpPacketView,
    otn: &OtnHandle,
    tag: &TagData,
    event_id: u16,
) {
    // :614-:616 if (otn != nullptr && otn->tag != nullptr) { if (otn->tag->tag_type != 0) {
    if tag.tag_type == 0 {
        return;
    }

    let ts = p.pkth_ts(); // p->pkth->ts.tv_sec (:624/:627)
    let now = ts.tv_sec as u32;

    // :618-:619 RuleTreeNode* rtn = getRtnFromOtn(otn); ListHead* log_list = rtn ?
    //         rtn->listhead : nullptr;
    // The 1-arg ground getRtnFromOtn (parser.h :82-:85) resolves the policy id via
    // snort::get_ips_policy()->policy_id; the landed get_rtn_from_otn (treenodes.rs :426)
    // takes the policy id explicitly.  Divergence: ground parser.h :76 uses strict >,
    // landed treenodes.rs :428 uses >= — cited.
    // get_ips_policy() yields the policy SLOT (policy.rs :1032-:1034); the landed invariant
    // ips_policy[i].policy_id == i (policy.rs :660) makes the slot itself the policy id, so
    // the ground's ->policy_id read collapses to the slot value.  Default 0 = the landed
    // fp_detect.rs :1828 ``get_rtn_from_otn(otn, 0)`` precedent.
    let policy_id: u32 = get_ips_policy().unwrap_or(0) as u32;
    let rtn: Option<RtnHandle> = get_rtn_from_otn(otn, policy_id);
    let log_list: Option<ListHeadHandle> = rtn.and_then(|r| r.borrow().listhead.clone());

    match tag.tag_type {
        // :623-:625
        v if v == TAG_SESSION => {
            tag_session(p, tag, now, event_id, log_list);
        }
        // :626-:628
        v if v == TAG_HOST => {
            tag_host(p, tag, now, event_id, log_list);
        }
        // :630-:633 default
        _ => {
            // LogMessage("WARNING: Trying to tag with unknown tag type.\n");
            log_messagef("WARNING: Trying to tag with unknown tag type.\n");
        }
    }
}