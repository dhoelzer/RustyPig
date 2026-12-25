//! `rna_flow.h` + `rna_flow.cc` — the `RNAFlow` class (U5 of the
//! host_tracker substrate campaign; the FIRST unit to consume the
//! now-landed HostTracker).
//!
//! Ground (measured 2026-12-25 @ HEAD bda17c51):
//!   `network_inspectors/rna/rna_flow.h`  :1-:69 (69 L, md5
//!     `a52360777a766aa932859dfae9634138`)
//!   `network_inspectors/rna/rna_flow.cc` :1-:170 (170 L, md5
//!     `b5f8b20001fcfb966a13f0b2e00d2cbb`)
//!   `RNAFlow::init` DEFINED in `rna_fingerprint_tcp.cc:457-460` + the
//!   `unsigned RNAFlow::inspector_id = 0;` static at `rna_fingerprint_tcp.cc:46`.
//!
//! GROUND CLASS (rna_flow.h:41-67):
//! ```cpp
//! class RNAFlow : public snort::FlowData
//! {
//! public:
//!     FLOW_DATA_SIZE_OF(RNAFlow)
//!     FpFingerprintState state;
//!     RNAFlow() : FlowData(inspector_id) { }
//!     ~RNAFlow() override;
//!     static void init();
//!     void clear_ht(const snort::HostTracker& ht);
//!     static unsigned inspector_id;
//!     RnaTracker serverht = nullptr;
//!     RnaTracker clientht = nullptr;
//!     std::mutex rna_mutex;
//!     RnaTracker get_server(const snort::SfIp&);
//!     RnaTracker get_client(const snort::SfIp&);
//!     RnaTracker get_tracker(const snort::Packet*, DiscoveryFilter&);
//!     void set_server(const RnaTracker& ht);
//!     void set_client(const RnaTracker& ht);
//! };
//! ```
//!
//! DEVIATIONS (CITED-DEV):
//!   1. FlowData fold — ground `RNAFlow : public snort::FlowData`
//!      (h:41) is INHERITANCE; the port FlowData (src/flow/flow_data.rs:18,
//!      295 L real face) has no inheritance substrate. Folded to
//!      COMPOSITION per the house precedent: `AppIdSession` composes a
//!      `pub base: FlowData` seat (src/network_inspectors/appid/
//!      appid_session.rs:98-99, "COMPOSES a `base: FlowData` seat ... no
//!      inheritance substrate exists"). The ground ctor
//!      `RNAFlow() : FlowData(inspector_id)` (h:47) folds to
//!      `FlowData::new(Self::inspector_id())` (the port FlowData::new is
//!      pub — flow_data.rs:32-35 documented deviation).
//!   2. `RnaTracker` nullable face — ground `RnaTracker serverht = nullptr`
//!      (h:55-56) is a nullable `std::shared_ptr`. The Rust alias
//!      `RnaTracker = Arc<HostTracker>` (rna_tracker.rs) is never null, so
//!      the nullable face rides `Option<RnaTracker>` (None == ground
//!      nullptr). Cited in rna_tracker.rs.
//!   3. `FpFingerprintState state` (h:45) — the ground struct is a
//!      DOCUMENTED C52 DEFERRAL (src/network_inspectors/rna/
//!      rna_fingerprint_tcp.rs:130-140: "struct FpFingerprintState —
//!      h:131-140 + cc:462-485 set(const Packet*): ... Deferred"). This
//!      landing carries the 5 data fields as a LOCAL seat
//!      (UNLANDED-HOME SEAT LAW, the row-86 ServiceType precedent); the
//!      canonical home is rna_fingerprint_tcp.rs (C52), where the local
//!      seat consolidates via re-export. `FpFingerprintState::set`
//!      (h:139 + rna_fingerprint_tcp.cc:462-485) is NOT ported — C52's
//!      deferred leg (it needs the Packet TCP-option walk).
//!   4. `host_cache.find(ip)` (cc:73, cc:85) — `HostCache` is a 14 L STUB
//!      (src/host_tracker/host_cache.rs:12-14, "Stub: C integration
//!      point"); `HostCache::find` is NOT ported (brief: do NOT port
//!      HostCache). Folded to `None` with this cite. U4 used the SAME
//!      visibility=0 substitution for the same stub
//!      (src/host_tracker/host_tracker.rs:564, :639-641).
//!   5. `p->flow->server_ip` deref (cc:94, cc:96) — `Packet.flow` is a raw
//!      pointer with no safe accessor; the ground derefs it unconditionally.
//!      Rides the house raw-ptr read pattern `unsafe { p.flow.as_ref() }`
//!      (src/protocols/packet.rs:990, src/helpers/discovery_filter.rs:743)
//!      with a null-flow default posture (discovery_filter.rs:734 dev (g)).
//!   6. cc:94/cc:96 QUIRK (ported EXACTLY) — BOTH the server branch (cc:94)
//!      AND the client branch (cc:96) read `p->flow->server_ip`; the CLIENT
//!      path uses server_ip, NOT client_ip. The brief's "cc:94" cite is the
//!      server branch; the client-branch quirk is cc:96. Ported verbatim.
//!   7. `rna_mutex` (h:58) — ground is a PUBLIC `std::mutex`; the Rust seat
//!      rides PRIVATE (Rust idiom; the mutex has no external consumer). The
//!      lock/unlock pairs (cc:45-48, cc:59, cc:68-70, cc:80-82, cc:108-110,
//!      cc:115-117) fold to scoped `MutexGuard`s; poison rides
//!      `unwrap_or_else(|e| e.into_inner())` (the house style,
//!      host_tracker.rs flows_lock faces).
//!   8. Ctor/dtor `inspector_id` — ground reads the static `inspector_id`
//!      (h:47, tcp.cc:46 init 0). Rust rides an `AtomicU32` seat (no
//!      `static mut`, no unsafe); `init()` (tcp.cc:457-460) stores
//!      `create_flow_data_id()`. The canonical `create_flow_data_id` home is
//!      `crate::framework::survivor_flow_data::create_flow_data_id()`
//!      (flow_data.rs:58-62 one-home deviation) — CALLED here, NEVER
//!      re-defined (the sfd one-home census counts `pub fn
//!      create_flow_data_id(` def-sites).

use std::os::raw::c_void;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use crate::flow::flow_data::FlowData;
use crate::helpers::discovery_filter::{DiscoveryFilter, FlowCheckDirection};
use crate::host_tracker::host_tracker::HostTracker;
use crate::network_inspectors::rna::rna_tracker::RnaTracker;
use crate::protocols::packet::Packet;
use crate::sfip::sf_ip::SfIp;

/// Ground rna_fingerprint_tcp.h:131-140 `struct FpFingerprintState` — LOCAL
/// seat (UNLANDED-HOME SEAT LAW, dev 3). The canonical home is
/// rna_fingerprint_tcp.rs (C52 deferred leg); this local seat consolidates
/// (re-export) when C52 lands. The 5 data fields ride the ground NSDMI
/// defaults verbatim; `set(const Packet*)` (h:139) is NOT ported (C52).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FpFingerprintState {
    /// h:133 `int initial_mss = -1;`
    pub initial_mss: i32,
    /// h:134 `int timestamp = -1;`
    pub timestamp: i32,
    /// h:135 `int numopts = -1;`
    pub numopts: i32,
    /// h:136 `uint8_t tcpopts[4] = {};`
    pub tcpopts: [u8; 4],
    /// h:137 `time_t timeout = -1;` (time_t is i64 on Linux)
    pub timeout: i64,
}

impl Default for FpFingerprintState {
    fn default() -> Self {
        Self {
            initial_mss: -1, // h:133
            timestamp: -1,   // h:134
            numopts: -1,     // h:135
            tcpopts: [0; 4], // h:136 `= {}`
            timeout: -1,     // h:137
        }
    }
}

/// Ground tcp.cc:46 `unsigned RNAFlow::inspector_id = 0;` — the static id
/// seat. Rust rides an `AtomicU32` (no `static mut`, no unsafe; dev 8).
/// Initial 0 per ground.
static INSPECTOR_ID: AtomicU32 = AtomicU32::new(0);

/// Ground `class RNAFlow : public snort::FlowData` (rna_flow.h:41-67) —
/// folded to COMPOSITION (`base: FlowData`, dev 1). Member layout mirrors
/// ground h:44-58.
pub struct RNAFlow {
    /// Ground h:41 `snort::FlowData` base — COMPOSED seat (dev 1, the
    /// appid_session.rs:98-99 precedent). The ground ctor
    /// `FlowData(inspector_id)` (h:47) folds to `FlowData::new(id)`.
    pub base: FlowData,
    /// Ground h:45 `FpFingerprintState state;` — local seat (dev 3; C52
    /// deferred `set` NOT ported).
    pub state: FpFingerprintState,
    /// Ground h:55 `RnaTracker serverht = nullptr;` — nullable shared_ptr
    /// folds to `Option<RnaTracker>` (dev 2).
    pub serverht: Option<RnaTracker>,
    /// Ground h:56 `RnaTracker clientht = nullptr;` — nullable shared_ptr
    /// folds to `Option<RnaTracker>` (dev 2).
    pub clientht: Option<RnaTracker>,
    /// Ground h:58 `std::mutex rna_mutex;` — private Rust seat (dev 7).
    rna_mutex: Mutex<()>,
}

impl RNAFlow {
    /// Ground rna_fingerprint_tcp.cc:457-460
    /// `void RNAFlow::init() { inspector_id = snort::FlowData::create_flow_data_id(); }`
    /// — the canonical `create_flow_data_id` home is
    /// `crate::framework::survivor_flow_data::create_flow_data_id()`
    /// (flow_data.rs:58-62 one-home deviation); CALLED here, NEVER
    /// re-defined (dev 8).
    pub fn init() {
        INSPECTOR_ID.store(
            crate::framework::survivor_flow_data::create_flow_data_id(),
            Ordering::Relaxed,
        );
    }

    /// Ground h:54 `static unsigned inspector_id;` — read face. Returns the
    /// current static (0 before `init()`, per ground tcp.cc:46).
    pub fn inspector_id() -> u32 {
        INSPECTOR_ID.load(Ordering::Relaxed)
    }

    /// Ground h:47 `RNAFlow() : FlowData(inspector_id) { }` — the ctor reads
    /// the CURRENT static `inspector_id` (0 before `init()`); folds to
    /// `FlowData::new(Self::inspector_id())` (dev 1, dev 8). The NSDMI
    /// `serverht`/`clientht = nullptr` (h:55-56) fold to `None` (dev 2);
    /// `state` rides the FpFingerprintState NSDMI defaults (dev 3).
    pub fn new() -> Self {
        Self {
            base: FlowData::new(Self::inspector_id()),
            state: FpFingerprintState::default(),
            serverht: None, // h:55 `= nullptr`
            clientht: None, // h:56 `= nullptr`
            rna_mutex: Mutex::new(()),
        }
    }

    /// Ground h:44 `FLOW_DATA_SIZE_OF(RNAFlow)` — flow_data.h:85-86
    /// `size_t size_of() const override { return sizeof(RNAFlow); }`. House
    /// precedent: RateFilterFlowData::size_of
    /// (src/network_inspectors/extractor/extractor_rate_filter.rs:196-197).
    pub fn size_of(&self) -> usize {
        std::mem::size_of::<RNAFlow>()
    }

    /// Ground rna_flow.cc:57-64 `void RNAFlow::clear_ht(const
    /// HostTracker& ht)`:
    /// ```cpp
    /// lock_guard<mutex> lck(rna_mutex);
    /// if (&ht == clientht.get())
    ///     clientht = nullptr;
    /// else if (&ht == serverht.get())
    ///     serverht = nullptr;
    /// ```
    /// The `&ht == xht.get()` pointer comparison folds to
    /// `std::ptr::eq(Arc::as_ref(a), ht)` (the Arc's pointee address vs the
    /// ground `shared_ptr::get()`). CLIENT is checked FIRST (cc:60), then
    /// SERVER (cc:62) — the else-if order preserved.
    /// DEVIATION (cited): `&mut self` — ground mutates the fields through
    /// the non-const member function; Rust needs the mutable borrow.
    pub fn clear_ht(&mut self, ht: &HostTracker) {
        let _guard = self.rna_mutex.lock().unwrap_or_else(|e| e.into_inner()); // cc:59 lock_guard
        // cc:60-61 `if (&ht == clientht.get()) clientht = nullptr;`
        let client_hit = match &self.clientht {
            Some(a) => std::ptr::eq(a.as_ref(), ht),
            None => false,
        };
        if client_hit {
            self.clientht = None;
        } else {
            // cc:62-63 `else if (&ht == serverht.get()) serverht = nullptr;`
            let server_hit = match &self.serverht {
                Some(a) => std::ptr::eq(a.as_ref(), ht),
                None => false,
            };
            if server_hit {
                self.serverht = None;
            }
        }
    }

    /// Ground rna_flow.cc:66-75 `RnaTracker RNAFlow::get_server(const
    /// SfIp& ip)`:
    /// ```cpp
    /// rna_mutex.lock();
    /// auto loc_ht = serverht;
    /// rna_mutex.unlock();
    /// if ( !loc_ht )
    ///     loc_ht = host_cache.find(ip);
    /// return loc_ht;
    /// ```
    /// The `host_cache.find(ip)` fallback (cc:73) folds to `None` (dev 4 —
    /// HostCache is a 14 L stub, find NOT ported). The `ip` param is
    /// therefore unused on the stubbed face; it rides `_ip` (the ground
    /// signature is preserved for when HostCache lands).
    pub fn get_server(&self, _ip: &SfIp) -> Option<RnaTracker> {
        let loc_ht = {
            let _guard = self.rna_mutex.lock().unwrap_or_else(|e| e.into_inner()); // cc:68
            self.serverht.clone() // cc:69 temp copy
        }; // cc:70 unlock (scoped guard drops)
        match loc_ht {
            Some(ht) => Some(ht), // cc:72 `if (!loc_ht)` false -> cc:75 return loc_ht
            None => None, // cc:73 host_cache.find(ip) -> dev 4 stub fold (None)
        }
    }

    /// Ground rna_flow.cc:78-87 `RnaTracker RNAFlow::get_client(const
    /// SfIp& ip)` — the client mirror of get_server (cc:80-82 lock/copy/
    /// unlock, cc:84-85 `host_cache.find(ip)` -> dev 4 None fold).
    pub fn get_client(&self, _ip: &SfIp) -> Option<RnaTracker> {
        let loc_ht = {
            let _guard = self.rna_mutex.lock().unwrap_or_else(|e| e.into_inner()); // cc:80
            self.clientht.clone() // cc:81 temp copy
        }; // cc:82 unlock
        match loc_ht {
            Some(ht) => Some(ht),
            None => None, // cc:85 host_cache.find(ip) -> dev 4 stub fold (None)
        }
    }

    /// Ground rna_flow.cc:90-104 `RnaTracker RNAFlow::get_tracker(const
    /// Packet* p, DiscoveryFilter& filter)`:
    /// ```cpp
    /// RnaTracker rt = nullptr;
    /// if ( p->is_from_server() && filter.is_host_monitored(p, nullptr, nullptr, FlowCheckDirection::DF_SERVER) )
    ///     rt = get_server(p->flow->server_ip);
    /// else if (p->is_from_client() && filter.is_host_monitored(p, nullptr, nullptr, FlowCheckDirection::DF_CLIENT) )
    ///     rt = get_client(p->flow->server_ip);
    ///
    /// if ( rt && rt->is_visible() )
    ///     rt->update_last_seen();
    /// else
    ///     return nullptr;
    ///
    /// return rt;
    /// ```
    /// QUIRK (dev 6, cc:94/cc:96): BOTH branches read `p->flow->server_ip`
    /// — the CLIENT branch (cc:96) uses server_ip, NOT client_ip. Ported
    /// EXACTLY. The `p->flow` deref rides the house raw-ptr read pattern
    /// (dev 5); null flow -> default SfIp (discovery_filter.rs:734 dev (g)
    /// null posture). The `is_host_monitored` nullptr/nullptr args (cc:93,
    /// cc:95) ride `None`/`None`; `FlowCheckDirection::DF_SERVER`/
    /// `DF_CLIENT` ride `FlowCheckDirection::Server`/`Client`
    /// (discovery_filter.rs:148-153). The trailing `rt && rt->is_visible()`
    /// -> `update_last_seen()` else `return nullptr` folds to the
    /// `if let Some(r) = rt { if r.is_visible() { ...; return Some(r); } }
    /// None` shape.
    pub fn get_tracker(&self, p: &Packet, filter: &DiscoveryFilter) -> Option<RnaTracker> {
        // cc:94/cc:96 QUIRK (dev 5, dev 6): both branches read
        // p->flow->server_ip. SAFETY: house raw-ptr read pattern
        // (packet.rs:990, discovery_filter.rs:743 `unsafe { p.flow.as_ref() }`);
        // the ground derefs p->flow unconditionally. Null-flow posture:
        // discovery_filter.rs:734 dev (g) -> default SfIp.
        let server_ip = match unsafe { p.flow.as_ref() } {
            Some(flow) => flow.server_ip,
            None => SfIp::default(),
        };

        let mut rt: Option<RnaTracker> = None; // cc:92 `RnaTracker rt = nullptr;`
        // cc:93-94 server branch
        if p.is_from_server()
            && filter.is_host_monitored(p, None, None, FlowCheckDirection::Server)
        {
            rt = self.get_server(&server_ip);
        } else if p.is_from_client()
            && filter.is_host_monitored(p, None, None, FlowCheckDirection::Client)
        {
            // cc:95-96 client branch — QUIRK: server_ip, NOT client_ip (dev 6)
            rt = self.get_client(&server_ip);
        }

        // cc:98-101 `if (rt && rt->is_visible()) rt->update_last_seen(); else return nullptr;`
        if let Some(r) = rt {
            if r.is_visible() {
                r.update_last_seen(); // cc:99
                return Some(r); // cc:103 return rt
            }
        }
        None // cc:100-101 `else return nullptr;`
    }

    /// Ground rna_flow.cc:106-110 `void RNAFlow::set_server(const
    /// RnaTracker& ht)`:
    /// ```cpp
    /// rna_mutex.lock();
    /// serverht = ht;
    /// rna_mutex.unlock();
    /// ```
    /// The `const RnaTracker&` rides `&RnaTracker`; the assign folds to an
    /// `Arc` clone (the shared_ptr copy). DEVIATION (cited): `&mut self` —
    /// ground mutates the field through the non-const member function.
    pub fn set_server(&mut self, ht: &RnaTracker) {
        let _guard = self.rna_mutex.lock().unwrap_or_else(|e| e.into_inner()); // cc:108
        self.serverht = Some(ht.clone()); // cc:109 `serverht = ht;`
    }

    /// Ground rna_flow.cc:113-117 `void RNAFlow::set_client(const
    /// RnaTracker& ht)` — the client mirror of set_server (cc:115-117).
    /// DEVIATION (cited): `&mut self` — ground mutates the field.
    pub fn set_client(&mut self, ht: &RnaTracker) {
        let _guard = self.rna_mutex.lock().unwrap_or_else(|e| e.into_inner()); // cc:115
        self.clientht = Some(ht.clone()); // cc:116 `clientht = ht;`
    }
}

impl Drop for RNAFlow {
    /// Ground rna_flow.cc:39-55 `RNAFlow::~RNAFlow()`:
    /// ```cpp
    /// // Do not call remove_flow() directly on our own server and client
    /// // because those might be set to 0 between the null check and remove_flow().
    /// // Use temporaries. We still need to lock the rna flow though, but
    /// // this won't lead to a deadlock.
    /// rna_mutex.lock();
    /// auto serverht_loc = serverht;
    /// auto clientht_loc = clientht;
    /// rna_mutex.unlock();
    ///
    /// if (serverht_loc)
    ///     serverht_loc->remove_flow(this);
    ///
    /// if (clientht_loc)
    ///     clientht_loc->remove_flow(this);
    /// ```
    /// The cc:41-44 comment rides verbatim. The temp-copy race: copy
    /// serverht/clientht to locals UNDER the lock (cc:45-48), unlock, THEN
    /// remove_flow on each non-null local (cc:50-54) — so a concurrent
    /// clear_ht/set can null the field between the null-check and the call
    /// without a use-after-free. The scoped guards drop before remove_flow
    /// (the lock is released, per cc:48). `remove_flow(this)` folds to
    /// `ht.remove_flow(self as *mut RNAFlow as *mut c_void)` — the U4 seat's
    /// opaque `*mut c_void` element type (host_tracker.rs:2148, which NEVER
    /// dereferences the pointer; the pointer only moves — no unsafe here,
    /// the cast is a safe coercion).
    fn drop(&mut self) {
        // cc:45-48 ONE lock hold: lock, copy BOTH trackers to temps,
        // unlock (the scoped guard drops). The ground copies both under a
        // single lock/unlock pair.
        let (serverht_loc, clientht_loc) = {
            let _guard = self.rna_mutex.lock().unwrap_or_else(|e| e.into_inner());
            (self.serverht.clone(), self.clientht.clone())
        };

        // cc:50-51 `if (serverht_loc) serverht_loc->remove_flow(this);`
        if let Some(ht) = serverht_loc {
            ht.remove_flow(self as *mut RNAFlow as *mut c_void);
        }

        // cc:53-54 `if (clientht_loc) clientht_loc->remove_flow(this);`
        if let Some(ht) = clientht_loc {
            ht.remove_flow(self as *mut RNAFlow as *mut c_void);
        }
    }
}