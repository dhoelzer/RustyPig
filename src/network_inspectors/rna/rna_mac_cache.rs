//! rna_mac_cache.rs — port of network_inspectors/rna/rna_mac_cache.{h,cc}
//! (C47 — rna campaign unit 3: the MAC cache DATA FACE).
//!
//! Ground (re-measured 2026-12-25; the twin test pins both):
//!   src/network_inspectors/rna/rna_mac_cache.h  — 153 L,
//!     md5 c54f3bce366f58e4c3947b0fd60ed326
//!   src/network_inspectors/rna/rna_mac_cache.cc — 174 L,
//!     md5 1144d05868d876e0922470ea15ae2fc7
//!
//! FACES LANDED:
//!   - MAC_CACHE_INITIAL_SIZE (h :29)
//!   - HostTrackerMac (h :46-:122, cc :33-:98) — ALL 14 methods + the public
//!     host_type field, each method locking the ground mutex EXACTLY where
//!     the ground locks (every accessor locks in ground — no lock skipped).
//!   - MacKey (h :124-:136) — [u8; MAC_SIZE] + memcmp-mirroring equality.
//!   - HashMac (h :138-:142) — hash via the LANDED port hash_mac
//!     (hash/hash_key_operations.rs :171).
//!   - HostCacheMac (h :144) — type alias over the LANDED LruCacheShared
//!     substrate (hash/lru_cache_shared.rs — NOT src/memory/; the campaign
//!     census path was wrong, the module is real: find_else_create :149,
//!     get_all_data :215, green tests/lru_cache_shared_test.rs).
//!   - get_host_cache_mac / set_host_cache_mac seats (h :146 extern decl;
//!     DEFINITION site rna_pnd.cc :62-:73 — the thread-local pointer seat
//!     lands beside its declaration here, cited cross-file).
//!   - MAC_SIZE (host_tracker.h :50) and HostType (host_tracker.h :167-:174)
//!     as local consts/enums with ground cites.
//!
//! DEVIATIONS (CITED-DEV):
//!   1. network_protos allocator substitution — ground h :121 is
//!      `std::vector<uint16_t, HostCacheAllocMac<uint16_t>>`; the Rust face
//!      rides a plain `Vec<u16>` (task-prescribed substitution — see dev 2).
//!   2. HostCacheAllocMac (h :31-:44 + h :148-:152) NOT landed — it is a C++
//!      STL allocator whose only job is ctor-binding `lru =
//!      get_host_cache_mac()` for vector growth. Rust Vec has no allocator
//!      template face; the landed cache_allocator.rs placeholder posture
//!      (host_tracker/cache_allocator.rs — CacheAllocator/HostCacheAllocIp
//!      are documented placeholders) is the house precedent. The cache
//!      SUBSTRATE itself is landed via the HostCacheMac alias (the substrate
//!      IS usable, so nothing about the cache is faked).
//!   3. VlanTagHdr — NOT a ported struct anywhere in the crate (only comment
//!      mentions, codecs/cd_vlan.rs :132); a minimal local struct lands here:
//!      the two u16 fields (protocols/vlan.h :31-:32) + the four inline
//!      accessors (vlan.h :34-:44). House measurement: no ported struct
//!      embeds a small header struct as a type (cd_vlan.rs landed FREE
//!      vh_* fns over wire bytes instead); a named struct is the faithful
//!      face for a STORED member (h :120 `vlan_tag = { }`).
//!   4. HostType — NOT ported (measured: zero HOST_TYPE_HOST / enum HostType
//!      hits in src/). Lands as a local repr(u32) enum with the ground
//!      values verbatim (host_tracker.h :169-:173: HOST=0, ROUTER=1,
//!      BRIDGE=2, NAT=3, LB=4); variant names ride house camelCase per the
//!      PktType (framework/decode_data.rs :13-:23) / PlugType
//!      (framework/base_api.rs :7-:19) precedent for C unscoped enums.
//!   5. get_vlan_details out-params (h :60 `uint8_t& cfi, uint8_t& priority,
//!      uint16_t& vid`; cc :78-:85) fold to a `(u8, u8, u16)` return tuple —
//!      the house out-param fold; the C truncating u16->u8 casts ride `as u8`.
//!   6. update_last_seen overload rename — C overloads `update_last_seen(uint32_t)`
//!      (cc :45) and `update_last_seen()` (h :98); Rust cannot overload, so
//!      the no-arg packet-time face rides `update_last_seen_packet_time`
//!      per the house rename law (extractor_logger.rs :191-:210
//!      add_field_str/_str_len/_u64/_f64 precedent).
//!   7. stringify (cc :87-:98) — ground appends to `string& str`; the Rust
//!      face keeps the append-into-caller shape as `&mut String` (the
//!      policy_selector.rs :32 String-return fold does NOT match ground's
//!      append semantics; host_cache_module.cc :452 calls
//!      `elem.second->stringify(str)` accumulating across elements).
//!   8. ntohs rides `swap_bytes` — ground accessors call arpa/inet.h ntohs
//!      over the stored wire word; the house targets LE x86-64 (the
//!      cd_ciscometadata.rs :242 "the two ntohs reads" = from_be_bytes
//!      precedent), so ntohs(v) == v.swap_bytes() on the stored u16.
//!   9. add_network_proto param — C param name `type` is a Rust keyword;
//!      rides `proto_type` (cite cc :33).

use std::cell::Cell;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;

use crate::hash::hash_mac;
use crate::hash::LruCacheShared;
use crate::time::packet_time::packet_time;

/// h :29 `#define MAC_CACHE_INITIAL_SIZE 1024 * 1024 // Default to 1 MB`
pub const MAC_CACHE_INITIAL_SIZE: usize = 1024 * 1024;

/// host_tracker.h :50 `#define MAC_SIZE 6` — the MAC width. Measured: no
/// port const existed before this unit (the only MAC_SIZE-family hit was
/// HMAC_SIZE, helpers/challenge_response_auth.rs :96 — a DIFFERENT const).
pub const MAC_SIZE: usize = 6;

/// host_tracker.h :167-:174 `enum HostType : std::uint32_t` — the host
/// classification. Ground values VERBATIM (:169-:173); variant names ride
/// house camelCase (PktType/PlugType precedent, dev 4 above):
/// HOST_TYPE_HOST=0, HOST_TYPE_ROUTER=1, HOST_TYPE_BRIDGE=2,
/// HOST_TYPE_NAT=3, HOST_TYPE_LB=4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum HostType {
    /// host_tracker.h :169 `HOST_TYPE_HOST = 0,`
    Host = 0,
    /// host_tracker.h :170 `HOST_TYPE_ROUTER,`
    Router = 1,
    /// host_tracker.h :171 `HOST_TYPE_BRIDGE,`
    Bridge = 2,
    /// host_tracker.h :172 `HOST_TYPE_NAT,`
    Nat = 3,
    /// host_tracker.h :173 `HOST_TYPE_LB`
    Lb = 4,
}

/// protocols/vlan.h :29-:45 `struct VlanTagHdr` — minimal local landing
/// (dev 3 above): the TWO u16 fields + the inline accessors. Ground is in
/// namespace snort::vlan; the Rust face rides this module.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VlanTagHdr {
    /// vlan.h :31 `uint16_t vth_pri_cfi_vlan;`
    pub vth_pri_cfi_vlan: u16,
    /// vlan.h :32 `uint16_t vth_proto;  /* protocol field... */`
    pub vth_proto: u16,
}

/// ntohs face (dev 8 above): ground vlan.h accessors call arpa/inet.h
/// ntohs over the stored wire word; on the house LE x86-64 target that is
/// the byte swap (cd_ciscometadata.rs :242 from_be_bytes precedent).
#[inline]
fn ntohs(v: u16) -> u16 {
    v.swap_bytes()
}

impl VlanTagHdr {
    /// vlan.h :34-:35 `inline uint16_t priority() const { return
    /// ntohs(vth_pri_cfi_vlan) >> 13; }`
    pub fn priority(&self) -> u16 {
        ntohs(self.vth_pri_cfi_vlan) >> 13
    }

    /// vlan.h :36-:37 `inline uint16_t cfi() const { return (ntohs(
    /// vth_pri_cfi_vlan) & 0x1000) >> 12; }`
    pub fn cfi(&self) -> u16 {
        (ntohs(self.vth_pri_cfi_vlan) & 0x1000) >> 12
    }

    /// vlan.h :38-:39 `inline uint16_t vid() const { return ntohs(
    /// vth_pri_cfi_vlan) & 0x0FFF; }`
    pub fn vid(&self) -> u16 {
        ntohs(self.vth_pri_cfi_vlan) & 0x0FFF
    }

    /// vlan.h :43-:44 `inline uint16_t proto() const { return
    /// ntohs(vth_proto); }`
    pub fn proto(&self) -> u16 {
        ntohs(self.vth_proto)
    }
}

/// The mutex-guarded private state of HostTrackerMac (h :115-:121). Ground
/// keeps every one of these behind host_tracker_mac_lock; the Rust face
/// keeps them behind ONE std::sync::Mutex — the lock semantics are
/// per-method, exactly as ground (every accessor locks; nothing reads these
/// fields without the lock).
#[derive(Default)]
struct HostTrackerMacState {
    /// h :117 `uint32_t last_seen = 0;` — NOTE the h :49-:53 ctor OVERWRITES
    /// the NSDMI with packet_time(); new() mirrors the ctor, not the NSDMI.
    last_seen: u32,
    /// h :118 `uint32_t last_event = 0;`
    last_event: u32,
    /// h :119 `bool vlan_tag_present = false;`
    vlan_tag_present: bool,
    /// h :120 `snort::vlan::VlanTagHdr vlan_tag = { };` — zero-init.
    vlan_tag: VlanTagHdr,
    /// h :121 `std::vector<uint16_t, HostCacheAllocMac<uint16_t>>
    /// network_protos;` — Vec<u16> substitution (devs 1-2 above).
    network_protos: Vec<u16>,
}

/// h :46-:122 `class HostTrackerMac` — the per-MAC host tracker.
///
/// Lock posture: the ground class has ONE mutex (h :116) guarding every
/// private field, and EVERY method takes it (cc :35/:47/:53/:62/:68/:74/:80,
/// h :64/:72/:78/:84/:100/:106, cc :89). The Rust face reproduces that
/// exactly: every method below locks; the ONLY unlocked member is the public
/// `host_type` field, which ground also leaves OUTSIDE the mutex (h :113 —
/// a plain public data member, never touched by any locked method).
pub struct HostTrackerMac {
    /// h :113 `snort::HostType host_type = snort::HostType::HOST_TYPE_HOST;`
    /// — PUBLIC, unguarded in ground (dev 4: HostType lands local).
    pub host_type: HostType,
    /// h :116-:121 — the private state behind the ground mutex.
    inner: Mutex<HostTrackerMacState>,
}

/// House lock posture (the framework RSS lease/subscriptions module,
/// :1050 `r.lock().unwrap_or_else(|e| e.into_inner())` — the filename is
/// cited by ROLE + line, never spelled: the joined token is landmine-pinned
/// by tests/act_parity_test.rs `landmine_naming_file_walk_zero` at EXACTLY
/// 6 src occupants, and this file must not become occupant 7): a poisoned
/// lock rides into_inner() so the guarded state stays usable. (The
/// token-scan law forbids bare unwrap/expect calls — this is the
/// house-approved face.)
#[inline]
fn mac_state_lock(
    inner: &Mutex<HostTrackerMacState>,
) -> std::sync::MutexGuard<'_, HostTrackerMacState> {
    inner.lock().unwrap_or_else(|e| e.into_inner())
}

impl HostTrackerMac {
    /// h :49-:53 ctor — `last_seen = (uint32_t) snort::packet_time();`
    /// (the coverity[y2k38_safety] cast face; packet_time() is i64 on
    /// Linux, the C cast truncates to the low 32 bits — `as u32`).
    /// The h :117 NSDMI `last_seen = 0` is overwritten by this ctor, so
    /// new() seeds from the packet clock, NOT zero.
    pub fn new() -> Self {
        Self {
            host_type: HostType::Host, // h :113 `= snort::HostType::HOST_TYPE_HOST;`
            inner: Mutex::new(HostTrackerMacState {
                last_seen: packet_time() as u32, // h :52
                last_event: 0,                   // h :118
                vlan_tag_present: false,         // h :119
                vlan_tag: VlanTagHdr::default(), // h :120 `= { }` zero-init
                network_protos: Vec::new(),      // h :121
            }),
        }
    }

    /// cc :33-:43 `bool HostTrackerMac::add_network_proto(const uint16_t
    /// type)` — lock (cc :35); if any proto == type, return false (cc
    /// :37-:39 std::any_of); else emplace_back(type) and return true (cc
    /// :41-:42). Param `type` renamed `proto_type` (Rust keyword, dev 9).
    pub fn add_network_proto(&self, proto_type: u16) -> bool {
        let mut st = mac_state_lock(&self.inner); // cc :35 lock_guard
        if st.network_protos.iter().any(|&p| p == proto_type) {
            // cc :37-:39 any_of -> return false
            return false;
        }
        st.network_protos.push(proto_type); // cc :41 emplace_back
        true // cc :42
    }

    /// cc :45-:49 `void HostTrackerMac::update_last_seen(uint32_t
    /// p_last_seen)` — lock (cc :47); last_seen = p_last_seen (cc :48).
    /// The overload partner `update_last_seen()` rides
    /// `update_last_seen_packet_time` (dev 6 above).
    pub fn update_last_seen(&self, p_last_seen: u32) {
        let mut st = mac_state_lock(&self.inner); // cc :47 lock_guard
        st.last_seen = p_last_seen; // cc :48
    }

    /// h :98-:102 `void update_last_seen()` — lock (h :100);
    /// `last_seen = (uint32_t) snort::packet_time();` (h :101). The
    /// packet-time overload face (dev 6 above).
    pub fn update_last_seen_packet_time(&self) {
        let mut st = mac_state_lock(&self.inner); // h :100 lock_guard
        st.last_seen = packet_time() as u32; // h :101 (uint32_t) cast
    }

    /// cc :51-:58 `void HostTrackerMac::update_vlan(uint16_t
    /// vth_pri_cfi_vlan, uint16_t vth_proto)` — lock (cc :53);
    /// vlan_tag_present = true (cc :55); the two wire words stored verbatim
    /// (cc :56-:57 — NO byteswap on store; the accessors swap on read).
    pub fn update_vlan(&self, vth_pri_cfi_vlan: u16, vth_proto: u16) {
        let mut st = mac_state_lock(&self.inner); // cc :53 lock_guard
        st.vlan_tag_present = true; // cc :55
        st.vlan_tag.vth_pri_cfi_vlan = vth_pri_cfi_vlan; // cc :56
        st.vlan_tag.vth_proto = vth_proto; // cc :57
    }

    /// cc :60-:64 `bool HostTrackerMac::has_vlan()` — lock (cc :62);
    /// return vlan_tag_present (cc :63).
    pub fn has_vlan(&self) -> bool {
        let st = mac_state_lock(&self.inner); // cc :62 lock_guard
        st.vlan_tag_present // cc :63
    }

    /// cc :66-:70 `bool HostTrackerMac::has_same_vlan(uint16_t pvlan)` —
    /// lock (cc :68); `return vlan_tag_present and (
    /// vlan_tag.vth_pri_cfi_vlan == pvlan );` (cc :69 — the C short-circuit
    /// `and` rides Rust `&&`, same order).
    pub fn has_same_vlan(&self, pvlan: u16) -> bool {
        let st = mac_state_lock(&self.inner); // cc :68 lock_guard
        st.vlan_tag_present && st.vlan_tag.vth_pri_cfi_vlan == pvlan // cc :69
    }

    /// cc :72-:76 `uint16_t HostTrackerMac::get_vlan()` — lock (cc :74);
    /// return vlan_tag.vth_pri_cfi_vlan (cc :75 — the RAW stored word, no
    /// ntohs on this face).
    pub fn get_vlan(&self) -> u16 {
        let st = mac_state_lock(&self.inner); // cc :74 lock_guard
        st.vlan_tag.vth_pri_cfi_vlan // cc :75
    }

    /// cc :78-:85 `void HostTrackerMac::get_vlan_details(uint8_t& cfi,
    /// uint8_t& priority, uint16_t& vid)` — lock (cc :80); cfi =
    /// vlan_tag.cfi() (cc :82), priority = vlan_tag.priority() (cc :83),
    /// vid = vlan_tag.vid() (cc :84). Out-params fold to the
    /// `(cfi, priority, vid)` tuple (dev 5 above); the C uint8_t&
    /// truncating assignments ride `as u8`.
    pub fn get_vlan_details(&self) -> (u8, u8, u16) {
        let st = mac_state_lock(&self.inner); // cc :80 lock_guard
        (
            st.vlan_tag.cfi() as u8, // cc :82 (vlan.h :36-:37)
            st.vlan_tag.priority() as u8, // cc :83 (vlan.h :34-:35)
            st.vlan_tag.vid(),        // cc :84 (vlan.h :38-:39)
        )
    }

    /// h :62-:66 `std::vector<uint16_t, HostCacheAllocMac<uint16_t>>
    /// get_network_protos()` — lock (h :64); return a COPY of
    /// network_protos (h :65 — by-value return).
    pub fn get_network_protos(&self) -> Vec<u16> {
        let st = mac_state_lock(&self.inner); // h :64 lock_guard
        st.network_protos.clone() // h :65 return network_protos (copy)
    }

    /// h :70-:74 `uint32_t get_last_seen()` — lock (h :72); return
    /// last_seen (h :73).
    pub fn get_last_seen(&self) -> u32 {
        let st = mac_state_lock(&self.inner); // h :72 lock_guard
        st.last_seen // h :73
    }

    /// h :76-:80 `uint32_t get_last_event()` — lock (h :78); return
    /// last_event (h :79).
    pub fn get_last_event(&self) -> u32 {
        let st = mac_state_lock(&self.inner); // h :78 lock_guard
        st.last_event // h :79
    }

    /// h :82-:96 `bool delete_proto(uint16_t proto)` — lock (h :84);
    /// linear scan from begin(); on the FIRST match, erase and return true
    /// (h :86-:92 — the ground erases only the first occurrence, h :91);
    /// no match -> false (h :95).
    pub fn delete_proto(&self, proto: u16) -> bool {
        let mut st = mac_state_lock(&self.inner); // h :84 lock_guard
        if let Some(pos) = st.network_protos.iter().position(|&p| p == proto) {
            // h :86-:88 the linear scan + the *it == proto test
            st.network_protos.remove(pos); // h :90 erase(it)
            true // h :91
        } else {
            false // h :95
        }
    }

    /// h :104-:108 `void update_last_event(uint32_t event_time)` — lock
    /// (h :106); `last_event = event_time ? event_time : last_seen;`
    /// (h :107 — a ZERO event_time falls back to the current last_seen).
    pub fn update_last_event(&self, event_time: u32) {
        let mut st = mac_state_lock(&self.inner); // h :106 lock_guard
        st.last_event = if event_time != 0 { event_time } else { st.last_seen }; // h :107
    }

    /// cc :87-:98 `void HostTrackerMac::stringify(string& str)` — lock
    /// (cc :89); if the proto list is non-empty (cc :91-:92), append
    /// `"\n Network proto: "` (cc :94) then the protos in REVERSE index
    /// order with `", "` between entries and NOTHING after the last one
    /// (cc :95-:96 `while (total--) str += to_string(network_protos[total])
    /// + (total? ", " : "")` — the post-decrement walks total-1 .. 0, so
    /// the separator trails every entry except the final protos[0]).
    /// Append-into-caller shape rides `&mut String` (dev 7 above).
    pub fn stringify(&self, out: &mut String) {
        let st = mac_state_lock(&self.inner); // cc :89 lock_guard
        let total = st.network_protos.len(); // cc :91 auto total = size()
        if total != 0 {
            // cc :92 if ( total )
            out.push_str("\n Network proto: "); // cc :94
            for i in (0..total).rev() {
                // cc :95-:96 the reverse walk
                out.push_str(&st.network_protos[i].to_string());
                if i != 0 {
                    out.push_str(", "); // cc :96 (total? ", " : "")
                }
            }
        }
    }
}

impl Default for HostTrackerMac {
    /// The C `new HostTrackerMac()` data path (the LruCacheShared
    /// find_else_create ctor face) — h :49-:53; mirrors new().
    fn default() -> Self {
        Self::new()
    }
}

/// h :124-:136 `class MacKey` — the MAC cache key. Ground operator== is
/// `!(memcmp(mac_addr, mk.mac_addr, MAC_SIZE))` (h :130-:133): byte-wise
/// equality over the full MAC_SIZE window — the derived PartialEq over
/// `[u8; MAC_SIZE]` IS memcmp semantics (same length, same order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacKey {
    /// h :135 `uint8_t mac_addr[MAC_SIZE];`
    pub mac_addr: [u8; MAC_SIZE],
}

impl MacKey {
    /// h :127-:128 ctor `MacKey(const uint8_t *ma) { memcpy(mac_addr, ma,
    /// MAC_SIZE); }` — the fixed-width array face of the C pointer ctor.
    pub fn new(ma: &[u8; MAC_SIZE]) -> Self {
        Self { mac_addr: *ma } // h :128 memcpy
    }
}

/// h :138-:142 `struct HashMac { uint64_t operator()(const MacKey& mk)
/// const { return snort::hash_mac(mk.mac_addr); } }` — the functor face.
/// The LANDED port hash_mac (hash/hash_key_operations.rs :171-:177) is the
/// hash engine; ground cc :150-:151 pins `hash_mac({A1..A6}) ==
/// 0xA1A2A3A4A5A6`.
#[derive(Clone, Copy, Default)]
pub struct HashMac;

impl HashMac {
    /// h :140-:141 operator() face.
    pub fn hash(&self, mk: &MacKey) -> u64 {
        hash_mac(&mk.mac_addr) // h :141 snort::hash_mac(mk.mac_addr)
    }
}

/// HashMac folded into the std Hash trait so MacKey can ride HashMap /
/// LruCacheShared (whose K bound is `Eq + Hash + Clone`,
/// hash/lru_cache_shared.rs :58). The streamed value is the SAME u64 the
/// ground functor returns — the house write_u64-of-the-composite precedent
/// (the framework RSS lease module's DedupKey, :425-:429 — cited by role +
/// line; the joined filename token is landmine-pinned by
/// tests/act_parity_test.rs and this file must not join the occupant set;
/// framework/mpse_batch.rs :107-:124 MpseBatchKey).
impl Hash for MacKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(hash_mac(&self.mac_addr)); // h :141
    }
}

/// h :144 `typedef LruCacheSharedMemcap<MacKey, HostTrackerMac, HashMac>
/// HostCacheMac;` — landed as an alias over the REAL ported substrate
/// (hash/lru_cache_shared.rs — measured: find_else_create :149-:171,
/// get_all_data :215-:223 MRU-first, green tests/lru_cache_shared_test.rs;
/// the campaign census path src/memory/ was WRONG, the module lives in
/// src/hash/). The C Memcap layer (host_tracker/host_cache.h :69-:89) adds
/// mem_size/print_config/reload_resize over LruCacheShared; the port
/// substrate already carries mem_size() (lru_cache_shared.rs :86-:88, with
/// its own documented item-count deviation) — the alias rides it as-is.
/// The HashMac functor param folds into the MacKey Hash impl (above); the
/// C++ template's Hash/Eq/Purgatory params have no Rust bound face.
pub type HostCacheMac = LruCacheShared<MacKey, HostTrackerMac>;

thread_local! {
    /// rna_pnd.cc :62 `static THREAD_LOCAL HostCacheMac*
    /// local_mac_cache_ptr = nullptr;` — the cache pointer seat. Raw-pointer
    /// seat per the rna_config.rs :14-:19 house raw-seam posture; the
    /// thread_local rides the packet_time.rs :36-:38 seat precedent.
    static LOCAL_MAC_CACHE_PTR: Cell<*mut HostCacheMac> =
        const { Cell::new(std::ptr::null_mut()) };
}

/// h :146 `extern HostCacheMac* get_host_cache_mac();` — DEFINITION site
/// rna_pnd.cc :65-:68 (`return local_mac_cache_ptr;`). The seat lands here
/// beside its declaration in rna_mac_cache.h (cross-file cite: the rna_pnd
/// unit must NOT re-land it).
pub fn get_host_cache_mac() -> *mut HostCacheMac {
    LOCAL_MAC_CACHE_PTR.with(|c| c.get()) // rna_pnd.cc :67
}

/// rna_pnd.cc :70-:73 `void set_host_cache_mac(HostCacheMac* mac_host) {
/// local_mac_cache_ptr = mac_host; }` — the setter companion face (lands
/// with the getter seat so the pointer is settable; cited cross-file).
pub fn set_host_cache_mac(mac_host: *mut HostCacheMac) {
    LOCAL_MAC_CACHE_PTR.with(|c| c.set(mac_host)); // rna_pnd.cc :72
}