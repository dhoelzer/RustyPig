//! `host_tracker/host_tracker.h` (524 L, md5 `559a68565f43275b79b17cf10366971c`)
//! + `host_tracker/host_tracker.cc` (1405 L, md5 `ce10485e6188da6f2df6c8ad72aed4a3`).
//!
//! U1 of the host_tracker substrate campaign: the DATA STRUCTS + consts of
//! ground h:49-193. The `HostTracker` CLASS itself (h:202-519) and its lock
//! logic land in a LATER unit — this file lands the dependency-light data
//! foundation the class + the walled rna faces build on.
//!
//! Ground: `/opt/data/snort3-src/src/host_tracker/host_tracker.h` (READ-ONLY).
//!
//! WIRING NOTE (measured): before this landing, `src/host_tracker/mod.rs` did
//! NOT declare `pub mod host_tracker;` — the 15 L stub (`pub struct HostTracker`)
//! was an ORPHAN (never compiled; zero external references, grep-verified). The
//! wiring line rides this landing; the stub struct is REMOVED (the HostTracker
//! class seat is documented below as a later unit).
//!
//! FACES LANDED (ground cites re-measured 2026-12-25 at HEAD 22231bc5):
//!   - INFO_SIZE (h:49 `#define INFO_SIZE 32`)
//!   - MAC_SIZE (h:50 `#define MAC_SIZE 6`) — REUSED, see dev 3
//!   - zero_mac (h:51 `extern const uint8_t zero_mac[MAC_SIZE];` decl;
//!     cc:46 `const uint8_t snort::zero_mac[MAC_SIZE] = {0,0,0,0,0,0};` def)
//!   - Port (main/snort_types.h:29 `typedef uint16_t Port;`) — LOCAL seat, dev 8
//!   - HostMac (h:53-66) — field order ttl/mac/primary/last_seen PRESERVED
//!     (h:62 comment: "the type and order below should match logger's
//!     serialization"); default ctor (zeroed, h:55-56) + (ttl, mac, primary,
//!     last_seen) ctor (h:58-59)
//!   - HostApplicationInfo (h:68-78) + ctor (ver, ven) cc:1196-1209
//!   - Payload_t / PayloadVector typedefs (h:81-82)
//!   - HostApplication (h:84-135) — ctor h:87-89, copy-ctor h:90-93,
//!     operator= h:95-111 (copy-ctor QUIRK, dev 5)
//!   - HostClient (h:137-156) — ctor cc:1074-1081; operator== (h:147-150)
//!     compares ONLY id+service (QUIRK ported EXACTLY, dev 9)
//!   - DeviceFingerprint (h:158-165) — ctor cc:1036-1043
//!   - HostType (h:167-174 `enum HostType : std::uint32_t`) — REUSED, dev 3
//!   - HostMac_t (h:176-193 `class HostMac_t : public HostMac`) — composition
//!     fold, dev 4
//!
//! DEVIATIONS (CITED-DEV):
//!   1. char[INFO_SIZE] fields ride `[u8; INFO_SIZE]` (not `[i8; 32]`): ground
//!      `char vendor[32] = {'\0'}` + strncpy + NUL-term is BYTE-level
//!      serialization; u8 is the faithful byte face on the house LE target
//!      (normalize/norm.rs:15 `[u8; 32]` precedent). The signedness of C
//!      `char` is irrelevant to the stored bytes. A `set_info_str` helper
//!      mirrors the ground strncpy+null-guard+NUL-term idiom (dev 7).
//!   2. HostCacheAllocIp allocator typedefs (h:80 HostAppInfoAllocator;
//!      h:198-200 HostAppAllocator/HostClientAllocator/HostDeviceFpAllocator)
//!      NOT landed — the `info`/`payloads` vectors ride plain `Vec` (C47 dev 2
//!      precedent: rna_mac_cache.rs — Rust Vec has no allocator template
//!      face; the landed cache_allocator.rs placeholders are the house seat).
//!   3. MAC_SIZE + HostType are REUSED via `pub use` from
//!      network_inspectors/rna/rna_mac_cache.rs (the C47-landed local seats:
//!      MAC_SIZE rna_mac_cache.rs:87, HostType rna_mac_cache.rs:96-107 — both
//!      cite host_tracker.h and carry the ground values VERBATIM, pinned by
//!      tests/rna_mac_cache_parity_test.rs). Single home, NO conflicting
//!      second home; `host_tracker::host_tracker::{MAC_SIZE, HostType}`
//!      resolve through the re-export. Ground wins on values (both 6 / 0-4).
//!   4. HostMac_t: ground INHERITANCE (h:176 `: public HostMac`) is not
//!      available in Rust — folded to COMPOSITION (`inner: HostMac` +
//!      `visibility`). `.inner` maps the base-class slice (cc:215
//!      `static_cast<HostMac>(ahm)`); derived Clone/assignment == ground
//!      operator= (h:182-189, copies ttl/primary/last_seen/visibility/mac —
//!      exactly the composed fields). Composition chosen over a flat duplicate
//!      (MEASURE: no field duplication, single source of truth for HostMac
//!      layout, the base slice is a natural field borrow).
//!   5. HostApplication copy-ctor QUIRK (h:90-93): the ground copy-CTOR init
//!      list drops `user`/`user_login`/`banner_updated` (they fall to NSDMI
//!      defaults {'\0'}/0/false), while operator= (h:95-111) copies ALL fields
//!      including those three. Rust's `Clone` must unify the two faces; it
//!      picks the operator= (FULL-copy) face because cc:542 `local_ha = *ha`
//!      — the only EXPLICIT copy site in the ground .cc — uses operator=.
//!      DOCUMENTED: a later unit porting a by-value vector copy (h:424
//!      get_services) must know ground's copy-ctor face drops those fields.
//!   6. `visibility` fields: ground PRIVATE + `friend class HostTracker`
//!      (Info h:76-77; Application h:131-133, UT-guarded public; Client
//!      h:154-155). Rust has no friend; the fields ride `pub` — the later
//!      HostTracker class + the walled rna faces need access, and ground's
//!      UNIT_TEST face ALREADY publishes Application::visibility (h:129-131).
//!   7. The ground strncpy idiom (`if (p) { strncpy(dst, p, INFO_SIZE);
//!      dst[INFO_SIZE-1] = '\0'; }`) rides the LANDED `snort_strncpy`
//!      (utils/util_cstring.rs:45 — exact strncpy semantics: copy
//!      min(len, size-1), NUL-pad the rest, guarantee dst[size-1]=0) behind
//!      the `set_info_str` helper (null-guard folded to `Option<&str>`).
//!   8. `Port` (main/snort_types.h:29 `typedef uint16_t Port;`) has NO port
//!      home yet (grep-verified: zero `pub type Port` in src/) — rides a LOCAL
//!      seat with the wall cited (network_inspectors/appid/detector_plugins/
//!      ssh_patterns.rs:47 local-AppId-seat precedent).
//!   9. HostClient operator== (h:147-150 `return id == c.id and service ==
//!      c.service;`) compares ONLY id+service — NOT version/payloads/
//!      num_visible_payloads/visibility. Ported EXACTLY as a manual
//!      `PartialEq` (NOT a derived field-wise eq, which would be WRONG).
//!  10. The `HostTracker` CLASS (h:202-519: the macs/services/clients caches,
//!      the lock, find_or_add_*, add_service, etc.) is a LATER unit. The
//!      removed stub's name seat is documented here; no placeholder struct is
//!      kept (grep-verified: zero external references to the stub).

use crate::framework::codec::ip_protocol::{IpProtocol, PROTO_NOT_SET};
use crate::network_inspectors::appid::appid_session_api::APP_ID_NONE;
use crate::network_inspectors::appid::application_ids::AppId;
use crate::utils::util_cstring::snort_strncpy;

// Dev 3: MAC_SIZE (h:50) + HostType (h:167-174) REUSED from the C47-landed
// rna_mac_cache seats (single home; the re-export makes
// `host_tracker::host_tracker::{MAC_SIZE, HostType}` resolve). Ground values
// are verbatim there (MAC_SIZE=6; Host=0/Router=1/Bridge=2/Nat=3/Lb=4).
pub use crate::network_inspectors::rna::rna_mac_cache::{HostType, MAC_SIZE};

/// h:49 `#define INFO_SIZE 32` — the width of every char[32] info field
/// (vendor/version/user/device). No pre-existing port home (grep-verified).
pub const INFO_SIZE: usize = 32;

/// main/snort_types.h:29 `typedef uint16_t Port;` — LOCAL seat (dev 8): no
/// `pub type Port` home exists in the port yet (grep-verified).
pub type Port = u16;

/// h:51 `extern const uint8_t zero_mac[MAC_SIZE];` (decl) + cc:46
/// `const uint8_t snort::zero_mac[MAC_SIZE] = {0, 0, 0, 0, 0, 0};` (def).
/// No pre-existing port home (grep-verified).
pub const ZERO_MAC: [u8; MAC_SIZE] = [0; MAC_SIZE];

/// Dev 7: the ground strncpy+null-guard+NUL-term idiom. `src` is the C
/// `const char*` face folded to `Option<&str>` (None == null ptr == buffer
/// left untouched). Rides the LANDED `snort_strncpy`
/// (utils/util_cstring.rs:45): copies min(len, INFO_SIZE-1) bytes, NUL-pads
/// the remainder, guarantees dst[INFO_SIZE-1] = 0 — exactly ground's
/// `strncpy(dst, p, INFO_SIZE); dst[INFO_SIZE-1] = '\0';`.
pub fn set_info_str(dst: &mut [u8; INFO_SIZE], src: Option<&str>) {
    if let Some(s) = src {
        // ground ignores strncpy's return; the NUL-term is the contract.
        let _ = snort_strncpy(dst, s.as_bytes(), INFO_SIZE);
    }
}

/// h:53-66 `struct HostMac` — the per-MAC tracker row. FIELD ORDER
/// ttl/mac/primary/last_seen is PRESERVED verbatim (h:62 comment: "the type
/// and order below should match logger's serialization").
///
/// No ground operator== (none derived — ground-faithful; a later unit adds
/// one if the macs cache needs key equality).
#[derive(Debug, Clone, Copy)]
pub struct HostMac {
    /// h:63 `uint8_t ttl;`
    pub ttl: u8,
    /// h:64 `uint8_t mac[MAC_SIZE];`
    pub mac: [u8; MAC_SIZE],
    /// h:65 `uint8_t primary;`
    pub primary: u8,
    /// h:66 `uint32_t last_seen;`
    pub last_seen: u32,
}

impl Default for HostMac {
    /// h:55-56 `HostMac() : ttl(0), primary(0), last_seen(0)
    /// { memset(mac, 0, MAC_SIZE); }` — every field zeroed.
    fn default() -> Self {
        Self {
            ttl: 0,
            mac: [0; MAC_SIZE],
            primary: 0,
            last_seen: 0,
        }
    }
}

impl HostMac {
    /// h:58-59 `HostMac(uint8_t p_ttl, const uint8_t* p_mac, uint8_t p_primary,
    /// uint32_t p_last_seen) : ttl(p_ttl), primary(p_primary),
    /// last_seen(p_last_seen) { memcpy(mac, p_mac, MAC_SIZE); }` — the
    /// fixed-width array face of the C pointer ctor (rna_mac_cache.rs:397
    /// MacKey::new precedent).
    pub fn new(p_ttl: u8, p_mac: &[u8; MAC_SIZE], p_primary: u8, p_last_seen: u32) -> Self {
        Self {
            ttl: p_ttl,
            mac: *p_mac, // h:59 memcpy(mac, p_mac, MAC_SIZE)
            primary: p_primary,
            last_seen: p_last_seen,
        }
    }
}

/// h:68-78 `struct HostApplicationInfo` — the app vendor/version row.
/// char[32] fields ride `[u8; INFO_SIZE]` (dev 1). `visibility` is ground
/// PRIVATE + friend (h:76-77); rides `pub` (dev 6).
#[derive(Debug, Clone, Copy)]
pub struct HostApplicationInfo {
    /// h:72 `char vendor[INFO_SIZE] = { '\0' };`
    pub vendor: [u8; INFO_SIZE],
    /// h:73 `char version[INFO_SIZE] = { '\0' };`
    pub version: [u8; INFO_SIZE],
    /// h:77 `bool visibility = true;` (ground private + friend HostTracker;
    /// dev 6)
    pub visibility: bool,
}

impl Default for HostApplicationInfo {
    /// h:70 `HostApplicationInfo() = default;` — the NSDMI face: vendor/
    /// version zeroed (`= {'\0'}`), visibility true (h:77).
    fn default() -> Self {
        Self {
            vendor: [0; INFO_SIZE],
            version: [0; INFO_SIZE],
            visibility: true,
        }
    }
}

impl HostApplicationInfo {
    /// h:71 decl + cc:1196-1209 body `HostApplicationInfo(const char *ver,
    /// const char *ven)`: `if (ver) { strncpy(version, ver, INFO_SIZE);
    /// version[INFO_SIZE-1] = '\0'; } if (ven) { strncpy(vendor, ven,
    /// INFO_SIZE); vendor[INFO_SIZE-1] = '\0'; }`. NOTE the arg order
    /// (ver, ven) maps version/vendor respectively (cc:1198-1207); the null
    /// guards ride `Option` (dev 7).
    pub fn new(ver: Option<&str>, ven: Option<&str>) -> Self {
        let mut s = Self::default();
        set_info_str(&mut s.version, ver); // cc:1199
        set_info_str(&mut s.vendor, ven); // cc:1204
        s
    }
}

/// h:81 `typedef std::pair<AppId, bool> Payload_t;` — the (appid, visible)
/// pair. Rust tuple face; the `_t` suffix rides house camelCase (the ground
/// name is cited here).
pub type PayloadT = (AppId, bool);

/// h:82 `typedef std::vector<Payload_t, HostCacheAllocIp<Payload_t>>
/// PayloadVector;` — plain `Vec` (dev 2: the HostCacheAllocIp allocator is
/// NOT landed; C47 dev 2 precedent).
pub type PayloadVector = Vec<PayloadT>;

/// h:84-135 `struct HostApplication` — the per-(port,proto,appid) service row.
/// char[32] `user` rides `[u8; INFO_SIZE]` (dev 1). `info`/`payloads` ride
/// plain `Vec` (dev 2). `visibility` is ground PRIVATE-unless-UT (h:131-133);
/// rides `pub` (dev 6).
///
/// Derives `Clone` (dev 5): the FULL-copy face == ground operator= (h:95-111).
/// The ground copy-CTOR (h:90-93) drops user/user_login/banner_updated — see
/// dev 5 for the unification choice + the later-unit caveat. No ground
/// operator== (none derived).
#[derive(Debug, Clone)]
pub struct HostApplication {
    /// h:113 `Port port = 0;`
    pub port: Port,
    /// h:114 `IpProtocol proto = IpProtocol::PROTO_NOT_SET;` (= 255)
    pub proto: IpProtocol,
    /// h:115 `AppId appid = APP_ID_NONE;`
    pub appid: AppId,
    /// h:116 `bool inferred_appid = false;`
    pub inferred_appid: bool,
    /// h:117 `uint32_t hits = 0;`
    pub hits: u32,
    /// h:118 `uint32_t last_seen = 0;`
    pub last_seen: u32,
    /// h:119 `char user[INFO_SIZE] = { '\0' };`
    pub user: [u8; INFO_SIZE],
    /// h:120 `uint8_t user_login = 0;`
    pub user_login: u8,
    /// h:121 `bool banner_updated = false;`
    pub banner_updated: bool,
    /// h:122 `size_t num_visible_payloads = 0;`
    pub num_visible_payloads: usize,
    /// h:124 `std::vector<HostApplicationInfo, HostAppInfoAllocator> info;`
    /// (plain Vec, dev 2)
    pub info: Vec<HostApplicationInfo>,
    /// h:125 `PayloadVector payloads;` (plain Vec, dev 2)
    pub payloads: PayloadVector,
    /// h:132 `bool visibility = true;` (ground private-unless-UT h:131-133;
    /// dev 6)
    pub visibility: bool,
}

impl Default for HostApplication {
    /// h:86 `HostApplication() = default;` — the NSDMI face (h:113-132
    /// defaults, verbatim).
    fn default() -> Self {
        Self {
            port: 0,
            proto: PROTO_NOT_SET,
            appid: APP_ID_NONE,
            inferred_appid: false,
            hits: 0,
            last_seen: 0,
            user: [0; INFO_SIZE],
            user_login: 0,
            banner_updated: false,
            num_visible_payloads: 0,
            info: Vec::new(),
            payloads: Vec::new(),
            visibility: true,
        }
    }
}

impl HostApplication {
    /// h:87-89 ctor `HostApplication(Port pt, IpProtocol pr, AppId ap,
    /// bool in, uint32_t ht = 0, uint32_t ls = 0, bool banner = false) :
    /// port(pt), proto(pr), appid(ap), inferred_appid(in), hits(ht),
    /// last_seen(ls), banner_updated(banner) { }`. The ground DEFAULTED args
    /// (ht=0, ls=0, banner=false) ride the NSDMI defaults via
    /// `..Self::default()`; the C `in` param rides `inferred_appid` (`in` is
    /// a Rust keyword). cc:376/611 call this face
    /// (`services.emplace_back(port, proto, appid, inferred_appid)`).
    pub fn new(pt: Port, pr: IpProtocol, ap: AppId, inferred_appid: bool) -> Self {
        Self {
            port: pt,
            proto: pr,
            appid: ap,
            inferred_appid,
            ..Self::default()
        }
    }
}

/// h:137-156 `struct HostClient` — the per-client row. char[32] `version`
/// rides `[u8; INFO_SIZE]` (dev 1). `payloads` rides plain `Vec` (dev 2).
/// `visibility` is ground PRIVATE + friend (h:154-155); rides `pub` (dev 6).
///
/// `PartialEq` is MANUAL on id+service ONLY (dev 9 — the ground operator==
/// quirk; a derived field-wise eq would be WRONG). No ground operator< /
/// Ord (none derived).
#[derive(Debug, Clone)]
pub struct HostClient {
    /// h:141 `AppId id = APP_ID_NONE;`
    pub id: AppId,
    /// h:142 `char version[INFO_SIZE] = { '\0' };`
    pub version: [u8; INFO_SIZE],
    /// h:143 `AppId service = APP_ID_NONE;`
    pub service: AppId,
    /// h:144 `PayloadVector payloads;` (plain Vec, dev 2)
    pub payloads: PayloadVector,
    /// h:145 `size_t num_visible_payloads = 0;`
    pub num_visible_payloads: usize,
    /// h:155 `bool visibility = true;` (ground private + friend; dev 6)
    pub visibility: bool,
}

/// h:147-150 `bool operator==(const HostClient& c) const { return id == c.id
/// and service == c.service; }` — compares ONLY id+service, NOT
/// version/payloads/num_visible_payloads/visibility (dev 9, ported EXACTLY).
impl PartialEq for HostClient {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && self.service == other.service
    }
}

impl Default for HostClient {
    /// h:139 `HostClient() = default;` — the NSDMI face (h:141-155 defaults,
    /// verbatim).
    fn default() -> Self {
        Self {
            id: APP_ID_NONE,
            version: [0; INFO_SIZE],
            service: APP_ID_NONE,
            payloads: Vec::new(),
            num_visible_payloads: 0,
            visibility: true,
        }
    }
}

impl HostClient {
    /// h:140 decl + cc:1074-1081 body `HostClient(AppId clientid, const char
    /// *ver, AppId ser) : id(clientid), service(ser) { if (ver) { strncpy
    /// (version, ver, INFO_SIZE); version[INFO_SIZE-1] = '\0'; } }`. The null
    /// guard rides `Option` (dev 7).
    pub fn new(clientid: AppId, ver: Option<&str>, ser: AppId) -> Self {
        let mut s = Self::default();
        s.id = clientid; // cc:1075 id(clientid)
        s.service = ser; // cc:1075 service(ser)
        set_info_str(&mut s.version, ver); // cc:1077-1080
        s
    }
}

/// h:158-165 `struct DeviceFingerprint` — the UA device-fingerprint row.
/// char[32] `device` rides `[u8; INFO_SIZE]` (dev 1). Ground has NO default
/// ctor (only the 4-arg ctor below), so no `Default` impl. No ground
/// operator== (none derived).
#[derive(Debug, Clone, Copy)]
pub struct DeviceFingerprint {
    /// h:161 `uint32_t fpid;`
    pub fpid: u32,
    /// h:162 `uint32_t fp_type;`
    pub fp_type: u32,
    /// h:163 `bool jail_broken;`
    pub jail_broken: bool,
    /// h:164 `char device[INFO_SIZE] = { '\0' };`
    pub device: [u8; INFO_SIZE],
}

impl DeviceFingerprint {
    /// h:160 decl + cc:1036-1043 body `DeviceFingerprint(uint32_t id,
    /// uint32_t type, bool jb, const char* dev) : fpid(id), fp_type(type),
    /// jail_broken(jb) { if (dev) { strncpy(device, dev, INFO_SIZE);
    /// device[INFO_SIZE-1] = '\0'; } }`. The null guard rides `Option`
    /// (dev 7).
    pub fn new(id: u32, fp_type: u32, jail_broken: bool, dev: Option<&str>) -> Self {
        let mut s = Self {
            fpid: id,
            fp_type,
            jail_broken,
            device: [0; INFO_SIZE], // h:164 NSDMI {'\0'}
        };
        set_info_str(&mut s.device, dev); // cc:1040-1042
        s
    }
}

// HostType (h:167-174 `enum HostType : std::uint32_t` — HOST_TYPE_HOST=0,
// HOST_TYPE_ROUTER=1, HOST_TYPE_BRIDGE=2, HOST_TYPE_NAT=3, HOST_TYPE_LB=4)
// is REUSED via the `pub use` above (dev 3): the C47-landed
// rna_mac_cache.rs:96-107 seat carries the ground values VERBATIM
// (`#[repr(u32)]`, Host=0/Router=1/Bridge=2/Nat=3/Lb=4), pinned by
// tests/rna_mac_cache_parity_test.rs. Single home, no conflicting second
// home.

/// h:176-193 `class HostMac_t : public HostMac` — HostMac + visibility.
/// Ground INHERITANCE folded to COMPOSITION (dev 4): `inner: HostMac` +
/// `visibility`. `.inner` maps the base-class slice (cc:215
/// `static_cast<HostMac>(ahm)`); derived Clone/assignment == ground
/// operator= (h:182-189, copies ttl/primary/last_seen/visibility/mac —
/// exactly the composed fields). No ground operator== (none derived).
///
/// The `_t` name is ground-faithful (sfrt_flat.rs:174 `tuple_flat_t`
/// precedent: ground-faithful C typedef names preserved under an allow).
#[allow(non_camel_case_types)] // ground-faithful C typedef name, h:176
#[derive(Debug, Clone, Copy)]
pub struct HostMac_t {
    /// the base `HostMac` slice (h:176 `: public HostMac`; dev 4 composition)
    pub inner: HostMac,
    /// h:192 `bool visibility = true;`
    pub visibility: bool,
}

impl HostMac_t {
    /// h:179-180 ctor `HostMac_t(uint8_t p_ttl, const uint8_t* p_mac,
    /// uint8_t p_primary, uint32_t p_last_seen) : HostMac(p_ttl, p_mac,
    /// p_primary, p_last_seen) {}` — delegates to the base ctor; `visibility`
    /// rides its h:192 NSDMI default (true).
    pub fn new(p_ttl: u8, p_mac: &[u8; MAC_SIZE], p_primary: u8, p_last_seen: u32) -> Self {
        Self {
            inner: HostMac::new(p_ttl, p_mac, p_primary, p_last_seen),
            visibility: true, // h:192 NSDMI
        }
    }
}

// ===========================================================================
// U2 — the `HostTracker` CLASS CORE (ground h:202-519 + the .cc method
// bodies MEASURED at HEAD 4ae3f558). This is the lock-bearing state
// container the walled rna faces (rna_pnd.cc / rna_app_discovery.cc) build
// on. The U1 data structs above are UNCHANGED; the class lands on top.
//
// LOCK POSTURE (dev B, measured): ground carries TWO mutexes —
//   h:448 `mutable std::mutex host_tracker_lock;` guards EVERY private
//        field EXCEPT flows;
//   h:449 `mutable std::mutex flows_lock;` guards ONLY `flows` (h:472).
// Every ground method takes `std::lock_guard<std::mutex>` per call (the
// cc bodies measured: cc:58/65/71/93/119/207/224/246/270/297). The Rust
// face reproduces that exactly: the host_tracker_lock payload rides ONE
// `Mutex<HostTrackerState>` (`inner`), and flows_lock rides a SEPARATE
// `Mutex<Vec<*mut c_void>>` (`flows_lock`) — two mutexes, two guards, as
// ground. Poison recovery rides the house face
// `unwrap_or_else(|e| e.into_inner())` (the C47 rna_mac_cache.rs:201-204
// `mac_state_lock` seat; 100+ src occupants of that exact face).
// ===========================================================================

use std::collections::BTreeSet;
use std::os::raw::c_void;
use std::sync::Mutex;

use crate::host_tracker::cache_interface::CacheInterface;
use crate::network_inspectors::rna::rna_mac_cache::VlanTagHdr;
use crate::time::packet_time::packet_time;

/// The host_tracker_lock-guarded private state (ground h:450-488 — every
/// field below sits behind `mutable std::mutex host_tracker_lock` h:448).
/// `flows` (h:472) is NOT here: it rides the separate flows_lock (dev B).
///
/// `#[allow(dead_code)]`: several fields (services/clients/fpids/ua_fps/
/// device_name/hardware/priority_*/vlan_*/ip_ttl/nat_*/visibility/
/// cache_idx/num_visible_services/num_visible_clients/cache_interface)
/// have NO reader/writer in THIS unit — their method groups are a LATER
/// unit (services/clients/fingerprints = U3, cite dev-10 below; vlan/nat/
/// visibility/cache_interface = later). The fields land NOW as empty/zero
/// seats (brief scope A) so the container shape is complete; the house
/// structural-port precedent is loggers/alert_json.rs:2.
#[allow(dead_code)]
struct HostTrackerState {
    /// h:450 `uint8_t hops = ~0;` — hops from the snort inspector (~0 == 255)
    hops: u8,
    /// h:451 `uint32_t last_seen;` — the last time this host was seen
    /// (ctor cc:52 seeds it from packet_time()).
    last_seen: u32,
    /// h:452 `uint32_t last_event = ~0;` — the last time an event was generated
    last_event: u32,
    /// h:455 `std::list<HostMac_t, HostCacheAllocIp<HostMac_t>> macs;` —
    /// Vec substitution (dev 11 below): the ground LIST face guarantees
    /// iterator validity on insertion; the Rust face rides `Vec` (C47 dev 2
    /// precedent — no allocator template face; the landed method bodies
    /// hold no iterator across a mutation, so Vec + index is faithful).
    macs: Vec<HostMac_t>,
    /// h:456 `std::vector<NetProto_t, HostCacheAllocIp<NetProto_t>>
    /// network_protos;` — NetProto_t = h:206 `std::pair<uint16_t, bool>`.
    network_protos: Vec<(u16, bool)>,
    /// h:457 `std::vector<XProto_t, ...> xport_protos;` — XProto_t = h:207
    /// `std::pair<uint8_t, bool>`.
    xport_protos: Vec<(u8, bool)>,
    /// h:458 `std::vector<HostApplication, HostAppAllocator> services;`
    /// — service/application tracking (U3 method group, deferred; dev-10).
    services: Vec<HostApplication>,
    /// h:459 `std::vector<HostClient, HostClientAllocator> clients;`
    /// — client tracking (U3 method group, deferred; dev-10).
    clients: Vec<HostClient>,
    /// h:460 `std::set<uint32_t, std::less<uint32_t>, HostCacheAllocIp<...>>
    /// tcp_fpids;` — ordered set face (std::set == BTreeSet; the allocator
    /// is NOT landed, dev 2). U3 method group (deferred; dev-10).
    tcp_fpids: BTreeSet<u32>,
    /// h:461 `udp_fpids` (set face, U3 deferred)
    udp_fpids: BTreeSet<u32>,
    /// h:462 `smb_fpids` (set face, U3 deferred)
    smb_fpids: BTreeSet<u32>,
    /// h:463 `cpe_fpids` (set face, U3 deferred)
    cpe_fpids: BTreeSet<u32>,
    /// h:464 `deviceinfo_fpids` (set face, U3 deferred)
    deviceinfo_fpids: BTreeSet<u32>,
    /// h:465 `std::vector<DeviceFingerprint, HostDeviceFpAllocator> ua_fps;`
    /// — UA fingerprints (U3 method group, deferred; dev-10).
    ua_fps: Vec<DeviceFingerprint>,
    /// h:466 `std::string device_name;`
    device_name: String,
    /// h:467 `std::string hardware;`
    hardware: String,
    /// h:468 `bool priority_device_name = false;`
    priority_device_name: bool,
    /// h:469 `bool priority_hardware = false;`
    priority_hardware: bool,
    /// h:474 `bool vlan_tag_present = false;`
    vlan_tag_present: bool,
    /// h:475 `vlan::VlanTagHdr vlan_tag = {};` — REUSE the minimal local
    /// landing rna_mac_cache.rs:113 (brief dependency home; NOT re-declared).
    vlan_tag: VlanTagHdr,
    /// h:476 `HostType host_type = HOST_TYPE_HOST;` — REUSE the U1
    /// `pub use` re-export (dev 3; rna_mac_cache.rs:96-107 seat).
    host_type: HostType,
    /// h:477 `uint8_t ip_ttl = 0;`
    ip_ttl: u8,
    /// h:478 `uint32_t nat_count = 0;`
    nat_count: u32,
    /// h:479 `uint32_t nat_count_start;` — the time nat counting starts
    /// (ctor cc:52 seeds it from packet_time()).
    nat_count_start: u32,
    /// h:481 `size_t visibility;` — ctor cc:53 seeds from
    /// host_cache.get_valid_id(0); substituted 0 (host_cache = later unit,
    /// dev-10 below).
    visibility: usize,
    /// h:482 `uint8_t cache_idx = 0;`
    cache_idx: u8,
    /// h:484 `uint32_t num_visible_services = 0;`
    num_visible_services: u32,
    /// h:485 `uint32_t num_visible_clients = 0;`
    num_visible_clients: u32,
    /// h:486 `uint32_t num_visible_macs = 0;`
    num_visible_macs: u32,
    /// h:488 `CacheInterface * cache_interface = nullptr;` — STUB raw seat
    /// (LATER unit; the walled faces' cache wiring). Raw pointer, never
    /// dereferenced here (dev-10; C46 raw *mut seat precedent).
    cache_interface: *mut CacheInterface,
}

/// House lock posture for the host_tracker_lock payload: a poisoned lock
/// rides into_inner() so the guarded state stays usable (the C47
/// rna_mac_cache.rs:201-204 `mac_state_lock` seat — the token-scan law
/// forbids bare unwrap/expect; `unwrap_or_else(|e| e.into_inner())` is the
/// house-approved face). Returns the guard so callers mutate via `st.field`.
#[inline]
fn state_lock(inner: &Mutex<HostTrackerState>) -> std::sync::MutexGuard<'_, HostTrackerState> {
    inner.lock().unwrap_or_else(|e| e.into_inner())
}

/// ground h:202-522 `class SO_PUBLIC HostTracker` — the lock-bearing state
/// container. Copy/move are ground-deleted (h:509-513); the Rust face has
/// no Copy/Clone derive (HostTrackerState holds a Mutex), so the no-copy
/// face holds; move is fundamental in Rust and is NOT deletable without a
/// PhantomData trick (documented, not landed).
///
/// `#[allow(dead_code)]`: `flows_lock` has no landed reader/writer (the
/// add_flow/remove_flow/remove_flows methods cc:1127-1171 are a LATER unit
/// with the RNAFlow dependency; dev-10 below).
#[allow(dead_code)]
pub struct HostTracker {
    /// h:448 `mutable std::mutex host_tracker_lock;` — guards the whole
    /// HostTrackerState payload (every method locks; dev B).
    inner: Mutex<HostTrackerState>,
    /// h:449 `mutable std::mutex flows_lock;` — h:472
    /// `std::unordered_set<RNAFlow*> flows;` STUBBED: the seat rides
    /// `Vec<*mut c_void>` (RNAFlow is a LATER unit; brief scope A sanctions
    /// the stub; C46 raw *mut c_void seat precedent heap_interface.rs:99).
    /// add_flow/remove_flow/remove_flows (cc:1127-1171) are deferred
    /// (dev-10).
    flows_lock: Mutex<Vec<*mut c_void>>,
}

// Ground shares HostTracker across threads (it lives in the segmented LRU
// host cache, host_cache_segmented.h:406 `extern ... host_cache;`) while
// holding the raw CacheInterface* (h:488) and RNAFlow* (h:472) seats. The
// auto trait system marks HostTracker !Send/!Sync because of those raw
// pointers; the house precedent for an opaque raw-pointer seat is
// control/control_mgmt.rs:85-86 (`unsafe impl Send/Sync for SendPtr`) and
// C46 (heap_interface.rs:99). SAFETY: the raw seats are NEVER dereferenced
// by this crate's landed code (the cache_interface + flow method groups are
// deferred, dev-10), so they are opaque tokens; every mutable field is
// behind a Mutex and every accessor locks (host_tracker_lock via state_lock
// for state, flows_lock for flows) — exactly ground's two-mutex design
// (h:448-449). Sending/sharing HostTracker therefore only moves opaque
// tokens and synchronized state.
unsafe impl Send for HostTracker {}
unsafe impl Sync for HostTracker {}

impl HostTracker {
    /// cc:49-54 ctor `HostTracker::HostTracker()`:
    ///   `last_seen = nat_count_start = (uint32_t) packet_time();`  (cc:52)
    ///   `visibility = host_cache.get_valid_id(0);`                 (cc:53)
    /// The coverity[y2k38_safety] cast rides `as u32` (packet_time() is i64;
    /// the C `(uint32_t)` truncates to the low 32 bits — the C47
    /// rna_mac_cache.rs:212 ctor face). cc:53's `host_cache.get_valid_id(0)`
    /// is a LATER unit (host_cache_segmented.h:406 extern); substituted
    /// `visibility = 0` with this cite (brief scope C: "documented default
    /// with a cite"). The NSDMI defaults (h:450-488) are seeded verbatim.
    pub fn new() -> Self {
        let now = packet_time() as u32; // cc:52 (uint32_t) packet_time()
        Self {
            inner: Mutex::new(HostTrackerState {
                hops: u8::MAX,                  // h:450 `uint8_t hops = ~0;`
                last_seen: now,                 // cc:52
                last_event: u32::MAX,           // h:452 `uint32_t last_event = ~0;`
                macs: Vec::new(),               // h:455
                network_protos: Vec::new(),     // h:456
                xport_protos: Vec::new(),       // h:457
                services: Vec::new(),           // h:458 (U3)
                clients: Vec::new(),            // h:459 (U3)
                tcp_fpids: BTreeSet::new(),     // h:460
                udp_fpids: BTreeSet::new(),     // h:461
                smb_fpids: BTreeSet::new(),     // h:462
                cpe_fpids: BTreeSet::new(),     // h:463
                deviceinfo_fpids: BTreeSet::new(), // h:464
                ua_fps: Vec::new(),             // h:465
                device_name: String::new(),     // h:466
                hardware: String::new(),        // h:467
                priority_device_name: false,    // h:468
                priority_hardware: false,       // h:469
                vlan_tag_present: false,        // h:474
                vlan_tag: VlanTagHdr { vth_pri_cfi_vlan: 0, vth_proto: 0 }, // h:475 `= {}`
                host_type: HostType::Host,      // h:476 `= HOST_TYPE_HOST`
                ip_ttl: 0,                      // h:477
                nat_count: 0,                   // h:478
                nat_count_start: now,           // cc:52
                visibility: 0,                  // cc:53 substituted (host_cache later unit)
                cache_idx: 0,                   // h:482
                num_visible_services: 0,        // h:484
                num_visible_clients: 0,         // h:485
                num_visible_macs: 0,            // h:486
                cache_interface: std::ptr::null_mut(), // h:488 `= nullptr`
            }),
            flows_lock: Mutex::new(Vec::new()), // h:449/h:472 (stub seat)
        }
    }

    /// cc:56-61 `void HostTracker::update_last_seen()`:
    ///   `lock_guard<mutex> lck(host_tracker_lock);`
    ///   `last_seen = (uint32_t) packet_time();`   (the coverity y2k38 cast)
    pub fn update_last_seen(&self) {
        let mut st = state_lock(&self.inner); // cc:58 lock_guard
        st.last_seen = packet_time() as u32; // cc:60
    }

    /// h:212-216 `uint32_t get_last_seen() const` — lock + return last_seen.
    pub fn get_last_seen(&self) -> u32 {
        let st = state_lock(&self.inner); // h:214 lock_guard
        st.last_seen // h:215
    }

    /// cc:63-67 `void HostTracker::update_last_event(uint32_t time)`:
    ///   `last_event = time ? time : last_seen;`
    /// h:218 declares the default arg `time = 0`; Rust has no default args,
    /// so `time` is a required param (the default face = callers pass 0).
    pub fn update_last_event(&self, time: u32) {
        let mut st = state_lock(&self.inner); // cc:65 lock_guard
        st.last_event = if time != 0 { time } else { st.last_seen }; // cc:66
    }

    /// h:219-223 `uint32_t get_last_event() const` — lock + return last_event.
    pub fn get_last_event(&self) -> u32 {
        let st = state_lock(&self.inner); // h:221 lock_guard
        st.last_event // h:222
    }

    /// h:225-233 `std::vector<uint16_t> get_network_protos()`:
    ///   for each (proto, visible) in network_protos, if visible push proto.first.
    pub fn get_network_protos(&self) -> Vec<u16> {
        let mut out_protos = Vec::new(); // h:227
        let st = state_lock(&self.inner); // h:228 lock_guard
        for proto in st.network_protos.iter() {
            if proto.1 {
                // h:230-231 `if (proto.second) out_protos.emplace_back(proto.first);`
                out_protos.push(proto.0);
            }
        }
        out_protos // h:232
    }

    /// h:236-244 `std::vector<uint16_t> get_xport_protos()`: same filter over
    /// xport_protos; NOTE the ground return is vector<uint16_t> even though
    /// XProto_t.first is uint8_t — emplace_back widens (h:242), so the Rust
    /// face casts `as u16` to keep the return type faithful.
    pub fn get_xport_protos(&self) -> Vec<u16> {
        let mut out_protos = Vec::new(); // h:238
        let st = state_lock(&self.inner); // h:239 lock_guard
        for proto in st.xport_protos.iter() {
            if proto.1 {
                // h:241-242 `if (proto.second) out_protos.emplace_back(proto.first);`
                out_protos.push(proto.0 as u16);
            }
        }
        out_protos // h:243
    }

    /// h:246-250 `void set_host_type(HostType rht)` — lock + assign.
    pub fn set_host_type(&self, rht: HostType) {
        let mut st = state_lock(&self.inner); // h:248 lock_guard
        st.host_type = rht; // h:249
    }

    /// h:252-256 `HostType get_host_type() const` — lock + return.
    pub fn get_host_type(&self) -> HostType {
        let st = state_lock(&self.inner); // h:254 lock_guard
        st.host_type // h:255
    }

    /// h:258-262 `uint8_t get_hops()` — lock + return hops.
    pub fn get_hops(&self) -> u8 {
        let st = state_lock(&self.inner); // h:260 lock_guard
        st.hops // h:261
    }

    /// h:264-268 `void update_hops(uint8_t h)` — lock + assign.
    pub fn update_hops(&self, h: u8) {
        let mut st = state_lock(&self.inner); // h:266 lock_guard
        st.hops = h; // h:267
    }

    /// cc:69-89 `bool HostTracker::add_network_proto(const uint16_t type)`:
    /// scan network_protos; if a matching first is found, return its `second`
    /// flipped-to-true face (already-visible -> false; invisible -> set true,
    /// true); else emplace_back(type, true) -> true. Param `type` renamed
    /// `proto_type` (Rust keyword; the C47 rna_mac_cache.rs dev-9 precedent).
    pub fn add_network_proto(&self, proto_type: u16) -> bool {
        let mut st = state_lock(&self.inner); // cc:71 lock_guard
        for proto in st.network_protos.iter_mut() {
            if proto.0 == proto_type {
                if proto.1 {
                    return false; // cc:77-78 already visible
                }
                proto.1 = true; // cc:81
                return true; // cc:82
            }
        }
        st.network_protos.push((proto_type, true)); // cc:87 emplace_back(type, true)
        true // cc:88
    }

    /// cc:91-111 `bool HostTracker::add_xport_proto(const uint8_t type)`:
    /// the same proto-set add logic over xport_protos (u8 key). Param renamed
    /// `proto_type` (Rust keyword).
    pub fn add_xport_proto(&self, proto_type: u8) -> bool {
        let mut st = state_lock(&self.inner); // cc:93 lock_guard
        for proto in st.xport_protos.iter_mut() {
            if proto.0 == proto_type {
                if proto.1 {
                    return false; // cc:99-100 already visible
                }
                proto.1 = true; // cc:103
                return true; // cc:104
            }
        }
        st.xport_protos.push((proto_type, true)); // cc:109 emplace_back(type, true)
        true // cc:110
    }

    /// cc:113-159 `bool HostTracker::add_mac(const uint8_t* mac, uint8_t ttl,
    /// uint8_t primary)` — "Returns true if a new mac entry is added, false
    /// otherwise" (h:272). The MAC-tracking core the walled rna faces call.
    ///
    /// The ground null/zero guard (cc:115 `!mac or !memcmp(mac, zero_mac,
    /// MAC_SIZE)`) rides the Rust type system for the null face (a `&[u8;
    /// MAC_SIZE]` reference is never null) + an explicit ZERO_MAC compare for
    /// the zero face. The scan restructure (found/swap_idx indices, mutate
    /// after the loop) is semantically identical to ground's in-loop
    /// pointer: ground returns from inside the loop on a match (equivalent to
    /// break + post-loop handling) and breaks on the first invisible entry.
    pub fn add_mac(&self, mac: &[u8; MAC_SIZE], ttl: u8, primary: u8) -> bool {
        if *mac == ZERO_MAC {
            return false; // cc:115 zero_mac guard (null face rides the type system)
        }
        let mut st = state_lock(&self.inner); // cc:119 lock_guard

        let mut found: Option<usize> = None;
        let mut swap_idx: Option<usize> = None;
        for (i, hm_t) in st.macs.iter().enumerate() {
            if hm_t.inner.mac == *mac {
                found = Some(i); // cc:123 match
                break;
            }
            if swap_idx.is_none() && !hm_t.visibility {
                swap_idx = Some(i); // cc:137-140 first invisible swap candidate
                break;
            }
        }

        if let Some(i) = found {
            if st.macs[i].visibility {
                st.macs[i].inner.last_seen = st.last_seen; // cc:127
                return false; // cc:128 already visible
            }
            st.macs[i].visibility = true; // cc:131
            st.macs[i].inner.last_seen = st.last_seen; // cc:132
            st.num_visible_macs += 1; // cc:133
            return true; // cc:134
        }

        if let Some(i) = swap_idx {
            st.macs[i].inner.mac = *mac; // cc:146 memcpy(mac, ...)
            st.macs[i].inner.ttl = ttl; // cc:147
            st.macs[i].inner.primary = primary; // cc:148
            st.macs[i].visibility = true; // cc:149
            st.macs[i].inner.last_seen = st.last_seen; // cc:150
            st.num_visible_macs += 1; // cc:151
            return true; // cc:152
        }

        // cc:155 `macs.emplace_back(ttl, mac, primary, last_seen);` — the
        // member read is hoisted (Rust borrow face; ground reads the member
        // inline, same value, same order).
        let last_seen = st.last_seen;
        st.macs.push(HostMac_t::new(ttl, mac, primary, last_seen));
        st.num_visible_macs += 1; // cc:156
        true // cc:158
    }

    /// cc:241-261 `bool HostTracker::update_mac_ttl(const uint8_t* mac,
    /// uint8_t new_ttl)` — h:275 comment says "updated and decreased", but
    /// the MEASURED body RAISES: cc:251 `if (hm.ttl < new_ttl and
    /// hm.visibility) { hm.ttl = new_ttl; return true; }`. The code face is
    /// pinned here (a raise-only update); the twin test asserts the code, not
    /// the stale comment. Zero guard rides the type system + ZERO_MAC (cc:243).
    pub fn update_mac_ttl(&self, mac: &[u8; MAC_SIZE], new_ttl: u8) -> bool {
        if *mac == ZERO_MAC {
            return false; // cc:243 zero_mac guard
        }
        let mut st = state_lock(&self.inner); // cc:246 lock_guard
        for i in 0..st.macs.len() {
            if st.macs[i].inner.mac == *mac {
                if st.macs[i].inner.ttl < new_ttl && st.macs[i].visibility {
                    st.macs[i].inner.ttl = new_ttl; // cc:253 (RAISE face)
                    return true; // cc:254
                }
                return false; // cc:257 (not newer, or invisible)
            }
        }
        false // cc:260 no match
    }

    /// cc:263-293 `bool HostTracker::make_primary(const uint8_t* mac)` —
    /// "Returns true if we changed primary (false->true), false otherwise"
    /// (h:278). NOTE cc:285 `hm->last_seen = last_seen;` runs BEFORE the
    /// primary check, so a visible match refreshes last_seen even when it
    /// already is primary (which then returns false, cc:292). Zero guard +
    /// type-system null face (cc:265).
    pub fn make_primary(&self, mac: &[u8; MAC_SIZE]) -> bool {
        if *mac == ZERO_MAC {
            return false; // cc:265 zero_mac guard
        }
        let mut st = state_lock(&self.inner); // cc:270 lock_guard

        let mut found: Option<usize> = None;
        for (i, hm_iter) in st.macs.iter().enumerate() {
            if hm_iter.inner.mac == *mac {
                if !hm_iter.visibility {
                    return false; // cc:275-276 invisible match
                }
                found = Some(i);
                break; // cc:279
            }
        }
        let Some(i) = found else {
            return false; // cc:282-283 no match
        };

        st.macs[i].inner.last_seen = st.last_seen; // cc:285
        if st.macs[i].inner.primary == 0 {
            st.macs[i].inner.primary = 1; // cc:288 (C `= true` -> 1 for uint8_t)
            return true; // cc:289
        }
        false // cc:292 already primary
    }

    /// cc:295-309 `bool HostTracker::reset_hops_if_primary()` — "Returns true
    /// after resetting hops if there is a primary mac" (h:285). The first
    /// primary+visible mac wins; if hops is already 0 -> false, else hops=0
    /// -> true. Restructured to compute the predicate first (`.any(...)`)
    /// then mutate, so no mutation happens while st.macs is borrowed by the
    /// iterator (the action does not depend on WHICH primary mac, so
    /// first-vs-any is faithful).
    pub fn reset_hops_if_primary(&self) -> bool {
        let mut st = state_lock(&self.inner); // cc:297 lock_guard
        let has_primary = st
            .macs
            .iter()
            .any(|hm| hm.inner.primary != 0 && hm.visibility); // cc:300
        if !has_primary {
            return false; // cc:308 no primary+visible mac
        }
        if st.hops == 0 {
            return false; // cc:302-303 hops already 0
        }
        st.hops = 0; // cc:304
        true // cc:305
    }

    /// cc:202-220 `bool HostTracker::get_hostmac(const uint8_t* mac,
    /// HostMac& hm)` — "Returns true and copy of the matching HostMac, false
    /// if no match..." (h:288). cc:215 `hm = static_cast<HostMac>(ahm);` is
    /// the base-class slice -> the Rust face copies `ahm.inner` (the dev-4
    /// composition fold). Invisible match -> false (cc:212-213). Zero guard +
    /// type-system null face (cc:204).
    pub fn get_hostmac(&self, mac: &[u8; MAC_SIZE], hm: &mut HostMac) -> bool {
        if *mac == ZERO_MAC {
            return false; // cc:204 zero_mac guard
        }
        let st = state_lock(&self.inner); // cc:207 lock_guard
        for ahm in st.macs.iter() {
            if ahm.inner.mac == *mac {
                if !ahm.visibility {
                    return false; // cc:212-213
                }
                *hm = ahm.inner; // cc:215 static_cast<HostMac>(ahm) — base slice
                return true; // cc:216
            }
        }
        false // cc:219 no match
    }

    /// cc:222-239 `const uint8_t* HostTracker::get_last_seen_mac(uint8_t*
    /// mac_addr)` — the visible mac with the MAX last_seen. Ground returns a
    /// POINTER (into the macs list, or zero_mac when none); the Rust face
    /// copies the pointed-to bytes into the out-param AND returns them (the
    /// pointer face rides the later walled-unit adaptation; a copy is the
    /// safe dereference-equivalent). The ground nesting is preserved exactly:
    /// an entry becomes the new max only if (newer than current max) AND
    /// (visible) — cc:228-230.
    pub fn get_last_seen_mac(&self, mac_addr: &mut [u8; MAC_SIZE]) -> [u8; MAC_SIZE] {
        let st = state_lock(&self.inner); // cc:224 lock_guard
        let mut best: Option<&HostMac_t> = None; // cc:225 max_hm = nullptr
        for hm in st.macs.iter() {
            if best.map_or(true, |b| b.inner.last_seen < hm.inner.last_seen) && hm.visibility {
                // cc:228-230 `if (!max_hm or max_hm->last_seen < hm.last_seen)
                //               if (hm.visibility) max_hm = &hm;`
                best = Some(hm);
            }
        }
        match best {
            Some(hm) => {
                mac_addr.copy_from_slice(&hm.inner.mac); // cc:234 memcpy
                hm.inner.mac // cc:235 return mac_addr (the copied bytes)
            }
            None => {
                mac_addr.copy_from_slice(&ZERO_MAC); // cc:238 return zero_mac
                ZERO_MAC
            }
        }
    }
}

impl Default for HostTracker {
    /// The ground class has ONE ctor (cc:49-54; copy/move deleted h:509-513),
    /// so Default delegates to `new()` (the house C47 rna_mac_cache.rs:376
    /// new()+Default pairing).
    fn default() -> Self {
        Self::new()
    }
}

// ===========================================================================
// DOCUMENT-DEFERRED (LATER units) — the ground faces NOT landed here, with
// measured cites (host_tracker.cc / host_tracker.h at HEAD 4ae3f558):
//
//  - SERVICE / APPLICATION / CLIENT / FINGERPRINT method group (U3):
//    add_client_payload cc:399, add_service(cc:343, cc:450, cc:617),
//    clear_service cc:385, update_service_port cc:641, update_service_proto
//    cc:648, get_appid cc:490, get_service_count cc:507, update_service
//    cc:625, update_service_info cc:674, update_service_banner cc:736,
//    update_service_user cc:754, remove_inferred_services cc:791,
//    add_tcp_fingerprint cc:803, add_udp_fingerprint cc:810,
//    add_smb_fingerprint cc:832, add_deviceinfo_fingerprint cc:839,
//    add_ua_fingerprint cc:1046, add_cpe_os_hash cc:870,
//    get_deviceinfo_hardware cc:847, set_deviceinfo_hardware cc:853,
//    get_client_count cc:1068, find_or_add_client cc:1084,
//    add_payload cc:531, add_payload_no_lock cc:161,
//    find_service_no_lock/update_ha_no_lock/reset_service_info_no_lock/
//    find_and_add_service_no_lock/set_payload_visibility_no_lock (h:493-504).
//    The FIELDS (services/clients/fpids/ua_fps) land NOW as empty seats
//    (scope E); their methods are U3.
//  - DEVICE NAME: set_device_name cc:817 (deferred; device_name/priority_*
//    fields land as seats).
//  - VLAN: update_vlan cc:311, has_same_vlan cc:319, get_vlan_details
//    cc:325 (the vlan_tag/vlan_tag_present fields land as seats; VlanTagHdr
//    REUSED from rna_mac_cache.rs:113).
//  - VISIBILITY / NAT / CACHE_IDX / IP_TTL scalar accessors: get_ip_ttl
//    h:345, set_ip_ttl h:351, get_nat_count_start h:357, set_nat_count_start
//    h:363, get_nat_count h:370, set_nat_count h:376, inc_nat_count h:382,
//    set_cache_idx h:389, init_visibility h:395, get_cache_idx h:401,
//    get_visibility h:410, set_visibility cc:877, is_visible cc:929,
//    set_network_proto_visibility cc:936, set_xproto_visibility cc:950,
//    set_service_visibility cc:980, set_client_visibility cc:1012. (The
//    visibility cluster depends on host_cache — cc:880/932 — a later unit.)
//  - FLOWS: add_flow cc:1127, remove_flow cc:1133, remove_flows cc:1139
//    (the flows_lock field lands as a stub seat; RNAFlow is a later unit).
//  - CACHE INTERFACE: update_cache_interface cc:1173, get_cache_interface
//    h:444 (the cache_interface field lands as a null raw seat).
//  - COPY / STRINGIFY: copy_data cc:333 (the C `list<HostMac>*&` out-param +
//    caller-owns-delete face), stringify cc:1234.
// ===========================================================================
