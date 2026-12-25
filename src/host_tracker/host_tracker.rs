//! `host_tracker/host_tracker.h` (524 L, md5 `559a68565f43275b79b17cf10366971c`)
//! + `host_tracker/host_tracker.cc` (1405 L, md5 `ce10485e6188da6f2df6c8ad72aed4a3`).
//!
//! U1 of the host_tracker substrate campaign: the DATA STRUCTS + consts of
//! ground h:49-193. The `HostTracker` CLASS itself (h:202-519) landed in the
//! later units of this campaign — U2 (class core + locks + state), U3
//! (service/application/client method groups), U4 (vlan/device-name/
//! visibility/flows/cache-interface/copy_data/stringify) — this unit lands
//! the dependency-light data foundation they build on.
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
//!      the lock, find_or_add_*, add_service, etc.) landed in U2-U4 of this
//!      campaign (this file). The removed stub's name seat is documented
//!      here; no placeholder struct is kept (grep-verified: zero external
//!      references to the stub).

use crate::framework::codec::ip_protocol::{IpProtocol, PROTO_NOT_SET};
use crate::network_inspectors::appid::appid_session_api::APP_ID_NONE;
use crate::network_inspectors::appid::application_ids::AppId;
use crate::utils::util_cstring::snort_strncpy;
// U4 note: nothing new imports here — the ctor/update_last_seen clock
// reads ride the existing `use crate::time::packet_time::packet_time;`
// below (module import block), and stringify's civil-date face is the local
// helper u4_civil_from_days (:2490, feeding u4_time_string :2504) at the
// bottom of this file, NOT the shared utils/util.rs `civil_from_days`
// (util.rs:71; file-private there, so the U4 twin relies on the local copy).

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
/// `#[allow(dead_code)]`: a few fields (nat_count/nat_count_start) still
/// have NO reader/writer in THIS unit — their scalar accessors are a LATER
/// unit (the h:345-382 inline NAT/IP_TTL faces, cite dev-10 below). The
/// method groups for services/clients/fingerprints LANDED at U3, and the
/// vlan/visibility/device-name/flows/cache-interface/copy_data/stringify
/// groups LANDED at U4. The fields land NOW as empty/zero seats (brief
/// scope A) so the container shape is complete; the house structural-port
/// precedent is loggers/alert_json.rs:2.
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
    /// — service/application tracking (U3 method group LANDED; dev-10).
    services: Vec<HostApplication>,
    /// h:459 `std::vector<HostClient, HostClientAllocator> clients;`
    /// — client tracking (U3 method group LANDED; dev-10).
    clients: Vec<HostClient>,
    /// h:460 `std::set<uint32_t, std::less<uint32_t>, HostCacheAllocIp<...>>
    /// tcp_fpids;` — ordered set face (std::set == BTreeSet; the allocator
    /// is NOT landed, dev 2). U3 method group LANDED (cleared by the U4
    /// set_visibility + update_cache_interface faces).
    tcp_fpids: BTreeSet<u32>,
    /// h:461 `udp_fpids` (set face, U3 LANDED; U4 clears)
    udp_fpids: BTreeSet<u32>,
    /// h:462 `smb_fpids` (set face, U3 LANDED; U4 clears)
    smb_fpids: BTreeSet<u32>,
    /// h:463 `cpe_fpids` (set face, U3 LANDED; U4 clears)
    cpe_fpids: BTreeSet<u32>,
    /// h:464 `deviceinfo_fpids` (set face, U3 LANDED; U4 clears)
    deviceinfo_fpids: BTreeSet<u32>,
    /// h:465 `std::vector<DeviceFingerprint, HostDeviceFpAllocator> ua_fps;`
    /// — UA fingerprints (U3 method group LANDED; U4 clears).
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
    /// host_cache.get_valid_id(0); substituted 0 (host_cache = stub; the
    /// U4 set_visibility cc:880 fold cites the same substitute).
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
    /// (U4 landed the cache-interface faces over it: update_cache_interface
    /// stores idx + null, get_cache_interface returns the seat). Raw
    /// pointer, never dereferenced (C46 raw *mut seat precedent).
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
/// `#[allow(dead_code)]`: `flows_lock` is read/written by the U4-landed
/// add_flow/remove_flow/remove_flows faces (cc:1127-1170) + the twin-
/// observable flows_count; RNAFlow remains unported (the raw pointers are
/// opaque, never dereferenced).
#[allow(dead_code)]
pub struct HostTracker {
    /// h:448 `mutable std::mutex host_tracker_lock;` — guards the whole
    /// HostTrackerState payload (every method locks; dev B).
    inner: Mutex<HostTrackerState>,
    /// h:449 `mutable std::mutex flows_lock;` — h:472
    /// `std::unordered_set<RNAFlow*> flows;` STUBBED: the seat rides
    /// `Vec<*mut c_void>` (RNAFlow is a LATER unit; brief scope A sanctions
    /// the stub; C46 raw *mut c_void seat precedent heap_interface.rs:99).
    /// add_flow/remove_flow/remove_flows (cc:1127-1170) LANDED at U4 over
    /// this seat (the raw pointers are never dereferenced — opaque tokens).
    flows_lock: Mutex<Vec<*mut c_void>>,
}

// Ground shares HostTracker across threads (it lives in the segmented LRU
// host cache, host_cache_segmented.h:406 `extern ... host_cache;`) while
// holding the raw CacheInterface* (h:488) and RNAFlow* (h:472) seats. The
// auto trait system marks HostTracker !Send/!Sync because of those raw
// pointers; the house precedent for an opaque raw-pointer seat is
// control/control_mgmt.rs:85-86 (`unsafe impl Send/Sync for SendPtr`) and
// C46 (heap_interface.rs:99). SAFETY: the raw seats are NEVER dereferenced
// by this crate's landed code (U4 landed the cache_interface + flow faces
// over them — the pointers are only stored/compared-removed/cleared, never
// dereferenced), so they are opaque tokens; every mutable field is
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

    // =======================================================================
    // U3 — the SERVICE / APPLICATION / CLIENT tracking method group (ground
    // cc:161-200, cc:343-734, cc:1068-1125; bodies MEASURED at HEAD
    // 8cce840a). The `_no_lock` helpers are ground PRIVATE (h:493-504,
    // "These three do not lock independently; ... the lock is actually
    // obtained" in add_payload cc:534); the Rust fold rides MODULE-PRIVATE
    // FREE FUNCTIONS over the lock-guard payload the public faces already
    // hold (dev U3-7): each helper takes `&mut HostTrackerState` (or the
    // specific `&mut HostApplication` row) and NEVER re-acquires the lock.
    // The public faces take the lock via state_lock, then call the helpers.
    // =======================================================================

    /// cc:343-383 `bool HostTracker::add_service(Port port, IpProtocol proto,
    /// AppId appid, bool inferred_appid, bool* added)`.
    ///
    /// QUIRK PORTED EXACTLY (dev U3-3): cc:346 `host_tracker_stats.service_adds++`
    /// runs BEFORE the lock and on EVERY call — it is NOT an "added" counter.
    /// `find_if` rides an index scan (the C47 add_mac dev face); the two
    /// `if (added)` branches ride `added.as_deref_mut()` (a bare
    /// `if let Some(a) = added` would MOVE the `Option<&mut bool>` out of the
    /// parameter at the first branch and poison the second; `&mut added`
    /// binds `&&mut bool`, so the deref pattern needs `as_deref_mut`).
    /// The C `bool* added = nullptr` default (h:306) folds to `None` (dev
    /// U3-2, the C49 lru_cache_shared.rs:149 precedent).
    pub fn add_service(
        &self,
        port: Port,
        proto: IpProtocol,
        appid: AppId,
        inferred_appid: bool,
        mut added: Option<&mut bool>,
    ) -> bool {
        crate::host_tracker::host_tracker_stats::with_host_tracker_stats(|s| {
            s.service_adds += 1; // cc:346 EVERY call (quirk)
        });
        let mut st = state_lock(&self.inner); // cc:347 lock_guard
        if let Some(i) = st
            .services
            .iter()
            .position(|s| s.port == port && s.proto == proto) // cc:349-351 find_if
        {
            // cc:352-374 found face
            if st.services[i].appid != appid && appid != APP_ID_NONE {
                // cc:355 appid-change branch
                st.services[i].appid = appid; // cc:357
                st.services[i].inferred_appid = inferred_appid; // cc:358
                reset_service_info_no_lock(&mut st.services[i]); // cc:359
                if let Some(a) = added.as_deref_mut() {
                    *a = true; // cc:360-361
                }
            }
            if !st.services[i].visibility {
                // cc:364-371 invisible -> rediscover face
                if let Some(a) = added.as_deref_mut() {
                    *a = true; // cc:366-367
                }
                reset_service_info_no_lock(&mut st.services[i]); // cc:368
                st.services[i].visibility = true; // cc:369
                st.num_visible_services += 1; // cc:370
            }
            return true; // cc:373
        }
        st.services
            .push(HostApplication::new(port, proto, appid, inferred_appid)); // cc:376 emplace_back
        st.num_visible_services += 1; // cc:377
        if let Some(a) = added.as_deref_mut() {
            *a = true; // cc:378-379
        }
        true // cc:381
    }

    /// cc:385-397 `void HostTracker::clear_service(HostApplication& ha)`.
    /// QUIRK PORTED EXACTLY (dev U3-4): the ground zeroes port/proto/appid/
    /// inferred_appid/hits/last_seen + clears payloads/info + banner_updated,
    /// but does NOT touch `user`/`user_login` — the Rust face mirrors that
    /// exactly (the fields are left as-is). The `ha` out-of-container face
    /// rides `&mut HostApplication` (ground mutates the caller's row); the
    /// lock is taken regardless (cc:387 lock_guard).
    pub fn clear_service(&self, ha: &mut HostApplication) {
        let _st = state_lock(&self.inner); // cc:387 lock_guard
        ha.port = 0; // cc:388
        ha.proto = 0; // cc:389 `(IpProtocol) 0`
        ha.appid = 0; // cc:390 `(AppId) 0`
        ha.inferred_appid = false; // cc:391
        ha.hits = 0; // cc:392
        ha.last_seen = 0; // cc:393
        ha.payloads.clear(); // cc:394
        ha.info.clear(); // cc:395
        ha.banner_updated = false; // cc:396
        // NOTE: user/user_login deliberately NOT cleared (cc:388-396 has no
        // such write — ground quirk, dev U3-4).
    }

    /// cc:399-448 `bool HostTracker::add_client_payload(HostClient& hc,
    /// AppId payload, size_t max_payloads)`. Finds the client row matching
    /// `hc.id`+`hc.service` (h:147-150 operator== face) in `clients`, then
    /// the invisible-swap-candidate / visible / cap logic. The Rust face
    /// folds the `Payload_t* invisible_swap_candidate` pointer to an INDEX
    /// (`swap_idx`) and iterates by index (a Rust borrow cannot hold a
    /// payloads iterator across the in-loop mutation); the
    /// `hc.payloads = client.payloads` refresh rides Clone and the
    /// `strncpy(hc.version, client.version, INFO_SIZE)` rides a BYTE copy
    /// (both are `[u8; INFO_SIZE]`, NUL-terminated, dev U3-6).
    pub fn add_client_payload(
        &self,
        hc: &mut HostClient,
        payload: AppId,
        max_payloads: usize,
    ) -> bool {
        let mut st = state_lock(&self.inner); // cc:401 lock_guard
        let Some(ci) = st
            .clients
            .iter()
            .position(|c| c.id == hc.id && c.service == hc.service) // cc:403-405 find_if (operator==)
        else {
            return false; // cc:445 no match
        };

        // cc:406-444 the found-client face
        let mut swap_idx: Option<usize> = None; // cc:408 invisible_swap_candidate
        let mut matched: Option<usize> = None;
        let n = st.clients[ci].payloads.len();
        for pi in 0..n {
            if st.clients[ci].payloads[pi].0 == payload {
                // cc:411-421 matching payload
                matched = Some(pi);
                break;
            }
            if swap_idx.is_none() && !st.clients[ci].payloads[pi].1 {
                swap_idx = Some(pi); // cc:423-424 first invisible candidate
            }
        }

        if let Some(mi) = matched {
            if st.clients[ci].payloads[mi].1 {
                return false; // cc:413-414 already visible
            }
            st.clients[ci].payloads[mi].1 = true; // cc:416
            st.clients[ci].num_visible_payloads += 1; // cc:417
            hc.payloads = st.clients[ci].payloads.clone(); // cc:418 hc.payloads = client.payloads
            hc.version = st.clients[ci].version; // cc:419-420 strncpy byte copy
            return true; // cc:420
        }

        if let Some(pi) = swap_idx {
            // cc:427-434 invisible-slot reuse
            st.clients[ci].payloads[pi].1 = true; // cc:428 (ground sets second first)
            st.clients[ci].payloads[pi].0 = payload; // cc:429 (ground sets first)
            st.clients[ci].num_visible_payloads += 1; // cc:430
            hc.payloads = st.clients[ci].payloads.clone(); // cc:431
            hc.version = st.clients[ci].version; // cc:432
            return true; // cc:433
        }

        if st.clients[ci].payloads.len() >= max_payloads {
            return false; // cc:437-438 cap
        }
        st.clients[ci].payloads.push((payload, true)); // cc:440 emplace_back
        hc.payloads = st.clients[ci].payloads.clone(); // cc:441
        hc.version = st.clients[ci].version; // cc:442
        st.clients[ci].num_visible_payloads += 1; // cc:443
        true // cc:444
    }

    /// cc:450-488 `bool HostTracker::add_service(const HostApplication& app,
    /// bool* added)` — the SECOND overload (h:307). Same service_adds-on-
    /// every-call quirk (cc:452) + the found/visibility logic of the scalar
    /// overload, keyed on `app.port`+`app.proto`. Rust overload split: the
    /// HostApplication form rides the `_from_app` suffix (the
    /// http_str_to_code.rs:24 `str_to_code_cstr` overload-split precedent).
    pub fn add_service_from_app(&self, app: &HostApplication, mut added: Option<&mut bool>) -> bool {
        crate::host_tracker::host_tracker_stats::with_host_tracker_stats(|s| {
            s.service_adds += 1; // cc:452 EVERY call (quirk)
        });
        let mut st = state_lock(&self.inner); // cc:453 lock_guard
        if let Some(i) = st
            .services
            .iter()
            .position(|s| s.port == app.port && s.proto == app.proto) // cc:455-457 find_if
        {
            if st.services[i].appid != app.appid && app.appid != APP_ID_NONE {
                // cc:459 appid-change branch
                st.services[i].appid = app.appid; // cc:461
                st.services[i].inferred_appid = app.inferred_appid; // cc:462
                reset_service_info_no_lock(&mut st.services[i]); // cc:463
                if let Some(a) = added.as_deref_mut() {
                    *a = true; // cc:464-465
                }
            }
            if !st.services[i].visibility {
                if let Some(a) = added.as_deref_mut() {
                    *a = true; // cc:470-471
                }
                reset_service_info_no_lock(&mut st.services[i]); // cc:472
                st.services[i].visibility = true; // cc:473
                st.num_visible_services += 1; // cc:474
            }
            return true; // cc:477
        }
        st.services.push(HostApplication::new(
            app.port,
            app.proto,
            app.appid,
            app.inferred_appid,
        )); // cc:480 emplace_back(app.port, app.proto, app.appid, app.inferred_appid)
        st.num_visible_services += 1; // cc:481
        if let Some(a) = added.as_deref_mut() {
            *a = true; // cc:482-483
        }
        true // cc:485
    }

    /// cc:490-505 `AppId HostTracker::get_appid(Port port, IpProtocol proto,
    /// bool inferred_only, bool allow_port_wildcard)`. service_finds++ on
    /// every call (cc:493). The match predicate (cc:497-498) folds verbatim:
    /// `(port && proto && (!inferred_only || s.inferred_appid == inferred_only))`,
    /// then the `allow_port_wildcard and s.inferred_appid` OR. No-match returns
    /// APP_ID_NONE (cc:504). Default args (h:312-313) ride required params.
    pub fn get_appid(
        &self,
        port: Port,
        proto: IpProtocol,
        inferred_only: bool,
        allow_port_wildcard: bool,
    ) -> AppId {
        crate::host_tracker::host_tracker_stats::with_host_tracker_stats(|s| {
            s.service_finds += 1; // cc:493 EVERY call
        });
        let st = state_lock(&self.inner); // cc:494 lock_guard
        for s in st.services.iter() {
            let matched = s.port == port
                && s.proto == proto
                && (!inferred_only || s.inferred_appid == inferred_only); // cc:497-498
            if matched || (allow_port_wildcard && s.inferred_appid) {
                // cc:500
                return s.appid; // cc:501
            }
        }
        APP_ID_NONE // cc:504
    }

    /// cc:507-511 `size_t HostTracker::get_service_count()` — lock + return
    /// num_visible_services. NOTE: the ground return type is `size_t` but the
    /// field is `uint32_t num_visible_services` (h:484); the Rust face keeps
    /// the landed `u32` field type (the widening is a no-op on the house
    /// target; get_client_count cc:1068 mirrors the shape).
    pub fn get_service_count(&self) -> u32 {
        let st = state_lock(&self.inner); // cc:509 lock_guard
        st.num_visible_services // cc:510
    }

    /// cc:1068-1072 `size_t HostTracker::get_client_count()` — lock + return
    /// num_visible_clients (the clients-container sibling of get_service_count).
    pub fn get_client_count(&self) -> u32 {
        let st = state_lock(&self.inner); // cc:1070 lock_guard
        st.num_visible_clients // cc:1071
    }

    /// cc:531-548 `bool add_payload(HostApplication& local_ha, Port port,
    /// IpProtocol proto, AppId payload, AppId service, size_t max_payloads)`.
    /// cc:534 comment: "This lock is responsible for find_service and
    /// add_payload". Locks, finds the service via find_service_no_lock, adds
    /// the payload via add_payload_no_lock, and copies the row into
    /// `local_ha` (cc:542-543 `local_ha = *ha; local_ha.payloads =
    /// ha->payloads;`). The `HostApplication*` fold rides the index the
    /// private helper returns.
    pub fn add_payload(
        &self,
        local_ha: &mut HostApplication,
        port: Port,
        proto: IpProtocol,
        payload: AppId,
        service: AppId,
        max_payloads: usize,
    ) -> bool {
        let mut st = state_lock(&self.inner); // cc:535 lock_guard
        // cc:537 find_service_no_lock(port, proto, service)
        let Some(si) = find_service_no_lock(&st, port, proto, service) else {
            return false; // cc:547 no service row
        };
        // cc:541 add_payload_no_lock(payload, ha, max_payloads)
        let success = add_payload_no_lock(payload, &mut st.services[si], max_payloads);
        // cc:542-543 local_ha = *ha; local_ha.payloads = ha->payloads;
        // (Clone == operator= FULL-copy face, dev 5; the payloads re-copy is
        // ground's explicit redundant refresh, ported verbatim.)
        *local_ha = st.services[si].clone();
        local_ha.payloads = st.services[si].payloads.clone();
        success
    }

    /// cc:617-623 `HostApplication HostTracker::add_service(Port port,
    /// IpProtocol proto, uint32_t lseen, bool& is_new, AppId appid)` — the
    /// THIRD add_service overload (h:317; `AppId appid = APP_ID_NONE`
    /// default). Locks, calls find_and_add_service_no_lock with
    /// max_services=0 (the h:501 default), and returns the row BY VALUE
    /// (ground cc:622 `return *ha;` — a copy). Rust overload split: the
    /// tracked/lseen form rides the `_seen` suffix (the
    /// http_str_to_code.rs:24 overload-split precedent). The `bool& is_new`
    /// rides `&mut bool` (in-out). The `HostApplication*` fold: the private
    /// helper returns an index; max_services=0 makes the cc:609 cap branch
    /// unreachable, so the index is always Some — the None case rides
    /// HostApplication::default (ground's `*ha` deref is total here; dev
    /// U3-8).
    pub fn add_service_seen(
        &self,
        port: Port,
        proto: IpProtocol,
        lseen: u32,
        is_new: &mut bool,
        appid: AppId,
    ) -> HostApplication {
        let mut st = state_lock(&self.inner); // cc:620 lock_guard
        match find_and_add_service_no_lock(&mut st, port, proto, lseen, is_new, appid, 0) {
            // cc:621 find_and_add_service_no_lock(port, proto, lseen, is_new, appid)
            Some(i) => st.services[i].clone(), // cc:622 return *ha (copy)
            None => HostApplication::default(), // cap-reached (unreachable, max=0)
        }
    }

    /// cc:625-639 `void update_service(const HostApplication& ha)`.
    /// service_finds++ on every call (cc:627, BEFORE the lock). Finds the
    /// service row by (port,proto) and copies hits+last_seen from the
    /// caller's `ha` into it.
    pub fn update_service(&self, ha: &HostApplication) {
        crate::host_tracker::host_tracker_stats::with_host_tracker_stats(|s| {
            s.service_finds += 1; // cc:627 EVERY call
        });
        let mut st = state_lock(&self.inner); // cc:628 lock_guard
        if let Some(i) = st.services.iter().position(|s| s.port == ha.port && s.proto == ha.proto)
        // cc:630-631 find_if (port,proto)
        {
            st.services[i].hits = ha.hits; // cc:635
            st.services[i].last_seen = ha.last_seen; // cc:636
        }
    }

    /// cc:641-645 `void update_service_port(HostApplication& app, Port port)`
    /// — lock + set the caller's row's port. (Ground mutates the CALLER's
    /// row, not a tracked row; the lock is taken per cc:643.) The
    /// cppcheck-suppress unusedFunction (cc:640) is a ground lint note; the
    /// face is retained.
    pub fn update_service_port(&self, app: &mut HostApplication, port: Port) {
        let _st = state_lock(&self.inner); // cc:643 lock_guard
        app.port = port; // cc:644
    }

    /// cc:648-652 `void update_service_proto(HostApplication& app,
    /// IpProtocol proto)` — lock + set the caller's row's proto.
    pub fn update_service_proto(&self, app: &mut HostApplication, proto: IpProtocol) {
        let _st = state_lock(&self.inner); // cc:650 lock_guard
        app.proto = proto; // cc:651
    }

    /// cc:674-734 `bool update_service_info(HostApplication& ha, const char*
    /// vendor, const char* version, uint16_t max_info)`. service_finds++ on
    /// every call (cc:677, BEFORE the lock). Finds the service row by
    /// (ha.port, ha.proto), then the vendor/version row logic (invisible-swap
    /// / visible / cap) + update_ha_no_lock reconciliation. The `const char*`
    /// vendor/version ride `Option<&str>` (null guard); the
    /// `HostApplicationInfo* available` folds to an INDEX.
    pub fn update_service_info(
        &self,
        ha: &mut HostApplication,
        vendor: Option<&str>,
        version: Option<&str>,
        max_info: u16,
    ) -> bool {
        crate::host_tracker::host_tracker_stats::with_host_tracker_stats(|s| {
            s.service_finds += 1; // cc:677 EVERY call
        });
        let mut st = state_lock(&self.inner); // cc:678 lock_guard
        // cc:680-732 find the service row by (ha.port, ha.proto)
        let Some(si) = st
            .services
            .iter()
            .position(|s| s.port == ha.port && s.proto == ha.proto)
        else {
            return false; // cc:733 no service row
        };
        if !st.services[si].visibility {
            return false; // cc:684-685 invisible service
        }
        if version.is_none() && vendor.is_none() {
            return true; // cc:687-688 both null -> true (no-op)
        }

        // cc:690-706 info-row scan
        let mut available: Option<usize> = None; // cc:690 HostApplicationInfo* available
        let mut matched: Option<usize> = None;
        let n = st.services[si].info.len();
        for ii in 0..n {
            let i = &st.services[si].info[ii];
            let ver_ok = match version {
                Some(v) => strn_eq_buf(v, &i.version), // cc:693 strncmp(version, i.version, INFO_SIZE-1)
                None => false, // ground `version and ...` -> false when null
            };
            let ven_ok = match vendor {
                Some(v) => strn_eq_buf(v, &i.vendor), // cc:694 strncmp(vendor, i.vendor, INFO_SIZE-1)
                None => false,
            };
            if ver_ok && ven_ok {
                matched = Some(ii);
                break;
            }
            if available.is_none() && !i.visibility {
                available = Some(ii); // cc:704-705 first invisible candidate
            }
        }

        if let Some(mi) = matched {
            // cc:693-703 matched info row
            if !st.services[si].info[mi].visibility {
                // cc:696-700 invisible -> rediscover
                st.services[si].info[mi].visibility = true; // cc:698
                update_ha_no_lock(ha, &mut st.services[si]); // cc:699
                return true; // cc:700
            }
            return false; // cc:702 already visible
        }

        // cc:708-727 no info match
        // NOTE: at this point version/vendor cannot BOTH be None (cc:687-688
        // already returned true), so the cc:708 `(version or vendor)` guard is
        // always true here — `available` non-null means reuse, else emplace/cap.
        let mut reused = false;
        if let Some(ai) = available {
            if let Some(v) = version {
                set_info_str(&mut st.services[si].info[ai].version, Some(v)); // cc:710-713
            }
            if let Some(v) = vendor {
                set_info_str(&mut st.services[si].info[ai].vendor, Some(v)); // cc:716-719
            }
            st.services[si].info[ai].visibility = true; // cc:722
            reused = true;
        }
        if !reused {
            if st.services[si].info.len() < max_info as usize {
                // cc:724-725 s.info.size() < max_info -> emplace_back(version, vendor)
                st.services[si]
                    .info
                    .push(HostApplicationInfo::new(version, vendor));
            } else {
                return false; // cc:726-727 cap
            }
        }

        update_ha_no_lock(ha, &mut st.services[si]); // cc:729
        true // cc:730
    }

    /// cc:1084-1125 `HostClient HostTracker::find_or_add_client(AppId id,
    /// const char* version, AppId service, bool& is_new)`. Single scan: a row
    /// matches when `id != APP_ID_NONE && id==id && service==service &&
    /// version-equal` (cc:1091-1093); an invisible match is made visible
    /// (is_new=true, num_visible_clients++); else the invisible-slot reuse
    /// face (cc:1110-1121); else emplace_back(id, version, service) (the
    /// cc:1074 ctor). Returns the row BY VALUE (ground cc:1102 `return c;` /
    /// cc:1120 `return *available;` / cc:1124 `return clients.back();` all
    /// copy). The `bool& is_new` rides `&mut bool` (in-out; the VISIBLE-match
    /// path leaves it untouched, cc:1095-1100). The `const char*` version
    /// rides `Option<&str>` (null guard, dev U3-5).
    pub fn find_or_add_client(
        &self,
        id: AppId,
        version: Option<&str>,
        service: AppId,
        is_new: &mut bool,
    ) -> HostClient {
        let mut st = state_lock(&self.inner); // cc:1087 lock_guard
        let mut available: Option<usize> = None; // cc:1088 available = nullptr
        // cc:1089-1106 single scan
        let n = st.clients.len();
        let mut matched: Option<usize> = None;
        for ci in 0..n {
            if st.clients[ci].id != APP_ID_NONE
                && st.clients[ci].id == id
                && st.clients[ci].service == service
                && client_version_matches(&st.clients[ci], version)
            {
                // cc:1091-1093 match face
                matched = Some(ci);
                break;
            }
            if available.is_none() && !st.clients[ci].visibility {
                available = Some(ci); // cc:1104-1105 first invisible candidate
            }
        }

        if let Some(mi) = matched {
            // cc:1095-1102 matched face
            if !st.clients[mi].visibility {
                *is_new = true; // cc:1097
                st.clients[mi].visibility = true; // cc:1098
                st.num_visible_clients += 1; // cc:1099
            }
            return st.clients[mi].clone(); // cc:1102 return c (copy)
        }

        // cc:1108-1124 no match -> add
        *is_new = true; // cc:1108
        st.num_visible_clients += 1; // cc:1109
        if let Some(ai) = available {
            // cc:1110-1121 invisible-slot reuse (the old payloads/version are
            // NOT reset when version is null — ground quirk, ported exactly)
            st.clients[ai].id = id; // cc:1112
            st.clients[ai].service = service; // cc:1113
            st.clients[ai].visibility = true; // cc:1114
            if let Some(v) = version {
                set_info_str(&mut st.clients[ai].version, Some(v)); // cc:1115-1118
            }
            return st.clients[ai].clone(); // cc:1120 return *available (copy)
        }

        st.clients.push(HostClient::new(id, version, service)); // cc:1123 emplace_back(id, version, service)
        st.clients[st.clients.len() - 1].clone() // cc:1124 return clients.back()
    }
}

// ===========================================================================
// U3 — the `_no_lock` helper group + the NUL-compare seats. These are ground
// PRIVATE (host_tracker.h:493-504) and are folded to MODULE-PRIVATE FREE
// FUNCTIONS over the lock-guard payload (dev U3-7): each takes
// `&mut HostTrackerState` (or the specific `&mut HostApplication` row) and
// NEVER re-acquires host_tracker_lock. The public faces above take the lock
// via state_lock, then call these — the borrow pattern is "caller holds the
// lock, helper mutates the guarded payload".
// ===========================================================================

/// cc:513-529 `HostApplication* find_service_no_lock(Port port, IpProtocol
/// proto, AppId appid)`. find_if on `(port && proto && (visibility || (appid
/// != APP_ID_NONE && appid == s.appid)))`; a found-but-invisible row returns
/// None (cc:522-523); a found visible row with a matching appid returns the
/// row, else None (cc:524-528). The `HostApplication*` fold rides the INDEX
/// (the caller already holds the lock, so an index into the guarded Vec is
/// the faithful `&s` stand-in; dev U3-9).
fn find_service_no_lock(st: &HostTrackerState, port: Port, proto: IpProtocol, appid: AppId) -> Option<usize> {
    // cc:515-518 find_if predicate
    let Some(i) = st.services.iter().position(|s| {
        s.port == port
            && s.proto == proto
            && (s.visibility || (appid != APP_ID_NONE && s.appid == appid))
    }) else {
        return None; // cc:519 it == services.end()
    };
    let s = &st.services[i];
    if !s.visibility {
        return None; // cc:522-523
    }
    if appid != APP_ID_NONE && s.appid == appid {
        return Some(i); // cc:524-525 return &s
    }
    None // cc:528 return nullptr
}

/// cc:161-200 `bool add_payload_no_lock(const AppId pld, HostApplication* ha,
/// size_t max_payloads)`. The invisible-swap / visible / cap logic. The
/// `Payload_t* invisible_swap_candidate` pointer folds to an INDEX
/// (`swap_idx`); the row rides `&mut HostApplication` (the caller already
/// holds the lock).
fn add_payload_no_lock(pld: AppId, ha: &mut HostApplication, max_payloads: usize) -> bool {
    // cc:163 Payload_t* invisible_swap_candidate = nullptr;
    let mut swap_idx: Option<usize> = None;
    // cc:165-183 for (auto& p : ha->payloads)
    let n = ha.payloads.len();
    for pi in 0..n {
        if ha.payloads[pi].0 == pld {
            // cc:167-179 matching payload
            if ha.payloads[pi].1 {
                return false; // cc:169-171 already visible
            }
            ha.payloads[pi].1 = true; // cc:175
            ha.num_visible_payloads += 1; // cc:176
            return true; // cc:177
        }
        if swap_idx.is_none() && !ha.payloads[pi].1 {
            swap_idx = Some(pi); // cc:181-182 first invisible candidate
        }
    }
    if let Some(pi) = swap_idx {
        // cc:185-191 invisible-slot reuse
        ha.payloads[pi].0 = pld; // cc:187 first = pld
        ha.payloads[pi].1 = true; // cc:188 second = true
        ha.num_visible_payloads += 1; // cc:189
        return true; // cc:190
    }
    if ha.payloads.len() >= max_payloads {
        return false; // cc:193-194 cap
    }
    ha.payloads.push((pld, true)); // cc:196 emplace_back(pld, true)
    ha.num_visible_payloads += 1; // cc:197
    true // cc:199
}

/// cc:550-615 `HostApplication* find_and_add_service_no_lock(Port port,
/// IpProtocol proto, uint32_t lseen, bool& is_new, AppId appid, uint16_t
/// max_services)`. The big one: service_finds++ on every call (cc:553), then
/// the matched-row appid-change/visibility/hits/last_seen logic, the
/// invisible-slot `available` fallback (cc:593-607), the max_services cap
/// (cc:609-614), and emplace_back (cc:611). The `HostApplication*` fold rides
/// the INDEX (dev U3-9); the `bool& is_new` rides `&mut bool` (in-out); the
/// max_services=0 default (h:501) rides a required param (the cc:621 caller
/// passes 5 args, so the 6th defaults to 0).
fn find_and_add_service_no_lock(
    st: &mut HostTrackerState,
    port: Port,
    proto: IpProtocol,
    lseen: u32,
    is_new: &mut bool,
    appid: AppId,
    max_services: u16,
) -> Option<usize> {
    crate::host_tracker::host_tracker_stats::with_host_tracker_stats(|s| {
        s.service_finds += 1; // cc:553 EVERY call
    });
    // cc:554 HostApplication* available = nullptr;
    let mut available: Option<usize> = None;
    // cc:556-588 for (auto& s : services)
    let n = st.services.len();
    for si in 0..n {
        if st.services[si].port == port && st.services[si].proto == proto {
            // cc:558 matched row
            if (appid != APP_ID_NONE && st.services[si].appid != appid) || !st.services[si].visibility
            // cc:560 appid-change or invisible
            {
                st.services[si].appid = appid; // cc:562
                reset_service_info_no_lock(&mut st.services[si]); // cc:563
                *is_new = true; // cc:564
                st.services[si].hits = 1; // cc:565
                if !st.services[si].visibility {
                    // cc:566-570 invisible -> rediscover
                    st.services[si].visibility = true; // cc:568
                    st.num_visible_services += 1; // cc:569
                } else {
                    st.services[si].hits = 0; // cc:571-572
                }
            } else if st.services[si].last_seen == 0 {
                // cc:574-578 never-seen row
                *is_new = true; // cc:576
                st.services[si].hits = 1; // cc:577
            } else {
                st.services[si].hits += 1; // cc:579-580 ++s.hits
            }
            st.services[si].last_seen = lseen; // cc:582
            return Some(si); // cc:584 return &s
        } else if available.is_none() && !st.services[si].visibility {
            available = Some(si); // cc:586-587 first invisible candidate
        }
    }

    // cc:590-592 no match -> add
    *is_new = true; // cc:590
    crate::host_tracker::host_tracker_stats::with_host_tracker_stats(|s| {
        s.service_adds += 1; // cc:591 add branch ONLY (the cc:346 quirk is the
        // scalar add_service face; this helper adds on the emplace/reuse path)
    });
    st.num_visible_services += 1; // cc:592
    if let Some(ai) = available {
        // cc:593-607 invisible-slot reuse
        st.services[ai].port = port; // cc:595
        st.services[ai].proto = proto; // cc:596
        st.services[ai].appid = appid; // cc:597
        st.services[ai].hits = 1; // cc:598
        st.services[ai].last_seen = lseen; // cc:599
        st.services[ai].inferred_appid = false; // cc:600
        st.services[ai].user[0] = 0; // cc:601 user[0] = '\0'
        st.services[ai].user_login = 0; // cc:602
        st.services[ai].banner_updated = false; // cc:603
        reset_service_info_no_lock(&mut st.services[ai]); // cc:604
        st.services[ai].visibility = true; // cc:605
        return Some(ai); // cc:606 return available
    }
    if max_services == 0 || st.num_visible_services < max_services as u32 {
        // cc:609 cap check (max_services=0 == no cap)
        st.services.push(HostApplication::new(port, proto, appid, false)); // cc:611 emplace_back(port, proto, appid, false, 1, lseen)
        // NOTE: cc:611 passes (port, proto, appid, false, 1, lseen); the landed
        // HostApplication::new takes (pt, pr, ap, inferred) + NSDMI defaults
        // (hits=0, last_seen=0), so hits/last_seen are seeded below to match.
        let li = st.services.len() - 1;
        st.services[li].hits = 1; // cc:611 hits arg = 1
        st.services[li].last_seen = lseen; // cc:611 lseen arg
        return Some(li); // cc:612 return &services.back()
    }
    None // cc:614 return nullptr (cap reached)
}

/// cc:654-666 `void update_ha_no_lock(HostApplication& dst,
/// HostApplication& src)`. appid reconciliation + the visible-info copy +
/// hits copy. Both rows ride `&mut HostApplication` (the caller already holds
/// the lock; cc:699/cc:729 call this from update_service_info).
fn update_ha_no_lock(dst: &mut HostApplication, src: &mut HostApplication) {
    if dst.appid == APP_ID_NONE {
        dst.appid = src.appid; // cc:656-657
    } else {
        src.appid = dst.appid; // cc:658-659
    }
    // cc:661-663 for (auto& i: src.info) if (i.visibility) dst.info.emplace_back(i.version, i.vendor)
    // NOTE: the ground emplace_back copies version/vendor; the Rust face rides
    // a byte-for-byte clone of the visible row's info (dev U3-10).
    for i in src.info.iter() {
        if i.visibility {
            // cc:662
            let mut row = HostApplicationInfo::default();
            row.version = i.version;
            row.vendor = i.vendor;
            row.visibility = true;
            dst.info.push(row);
        }
    }
    dst.hits = src.hits; // cc:665
}

/// cc:668-672 `void reset_service_info_no_lock(HostApplication& ha)`.
/// `ha.info.clear();` — "clear() keeps the capacity, so the host cache memory
/// accounting is unchanged" (cc:670). The Rust Vec::clear mirrors that.
fn reset_service_info_no_lock(ha: &mut HostApplication) {
    ha.info.clear(); // cc:671
}

// ---------------------------------------------------------------------------
// U3 NUL-compare seats. The ground rides `strncmp(a, b, INFO_SIZE-1)` (cc:693-
// 694, cc:1093) and the `c.version[0]=='\0' and !version` null/version faces.
// The port has no landed strncmp face (grep-verified), so these two module-
// private helpers ride it verbatim: strn_eq_buf compares a `&str` against a
// NUL-terminated `[u8; INFO_SIZE]` buffer over INFO_SIZE-1 bytes (C strncmp
// semantics: stop at the first differing byte OR the first NUL); the None
// version face rides the caller's Option guard.
// ---------------------------------------------------------------------------

/// C `strncmp(s, buf, INFO_SIZE-1) == 0` over the NUL-terminated `[u8;
/// INFO_SIZE]` buffer. Compares at most INFO_SIZE-1 bytes, stopping at the
/// first NUL in either operand (a `&str` carries no interior NUL by
/// construction). Returns true when the buffers are byte-equal over that
/// window. (dev U3-11)
fn strn_eq_buf(s: &str, buf: &[u8; INFO_SIZE]) -> bool {
    let sb = s.as_bytes();
    let mut i = 0;
    while i < INFO_SIZE - 1 {
        // a C string ends at its NUL; past the &str end the byte is 0.
        let a = if i < sb.len() { sb[i] } else { 0 };
        let b = buf[i];
        if a != b {
            return false;
        }
        if a == 0 {
            return true; // a == b == NUL -> the operands are equal here
        }
        i += 1;
    }
    true
}

/// cc:1092-1093 the client version-match face:
/// `((c.version[0] == '\0' and !version) or (version and strncmp(c.version,
/// version, INFO_SIZE-1) == 0))`. The `!version` null face rides `None`.
fn client_version_matches(c: &HostClient, version: Option<&str>) -> bool {
    match version {
        None => c.version[0] == 0, // cc:1092 c.version[0]=='\0' and !version
        Some(v) => strn_eq_buf(v, &c.version), // cc:1093 strncmp(c.version, version, INFO_SIZE-1)
    }
}
// =========================================================================
// U4: the remaining method group (VLAN cluster, copy_data, device-name,
// visibility faces, flows, cache interface, stringify). Ground faces:
//   update_vlan      cc:311-317 / h:293
//   has_same_vlan    cc:319-323 / h:294
//   get_vlan_details cc:325-331 / h:295
//   copy_data        cc:333-340 / h:298
//   set_device_name  cc:817-830 / h:406  (`bool priority = false` arg —
//                    the brief's "set_priority_device_name" premise does
//                    NOT match ground; there is no such method.)
//   set_deviceinfo_hardware cc:853-868 / h:340 (the "priority_hardware"
//                    face is the same method with `priority = true`;
//                    there is no standalone set_priority_hardware in cc)
//   get_deviceinfo_hardware cc:847-851 (read face, landed for symmetry)
//   set_payload_visibility_no_lock cc:964-978 / h:504 (the _no_lock seat
//                    U4 needs — NOT landed before this unit)
//   set_visibility   cc:877-927 / h:408 (`bool v = true`)
//   is_visible       cc:929-932 / h:413 (`const`)
//   get_visibility   h:410 inline (`const`; the brief's inline-face
//                    premise confirmed)
//   init_visibility  h:395 inline (lock_guard + visibility = v)
//   get_cache_idx    h:401 inline (const; NO lock in ground)
//   set_cache_idx    h:389 inline (lock_guard + cache_idx = idx)
//   set_network_proto_visibility cc:936-948 / h:417 (`bool v = true`)
//   set_xproto_visibility      cc:950-962 / h:418 (`bool v = true`)
//   set_service_visibility cc:980-1010 / h:419
//   set_client_visibility  cc:1012-1030 / h:420
//   add_flow         cc:1127-1131 / h:438
//   remove_flow      cc:1133-1137 / h:440
//   remove_flows     cc:1139-1170 / h:439 (the 30-line locking comment
//                    cc:1140-1168 rides as a doc comment)
//   update_cache_interface cc:1173-1194 / h:442
//   get_cache_interface    h:444 inline (`return cache_interface;`)
//   stringify        cc:1234-1405 / h:343 + the static string helpers
//                    to_host_type_string/to_time_string/to_mac_string/
//                    host_types cc:1219-1232 (file-private statics in
//                    ground cc; they land as private helpers here)
//
// STUB FOLDS (all cited inline; host_cache is a 14-line stub —
// host_cache.rs:1-14):
//   - visibility: ground cc:880 `host_cache.get_valid_id(cache_idx)`
//     -> the U2 ctor seed `0` (host_tracker.rs:562 field cite; the
//     ctor cc:53 `host_cache.get_valid_id(0)` substituted 0 at U2).
//   - flows: ground h:472 `std::unordered_set<RNAFlow*> flows;` -> the
//     U2 seat `flows_lock: Mutex<Vec<*mut c_void>>` (host_tracker.rs:607);
//     RNAFlow is unported (grep: no Rust RNAFlow type), so the seat holds
//     opaque raw pointers, never dereferenced (C46 raw *mut precedent;
//     no unsafe here — the pointers are only pushed/stored/removed).
//   - cache_interface: h:488 `CacheInterface * cache_interface = nullptr;`
//     -> the U2 raw seat (:574), stored only, never dereferenced;
//     ground's `host_cache.seg_list[idx]` lookup folds to "store idx and
//     null" (the seg_list is part of the host_cache stub).
//   - num_visible_macs: ground increments at cc:133/151/156 (add_mac's
//     three visible-face branches), zeroes in the clear block cc:896, and
//     reads in stringify cc:1243 — the landed add_mac mirrors the three
//     increment sites and set_visibility the clear (no quirk: the earlier
//     draft comment claiming "no incrementer exists" was WRONG; re-measured).
// =========================================================================

impl HostTracker {
    /// h:293 / cc:311-317 — `vlan_tag_present = true;` + store the two raw
    /// u16 fields AS RECEIVED (ground does NOT byteswap here — the rna
    /// caller swaps before calling; verbatim).
    pub fn update_vlan(&self, vth_pri_cfi_vlan: u16, vth_proto: u16) {
        let mut st = state_lock(&self.inner);
        st.vlan_tag_present = true;
        st.vlan_tag.vth_pri_cfi_vlan = vth_pri_cfi_vlan;
        st.vlan_tag.vth_proto = vth_proto;
    }

    /// h:294 / cc:319-323 — `vlan_tag_present && vlan_tag.vth_pri_cfi_vlan
    /// == pvlan`. The `and` short-circuit folds to Rust `&&`.
    pub fn has_same_vlan(&self, pvlan: u16) -> bool {
        let st = state_lock(&self.inner);
        st.vlan_tag_present && (st.vlan_tag.vth_pri_cfi_vlan == pvlan)
    }

    /// h:295 / cc:325-331 — the THREE out-params (`uint8_t& cfi,
    /// uint8_t& priority, uint16_t& vid`) fold to a RETURN TUPLE
    /// `(u8, u8, u16)` — Rust has no out-param idiom, and a tuple keeps
    /// the three values atomic under the one lock hold (ground writes all
    /// three from one locked read). The `uint8_t` narrowing folds with
    /// `as u8` (cfi/priority are 1-bit masks at VlanTagHdr, so the
    /// narrowing is lossless).
    pub fn get_vlan_details(&self) -> (u8, u8, u16) {
        let st = state_lock(&self.inner);
        (
            st.vlan_tag.cfi() as u8,
            st.vlan_tag.priority() as u8,
            st.vlan_tag.vid(),
        )
    }

    /// h:298 / cc:333-340 — the out-params `(uint8_t& p_hops,
    /// uint32_t& p_last_seen, list<HostMac>*& p_macs)` fold to a RETURN
    /// TUPLE `(u8, u32, Option<Vec<HostMac_t>>)`. The RAW-PARAM fold:
    /// ground ALLOCATES `new list<HostMac>(macs.begin(), macs.end())`
    /// (caller `delete`s it — test/host_tracker_test.cc:337-339) and only
    /// when `!macs.empty()` (the pointer stays untouched otherwise); the
    /// Rust fold is the owned `Some(Vec<HostMac_t> clone)` / `None`, the
    /// lifetime fold of the heap list. The `static_cast<HostMac>` slice
    /// (host_mac_t -> base) folds to a clone of the composed `HostMac_t`
    /// (the visibility field rides along — ground's cast would drop it;
    /// the twin asserts the base-HostMac faces ground reads: ttl/primary/
    /// last_seen/mac).
    pub fn copy_data(&self) -> (u8, u32, Option<Vec<HostMac_t>>) {
        let st = state_lock(&self.inner);
        let p_macs = if !st.macs.is_empty() {
            Some(st.macs.clone())
        } else {
            None
        };
        (st.hops, st.last_seen, p_macs)
    }

    /// h:406 / cc:817-830 — `priority` is the ARGUMENT (the brief's
    /// "set_priority_device_name" does not exist in ground). The ground
    /// compares `device_name != name` (std::string ==); the Rust face
    /// takes `&str` and compares string-to-string. The `device_name =
    /// name` store folds to `to_string()` (owned String field).
    pub fn set_device_name(&self, name: Option<&str>, priority: bool) -> bool {
        let Some(name) = name else { return false };
        let mut st = state_lock(&self.inner);
        if priority {
            st.priority_device_name = true;
        }
        if (priority || !st.priority_device_name) && st.device_name != name {
            st.device_name = name.to_string();
            return true;
        }
        false
    }

    /// cc:847-851 — the read face (ground's inline getter; lock_guard +
    /// return hardware).
    pub fn get_deviceinfo_hardware(&self) -> String {
        let st = state_lock(&self.inner);
        st.hardware.clone()
    }

    /// h:340 / cc:853-868 — `priority = true` stores + latches
    /// priority_hardware; `priority = false` stores ONLY while the latch
    /// is clear (verbatim branch shape).
    pub fn set_deviceinfo_hardware(&self, device: &str, priority: bool) -> bool {
        let mut st = state_lock(&self.inner);
        if priority {
            st.hardware = device.to_string();
            st.priority_hardware = true;
            return true;
        }
        if !st.priority_hardware {
            st.hardware = device.to_string();
            return true;
        }
        false
    }

    // h:504 / cc:964-978 set_payload_visibility_no_lock lands as a
    // MODULE-PRIVATE FREE fn (ground's private _no_lock group, h:504; the
    // U3 free-fn pattern find_service_no_lock:1524 / add_payload_no_lock:1548)
    // — see the free-fn block at the bottom of this file. The visibility
    // faces below call it with the state guard held.

    /// h:408 / cc:877-927 — the visibility setter + the clear-everything
    /// block. Ground cc:880 `container_id = host_cache.get_valid_id(cache_idx)`:
    /// host_cache is a STUB (no get_valid_id), so container_id folds to the
    /// U2 seed `0` (ctor :664 substitute, cc:53 cite). cc:883
    /// `visibility = v ? container_id : HostCacheIp::invalid_id` folds to
    /// `v ? 0 : 0` (invalid_id = 0, host_cache.h:173), so visibility stays 0
    /// through set_visibility ALONE. The clear block (cc:884-926) is live
    /// ground code and fires whenever visibility CHANGES — reachable via
    /// init_visibility (h:395), the ground's own face for assigning a tracker
    /// to a container; the twin exercises the block that way. The `return
    /// old == visibility` face (cc:927) is verbatim. The block does NOT clear
    /// hardware/priority_hardware (ground's verbatim omission; the twin pins
    /// it). Single lock hold (ground holds host_tracker_lock across the body).
    pub fn set_visibility(&self, v: bool) -> bool {
        let mut st = state_lock(&self.inner);
        let container_id: usize = 0; // cc:880 host_cache.get_valid_id fold (stub)
        let old_visibility = st.visibility;
        // cc:883: visibility = v ? container_id : HostCacheIp::invalid_id
        let new_visibility = if v { container_id } else { 0 };
        st.visibility = new_visibility;
        if old_visibility != new_visibility {
            // cc:887-890 network_protos
            for np in &mut st.network_protos {
                np.1 = false;
            }
            // cc:891-894 xport_protos
            for xp in &mut st.xport_protos {
                xp.1 = false;
            }
            // cc:895-898 macs
            for mac_t in &mut st.macs {
                mac_t.visibility = false;
            }
            st.num_visible_macs = 0; // cc:896
            // cc:900-915 services
            for s in &mut st.services {
                s.visibility = false;
                for info in &mut s.info {
                    info.visibility = false;
                }
                u4_set_info_str_empty(&mut s.user); // cc:907 s.user[0] = '\0'
                // cc:908-911 set_payload_visibility_no_lock(s.payloads,
                // false, s.num_visible_payloads)
                set_payload_visibility_no_lock(&mut s.payloads, false, &mut s.num_visible_payloads);
            }
            st.num_visible_services = 0; // cc:916
            // cc:917-921 clients
            for c in &mut st.clients {
                c.visibility = false;
                // cc:920 set_payload_visibility_no_lock(c.payloads, false,
                // c.num_visible_payloads)
                set_payload_visibility_no_lock(&mut c.payloads, false, &mut c.num_visible_payloads);
            }
            st.num_visible_clients = 0; // cc:922
            // cc:923-926 fingerprint sets + device name + host type (NOT
            // hardware/priority_hardware — ground's verbatim omission)
            st.tcp_fpids.clear();
            st.ua_fps.clear();
            st.udp_fpids.clear();
            st.smb_fpids.clear();
            st.device_name.clear();
            st.priority_device_name = false;
            st.cpe_fpids.clear();
            st.deviceinfo_fpids.clear();
            st.host_type = HostType::Host;
        }
        old_visibility == new_visibility // cc:927 return old_visibility == visibility
    }

    /// h:413 / cc:929-932 — `visibility == host_cache.get_valid_id(cache_idx)`
    /// -> the `0`-substitute face: with the U2 seed 0 and no cache, ground
    /// `get_valid_id(cache_idx)` >= 1 for a live segment, so the fold
    /// `visibility == 0` is TRUE for a constructed (never-cleared)
    /// tracker only when visibility IS 0 — the twin pins the fold shape.
    pub fn is_visible(&self) -> bool {
        let st = state_lock(&self.inner);
        st.visibility == 0
    }

    /// h:410 inline — `get_visibility() const { return visibility; }`.
    pub fn get_visibility(&self) -> usize {
        let st = state_lock(&self.inner);
        st.visibility
    }

    /// h:395 inline — `init_visibility(size_t v)` = lock + store.
    pub fn init_visibility(&self, v: usize) {
        let mut st = state_lock(&self.inner);
        st.visibility = v;
    }

    /// h:401 inline — `get_cache_idx() const { return cache_idx; }`.
    /// Ground reads WITHOUT the lock (inline const); the Rust seat is
    /// the same Mutex field, so the read rides state_lock (the lock is
    /// the only face the field has; documented deviation, no behavior
    /// change — a single u8 load).
    pub fn get_cache_idx(&self) -> u8 {
        let st = state_lock(&self.inner);
        st.cache_idx
    }

    /// h:389 inline — `set_cache_idx(uint8_t idx)` = lock + store.
    pub fn set_cache_idx(&self, idx: u8) {
        let mut st = state_lock(&self.inner);
        st.cache_idx = idx;
    }

    /// h:417 / cc:936-948 — find_if the network proto face by proto; on a
    /// hit set `.second = v` UNCONDITIONALLY (ground cc:944
    /// `(*it).second = v;` has NO `!= v` guard) and return true; no hit ->
    /// false. The proto-visibility setters touch NO count face (unlike the
    /// service/client setters).
    pub fn set_network_proto_visibility(&self, proto: u16, v: bool) -> bool {
        let mut st = state_lock(&self.inner);
        for np in &mut st.network_protos {
            if np.0 == proto {
                np.1 = v; // cc:944 (no guard)
                return true;
            }
        }
        false
    }

    /// h:418 / cc:950-962 — same face for xport protos (u8 proto; ground
    /// cc:958 `(*it).second = v;`, no guard).
    pub fn set_xproto_visibility(&self, proto: u8, v: bool) -> bool {
        let mut st = state_lock(&self.inner);
        for xp in &mut st.xport_protos {
            if xp.0 == proto {
                xp.1 = v; // cc:958 (no guard)
                return true;
            }
        }
        false
    }

    /// h:419 / cc:980-1010 — service visibility. The found face flips
    /// `.visibility` + the num_visible_services count (ground's
    /// `assert(num_visible_services > 0)` cc:988 compiles out under
    /// NDEBUG; the plain -= is the release fold, guarded by
    /// `s.visibility` so the count cannot underflow), clears the info
    /// faces + `user[0]` + banner_updated on hide (cc:999-1003 verbatim),
    /// and folds the payload face through the _no_lock seat (cc:1006).
    pub fn set_service_visibility(&self, port: Port, proto: IpProtocol, v: bool) -> bool {
        let mut guard = state_lock(&self.inner);
        // Bind the inner state once so the count update (a disjoint field
        // of st) does not re-borrow the MutexGuard while st.services is
        // iterated (two DerefMut borrows of the guard = E0499; disjoint
        // fields of one &mut HostTrackerState are legal).
        let st: &mut HostTrackerState = &mut *guard;
        for s in &mut st.services {
            if s.port == port && s.proto == proto {
                if s.visibility && !v {
                    // cc:987-989: assert(num_visible_services > 0) then
                    // num_visible_services--. The <cassert> assert compiles
                    // out under NDEBUG (release); the plain -= is the release
                    // fold (the `s.visibility` guard keeps the count >= 1).
                    st.num_visible_services -= 1;
                } else if !s.visibility && v {
                    // cc:995-997: num_visible_services++ (no assert)
                    st.num_visible_services += 1;
                }
                s.visibility = v;
                if !s.visibility {
                    // cc:999-1003 verbatim
                    for info in &mut s.info {
                        info.visibility = false;
                    }
                    u4_set_info_str_empty(&mut s.user);
                    s.banner_updated = false;
                }
                // cc:1006: set_payload_visibility_no_lock(s.payloads, v,
                // s.num_visible_payloads)
                set_payload_visibility_no_lock(&mut s.payloads, v, &mut s.num_visible_payloads);
                return true;
            }
        }
        false
    }

    /// h:420 / cc:1012-1030 — client visibility. NOTE ground's loop has
    /// NO `break` (cc:1017-1028): it flips EVERY client matching the
    /// `==` (id+service only — HostClient::operator==, twin :256-272) and
    /// returns `deleted` (true if ANY matched). Ported verbatim incl. the
    /// no-break quirk (the twin pins it: two clients with the same
    /// id+service both flip).
    pub fn set_client_visibility(&self, hc: &HostClient, v: bool) -> bool {
        let mut guard = state_lock(&self.inner);
        let st: &mut HostTrackerState = &mut *guard; // disjoint-field borrows (see set_service_visibility)
        let mut deleted = false;
        for c in &mut st.clients {
            if c.id == hc.id && c.service == hc.service {
                if c.visibility && !v {
                    // cc:1019-1021: assert(num_visible_clients > 0) then --
                    // (assert compiles out under NDEBUG; the `c.visibility`
                    // guard keeps the count >= 1).
                    st.num_visible_clients -= 1;
                } else if !c.visibility && v {
                    // cc:1023-1024: num_visible_clients++ (no assert)
                    st.num_visible_clients += 1;
                }
                c.visibility = v;
                // cc:1027: set_payload_visibility_no_lock(c.payloads, v,
                // c.num_visible_payloads)
                set_payload_visibility_no_lock(&mut c.payloads, v, &mut c.num_visible_payloads);
                deleted = true;
            }
        }
        deleted
    }

    /// h:438 / cc:1127-1131 — flows_lock + insert. The raw-pointer seat:
    /// RNAFlow is unported (no Rust RNAFlow type — grep), so the face
    /// takes an opaque `*mut c_void` (the U2 seat's element type) and
    /// NEVER dereferences it (no unsafe; pointer is only stored). The
    /// ground set is h:472 `std::unordered_set<RNAFlow*>` — whose
    /// `insert` is IDEMPOTENT (re-adding an existing pointer does not
    /// grow the set) — so the Vec seat folds that face with a `ptr::eq`
    /// presence check (pointers compared, never dereferenced).
    pub fn add_flow(&self, flow: *mut c_void) {
        let mut flows = self.flows_lock.lock().unwrap_or_else(|e| e.into_inner());
        if flows.iter().any(|f| std::ptr::eq(*f, flow)) {
            return;
        }
        flows.push(flow);
    }

    /// h:440 / cc:1133-1137 — flows_lock + remove (first match; ground's
    /// `erase(ptr)` removes ONE occurrence from the unordered_set).
    pub fn remove_flow(&self, flow: *mut c_void) {
        let mut flows = self.flows_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = flows.iter().position(|f| std::ptr::eq(*f, flow)) {
            flows.remove(pos);
        }
    }

    /// h:439 / cc:1139-1170 — the clear-all face. The ground's 30-line
    /// locking comment (cc:1140-1168) rides verbatim as a doc comment:
    /// this face locks flows_lock and NOT host_tracker_lock, because
    /// ground reaches it from LRU::update() which the allocator calls
    /// from an add_<> op that ALREADY holds the host_tracker_lock
    /// (locking it here would deadlock); the separate mutex protects the
    /// flows set only. The `rna_flow->clear_ht(*this)` loop has NO Rust
    /// callable (RNAFlow unported) — the face folds to the clear (the
    /// documented deviation; the count face `flows_count` exposes the
    /// set size for the twin).
    ///
    /// # Safety contract
    /// `flow` pointers are opaque seats; this face never dereferences
    /// them (no unsafe in the landed face — the pointers only move).
    pub fn remove_flows(&self) {
        let mut flows = self.flows_lock.lock().unwrap_or_else(|e| e.into_inner());
        flows.clear();
    }

    /// Twin-observable count face for the flows seat (ground h:472
    /// `flows.size()` has no public getter — the twin needs a face; the
    /// count rides the same flows_lock, no extra lock order).
    pub fn flows_count(&self) -> usize {
        let flows = self.flows_lock.lock().unwrap_or_else(|e| e.into_inner());
        flows.len()
    }

    /// h:442 / cc:1173-1194 — update_cache_interface. Ground:
    /// early-return when `idx == cache_idx and cache_interface ==
    /// host_cache.seg_list[idx]`; else store idx + fetch the seg +
    /// update_allocator (x6: macs/network_protos/xport_protos/services/
    /// clients/ua_fps) + update_set_allocator (x5: tcp/udp/smb/cpe/
    /// deviceinfo_fpids) on the 11 containers
    /// (host_cache_segmented.h:385-401: "erase it for speed" — the
    /// containers are REPLACED with allocator-bound empties). The Rust
    /// fold: store `cache_idx` + set `cache_interface` to the raw seat
    /// (null — the seg_list is part of the host_cache stub; the raw seat
    /// is stored, never dereferenced) + clear the 11 containers (the
    /// ground's erase-to-empty fold; the containers are plain Vec/
    /// BTreeSet seats with no allocator binding to move; clear ORDER
    /// deviates from ground — final state identical). The early
    /// return compares `idx == cache_idx and cache_interface == null`
    /// (the seg_list face's fold: a null seat == "no segment fetched").
    pub fn update_cache_interface(&self, idx: u8) {
        let mut st = state_lock(&self.inner);
        if idx == st.cache_idx && st.cache_interface.is_null() {
            return;
        }
        st.cache_idx = idx;
        st.cache_interface = std::ptr::null_mut();
        // cc:1183-1193: update_allocator x6 + update_set_allocator x5 = 11
        // containers (host_cache_segmented.h:385-401 erases the containers;
        // the Rust plain-container seats fold to clear()).
        st.macs.clear();
        st.network_protos.clear();
        st.xport_protos.clear();
        st.services.clear();
        st.clients.clear();
        st.tcp_fpids.clear();
        st.udp_fpids.clear();
        st.smb_fpids.clear();
        st.cpe_fpids.clear();
        st.deviceinfo_fpids.clear();
        st.ua_fps.clear();
    }

    /// h:444 inline — `get_cache_interface() { return cache_interface; }`
    /// (ground: NO lock — inline). The Rust seat is the raw field; the
    /// read rides state_lock (same single-load deviation as get_cache_idx).
    pub fn get_cache_interface(&self) -> *mut CacheInterface {
        let st = state_lock(&self.inner);
        st.cache_interface
    }

    /// h:343 / cc:1234-1405 — the full stringify face. The ground appends
    /// to an out `string&`; the Rust face RETURNS the String (the owned
    /// fold of the out-param; the twin asserts the ground gtest literals
    /// verbatim — test/host_tracker_test.cc:402-412 + :425-442). Every
    /// face below is verbatim: the comma-join `--total ? ", " : ""`
    /// idiom, the REVERSE iteration over network/xport protos
    /// (crbegin->crend, cc:1342-1345/1349-1352), the `(uint8_t)s.proto`
    /// cast face (cc:1261), the `s.inferred_appid` "inferred" tag
    /// (cc:1266-1268), the payload-count string face (cc:1275-1285), and
    /// the device-name/hardware tails (cc:1399-1404). The `to_*_string`
    /// helpers are the file-private statics cc:1219-1232 (they land as
    /// the private helpers below, NOT re-declared here).
    pub fn stringify(&self) -> String {
        let st = state_lock(&self.inner);
        let mut out = String::new();
        // cc:1238-1239
        out.push_str("\n    type: ");
        out.push_str(u4_host_type_string(st.host_type));
        out.push_str(", ttl: ");
        out.push_str(&st.ip_ttl.to_string());
        out.push_str(", hops: ");
        out.push_str(&st.hops.to_string());
        out.push_str(", time: ");
        out.push_str(&u4_time_string(st.last_seen));
        // cc:1241-1252 macs
        if !st.macs.is_empty() {
            out.push_str("\nmacs size: ");
            out.push_str(&st.num_visible_macs.to_string());
            for m in &st.macs {
                if m.visibility {
                    out.push_str("\n    mac: ");
                    out.push_str(&u4_mac_string(&m.inner.mac));
                    out.push_str(", ttl: ");
                    out.push_str(&m.inner.ttl.to_string());
                    out.push_str(", primary: ");
                    out.push_str(&m.inner.primary.to_string());
                    out.push_str(", time: ");
                    out.push_str(&u4_time_string(m.inner.last_seen));
                }
            }
        }
        // cc:1254-1290 services
        if st.num_visible_services > 0 {
            out.push_str("\nservices size: ");
            out.push_str(&st.num_visible_services.to_string());
            for s in &st.services {
                if !s.visibility {
                    continue;
                }
                out.push_str("\n    port: ");
                out.push_str(&s.port.to_string());
                out.push_str(", proto: ");
                out.push_str(&((s.proto as u8).to_string()));
                if s.appid != APP_ID_NONE {
                    out.push_str(", appid: ");
                    out.push_str(&s.appid.to_string());
                    if s.inferred_appid {
                        out.push_str(", inferred");
                    }
                }
                // cc:1275-1284 (dump 41-51): per-info visibility skip
                // (cc:1277 `if (!i.visibility) continue;`) + first-byte
                // NUL guards (i.vendor[0] / i.version[0] != '\0');
                // u4_info_str truncates at the first NUL (matches the
                // C++ string(buf) ctor face).
                for i in &s.info {
                    if !i.visibility {
                        continue;
                    }
                    if i.vendor[0] != 0 {
                        out.push_str(", vendor: ");
                        out.push_str(&u4_info_str(&i.vendor));
                    }
                    if i.version[0] != 0 {
                        out.push_str(", version: ");
                        out.push_str(&u4_info_str(&i.version));
                    }
                }
                // cc:1286-1295 (dump 53-62): `--vis_payloads ? ", " : ""`
                // pre-decrement join — the separator rides iff the
                // DECREMENTED count != 0 (a stale num_visible_payloads
                // larger than the visible count leaves a trailing
                // ", "). wrapping_sub matches the C++ size_t wrap (no
                // panic face; release overflow-checks off).
                let mut vis_payloads = s.num_visible_payloads;
                if vis_payloads > 0 {
                    out.push_str(", payload");
                    if vis_payloads > 1 {
                        out.push_str("s: ");
                    } else {
                        out.push_str(": ");
                    }
                    for p in &s.payloads {
                        if p.1 {
                            out.push_str(&p.0.to_string());
                            vis_payloads = vis_payloads.wrapping_sub(1);
                            if vis_payloads != 0 {
                                out.push_str(", ");
                            }
                        }
                    }
                }
                let user = u4_info_str(&s.user);
                if !user.is_empty() {
                    out.push_str(", user: ");
                    out.push_str(&user);
                }
            }
        }
        // cc:1292-1323 clients
        if st.num_visible_clients > 0 {
            out.push_str("\nclients size: ");
            out.push_str(&st.num_visible_clients.to_string());
            for c in &st.clients {
                if !c.visibility {
                    continue;
                }
                out.push_str("\n    id: ");
                out.push_str(&c.id.to_string());
                out.push_str(", service: ");
                out.push_str(&c.service.to_string());
                let version = u4_info_str(&c.version);
                if !version.is_empty() {
                    out.push_str(", version: ");
                    out.push_str(&version);
                }
                // cc:1315-1322 (dump 82-91): same --vis_payloads join.
                let mut vis_payloads = c.num_visible_payloads;
                if vis_payloads > 0 {
                    out.push_str(", payload");
                    if vis_payloads > 1 {
                        out.push_str("s: ");
                    } else {
                        out.push_str(": ");
                    }
                    for p in &c.payloads {
                        if p.1 {
                            out.push_str(&p.0.to_string());
                            vis_payloads = vis_payloads.wrapping_sub(1);
                            if vis_payloads != 0 {
                                out.push_str(", ");
                            }
                        }
                    }
                }
            }
        }
        // cc:1329-1339 (dump 96-106): network protos, REVERSE iteration
        // (crbegin->crend). Ground's `total` is the FULL container size
        // (cc:1333) and decrements per PRINTED entry only — the stale
        // quirk rides verbatim (invisible entries leave a trailing
        // ", " after the last visible proto).
        let has_net = st.network_protos.iter().any(|(_, vis)| *vis);
        if has_net {
            out.push_str("\nnetwork proto: ");
            let mut total = st.network_protos.len();
            for proto in st.network_protos.iter().rev() {
                if proto.1 {
                    out.push_str(&proto.0.to_string());
                    total = total.wrapping_sub(1);
                    if total != 0 {
                        out.push_str(", ");
                    }
                }
            }
        }
        // cc:1341-1355 (dump 108-118): xport protos, REVERSE, same
        // full-size --total join.
        let has_x = st.xport_protos.iter().any(|(_, vis)| *vis);
        if has_x {
            out.push_str("\ntransport proto: ");
            let mut total = st.xport_protos.len();
            for proto in st.xport_protos.iter().rev() {
                if proto.1 {
                    out.push_str(&proto.0.to_string());
                    total = total.wrapping_sub(1);
                    if total != 0 {
                        out.push_str(", ");
                    }
                }
            }
        }
        // cc:1357-1360 tcp fpids
        if !st.tcp_fpids.is_empty() {
            out.push_str("\ntcp fingerprint: ");
            let total = st.tcp_fpids.len();
            for (i, fp) in st.tcp_fpids.iter().enumerate() {
                out.push_str(&fp.to_string());
                if i + 1 < total {
                    out.push_str(", ");
                }
            }
        }
        // cc:1362-1382 ua fps
        if !st.ua_fps.is_empty() {
            out.push_str("\nua fingerprint: ");
            let total = st.ua_fps.len();
            for (i, fp) in st.ua_fps.iter().enumerate() {
                out.push_str(&fp.fpid.to_string());
                out.push_str(" (type: ");
                out.push_str(&fp.fp_type.to_string());
                if fp.jail_broken {
                    out.push_str(", jail-broken");
                }
                if fp.device[0] != 0 { // cc:1370 (dump 137): device[0] != '\0'
                    out.push_str(", device: ");
                    out.push_str(&u4_info_str(&fp.device));
                }
                out.push(')');
                if i + 1 < total {
                    out.push_str(", ");
                }
            }
        }
        // cc:1384-1387 udp fpids
        if !st.udp_fpids.is_empty() {
            out.push_str("\nudp fingerprint: ");
            let total = st.udp_fpids.len();
            for (i, fp) in st.udp_fpids.iter().enumerate() {
                out.push_str(&fp.to_string());
                if i + 1 < total {
                    out.push_str(", ");
                }
            }
        }
        // cc:1389-1397 smb + deviceinfo fpids
        if !st.smb_fpids.is_empty() {
            out.push_str("\nsmb fingerprint: ");
            let total = st.smb_fpids.len();
            for (i, fp) in st.smb_fpids.iter().enumerate() {
                out.push_str(&fp.to_string());
                if i + 1 < total {
                    out.push_str(", ");
                }
            }
        }
        if !st.deviceinfo_fpids.is_empty() {
            out.push_str("\ndeviceinfo fingerprint: ");
            let total = st.deviceinfo_fpids.len();
            for (i, fp) in st.deviceinfo_fpids.iter().enumerate() {
                out.push_str(&fp.to_string());
                if i + 1 < total {
                    out.push_str(", ");
                }
            }
        }
        // cc:1399-1404 device name + hardware tails
        if !st.device_name.is_empty() {
            out.push_str("\ndevice name: ");
            out.push_str(&st.device_name);
        }
        if !st.hardware.is_empty() {
            out.push_str("\nhardware: ");
            out.push_str(&st.hardware);
        }
        out
    }
}

/// cc:1229-1232 — to_host_type_string (the `host_types[type]` array face;
/// the local static array below indexes by the u32 discriminant — the
/// `assert` face folds to the 5-entry bound, HOST_TYPES[..4], the same
/// span ground's array covers; no panic face — out-of-range cannot
/// occur for a landed HostType).
fn u4_host_type_string(t: HostType) -> &'static str {
    const HOST_TYPES: [&str; 5] = ["Host", "Router", "Bridge", "NAT", "Load Balancer"];
    let idx = t as usize;
    if idx < HOST_TYPES.len() {
        HOST_TYPES[idx]
    } else {
        ""
    }
}

/// cc:1210-1217 — to_time_string: `gmtime` + `strftime("%F %T")` =
/// "YYYY-MM-DD HH:MM:SS" UTC. The civil-date face is a LOCAL copy of the
/// utils/util.rs:71 `civil_from_days` algorithm (that face is file-
/// private in a pinned shared file; the twin pins this copy instead —
/// see the import-block note). `p_time` is a uint32_t epoch second.
fn u4_civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

/// cc:1210-1217 — the formatted face ("YYYY-MM-DD HH:MM:SS", UTC).
fn u4_time_string(p_time: u32) -> String {
    let days = (p_time / 86400) as i64;
    let secs = (p_time % 86400) as u32;
    let (y, m, d) = u4_civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        y,
        m,
        d,
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

/// cc:1219-1225 — to_mac_string: "%02X:%02X:%02X:%02X:%02X:%02X".
fn u4_mac_string(mac: &[u8; MAC_SIZE]) -> String {
    mac.iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<String>>()
        .join(":")
}

/// The NUL-trimmed view of an INFO_SIZE face (the ground's `*s.user` /
/// `i.vendor[0]` / `c.version[0]` guards + `string(...)` ctor reads up
/// to the NUL). Module-private (the NUL-str faces are module-private in
/// U3 too — extractors.rs:652 precedent).
fn u4_info_str(buf: &[u8; INFO_SIZE]) -> String {
    let end = buf.iter().position(|b| *b == 0).unwrap_or(INFO_SIZE);
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// The `s.user[0] = '\0';` clear face (cc:907/1002).
fn u4_set_info_str_empty(buf: &mut [u8; INFO_SIZE]) {
    buf[0] = 0;
}

/// h:504 / cc:964-978 — set_payload_visibility_no_lock: ground's private
/// `_no_lock` seat (`std::for_each` + the `[v,&num_vis]` lambda). Each flip
/// of a payload's visibility moves the in/out count by exactly 1 (ground's
/// `size_t& num_vis` folds to the owned `&mut usize`; the `++`/`--` ride
/// plain arithmetic — the `p.second != v` guard plus the count invariant
/// keep it in range, and release overflow-checks are off). MODULE-PRIVATE
/// (ground h:504 `_no_lock` group; the U3 free-fn pattern
/// find_service_no_lock:1524 / add_payload_no_lock:1548); callers hold the
/// state guard.
fn set_payload_visibility_no_lock(pv: &mut PayloadVector, v: bool, num_vis: &mut usize) {
    for p in pv.iter_mut() {
        if p.1 != v {
            p.1 = v;
            if v {
                *num_vis += 1; // cc:971 num_vis++
            } else {
                *num_vis -= 1; // cc:973 num_vis--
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
// measured cites (host_tracker.cc / host_tracker.h at HEAD 75864ffa; the
// U4 landing discharged the VLAN / device-name / visibility / flows /
// cache-interface / copy_data / stringify groups — those bullets below now
// read "LANDED (U4)" and cite the landing):
//
//  - SERVICE / APPLICATION / CLIENT group (U3 LANDED): add_client_payload
//    cc:399, add_service(cc:343, cc:450, cc:617), clear_service cc:385,
//    update_service_port cc:641, update_service_proto cc:648, get_appid
//    cc:490, get_service_count cc:507, update_service cc:625,
//    update_service_info cc:674, get_client_count cc:1068,
//    find_or_add_client cc:1084, add_payload cc:531, add_payload_no_lock
//    cc:161, find_service_no_lock/update_ha_no_lock/reset_service_info_no_lock/
//    find_and_add_service_no_lock (h:493-501). Still deferred from this
//    cluster: update_service_banner cc:736, update_service_user cc:754,
//    remove_inferred_services cc:791, add_tcp_fingerprint cc:803,
//    add_udp_fingerprint cc:810, add_smb_fingerprint cc:832,
//    add_deviceinfo_fingerprint cc:839, add_cpe_os_hash cc:870,
//    add_ua_fingerprint cc:1046. (set_payload_visibility_no_lock h:504/
//    cc:964 LANDED at U4 as the module-private free fn below — its U3
//    callers cc:904/911 are now live.)
//  - DEVICE NAME (LANDED U4): set_device_name cc:817-830,
//    get_deviceinfo_hardware cc:847-851, set_deviceinfo_hardware cc:853-868.
//    The brief's "set_priority_device_name"/"set_priority_hardware" do NOT
//    exist in ground (grep: no such method) — `priority` is an ARGUMENT.
//  - VLAN (LANDED U4): update_vlan cc:311-317, has_same_vlan cc:319-323,
//    get_vlan_details cc:325-331 (3 out-params -> the (cfi, priority, vid)
//    tuple; VlanTagHdr REUSED from rna_mac_cache.rs:113).
//  - VISIBILITY (LANDED U4, visibility=0 substitute): set_visibility
//    cc:877-927 (the cc:880 host_cache.get_valid_id fold -> the U2 ctor
//    seed 0; the clear-everything block ports verbatim), is_visible
//    cc:929-932 (visibility==0 fold), init_visibility h:395, get_visibility
//    h:410, set_network_proto_visibility cc:936, set_xproto_visibility
//    cc:950, set_service_visibility cc:980-1010, set_client_visibility
//    cc:1012-1030. STILL DEFERRED (no cc: body — header-inline scalars):
//    get_ip_ttl h:345, set_ip_ttl h:351, get_nat_count_start h:357,
//    set_nat_count_start h:363, get_nat_count h:370, set_nat_count h:376,
//    inc_nat_count h:382. (set_cache_idx h:389 + get_cache_idx h:401 LANDED
//    at U4 beside the cache_interface face — the cache_idx SEAT + accessors.)
//  - FLOWS (LANDED U4): add_flow cc:1127-1131, remove_flow cc:1133-1137,
//    remove_flows cc:1139-1170 over the flows_lock: Mutex<Vec<*mut c_void>>
//    seat. RNAFlow is unported, so `rna_flow->clear_ht(*this)` has no
//    callable target — remove_flows folds to the clear (the documented
//    deviation; the twin-observable `flows_count` face exposes the set size).
//  - CACHE INTERFACE (LANDED U4): update_cache_interface cc:1173-1194
//    (the ground erase-to-empty fold -> 11 container clears),
//    get_cache_interface h:444 (the null raw seat).
//  - COPY / STRINGIFY (LANDED U4): copy_data cc:333-340 (the C
//    `list<HostMac>*&` out-param -> the owned Some(Vec clone)/None tuple;
//    the caller-owns-delete face folds away), stringify cc:1234-1405 (the
//    ground `string& str` out-param -> the RETURNED String).
// ===========================================================================

// ---------------------------------------------------------------------------
// U3 IN-SOURCE TESTS (the ground TEST-host_tracker_* friend face, h:520-521):
// the _no_lock helpers (h:493-501) and the NUL-compare seats are MODULE-
// PRIVATE by design (dev U3-7: they ride the caller's lock), so the
// integration twin cannot reach them. These tests exercise them directly
// against a HostTrackerState obtained via HostTracker::new() + state_lock
// (the same lock posture the public faces use). Ground cites re-measured
// at HEAD 8cce840a. Token-scan law applies (no unwrap/expect/panic).
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    /// cc:513-529 find_service_no_lock: predicate (port && proto &&
    /// (visibility || appid-match)); invisible -> None; APP_ID_NONE never
    /// satisfies the cc:524-525 return face.
    #[test]
    fn u3_find_service_no_lock_faces() {
        let ht = HostTracker::new();
        let mut st = state_lock(&ht.inner);
        st.services.push(HostApplication::new(80, 6, 42, false)); // visible
        st.services.push(HostApplication {
            port: 81,
            proto: 6,
            appid: 43,
            visibility: false,
            ..HostApplication::default()
        });

        // cc:524-525 visible row + appid match -> Some
        assert_eq!(find_service_no_lock(&st, 80, 6, 42), Some(0));
        // cc:528 fallthrough: appid == APP_ID_NONE never satisfies cc:524
        assert_eq!(find_service_no_lock(&st, 80, 6, APP_ID_NONE), None);
        // cc:522-523 invisible row -> nullptr
        assert_eq!(find_service_no_lock(&st, 81, 6, 43), None);
        // cc:519 no (port,proto) row -> nullptr
        assert_eq!(find_service_no_lock(&st, 82, 6, 42), None);
        // cc:519 proto mismatch -> nullptr
        assert_eq!(find_service_no_lock(&st, 80, 17, 42), None);
    }

    /// cc:161-200 add_payload_no_lock: emplace / already-visible /
    /// invisible-slot swap / cap faces.
    #[test]
    fn u3_add_payload_no_lock_faces() {
        let ht = HostTracker::new();
        let mut st = state_lock(&ht.inner);
        st.services.push(HostApplication::new(80, 6, 42, false));

        // cc:196-197 emplace (fresh row, no invisible slot)
        assert!(add_payload_no_lock(7, &mut st.services[0], 4));
        assert_eq!(st.services[0].payloads, vec![(7, true)]);
        assert_eq!(st.services[0].num_visible_payloads, 1, "cc:197");

        // cc:169-171 already visible -> false
        assert!(!add_payload_no_lock(7, &mut st.services[0], 4));

        // cc:181-191 invisible-slot swap (cc:187 first=pld THEN cc:188
        // second=true — the ground order)
        st.services[0].payloads.push((9, false));
        assert!(add_payload_no_lock(8, &mut st.services[0], 4));
        assert_eq!(st.services[0].payloads[0], (7, true));
        assert_eq!(st.services[0].payloads[1], (8, true), "cc:187-188");
        assert_eq!(st.services[0].num_visible_payloads, 2, "cc:189");

        // cc:193-194 cap: all visible, len >= max -> false
        assert!(!add_payload_no_lock(11, &mut st.services[0], 2));
        assert_eq!(st.services[0].payloads.len(), 2);
    }

    /// cc:550-615 find_and_add_service_no_lock: emplace / match / appid-change
    /// (the cc:565 hits=1 then cc:571-572 hits=0 quirk) / never-seen /
    /// available-reuse / invisible-rediscovery faces.
    #[test]
    fn u3_find_and_add_service_no_lock_faces() {
        let ht = HostTracker::new();
        let mut st = state_lock(&ht.inner);
        let mut is_new = false;

        // cc:590-612 emplace path (no row, no invisible slot)
        let idx = find_and_add_service_no_lock(&mut st, 80, 6, 100, &mut is_new, 42, 0);
        assert_eq!(idx, Some(0));
        assert!(is_new, "cc:590");
        assert_eq!(st.services[0].appid, 42);
        assert_eq!(st.services[0].hits, 1, "cc:611 hits arg = 1");
        assert_eq!(st.services[0].last_seen, 100, "cc:611 lseen arg");
        assert_eq!(st.num_visible_services, 1, "cc:592");

        // cc:579-582 match path: hits++, last_seen refresh
        is_new = false;
        let idx = find_and_add_service_no_lock(&mut st, 80, 6, 200, &mut is_new, 42, 0);
        assert_eq!(idx, Some(0));
        assert!(!is_new, "visible match with last_seen!=0 leaves is_new");
        assert_eq!(st.services[0].hits, 2, "cc:580");
        assert_eq!(st.services[0].last_seen, 200, "cc:582");

        // cc:560-572 appid-change on a VISIBLE row: hits=1 (cc:565) then 0
        // (cc:571-572) — the ground quirk, ported exactly
        let idx = find_and_add_service_no_lock(&mut st, 80, 6, 300, &mut is_new, 7, 0);
        assert_eq!(idx, Some(0));
        assert!(is_new, "cc:564");
        assert_eq!(st.services[0].appid, 7, "cc:562");
        assert_eq!(st.services[0].hits, 0, "cc:565 hits=1 then cc:571-572 hits=0");
        assert_eq!(st.services[0].last_seen, 300);

        // cc:574-578 never-seen row (last_seen == 0): is_new, hits=1
        st.services[0].last_seen = 0;
        let idx = find_and_add_service_no_lock(&mut st, 80, 6, 400, &mut is_new, 7, 0);
        assert_eq!(idx, Some(0));
        assert!(is_new, "cc:576");
        assert_eq!(st.services[0].hits, 1, "cc:577");
        assert_eq!(st.services[0].last_seen, 400);

        // cc:586-587 + cc:593-607 invisible-slot reuse (available face)
        st.services.push(HostApplication {
            port: 90,
            proto: 6,
            appid: 99,
            visibility: false,
            ..HostApplication::default()
        });
        let idx = find_and_add_service_no_lock(&mut st, 91, 17, 500, &mut is_new, 8, 0);
        assert_eq!(idx, Some(1), "cc:606 return available");
        assert!(is_new, "cc:590");
        assert_eq!(st.services[1].port, 91, "cc:595");
        assert_eq!(st.services[1].proto, 17, "cc:596");
        assert_eq!(st.services[1].appid, 8, "cc:597");
        assert_eq!(st.services[1].hits, 1, "cc:598");
        assert_eq!(st.services[1].last_seen, 500, "cc:599");
        assert!(!st.services[1].inferred_appid, "cc:600");
        assert!(st.services[1].visibility, "cc:605");
        assert_eq!(st.num_visible_services, 2, "cc:592 (reuse also counts)");

        // cc:560-570 invisible-row rediscovery (appid change + invisible)
        st.services.push(HostApplication {
            port: 83,
            proto: 6,
            appid: APP_ID_NONE,
            visibility: false,
            ..HostApplication::default()
        });
        let idx = find_and_add_service_no_lock(&mut st, 83, 6, 700, &mut is_new, 45, 0);
        assert_eq!(idx, Some(2));
        assert!(is_new, "cc:564");
        assert_eq!(st.services[2].appid, 45, "cc:562");
        assert_eq!(st.services[2].hits, 1, "cc:565");
        assert!(st.services[2].visibility, "cc:568");
        assert_eq!(st.num_visible_services, 3, "cc:569");
    }

    /// cc:609-614 the max_services cap face: nullptr at the cap, with the
    /// cc:592 num_visible_services++ landing BEFORE the cap check (ground
    /// quirk); max_services == 0 == no cap (h:501 default).
    #[test]
    fn u3_find_and_add_service_no_lock_cap() {
        let ht = HostTracker::new();
        let mut st = state_lock(&ht.inner);
        st.services.push(HostApplication::new(80, 6, 42, false));
        st.services.push(HostApplication::new(81, 6, 43, false));
        st.num_visible_services = 2;
        let mut is_new = false;
        let idx = find_and_add_service_no_lock(&mut st, 82, 6, 600, &mut is_new, 44, 2);
        assert_eq!(idx, None, "cc:614 return nullptr");
        assert!(is_new, "cc:590");
        assert_eq!(st.services.len(), 2, "no row added at the cap");
        assert_eq!(st.num_visible_services, 3, "cc:592 increments before cc:609");
        // max_services == 0 -> no cap (h:501 default)
        let idx = find_and_add_service_no_lock(&mut st, 82, 6, 601, &mut is_new, 44, 0);
        assert_eq!(idx, Some(2), "cc:611-612");
        assert_eq!(st.services.len(), 3);
    }

    /// cc:654-666 update_ha_no_lock: appid reconciliation both directions +
    /// visible-only info copy + hits copy.
    #[test]
    fn u3_update_ha_no_lock_faces() {
        // cc:656-659: dst NONE -> dst takes src's appid; else src takes dst's
        let mut dst = HostApplication::new(80, 6, APP_ID_NONE, false);
        let mut src = HostApplication::new(80, 6, 42, false);
        src.hits = 5;
        update_ha_no_lock(&mut dst, &mut src);
        assert_eq!(dst.appid, 42, "cc:657");
        assert_eq!(dst.hits, 5, "cc:665");

        let mut dst2 = HostApplication::new(80, 6, 7, false);
        let mut src2 = HostApplication::new(80, 6, 42, false);
        update_ha_no_lock(&mut dst2, &mut src2);
        assert_eq!(src2.appid, 7, "cc:659");

        // cc:661-663: only VISIBLE info rows copy
        let mut dst3 = HostApplication::new(80, 6, 1, false);
        let mut src3 = HostApplication::new(80, 6, 1, false);
        src3.info.push(HostApplicationInfo::new(Some("ver"), Some("ven")));
        let mut invis = HostApplicationInfo::new(Some("ver2"), Some("ven2"));
        invis.visibility = false;
        src3.info.push(invis);
        update_ha_no_lock(&mut dst3, &mut src3);
        assert_eq!(dst3.info.len(), 1, "cc:662 visible-only copy");
        assert_eq!(dst3.info[0].version, src3.info[0].version);
    }

    /// cc:668-672 reset_service_info_no_lock: clear() keeps the capacity
    /// (the cc:670 comment).
    #[test]
    fn u3_reset_service_info_no_lock_keeps_capacity() {
        let mut ha = HostApplication::new(80, 6, 42, false);
        ha.info.push(HostApplicationInfo::new(Some("ver"), Some("ven")));
        let cap = ha.info.capacity();
        reset_service_info_no_lock(&mut ha);
        assert!(ha.info.is_empty(), "cc:671");
        assert_eq!(ha.info.capacity(), cap, "cc:670 comment: clear() keeps capacity");
    }

    /// The NUL-compare seats (cc:693-694 / cc:1093 strncmp faces).
    #[test]
    fn u3_strn_eq_buf_faces() {
        let mut buf = [0u8; INFO_SIZE];
        buf[0] = b'a';
        buf[1] = b'b';
        assert!(strn_eq_buf("ab", &buf));
        assert!(!strn_eq_buf("abc", &buf), "buf NUL at [2] vs 'c'");
        assert!(!strn_eq_buf("a", &buf), "C strncmp: 'a' != 'ab'");
        let zero = [0u8; INFO_SIZE];
        assert!(strn_eq_buf("", &zero), "both NUL at [0]");
        // the INFO_SIZE-1 window: 31 bytes compare, the NUL tail does not
        let mut wide = [b'x'; INFO_SIZE];
        wide[INFO_SIZE - 1] = 0;
        assert!(strn_eq_buf(&"x".repeat(INFO_SIZE - 1), &wide), "31-byte window");
    }

    /// cc:1092-1093 client_version_matches: the null/version faces.
    #[test]
    fn u3_client_version_matches_faces() {
        let c = HostClient::new(1, Some("1.0"), 2);
        assert!(client_version_matches(&c, Some("1.0")));
        assert!(!client_version_matches(&c, Some("2.0")));
        assert!(!client_version_matches(&c, None), "cc:1092: version set + null face -> false");
        let c2 = HostClient::new(1, None, 2);
        assert!(client_version_matches(&c2, None), "cc:1092: empty version + null face");
        assert!(!client_version_matches(&c2, Some("x")));
    }
}