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

// Later unit (NOT this file): the `HostTracker` CLASS (h:202-519) — the
// macs/services/clients/hostinfo caches, the lock, find_or_add_*,
// add_service, get_hostmac, the HostMac_t list (h:455), etc. The removed
// stub's `HostTracker` name seat is documented here; grep-verified zero
// external references to the stub before removal.
