//! Port of snort3 src/network_inspectors/appid/appid_discovery.h:
//! the scan-flag constants, the first-packet discovery enum, the
//! pattern-match node and the service-match struct. Ground:
//! appid_discovery.h (SCAN flags h:51-58, enum h:60-69, node h:72-89,
//! struct h:91-97).
//!
//! Fold notes (house style — every implemented face cites its ground
//! line range):
//! * The eight `SCAN_*` flags (h:51-58) fold to named consts.
//! * `enum FirstPktAppIdDiscovered` (h:60-69) folds to a Rust enum.
//! * `class AppIdPatternMatchNode` (h:72-89) folds to a Rust struct
//!   with a `valid_match` method. Ground `AppIdDetector* service`
//!   folds to a raw pointer `*mut c_void` (the detector interface is
//!   DOCUMENTED-DEFERRED; a null seat stands in for the pointer).
//! * `struct ServiceMatch` (h:91-97) folds to a Rust struct. Ground
//!   `ServiceMatch* next` and `ServiceDetector* service` fold to raw
//!   pointers; the `ServiceDetector` interface is DOCUMENTED-DEFERRED.
//! * `class AppIdDiscovery` (h:102) and its methods DOCUMENTED-DEFERRED
//!   — the discovery engine needs Packet / AppIdSession / SearchTool /
//!   AppIdInspector live seats.
//! * `typedef std::map<std::string, AppIdDetector*> AppIdDetectors`
//!   (h:99) DOCUMENTED-DEFERRED — `AppIdDetector` unported as a live
//!   interface.

// Ground appid_discovery.h:51-58 `SCAN_*` flags.
/// Ground h:51 `SCAN_SSL_CERTIFICATE_FLAG (1<<1)`.
pub const SCAN_SSL_CERTIFICATE_FLAG: u32 = 1 << 1;
/// Ground h:52 `SCAN_SSL_HOST_FLAG (1<<2)`.
pub const SCAN_SSL_HOST_FLAG: u32 = 1 << 2;
/// Ground h:53 `SCAN_HOST_PORT_FLAG (1<<3)`.
pub const SCAN_HOST_PORT_FLAG: u32 = 1 << 3;
/// Ground h:54 `SCAN_CERTVIZ_ENABLED_FLAG (1<<4)`.
pub const SCAN_CERTVIZ_ENABLED_FLAG: u32 = 1 << 4;
/// Ground h:55 `SCAN_SPOOFED_SNI_FLAG (1<<5)`.
pub const SCAN_SPOOFED_SNI_FLAG: u32 = 1 << 5;
/// Ground h:56 `SCAN_SSL_VERSION_FLAG (1<<6)`.
pub const SCAN_SSL_VERSION_FLAG: u32 = 1 << 6;
/// Ground h:57 `SCAN_SSL_ORG_UNIT_FLAG (1<<7)`.
pub const SCAN_SSL_ORG_UNIT_FLAG: u32 = 1 << 7;
/// Ground h:58 `SCAN_SSL_ALT_NAME (1<<8)`.
pub const SCAN_SSL_ALT_NAME: u32 = 1 << 8;

/// Port of the ground `enum FirstPktAppIdDiscovered` (h:60-69).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum FirstPktAppIdDiscovered {
    /// `NO_APPID_FOUND` (h:62) = 0.
    NoAppIdFound = 0,
    /// `FIRST_CLIENT_APPID_FOUND` (h:63) = 1.
    FirstClientAppIdFound = 1,
    /// `FIRST_SERVICE_APPID_FOUND` (h:64) = 2.
    FirstServiceAppIdFound = 2,
    /// `FIRST_PAYLOAD_APPID_FOUND` (h:65) = 3.
    FirstPayloadAppIdFound = 3,
    /// `FIRST_CLIENT_PAYLOAD_APPID_FOUND` (h:66) = 4.
    FirstClientPayloadAppIdFound = 4,
    /// `FIRST_SERVICE_PAYLOAD_APPID_FOUND` (h:67) = 5.
    FirstServicePayloadAppIdFound = 5,
    /// `FIRST_SERVICE_CLIENT_APPID_FOUND` (h:68) = 6.
    FirstServiceClientAppIdFound = 6,
    /// `FIRST_ALL_APPID_FOUND` (h:69) = 7.
    FirstAllAppIdFound = 7,
}

/// Port of the ground `class AppIdPatternMatchNode` (h:72-89).
#[derive(Debug, Clone, Copy)]
pub struct AppIdPatternMatchNode {
    /// Ground h:86 `AppIdDetector* service` — raw seat (detector
    /// interface DOCUMENTED-DEFERRED).
    pub service: *mut core::ffi::c_void,
    /// Ground h:87 `int pattern_start_pos`.
    pub pattern_start_pos: i32,
    /// Ground h:88 `unsigned size`.
    pub size: u32,
}

impl AppIdPatternMatchNode {
    /// Ground `AppIdPatternMatchNode(AppIdDetector* app_detector, int
    /// start, unsigned len)` (h:75-76).
    pub fn new(service: *mut core::ffi::c_void, start: i32, len: u32) -> Self {
        Self {
            service,
            pattern_start_pos: start,
            size: len,
        }
    }

    /// Ground `bool valid_match(int end_position)` (h:78-84):
    /// returns false iff `pattern_start_pos >= 0` AND
    /// `pattern_start_pos != end_position - size`.
    pub fn valid_match(&self, end_position: i32) -> bool {
        if self.pattern_start_pos >= 0
            && self.pattern_start_pos != end_position - self.size as i32
        {
            false
        } else {
            true
        }
    }
}

/// Port of the ground `struct ServiceMatch` (h:91-97).
#[derive(Debug, Clone, Copy)]
pub struct ServiceMatch {
    /// Ground h:93 `ServiceMatch* next` — raw seat (linked list).
    pub next: *mut ServiceMatch,
    /// Ground h:94 `unsigned count`.
    pub count: u32,
    /// Ground h:95 `unsigned size`.
    pub size: u32,
    /// Ground h:96 `ServiceDetector* service = nullptr` — raw seat
    /// (detector interface DOCUMENTED-DEFERRED).
    pub service: *mut core::ffi::c_void,
}

impl ServiceMatch {
    /// Ground `ServiceMatch()` value-init: next=null, count=0,
    /// size=0, service=nullptr.
    pub fn new() -> Self {
        Self {
            next: core::ptr::null_mut(),
            count: 0,
            size: 0,
            service: core::ptr::null_mut(),
        }
    }
}

impl Default for ServiceMatch {
    fn default() -> Self {
        Self::new()
    }
}

// Ground `class AppIdDiscovery` (h:102) — DOCUMENTED-DEFERRED: the
// discovery engine needs Packet / AppIdSession / SearchTool /
// AppIdInspector live seats. Ground `AppIdDetectors` typedef (h:99) —
// DOCUMENTED-DEFERRED: `AppIdDetector` unported as a live interface.
