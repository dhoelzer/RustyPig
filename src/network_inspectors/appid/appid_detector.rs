//! Port of snort3 src/network_inspectors/appid/appid_detector.h:
//! the detector data types that need no live inspector / packet /
//! session seats. Ground: appid_detector.h 182 L.
//!
//! Fold notes (house style — every implemented face cites its ground
//! line range):
//! * `enum DetectorType` (h:45-56) folds to a Rust enum with repr.
//! * `struct AppIdFlowContentPattern` (h:58-65) folds to an owned
//!   struct; the ground `const uint8_t* pattern` raw pointer folds to
//!   `Vec<u8>` (owned bytes) so the port avoids raw-pointer lifetimes.
//! * `struct ServiceDetectorPort` (h:68-73) folds to an owned struct.
//! * `enum APPID_STATUS_CODE` (h:94-106) folds to a Rust enum with
//!   explicit discriminants (ground has negative codes).
//! * `#define STATE_ID_MAX_VALID_COUNT 5` (h:43) folds to a const.
//! * `class AppIdDiscoveryArgs` (h:76-91) DOCUMENTED-DEFERRED — needs
//!   `AppIdSession&`, `snort::Packet*`, `AppidChangeBits&` (all live
//!   runtime seats).
//! * `class AppIdDetector` (h:108-182) DOCUMENTED-DEFERRED — virtual
//!   detector interface needs the inspector / packet / odp seats.
//! * `typedef std::vector<AppRegistryEntry> FlowApplicationInfo`
//!   (h:57) DOCUMENTED-DEFERRED — `AppRegistryEntry` unported.

// Ground appid_detector.h:43 `#define STATE_ID_MAX_VALID_COUNT 5`.
/// Ground h:43 `STATE_ID_MAX_VALID_COUNT 5`.
pub const STATE_ID_MAX_VALID_COUNT: usize = 5;

/// Port of the ground `enum DetectorType` (h:45-56).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum DetectorType {
    /// `DETECTOR_TYPE_DECODER` (h:47) = 0.
    DetectorTypeDecoder = 0,
    /// `DETECTOR_TYPE_NETFLOW` (h:48) = 1.
    DetectorTypeNetflow = 1,
    /// `DETECTOR_TYPE_PORT` (h:49) = 2.
    DetectorTypePort = 2,
    /// `DETECTOR_TYPE_DERIVED` (h:50) = 3.
    DetectorTypeDerived = 3,
    /// `DETECTOR_TYPE_CONFLICT` (h:51) = 4.
    DetectorTypeConflict = 4,
    /// `DETECTOR_TYPE_PATTERN` (h:52) = 5.
    DetectorTypePattern = 5,
    /// `DETECTOR_TYPE_NOT_SET` (h:53) = 6.
    DetectorTypeNotSet = 6,
}

/// Port of the ground `struct AppIdFlowContentPattern` (h:58-65).
/// Ground `const uint8_t* pattern` folds to owned `Vec<u8>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppIdFlowContentPattern {
    /// Ground h:60 `const uint8_t* pattern` — folded to owned bytes.
    pub pattern: Vec<u8>,
    /// Ground h:61 `unsigned length` (u32).
    pub length: u32,
    /// Ground h:62 `int index`.
    pub index: i32,
    /// Ground h:63 `int nocase`.
    pub nocase: i32,
    /// Ground h:64 `unsigned appId` (u32).
    pub app_id: u32,
}

/// Port of the ground `struct ServiceDetectorPort` (h:68-73).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceDetectorPort {
    /// Ground h:70 `uint16_t port`.
    pub port: u16,
    /// Ground h:71 `IpProtocol proto` (u8).
    pub proto: u8,
    /// Ground h:72 `bool reversed_validation`.
    pub reversed_validation: bool,
}

/// Port of the ground `enum APPID_STATUS_CODE` (h:94-106).
/// These are the status codes returned by Lua (VDB/ODP) detectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum AppIdStatusCode {
    /// `APPID_SUCCESS` (h:96) = 0.
    AppIdSuccess = 0,
    /// `APPID_INPROCESS` (h:97) = 10.
    AppIdInprocess = 10,
    /// `APPID_NEED_REASSEMBLY` (h:98) = 11.
    AppIdNeedReassembly = 11,
    /// `APPID_NOT_COMPATIBLE` (h:99) = 12.
    AppIdNotCompatible = 12,
    /// `APPID_INVALID_CLIENT` (h:100) = 13.
    AppIdInvalidClient = 13,
    /// `APPID_REVERSED` (h:101) = 14.
    AppIdReversed = 14,
    /// `APPID_NOMATCH` (h:102) = 100.
    AppIdNomatch = 100,
    /// `APPID_ENULL` (h:103) = -10.
    AppIdENull = -10,
    /// `APPID_EINVALID` (h:104) = -11.
    AppIdEinvalid = -11,
    /// `APPID_ENOMEM` (h:105) = -12.
    AppIdEnomem = -12,
}

// Ground `AppIdDetector` (h:108-182) — DOCUMENTED-DEFERRED: the
// virtual detector interface needs the inspector / packet / odp seats.
// Ground `AppIdDiscoveryArgs` (h:76-91) — DOCUMENTED-DEFERRED: needs
// `AppIdSession&`, `snort::Packet*`, `AppidChangeBits&`.
// Ground `FlowApplicationInfo` (h:57) — DOCUMENTED-DEFERRED:
// `AppRegistryEntry` unported.
