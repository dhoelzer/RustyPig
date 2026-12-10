//! `pub_sub/shadowtraffic_aggregator.h` (86 L, md5 `660a4e51c504cc1afcb3d270c7937bb2`).
//!
//! Shadow traffic aggregator.
//! Ground: `/opt/data/snort3-src/src/pub_sub/shadowtraffic_aggregator.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :65) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::PubKey shadowtraffic_pub_key` (ground :50, :54) — NOT landed (needs data_bus).
//! - Shadow traffic type defines (ground :26-31) — folded as raw u32 constants.

use std::os::raw::c_void;

/// Shadow traffic type defines (shadowtraffic_aggregator.h:26-31).
/// C `#define` macros; these are bitmaps for a single flow qualifying for multiple shadow traffic types.
pub const SHADOWTRAFFIC_TYPE_ENCRYPTED_DNS: u32 = 0x00000001;
pub const SHADOWTRAFFIC_TYPE_ECH: u32 = 0x00000002;
pub const SHADOWTRAFFIC_TYPE_EVASIVE_VPN: u32 = 0x00000004;
pub const SHADOWTRAFFIC_TYPE_MULTIHOP_PROXY: u32 = 0x00000008;
pub const SHADOWTRAFFIC_TYPE_DOMAIN_FRONTING: u32 = 0x00000010;
pub const SHADOWTRAFFIC_TYPE_FAKE_TLS: u32 = 0x00000020;

/// `ShadowTrafficDetectionSource` (shadowtraffic_aggregator.h:58-63).
/// C++ enum class `: uint8_t` — tracks which module detected the shadow traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowTrafficDetectionSource {
    NONE = 0,
    APPID = 1,
    EVE = 2,
    BOTH = 3,
}

/// `ShadowTrafficEventIds` (shadowtraffic_aggregator.h:39-47).
/// Shadow traffic event IDs (C++ anonymous enum `: unsigned`).
pub struct ShadowTrafficEventIds;

impl ShadowTrafficEventIds {
    pub const SHADOWTRAFFIC_FLOW_DETECTED: u32 = 0;
    pub const NUM_IDS: u32 = 1;
}

/// `ShadowTrafficEvent` (shadowtraffic_aggregator.h:65-85).
/// Inherits from `snort::DataEvent` — base NOT landed.
/// All faces are implemented (no C dependencies).
pub struct ShadowTrafficEvent {
    shadowtraffictype: u32, // (ground :79)
    server_name: String, // (ground :80)
    process_name: String, // (ground :81)
    application_name: String, // (ground :82)
    source: ShadowTrafficDetectionSource, // (ground :83)
}

impl ShadowTrafficEvent {
    /// Constructor (shadowtraffic_aggregator.h:67-72).
    pub fn new(shadowtraffic_type: u32, server_name: &str, process_name: &str, application_name: &str, src: ShadowTrafficDetectionSource) -> Self {
        Self {
            shadowtraffictype: shadowtraffic_type,
            server_name: server_name.to_string(),
            process_name: process_name.to_string(),
            application_name: application_name.to_string(),
            source: src,
        }
    }

    /// `get_shadowtraffic_type` (shadowtraffic_aggregator.h:75).
    pub fn get_shadowtraffic_type(&self) -> u32 {
        self.shadowtraffictype
    }

    /// `get_server_name` (shadowtraffic_aggregator.h:76).
    pub fn get_server_name(&self) -> &str {
        &self.server_name
    }

    /// `get_process_name` (shadowtraffic_aggregator.h:77).
    pub fn get_process_name(&self) -> &str {
        &self.process_name
    }

    /// `get_application_name` (shadowtraffic_aggregator.h:78).
    pub fn get_application_name(&self) -> &str {
        &self.application_name
    }

    /// `get_detection_source` (shadowtraffic_aggregator.h:80).
    pub fn get_detection_source(&self) -> ShadowTrafficDetectionSource {
        self.source
    }
}