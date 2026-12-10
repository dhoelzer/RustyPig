//! `pub_sub/deviceinfo_events.h` (126 L, md5 `862b7ab6277a7d14909c3c59b9e636da`).
//!
//! The DeviceInfoEvent class is used to store device information extracted from
//! network protocols such as MDNS (multicast DNS). Device information includes
//! device names and key-value attribute pairs that describe device characteristics
//! like model, manufacturer, services, etc.
//! Ground: `/opt/data/snort3-src/src/pub_sub/deviceinfo_events.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :54) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `Packet` (ground :90) — folded as raw pointer.
//! - `snort::PubKey deviceinfo_pub_key` (ground :37) — NOT landed (needs data_bus).
//! - `get_deviceinfo_pub_id()` (ground :39-42) — NOT landed (needs DataBus::get_id).
//! - `std::map`/`std::vector`/`std::pair` — use Rust std collections.

use std::collections::HashMap;
use std::os::raw::c_void;

/// `DeviceInfoEventIds` (deviceinfo_events.h:35).
/// Event IDs for device information events published via DataBus.
pub struct DeviceInfoEventIds;

impl DeviceInfoEventIds {
    pub const DEVICEINFO: u32 = 0;
    pub const NUM_IDS: u32 = 1;
}

/// `DEVINFO_SERVICE_NULL` (deviceinfo_events.h:45).
pub const DEVINFO_SERVICE_NULL: &str = "*";

/// `DEVINFO_META_SERVICE_TYPE` (deviceinfo_events.h:46).
pub const DEVINFO_META_SERVICE_TYPE: &str = "service_type";

/// `DEVINFO_KEY_DEVICENAME` (deviceinfo_events.h:47).
pub const DEVINFO_KEY_DEVICENAME: &str = "devicename";

/// `DeviceInfoEvent::DeviceKey` (deviceinfo_events.h:60).
/// Composite key for unique device identification (protocol type, device name).
pub type DeviceKey = (String, String);

/// `DeviceInfoEvent::KeyValueVector` (deviceinfo_events.h:64).
/// Collection of device attributes as key-value pairs.
pub type KeyValueVector = Vec<(String, String)>;

/// `DeviceInfoEvent::DeviceInfoMap` (deviceinfo_events.h:69).
/// Maps device identifiers to their corresponding attribute collections.
pub type DeviceInfoMap = HashMap<DeviceKey, KeyValueVector>;

/// `DeviceInfoEvent` (deviceinfo_events.h:54-122).
/// DataEvent that contains device identification data including protocol type, device name, and attributes.
/// Inherits from `snort::DataEvent` — base NOT landed; packet folded as raw pointer.
pub struct DeviceInfoEvent {
    pkt: *const c_void, // const Packet* (ground :120)
    device_info_map: DeviceInfoMap,
}

impl DeviceInfoEvent {
    /// Constructor for multiple devices (ground :76-77).
    pub fn new(pkt: *const c_void, device_map: DeviceInfoMap) -> Self {
        Self { pkt, device_info_map: device_map }
    }

    /// Constructor for single device (ground :83-88).
    pub fn new_single(
        pkt: *const c_void,
        service_type: String,
        device_name: String,
        kv_pairs: KeyValueVector,
    ) -> Self {
        let mut map = HashMap::new();
        map.insert((service_type, device_name), kv_pairs);
        Self { pkt, device_info_map: map }
    }

    /// `get_packet` (deviceinfo_events.h:90-91, override).
    pub fn get_packet(&self) -> *const c_void {
        self.pkt
    }

    /// `get_device_info_map` (deviceinfo_events.h:93-94).
    pub fn get_device_info_map(&self) -> &DeviceInfoMap {
        &self.device_info_map
    }

    /// `get_key_value_pairs` (deviceinfo_events.h:100-105).
    /// Returns None if the specified device is not found in this event.
    pub fn get_key_value_pairs(&self, service_type: &str, device_name: &str) -> Option<&KeyValueVector> {
        self.device_info_map.get(&(service_type.to_string(), device_name.to_string()))
    }

    /// `get_device_count` (deviceinfo_events.h:108-109).
    pub fn get_device_count(&self) -> usize {
        self.device_info_map.len()
    }

    /// `get_total_kv_count` (deviceinfo_events.h:111-117).
    pub fn get_total_kv_count(&self) -> usize {
        self.device_info_map.values().map(|v| v.len()).sum()
    }
}