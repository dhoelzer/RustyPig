//! `pub_sub/deviceinfo_events.h` (126 L, md5 `862b7ab6277a7d14909c3c59b9e636da`).
//!
//! The DeviceInfoEvent class is used to store device information extracted from
//! network protocols such as MDNS (multicast DNS). Device information includes
//! device names and key-value attribute pairs that describe device characteristics
//! like model, manufacturer, services, etc.
//! Ground: `/opt/data/snort3-src/src/pub_sub/deviceinfo_events.h`.
//!
//! Deviations:
//! - The C `DeviceInfoEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `std::string`, `std::map`, `std::vector` — folded as raw pointers per the KD sections.

use std::os::raw::c_void;

/// `DeviceInfoEventIds` (deviceinfo_events.h:35).
/// Device info event IDs.
pub struct DeviceInfoEventIds {
    // Stub: C integration point.
}

/// `DEVINFO_SERVICE_NULL` (deviceinfo_events.h:45).
pub const DEVINFO_SERVICE_NULL: &str = "*";

/// `DEVINFO_META_SERVICE_TYPE` (deviceinfo_events.h:46).
pub const DEVINFO_META_SERVICE_TYPE: &str = "service_type";

/// `DEVINFO_KEY_DEVICENAME` (deviceinfo_events.h:47).
pub const DEVINFO_KEY_DEVICENAME: &str = "devicename";

/// `DeviceInfoEvent` (deviceinfo_events.h:50-120).
/// DataEvent that contains device identification data.
pub struct DeviceInfoEvent {
    // Stub: C integration point.
}

impl DeviceInfoEvent {
    // Stub: C integration point.
}
