//! `network_inspectors/rna/rna_logger_common.h` (51 L, md5
//! `c5827733d08e2ba8adc27335119e88aa`).
//!
//! Common definitions between rna logger and pnd modules (ground :23).
//! Ground: `/opt/data/snort3-src/src/network_inspectors/rna/rna_logger_common.h`.
//!
//! Deviations:
//! - Ground has NO struct here — only `#define` event codes (h:24-49), so
//!   the constants ride flat `pub const` faces (the house flat-constant
//!   convention; the grouped-marker-struct style of external_event_ids.rs
//!   applies only when the ground declares a C struct/enum to seat).
//! - Type choice: `u16`. Ground consumption (rna_logger_event.h:49-50)
//!   compares these codes against `uint16_t type; uint16_t subtype;`
//!   fields, and the maximum value (RUA_EVENT = 1004, h:47) fits u16.
//! - The bare stub `RnaLoggerCommon` struct + `new()` that occupied this
//!   file pre-port had zero consumers (grep `RnaLoggerCommon` in src/ and
//!   tests/ matched only the stub itself) and is removed; the ground has
//!   nothing for it to seat.

/// C `#define RNA_EVENT_NEW 1000` (rna_logger_common.h:24) — the RNA
/// "new record" event type.
pub const RNA_EVENT_NEW: u16 = 1000;

/// C `#define NEW_HOST 1` (rna_logger_common.h:25) — subtype of
/// RNA_EVENT_NEW.
pub const NEW_HOST: u16 = 1;

/// C `#define NEW_TCP_SERVICE 2` (rna_logger_common.h:26) — subtype of
/// RNA_EVENT_NEW.
pub const NEW_TCP_SERVICE: u16 = 2;

/// C `#define NEW_NET_PROTOCOL 3` (rna_logger_common.h:27) — subtype of
/// RNA_EVENT_NEW.
pub const NEW_NET_PROTOCOL: u16 = 3;

/// C `#define NEW_XPORT_PROTOCOL 4` (rna_logger_common.h:28) — subtype
/// of RNA_EVENT_NEW.
pub const NEW_XPORT_PROTOCOL: u16 = 4;

/// C `#define NEW_UDP_SERVICE 6` (rna_logger_common.h:29) — subtype of
/// RNA_EVENT_NEW.
pub const NEW_UDP_SERVICE: u16 = 6;

/// C `#define NEW_CLIENT_APP 7` (rna_logger_common.h:30) — subtype of
/// RNA_EVENT_NEW.
pub const NEW_CLIENT_APP: u16 = 7;

/// C `#define NEW_OS 8` (rna_logger_common.h:31) — subtype of
/// RNA_EVENT_NEW.
pub const NEW_OS: u16 = 8;

/// C `#define RNA_EVENT_CHANGE 1001` (rna_logger_common.h:33) — the RNA
/// "change record" event type.
pub const RNA_EVENT_CHANGE: u16 = 1001;

/// C `#define CHANGE_HOPS 5` (rna_logger_common.h:34) — subtype of
/// RNA_EVENT_CHANGE.
pub const CHANGE_HOPS: u16 = 5;

/// C `#define CHANGE_TCP_SERVICE_INFO 6` (rna_logger_common.h:35) —
/// subtype of RNA_EVENT_CHANGE.
pub const CHANGE_TCP_SERVICE_INFO: u16 = 6;

/// C `#define CHANGE_UDP_SERVICE_INFO 10` (rna_logger_common.h:36) —
/// subtype of RNA_EVENT_CHANGE.
pub const CHANGE_UDP_SERVICE_INFO: u16 = 10;

/// C `#define CHANGE_MAC_INFO 13` (rna_logger_common.h:37) — subtype of
/// RNA_EVENT_CHANGE.
pub const CHANGE_MAC_INFO: u16 = 13;

/// C `#define CHANGE_MAC_ADD 14` (rna_logger_common.h:38) — subtype of
/// RNA_EVENT_CHANGE.
pub const CHANGE_MAC_ADD: u16 = 14;

/// C `#define CHANGE_HOST_UPDATE 15` (rna_logger_common.h:39) — subtype
/// of RNA_EVENT_CHANGE.
pub const CHANGE_HOST_UPDATE: u16 = 15;

/// C `#define CHANGE_HOST_TYPE 16` (rna_logger_common.h:40) — subtype of
/// RNA_EVENT_CHANGE.
pub const CHANGE_HOST_TYPE: u16 = 16;

/// C `#define CHANGE_VLAN_TAG 18` (rna_logger_common.h:41) — subtype of
/// RNA_EVENT_CHANGE.
pub const CHANGE_VLAN_TAG: u16 = 18;

/// C `#define CHANGE_DEVICE_NAME 21` (rna_logger_common.h:42) — subtype
/// of RNA_EVENT_CHANGE.
pub const CHANGE_DEVICE_NAME: u16 = 21;

/// C `#define CHANGE_BANNER_UPDATE 24` (rna_logger_common.h:43) — subtype
/// of RNA_EVENT_CHANGE.
pub const CHANGE_BANNER_UPDATE: u16 = 24;

/// C `#define CHANGE_CLIENT_APP_UPDATE 32` (rna_logger_common.h:44) —
/// subtype of RNA_EVENT_CHANGE.
pub const CHANGE_CLIENT_APP_UPDATE: u16 = 32;

/// C `#define CHANGE_FULL_DHCP_INFO 33` (rna_logger_common.h:45) —
/// subtype of RNA_EVENT_CHANGE.
pub const CHANGE_FULL_DHCP_INFO: u16 = 33;

/// C `#define RUA_EVENT 1004` (rna_logger_common.h:47) — the user
/// authentication event type.
pub const RUA_EVENT: u16 = 1004;

/// C `#define CHANGE_USER_LOGIN 2` (rna_logger_common.h:48) — subtype of
/// RUA_EVENT.
pub const CHANGE_USER_LOGIN: u16 = 2;

/// C `#define FAILED_USER_LOGIN 5` (rna_logger_common.h:49) — subtype of
/// RUA_EVENT.
pub const FAILED_USER_LOGIN: u16 = 5;
