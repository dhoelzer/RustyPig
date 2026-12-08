//! Row 123 — port of snort3 `pub_sub/appid_event_ids.h` (46 L / 1404 B,
//! md5 `f40ae971fa20a35eb3cb51b6fb373bdc`) — the APP-ID publish-subscribe
//! event-id seat; C names VERBATIM (the misc9 :461 naming-landmine law):
//! `AppIdEventIds`, `ANY_CHANGE`, `DEBUG_LOG`, `DHCP_DATA`, `DHCP_INFO`,
//! `FP_SMB_DATA`, `DOMAIN_FRONTING`, `num_ids`, `appid_pub_key`. Row
//! 123 is the FIFTH `pub_sub/` row (row 75 opened the chapter; row 80
//! landed cip_events; row 83 landed ssh_events; row 122 landed
//! external_event_ids).
//!
//! Ground test: NONE dedicated (no appid_event_ids unit test; the C
//! enumerators are CONSUMED by network_inspectors/appid/appid_inspector.cc,
//! network_inspectors/appid/appid_session.cc, network_inspectors/appid/
//! appid_module.cc, network_inspectors/binder/binder.cc,
//! network_inspectors/rna/rna_inspector.cc and the sibling pub_sub event
//! TUs — dhcp_events.h, smb_events.h, domain_fronting.h,
//! appid_debug_log_event.h, appid_events.h — but none is a unit test of
//! this id block; the row-80 cip_paf_test.cc / row-83 ssh_kexinit_test.cc
//! / row-122 precedent). The twin tests/appid_event_ids_parity_test.rs
//! rides the ground-header md5 identity + line counts + the
//! enum-constant faces + the pub-key tuple face.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 123):
//! - The h:24 `#include "framework/data_bus.h"` leg pulls ONLY the C
//!   `snort::PubKey` struct (framework/data_bus.h:44-:48), which has NO
//!   Rust analog in the ported code (the file_log.rs:101 / row-80
//!   cip_events.rs:32 / row-83 ssh_events.rs:32 / row-122
//!   external_event_ids.rs precedents record the same absence), so the
//!   h:42 namespace-scope `const PubKey appid_pub_key { "appid",
//!   AppIdEventIds::num_ids };` rides `pub const APPID_PUB_KEY: (&str,
//!   u32) = ("appid", APPID_EVENT_IDS_NUM_IDS);` — the tuple seat
//!   carries the two C fields verbatim.
//! - The C `enum : unsigned` anonymous enumerators (h:30-:40) ride
//!   `pub const` faces (the house enum-constant convention, the row-80
//!   cip_events.rs:38 / row-83 ssh_events.rs:50 / row-122
//!   external_event_ids.rs:44 precedents); `num_ids` rides
//!   `pub const APPID_EVENT_IDS_NUM_IDS: u32 = 6;` (the C `num_ids` is
//!   the count-of-enumerators sentinel; suffixed to avoid a bare-
//!   `num_ids` collision inside the module).

/// C `struct AppIdEventIds { enum : unsigned { ANY_CHANGE, DEBUG_LOG,
/// DHCP_DATA, DHCP_INFO, FP_SMB_DATA, DOMAIN_FRONTING, num_ids }; };`
/// (h:29-:40). The six enumerator names + the `num_ids` sentinel ride
/// `pub const` faces (the house enum-constant convention); the struct
/// itself is a marker seat (the C struct declares nothing but the
/// anonymous enum).
pub struct AppIdEventIds;

impl AppIdEventIds {
    /// h:32 `ANY_CHANGE` — the first enumerator (C ordinal 0).
    pub const ANY_CHANGE: u32 = 0;
    /// h:33 `DEBUG_LOG` (C ordinal 1).
    pub const DEBUG_LOG: u32 = 1;
    /// h:34 `DHCP_DATA` (C ordinal 2).
    pub const DHCP_DATA: u32 = 2;
    /// h:35 `DHCP_INFO` (C ordinal 3).
    pub const DHCP_INFO: u32 = 3;
    /// h:36 `FP_SMB_DATA` (C ordinal 4).
    pub const FP_SMB_DATA: u32 = 4;
    /// h:37 `DOMAIN_FRONTING` (C ordinal 5).
    pub const DOMAIN_FRONTING: u32 = 5;
    /// h:39 `num_ids` — the count-of-enumerators sentinel (C value 6);
    /// suffixed to avoid a bare-`num_ids` collision inside the module.
    pub const APPID_EVENT_IDS_NUM_IDS: u32 = 6;
}

/// C h:42 `const PubKey appid_pub_key { "appid", AppIdEventIds::num_ids };`
/// — the C `PubKey` struct (framework/data_bus.h:44-:48) has NO Rust
/// analog (the file_log.rs:101 / row-80 cip_events.rs:32 / row-83
/// ssh_events.rs:32 / row-122 external_event_ids.rs precedents); the
/// tuple seat carries the two C fields verbatim.
pub const APPID_PUB_KEY: (&str, u32) = ("appid", AppIdEventIds::APPID_EVENT_IDS_NUM_IDS);
