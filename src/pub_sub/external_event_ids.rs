//! Row 122 — port of snort3 `pub_sub/external_event_ids.h` (39 L / 1381 B,
//! md5 `c86471ce20d0b93acee372da8aafb154`) — the EXTERNAL publish-subscribe
//! event-id seat; C names VERBATIM (the misc9 :461 naming-landmine law):
//! `ExternalEventIds`, `CPE_OS_INFO`, `DATA_DECRYPT`, `EVE_PROCESS`,
//! `MCP_DETECTED`, `num_ids`, `external_pub_key`. Row 122 is the FOURTH
//! `pub_sub/` row (row 75 opened the chapter; row 80 landed cip_events;
//! row 83 landed ssh_events).
//!
//! Ground test: NONE dedicated (no external_event_ids unit test; the
//! C enumerators are CONSUMED by network_inspectors/rna/rna_inspector.cc,
//! network_inspectors/appid/appid_inspector.cc and the sibling
//! pub_sub event TUs — eve_process_event.h, data_decrypt_event.h,
//! mcp_detection_event.h — but none is a unit test of this id block; the
//! row-80 cip_paf_test.cc / row-83 ssh_kexinit_test.cc precedent). The
//! twin tests/external_event_ids_parity_test.rs rides the ground-header
//! md5 identity + line counts + the enum-constant faces + the pub-key
//! tuple face.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 122):
//! - The h:23 `#include "framework/data_bus.h"` leg pulls ONLY the C
//!   `snort::PubKey` struct (framework/data_bus.h:44-:48), which has NO
//!   Rust analog in the ported code (the file_log.rs:101 / row-80
//!   cip_events.rs:32 / row-83 ssh_events.rs:32 precedents record the
//!   same absence), so the h:36 namespace-scope `const snort::PubKey
//!   external_pub_key { "external", ExternalEventIds::num_ids };` rides
//!   `pub const EXTERNAL_PUB_KEY: (&str, u32) = ("external",
//!   EXTERNAL_EVENT_IDS_NUM_IDS);` — the tuple seat carries the two C
//!   fields verbatim.
//! - The C `enum : unsigned` anonymous enumerators (h:26-:34) ride
//!   `pub const` faces (the house enum-constant convention, the row-80
//!   cip_events.rs:38 / row-83 ssh_events.rs:50 precedents); `num_ids`
//!   rides `pub const EXTERNAL_EVENT_IDS_NUM_IDS: u32 = 4;` (the C
//!   `num_ids` is the count-of-enumerators sentinel; suffixed to avoid
//!   a bare-`num_ids` collision inside the module).

/// C `struct ExternalEventIds { enum : unsigned { CPE_OS_INFO,
/// DATA_DECRYPT, EVE_PROCESS, MCP_DETECTED, num_ids }; };` (h:25-:34).
/// The four enumerator names + the `num_ids` sentinel ride `pub const`
/// faces (the house enum-constant convention); the struct itself is a
/// marker seat (the C struct declares nothing but the anonymous enum).
pub struct ExternalEventIds;

impl ExternalEventIds {
    /// h:28 `CPE_OS_INFO` — the first enumerator (C ordinal 0).
    pub const CPE_OS_INFO: u32 = 0;
    /// h:29 `DATA_DECRYPT` (C ordinal 1).
    pub const DATA_DECRYPT: u32 = 1;
    /// h:30 `EVE_PROCESS` (C ordinal 2).
    pub const EVE_PROCESS: u32 = 2;
    /// h:31 `MCP_DETECTED` (C ordinal 3).
    pub const MCP_DETECTED: u32 = 3;
    /// h:33 `num_ids` — the count-of-enumerators sentinel (C value 4);
    /// suffixed to avoid a bare-`num_ids` collision inside the module.
    pub const EXTERNAL_EVENT_IDS_NUM_IDS: u32 = 4;
}

/// C h:36 `const snort::PubKey external_pub_key { "external",
/// ExternalEventIds::num_ids };` — the C `PubKey` struct (framework/
/// data_bus.h:44-:48) has NO Rust analog (the file_log.rs:101 /
/// row-80 cip_events.rs:32 / row-83 ssh_events.rs:32 precedent); the
/// tuple seat carries the two C fields verbatim.
pub const EXTERNAL_PUB_KEY: (&str, u32) = ("external", ExternalEventIds::EXTERNAL_EVENT_IDS_NUM_IDS);
