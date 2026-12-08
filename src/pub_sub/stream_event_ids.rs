//! Row 124 — port of snort3 `pub_sub/stream_event_ids.h` (49 L / 1510 B,
//! md5 `2e6f011a4a3cde3e2a301dca7678ecc6`) — the STREAM publish-subscribe
//! event-id seat; C names VERBATIM (the misc9 :461 naming-landmine law):
//! `StreamEventIds`, `IP_NEW_FLOW`, `IP_BIDIRECTIONAL`, `ICMP_NEW_FLOW`,
//! `ICMP_BIDIRECTIONAL`, `TCP_SYN`, `TCP_SYN_ACK`, `TCP_MIDSTREAM`,
//! `TCP_ESTABLISHED`, `UDP_NEW_FLOW`, `UDP_BIDIRECTIONAL`,
//! `HA_NEW_FLOW`, `num_ids`, `stream_pub_key`. Row 124 is the SIXTH
//! `pub_sub/` row (row 75 opened the chapter; row 80 landed cip_events;
//! row 83 landed ssh_events; row 122 landed external_event_ids; row 123
//! landed appid_event_ids).
//!
//! Ground test: NONE dedicated (no stream_event_ids unit test; the C
//! enumerators are CONSUMED by stream/stream.cc, stream/icmp/
//! icmp_session.cc, stream/ip/ip_session.cc, stream/base/stream_base.cc,
//! stream/base/stream_ha.cc, stream/udp/udp_session.cc, stream/tcp/
//! tcp_session.cc, tcp_state_listen.cc, tcp_stream_tracker.cc,
//! tcp_state_none.cc, network_inspectors/binder/binder.cc and
//! network_inspectors/rna/rna_inspector.cc — but none is a unit test of
//! this id block; the row-80 cip_paf_test.cc / row-83 ssh_kexinit_test.cc
//! / row-122 / row-123 precedent). The twin
//! tests/stream_event_ids_parity_test.rs rides the ground-header md5
//! identity + line counts + the enum-constant faces + the pub-key tuple
//! face.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 124):
//! - The h:23 `#include "framework/data_bus.h"` leg pulls ONLY the C
//!   `snort::PubKey` struct (framework/data_bus.h:44-:48), which has NO
//!   Rust analog in the ported code (the file_log.rs:101 / row-80
//!   cip_events.rs:32 / row-83 ssh_events.rs:32 / row-122 / row-123
//!   precedents record the same absence), so the h:47 global-scope
//!   `const snort::PubKey stream_pub_key { "stream",
//!   StreamEventIds::num_ids };` rides `pub const STREAM_PUB_KEY: (&str,
//!   u32) = ("stream", STREAM_EVENT_IDS_NUM_IDS);` — the tuple seat
//!   carries the two C fields verbatim. (The C struct is at GLOBAL scope
//!   here, unlike the namespaced appid/external seats; the Rust faces
//!   ride the module scope either way.)
//! - The C `enum : unsigned` anonymous enumerators (h:26-:45) ride
//!   `pub const` faces (the house enum-constant convention, the row-80
//!   cip_events.rs:38 / row-83 ssh_events.rs:50 / row-122 / row-123
//!   precedents); `num_ids` rides `pub const STREAM_EVENT_IDS_NUM_IDS:
//!   u32 = 11;` (the C `num_ids` is the count-of-enumerators sentinel;
//!   suffixed to avoid a bare-`num_ids` collision inside the module).

/// C `struct StreamEventIds { enum : unsigned { IP_NEW_FLOW,
/// IP_BIDIRECTIONAL, ICMP_NEW_FLOW, ICMP_BIDIRECTIONAL, TCP_SYN,
/// TCP_SYN_ACK, TCP_MIDSTREAM, TCP_ESTABLISHED, UDP_NEW_FLOW,
/// UDP_BIDIRECTIONAL, HA_NEW_FLOW, num_ids }; };` (h:25-:45). The eleven
/// enumerator names + the `num_ids` sentinel ride `pub const` faces (the
/// house enum-constant convention); the struct itself is a marker seat
/// (the C struct declares nothing but the anonymous enum).
pub struct StreamEventIds;

impl StreamEventIds {
    /// h:28 `IP_NEW_FLOW` — the first enumerator (C ordinal 0).
    pub const IP_NEW_FLOW: u32 = 0;
    /// h:29 `IP_BIDIRECTIONAL` (C ordinal 1).
    pub const IP_BIDIRECTIONAL: u32 = 1;
    /// h:31 `ICMP_NEW_FLOW` (C ordinal 2).
    pub const ICMP_NEW_FLOW: u32 = 2;
    /// h:32 `ICMP_BIDIRECTIONAL` (C ordinal 3).
    pub const ICMP_BIDIRECTIONAL: u32 = 3;
    /// h:34 `TCP_SYN` (C ordinal 4).
    pub const TCP_SYN: u32 = 4;
    /// h:35 `TCP_SYN_ACK` (C ordinal 5).
    pub const TCP_SYN_ACK: u32 = 5;
    /// h:36 `TCP_MIDSTREAM` (C ordinal 6).
    pub const TCP_MIDSTREAM: u32 = 6;
    /// h:37 `TCP_ESTABLISHED` (C ordinal 7).
    pub const TCP_ESTABLISHED: u32 = 7;
    /// h:39 `UDP_NEW_FLOW` (C ordinal 8).
    pub const UDP_NEW_FLOW: u32 = 8;
    /// h:40 `UDP_BIDIRECTIONAL` (C ordinal 9).
    pub const UDP_BIDIRECTIONAL: u32 = 9;
    /// h:42 `HA_NEW_FLOW` (C ordinal 10).
    pub const HA_NEW_FLOW: u32 = 10;
    /// h:44 `num_ids` — the count-of-enumerators sentinel (C value 11);
    /// suffixed to avoid a bare-`num_ids` collision inside the module.
    pub const STREAM_EVENT_IDS_NUM_IDS: u32 = 11;
}

/// C h:47 `const snort::PubKey stream_pub_key { "stream",
/// StreamEventIds::num_ids };` — the C `PubKey` struct (framework/
/// data_bus.h:44-:48) has NO Rust analog (the file_log.rs:101 / row-80
/// cip_events.rs:32 / row-83 ssh_events.rs:32 / row-122 / row-123
/// precedents); the tuple seat carries the two C fields verbatim.
pub const STREAM_PUB_KEY: (&str, u32) = ("stream", StreamEventIds::STREAM_EVENT_IDS_NUM_IDS);
