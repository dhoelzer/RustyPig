//! Row 80 — port of snort3 `pub_sub/cip_events.cc` (36 L / 1339 B,
//! md5 `5402a1b5b46f0899728f9d229dee3fd9`) + `pub_sub/cip_events.h`
//! (57 L / 1795 B, md5 `b0f44509907a2433e716f535b75f3a84`) — ONE module
//! for the `.cc`+`.h` pair; C names VERBATIM (the misc9 :461
//! naming-landmine law): `CipEvent`, `CipEventIds`, `cip_pub_key`,
//! `DATA`, `num_ids`, `get_packet`, `get_event_data`. Row 80 is the
//! SECOND `pub_sub/` row (row 75 opened the chapter).
//!
//! Ground test: NONE (no cip_events test under
//! /opt/data/snort3-src/src/pub_sub/ or .../cip/test/ that exercises
//! CipEvent itself; cip_paf_test.cc is a PAF capture replay, not a
//! unit test of this event). The twin
//! tests/cip_events_parity_test.rs rides the ground-PAIR md5 identity
//! + the struct shape + the ctor/getter faces.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 80):
//! - The C base `snort::DataEvent` (framework/data_bus.h:47-:67) has NO
//!   Rust analog in the ported code (the file_cache_share.rs:95 and
//!   row-75 http_body_event.rs:15 precedents record the same absence),
//!   so the struct rides STANDALONE with the base omitted. The h:42
//!   `: public snort::DataEvent` never crosses the wall: nothing in the
//!   port publishes or subscribes data-bus events yet.
//! - The C `CipEventData` (h:40 forward decl; defined in
//!   service_inspectors/cip/cip.h) has NO Rust analog — the CIP service
//!   inspector NEVER landed. The member rides `*const u8` (the
//!   buffer_data.rs:59 house raw-pointer precedent) as an opaque seat;
//!   `get_event_data` returns the seat unchanged.
//! - The C `const snort::Packet*` member (h:53) rides `*const u8` for
//!   the same reason: `snort::Packet` is not landed as a Rust struct,
//!   and the event only stores + returns the pointer.
//! - The h:32 namespace-scope `const snort::PubKey cip_pub_key { "cip",
//!   CipEventIds::num_ids };` rides `pub const CIP_PUB_KEY: (&str, u32) =
//!   ("cip", CIP_EVENT_IDS_NUM_IDS);` — the C `PubKey` struct has no
//!   Rust analog (the file_log.rs:101 precedent records the same
//!   PubKey-absence); the tuple seat carries the two C fields verbatim.

/// C `struct CipEventIds { enum : unsigned { DATA, num_ids }; };`
/// (h:30). The `DATA` enumerator rides `pub const DATA: u32 = 0;`
/// (the house enum-constant convention); `num_ids` rides
/// `pub const CIP_EVENT_IDS_NUM_IDS: u32 = 1;` (the C `num_ids` is the
/// count-of-enumerators sentinel; C names it `num_ids`, the Rust const
/// is suffixed to avoid a bare-`num_ids` collision inside the module).
pub struct CipEventIds;

impl CipEventIds {
    /// h:30 `enum : unsigned { DATA, num_ids };`
    pub const DATA: u32 = 0;
    pub const CIP_EVENT_IDS_NUM_IDS: u32 = 1;
}

/// C h:32 `const snort::PubKey cip_pub_key { "cip",
/// CipEventIds::num_ids };` — the C `PubKey` struct (framework/
/// data_bus.h) has NO Rust analog (file_log.rs:101 precedent); the
/// tuple seat carries the two C fields verbatim.
pub const CIP_PUB_KEY: (&str, u32) = ("cip", CipEventIds::CIP_EVENT_IDS_NUM_IDS);

/// C `class SO_PUBLIC CipEvent : public snort::DataEvent` (h:42-:55).
/// The h:23-:24 comment kept verbatim: this event conveys data
/// published by the CIP service inspector to be consumed by data bus
/// subscribers.
pub struct CipEvent {
    p: *const u8,             // h:53 `const snort::Packet* p;`
    event_data: *const u8,    // h:54 `const CipEventData* event_data;`
}

impl CipEvent {
    /// h:45 ctor `CipEvent(const snort::Packet*, const CipEventData*)` +
    /// cc:31-:35 body `{ this->p = p; this->event_data = event_data; }`.
    ///
    /// STRUCTURALLY FORCED: the C raw pointers cannot be retained as
    /// typed Rust faces (`snort::Packet` and `CipEventData` are
    /// unlanded), so both ride opaque `*const u8` seats (the
    /// buffer_data.rs:59 house raw-pointer precedent).
    pub fn new(p: *const u8, event_data: *const u8) -> Self {
        Self { p, event_data }
    }

    /// h:47-:48 `const snort::Packet* get_packet() const override
    /// { return p; }`. The `override` never crosses the wall (the C
    /// base `snort::DataEvent` is unlanded); the face returns the
    /// opaque seat unchanged.
    pub fn get_packet(&self) -> *const u8 {
        self.p
    }

    /// h:50-:51 `const CipEventData* get_event_data() { return
    /// event_data; }` — returns the opaque seat unchanged.
    pub fn get_event_data(&self) -> *const u8 {
        self.event_data
    }
}