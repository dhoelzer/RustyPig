//! `pub_sub/intrinsic_event_ids.h` (74 L, md5 `ac15c588ed79ced23e11547506eb6fd7`).
//!
//! Intrinsic event IDs.
//! Ground: `/opt/data/snort3-src/src/pub_sub/intrinsic_event_ids.h`.
//!
//! Deviations:
//! - `snort::PubKey` (ground :71) — NOT landed (needs data_bus.h).
//! - `snort::DataEvent` base class — NOT landed (framework/data_bus.h not ported).

/// `IntrinsicEventIds` (intrinsic_event_ids.h:29-58).
/// C++ anonymous enum `: unsigned` — common core functionality data events.
pub struct IntrinsicEventIds;

impl IntrinsicEventIds {
    pub const DAQ_SOF_MSG: u32 = 0;
    pub const DAQ_EOF_MSG: u32 = 1;
    pub const DAQ_OTHER_MSG: u32 = 2;

    pub const ALT_PACKET: u32 = 3;
    pub const PKT_WITHOUT_FLOW: u32 = 4;
    pub const DETAINED_PACKET: u32 = 5;
    pub const FINALIZE_PACKET: u32 = 6;
    pub const RETRY_PACKET: u32 = 7;

    pub const THREAD_IDLE: u32 = 8;
    pub const THREAD_ROTATE: u32 = 9;

    pub const SSL_SEARCH_ABANDONED: u32 = 10;
    pub const OPPORTUNISTIC_TLS: u32 = 11;

    pub const FLOW_STATE_CHANGE: u32 = 12;
    pub const FLOW_SERVICE_CHANGE: u32 = 13;
    pub const SERVICE_INSPECTOR_CHANGE: u32 = 14;

    pub const FLOW_NO_SERVICE: u32 = 15;
    pub const FLOW_STATE_SETUP: u32 = 16;
    pub const FLOW_STATE_RELOADED: u32 = 17;
    pub const FLOW_ASSISTANT_GADGET: u32 = 18;
    pub const FLOW_END: u32 = 19;

    pub const EXPECT_HANDLE_FLOWS: u32 = 20;
    pub const EXPECT_EARLY_SESSION: u32 = 21;
    pub const AUXILIARY_IP: u32 = 22;
    pub const FILE_VERDICT: u32 = 23;

    pub const DNS_PAYLOAD: u32 = 24;

    pub const NUM_IDS: u32 = 25;
}

// `intrinsic_pub_key` (intrinsic_event_ids.h:71) — NOT landed (needs data_bus.h).
// Ground: `PubKey { "snort", IntrinsicEventIds::num_ids }`.
