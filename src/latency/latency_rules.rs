//! Literal port of latency/latency_rules.h (32 L / 1293 B / md5
//! 7216939b2acd7bb4a40c722146b244b9, @ fe29cbe7403a) — the row-116
//! GID/SID data seat of the latency/ chapter (row 115 opened the chapter
//! with the config-data triple).
//!
//! Ground identity (@ fe29cbe7403a):
//! - latency_rules.h  32 L / 1293 B / md5 7216939b2acd7bb4a40c722146b244b9
//!
//! VERBATIM faces: `#define GID_LATENCY 134` (:25) and the three SIDs
//! (:28-:30) ride the integer-const posture (the dns_module.rs :67-:72
//! GID_DNS/DNS_EVENT_* precedent).
//!
//! DEVIATIONS:
//! * the static rule-table face (latency_module.cc
//!   :102-:108, three entries + the `{ 0, nullptr }` terminator) is
//!   LEFT-OPEN for the latency_module row — the table lives in the
//!   Module subclass file, exactly as the DNS_RULES table rides the
//!   dns_module row (dns_module.rs :109-:114). This seat lands the GID +
//!   SID constants the table references.

/// :25 `#define GID_LATENCY 134` — the latency module GID.
pub const GID_LATENCY: u32 = 134;

/// :28-:30 the three latency SIDs — the C integer constants ride
/// VERBATIM (the dns_module.rs :71-:73 precedent).
pub const LATENCY_EVENT_RULE_TREE_SUSPENDED: u32 = 1;
pub const LATENCY_EVENT_RULE_TREE_ENABLED: u32 = 2;
pub const LATENCY_EVENT_PACKET_FASTPATHED: u32 = 3;
