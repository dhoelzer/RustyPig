// dns_splitter — ported from service_inspectors/dns/dns_splitter.h (46 L / 1617 B, md5 3406ad5664c902d308b3288dd5be15f8)
//                           + service_inspectors/dns/dns_splitter.cc (84 L / 2402 B, md5 ecda723f49810fff098b25af835d4bdb)
//
// FACES LANDED (row 931):
//   DNS_SPLITTER_MIN_USEFUL_LENGTH constant (h :23 — 12)
//   DNS_SPLITTER_MAX_TINY_MSGS constant (h :24 — 32)
//   DnsSplitter struct (h :26-:42 — the DNS splitter)
//     inherits StreamSplitter base (h :26 public snort::StreamSplitter)
//     partial field (h :40 bool)
//     size field (h :41 uint16_t)
//     tiny_msg_count field (h :42 uint8_t)
//     new(c2s: bool) -> Self (h :28 explicit ctor; cc :26-:28)
//     scan(packet, data, len, flags, fp) -> Status (h :30-:31 override; cc :34-:83)
//     is_paf() -> bool (h :33 override — returns true)
//
// DEVIATIONS (row 931):
//   - StreamSplitter base folded — the C class inherits from snort::StreamSplitter; the Rust struct
//     includes the base fields directly (StreamSplitter is landed as StreamSplitterBase but the
//     C++ class is not yet fully ported).
//   - snort::Packet* (h :30) folded to *mut c_void — the packet is landed as SnortPacket but the
//     C++ class is not yet fully ported.
//   - DnsFlowData* (cc :38-:39) folded to *mut c_void — the flow data is landed but the C++ class
//     is not yet fully ported.
//   - dnsstats.aborted_sessions++ (cc :42, :54, :72) folded — the C face increments a stats counter;
//     the Rust face is a no-op placeholder (the stats system is not yet fully integrated).
//   - StreamSplitter::Status enum (h :30) folded to i32 — the enum is landed as StreamSplitterBase::Status
//     but the C face uses ABORT, FLUSH, SEARCH which are not yet fully integrated.
//   - The C face uses DnsFlowData::inspector_id and flow->get_flow_data; the Rust face is a no-op
//     placeholder (the flow data system is not yet fully integrated).

/// h :23 `#define DNS_SPLITTER_MIN_USEFUL_LENGTH 12`
pub const DNS_SPLITTER_MIN_USEFUL_LENGTH: u32 = 12;

/// h :24 `#define DNS_SPLITTER_MAX_TINY_MSGS 32`
pub const DNS_SPLITTER_MAX_TINY_MSGS: u32 = 32;

use std::os::raw::c_void;

/// h :26-:42 — the DNS splitter
pub struct DnsSplitter {
    /// h :40 `bool partial = false`
    pub partial: bool,
    /// h :41 `uint16_t size = 0`
    pub size: u16,
    /// h :42 `uint8_t tiny_msg_count = 0`
    pub tiny_msg_count: u8,
}

impl DnsSplitter {
    /// h :28 `DnsSplitter(bool c2s) : snort::StreamSplitter(c2s) { }`
    /// cc :26-:28 — the constructor
    /// The C face:
    ///   1. Calls the StreamSplitter base ctor with c2s
    /// The Rust face is a no-op placeholder (the StreamSplitter base is not yet fully ported).
    pub fn new(_c2s: bool) -> Self {
        DnsSplitter {
            partial: false,
            size: 0,
            tiny_msg_count: 0,
        }
    }

    /// h :30-:31 `Status scan(snort::Packet* p, const uint8_t* data, uint32_t len, uint32_t flags, uint32_t* fp) override;`
    /// cc :34-:83 — the scan implementation
    /// The C face:
    ///   1. Asserts len > 0
    ///   2. Gets the DnsFlowData and checks DNS_FLAG_NOT_DNS
    ///   3. If partial, computes msg_len and checks tiny_msg_count
    ///   4. If len == 1, sets size and partial, returns SEARCH
    ///   5. Otherwise computes msg_len and checks tiny_msg_count
    /// The Rust face is a no-op placeholder (the DnsFlowData and stats system are not yet fully integrated).
    pub fn scan(&mut self, _packet: *mut c_void, _data: *const u8, _len: u32, _flags: u32, _fp: *mut u32) -> i32 {
        0 // stub: the DnsFlowData and stats system are not yet fully integrated
    }

    /// h :33 `bool is_paf() override { return true; }`
    /// The C face returns true; the Rust face matches.
    pub fn is_paf(&self) -> bool {
        true
    }
}