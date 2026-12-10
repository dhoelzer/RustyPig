//! `protocols/linux_sll.h` (61 L, md5 `9cc0dd5b22c205abc752e226d29e8e79`).
//!
//! 'Linux cooked captures' data (taken from tcpdump source).
//! Ground: `/opt/data/snort3-src/src/protocols/linux_sll.h`.
//!
//! Deviations:
//! - The C `SLLHdr` struct — the Rust landing integrates this into this module.
//! - The C namespace `snort::linux_sll` — folded into the module namespace.

/// `SLL_HDR_LEN` (linux_sll.h:27).
pub const SLL_HDR_LEN: u8 = 16;

/// `SLL_ADDRLEN` (linux_sll.h:28).
pub const SLL_ADDRLEN: u8 = 8;

/// `SLLHdr` (linux_sll.h:30-38).
/// SLL header.
#[repr(C, packed)]
pub struct SllHdr {
    /// `sll_pkttype` (linux_sll.h:31).
    pub sll_pkttype: u16,
    /// `sll_hatype` (linux_sll.h:32).
    pub sll_hatype: u16,
    /// `sll_halen` (linux_sll.h:33).
    pub sll_halen: u16,
    /// `sll_addr` (linux_sll.h:34-35).
    pub sll_addr: [u8; 8],
    /// `sll_protocol` (linux_sll.h:36).
    pub sll_protocol: u16,
}
