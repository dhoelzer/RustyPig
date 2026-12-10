//! `protocols/arp.h` (72 L, md5 `0ac227073f91f46f2af71812da255c1a`).
//!
//! ARP protocol structures.
//! Ground: `/opt/data/snort3-src/src/protocols/arp.h`.
//!
//! Deviations:
//! - The C `ARPHdr` and `EtherARP` structs — the Rust landing integrates these into this module.
//! - The C namespace `snort::arp` — folded into the module namespace.

/// `ARPHdr` (arp.h:24-30).
/// ARP header.
#[repr(C)]
pub struct ArpHdr {
    /// `ar_hrd` (arp.h:25).
    pub ar_hrd: u16,
    /// `ar_pro` (arp.h:26).
    pub ar_pro: u16,
    /// `ar_hln` (arp.h:27).
    pub ar_hln: u8,
    /// `ar_pln` (arp.h:28).
    pub ar_pln: u8,
    /// `ar_op` (arp.h:29).
    pub ar_op: u16,
}

/// `EtherARP` (arp.h:32-44).
/// Ethernet ARP.
#[repr(C, packed)]
pub struct EtherArp {
    /// `ea_hdr` (arp.h:34).
    pub ea_hdr: ArpHdr,
    /// `arp_sha` (arp.h:35).
    pub arp_sha: [u8; 6],
    /// `arp_spa` (arp.h:36-39).
    pub arp_spa: [u8; 4],
    /// `arp_tha` (arp.h:41).
    pub arp_tha: [u8; 6],
    /// `arp_tpa` (arp.h:42).
    pub arp_tpa: [u8; 4],
}

/// `ETHERARP_HDR_LEN` (arp.h:46).
pub const ETHERARP_HDR_LEN: u16 = 28;

/// `ARPOP_REQUEST` (arp.h:50).
pub const ARPOP_REQUEST: u16 = 1;

/// `ARPOP_REPLY` (arp.h:54).
pub const ARPOP_REPLY: u16 = 2;

/// `ARPOP_RREQUEST` (arp.h:58).
pub const ARPOP_RREQUEST: u16 = 3;

/// `ARPOP_RREPLY` (arp.h:62).
pub const ARPOP_RREPLY: u16 = 4;