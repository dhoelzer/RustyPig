//! `protocols/wlan.h` (87 L, md5 `73659be29a8bf8644c5ac83bfe648281`).
//!
//! Wireless Header (IEEE 802.11).
//! Ground: `/opt/data/snort3-src/src/protocols/wlan.h`.
//!
//! Deviations:
//! - The C `WifiHdr` struct — the Rust landing integrates this into this module.
//! - The C namespace `snort::wlan` — folded into the module namespace.

/// `WifiHdr` (wlan.h:29-37).
/// Wireless header.
#[repr(C, packed)]
pub struct WifiHdr {
    /// `frame_control` (wlan.h:30).
    pub frame_control: u16,
    /// `duration_id` (wlan.h:31).
    pub duration_id: u16,
    /// `addr1` (wlan.h:32).
    pub addr1: [u8; 6],
    /// `addr2` (wlan.h:33).
    pub addr2: [u8; 6],
    /// `addr3` (wlan.h:34).
    pub addr3: [u8; 6],
    /// `seq_control` (wlan.h:35).
    pub seq_control: u16,
    /// `addr4` (wlan.h:36).
    pub addr4: [u8; 6],
}

// === U76 (arp_spoof runtime face) — the frame-control flag seat. ===
// Ground: protocols/wlan.h :74-:82 `/*** Flags for IEEE 802.11 Frame
// Control **/` — eight `#define`s designed to be bitwise-ANDed. The
// first two are the pair ArpSpoof::eval (arp_spoof.cc :189-:207) reads;
// the remaining six land verbatim in the same block (one-home: no second
// copy exists in the Rust tree — `WLAN_FLAG` had zero hits crate-wide
// before this row).
// Deviation (documented): the C defines carry no type; the Rust twins are
// u16 consts because frame_control is u16 (wlan.h:30) and the eval reads
// them as `(wifih->frame_control & WLAN_FLAG_TODS)`.

/// ground: wlan.h :75 `#define WLAN_FLAG_TODS      0x0100` — To DS flag.
pub const WLAN_FLAG_TODS: u16 = 0x0100;

/// ground: wlan.h :76 `#define WLAN_FLAG_FROMDS    0x0200` — From DS flag.
pub const WLAN_FLAG_FROMDS: u16 = 0x0200;

/// ground: wlan.h :77 `#define WLAN_FLAG_FRAG      0x0400` — More fragments.
pub const WLAN_FLAG_FRAG: u16 = 0x0400;

/// ground: wlan.h :78 `#define WLAN_FLAG_RETRY     0x0800` — Retry flag.
pub const WLAN_FLAG_RETRY: u16 = 0x0800;

/// ground: wlan.h :79 `#define WLAN_FLAG_PWRMGMT   0x1000` — Power management.
pub const WLAN_FLAG_PWRMGMT: u16 = 0x1000;

/// ground: wlan.h :80 `#define WLAN_FLAG_MOREDAT   0x2000` — More data.
pub const WLAN_FLAG_MOREDAT: u16 = 0x2000;

/// ground: wlan.h :81 `#define WLAN_FLAG_WEP       0x4000` — WEP enabled.
pub const WLAN_FLAG_WEP: u16 = 0x4000;

/// ground: wlan.h :82 `#define WLAN_FLAG_ORDER     0x8000` — Strict order.
pub const WLAN_FLAG_ORDER: u16 = 0x8000;

/// U76 twin: the eight flag values vs the ground block verbatim.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wlan_flags_match_ground() {
        assert_eq!(WLAN_FLAG_TODS, 0x0100);
        assert_eq!(WLAN_FLAG_FROMDS, 0x0200);
        assert_eq!(WLAN_FLAG_FRAG, 0x0400);
        assert_eq!(WLAN_FLAG_RETRY, 0x0800);
        assert_eq!(WLAN_FLAG_PWRMGMT, 0x1000);
        assert_eq!(WLAN_FLAG_MOREDAT, 0x2000);
        assert_eq!(WLAN_FLAG_WEP, 0x4000);
        assert_eq!(WLAN_FLAG_ORDER, 0x8000);
    }
}
