//! `utils/endian.h` (76 L, md5 `b81ef484ef96842c6e86db85dad5ead8`).
//!
//! Endian — a standard interface for 64-bit endian swaps and unaligned
//! little/big-endian loads, used throughout Snort's protocol parsers.
//! Ground: `/opt/data/snort3-src/src/utils/endian.h`.
//!
//! The ground header is a set of preprocessor macros:
//!
//! ```text
//! # define htonll(a) ( 1 == htonl(1) ? (a) : bswap_64(a) )
//! # define ntohll(a) ( 1 == ntohl(1) ? (a) : bswap_64(a) )
//!
//! # define LETOHS_UNALIGNED(p)  // little-endian 16-bit unaligned load
//! # define LETOHL_UNALIGNED(p)  // little-endian 32-bit unaligned load
//! # define LETOHLL_UNALIGNED(p) // little-endian 64-bit unaligned load
//! # define BETOHS_UNALIGNED(p)  // big-endian 16-bit unaligned load
//! # define BETOHL_UNALIGNED(p)  // big-endian 32-bit unaligned load
//! # define BETOHLL_UNALIGNED(p) // big-endian 64-bit unaligned load
//! ```
//!
//! The Rust twin lands these as functions over byte slices. The ground's
//! unaligned-safe `reinterpret_cast<const uint8_t*>(p)` byte reads map to Rust's
//! `uN::from_le_bytes`/`from_be_bytes` on a `&[u8]` slice — the idiomatic
//! unaligned-safe equivalent (Rust's `from_*_bytes` is explicitly unaligned-safe).
//!
//! Deviations:
//! - The ground's `htonll`/`ntohll` are host-endian-dependent no-ops on
//!   little-endian hosts (`1 == htonl(1)` is true on LE). The Rust twin lands
//!   them as explicit host↔network 64-bit swaps, which is the portable form.
//! - `LETOHS`/`LETOHL` (the aligned aliases, endian.h:45-46) forward to the
//!   `_UNALIGNED` forms in the ground; the Rust twin exposes only the unaligned
//!   functions (the aligned/unaligned distinction is moot in safe Rust).

/// `htonll(a)` (endian.h:41) — host-to-network 64-bit.
///
/// On a little-endian host this is a byte swap; on big-endian it is a no-op.
/// The Rust twin is the portable `to_be` form (host→big-endian network order).
#[inline]
pub fn htonll(a: u64) -> u64 {
    a.to_be()
}

/// `ntohll(a)` (endian.h:42) — network-to-host 64-bit.
///
/// The portable `from_be` form (big-endian network order→host).
#[inline]
pub fn ntohll(a: u64) -> u64 {
    u64::from_be(a)
}

/// `LETOHS_UNALIGNED(p)` (endian.h:48-50) — little-endian 16-bit unaligned load.
///
/// Ground: `(uint16_t)(*(p+1) << 8) | *(p)`. Reads 2 bytes at `p` as a
/// little-endian u16. `p` is a byte slice with at least 2 bytes available.
#[inline]
pub fn letohs_unaligned(p: &[u8]) -> u16 {
    u16::from_le_bytes([p[0], p[1]])
}

/// `LETOHL_UNALIGNED(p)` (endian.h:52-56) — little-endian 32-bit unaligned load.
///
/// Ground: `(uint32_t)(*(p+3) << 24) | (*(p+2) << 16) | (*(p+1) << 8) | *(p)`.
/// Reads 4 bytes at `p` as a little-endian u32.
#[inline]
pub fn letohl_unaligned(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

/// `LETOHLL_UNALIGNED(p)` (endian.h:58-60) — little-endian 64-bit unaligned load.
///
/// Ground: `(uint64_t)(LETOHL(p+4) << 32) | (uint64_t)LETOHL(p)`. Reads 8 bytes
/// at `p` as a little-endian u64 (low 32 bits first).
#[inline]
pub fn letohll_unaligned(p: &[u8]) -> u64 {
    let lo = u32::from_le_bytes([p[0], p[1], p[2], p[3]]) as u64;
    let hi = u32::from_le_bytes([p[4], p[5], p[6], p[7]]) as u64;
    (hi << 32) | lo
}

/// `BETOHS_UNALIGNED(p)` (endian.h:62-64) — big-endian 16-bit unaligned load.
///
/// Ground: `(uint16_t)((*(p) << 8) | *(p+1))`. Reads 2 bytes at `p` as a
/// big-endian u16.
#[inline]
pub fn betohs_unaligned(p: &[u8]) -> u16 {
    u16::from_be_bytes([p[0], p[1]])
}

/// `BETOHL_UNALIGNED(p)` (endian.h:66-70) — big-endian 32-bit unaligned load.
///
/// Ground: `(uint32_t)((*(p) << 24) | (*(p+1) << 16) | (*(p+2) << 8) | *(p+3))`.
/// Reads 4 bytes at `p` as a big-endian u32.
#[inline]
pub fn betohl_unaligned(p: &[u8]) -> u32 {
    u32::from_be_bytes([p[0], p[1], p[2], p[3]])
}

/// `BETOHLHLL_UNALIGNED(p)` (endian.h:72-74) — big-endian 64-bit unaligned load.
///
/// Ground: `(uint64_t)(BETOHL(p) << 32) | (uint64_t)BETOHL(p+4)`. Reads 8 bytes
/// at `p` as a big-endian u64 (high 32 bits first).
#[inline]
pub fn betohll_unaligned(p: &[u8]) -> u64 {
    let hi = u32::from_be_bytes([p[0], p[1], p[2], p[3]]) as u64;
    let lo = u32::from_be_bytes([p[4], p[5], p[6], p[7]]) as u64;
    (hi << 32) | lo
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letohs_unaligned_matches_ground() {
        // ground: (p[1] << 8) | p[0]
        let p = [0xAB, 0xCD];
        assert_eq!(letohs_unaligned(&p), 0xCDAB);
    }

    #[test]
    fn letohl_unaligned_matches_ground() {
        // ground: (p[3] << 24) | (p[2] << 16) | (p[1] << 8) | p[0]
        let p = [0x01, 0x02, 0x03, 0x04];
        assert_eq!(letohl_unaligned(&p), 0x04030201);
    }

    #[test]
    fn letohll_unaligned_matches_ground() {
        // ground: (LETOHL(p+4) << 32) | LETOHL(p)
        let p = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(letohll_unaligned(&p), 0x0807060504030201);
    }

    #[test]
    fn betohs_unaligned_matches_ground() {
        // ground: (p[0] << 8) | p[1]
        let p = [0xCD, 0xAB];
        assert_eq!(betohs_unaligned(&p), 0xCDAB);
    }

    #[test]
    fn betohl_unaligned_matches_ground() {
        // ground: (p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]
        let p = [0x04, 0x03, 0x02, 0x01];
        assert_eq!(betohl_unaligned(&p), 0x04030201);
    }

    #[test]
    fn betohll_unaligned_matches_ground() {
        // ground: (BETOHL(p) << 32) | BETOHL(p+4)
        let p = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(betohll_unaligned(&p), 0x0102030405060708);
    }

    #[test]
    fn htonll_ntohll_round_trip() {
        let v = 0x0102030405060708u64;
        assert_eq!(ntohll(htonll(v)), v);
    }
}