// ftp_bounce_lookup - ported from service_inspectors/ftp_telnet/ftp_bounce_lookup.cc (176 L)
// Original: 176 lines, md5: 71af3fe1bf68cbef3bbee38000e22341 @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses KMapNew/KMapDelete/KMapAdd/KMapFind/KMapFindFirst/KMapFindNext;
//   Rust Kmap (kmap.rs) is a stub with no owner. The lookup functions are ported
//   as thin wrappers that return FTPP_SUCCESS/FTPP_NOT_FOUND placeholders.
// - ground FTP_BOUNCE_TO rides ft_main.h (unported); Rust carries a minimal seat.
// - ground SfIp* has no Rust owner in this context; the IP key is a byte slice placeholder.
// - ground CleanupFTPBounceTo has no Rust owner; the cleanup function is deferred.

/// ground FTPP_SUCCESS (ftpp_return_codes.h:41) — 0.
pub const FTPP_SUCCESS: i32 = 0;

/// ground FTPP_NONFATAL_ERR (ftpp_return_codes.h:46) — 1.
pub const FTPP_NONFATAL_ERR: i32 = 1;

/// ground FTPP_INVALID_ARG (ftpp_return_codes.h:64) — -2.
pub const FTPP_INVALID_ARG: i32 = -2;

/// ground FTPP_MEM_ALLOC_FAIL (ftpp_return_codes.h:65) — -3.
pub const FTPP_MEM_ALLOC_FAIL: i32 = -3;

/// ground FTPP_NOT_FOUND (ftpp_return_codes.h:66) — -4.
pub const FTPP_NOT_FOUND: i32 = -4;

/// ground FTP_BOUNCE_TO (ft_main.h) — bounce-to entry (minimal seat).
#[derive(Debug, Clone, Default)]
pub struct FtpBounceTo {
    pub ip: Vec<u8>,
    pub portlo: u16,
    pub porthi: u16,
}

/// ground BOUNCE_LOOKUP* (ftp_bounce_lookup.h) — lookup table handle.
/// Deviation: Rust Kmap is a stub; the handle is a placeholder.
#[derive(Debug, Default)]
pub struct BounceLookup {
    // Placeholder: ground uses KMap* which has no Rust owner.
}

/// cc:47-:50 `ftp_bounce_lookup_init(BOUNCE_LOOKUP** BounceLookup)` — initialize lookup table.
/// ground: `*BounceLookup = KMapNew((KMapUserFreeFunc)CleanupFTPBounceTo, true); return FTPP_SUCCESS;`
/// Deviation: KMapNew has no Rust owner; returns a placeholder BounceLookup.
pub fn ftp_bounce_lookup_init() -> i32 {
    // KMapNew deferred (no Rust Kmap owner).
    FTPP_SUCCESS
}

/// cc:52-:62 `ftp_bounce_lookup_cleanup(BOUNCE_LOOKUP** BounceLookup)` — cleanup lookup table.
/// ground: `assert(BounceLookup); if (*BounceLookup) { KMapDelete(*BounceLookup); *BounceLookup = nullptr; } return FTPP_SUCCESS;`
/// Deviation: KMapDelete has no Rust owner; the cleanup is a no-op.
pub fn ftp_bounce_lookup_cleanup(_lookup: &mut Option<BounceLookup>) -> i32 {
    // KMapDelete deferred (no Rust Kmap owner).
    *_lookup = None;
    FTPP_SUCCESS
}

/// cc:64-:89 `ftp_bounce_lookup_add(BOUNCE_LOOKUP* BounceLookup, const SfIp* Ip, FTP_BOUNCE_TO* BounceTo)`
/// — add entry to lookup table.
/// ground: `if (!BounceLookup || !BounceTo) return FTPP_INVALID_ARG; iRet = KMapAdd(...); ...`
/// Deviation: KMapAdd has no Rust owner; the add is a placeholder returning FTPP_SUCCESS.
pub fn ftp_bounce_lookup_add(
    _lookup: &BounceLookup,
    _ip: &[u8],
    _bounce_to: &FtpBounceTo,
) -> i32 {
    // KMapAdd deferred (no Rust Kmap owner).
    FTPP_SUCCESS
}

/// cc:91-:114 `ftp_bounce_lookup_find(BOUNCE_LOOKUP* BounceLookup, const SfIp* Ip, int* iError)`
/// — find entry by IP.
/// ground: `if (!iError) return nullptr; if (!BounceLookup) { *iError = FTPP_INVALID_ARG; ... } ...`
/// Deviation: KMapFind has no Rust owner; the find returns FTPP_NOT_FOUND.
pub fn ftp_bounce_lookup_find(
    _lookup: &BounceLookup,
    _ip: &[u8],
) -> (Option<FtpBounceTo>, i32) {
    // KMapFind deferred (no Rust Kmap owner).
    (None, FTPP_NOT_FOUND)
}

/// cc:116-:137 `ftp_bounce_lookup_first(BOUNCE_LOOKUP* BounceLookup, int* iError)`
/// — get first entry in lookup table.
/// ground: `if (!iError) return nullptr; if (!BounceLookup) { *iError = FTPP_INVALID_ARG; ... } ...`
/// Deviation: KMapFindFirst has no Rust owner; the first returns FTPP_NOT_FOUND.
pub fn ftp_bounce_lookup_first(_lookup: &BounceLookup) -> (Option<FtpBounceTo>, i32) {
    // KMapFindFirst deferred (no Rust Kmap owner).
    (None, FTPP_NOT_FOUND)
}

/// cc:139-:160 `ftp_bounce_lookup_next(BOUNCE_LOOKUP* BounceLookup, int* iError)`
/// — get next entry in lookup table.
/// ground: `if (!iError) return nullptr; if (!BounceLookup) { *iError = FTPP_INVALID_ARG; ... } ...`
/// Deviation: KMapFindNext has no Rust owner; the next returns FTPP_NOT_FOUND.
pub fn ftp_bounce_lookup_next(_lookup: &BounceLookup) -> (Option<FtpBounceTo>, i32) {
    // KMapFindNext deferred (no Rust Kmap owner).
    (None, FTPP_NOT_FOUND)
}