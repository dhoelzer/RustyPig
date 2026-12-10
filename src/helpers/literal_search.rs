// literal_search — ported from helpers/literal_search.h (51 L / 1778 B, md5 ff68d951e47a5833870c436423ebbb81)
//                             + helpers/literal_search.cc (75 L / 2313 B, md5 578fac1386cf02b3315ab2c3e41407f8)
//
// FACES LANDED (row 929):
//   LiteralSearch struct (h :30-:48 — the literal search interface)
//     Handle type alias (h :33 `using Handle = void;`)
//     setup() -> *mut Handle (h :35 static; cc :36-:42)
//     cleanup(handle: *mut Handle) (h :36 static; cc :44-:50)
//     instantiate(handle, pattern, pattern_len, no_case, hs) -> *mut LiteralSearch (h :38-:39 static; cc :52-:64)
//     search(handle, buffer, buffer_len) -> i32 (h :42 virtual; cc :66-:73)
//     new() -> Self (h :47 protected ctor)
//
// DEVIATIONS (row 929):
//   - Handle type alias (h :33 `using Handle = void;`) folded to *mut c_void.
//   - HyperSearch (cc :38, :47, :55) not landed — the C face uses HyperSearch which is landed
//     but the C++ class is not yet fully ported; the Rust face returns a null pointer stub.
//   - BoyerMooreSearchNoCase and BoyerMooreSearchCase (cc :58, :61) not landed — the C face uses
//     these classes which are landed but the C++ classes are not yet fully ported;
//     the Rust face returns a null pointer stub.
//   - SnortConfig::get_conf()->hyperscan_literals (cc :54) folded — the C face checks a config
//     flag; the Rust face is a no-op placeholder (the config system is not yet fully integrated).
//   - The C face uses #ifdef HAVE_HYPERSCAN to conditionally compile; the Rust face always
//     returns null pointer stubs (the hyperscan integration is not yet ported).

use std::os::raw::c_void;

/// h :30-:48 — the literal search interface
pub struct LiteralSearch {
    // Stub: C integration point.
}

impl LiteralSearch {
    /// h :35 `static Handle* setup();`
    /// cc :36-:42 — the setup implementation
    /// The C face:
    ///   - If HAVE_HYPERSCAN is defined, calls HyperSearch::setup()
    ///   - Otherwise returns nullptr
    /// The Rust face returns a null pointer stub (the hyperscan integration is not yet ported).
    pub fn setup() -> *mut c_void {
        std::ptr::null_mut() // stub: the hyperscan integration is not yet ported
    }

    /// h :36 `static void cleanup(Handle*);`
    /// cc :44-:50 — the cleanup implementation
    /// The C face:
    ///   - If HAVE_HYPERSCAN is defined, calls HyperSearch::cleanup(h)
    ///   - Otherwise does nothing
    /// The Rust face is a no-op placeholder (the hyperscan integration is not yet ported).
    pub fn cleanup(_handle: *mut c_void) {
        // stub: the hyperscan integration is not yet ported
    }

    /// h :38-:39 `static LiteralSearch* instantiate(Handle*, const uint8_t*, unsigned, bool, bool);`
    /// cc :52-:64 — the instantiate implementation
    /// The C face:
    ///   - If HAVE_HYPERSCAN is defined and (hs or hyperscan_literals), returns new HyperSearch
    ///   - If no_case, returns new BoyerMooreSearchNoCase
    ///   - Otherwise returns new BoyerMooreSearchCase
    /// The Rust face returns a null pointer stub (the hyperscan and Boyer-Moore integrations
    /// are not yet ported).
    pub fn instantiate(
        _handle: *mut c_void,
        _pattern: *const u8,
        _pattern_len: u32,
        _no_case: bool,
        _hs: bool,
    ) -> *mut LiteralSearch {
        std::ptr::null_mut() // stub: the hyperscan and Boyer-Moore integrations are not yet ported
    }

    /// h :42 `virtual int search(Handle*, const uint8_t*, unsigned) const = 0;`
    /// cc :66-:73 — the search implementation (base class)
    /// The C face is a pure virtual function; the Rust face is a placeholder.
    pub fn search(&self, _handle: *mut c_void, _buffer: *const u8, _buffer_len: u32) -> i32 {
        0 // stub: the search implementation is not yet ported
    }

    /// h :47 `LiteralSearch() = default;`
    /// The C face has a protected default ctor; the Rust face is public (the Rust face does not
    /// enforce protected visibility).
    pub fn new() -> Self {
        LiteralSearch {
            // stub: C integration point
        }
    }
}