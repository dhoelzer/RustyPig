// cache_allocator — ported from host_tracker/cache_allocator.h (108 L / 3132 B, md5 09cf8aaf772061a73fdc8f7a518ede7e)
//                                       + host_tracker/cache_allocator.cc (37 L / 1330 B, md5 e85af5a92627b6c855847b46ac9376d5)
//
// FACES LANDED (row 945):
//   CacheAlloc class (h :30-:49 — the cache allocator template)
//     The C face has template methods allocate(), deallocate(), set_lru(), get_lru(). The Rust face
//     is a placeholder struct with static method placeholders.
//   HostCacheAllocIp class (h :75-:89 — the derived allocator for IP host cache)
//     The C face has a rebind struct, a constructor, and a destructor. The Rust face is a placeholder
//     struct with static method placeholders.
//
// DEVIATIONS (row 945):
//   - CacheInterface (h :28, :38, :41, :42; cc :30) not landed — the C face uses CacheInterface
//     pointers with update() method; the Rust face uses *mut c_void placeholders.
//   - default_host_cache (cc :30) not landed — the C face has a global default_host_cache; the Rust
//     face is a placeholder.

use std::os::raw::c_void;

/// The cache allocator (h :30-:49 `template <class T> class CacheAlloc`)
/// The C face has template methods allocate(), deallocate(), set_lru(), get_lru();
/// the Rust face is a placeholder struct with static method placeholders.
pub struct CacheAllocator;

impl CacheAllocator {
    /// Set the LRU cache (h :40 `void set_lru(CacheInterface* c) { lru = c; }`)
    pub fn set_lru(_c: *mut c_void) {
        // placeholder: the CacheInterface is not yet ported
    }

    /// Get the LRU cache (h :41 `CacheInterface* get_lru() const { return lru; }`)
    pub fn get_lru() -> *mut c_void {
        // placeholder: the CacheInterface is not yet ported
        std::ptr::null_mut()
    }
}

/// The derived allocator for IP host cache (h :75-:89 `template <class T> class HostCacheAllocIp`)
/// The C face has a rebind struct, a constructor, and a destructor;
/// the Rust face is a placeholder struct with static method placeholders.
pub struct HostCacheAllocIp;

impl HostCacheAllocIp {
    /// The constructor (h :85; cc :29-:32)
    /// The C face sets lru = &default_host_cache; the Rust face is a placeholder.
    pub fn new() -> Self {
        Self
    }
}