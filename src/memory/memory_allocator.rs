// memory_allocator.{h,cc} port — the malloc/free allocator face.
// Ground: /opt/data/snort3-src/src/memory/memory_allocator.h (43 L, md5
// ae4ce436e412e1aeba58ba6e866d3936) + .cc (40 L, md5
// 59670516425f3ce6fbb3fa91154a3f3d).
//
// The C struct MemoryAllocator (h:29-:33) carries two static methods:
//   static void* allocate(size_t);   -> malloc(n)   (cc:33-:34)
//   static void deallocate(void* p); -> free(p)     (cc:36-:37)
// Both are defined inline in the .h (h:35-:39) AND in the .cc (cc:33-:37).
//
// Rust landing: the house extern-C convention (thread.rs:13 binds `umask`,
// ips_pcre.rs:1052 binds the pcre2_*_8 symbols) binds `malloc`/`free` as
// libc symbols the binary already resolves. The ground's `void*` opaque
// pointer lands as `*mut std::ffi::c_void` (the C void-pointer posture);
// the `size_t` seat lands as `usize`. This is a LITERAL transcription — no
// std-alloc substitution, no structural deviation.
//
// The C `struct MemoryAllocator` has no fields and only static methods; it
// lands as a unit struct with inherent associated fns (the C static-method
// posture).

use std::ffi::c_void;

unsafe extern "C" {
    fn malloc(size: usize) -> *mut c_void;
    fn free(p: *mut c_void);
}

/// The C `struct MemoryAllocator` (h:29-:33) — two static methods, no fields.
pub struct MemoryAllocator;

impl MemoryAllocator {
    /// `static void* allocate(size_t n)` (h:31, cc:33-:34) -> `malloc(n)`.
    pub fn allocate(n: usize) -> *mut c_void {
        unsafe { malloc(n) }
    }

    /// `static void deallocate(void* p)` (h:32, cc:36-:37) -> `free(p)`.
    ///
    /// # Safety
    /// `p` must be a pointer previously returned by `MemoryAllocator::allocate`
    /// (i.e. by `malloc`) that has not already been deallocated, or null.
    /// Freeing any other pointer is undefined behaviour, exactly as in the
    /// ground C (cc:36-:37).
    pub unsafe fn deallocate(p: *mut c_void) {
        // Edition-2024 law: an `unsafe fn` body is safe by default, so the
        // `free` call rides an explicit unsafe block.
        unsafe { free(p) }
    }
}