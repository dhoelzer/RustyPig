//! `memory/heap_interface.h` (58 L, md5 `bb7f2cc2ff75e7f0a6c25f7154cf84d4`).
//!
//! Heap interface — the abstract base for the memory allocator's heap-stats
//! face.
//! Ground: `/opt/data/snort3-src/src/memory/heap_interface.h`.
//!
//! Ground (heap_interface.h:30-54):
//!
//! ```text
//! class HeapInterface
//! {
//! public:
//!     virtual ~HeapInterface() { }
//!
//!     virtual void main_init() = 0;
//!     virtual void thread_init() = 0;
//!
//!     virtual void get_process_total(uint64_t& epoch, uint64_t& total, bool bump_epoch = true) = 0;
//!     virtual void get_thread_allocs(uint64_t& alloc, uint64_t& dealloc) = 0;
//!     virtual void get_debug_stats(uint64_t& n_added, uint64_t& n_freed, uint64_t& n_overwrites, uint64_t& n_bytes_buffered)
//!     { n_added = n_freed = n_overwrites = n_bytes_buffered = 0; }
//!     virtual void print_stats(ControlConn*) { }
//!     virtual void get_aux_counts(uint64_t& app_all, uint64_t& active, uint64_t& resident, uint64_t& retained)
//!     { app_all = active = resident = retained = 0; }
//!
//!     virtual void profile_config(bool, uint64_t) { }
//!     virtual void dump_profile(ControlConn*) { }
//!     virtual void show_profile_config(ControlConn*) { }
//!
//!     static HeapInterface* get_instance();
//!
//! protected:
//!     HeapInterface() { }
//! };
//! ```
//!
//! Deviations:
//! - The earlier `HeapInterface` struct placeholder is REMOVED — the ground is a
//!   pure-virtual interface class, modelled here as the `HeapInterface` TRAIT.
//! - The ground's `uint64_t&` out-params become Rust return tuples (the Rust
//!   twin has no C++ reference out-params).
//! - `print_stats` / `dump_profile` / `show_profile_config` take a
//!   `ControlConn*`; the Rust twin takes an opaque `*mut c_void` (no Rust
//!   `ControlConn` twin exists — the seat is opaque, matching the
//!   `memory_cap.rs:57` `set_heap_interface(*mut c_void)` usage).
//! - `get_instance()` is the singleton factory; the concrete impl lives in the
//!   allocator (`memory_allocator.cc`). The Rust twin returns the opaque
//!   `*mut c_void` seat pointer (null until a concrete allocator registers).

/// `HeapInterface` (heap_interface.h:30-54) — the abstract heap-stats face.
///
/// The pure-virtual ground methods become required trait methods; the ground's
/// default-empty-body methods get default implementations. `uint64_t&` out-params
/// are returned as tuples.
pub trait HeapInterface {
    /// `main_init()` (heap_interface.h:35) — pure virtual.
    fn main_init(&mut self);

    /// `thread_init()` (heap_interface.h:36) — pure virtual.
    fn thread_init(&mut self);

    /// `get_process_total(epoch, total, bump_epoch=true)` (heap_interface.h:38)
    /// — pure virtual. Returns `(epoch, total)`.
    fn get_process_total(&mut self, bump_epoch: bool) -> (u64, u64);

    /// `get_thread_allocs(alloc, dealloc)` (heap_interface.h:39) — pure virtual.
    /// Returns `(alloc, dealloc)`.
    fn get_thread_allocs(&mut self) -> (u64, u64);

    /// `get_debug_stats(...)` (heap_interface.h:40-41) — default zeroes.
    /// Returns `(n_added, n_freed, n_overwrites, n_bytes_buffered)`.
    fn get_debug_stats(&mut self) -> (u64, u64, u64, u64) {
        (0, 0, 0, 0)
    }

    /// `print_stats(ControlConn*)` (heap_interface.h:42) — default empty.
    fn print_stats(&mut self, _cc: *mut std::os::raw::c_void) {}

    /// `get_aux_counts(...)` (heap_interface.h:43-44) — default zeroes.
    /// Returns `(app_all, active, resident, retained)`.
    fn get_aux_counts(&mut self) -> (u64, u64, u64, u64) {
        (0, 0, 0, 0)
    }

    /// `profile_config(bool, uint64_t)` (heap_interface.h:46) — default empty.
    fn profile_config(&mut self, _enable: bool, _bytes: u64) {}

    /// `dump_profile(ControlConn*)` (heap_interface.h:47) — default empty.
    fn dump_profile(&mut self, _cc: *mut std::os::raw::c_void) {}

    /// `show_profile_config(ControlConn*)` (heap_interface.h:48) — default empty.
    fn show_profile_config(&mut self, _cc: *mut std::os::raw::c_void) {}
}

/// The singleton heap-interface seat (heap_interface.h:50 `get_instance()`).
///
/// Null until a concrete allocator registers. The concrete impl lives in the
/// allocator (`memory_allocator.cc`); the Rust twin keeps the opaque seat.
static mut HEAP_INSTANCE: *mut std::os::raw::c_void = std::ptr::null_mut();

/// `HeapInterface::get_instance()` (heap_interface.h:50).
///
/// Returns the opaque heap-interface seat pointer (null until registered).
pub fn heap_get_instance() -> *mut std::os::raw::c_void {
    unsafe { HEAP_INSTANCE }
}

/// Register the heap-interface seat (test/support seam; the ground's concrete
/// allocator registers itself at startup).
pub fn heap_set_instance(hi: *mut std::os::raw::c_void) {
    unsafe { HEAP_INSTANCE = hi; }
}