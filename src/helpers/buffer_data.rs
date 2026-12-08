//! `buffer_data.cc` (62 L, md5 1917968368a10ddca3feec67134490d2) +
//! `buffer_data.h` (52 L, md5 51a1a80233a395482ac902d4a70a5294) @ ground
//! `fe29cbe7403a` — row 71.
//!
//! The snort `BufferData` helper: a lightweight (length, data-ptr) view over
//! a caller-owned byte buffer, with an optional ownership flag that drives
//! `delete[]`-style cleanup. Ground consumers: `service_inspectors/imap`,
//! `smtp`, `pop`, `http_inspect/http_msg_body`, `dce_rpc/*`,
//! `mime/file_mime_*`.
//!
//! ## Deviations (cited in KNOWN DEVIATIONS.md)
//! - `const uint8_t*` is landed as `*const u8` (raw pointer, no lifetime)
//!   to match the ground's raw-pointer semantics. The ground does NOT
//!   model lifetimes; neither does this port.
//! - `new[]`/`delete[] data` (cc:32-:33, cc:55-:56) are landed as the
//!   house `unsafe extern "C"` `malloc`/`free` bindings (the same
//!   direct-native-binding convention as `main/thread.rs:13` `umask` and
//!   the row-70 `memory_allocator` face). STRUCTURALLY FORCED: the crate
//!   links WITHOUT a C++ runtime, so the Itanium-ABI operator symbols
//!   `_Znam`/`_ZdaPv` are undefined at link time. For trivially
//!   destructible `uint8_t` arrays the Itanium ABI defaults
//!   `operator new[]`/`operator delete[]` to `malloc`/`free`, so the
//!   pairing is allocation-identical. `Box::from_raw` would be UB (it
//!   pairs with `Box` allocation, not `new[]`).
//! - `SO_PUBLIC` (h:29) is a dllimport/export macro with no semantic
//!   content in a single-crate Rust port; omitted.
//! - `static const BufferData buffer_null` (h:44, def
//!   `mime/file_mime_decode.cc:38`) is a static zero-initialised instance;
//!   landed as the associated const `BufferData::BUFFER_NULL` with default
//!   field values (len=0, data=null, own_the_buffer=false).
//! - C++ default ctor `BufferData() = default` (h:33) lands as
//!   `impl Default for BufferData`.
//! - C names `BufferData` / `length` / `data_ptr` / `set` / `reset` /
//!   `buffer_null` land VERBATIM (misc9 :461 naming-landmine law).

use std::ffi::c_void;

unsafe extern "C"
{
    /// `malloc` allocation face — stands in for the ground's `new[]`
    /// (see the module header deviation note). Same signature as the
    /// row-70 `memory_allocator` binding (one canonical declaration).
    fn malloc(size: usize) -> *mut c_void;

    /// `free` deallocation face — stands in for the ground's `delete[]`
    /// (see the module header deviation note).
    fn free(p: *mut c_void);
}

/// `class BufferData` (h:29-:50) — the (length, data-ptr, own) view.
/// NOT `Copy`: the ground class carries a user destructor (h:35, cc:30-:34)
/// that `delete[]`s the owned buffer, so a bitwise copy would double-free.
#[derive(Debug, Clone)]
pub struct BufferData
{
    /// `int32_t len = 0` (h:47)
    pub len: i32,
    /// `const uint8_t* data = nullptr` (h:48)
    pub data: *const u8,
    /// `bool own_the_buffer = false` (h:49)
    pub own_the_buffer: bool,
}

/// `static const BufferData buffer_null` (h:44, def
/// `mime/file_mime_decode.cc:38`) — the zero-initialised null buffer.
impl BufferData
{
    pub const BUFFER_NULL: BufferData = BufferData
    {
        len: 0,
        data: core::ptr::null(),
        own_the_buffer: false,
    };
}

impl Default for BufferData
{
    /// `BufferData() = default` (h:33) — zero-init the three fields.
    fn default() -> Self
    {
        Self
        {
            len: 0,
            data: core::ptr::null(),
            own_the_buffer: false,
        }
    }
}

impl BufferData
{
    /// `BufferData(int32_t length, const uint8_t* data_, bool own_the_buffer_)`
    /// (h:32, cc:27-:28) — the three-field constructor.
    pub fn new(length: i32, data_: *const u8, own_the_buffer_: bool) -> Self
    {
        Self
        {
            len: length,
            data: data_,
            own_the_buffer: own_the_buffer_,
        }
    }

    /// Allocate an OWNED buffer of `length` bytes via the `new[]` face and
    /// return the (length, ptr) seat for `BufferData::new`/`set`. The
    /// returned pointer MUST be handed to a `BufferData` with
    /// `own_the_buffer = true` so the `delete[]` face can free it.
    ///
    /// # Safety
    /// The caller MUST eventually free the returned pointer with the
    /// `delete[]` face (via `BufferData::reset` or `Drop`), or leak it —
    /// exactly the ground's `new[]`/`delete[]` contract.
    pub unsafe fn new_owned(length: usize) -> *mut u8
    {
        // SAFETY: `malloc` stands in for the ground's `new[]` (module
        // header deviation note); `length` is the caller-supplied byte
        // count.
        unsafe { malloc(length) as *mut u8 }
    }

    /// `int32_t length() const` (h:37, cc:36-:39) -> `len`.
    pub fn length(&self) -> i32
    {
        self.len
    }

    /// `const uint8_t* data_ptr() const` (h:38, cc:41-:44) -> `data`.
    pub fn data_ptr(&self) -> *const u8
    {
        self.data
    }

    /// `void set(int32_t data_length, const uint8_t* data_, bool own_the_buffer_)`
    /// (h:40, cc:46-:51) — overwrite all three fields.
    pub fn set(&mut self, data_length: i32, data_: *const u8, own_the_buffer_: bool)
    {
        self.len = data_length;
        self.data = data_;
        self.own_the_buffer = own_the_buffer_;
    }

    /// `void reset()` (h:42, cc:53-:61) — free the owned buffer (if any) and
    /// zero the three fields.
    ///
    /// # Safety
    /// When `own_the_buffer` is true, `data` MUST be a pointer previously
    /// returned by `BufferData::new_owned` (i.e. by `new[]`) or null.
    /// Deleting any other pointer is undefined behaviour, exactly as the
    /// ground's `delete[] data` (cc:55-:56).
    pub unsafe fn reset(&mut self)
    {
        // `if (own_the_buffer) delete[] data;` (cc:55-:56). The ground's
        // `delete[]` pairs with `new[]`; the Rust face is the `extern "C"`
        // `_ZdaPv` binding — NOT `Box::from_raw` (which would be UB).
        if self.own_the_buffer && !self.data.is_null()
        {
            // SAFETY: caller contract — `data` came from `new_owned`
            // (`malloc`-backed `new[]` stand-in) when `own_the_buffer`
            // is true.
            unsafe { free(self.data as *mut c_void) };
        }

        // `len = 0; data = nullptr; own_the_buffer = false;` (cc:58-:60).
        self.len = 0;
        self.data = core::ptr::null();
        self.own_the_buffer = false;
    }
}

/// `~BufferData()` (h:35, cc:30-:34) — the destructor: free the owned
/// buffer if `own_the_buffer` is true.
impl Drop for BufferData
{
    fn drop(&mut self)
    {
        // `if (own_the_buffer) delete[] data;` (cc:32-:33). Same safety
        // contract as `reset()`.
        if self.own_the_buffer && !self.data.is_null()
        {
            // SAFETY: caller contract — `data` came from `new_owned`
            // (`malloc`-backed `new[]` stand-in) when `own_the_buffer`
            // is true.
            unsafe { free(self.data as *mut c_void) };
        }
    }
}
