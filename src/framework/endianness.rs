//! Row 126: framework/endianness.h -> the abstract endianness-query trait.
//!
//! Ground: `framework/endianness.h` (37 L / 1373 B / md5
//! `6de2379b22f00bf10359d32bb65c5ea9`) @ `fe29cbe7403a`.
//!
//! # The ground shape
//!
//! The C header declares one abstract class inside `namespace snort`:
//!
//! ```c
//! class Endianness
//! {
//! public:
//!     Endianness() = default;
//!     virtual ~Endianness() = default;
//!     virtual bool get_offset_endianness(int32_t offset, uint8_t& endian) = 0;
//! };
//! ```
//!
//! The single pure-virtual method `get_offset_endianness(int32_t offset,
//! uint8_t& endian)` resolves the byte-order at a given packet offset
//! into the caller-supplied `endian` out-param. The class is a pure
//! interface — no data members, no construction logic beyond the
//! defaulted ctor/dtor.
//!
//! # The Rust landing
//!
//! The C class rides a Rust `pub trait Endianness` with the single
//! method `get_offset_endianness(&self, offset: i32) -> Option<u8>`.
//! The C `uint8_t& endian` out-param rides the Rust `Option<u8>`
//! return: `Some(endian)` == the C method returning `true` and writing
//! the out-param; `None` == the C method returning `false`. The C
//! `int32_t offset` rides `i32`.
//!
//! The h:24 `#include "main/snort_types.h"` dependency (which pulls
//! `<cinttypes>` / `<cstddef>` / `<cstdint>`) is the C-side
//! fixed-width-integer preamble; the Rust trait uses the native `i32`
//! and `u8` directly — no extra module needed.
//!
//! # Deviations
//!
//! * **C `class Endianness` rides a Rust `pub trait Endianness`.** The
//!   C virtual-interface shape (pure-virtual method, defaulted
//!   ctor/dtor, no data members) rides the Rust trait shape directly.
//!   The `extract.rs` `EndiannessFace` fn-sink (`fn(offset: i32) ->
//!   Option<u8>`) is the value-seam analogue of this trait; the trait
//!   is the formal object-oriented seat.
//! * **The C `uint8_t& endian` out-param rides `Option<u8>`.** The C
//!   method returns `bool` and writes the resolved byte-order into the
//!   caller's out-param on success. The Rust method returns
//!   `Option<u8>`: `Some(endian)` == the C `true` + out-param write;
//!   `None` == the C `false` (no write). The out-param is an
//!   implementation detail of the C calling convention; the Rust
//!   return-value encoding carries the same information.

/// The abstract endianness-query trait (ground `framework/endianness.h`
/// h:28-:34 `namespace snort { class Endianness { ... }; }`).
///
/// The single pure-virtual method `get_offset_endianness(int32_t
/// offset, uint8_t& endian)` resolves the byte-order at a given packet
/// offset into the caller-supplied `endian` out-param.
pub trait Endianness {
    /// Resolve the byte-order at `offset` (ground h:33
    /// `virtual bool get_offset_endianness(int32_t offset, uint8_t&
    /// endian) = 0;`).
    ///
    /// The C `uint8_t& endian` out-param rides the Rust `Option<u8>`
    /// return: `Some(endian)` == the C method returning `true` and
    /// writing the out-param; `None` == the C method returning `false`.
    fn get_offset_endianness(&self, offset: i32) -> Option<u8>;
}
