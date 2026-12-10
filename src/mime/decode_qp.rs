//! `mime/decode_qp.h` (46 L, md5 `35879031c1c3bea475d2253f1f4da0d6`).
//!
//! Decode quoted-printable.
//! Ground: `/opt/data/snort3-src/src/mime/decode_qp.h`.
//!
//! Deviations:
//! - The C `DecodeQp` struct — the Rust landing integrates this into this module.

use std::os::raw::c_void;

/// `DecodeQp` (decode_qp.h:25-42).
/// Decode quoted-printable.
pub struct DecodeQp {
    // Stub: C integration point.
}
