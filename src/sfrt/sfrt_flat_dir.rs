//! `sfrt/sfrt_flat_dir.h` (70 L, md5 `12539623f8d6e479ce8802d34eacdab2`).
//!
//! SFRT flat directory.
//! Ground: `/opt/data/snort3-src/src/sfrt/sfrt_flat_dir.h`.
//!
//! Deviations:
//! - The C `SfrtFlatDir` struct — the Rust landing integrates this into this module.


/// `SfrtFlatDir` (sfrt_flat_dir.h:25-66).
/// SFRT flat directory.
pub struct SfrtFlatDir {
    // Stub: C integration point.
}

// ---------------------------------------------------------------------------
// U89-item-1 cite-only seam (2026-12-22): the DIR-n-m implementation
// (ground sfrt/sfrt_flat_dir.cc, 597 L / md5
// 78ce22edc97d26336f57422d767269a0) is OUT OF SCOPE for this unit and is
// NOT ported here. The flat face's DIR-n-m call sites (sfrt_flat.cc:143-145,
// :188, :246, :282-283, :324, :328 — the protected declarations at
// sfrt_flat.h:94-105) ride the `DirBackend` seam in src/sfrt/sfrt_flat.rs,
// which cites the sfrt_flat_dir.h layout seats (DIR_Entry,
// dir_sub_table_flat_t, dir_table_flat_t). This stub is left otherwise
// as-is (cite-only).
// ---------------------------------------------------------------------------
