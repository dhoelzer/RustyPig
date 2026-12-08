//! OLE header parsing — `decompress/file_oleheader.h` (row 170).
//!
//! Ground: `decompress/file_oleheader.h` (112 L, md5 66fc9dcdaf8dceabc4f1e9a37575deac).
//! Author: Vigneshwari Viswanathan

/// Maximum DIFAT sectors.
pub const MAX_DIFAT_SECTORS: usize = 109;

/// Byte order endianess (h:54-57).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ByteOrderEndianess {
    LitlEnd = 0,
    BigEnd = 1,
}

/// OLE header (h:59-109).
pub struct OleHeader {
    pub sig: [u8; 8],
    pub minor_version: u16,
    pub major_version: u16,
    pub byte_order: u16,
    pub sector_size: u16,
    pub mini_sector_size: u16,
    pub dir_sector_count: i32,
    pub first_dir: i32,
    pub difat_count: i32,
    pub fat_sector_count: i32,
    pub minifat_cutoff: u32,
    pub first_minifat: i32,
    pub minifat_count: i32,
    pub first_difat: i32,
    pub difat_array: [i32; MAX_DIFAT_SECTORS],
    pub byte_order_endian: ByteOrderEndianess,
}

impl OleHeader {
    /// Create a new OLE header.
    pub fn new() -> Self {
        Self {
            sig: [0; 8],
            minor_version: 0,
            major_version: 0,
            byte_order: 0,
            sector_size: 0,
            mini_sector_size: 0,
            dir_sector_count: 0,
            first_dir: -1,
            difat_count: 0,
            fat_sector_count: 0,
            minifat_cutoff: 0,
            first_minifat: 0,
            minifat_count: 0,
            first_difat: 0,
            difat_array: [0; MAX_DIFAT_SECTORS],
            byte_order_endian: ByteOrderEndianess::LitlEnd,
        }
    }
}

impl Default for OleHeader {
    fn default() -> Self {
        Self::new()
    }
}
