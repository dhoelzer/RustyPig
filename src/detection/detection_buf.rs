// detection_buf.rs — Phase 1, Step 8 (row 1034).
// Ground: detection/detection_buf.h 70 L / 2042 B / md5 4e6d791d46e32252eabb7fd3ffbbf000.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

/// Decode buffer length constant.
pub const DECODE_BLEN: u32 = 65535;

/// Data pointer struct (ground: DataPointer).
#[derive(Debug, Clone, Copy)]
pub struct DataPointer {
    pub data: *const u8,
    pub len: u32,
}

impl DataPointer {
    pub fn new(data: *const u8, len: u32) -> Self {
        Self { data, len }
    }
}

/// Data buffer struct (ground: DataBuffer).
/// Note: Rust version uses Box<[u8]> for automatic memory management.
#[derive(Debug)]
pub struct DataBuffer {
    pub data: Option<Box<[u8]>>,
    pub len: u32,
}

impl DataBuffer {
    pub fn new() -> Self {
        Self {
            data: None,
            len: 0,
        }
    }

    pub fn allocate_data(&mut self) {
        assert!(self.data.is_none());
        self.data = Some(vec![0u8; DECODE_BLEN as usize].into_boxed_slice());
        self.len = DECODE_BLEN;
    }
}

impl Default for DataBuffer {
    fn default() -> Self {
        Self::new()
    }
}

/// Matched buffer struct (ground: MatchedBuffer).
#[derive(Debug, Clone, Copy)]
pub struct MatchedBuffer {
    pub name: *const i8,
    pub data: *const u8,
    pub size: u32,
}

impl MatchedBuffer {
    pub fn new(name: *const i8, data: *const u8, size: u32) -> Self {
        Self { name, data, size }
    }
}
