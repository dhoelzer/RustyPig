//! OLE (Object Linking and Embedding) file decompression — `decompress/file_olefile.h` (row 169).
//!
//! Ground: `decompress/file_olefile.h` (295 L, md5 ccb87c55050667b164ef4613b06b9c3b).
//! Author: Vigneshwari Viswanathan

/// Object type (h:73-78).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ObjectType {
    Empty = 0x00,
    Storage = 0x01,
    Stream = 0x02,
    RootStorage = 0x05,
}

/// Color flag (h:80-83).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ColorFlag {
    Red = 0x00,
    Black = 0x01,
}

/// Sector type (h:85-88).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SectorType {
    FatSector = 0,
    MinifatSector = 1,
}

/// File property (h:94-180).
pub struct FileProperty {
    pub name: *const u8,
    pub file_type: ObjectType,
    pub color: ColorFlag,
    pub lef_sib_id: i32,
    pub rig_sib_id: i32,
    pub root_node_id: i32,
    pub cls_id: [u8; 16],
    pub starting_sector: i32,
    pub stream_size: i32,
}

impl FileProperty {
    /// Create a new file property.
    pub fn new() -> Self {
        Self {
            name: std::ptr::null(),
            file_type: ObjectType::Empty,
            color: ColorFlag::Red,
            lef_sib_id: -1,
            rig_sib_id: -1,
            root_node_id: -1,
            cls_id: [0; 16],
            starting_sector: -1,
            stream_size: 0,
        }
    }
}

impl Default for FileProperty {
    fn default() -> Self {
        Self::new()
    }
}
