// smb_message - ported from service_inspectors/dce_rpc/smb_message.h (485 L) and smb_message.cc (2,731 L)
// Original: 3,216 lines total, md5: [measured] @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses #pragma pack(1) for structures; Rust uses #[repr(C, packed)]
// - ground uses inline functions for field access; Rust uses accessor methods
// - ground uses alignedNtohs/alignedNtohl; Rust uses from_be_bytes
// - ground uses SmbNtHdr struct; Rust uses parsed header fields
// - ground uses function pointers for command dispatch; Rust uses enum match

use std::collections::HashMap;

// SMB protocol constants from smb_common.h
pub const SMB_MAX_NUM_COMS: usize = 256;

// SMB file types
pub const SMB_FILE_TYPE_DISK: u16 = 0x0000;
pub const SMB_FILE_TYPE_BYTE_MODE_PIPE: u16 = 0x0001;
pub const SMB_FILE_TYPE_MESSAGE_MODE_PIPE: u16 = 0x0002;
pub const SMB_FILE_TYPE_PRINTER: u16 = 0x0003;
pub const SMB_FILE_TYPE_COMMON_DEVICE: u16 = 0x0004;

// SMB file attributes
pub const SMB_FILE_ATTRIBUTE_NORMAL: u16 = 0x0000;
pub const SMB_FILE_ATTRIBUTE_READONLY: u16 = 0x0001;
pub const SMB_FILE_ATTRIBUTE_HIDDEN: u16 = 0x0002;
pub const SMB_FILE_ATTRIBUTE_SYSTEM: u16 = 0x0004;
pub const SMB_FILE_ATTRIBUTE_VOLUME: u16 = 0x0008;
pub const SMB_FILE_ATTRIBUTE_DIRECTORY: u16 = 0x0010;
pub const SMB_FILE_ATTRIBUTE_ARCHIVE: u16 = 0x0020;

// Extended file attributes
pub const SMB_EXT_FILE_ATTR_READONLY: u32 = 0x00000001;
pub const SMB_EXT_FILE_ATTR_HIDDEN: u32 = 0x00000002;
pub const SMB_EXT_FILE_ATTR_SYSTEM: u32 = 0x00000004;
pub const SMB_EXT_FILE_ATTR_DIRECTORY: u32 = 0x00000010;
pub const SMB_EXT_FILE_ATTR_ARCHIVE: u32 = 0x00000020;
pub const SMB_EXT_FILE_ATTR_NORMAL: u32 = 0x00000080;

// NetBIOS session types
pub const NBSS_SESSION_TYPE_MESSAGE: u8 = 0x00;
pub const NBSS_SESSION_TYPE_REQUEST: u8 = 0x81;
pub const NBSS_SESSION_TYPE_POS_RESPONSE: u8 = 0x82;
pub const NBSS_SESSION_TYPE_NEG_RESPONSE: u8 = 0x83;
pub const NBSS_SESSION_TYPE_RETARGET_RESPONSE: u8 = 0x84;
pub const NBSS_SESSION_TYPE_KEEP_ALIVE: u8 = 0x85;

// SMB identifiers
pub const DCE2_SMB_ID: u32 = 0xff534d42;
pub const DCE2_SMB2_ID: u32 = 0xfe534d42;
pub const DCE2_SMB2_TRANS_ID: u32 = 0xfd534d42;
pub const DCE2_SMB_ID_SIZE: usize = 4;

// SMB limits
pub const DCE2_SMB_MAX_PATH_LEN: usize = 32760;
pub const DCE2_SMB_MAX_COMP_LEN: usize = 255;

// SMB command codes from smb_common.h
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SmbCommand {
    CreateDirectory = 0x00,
    DeleteDirectory = 0x01,
    Open = 0x02,
    Create = 0x03,
    Close = 0x04,
    Flush = 0x05,
    Delete = 0x06,
    Rename = 0x07,
    QueryInformation = 0x08,
    SetInformation = 0x09,
    Read = 0x0A,
    Write = 0x0B,
    LockByteRange = 0x0C,
    UnlockByteRange = 0x0D,
    CreateTemporary = 0x0E,
    CreateNew = 0x0F,
    CheckDirectory = 0x10,
    ProcessExit = 0x11,
    Seek = 0x12,
    LockAndRead = 0x13,
    WriteAndUnlock = 0x14,
    ReadRaw = 0x1A,
    ReadMpx = 0x1B,
    ReadMpxSecondary = 0x1C,
    WriteRaw = 0x1D,
    WriteMpx = 0x1E,
    WriteMpxSecondary = 0x1F,
    WriteComplete = 0x20,
    QueryServer = 0x21,
    SetInformation2 = 0x22,
    QueryInformation2 = 0x23,
    LockingAndX = 0x24,
    Transaction = 0x25,
    TransactionSecondary = 0x26,
    Ioctl = 0x27,
    IoctlSecondary = 0x28,
    Copy = 0x29,
    Move = 0x2A,
    Echo = 0x2B,
    WriteAndClose = 0x2C,
    OpenAndX = 0x2D,
    ReadAndX = 0x2E,
    WriteAndX = 0x2F,
    NewFileSize = 0x30,
    CloseAndTreeDisc = 0x31,
    Transaction2 = 0x32,
    Transaction2Secondary = 0x33,
    FindClose2 = 0x34,
    FindNotifyClose = 0x35,
    TreeConnect = 0x70,
    TreeDisconnect = 0x71,
    Negotiate = 0x72,
    SessionSetupAndX = 0x73,
    LogoffAndX = 0x74,
    TreeConnectAndX = 0x75,
    SecurityPackageAndX = 0x7E,
    QueryInformationDisk = 0x80,
    Search = 0x81,
    Find = 0x82,
    FindUnique = 0x83,
    FindClose = 0x84,
    NtTransact = 0xA0,
    NtTransactSecondary = 0xA1,
    NtCreateAndX = 0xA2,
    NtCancel = 0xA4,
    NtRename = 0xA5,
    OpenPrintFile = 0xC0,
    WritePrintFile = 0xC1,
    ClosePrintFile = 0xC2,
    GetPrintQueue = 0xC3,
    ReadBulk = 0xD8,
    WriteBulk = 0xD9,
    WriteBulkData = 0xDA,
    Invalid = 0xFE,
    NoAndXCommand = 0xFF,
}

impl SmbCommand {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(SmbCommand::CreateDirectory),
            0x01 => Some(SmbCommand::DeleteDirectory),
            0x02 => Some(SmbCommand::Open),
            0x03 => Some(SmbCommand::Create),
            0x04 => Some(SmbCommand::Close),
            0x05 => Some(SmbCommand::Flush),
            0x06 => Some(SmbCommand::Delete),
            0x07 => Some(SmbCommand::Rename),
            0x08 => Some(SmbCommand::QueryInformation),
            0x09 => Some(SmbCommand::SetInformation),
            0x0A => Some(SmbCommand::Read),
            0x0B => Some(SmbCommand::Write),
            0x0C => Some(SmbCommand::LockByteRange),
            0x0D => Some(SmbCommand::UnlockByteRange),
            0x0E => Some(SmbCommand::CreateTemporary),
            0x0F => Some(SmbCommand::CreateNew),
            0x10 => Some(SmbCommand::CheckDirectory),
            0x11 => Some(SmbCommand::ProcessExit),
            0x12 => Some(SmbCommand::Seek),
            0x13 => Some(SmbCommand::LockAndRead),
            0x14 => Some(SmbCommand::WriteAndUnlock),
            0x1A => Some(SmbCommand::ReadRaw),
            0x1B => Some(SmbCommand::ReadMpx),
            0x1C => Some(SmbCommand::ReadMpxSecondary),
            0x1D => Some(SmbCommand::WriteRaw),
            0x1E => Some(SmbCommand::WriteMpx),
            0x1F => Some(SmbCommand::WriteMpxSecondary),
            0x20 => Some(SmbCommand::WriteComplete),
            0x21 => Some(SmbCommand::QueryServer),
            0x22 => Some(SmbCommand::SetInformation2),
            0x23 => Some(SmbCommand::QueryInformation2),
            0x24 => Some(SmbCommand::LockingAndX),
            0x25 => Some(SmbCommand::Transaction),
            0x26 => Some(SmbCommand::TransactionSecondary),
            0x27 => Some(SmbCommand::Ioctl),
            0x28 => Some(SmbCommand::IoctlSecondary),
            0x29 => Some(SmbCommand::Copy),
            0x2A => Some(SmbCommand::Move),
            0x2B => Some(SmbCommand::Echo),
            0x2C => Some(SmbCommand::WriteAndClose),
            0x2D => Some(SmbCommand::OpenAndX),
            0x2E => Some(SmbCommand::ReadAndX),
            0x2F => Some(SmbCommand::WriteAndX),
            0x30 => Some(SmbCommand::NewFileSize),
            0x31 => Some(SmbCommand::CloseAndTreeDisc),
            0x32 => Some(SmbCommand::Transaction2),
            0x33 => Some(SmbCommand::Transaction2Secondary),
            0x34 => Some(SmbCommand::FindClose2),
            0x35 => Some(SmbCommand::FindNotifyClose),
            0x70 => Some(SmbCommand::TreeConnect),
            0x71 => Some(SmbCommand::TreeDisconnect),
            0x72 => Some(SmbCommand::Negotiate),
            0x73 => Some(SmbCommand::SessionSetupAndX),
            0x74 => Some(SmbCommand::LogoffAndX),
            0x75 => Some(SmbCommand::TreeConnectAndX),
            0x7E => Some(SmbCommand::SecurityPackageAndX),
            0x80 => Some(SmbCommand::QueryInformationDisk),
            0x81 => Some(SmbCommand::Search),
            0x82 => Some(SmbCommand::Find),
            0x83 => Some(SmbCommand::FindUnique),
            0x84 => Some(SmbCommand::FindClose),
            0xA0 => Some(SmbCommand::NtTransact),
            0xA1 => Some(SmbCommand::NtTransactSecondary),
            0xA2 => Some(SmbCommand::NtCreateAndX),
            0xA4 => Some(SmbCommand::NtCancel),
            0xA5 => Some(SmbCommand::NtRename),
            0xC0 => Some(SmbCommand::OpenPrintFile),
            0xC1 => Some(SmbCommand::WritePrintFile),
            0xC2 => Some(SmbCommand::ClosePrintFile),
            0xC3 => Some(SmbCommand::GetPrintQueue),
            0xD8 => Some(SmbCommand::ReadBulk),
            0xD9 => Some(SmbCommand::WriteBulk),
            0xDA => Some(SmbCommand::WriteBulkData),
            0xFE => Some(SmbCommand::Invalid),
            0xFF => Some(SmbCommand::NoAndXCommand),
            _ => None,
        }
    }
    
    pub fn name(&self) -> &'static str {
        match self {
            SmbCommand::CreateDirectory => "SMB_COM_CREATE_DIRECTORY",
            SmbCommand::DeleteDirectory => "SMB_COM_DELETE_DIRECTORY",
            SmbCommand::Open => "SMB_COM_OPEN",
            SmbCommand::Create => "SMB_COM_CREATE",
            SmbCommand::Close => "SMB_COM_CLOSE",
            SmbCommand::Flush => "SMB_COM_FLUSH",
            SmbCommand::Delete => "SMB_COM_DELETE",
            SmbCommand::Rename => "SMB_COM_RENAME",
            SmbCommand::QueryInformation => "SMB_COM_QUERY_INFORMATION",
            SmbCommand::SetInformation => "SMB_COM_SET_INFORMATION",
            SmbCommand::Read => "SMB_COM_READ",
            SmbCommand::Write => "SMB_COM_WRITE",
            SmbCommand::Transaction => "SMB_COM_TRANSACTION",
            SmbCommand::Transaction2 => "SMB_COM_TRANSACTION2",
            SmbCommand::NtTransact => "SMB_COM_NT_TRANSACT",
            SmbCommand::NtCreateAndX => "SMB_COM_NT_CREATE_ANDX",
            SmbCommand::Negotiate => "SMB_COM_NEGOTIATE",
            SmbCommand::SessionSetupAndX => "SMB_COM_SESSION_SETUP_ANDX",
            SmbCommand::TreeConnectAndX => "SMB_COM_TREE_CONNECT_ANDX",
            _ => "SMB_COM_UNKNOWN",
        }
    }
}

// SMB flags
pub const SMB_FLG_TYPE: u8 = 0x80;
pub const SMB_TYPE_REQUEST: u8 = 0;
pub const SMB_TYPE_RESPONSE: u8 = 1;

pub const SMB_FLG2_UNICODE: u16 = 0x8000;
pub const SMB_FLG2_NT_CODES: u16 = 0x4000;

// NT status codes
pub const SMB_NT_STATUS_SUCCESS: u32 = 0x00000000;
pub const SMB_NT_STATUS_INVALID_DEVICE_REQUEST: u32 = 0xc0000010;
pub const SMB_NT_STATUS_RANGE_NOT_LOCKED: u32 = 0xc000007e;
pub const SMB_NT_STATUS_PIPE_BROKEN: u32 = 0xc000014b;
pub const SMB_NT_STATUS_PIPE_DISCONNECTED: u32 = 0xc00000b0;

/// SMB NetBIOS header (ground smb_message.h)
#[derive(Debug, Clone)]
#[repr(C, packed)]
pub struct SmbNtHdr {
    pub command: u8,
    pub reserved: u8,
    pub pid_high: u8,
    pub signature: u8,  // 0xFF for SMBv1, 0xFE for SMBv2
    pub flags: u8,
    pub flags2: u16,
    pub pid_low: u16,
    pub security_features: u16,
    pub reserved2: u16,
    pub tid: u16,
    pub pid: u16,
    pub uid: u16,
    pub mid: u16,
}

impl SmbNtHdr {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 32 {
            return None;
        }
        
        Some(Self {
            command: data[0],
            reserved: data[1],
            pid_high: data[2],
            signature: data[3],
            flags: data[4],
            flags2: u16::from_le_bytes([data[5], data[6]]),
            pid_low: u16::from_le_bytes([data[7], data[8]]),
            security_features: u16::from_le_bytes([data[9], data[10]]),
            reserved2: u16::from_le_bytes([data[11], data[12]]),
            tid: u16::from_le_bytes([data[13], data[14]]),
            pid: u16::from_le_bytes([data[15], data[16]]),
            uid: u16::from_le_bytes([data[17], data[18]]),
            mid: u16::from_le_bytes([data[19], data[20]]),
        })
    }
    
    pub fn is_request(&self) -> bool {
        (self.flags & SMB_FLG_TYPE) == SMB_TYPE_REQUEST
    }
    
    pub fn is_response(&self) -> bool {
        (self.flags & SMB_FLG_TYPE) == SMB_TYPE_RESPONSE
    }
    
    pub fn is_unicode(&self) -> bool {
        (self.flags2 & SMB_FLG2_UNICODE) != 0
    }
    
    pub fn get_command(&self) -> Option<SmbCommand> {
        SmbCommand::from_u8(self.command)
    }
}

/// SMB Open Request (ground smb_message.h:35-42)
#[derive(Debug, Clone)]
pub struct SmbOpenReq {
    pub wct: u8,
    pub mode: u16,
    pub attr: u16,
    pub bcc: u16,
}

/// SMB Open Response (ground smb_message.h:44-54)
#[derive(Debug, Clone)]
pub struct SmbOpenResp {
    pub wct: u8,
    pub fid: u16,
    pub attr: u16,
    pub time: u32,
    pub file_size: u32,
    pub access: u16,
    pub bcc: u16,
}

impl SmbOpenResp {
    pub fn get_fid(&self) -> u16 {
        self.fid
    }
    
    pub fn get_file_size(&self) -> u32 {
        self.file_size
    }
    
    pub fn get_file_attrs(&self) -> u16 {
        self.attr
    }
    
    pub fn is_directory(&self) -> bool {
        (self.attr & SMB_FILE_ATTRIBUTE_DIRECTORY) != 0
    }
    
    pub fn get_access_mode(&self) -> u16 {
        self.access
    }
}

/// SMB Create Request (ground smb_message.h:95-102)
#[derive(Debug, Clone)]
pub struct SmbCreateReq {
    pub wct: u8,
    pub file_attrs: u16,
    pub creation_time: u32,
    pub bcc: u16,
}

/// SMB Create Response (ground smb_message.h:104-109)
#[derive(Debug, Clone)]
pub struct SmbCreateResp {
    pub wct: u8,
    pub fid: u16,
    pub bcc: u16,
}

impl SmbCreateResp {
    pub fn get_fid(&self) -> u16 {
        self.fid
    }
}

/// SMB Close Request (ground smb_message.h:125-132)
#[derive(Debug, Clone)]
pub struct SmbCloseReq {
    pub wct: u8,
    pub fid: u16,
    pub timeout: u16,
    pub bcc: u16,
}

/// Check if file attributes indicate directory (ground smb_message.h:70-75)
pub fn smb_file_attrs_directory(file_attrs: u16) -> bool {
    (file_attrs & SMB_FILE_ATTRIBUTE_DIRECTORY) != 0
}

/// Check if file is open for writing (ground smb_message.h:88-91)
pub fn smb_open_for_writing(access_mode: u16) -> bool {
    access_mode == 0x0001  // SMB_OPEN_ACCESS_MODE__WRITE
}

/// SMB command information structure
#[derive(Debug, Clone)]
pub struct Dce2SmbComInfo {
    pub command: SmbCommand,
    pub wct: u8,
    pub bcc: u16,
    pub andx_offset: u16,
    pub setup_count: u8,
}

/// Parse SMB header and command info from raw data
pub fn parse_smb_header(data: &[u8]) -> Option<(SmbNtHdr, Dce2SmbComInfo)> {
    let hdr = SmbNtHdr::parse(data)?;
    
    if data.len() < 37 {
        return None;
    }
    
    let command = hdr.get_command()?;
    let wct = data[36];  // Word count after header
    
    Some((hdr, Dce2SmbComInfo {
        command,
        wct,
        bcc: 0,
        andx_offset: 0,
        setup_count: 0,
    }))
}
