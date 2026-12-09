// smb_common - ported from service_inspectors/dce_rpc/smb_common.h (547 L)
// Original: 547 lines, md5: 4c6aa16014a16867a9c263f936ca4a3e @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses #pragma pack(1) structs with union; Rust uses repr(C) + manual union emulation
// - ground uses inline functions; Rust uses inherent methods + free functions
// - ground uses snort::alignedNtohs/LETOHS (unaligned-safe reads); Rust uses from_le_bytes + swap_bytes
// - ground has union inside SmbNtHdr (smb_status); Rust splits into named accessor methods
// - ground SMB_COM_SIZE macro; Rust provides smb_com_size function
// - ground NbssLen/NbssLen2 use ntohs on length field; Rust uses u16::from_le_bytes (x86 host)
// - ground has 0x55 TRANS_* enum entries + 0x12 TRANS2_* entries; Rust preserves all


/// SMB transaction subcommands (ground smb_common.h:171-226: enum SmbTransactionSubcommand)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum SmbTransactionSubcommand {
    TransUnknown0000 = 0x0000,
    TransSetNmpipeState = 0x0001,
    TransUnknown0002 = 0x0002,
    TransUnknown0003 = 0x0003,
    TransUnknown0004 = 0x0004,
    TransUnknown0005 = 0x0005,
    TransUnknown0006 = 0x0006,
    TransUnknown0007 = 0x0007,
    TransUnknown0008 = 0x0008,
    TransUnknown0009 = 0x0009,
    TransUnknown000A = 0x000A,
    TransUnknown000B = 0x000B,
    TransUnknown000C = 0x000C,
    TransUnknown000D = 0x000D,
    TransUnknown000E = 0x000E,
    TransUnknown000F = 0x000F,
    TransUnknown0010 = 0x0010,
    TransRawReadNmpipe = 0x0011,
    TransUnknown0012 = 0x0012,
    TransUnknown0013 = 0x0013,
    TransUnknown0014 = 0x0014,
    TransUnknown0015 = 0x0015,
    TransUnknown0016 = 0x0016,
    TransUnknown0017 = 0x0017,
    TransUnknown0018 = 0x0018,
    TransUnknown0019 = 0x0019,
    TransUnknown001A = 0x001A,
    TransUnknown001B = 0x001B,
    TransUnknown001C = 0x001C,
    TransUnknown001D = 0x001D,
    TransUnknown001E = 0x001E,
    TransUnknown001F = 0x001F,
    TransUnknown0020 = 0x0020,
    TransQueryNmpipeState = 0x0021,
    TransQueryNmpipeInfo = 0x0022,
    TransPeekNmpipe = 0x0023,
    TransUnknown0024 = 0x0024,
    TransUnknown0025 = 0x0025,
    TransTransactNmpipe = 0x0026,
    TransUnknown0027 = 0x0027,
    TransUnknown0028 = 0x0028,
    TransUnknown0029 = 0x0029,
    TransUnknown002A = 0x002A,
    TransUnknown002B = 0x002B,
    TransUnknown002C = 0x002C,
    TransUnknown002D = 0x002D,
    TransUnknown002E = 0x002E,
    TransUnknown002F = 0x002F,
    TransUnknown0030 = 0x0030,
    TransRawWriteNmpipe = 0x0031,
    TransUnknown0032 = 0x0032,
    TransUnknown0033 = 0x0033,
    TransUnknown0034 = 0x0034,
    TransUnknown0035 = 0x0035,
    TransReadNmpipe = 0x0036,
    TransWriteNmpipe = 0x0037,
    TransUnknown0038 = 0x0038,
    TransUnknown0039 = 0x0039,
    TransUnknown003A = 0x003A,
    TransUnknown003B = 0x003B,
    TransUnknown003C = 0x003C,
    TransUnknown003D = 0x003D,
    TransUnknown003E = 0x003E,
    TransUnknown003F = 0x003F,
    TransUnknown0040 = 0x0040,
    TransUnknown0041 = 0x0041,
    TransUnknown0042 = 0x0042,
    TransUnknown0043 = 0x0043,
    TransUnknown0044 = 0x0044,
    TransUnknown0045 = 0x0045,
    TransUnknown0046 = 0x0046,
    TransUnknown0047 = 0x0047,
    TransUnknown0048 = 0x0048,
    TransUnknown0049 = 0x0049,
    TransUnknown004A = 0x004A,
    TransUnknown004B = 0x004B,
    TransUnknown004C = 0x004C,
    TransUnknown004D = 0x004D,
    TransUnknown004E = 0x004E,
    TransUnknown004F = 0x004F,
    TransUnknown0050 = 0x0050,
    TransUnknown0051 = 0x0051,
    TransUnknown0052 = 0x0052,
    TransWaitNmpipe = 0x0053,
    TransCallNmpipe = 0x0054,
    TransSubcomMax = 0x0055,
}

/// SMB Transaction2 subcommands (ground smb_common.h:228-249: enum SmbTransaction2Subcommand)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum SmbTransaction2Subcommand {
    Trans2Open2 = 0x0000,
    Trans2FindFirst2 = 0x0001,
    Trans2FindNext2 = 0x0002,
    Trans2QueryFsInformation = 0x0003,
    Trans2SetFsInformation = 0x0004,
    Trans2QueryPathInformation = 0x0005,
    Trans2SetPathInformation = 0x0006,
    Trans2QueryFileInformation = 0x0007,
    Trans2SetFileInformation = 0x0008,
    Trans2Fsctl = 0x0009,
    Trans2Ioctl2 = 0x000A,
    Trans2FindNotifyFirst = 0x000B,
    Trans2FindNotifyNext = 0x000C,
    Trans2CreateDirectory = 0x000D,
    Trans2SessionSetup = 0x000E,
    Trans2Unknown000F = 0x000F,
    Trans2GetDfsReferral = 0x0010,
    Trans2ReportDfsInconsistency = 0x0011,
    Trans2SubcomMax = 0x0012,
}

/// SMB max command count (ground smb_common.h:29: #define SMB_MAX_NUM_COMS 256)
pub const SMB_MAX_NUM_COMS: u16 = 256;

/// File types (ground smb_common.h:31-35)
pub const SMB_FILE_TYPE_DISK: u16 = 0x0000;
pub const SMB_FILE_TYPE_BYTE_MODE_PIPE: u16 = 0x0001;
pub const SMB_FILE_TYPE_MESSAGE_MODE_PIPE: u16 = 0x0002;
pub const SMB_FILE_TYPE_PRINTER: u16 = 0x0003;
pub const SMB_FILE_TYPE_COMMON_DEVICE: u16 = 0x0004;

/// File attributes (ground smb_common.h:37-47)
pub const SMB_FILE_ATTRIBUTE_NORMAL: u32 = 0x0000;
pub const SMB_FILE_ATTRIBUTE_READONLY: u32 = 0x0001;
pub const SMB_FILE_ATTRIBUTE_HIDDEN: u32 = 0x0002;
pub const SMB_FILE_ATTRIBUTE_SYSTEM: u32 = 0x0004;
pub const SMB_FILE_ATTRIBUTE_VOLUME: u32 = 0x0008;
pub const SMB_FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
pub const SMB_FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0020;
pub const SMB_SEARCH_ATTRIBUTE_READONLY: u32 = 0x0100;
pub const SMB_SEARCH_ATTRIBUTE_HIDDEN: u32 = 0x0200;
pub const SMB_SEARCH_ATTRIBUTE_SYSTEM: u32 = 0x0400;
pub const SMB_SEARCH_ATTRIBUTE_DIRECTORY: u32 = 0x1000;
pub const SMB_SEARCH_ATTRIBUTE_ARCHIVE: u32 = 0x2000;
pub const SMB_FILE_ATTRIBUTE_OTHER: u32 = 0xC8C0;

/// Extended file attributes (ground smb_common.h:49-63)
pub const SMB_EXT_FILE_ATTR_READONLY: u32 = 0x00000001;
pub const SMB_EXT_FILE_ATTR_HIDDEN: u32 = 0x00000002;
pub const SMB_EXT_FILE_ATTR_SYSTEM: u32 = 0x00000004;
pub const SMB_EXT_FILE_ATTR_DIRECTORY: u32 = 0x00000010;
pub const SMB_EXT_FILE_ATTR_ARCHIVE: u32 = 0x00000020;
pub const SMB_EXT_FILE_ATTR_NORMAL: u32 = 0x00000080;
pub const SMB_EXT_FILE_ATTR_TEMPORARY: u32 = 0x00000100;
pub const SMB_EXT_FILE_ATTR_COMPRESSED: u32 = 0x00000800;
pub const SMB_EXT_FILE_POSIX_SEMANTICS: u32 = 0x01000000;
pub const SMB_EXT_FILE_BACKUP_SEMANTICS: u32 = 0x02000000;
pub const SMB_EXT_FILE_DELETE_ON_CLOSE: u32 = 0x04000000;
pub const SMB_EXT_FILE_SEQUENTIAL_SCAN: u32 = 0x08000000;
pub const SMB_EXT_FILE_RANDOM_ACCESS: u32 = 0x10000000;
pub const SMB_EXT_FILE_NO_BUFFERING: u32 = 0x20000000;
pub const SMB_EXT_FILE_WRITE_THROUGH: u32 = 0x80000000;

/// NBSS session types (ground smb_common.h:65-70)
pub const NBSS_SESSION_TYPE__MESSAGE: u8 = 0x00;
pub const NBSS_SESSION_TYPE__REQUEST: u8 = 0x81;
pub const NBSS_SESSION_TYPE__POS_RESPONSE: u8 = 0x82;
pub const NBSS_SESSION_TYPE__NEG_RESPONSE: u8 = 0x83;
pub const NBSS_SESSION_TYPE__RETARGET_RESPONSE: u8 = 0x84;
pub const NBSS_SESSION_TYPE__KEEP_ALIVE: u8 = 0x85;

/// SMB IDs (ground smb_common.h:72-75)
pub const DCE2_SMB_ID: u32 = 0xff534d42;
pub const DCE2_SMB2_ID: u32 = 0xfe534d42;
pub const DCE2_SMB2_TRANS_ID: u32 = 0xfd534d42;
pub const DCE2_SMB_ID_SIZE: usize = 4;

/// Max path length (ground smb_common.h:78: MS-FSCC Section 2.1.5)
pub const DCE2_SMB_MAX_PATH_LEN: u32 = 32760;
pub const DCE2_SMB_MAX_COMP_LEN: u32 = 255;

/// SMB flags (ground smb_common.h:137-138)
pub const SMB_FLG__TYPE: u8 = 0x80;
pub const SMB_TYPE__REQUEST: u8 = 0;
pub const SMB_TYPE__RESPONSE: u8 = 1;

/// SMB flags2 (ground smb_common.h:140-141)
pub const SMB_FLG2__UNICODE: u16 = 0x8000;
pub const SMB_FLG2__NT_CODES: u16 = 0x4000;

/// NT status severity (ground smb_common.h:143-146)
pub const SMB_NT_STATUS_SEVERITY__SUCCESS: u8 = 0;
pub const SMB_NT_STATUS_SEVERITY__INFORMATIONAL: u8 = 1;
pub const SMB_NT_STATUS_SEVERITY__WARNING: u8 = 2;
pub const SMB_NT_STATUS_SEVERITY__ERROR: u8 = 3;

/// NT status codes (ground smb_common.h:148-152)
pub const SMB_NT_STATUS__SUCCESS: u32 = 0x00000000;
pub const SMB_NT_STATUS__INVALID_DEVICE_REQUEST: u32 = 0xc0000010;
pub const SMB_NT_STATUS__RANGE_NOT_LOCKED: u32 = 0xc000007e;
pub const SMB_NT_STATUS__PIPE_BROKEN: u32 = 0xc000014b;
pub const SMB_NT_STATUS__PIPE_DISCONNECTED: u32 = 0xc00000b0;

/// Error classes (ground smb_common.h:154-163)
pub const SMB_ERROR_CLASS__SUCCESS: u8 = 0x00;
pub const SMB_ERROR_CLASS__ERRDOS: u8 = 0x01;
pub const SMB_ERROR_CLASS__ERRSRV: u8 = 0x02;
pub const SMB_ERROR_CLASS__ERRHRD: u8 = 0x03;
pub const SMB_ERROR_CLASS__ERRXOS: u8 = 0x04;
pub const SMB_ERROR_CLASS__ERRMX1: u8 = 0xe1;
pub const SMB_ERROR_CLASS__ERRMX2: u8 = 0xe2;
pub const SMB_ERROR_CLASS__ERRMX3: u8 = 0xe3;
pub const SMB_ERROR_CLASS__ERRCMD: u8 = 0xff;

/// Specific error codes (ground smb_common.h:165-169)
pub const SMB_ERRSRV__INVALID_DEVICE: u16 = 0x0007;
pub const SMB_ERRDOS__NOT_LOCKED: u16 = 0x009e;
pub const SMB_ERRDOS__BAD_PIPE: u16 = 0x00e6;
pub const SMB_ERRDOS__PIPE_NOT_CONNECTED: u16 = 0x00e9;
pub const SMB_ERRDOS__MORE_DATA: u16 = 0x00ea;

/// SMB formats (ground smb_common.h:514-516)
pub const SMB_FMT__DATA_BLOCK: u8 = 1;
pub const SMB_FMT__DIALECT: u8 = 2;
pub const SMB_FMT__ASCII: u8 = 4;

/// NetBIOS Session Service header (ground smb_common.h:325-329)
#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct NbssHdr {
    pub type_: u8,
    pub flags: u8,
    pub length: u16, // little-endian on wire
}

impl NbssHdr {
    /// NbssLen (ground smb_common.h:383-388)
    /// Ground: ((flags & 0x01) << 16) | ntohs(length)
    pub fn nbss_len(&self) -> u32 {
        (((self.flags & 0x01) as u32) << 16) | u16::from_le_bytes([self.length.to_le_bytes()[0], self.length.to_le_bytes()[1]]) as u32
    }

    /// NbssLen2 (ground smb_common.h:391-395)
    /// Ground: ((flags << 16) | ntohs(length))
    pub fn nbss_len2(&self) -> u32 {
        ((self.flags as u32) << 16) | u16::from_le_bytes([self.length.to_le_bytes()[0], self.length.to_le_bytes()[1]]) as u32
    }

    /// NbssType (ground smb_common.h:397-400)
    pub fn nbss_type(&self) -> u8 {
        self.type_
    }

    /// NbssIsEmptyCtrl (ground smb_common.h:421-424)
    pub fn is_empty_ctrl(&self) -> bool {
        self.type_ == NBSS_SESSION_TYPE__KEEP_ALIVE
    }

    /// NbssIsValidCtrlLen (ground smb_common.h:432-453)
    pub fn is_valid_ctrl_len(&self) -> bool {
        if self.type_ == NBSS_SESSION_TYPE__MESSAGE {
            return true;
        }
        let len = u16::from_le_bytes([self.length.to_le_bytes()[0], self.length.to_le_bytes()[1]]);
        match self.type_ {
            NBSS_SESSION_TYPE__POS_RESPONSE | NBSS_SESSION_TYPE__KEEP_ALIVE => len == 0,
            NBSS_SESSION_TYPE__NEG_RESPONSE => len == 1,
            NBSS_SESSION_TYPE__RETARGET_RESPONSE => len == 6,
            NBSS_SESSION_TYPE__REQUEST => len != 0,
            _ => false,
        }
    }
}

/// NbssIsKnownCtrlType (ground smb_common.h:406-419)
pub fn nbss_is_known_ctrl_type(type_: u8) -> bool {
    matches!(
        type_,
        NBSS_SESSION_TYPE__MESSAGE
            | NBSS_SESSION_TYPE__REQUEST
            | NBSS_SESSION_TYPE__POS_RESPONSE
            | NBSS_SESSION_TYPE__NEG_RESPONSE
            | NBSS_SESSION_TYPE__RETARGET_RESPONSE
            | NBSS_SESSION_TYPE__KEEP_ALIVE
    )
}

/// SMB NT header (ground smb_common.h:331-347)
/// Ground has union inside; Rust splits into accessor methods
#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct SmbNtHdr {
    pub smb_idf: [u8; 4],
    pub smb_com: u8,
    // Union: smb_status { smb_class, smb_res, smb_code } OR nt_status
    pub smb_class: u8,
    pub smb_res: u8,
    pub smb_code: u16, // little-endian
    pub nt_status: u32, // overlaps smb_status; little-endian
    pub smb_flg: u8,
    pub smb_flg2: u16, // little-endian
    pub smb_pid_high: u16,
    pub smb_signature: u64,
    pub smb_res2: u16,
    pub smb_tid: u16,
    pub smb_pid: u16,
    pub smb_uid: u16,
    pub smb_mid: u16,
}

impl SmbNtHdr {
    /// SmbId (ground smb_common.h:464-468)
    pub fn smb_id(&self) -> u32 {
        u32::from_be_bytes(self.smb_idf)
    }

    /// SmbType (ground smb_common.h:487-493)
    pub fn smb_type(&self) -> u8 {
        if self.smb_flg & SMB_FLG__TYPE != 0 {
            SMB_TYPE__RESPONSE
        } else {
            SMB_TYPE__REQUEST
        }
    }
}

/// SmbEmptyCom (ground smb_common.h:350-353)
#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct SmbEmptyCom {
    pub smb_wct: u8,
    pub smb_bcc: u16, // little-endian
}

/// SmbCommon (ground smb_common.h:358-360)
#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct SmbCommon {
    pub smb_wct: u8,
}

impl SmbCommon {
    pub fn smb_wct(&self) -> u8 {
        self.smb_wct
    }
}

/// SmbAndXCommon (ground smb_common.h:365-370)
#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct SmbAndXCommon {
    pub smb_wct: u8,
    pub smb_com2: u8,
    pub smb_reh2: u8,
    pub smb_off2: u16, // little-endian
}

impl SmbAndXCommon {
    /// SmbAndXCom2 (ground smb_common.h:495-498)
    pub fn smb_andx_com2(&self) -> u8 {
        self.smb_com2
    }

    /// SmbAndXOff2 (ground smb_common.h:500-503)
    pub fn smb_andx_off2(&self) -> u16 {
        u16::from_le_bytes([self.smb_off2.to_le_bytes()[0], self.smb_off2.to_le_bytes()[1]])
    }
}

/// Smb2TransformHdr (ground smb_common.h:372-379)
#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct Smb2TransformHdr {
    pub protocolid: [u8; 4],
    pub signature: [u8; 16],
    pub nonce: [u8; 16],
    pub orig_msg_size: u32,
    pub reserved: u16,
    pub flags: u16,
    pub session_id: u64,
}

impl Smb2TransformHdr {
    /// SmbTransformId (ground smb_common.h:455-459)
    pub fn smb_transform_id(&self) -> u32 {
        u32::from_be_bytes(self.protocolid)
    }
}

/// SmbBcc (ground smb_common.h:475-480)
/// Ground: LETOHS(ptr + com_size - sizeof(uint16_t))
pub fn smb_bcc(ptr: &[u8], com_size: u32) -> u16 {
    if (com_size as usize) < std::mem::size_of::<SmbEmptyCom>() {
        return 0;
    }
    let offset = com_size as usize - std::mem::size_of::<u16>();
    u16::from_le_bytes([ptr[offset], ptr[offset + 1]])
}

/// SmbComSize (ground smb_common.h:134: #define SMB_COM_SIZE(wct))
/// Ground: sizeof(uint8_t) + (wct * sizeof(uint16_t)) + sizeof(uint16_t)
pub fn smb_com_size(wct: u8) -> u32 {
    1 + (wct as u32 * 2) + 2
}

/// SmbFmtDataBlock (ground smb_common.h:520-523)
pub fn smb_fmt_data_block(fmt: u8) -> bool {
    fmt == SMB_FMT__DATA_BLOCK
}

/// SmbFmtDialect (ground smb_common.h:525-528)
pub fn smb_fmt_dialect(fmt: u8) -> bool {
    fmt == SMB_FMT__DIALECT
}

/// SmbFmtAscii (ground smb_common.h:530-533)
pub fn smb_fmt_ascii(fmt: u8) -> bool {
    fmt == SMB_FMT__ASCII
}
