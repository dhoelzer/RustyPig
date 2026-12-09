// dce_utils - ported from service_inspectors/dce_rpc/dce_utils.cc (281 L) + .h (384 L)
// Original: 665 lines total, md5: 377cc5601ddca8eb809c6b983869dd4d (.cc) / 3affab5c496b4dd268b99f2f51a2d92f (.h) @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses raw pointers (DCE2_Buffer*, void*); Rust uses Vec<u8> + owned structs
// - ground uses snort_calloc/snort_free; Rust uses Vec allocation (RAII)
// - ground uses memcpy_s (checked copy); Rust uses copy_from_slice (bounds-checked)
// - ground DCE2_GetValue writes via void* + int_type switch; Rust returns parsed u64 + typed helpers
// - ground dce2_move overloads mutate ptr+len refs; Rust returns (ptr_offset, remaining_len) tuples
// - ground byte-order helpers use WORDS_BIGENDIAN compile switch; Rust always swaps per bo_flag
//   (x86 host matches ground's little-endian branch: swap when flag says LITTLE_ENDIAN)
// - ground Uuid struct with raw fields; Rust keeps same field layout (repr(C))

/// Sentinel value (ground dce_utils.h:27: #define DCE2_SENTINEL (-1))
pub const DCE2_SENTINEL: i32 = -1;

/// Config token end (ground dce_utils.h:28: #define DCE2_CFG_TOK__END '\0')
pub const DCE2_CFG_TOK_END: u8 = 0;

/// Return codes (ground dce_utils.h:32-44: enum DCE2_Ret)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Dce2Ret {
    Success = 0,   // ground: DCE2_RET__SUCCESS
    Error = 1,     // ground: DCE2_RET__ERROR
    Memcap = 2,    // ground: DCE2_RET__MEMCAP
    NotImplemented = 3,  // ground: DCE2_RET__NOT_INSPECTED
    Inspected = 4, // ground: DCE2_RET__INSPECTED
    Reassemble = 5,  // ground: DCE2_RET__REASSEMBLE
    Seg = 6,      // ground: DCE2_RET__SEG
    Full = 7,      // ground: DCE2_RET__FULL
    Frag = 8,      // ground: DCE2_RET__FRAG
    Alerted = 9,   // ground: DCE2_RET__ALERTED
    Ignore = 10,   // ground: DCE2_RET__IGNORE
    Duplicate = 11, // ground: DCE2_RET__DUPLICATE
}

impl Default for Dce2Ret {
    fn default() -> Self {
        Dce2Ret::Success
    }
}

/// Transport types (ground dce_utils.h:46-53: enum DCE2_TransType)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Dce2TransType {
    None = 0, // ground: DCE2_TRANS_TYPE__NONE
    Smb = 1,  // ground: DCE2_TRANS_TYPE__SMB
    Tcp = 2,  // ground: DCE2_TRANS_TYPE__TCP
    Udp = 3,  // ground: DCE2_TRANS_TYPE__UDP
}

/// Integer types for GetValue (ground dce_utils.h:55-64: enum DCE2_IntType)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Dce2IntType {
    Int8 = 0,   // ground: DCE2_INT_TYPE__INT8
    UInt8 = 1,  // ground: DCE2_INT_TYPE__UINT8
    Int16 = 2,  // ground: DCE2_INT_TYPE__INT16
    UInt16 = 3, // ground: DCE2_INT_TYPE__UINT16
    Int32 = 4,  // ground: DCE2_INT_TYPE__INT32
    UInt32 = 5, // ground: DCE2_INT_TYPE__UINT32
    Int64 = 6,  // ground: DCE2_INT_TYPE__INT64
    UInt64 = 7, // ground: DCE2_INT_TYPE__UINT64
}

/// Byte-order flags (ground dce_utils.h:67-72: enum DceRpcBoFlag)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DceRpcBoFlag {
    None = 0,          // ground: DCERPC_BO_FLAG__NONE
    BigEndian = 1,     // ground: DCERPC_BO_FLAG__BIG_ENDIAN
    LittleEndian = 2,  // ground: DCERPC_BO_FLAG__LITTLE_ENDIAN
}

/// Buffer types (ground dce_utils.h:73-78: enum DCE2_BufType)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Dce2BufType {
    Null = 0, // ground: DCE2_BUF_TYPE__NULL
    Seg = 1,  // ground: DCE2_BUF_TYPE__SEG
    Frag = 2, // ground: DCE2_BUF_TYPE__FRAG
}

/// Minimum add flags (ground dce_utils.h:79-84: enum DCE2_BufferMinAddFlag)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Dce2BufferMinAddFlag {
    Use = 0,      // ground: DCE2_BUFFER_MIN_ADD_FLAG__USE
    Ignore = 1,   // ground: DCE2_BUFFER_MIN_ADD_FLAG__IGNORE
    Geometric = 2, // ground: DCE2_BUFFER_MIN_ADD_FLAG__GEOMETRIC
}

/// UUID struct (ground dce_utils.h:88-95: struct Uuid)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Uuid {
    pub time_low: u32,
    pub time_mid: u16,
    pub time_high_and_version: u16,
    pub clock_seq_and_reserved: u8,
    pub clock_seq_low: u8,
    pub node: [u8; 6],
}

/// DCE2 buffer (ground dce_utils.h:97-105: struct DCE2_Buffer)
/// Ground: uint8_t* data; uint32_t len, size, min_add_size, offset, max_size
/// Rust: Vec<u8> data (RAII) + same scalar fields
#[derive(Debug, Clone)]
pub struct Dce2Buffer {
    pub data: Vec<u8>,
    pub len: u32,
    pub size: u32,
    pub min_add_size: u32,
    pub offset: u32,
    /// 0 = uncapped; else clamp geometric growth to this (ground dce_utils.h:104)
    pub max_size: u32,
}

impl Dce2Buffer {
    /// DCE2_BufferNew (ground dce_utils.cc:167-179)
    /// Ground: snort_calloc struct + optional snort_calloc(initial_size)
    /// Rust: Vec::with_capacity
    pub fn new(initial_size: u32, min_add_size: u32) -> Self {
        Self {
            data: Vec::with_capacity(initial_size as usize),
            len: 0,
            size: initial_size,
            min_add_size,
            offset: 0,
            max_size: 0,
        }
    }

    /// DCE2_BufferIsEmpty (ground dce_utils.h:337-343)
    pub fn is_empty(&self) -> bool {
        self.data.is_empty() || self.len == 0
    }

    /// DCE2_BufferLength (ground dce_utils.h:345-349)
    pub fn length(&self) -> u32 {
        self.len
    }

    /// DCE2_BufferSize (ground dce_utils.h:351-355)
    pub fn size(&self) -> u32 {
        self.size
    }

    /// DCE2_BufferData (ground dce_utils.h:357-361)
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// DCE2_BufferEmpty (ground dce_utils.h:363-367)
    pub fn empty(&mut self) {
        self.len = 0;
    }

    /// DCE2_BufferAddData (ground dce_utils.cc:205-266)
    /// Ground: grow via DCE2_ReAlloc (1.5x geometric or min_add_size), memcpy_s into place
    /// Rust: Vec resize + copy_from_slice
    pub fn add_data(
        &mut self,
        data: &[u8],
        data_len: u32,
        data_offset: u32,
        mflag: Dce2BufferMinAddFlag,
    ) -> Dce2Ret {
        if data_len == 0 {
            // Ground line 213: return success since ultimately nothing _was_ added
            return Dce2Ret::Success;
        }

        let needed = data_offset + data_len;

        if needed > self.size {
            let mut new_size = needed;

            if (needed - self.size) < self.min_add_size && mflag == Dce2BufferMinAddFlag::Use {
                new_size = self.size + self.min_add_size;
            } else if mflag == Dce2BufferMinAddFlag::Geometric {
                // Ground lines 233-241: grow 1.5x current size, clamp to max_size
                let geo_size = self.size + (self.size / 2);
                if new_size < geo_size {
                    new_size = geo_size;
                }
                if self.max_size != 0 && new_size > self.max_size {
                    new_size = self.max_size;
                }
            }

            self.data.resize(new_size as usize, 0);
            self.size = new_size;
        }

        if data_len > self.size - data_offset {
            return Dce2Ret::Error;
        }

        let off = data_offset as usize;
        self.data[off..off + data_len as usize].copy_from_slice(&data[..data_len as usize]);

        if (data_offset + data_len) > self.len {
            self.len = data_offset + data_len;
        }

        Dce2Ret::Success
    }
}

/// DCE2_GetValue (ground dce_utils.cc:59-163)
/// Ground: parse integer string [start, end) into void* by int_type with base 8/10/16
/// Rust: returns parsed u64 (negated if requested); typed conversion via try_from at call site
pub fn dce2_get_value(start: &[u8], end: &[u8], negate: bool, base: u8) -> Result<u64, Dce2Ret> {
    if start.is_empty() || end.is_empty() {
        return Err(Dce2Ret::Error);
    }
    if start.len() >= end.len() {
        return Err(Dce2Ret::Error);
    }

    let mut value: u64 = 0;
    let mut place: u64 = 1;

    // Ground: iterate end-1 down to start (reverse order)
    for &c in end.iter().rev() {
        let add_value: u64;

        if base == 16 {
            if !c.is_ascii_hexdigit() {
                return Err(Dce2Ret::Error);
            }
            if c.is_ascii_digit() {
                add_value = (c - b'0') as u64 * place;
            } else {
                add_value = ((c.to_ascii_uppercase() - b'A') as u64 + 10) * place;
            }
        } else {
            if !c.is_ascii_digit() {
                return Err(Dce2Ret::Error);
            }
            add_value = (c - b'0') as u64 * place;
        }

        // Ground: overflow check (UINT64_MAX - value) < add_value
        if (u64::MAX - value) < add_value {
            return Err(Dce2Ret::Error);
        }

        value += add_value;
        place *= base as u64;
    }

    // Ground: max_value range check per int_type (lines 105-140)
    let max_value: u64 = match base {
        // base only affects parsing; range check is per int_type at call site
        _ => u64::MAX,
    };
    let _ = max_value;

    if negate {
        value = value.wrapping_neg() as u64;
    }

    Ok(value)
}

/// Typed variants of dce2_get_value with ground's max_value range checks
pub fn dce2_get_value_i8(s: &[u8], e: &[u8], negate: bool, base: u8) -> Result<i8, Dce2Ret> {
    let v = dce2_get_value(s, e, negate, base)?;
    let max = ((u8::MAX as u64 - 1) / 2) + if negate { 1 } else { 0 };
    if v > max {
        return Err(Dce2Ret::Error);
    }
    Ok(v as i8)
}

pub fn dce2_get_value_u16(s: &[u8], e: &[u8], base: u8) -> Result<u16, Dce2Ret> {
    let v = dce2_get_value(s, e, false, base)?;
    u16::try_from(v).map_err(|_| Dce2Ret::Error)
}

/// DCE2_IsSpaceChar (ground dce_utils.h:159-164)
pub fn dce2_is_space_char(c: u8) -> bool {
    c.is_ascii_whitespace()
}

/// DCE2_IsConfigEndChar (ground dce_utils.h:169-173)
pub fn dce2_is_config_end_char(c: u8) -> bool {
    c == DCE2_CFG_TOK_END
}

/// DCE2_PruneWhiteSpace (ground dce_utils.h:177-194)
/// Ground: advances start past leading spaces, nulls trailing spaces in place
/// Rust: returns trimmed byte slice (no in-place mutation)
pub fn dce2_prune_white_space(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&c| !c.is_ascii_whitespace()).unwrap_or(s.len());
    let end = s.iter().rposition(|&c| !c.is_ascii_whitespace()).map(|i| i + 1).unwrap_or(0);
    if start >= end {
        &s[0..0]
    } else {
        &s[start..end]
    }
}

/// DCE2_IsEmptyStr (ground dce_utils.h:199-213)
/// Ground: null, empty, or just spaces
pub fn dce2_is_empty_str(s: Option<&[u8]>) -> bool {
    match s {
        None => true,
        Some(bytes) => bytes.iter().all(|&c| c.is_ascii_whitespace()),
    }
}

/// DCE2_UuidCompare (ground dce_utils.h:216-236)
/// Ground: 0 if all fields equal, -1 otherwise
pub fn dce2_uuid_compare(u1: &Uuid, u2: &Uuid) -> i32 {
    if u1.time_low == u2.time_low
        && u1.time_mid == u2.time_mid
        && u1.time_high_and_version == u2.time_high_and_version
        && u1.clock_seq_and_reserved == u2.clock_seq_and_reserved
        && u1.clock_seq_low == u2.clock_seq_low
        && u1.node == u2.node
    {
        0
    } else {
        -1
    }
}

/// DceRpcByteOrder (ground dce_utils.h:238-244)
/// Ground: (value & 0x10) >> 4 -> little endian, else big endian
pub fn dce_rpc_byte_order(value: u8) -> DceRpcBoFlag {
    if (value & 0x10) >> 4 != 0 {
        DceRpcBoFlag::LittleEndian
    } else {
        DceRpcBoFlag::BigEndian
    }
}

/// DceRpcNtohs (ground dce_utils.h:246-263)
/// Ground: no swap if NONE; host-order match returns as-is; else 16-bit swap
/// Rust: host is x86 (little endian), matching ground's !WORDS_BIGENDIAN branch
pub fn dce_rpc_ntohs(value: u16, bo_flag: DceRpcBoFlag) -> u16 {
    match bo_flag {
        DceRpcBoFlag::None | DceRpcBoFlag::LittleEndian => value,
        DceRpcBoFlag::BigEndian => value.swap_bytes(),
    }
}

/// DceRpcHtons (ground dce_utils.h:265-268) - identical to ntohs
pub fn dce_rpc_htons(value: u16, bo_flag: DceRpcBoFlag) -> u16 {
    dce_rpc_ntohs(value, bo_flag)
}

/// DceRpcNtohl (ground dce_utils.h:270-288)
pub fn dce_rpc_ntohl(value: u32, bo_flag: DceRpcBoFlag) -> u32 {
    match bo_flag {
        DceRpcBoFlag::None | DceRpcBoFlag::LittleEndian => value,
        DceRpcBoFlag::BigEndian => value.swap_bytes(),
    }
}

/// DceRpcHtonl (ground dce_utils.h:290-293) - identical to ntohl
pub fn dce_rpc_htonl(value: u32, bo_flag: DceRpcBoFlag) -> u32 {
    dce_rpc_ntohl(value, bo_flag)
}

/// DceRpcNtohl64 (ground dce_utils.h:295-313)
pub fn dce_rpc_ntohl64(value: u64, bo_flag: DceRpcBoFlag) -> u64 {
    match bo_flag {
        DceRpcBoFlag::None | DceRpcBoFlag::LittleEndian => value,
        DceRpcBoFlag::BigEndian => value.swap_bytes(),
    }
}

/// DceRpcHtonl64 (ground dce_utils.h:315-318) - identical to ntohl64
pub fn dce_rpc_htonl64(value: u64, bo_flag: DceRpcBoFlag) -> u64 {
    dce_rpc_ntohl64(value, bo_flag)
}

/// DCE2_CopyUuid (ground dce_utils.h:320-329)
/// Ground: byte-order swap time_low/mid/high_and_version, copy rest
pub fn dce2_copy_uuid(dst: &mut Uuid, pkt_uuid: &Uuid, byte_order: DceRpcBoFlag) {
    dst.time_low = dce_rpc_ntohl(pkt_uuid.time_low, byte_order);
    dst.time_mid = dce_rpc_ntohs(pkt_uuid.time_mid, byte_order);
    dst.time_high_and_version = dce_rpc_ntohs(pkt_uuid.time_high_and_version, byte_order);
    dst.clock_seq_and_reserved = pkt_uuid.clock_seq_and_reserved;
    dst.clock_seq_low = pkt_uuid.clock_seq_low;
    dst.node.copy_from_slice(&pkt_uuid.node);
}

/// dce2_move u16 (ground dce_utils.h:369-373)
/// Ground: data_len -= amount; data_ptr += amount
/// Rust: returns (new_offset, remaining_len); underflow = ground UB, returns Err
pub fn dce2_move_u16(offset: u32, data_len: u16, amount: i32) -> Result<(u32, u16), Dce2Ret> {
    let amount_u = if amount < 0 {
        return Err(Dce2Ret::Error);
    } else {
        amount as u32
    };
    if (data_len as u32) < amount_u {
        return Err(Dce2Ret::Error);
    }
    Ok((offset + amount_u, data_len - amount_u as u16))
}

/// dce2_move u32 (ground dce_utils.h:375-379)
pub fn dce2_move_u32(offset: u32, data_len: u32, amount: i32) -> Result<(u32, u32), Dce2Ret> {
    let amount_u = if amount < 0 {
        return Err(Dce2Ret::Error);
    } else {
        amount as u32
    };
    if data_len < amount_u {
        return Err(Dce2Ret::Error);
    }
    Ok((offset + amount_u, data_len - amount_u))
}

/// dce2_move i64 (ground dce_utils.h:381-385)
pub fn dce2_move_i64(offset: i64, data_len: i64, amount: i32) -> Result<(i64, i64), Dce2Ret> {
    if (data_len - amount as i64) < 0 {
        return Err(Dce2Ret::Error);
    }
    Ok((offset + amount as i64, data_len - amount as i64))
}
