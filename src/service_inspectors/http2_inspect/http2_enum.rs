// http2_enum.rs — Phase 1, Step 34 (row 1060).
// Ground: service_inspectors/http2_inspect/http2_enum.h 207 L / 7525 B / md5 e7c7a9a38e4c86d9684f339e59a39317.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::ffi::c_void;

// Constants
pub const MAX_OCTETS: i32 = 63780;
pub const DATA_SECTION_SIZE: i32 = 16384;
pub const FRAME_HEADER_LENGTH: i32 = 9;
pub const NO_STREAM_ID: u32 = 0xFFFFFFFF;
pub const STREAM_MEMORY_TRACKING_INCREMENT: u32 = 25;
pub const MAX_STREAM_INJECTION_STATUS: u32 = 20;
pub const HTTP2_GID: u32 = 121;

/// Frame type codes (ground: FrameType).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Data = 0,
    Headers = 1,
    Priority = 2,
    RstStream = 3,
    Settings = 4,
    PushPromise = 5,
    Ping = 6,
    Goaway = 7,
    WindowUpdate = 8,
    Continuation = 9,
    None = 255,
}

/// Stream state (ground: StreamState).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamState {
    ExpectHeaders = 0,
    ExpectBody = 1,
    Body = 2,
    Complete = 3,
    Error = 4,
}

/// HTTP2 buffer (ground: HTTP2_BUFFER).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Http2Buffer {
    FrameHeader = 1,
    FrameData = 2,
    Max = 3,
}

/// Peg counts (ground: PEG_COUNT).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PegCount {
    Flow = 0,
    ConcurrentSessions,
    MaxConcurrentSessions,
    MaxTableEntries,
    MaxConcurrentFiles,
    TotalBytes,
    MaxConcurrentStreams,
    FlowsOverStreamLimit,
    Max,
}

/// Event SID (ground: EventSid).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum EventSid {
    None = -1,
    InvalidFlag = 1,
    IntLeadingZeros = 2,
    InvalidStreamId = 3,
    MissingContinuation = 4,
    UnexpectedContinuation = 5,
    MisformattedHttp2 = 6,
    PrefaceMatchFailure = 7,
    RequestWithoutRequiredField = 8,
    ResponseWithoutStatus = 9,
    ConnectWithSchemeOrPath = 10,
    SettingsFrameError = 11,
    SettingsFrameUnknParam = 12,
    FrameSequence = 13,
    DynamicTableOverflow = 14,
    InvalidPromisedStream = 15,
    PaddingLen = 16,
    PseudoHeaderAfterRegularHeader = 17,
    PseudoHeaderInTrailers = 18,
    InvalidPseudoHeader = 19,
    TrailersNotEnd = 20,
    PushWhenProhibited = 21,
    PaddingOnEmptyFrame = 22,
    C2SPush = 23,
    InvalidPushFrame = 24,
    BadPushSequence = 25,
    BadSettingsValue = 26,
    TooManyStreams = 27,
    InvalidRstStreamFrame = 28,
    BadRstStreamSequence = 29,
    HeaderUppercase = 30,
    InvalidWindowUpdateFrame = 31,
    WindowUpdateFrameZeroIncrement = 32,
    RequestWithoutMethod = 33,
    TableSizeUpdateNotAtHeaderStart = 34,
    MoreThan2TableSizeUpdates = 35,
    HpackTableSizeUpdateExceedsMax = 36,
    UnexpectedDataFrame = 37,
    NonDataFrameTooLong = 38,
    LossOfSync = 39,
    InvalidPriorityFrame = 40,
    InvalidGoawayFrame = 41,
    SettingsQueueOverflow = 42,
    SettingsQueueUnderflow = 43,
    AboveSettingsMaxFrameSize = 44,
    ExcessiveRstStream = 45,
    MaxValue = 46,
}

/// Infraction (ground: Infraction).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Infraction {
    None = -1,
    IntEmptyBuff = 0,
    IntMissingBytes = 1,
    IntOverflow = 2,
    IntLeadingZeros = 3,
    StringEmptyBuff = 4,
    StringMissingBytes = 5,
    DecodedHeaderBuffOutOfSpace = 6,
    HuffmanBadPadding = 7,
    HuffmanDecodedEos = 8,
    HuffmanIncompleteCodePadding = 9,
    MissingContinuation = 10,
    UnexpectedContinuation = 11,
    C2SPush = 12,
    InvalidPseudoHeader = 13,
    PseudoHeaderAfterRegularHeader = 14,
    RequestWithoutRequiredField = 15,
    ResponseWithoutStatus = 16,
    HpackIndexOutOfBounds = 17,
    InvalidSettingsFrame = 18,
    SettingsFrameUnknParam = 19,
    FrameSequence = 20,
    HpackTableSizeUpdateExceedsMax = 21,
    DynamicTableOverflow = 22,
    TableSizeUpdateNotAtHeaderStart = 23,
    MoreThan2TableSizeUpdates = 24,
    InvalidStartline = 25,
    InvalidHeader = 26,
    PaddingLen = 27,
    PushFrameTooShort = 28,
    PseudoHeaderInTrailers = 29,
    TrailersNotEnd = 30,
    ConnectWithSchemeOrPath = 31,
    PaddingOnEmptyFrame = 32,
    BadPushSequence = 33,
    BadSettingsPushValue = 34,
    PushWhenProhibited = 35,
    InvalidPromisedStream = 36,
    InvalidStreamId = 37,
    InvalidFlag = 38,
    TruncatedHeaderLine = 39,
    RequestWithoutMethod = 40,
    ConnectWithoutAuthority = 41,
    TooManyStreams = 42,
    InvalidRstStreamFrame = 43,
    BadRstStreamSequence = 44,
    HeaderUppercase = 45,
    InvalidWindowUpdateFrame = 46,
    WindowUpdateFrameZeroIncrement = 47,
    UnexpectedDataFrame = 48,
    NonDataFrameTooLong = 49,
    BadPriorityFrameStreamId = 50,
    BadPriorityFrameLength = 51,
    BadGoawayFrameStreamId = 52,
    BadGoawayFrameLength = 53,
    BadGoawayFrameRBit = 54,
    SettingsQueueOverflow = 55,
    SettingsQueueUnderflow = 56,
    AboveSettingsMaxFrameSize = 57,
    ExcessiveRstStream = 58,
    MaxValue = 59,
}

// HeaderFrameFlags has duplicate values (Ack and EndStream are both 0x1), so we can't use an enum.
// Instead, use constants.
pub const FLAG_ACK: u8 = 0x1;
pub const FLAG_END_STREAM: u8 = 0x1;
pub const FLAG_END_HEADERS: u8 = 0x4;
pub const FLAG_PADDED: u8 = 0x8;
pub const FLAG_PRIORITY: u8 = 0x20;
pub const FLAG_NO_HEADER: u8 = 0x80;

/// Settings frame IDs (ground: SettingsFrameIds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SettingsFrameIds {
    HeaderTableSize = 1,
    EnablePush = 2,
    MaxConcurrentStreams = 3,
    InitialWindowSize = 4,
    MaxFrameSize = 5,
    MaxHeaderListSize = 6,
}

/// Scan state (ground: ScanState).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ScanState {
    FrameHeader = 0,
    PaddingLength = 1,
    Data = 2,
    EmptyData = 3,
}

/// Injection status (ground: InjectionStatus).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum InjectionStatus {
    Blocked = 0,
    Allowed = 1,
}
