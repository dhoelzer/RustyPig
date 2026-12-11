//! http2_tables — ported from service_inspectors/http2_inspect/http2_tables.cc (97 L)
//! Original: 97 lines @ fe29cbe7403a
//!
//! HTTP/2 event and peg tables.
//!
//! Deviations (documented):
//! - Simplified event/peg table structure (Rust enums instead of C arrays)
//! - Table data as static arrays

/// HTTP/2 event (simplified)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http2Event {
    InvalidFlag,
    IntLeadingZeros,
    InvalidStreamId,
    MissingContinuation,
    UnexpectedContinuation,
    MisformattedHttp2,
    PrefaceMatchFailure,
    RequestWithoutRequiredField,
    ResponseWithoutStatus,
    ConnectWithSchemeOrPath,
    SettingsFrameError,
    SettingsFrameUnknParam,
    FrameSequence,
    DynamicTableOverflow,
    InvalidPromisedStream,
    PaddingLen,
    PseudoHeaderAfterRegularHeader,
    PseudoHeaderInTrailers,
    InvalidPseudoHeader,
    TrailersNotEnd,
    PushWhenProhibited,
    PaddingOnEmptyFrame,
    C2SPush,
    InvalidPushFrame,
    BadPushSequence,
    BadSettingsValue,
    TooManyStreams,
    InvalidRstStreamFrame,
    BadRstStreamSequence,
    HeaderUppercase,
    InvalidWindowUpdateFrame,
    WindowUpdateFrameZeroIncrement,
    RequestWithoutMethod,
    TableSizeUpdateNotAtHeaderStart,
    MoreThan2TableSizeUpdates,
    HpackTableSizeUpdateExceedsMax,
    UnexpectedDataFrame,
    NonDataFrameTooLong,
    LossOfSync,
    InvalidPriorityFrame,
    InvalidGoawayFrame,
    SettingsQueueOverflow,
    SettingsQueueUnderflow,
    AboveSettingsMaxFrameSize,
    ExcessiveRstStream,
}

/// HTTP/2 peg count type (simplified)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PegCountType {
    Sum,
    Now,
    Max,
    End,
}

/// HTTP/2 event table entry
#[derive(Debug, Clone, Copy)]
pub struct Http2EventEntry {
    pub event: Http2Event,
    pub description: &'static str,
}

/// HTTP/2 peg table entry
#[derive(Debug, Clone, Copy)]
pub struct Http2PegEntry {
    pub count_type: PegCountType,
    pub name: &'static str,
    pub description: &'static str,
}

/// HTTP/2 event table (ground http2_tables.cc:32-83)
pub static HTTP2_EVENTS: &[Http2EventEntry] = &[
    Http2EventEntry { event: Http2Event::InvalidFlag, description: "invalid flag set on HTTP/2 frame" },
    Http2EventEntry { event: Http2Event::IntLeadingZeros, description: "HPACK integer value has leading zeros" },
    Http2EventEntry { event: Http2Event::InvalidStreamId, description: "HTTP/2 stream initiated with invalid stream id" },
    Http2EventEntry { event: Http2Event::MissingContinuation, description: "missing HTTP/2 continuation frame" },
    Http2EventEntry { event: Http2Event::UnexpectedContinuation, description: "unexpected HTTP/2 continuation frame" },
    Http2EventEntry { event: Http2Event::MisformattedHttp2, description: "HTTP/2 headers HPACK decoding error" },
    Http2EventEntry { event: Http2Event::PrefaceMatchFailure, description: "HTTP/2 connection preface does not match" },
    Http2EventEntry { event: Http2Event::RequestWithoutRequiredField, description: "HTTP/2 request missing required header field" },
    Http2EventEntry { event: Http2Event::ResponseWithoutStatus, description: "HTTP/2 response has no status code" },
    Http2EventEntry { event: Http2Event::ConnectWithSchemeOrPath, description: "HTTP/2 CONNECT request with scheme or path" },
    Http2EventEntry { event: Http2Event::SettingsFrameError, description: "error in HTTP/2 settings frame" },
    Http2EventEntry { event: Http2Event::SettingsFrameUnknParam, description: "unknown parameter in HTTP/2 settings frame" },
    Http2EventEntry { event: Http2Event::FrameSequence, description: "invalid HTTP/2 frame sequence" },
    Http2EventEntry { event: Http2Event::DynamicTableOverflow, description: "HTTP/2 dynamic table has more than 512 entries" },
    Http2EventEntry { event: Http2Event::InvalidPromisedStream, description: "HTTP/2 push promise frame with promised stream ID already in use" },
    Http2EventEntry { event: Http2Event::PaddingLen, description: "HTTP/2 padding length is bigger than frame data size" },
    Http2EventEntry { event: Http2Event::PseudoHeaderAfterRegularHeader, description: "HTTP/2 pseudo-header after regular header" },
    Http2EventEntry { event: Http2Event::PseudoHeaderInTrailers, description: "HTTP/2 pseudo-header in trailers" },
    Http2EventEntry { event: Http2Event::InvalidPseudoHeader, description: "invalid HTTP/2 pseudo-header" },
    Http2EventEntry { event: Http2Event::TrailersNotEnd, description: "HTTP/2 trailers without END_STREAM bit" },
    Http2EventEntry { event: Http2Event::PushWhenProhibited, description: "HTTP/2 push promise frame sent when prohibited by receiver" },
    Http2EventEntry { event: Http2Event::PaddingOnEmptyFrame, description: "padding flag set on HTTP/2 frame with zero length" },
    Http2EventEntry { event: Http2Event::C2SPush, description: "HTTP/2 push promise frame in client-to-server direction" },
    Http2EventEntry { event: Http2Event::InvalidPushFrame, description: "invalid HTTP/2 push promise frame" },
    Http2EventEntry { event: Http2Event::BadPushSequence, description: "HTTP/2 push promise frame sent at invalid time" },
    Http2EventEntry { event: Http2Event::BadSettingsValue, description: "invalid parameter value sent in HTTP/2 settings frame" },
    Http2EventEntry { event: Http2Event::TooManyStreams, description: "excessive concurrent HTTP/2 streams" },
    Http2EventEntry { event: Http2Event::InvalidRstStreamFrame, description: "invalid HTTP/2 rst stream frame" },
    Http2EventEntry { event: Http2Event::BadRstStreamSequence, description: "HTTP/2 rst stream frame sent at invalid time" },
    Http2EventEntry { event: Http2Event::HeaderUppercase, description: "uppercase HTTP/2 header field name" },
    Http2EventEntry { event: Http2Event::InvalidWindowUpdateFrame, description: "invalid HTTP/2 window update frame" },
    Http2EventEntry { event: Http2Event::WindowUpdateFrameZeroIncrement, description: "HTTP/2 window update frame with zero increment" },
    Http2EventEntry { event: Http2Event::RequestWithoutMethod, description: "HTTP/2 request without a method" },
    Http2EventEntry { event: Http2Event::TableSizeUpdateNotAtHeaderStart, description: "HTTP/2 HPACK table size update not at the start of a header block" },
    Http2EventEntry { event: Http2Event::MoreThan2TableSizeUpdates, description: "More than two HTTP/2 HPACK table size updates in a single header block" },
    Http2EventEntry { event: Http2Event::HpackTableSizeUpdateExceedsMax, description: "HTTP/2 HPACK table size update exceeds max value set by decoder in SETTINGS frame" },
    Http2EventEntry { event: Http2Event::UnexpectedDataFrame, description: "Nonempty HTTP/2 Data frame where message body not expected" },
    Http2EventEntry { event: Http2Event::NonDataFrameTooLong, description: "HTTP/2 non-Data frame longer than 63780 bytes" },
    Http2EventEntry { event: Http2Event::LossOfSync, description: "not HTTP/2 traffic or unrecoverable HTTP/2 protocol error" },
    Http2EventEntry { event: Http2Event::InvalidPriorityFrame, description: "invalid HTTP/2 PRIORITY frame" },
    Http2EventEntry { event: Http2Event::InvalidGoawayFrame, description: "invalid HTTP/2 GOAWAY frame" },
    Http2EventEntry { event: Http2Event::SettingsQueueOverflow, description: "too many unacknowledged settings" },
    Http2EventEntry { event: Http2Event::SettingsQueueUnderflow, description: "setting acknowledgment without actual settings" },
    Http2EventEntry { event: Http2Event::AboveSettingsMaxFrameSize, description: "settings frame size greater than settings_max_frame_size" },
    Http2EventEntry { event: Http2Event::ExcessiveRstStream, description: "excessive RST_STREAM frames indicating possible rapid reset attack" },
];

/// HTTP/2 peg table (ground http2_tables.cc:85-96)
pub static HTTP2_PEGS: &[Http2PegEntry] = &[
    Http2PegEntry { count_type: PegCountType::Sum, name: "flows", description: "HTTP/2 connections inspected" },
    Http2PegEntry { count_type: PegCountType::Now, name: "concurrent_sessions", description: "total concurrent HTTP/2 sessions" },
    Http2PegEntry { count_type: PegCountType::Max, name: "max_concurrent_sessions", description: "maximum concurrent HTTP/2 sessions" },
    Http2PegEntry { count_type: PegCountType::Max, name: "max_table_entries", description: "maximum entries in an HTTP/2 dynamic table" },
    Http2PegEntry { count_type: PegCountType::Max, name: "max_concurrent_files", description: "maximum concurrent file transfers per HTTP/2 connection" },
    Http2PegEntry { count_type: PegCountType::Sum, name: "total_bytes", description: "total HTTP/2 data bytes inspected" },
    Http2PegEntry { count_type: PegCountType::Max, name: "max_concurrent_streams", description: "maximum concurrent streams per HTTP/2 connection" },
    Http2PegEntry { count_type: PegCountType::Sum, name: "flows_over_stream_limit", description: "HTTP/2 flows exceeding 100 concurrent streams" },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http2_events_table() {
        assert!(!HTTP2_EVENTS.is_empty());
        assert_eq!(HTTP2_EVENTS.len(), 45);
    }

    #[test]
    fn test_http2_pegs_table() {
        assert!(!HTTP2_PEGS.is_empty());
        assert_eq!(HTTP2_PEGS.len(), 8);
    }

    #[test]
    fn test_event_descriptions() {
        for entry in HTTP2_EVENTS {
            assert!(!entry.description.is_empty());
        }
    }

    #[test]
    fn test_peg_descriptions() {
        for entry in HTTP2_PEGS {
            assert!(!entry.name.is_empty());
            assert!(!entry.description.is_empty());
        }
    }

    #[test]
    fn test_specific_events() {
        let invalid_flag = HTTP2_EVENTS.iter().find(|e| e.event == Http2Event::InvalidFlag);
        assert!(invalid_flag.is_some());
        assert_eq!(invalid_flag.unwrap().description, "invalid flag set on HTTP/2 frame");
    }

    #[test]
    fn test_specific_pegs() {
        let flows = HTTP2_PEGS.iter().find(|p| p.name == "flows");
        assert!(flows.is_some());
        assert_eq!(flows.unwrap().description, "HTTP/2 connections inspected");
    }
}