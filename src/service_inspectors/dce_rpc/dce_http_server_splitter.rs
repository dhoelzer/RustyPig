// dce_http_server_splitter - ported from service_inspectors/dce_rpc/dce_http_server_splitter.cc (186 L) + .h (59 L)
// Original: 245 lines total, md5: 158bb4137fabc2e0cc4a8c95c1fd293c (.cc) / 70111767e5546355813c3b71e2a3068b (.h) @ fe29cbe7403a
//
// Deviations (documented):
// - ground inherits snort::StreamSplitter; Rust implements the local StreamSplitter trait
//   (src/stream/stream_splitter.rs:58) whose scan takes (pkt, *const u8, len, flags, fp)
// - ground PKT_FROM_CLIENT flag check; Rust uses the trait's flags parameter with the same
//   bit position (ground stream_splitter.h:66)
// - ground assert(strlen(HTTP_SERVER_MARKER) > 0); Rust uses debug_assert!
// - ground CATCH_TEST_BUILD unit tests (lines 74-185); omitted (test infrastructure unported)

use crate::stream::stream_splitter::{StreamSplitter, StreamSplitterStatus, StreamBuffer};
use crate::protocols::packet::Packet;
use crate::flow::flow::Flow;

// Match string (ground dce_http_server_splitter.cc:30)
pub const HTTP_SERVER_MARKER: &str = "ncacn_http/1.0";

// Packet direction flags (ground stream_splitter.h:66)
pub const PKT_FROM_CLIENT: u32 = 0x01;

/// DCE/RPC HTTP server splitter (ground dce_http_server_splitter.h:41-57: class DceHttpServerSplitter)
pub struct DceHttpServerSplitter {
    c2s: bool,
    match_index: usize,
    cutover: bool,
}

impl DceHttpServerSplitter {
    /// ground dce_http_server_splitter.cc:66-69: DceHttpServerSplitter(bool c2s)
    pub fn new(c2s: bool) -> Self {
        DceHttpServerSplitter {
            c2s,
            match_index: 0,
            cutover: false,
        }
    }

    /// ground dce_http_server_splitter.h:49-52: bool cutover_inspector()
    pub fn cutover_inspector(&self) -> bool {
        self.cutover
    }

    /// ground dce_http_server_splitter.cc:51-64: match
    fn match_marker(&mut self, data: &[u8], len: &mut u32) -> StreamSplitterStatus {
        debug_assert!(!HTTP_SERVER_MARKER.is_empty());

        let marker_len = HTTP_SERVER_MARKER.len();
        *len = std::cmp::min(*len as usize, marker_len) as u32;
        let l = *len as usize;

        if (l + self.match_index) > marker_len
            || &data[..l] != &HTTP_SERVER_MARKER.as_bytes()[self.match_index..self.match_index + l]
        {
            return StreamSplitterStatus::Abort;
        }

        self.match_index += l;
        if self.match_index == marker_len {
            StreamSplitterStatus::Flush
        } else {
            StreamSplitterStatus::Search
        }
    }
}

impl StreamSplitter for DceHttpServerSplitter {
    /// ground dce_http_server_splitter.cc:32-48: scan
    fn scan(
        &mut self,
        _pkt: &Packet,
        data: *const u8,
        len: u32,
        flags: u32,
        fp: &mut u32,
    ) -> StreamSplitterStatus {
        if (flags & PKT_FROM_CLIENT) != 0 {
            return StreamSplitterStatus::Abort;
        }

        let data_slice = unsafe { std::slice::from_raw_parts(data, len as usize) };
        let mut l = len;
        let status = self.match_marker(data_slice, &mut l);

        if status == StreamSplitterStatus::Flush {
            self.cutover = true;
            *fp = len;
        }
        status
    }

    /// ground dce_http_server_splitter.h:43-46: is_paf() { return true; }
    fn is_paf(&self) -> bool {
        true
    }

    /// ground stream_splitter.h:88: bool to_server() { return c2s; }
    fn to_server(&self) -> bool {
        self.c2s
    }

    /// ground dce_http_server_splitter.h:35-40: reassemble (commented out in ground; returns empty)
    fn reassemble(
        &mut self,
        _flow: &Flow,
        _total: u32,
        _offset: u32,
        _data: *const u8,
        _len: u32,
        _flags: u32,
        _copied: &mut u32,
    ) -> StreamBuffer {
        StreamBuffer { data: std::ptr::null(), length: 0 }
    }
}
