// dce_http_proxy_splitter - ported from service_inspectors/dce_rpc/dce_http_proxy_splitter.cc (361 L) + .h (63 L)
// Original: 424 lines total, md5: 9fd7e99ca8bc5ca49347b3f0df82a9ed (.cc) / b4fbea3136dbb233db48b8659175c5e7 (.h) @ fe29cbe7403a
//
// Deviations (documented):
// - ground inherits snort::StreamSplitter; Rust implements the local StreamSplitter trait
//   (src/stream/stream_splitter.rs:58) whose scan takes (pkt, *const u8, len, flags, fp)
// - ground PKT_FROM_CLIENT/PKT_FROM_SERVER flags; Rust uses the trait's flags parameter with
//   the same bit positions (ground stream_splitter.h:66-67)
// - ground StreamBuffer reassemble; Rust trait has reassemble with a different signature
//   (deferred, returns empty)
// - ground match_request_head/match_response_head/match_response are private methods; Rust
//   uses free functions with &mut self state
// - ground assert(strlen(HTTP_PROXY_RESPONSE) > 0); Rust uses a const assertion (debug_assert)
// - ground CATCH_TEST_BUILD unit tests (lines 155-360); omitted (test infrastructure unported)

use crate::stream::stream_splitter::{StreamSplitter, StreamSplitterStatus};
use crate::protocols::packet::Packet;
use crate::flow::flow::Flow;

// Match strings (ground dce_http_proxy_splitter.cc:31-32)
pub const HTTP_PROXY_REQUEST: &str = "RPC_CONNECT";
pub const HTTP_PROXY_RESPONSE: &str = "HTTP/1.";

// Packet direction flags (ground stream_splitter.h:66-67)
pub const PKT_FROM_CLIENT: u32 = 0x01;
pub const PKT_FROM_SERVER: u32 = 0x02;

/// DCE/RPC HTTP proxy splitter states (ground dce_http_proxy_splitter.h:52-56)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DceHttpProxyState {
    Init = 0,
    Head = 1,
    FirstNl = 2,
}

/// DCE/RPC HTTP proxy splitter (ground dce_http_proxy_splitter.h:41-61: class DceHttpProxySplitter)
pub struct DceHttpProxySplitter {
    c2s: bool,
    match_state: DceHttpProxyState,
    match_index: usize,
    cutover: bool,
}

impl DceHttpProxySplitter {
    /// ground dce_http_proxy_splitter.cc:141-145: DceHttpProxySplitter(bool c2s)
    pub fn new(c2s: bool) -> Self {
        DceHttpProxySplitter {
            c2s,
            match_state: DceHttpProxyState::Init,
            match_index: 0,
            cutover: false,
        }
    }

    /// ground dce_http_proxy_splitter.h:46-47: bool cutover_inspector()
    pub fn cutover_inspector(&self) -> bool {
        self.cutover
    }

    /// ground dce_http_proxy_splitter.cc:68-90: match_request_head (c2s instance only)
    fn match_request_head(&mut self, data: &[u8], len: &mut u32) -> StreamSplitterStatus {
        let req_len = HTTP_PROXY_REQUEST.len();

        if self.match_index == req_len {
            self.cutover = true;
            return StreamSplitterStatus::Flush;
        }

        *len = std::cmp::min(*len as usize, req_len) as u32;
        let l = *len as usize;

        if (l + self.match_index) > req_len
            || &data[..l] != &HTTP_PROXY_REQUEST.as_bytes()[self.match_index..self.match_index + l]
        {
            return StreamSplitterStatus::Abort;
        }

        self.match_index += l;
        if self.match_index == req_len {
            StreamSplitterStatus::Flush
        } else {
            StreamSplitterStatus::Search
        }
    }

    /// ground dce_http_proxy_splitter.cc:92-107: match_response_head (s2c instance only)
    fn match_response_head(&mut self, data: &[u8], len: &mut u32) -> StreamSplitterStatus {
        debug_assert!(!HTTP_PROXY_RESPONSE.is_empty());

        let resp_len = HTTP_PROXY_RESPONSE.len();
        *len = std::cmp::min(*len as usize, resp_len) as u32;
        let l = *len as usize;

        if &data[..l] != &HTTP_PROXY_RESPONSE.as_bytes()[self.match_index..self.match_index + l] {
            return StreamSplitterStatus::Abort;
        }

        self.match_index += l;
        if self.match_index == resp_len {
            StreamSplitterStatus::Flush
        } else {
            StreamSplitterStatus::Search
        }
    }

    /// ground dce_http_proxy_splitter.cc:109-139: match_response (s2c instance only)
    fn match_response(&mut self, data: &[u8], len: u32) -> StreamSplitterStatus {
        let mut starting_index = 0usize;

        if self.match_state == DceHttpProxyState::Init {
            let mut my_len = len;
            let status = self.match_response_head(data, &mut my_len);
            if status != StreamSplitterStatus::Flush {
                return status;
            }
            starting_index = my_len as usize;
            self.match_state = DceHttpProxyState::Head;
        }

        for i in starting_index..len as usize {
            // ground line 122: Skip any optional '\r's while parsing
            if data[i] == b'\r' {
                continue;
            }
            if data[i] == b'\n' {
                if self.match_state == DceHttpProxyState::Head {
                    self.match_state = DceHttpProxyState::FirstNl;
                } else {
                    self.cutover = true;
                    return StreamSplitterStatus::Flush;
                }
            } else {
                self.match_state = DceHttpProxyState::Head;
            }
        }
        StreamSplitterStatus::Search
    }
}

impl StreamSplitter for DceHttpProxySplitter {
    /// ground dce_http_proxy_splitter.cc:49-66: scan
    fn scan(
        &mut self,
        _pkt: &Packet,
        data: *const u8,
        len: u32,
        flags: u32,
        fp: &mut u32,
    ) -> StreamSplitterStatus {
        let data_slice = unsafe { std::slice::from_raw_parts(data, len as usize) };

        let status = if (flags & PKT_FROM_CLIENT) != 0 {
            let mut l = len;
            self.match_request_head(data_slice, &mut l)
        } else if (flags & PKT_FROM_SERVER) != 0 {
            self.match_response(data_slice, len)
        } else {
            return StreamSplitterStatus::Abort;
        };

        if status == StreamSplitterStatus::Flush {
            *fp = len;
        }
        status
    }

    /// ground dce_http_proxy_splitter.h:43-44: is_paf() { return true; }
    fn is_paf(&self) -> bool {
        true
    }

    /// ground stream_splitter.h:88: bool to_server() { return c2s; }
    fn to_server(&self) -> bool {
        self.c2s
    }

    /// ground dce_http_proxy_splitter.cc:34-47: reassemble (deferred, returns empty)
    fn reassemble(
        &mut self,
        _flow: &Flow,
        _total: u32,
        _offset: u32,
        _data: *const u8,
        _len: u32,
        _flags: u32,
        _copied: &mut u32,
    ) -> crate::stream::stream_splitter::StreamBuffer {
        crate::stream::stream_splitter::StreamBuffer { data: std::ptr::null(), length: 0 }
    }
}
