// stream_splitter - ported from stream/stream_splitter.h (155 L)
// Original: 155 lines, md5: ba33a4e0cc17b51235718c0a12fcd2ce @ fe29cbe7403a
//
// StreamSplitter provides the interface for TCP stream reassembly and
// flushing. Concrete splitters (AtomSplitter, LogSplitter, StopAndWaitSplitter)
// implement different strategies for when to flush reassembled data.
//
// Deviations (documented):
// - ground uses virtual inheritance with SO_PUBLIC; the Rust port uses traits.
// - ground StreamBuffer (stream_splitter.h:31-34) is a simple struct; ported as-is.
// - ground Flow (flow/flow.h) not ported; the Rust port uses a stub pointer.
// - ground Packet (protocols/packet.h) ported separately; the Rust port uses
//   the existing Packet struct.

use crate::flow::flow::Flow;
use crate::protocols::packet::Packet;

/// StreamBuffer - ground: stream_splitter.h:31-34
#[derive(Debug, Clone, Copy)]
pub struct StreamBuffer {
    /// ground: const uint8_t* data (stream_splitter.h:32)
    pub data: *const u8,

    /// ground: unsigned length (stream_splitter.h:33)
    pub length: u32,
}

/// StreamSplitter::Status - ground: stream_splitter.h:42-51
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum StreamSplitterStatus {
    /// ground: ABORT (stream_splitter.h:44) - non-paf operation
    Abort = 0,

    /// ground: START (stream_splitter.h:45) - internal use only
    Start = 1,

    /// ground: SEARCH (stream_splitter.h:46) - searching for next flush point
    Search = 2,

    /// ground: FLUSH (stream_splitter.h:47) - flush at given offset
    Flush = 3,

    /// ground: LIMIT (stream_splitter.h:48) - flush to given offset upon reaching paf_max
    Limit = 4,

    /// ground: SKIP (stream_splitter.h:49) - skip ahead to given offset
    Skip = 5,

    /// ground: LIMITED (stream_splitter.h:50) - previously did limit flush
    Limited = 6,

    /// ground: STOP (stream_splitter.h:51) - stop paf scan loop
    Stop = 7,
}

/// StreamSplitter trait - ground: stream_splitter.h:38-101 (class SO_PUBLIC StreamSplitter)
pub trait StreamSplitter {
    /// ground: virtual Status scan(Packet*, const uint8_t*, uint32_t, uint32_t, uint32_t*) = 0;
    /// (stream_splitter.h:60-66)
    fn scan(
        &mut self,
        pkt: &Packet,
        data: *const u8,
        len: u32,
        flags: u32,
        fp: &mut u32,
    ) -> StreamSplitterStatus;

    /// ground: virtual bool finish(Flow*) { return true; } (stream_splitter.h:69)
    fn finish(&mut self, _flow: &Flow) -> bool {
        true
    }

    /// ground: virtual bool init_partial_flush(Flow*) { return false; } (stream_splitter.h:70)
    fn init_partial_flush(&mut self, _flow: &Flow) -> bool {
        false
    }

    /// ground: virtual const StreamBuffer reassemble(...) (stream_splitter.h:74-80)
    /// ground: stream_splitter.cc:88-105
    fn reassemble(
        &mut self,
        _flow: &Flow,
        _total: u32,
        offset: u32,
        data: *const u8,
        len: u32,
        flags: u32,
        copied: &mut u32,
    ) -> StreamBuffer {
        // ground: if (n == 0) return { nullptr, 0 };
        if len == 0 {
            return StreamBuffer { data: std::ptr::null(), length: 0 };
        }

        // ground: unsigned tmp_max;
        // ground: uint8_t* pdu_buf = DetectionEngine::get_next_buffer(tmp_max);
        // Rust: DetectionEngine::get_next_buffer returns u32 (stand-in for buffer pointer)
        // DEVIATION: using a dummy buffer; ground uses DetectionEngine::get_next_buffer
        let mut tmp_max: u32 = 65535; // IP_MAXPACKET
        let pdu_buf: *mut u8 = std::ptr::null_mut(); // DEVIATION: dummy buffer

        // ground: tmp_max = tmp_max > Packet::max_dsize ? Packet::max_dsize : tmp_max;
        const MAX_DSIZE: u32 = 65535; // IP_MAXPACKET
        tmp_max = if tmp_max > MAX_DSIZE { MAX_DSIZE } else { tmp_max };

        // ground: n = std::min(n, tmp_max - offset);
        let n = if len < tmp_max - offset { len } else { tmp_max - offset };

        // ground: memcpy(pdu_buf+offset, p, n);
        // DEVIATION: no actual memcpy; pdu_buf is null
        unsafe {
            if !pdu_buf.is_null() && !data.is_null() {
                std::ptr::copy_nonoverlapping(data, pdu_buf.add(offset as usize), n as usize);
            }
        }

        // ground: copied = n;
        *copied = n;

        // ground: if ( flags & PKT_PDU_TAIL ) return { pdu_buf, offset + n };
        const PKT_PDU_TAIL: u32 = 0x00000200;
        if (flags & PKT_PDU_TAIL) != 0 {
            return StreamBuffer { data: pdu_buf as *const u8, length: offset + n };
        }

        // ground: return { nullptr, 0 };
        StreamBuffer { data: std::ptr::null(), length: 0 }
    }

    /// ground: virtual bool restart() { return false; } (stream_splitter.h:82)
    fn restart(&mut self) -> bool {
        false
    }

    /// ground: virtual bool sync_on_start() const { return false; } (stream_splitter.h:83)
    fn sync_on_start(&self) -> bool {
        false
    }

    /// ground: virtual bool is_paf() { return false; } (stream_splitter.h:84)
    fn is_paf(&self) -> bool {
        false
    }

    /// ground: virtual unsigned max(Flow* = nullptr); (stream_splitter.h:85)
    fn max(&self, _flow: Option<&Flow>) -> u32 {
        // ground: stream_splitter.cc:108-110
        // ground: return SnortConfig::get_conf()->max_pdu;
        // DEVIATION: get_conf() returns Option<Rc<RefCell<SnortConfig>>>; if the
        // thread-local conf is unset we fall back to the ground default 16384
        // (snort_config.h:400).
        crate::main::snort_configp::SnortConfig::get_conf()
            .map(|sc| sc.borrow().max_pdu)
            .unwrap_or(16384)
    }

    /// ground: virtual void go_away() { delete this; } (stream_splitter.h:86)
    fn go_away(&mut self) {
        // Rust: ownership handles cleanup
    }

    /// ground: bool to_server() { return c2s; } (stream_splitter.h:88)
    fn to_server(&self) -> bool;

    /// ground: bool to_client() { return !c2s; } (stream_splitter.h:89)
    fn to_client(&self) -> bool {
        !self.to_server()
    }

    /// ground: uint16_t get_flush_bucket_size(); (stream_splitter.h:93)
    /// ground: stream_splitter.cc:103-105
    fn get_flush_bucket_size(&self) -> u16 {
        // ground: return FlushBucket::get_size();
        crate::stream::flush_bucket::FlushBucket::get_size()
    }
}

/// StreamSplitterBase - ground: stream_splitter.h:38-101 (base implementation)
///
/// ground: protected: StreamSplitter(bool b) : c2s(b) { }
/// ground: uint16_t get_flush_bucket_size();
/// ground: unsigned bytes_scanned = 0;
/// ground: private: const bool c2s;
pub struct StreamSplitterBase {
    /// ground: c2s (stream_splitter.h:99: const bool c2s)
    pub c2s: bool,

    /// ground: bytes_scanned (stream_splitter.h:98: unsigned bytes_scanned = 0)
    pub bytes_scanned: u32,
}

impl StreamSplitterBase {
    /// ground: StreamSplitter(bool b) : c2s(b) { } (stream_splitter.h:97)
    pub fn new(c2s: bool) -> Self {
        Self {
            c2s,
            bytes_scanned: 0,
        }
    }
}

/// AtomSplitter - ground: stream_splitter.h:106-120 (class AtomSplitter : public StreamSplitter)
pub struct AtomSplitter {
    /// The base
    pub base: StreamSplitterBase,

    /// ground: uint16_t base (stream_splitter.h:118)
    pub base_size: u16,

    /// ground: uint16_t min (stream_splitter.h:119)
    pub min: u16,

    /// ground: uint16_t segs (stream_splitter.h:120)
    pub segs: u16,
}

impl AtomSplitter {
    /// ground: AtomSplitter(bool, uint16_t size = 0); (stream_splitter.h:108)
    pub fn new(c2s: bool, size: u16) -> Self {
        Self {
            base: StreamSplitterBase::new(c2s),
            base_size: size,
            min: 0,
            segs: 0,
        }
    }
}

impl StreamSplitter for AtomSplitter {
    fn scan(
        &mut self,
        _pkt: &Packet,
        _data: *const u8,
        len: u32,
        flags: u32,
        fp: &mut u32,
    ) -> StreamSplitterStatus {
        // ground: stream_splitter.cc:88-105
        // ground: bytes_scanned += len;
        // ground: segs++;
        self.base.bytes_scanned += len;
        self.segs += 1;

        // ground: if ( segs >= 2 && bytes_scanned >= min && !(flags & PKT_MORE_TO_FLUSH) )
        const PKT_MORE_TO_FLUSH: u32 = 0x20000000;
        if self.segs >= 2 && self.base.bytes_scanned >= self.min as u32 && (flags & PKT_MORE_TO_FLUSH) == 0 {
            // ground: *fp = len;
            *fp = len;
            // ground: reset();
            self.reset();
            // ground: return FLUSH;
            return StreamSplitterStatus::Flush;
        }
        // ground: return SEARCH;
        StreamSplitterStatus::Search
    }

    fn restart(&mut self) -> bool {
        // ground: stream_splitter.cc:108-111
        // ground: reset(); return true;
        self.reset();
        true
    }

    fn to_server(&self) -> bool {
        self.base.c2s
    }
}

impl AtomSplitter {
    /// ground: void reset() { segs = bytes_scanned = 0; } (stream_splitter.cc:113)
    fn reset(&mut self) {
        self.segs = 0;
        self.base.bytes_scanned = 0;
    }
}

/// LogSplitter - ground: stream_splitter.h:126-133 (class SO_PUBLIC LogSplitter : public StreamSplitter)
pub struct LogSplitter {
    /// The base
    pub base: StreamSplitterBase,
}

impl LogSplitter {
    /// ground: LogSplitter(bool); (stream_splitter.h:128)
    pub fn new(c2s: bool) -> Self {
        Self {
            base: StreamSplitterBase::new(c2s),
        }
    }
}

impl StreamSplitter for LogSplitter {
    fn scan(
        &mut self,
        _pkt: &Packet,
        _data: *const u8,
        len: u32,
        _flags: u32,
        fp: &mut u32,
    ) -> StreamSplitterStatus {
        // ground: act_splitter.cc - LogSplitter::scan is pass-thru
        // ground: *fp = len; return Status::FLUSH;
        *fp = len;
        StreamSplitterStatus::Flush
    }

    fn to_server(&self) -> bool {
        self.base.c2s
    }
}

/// StopAndWaitSplitter - ground: stream_splitter.h:139-154 (class StopAndWaitSplitter : public StreamSplitter)
pub struct StopAndWaitSplitter {
    /// The base
    pub base: StreamSplitterBase,

    /// ground: unsigned byte_count = 0 (stream_splitter.h:153)
    pub byte_count: u32,
}

impl StopAndWaitSplitter {
    /// ground: StopAndWaitSplitter(bool b) : StreamSplitter(b) { } (stream_splitter.h:141)
    pub fn new(c2s: bool) -> Self {
        Self {
            base: StreamSplitterBase::new(c2s),
            byte_count: 0,
        }
    }

    /// ground: bool saw_data() { return byte_count > 0; } (stream_splitter.h:149-150)
    pub fn saw_data(&self) -> bool {
        self.byte_count > 0
    }

    /// ground: void reset() { byte_count = 0; } (stream_splitter.h:152)
    pub fn reset(&mut self) {
        self.byte_count = 0;
    }
}

impl StreamSplitter for StopAndWaitSplitter {
    fn scan(
        &mut self,
        _pkt: &Packet,
        _data: *const u8,
        len: u32,
        _flags: u32,
        _fp: &mut u32,
    ) -> StreamSplitterStatus {
        // ground: act_splitter.cc - StopAndWaitSplitter::scan
        // ground: if ( len > 0 ) byte_count += len;
        // ground: return ( byte_count > 0 ) ? Status::FLUSH : Status::SEARCH;
        if len > 0 {
            self.byte_count += len;
        }
        if self.byte_count > 0 {
            StreamSplitterStatus::Flush
        } else {
            StreamSplitterStatus::Search
        }
    }

    fn to_server(&self) -> bool {
        self.base.c2s
    }
}
