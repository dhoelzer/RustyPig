// ftpdata_splitter - ported from service_inspectors/ftp_telnet/ftpdata_splitter.cc (145 L)
// Original: 145 lines, md5: 6fa6bb571b46663458af9be4e6dd677c @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses Flow::session, Flow::pkt_type, Flow::assistant_gadget, Flow::get_flow_data;
//   Rust Flow is a stub (flow.rs:13) with no session/assistant_gadget fields.
// - ground uses Stream::get_mss, Stream::get_tcp_options_len; Rust Stream has no mss face.
// - ground uses pkt->ptrs.tcph (TCP header), pkt->active->hold_packet, Packet::is_fin;
//   Rust Packet is a stub (packet.rs:6) with no tcph/active/fin fields.
// - ground uses FtpDataFlowData, FileFlows, DetectionEngine::get_current_packet;
//   these have no Rust owner (deferred).
// - ground FTPDATA_FLG_FLUSH (ftpp_si.h) is unported; Rust carries a placeholder constant.

use crate::flow::flow::Flow;
use crate::protocols::packet::Packet;
use crate::stream::stream_splitter::{StreamSplitterStatus, StreamBuffer};

/// ground FTPDATA_FLG_FLUSH (ftpp_si.h) — unported, placeholder.
pub const FTPDATA_FLG_FLUSH: u32 = 0x01;

impl FtpDataSplitter {
    /// cc:35-:38 `restart_scan()` — reset segment/byte counters.
    /// ground: `bytes = segs = 0;`
    pub fn restart_scan(&mut self) {
        self.bytes = 0;
        self.segs = 0;
    }

    /// cc:40-:117 `scan(Packet* pkt, const uint8_t*, uint32_t len, uint32_t flags, uint32_t* fp)`
    /// — FTP data stream splitter scan.
    ///
    /// The ground logic:
    /// 1. If len > 0, compute expected_seg_size (default 1448, or MSS from TCP options).
    /// 2. Increment segs/bytes counters.
    /// 3. If len != expected_seg_size, mark mss_changed and hold packet (if not FIN).
    /// 4. If assistant_gadget and FTPDATA_FLG_FLUSH, hold packet.
    /// 5. If segs >= 2 and bytes >= min, or packet is FIN, flush.
    ///
    /// Deviation: Rust Flow/Packet/Stream are stubs; the MSS calculation, flow data access,
    /// and packet hold logic are deferred. The splitter tracks segs/bytes and flushes on
    /// the segs/bytes threshold or when the caller signals FIN via the flags parameter.
    pub fn scan(
        &mut self,
        _pkt: &Packet,
        _data: *const u8,
        len: u32,
        flags: u32,
        fp: &mut u32,
    ) -> StreamSplitterStatus {
    // cc:44-:46 `if ( len )`
    if len > 0 {
        // cc:48-:59 expected_seg_size calculation
        // Deviation: Stream::get_mss has no Rust owner; default to 1448.
        if self.expected_seg_size == 0 {
            self.expected_seg_size = 1448;
        }

        // cc:60-:61 segs++/bytes += len
        self.segs += 1;
        self.bytes += len;

        // cc:62-:78 if ( len != expected_seg_size )
        if len != self.expected_seg_size {
            // cc:64-:68 FtpDataFlowData access deferred (no Rust owner).
            // cc:70 ftstats.total_packets_mss_changed++ deferred.
            // cc:71 fdfd->session.mss_changed = true deferred.
            self.expected_seg_size = len;

            // cc:73-:78 assistant_gadget/tcph/hold_packet deferred (Packet stub).
            // If the caller signals flush via flags, treat as if the packet were held.
            if flags & FTPDATA_FLG_FLUSH != 0 {
                return StreamSplitterStatus::Search;
            }
        }

        // cc:80-:91 if (flow->assistant_gadget && (flags & FTPDATA_FLG_FLUSH))
        // Deviation: assistant_gadget has no Rust owner; ride the flags parameter.
        if flags & FTPDATA_FLG_FLUSH != 0 {
            return StreamSplitterStatus::Search;
        }
    }

    // cc:93-:110 if ((segs >= 2 and bytes >= min) or (pkt->ptrs.tcph and pkt->ptrs.tcph->is_fin()))
    // Deviation: FIN detection rides the flags parameter (caller signals via FTPDATA_FLG_FLUSH).
    if (self.segs >= 2 && self.bytes >= self.min) || (flags & FTPDATA_FLG_FLUSH != 0) {
        // cc:95-:98 FtpDataFlowData access deferred.

        // cc:100 restart_scan()
        self.restart_scan();

        // cc:101 *fp = len
        *fp = len;

        // cc:103-:105 clear FTPDATA_FLG_FLUSH flag deferred (no flow data).

        // cc:106 return FLUSH
        return StreamSplitterStatus::Flush;
    }

    // cc:112 return SEARCH
    StreamSplitterStatus::Search
}

    /// cc:114-:144 `finish(Flow* flow)` — finalize the FTP data stream.
    ///
    /// The ground logic: if bytes == 0, finalize the file position and call file_process.
    /// Deviation: FileFlows/DetectionEngine::get_current_packet have no Rust owner; deferred.
    pub fn finish(&mut self, _flow: &Flow) -> bool {
    // cc:116 `bool status = true;`
    let mut status = true;

    // cc:118 `if ( bytes == 0 )`
    if self.bytes == 0 {
        // cc:120 `status = false;`
        status = false;

        // cc:122-:138 FtpDataFlowData/FileFlows access deferred (no Rust owner).
        // ground: initFilePosition, finalFilePosition, file_flows->file_process.
    }

    // cc:143 `return status;`
    status
}

}

/// FTP data splitter state (ground FtpDataSplitter class).
#[derive(Debug, Clone)]
pub struct FtpDataSplitter {
    /// cc:36 `bytes` — total bytes seen.
    pub bytes: u32,
    /// cc:37 `segs` — segment count.
    pub segs: u32,
    /// cc:49 `expected_seg_size` — expected segment size (default 1448).
    pub expected_seg_size: u32,
    /// cc:50 `min` — minimum bytes before flush.
    pub min: u32,
}

impl FtpDataSplitter {
    /// Create a new FTP data splitter.
    pub fn new(min: u32) -> Self {
        Self {
            bytes: 0,
            segs: 0,
            expected_seg_size: 0,
            min,
        }
    }
}

impl Default for FtpDataSplitter {
    fn default() -> Self {
        Self::new(0)
    }
}