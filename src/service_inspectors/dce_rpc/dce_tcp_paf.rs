// dce_tcp_paf - ported from service_inspectors/dce_rpc/dce_tcp_paf.cc (146 L) + .h (66 L)
// Original: 212 lines total, md5: 4072ff072046e474e1cc7cf5a1d730bb (.cc) / b381493c5161a28c9b0020c1c33f4d49 (.h) @ fe29cbe7403a
//
// Deviations (documented):
// - ground inherits snort::StreamSplitter; Rust implements the local StreamSplitter trait
//   (src/stream/stream_splitter.rs:58) whose scan takes (pkt, *const u8, len, flags, fp)
// - ground get_dce2_tcp_session_data(pkt->flow); Rust has no flow-backed session data yet,
//   so the session lookup is deferred (sd == None path exercises autodetection)
// - ground dce2_paf_abort / dce2_tcp_stats / dce_alert(GID_DCE2, DCE2_CO_FRAG_LEN_LT_HDR)
//   are unported; alert emission is a deferred no-op (alert code re-declared from dce_common.rs:224)
// - ground DceRpcCoHdr struct; Rust uses the 24-byte CO header size constant (dce_co.rs:338
//   validates co_hdr.len() < 24), matching ground sizeof(DceRpcCoHdr) == 24
// - ground DCERPC_PROTO_MAJOR_VERS__5 / MINOR__0 / PDU_TYPE__BIND / BIND_ACK; re-declared here
//   from dce_common.h (unported)
// - ground Packet/flags PKT_FROM_CLIENT/PKT_FROM_SERVER; Rust uses u32 flag constants

use crate::stream::stream_splitter::{StreamSplitter, StreamSplitterStatus};
use crate::protocols::packet::Packet;
use crate::flow::flow::Flow;
use super::dce_utils::{DceRpcBoFlag, dce_rpc_byte_order};

// CO header size (ground: sizeof(DceRpcCoHdr) == 24; dce_co.rs:338 validates len < 24)
pub const DCE2_CO_HDR_SIZE: usize = 24;

// Protocol version / PDU types (ground dce_common.h, unported)
pub const DCERPC_PROTO_MAJOR_VERS__5: u8 = 5;
pub const DCERPC_PROTO_MINOR_VERS__0: u8 = 0;
pub const DCERPC_PDU_TYPE__BIND: u8 = 0x00;
pub const DCERPC_PDU_TYPE__BIND_ACK: u8 = 0x02;

// Packet flags (ground dce_common.h / stream_splitter.h)
pub const PKT_FROM_CLIENT: u32 = 0x01;
pub const PKT_FROM_SERVER: u32 = 0x02;

// Alert code (ground dce_common.rs:224 / dce_co.rs:19)
pub const DCE2_CO_FRAG_LEN_LT_HDR: u16 = 30;

/// PAF TCP state machine (ground dce_tcp_paf.h:26-38: enum DCE2_PafTcpStates)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Dce2PafTcpStates {
    /// ground: DCE2_PAF_TCP_STATES__0 = 0
    S0 = 0,
    /// ground: DCE2_PAF_TCP_STATES__1 - Major version
    S1 = 1,
    /// ground: DCE2_PAF_TCP_STATES__2 - Minor version
    S2 = 2,
    /// ground: DCE2_PAF_TCP_STATES__3 - PDU type
    S3 = 3,
    /// ground: DCE2_PAF_TCP_STATES__4 - Byte order
    S4 = 4,
    /// ground: DCE2_PAF_TCP_STATES__5
    S5 = 5,
    /// ground: DCE2_PAF_TCP_STATES__6
    S6 = 6,
    /// ground: DCE2_PAF_TCP_STATES__7
    S7 = 7,
    /// ground: DCE2_PAF_TCP_STATES__8 - First byte of fragment length
    S8 = 8,
    /// ground: DCE2_PAF_TCP_STATES__9 - Second byte of fragment length
    S9 = 9,
}

impl Dce2PafTcpStates {
    /// ground: state.paf_state = (DCE2_PafTcpStates)(((int)state.paf_state) + 1);
    fn next(self) -> Dce2PafTcpStates {
        match self {
            Dce2PafTcpStates::S0 => Dce2PafTcpStates::S1,
            Dce2PafTcpStates::S1 => Dce2PafTcpStates::S2,
            Dce2PafTcpStates::S2 => Dce2PafTcpStates::S3,
            Dce2PafTcpStates::S3 => Dce2PafTcpStates::S4,
            Dce2PafTcpStates::S4 => Dce2PafTcpStates::S5,
            Dce2PafTcpStates::S5 => Dce2PafTcpStates::S6,
            Dce2PafTcpStates::S6 => Dce2PafTcpStates::S7,
            Dce2PafTcpStates::S7 => Dce2PafTcpStates::S8,
            Dce2PafTcpStates::S8 => Dce2PafTcpStates::S9,
            Dce2PafTcpStates::S9 => Dce2PafTcpStates::S0,
        }
    }
}

/// PAF state tracker (ground dce_tcp_paf.h:41-46: struct DCE2_PafTcpData)
#[derive(Debug, Clone, Copy)]
pub struct Dce2PafTcpData {
    pub paf_state: Dce2PafTcpStates,
    pub byte_order: DceRpcBoFlag,
    pub frag_len: u16,
    pub autodetected: bool,
}

impl Default for Dce2PafTcpData {
    fn default() -> Self {
        // ground dce_tcp_paf.cc:29-34: ctor init
        Dce2PafTcpData {
            paf_state: Dce2PafTcpStates::S0,
            byte_order: DceRpcBoFlag::None,
            frag_len: 0,
            autodetected: false,
        }
    }
}

/// DCE/RPC over TCP splitter (ground dce_tcp_paf.h:48-63: class Dce2TcpSplitter)
pub struct Dce2TcpSplitter {
    pub c2s: bool,
    pub state: Dce2PafTcpData,
}

impl Dce2TcpSplitter {
    /// ground dce_tcp_paf.cc:29-34: Dce2TcpSplitter(bool c2s) : StreamSplitter(c2s)
    pub fn new(c2s: bool) -> Self {
        Dce2TcpSplitter { c2s, state: Dce2PafTcpData::default() }
    }
}

impl StreamSplitter for Dce2TcpSplitter {
    /// ground dce_tcp_paf.cc:46-145: Status scan(Packet*, const uint8_t*, uint32_t, uint32_t, uint32_t*)
    fn scan(
        &mut self,
        _pkt: &Packet,
        data: *const u8,
        len: u32,
        flags: u32,
        fp: &mut u32,
    ) -> StreamSplitterStatus {
        // ground lines 54-56: DCE2_TcpSsnData* sd = get_dce2_tcp_session_data(pkt->flow);
        // get_dce2_tcp_session_data is unported (flow-backed); treat as None (autodetect path).
        let sd_present = false;

        // ground lines 57-58: if (dce2_paf_abort(sd ? &sd->sd : nullptr)) return ABORT;
        // dce2_paf_abort is unported; no abort signal available.

        let data = unsafe { std::slice::from_raw_parts(data, len as usize) };

        let mut n: u32 = 0;
        let mut new_fp: u32 = 0;
        let start_state = self.state.paf_state as u8;
        let mut num_requests: u32 = 0;

        while (n as usize) < len as usize {
            match self.state.paf_state {
                // ground lines 68-77: DCE2_PAF_TCP_STATES__0 - Major version
                Dce2PafTcpStates::S0 => {
                    // Autodetection validation (ground lines 70-76)
                    if !sd_present && !self.state.autodetected {
                        if data[n as usize] != DCERPC_PROTO_MAJOR_VERS__5 {
                            return StreamSplitterStatus::Abort;
                        }
                        if (len as usize) < DCE2_CO_HDR_SIZE && (flags & PKT_FROM_CLIENT) != 0 {
                            self.state.autodetected = true;
                        }
                    }
                }
                // ground lines 78-83: DCE2_PAF_TCP_STATES__1 - Minor version
                Dce2PafTcpStates::S1 => {
                    if !sd_present && !self.state.autodetected {
                        if data[n as usize] != DCERPC_PROTO_MINOR_VERS__0 {
                            return StreamSplitterStatus::Abort;
                        }
                    }
                }
                // ground lines 84-91: DCE2_PAF_TCP_STATES__2 - PDU type
                Dce2PafTcpStates::S2 => {
                    if !sd_present && !self.state.autodetected {
                        if ((flags & PKT_FROM_CLIENT) != 0 && data[n as usize] != DCERPC_PDU_TYPE__BIND)
                            || ((flags & PKT_FROM_SERVER) != 0 && data[n as usize] != DCERPC_PDU_TYPE__BIND_ACK)
                        {
                            return StreamSplitterStatus::Abort;
                        }
                    }
                }
                // ground lines 92-93: DCE2_PAF_TCP_STATES__4 - Byte order
                Dce2PafTcpStates::S4 => {
                    self.state.byte_order = dce_rpc_byte_order(data[n as usize]);
                }
                // ground lines 94-99: DCE2_PAF_TCP_STATES__8 - First byte of fragment length
                Dce2PafTcpStates::S8 => {
                    if self.state.byte_order == DceRpcBoFlag::LittleEndian {
                        self.state.frag_len = data[n as usize] as u16;
                    } else {
                        self.state.frag_len = (data[n as usize] as u16) << 8;
                    }
                }
                // ground lines 100-131: DCE2_PAF_TCP_STATES__9 - Second byte of fragment length
                Dce2PafTcpStates::S9 => {
                    if self.state.byte_order == DceRpcBoFlag::LittleEndian {
                        self.state.frag_len |= (data[n as usize] as u16) << 8;
                    } else {
                        self.state.frag_len |= data[n as usize] as u16;
                    }

                    // ground lines 108-115: Abort if bad frag length
                    if (self.state.frag_len as usize) < DCE2_CO_HDR_SIZE {
                        // ground lines 110-112: dce_alert(GID_DCE2, DCE2_CO_FRAG_LEN_LT_HDR, ...)
                        return StreamSplitterStatus::Abort;
                    }

                    // ground lines 117-118: declare DCE in non-degenerate case
                    if !self.state.autodetected {
                        self.state.autodetected = true;
                    }

                    // ground lines 120-128: continue with next PDU
                    n += self.state.frag_len as u32 - self.state.paf_state as u32;
                    num_requests += 1;
                    // Multiple PDUs per segment; flush just before a partial last PDU
                    if num_requests == 1 || n <= len {
                        new_fp += self.state.frag_len as u32;
                    }

                    self.state.paf_state = Dce2PafTcpStates::S0;
                    continue;
                }
                _ => {}
            }

            self.state.paf_state = self.state.paf_state.next();
            n += 1;
        }

        // ground lines 136-139: flush if new_fp != 0
        if new_fp != 0 {
            *fp = new_fp - start_state as u32;
            return StreamSplitterStatus::Flush;
        }

        StreamSplitterStatus::Search
    }

    /// ground dce_tcp_paf.h:59: bool is_paf() override { return true; }
    fn is_paf(&self) -> bool {
        true
    }

    /// ground stream_splitter.h:88: bool to_server() { return c2s; }
    fn to_server(&self) -> bool {
        self.c2s
    }
}
