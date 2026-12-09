// telnet_splitter - ported from service_inspectors/ftp_telnet/telnet_splitter.cc (150 L)
// Original: 150 lines, md5: 87f421534ea1c498b1ad08d5dd621171 @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses p->flow->get_flow_data(FtpFlowData::inspector_id); Rust FtpFlowData
//   (ftp_impl.rs:144) has no session field; the fallback check is deferred.
// - ground uses IsSSL(data, len, p->packet_flags); Rust has no IsSSL face.
// - ground uses p->packet_flags; Rust Packet is a stub with no packet_flags field.
// - ground FTP_TELNET_SESSION::fallback has no Rust owner; the ABORT path is deferred.

use crate::flow::flow::Flow;
use crate::protocols::packet::Packet;
use crate::stream::stream_splitter::{StreamSplitterStatus, StreamBuffer};

/// ground TNC_IAC (pp_telnet.h:35) — 0xFF.
pub const TNC_IAC: u8 = 0xFF;

/// ground TNC_SB (pp_telnet.h:40) — 0xFA.
pub const TNC_SB: u8 = 0xFA;

/// ground TNC_AYT (pp_telnet.h:44) — 0xF6.
pub const TNC_AYT: u8 = 0xF6;

/// ground TNC_SE (pp_telnet.h:50) — 0xF0.
pub const TNC_SE: u8 = 0xF0;

/// ground TelnetState enum (telnet_splitter.h:37).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelnetState {
    /// ground TELNET_NONE.
    None,
    /// ground TELNET_IAC.
    Iac,
    /// ground TELNET_IAC_SB.
    IacSb,
    /// ground TELNET_IAC_SB_IAC.
    IacSbIac,
}

/// Telnet stream splitter (ground TelnetSplitter class).
#[derive(Debug)]
pub struct TelnetSplitter {
    /// cc:39 `TelnetState state { TELNET_NONE }` — parser state.
    pub state: TelnetState,
    /// ground TelnetSplitter(bool c2s) — client-to-server flag.
    pub c2s: bool,
}

impl TelnetSplitter {
    /// cc:37 `TelnetSplitter::TelnetSplitter(bool c2s) : StreamSplitter(c2s) { }` — constructor.
    pub fn new(c2s: bool) -> Self {
        Self {
            state: TelnetState::None,
            c2s,
        }
    }

    /// cc:42-:149 `scan(Packet* p, const uint8_t* data, uint32_t len, uint32_t, uint32_t* fp)`
    /// — Telnet stream splitter scan.
    ///
    /// The ground logic:
    /// 1. If flow has FtpFlowData with session.ft_ssn->fallback, return ABORT.
    /// 2. If IsSSL(data, len, packet_flags), flush immediately.
    /// 3. Walk data looking for IAC sequences and CR/LF boundaries.
    /// 4. State machine: TELNET_NONE → TELNET_IAC → TELNET_IAC_SB → TELNET_IAC_SB_IAC.
    /// 5. Flush at the last CR/LF before an IAC, or at the end of an IAC SB sequence.
    ///
    /// Deviation: FtpFlowData has no session field; the fallback check is deferred.
    /// IsSSL has no Rust owner; the SSL check is skipped.
    pub fn scan(
        &mut self,
        _pkt: &Packet,
        data: *const u8,
        len: u32,
        _flags: u32,
        fp: &mut u32,
    ) -> StreamSplitterStatus {
        // cc:45-:56 if (p->flow) { ft_ssn fallback check }
        // Deviation: FtpFlowData has no session field; deferred.
        // ground: if (ft_ssn && ft_ssn->fallback) return ABORT;

        // cc:58-:62 if ( IsSSL(data, len, p->packet_flags) )
        // Deviation: IsSSL has no Rust owner; skipped.

        // cc:64-:66 read_ptr/end/fp_ptr setup.
        let mut read_ptr: usize = 0;
        let end: usize = len as usize;
        let mut fp_ptr: Option<usize> = None;

        // ground data is a *const u8; we'll use unsafe to read bytes.
        let data_slice = unsafe { std::slice::from_raw_parts(data, len as usize) };

        // cc:68-:144 while ( read_ptr < end )
        while read_ptr < end {
            match self.state {
                TelnetState::None => {
                    // cc:70-:93 TELNET_NONE state.
                    let mut ptr: Option<usize> = None;      // last CR or LF found
                    let mut iac_ptr: Option<usize> = None;  // first IAC found

                    // cc:74-:87 for ( cursor = read_ptr; cursor < end; ++cursor )
                    for cursor in read_ptr..end {
                        let c = data_slice[cursor];
                        if c == b'\r' || c == b'\n' {
                            ptr = Some(cursor);
                        } else if c == TNC_IAC {
                            iac_ptr = Some(cursor);
                            break;
                        }
                    }

                    // cc:89-:90 if ( (ptr && iac_ptr && ptr < iac_ptr) || (ptr && !iac_ptr) )
                    if let Some(p) = ptr {
                        match iac_ptr {
                            Some(i) if p < i => fp_ptr = Some(p),
                            None => fp_ptr = Some(p),
                            _ => {}
                        }
                    }

                    // cc:92-:100 state transitions.
                    if let Some(i) = iac_ptr {
                        self.state = TelnetState::Iac;
                        read_ptr = i;
                    } else if let Some(p) = ptr {
                        read_ptr = p;
                    } else {
                        read_ptr = end;
                    }
                }
                TelnetState::Iac => {
                    // cc:102-:115 TELNET_IAC state.
                    let byte = data_slice[read_ptr];
                    if byte == TNC_SB {
                        self.state = TelnetState::IacSb;
                    } else if byte == TNC_AYT {
                        self.state = TelnetState::None;
                        fp_ptr = Some(read_ptr);
                    } else if byte != TNC_IAC {
                        self.state = TelnetState::None;
                    }
                }
                TelnetState::IacSb => {
                    // cc:117-:129 TELNET_IAC_SB state.
                    // cc:119 memchr(read_ptr, TNC_IAC, end - read_ptr)
                    let iac_se_ptr = data_slice[read_ptr..end].iter().position(|&b| b == TNC_IAC);
                    if let Some(offset) = iac_se_ptr {
                        self.state = TelnetState::IacSbIac;
                        read_ptr = read_ptr + offset;
                    } else {
                        read_ptr = end;
                    }
                }
                TelnetState::IacSbIac => {
                    // cc:131-:143 TELNET_IAC_SB_IAC state.
                    if data_slice[read_ptr] == TNC_SE {
                        fp_ptr = Some(read_ptr);
                        self.state = TelnetState::None;
                    } else {
                        self.state = TelnetState::IacSb;
                    }
                }
            }

            // cc:146-:147 if ( read_ptr < end ) read_ptr++;
            if read_ptr < end {
                read_ptr += 1;
            }
        }

        // cc:151-:155 if ( fp_ptr ) { *fp = fp_ptr - data + 1; return FLUSH; }
        if let Some(f) = fp_ptr {
            *fp = (f as u32) + 1;
            return StreamSplitterStatus::Flush;
        }

        // cc:156 return SEARCH
        StreamSplitterStatus::Search
    }
}

impl Default for TelnetSplitter {
    fn default() -> Self {
        Self::new(true)
    }
}