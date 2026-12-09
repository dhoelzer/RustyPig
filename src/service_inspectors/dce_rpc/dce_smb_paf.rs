// dce_smb_paf - ported from service_inspectors/dce_rpc/dce_smb_paf.cc (239 L) + .h (67 L)
// Original: 306 lines total, md5: 678b0a9f72a3095fd04acf7109a9376c (.cc) / 7109efcb7fa987329eab38834122861b (.h) @ fe29cbe7403a
//
// Deviations (documented):
// - ground inherits snort::StreamSplitter; Rust implements the local StreamSplitter trait
//   (src/stream/stream_splitter.rs:58)
// - ground get_dce2_session_data(flow) / dce2_paf_abort; unported, deferred (no abort signal)
// - ground dce2_smb_stats.smb_nbss_hdr_rejected / smb_empty_nbss_batches; unported, deferred
// - ground SMB_DEBUG trace; unported, omitted
// - ground NbssHdr/SmbNtHdr structs from smb_common.h; Rust uses the smb_common.rs types
// - ground NbssIsKnownCtrlType/NbssIsEmptyCtrl/NbssIsValidCtrlLen/NbssLen/NbssLen2/SmbId;
//   Rust uses smb_common.rs equivalents (nbss_is_known_ctrl_type, is_empty_ctrl, is_valid_ctrl_len,
//   nbss_len, nbss_len2, smb_id)
// - ground htonl(nb_hdr) byte-swap; Rust uses u32::to_be/from_be (x86 host)
// - ground max(pkt->flow) for batch cap; Rust uses the StreamSplitter::max trait method

use crate::stream::stream_splitter::{StreamSplitter, StreamSplitterStatus};
use crate::protocols::packet::Packet;
use crate::flow::flow::Flow;
use super::smb_common::{
    nbss_is_known_ctrl_type, DCE2_SMB_ID, DCE2_SMB2_ID, DCE2_SMB_ID_SIZE,
    NBSS_SESSION_TYPE__MESSAGE, NBSS_SESSION_TYPE__KEEP_ALIVE, NBSS_SESSION_TYPE__POS_RESPONSE,
    NBSS_SESSION_TYPE__NEG_RESPONSE, NBSS_SESSION_TYPE__RETARGET_RESPONSE, NBSS_SESSION_TYPE__REQUEST,
};

/// NBSS header size (ground: sizeof(NbssHdr) == 3)
const NBSS_HDR_SIZE: usize = 3;

/// Minimum batch cap floor (ground dce_smb_paf.cc:232: "Floor at 256 bytes (64 keep-alives)")
const BATCH_MAX_FLOOR: u32 = 256;

/// PAF SMB state machine (ground dce_smb_paf.h:25-35: enum DCE2_PafSmbStates)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Dce2PafSmbStates {
    /// ground: DCE2_PAF_SMB_STATES__0 = 0 - NetBIOS type
    S0 = 0,
    /// ground: DCE2_PAF_SMB_STATES__1 - Added bit of NetBIOS length
    S1 = 1,
    /// ground: DCE2_PAF_SMB_STATES__2 - First byte of NetBIOS length
    S2 = 2,
    /// ground: DCE2_PAF_SMB_STATES__3 - Second byte of NetBIOS length
    S3 = 3,
    /// ground: DCE2_PAF_SMB_STATES__4 - Junk: 0xff
    S4 = 4,
    /// ground: DCE2_PAF_SMB_STATES__5 - Junk: 'S'
    S5 = 5,
    /// ground: DCE2_PAF_SMB_STATES__6 - Junk: 'M'
    S6 = 6,
    /// ground: DCE2_PAF_SMB_STATES__7 - Junk: 'B'
    S7 = 7,
}

impl Dce2PafSmbStates {
    fn next(self) -> Dce2PafSmbStates {
        match self {
            Dce2PafSmbStates::S0 => Dce2PafSmbStates::S1,
            Dce2PafSmbStates::S1 => Dce2PafSmbStates::S2,
            Dce2PafSmbStates::S2 => Dce2PafSmbStates::S3,
            Dce2PafSmbStates::S3 => Dce2PafSmbStates::S4,
            Dce2PafSmbStates::S4 => Dce2PafSmbStates::S5,
            Dce2PafSmbStates::S5 => Dce2PafSmbStates::S6,
            Dce2PafSmbStates::S6 => Dce2PafSmbStates::S7,
            Dce2PafSmbStates::S7 => Dce2PafSmbStates::S0,
        }
    }
}

/// PAF state tracker (ground dce_smb_paf.h:38-42: struct DCE2_PafSmbData)
#[derive(Debug, Clone, Copy)]
pub struct Dce2PafSmbData {
    pub paf_state: Dce2PafSmbStates,
    /// ground: uint64_t nb_hdr - Enough for NetBIOS header and 4 bytes SMB header
    pub nb_hdr: u64,
    pub empty_nbss_bytes: u32,
}

impl Default for Dce2PafSmbData {
    fn default() -> Self {
        // ground dce_smb_paf.cc:219-222: ctor init
        Dce2PafSmbData {
            paf_state: Dce2PafSmbStates::S0,
            nb_hdr: 0,
            empty_nbss_bytes: 0,
        }
    }
}

/// Validate the NetBIOS header (ground dce_smb_paf.cc:44-96: DCE2_PafSmbIsValidNetbiosHdr)
/// Ground signature: (uint32_t nb_hdr, bool junk, uint32_t smb_id, uint32_t* nb_len, uint32_t* nbs_hdr_out)
/// Rust: returns Option<(nb_len, nbs_hdr_val)>; None on invalid
pub fn dce2_paf_smb_is_valid_netbios_hdr(
    nb_hdr: u32,
    junk: bool,
    smb_id: u32,
) -> Option<(u32, u32)> {
    let type_ = ((nb_hdr >> 24) & 0xff) as u8;
    let bit = ((nb_hdr & 0x00ff0000) >> 16) as u8;
    // ground line 51: uint32_t nbs_hdr = htonl(nb_hdr); (x86 host: byte-swap)
    let nbs_hdr = nb_hdr.swap_bytes();

    if junk {
        // ground lines 53-56: in junk states, header type must be Session Message
        if type_ != NBSS_SESSION_TYPE__MESSAGE {
            return None;
        }
    } else {
        // ground lines 58-60
        if !nbss_is_known_ctrl_type(type_) {
            return None;
        }
    }

    // ground lines 66-70: SMB1 bit check (MS-SMB 2.1: length must not exceed 0x1FFFF)
    if smb_id == DCE2_SMB_ID {
        if bit != 0x00 && bit != 0x01 {
            return None;
        }
    }

    // ground lines 71-73: NbssHdr struct (3 bytes: type, flags, length)
    let nb_type = (nbs_hdr >> 16) as u8;   // byte 0 of the on-wire header
    let nb_flags = (nbs_hdr >> 8) as u8;   // byte 1
    let nb_length = (nbs_hdr & 0xff) as u16; // byte 2 (the 16-bit length lives across bytes 2-3 of nb_hdr)

    // ground lines 81-84: keep-alives are header-only; validate fixed trailer size of other control frames
    let is_empty_ctrl = nb_type == NBSS_SESSION_TYPE__KEEP_ALIVE;
    if !junk && !is_empty_ctrl {
        // NbssIsValidCtrlLen: validate the control frame's advertised length
        let valid = match nb_type {
            NBSS_SESSION_TYPE__POS_RESPONSE | NBSS_SESSION_TYPE__KEEP_ALIVE => nb_length == 0,
            NBSS_SESSION_TYPE__NEG_RESPONSE => nb_length == 1,
            NBSS_SESSION_TYPE__RETARGET_RESPONSE => nb_length == 6,
            NBSS_SESSION_TYPE__REQUEST => nb_length != 0,
            NBSS_SESSION_TYPE__MESSAGE => true,
            _ => false,
        };
        if !valid {
            // ground line 83: dce2_smb_stats.smb_nbss_hdr_rejected++ (unported)
            return None;
        }
    }

    // ground lines 92-97: compute nb_len
    let nb_len = if is_empty_ctrl {
        0
    } else if smb_id == DCE2_SMB2_ID {
        // NbssLen2: ((flags << 16) | ntohs(length))
        ((nb_flags as u32) << 16) | (nb_length as u32)
    } else {
        // NbssLen: ((flags & 0x01) << 16) | ntohs(length)
        ((nb_flags as u32 & 0x01) << 16) | (nb_length as u32)
    };

    Some((nb_len, nbs_hdr))
}

/// Accumulate empty keep-alive frames out (ground dce_smb_paf.cc:99-107: DCE2_PafSmbEndBatch)
pub fn dce2_paf_smb_end_batch(ss: &mut Dce2PafSmbData) {
    if ss.empty_nbss_bytes != 0 {
        // ground line 102: dce2_smb_stats.smb_empty_nbss_batches++ (unported)
        ss.empty_nbss_bytes = 0;
    }
}

/// The DCE/RPC over SMB PAF callback (ground dce_smb_paf.cc:123-216: dce2_smb_paf)
pub fn dce2_smb_paf(
    ss: &mut Dce2PafSmbData,
    data: &[u8],
    len: u32,
    fp: &mut u32,
    batch_max: u32,
) -> StreamSplitterStatus {
    let mut n: u32 = 0;
    let _ps = StreamSplitterStatus::Search; // ground line 128: StreamSplitter::Status ps = SEARCH

    // ground lines 132-138: get_dce2_session_data(flow) + dce2_paf_abort (unported)
    // Treat as no session data, no abort.

    while (n as usize) < len as usize {
        match ss.paf_state {
            // ground lines 142-145: DCE2_PAF_SMB_STATES__0 - NetBIOS type
            Dce2PafSmbStates::S0 => {
                ss.nb_hdr = data[n as usize] as u64;
                ss.paf_state = ss.paf_state.next();
            }
            // ground lines 146-181: DCE2_PAF_SMB_STATES__3 - Second byte of NetBIOS length
            Dce2PafSmbStates::S3 => {
                // ground line 148: DCE2_SMB_PAF_SHIFT(ss->nb_hdr, data[n])
                ss.nb_hdr = (ss.nb_hdr << 8) | (data[n as usize] as u64);

                // ground lines 151-154: nt_hdr points at the SMB header protocol identifier
                let nt_hdr = if len as usize >= DCE2_SMB_ID_SIZE + n as usize + 1 {
                    Some(&data[n as usize + 1..])
                } else {
                    None
                };
                let smb_id = match nt_hdr {
                    Some(h) if h.len() >= 4 => u32::from_be_bytes([h[0], h[1], h[2], h[3]]),
                    _ => 0,
                };

                let result = dce2_paf_smb_is_valid_netbios_hdr(ss.nb_hdr as u32, false, smb_id);
                if let Some((nb_len, nbs_hdr_val)) = result {
                    // ground lines 161-168: keep-alive frames carry no SMB message; accumulate
                    let nb_type = ((nbs_hdr_val >> 16) & 0xff) as u8;
                    if nb_type == NBSS_SESSION_TYPE__KEEP_ALIVE
                        && ss.empty_nbss_bytes + (NBSS_HDR_SIZE as u32) < batch_max
                    {
                        ss.empty_nbss_bytes += NBSS_HDR_SIZE as u32;
                        ss.paf_state = Dce2PafSmbStates::S0;
                        n += 1;
                        continue;
                    }

                    dce2_paf_smb_end_batch(ss);

                    // ground line 171: *fp = (nb_len + sizeof(NbssHdr) + n) - ss->paf_state;
                    *fp = nb_len + (NBSS_HDR_SIZE as u32) + n - ss.paf_state as u32;
                    ss.paf_state = Dce2PafSmbStates::S0;
                    return StreamSplitterStatus::Flush;
                }

                ss.paf_state = ss.paf_state.next();
            }
            // ground lines 182-203: DCE2_PAF_SMB_STATES__7 - Junk: 'B'
            Dce2PafSmbStates::S7 => {
                ss.nb_hdr = (ss.nb_hdr << 8) | (data[n as usize] as u64);

                // ground lines 188-191: validate high half (NetBIOS hdr) + low half (SMB id)
                let hi = (ss.nb_hdr >> 32) as u32;
                let lo = ss.nb_hdr as u32;
                let result = dce2_paf_smb_is_valid_netbios_hdr(hi, true, lo);
                match result {
                    Some((nb_len, _)) if nb_len >= DCE2_SMB_ID_SIZE as u32 => {
                        // ground lines 193-196: SMB id must be ÿSMB or þSMB
                        if lo != DCE2_SMB_ID && lo != DCE2_SMB2_ID {
                            n += 1;
                            continue;
                        }
                        dce2_paf_smb_end_batch(ss);
                        // ground line 200: *fp = (nb_len + sizeof(NbssHdr) + n) - ss->paf_state;
                        *fp = nb_len + (NBSS_HDR_SIZE as u32) + n - ss.paf_state as u32;
                        ss.paf_state = Dce2PafSmbStates::S0;
                        return StreamSplitterStatus::Flush;
                    }
                    _ => {
                        n += 1;
                        continue;
                    }
                }
            }
            // ground lines 204-208: default - shift and advance
            _ => {
                ss.nb_hdr = (ss.nb_hdr << 8) | (data[n as usize] as u64);
                ss.paf_state = ss.paf_state.next();
            }
        }

        n += 1;
    }

    StreamSplitterStatus::Search
}

/// DCE/RPC over SMB splitter (ground dce_smb_paf.h:44-66: class Dce2SmbSplitter)
pub struct Dce2SmbSplitter {
    pub c2s: bool,
    pub state: Dce2PafSmbData,
}

impl Dce2SmbSplitter {
    /// ground dce_smb_paf.cc:218-223: Dce2SmbSplitter(bool c2s) : StreamSplitter(c2s)
    pub fn new(c2s: bool) -> Self {
        Dce2SmbSplitter {
            c2s,
            state: Dce2PafSmbData {
                paf_state: Dce2PafSmbStates::S0,
                nb_hdr: 0,
                empty_nbss_bytes: 0,
            },
        }
    }
}

impl StreamSplitter for Dce2SmbSplitter {
    /// ground dce_smb_paf.cc:225-237: Status scan(Packet*, const uint8_t*, uint32_t, uint32_t, uint32_t*)
    fn scan(
        &mut self,
        _pkt: &Packet,
        data: *const u8,
        len: u32,
        _flags: u32,
        fp: &mut u32,
    ) -> StreamSplitterStatus {
        let data = unsafe { std::slice::from_raw_parts(data, len as usize) };

        // ground lines 230-232: cap the batch at max()/16, floor at 256 bytes
        let paf_max = self.max(None);
        let batch_max = if paf_max / 16 > BATCH_MAX_FLOOR { paf_max / 16 } else { BATCH_MAX_FLOOR };

        // ground lines 233-234: SMB_DEBUG trace (unported)
        dce2_smb_paf(&mut self.state, data, len, fp, batch_max)
    }

    /// ground dce_smb_paf.h:56-59: bool is_paf() override { return true; }
    fn is_paf(&self) -> bool {
        true
    }

    /// ground stream_splitter.h:88: bool to_server() { return c2s; }
    fn to_server(&self) -> bool {
        self.c2s
    }
}
