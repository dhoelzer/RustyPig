// dce_curse — ported from service_inspectors/wizard/dce_curse.h (50 L /
// 1548 B, md5 dd423c268d864e78ecb7ed4f3db05c11) + dce_curse.cc (271 L /
// 7627 B, md5 df94d706f4011f11e2948264fba60b82).
//
// DCE curse helps determine if the traffic being processed is DCERPC
// (ground dce_curse.h:24). Three algorithms: dce_udp_curse (stateless),
// dce_tcp_curse (connection-oriented state machine) and dce_smb_curse
// (NetBIOS session state machine) — tcp and smb share the DceTracker.
//
// DEVIATIONS (row 509+ provisional — orchestrator assigns final numbers):
//   - curse_book.h:67-69 declares the three curses as static CurseBook
//     members; the CurseBook face is pinned by row 947's curse_book.rs
//     (off-limits to edit here), so the algorithms land as module-level
//     free functions with the same (data, len, tracker) shape.
//   - dce_udp_curse's ground parameter is unnamed (dce_curse.cc:68 —
//     `CurseTracker*`); the port keeps a `_tracker` parameter for signature
//     shape parity.
//   - WORDS_BIGENDIAN compile switch (cc:80-84, cc:163-167): resolved to
//     the ground's little-endian-host arms — house precedent
//     src/service_inspectors/dce_rpc/dce_utils.rs:10,345.
//   - Ground signature takes CurseTracker* (curse_book.h:35-44 — a bundle of
//     six per-protocol trackers incl. the unported opcua/socks/mms ones);
//     the port narrows the parameter to &mut DceTracker — the only tracker
//     field the algorithms touch (cc:106, cc:200).

/// Port of `enum DCE_State` (ground: dce_curse.h:28-41) — explicit
/// discriminants mirror the ground numbering exactly.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum DceState {
    Zero = 0,  // DCE_STATE__0 (h:30)
    One = 1,   // DCE_STATE__1 (h:31)
    Two = 2,   // DCE_STATE__2 (h:32)
    Three = 3, // DCE_STATE__3 (h:33)
    Four = 4,  // DCE_STATE__4 (h:34)
    Five = 5,  // DCE_STATE__5 (h:35)
    Six = 6,   // DCE_STATE__6 (h:36)
    Seven = 7, // DCE_STATE__7 (h:37)
    Eight = 8, // DCE_STATE__8 (h:38)
    Nine = 9,  // DCE_STATE__9 (h:39)
    Ten = 10,  // DCE_STATE__10 (h:40)
}

/// Port of `class DceTracker` (ground: dce_curse.h:43-48) — field names,
/// order and defaults verbatim.
#[derive(Clone, Copy, Debug)]
pub struct DceTracker {
    pub state: DceState, // h:46 default DCE_STATE__0
    pub helper: u32,     // h:47 `uint32_t helper = 0`
}

impl Default for DceTracker {
    fn default() -> Self {
        Self {
            state: DceState::Zero,
            helper: 0,
        }
    }
}

impl DceTracker {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Port of `enum DceRpcPduType` (ground: dce_curse.cc:28-52) — the ground
/// numbering is sequential from 0 (the DCE RPC spec PDU-type values); MAX
/// marks the end. Only REQUEST/RESPONSE/FAULT/REJECT/FACK (udp curse) and
/// BIND/BIND_ACK (tcp curse) are consumed by the algorithms below.
#[allow(dead_code)]
pub mod pdu_type {
    pub const REQUEST: u8 = 0; // DCERPC_PDU_TYPE__REQUEST (cc:30)
    pub const PING: u8 = 1;    // DCERPC_PDU_TYPE__PING (cc:31)
    pub const RESPONSE: u8 = 2; // DCERPC_PDU_TYPE__RESPONSE (cc:32)
    pub const FAULT: u8 = 3;   // DCERPC_PDU_TYPE__FAULT (cc:33)
    pub const WORKING: u8 = 4; // DCERPC_PDU_TYPE__WORKING (cc:34)
    pub const NOCALL: u8 = 5;  // DCERPC_PDU_TYPE__NOCALL (cc:35)
    pub const REJECT: u8 = 6;  // DCERPC_PDU_TYPE__REJECT (cc:36)
    pub const ACK: u8 = 7;     // DCERPC_PDU_TYPE__ACK (cc:37)
    pub const CL_CANCEL: u8 = 8; // DCERPC_PDU_TYPE__CL_CANCEL (cc:38)
    pub const FACK: u8 = 9;    // DCERPC_PDU_TYPE__FACK (cc:39)
    pub const CANCEL_ACK: u8 = 10; // DCERPC_PDU_TYPE__CANCEL_ACK (cc:40)
    pub const BIND: u8 = 11;   // DCERPC_PDU_TYPE__BIND (cc:41)
    pub const BIND_ACK: u8 = 12; // DCERPC_PDU_TYPE__BIND_ACK (cc:42)
    pub const BIND_NACK: u8 = 13; // DCERPC_PDU_TYPE__BIND_NACK (cc:43)
    pub const ALTER_CONTEXT: u8 = 14; // DCERPC_PDU_TYPE__ALTER_CONTEXT (cc:44)
    pub const ALTER_CONTEXT_RESP: u8 = 15; // (cc:45)
    pub const AUTH3: u8 = 16;  // DCERPC_PDU_TYPE__AUTH3 (cc:46)
    pub const SHUTDOWN: u8 = 17; // DCERPC_PDU_TYPE__SHUTDOWN (cc:47)
    pub const CO_CANCEL: u8 = 18; // DCERPC_PDU_TYPE__CO_CANCEL (cc:48)
    pub const ORPHANED: u8 = 19; // DCERPC_PDU_TYPE__ORPHANED (cc:49)
    pub const MICROSOFT_PROPRIETARY_OUTLOOK2003_RPC_OVER_HTTP: u8 = 20; // (cc:50)
    pub const MAX: u8 = 21;    // DCERPC_PDU_TYPE__MAX (cc:51)
}

/// Port of `enum DceRpcProtoMajorVers` (ground: dce_curse.cc:54-60) —
/// "Version 4 is for Connectionless; Version 5 is for Connection oriented".
pub mod proto_major_vers {
    pub const FOUR: u8 = 4; // DCERPC_PROTO_MAJOR_VERS__4 (cc:58)
    pub const FIVE: u8 = 5; // DCERPC_PROTO_MAJOR_VERS__5 (cc:59)
}

/// Port of `enum DceRpcProtoMinorVers` (ground: dce_curse.cc:62-66).
pub mod proto_minor_vers {
    pub const ZERO: u8 = 0; // DCERPC_PROTO_MINOR_VERS__0 (cc:64)
    pub const ONE: u8 = 1;  // DCERPC_PROTO_MINOR_VERS__1 (cc:65)
}

/// Port of `CurseBook::dce_udp_curse` (ground: dce_curse.cc:68-101; declared
/// curse_book.h:67 — see deviation note above). Stateless connectionless
/// (DCE RPC v4) PDU check.
pub fn dce_udp_curse(data: &[u8], _tracker: &mut DceTracker) -> bool {
    const DCERPC_CL_HDR_LEN: usize = 80; // cc:70 `const uint8_t dcerpc_cl_hdr_len = 80`
    const CL_LEN_OFFSET: usize = 74;     // cc:71 `const uint8_t cl_len_offset = 74`

    // cc:73 — if ( len >= dcerpc_cl_hdr_len )
    if data.len() >= DCERPC_CL_HDR_LEN {
        let version = data[0];    // cc:75
        let pdu_type = data[1];   // cc:76
        // cc:77 — bool little_endian = ((data[4] & 0x10) >> 4) ? true : false;
        let little_endian = ((data[4] & 0x10) >> 4) != 0;
        let cl_len: u16;

        // cc:80-87 — WORDS_BIGENDIAN resolved to the LE-host arm (house
        // precedent dce_utils.rs:10,345): a little-endian packet reads its
        // length little-endian, otherwise big-endian.
        if little_endian {
            cl_len = ((data[CL_LEN_OFFSET + 1] as u16) << 8) | data[CL_LEN_OFFSET] as u16;
        } else {
            cl_len = ((data[CL_LEN_OFFSET] as u16) << 8) | data[CL_LEN_OFFSET + 1] as u16;
        }

        // cc:89-97 — version 4 and pdu type in {REQUEST, RESPONSE, FAULT,
        // REJECT, FACK} and cl_len != 0 and cl_len + 80 <= len
        if version == proto_major_vers::FOUR
            && matches!(
                pdu_type,
                pdu_type::REQUEST
                    | pdu_type::RESPONSE
                    | pdu_type::FAULT
                    | pdu_type::REJECT
                    | pdu_type::FACK
            )
            && cl_len != 0
            && ((cl_len as usize) + DCERPC_CL_HDR_LEN) <= data.len()
        {
            return true;
        }
    }

    // cc:100
    false
}

/// Port of `CurseBook::dce_tcp_curse` (ground: dce_curse.cc:103-193; declared
/// curse_book.h:68 — see deviation note above). Connection-oriented (DCE RPC
/// v5) state machine: major/minor version, BIND/BIND_ACK pdu type, then it
/// accumulates the drep endianness flag with two header bytes and accepts
/// when the result is >= 16.
pub fn dce_tcp_curse(data: &[u8], tracker: &mut DceTracker) -> bool {
    const DCE_RPC_CO_HDR_LEN: u32 = 16; // cc:105 `const uint8_t dce_rpc_co_hdr_len = 16`
    let dce = tracker;                  // cc:106 `DceTracker& dce = tracker->dce;`

    // cc:108-109 — uint32_t n = 0; while ( n < len )
    let mut n = 0usize;
    while n < data.len() {
        // cc:111-187 — switch ( dce.state ); the ground's `default:` arm
        // (cc:184-186) just advances the state, spelled out per variant.
        match dce.state {
            // cc:113-123 — case DCE_STATE__0: check major version
            DceState::Zero => {
                if data[n] != proto_major_vers::FIVE {
                    dce.state = DceState::Ten; // cc:117 go to bad state
                    return false;
                }
                dce.state = DceState::One;
            }

            // cc:125-135 — case DCE_STATE__1: check minor version
            DceState::One => {
                if data[n] != proto_minor_vers::ZERO {
                    dce.state = DceState::Ten; // cc:129 go to bad state
                    return false;
                }
                dce.state = DceState::Two;
            }

            // cc:137-152 — case DCE_STATE__2: pdu_type must be BIND/BIND_ACK
            DceState::Two => {
                let pdu_type = data[n]; // cc:139

                if pdu_type != pdu_type::BIND && pdu_type != pdu_type::BIND_ACK {
                    dce.state = DceState::Ten; // cc:145 go to bad state
                    return false;
                }

                dce.state = DceState::Three;
            }

            // cc:154-157 — case DCE_STATE__4: little endian (drep bit 0x10
            // of the flags byte parked at bit 24 of helper)
            DceState::Four => {
                dce.helper = ((data[n] & 0x10) as u32) << 20;
                dce.state = DceState::Five;
            }

            // cc:158-161 — case DCE_STATE__8
            DceState::Eight => {
                dce.helper |= data[n] as u32;
                dce.state = DceState::Nine;
            }

            // cc:162-179 — case DCE_STATE__9: fold in the second length byte
            // per the packet's endianness (WORDS_BIGENDIAN resolved to the
            // LE-host arm, cc:165-167), then accept when helper >= 16.
            DceState::Nine => {
                if (dce.helper >> 24) != 0 {
                    dce.helper = ((data[n] as u32) << 8) | (dce.helper & 0xFF);
                } else {
                    dce.helper <<= 8;
                    dce.helper |= data[n] as u32;
                }

                if dce.helper >= DCE_RPC_CO_HDR_LEN {
                    return true; // cc:175-176
                }

                dce.state = DceState::Ten; // cc:178
            }

            // cc:181-183 — case DCE_STATE__10: no match
            DceState::Ten => return false,

            // cc:184-186 — default: advance one state (covers Three, Five,
            // Six, Seven in the ground switch)
            DceState::Three => dce.state = DceState::Four,
            DceState::Five => dce.state = DceState::Six,
            DceState::Six => dce.state = DceState::Seven,
            DceState::Seven => dce.state = DceState::Eight,
        }

        n += 1; // cc:189
    }

    // cc:192
    false
}

/// Port of `CurseBook::dce_smb_curse` (ground: dce_curse.cc:195-271; declared
/// curse_book.h:69 — see deviation note above). NetBIOS session state
/// machine: session-message byte 0x00 skips three header bytes (the ground
/// `+2` jump, cc:210), then accumulates the big-endian magic at bytes 4-7
/// and accepts \xffSMB / \xfeSMB.
pub fn dce_smb_curse(data: &[u8], tracker: &mut DceTracker) -> bool {
    const DCE_SMB_ID: u32 = 0xff534d42;  // cc:197 — \xffSMB
    const DCE_SMB2_ID: u32 = 0xfe534d42; // cc:198 — \xfeSMB
    const SESSION_REQUEST: u8 = 0x81;    // cc:199
    const SESSION_RESPONSE: u8 = 0x82;   // cc:199
    const SESSION_MESSAGE: u8 = 0x00;    // cc:199
    let dce = tracker;                   // cc:200

    // cc:202-203 — uint32_t n = 0; while ( n < len )
    let mut n = 0usize;
    while n < data.len() {
        // cc:205-265 — switch ( dce.state )
        match dce.state {
            // cc:207-223 — case DCE_STATE__0
            DceState::Zero => {
                if data[n] == SESSION_MESSAGE {
                    dce.state = DceState::Two; // cc:210 — state + 2 (skip 3,4)
                } else if data[n] == SESSION_REQUEST || data[n] == SESSION_RESPONSE {
                    dce.state = DceState::One; // cc:216 — state + 1
                    return false;
                } else {
                    dce.state = DceState::Nine; // cc:221
                    return false;
                }
            }

            // cc:225-234 — case DCE_STATE__1
            DceState::One => {
                if data[n] == SESSION_MESSAGE {
                    dce.state = DceState::Two; // cc:228 — state + 1
                } else {
                    dce.state = DceState::Nine; // cc:232
                    return false;
                }
            }

            // cc:236-239 — case DCE_STATE__5
            DceState::Five => {
                dce.helper = data[n] as u32;
                dce.state = DceState::Six;
            }

            // cc:241-246 — cases DCE_STATE__6 / DCE_STATE__7 (shared arm)
            DceState::Six | DceState::Seven => {
                dce.helper <<= 8;
                dce.helper |= data[n] as u32;
                dce.state = if dce.state == DceState::Six {
                    DceState::Seven
                } else {
                    DceState::Eight
                };
            }

            // cc:248-256 — case DCE_STATE__8
            DceState::Eight => {
                dce.helper <<= 8;
                dce.helper |= data[n] as u32;

                if dce.helper == DCE_SMB_ID || dce.helper == DCE_SMB2_ID {
                    return true; // cc:252-253
                }

                dce.state = DceState::Nine; // cc:255 — state + 1
            }

            // cc:258-260 — case DCE_STATE__9: no match
            DceState::Nine => return false,

            // cc:262-264 — default: advance one state. In the smb walk the
            // only states landing here are Two, Three, Four (Zero/One/Five/
            // Six/Seven/Eight/Nine are cased above; Ten is unreachable —
            // smb never enters it — mapped to a miss for safety).
            DceState::Two => dce.state = DceState::Three,
            DceState::Three => dce.state = DceState::Four,
            DceState::Four => dce.state = DceState::Five,
            DceState::Ten => return false,
        }

        n += 1; // cc:267
    }

    // cc:270
    false
}