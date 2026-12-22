// s7commplus_curse — ported from
// service_inspectors/wizard/s7commplus_curse.h (60 L / 2172 B,
// md5 f157536adf1755581e1614f59bc9eae8) + s7commplus_curse.cc (302 L /
// 10358 B, md5 370e5b3efd012a5815fca2fc56ee97f0).
//
// s7commplus_curse provides the ability to determine if the traffic being
// processed conforms to the S7CommPlus protocol used in select Siemens
// devices (ground s7commplus_curse.h:23-24).
//
// DEVIATIONS (row 509+ provisional — orchestrator assigns final numbers):
//   - curse_book.h:72 declares s7commplus_curse as a static CurseBook
//     member; the CurseBook face is pinned by row 947's curse_book.rs
//     (off-limits to edit here), so the algorithm lands as the module-level
//     free function `s7commplus_curse` with the same (data, len, tracker)
//     shape.
//   - Ground signature takes CurseTracker* (curse_book.h:35-44 — a bundle of
//     six per-protocol trackers incl. the unported opcua/socks/mms ones);
//     the port narrows the parameter to &mut S7commplusTracker — the only
//     tracker field the algorithm touches (s7commplus_curse.cc:69).
//   - Ground `assert(false)` in the switch default (cc:290) maps to the
//     unreachable Search arm below: Search is the only enum variant without
//     a ground case label, and the entry guard (cc:74-77) plus the loop's
//     state assignments make it unreachable in-loop — same as ground.

/// Port of `enum S7commplus_State` (ground: s7commplus_curse.h:28-49) —
/// explicit discriminants mirror the ground numbering exactly.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum S7commplusState {
    TpktVer = 0,        // S7COMMPLUS_STATE__TPKT_VER (h:30)
    TpktRes = 1,        // S7COMMPLUS_STATE__TPKT_RES (h:31)
    TpktLen1 = 2,       // S7COMMPLUS_STATE__TPKT_LEN1 (h:32)
    TpktLen2 = 3,       // S7COMMPLUS_STATE__TPKT_LEN2 (h:33)
    CotpLen = 4,        // S7COMMPLUS_STATE__COTP_LEN (h:34)
    CotpPdu = 5,        // S7COMMPLUS_STATE__COTP_PDU (h:35)
    CotpTpduNum = 6,    // S7COMMPLUS_STATE__COTP_TPDU_NUM (h:36)
    ProtoId = 7,        // S7COMMPLUS_STATE__PROTO_ID (h:37)
    PduType = 8,        // S7COMMPLUS_STATE__PDU_TYPE (h:38)
    Datalength1 = 9,    // S7COMMPLUS_STATE__DATALENGTH_1 (h:39)
    Datalength2 = 10,   // S7COMMPLUS_STATE__DATALENGTH_2 (h:40)
    Opcode = 11,        // S7COMMPLUS_STATE__OPCODE (h:41)
    Res1 = 12,          // S7COMMPLUS_STATE__RES_1 (h:42)
    Res2 = 13,          // S7COMMPLUS_STATE__RES_2 (h:43)
    Function1 = 14,     // S7COMMPLUS_STATE__FUNCTION_1 (h:44)
    Function2 = 15,     // S7COMMPLUS_STATE__FUNCTION_2 (h:45)
    Found = 16,         // S7COMMPLUS_STATE__FOUND (h:46)
    Search = 17,        // S7COMMPLUS_STATE__SEARCH (h:47)
    NotFound = 18,      // S7COMMPLUS_STATE__NOT_FOUND (h:48)
}

/// Port of `class S7commplusTracker` (ground: s7commplus_curse.h:51-57) —
/// field names, order and defaults verbatim.
#[derive(Clone, Copy, Debug)]
pub struct S7commplusTracker {
    pub state: S7commplusState,      // h:54 default TPKT_VER
    pub last_state: S7commplusState, // h:55 default TPKT_VER
    pub func: u16,                   // h:56 `uint16_t func = 0`
}

impl Default for S7commplusTracker {
    fn default() -> Self {
        Self {
            state: S7commplusState::TpktVer,
            last_state: S7commplusState::TpktVer,
            func: 0,
        }
    }
}

impl S7commplusTracker {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Port of `enum S7commplus_Protocol_Identifier` (ground:
/// s7commplus_curse.cc:29-33).
pub mod protocol_identifier {
    /// Original s7comm protocol — not supported by the inspector, so it is
    /// caught and treated as a no-match (cc:140-145 comment).
    pub const S7COMM: u8 = 0x32;
    /// The s7commplus protocol — the one the inspector focuses on.
    pub const S7COMMPLUS: u8 = 0x72;
}

/// Port of `enum S7commplus_Pdu_Type` (ground: s7commplus_curse.cc:35-41).
pub mod pdu_type {
    pub const CONNECT: u8 = 0x01;   // cc:37
    pub const DATA: u8 = 0x02;      // cc:38
    pub const DATA2: u8 = 0x03;     // cc:39
    pub const KEEPALIVE: u8 = 0xFF; // cc:40
}

/// Port of `enum S7commplus_Opcode` (ground: s7commplus_curse.cc:43-49).
pub mod opcode {
    pub const REQ: u8 = 0x31;           // cc:45
    pub const RES: u8 = 0x32;           // cc:46
    pub const NOTIFICATION: u8 = 0x33;  // cc:47
    pub const RES2: u8 = 0x02;          // cc:48
}

/// Port of `enum S7commplus_Function` (ground: s7commplus_curse.cc:51-64) —
/// the eleven accepted function codes.
pub mod function {
    pub const EXPLORE: u16 = 0x04BB;       // cc:53
    pub const CREATEOBJECT: u16 = 0x04CA;  // cc:54
    pub const DELETEOBJECT: u16 = 0x04D4;  // cc:55
    pub const SETVARIABLE: u16 = 0x04F2;   // cc:56
    pub const GETLINK: u16 = 0x0524;       // cc:57
    pub const SETMULTIVAR: u16 = 0x0542;   // cc:58
    pub const GETMULTIVAR: u16 = 0x054C;   // cc:59
    pub const BEGINSEQUENCE: u16 = 0x0556; // cc:60
    pub const ENDSEQUENCE: u16 = 0x0560;   // cc:61
    pub const INVOKE: u16 = 0x056B;        // cc:62
    pub const GETVARSUBSTR: u16 = 0x0586;  // cc:63
}

/// True when `func` is one of the eleven ground function codes
/// (s7commplus_curse.cc:245-268 switch arms).
pub fn is_known_function(func: u16) -> bool {
    matches!(
        func,
        function::EXPLORE
            | function::CREATEOBJECT
            | function::DELETEOBJECT
            | function::SETVARIABLE
            | function::GETLINK
            | function::SETMULTIVAR
            | function::GETMULTIVAR
            | function::BEGINSEQUENCE
            | function::ENDSEQUENCE
            | function::INVOKE
            | function::GETVARSUBSTR
    )
}

/// Port of `CurseBook::s7commplus_curse` (ground: s7commplus_curse.cc:66-302;
/// declared curse_book.h:72 — see deviation note above).
pub fn s7commplus_curse(data: &[u8], tracker: &mut S7commplusTracker) -> bool {
    // cc:68-69 — peg the tracker to s7commplus
    let s7commplus = tracker;

    // cc:71-77 — if the state is SEARCH it means we most likely have a split
    // pipelined message coming through and will need to reset the state
    if s7commplus.state == S7commplusState::Search {
        s7commplus.state = s7commplus.last_state;
    }

    // cc:79-80 — uint32_t idx = 0; while ( idx < len )
    let mut idx = 0usize;
    while idx < data.len() {
        // cc:82-293 — switch ( s7commplus.state )
        match s7commplus.state {
            // cc:84-88
            S7commplusState::TpktVer => {
                s7commplus.state = S7commplusState::TpktRes;
            }

            // cc:90-94
            S7commplusState::TpktRes => {
                s7commplus.state = S7commplusState::TpktLen1;
            }

            // cc:96-100
            S7commplusState::TpktLen1 => {
                s7commplus.state = S7commplusState::TpktLen2;
            }

            // cc:102-106
            S7commplusState::TpktLen2 => {
                s7commplus.state = S7commplusState::CotpLen;
            }

            // cc:108-112
            S7commplusState::CotpLen => {
                s7commplus.state = S7commplusState::CotpPdu;
            }

            // cc:114-130 — COTP PDU type check:
            // 7 6 5 4 3 2 1 0
            // ---------------
            // . . . . x x x x   Destination Reference
            // x x x x . . . .   PDU Type
            S7commplusState::CotpPdu => {
                const COTP_PDU_DT_DATA: u32 = 0x0F; // cc:120

                if (data[idx] as u32) >> 0x04 != COTP_PDU_DT_DATA {
                    s7commplus.state = S7commplusState::NotFound;
                } else {
                    s7commplus.state = S7commplusState::CotpTpduNum;
                }
            }

            // cc:132-136
            S7commplusState::CotpTpduNum => {
                s7commplus.state = S7commplusState::ProtoId;
            }

            // cc:138-155 — there are two possible protocol identifiers:
            // 0x32 (original s7comm — unsupported, treated as no-match) and
            // 0x72 (s7commplus — the supported protocol)
            S7commplusState::ProtoId => {
                if data[idx] == protocol_identifier::S7COMMPLUS {
                    s7commplus.state = S7commplusState::PduType;
                } else {
                    s7commplus.state = S7commplusState::NotFound;
                }
            }

            // cc:157-178
            S7commplusState::PduType => {
                // cc:161-164 — fallthrough arms CONNECT/DATA/DATA2/KEEPALIVE
                match data[idx] {
                    pdu_type::CONNECT | pdu_type::DATA | pdu_type::DATA2 | pdu_type::KEEPALIVE => {
                        s7commplus.state = S7commplusState::Datalength1;
                    }
                    _ => {
                        s7commplus.state = S7commplusState::NotFound;
                    }
                }
            }

            // cc:180-184
            S7commplusState::Datalength1 => {
                s7commplus.state = S7commplusState::Datalength2;
            }

            // cc:186-190
            S7commplusState::Datalength2 => {
                s7commplus.state = S7commplusState::Opcode;
            }

            // cc:192-213
            S7commplusState::Opcode => {
                // cc:196-199 — fallthrough arms REQ/RES/NOTIFICATION/RES2
                match data[idx] {
                    opcode::REQ | opcode::RES | opcode::NOTIFICATION | opcode::RES2 => {
                        s7commplus.state = S7commplusState::Res1;
                    }
                    _ => {
                        s7commplus.state = S7commplusState::NotFound;
                    }
                }
            }

            // cc:215-219
            S7commplusState::Res1 => {
                s7commplus.state = S7commplusState::Res2;
            }

            // cc:221-225
            S7commplusState::Res2 => {
                s7commplus.state = S7commplusState::Function1;
            }

            // cc:227-238
            S7commplusState::Function1 => {
                // make sure the function code is zeroed out before building
                s7commplus.func = 0; // cc:230
                // get the high byte of the function code (cc:233 — C int
                // promotion then uint16_t store; max 0xFF00 fits u16)
                s7commplus.func = (data[idx] as u16) << 0x08;
                // move on to the low byte
                s7commplus.state = S7commplusState::Function2;
            }

            // cc:240-271
            S7commplusState::Function2 => {
                // get the low byte of the function code
                s7commplus.func |= data[idx] as u16; // cc:243

                if is_known_function(s7commplus.func) {
                    // cc:247-261 — fallthrough arms over the eleven function
                    // codes
                    s7commplus.state = S7commplusState::Found;
                } else {
                    s7commplus.state = S7commplusState::NotFound;
                }
            }

            // cc:273-278 — FOUND: reset and report a hit
            S7commplusState::Found => {
                s7commplus.state = S7commplusState::TpktVer;
                return true;
            }

            // cc:280-285 — NOT_FOUND: reset and report a miss
            S7commplusState::NotFound => {
                s7commplus.state = S7commplusState::TpktVer;
                return false;
            }

            // cc:287-292 — ground default: state = NOT_FOUND; assert(false).
            // Search is the only variant without a ground case label, and it
            // is unreachable in-loop (entry guard cc:74-77 restores it first;
            // no case assigns Search) — mapped to panic like the ground
            // assert.
            S7commplusState::Search => {
                s7commplus.state = S7commplusState::NotFound;
                unreachable!(
                    "s7commplus_curse: ground assert(false) at s7commplus_curse.cc:290 \
                     is unreachable — SEARCH is restored at entry (cc:74-77)"
                );
            }
        }

        idx += 1; // cc:295
    }

    // cc:298-301 — remember where we stopped and park in SEARCH for the
    // next (split-PDU) invocation
    s7commplus.last_state = s7commplus.state;
    s7commplus.state = S7commplusState::Search;

    false
}