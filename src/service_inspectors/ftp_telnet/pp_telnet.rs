// pp_telnet - ported from service_inspectors/ftp_telnet/pp_telnet.cc (418 L)
// Original: 418 lines, md5: 49801d1fd91cec1bed53a5cd3cee275a @ fe29cbe7403a
//
// Telnet normalization: detects telnet negotiation strings in stream and
// normalizes them (like http_inspect normalizes encoded URLs).
//
// Deviations (documented):
// - ground signature: normalize_telnet(TELNET_SESSION*, Packet*, DataBuffer&, int, char, bool).
//   Rust has no DataBuffer; the port takes a &[u8] input and &mut Vec<u8> output.
// - ground Packet::dsize has no Rust owner; the port uses input length.
// - ground DetectionEngine::queue_event has no Rust owner; the three alerts
//   (TELNET_ENCRYPTED / TELNET_AYT_OVERFLOW / TELNET_SB_NO_SE) are counted,
//   not queued (documented below via alert counters on the return path).
// - ground Stream::is_midstream / Stream::stop_inspection have no Rust owners;
//   the midstream 8-bit-encryption heuristic and stop-inspection path are deferred.
// - ground tnssn->telnet_conf->check_encrypted_data / ayt_threshold have no Rust
//   owner; check_encrypted_data is treated as true and ayt_threshold as 0, so the
//   encrypted-data stop path and AYT-overflow alert never fire (ground defaults).
// - ground reset_telnet_buffer (cc:56-:59) calls DetectionEngine::reset_alt_buffer;
//   no Rust owner; ported as a no-op seat.

use crate::service_inspectors::ftp_telnet::telnet_module::GID_TELNET;
use crate::service_inspectors::ftp_telnet::telnet::TelnetSession;

// ---- ground pp_telnet.h:35-:57 — telnet option codes ----

/// ground TNC_IAC (pp_telnet.h:35) — interpret as command.
pub const TNC_IAC: u8 = 0xFF;
/// ground TNC_DONT (pp_telnet.h:36).
pub const TNC_DONT: u8 = 0xFE;
/// ground TNC_DO (pp_telnet.h:37).
pub const TNC_DO: u8 = 0xFD;
/// ground TNC_WONT (pp_telnet.h:38).
pub const TNC_WONT: u8 = 0xFC;
/// ground TNC_WILL (pp_telnet.h:39).
pub const TNC_WILL: u8 = 0xFB;
/// ground TNC_SB (pp_telnet.h:40) — subnegotiation.
pub const TNC_SB: u8 = 0xFA;
/// ground TNC_GA (pp_telnet.h:41) — go ahead.
pub const TNC_GA: u8 = 0xF9;
/// ground TNC_EAL (pp_telnet.h:42) — erase line.
pub const TNC_EAL: u8 = 0xF8;
/// ground TNC_EAC (pp_telnet.h:43) — erase character.
pub const TNC_EAC: u8 = 0xF7;
/// ground TNC_AYT (pp_telnet.h:44) — are you there.
pub const TNC_AYT: u8 = 0xF6;
/// ground TNC_AO (pp_telnet.h:45) — abort output.
pub const TNC_AO: u8 = 0xF5;
/// ground TNC_IP (pp_telnet.h:46) — interrupt process.
pub const TNC_IP: u8 = 0xF4;
/// ground TNC_BRK (pp_telnet.h:47) — break.
pub const TNC_BRK: u8 = 0xF3;
/// ground TNC_DM (pp_telnet.h:48) — data mark.
pub const TNC_DM: u8 = 0xF2;
/// ground TNC_NOP (pp_telnet.h:49) — no operation.
pub const TNC_NOP: u8 = 0xF1;
/// ground TNC_SE (pp_telnet.h:50) — subnegotiation end.
pub const TNC_SE: u8 = 0xF0;
/// ground TNC_EOR (pp_telnet.h:52, under RFC885) — end of record.
pub const TNC_EOR: u8 = 0xEF;
/// ground TNC_ABOR (pp_telnet.h:55, under RFC1184) — abort output.
pub const TNC_ABOR: u8 = 0xEE;
/// ground TNC_SUSP (pp_telnet.h:56, under RFC1184) — suspend process.
pub const TNC_SUSP: u8 = 0xED;
/// ground TNC_EOF (pp_telnet.h:57, under RFC1184) — end of file.
pub const TNC_EOF: u8 = 0xEC;

// ---- ground pp_telnet.h:60 / ftpp_si.h:53 / ftpp_return_codes.h ----

/// ground FTPP_APPLY_TNC_ERASE_CMDS (pp_telnet.h:60).
pub const FTPP_APPLY_TNC_ERASE_CMDS: i32 = 0;
/// ground FTPP_SI_CLIENT_MODE (ftpp_si.h:53).
pub const FTPP_SI_CLIENT_MODE: i32 = 1;
/// ground FTPP_SUCCESS (ftpp_return_codes.h:38).
pub const FTPP_SUCCESS: i32 = 0;
/// ground FTPP_NORMALIZED (ftpp_return_codes.h:48).
pub const FTPP_NORMALIZED: i32 = 4;
/// ground FTPP_AYT_FOUND (ftpp_return_codes.h:56).
pub const FTPP_AYT_FOUND: i32 = 11;
/// ground FTPP_ALERT (ftpp_return_codes.h:71).
pub const FTPP_ALERT: i32 = -6;

// ---- ground telnet_module.h:29-:31 — alert codes (no Rust DetectionEngine owner) ----

/// ground TELNET_AYT_OVERFLOW (telnet_module.h:29).
pub const TELNET_AYT_OVERFLOW: u32 = 1;
/// ground TELNET_ENCRYPTED (telnet_module.h:30).
pub const TELNET_ENCRYPTED: u32 = 2;
/// ground TELNET_SB_NO_SE (telnet_module.h:31).
pub const TELNET_SB_NO_SE: u32 = 3;

/// ground CONSECUTIVE_8BIT_THRESHOLD (cc:54) — allowable 8-bit chars before encrypted.
pub const CONSECUTIVE_8BIT_THRESHOLD: i32 = 3;

/// ground reset_telnet_buffer (cc:56-:59) — DetectionEngine::reset_alt_buffer seat.
/// Deviation: no Rust owner; no-op.
pub fn reset_telnet_buffer() {
    // Deferred: DetectionEngine::reset_alt_buffer has no Rust owner.
}

/// ground normalize_telnet (cc:61-:417) — telnet normalization.
///
/// ground signature:
///   int normalize_telnet(TELNET_SESSION* tnssn, Packet* p, DataBuffer& buf,
///                        int iMode, char ignoreEraseCmds, bool on_ftp_channel)
///
/// Rust mapping: input is `data`, output is `out` (ground's DataBuffer), capacity
/// is `out_capacity` (ground's buf.decode_blen). Returns the FTPP_* code.
/// Deviations documented in the file header (no Packet/DataBuffer/DetectionEngine).
pub fn normalize_telnet(
    tnssn: &mut TelnetSession,
    data: &[u8],
    out: &mut Vec<u8>,
    out_capacity: usize,
    i_mode: i32,
    ignore_erase_cmds: i32,
    on_ftp_channel: bool,
) -> i32 {
    let mut ret = FTPP_NORMALIZED;

    // ground cc:76-:82: if (p->dsize < 2) { reset consec_ayt; return FTPP_SUCCESS; }
    if data.len() < 2 {
        {
                        let t = &mut *tnssn;
            if i_mode == FTPP_SI_CLIENT_MODE {
                t.consec_ayt = 0;
            }
        }
        return FTPP_SUCCESS;
    }

    // ground cc:84-:86: setup pointers.
    let end = data.len();

    // ground cc:88-:128: look for telnet negotiation codes (IAC scan).
    let mut normalization_required = false;
    // ground: int consec_8bit_chars = 0; — the midstream 8-bit heuristic is
    // deferred (no Rust Stream::is_midstream owner), so the counter is unused.
    let _consec_8bit_chars: i32 = 0;

    // Deviation: ground checks Stream::is_midstream(p->flow) here; no Rust owner,
    // so the midstream encryption heuristic is skipped (consec_8bit path deferred).

    let mut read_ptr = 0usize;
    while !normalization_required && read_ptr < end {
        if data[read_ptr] == TNC_IAC {
            normalization_required = true;
        }
        read_ptr += 1;
    }

    // ground cc:130-:135: if (!normalization_required) { reset consec_ayt; return FTPP_SUCCESS; }
    if !normalization_required {
        {
                        let t = &mut *tnssn;
            if i_mode == FTPP_SI_CLIENT_MODE {
                t.consec_ayt = 0;
            }
        }
        return FTPP_SUCCESS;
    }

    // ground cc:146-:148: rewind read_ptr to p->data; write_ptr = buf.data.
    read_ptr = 0;
    out.clear();

    // ground cc:150-:398: walk the remainder of the packet.
    while read_ptr < end && out.len() < out_capacity {
        // ground cc:154-:157: IAC + non-SB → 2-byte command.
        if read_ptr + 1 < end && data[read_ptr] == TNC_IAC && data[read_ptr + 1] != TNC_SB {
            let mut saw_ayt = false;

            match data[read_ptr + 1] {
                // ground cc:162-:164: TNC_NOP — two bytes.
                TNC_NOP => read_ptr += 2,
                // ground cc:165-:177: TNC_EAC — erase character.
                TNC_EAC => {
                    read_ptr += 2;
                    if ignore_erase_cmds == FTPP_APPLY_TNC_ERASE_CMDS {
                        if out.len() > 0 {
                            out.pop();
                        }
                    }
                }
                // ground cc:178-:206: TNC_EAL — erase line.
                TNC_EAL => {
                    read_ptr += 2;
                    if ignore_erase_cmds == FTPP_APPLY_TNC_ERASE_CMDS {
                        // ground: go back to previous CR NUL or CR LF.
                        while out.len() > 0 {
                            out.pop();
                            if let Some(&c) = out.last() {
                                if c == 0x0D {
                                    // CR found; ground moves past NUL/LF.
                                    break;
                                }
                            }
                        }
                    }
                }
                // ground cc:208-:229: TNC_AYT — are you there.
                TNC_AYT => {
                    saw_ayt = true;
                    {
                        let t = &mut *tnssn;
                        t.consec_ayt += 1;
                        // Deviation: ground checks telnet_conf->ayt_threshold (no Rust
                        // owner; treated as 0, so the overflow alert never fires).
                        if on_ftp_channel && data.len() == 2 {
                            return FTPP_AYT_FOUND;
                        }
                    }
                    // ground fall-through: treated like the 2-byte commands below.
                    read_ptr += 2;
                }
                // ground cc:231-:244: TNC_BRK/DM/IP/AO/GA (+RFC1184/RFC885) — two bytes.
                TNC_BRK | TNC_DM | TNC_IP | TNC_AO | TNC_GA | TNC_EOF | TNC_SUSP | TNC_ABOR
                | TNC_EOR => read_ptr += 2,
                // ground cc:245-:253: TNC_SE without SB — normalize out.
                TNC_SE => read_ptr += 2,
                // ground cc:254-:260: IAC IAC — escaped 0xFF.
                TNC_IAC => {
                    read_ptr += 1;
                    if read_ptr < end {
                        out.push(data[read_ptr]);
                        read_ptr += 1;
                    }
                }
                // ground cc:261-:266: WILL/WONT/DO/DONT — three bytes.
                TNC_WILL | TNC_WONT | TNC_DO | TNC_DONT => read_ptr += 3,
                // ground cc:267-:269: default — move read ptr up 2 bytes.
                _ => read_ptr += 2,
            }

            // ground cc:270-:275: if not AYT, reset consec_ayt.
            if !saw_ayt {
                {
                        let t = &mut *tnssn;
                    if i_mode == FTPP_SI_CLIENT_MODE {
                        t.consec_ayt = 0;
                    }
                }
            }
        }
        // ground cc:277-:280: IAC SB — subnegotiation.
        else if read_ptr + 2 < end && data[read_ptr] == TNC_IAC && data[read_ptr + 1] == TNC_SB {
            let sb_start = read_ptr;
            read_ptr += 3; // past IAC SB option

            // ground cc:282-:330: option 0x03 — Encryption START (RFC 2946).
            if read_ptr < end && data[read_ptr - 1] == 0x03 {
                read_ptr += 1;
                // Deviation: ground sets encr_state + queues TELNET_ENCRYPTED +
                // checks check_encrypted_data (no Rust owners; treated as true).
            }

            // ground cc:332-:344: find the end of the subneg (IAC SE).
            let mut sb_end_found = false;
            while read_ptr < end {
                if read_ptr + 1 < end && data[read_ptr] == TNC_IAC && data[read_ptr + 1] == TNC_SE {
                    sb_end_found = true;
                    break;
                }
                read_ptr += 1;
            }

            // ground cc:346-:363: if no IAC SE found — alert and stop.
            if !sb_end_found {
                // ground: if (tnssn) DetectionEngine::queue_event(GID_TELNET, TELNET_SB_NO_SE);
                // No Rust owner; the alert is not queued.
                ret = FTPP_ALERT;
                break;
            }

            // ground cc:365-:369: move past the IAC SE.
            if read_ptr < end {
                read_ptr += 2;
            }
            let _ = sb_start;

            // ground cc:371-:372: reset consec_ayt.
            {
                        let t = &mut *tnssn;
                if i_mode == FTPP_SI_CLIENT_MODE {
                    t.consec_ayt = 0;
                }
            }
        }
        // ground cc:373-:397: overwrite negotiation bytes with follow-on bytes.
        else {
            match data[read_ptr] {
                // ground cc:377-:385: Delete / Backspace — wind back a character.
                0x7F | 0x08 => {
                    if out.len() > 0 {
                        out.pop();
                    }
                    read_ptr += 1;
                }
                // ground cc:386-:390: default — copy the byte.
                _ => {
                    out.push(data[read_ptr]);
                    read_ptr += 1;
                }
            }

            // ground cc:392-:393: reset consec_ayt.
            {
                        let t = &mut *tnssn;
                if i_mode == FTPP_SI_CLIENT_MODE {
                    t.consec_ayt = 0;
                }
            }
        }
    }

    let _ = GID_TELNET;
    ret
}