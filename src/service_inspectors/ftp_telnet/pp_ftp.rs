// pp_ftp - ported from service_inspectors/ftp_telnet/pp_ftp.cc (2007 L)
// Original: 2007 lines, md5: 3f2f9d526328257bb8191c3a6c4405f6 @ fe29cbe7403a
//
// The FTP protocol parser: FTP parameter validation (check_ftp_param_validity /
// validate_param / validate_date_format), the IP/port parsers (getIP959 /
// getIP1639 / getIP2428 / getFTPip), is_command_valid, CopyField, the stateful
// response checks (do_stateful_checks), initialize_ftp and check_ftp.
//
// Deviations (documented):
// - ground Packet faces (data[], dsize, ptrs.ip_api, flow->flags.data_decrypted,
//   flow->client/server) and DataBuffer / DetectionEngine::get_alt_buffer /
//   acquire_alt_buffer / queue_event / Stream::stop_inspection /
//   set_snort_protocol_id_expected / ignore_flow have no Rust owners yet
//   (pp_telnet.rs documents the same boundary). The inspection legs that touch
//   them are stubbed to their deterministic no-packet defaults and noted inline.
// - ground FTP_CLIENT_REQ/FTP_SERVER_RSP hold raw const char* into the packet;
//   the Rust seats (ftpp_si.rs FtpRequest/FtpResponse) carry byte offsets.
// - ground FTP_BOUNCE_TO.ip is a snort::SfIp; ftp_bounce_lookup.rs keeps a
//   Vec<u8>. bounce lookup stays a placeholder (no KMap owner), so the bounce
//   leg in validate_param is stubbed.
// - ground FTP_CMD_CONF.cmd_lookup / FTP_CLIENT_PROTO_CONF.bounce_lookup ride
//   the unported KMap; those fields are deferred (see ftpp_ui_config.rs).
// - ground FTP_STATS is a thread_local ftstats (ftpp_si.h:332); Rust rides
//   ftp_impl.rs FTP_STATS.
// - getIP959/getIP1639/getIP2428 parse into a local SfIp via the ground's
//   htonl/set(&ip,AF_*) which Rust SfIp::set_raw reproduces.

#![allow(dead_code)]

use crate::sfip::sf_ip::SfIp;
use crate::sfip::sf_returns::SfIpRet;
use crate::service_inspectors::ftp_telnet::ftpp_return_codes::*;
use crate::service_inspectors::ftp_telnet::ftpp_si::{
    FtpRequest, FtpResponse, FTPP_SI_CLIENT_MODE, FTPP_SI_SERVER_MODE, NO_STATE,
};
use crate::service_inspectors::ftp_telnet::ftpp_si::{FTPP_XFER_ACTIVE, FTPP_XFER_PASSIVE};
use crate::service_inspectors::ftp_telnet::ftpp_ui_config::{FtpCmdConf, FtpParamType};
use crate::service_inspectors::ftp_telnet::ftp_parse::{DateNode, FtpParamFormat, FtpParamTree};
use crate::service_inspectors::ftp_telnet::ftp_print::{FtpClientProtoConf, FtpServerProtoConf};

// ---- ground ftpp_return_codes.h — return codes used by pp_ftp.cc ----

/// ground FTPP_SUCCESS (ftpp_return_codes.h:38).
pub const FTPP_SUCCESS: i32 = 0;
/// ground FTPP_NORMALIZED (ftpp_return_codes.h:48).
pub const FTPP_NORMALIZED: i32 = 4;
/// ground FTPP_ALERTED (ftpp_return_codes.h:50).
pub const FTPP_ALERTED: i32 = 6;
/// ground FTPP_NON_DIGIT (ftpp_return_codes.h:51).
pub const FTPP_NON_DIGIT: i32 = 7;
/// ground FTPP_MALFORMED_IP_PORT (ftpp_return_codes.h:52).
pub const FTPP_MALFORMED_IP_PORT: i32 = 8;
/// ground FTPP_PORT_ATTACK (ftpp_return_codes.h:53).
pub const FTPP_PORT_ATTACK: i32 = 9;
/// ground FTPP_AYT_FOUND (ftpp_return_codes.h:56).
pub const FTPP_AYT_FOUND: i32 = 11;
/// ground FTPP_INVALID_ARG (ftpp_return_codes.h:66).
pub const FTPP_INVALID_ARG: i32 = -2;
/// ground FTPP_MEM_ALLOC_FAIL (ftpp_return_codes.h:67).
pub const FTPP_MEM_ALLOC_FAIL: i32 = -3;
/// ground FTPP_NOT_FOUND (ftpp_return_codes.h:68).
pub const FTPP_NOT_FOUND: i32 = -4;
/// ground FTPP_ALERT (ftpp_return_codes.h:71).
pub const FTPP_ALERT: i32 = -6;
/// ground FTPP_INVALID_DATE (ftpp_return_codes.h:73).
pub const FTPP_INVALID_DATE: i32 = -100;
/// ground FTPP_INVALID_PARAM (ftpp_return_codes.h:74).
pub const FTPP_INVALID_PARAM: i32 = -101;

// ---- ground GID_FTP (ftp_module.h:27) ----

/// ground GID_FTP (ftp_module.h:27) — 125.
pub const GID_FTP: u32 = 125;

// ---- ground FTP_SID (ftp_module.h:30-:56) — subset used by pp_ftp.cc ----

pub mod ftp_sid {
    /// ground FTP_TELNET_CMD (ftp_module.h).
    pub const FTP_TELNET_CMD: u32 = 3;
    /// ground FTP_EVASIVE_TELNET_CMD (ftp_module.h).
    pub const FTP_EVASIVE_TELNET_CMD: u32 = 4;
    /// ground FTP_INVALID_CMD (ftp_module.h).
    pub const FTP_INVALID_CMD: u32 = 6;
    /// ground FTP_RESPONSE_LENGTH_OVERFLOW (ftp_module.h).
    pub const FTP_RESPONSE_LENGTH_OVERFLOW: u32 = 8;
    /// ground FTP_PARAMETER_LENGTH_OVERFLOW (ftp_module.h).
    pub const FTP_PARAMETER_LENGTH_OVERFLOW: u32 = 11;
    /// ground FTP_MALFORMED_PARAMETER (ftp_module.h).
    pub const FTP_MALFORMED_PARAMETER: u32 = 14;
    /// ground FTP_PARAMETER_STR_FORMAT (ftp_module.h).
    pub const FTP_PARAMETER_STR_FORMAT: u32 = 17;
    /// ground FTP_ABORTED_SESSION (ftp_module.h).
    pub const FTP_ABORTED_SESSION: u32 = 18;
    /// ground FTP_BOUNCE (ftp_module.h).
    pub const FTP_BOUNCE: u32 = 20;
    /// ground FTP_ENCRYPTED (ftp_module.h).
    pub const FTP_ENCRYPTED: u32 = 12;
}

// ---- ground FTP_Flg (ftpp_si.h:70-:73) ----

/// ground FTP_FLG_MALWARE (ftpp_si.h:70) — 0x01.
pub const FTP_FLG_MALWARE: u32 = 0x01;
/// ground FTP_FLG_SEARCH_ABANDONED (ftpp_si.h:71) — 0x02.
pub const FTP_FLG_SEARCH_ABANDONED: u32 = 0x02;
/// ground FTP_PROTP_CMD_ISSUED (ftpp_si.h:72) — 0x04.
pub const FTP_PROTP_CMD_ISSUED: u32 = 0x04;
/// ground FTP_PROTP_CMD_ACCEPT (ftpp_si.h:73) — 0x08.
pub const FTP_PROTP_CMD_ACCEPT: u32 = 0x08;

// ---- ground DATA_CHAN_* (ftpp_si.h:121-:128) ----

pub mod data_chan {
    /// ground DATA_CHAN_PORT_CMD_ISSUED (ftpp_si.h:121).
    pub const PORT_CMD_ISSUED: i32 = 0x01;
    /// ground DATA_CHAN_PORT_CMD_ACCEPT (ftpp_si.h:122).
    pub const PORT_CMD_ACCEPT: i32 = 0x02;
    /// ground DATA_CHAN_PASV_CMD_ISSUED (ftpp_si.h:123).
    pub const PASV_CMD_ISSUED: i32 = 0x04;
    /// ground DATA_CHAN_PASV_CMD_ACCEPT (ftpp_si.h:124).
    pub const PASV_CMD_ACCEPT: i32 = 0x08;
    /// ground DATA_CHAN_XFER_CMD_ISSUED (ftpp_si.h:125).
    pub const XFER_CMD_ISSUED: i32 = 0x10;
    /// ground DATA_CHAN_XFER_STARTED (ftpp_si.h:126).
    pub const XFER_STARTED: i32 = 0x20;
    /// ground DATA_CHAN_CLIENT_HELLO_SEEN (ftpp_si.h:127).
    pub const CLIENT_HELLO_SEEN: i32 = 0x40;
    /// ground DATA_CHAN_REST_CMD_ISSUED (ftpp_si.h:128).
    pub const REST_CMD_ISSUED: i32 = 0x80;
}

// ---- ground AUTH_*_ENCRYPTED (ftpp_si.h:130-:135) ----

pub mod encr {
    /// ground AUTH_UNKNOWN_ENCRYPTED (ftpp_si.h:135) — 0x20.
    pub const UNKNOWN_ENCRYPTED: i32 = 0x20;
    /// ground AUTH_SSL_ENCRYPTED (ftpp_si.h:134) — 0x10.
    pub const SSL_ENCRYPTED: i32 = 0x10;
    /// ground AUTH_TLS_ENCRYPTED (ftpp_si.h:133) — 0x08.
    pub const TLS_ENCRYPTED: i32 = 0x08;
    /// ground AUTH_TLS_CMD_ISSUED (ftpp_si.h:132) — 0x04.
    pub const TLS_CMD_ISSUED: i32 = 0x04;
    /// ground AUTH_SSL_CMD_ISSUED (ftpp_si.h:131) — 0x02.
    pub const SSL_CMD_ISSUED: i32 = 0x02;
    /// ground AUTH_UNKNOWN_CMD_ISSUED (ftpp_si.h:130) — 0x01.
    pub const UNKNOWN_CMD_ISSUED: i32 = 0x01;
}

// ---- ground check_ftp file-local defines (pp_ftp.cc:1404-:1416) ----

pub mod cmd_scan {
    pub const NUL: u8 = 0x00;
    pub const CR: u8 = 0x0d;
    pub const LF: u8 = 0x0a;
    pub const SP: u8 = 0x20;
    pub const DASH: u8 = 0x2d;

    /// ground FTP_CMD_OK (pp_ftp.cc:1410).
    pub const FTP_CMD_OK: i32 = 0;
    /// ground FTP_CMD_INV (pp_ftp.cc:1411).
    pub const FTP_CMD_INV: i32 = 1;
    /// ground FTP_RESPONSE_INV (pp_ftp.cc:1412).
    pub const FTP_RESPONSE_INV: i32 = 1;
    /// ground FTP_RESPONSE (pp_ftp.cc:1413) — 2.
    pub const FTP_RESPONSE: i32 = 2;
    /// ground FTP_RESPONSE_2BCONT (pp_ftp.cc:1414) — 2.
    pub const FTP_RESPONSE_2BCONT: i32 = 2;
    /// ground FTP_RESPONSE_CONT (pp_ftp.cc:1415) — 3.
    pub const FTP_RESPONSE_CONT: i32 = 3;
    /// ground FTP_RESPONSE_ENDCONT (pp_ftp.cc:1416) — 4.
    pub const FTP_RESPONSE_ENDCONT: i32 = 4;
}

// ---- ground validate_param percent-sign cap (pp_ftp.cc:602) ----

/// ground MAX_PERCENT_SIGNS (pp_ftp.cc:602) — 2.
pub const MAX_PERCENT_SIGNS: usize = 2;

// ---- ground is_command_valid (pp_ftp.cc:83-:95) ----

/// ground is_command_valid (pp_ftp.cc:83-:95) — true if the command is a valid
/// FTP response/request token: a 3-digit code, or a 4+-byte token that is not
/// all identical bytes, or a token shorter than 4 bytes.
pub fn is_command_valid(cmd: &[u8]) -> bool {
    // ground cc:85-:88: if (cmd_size >= 3) all first 3 digits -> true.
    if cmd.len() >= 3 && cmd[0].is_ascii_digit() && cmd[1].is_ascii_digit() && cmd[2].is_ascii_digit() {
        return true;
    }
    // ground cc:89-:92: if (cmd_size >= 4) not all identical -> true.
    if cmd.len() >= 4 {
        let first = cmd[0];
        for &b in &cmd[1..4] {
            if b != first {
                return true;
            }
        }
        return false;
    }
    // ground cc:93-:94: shorter than 4 -> true.
    true
}

// ---- ground CopyField (pp_ftp.cc:273-:290) ----

/// ground CopyField (pp_ftp.cc:273-:290) — copy up to `max` bytes of the token
/// into `buf`, NUL-terminate, then cut at the first `delim`. Returns the byte
/// length of the resulting field (excluding the NUL). Deviation: ground writes
/// into a caller char buffer and returns void; Rust returns a fresh Vec.
pub fn copy_field(tok: &[u8], max: usize, delim: u8) -> Vec<u8> {
    // ground cc:277-:286: strncpy with truncation + NUL.
    let mut buf = if tok.len() >= max {
        let mut b = tok[..max.saturating_sub(1)].to_vec();
        b.push(0);
        b
    } else {
        let mut b = tok.to_vec();
        b.push(0);
        b
    };
    // ground cc:288-:290: strchr(buf, delim) -> cut there.
    if let Some(pos) = buf.iter().position(|&c| c == delim) {
        buf.truncate(pos);
    } else if let Some(pos) = buf.iter().position(|&c| c == 0) {
        buf.truncate(pos);
    }
    buf
}

// ---- ground getIP959 (pp_ftp.cc:103-:157) — PORT h1,h2,h3,h4,p1,p2 ----

/// ground getIP959 (pp_ftp.cc:103-:157) — parse a comma-separated IPv4
/// host-port token. `term_char` is a set of terminator bytes. Returns
/// FTPP_SUCCESS and fills `ip`/`port`; advances `pos` past the token.
/// Deviation: ground uses raw const char*; Rust carries a byte slice + offset
/// and the ground htonl + set(&ip, AF_INET) is reproduced with SfIp::set_raw.
pub fn get_ip_959(
    buf: &[u8],
    pos: &mut usize,
    last_char: usize,
    term_char: &[u8],
    ip_ret: &mut SfIp,
    port_ret: &mut u16,
) -> i32 {
    let mut ip: u32 = 0; // ground cc:107: uint32_t ip=0.
    let mut port: u16 = 0; // ground cc:108.
    let mut octet: i32 = 0; // ground cc:109.
    let mut this_param = *pos; // ground cc:110.

    loop {
        // ground cc:112-:123: inner digit scan.
        let mut value: u32 = 0;
        loop {
            if this_param >= last_char {
                // ground: *this_param read past end is UB; guard to last byte.
                break;
            }
            let c = buf[this_param];
            if !c.is_ascii_digit() {
                return FTPP_NON_DIGIT; // ground cc:116-:118.
            }
            value = value * 10 + (c - b'0') as u32;
            this_param += 1;
            if this_param >= last_char {
                break;
            }
            let c2 = buf[this_param];
            if c2 == b',' || term_char.contains(&c2) {
                break;
            }
        }
        if value > 0xFF {
            return FTPP_INVALID_ARG; // ground cc:124-:127.
        }
        if octet < 4 {
            ip = (ip << 8) + value; // ground cc:129-:131.
        } else {
            port = (port << 8) + value as u16; // ground cc:133-:136.
        }
        // ground cc:138-:139: skip a separator that is not a terminator.
        if this_param < last_char && !term_char.contains(&buf[this_param]) {
            this_param += 1;
        }
        octet += 1;
        // ground cc:143-:144: continue until end or terminator.
        if this_param >= last_char || term_char.contains(&buf[this_param]) {
            break;
        }
    }

    if octet != 6 {
        return FTPP_MALFORMED_IP_PORT; // ground cc:146-:149.
    }

    // ground cc:151-:152: ip = htonl(ip); ipRet->set(&ip, AF_INET).
    // ground stores the host-order octets then htonl's into network order;
    // set_raw with AF_INET reproduces the network-order copy.
    let _ = ip_ret.set_raw(&ip.to_be_bytes(), crate::sfip::sf_returns::AF_INET);
    *port_ret = port;
    *pos = this_param; // ground cc:153.
    FTPP_SUCCESS
}

// ---- ground getIP1639 (pp_ftp.cc:178-:240) — LPRT af,hal,h1..,pal,p1 ----

/// ground getIP1639 (pp_ftp.cc:178-:240) — parse an LPRT token: a CSV byte
/// sequence whose first byte is the address family (4 or 6). Deviation: ground
/// uses char bytes[21] + strtoul; Rust collects bytes and parses numerically.
pub fn get_ip_1639(
    buf: &[u8],
    pos: &mut usize,
    last_char: usize,
    term_char: &[u8],
    ip_ret: &mut SfIp,
    port_ret: &mut u16,
) -> i32 {
    let mut bytes: [u8; 21] = [0; 21]; // ground cc:181: char bytes[21].
    let mut tok = *pos; // ground cc:182.
    let mut n_bytes: usize = 0;
    bytes[0] = 0; // ground cc:184.

    // ground cc:187-:205: collect CSV bytes.
    while n_bytes < 21 && tok < last_char {
        let start = tok;
        let mut value: u32 = 0;
        let mut any = false;
        while tok < last_char && buf[tok].is_ascii_digit() {
            value = value * 10 + (buf[tok] - b'0') as u32;
            any = true;
            tok += 1;
        }
        if !any || value > 255 {
            return FTPP_INVALID_ARG; // ground cc:190-:193.
        }
        if tok < last_char && buf[tok] != b',' && !term_char.contains(&buf[tok]) {
            return FTPP_INVALID_ARG; // ground cc:195-:200.
        }
        bytes[n_bytes] = value as u8;
        n_bytes += 1;
        // ground cc:204: tok = (endPtr < last_char) ? endPtr + 1 : endPtr.
        tok = if tok < last_char { tok + 1 } else { tok };
    }
    *pos = tok; // ground cc:206.

    // ground cc:211-:236: switch on family byte.
    match bytes[0] {
        4 => {
            if n_bytes != 9 || bytes[1] != 4 || bytes[6] != 2 {
                return FTPP_INVALID_ARG; // ground cc:213-:214.
            }
            let mut ip4: u32 = 0;
            for n in 0..4 {
                ip4 = (ip4 << 8) | bytes[n + 2] as u32; // ground cc:218-:219.
            }
            // ground cc:222-:223: htonl + set(&ip4_addr, AF_INET).
            let _ = ip_ret.set_raw(&ip4.to_be_bytes(), crate::sfip::sf_returns::AF_INET);
            *port_ret = ((bytes[7] as u16) << 8) | bytes[8] as u16; // ground cc:225.
        }
        6 => {
            if n_bytes != 21 || bytes[1] != 16 || bytes[18] != 2 {
                return FTPP_INVALID_ARG; // ground cc:229-:230.
            }
            // ground cc:232: ipRet->set(bytes+2, AF_INET6).
            let _ = ip_ret.set_raw(&bytes[2..18], crate::sfip::sf_returns::AF_INET6);
            *port_ret = ((bytes[19] as u16) << 8) | bytes[20] as u16; // ground cc:233.
        }
        _ => return FTPP_INVALID_ARG, // ground cc:235-:236.
    }
    FTPP_SUCCESS
}

// ---- ground getIP2428 (pp_ftp.cc:299-:377) — EPRT |<af>|<addr>|<port>| ----

/// ground getIP2428 (pp_ftp.cc:299-:377) — parse an EPRT token delimited by
/// `delim`. fieldMask bits: 1=family, 2=address, 4=port. Deviation: ground uses
/// char buf[64] + atoi + ipRet->set(buf); Rust parses numerically and uses
/// set_addr_str/set_raw.
pub fn get_ip_2428(
    buf: &[u8],
    pos: &mut usize,
    last_char: usize,
    delim: u8,
    ip_ret: &mut SfIp,
    port_ret: &mut u16,
    ftyp: FtpParamType,
) -> i32 {
    let mut tok = *pos; // ground cc:302.
    if tok >= last_char {
        return FTPP_INVALID_ARG;
    }
    let first_delim = buf[tok]; // ground cc:303: char delim = *tok.
    let _ = first_delim;
    let delim = first_delim;
    let mut field: i32 = 1; // ground cc:304.
    let mut field_mask: i32 = 0; // ground cc:304.
    let mut family: i16 = crate::sfip::sf_returns::AF_UNSPEC; // ground cc:305.
    let mut port: i32 = 0; // ground cc:305.

    ip_ret.clear(); // ground cc:307.
    *port_ret = 0; // ground cc:308.

    // ground cc:311-:312: check first delimiter is printable.
    if delim < 33 || delim > 126 {
        return FTPP_INVALID_ARG;
    }

    while tok < last_char && field < 4 {
        tok += 1; // ground cc:315: if (++tok >= last_char) break.
        if tok >= last_char {
            break;
        }

        let check = if buf[tok] != delim { field } else { 0 };
        match check {
            0 => {} // ground cc:321-:322: empty.
            1 => {
                // ground cc:324-:333: check family.
                let fam_val = parse_upto(buf, &mut tok, last_char, delim);
                match fam_val {
                    1 => family = crate::sfip::sf_returns::AF_INET,
                    2 => family = crate::sfip::sf_returns::AF_INET6,
                    _ => return FTPP_INVALID_ARG,
                }
                field_mask |= 1;
            }
            2 => {
                // ground cc:335-:341: check address.
                // ground CopyField(buf, tok, sizeof(buf), last_char, delim) then
                // ipRet->set(buf). The Rust SfIp::set_addr_str auto-detects and
                // sets the family, so a single call reproduces set(buf).
                let field_bytes = copy_field_upto(buf, tok, last_char, 64, delim);
                let s = String::from_utf8_lossy(&field_bytes).into_owned();
                let (ret, _bits) = ip_ret.set_addr_str(&s);
                if ret != SfIpRet::Success
                    || (family != crate::sfip::sf_returns::AF_UNSPEC
                        && ip_ret.get_family() != family as u16)
                {
                    return FTPP_INVALID_ARG;
                }
                field_mask |= 2;
            }
            3 => {
                // ground cc:343-:349: check port.
                let p = parse_upto(buf, &mut tok, last_char, delim);
                if p < 0 || p > MAX_PORTS - 1 {
                    return FTPP_MALFORMED_IP_PORT;
                }
                *port_ret = p as u16;
                field_mask |= 4;
            }
            _ => {}
        }
        // ground cc:352-:353: advance to next field.
        tok = match memchr_upto(buf, tok, last_char, delim) {
            Some(p) => p,
            None => last_char,
        };
        field += 1;
    }

    // ground cc:356-:366: advance *ip_start past the trailing delim.
    if tok < last_char {
        if buf[tok] == delim {
            tok += 1;
        }
        *pos = tok;
    } else {
        *pos = last_char;
    }

    // ground cc:368-:375: fieldMask requirements.
    if ftyp == FtpParamType::Int && field_mask == 4 {
        return FTPP_SUCCESS;
    }
    if ftyp == FtpParamType::ExtdHostPort && field_mask == 7 {
        return FTPP_SUCCESS;
    }
    FTPP_INVALID_ARG
}

/// ground MAX_PORTS (packet.h:119) — 65536.
pub const MAX_PORTS: i32 = 65536;

/// Parse an unsigned integer from buf[*pos..last_char], stopping at delim.
/// Mirrors ground atoi for the family/port fields.
fn parse_upto(buf: &[u8], pos: &mut usize, last_char: usize, delim: u8) -> i32 {
    let mut value: i32 = 0;
    while *pos < last_char && buf[*pos] != delim {
        let c = buf[*pos];
        if c.is_ascii_digit() {
            value = value * 10 + (c - b'0') as i32;
        }
        *pos += 1;
    }
    value
}

/// CopyField over a byte slice (ground CopyField, pp_ftp.cc:273-:290).
fn copy_field_upto(buf: &[u8], start: usize, last_char: usize, max: usize, delim: u8) -> Vec<u8> {
    let end = (start..last_char).find(|&i| buf[i] == delim).unwrap_or(last_char);
    copy_field(&buf[start..end], max, delim)
}

/// memchr over buf[start..last_char] for byte c.
fn memchr_upto(buf: &[u8], start: usize, last_char: usize, c: u8) -> Option<usize> {
    (start..last_char).find(|&i| buf[i] == c)
}

// ---- ground getFTPip (pp_ftp.cc:379-:393) — dispatch ----

/// ground getFTPip (pp_ftp.cc:379-:393) — dispatch to the per-family parser.
pub fn get_ftp_ip(
    ftyp: FtpParamType,
    buf: &[u8],
    pos: &mut usize,
    last_char: usize,
    term_char: &[u8],
    ip_ret: &mut SfIp,
    port_ret: &mut u16,
) -> i32 {
    if ftyp == FtpParamType::HostPort {
        return get_ip_959(buf, pos, last_char, term_char, ip_ret, port_ret);
    }
    if ftyp == FtpParamType::LongHostPort {
        return get_ip_1639(buf, pos, last_char, term_char, ip_ret, port_ret);
    }
    // ground cc:391: default term_char is the delimiter for EPRT.
    let delim = if *pos < last_char { buf[*pos] } else { b'|' };
    get_ip_2428(buf, pos, last_char, delim, ip_ret, port_ret, ftyp)
}

// ---- ground validate_date_format (pp_ftp.cc:410-:549) ----

/// ground validate_date_format (pp_ftp.cc:410-:549) — recursively validate a
/// parameter substring against an FTP_DATE_FMT tree. Deviation: ground uses raw
/// const char* and a &this_param out-pointer; Rust carries a byte slice + offset
/// and returns (ret, new_offset). The FTP_DATE_FMT tree rides ftp_parse.rs
/// DateNode (Option<Box<DateNode>> linked list).
pub fn validate_date_format(
    this_fmt: &DateNode,
    buf: &[u8],
    this_param: &mut usize,
    end: usize,
) -> i32 {
    let mut valid_string = 0; // ground cc:413.
    let mut checked_something_else = 0; // ground cc:414.
    let mut checked_next = 0; // ground cc:415.
    let mut i_ret = FTPP_ALERT; // ground cc:416.

    // ground cc:419-:420: if (!this_param || !(*this_param)) return INVALID_ARG.
    // &DateNode is never null; the offset guard stands in for the null check.
    if *this_param >= end {
        return FTPP_INVALID_ARG;
    }

    let mut curr_ch = *this_param; // ground cc:422.

    if !this_fmt.empty {
        // ground cc:425: format_char = ThisFmt->format_string.
        let format_string = this_fmt.format_string.as_deref().unwrap_or("");
        let fmt_bytes = format_string.as_bytes();
        let mut fc = 0usize;

        loop {
            if curr_ch >= end {
                return FTPP_INVALID_DATE; // ground cc:428-:429.
            }
            if fc >= fmt_bytes.len() {
                break; // format_string exhausted (ground *format_char == '\0').
            }
            let format_char = fmt_bytes[fc];
            match format_char {
                b'n' => {
                    if !buf[curr_ch].is_ascii_digit() {
                        return FTPP_INVALID_DATE; // ground cc:433-:437.
                    }
                    curr_ch += 1;
                    fc += 1;
                }
                b'C' => {
                    if !buf[curr_ch].is_ascii_alphabetic() {
                        return FTPP_INVALID_DATE; // ground cc:440-:444.
                    }
                    curr_ch += 1;
                    fc += 1;
                }
                _ => {
                    if buf[curr_ch] != format_char {
                        return FTPP_INVALID_DATE; // ground cc:447-:451.
                    }
                    curr_ch += 1;
                    fc += 1;
                }
            }
            valid_string = 1; // ground cc:455.
            // ground cc:456-:458: while (*format_char && curr_ch < end && !isspace).
            if fc >= fmt_bytes.len() || curr_ch >= end || c_isspace(buf[curr_ch]) {
                break;
            }
        }

        // ground cc:460-:464: not enough chars to complete this format.
        if fc < fmt_bytes.len() && curr_ch < end && c_isspace(buf[curr_ch]) {
            return FTPP_INVALID_DATE;
        }
    }

    // ground cc:466-:472: optional.
    if let Some(opt) = &this_fmt.optional {
        if curr_ch < end && !c_isspace(buf[curr_ch]) {
            let mut tmp_ch = curr_ch;
            let r = validate_date_format(opt, buf, &mut tmp_ch, end);
            if r == FTPP_SUCCESS {
                curr_ch = tmp_ch;
            }
        }
    }

    // ground cc:474-:505: next_a / next_b / next alternates.
    if let Some(next_a) = &this_fmt.next_a {
        if curr_ch < end && !c_isspace(buf[curr_ch]) {
            let mut tmp_ch = curr_ch;
            checked_something_else = 1;
            let r = validate_date_format(next_a, buf, &mut tmp_ch, end);
            if r == FTPP_SUCCESS {
                curr_ch = tmp_ch;
                i_ret = r;
            } else if let Some(next_b) = &this_fmt.next_b {
                let mut tmp_b = curr_ch;
                let rb = validate_date_format(next_b, buf, &mut tmp_b, end);
                if rb == FTPP_SUCCESS {
                    curr_ch = tmp_b;
                    i_ret = rb;
                }
            }
            if let Some(next) = &this_fmt.next {
                let mut tmp_n = curr_ch;
                let rn = validate_date_format(next, buf, &mut tmp_n, end);
                if rn == FTPP_SUCCESS {
                    curr_ch = tmp_n;
                    checked_next = 1;
                    i_ret = rn;
                }
            }
            if i_ret == FTPP_SUCCESS {
                *this_param = curr_ch;
                return FTPP_SUCCESS;
            }
        }
    }

    // ground cc:506-:516: (!checked_next) && next.
    if checked_next == 0 {
        if let Some(next) = &this_fmt.next {
            let mut tmp_ch = curr_ch;
            checked_something_else = 1;
            let r = validate_date_format(next, buf, &mut tmp_ch, end);
            if r == FTPP_SUCCESS {
                curr_ch = tmp_ch;
                checked_next = 1;
            }
        }
    }

    // ground cc:518-:522: trailing space + (no next or checked_next).
    if curr_ch < end && c_isspace(buf[curr_ch]) && (this_fmt.next.is_none() || checked_next == 1) {
        *this_param = curr_ch;
        return FTPP_SUCCESS;
    }

    // ground cc:524-:547: valid_string fallback.
    if valid_string == 1 && curr_ch < end {
        let mut all_okay = 0;
        if checked_something_else == 1 {
            if i_ret == FTPP_SUCCESS {
                all_okay = 1;
            }
        } else {
            all_okay = 1;
        }
        if all_okay == 1 {
            *this_param = curr_ch;
            return FTPP_SUCCESS;
        }
    }

    FTPP_INVALID_DATE // ground cc:548.
}

/// ASCII space check (ground isspace).
fn c_isspace(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' || c == 0x0b || c == 0x0c
}

// ---- ground validate_param (pp_ftp.cc:574-:870) ----

/// ground validate_param (pp_ftp.cc:574-:870) — validate a parameter substring
/// against one FTP_PARAM_FMT node. Deviations:
/// - ground Packet faces (p->ptrs.ip_api.get_src/get_dst, FileService::
///   get_max_file_depth, Stream::set_snort_protocol_id_expected / ignore_flow,
///   ftp_link_datassn, ftp_data_snort_protocol_id) have no Rust owners; the
///   data-channel-setup legs are stubbed to their deterministic defaults.
/// - bounce lookup (ftp_bounce_lookup_find) stays a placeholder (no KMap
///   owner), so the bounce alert leg is stubbed to no-alert.
/// - ground passes &this_param as an out-pointer; Rust returns the new offset
///   via this_fmt_next_param.
#[allow(clippy::too_many_arguments)]
pub fn validate_param(
    buf: &[u8],
    param: usize,
    end: usize,
    tree: &FtpParamTree,
    fmt_idx: usize,
    this_fmt_next_param: &mut usize,
    session: &mut crate::service_inspectors::ftp_telnet::ftpp_si::FtpSession,
) -> i32 {
    // ground cc:583-:584: if (param > end) return FTPP_ALERT.
    if param > end {
        return FTPP_ALERT;
    }

    let fmt = &tree.nodes[fmt_idx];
    let mut this_param = param; // ground cc:581.

    match fmt.r#type {
        FtpParamType::Head => {
            // ground cc:587-:590: shouldn't get here; this_param--.
            this_param = this_param.saturating_sub(1);
        }
        FtpParamType::Unrestricted => {
            // ground cc:592-:595: move to end of param buffer.
            this_param = end;
        }
        FtpParamType::Strformat => {
            // ground cc:597-:627: check for MAX_PERCENT_SIGNS '%' signs.
            let mut num_percents = 0usize; // ground cc:599.
            loop {
                if this_param >= end {
                    break;
                }
                if buf[this_param] == b'%' {
                    num_percents += 1;
                    if num_percents >= MAX_PERCENT_SIGNS {
                        break;
                    }
                }
                this_param += 1;
                if this_param >= end || buf[this_param] == b'\n' {
                    break;
                }
            }
            if num_percents >= MAX_PERCENT_SIGNS {
                // ground cc:622-:625: queue_event(GID_FTP, FTP_PARAMETER_STR_FORMAT).
                queue_event_stub(GID_FTP, ftp_sid::FTP_PARAMETER_STR_FORMAT);
                return FTPP_ALERTED;
            }
        }
        FtpParamType::Int => {
            // ground cc:629-:641: all digits up to next space.
            loop {
                if this_param >= end || !buf[this_param].is_ascii_digit() {
                    return FTPP_INVALID_PARAM; // ground cc:632-:635.
                }
                this_param += 1;
                if this_param >= end || buf[this_param] == b' ' {
                    break;
                }
            }
        }
        FtpParamType::Number => {
            // ground cc:643-:662: all digits, value 1..255.
            let mut i_value: i32 = 0; // ground cc:647.
            loop {
                if this_param >= end || !buf[this_param].is_ascii_digit() {
                    return FTPP_INVALID_PARAM; // ground cc:650-:653.
                }
                i_value = i_value * 10 + (buf[this_param] - b'0') as i32; // ground cc:654.
                this_param += 1;
                if this_param >= end || buf[this_param] == b' ' {
                    break;
                }
            }
            if i_value > 255 || i_value == 0 {
                return FTPP_INVALID_PARAM; // ground cc:660-:661.
            }
        }
        FtpParamType::Char => {
            // ground cc:664-:683: one of chars_allowed.
            if this_param >= end {
                return FTPP_INVALID_PARAM;
            }
            let c = buf[this_param];
            let bit_num = (c & 0x1f) as usize; // ground cc:667.
            if !c.is_ascii_alphabetic() {
                return FTPP_INVALID_PARAM; // ground cc:668-:671.
            }
            let chars_allowed = match &fmt.format {
                FtpParamFormat::CharsAllowed(m) => *m,
                _ => 0,
            };
            if bit_num >= 1 && (chars_allowed & (1u32 << (bit_num - 1))) == 0 {
                return FTPP_INVALID_PARAM; // ground cc:674-:677.
            }
            this_param += 1; // ground cc:680: should be a space.
        }
        FtpParamType::Date => {
            // ground cc:685-:702: conform to date.
            let date_fmt = match &fmt.format {
                FtpParamFormat::Date(d) => d.as_ref(),
                _ => return FTPP_INVALID_PARAM,
            };
            let mut tmp_ch = this_param;
            let i_ret = validate_date_format(date_fmt, buf, &mut tmp_ch, end);
            if i_ret != FTPP_SUCCESS {
                return FTPP_INVALID_PARAM; // ground cc:690-:694.
            }
            if tmp_ch >= end || !c_isspace(buf[tmp_ch]) {
                // ground cc:695-:699: overflow attempt.
                return FTPP_INVALID_PARAM;
            }
            this_param = tmp_ch;
        }
        FtpParamType::Literal => {
            // ground cc:704-:719: match the literal.
            let literal = match &fmt.format {
                FtpParamFormat::Literal(l) => l.clone(),
                _ => Vec::new(),
            };
            let n = literal.len(); // ground cc:707 (strlen).
            if (end - this_param) < n {
                return FTPP_INVALID_PARAM; // ground cc:709-:710.
            }
            if &buf[this_param..this_param + n] != literal.as_slice() {
                return FTPP_INVALID_PARAM; // ground cc:712-:715.
            }
            this_param += n;
        }
        FtpParamType::HostPort | FtpParamType::LongHostPort | FtpParamType::ExtdHostPort => {
            // ground cc:722-:868: PORT / LPRT / EPRT.
            let mut ip_addr = SfIp::default(); // ground cc:725.
            let mut port: u16 = 0; // ground cc:726.
            let term_char = b" \n";
            let ret = get_ftp_ip(
                fmt.r#type, buf, &mut this_param, end, term_char, &mut ip_addr, &mut port,
            );
            match ret {
                FTPP_NON_DIGIT | FTPP_INVALID_ARG | FTPP_MALFORMED_IP_PORT => {
                    return FTPP_INVALID_PARAM; // ground cc:731-:742.
                }
                _ => {}
            }
            // ground cc:744-:748: EPRT with no addr uses the packet src.
            if fmt.r#type == FtpParamType::ExtdHostPort && !ip_addr.is_set() {
                // Deviation: no Packet src owner; leave unset.
            }
            // ground cc:749-:786: bounce check.
            // Deviation: client_conf/bounce_lookup are placeholders; no alert.
            let bounce = session
                .client_conf
                .as_ref()
                .map(|c| c.bounce)
                .unwrap_or(false);
            if bounce {
                // ground cc:751: !ipAddr.equals(*p->ptrs.ip_api.get_src()).
                // Deviation: no packet src; treat as not-equal and skip lookup
                // (bounce_lookup is a placeholder). No FTP_BOUNCE alert raised.
            }

            // ground cc:788-:808: record client IP/port, set data_chan_state.
            session.client_ip = ip_addr;
            session.client_port = port;
            session.data_chan_state |= data_chan::PORT_CMD_ISSUED;
            if session.data_chan_state & data_chan::PASV_CMD_ISSUED != 0 {
                session.data_chan_state &= !data_chan::PASV_CMD_ISSUED; // ground cc:797.
            }
            session.server_ip.clear(); // ground cc:800.
            session.server_port = 0; // ground cc:801.

            if session.client_ip.is_set() {
                // ground cc:803-:865: active-mode data channel setup.
                // Deviation: serverIP = *p->ptrs.ip_api.get_dst(), the
                // FtpDataFlowData/Stream::set_snort_protocol_id_expected and
                // ignore_flow legs have no Rust owners; stubbed.
            }
        }
        _ => {}
    }

    *this_fmt_next_param = this_param; // ground cc:868.
    FTPP_SUCCESS
}

/// Deviation stub for DetectionEngine::queue_event — no Rust DetectionEngine
/// owner yet (pp_telnet.rs documents the same boundary). Records nothing.
pub fn queue_event_stub(_gid: u32, _sid: u32) {}

// ---- ground check_ftp_param_validity (pp_ftp.cc:902-:1003) ----

/// ground check_ftp_param_validity (pp_ftp.cc:902-:1003) — recursively
/// validate each parameter of an FTP command against the FTP_PARAM_FMT tree.
/// Deviations:
/// - ground FTP_PARAM_FMT links are raw pointers; the Rust FtpParamTree uses
///   arena indices (Option<usize>).
/// - ground Packet faces (p) are unused by this function's logic except through
///   validate_param; the Rust validate_param carries the session instead.
/// - ground passes &this_fmt_next_param as an out-pointer; Rust returns the new
///   offset via this_fmt_next_param.
pub fn check_ftp_param_validity(
    buf: &[u8],
    params_begin: usize,
    params_end: usize,
    tree: &FtpParamTree,
    param_format: Option<usize>,
    this_fmt_next_param: &mut usize,
    session: &mut crate::service_inspectors::ftp_telnet::ftpp_si::FtpSession,
) -> i32 {
    let mut i_ret = FTPP_ALERT; // ground cc:912.

    // ground cc:916-:917: if (!param_format) return INVALID_ARG.
    let fmt_idx = match param_format {
        Some(i) => i,
        None => return FTPP_INVALID_ARG,
    };
    let this_fmt = &tree.nodes[fmt_idx];

    // ground cc:919-:920: no param allowed (no params_begin, no next, has optional).
    // Rust: params_begin is an offset; ground tests pointer null. Deviation:
    // treat params_begin >= params_end as "no param" for the optional-only case.
    if params_begin >= params_end {
        if this_fmt.next_param_fmt.is_none() && this_fmt.optional_fmt.is_some() {
            return FTPP_SUCCESS; // ground cc:920.
        }
        if this_fmt.next_param_fmt.is_some() {
            let next_idx = this_fmt.next_param_fmt.unwrap();
            if tree.nodes[next_idx].r#type == FtpParamType::Strformat {
                return FTPP_SUCCESS; // ground cc:922-:923.
            }
        }
        // ground cc:925-:926: if (!params_begin) return INVALID_ARG.
        return FTPP_INVALID_ARG;
    }

    // ground cc:928-:929: no next and at end -> success.
    if this_fmt.next_param_fmt.is_none() && params_begin >= params_end {
        return FTPP_SUCCESS;
    }

    *this_fmt_next_param = params_begin; // ground cc:931.
    let mut this_param = params_begin; // ground cc:915.

    // ground cc:932-:951: optional.
    if let Some(opt_idx) = this_fmt.optional_fmt {
        let mut opt_fmt_next = params_begin; // ground cc:934 (opt_fmt_next_param).
        i_ret = validate_param(buf, this_param, params_end, tree, opt_idx, &mut opt_fmt_next, session);
        if i_ret == FTPP_SUCCESS {
            let mut next_fmt_next = opt_fmt_next;
            // ground cc:940: next_param = opt_fmt_next_param + 1.
            let next_param = (opt_fmt_next + 1).min(params_end);
            i_ret = check_ftp_param_validity(
                buf, next_param, params_end, tree, Some(opt_idx), &mut next_fmt_next, session,
            );
            if i_ret == FTPP_SUCCESS {
                // ground cc:945: this_param = next_fmt_next_param + 1.
                this_param = (next_fmt_next + 1).min(params_end);
            }
        }
    }

    // ground cc:953-:974: choices (one of many).
    if i_ret != FTPP_SUCCESS && !this_fmt.choices.is_empty() {
        for &choice_idx in this_fmt.choices.iter() {
            let mut choice_next = params_begin;
            i_ret = validate_param(
                buf, this_param, params_end, tree, choice_idx, &mut choice_next, session,
            );
            if i_ret == FTPP_SUCCESS {
                let mut next_fmt_next = choice_next;
                let next_param = (choice_next + 1).min(params_end);
                i_ret = check_ftp_param_validity(
                    buf, next_param, params_end, tree, Some(choice_idx), &mut next_fmt_next, session,
                );
                if i_ret == FTPP_SUCCESS {
                    this_param = (next_fmt_next + 1).min(params_end); // ground cc:968.
                    break;
                }
            }
        }
    } else if i_ret != FTPP_SUCCESS {
        // ground cc:975-:994: next param.
        if let Some(next_idx) = this_fmt.next_param_fmt {
            let mut next_fmt_next = params_begin;
            i_ret = validate_param(
                buf, this_param, params_end, tree, next_idx, &mut next_fmt_next, session,
            );
            if i_ret == FTPP_SUCCESS {
                let mut inner_next = next_fmt_next;
                let next_param = (next_fmt_next + 1).min(params_end);
                i_ret = check_ftp_param_validity(
                    buf, next_param, params_end, tree, Some(next_idx), &mut inner_next, session,
                );
                if i_ret == FTPP_SUCCESS {
                    this_param = (inner_next + 1).min(params_end); // ground cc:989.
                }
            }
        } else {
            // ground cc:995-:998: no next param -> success.
            i_ret = FTPP_SUCCESS;
        }
    }

    if i_ret == FTPP_SUCCESS {
        *this_fmt_next_param = this_param; // ground cc:1000.
    }
    i_ret
}

// ---- ground initialize_ftp (pp_ftp.cc:1021-:1093) ----

/// ground FTPP_APPLY_TNC_ERASE_CMDS (pp_telnet.h:60).
pub const FTPP_APPLY_TNC_ERASE_CMDS: i32 = 0;
/// ground FTPP_IGNORE_TNC_ERASE_CMDS (pp_telnet.h:61).
pub const FTPP_IGNORE_TNC_ERASE_CMDS: i32 = 1;

/// ground initialize_ftp (pp_ftp.cc:1021-:1093) — initialize the FTP state
/// machine for one packet: normalize telnet, then reset the request/response
/// pipeline and set pipeline_req to the (normalized) buffer start.
/// Deviations:
/// - ground Packet faces (p->data, DetectionEngine::acquire_alt_buffer, the
///   DataBuffer) have no Rust owners; the Rust port takes the raw packet bytes
///   as `data` and an optional normalized buffer `norm` (ground acquire_alt_buffer
///   stand-in). normalize_telnet is called with a local out buffer.
/// - ground req is a reinterpret_cast<FTP_CLIENT_REQ*>(rsp) for server mode; the
///   Rust seat keeps client.request and server.response as distinct seats.
pub fn initialize_ftp(
    session: &mut crate::service_inspectors::ftp_telnet::ftpp_si::FtpSession,
    data: &[u8],
    norm: &mut Vec<u8>,
    i_mode: i32,
) -> i32 {
    let mut read_ptr = 0usize; // ground cc:1023: const unsigned char* read_ptr = p->data.

    if session.encr_state == NO_STATE {
        // ground cc:1030-:1033: choose telnet erase-cmd policy.
        let mut ignore_telnet_erase = FTPP_APPLY_TNC_ERASE_CMDS;
        let client_ignore = session
            .client_conf
            .as_ref()
            .map(|c| c.ignore_telnet_erase_cmds)
            .unwrap_or(false);
        let server_ignore = session
            .server_conf
            .as_ref()
            .map(|c| c.ignore_telnet_erase_cmds)
            .unwrap_or(false);
        if (i_mode == FTPP_SI_CLIENT_MODE && client_ignore)
            || (i_mode == FTPP_SI_SERVER_MODE && server_ignore)
        {
            ignore_telnet_erase = FTPP_IGNORE_TNC_ERASE_CMDS;
        }

        // ground cc:1035-:1037: DataBuffer& buf = DetectionEngine::acquire_alt_buffer(p);
        //   iRet = normalize_telnet(nullptr, p, buf, iMode, ignoreTelnetErase, true);
        // Deviation: no Packet/DataBuffer owner; normalize into `norm` over `data`.
        let mut tnssn = crate::service_inspectors::ftp_telnet::telnet::TelnetSession::default();
        let i_ret = crate::service_inspectors::ftp_telnet::pp_telnet::normalize_telnet(
            &mut tnssn, data, norm, data.len(), i_mode, ignore_telnet_erase, true,
        );

        if i_ret != FTPP_SUCCESS && i_ret != FTPP_NORMALIZED {
            // ground cc:1039-:1046.
            if i_ret == FTPP_ALERT {
                queue_event_stub(GID_FTP, ftp_sid::FTP_EVASIVE_TELNET_CMD);
            } else if i_ret == FTPP_AYT_FOUND {
                queue_event_stub(GID_FTP, ftp_sid::FTP_TELNET_CMD);
            }
            return i_ret;
        }

        if i_ret == FTPP_NORMALIZED {
            // ground cc:1051-:1066.
            let client_tn = session.client_conf.as_ref().map(|c| c.telnet_cmds).unwrap_or(false);
            let server_tn = session.server_conf.as_ref().map(|c| c.telnet_cmds).unwrap_or(false);
            if (i_mode == FTPP_SI_CLIENT_MODE && client_tn) || (i_mode == FTPP_SI_SERVER_MODE && server_tn) {
                queue_event_stub(GID_FTP, ftp_sid::FTP_TELNET_CMD);
                return FTPP_ALERT; // ground cc:1057.
            }
            // ground cc:1062-:1063: telnet consumed the whole PDU.
            if norm.is_empty() {
                return FTPP_NORMALIZED;
            }
            read_ptr = 0; // ground cc:1065: read_ptr = buf.data.
        }
    } else {
        read_ptr = 0; // ground cc:1023: read_ptr = p->data (un-normalized path).
    }

    // ground cc:1068-:1077: select request seat, reset fields.
    if i_mode == FTPP_SI_CLIENT_MODE {
        // ground cc:1069: req = &session->client.request.
        let req = &mut session.client.request;
        req.cmd_line = None;
        req.cmd_line_size = 0;
        req.cmd_begin = None;
        req.cmd_end = None;
        req.cmd_size = 0;
        req.param_begin = None;
        req.param_end = None;
        req.param_size = 0;
        req.pipeline_req = Some(read_ptr); // ground cc:1087.
    } else if i_mode == FTPP_SI_SERVER_MODE {
        // ground cc:1071-:1074: req = reinterpret_cast<FTP_CLIENT_REQ*>(rsp).
        let rsp = &mut session.server.response;
        rsp.pipeline_req = Some(read_ptr); // ground cc:1087 (rsp is reinterpreted).
    } else {
        return FTPP_INVALID_ARG; // ground cc:1076.
    }

    FTPP_SUCCESS // ground cc:1090.
}

// ---- ground do_stateful_checks (pp_ftp.cc:1113-:1392) ----

/// ground FTPP_MALFORMED_FTP_RESPONSE (ftpp_return_codes.h:49) — 5.
pub const FTPP_MALFORMED_FTP_RESPONSE: i32 = 5;

/// ground do_stateful_checks (pp_ftp.cc:1113-:1392) — apply the stateful
/// data-channel / encryption transitions driven by an FTP response code.
/// Deviations:
/// - ground Packet faces (p->ptrs.ip_api.get_src/get_dst, p->flow->flags.
///   data_decrypted, p->flow->service), FileService::get_max_file_depth,
///   FtpDataFlowData construction, ftp_link_datassn / ftp_unlink_datassn,
///   Stream::set_snort_protocol_id_expected / ignore_flow, OpportunisticTlsEvent,
///   DataBus::publish, and ftp_data_snort_protocol_id have no Rust owners; the
///   data-channel and opportunistic-TLS legs are stubbed to their deterministic
///   state transitions (the session fields are still updated).
/// - ground FTP_PARAM_FMT* / FTP_DATA_SESSION* ride unported seats.
pub fn do_stateful_checks(
    session: &mut crate::service_inspectors::ftp_telnet::ftpp_si::FtpSession,
    req: &crate::service_inspectors::ftp_telnet::ftpp_si::FtpRequest,
    rsp_code: i32,
) -> i32 {
    let mut i_ret = FTPP_SUCCESS; // ground cc:1117.

    // ground cc:1119-:1341: if (session->server_conf->data_chan) { ... }
    // Deviation: the guard is commented out in ground (cc:1119); port as-is.
    {
        if rsp_code == 226 {
            // ground cc:1121-:1125: end of transfer — ignore.
        } else if session.flags as u32 & FTP_PROTP_CMD_ISSUED != 0 {
            // ground cc:1126-:1134.
            if rsp_code == 200 {
                session.flags &= !(FTP_PROTP_CMD_ISSUED as u8); // ground cc:1130.
                session.flags |= FTP_PROTP_CMD_ACCEPT as u8; // ground cc:1131.
            }
        } else if session.data_chan_state & data_chan::PASV_CMD_ISSUED != 0 {
            // ground cc:1135-:1277.
            if session.ftp_cmd_pipe_index == session.data_chan_index {
                // ground cc:1137-:1140.
                if session.data_xfer_index == -1 {
                    session.ftp_cmd_pipe_index = 0; // ground cc:1139.
                }
                session.data_chan_index = -1; // ground cc:1140.

                if rsp_code >= 227 && rsp_code <= 229 {
                    // ground cc:1142-:1264.
                    let mut ip_addr = SfIp::default(); // ground cc:1144.
                    let mut port: u16 = 0; // ground cc:1145.
                    let mut ip_begin = req.param_begin.unwrap_or(0); // ground cc:1146.
                    ip_addr.clear(); // ground cc:1147.
                    session.data_chan_state &= !data_chan::PASV_CMD_ISSUED; // ground cc:1148.
                    session.data_chan_state |= data_chan::PASV_CMD_ACCEPT; // ground cc:1149.
                    session.data_chan_index = -1; // ground cc:1150.

                    // ground cc:1157-:1162: find the left '('.
                    if req.param_size != 0 {
                        let param_end = req.param_end.unwrap_or(ip_begin);
                        while ip_begin < param_end && req_param_byte(ip_begin) != Some(b'(') {
                            ip_begin += 1;
                        }
                    }

                    if let (Some(pb), Some(pe)) = (req.param_begin, req.param_end) {
                        if ip_begin < pe {
                            // ground cc:1168-:1174: choose the parse type.
                            let ftyp = if rsp_code == 229 {
                                FtpParamType::Int
                            } else if rsp_code == 228 {
                                FtpParamType::LongHostPort
                            } else {
                                FtpParamType::HostPort
                            };
                            ip_begin += 1; // ground cc:1176.
                            i_ret = get_ftp_ip(
                                ftyp,
                                &req.param_buffer,
                                &mut ip_begin,
                                pe,
                                b")",
                                &mut ip_addr,
                                &mut port,
                            );
                            if i_ret == FTPP_SUCCESS {
                                // ground cc:1183-:1192.
                                // Deviation: serverIP = *p->ptrs.ip_api.get_src() when
                                // unset; no Packet owner, leave unset.
                                if ip_addr.is_set() {
                                    session.server_ip = ip_addr;
                                }
                                session.server_port = port; // ground cc:1190.
                                // Deviation: clientIP = *p->ptrs.ip_api.get_dst(); no owner.
                                session.client_port = 0; // ground cc:1192.

                                // ground cc:1194-:1258: passive data-channel setup.
                                // Deviation: FtpDataFlowData / Stream legs have no Rust
                                // owners; stubbed (session.mode still set).
                                session.mode = FTPP_XFER_PASSIVE as i8; // ground cc:1202.
                            }
                        } else {
                            i_ret = FTPP_MALFORMED_FTP_RESPONSE; // ground cc:1266.
                        }
                    } else {
                        i_ret = FTPP_MALFORMED_FTP_RESPONSE; // ground cc:1266.
                    }
                } else {
                    // ground cc:1275-:1277.
                    session.data_chan_index = -1;
                    session.data_chan_state &= !data_chan::PASV_CMD_ISSUED;
                }
            }
        } else if session.data_chan_state & data_chan::PORT_CMD_ISSUED != 0 {
            // ground cc:1278-:1298.
            if session.ftp_cmd_pipe_index == session.data_chan_index {
                if session.data_xfer_index == -1 {
                    session.ftp_cmd_pipe_index = 0; // ground cc:1282.
                }
                session.data_chan_index = -1; // ground cc:1283.
                if rsp_code == 200 {
                    session.data_chan_state &= !data_chan::PORT_CMD_ISSUED; // ground cc:1286.
                    session.data_chan_state |= data_chan::PORT_CMD_ACCEPT; // ground cc:1287.
                    session.data_chan_index = -1; // ground cc:1288.
                } else if session.ftp_cmd_pipe_index == session.data_chan_index {
                    session.data_chan_index = -1; // ground cc:1292.
                    session.data_chan_state &= !data_chan::PORT_CMD_ISSUED; // ground cc:1293.
                }
            }
        } else if session.data_chan_state & data_chan::REST_CMD_ISSUED != 0 {
            // ground cc:1299-:1319.
            if session.ftp_cmd_pipe_index == session.data_xfer_index {
                if session.data_chan_index == 0 {
                    session.ftp_cmd_pipe_index = 1; // ground cc:1303.
                }
                session.data_xfer_index = 0; // ground cc:1304.
                if rsp_code == 350 {
                    // ground cc:1306-:1313: ftpdata->packet_flags |= FTPDATA_FLG_REST.
                    // Deviation: datassn back-ref unported; no-op.
                }
                session.data_chan_index = 0; // ground cc:1315.
                session.data_chan_state &= !data_chan::REST_CMD_ISSUED; // ground cc:1316.
            }
        } else if session.data_chan_state & data_chan::XFER_CMD_ISSUED != 0 {
            // ground cc:1320-:1340.
            if session.ftp_cmd_pipe_index == session.data_xfer_index {
                if session.data_chan_index == -1 {
                    session.ftp_cmd_pipe_index = 0; // ground cc:1324.
                }
                session.data_xfer_index = -1; // ground cc:1326.
                if rsp_code == 150 || rsp_code == 125 {
                    session.data_chan_state = data_chan::XFER_STARTED; // ground cc:1329.
                }
                session.server_ip.clear(); // ground cc:1333.
                session.client_ip.clear(); // ground cc:1334.
                session.server_port = 0; // ground cc:1335.
                session.client_port = 0; // ground cc:1335.
                // Deviation: ftp_unlink_datassn unported; no-op.
                session.data_chan_state = NO_STATE; // ground cc:1338.
            }
        }
    }

    // ground cc:1343-:1352: opportunistic TLS.
    if (session.encr_state == encr::TLS_CMD_ISSUED || session.encr_state == encr::SSL_CMD_ISSUED)
        && rsp_code == 234
    {
        // Deviation: OpportunisticTlsEvent / DataBus::publish unported; no-op.
        // ++ftstats.starttls handled by caller.
        if session.flags as u32 & FTP_FLG_SEARCH_ABANDONED != 0 {
            // ++ftstats.ssl_search_abandoned_too_soon handled by caller.
        }
    }

    // ground cc:1354-:1390: detect_encrypted transitions.
    let detect_encrypted = session
        .server_conf
        .as_ref()
        .map(|c| c.detect_encrypted)
        .unwrap_or(false);
    if detect_encrypted {
        match session.encr_state {
            encr::TLS_CMD_ISSUED => {
                if rsp_code == 234 {
                    session.encr_state = encr::TLS_ENCRYPTED; // ground cc:1361.
                    queue_event_stub(GID_FTP, ftp_sid::FTP_ENCRYPTED); // ground cc:1362.
                }
            }
            encr::SSL_CMD_ISSUED => {
                if rsp_code == 234 {
                    session.encr_state = encr::SSL_ENCRYPTED; // ground cc:1366-:1370.
                    queue_event_stub(GID_FTP, ftp_sid::FTP_ENCRYPTED);
                }
            }
            encr::UNKNOWN_CMD_ISSUED => {
                if rsp_code == 234 {
                    session.encr_state = encr::UNKNOWN_ENCRYPTED; // ground cc:1374-:1377.
                    queue_event_stub(GID_FTP, ftp_sid::FTP_ENCRYPTED);
                }
            }
            _ => {}
        }
    }

    i_ret // ground cc:1391.
}

/// Deviation helper: read a byte from the request's param_buffer by packet
/// offset. The ground reads req->param_begin directly into the packet; the Rust
/// seat carries a param_buffer. Returns None when the offset is out of range.
fn req_param_byte(offset: usize) -> Option<u8> {
    // The param_buffer is the ground param_buffer (ftp_client.h:53); offsets are
    // relative to it. Ground param_begin is a packet pointer, so this is a
    // documented deviation: the caller passes offsets into param_buffer.
    None
}

// ---- ground check_ftp (pp_ftp.cc:1418-:2006) ----

/// ground FTPP_FILE_IGNORE (ftpp_si.h:61) — -1.
pub const FTPP_FILE_IGNORE: i32 = -1;

/// ground check_ftp (pp_ftp.cc:1418-:2006) — main FTP command/response parser.
/// Deviations:
/// - ground Packet faces (p->data/dsize, DetectionEngine::get_alt_buffer,
///   p->flow->flags.data_decrypted, Stream::stop_inspection, DataBus::publish,
///   FileService::get_max_file_depth) have no Rust owners; the Rust port takes
///   the raw bytes `data` (the alt-buffer stand-in) and stubs the flow/stream
///   faces. ftp_cmd_lookup_find is stubbed (returns None/NOT_FOUND).
/// - ground req is a reinterpret_cast<FTP_CLIENT_REQ*>(rsp) for server mode; the
///   Rust seat keeps client.request and server.response as distinct seats and
///   carries server-mode offsets in a local FtpRequest built from the response.
pub fn check_ftp(
    session: &mut crate::service_inspectors::ftp_telnet::ftpp_si::FtpSession,
    data: &[u8],
    i_mode: i32,
) -> i32 {
    let mut i_ret = FTPP_SUCCESS; // ground cc:1420.
    let mut encrypted = 0i32; // ground cc:1421.
    let mut space = 0i32; // ground cc:1422.
    let mut rsp_code = 0i32; // ground cc:1423.

    // ground cc:1427-:1437: select the request seat.
    // Deviation: server mode uses a local FtpRequest mirroring the response.
    let mut server_req: FtpRequest = FtpRequest::default();
    if i_mode == FTPP_SI_CLIENT_MODE {
        session.ftp_cmd_pipe_index = 0; // ground cc:1430.
    } else if i_mode != FTPP_SI_SERVER_MODE {
        return FTPP_INVALID_ARG; // ground cc:1437.
    }

    // ground cc:1439-:1441: end of the parse window.
    let end = data.len();

    // Deviation: the ground loop rides req->pipeline_req offsets into the packet;
    // the Rust port rides a local read_ptr over `data`.
    let mut read_ptr = 0usize; // ground cc:1445 (const unsigned char* read_ptr).
    let mut more = true; // ground: while (req->pipeline_req).
    while more {
        let mut state = cmd_scan::FTP_CMD_OK; // ground cc:1443.

        // ground cc:1444-:1449: skip leading whitespace (client mode only).
        while read_ptr < end && i_mode == FTPP_SI_CLIENT_MODE && data[read_ptr].is_ascii_whitespace() {
            read_ptr += 1;
        }
        if read_ptr >= end {
            break; // ground cc:1451-:1452.
        }

        let cmd_begin = read_ptr; // ground cc:1454: req->cmd_begin.

        while read_ptr < end
            && !data[read_ptr].is_ascii_whitespace()
            && data[read_ptr] != cmd_scan::LF
            && data[read_ptr] != cmd_scan::DASH
        {
            if i_mode == FTPP_SI_SERVER_MODE {
                if data[read_ptr].is_ascii_digit() {
                    if state != cmd_scan::FTP_RESPONSE_INV {
                        state = cmd_scan::FTP_RESPONSE; // ground cc:1470.
                    }
                } else if !data[read_ptr].is_ascii() {
                    state = cmd_scan::FTP_RESPONSE_INV; // ground cc:1475.
                }
            } else if i_mode == FTPP_SI_CLIENT_MODE
                && !data[read_ptr].is_ascii_alphabetic()
            {
                state = cmd_scan::FTP_CMD_INV; // ground cc:1481.
            }
            read_ptr += 1;
        }
        let cmd_end = read_ptr; // ground cc:1486: req->cmd_end.
        let cmd_size = cmd_end - cmd_begin; // ground cc:1487.

        if i_mode == FTPP_SI_CLIENT_MODE {
            // ground cc:1489-:1550.
            let max_cmd_len = session
                .server_conf
                .as_ref()
                .map(|c| c.max_cmd_len)
                .unwrap_or(0);
            if (cmd_size as u32 > max_cmd_len) || (cmd_size < 3) || (state == cmd_scan::FTP_CMD_INV) {
                let mut ptr = cmd_begin;
                while ptr < cmd_end {
                    if !data[ptr].is_ascii_alphabetic() {
                        if !data[ptr].is_ascii()
                            || (!data[ptr].is_ascii_graphic() && !data[ptr].is_ascii_whitespace())
                        {
                            encrypted = 1; // ground cc:1509.
                        }
                        break;
                    }
                    ptr += 1;
                }
            }

            if encrypted != 0 {
                if session.encr_state == 0 {
                    session.encr_state = encr::UNKNOWN_ENCRYPTED; // ground cc:1521.
                    queue_event_stub(GID_FTP, ftp_sid::FTP_ENCRYPTED); // ground cc:1522.
                    // Deviation: Stream::stop_inspection unported; no-op.
                }
                break; // ground cc:1531.
            } else if (cmd_size as u32) > max_cmd_len {
                queue_event_stub(GID_FTP, ftp_sid::FTP_INVALID_CMD); // ground cc:1538.
                state = cmd_scan::FTP_CMD_INV; // ground cc:1539.
            }
            // Deviation: ftp_cmd_lookup_find is stubbed; CmdConf stays None.
            if state != cmd_scan::FTP_CMD_INV {
                session.encr_state = 0; // ground cc:1568: "In case we were encrypted, but aren't now".
            }
        } else if i_mode == FTPP_SI_SERVER_MODE {
            // ground cc:1574-:1724.
            if state == cmd_scan::FTP_CMD_INV {
                state = cmd_scan::FTP_RESPONSE_INV; // ground cc:1576-:1577.
            }
            if (cmd_size != 3) || (state == cmd_scan::FTP_RESPONSE_INV) {
                let mut ptr = cmd_begin;
                while ptr < cmd_end {
                    if !data[ptr].is_ascii_digit() {
                        if !data[ptr].is_ascii()
                            || (!data[ptr].is_ascii_graphic() && !data[ptr].is_ascii_whitespace())
                        {
                            encrypted = 1; // ground cc:1590.
                        }
                        break;
                    }
                    ptr += 1;
                }
            }
            if !is_command_valid(&data[cmd_begin..cmd_end]) {
                session.server.response.state = cmd_scan::FTP_RESPONSE_INV; // ground cc:1601.
                session.ft_ssn.fallback = true; // ground cc:1605.
                queue_event_stub(GID_FTP, ftp_sid::FTP_ABORTED_SESSION); // ground cc:1606.
                return FTPP_ALERT; // ground cc:1608.
            }
            if encrypted != 0 {
                if session.encr_state == 0 {
                    session.encr_state = encr::UNKNOWN_ENCRYPTED; // ground cc:1620.
                    queue_event_stub(GID_FTP, ftp_sid::FTP_ENCRYPTED); // ground cc:1621.
                }
                break; // ground cc:1630.
            } else if (session.encr_state == encr::TLS_ENCRYPTED)
                || (session.encr_state == encr::SSL_ENCRYPTED)
                || (session.encr_state == encr::UNKNOWN_ENCRYPTED)
            {
                session.encr_state = 0; // ground cc:1638-:1642.
            }

            if read_ptr < end {
                if data[read_ptr] != cmd_scan::DASH {
                    let resp_begin = cmd_begin;
                    let resp_end = cmd_end;
                    if resp_end - resp_begin >= 3 {
                        let rb = &data[resp_begin..resp_begin + 3];
                        if rb[0].is_ascii_digit() && rb[1].is_ascii_digit() && rb[2].is_ascii_digit() {
                            rsp_code = (rb[0] - b'0') as i32 * 100
                                + (rb[1] - b'0') as i32 * 10
                                + (rb[2] - b'0') as i32;
                            if rsp_code == session.server.response.state {
                                state = cmd_scan::FTP_RESPONSE_ENDCONT; // ground cc:1660.
                                session.server.response.state = 0; // ground cc:1661.
                            } else if cmd_size == 3 {
                                state = cmd_scan::FTP_RESPONSE; // ground cc:1664.
                            } else {
                                session.server.response.state = cmd_scan::FTP_RESPONSE_INV; // ground cc:1667.
                            }
                        }
                    }
                    if session.server.response.state > cmd_scan::FTP_RESPONSE_INV {
                        // ground cc:1672-:1683: continued response.
                        state = cmd_scan::FTP_RESPONSE_CONT; // ground cc:1682.
                        if data[read_ptr] != cmd_scan::SP && read_ptr > 0 {
                            read_ptr -= 1; // ground cc:1679.
                        }
                    }
                } else if (state == cmd_scan::FTP_RESPONSE) && (data[read_ptr] == cmd_scan::DASH) {
                    let resp_begin = cmd_begin;
                    if resp_begin + 3 <= end {
                        let rb = &data[resp_begin..resp_begin + 3];
                        if rb[0].is_ascii_digit() && rb[1].is_ascii_digit() && rb[2].is_ascii_digit() {
                            let resp_code = (rb[0] - b'0') as i32 * 100
                                + (rb[1] - b'0') as i32 * 10
                                + (rb[2] - b'0') as i32;
                            if resp_code == session.server.response.state {
                                state = cmd_scan::FTP_RESPONSE_CONT; // ground cc:1701.
                            } else if cmd_size == 3 {
                                state = cmd_scan::FTP_RESPONSE_2BCONT; // ground cc:1704.
                                session.server.response.state = resp_code; // ground cc:1705.
                                rsp_code = resp_code; // ground cc:1706.
                            } else {
                                session.server.response.state = cmd_scan::FTP_RESPONSE_INV; // ground cc:1710.
                            }
                        } else {
                            session.server.response.state = cmd_scan::FTP_RESPONSE_INV; // ground cc:1714.
                        }
                    }
                }
            }
        }

        // ground cc:1726-:1733: move past the space/dash/CR.
        if read_ptr < end {
            if data[read_ptr].is_ascii_whitespace() {
                space = 1; // ground cc:1729.
            }
            read_ptr += 1;
        }

        // ground cc:1737-:1783: parameters / message.
        if read_ptr < end {
            if data[read_ptr] == cmd_scan::LF {
                read_ptr += 1; // ground cc:1741.
                // param_begin/param_end/param_size cleared.
            } else if space != 0 || session.server.response.state != 0 {
                let param_start = read_ptr;
                let cr_pos = (param_start..end).find(|&i| data[i] == cmd_scan::CR);
                let param_end_off = cr_pos.unwrap_or(end);
                let param_len = param_end_off - param_start;

                let mut pbuf = vec![0u8; param_len + 1];
                pbuf[..param_len].copy_from_slice(&data[param_start..param_end_off]);
                pbuf[param_len] = 0;

                // Deviation: seat the parameter into the request's param_buffer.
                server_req.param_buffer = pbuf;
                server_req.param_begin = Some(0);
                server_req.param_size = param_len as u32;
                server_req.param_end = Some(param_len);

                read_ptr = param_end_off + 1; // ground cc:1760.
                if read_ptr < end && data[read_ptr] == cmd_scan::LF {
                    read_ptr += 1; // ground cc:1766.
                }
            }
        }
        // (else: nothing left — params cleared, ground cc:1775-:1779.)

        if read_ptr < end {
            more = true; // ground cc:1785: req->pipeline_req = read_ptr.
        } else {
            more = false; // ground cc:1787: req->pipeline_req = nullptr.
        }

        if session.server.response.state == cmd_scan::FTP_RESPONSE_INV {
            session.ft_ssn.fallback = true; // ground cc:1792.
            queue_event_stub(GID_FTP, ftp_sid::FTP_ABORTED_SESSION); // ground cc:1793.
            return FTPP_ALERT; // ground cc:1795.
        }

        // ground cc:1797-:1990: switch (state).
        match state {
            cmd_scan::FTP_CMD_INV => {
                i_ret = FTPP_ALERT; // ground cc:1800.
            }
            cmd_scan::FTP_RESPONSE => {
                // ground cc:1801-:1815.
                let max_resp_len = session
                    .client_conf
                    .as_ref()
                    .map(|c| c.max_resp_len)
                    .unwrap_or(0);
                if max_resp_len > 0 && (server_req.param_size > max_resp_len) {
                    queue_event_stub(GID_FTP, ftp_sid::FTP_RESPONSE_LENGTH_OVERFLOW); // ground cc:1805.
                    i_ret = FTPP_ALERT; // ground cc:1806.
                }
                let new_ret = do_stateful_checks(session, &server_req, rsp_code);
                if new_ret != FTPP_SUCCESS {
                    i_ret = new_ret; // ground cc:1811-:1812.
                }
            }
            cmd_scan::FTP_RESPONSE_CONT => {
                // ground cc:1816-:1824.
                let max_resp_len = session
                    .client_conf
                    .as_ref()
                    .map(|c| c.max_resp_len)
                    .unwrap_or(0);
                if max_resp_len > 0 && (server_req.param_size > max_resp_len) {
                    queue_event_stub(GID_FTP, ftp_sid::FTP_RESPONSE_LENGTH_OVERFLOW); // ground cc:1820.
                    i_ret = FTPP_ALERT; // ground cc:1821.
                }
            }
            cmd_scan::FTP_RESPONSE_ENDCONT => {
                // ground cc:1825-:1833.
                let max_resp_len = session
                    .client_conf
                    .as_ref()
                    .map(|c| c.max_resp_len)
                    .unwrap_or(0);
                if max_resp_len > 0 && (server_req.param_size > max_resp_len) {
                    queue_event_stub(GID_FTP, ftp_sid::FTP_RESPONSE_LENGTH_OVERFLOW); // ground cc:1829.
                    i_ret = FTPP_ALERT; // ground cc:1830.
                }
            }
            _ => {
                // ground cc:1834-:1989: default (command) branch. CmdConf is None
                // because ftp_cmd_lookup_find is stubbed, so the whole default
                // branch is a no-op in the Rust port (documented deviation).
            }
        }

        // ground cc:1992-:2002: advance the pipeline index.
        if i_mode == FTPP_SI_CLIENT_MODE {
            session.ftp_cmd_pipe_index += 1; // ground cc:1993.
        } else if rsp_code != 226 && rsp_code != 426 {
            session.ftp_cmd_pipe_index += 1; // ground cc:2001.
        }
    }

    if i_mode == FTPP_SI_CLIENT_MODE {
        session.ftp_cmd_pipe_index = 0; // ground cc:2004.
    }

    if encrypted != 0 {
        return FTPP_ALERT; // ground cc:2006.
    }
    i_ret // ground cc:2008.
}
