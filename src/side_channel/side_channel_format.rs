//! `side_channel/side_channel_format.{h,cc}` — Phase 2 unit 28: the
//! side-channel text codec (SCMsgHdr ↔ text + ConnectorMsg round-trip).
//!
//! Ground identity (read-only):
//! - `side_channel_format.h`  33 L  md5 `4509cbb7dff9702da4c48c04f163b6d2`
//! - `side_channel_format.cc` 400 L md5 `e83490cbc07ddbb732070e4afef4236b`
//! - `SCMsgHdr` (side_channel.h :36-:42, packed 16 B: port u16 + sequence
//!   u16 + time_u_seconds u32 + time_seconds u64).
//!
//! Landed ground-faithful:
//! - TXT_UNIT_LEN 3 (h :28)
//! - SCMsgHdr packed struct (side_channel.h :36-:42) — the 16-byte wire
//!   header (repr(C, packed)).
//! - sc_msg_hdr_to_text (cc :35-:48): null → empty; else "port:time_seconds.
//!   time_u_seconds" (the ground stringstream face).
//! - sc_msg_data_to_text (cc :50-:67): null/empty → empty; else ",HH" per
//!   byte (uppercase hex, 2 digits, comma-separated).
//! - from_text (cc :69-:148): the reverse decode — memchr the first ',',
//!   sscanf the "port:sec.usec" header, hex-decode the ",HH" payload into a
//!   SCMsgHdr-prefixed buffer, return ConnectorMsg(buffer, data_pos, true).
//!   The 6 empty-ConnectorMsg failure arms (cc :72/:77/:82/:88/:98/:130/
//!   :144) ride 1:1.
//!
//! DEVIATIONS (CITED-DEV, documented inline):
//! - `from_text` builds the buffer as a Rust Vec<u8> (the C `new uint8_t[]`
//!   + `delete[]` ownership rides the Vec; the ConnectorMsg face copies for
//!   the soundness face — the connector.rs :68 banked deviation).
//! - The C `sscanf`/`strtoul`/`memchr` faces ride their Rust twins
//!   (str::parse / u32::from_str_radix / memchr).

use crate::framework::connector::ConnectorMsg;

/// h :28 `#define TXT_UNIT_LEN 3` — two hex digits and a terminator.
pub const TXT_UNIT_LEN: usize = 3;

/// side_channel.h :36-:42 `struct __attribute__((__packed__)) SCMsgHdr` —
/// the 16-byte packed wire header. Field order + widths mirror the C struct
/// one-for-one (port u16, sequence u16, time_u_seconds u32, time_seconds
/// u64 = 2+2+4+8 = 16 B).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C, packed)]
pub struct ScMsgHdr {
    /// h :38 `uint16_t port = 0;`
    pub port: u16,
    /// h :39 `uint16_t sequence = 0;`
    pub sequence: u16,
    /// h :40 `uint32_t time_u_seconds = 0;`
    pub time_u_seconds: u32,
    /// h :41 `uint64_t time_seconds = 0;`
    pub time_seconds: u64,
}

/// The packed wire size (cc :85/:103/:110 `sizeof(SCMsgHdr)`).
pub const SC_MSG_HDR_SIZE: usize = 16;

/// cc :35-:48 `std::string sc_msg_hdr_to_text(const SCMsgHdr* sc_hdr)` —
/// null → empty; else "port:time_seconds.time_u_seconds" (the ground
/// stringstream face, cc :44).
pub fn sc_msg_hdr_to_text(hdr: Option<&ScMsgHdr>) -> String {
    let hdr = match hdr {
        Some(h) => h,
        None => return String::new(), // cc :36-:37
    };

    // cc :44 ss << sc_hdr->port << ':' << sc_hdr->time_seconds << '.' <<
    //        sc_hdr->time_u_seconds;
    // Unaligned packed reads ride unaligned-safe copies (the repr(C,packed)
    // field faces are not &-aligned).
    let port = u16::from_le_bytes([hdr.port as u8, (hdr.port >> 8) as u8]);
    let time_seconds = {
        let base = hdr as *const ScMsgHdr as *const u8;
        // SAFETY: the SCMsgHdr buffer is 16 B; offset 8..16 is in-bounds.
        let bytes = unsafe { std::slice::from_raw_parts(base.add(8), 8) };
        u64::from_le_bytes(bytes.try_into().unwrap())
    };
    let time_u_seconds = {
        let base = hdr as *const ScMsgHdr as *const u8;
        // SAFETY: the SCMsgHdr buffer is 16 B; offset 4..8 is in-bounds.
        let bytes = unsafe { std::slice::from_raw_parts(base.add(4), 4) };
        u32::from_le_bytes(bytes.try_into().unwrap())
    };

    format!("{}:{}.{}", port, time_seconds, time_u_seconds)
}

/// cc :50-:67 `std::string sc_msg_data_to_text(const uint8_t* data,
/// uint32_t length)` — null/empty → empty; else ",HH" per byte (uppercase
/// hex, 2 digits, comma-separated, cc :62-:63).
pub fn sc_msg_data_to_text(data: Option<&[u8]>) -> String {
    let data = match data {
        Some(d) if !d.is_empty() => d,
        _ => return String::new(), // cc :51-:52
    };

    let mut out = String::new();
    for &b in data {
        // cc :62-:63 ss << ',' << setfill('0') << setw(2) << hex <<
        //             uppercase << static_cast<int>(*data_ptr++);
        out.push(',');
        out.push_str(&format!("{:02X}", b));
    }
    out
}

/// cc :69-:148 `snort::ConnectorMsg from_text(const char* str_ptr,
/// uint32_t size)` — the reverse decode. Returns the default (empty)
/// ConnectorMsg on any failure arm (cc :72/:77/:82/:88/:98/:130/:144).
pub fn from_text(str_ptr: Option<&[u8]>) -> ConnectorMsg {
    // cc :71-:72 if (!str_ptr or size == 0) return ConnectorMsg();
    let txt = match str_ptr {
        Some(t) if !t.is_empty() => t,
        _ => return ConnectorMsg::new(),
    };
    let size = txt.len();

    // cc :74 const char* txt_data_ptr = memchr(str_ptr, ',', size);
    let comma_pos = match txt.iter().position(|&b| b == b',') {
        Some(p) => p,
        None => return ConnectorMsg::new(), // cc :76-:77 no comma
    };

    // cc :79 uint32_t hdr_len = txt_data_ptr - str_ptr;
    let hdr_len = comma_pos;

    // cc :81-:82 if (hdr_len < sizeof("1:1.1") - 1) return ConnectorMsg();
    // sizeof("1:1.1") - 1 == 5 (the minimal header "p:s.u").
    if hdr_len < 5 {
        return ConnectorMsg::new();
    }

    // cc :85-:88 the terminated header buffer must fit
    // char hdr_txt[sizeof("65535:18446744073709551615.4294967295")]; (38 B)
    const HDR_TXT_MAX: usize = 38; // sizeof("65535:18446744073709551615.4294967295")
    if hdr_len >= HDR_TXT_MAX {
        return ConnectorMsg::new();
    }

    // cc :90-:91 memcpy(hdr_txt, str_ptr, hdr_len); hdr_txt[hdr_len] = '\0';
    let hdr_txt = &txt[..hdr_len];
    let hdr_str = match std::str::from_utf8(hdr_txt) {
        Ok(s) => s,
        Err(_) => return ConnectorMsg::new(),
    };

    // cc :93-:98 sscanf(hdr_txt, "%hu:%" SCNu64 ".%" SCNu32, &port, &time_seconds,
    //                  &time_u_seconds) != 3
    let mut parts = hdr_str.splitn(2, ':');
    let port_str = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("");
    let (port, time_seconds, time_u_seconds): (u16, u64, u32) = match port_str.parse::<u16>() {
        Ok(port) => {
            let mut rest_parts = rest.splitn(2, '.');
            let sec_str = rest_parts.next().unwrap_or("");
            let usec_str = rest_parts.next().unwrap_or("");
            match (sec_str.parse::<u64>(), usec_str.parse::<u32>()) {
                (Ok(time_seconds), Ok(time_u_seconds)) => (port, time_seconds, time_u_seconds),
                _ => return ConnectorMsg::new(), // cc :97-:98 sscanf != 3
            }
        }
        Err(_) => return ConnectorMsg::new(), // cc :97-:98 sscanf != 3
    };

    // cc :101 const uint32_t data_capacity = (size - hdr_len) / 2;
    let data_capacity = ((size - hdr_len) / 2) as usize;

    // cc :103-:110 new uint8_t[sizeof(SCMsgHdr) + data_capacity]();
    //                SCMsgHdr sc_hdr; sc_hdr.port/... ; memcpy(new_data, &sc_hdr, ...)
    let mut buffer = vec![0u8; SC_MSG_HDR_SIZE + data_capacity];
    // Write the SCMsgHdr fields into the buffer (little-endian, packed).
    buffer[0..2].copy_from_slice(&port.to_le_bytes()); // sc_hdr.port (cc :106)
    buffer[2..4].copy_from_slice(&0u16.to_le_bytes()); // sc_hdr.sequence = 0 (cc :109)
    buffer[4..8].copy_from_slice(&time_u_seconds.to_le_bytes()); // cc :108
    buffer[8..16].copy_from_slice(&time_seconds.to_le_bytes()); // cc :107

    // cc :112 uint32_t data_pos = sizeof(SCMsgHdr);
    let mut data_pos = SC_MSG_HDR_SIZE;
    // cc :113 const char* txt_data_end = str_ptr + size;
    let txt_data_end = size;

    // cc :115-:139 the hex-decode loop.
    let mut txt_data_ptr = comma_pos; // cc :74 the char after the header
    while txt_data_ptr < txt_data_end {
        // cc :117 char unit[TXT_UNIT_LEN] = {}; two hex digits and a terminator
        let mut unit = [0u8; TXT_UNIT_LEN];
        let mut digits = 0usize;

        // cc :120 txt_data_ptr += 1; step to the character after the comma
        txt_data_ptr += 1;

        // cc :122-:124 while (digits < sizeof(unit)-1 and txt_data_ptr < txt_data_end
        //              and isxdigit(*txt_data_ptr)) unit[digits++] = *txt_data_ptr++;
        while digits < TXT_UNIT_LEN - 1
            && txt_data_ptr < txt_data_end
            && txt[txt_data_ptr].is_ascii_hexdigit()
        {
            unit[digits] = txt[txt_data_ptr];
            digits += 1;
            txt_data_ptr += 1;
        }

        // cc :126-:131 if (digits == 0 or data_pos == sizeof(SCMsgHdr)+data_capacity
        //              or (txt_data_ptr < txt_data_end and *txt_data_ptr != ','))
        // { delete[] new_data; return ConnectorMsg(); }
        if digits == 0
            || data_pos == SC_MSG_HDR_SIZE + data_capacity
            || (txt_data_ptr < txt_data_end && txt[txt_data_ptr] != b',')
        {
            return ConnectorMsg::new();
        }

        // cc :133 new_data[data_pos++] = (uint8_t)strtoul(unit, nullptr, 16);
        let unit_str = std::str::from_utf8(&unit[..digits]).unwrap_or("0");
        let byte_val = u32::from_str_radix(unit_str, 16).unwrap_or(0) as u8;
        buffer[data_pos] = byte_val;
        data_pos += 1;

        // cc :135-:138 txt_data_ptr = memchr(txt_data_ptr, ',', txt_data_end - txt_data_ptr);
        //              if (!txt_data_ptr) break;
        // The C memchr returns the comma pointer; the loop top (cc :120)
        // steps past it. So advance to the comma (not past it) — the loop
        // top's += 1 does the stepping.
        match txt[txt_data_ptr..txt_data_end].iter().position(|&b| b == b',') {
            Some(rel) => txt_data_ptr += rel,
            None => break,
        }
    }

    // cc :141-:145 if (data_pos <= sizeof(SCMsgHdr)) { delete[]; return ConnectorMsg(); }
    if data_pos <= SC_MSG_HDR_SIZE {
        return ConnectorMsg::new();
    }

    // cc :147 return ConnectorMsg(new_data, data_pos, true);
    // The Rust ConnectorMsg face copies the bytes (the connector.rs :68
    // banked deviation — content_offset 0, the full buffer is the content).
    ConnectorMsg::from_bytes(&buffer[..data_pos], 0)
}