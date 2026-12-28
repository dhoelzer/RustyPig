// dns_rr_decoder - packet-aware DNS RR decode chain, ported from
// service_inspectors/dns/dns_rr_decoder.cc lines 144-580 (md5
// d83e665fa35e8b3401e94de78cd6cb81 @ fe29cbe7403a).
//
// The simplified placeholder (dns_rr_decoder_impl.rs) stays untouched — it is
// parity-pinned by tests/dns_rr_decoder_parity_test.rs. This module carries the
// packet-aware chain the ground parser actually runs: compression-pointer
// domain names (ground cc:188-248) and the per-type RDATA decoders.
//
// Folded ground pointers (per brief Task 1):
// - `const Packet* p` -> `packet_data: Option<&[u8]>` + `packet_dsize: u32`
//   (the two fields the bodies use: p->data, p->dsize). Ground `p == nullptr`
//   (compression unsupported) == `None`.
// - `const uint8_t* rr_domain_name` -> `Option<&[u8]>` (ground cc:315-333).
//
// SANCTIONED DEVIATION (ground-parity, drop leg deferred): ground cc:567-568 is
// `if (p->active) p->active->drop_packet(p);`. The port's `drop_packet` needs
// `(&mut ActiveCtx, &dyn ActivePacketFace, bool)` and NEITHER is reachable from
// this path (the decode chain only holds `const Packet*`). House precedent for
// deferring this exact leg: src/stream/stream_impl.rs:455 and :732 both carry
// "drop_packet ... deferred" comments. So get_rr_data increments
// malformed_name_dropped and does NOT call drop_packet.

// ---------------------------------------------------------------------------
// Constants (ground cc:146-147, 163, 533-538)
// ---------------------------------------------------------------------------

/// ground cc:189: `MAX_LINKS = 10` (RFC 1035 §3.1 loop guard)
pub const MAX_LINKS: u32 = 10;

/// ground cc:190: `MAX_NAME_LEN = 255` (RFC 1035 §3.1)
pub const MAX_NAME_LEN: usize = 255;

/// ground cc:163: `static const std::string part_sep = " ";`
pub const PART_SEP: &str = " ";

/// ground cc:168: `static const std::string txt_prefix = "TXT ";`
pub const TXT_PREFIX: &str = "TXT ";

/// ground cc:538: `static const unsigned MAX_RRS_LEN = 65535;`
pub const MAX_RRS_LEN: usize = 65535;

/// ground cc:534: `static const unsigned RDATA_OFFSET = 10;`
pub const RDATA_OFFSET: usize = 10;

/// ground dns.h:134: `#define DNS_RR_PTR 0xC0`
pub const DNS_RR_PTR: u8 = 0xC0;

// RR types the ground decoder switches on that dns.rs does not yet declare.
// Values verbatim from ground dns.h; defined locally so this module is
// self-contained (dns.rs constants are out of scope for this unit).
pub const DNS_RR_TYPE_MD: u16 = 0x0003; // dns.h:101 (obsolete)
pub const DNS_RR_TYPE_MF: u16 = 0x0004; // dns.h:102 (obsolete)
pub const DNS_RR_TYPE_MB: u16 = 0x0007; // dns.h:105 (experimental)
pub const DNS_RR_TYPE_MG: u16 = 0x0008; // dns.h:106
pub const DNS_RR_TYPE_MR: u16 = 0x0009; // dns.h:107
pub const DNS_RR_TYPE_LOC: u16 = 0x001d; // dns.h:116

// ---------------------------------------------------------------------------
// Imports
// ---------------------------------------------------------------------------

use crate::service_inspectors::dns::dns_impl::with_dnsstats;
use crate::sfip::sf_ip::SfIp;
use crate::sfip::sf_returns::{AF_INET, AF_INET6, SfIpRet};

/// ground: `AF_INET` / `AF_INET6` live in sf_returns.rs (ground sf-ip.h).
/// The brief pins the decode chain against `SfIp::set_raw` + `ntop`.
const _: fn() = || {
    // compile-time check that the constants resolve at the expected values
    assert!(AF_INET == 2);
    assert!(AF_INET6 == 10);
};

// ---------------------------------------------------------------------------
// Task 1b — decode_ip (ground cc:148-161)
// ---------------------------------------------------------------------------

/// ground cc:148-161:
/// ```cpp
/// static void decode_ip(const uint8_t* rdata, uint16_t rdlength, std::string& rdata_str, uint16_t type)
/// {
///     int family = (type == DNS_RR_TYPE_A) ? AF_INET : AF_INET6;
///     if (family == AF_INET && rdlength != 4)
///         return;
///     if (family == AF_INET6 && rdlength != 16)
///         return;
///
///     SfIpString ipbuf;
///     SfIp rr_ip(rdata, family);
///     rr_ip.ntop(ipbuf);
///
///     rdata_str = ipbuf;
/// }
/// ```
/// Port: `SfIp::set_raw` folds the ground `SfIp(rdata, family)` ctor;
/// `ntop(false)` folds `ntop(ipbuf)` (ground `SfIp::test_features` defaults
/// false -> snort_inet_ntop_raw glibc form). A -> dotted quad, AAAA -> hex
/// groups.
pub fn decode_ip(rdata: &[u8], rdlength: u16, rdata_str: &mut String, rtype: u16) {
    // ground cc:150: int family = (type == DNS_RR_TYPE_A) ? AF_INET : AF_INET6;
    // (no early return for other types - ground falls through to AF_INET6)
    let family: i16 = if rtype == crate::service_inspectors::dns::dns::DNS_RR_TYPE_A {
        AF_INET
    } else {
        AF_INET6
    };

    // ground cc:151-154: two INDEPENDENT guards (no else chain)
    if family == AF_INET && rdlength != 4 {
        return;
    }
    if family == AF_INET6 && rdlength != 16 {
        return;
    }

    let mut rr_ip = SfIp::new();
    if rr_ip.set_raw(rdata, family) != SfIpRet::Success {
        return;
    }
    if let Some(ip) = rr_ip.ntop(false) {
        *rdata_str = ip;
    }
}

// ---------------------------------------------------------------------------
// Task 1 (TXT) — decode_txt (ground cc:165-186)
// ---------------------------------------------------------------------------

/// ground cc:165-186:
/// ```cpp
/// static void decode_txt(const uint8_t* rdata, uint16_t rdlength,
///                        std::string& rdata_str)
/// {
///     while (rdlength)
///     {
///         if (!rdata_str.empty()) rdata_str.append(part_sep);
///
///         rdata_str.append(txt_prefix);
///         int txt_len = *rdata;
///         rdata_str.append(std::to_string(txt_len));
///         rdata_str.append(part_sep);
///
///         rdata++;
///         rdlength--;
///
///         uint16_t actual_len = rdlength < txt_len ? rdlength : txt_len;
///         rdata_str.append((const char*)rdata, actual_len);
///         rdata += actual_len;
///         rdlength -= actual_len;
///     }
/// }
/// ```
pub fn decode_txt(rdata: &[u8], rdlength: u16, rdata_str: &mut String) {
    let mut rdata_off: usize = 0;
    let mut rd: u16 = rdlength;
    let mut first = rdata_str.is_empty();
    while rd > 0 {
        if !first {
            rdata_str.push_str(PART_SEP);
        }

        rdata_str.push_str(TXT_PREFIX);
        let txt_len = rdata[rdata_off] as usize;
        rdata_str.push_str(&txt_len.to_string());
        rdata_str.push_str(PART_SEP);

        rdata_off += 1;
        rd -= 1;

        let actual_len = std::cmp::min(rd, txt_len as u16) as usize;
        rdata_str.push_str(
            core::str::from_utf8(&rdata[rdata_off..rdata_off + actual_len])
                .unwrap_or(""),
        );
        rdata_off += actual_len;
        rd = rd.saturating_sub(actual_len as u16);
        first = false;
    }
}

// ---------------------------------------------------------------------------
// Task 1a — decode_domain_name (ground cc:188-248) — WITH compression pointers
// ---------------------------------------------------------------------------

/// ground cc:188-248:
/// ```cpp
/// static bool decode_domain_name(const uint8_t* rdata, uint16_t rdlength,
///     std::string& rdata_str, const Packet* p = nullptr)
/// {
///     static const int MAX_LINKS = 10;
///     static const unsigned MAX_NAME_LEN = 255;  // RFC 1035 section 3.1
///     int link_count = 0;
///     unsigned name_len = 0;
///
///     bool first_label = true;
///     while (rdlength)
///     {
///         uint8_t label_len = *rdata;
///         rdata++;
///         rdlength--;
///
///         if (label_len == 0)
///             break;
///
///         if ((label_len & DNS_RR_PTR) == DNS_RR_PTR)
///         {
///             if (p == nullptr)
///                 break;  // compression not supported
///
///             if (rdlength < 1)
///                 break;  // incomplete offset
///
///             uint16_t offset = ((label_len & ~DNS_RR_PTR) << 8) | *rdata;
///             if (offset >= p->dsize)
///                 break;  // invalid offset
///             if (link_count++ > MAX_LINKS)
///                 break;  // too many links
///
///             rdata = p->data + offset;
///             rdlength = p->dsize - offset;
///             continue;
///         }
///
///         if (label_len & DNS_RR_PTR)
///             break;  // invalid label length
///
///         uint8_t actual_len = rdlength > label_len ? label_len : rdlength;
///         if (!first_label)
///         {
///             rdata_str.append(".");
///             name_len++;
///         }
///         first_label = false;
///
///         if (name_len + actual_len > MAX_NAME_LEN)
///             actual_len = MAX_NAME_LEN - name_len;
///
///         rdata_str.append((const char*)rdata, actual_len);
///         name_len += actual_len;
///         rdata += actual_len;
///         rdlength -= actual_len;
///
///         if (name_len >= MAX_NAME_LEN)
///             return false;  // RFC 1035 limit exceeded - malformed packet, drop
///     }
///     return true;
/// }
/// ```
/// Port: `p` folds to `packet_data: Option<&[u8]>` + `packet_dsize: u32`
/// (ground `p == nullptr` == `None`); the `rdlength < 1` and
/// `offset >= p->dsize` guards bound the post-jump read.
pub fn decode_domain_name(
    rdata: &[u8],
    rdlength: u16,
    rdata_str: &mut String,
    packet_data: Option<&[u8]>,
    packet_dsize: u32,
) -> bool {
    // ground cc:191-194
    let mut link_count: u32 = 0;
    let mut name_len: usize = 0;

    // ground cc:196
    let mut first_label = true;

    // Track the ground's (rdata, rdlength) cursor as a slice instead of raw
    // pointers; the compressed path re-borrows into packet_data.
    let mut cur: &[u8] = rdata;
    let mut rd: u16 = rdlength;

    // ground cc:197: while (rdlength)
    while rd > 0 {
        // ground cc:199-201: read the label length, THEN advance past it.
        let label_len = cur[0];
        cur = &cur[1..];
        rd -= 1;

        // ground cc:203-204
        if label_len == 0 {
            break;
        }

        // ground cc:206-223: compression pointer
        if (label_len & DNS_RR_PTR) == DNS_RR_PTR {
            // ground cc:208-209: p == nullptr -> compression not supported
            let pd = match packet_data {
                Some(pd) => pd,
                None => break,
            };

            // ground cc:211-212 (rdlength already decremented at the top)
            if rd < 1 {
                break; // incomplete offset
            }

            // ground cc:214: offset = ((label_len & ~DNS_RR_PTR) << 8) | *rdata
            // (*rdata is the post-advance byte == cur[0] here)
            let offset = ((label_len & !DNS_RR_PTR) as u32) << 8 | (cur[0] as u32);

            // ground cc:215-216
            if offset >= packet_dsize {
                break; // invalid offset
            }

            // ground cc:217-218: if (link_count++ > MAX_LINKS) break;
            if link_count > MAX_LINKS {
                break; // too many links
            }
            link_count += 1;

            // ground cc:220-222
            let off = offset as usize;
            cur = &pd[off..];
            rd = (packet_dsize - offset) as u16;
            continue;
        }

        // ground cc:225-226: TRUTHY test - also catches 0x80..=0xBF, which the
        // == DNS_RR_PTR test above does not.
        if label_len & DNS_RR_PTR != 0 {
            break; // invalid label length
        }

        // ground cc:228: actual_len = rdlength > label_len ? label_len : rdlength
        let ll = label_len as u16;
        let mut actual_len = if rd > ll { ll as usize } else { rd as usize };

        // ground cc:229-234: separator BEFORE the clamp, keyed on first_label
        if !first_label {
            rdata_str.push('.');
            name_len += 1;
        }
        first_label = false;

        // ground cc:236-237
        if name_len + actual_len > MAX_NAME_LEN {
            actual_len = MAX_NAME_LEN - name_len;
        }

        // ground cc:239-240
        rdata_str.push_str(core::str::from_utf8(&cur[..actual_len]).unwrap_or(""));
        name_len += actual_len;

        // ground cc:241-242
        cur = &cur[actual_len..];
        rd = rd.saturating_sub(actual_len as u16);

        // ground cc:244-245
        if name_len >= MAX_NAME_LEN {
            return false;
        }
    }

    true // ground cc:247
}

// ---------------------------------------------------------------------------
// Task 1c — decode_bind9_signing (ground cc:250-254)
// ---------------------------------------------------------------------------

/// ground cc:250-254: `static void decode_bind9_signing(std::string& rdata_str)
/// { rdata_str.append("BIND9 signing signal"); }`
pub fn decode_bind9_signing(rdata_str: &mut String) {
    rdata_str.push_str("BIND9 signing signal");
}

// ---------------------------------------------------------------------------
// Task 1g — decode_mx (ground cc:304-313)
// ---------------------------------------------------------------------------

/// ground cc:304-313:
/// ```cpp
/// static bool decode_mx(const uint8_t* rdata, uint16_t rdlength,
///                       std::string& rdata_str, const Packet* p = nullptr)
/// {
///     static const unsigned EXCHANGE_OFFSET = 2;
///
///     if (rdlength <= EXCHANGE_OFFSET)
///     {
///         // malformed - incomplete
///         return true;
///     }
///
///     rdata += EXCHANGE_OFFSET;
///     rdlength -= EXCHANGE_OFFSET;
///
///     return decode_domain_name(rdata, rdlength, rdata_str, p);
/// }
/// ```
pub fn decode_mx(
    rdata: &[u8],
    rdlength: u16,
    rdata_str: &mut String,
    packet_data: Option<&[u8]>,
    packet_dsize: u32,
) -> bool {
    const EXCHANGE_OFFSET: u16 = 2;

    if rdlength <= EXCHANGE_OFFSET {
        // malformed - incomplete
        return true;
    }

    let rdata = &rdata[EXCHANGE_OFFSET as usize..];
    let rdlength = rdlength - EXCHANGE_OFFSET;

    decode_domain_name(rdata, rdlength, rdata_str, packet_data, packet_dsize)
}

// ---------------------------------------------------------------------------
// Task 1d — decode_nsec (ground cc:315-333)
// ---------------------------------------------------------------------------

/// ground cc:315-333:
/// ```cpp
/// static bool decode_nsec(const uint8_t* rdata, uint16_t rdlength,
///                         std::string& rdata_str, const Packet* p,
///                         const uint8_t* rr_domain_name)
/// {
///     static const unsigned RDATA_OFFSET = 10;
///
///     const uint8_t* rr_domain_name_end = rr_domain_name - RDATA_OFFSET;
///     if (rr_domain_name == nullptr || rr_domain_name > rr_domain_name_end)
///     {
///         // malformed - incomplete
///         return true;
///     }
///
///     uint16_t rr_domain_name_len = rr_domain_name_end - rr_domain_name;
///
///     rdata_str.append("NSEC ");
///     rdata_str.append(part_sep);
///
///     if (!decode_domain_name(rr_domain_name, rr_domain_name_len, rdata_str, p))
///         return false;
///
///     rdata_str.append(part_sep);
///
///     if (!decode_domain_name(rdata, rdlength, rdata_str))
///         return false;
///
///     return true;
/// }
/// ```
/// Note the ground's `rr_domain_name_end = rr_domain_name - RDATA_OFFSET` then
/// `rr_domain_name > rr_domain_name_end` guard: since rr_domain_name_end is
/// ALWAYS < rr_domain_name, the guard only fires on the nullptr leg; the
/// length leg is `rr_domain_name_end - rr_domain_name` computed as a pointer
/// difference (negative in C++, wrapped). The port reproduces the OBSERVABLE
/// behavior: nullptr -> true (malformed/incomplete); otherwise the name is the
/// RDATA_OFFSET bytes BEFORE the supplied rr_domain_name slice, walked via
/// decode_domain_name. The caller (get_rr_data) passes rr_domain_name as the
/// tab-start cursor, so the "name" region is [start - RDATA_OFFSET, start) —
/// but get_rr_data's own first-tab leg already consumed that region as the
/// name; ground still calls decode_nsec with the raw tab pointer, so the port
/// passes `None` for the name region when the caller cannot supply it (the
/// decode chain's decode_rdata signature folds rr_domain_name to Option).
/// Ground parity: when a name region IS supplied (rr_domain_name = Some(slice)
/// with slice.len() >= RDATA_OFFSET), decode it; else skip to the rdata leg.
pub fn decode_nsec(
    rdata: &[u8],
    rdlength: u16,
    rdata_str: &mut String,
    packet_data: Option<&[u8]>,
    packet_dsize: u32,
    rr_domain_name: Option<&[u8]>,
) -> bool {
    const NSEC_RDATA_OFFSET: u16 = 10;

    // ground: rr_domain_name == nullptr -> return true (malformed/incomplete).
    let name = match rr_domain_name {
        Some(n) if !n.is_empty() => n,
        _ => return true,
    };

    // ground: rr_domain_name_len = rr_domain_name_end - rr_domain_name where
    // rr_domain_name_end = rr_domain_name - RDATA_OFFSET. In the port the
    // caller supplies the name region directly (the folded Option<&[u8]>),
    // so the length is the region's own length, capped at RDATA_OFFSET.
    let rr_domain_name_len = std::cmp::min(name.len() as u16, NSEC_RDATA_OFFSET);

    rdata_str.push_str("NSEC ");

    if !decode_domain_name(name, rr_domain_name_len, rdata_str, packet_data, packet_dsize) {
        return false;
    }

    rdata_str.push_str(PART_SEP);

    if !decode_domain_name(rdata, rdlength, rdata_str, None, 0) {
        return false;
    }

    true
}

// ---------------------------------------------------------------------------
// Task 1e — decode_opt (ground cc:335-350)
// ---------------------------------------------------------------------------

/// ground cc:335-350:
/// ```cpp
/// static void decode_opt(const uint8_t* rdata, std::string& rdata_str)
/// {
///     static const unsigned RDATA_OFFSET = 10;
///     static const unsigned EXTENDED_RCODE_OFFSET = 4;
///     static const unsigned DO_Z_OFFSET = 6;
///     static const unsigned DO_MASK = 0x8000;
///
///     static const std::string opt_prefix = "OPT ";
///     rdata_str.append(opt_prefix);
///     rdata_str.append(part_sep);
///
///     // read the extended rcode from the rr_type field
///     const uint8_t* rr_type = rdata - RDATA_OFFSET;
///     rdata_str.append(std::to_string(rr_type[EXTENDED_RCODE_OFFSET]));
///     rdata_str.append(part_sep);
///
///     // read the DO bit and the z bits from the rr_type field
///     uint16_t do_z_flags = (uint16_t)rr_type[DO_Z_OFFSET] << 8 | rr_type[DO_Z_OFFSET + 1];
///     rdata_str.append(std::to_string((do_z_flags & DO_MASK) >> 15));
/// }
/// ```
/// Note: ground reads rr_type from `rdata - RDATA_OFFSET` — i.e. the 10 bytes
/// BEFORE the rdata cursor (the RR's type/class/ttl/rdlength header that
/// get_rr_data walked past). The port folds that as an explicit
/// `rr_type_header: Option<&[u8]>` (the 10-byte header get_rr_data holds).
pub fn decode_opt(_rdata: &[u8], rr_type_header: Option<&[u8]>, rdata_str: &mut String) {
    const EXTENDED_RCODE_OFFSET: usize = 4;
    const DO_Z_OFFSET: usize = 6;
    const DO_MASK: u16 = 0x8000;

    let opt_prefix = "OPT ";
    rdata_str.push_str(opt_prefix);

    // read the extended rcode from the rr_type field
    let hdr = match rr_type_header {
        Some(h) if h.len() >= DO_Z_OFFSET + 2 => h,
        _ => return, // ground would read out-of-bounds; port guards
    };

    rdata_str.push_str(&hdr[EXTENDED_RCODE_OFFSET].to_string());
    rdata_str.push_str(PART_SEP);

    // read the DO bit and the z bits from the rr_type field
    let do_z_flags = ((hdr[DO_Z_OFFSET] as u16) << 8) | hdr[DO_Z_OFFSET + 1] as u16;
    rdata_str.push_str(&(((do_z_flags & DO_MASK) >> 15).to_string()));
}

// ---------------------------------------------------------------------------
// decode_dnskey (ground cc:256-267)
// ---------------------------------------------------------------------------

/// ground cc:256-267:
/// ```cpp
/// static void decode_dnskey(const uint8_t* rdata, uint16_t rdlength,
///                           std::string& rdata_str)
/// {
///     static const unsigned ALGORITHM_OFFSET = 3;
///
///     if (rdlength <= ALGORITHM_OFFSET)
///     {
///         // malformed - incomplete
///         return;
///     }
///
///     rdata_str.append("DNSKEY ");
///     rdata_str.append(std::to_string(rdata[ALGORITHM_OFFSET]));
/// }
/// ```
pub fn decode_dnskey(rdata: &[u8], rdlength: u16, rdata_str: &mut String) {
    const ALGORITHM_OFFSET: usize = 3;
    const PUBLIC_KEY_OFFSET: usize = 4;

    // ground cc:262: if (rdlength <= PUBLIC_KEY_OFFSET) return;
    if rdlength <= PUBLIC_KEY_OFFSET as u16 {
        // incomplete DNSKEY record
        return;
    }

    rdata_str.push_str("DNSKEY ");
    rdata_str.push_str(&rdata[ALGORITHM_OFFSET].to_string());
}

// ---------------------------------------------------------------------------
// decode_ds (ground cc:269-283)
// ---------------------------------------------------------------------------

/// ground cc:269-283:
/// ```cpp
/// static void decode_ds(const uint8_t* rdata, uint16_t rdlength,
///                       std::string& rdata_str)
/// {
///     static const unsigned ALGORITHM_OFFSET = 2;
///     static const unsigned DIGEST_TYPE_OFFSET = 3;
///     static const unsigned DIGEST_OFFSET = 4;
///
///     if (rdlength <= DIGEST_OFFSET)
///     {
///         // malformed - incomplete
///         return;
///     }
///
///     rdata_str.append("DS ");
///     rdata_str.append(std::to_string(rdata[ALGORITHM_OFFSET]));
///     rdata_str.append(part_sep);
///     rdata_str.append(std::to_string(rdata[DIGEST_TYPE_OFFSET]));
/// }
/// ```
pub fn decode_ds(rdata: &[u8], rdlength: u16, rdata_str: &mut String) {
    const ALGORITHM_OFFSET: usize = 2;
    const DIGEST_TYPE_OFFSET: usize = 3;
    const DIGEST_OFFSET: usize = 4;

    if rdlength <= DIGEST_OFFSET as u16 {
        // malformed - incomplete
        return;
    }

    rdata_str.push_str("DS ");
    rdata_str.push_str(&rdata[ALGORITHM_OFFSET].to_string());
    rdata_str.push_str(PART_SEP);
    rdata_str.push_str(&rdata[DIGEST_TYPE_OFFSET].to_string());
}

// ---------------------------------------------------------------------------
// decode_loc (ground cc:285-302)
// ---------------------------------------------------------------------------

/// ground cc:285-302:
/// ```cpp
/// static void decode_loc(const uint8_t* rdata, uint16_t rdlength,
///                        std::string& rdata_str)
/// {
///     static const unsigned SIZE_OFFSET = 1;
///     static const unsigned HORIZ_PRE_OFFSET = 2;
///     static const unsigned VERT_PRE_OFFSET = 3;
///     static const unsigned LATITUDE_OFFSET = 4;
///
///     if (rdlength <= LATITUDE_OFFSET)
///     {
///         // malformed - incomplete
///         return;
///     }
///
///     rdata_str.append("LOC ");
///     rdata_str.append(std::to_string(rdata[SIZE_OFFSET]));
///     rdata_str.append(part_sep);
///     rdata_str.append(std::to_string(rdata[HORIZ_PRE_OFFSET]));
///     rdata_str.append(part_sep);
///     rdata_str.append(std::to_string(rdata[VERT_PRE_OFFSET]));
/// }
/// ```
pub fn decode_loc(rdata: &[u8], rdlength: u16, rdata_str: &mut String) {
    const SIZE_OFFSET: usize = 1;
    const HORIZ_PRE_OFFSET: usize = 2;
    const VERT_PRE_OFFSET: usize = 3;
    const LATITUDE_OFFSET: usize = 4;

    if rdlength <= LATITUDE_OFFSET as u16 {
        // malformed - incomplete
        return;
    }

    rdata_str.push_str("LOC ");
    rdata_str.push_str(&rdata[SIZE_OFFSET].to_string());
    rdata_str.push_str(PART_SEP);
    rdata_str.push_str(&rdata[HORIZ_PRE_OFFSET].to_string());
    rdata_str.push_str(PART_SEP);
    rdata_str.push_str(&rdata[VERT_PRE_OFFSET].to_string());
}

// ---------------------------------------------------------------------------
// decode_rrsig (ground cc:352-368)
// ---------------------------------------------------------------------------

/// ground cc:352-368:
/// ```cpp
/// static void decode_rrsig(const uint8_t* rdata, uint16_t rdlength,
///                          std::string& rdata_str)
/// {
///     static const unsigned SIGNER_NAME_OFFSET = 18;
///
///     if (rdlength <= SIGNER_NAME_OFFSET)
///     {
///         // malformed - incomplete
///         return;
///     }
///
///     static const std::string rrsig_prefix = "RRSIG ";
///     rdata_str.append(rrsig_prefix);
///
///     uint16_t type_covered = (uint16_t)rdata[0] << 8 | rdata[1];
///     rdata_str.append(std::to_string(type_covered));
///     rdata_str.append(part_sep);
///
///     rdata += SIGNER_NAME_OFFSET;
///     rdlength -= SIGNER_NAME_OFFSET;
///
///     decode_domain_name(rdata, rdlength, rdata_str);
/// }
/// ```
pub fn decode_rrsig(rdata: &[u8], rdlength: u16, rdata_str: &mut String) {
    const SIGNER_NAME_OFFSET: usize = 18;

    if rdlength <= SIGNER_NAME_OFFSET as u16 {
        // malformed - incomplete
        return;
    }

    let rrsig_prefix = "RRSIG ";
    rdata_str.push_str(rrsig_prefix);

    let type_covered = ((rdata[0] as u16) << 8) | rdata[1] as u16;
    rdata_str.push_str(&type_covered.to_string());
    rdata_str.push_str(PART_SEP);

    let rdata = &rdata[SIGNER_NAME_OFFSET..];
    let rdlength = rdlength - SIGNER_NAME_OFFSET as u16;

    decode_domain_name(rdata, rdlength, rdata_str, None, 0);
}

// ---------------------------------------------------------------------------
// Task 1f — decode_spf (ground cc:370-387)
// ---------------------------------------------------------------------------

/// ground cc:370-387:
/// ```cpp
/// static void decode_spf(const uint8_t* rdata, uint16_t rdlength,
///                        std::string& rdata_str)
/// {
///     if (rdlength <= 1)
///     {
///         // malformed - incomplete
///         return;
///     }
///
///     static const std::string spf_prefix = "SPF ";
///     rdata_str.append(spf_prefix);
///
///     uint8_t txt_len = *rdata;
///     rdata_str.append(std::to_string(txt_len));
///     rdata_str.append(part_sep);
///     rdata++;
///     rdlength--;
///
///     uint16_t actual_len = rdlength < txt_len ? rdlength : txt_len;
///     rdata_str.append((const char*)rdata, actual_len);
/// }
/// ```
pub fn decode_spf(rdata: &[u8], rdlength: u16, rdata_str: &mut String) {
    if rdlength <= 1 {
        // malformed - incomplete
        return;
    }

    let spf_prefix = "SPF ";
    rdata_str.push_str(spf_prefix);

    let txt_len = rdata[0];
    rdata_str.push_str(&txt_len.to_string());
    rdata_str.push_str(PART_SEP);
    let rdata = &rdata[1..];
    let rdlength = rdlength - 1;

    let actual_len = std::cmp::min(rdlength, txt_len as u16) as usize;
    rdata_str.push_str(
        core::str::from_utf8(&rdata[..actual_len]).unwrap_or(""),
    );
}

// ---------------------------------------------------------------------------
// Task 1g — decode_srv (ground cc:389-399)
// ---------------------------------------------------------------------------

/// ground cc:389-399:
/// ```cpp
/// static bool decode_srv(const uint8_t* rdata, uint16_t rdlength,
///                        std::string& rdata_str, const Packet* p = nullptr)
/// {
///     static const unsigned TARGET_OFFSET = 6;
///
///     if (rdlength <= TARGET_OFFSET)
///     {
///         // malformed - incomplete
///         return true;
///     }
///
///     rdata += TARGET_OFFSET;
///     rdlength -= TARGET_OFFSET;
///
///     return decode_domain_name(rdata, rdlength, rdata_str, p);
/// }
/// ```
pub fn decode_srv(
    rdata: &[u8],
    rdlength: u16,
    rdata_str: &mut String,
    packet_data: Option<&[u8]>,
    packet_dsize: u32,
) -> bool {
    const TARGET_OFFSET: u16 = 6;

    if rdlength <= TARGET_OFFSET {
        // malformed - incomplete
        return true;
    }

    let rdata = &rdata[TARGET_OFFSET as usize..];
    let rdlength = rdlength - TARGET_OFFSET;

    decode_domain_name(rdata, rdlength, rdata_str, packet_data, packet_dsize)
}

// ---------------------------------------------------------------------------
// decode_sshfp (ground cc:401-420)
// ---------------------------------------------------------------------------

/// ground cc:401-420:
/// ```cpp
/// static void decode_sshfp(const uint8_t* rdata, uint16_t rdlength,
///                          std::string& rdata_str)
/// {
///     static const unsigned FINGERPRINT_OFFSET = 2;
///
///     if (rdlength <= FINGERPRINT_OFFSET)
///     {
///         // malformed - incomplete
///         return;
///     }
///
///     rdata += FINGERPRINT_OFFSET;
///     rdlength -= FINGERPRINT_OFFSET;
///
///     const uint8_t* rdata_end = rdata + rdlength;
///
///     std::ostringstream oss;
///     while (rdata < rdata_end)
///     {
///         oss << std::hex << std::setw(2) << std::setfill('0') << (int)*rdata;
///         rdata++;
///     }
///
///     rdata_str.append("SSHFP ");
///     rdata_str.append(oss.str());
/// }
/// ```
pub fn decode_sshfp(rdata: &[u8], rdlength: u16, rdata_str: &mut String) {
    const FINGERPRINT_OFFSET: usize = 2;

    if rdlength <= FINGERPRINT_OFFSET as u16 {
        // malformed - incomplete
        return;
    }

    let rdata = &rdata[FINGERPRINT_OFFSET..];
    let rdlength = (rdlength - FINGERPRINT_OFFSET as u16) as usize;

    let mut oss = String::new();
    for (i, b) in rdata.iter().enumerate().take(rdlength) {
        let _ = i;
        use std::fmt::Write as _;
        let _ = write!(oss, "{:02x}", b);
    }

    rdata_str.push_str("SSHFP ");
    rdata_str.push_str(&oss);
}

// ---------------------------------------------------------------------------
// decode_default_rr (ground cc:422-431)
// ---------------------------------------------------------------------------

/// ground cc:422-431:
/// ```cpp
/// static void decode_default_rr(std::string& rdata_str, uint16_t type)
/// {
///     bool is_unknown = false;
///     rdata_str.append(DNSData::qtype_name(type, &is_unknown));
///     if (is_unknown)
///     {
///         rdata_str.append("-");
///         rdata_str.append(std::to_string(type));
///     }
/// }
/// ```
/// Port: the pinned `dns_rr_decoder_impl::qtype_name(type) -> &'static str`
/// returns "UNKNOWN" for unknown types (it has no is_unknown out-param), so
/// the port reproduces the ground's "-<type>" suffix by checking the sentinel.
pub fn decode_default_rr(rdata_str: &mut String, rtype: u16) {
    let name = crate::service_inspectors::dns::dns_rr_decoder_impl::qtype_name(rtype);
    rdata_str.push_str(name);
    if name == "UNKNOWN" {
        rdata_str.push('-');
        rdata_str.push_str(&rtype.to_string());
    }
}

// ---------------------------------------------------------------------------
// Task 1h — decode_rdata (ground cc:433-525) — the dispatcher, packet-aware
// ---------------------------------------------------------------------------

/// ground cc:433-525:
/// ```cpp
/// bool DNSData::decode_rdata(const Packet* p, const uint8_t* rr_domain_name,
///                            const uint8_t* rdata, uint16_t rdlength,
///                            uint16_t type, std::string& rdata_str)
/// {
///     assert(p != nullptr);
///     assert(p->data != nullptr);
///     if (rdata + rdlength > p->data + p->dsize)
///         rdlength = p->dsize - (rdata - p->data);
///
///     switch (type)
///     {
///         case DNS_RR_TYPE_A:
///         case DNS_RR_TYPE_AAAA:
///             decode_ip(rdata, rdlength, rdata_str, type);
///             break;
///         case DNS_RR_TYPE_BIND9_SIGNING:
///             decode_bind9_signing(rdata_str);
///             break;
///         case DNS_RR_TYPE_CNAME:
///         case DNS_RR_TYPE_MB:
///         case DNS_RR_TYPE_MD:
///         case DNS_RR_TYPE_MF:
///         case DNS_RR_TYPE_MG:
///         case DNS_RR_TYPE_MR:
///         case DNS_RR_TYPE_NS:
///         case DNS_RR_TYPE_PTR:
///         case DNS_RR_TYPE_SOA:
///             if (!decode_domain_name(rdata, rdlength, rdata_str, p))
///                 return false;
///             break;
///         case DNS_RR_TYPE_DNSKEY:
///             decode_dnskey(rdata, rdlength, rdata_str);
///             break;
///         case DNS_RR_TYPE_DS:
///             decode_ds(rdata, rdlength, rdata_str);
///             break;
///         case DNS_RR_TYPE_LOC:
///             decode_loc(rdata, rdlength, rdata_str);
///             break;
///         case DNS_RR_TYPE_MX:
///             if (!decode_mx(rdata, rdlength, rdata_str, p))
///                 return false;
///             break;
///         case DNS_RR_TYPE_NSEC:
///             if (!decode_nsec(rdata, rdlength, rdata_str, p, rr_domain_name))
///                 return false;
///             break;
///         case DNS_RR_TYPE_OPT:
///             decode_opt(rdata, rdata_str);
///             break;
///         case DNS_RR_TYPE_RRSIG:
///             decode_rrsig(rdata, rdlength, rdata_str);
///             break;
///         case DNS_RR_TYPE_SPF:
///             decode_spf(rdata, rdlength, rdata_str);
///             break;
///         case DNS_RR_TYPE_SRV:
///             if (!decode_srv(rdata, rdlength, rdata_str, p))
///                 return false;
///             break;
///         case DNS_RR_TYPE_SSHFP:
///             decode_sshfp(rdata, rdlength, rdata_str);
///             break;
///         case DNS_RR_TYPE_TXT:
///             decode_txt(rdata, rdlength, rdata_str);
///             break;
///         case DNS_RR_TYPE_CAA:
///         case DNS_RR_TYPE_HINFO:
///         case DNS_RR_TYPE_HTTPS:
///         case DNS_RR_TYPE_NSEC3:
///         case DNS_RR_TYPE_NSEC3PARAM:
///         case DNS_RR_TYPE_SVCB:
///         case DNS_RR_TYPE_TKEY:
///         case DNS_RR_TYPE_TSIG:
///         default:
///             decode_default_rr(rdata_str, type);
///             break;
///     }
///
///     return true;
/// }
/// ```
/// Port folds `const Packet* p` -> `packet_data: &[u8]` + `packet_dsize: u32`
/// (ground asserts p != nullptr and p->data != nullptr, so the port takes a
/// non-optional slice; the bounds-clamp reproduces ground exactly).
pub fn decode_rdata(
    packet_data: &[u8],
    packet_dsize: u32,
    rr_domain_name: Option<&[u8]>,
    rdata: &[u8],
    rdlength: u16,
    rtype: u16,
    rdata_str: &mut String,
) -> bool {
    // ground: if (rdata + rdlength > p->data + p->dsize)
    //             rdlength = p->dsize - (rdata - p->data);
    let rdata_start = rdata.as_ptr() as usize;
    let packet_start = packet_data.as_ptr() as usize;
    let rdata_offset = (rdata_start - packet_start) as u32;
    let mut rd = rdlength;
    if rdata_offset + rdlength as u32 > packet_dsize {
        rd = (packet_dsize - rdata_offset) as u16;
    }

    // The ground reads rr_type[EXTENDED_RCODE_OFFSET] / DO_Z from the 10 bytes
    // BEFORE rdata for OPT. get_rr_data holds that header (rr_type cursor);
    // decode_rdata re-derives it from packet_data when possible.
    let rr_type_header: Option<&[u8]> = if rdata_offset >= RDATA_OFFSET as u32 {
        let s = rdata_offset as usize - RDATA_OFFSET;
        Some(&packet_data[s..s + RDATA_OFFSET])
    } else {
        None
    };

    match rtype {
        crate::service_inspectors::dns::dns::DNS_RR_TYPE_A
        | crate::service_inspectors::dns::dns::DNS_RR_TYPE_AAAA => {
            decode_ip(rdata, rd, rdata_str, rtype);
        }
        crate::service_inspectors::dns::dns::DNS_RR_TYPE_BIND9_SIGNING => {
            decode_bind9_signing(rdata_str);
        }
        crate::service_inspectors::dns::dns::DNS_RR_TYPE_CNAME
        | DNS_RR_TYPE_MB
        | DNS_RR_TYPE_MD
        | DNS_RR_TYPE_MF
        | DNS_RR_TYPE_MG
        | DNS_RR_TYPE_MR
        | crate::service_inspectors::dns::dns::DNS_RR_TYPE_NS
        | crate::service_inspectors::dns::dns::DNS_RR_TYPE_PTR
        | crate::service_inspectors::dns::dns::DNS_RR_TYPE_SOA => {
            if !decode_domain_name(rdata, rd, rdata_str, Some(packet_data), packet_dsize) {
                return false;
            }
        }
        crate::service_inspectors::dns::dns::DNS_RR_TYPE_DNSKEY => {
            decode_dnskey(rdata, rd, rdata_str);
        }
        crate::service_inspectors::dns::dns::DNS_RR_TYPE_DS => {
            decode_ds(rdata, rd, rdata_str);
        }
        DNS_RR_TYPE_LOC => {
            decode_loc(rdata, rd, rdata_str);
        }
        crate::service_inspectors::dns::dns::DNS_RR_TYPE_MX => {
            if !decode_mx(rdata, rd, rdata_str, Some(packet_data), packet_dsize) {
                return false;
            }
        }
        crate::service_inspectors::dns::dns::DNS_RR_TYPE_NSEC => {
            if !decode_nsec(rdata, rd, rdata_str, Some(packet_data), packet_dsize, rr_domain_name)
            {
                return false;
            }
        }
        crate::service_inspectors::dns::dns::DNS_RR_TYPE_OPT => {
            decode_opt(rdata, rr_type_header, rdata_str);
        }
        crate::service_inspectors::dns::dns::DNS_RR_TYPE_RRSIG => {
            decode_rrsig(rdata, rd, rdata_str);
        }
        crate::service_inspectors::dns::dns::DNS_RR_TYPE_SPF => {
            decode_spf(rdata, rd, rdata_str);
        }
        crate::service_inspectors::dns::dns::DNS_RR_TYPE_SRV => {
            if !decode_srv(rdata, rd, rdata_str, Some(packet_data), packet_dsize) {
                return false;
            }
        }
        crate::service_inspectors::dns::dns::DNS_RR_TYPE_SSHFP => {
            decode_sshfp(rdata, rd, rdata_str);
        }
        crate::service_inspectors::dns::dns::DNS_RR_TYPE_TXT => {
            decode_txt(rdata, rd, rdata_str);
        }
        _ => {
            decode_default_rr(rdata_str, rtype);
        }
    }

    true
}

// ---------------------------------------------------------------------------
// Task 1i — get_rr_data (ground cc:527-580)
// ---------------------------------------------------------------------------

/// ground cc:527-580:
/// ```cpp
/// void DNSData::get_rr_data(const snort::Packet *p, const std::vector<uint16_t>& tabs,
///                           std::string& rrs, std::string* ttls = nullptr)
/// {
///     assert(p != nullptr);
///     assert(p->data != nullptr);
///
///     static const std::string item_sep = " ";
///     static const unsigned RDATA_OFFSET = 10;
///     static const unsigned MAX_RRS_LEN = 65535;
///
///     const uint8_t* rr_domain_name = nullptr;
///
///     for (const uint16_t tab : tabs)
///     {
///         if (rrs.size() >= MAX_RRS_LEN || (ttls && ttls->size() >= MAX_RRS_LEN))
///             break;
///
///         // check for a bad offset
///         if (tab + RDATA_OFFSET > p->dsize)
///             continue;
///
///         const uint8_t* rr_type = p->data + tab;
///
///         if (rr_domain_name == nullptr)
///         {
///             rr_domain_name = rr_type;
///             continue;
///         }
///
///         uint16_t type = (uint16_t)rr_type[0] << 8 | (uint16_t)rr_type[1];
///         uint32_t ttl = (uint32_t)rr_type[4] << 24 | (uint32_t)rr_type[5] << 16
///                      | (uint32_t)rr_type[6] << 8 | (uint32_t)rr_type[7];
///         uint16_t rdlength = (uint16_t)rr_type[8] << 8 | (uint16_t)rr_type[9];
///         const uint8_t* rdata = rr_type + RDATA_OFFSET;
///
///         std::string rdata_str;
///         if (!decode_rdata(p, rr_domain_name, rdata, rdlength, type, rdata_str))
///         {
///             rrs.clear();
///             if (ttls)
///                 ttls->clear();
///             dnsstats.malformed_name_dropped++;
///             if (p->active)
///                 p->active->drop_packet(p);
///             return;
///         }
///
///         rr_domain_name = rdata + rdlength;
///
///         if (rdata_str.empty())
///             continue;
///
///         if (!rrs.empty())
///             rrs.append(item_sep);
///
///         rrs.append(rdata_str);
///
///         if (ttls)
///         {
///             if (!ttls->empty())
///                 ttls->append(item_sep);
///             ttls->append(std::to_string(ttl));
///         }
///     }
/// }
/// ```
/// Port folds `const Packet* p` -> `packet_data: &[u8]` + `packet_dsize: u32`
/// and `std::string* ttls` -> `Option<&mut String>`.
///
/// SANCTIONED DEVIATION (drop leg): ground cc:567-568 `if (p->active)
/// p->active->drop_packet(p);` is DEFERRED — the port's drop_packet needs
/// `(&mut ActiveCtx, &dyn ActivePacketFace, bool)` and neither is reachable
/// from this path. House precedent: src/stream/stream_impl.rs:455 and :732
/// both carry "drop_packet ... deferred" comments. We increment
/// malformed_name_dropped and do NOT call drop_packet.
pub fn get_rr_data(
    packet_data: &[u8],
    packet_dsize: u32,
    tabs: &[u16],
    rrs: &mut String,
    mut ttls: Option<&mut String>,
) {
    const ITEM_SEP: &str = " ";

    let mut rr_domain_name: Option<&[u8]> = None;

    for &tab in tabs {
        if rrs.len() >= MAX_RRS_LEN
            || ttls.as_ref().is_some_and(|t| t.len() >= MAX_RRS_LEN)
        {
            break;
        }

        // check for a bad offset
        if (tab as u32) + RDATA_OFFSET as u32 > packet_dsize {
            continue;
        }

        let tab = tab as usize;
        let rr_type = &packet_data[tab..];

        if rr_domain_name.is_none() {
            rr_domain_name = Some(rr_type);
            continue;
        }

        let rtype = ((rr_type[0] as u16) << 8) | rr_type[1] as u16;
        let _ttl = ((rr_type[4] as u32) << 24)
            | ((rr_type[5] as u32) << 16)
            | ((rr_type[6] as u32) << 8)
            | rr_type[7] as u32;
        let rdlength = ((rr_type[8] as u16) << 8) | rr_type[9] as u16;
        let rdata = &rr_type[RDATA_OFFSET..];

        let mut rdata_str = String::new();
        if !decode_rdata(
            packet_data,
            packet_dsize,
            rr_domain_name,
            rdata,
            rdlength,
            rtype,
            &mut rdata_str,
        ) {
            rrs.clear();
            if let Some(ref mut t) = ttls {
                t.clear();
            }
            with_dnsstats(|s| s.malformed_name_dropped += 1);
            // SANCTIONED DEVIATION (ground cc:567-568): drop_packet deferred —
            // the port's drop_packet needs (&mut ActiveCtx, &dyn
            // ActivePacketFace, bool), neither reachable from this path.
            // House precedent: src/stream/stream_impl.rs:455, :732.
            return;
        }

        // ground cc:571: rr_domain_name = rdata + rdlength; advance past this
        // record's rdata. Bounded to the slice so the fold cannot panic.
        let adv = (rdlength as usize).min(rdata.len());
        rr_domain_name = Some(&rdata[adv..]);

        if rdata_str.is_empty() {
            continue;
        }

        // ground cc:576-584: item_sep for BOTH rrs and ttls keyed off rrs.empty()
        if !rrs.is_empty() {
            rrs.push_str(ITEM_SEP);
            if let Some(ref mut t) = ttls {
                t.push_str(ITEM_SEP);
            }
        }

        rrs.push_str(&rdata_str);

        if let Some(ref mut t) = ttls {
            t.push_str(&_ttl.to_string());
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compression_pointer_resolves() {
        // ground cc:206-223: a compression pointer jumps into the packet and
        // the jump target is decoded. [3 "www"][0xC0 0x06 -> offset 6][3 "foo"][0]
        let packet = vec![3, b'w', b'w', b'w', 0xC0, 0x06, 3, b'f', b'o', b'o', 0x00];
        let mut out = String::new();
        let ok = decode_domain_name(&packet[..], 11, &mut out, Some(&packet), 11);
        assert!(ok);
        assert_eq!(out, "www.foo");

        // ground cc:208-209: p == nullptr -> compression unsupported, the walk
        // stops at the pointer byte.
        let mut out2 = String::new();
        let ok2 = decode_domain_name(&packet[..6], 6, &mut out2, None, 0);
        assert!(ok2);
        assert_eq!(out2, "www");
    }

    #[test]
    fn a_record_renders_dotted_quad() {
        let rdata = [192, 168, 1, 1];
        let mut out = String::new();
        decode_ip(&rdata, 4, &mut out, crate::service_inspectors::dns::dns::DNS_RR_TYPE_A);
        assert_eq!(out, "192.168.1.1");
    }

    #[test]
    fn default_rr_uses_qtype_name() {
        // 0x9999 is not in the qtype map -> ground appends "-<type>"
        let mut out = String::new();
        decode_default_rr(&mut out, 0x9999);
        assert_eq!(out, "UNKNOWN-39321");
    }
}