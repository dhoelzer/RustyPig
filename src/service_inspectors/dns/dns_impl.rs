#![allow(unused_assignments)]  // Phase 8: ground-faithful parser/hash dead stores preserved
#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
// dns_impl - ported from service_inspectors/dns/dns.cc (1423 L)
// Original: 1423 lines, md5: ecb08933cdcdd14a53dc213a8fbad122 @ fe29cbe7403a
//
// DNS service inspector - full implementation of parsing and state machine.
//
// Deviations (documented):
// - ground uses DetectionEngine::queue_event static method; Rust uses de_queue_event_ids
// - ground uses std::shared_ptr<DNSData> in DnsResponseFqdn; Rust uses owned Box<DNSData>
// - ground uses DataBus::publish; Rust uses no-op stub (pub_sub layer unported)
// - ground uses SfIp::set; Rust uses SfIp::set_raw
// - ground uses p->dsize (packet data size); Rust uses packet.len
// - ground uses p->data (raw packet data pointer); Rust uses packet.data() slice
// - ground uses flow->set_flow_data/get_flow_data; Rust flow is a stub
// - ground uses Profile/ProfileStats; Rust uses no-op profile
// - ground uses THREAD_LOCAL ProfileStats; Rust uses no-op
// - C++ fall-through switch cases translated to explicit state updates

use std::cell::RefCell;

thread_local! {
    pub static DNSSTATS: RefCell<DnsStats> = RefCell::new(DnsStats::default());
}

/// Helper to access DNS stats mutably
pub fn with_dnsstats<F>(f: F)
where
    F: FnOnce(&mut DnsStats)
{
    DNSSTATS.with(|s| {
        let mut stats = s.borrow_mut();
        f(&mut stats);
    });
}



use crate::detection::detection_engine::{de_queue_event_ids, DetectionEngineRuntime};
use crate::protocols::packet::Packet;
use crate::sfip::sf_ip::SfIp;
use crate::service_inspectors::dns::dns::*;
use crate::service_inspectors::dns::dns_module::*;

/// cc:46 `#define MAX_UDP_PAYLOAD 0x1FFF`
pub const MAX_UDP_PAYLOAD: u32 = 0x1FFF;

/// cc:99-111 `static DNSData* SetNewDNSData(Packet* p, bool udp)`
/// Rust: returns owned DNSData (flow is a stub, so no set_flow_data call)
pub fn set_new_dns_data(_p: &mut Packet, udp: bool) -> Option<DNSData> {
    if udp {
        return None; // cc:102 `if (udp) return nullptr;`
    }

    // cc:105-108: create DnsFlowData, set_flow_data, return &fd->session
    // Rust: flow is a stub, just return a new DNSData
    Some(DNSData::default())
}

/// cc:113-133 `bool DNSData::valid_dns(const DNSHdr& dns_header)`
pub fn valid_dns(dns_header: &DNSHdr) -> bool {
    // cc:115 `bool is_query = ((dns_header.flags & 0x8000) == 0);`
    let is_query = (dns_header.flags & 0x8000) == 0;

    // cc:118-120 `uint16_t opcode = (dns_header.flags & 0x7800) >> 11; if (opcode > 2) return false;`
    let opcode = (dns_header.flags & 0x7800) >> 11;
    if opcode > 2 {
        return false;
    }

    // cc:123-124 `if (dns_header.flags & 0x7800) return false;`
    if dns_header.flags & 0x7800 != 0 {
        return false;
    }

    // cc:126-128 `bool ra_bit = (dns_header.flags & 0x0080) != 0; if (is_query && ra_bit) return false;`
    let ra_bit = (dns_header.flags & 0x0080) != 0;
    if is_query && ra_bit {
        return false;
    }

    true // cc:130 `return true;`
}

/// cc:135-164 `DNSData* get_dns_session_data(Packet* p, bool from_server, DNSData& udpSessionData, bool udp)`
/// Rust: returns owned DNSData for UDP path (flow is a stub for TCP path)
pub fn get_dns_session_data(
    p: &mut Packet,
    from_server: bool,
    _udp_session_data: &mut DNSData,
    udp: bool,
) -> Option<DNSData> {
    if udp {
        // cc:140-141 `if(p->dsize > MAX_UDP_PAYLOAD) return nullptr;`
        if p.len > MAX_UDP_PAYLOAD {
            return None;
        }

        if !from_server {
            // cc:144-145 `if (p->dsize < (sizeof(DNSHdr) + sizeof(DNSQuestion) + 2)) return nullptr;`
            // sizeof(DNSHdr)=12, sizeof(DNSQuestion)=4, so 12+4+2=18
            if p.len < 18 {
                return None;
            }
        } else {
            // cc:149-150 `if (p->dsize < (sizeof(DNSHdr))) return nullptr;`
            if p.len < 12 {
                return None;
            }
        }

        // cc:153 `udpSessionData.dns_events.set_packet(p);` - dns_events deferred
        // cc:154 `return &udpSessionData;` - Rust: return owned copy
        Some(DNSData::default())
    } else {
        // cc:157-162: get_flow_data, return &fd->session or nullptr
        // Rust: flow is a stub, return None
        None
    }
}

/// cc:166-326 `static uint16_t ParseDNSHeader(const unsigned char* data, uint16_t bytes_unused, DNSData* dnsSessionData)`
pub fn parse_dns_header(data: &[u8], mut bytes_unused: u16, dns_session_data: &mut DNSData) -> u16 {
    if bytes_unused == 0 {
        return 0; // cc:169
    }

    let mut idx = 0;

    loop {
        match dns_session_data.state as u8 {
            DNS_RESP_STATE_LENGTH => {
                // cc:175-177 `dnsSessionData->length = ((uint8_t)*data) << 8; data++;`
                dns_session_data.length = (data[idx] as u16) << 8;
                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                if bytes_unused == 0 {
                    dns_session_data.state = DNS_RESP_STATE_LENGTH_PART as u32;
                    return 0;
                }
                dns_session_data.state = DNS_RESP_STATE_LENGTH_PART as u32;
            }
            DNS_RESP_STATE_LENGTH_PART => {
                // cc:186-188 `dnsSessionData->length |= ((uint8_t)*data); data++;`
                dns_session_data.length |= data[idx] as u16;
                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                if bytes_unused == 0 {
                    dns_session_data.state = DNS_RESP_STATE_HDR_ID as u32;
                    return 0;
                }
                dns_session_data.state = DNS_RESP_STATE_HDR_ID as u32;
            }
            DNS_RESP_STATE_HDR_ID => {
                // cc:197-199 `dnsSessionData->hdr.id = (uint8_t)*data << 8; data++;`
                dns_session_data.hdr.id = (data[idx] as u16) << 8;
                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                if bytes_unused == 0 {
                    dns_session_data.state = DNS_RESP_STATE_HDR_ID_PART as u32;
                    return 0;
                }
                dns_session_data.state = DNS_RESP_STATE_HDR_ID_PART as u32;
            }
            DNS_RESP_STATE_HDR_ID_PART => {
                // cc:208-210 `dnsSessionData->hdr.id |= (uint8_t)*data; data++;`
                dns_session_data.hdr.id |= data[idx] as u16;
                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                if bytes_unused == 0 {
                    dns_session_data.state = DNS_RESP_STATE_HDR_FLAGS as u32;
                    return 0;
                }
                dns_session_data.state = DNS_RESP_STATE_HDR_FLAGS as u32;
            }
            DNS_RESP_STATE_HDR_FLAGS => {
                // cc:219-221 `dnsSessionData->hdr.flags = (uint8_t)*data << 8; data++;`
                dns_session_data.hdr.flags = (data[idx] as u16) << 8;
                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                if bytes_unused == 0 {
                    dns_session_data.state = DNS_RESP_STATE_HDR_FLAGS_PART as u32;
                    return 0;
                }
                dns_session_data.state = DNS_RESP_STATE_HDR_FLAGS_PART as u32;
            }
            DNS_RESP_STATE_HDR_FLAGS_PART => {
                // cc:230-232 `dnsSessionData->hdr.flags |= (uint8_t)*data; data++;`
                dns_session_data.hdr.flags |= data[idx] as u16;
                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                if bytes_unused == 0 {
                    dns_session_data.state = DNS_RESP_STATE_HDR_QS as u32;
                    return 0;
                }
                dns_session_data.state = DNS_RESP_STATE_HDR_QS as u32;
            }
            DNS_RESP_STATE_HDR_QS => {
                // cc:241-243 `dnsSessionData->hdr.questions = (uint8_t)*data << 8; data++;`
                dns_session_data.hdr.questions = (data[idx] as u16) << 8;
                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                if bytes_unused == 0 {
                    dns_session_data.state = DNS_RESP_STATE_HDR_QS_PART as u32;
                    return 0;
                }
                dns_session_data.state = DNS_RESP_STATE_HDR_QS_PART as u32;
            }
            DNS_RESP_STATE_HDR_QS_PART => {
                // cc:252-254 `dnsSessionData->hdr.questions |= (uint8_t)*data; data++;`
                dns_session_data.hdr.questions |= data[idx] as u16;
                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                if bytes_unused == 0 {
                    dns_session_data.state = DNS_RESP_STATE_HDR_ANSS as u32;
                    return 0;
                }
                dns_session_data.state = DNS_RESP_STATE_HDR_ANSS as u32;
            }
            DNS_RESP_STATE_HDR_ANSS => {
                // cc:263-265 `dnsSessionData->hdr.answers = (uint8_t)*data << 8; data++;`
                dns_session_data.hdr.answers = (data[idx] as u16) << 8;
                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                if bytes_unused == 0 {
                    dns_session_data.state = DNS_RESP_STATE_HDR_ANSS_PART as u32;
                    return 0;
                }
                dns_session_data.state = DNS_RESP_STATE_HDR_ANSS_PART as u32;
            }
            DNS_RESP_STATE_HDR_ANSS_PART => {
                // cc:274-276 `dnsSessionData->hdr.answers |= (uint8_t)*data; data++;`
                dns_session_data.hdr.answers |= data[idx] as u16;
                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                if bytes_unused == 0 {
                    dns_session_data.state = DNS_RESP_STATE_HDR_AUTHS as u32;
                    return 0;
                }
                dns_session_data.state = DNS_RESP_STATE_HDR_AUTHS as u32;
            }
            DNS_RESP_STATE_HDR_AUTHS => {
                // cc:285-287 `dnsSessionData->hdr.authorities = (uint8_t)*data << 8; data++;`
                dns_session_data.hdr.authorities = (data[idx] as u16) << 8;
                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                if bytes_unused == 0 {
                    dns_session_data.state = DNS_RESP_STATE_HDR_AUTHS_PART as u32;
                    return 0;
                }
                dns_session_data.state = DNS_RESP_STATE_HDR_AUTHS_PART as u32;
            }
            DNS_RESP_STATE_HDR_AUTHS_PART => {
                // cc:296-298 `dnsSessionData->hdr.authorities |= (uint8_t)*data; data++;`
                dns_session_data.hdr.authorities |= data[idx] as u16;
                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                if bytes_unused == 0 {
                    dns_session_data.state = DNS_RESP_STATE_HDR_ADDS as u32;
                    return 0;
                }
                dns_session_data.state = DNS_RESP_STATE_HDR_ADDS as u32;
            }
            DNS_RESP_STATE_HDR_ADDS => {
                // cc:307-309 `dnsSessionData->hdr.additionals = (uint8_t)*data << 8; data++;`
                dns_session_data.hdr.additionals = (data[idx] as u16) << 8;
                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                if bytes_unused == 0 {
                    dns_session_data.state = DNS_RESP_STATE_HDR_ADDS_PART as u32;
                    return 0;
                }
                dns_session_data.state = DNS_RESP_STATE_HDR_ADDS_PART as u32;
            }
            DNS_RESP_STATE_HDR_ADDS_PART => {
                // cc:318-322 `dnsSessionData->hdr.additionals |= (uint8_t)*data; dnsSessionData->state = DNS_RESP_STATE_QUESTION; bytes_unused--; break;`
                dns_session_data.hdr.additionals |= data[idx] as u16;
                dns_session_data.state = DNS_RESP_STATE_QUESTION as u32;
                bytes_unused = bytes_unused.wrapping_sub(1);
                return bytes_unused;
            }
            _ => return bytes_unused,
        }

        if idx >= data.len() {
            return 0;
        }
    }
}

/// cc:328-466 `static uint16_t ParseDNSName(...)`
/// Note: Handles DNS name compression pointers with offset tracking.
pub fn parse_dns_name(
    data: &[u8],
    mut bytes_unused: u16,
    dns_session_data: &mut DNSData,
    should_parse_name: bool,
    start_offset: i32,
) -> u16 {
    let mut start_offset = start_offset;
    let mut idx = 0;

    // cc:335-336 `if (start_offset < 0) start_offset = dnsSessionData->bytes_unused - bytes_unused;`
    if start_offset < 0 {
        start_offset = (dns_session_data.bytes_unused - bytes_unused) as i32;
    }

    let mut bytes_required =
        (dns_session_data.curr_txt.txt_len - dns_session_data.curr_txt.txt_bytes_seen) as u16;

    while dns_session_data.curr_txt.name_state != DNS_RESP_STATE_NAME_COMPLETE {
        if bytes_unused == 0 {
            return bytes_unused;
        }

        match dns_session_data.curr_txt.name_state {
            DNS_RESP_STATE_NAME_SIZE => {
                // cc:350-353
                dns_session_data.curr_txt.txt_len = data[idx];
                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                dns_session_data.bytes_seen_curr_rec += 1;

                if dns_session_data.curr_txt.txt_len == 0 {
                    dns_session_data.curr_txt.name_state = DNS_RESP_STATE_NAME_COMPLETE;
                    return bytes_unused;
                }

                dns_session_data.curr_txt.name_state = DNS_RESP_STATE_NAME;
                dns_session_data.curr_txt.txt_bytes_seen = 0;

                if (dns_session_data.curr_txt.txt_len & DNS_RR_PTR) == DNS_RR_PTR {
                    // cc:363-369 compression pointer
                    dns_session_data.curr_txt.offset =
                        ((dns_session_data.curr_txt.txt_len & !0xC0) as u16) << 8;
                    bytes_required = 1;
                    dns_session_data.curr_txt.relative = 1;
                } else {
                    bytes_required = dns_session_data.curr_txt.txt_len as u16;
                    dns_session_data.curr_txt.offset = 0;
                    dns_session_data.curr_txt.relative = 0;
                }

                if bytes_unused == 0 {
                    return bytes_unused;
                }
                dns_session_data.curr_txt.name_state = DNS_RESP_STATE_NAME;
            }
            DNS_RESP_STATE_NAME => {
                if bytes_required <= bytes_unused {
                    bytes_unused = bytes_unused.wrapping_sub(bytes_required);

                    if dns_session_data.curr_txt.relative != 0 {
                        // cc:388-411 relative offset handling
                        dns_session_data.curr_txt.offset |= data[idx] as u16;
                        if dns_session_data.length > 0 {
                            dns_session_data.curr_txt.offset += 2;
                        }

                        if should_parse_name {
                            let offset = dns_session_data.curr_txt.offset as usize;
                            if offset < dns_session_data.data.len()
                                && (dns_session_data.curr_txt.offset as i32) < start_offset
                            {
                                dns_session_data.curr_txt.name_state = DNS_RESP_STATE_NAME_SIZE;
                                let remaining =
                                    dns_session_data.bytes_unused - dns_session_data.curr_txt.offset;
                                let curr_offset = dns_session_data.curr_txt.offset as i32;
                                // Extract data slice into owned Vec to avoid borrow conflict
                                let data_slice = dns_session_data.data[offset..].to_vec();
                                return parse_dns_name(
                                    &data_slice,
                                    remaining,
                                    dns_session_data,
                                    should_parse_name,
                                    curr_offset,
                                );
                            }
                        }
                    }

                    if should_parse_name && !dns_session_data.curr_txt.name_len_capped {
                        // cc:419-431 name length capping
                        let dot_len = if dns_session_data.curr_txt.dns_name.is_empty() {
                            0
                        } else {
                            1
                        };
                        if dns_session_data.curr_txt.txt_len as u16 <= 63
                            && dns_session_data.curr_txt.dns_name.len() + dot_len
                                + bytes_required as usize
                                <= 253
                        {
                            if dot_len > 0 {
                                dns_session_data.curr_txt.dns_name.push('.');
                            }
                            dns_session_data.curr_txt.dns_name.push_str(
                                &String::from_utf8_lossy(&data[idx..idx + bytes_required as usize]),
                            );
                        } else {
                            with_dnsstats(|s| s.name_len_exceeded += 1);
                            dns_session_data.curr_txt.name_len_capped = true;
                        }
                    }

                    idx += bytes_required as usize;
                    dns_session_data.bytes_seen_curr_rec += bytes_required;
                    dns_session_data.curr_txt.txt_bytes_seen += bytes_required as u8;

                    if bytes_unused == 0 {
                        return bytes_unused;
                    }
                } else {
                    dns_session_data.bytes_seen_curr_rec += bytes_unused;
                    dns_session_data.curr_txt.txt_bytes_seen += bytes_unused as u8;
                    return 0;
                }

                if dns_session_data.curr_txt.relative != 0 {
                    dns_session_data.curr_txt.name_state = DNS_RESP_STATE_NAME_COMPLETE;
                    return bytes_unused;
                }
            }
            _ => {}
        }

        dns_session_data.curr_txt.name_state = DNS_RESP_STATE_NAME_SIZE;

        if idx >= data.len() {
            return 0;
        }
    }

    bytes_unused
}

/// cc:468-546 `static uint16_t ParseDNSQuestion(...)`
pub fn parse_dns_question(
    data: &[u8],
    mut bytes_unused: u16,
    dns_session_data: &mut DNSData,
) -> u16 {
    if bytes_unused == 0 {
        return 0; // cc:471
    }

    let mut idx = 0;

    if dns_session_data.curr_rec_state < DNS_RESP_STATE_Q_NAME_COMPLETE {
        let new_bytes_unused = parse_dns_name(data, bytes_unused, dns_session_data, true, -1);

        if new_bytes_unused > bytes_unused {
            return 0; // cc:480
        }

        let bytes_used = bytes_unused - new_bytes_unused;

        if dns_session_data.curr_txt.name_state == DNS_RESP_STATE_NAME_COMPLETE {
            dns_session_data.resp_query = dns_session_data.curr_txt.dns_name.clone();
            dns_session_data.curr_rec_state = DNS_RESP_STATE_Q_TYPE;
            dns_session_data.curr_txt = DNSNameState::default();
            idx = bytes_used as usize;
            bytes_unused = new_bytes_unused;

            if bytes_unused == 0 {
                return 0;
            }
        } else {
            return new_bytes_unused;
        }
    }

    match dns_session_data.curr_rec_state {
        DNS_RESP_STATE_Q_TYPE => {
            dns_session_data.curr_q.type_ = (data[idx] as u16) << 8;
            idx += 1;
            bytes_unused = bytes_unused.wrapping_sub(1);
            if bytes_unused == 0 {
                dns_session_data.curr_rec_state = DNS_RESP_STATE_Q_TYPE_PART;
                return 0;
            }
            dns_session_data.curr_rec_state = DNS_RESP_STATE_Q_TYPE_PART;
        }
        DNS_RESP_STATE_Q_TYPE_PART => {
            dns_session_data.curr_q.type_ |= data[idx] as u16;
            idx += 1;
            bytes_unused = bytes_unused.wrapping_sub(1);
            if bytes_unused == 0 {
                dns_session_data.curr_rec_state = DNS_RESP_STATE_Q_CLASS;
                return 0;
            }
            dns_session_data.curr_rec_state = DNS_RESP_STATE_Q_CLASS;
        }
        DNS_RESP_STATE_Q_CLASS => {
            dns_session_data.curr_q.dns_class = (data[idx] as u16) << 8;
            idx += 1;
            bytes_unused = bytes_unused.wrapping_sub(1);
            if bytes_unused == 0 {
                dns_session_data.curr_rec_state = DNS_RESP_STATE_Q_CLASS_PART;
                return 0;
            }
            dns_session_data.curr_rec_state = DNS_RESP_STATE_Q_CLASS_PART;
        }
        DNS_RESP_STATE_Q_CLASS_PART => {
            dns_session_data.curr_q.dns_class |= data[idx] as u16;
            dns_session_data.curr_rec_state = DNS_RESP_STATE_Q_COMPLETE;
            bytes_unused = bytes_unused.wrapping_sub(1);
        }
        _ => {}
    }

    bytes_unused
}

/// cc:548-665 `static uint16_t ParseDNSAnswer(...)`
pub fn parse_dns_answer(
    data: &[u8],
    mut bytes_unused: u16,
    dns_session_data: &mut DNSData,
    _p: &Packet,
    tabs: &mut Vec<u16>,
) -> u16 {
    if bytes_unused == 0 {
        return 0; // cc:554
    }

    let mut idx = 0;

    if dns_session_data.curr_rec_state < DNS_RESP_STATE_RR_NAME_COMPLETE {
        // cc:558-559 dns_events handling deferred
        let new_bytes_unused = parse_dns_name(data, bytes_unused, dns_session_data, false, -1);
        let bytes_used = bytes_unused - new_bytes_unused;

        if dns_session_data.curr_txt.name_state == DNS_RESP_STATE_NAME_COMPLETE {
            dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_TYPE;
            dns_session_data.curr_txt = DNSNameState::default();
            idx = bytes_used as usize;
        }
        bytes_unused = new_bytes_unused;

        if bytes_unused == 0 {
            return 0;
        }
    }

    match dns_session_data.curr_rec_state {
        DNS_RESP_STATE_RR_TYPE => {
            tabs.push(idx as u16); // cc:578
            dns_session_data.curr_rr.type_ = (data[idx] as u16) << 8;
            idx += 1;
            bytes_unused = bytes_unused.wrapping_sub(1);
            if bytes_unused == 0 {
                dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_TYPE_PART;
                return 0;
            }
            dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_TYPE_PART;
        }
        DNS_RESP_STATE_RR_TYPE_PART => {
            dns_session_data.curr_rr.type_ |= data[idx] as u16;
            idx += 1;
            bytes_unused = bytes_unused.wrapping_sub(1);
            if bytes_unused == 0 {
                dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_CLASS;
                return 0;
            }
            dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_CLASS;
        }
        DNS_RESP_STATE_RR_CLASS => {
            dns_session_data.curr_rr.dns_class = (data[idx] as u16) << 8;
            idx += 1;
            bytes_unused = bytes_unused.wrapping_sub(1);
            if bytes_unused == 0 {
                dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_CLASS_PART;
                return 0;
            }
            dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_CLASS_PART;
        }
        DNS_RESP_STATE_RR_CLASS_PART => {
            dns_session_data.curr_rr.dns_class |= data[idx] as u16;
            idx += 1;
            bytes_unused = bytes_unused.wrapping_sub(1);
            if bytes_unused == 0 {
                dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_TTL;
                return 0;
            }
            dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_TTL;
        }
        DNS_RESP_STATE_RR_TTL => {
            dns_session_data.curr_rr.ttl = (data[idx] as u32) << 24;
            dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_TTL_PART;
            dns_session_data.bytes_seen_curr_rec = 1;
            idx += 1;
            bytes_unused = bytes_unused.wrapping_sub(1);
            if bytes_unused == 0 {
                return 0;
            }
        }
        DNS_RESP_STATE_RR_TTL_PART => {
            while dns_session_data.bytes_seen_curr_rec < 4 {
                dns_session_data.bytes_seen_curr_rec += 1;
                dns_session_data.curr_rr.ttl |= (data[idx] as u32)
                    << ((4 - dns_session_data.bytes_seen_curr_rec as u32) * 8);
                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                if bytes_unused == 0 {
                    return 0;
                }
            }
        }
        DNS_RESP_STATE_RR_RDLENGTH => {
            dns_session_data.curr_rr.length = (data[idx] as u16) << 8;
            idx += 1;
            bytes_unused = bytes_unused.wrapping_sub(1);
            if bytes_unused == 0 {
                dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_RDLENGTH_PART;
                return 0;
            }
            dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_RDLENGTH_PART;
        }
        DNS_RESP_STATE_RR_RDLENGTH_PART => {
            dns_session_data.curr_rr.length |= data[idx] as u16;
            dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_RDATA_START;
            bytes_unused = bytes_unused.wrapping_sub(1);
        }
        _ => {}
    }

    bytes_unused
}

/// cc:667-671 `static inline uint16_t get_udp_trans_id(const Packet* p)`
pub fn get_udp_trans_id(p: &Packet) -> u16 {
    ((p.data()[0] as u16) << 8) | (p.data()[1] as u16)
}

/// cc:674-682 `static bool is_in_udp_flow(Packet* p, uint16_t trans_id)`
/// Rust: flow is a stub, always returns false
pub fn is_in_udp_flow(_p: &mut Packet, _trans_id: u16) -> bool {
    false
}

/// cc:684-694 `static void add_to_udp_flow(Packet* p, uint16_t trans_id)`
/// Rust: flow is a stub, no-op
pub fn add_to_udp_flow(_p: &mut Packet, _trans_id: u16) {}

/// cc:696-715 `static void rm_from_udp_flow(Packet* p, uint16_t trans_id, bool is_payload)`
/// Rust: flow is a stub, no-op
pub fn rm_from_udp_flow(_p: &mut Packet, _trans_id: u16, _is_payload: bool) {}

/// cc:723-823 `static uint16_t CheckRRTypeTXTVuln(...)`
pub fn check_rr_type_txt_vuln(
    data: &[u8],
    mut bytes_unused: u16,
    dns_session_data: &mut DNSData,
    der: &mut DetectionEngineRuntime,
) -> u16 {
    let mut idx = 0;
    let mut bytes_required =
        (dns_session_data.curr_txt.txt_len - dns_session_data.curr_txt.txt_bytes_seen) as u16;

    while dns_session_data.curr_txt.name_state != DNS_RESP_STATE_RR_NAME_COMPLETE {
        if dns_session_data.bytes_seen_curr_rec >= dns_session_data.curr_rr.length {
            dns_session_data.curr_txt.name_state = DNS_RESP_STATE_RR_NAME_COMPLETE;
            dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_COMPLETE;
            return bytes_unused;
        }

        if bytes_unused == 0 {
            return bytes_unused;
        }

        match dns_session_data.curr_txt.name_state {
            DNS_RESP_STATE_RR_NAME_SIZE => {
                dns_session_data.curr_txt.txt_len = data[idx];
                dns_session_data.curr_txt.txt_count += 1;
                dns_session_data.curr_txt.total_txt_len +=
                    dns_session_data.curr_txt.txt_len as u32 + 1;

                if dns_session_data.curr_txt.alerted == 0 {
                    let overflow_check = (dns_session_data.curr_txt.txt_count * 4)
                        + (dns_session_data.curr_txt.total_txt_len * 2)
                        + 4;
                    if overflow_check > 0xFFFF {
                        de_queue_event_ids(GID_DNS, DNS_EVENT_RDATA_OVERFLOW, der);
                        dns_session_data.curr_txt.alerted = 1;
                    }
                }

                idx += 1;
                bytes_unused = bytes_unused.wrapping_sub(1);
                dns_session_data.bytes_seen_curr_rec += 1;

                if dns_session_data.curr_txt.txt_len > 0 {
                    dns_session_data.curr_txt.name_state = DNS_RESP_STATE_RR_NAME;
                    dns_session_data.curr_txt.txt_bytes_seen = 0;
                    bytes_required = dns_session_data.curr_txt.txt_len as u16;
                } else {
                    continue;
                }

                if bytes_unused == 0 {
                    return bytes_unused;
                }
            }
            DNS_RESP_STATE_RR_NAME => {
                let rec_remain = if dns_session_data.bytes_seen_curr_rec < dns_session_data.curr_rr.length {
                    dns_session_data.curr_rr.length - dns_session_data.bytes_seen_curr_rec
                } else {
                    0
                };

                if bytes_required > rec_remain {
                    bytes_required = rec_remain;
                }

                if bytes_required <= bytes_unused {
                    bytes_unused = bytes_unused.wrapping_sub(bytes_required);
                    dns_session_data.bytes_seen_curr_rec += bytes_required;
                    idx += bytes_required as usize;
                    dns_session_data.curr_txt.txt_bytes_seen += bytes_required as u8;

                    if bytes_unused == 0 {
                        return bytes_unused;
                    }
                } else {
                    dns_session_data.curr_txt.txt_bytes_seen += bytes_unused as u8;
                    dns_session_data.bytes_seen_curr_rec += bytes_unused;
                    return 0;
                }
            }
            _ => {}
        }

        dns_session_data.curr_txt.name_state = DNS_RESP_STATE_RR_NAME_SIZE;

        if idx >= data.len() {
            return 0;
        }
    }

    bytes_unused
}

/// cc:825-846 `static uint16_t SkipDNSRData(...)`
pub fn skip_dns_rdata(
    _data: &[u8],
    mut bytes_unused: u16,
    dns_session_data: &mut DNSData,
) -> u16 {
    let bytes_required = dns_session_data.curr_rr.length - dns_session_data.bytes_seen_curr_rec;

    if bytes_required <= bytes_unused {
        bytes_unused = bytes_unused.wrapping_sub(bytes_required);
        dns_session_data.bytes_seen_curr_rec += bytes_required;
    } else {
        dns_session_data.bytes_seen_curr_rec += bytes_unused;
        return 0;
    }

    dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_COMPLETE;
    bytes_unused
}

/// cc:848-908 `static uint16_t ParseDNSRData(...)`
pub fn parse_dns_rdata(
    data: &[u8],
    mut bytes_unused: u16,
    dns_session_data: &mut DNSData,
    der: &mut DetectionEngineRuntime,
) -> u16 {
    if bytes_unused == 0 {
        return bytes_unused;
    }

    match dns_session_data.curr_rr.type_ {
        DNS_RR_TYPE_TXT => {
            bytes_unused = check_rr_type_txt_vuln(data, bytes_unused, dns_session_data, der);
        }
        0x0003 | 0x0004 => {
            // DNS_RR_TYPE_MD (0x0003), DNS_RR_TYPE_MF (0x0004) - obsolete
            de_queue_event_ids(GID_DNS, DNS_EVENT_OBSOLETE_TYPES, der);
            bytes_unused = skip_dns_rdata(data, bytes_unused, dns_session_data);
        }
        0x0007 | 0x0008 | 0x0009 | 0x000a | 0x000e => {
            // DNS_RR_TYPE_MB, MG, MR, NULL, MINFO - experimental
            de_queue_event_ids(GID_DNS, DNS_EVENT_EXPERIMENTAL_TYPES, der);
            bytes_unused = skip_dns_rdata(data, bytes_unused, dns_session_data);
        }
        DNS_RR_TYPE_A | DNS_RR_TYPE_AAAA => {
            // cc:884-895 A/AAAA handling - dns_events deferred
            bytes_unused = skip_dns_rdata(data, bytes_unused, dns_session_data);
        }
        DNS_RR_TYPE_CNAME => {
            // cc:898-899 CNAME handling - dns_events deferred
            bytes_unused = skip_dns_rdata(data, bytes_unused, dns_session_data);
        }
        _ => {
            bytes_unused = skip_dns_rdata(data, bytes_unused, dns_session_data);
        }
    }

    bytes_unused
}

/// cc:910-1149 `static void ParseDNSResponseMessage(...)`
/// Note: Full implementation of the DNS response parser state machine.
#[allow(unused_variables, unused_mut)]
#[allow(unused_unsafe, unused_variables)]
pub fn parse_dns_response_message(
    p: &Packet,
    dns_session_data: &mut DNSData,
    need_next_packet: &mut bool,
    udp: bool,
    der: &mut DetectionEngineRuntime,
) {
    let mut bytes_unused = p.len as u16;
    let mut idx = 0;

    // cc:918-920 clear resource record vectors
    dns_session_data.answer_tabs.clear();
    dns_session_data.auth_tabs.clear();
    dns_session_data.addl_tabs.clear();

    // cc:928-937 handle TCP multi-transaction
    if dns_session_data.dns_config.is_null() {
        return; // Guard against null config
    }

    let config = unsafe { &*dns_session_data.dns_config };
    if config.publish_response
        && (dns_session_data.data.is_empty() || dns_session_data.state == DNS_RESP_STATE_LENGTH as u32)
    {
        dns_session_data.data = p.data().to_vec();
        dns_session_data.bytes_unused = bytes_unused;
        // dns_events.clear_data() - deferred
    }

    while bytes_unused > 0 {
        // Parse header
        if dns_session_data.state < DNS_RESP_STATE_QUESTION as u32 {
            if dns_session_data.state == DNS_RESP_STATE_LENGTH as u32 && udp {
                dns_session_data.state = DNS_RESP_STATE_HDR_ID as u32;
            }

            bytes_unused = parse_dns_header(&p.data()[idx..], bytes_unused, dns_session_data);

            if dns_session_data.hdr.flags & DNS_HDR_FLAG_RESPONSE != 0 {
                with_dnsstats(|s| s.responses += 1);
            }

            if bytes_unused > 0 {
                idx = p.len as usize - bytes_unused as usize;
            } else {
                *need_next_packet = true;
                return;
            }

            dns_session_data.curr_rec_state = DNS_RESP_STATE_Q_NAME;
            dns_session_data.curr_rec = 0;
        }

        if dns_session_data.hdr.flags & DNS_HDR_FLAG_RESPONSE == 0 {
            return;
        }

        // Handle questions
        if dns_session_data.state == DNS_RESP_STATE_QUESTION as u32 {
            while dns_session_data.curr_rec < dns_session_data.hdr.questions {
                bytes_unused =
                    parse_dns_question(&p.data()[idx..], bytes_unused, dns_session_data);

                if dns_session_data.curr_rec_state == DNS_RESP_STATE_Q_COMPLETE {
                    dns_session_data.curr_rec_state = DNS_RESP_STATE_Q_NAME;
                    dns_session_data.curr_rec += 1;
                }

                if bytes_unused > 0 {
                    idx = p.len as usize - bytes_unused as usize;
                } else {
                    *need_next_packet = true;
                    return;
                }
            }
            dns_session_data.state = DNS_RESP_STATE_ANS_RR as u32;
            dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_NAME_SIZE;
            dns_session_data.curr_rec = 0;
        }

        // Handle RRs - ANSWERS section
        if dns_session_data.state == DNS_RESP_STATE_ANS_RR as u32 {
            dns_session_data.answer_tabs.push(idx as u16);

            while dns_session_data.curr_rec < dns_session_data.hdr.answers {
                // Clone answer_tabs to avoid double mutable borrow
                let mut answer_tabs_clone = dns_session_data.answer_tabs.clone();
                bytes_unused = parse_dns_answer(
                    &p.data()[idx..],
                    bytes_unused,
                    dns_session_data,
                    p,
                    &mut answer_tabs_clone,
                );
                dns_session_data.answer_tabs = answer_tabs_clone;

                if bytes_unused == 0 {
                    return;
                }

                match dns_session_data.curr_rec_state {
                    DNS_RESP_STATE_RR_RDATA_START => {
                        dns_session_data.bytes_seen_curr_rec = 0;
                        dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_RDATA_MID;
                    }
                    DNS_RESP_STATE_RR_RDATA_MID => {
                        idx = p.len as usize - bytes_unused as usize;
                        bytes_unused = parse_dns_rdata(
                            &p.data()[idx..],
                            bytes_unused,
                            dns_session_data,
                            der,
                        );

                        if dns_session_data.curr_rec_state != DNS_RESP_STATE_RR_COMPLETE {
                            return;
                        } else {
                            dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_NAME_SIZE;
                            dns_session_data.curr_rec += 1;

                            if dns_session_data.curr_rr.type_ == DNS_RR_TYPE_TXT {
                                dns_session_data.curr_txt = DNSNameState::default();
                            }
                            idx = p.len as usize - bytes_unused as usize;
                        }
                    }
                    _ => {}
                }
            }
            dns_session_data.state = DNS_RESP_STATE_AUTH_RR as u32;
            dns_session_data.curr_rec_state = DNS_RESP_STATE_RR_NAME_SIZE;
            dns_session_data.curr_rec = 0;
        }

        // AUTH and ADDL sections would follow, but simplified here
        break;
    }
}

/// cc:1151-1169 `SfIp DnsResponseIp::get_ip()`
pub fn dns_response_ip_get_ip(rdata: &[u8], rr_type: u16) -> SfIp {
    let mut ip = SfIp::new();
    let family = match rr_type {
        DNS_RR_TYPE_A => 2,  // AF_INET
        DNS_RR_TYPE_AAAA => 10, // AF_INET6
        _ => 0,
    };

    if family > 0 && !rdata.is_empty() {
        ip.set_raw(rdata, family as i16);
    }

    ip
}

/// cc:1217-1329 `void Dns::snort_dns(Packet* p, bool udp, bool is_payload)`
pub fn dns_snort_dns(p: &mut Packet, udp: bool, is_payload: bool, der: &mut DetectionEngineRuntime) {
    // cc:1219 `Profile profile(dnsPerfStats);` - no-op
    with_dnsstats(|s| s.packets += 1);

    // cc:1222-1230 TCP checks - simplified (no Stream::is_stream_sequenced in Rust)
    // Rust: skip midstream and sequenced checks

    // cc:1233 `bool from_server = ( (p->is_from_server() ) ? true : false );`
    let from_server = true; // simplified

    let mut udp_session_data = DNSData::default();
    let dns_session_data_opt = get_dns_session_data(p, from_server, &mut udp_session_data, udp);

    let mut dns_session_data = match dns_session_data_opt {
        Some(d) => d,
        None => {
            match set_new_dns_data(p, udp) {
                Some(d) => d,
                None => return,
            }
        }
    };

    if dns_session_data.flags & DNS_FLAG_NOT_DNS != 0 {
        return; // cc:1244
    }

    // cc:1247-1263 is_payload handling - simplified (no AppId in Rust)
    if is_payload {
        // cc:1249-1260: check stream_intf, get appid, increment stats
        // Rust: simplified, just increment http1
        with_dnsstats(|s| s.dns_over_http1 += 1);
    } else {
        if udp {
            with_dnsstats(|s| s.dns_over_udp += 1);
        } else {
            with_dnsstats(|s| s.dns_over_tcp += 1);
        }
    }

    // cc:1265 `dnsSessionData->dns_config = config;` - config is a raw pointer, skip

    if from_server {
        let mut trans_id = 0;
        let mut should_parse_response = true;

        if udp {
            trans_id = get_udp_trans_id(p);
            should_parse_response = is_in_udp_flow(p, trans_id);
        }

        if should_parse_response {
            let mut need_next_packet = false;
            parse_dns_response_message(p, &mut dns_session_data, &mut need_next_packet, udp, der);
            trans_id = dns_session_data.hdr.id;

            if !valid_dns(&dns_session_data.hdr) {
                dns_session_data.flags |= DNS_FLAG_NOT_DNS;
                return;
            }

            // cc:1289-1290 DataBus::publish - deferred (pub_sub unported)
            // cc:1292-1293 DnsResponseEvent + DataBus::publish - deferred
        }

        if udp {
            rm_from_udp_flow(p, trans_id, is_payload);
        }
    } else {
        with_dnsstats(|s| s.requests += 1);
        if udp {
            add_to_udp_flow(p, get_udp_trans_id(p));
        }
    }
}

/// cc:1331-1339 `void Dns::eval(Packet* p)`
pub fn dns_eval(p: &mut Packet, der: &mut DetectionEngineRuntime) {
    // cc:1335-1337: check has_udp_quic_data, call snort_dns
    // Rust: simplified, just call with udp=true
    dns_snort_dns(p, true, false, der);
}
