//! `log/u2_packet.h` (93 L, md5 `4c6ac6d74919e7395e92f34ecc36a636`) +
//! `log/u2_packet.cc` (205 L, md5 `7811eedaadd0edb821c1e2f614753177`).
//!
//! U2 pseudo-header: synthesizes eth:ip:tcp/udp headers from a Packet for
//! legacy tool chains (ground u2_packet.h:24 "generate eth:ip:tcp headers
//! for compatibility with legacy tool chains").
//! Ground: `/opt/data/snort3-src/src/log/u2_packet.{h,cc}`.
//!
//! Landed faces (U68):
//! - U2PseudoHeader::new (u2_packet.cc:43-73) — ctor dispatches on
//!   flow.key.version (0x4 -> v4 union, 0x6 -> v6 union, else size = 0).
//! - get_data (u2_packet.cc:75-76) — null when size == 0.
//! - get_size (u2_packet.cc:78-79).
//! - get_dsize (u2_packet.cc:81-83).
//! - cook_eth (u2_packet.cc:89-106) — fixed MACs, ether_type per version.
//! - cook_ip4 (u2_packet.cc:111-147) / cook_ip6 (u2_packet.cc:149-180).
//! - cook_udp (u2_packet.cc:182-188) / cook_tcp (u2_packet.cc:190-204).
//!
//! Deviations:
//! - The ground union `u` (u2_packet.h:73-88) is modeled as an owned
//!   `Vec<u8>` buffer of `max_size` (u2_packet.h:68-69: offset + EtherHdr +
//!   IP6Hdr + TCPHdr = 2 + 14 + 40 + 20 = 76); the v4/v6 sub-struct views
//!   are projected onto byte offsets instead of a C union.
//! - `assert(p->flow)` (u2_packet.cc:45) becomes a debug_assert + null-flow
//!   guard returning size = 0 (ground would abort; Rust avoids UB instead).
//! - Header fields are written via the ground wire layouts (ground IP4Hdr:
//!   verhl/tos/len/id/off/ttl/proto/csum/src/dst; IP6Hdr: vtf/payload_len/
//!   next/hoplim/src/dst; TCPHdr/UDPHdr match Rust tcp::TCPHdr/udp::UDPHdr
//!   field-for-field) rather than the Rust Ipv4/Ipv6 accessors, whose
//!   layouts differ from ground (same finding as U67's IPv4 proto offset).
//! - COPY4 (util.h:78-84) is a 4-word copy; Rust get_ip6_ptr() returns
//!   [u32;4] directly (sf_ip.rs:326), so the copy is a slice assignment.
//! - The ground `U2Packet` name in the old stub referred to this same
//!   translation unit; the ground class is `U2PseudoHeader` — the stub name
//!   was wrong and is replaced.

use crate::flow::flow::Flow;
use crate::framework::codec::ip_protocol;
use crate::protocols::packet::Packet;

/// ground: u2_packet.cc:37 `static const uint8_t u2_ttl = 64;`
pub const U2_TTL: u8 = 64;

/// ground: u2_packet.cc:93-94 — fixed pseudo MACs.
pub const PSEUDO_SRC_MAC: [u8; 6] = [0xFF, 0x01, 0x02, 0x0A, 0x0B, 0x0C];
pub const PSEUDO_DST_MAC: [u8; 6] = [0xFF, 0x02, 0x01, 0x0A, 0x0B, 0x0C];

/// ground: ipv4.h:30 `#define IP_MAXPACKET 65535`
pub const IP_MAXPACKET: u32 = 65535;

/// ground: tcp.h:36 `#define TH_ACK 0x10`
pub const TH_ACK: u8 = 0x10;

/// ground: u2_packet.h:67 `static const unsigned offset = 2;`
pub const U2_ALIGN_OFFSET: usize = 2;

/// ground: u2_packet.h:68-69
/// `max_size = offset + sizeof(eth::EtherHdr) + sizeof(ip::IP6Hdr) + sizeof(tcp::TCPHdr)`
/// = 2 + 14 + 40 + 20 = 76.
pub const U2_MAX_SIZE: usize = U2_ALIGN_OFFSET + 14 + 40 + 20;

/// v4 view sizes (u2_packet.cc:57 `size = sizeof(u.v4) - offset`).
/// v4 = align[2] + EtherHdr(14) + IP4Hdr(20) + proto union(20) = 56; size = 54.
pub const U2_V4_SIZE: u16 = (U2_ALIGN_OFFSET + 14 + 20 + 20) as u16 - U2_ALIGN_OFFSET as u16;
/// v6 view sizes (u2_packet.cc:70 `size = sizeof(u.v6) - offset`).
/// v6 = align[2] + EtherHdr(14) + IP6Hdr(40) + proto union(20) = 76; size = 74.
pub const U2_V6_SIZE: u16 = (U2_ALIGN_OFFSET + 14 + 40 + 20) as u16 - U2_ALIGN_OFFSET as u16;

/// `U2PseudoHeader` (u2_packet.h:38-90, u2_packet.cc:43-204).
/// Synthesizes a fake eth:ip:tcp/udp header triple from a Packet+Flow.
pub struct U2PseudoHeader {
    /// ground: u2_packet.h:71-72 `uint16_t size = 0; uint16_t dsize = 0;`
    pub size: u16,
    pub dsize: u16,
    /// The ground union `u` (u2_packet.h:73-88), modeled as an owned buffer.
    /// Byte layout (LE-host view of the C structs):
    ///   [0..2]   align padding (ground: uint8_t align[offset])
    ///   [2..16]  eth: dst[6] src[6] type[2 BE]
    ///   [16..36] v4: ip4 (verhl,tos,len BE,id BE,off BE,ttl,proto,csum BE,src BE,dst BE)
    ///      OR   v6: ip6 (vtf BE,payload_len BE,next,hoplim,src[16],dst[16])
    ///   [36..56] proto union: tcp or udp, zeroed first
    pub buf: Vec<u8>,
    /// true when the v6 view is active (u.v6); false for v4 / invalid.
    pub is_v6: bool,
}

impl U2PseudoHeader {
    /// ground: u2_packet.cc:43-73 — ctor.
    pub fn new(p: &Packet) -> Self {
        // ground:45 `assert(p->flow)` — compiled out in release builds; the
        // null guard below degrades to size = 0 instead of aborting.
        if p.flow.is_null() {
            return Self {
                size: 0,
                dsize: 0,
                buf: vec![0u8; U2_MAX_SIZE],
                is_v6: false,
            };
        }
        let flow = unsafe { &*p.flow };
        let mut h = Self {
            size: 0,
            dsize: 0,
            buf: vec![0u8; U2_MAX_SIZE],
            is_v6: false,
        };

        if flow.key.version == 0x4 {
            cook_eth(p, &mut h.buf, false);
            cook_ip4(p, &mut h.buf, flow, &mut h.dsize);
            // ground:51 memset(&(u.v4.proto), 0, sizeof(u.v4.proto));
            for b in h.buf.iter_mut().take(U2_ALIGN_OFFSET + 14 + 20 + 20).skip(U2_ALIGN_OFFSET + 14 + 20) {
                *b = 0;
            }
            if p.ip_proto_next == ip_protocol::UDP {
                cook_udp(p, &mut h.buf, false);
            } else {
                cook_tcp(p, &mut h.buf, false);
            }
            h.size = U2_V4_SIZE;
        } else if flow.key.version == 0x6 {
            h.is_v6 = true;
            cook_eth(p, &mut h.buf, true);
            cook_ip6(p, &mut h.buf, flow, &mut h.dsize);
            // ground:63 memset(&(u.v6.proto), 0, sizeof(u.v6.proto));
            for b in h.buf.iter_mut().take(U2_ALIGN_OFFSET + 14 + 40 + 20).skip(U2_ALIGN_OFFSET + 14 + 40) {
                *b = 0;
            }
            if p.ip_proto_next == ip_protocol::UDP {
                cook_udp(p, &mut h.buf, true);
            } else {
                cook_tcp(p, &mut h.buf, true);
            }
            h.size = U2_V6_SIZE;
        } else {
            h.size = 0;
        }
        h
    }

    /// ground: u2_packet.cc:75-76 `return size ? u.buf + offset : nullptr;`
    pub fn get_data(&self) -> Option<*const u8> {
        if self.size != 0 {
            Some(self.buf.as_ptr().wrapping_add(U2_ALIGN_OFFSET))
        } else {
            None
        }
    }

    /// ground: u2_packet.cc:78-79.
    pub fn get_size(&self) -> u16 {
        self.size
    }

    /// ground: u2_packet.cc:81-83 (cppcheck: retained for external use).
    pub fn get_dsize(&self) -> u16 {
        self.dsize
    }
}

/// ground: u2_packet.cc:89-106 — cook_eth.
/// Writes dst/src MACs and the ether_type into buf[2..16]. Ground EtherHdr
/// wire order is {dst[6], src[6], type}; ground:96-100 fills src[i]/dst[i]
/// element-wise from the fixed arrays.
fn cook_eth(_p: &Packet, buf: &mut [u8], is_v6: bool) {
    buf[U2_ALIGN_OFFSET..U2_ALIGN_OFFSET + 6].copy_from_slice(&PSEUDO_DST_MAC);
    buf[U2_ALIGN_OFFSET + 6..U2_ALIGN_OFFSET + 12].copy_from_slice(&PSEUDO_SRC_MAC);

    let etype: u16 = if is_v6 { 0x86DD } else { 0x0800 };
    buf[U2_ALIGN_OFFSET + 12..U2_ALIGN_OFFSET + 14].copy_from_slice(&etype.to_be_bytes());
}

/// ground: u2_packet.cc:111-147 — cook_ip4 (there is no length restriction on
/// reassembled PDU buffers, so dsize is clamped — ground comment :108-109).
fn cook_ip4(p: &Packet, buf: &mut [u8], flow: &Flow, dsize: &mut u16) {
    let overhead: u32 = if p.ip_proto_next == ip_protocol::UDP {
        20 + 8
    } else {
        20 + 20
    };
    let max_data = IP_MAXPACKET - overhead;
    *dsize = p.dsize;
    if (*dsize as u32) > max_data {
        *dsize = max_data as u16;
    }

    let base = U2_ALIGN_OFFSET + 14; // start of ip4 header
    buf[base] = 0x45; // ground:122 h.ip_verhl = 0x45
    buf[base + 1] = 0; // ground:143 h.ip_tos = 0
    // ground:123 ip_len = htons(overhead + dsize). Clamp the sum to u16 to
    // match ground's uint16_t arithmetic (overhead is uint16_t in ground too).
    let ip_len = (overhead as u16).wrapping_add(*dsize);
    buf[base + 2..base + 4].copy_from_slice(&ip_len.to_be_bytes());
    buf[base + 4..base + 6].copy_from_slice(&0u16.to_be_bytes()); // ground:144 ip_id
    buf[base + 6..base + 8].copy_from_slice(&0u16.to_be_bytes()); // ground:145 ip_off
    buf[base + 8] = U2_TTL; // ground:130 ip_ttl
    buf[base + 9] = if p.ip_proto_next == ip_protocol::UDP {
        ip_protocol::UDP
    } else {
        ip_protocol::TCP
    }; // ground:125-128
    buf[base + 10..base + 12].copy_from_slice(&0u16.to_be_bytes()); // ground:146 ip_csum
    let (src, dst) = if p.is_from_client() {
        (flow.client_ip.get_ip4_value(), flow.server_ip.get_ip4_value())
    } else {
        (flow.server_ip.get_ip4_value(), flow.client_ip.get_ip4_value())
    };
    // get_ip4_value returns the LE-host word view of ip32[3] (sf_ip.rs:362),
    // so to_be_bytes restores the ground wire order of the last address word.
    buf[base + 12..base + 16].copy_from_slice(&src.to_be_bytes()); // ground:134/139 ip_src
    buf[base + 16..base + 20].copy_from_slice(&dst.to_be_bytes()); // ground:135/140 ip_dst
}

/// ground: u2_packet.cc:149-180 — cook_ip6.
fn cook_ip6(p: &Packet, buf: &mut [u8], flow: &Flow, dsize: &mut u16) {
    let overhead: u32 = if p.ip_proto_next == ip_protocol::UDP {
        8
    } else {
        20
    };
    let max_data = IP_MAXPACKET - overhead;
    *dsize = p.dsize;
    if (*dsize as u32) > max_data {
        *dsize = max_data as u16;
    }

    let base = U2_ALIGN_OFFSET + 14; // start of ip6 header
    // ground:160 h.ip6_vtf = htonl(0x60 << 24)
    buf[base..base + 4].copy_from_slice(&(0x60u32 << 24).to_be_bytes());
    // ground:161 — uint16_t wrapping arithmetic (overhead is uint16_t in ground)
    let payload_len = (overhead as u16).wrapping_add(*dsize);
    buf[base + 4..base + 6].copy_from_slice(&payload_len.to_be_bytes()); // ground:161
    buf[base + 6] = if p.ip_proto_next == ip_protocol::UDP {
        ip_protocol::UDP
    } else {
        ip_protocol::TCP
    }; // ground:163-166
    buf[base + 7] = U2_TTL; // ground:168 ip6_hoplim
    let (src, dst) = if p.is_from_client() {
        (flow.client_ip.get_ip6_ptr(), flow.server_ip.get_ip6_ptr())
    } else {
        (flow.server_ip.get_ip6_ptr(), flow.client_ip.get_ip6_ptr())
    };
    // ground:172-173 COPY4(u6_addr32, ip6_ptr) — host-word copy into the
    // union; the wire bytes are the LE-host representation of those words.
    for w in 0..4 {
        buf[base + 8 + 4 * w..base + 12 + 4 * w].copy_from_slice(&src[w].to_le_bytes());
    }
    for w in 0..4 {
        buf[base + 24 + 4 * w..base + 28 + 4 * w].copy_from_slice(&dst[w].to_le_bytes());
    }
}

/// ground: u2_packet.cc:182-188 — cook_udp.
fn cook_udp(p: &Packet, buf: &mut [u8], is_v6: bool) {
    let base = U2_ALIGN_OFFSET + 14 + if is_v6 { 40 } else { 20 };
    buf[base..base + 2].copy_from_slice(&p.ptrs.sp.to_be_bytes()); // ground:184 uh_sport
    buf[base + 2..base + 4].copy_from_slice(&p.ptrs.dp.to_be_bytes()); // ground:185 uh_dport
    // ground:186-187 uh_len = 0 then htons(sizeof(h) + dsize) — ground's
    // uint16_t arithmetic wraps (8 + 65535 -> 7), so match with wrapping_add.
    let len = 8u16.wrapping_add(p.dsize);
    buf[base + 4..base + 6].copy_from_slice(&len.to_be_bytes());
    buf[base + 6..base + 8].copy_from_slice(&0u16.to_be_bytes()); // uh_chk (memset by ctor)
}

/// ground: u2_packet.cc:190-204 — cook_tcp.
fn cook_tcp(p: &Packet, buf: &mut [u8], is_v6: bool) {
    let base = U2_ALIGN_OFFSET + 14 + if is_v6 { 40 } else { 20 };
    buf[base..base + 2].copy_from_slice(&p.ptrs.sp.to_be_bytes()); // ground:192 th_sport
    buf[base + 2..base + 4].copy_from_slice(&p.ptrs.dp.to_be_bytes()); // ground:193 th_dport
    // ground:198 th_seq = htonl(1) "just to make wireshark happy"
    buf[base + 4..base + 8].copy_from_slice(&1u32.to_be_bytes());
    buf[base + 8..base + 12].copy_from_slice(&1u32.to_be_bytes()); // ground:199 th_ack = th_seq
    buf[base + 12] = 0x50; // ground:195 th_offx2 (required)
    buf[base + 13] = TH_ACK; // ground:196 th_flags
    buf[base + 14..base + 16].copy_from_slice(&8192u16.to_be_bytes()); // ground:200 th_win
    buf[base + 16..base + 18].copy_from_slice(&0u16.to_be_bytes()); // ground:202 th_sum
    buf[base + 18..base + 20].copy_from_slice(&0u16.to_be_bytes()); // ground:203 th_urp
}