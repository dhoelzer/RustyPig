//! IpApi - ground: protocols/ip.h:36-126 (class IpApi), protocols/ip.cc:32-269
//! The IP layer API: a discriminated union over IPv4/IPv6 header pointers
//! plus source/destination SfIp addresses.
//!
//! Ground private members (ip.h:122-125):
//!   SfIp src = {};
//!   SfIp dst = {};
//!   const void* iph = nullptr;
//!   Type type = IAT_NONE;
//!
//! DEVIATION: ground stores iph as `const void*` and casts per-type.
//! Rust stores a typed enum wrapper (IpApiHeader) instead — safer, no void casts.
//!
//! ASSUMPTION (byte order): Ipv4/Ipv6 wire structs in this tree keep their
//! integer fields in network byte order (source_address()/version() confirm
//! this by applying from_be / >> nibble). set_ip4/set_ip6 copy the address
//! bytes in native memory order to mirror ground's raw-byte SfIp::set(); the
//! future parser row that populates these structs will confirm the convention.

use crate::sfip::sf_ip::SfIp;
use crate::sfip::sf_returns::{AF_INET, AF_INET6};

/// ground: ipv4.h:38 `constexpr uint8_t IP4_HEADER_LEN = 20;`
pub const IP4_HEADER_LEN: u8 = 20;

/// ground: ipv6.h:31 `constexpr uint8_t IP6_HEADER_LEN = 40;`
pub const IP6_HEADER_LEN: u8 = 40;

/// ground: ip.h:39 `enum Type { IAT_NONE, IAT_4, IAT_6, IAT_DATA };`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum IpApiType {
    /// ground: IAT_NONE (ip.h:39)
    #[default]
    None = 0,
    /// ground: IAT_4 (ip.h:39)
    Ipv4 = 1,
    /// ground: IAT_6 (ip.h:39)
    Ipv6 = 2,
    /// ground: IAT_DATA (ip.h:39) — addresses set directly, no header
    Data = 3,
}

/// Typed wrapper for the header pointer (DEVIATION from ground's `const void*`).
#[derive(Debug, Clone, Copy)]
pub enum IpApiHeader {
    /// Points to an Ipv4 header on the wire.
    V4(*const crate::protocols::ipv4::Ipv4),
    /// Points to an Ipv6 header on the wire.
    V6(*const crate::protocols::ipv6::Ipv6),
}

/// ground: ip.h:36 `class SO_PUBLIC IpApi`
#[derive(Debug, Clone)]
pub struct IpApi {
    /// ground: ip.h:122 `SfIp src = {};`
    pub src: SfIp,
    /// ground: ip.h:123 `SfIp dst = {};`
    pub dst: SfIp,
    /// ground: ip.h:124 `const void* iph = nullptr;`
    /// DEVIATION: typed enum instead of raw void pointer.
    pub iph: Option<IpApiHeader>,
    /// ground: ip.h:125 `Type type = IAT_NONE;`
    pub type_: IpApiType,
}

impl Default for IpApi {
    fn default() -> Self {
        Self::new()
    }
}

impl IpApi {
    /// ground: ip.h:43 `IpApi() = default;` — trivial constructor.
    pub fn new() -> Self {
        IpApi {
            src: SfIp::new(),
            dst: SfIp::new(),
            iph: None,
            type_: IpApiType::None,
        }
    }

    /// ground: ip.cc:32-38 `void IpApi::reset()`
    pub fn reset(&mut self) {
        self.type_ = IpApiType::None;
        self.iph = None;
        self.src.clear();
        self.dst.clear();
    }

    /// ground: ip.cc:40-47 `void IpApi::set(const IP4Hdr* h4)`
    /// DEVIATION: takes a typed Ipv4 pointer; ground casts from void*.
    pub unsafe fn set_ip4(&mut self, h4: *const crate::protocols::ipv4::Ipv4) {
        self.iph = Some(IpApiHeader::V4(h4));
        self.type_ = IpApiType::Ipv4;
        // ground: src.set(&h4->ip_src, AF_INET); dst.set(&h4->ip_dst, AF_INET);
        // SAFETY: caller guarantees h4 is a live Ipv4 header.
        // FIX: use read_unaligned — h4 may point into a packet buffer at an
        // unaligned offset (e.g. Ethernet 14 bytes -> IP header at offset 14).
        let s = unsafe { std::ptr::read_unaligned(h4) };
        self.src.set_raw(&s.saddr.to_ne_bytes(), AF_INET);
        self.dst.set_raw(&s.daddr.to_ne_bytes(), AF_INET);
    }

    /// ground: ip.cc:49-56 `void IpApi::set(const IP6Hdr* h6)`
    /// DEVIATION: takes a typed Ipv6 pointer; ground casts from void*.
    pub unsafe fn set_ip6(&mut self, h6: *const crate::protocols::ipv6::Ipv6) {
        self.iph = Some(IpApiHeader::V6(h6));
        self.type_ = IpApiType::Ipv6;
        // ground: src.set(&h6->ip6_src, AF_INET6); dst.set(&h6->ip6_dst, AF_INET6);
        // SAFETY: caller guarantees h6 is a live Ipv6 header.
        // FIX: use read_unaligned — h6 may point into a packet buffer at an
        // unaligned offset.
        let s = unsafe { std::ptr::read_unaligned(h6) };
        let saddr = unsafe { std::slice::from_raw_parts(s.saddr.as_ptr() as *const u8, 16) };
        let daddr = unsafe { std::slice::from_raw_parts(s.daddr.as_ptr() as *const u8, 16) };
        self.src.set_raw(saddr, AF_INET6);
        self.dst.set_raw(daddr, AF_INET6);
    }

    /// ground: ip.cc:58-64 `void IpApi::set(const SfIp& sip, const SfIp& dip)`
    pub fn set_addresses(&mut self, sip: &SfIp, dip: &SfIp) {
        self.type_ = IpApiType::Data;
        self.src = sip.clone();
        self.dst = dip.clone();
        self.iph = None;
    }

    /// ground: ip.cc:66-84 `bool IpApi::set(const uint8_t* raw_ip_data)`
    /// Sniffs the version nibble, dispatches to set_ip4 or set_ip6.
    pub unsafe fn set_from_raw(&mut self, raw_ip_data: *const u8) -> bool {
        // ground: const IP4Hdr* h4 = reinterpret_cast<const IP4Hdr*>(raw_ip_data);
        // ground: if (h4->ver() == 4) { set(h4); return true; }
        // SAFETY: caller guarantees raw_ip_data is a live first byte.
        let verhl = unsafe { *raw_ip_data };
        if (verhl >> 4) == 4 {
            // SAFETY: verhl>>4==4 confirms an Ipv4 header at raw_ip_data.
            unsafe { self.set_ip4(raw_ip_data as *const crate::protocols::ipv4::Ipv4) };
            return true;
        }
        // ground: const IP6Hdr* h6 = reinterpret_cast<const IP6Hdr*>(raw_ip_data);
        // ground: if (h6->ver() == 6) { set(h6); return true; }
        if (verhl >> 4) == 6 {
            // SAFETY: verhl>>4==6 confirms an Ipv6 header at raw_ip_data.
            unsafe { self.set_ip6(raw_ip_data as *const crate::protocols::ipv6::Ipv6) };
            return true;
        }
        false
    }

    /// ground: ip.cc:86-90 `void IpApi::update(const SfIp& sip, const SfIp& dip)`
    pub fn update(&mut self, sip: &SfIp, dip: &SfIp) {
        self.src = sip.clone();
        self.dst = dip.clone();
    }

    // ---- predicates (ip.h:74-84) ----

    /// ground: ip.h:74-75 `inline bool is_valid() const { return (type != IAT_NONE); }`
    pub fn is_valid(&self) -> bool {
        self.type_ != IpApiType::None
    }

    /// ground: ip.h:77-78 `inline bool is_ip6() const { return (type == IAT_6); }`
    pub fn is_ip6(&self) -> bool {
        self.type_ == IpApiType::Ipv6
    }

    /// ground: ip.h:80-81 `inline bool is_ip4() const { return (type == IAT_4); }`
    pub fn is_ip4(&self) -> bool {
        self.type_ == IpApiType::Ipv4
    }

    /// ground: ip.h:83-84 `inline bool is_ip() const { return is_ip4() or is_ip6(); }`
    pub fn is_ip(&self) -> bool {
        self.is_ip4() || self.is_ip6()
    }

    // ---- header accessors (ip.h:86-91) ----

    /// ground: ip.h:86-88 `inline const IP4Hdr* get_ip4h() const`
    pub fn get_ip4h(&self) -> Option<*const crate::protocols::ipv4::Ipv4> {
        match self.iph {
            Some(IpApiHeader::V4(p)) => Some(p),
            _ => None,
        }
    }

    /// ground: ip.h:89-91 `inline const IP6Hdr* get_ip6h() const`
    pub fn get_ip6h(&self) -> Option<*const crate::protocols::ipv6::Ipv6> {
        match self.iph {
            Some(IpApiHeader::V6(p)) => Some(p),
            _ => None,
        }
    }

    // ---- address accessors (ip.h:92-97) ----

    /// ground: ip.h:92-93 `inline const SfIp* get_src() const`
    pub fn get_src(&self) -> Option<&SfIp> {
        if self.type_ != IpApiType::None {
            Some(&self.src)
        } else {
            None
        }
    }

    /// ground: ip.h:95-96 `inline const SfIp* get_dst() const`
    pub fn get_dst(&self) -> Option<&SfIp> {
        if self.type_ != IpApiType::None {
            Some(&self.dst)
        } else {
            None
        }
    }

    // ---- IP4 option accessors (ip.h:99, 103) ----

    /// ground: ip.h:99-100 `inline uint8_t get_ip_opt_len() const`
    pub unsafe fn get_ip_opt_len(&self) -> u8 {
        if self.type_ == IpApiType::Ipv4 {
            if let Some(IpApiHeader::V4(p)) = self.iph {
                // ground: ((const IP4Hdr*)iph)->get_opt_len()  — ipv4.h:96: hlen() - IP4_HEADER_LEN
                unsafe { (*p).header_length().wrapping_sub(IP4_HEADER_LEN) }
            } else {
                0
            }
        } else {
            0
        }
    }

    /// ground: ip.h:103-104 `inline const uint8_t* get_ip_opt_data() const`
    pub unsafe fn get_ip_opt_data(&self) -> Option<*const u8> {
        if self.type_ == IpApiType::Ipv4 {
            if let Some(IpApiHeader::V4(p)) = self.iph {
                // ground: reinterpret_cast<const uint8_t*>(iph) + IP4_HEADER_LEN
                Some(unsafe { (p as *const u8).add(IP4_HEADER_LEN as usize) })
            } else {
                None
            }
        } else {
            None
        }
    }

    // ---- field accessors dispatching on type (ip.cc:92-163) ----

    /// ground: ip.cc:92-101 `uint16_t IpApi::tos() const`
    pub unsafe fn tos(&self) -> u16 {
        match self.iph {
            Some(IpApiHeader::V4(p)) => unsafe { (*p).tos() as u16 },
            // ground: ((const IP6Hdr*)iph)->tos() — ipv6.h:88
            // tos = (ntohl(ip6_vtf) & 0x0FF00000) >> 20  == 8-bit traffic class
            Some(IpApiHeader::V6(p)) => unsafe { (*p).traffic_class() as u16 },
            None => 0,
        }
    }

    /// ground: ip.cc:103-112 `uint8_t IpApi::ttl() const`
    pub unsafe fn ttl(&self) -> u8 {
        match self.iph {
            Some(IpApiHeader::V4(p)) => unsafe { (*p).ttl() },
            // ground: ((const IP6Hdr*)iph)->hop_lim() — ipv6.h:81
            Some(IpApiHeader::V6(p)) => unsafe { (*p).hop_limit() },
            None => 0,
        }
    }

    /// ground: ip.cc:118-127 `IpProtocol IpApi::proto() const`
    /// DEVIATION: returns u8 (IpProtocol enum not ported); 0 == PROTO_NOT_SET.
    pub unsafe fn proto(&self) -> u8 {
        match self.iph {
            Some(IpApiHeader::V4(p)) => unsafe { (*p).protocol() },
            // ground: ((const IP6Hdr*)iph)->next() — ipv6.h:78
            Some(IpApiHeader::V6(p)) => unsafe { (*p).next_header() },
            None => 0,
        }
    }

    /// ground: ip.cc:131-140 `uint16_t IpApi::raw_len() const`
    pub unsafe fn raw_len(&self) -> u16 {
        match self.iph {
            // ground: ((const IP4Hdr*)iph)->raw_len() — ipv4.h:113 (raw ip_len field)
            Some(IpApiHeader::V4(p)) => unsafe { (*p).tot_len },
            // ground: ((const IP6Hdr*)iph)->raw_len() — ipv6.h:166 (raw payload_len field)
            Some(IpApiHeader::V6(p)) => unsafe { (*p).payload_len },
            None => 0,
        }
    }

    /// ground: ip.cc:142-151 `uint8_t IpApi::hlen() const`
    pub unsafe fn hlen(&self) -> u8 {
        match self.iph {
            Some(IpApiHeader::V4(p)) => unsafe { (*p).header_length() },
            // ground: ipv6.h:95 `return IP6_HEADER_LEN;` (constant 40)
            Some(IpApiHeader::V6(_)) => IP6_HEADER_LEN,
            None => 0,
        }
    }

    /// ground: ip.cc:153-162 `uint8_t IpApi::ver() const`
    pub unsafe fn ver(&self) -> u8 {
        match self.iph {
            Some(IpApiHeader::V4(p)) => unsafe { (*p).version() },
            Some(IpApiHeader::V6(p)) => unsafe { (*p).version() },
            None => 0,
        }
    }

    /// ground: ip.cc:176-184 `uint32_t IpApi::id() const`
    /// DEVIATION: the IPv6 path needs layer::get_inner_ip6_frag() (not ported);
    /// returns 0 for Ipv6 as a fallback.
    pub unsafe fn id(&self) -> u32 {
        if self.type_ == IpApiType::Ipv4 {
            if let Some(IpApiHeader::V4(p)) = self.iph {
                return unsafe { (*p).identification() as u32 };
            }
        }
        // ground: IPv6 path consults layer::get_inner_ip6_frag() — not ported.
        0
    }

    /// ground: ip.cc:192-200 `uint16_t IpApi::off() const`
    /// DEVIATION: the IPv6 path needs layer::get_inner_ip6_frag() (not ported).
    pub unsafe fn off(&self) -> u16 {
        if self.type_ == IpApiType::Ipv4 {
            if let Some(IpApiHeader::V4(p)) = self.iph {
                // ground: ((const IP4Hdr*)iph)->off() — ipv4.h:64
                // off = (ntohs(ip_off) & 0x1FFF) << 3
                return unsafe { ((*p).frag_off.to_be() & 0x1FFF) << 3 };
            }
        }
        0
    }

    /// ground: ip.cc:208-216 `uint16_t IpApi::off_w_flags() const`
    /// DEVIATION: the IPv6 path needs layer::get_inner_ip6_frag() (not ported).
    pub unsafe fn off_w_flags(&self) -> u16 {
        if self.type_ == IpApiType::Ipv4 {
            if let Some(IpApiHeader::V4(p)) = self.iph {
                // ground: ((const IP4Hdr*)iph)->off_w_flags() — ipv4.h:58
                return unsafe { (*p).frag_off.to_be() };
            }
        }
        0
    }

    /// ground: ip.cc:224-233 `const uint8_t* IpApi::ip_data() const`
    pub unsafe fn ip_data(&self) -> Option<*const u8> {
        match self.iph {
            // ground: reinterpret_cast<const uint8_t*>(iph) + ((const IP4Hdr*)iph)->hlen()
            Some(IpApiHeader::V4(p)) => Some(unsafe { (p as *const u8).add((*p).header_length() as usize) }),
            // ground: reinterpret_cast<const uint8_t*>(iph) + ((const IP6Hdr*)iph)->hlen()
            Some(IpApiHeader::V6(p)) => Some(unsafe { (p as *const u8).add(IP6_HEADER_LEN as usize) }),
            None => None,
        }
    }

    /// ground: ip.cc:236-244 `uint16_t IpApi::actual_ip_len() const`
    pub unsafe fn actual_ip_len(&self) -> u16 {
        match self.iph {
            Some(IpApiHeader::V4(p)) => unsafe { (*p).total_length() },
            Some(IpApiHeader::V6(p)) => unsafe { (*p).payload_length() },
            None => 0,
        }
    }

    /// ground: ip.cc:247-255 `uint16_t IpApi::dgram_len() const`
    pub unsafe fn dgram_len(&self) -> u16 {
        match self.iph {
            Some(IpApiHeader::V4(p)) => unsafe { (*p).total_length() },
            // ground: ((const IP6Hdr*)iph)->len() + IP6_HEADER_LEN
            Some(IpApiHeader::V6(p)) => unsafe { (*p).payload_length() + IP6_HEADER_LEN as u16 },
            None => 0,
        }
    }

    /// ground: ip.cc:258-266 `uint16_t IpApi::pay_len() const`
    pub unsafe fn pay_len(&self) -> u16 {
        match self.iph {
            // ground: ((const IP4Hdr*)iph)->len() - ((const IP4Hdr*)iph)->hlen()
            Some(IpApiHeader::V4(p)) => unsafe { (*p).total_length().wrapping_sub((*p).header_length() as u16) },
            Some(IpApiHeader::V6(p)) => unsafe { (*p).payload_length() },
            None => 0,
        }
    }
}

/// ground: ip.cc:165-170 `bool operator==(const IpApi& lhs, const IpApi& rhs)`
/// Ground comment: "FIXIT-H is this really supposed to be a shallow compare?"
impl PartialEq for IpApi {
    fn eq(&self, other: &Self) -> bool {
        // ground: if (lhs.type != rhs.type) return false; return (lhs.iph == rhs.iph);
        if self.type_ != other.type_ {
            return false;
        }
        // DEVIATION: compare typed enum discriminant instead of raw void*.
        match (self.iph, other.iph) {
            (None, None) => true,
            (Some(IpApiHeader::V4(a)), Some(IpApiHeader::V4(b))) => a == b,
            (Some(IpApiHeader::V6(a)), Some(IpApiHeader::V6(b))) => a == b,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ip_api_new() {
        let api = IpApi::new();
        assert!(!api.is_valid());
        assert!(!api.is_ip4());
        assert!(!api.is_ip6());
        assert!(!api.is_ip());
    }

    #[test]
    fn test_ip_api_reset() {
        let mut api = IpApi::new();
        api.type_ = IpApiType::Data;
        api.reset();
        assert_eq!(api.type_, IpApiType::None);
        assert!(!api.is_valid());
    }

    #[test]
    fn test_ip_api_equality() {
        let a = IpApi::new();
        let b = IpApi::new();
        assert_eq!(a, b);
        let mut c = IpApi::new();
        c.type_ = IpApiType::Data;
        assert_ne!(a, c);
    }

    #[test]
    fn test_ip_api_set_addresses() {
        let mut api = IpApi::new();
        let sip = SfIp::new();
        let dip = SfIp::new();
        api.set_addresses(&sip, &dip);
        assert_eq!(api.type_, IpApiType::Data);
        assert!(api.is_valid());
        assert!(!api.is_ip4());
        assert!(!api.is_ip6());
    }
}