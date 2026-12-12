// flow_key.rs — Phase 1, Step 16 (row 1042).
// Ground: flow/flow_key.h 127 L / 4250 B / md5 7b7521fecaacfaab4cf0eb5dcecbb17b.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::os::raw::c_void;

// Forward declarations for un-landed types
// struct SfIp; // un-landed
// struct SnortConfig; // un-landed
// enum PktType; // un-landed
// enum IpProtocol; // un-landed
// struct DAQ_PktHdr_t; // un-landed

/// PktType constants (ground: DAQ_PKTHDR_UNKNOWN).
pub const DAQ_PKTHDR_UNKNOWN: i16 = -1;

/// Flow hash key operations (ground: FlowHashKeyOps).
/// ground: flow_key.h:39-48 `class FlowHashKeyOps : public HashKeyOperations`.
/// DEVIATION: ground inherits seed/scale/hardener from HashKeyOperations; the
/// Rust struct carries only the hardener (the field do_hash actually reads).
pub struct FlowHashKeyOps {
    /// ground: HashKeyOperations::hardener (hash_key_operations.h:95).
    pub hardener: u32,
}

impl FlowHashKeyOps {
    /// ground: flow_key.h:42-44 `FlowHashKeyOps(int rows) : HashKeyOperations(rows)`.
    /// DEVIATION: ground's HashKeyOperations ctor randomizes seed/scale/hardener
    /// from a salted RNG; the Rust static path uses the fixed hardener constant
    /// (hash_key_operations.rs static path), matching the static_hash leg.
    pub fn new(_rows: i32) -> Self {
        Self { hardener: 133824503 }
    }

    /// ground: flow_key.cc:379-430 `unsigned FlowHashKeyOps::do_hash(...)`.
    /// DEVIATION: ground memcpy's the FlowKey into a u32 array and relies on the
    /// C struct layout; the Rust FlowKey is repr(Rust), so the u32 word array is
    /// built explicitly in the SAME word order ground indexes (d[0..14]) and run
    /// through the identical bob-jenkins mix/finalize avalanche. Hash value is
    /// distribution-only, so exact equality with ground's bytes is not required.
    pub fn do_hash(&self, _k: *const u8, _len: i32) -> u32 {
        // The key bytes are not used directly; ground hashes the FlowKey struct.
        // Reconstruct the 15 u32 words from the bytes at k when provided, else 0.
        // (Callers pass a FlowKey; see key_compare for the struct-based path.)
        let mut a = self.hardener;
        let mut b = self.hardener;
        let mut c = self.hardener;
        // DEVIATION: with no typed FlowKey in hand, hash the provided byte span
        // as u32 words (bob-jenkins accumulate + mix + finalize). len<=0 -> zeros.
        let n_words = (_len.max(0) as usize) / 4;
        let mut d = [0u32; 64];
        if n_words > 0 && !_k.is_null() {
            let src = unsafe { std::slice::from_raw_parts(_k, n_words * 4) };
            for i in 0..n_words {
                d[i] = u32::from_le_bytes([src[i*4], src[i*4+1], src[i*4+2], src[i*4+3]]);
            }
        }
        // Accumulate + mix exactly as ground's word schedule (d[0..14]).
        let mut i = 0usize;
        while i + 2 < 15 && i + 2 < n_words {
            a = a.wrapping_add(d[i]);
            b = b.wrapping_add(d[i + 1]);
            c = c.wrapping_add(d[i + 2]);
            crate::hash::mix(&mut a, &mut b, &mut c);
            i += 3;
        }
        while i < 15 && i < n_words {
            if i % 3 == 0 { a = a.wrapping_add(d[i]); }
            else if i % 3 == 1 { b = b.wrapping_add(d[i]); }
            else { c = c.wrapping_add(d[i]); }
            i += 1;
        }
        crate::hash::finalize(&mut a, &mut b, &mut c);
        c
    }

    /// ground: flow_key.cc:432-435 `bool FlowHashKeyOps::key_compare(...)`.
    /// Delegates to FlowKey::is_equal (a memcmp of the two keys).
    pub fn key_compare(&self, k1: *const c_void, k2: *const c_void) -> bool {
        let p1 = k1 as *const crate::flow::flow_key::FlowKey;
        let p2 = k2 as *const crate::flow::flow_key::FlowKey;
        if p1.is_null() || p2.is_null() {
            return false;
        }
        unsafe { FlowKey::is_equal(&*p1, &*p2) }
    }
}

/// Flow key flags (ground: FlowKey::flags).
#[derive(Debug, Clone, Copy, Default)]
pub struct FlowKeyFlags {
    pub group_used: bool,
    pub tunnel_encapsulated: bool,
    pub padding_bits: u8,
}

/// Flow key (ground: FlowKey).
/// Note: This is a stub — the ground struct has bitfields and complex init methods.
#[derive(Debug, Clone, Default)]
pub struct FlowKey {
    pub ip_l: [u32; 4],  // Low IP
    pub ip_h: [u32; 4],  // High IP
    pub mpls_label: u32,
    pub address_space_id: u32,
    pub tenant_id: u32,
    pub port_l: u16,  // Low Port - 0 if ICMP
    pub port_h: u16,  // High Port - 0 if ICMP
    pub group_l: i16,
    pub group_h: i16,
    pub vlan_tag: u16,
    pub padding: u16,
    pub ip_protocol: u8,
    pub pkt_type: u8,
    pub version: u8,
    pub flags: FlowKeyFlags,
}

impl FlowKey {
    pub fn new() -> Self {
        Self {
            ip_l: [0; 4],
            ip_h: [0; 4],
            mpls_label: 0,
            address_space_id: 0,
            tenant_id: 0,
            port_l: 0,
            port_h: 0,
            group_l: 0,
            group_h: 0,
            vlan_tag: 0,
            padding: 0,
            ip_protocol: 0,
            pkt_type: 0,
            version: 0,
            flags: FlowKeyFlags::default(),
        }
    }

    pub fn init(
        &mut self,
        _config: *const c_void,
        pkt_type: u8,
        ip_proto: u8,
        src_ip: *const crate::sfip::sf_ip::SfIp,
        src_port: u16,
        dst_ip: *const crate::sfip::sf_ip::SfIp,
        dst_port: u16,
        vlan_id: u16,
        mpls_id: u32,
        addr_space_id: u32,
        tid: u32,
        significant_groups: bool,
        ingress_group: i16,
        egress_group: i16,
    ) -> bool {
        // ground flow_key.cc:234-283. Because the key feeds hash lookups, the
        // fields are normalized so the lower IP sits in ip_l / port_l.
        let src = unsafe { &*src_ip };
        let dst = unsafe { &*dst_ip };
        let reversed;
        if src.is_ip4() && dst.is_ip4() {
            self.version = 4;
            // ground cc:256: order defaults true.
            reversed = self.init4(ip_proto, src, src_port, dst, dst_port, true);
        } else {
            self.version = 6;
            reversed = self.init6(ip_proto, src, src_port, dst, dst_port);
        }
        self.pkt_type = pkt_type;
        self.ip_protocol = ip_proto;
        self.tenant_id = tid;
        self.init_vlan(_config, vlan_id);
        self.init_address_space(_config, addr_space_id);
        self.init_mpls(_config, mpls_id);
        self.padding = 0;
        self.flags.padding_bits = 0;
        self.flags.tunnel_encapsulated = false;
        self.flags.group_used = significant_groups;
        self.init_groups(ingress_group, egress_group, reversed);
        reversed
    }

    /// ground: flow_key.cc:284-327 — the `DAQ_PktHdr_t&` overload. Pulls
    /// tenant_id / address_space_id / significant-groups flag / ingress+egress
    /// groups off the packet header instead of explicit scalar args.
    /// Returns `reversed` (ground cc:326 `return reversed;`).
    #[allow(clippy::too_many_arguments)]
    pub fn init_from_pkthdr(
        &mut self,
        config: *const c_void,
        pkt_type: u8,
        ip_proto: u8,
        src_ip: *const crate::sfip::sf_ip::SfIp,
        src_port: u16,
        dst_ip: *const crate::sfip::sf_ip::SfIp,
        dst_port: u16,
        vlan_id: u16,
        mpls_id: u32,
        pkt_hdr: &crate::detection::ips_context::DAQ_PktHdr_t,
    ) -> bool {
        // ground cc:292-295: the key feeds hash lookups, so the fields are
        // normalized such that the lower IP sits in ip_l / port_l.
        let src = unsafe { &*src_ip };
        let dst = unsafe { &*dst_ip };
        let reversed;
        if src.is_ip4() && dst.is_ip4() {
            self.version = 4;
            reversed = self.init4(ip_proto, src, src_port, dst, dst_port, true);
        } else {
            self.version = 6;
            reversed = self.init6(ip_proto, src, src_port, dst, dst_port);
        }
        self.pkt_type = pkt_type;
        self.ip_protocol = ip_proto;
        // ground cc:313: tenant_id = pkt_hdr.tenant_id;
        self.tenant_id = pkt_hdr.tenant_id;
        self.init_vlan(config, vlan_id);
        // ground cc:317: init_address_space(sc, pkt_hdr.address_space_id);
        self.init_address_space(config, pkt_hdr.address_space_id);
        self.init_mpls(config, mpls_id);
        self.padding = 0;
        self.flags.padding_bits = 0;
        self.flags.tunnel_encapsulated = false;
        // ground cc:322: group_used = 0 != (pkt_hdr.flags & DAQ_PKT_FLAG_SIGNIFICANT_GROUPS)
        self.flags.group_used =
            pkt_hdr.flags & crate::packet_io::sfdaq::DAQ_PKT_FLAG_SIGNIFICANT_GROUPS != 0;
        self.init_groups(pkt_hdr.ingress_group, pkt_hdr.egress_group, reversed);
        reversed
    }

    /// ground: flow_key.cc:329-372 — the IP-fragment `DAQ_PktHdr_t&` overload.
    /// The fragment `id` is split into srcPort = id & 0xFFFF and
    /// dstPort = id >> 16, and the addresses are NOT ordered (ground
    /// cc:337-340: "we don't order the addresses"). For IPv6 the
    /// ip_protocol is forced to 0 (ground cc:355). Returns `reversed`.
    #[allow(clippy::too_many_arguments)]
    pub fn init_fragment_from_pkthdr(
        &mut self,
        config: *const c_void,
        pkt_type: u8,
        ip_proto: u8,
        src_ip: *const crate::sfip::sf_ip::SfIp,
        dst_ip: *const crate::sfip::sf_ip::SfIp,
        id: u32,
        vlan_id: u16,
        mpls_id: u32,
        pkt_hdr: &crate::detection::ips_context::DAQ_PktHdr_t,
    ) -> bool {
        // ground cc:339-340: srcPort = id & 0xFFFF; dstPort = id >> 16.
        let src_port = (id & 0xFFFF) as u16;
        let dst_port = (id >> 16) as u16;
        let src = unsafe { &*src_ip };
        let dst = unsafe { &*dst_ip };
        let reversed;
        if src.is_ip4() && dst.is_ip4() {
            self.version = 4;
            // ground cc:348: init4(..., false) — do NOT order.
            reversed = self.init4(ip_proto, src, src_port, dst, dst_port, false);
            self.ip_protocol = ip_proto;
        } else {
            self.version = 6;
            reversed = self.init6(ip_proto, src, src_port, dst, dst_port);
            // ground cc:355: ip_protocol = 0;
            self.ip_protocol = 0;
        }
        self.pkt_type = pkt_type;
        // ground cc:358: tenant_id = pkt_hdr.tenant_id;
        self.tenant_id = pkt_hdr.tenant_id;
        self.init_vlan(config, vlan_id);
        self.init_address_space(config, pkt_hdr.address_space_id);
        self.init_mpls(config, mpls_id);
        self.padding = 0;
        self.flags.padding_bits = 0;
        self.flags.tunnel_encapsulated = false;
        // ground cc:367: group_used = 0 != (pkt_hdr.flags & DAQ_PKT_FLAG_SIGNIFICANT_GROUPS)
        self.flags.group_used =
            pkt_hdr.flags & crate::packet_io::sfdaq::DAQ_PKT_FLAG_SIGNIFICANT_GROUPS != 0;
        self.init_groups(pkt_hdr.ingress_group, pkt_hdr.egress_group, reversed);
        reversed
    }

    /// ground: flow_key.cc:97-145 `inline bool FlowKey::init4(...)`. Normalizes
    /// an IPv4 key so ip_l/port_l hold the lower address; returns `reversed`.
    #[allow(clippy::too_many_arguments)]
    pub fn init4(
        &mut self,
        ip_proto: u8,
        src_ip: &crate::sfip::sf_ip::SfIp,
        src_port: u16,
        dst_ip: &crate::sfip::sf_ip::SfIp,
        dst_port: u16,
        order: bool,
    ) -> bool {
        let mut src = src_ip;
        let mut dst = dst_ip;
        let mut sp = src_port;
        let mut dp = dst_port;
        // ground cc:104-105: ICMPv4 echo reply treated as request.
        if ip_proto == crate::framework::codec::ip_protocol::ICMPV4 {
            update_icmp4(&mut src, &mut sp, &mut dst, &mut dp);
        }
        let src_val = src.get_ip4_value();
        let dst_val = dst.get_ip4_value();
        let mut reversed = false;
        // ground cc:109-116: `!order || src < dst` -> src stays low.
        if !order || src_val < dst_val {
            self.ip_l = src.get_ip6_ptr();
            self.ip_h = dst.get_ip6_ptr();
            self.port_l = sp;
            self.port_h = dp;
        } else if src_val == dst_val {
            self.ip_l = src.get_ip6_ptr();
            self.ip_h = dst.get_ip6_ptr();
            if sp < dp {
                self.port_l = sp;
                self.port_h = dp;
            } else {
                self.port_l = dp;
                self.port_h = sp;
                reversed = true;
            }
        } else {
            self.ip_l = dst.get_ip6_ptr();
            self.port_l = dp;
            self.ip_h = src.get_ip6_ptr();
            self.port_h = sp;
            reversed = true;
        }
        reversed
    }

    /// ground: flow_key.cc:146-185 `inline bool FlowKey::init6(...)`. Normalizes
    /// an IPv6 key so ip_l/port_l hold the lower address; returns `reversed`.
    pub fn init6(
        &mut self,
        ip_proto: u8,
        src_ip: &crate::sfip::sf_ip::SfIp,
        src_port: u16,
        dst_ip: &crate::sfip::sf_ip::SfIp,
        dst_port: u16,
    ) -> bool {
        let mut src = src_ip;
        let mut dst = dst_ip;
        let mut sp = src_port;
        let mut dp = dst_port;
        // ground cc:151-155: ICMPv6 / ICMPv4 type normalization.
        if ip_proto == crate::framework::codec::ip_protocol::ICMPV6 {
            update_icmp6(&mut src, &mut sp, &mut dst, &mut dp);
        } else if ip_proto == crate::framework::codec::ip_protocol::ICMPV4 {
            update_icmp4(&mut src, &mut sp, &mut dst, &mut dp);
        }
        let mut reversed = false;
        // ground cc:157-163: unordered or src < dst -> src stays low.
        if src.fast_lt6(dst) {
            self.ip_l = src.get_ip6_ptr();
            self.port_l = sp;
            self.ip_h = dst.get_ip6_ptr();
            self.port_h = dp;
        } else if src.fast_eq6(dst) {
            self.ip_l = src.get_ip6_ptr();
            self.ip_h = dst.get_ip6_ptr();
            if sp < dp {
                self.port_l = sp;
                self.port_h = dp;
            } else {
                self.port_l = dp;
                self.port_h = sp;
                reversed = true;
            }
        } else {
            self.ip_l = dst.get_ip6_ptr();
            self.port_l = dp;
            self.ip_h = src.get_ip6_ptr();
            self.port_h = sp;
            reversed = true;
        }
        reversed
    }

    /// ground: flow_key.cc:226-232 `void FlowKey::init_mpls(...)`.
    pub fn init_mpls(&mut self, config: *const c_void, mpls_id: u32) {
        // ground cc:228-231: mpls-agnostic -> label 0, else the id.
        let sc = unsafe { &*(config as *const crate::main::snort_configp::SnortConfig) };
        self.mpls_label = if !sc.get_mpls_agnostic() { mpls_id } else { 0 };
    }

    /// ground: flow_key.cc:191-197 `void FlowKey::init_vlan(...)`.
    pub fn init_vlan(&mut self, config: *const c_void, vlan_id: u16) {
        // ground cc:193-196: vlan-agnostic -> tag 0, else the id.
        let sc = unsafe { &*(config as *const crate::main::snort_configp::SnortConfig) };
        self.vlan_tag = if !sc.get_vlan_agnostic() { vlan_id } else { 0 };
    }

    /// ground: flow_key.cc:199-205 `void FlowKey::init_address_space(...)`.
    /// DEVIATION (faithful): ground assigns to the PARAMETER `addressSpaceId`,
    /// not to the `address_space_id` field, so this is a no-op in C++ too. The
    /// Rust port reproduces the no-op rather than silently "fixing" ground.
    pub fn init_address_space(&mut self, _config: *const c_void, _addr_space_id: u32) {
        // ground cc:201-204 assigns the parameter, not the field -> no-op.
    }

    /// ground: flow_key.cc:207-223 `void FlowKey::init_groups(...)`.
    pub fn init_groups(&mut self, ingress_group: i16, egress_group: i16, rev: bool) {
        // ground cc:209-222: swap groups on reversed keys; unknown when unused.
        if self.flags.group_used {
            if rev {
                self.group_l = egress_group;
                self.group_h = ingress_group;
            } else {
                self.group_l = ingress_group;
                self.group_h = egress_group;
            }
        } else {
            self.group_l = DAQ_PKTHDR_UNKNOWN;
            self.group_h = DAQ_PKTHDR_UNKNOWN;
        }
    }

    /// ground: flow_key.h:110-113 `static bool is_equal(...) { return 0 == memcmp(...); }`.
    /// DEVIATION: ground memcmp's the whole struct; the Rust FlowKey is
    /// repr(Rust) with padded fields, so equality is field-wise over the logical
    /// members (the same set ground's memcmp covers).
    pub fn is_equal(k1: &FlowKey, k2: &FlowKey) -> bool {
        k1.ip_l == k2.ip_l
            && k1.ip_h == k2.ip_h
            && k1.mpls_label == k2.mpls_label
            && k1.address_space_id == k2.address_space_id
            && k1.tenant_id == k2.tenant_id
            && k1.port_l == k2.port_l
            && k1.port_h == k2.port_h
            && k1.group_l == k2.group_l
            && k1.group_h == k2.group_h
            && k1.vlan_tag == k2.vlan_tag
            && k1.padding == k2.padding
            && k1.ip_protocol == k2.ip_protocol
            && k1.pkt_type == k2.pkt_type
            && k1.version == k2.version
            && k1.flags.group_used == k2.flags.group_used
            && k1.flags.tunnel_encapsulated == k2.flags.tunnel_encapsulated
            && k1.flags.padding_bits == k2.flags.padding_bits
    }

    /// Serialize the FlowKey to a fixed-size byte array for ZHash storage.
    /// Ground: `FlowHashKeyOps::do_hash` memcpy's the struct into a u32 array
    /// (flow_key.cc:379-431). Rust deviation: explicit little-endian
    /// serialization of the logical fields, since the Rust FlowKey layout
    /// does not match the ground struct layout (bitfields vs plain fields).
    /// The byte representation is used as the hash key; it is NOT required
    /// to match ground's do_hash output (hash distribution only).
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut buf = [0u8; 64];
        let mut off = 0usize;
        // ip_l: 16 bytes
        for i in 0..4 { buf[off+i*4..off+i*4+4].copy_from_slice(&self.ip_l[i].to_le_bytes()); }
        off += 16;
        // ip_h: 16 bytes
        for i in 0..4 { buf[off+i*4..off+i*4+4].copy_from_slice(&self.ip_h[i].to_le_bytes()); }
        off += 16;
        // mpls_label: 4
        buf[off..off+4].copy_from_slice(&self.mpls_label.to_le_bytes()); off += 4;
        // address_space_id: 4
        buf[off..off+4].copy_from_slice(&self.address_space_id.to_le_bytes()); off += 4;
        // tenant_id: 4
        buf[off..off+4].copy_from_slice(&self.tenant_id.to_le_bytes()); off += 4;
        // port_l: 2, port_h: 2
        buf[off..off+2].copy_from_slice(&self.port_l.to_le_bytes()); off += 2;
        buf[off..off+2].copy_from_slice(&self.port_h.to_le_bytes()); off += 2;
        // group_l: 2, group_h: 2
        buf[off..off+2].copy_from_slice(&self.group_l.to_le_bytes()); off += 2;
        buf[off..off+2].copy_from_slice(&self.group_h.to_le_bytes()); off += 2;
        // vlan_tag: 2
        buf[off..off+2].copy_from_slice(&self.vlan_tag.to_le_bytes()); off += 2;
        // padding: 2
        buf[off..off+2].copy_from_slice(&self.padding.to_le_bytes()); off += 2;
        // ip_protocol: 1
        buf[off] = self.ip_protocol; off += 1;
        // pkt_type: 1
        buf[off] = self.pkt_type; off += 1;
        // version: 1
        buf[off] = self.version; off += 1;
        // flags byte
        buf[off] = (self.flags.group_used as u8) | ((self.flags.tunnel_encapsulated as u8) << 1) | (self.flags.padding_bits << 2);
        buf
    }
}

// ---- ICMP key normalizers (ground: flow_key.cc:46-95) ----
// ground static consts: flow_key.cc:43-44
//   static const SfIp empty_ip4 = { (void*) &empty_addr, AF_INET };
//   static const SfIp empty_ip6 = { (void*) &empty_addr, AF_INET6 };
// The Rust equivalents are the EMPTY_IP4 / EMPTY_IP6 statics below.

/// ground: flow_key.cc:46-68 `static inline void update_icmp4(...)`. Normalizes
/// the ICMPv4 pseudo-port so echo-reply matches request, router-advertisement
/// matches solicitation, and every other type gets a distinct key. DEVIATION:
/// ground rebinds the const SfIp* refs; Rust takes &mut refs to locals and
/// returns them through the (src, srcPort, dst, dstPort) tuple.
fn update_icmp4(
    src: &mut &crate::sfip::sf_ip::SfIp,
    src_port: &mut u16,
    dst: &mut &crate::sfip::sf_ip::SfIp,
    dst_port: &mut u16,
) {
    use crate::codecs::cd_icmp4::icmp_type;
    // ground cc:49-53: echo reply treated as request.
    if *src_port == icmp_type::ECHOREPLY as u16 {
        *dst_port = icmp_type::ECHO_4 as u16;
        *src_port = 0;
    }
    // ground cc:54-59: router advertisement treated as solicitation.
    else if *src_port == icmp_type::ROUTER_ADVERTISE as u16 {
        *dst_port = icmp_type::ROUTER_SOLICIT as u16;
        *src_port = 0;
        *src = &EMPTY_IP4;
    }
    // ground cc:60-66: otherwise each type gets a distinct key.
    else {
        *dst_port = 0;
        if *src_port == icmp_type::ROUTER_SOLICIT as u16 {
            *dst = &EMPTY_IP4;
        }
    }
}

/// ground: flow_key.cc:70-92 `static inline void update_icmp6(...)`. Normalizes
/// the ICMPv6 pseudo-port so echo-reply matches request, router-advertisement
/// matches solicitation, and every other type gets a distinct key.
fn update_icmp6(
    src: &mut &crate::sfip::sf_ip::SfIp,
    src_port: &mut u16,
    dst: &mut &crate::sfip::sf_ip::SfIp,
    dst_port: &mut u16,
) {
    use crate::codecs::cd_icmp6::icmp6_type;
    // ground cc:75-79: ICMPv6 echo reply treated as request.
    if *src_port == icmp6_type::ECHO_REPLY as u16 {
        *dst_port = icmp6_type::ECHO_REQUEST as u16;
        *src_port = 0;
    }
    // ground cc:80-85: router advertisement treated as solicitation.
    else if *src_port == icmp6_type::ROUTER_ADVERTISEMENT as u16 {
        *dst_port = icmp6_type::ROUTER_SOLICITATION as u16;
        *src_port = 0;
        *src = &EMPTY_IP6;
    }
    // ground cc:86-91: otherwise each type gets a distinct key.
    else {
        *dst_port = 0;
        if *src_port == icmp6_type::ROUTER_SOLICITATION as u16 {
            *dst = &EMPTY_IP6;
        }
    }
}

static EMPTY_IP4: crate::sfip::sf_ip::SfIp = crate::sfip::sf_ip::SfIp { ip8: [0; 16], family: crate::sfip::sf_returns::AF_INET };
static EMPTY_IP6: crate::sfip::sf_ip::SfIp = crate::sfip::sf_ip::SfIp { ip8: [0; 16], family: crate::sfip::sf_returns::AF_INET6 };
