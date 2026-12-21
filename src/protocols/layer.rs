//! `protocols/layer.h` (224 L, md5 `4f02062b833180307b4e6518da00cfb1`).
//!
//! Packet contains a Layer for each decoded encapsulation.
//! Ground: `/opt/data/snort3-src/src/protocols/layer.h`.
//!
//! Deviations:
//! - The C `Layer` struct — the Rust landing integrates this into this module.
//! - `ProtocolId` — folded as u32 per the KD sections.


/// `Layer` (layer.h:31-35).
/// Layer structure.
#[repr(C)]
pub struct Layer {
    /// `start` (layer.h:32).
    pub start: *const u8,
    /// `prot_id` (layer.h:33).
    pub prot_id: u32,
    /// `length` (layer.h:34).
    pub length: u16,
}

/// ground: `const Layer* get_mpls_layer(const Packet* const)` (layer.h:138, cc:140-148)
/// Body: `find_layer(p->layers, p->num_layers, ETHERTYPE_MPLS_UNICAST, ETHERTYPE_MPLS_MULTICAST)`
/// DEVIATION: ground is a free function; Rust is an associated function on Packet.
/// The decoder (not yet ported) populates `p->layers`; this returns null until then.
/// ground: layer.h:107-116 `struct TunnelInfo` — encapsulation tunnel
/// information for multi-layer visibility. DEVIATION: ground `SfIp src_ip{}`
/// default-constructs to AF_UNSPEC zero; Rust `SfIp::default()` matches.
/// `ip_proto` defaults to IpProtocol::PROTO_NOT_SET (255); Rust u8 255.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInfo {
    /// ground: `ProtocolId tunnel_type = ProtocolId::PROTO_NOT_SET;`
    pub tunnel_type: u32,
    /// ground: `SfIp src_ip{};` — outer IP source
    pub src_ip: crate::sfip::sf_ip::SfIp,
    /// ground: `SfIp dst_ip{};` — outer IP destination
    pub dst_ip: crate::sfip::sf_ip::SfIp,
    /// ground: `uint16_t src_port = 0;` — outer source port (0 if N/A)
    pub src_port: u16,
    /// ground: `uint16_t dst_port = 0;` — outer dest port (0 if N/A)
    pub dst_port: u16,
    /// ground: `IpProtocol ip_proto = IpProtocol::PROTO_NOT_SET;` — protocol
    /// number (e.g., 17 for UDP, 47 for GRE). DEVIATION: u8; 255 == PROTO_NOT_SET.
    pub ip_proto: u8,
    /// ground: `bool has_ports = false;` — true if tunnel uses ports (UDP-based)
    pub has_ports: bool,
}

impl Default for TunnelInfo {
    fn default() -> Self {
        TunnelInfo {
            tunnel_type: crate::protocols::protocol_id::ProtocolId::PROTO_NOT_SET.0 as u32,
            src_ip: crate::sfip::sf_ip::SfIp::default(),
            dst_ip: crate::sfip::sf_ip::SfIp::default(),
            src_port: 0,
            dst_port: 0,
            ip_proto: 255,
            has_ports: false,
        }
    }
}

/// ground: layer.cc:49-63 `static inline const uint8_t*
/// find_inner_layer(const Layer* lyr, uint8_t num_layers, ProtocolId
/// prot_id)` — walk innermost-to-outermost; return the first Layer whose
/// prot_id matches (its `start` bytes), else None (ground nullptr).
/// DEVIATION: ground is a file-static free function; Rust makes it pub
/// (the arp_spoof eval + the three getters below ride it). Null layers ->
/// None (ground would fault; the C callers gate on populated packets).
pub fn find_inner_layer(
    lyr: *const Layer,
    num_layers: u8,
    prot_id: crate::protocols::protocol_id::ProtocolId,
) -> Option<*const u8> {
    // ground layer.cc:49-63: tmp = num_layers-1; lyr = &lyr[tmp];
    // for (i = tmp; i >= 0; i--) { if (lyr->prot_id == prot_id) return
    // lyr->start; lyr--; } return nullptr;
    if lyr.is_null() {
        return None;
    }
    let mut i = num_layers as i32 - 1;
    while i >= 0 {
        let layer = unsafe { &*lyr.offset(i as isize) };
        if layer.prot_id == prot_id.0 as u32 {
            return Some(layer.start);
        }
        i -= 1;
    }
    None
}

/// ground: layer.cc:65-80 the TWO-prot_id find_inner_layer overload —
/// identical walk, matching EITHER id. (Used by get_arp_layer.)
pub fn find_inner_layer2(
    lyr: *const Layer,
    num_layers: u8,
    prot_id1: crate::protocols::protocol_id::ProtocolId,
    prot_id2: crate::protocols::protocol_id::ProtocolId,
) -> Option<*const u8> {
    if lyr.is_null() {
        return None;
    }
    let mut i = num_layers as i32 - 1;
    while i >= 0 {
        let layer = unsafe { &*lyr.offset(i as isize) };
        if layer.prot_id == prot_id1.0 as u32 || layer.prot_id == prot_id2.0 as u32 {
            return Some(layer.start);
        }
        i -= 1;
    }
    None
}

impl crate::protocols::packet::Packet {
    /// ground: `const Layer* get_mpls_layer(const Packet* const)` (layer.cc:140-148)
    pub fn get_mpls_layer(&self) -> Option<*const Layer> {
        if self.layers.is_null() {
            return None;
        }
        unsafe {
            let lyr = self.layers;
            let mut i = self.num_layers as i32 - 1;
            while i >= 0 {
                let layer = &*lyr.offset(i as isize);
                if layer.prot_id == crate::codecs::cd_mpls::ETHERTYPE_MPLS_UNICAST as u32
                    || layer.prot_id == crate::codecs::cd_mpls::ETHERTYPE_MPLS_MULTICAST as u32
                {
                    return Some(layer as *const Layer);
                }
                i -= 1;
            }
            None
        }
    }

    /// ground: `const uint8_t* get_root_layer(const Packet* const p)`
    /// (layer.cc:258-264) — "since token ring is the grinder, its the
    /// beginning of the packet": layers[0].start when num_layers > 0,
    /// else None (ground nullptr).
    pub fn get_root_layer(&self) -> Option<*const u8> {
        // ground cc:261-263
        if self.num_layers > 0 && !self.layers.is_null() {
            unsafe { Some((*self.layers).start) }
        } else {
            None
        }
    }

    /// ground: `const eth::EtherHdr* get_eth_layer(const Packet* const p)`
    /// (layer.cc:180-191). Body: find_inner_layer(lyr, num_layers,
    /// ETHERTYPE_TRANS_ETHER_BRIDGING) else get_root_layer(p) — "if no
    /// inner eth layer, assume root layer is eth (callers job to
    /// confirm)". DEVIATION: ground reinterprets the bytes to
    /// eth::EtherHdr*; the Rust twin returns the Layer::start bytes —
    /// the arp_spoof eval reads dst/src off those bytes itself (the
    /// get_vlan_layer raw-bytes precedent).
    pub fn get_eth_layer(&self) -> Option<*const u8> {
        // ground cc:185-190
        let eh = find_inner_layer(
            self.layers,
            self.num_layers,
            crate::protocols::protocol_id::ProtocolId::ETHERTYPE_TRANS_ETHER_BRIDGING,
        );
        // ground cc:190: return eh ? eh : get_root_layer(p);
        match eh {
            Some(ptr) => Some(ptr),
            None => self.get_root_layer(),
        }
    }

    /// ground: `const arp::EtherARP* get_arp_layer(const Packet* const p)`
    /// (layer.cc:104-112) — find_inner_layer over BOTH ETHERTYPE_ARP and
    /// ETHERTYPE_REVARP (the 2-id overload). DEVIATION: ground
    /// reinterprets to arp::EtherARP*; the Rust twin returns the Layer::
    /// start bytes — the eval overlays the 28-byte EtherARP shape.
    pub fn get_arp_layer(&self) -> Option<*const u8> {
        // ground cc:109-111
        find_inner_layer2(
            self.layers,
            self.num_layers,
            crate::protocols::protocol_id::ProtocolId::ETHERTYPE_ARP,
            crate::protocols::protocol_id::ProtocolId::ETHERTYPE_REVARP,
        )
    }

    /// ground: `const wlan::WifiHdr* get_wifi_layer(const Packet* const p)`
    /// (layer.cc:193-200) — find_inner_layer over ETHERNET_802_11.
    /// DEVIATION: ground reinterprets to wlan::WifiHdr*; the Rust twin
    /// returns the Layer::start bytes — the eval overlays the 24-byte
    /// 3-address WifiHdr shape (wlan.h:29-37).
    pub fn get_wifi_layer(&self) -> Option<*const u8> {
        // ground cc:198-199
        find_inner_layer(
            self.layers,
            self.num_layers,
            crate::protocols::protocol_id::ProtocolId::ETHERNET_802_11,
        )
    }

    /// ground: `const vlan::VlanTagHdr* get_vlan_layer(const Packet* const p)`
    /// (layer.h:130, layer.cc:149-155).
    /// DEVIATION: ground is a free function returning `*const vlan::VlanTagHdr`
    /// (raw `uint16_t vth_pri_cfi_vlan, uint16_t vth_proto`). The Rust `Vlan`
    /// struct (protocols/vlan.rs) has a different field layout (priority/
    /// drop_eligible/vlan_id/ether_type as u8/u8/u16/u16), so this returns the
    /// layer's raw `start` bytes as `*const u8`; callers reading vid()/pcp()
    /// must interpret per the ground layout (vth_pri_cfi_vlan at offset 0).
    /// Returns None if no layers are populated.
    pub fn get_vlan_layer(&self) -> Option<*const u8> {
        debug_assert!(
            self.proto_bits & crate::framework::decode_data::PROTO_BIT__VLAN != 0,
            "get_vlan_layer: PROTO_BIT__VLAN not set"
        );
        debug_assert!(
            (self.vlan_idx as u32) < self.num_layers as u32,
            "get_vlan_layer: vlan_idx out of range"
        );
        if self.layers.is_null() {
            return None;
        }
        // ground: const Layer* lyr = p->layers + p->vlan_idx;
        //         return reinterpret_cast<const vlan::VlanTagHdr*>(lyr->start);
        let lyr = unsafe { &*self.layers.offset(self.vlan_idx as isize) };
        Some(lyr.start)
    }

    /// ground: `const vlan::VlanTagHdr* get_outer_vlan_layer(const Packet* const p)`
    /// (layer.h:131, layer.cc:157-164). DEVIATION: see get_vlan_layer above.
    /// Returns None when vlan_idx_outer is 0 (ground returns nullptr) or no
    /// layers are populated.
    pub fn get_outer_vlan_layer(&self) -> Option<*const u8> {
        // ground: if (!p->vlan_idx_outer) return nullptr;
        if self.vlan_idx_outer == 0 {
            return None;
        }
        debug_assert!(
            (self.vlan_idx_outer as u32) < self.num_layers as u32,
            "get_outer_vlan_layer: vlan_idx_outer out of range"
        );
        if self.layers.is_null() {
            return None;
        }
        let lyr = unsafe { &*self.layers.offset(self.vlan_idx_outer as isize) };
        Some(lyr.start)
    }

    /// ground: `bool set_outer_ip_api(const Packet* const p, ip::IpApi& api, int8_t& curr_layer)`
    /// (layer.h:208, layer.cc:391-434) — walks layers outward-to-inward from curr_layer,
    /// setting api from the first IP layer found. On success, curr_layer points past
    /// the IP layer; returns true if an IP layer was found, false otherwise.
    /// DEVIATION: ground is a free function; Rust is an associated function on Packet.
    /// The decoder (not yet ported) populates p->layers; this walks them faithfully once populated.
    pub unsafe fn set_outer_ip_api(
        &self,
        api: &mut crate::protocols::ip_api::IpApi,
        curr_layer: &mut i8,
    ) -> bool {
        if self.layers.is_null() {
            return false;
        }
        let num_layers = self.num_layers;
        if *curr_layer < 0 || (*curr_layer as u8) >= num_layers {
            return false;
        }

        let mut idx = *curr_layer as i32;
        loop {
            // SAFETY: idx in [0, num_layers); layers is non-null (checked above).
            let lyr = unsafe { &*self.layers.offset(idx as isize) };
            // ground: case ProtocolId::ETHERTYPE_IPV4: case ProtocolId::IPIP:
            if lyr.prot_id == crate::framework::codec::protocol_id::ETHERTYPE_IPV4 as u32
                || lyr.prot_id == crate::framework::codec::protocol_id::IPIP as u32
            {
                let ip4h = lyr.start as *const crate::protocols::ipv4::Ipv4;
                // SAFETY: prot_id confirms an Ipv4 header at lyr.start.
                unsafe { api.set_ip4(ip4h) };
                idx += 1;
                *curr_layer = idx as i8;
                if (idx as u8) >= num_layers {
                    return false;
                }
                return true;
            }
            // ground: case ProtocolId::ETHERTYPE_IPV6: case ProtocolId::IPV6:
            if lyr.prot_id == crate::framework::codec::protocol_id::ETHERTYPE_IPV6 as u32
                || lyr.prot_id == crate::framework::codec::protocol_id::IPV6 as u32
            {
                let ip6h = lyr.start as *const crate::protocols::ipv6::Ipv6;
                // SAFETY: prot_id confirms an Ipv6 header at lyr.start.
                unsafe { api.set_ip6(ip6h) };
                idx += 1;
                *curr_layer = idx as i8;
                if (idx as u8) >= num_layers {
                    return false;
                }
                return true;
            }
            // ground: default: ; // don't care about this layer if its not IP.
            idx += 1;
            if !((idx as u8) < num_layers) {
                return false;
            }
        }
    }

    /// ground: layer.h:209-210 + layer.cc:356-390
    /// `bool set_outer_ip_api(const Packet* const, IpApi&, IpProtocol& next_ip_proto, int8_t& curr_layer)`
    /// Delegates to the 3-arg form; on success, if the address is IPv6 it walks
    /// past any trailing IP6 extension layers and reads the next-header byte from
    /// the last one, else converts the current layer's protocol id. DEVIATION:
    /// ground is a free function; Rust is an associated function on Packet.
    pub unsafe fn set_outer_ip_api_next(
        &self,
        api: &mut crate::protocols::ip_api::IpApi,
        next_ip_proto: &mut u8,
        curr_layer: &mut i8,
    ) -> bool {
        // SAFETY: caller guarantees self.layers is populated and curr_layer valid.
        if !unsafe { self.set_outer_ip_api(api, curr_layer) } {
            return false;
        }
        if api.is_ip6() {
            let num_layers = self.num_layers;
            // ground cc:364-368: walk past IP6 extension layers.
            while (*curr_layer as i32) < num_layers as i32
                && crate::framework::codec::protocol_id::is_ip6_extension(
                    unsafe { (*self.layers.offset(*curr_layer as isize)).prot_id as u16 })
            {
                *curr_layer = (*curr_layer).wrapping_add(1);
            }
            // ground cc:371-379: edge case — final layer is an IP6 extension.
            if (*curr_layer as i32) >= num_layers as i32
                && crate::framework::codec::protocol_id::is_ip6_extension(
                    unsafe { (*self.layers.offset(*curr_layer as isize)).prot_id as u16 })
            {
                // SAFETY: curr_layer < num_layers; the -1 index is the last ext layer.
                let ext = unsafe { &*self.layers.offset((*curr_layer as i32 - 1) as isize) };
                // SAFETY: an IP6 ext layer carries >= 2 bytes at ext.start.
                if let Some(e) = crate::framework::codec::Ip6Extension::from_raw(
                    unsafe { std::slice::from_raw_parts(ext.start as *const u8, 2) })
                {
                    *next_ip_proto = e.ip6e_nxt;
                    return true;
                }
            }
        }
        // ground cc:384: ip_proto_next = convert_protocolid_to_ipprotocol(p->layers[curr_layer].prot_id);
        // SAFETY: curr_layer < num_layers (loop invariant); layers non-null.
        let lyr = unsafe { &*self.layers.offset(*curr_layer as isize) };
        *next_ip_proto = crate::framework::codec::protocol_id::convert_protocolid_to_ipprotocol(lyr.prot_id as u16);
        true
    }

    /// ground: `bool set_inner_ip_api(const Packet* const p, ip::IpApi& api, int8_t& curr_layer)`
    /// (layer.h:196, layer.cc:286-292) — the 3-arg overload delegates to the
    /// 4-arg form with a scratch next_ip_proto. DEVIATION: ground is a free
    /// function; Rust is an associated function on Packet (mirrors
    /// set_outer_ip_api). The decoder (not yet ported) populates p->layers;
    /// this walks them faithfully once populated.
    pub unsafe fn set_inner_ip_api(
        &self,
        api: &mut crate::protocols::ip_api::IpApi,
        curr_layer: &mut i8,
    ) -> bool {
        let mut tmp: u8 = 0;
        // SAFETY: caller guarantees self.layers is populated and curr_layer valid.
        unsafe { self.set_inner_ip_api_next(api, &mut tmp, curr_layer) }
    }

    /// ground: `bool set_inner_ip_api(const Packet* const p, ip::IpApi& api,
    /// IpProtocol& next_ip_proto, int8_t& curr_layer)` (layer.h:197,
    /// layer.cc:294-354) — walks layers INWARD-to-OUTWARD (decrementing
    /// curr_layer), the mirror of set_outer_ip_api. On success curr_layer
    /// points one layer PAST (outward of) the IP layer; returns true if an IP
    /// layer was found, false otherwise. If the starting layer is an IP6
    /// extension, its next-header byte seeds next_ip_proto and the walk
    /// decrements first. IP6-extension layers are skipped; a non-IP,
    /// non-extension layer seeds next_ip_proto via convert_protocolid.
    /// DEVIATION: ground is a free function; Rust is an associated function on
    /// Packet.
    pub unsafe fn set_inner_ip_api_next(
        &self,
        api: &mut crate::protocols::ip_api::IpApi,
        next_ip_proto: &mut u8,
        curr_layer: &mut i8,
    ) -> bool {
        if self.layers.is_null() {
            return false;
        }
        let num_layers = self.num_layers;
        // ground cc:298-299: if (curr_layer < 0 || curr_layer >= p->num_layers) return false;
        if *curr_layer < 0 || (*curr_layer as u8) >= num_layers {
            return false;
        }

        // ground cc:301-306: if the start layer is an IP6 extension, read its
        // next-header byte and step outward past it.
        // SAFETY: *curr_layer in [0, num_layers); layers non-null (checked above).
        let start_lyr = unsafe { &*self.layers.offset(*curr_layer as isize) };
        if crate::framework::codec::protocol_id::is_ip6_extension(start_lyr.prot_id as u16) {
            // SAFETY: an IP6 ext layer carries >= 2 bytes at start_lyr.start.
            if let Some(e) = crate::framework::codec::Ip6Extension::from_raw(unsafe {
                std::slice::from_raw_parts(start_lyr.start as *const u8, 2)
            }) {
                *next_ip_proto = e.ip6e_nxt;
            }
            *curr_layer = (*curr_layer).wrapping_sub(1);
        }

        // ground cc:308-353: do { ... } while (--curr_layer >= 0);
        loop {
            if *curr_layer < 0 {
                // ground: while (--curr_layer >= 0) — loop exits when curr_layer < 0.
                return false;
            }
            // SAFETY: *curr_layer in [0, num_layers) (guarded above + by the while).
            let lyr = unsafe { &*self.layers.offset(*curr_layer as isize) };

            // ground cc:313-322: case ETHERTYPE_IPV4 / IPIP -> api.set(ip4h); curr_layer--; return true;
            if lyr.prot_id == crate::framework::codec::protocol_id::ETHERTYPE_IPV4 as u32
                || lyr.prot_id == crate::framework::codec::protocol_id::IPIP as u32
            {
                let ip4h = lyr.start as *const crate::protocols::ipv4::Ipv4;
                // SAFETY: prot_id confirms an Ipv4 header at lyr.start.
                unsafe { api.set_ip4(ip4h) };
                *curr_layer = (*curr_layer).wrapping_sub(1);
                return true;
            }
            // ground cc:324-333: case ETHERTYPE_IPV6 / IPV6 -> api.set(ip6h); curr_layer--; return true;
            if lyr.prot_id == crate::framework::codec::protocol_id::ETHERTYPE_IPV6 as u32
                || lyr.prot_id == crate::framework::codec::protocol_id::IPV6 as u32
            {
                let ip6h = lyr.start as *const crate::protocols::ipv6::Ipv6;
                // SAFETY: prot_id confirms an Ipv6 header at lyr.start.
                unsafe { api.set_ip6(ip6h) };
                *curr_layer = (*curr_layer).wrapping_sub(1);
                return true;
            }
            // ground cc:335-344: the eight IP6 extension protocols -> break (skip).
            if crate::framework::codec::protocol_id::is_ip6_extension(lyr.prot_id as u16) {
                // fall through to the decrement below (ground `break`).
            } else {
                // ground cc:346-348: default: if (is_ip_protocol) next_ip_proto = convert(...);
                if crate::framework::codec::protocol_id::is_ip_protocol(lyr.prot_id as u16) {
                    *next_ip_proto =
                        crate::framework::codec::protocol_id::convert_protocolid_to_ipprotocol(
                            lyr.prot_id as u16,
                        );
                }
            }
            // ground: while (--curr_layer >= 0);
            *curr_layer = (*curr_layer).wrapping_sub(1);
            if *curr_layer < 0 {
                return false;
            }
        }
    }

    /// ground: `int get_inner_ip_lyr_index(const Packet* const)` (layer.cc:266-284)
    /// — walks layers OUTWARD-to-INWARD (from num_layers-1 down) and returns
    /// the index of the first IP layer (ETHERTYPE_IPV4 / ETHERTYPE_IPV6 / IPIP /
    /// IPV6), or -1 if none. DEVIATION: ground is a free function; Rust is an
    /// associated function on Packet. The decoder (not yet ported) populates
    /// p->layers; this walks them faithfully once populated.
    pub fn get_inner_ip_lyr_index(&self) -> i32 {
        if self.layers.is_null() {
            return -1;
        }
        // ground cc:270-283: for (int i = p->num_layers-1; i >= 0; i--) { switch ... }
        let mut i: i32 = self.num_layers as i32 - 1;
        while i >= 0 {
            // SAFETY: i in [0, num_layers); layers non-null (checked above).
            let lyr = unsafe { &*self.layers.offset(i as isize) };
            // ground cc:273-277: case ETHERTYPE_IPV4/ETHERTYPE_IPV6/IPIP/IPV6: return i;
            if lyr.prot_id == crate::framework::codec::protocol_id::ETHERTYPE_IPV4 as u32
                || lyr.prot_id == crate::framework::codec::protocol_id::ETHERTYPE_IPV6 as u32
                || lyr.prot_id == crate::framework::codec::protocol_id::IPIP as u32
                || lyr.prot_id == crate::framework::codec::protocol_id::IPV6 as u32
            {
                return i;
            }
            i -= 1;
        }
        -1
    }

    /// ground: `static bool find_tunnel_outer_info(const Packet* p, int start_idx,
    /// TunnelInfo& info, const udp::UDPHdr*& pending_udp)` (layer.cc:522-562)
    /// — walks layers outward from start_idx (decrementing j) looking for the
    /// outer IP layer that carries a tunnel's source/dest. Captures a pending
    /// UDP layer's port holder along the way. DEVIATION: ground is a static free
    /// function; Rust is an associated function on Packet.
    pub unsafe fn find_tunnel_outer_info(
        &self,
        start_idx: i32,
        info: &mut TunnelInfo,
        pending_udp: &mut Option<*const crate::protocols::udp::UDPHdr>,
    ) -> bool {
        if self.layers.is_null() {
            return false;
        }
        let mut outer_ip_api = crate::protocols::ip_api::IpApi::default();
        // ground cc:527-561: for (int j = start_idx; j >= 0; j--) { switch ... }
        let mut j: i32 = start_idx;
        while j >= 0 {
            // SAFETY: j in [0, num_layers); layers non-null (checked above).
            let lyr = unsafe { &*self.layers.offset(j as isize) };
            // ground cc:532-540: case ETHERTYPE_IPV4 / IPIP -> api.set(ip4h); fill info; return true;
            if lyr.prot_id == crate::framework::codec::protocol_id::ETHERTYPE_IPV4 as u32
                || lyr.prot_id == crate::framework::codec::protocol_id::IPIP as u32
            {
                let ip4h = lyr.start as *const crate::protocols::ipv4::Ipv4;
                // SAFETY: prot_id confirms an Ipv4 header at lyr.start.
                unsafe { outer_ip_api.set_ip4(ip4h) };
                // SAFETY: set_ip4 stored a valid Ipv4; get_src/get_dst return Some.
                info.src_ip = outer_ip_api.get_src().cloned().unwrap_or_default();
                info.dst_ip = outer_ip_api.get_dst().cloned().unwrap_or_default();
                info.ip_proto = unsafe { outer_ip_api.proto() };
                return true;
            }
            // ground cc:542-550: case ETHERTYPE_IPV6 / IPV6 -> api.set(ip6h); fill info; return true;
            if lyr.prot_id == crate::framework::codec::protocol_id::ETHERTYPE_IPV6 as u32
                || lyr.prot_id == crate::framework::codec::protocol_id::IPV6 as u32
            {
                let ip6h = lyr.start as *const crate::protocols::ipv6::Ipv6;
                // SAFETY: prot_id confirms an Ipv6 header at lyr.start.
                unsafe { outer_ip_api.set_ip6(ip6h) };
                info.src_ip = outer_ip_api.get_src().cloned().unwrap_or_default();
                info.dst_ip = outer_ip_api.get_dst().cloned().unwrap_or_default();
                info.ip_proto = unsafe { outer_ip_api.proto() };
                return true;
            }
            // ground cc:552-554: case UDP -> pending_udp = (UDPHdr*)lyr.start; break;
            if lyr.prot_id == crate::framework::codec::protocol_id::UDP as u32 {
                *pending_udp = Some(lyr.start as *const crate::protocols::udp::UDPHdr);
            }
            // ground default: break;
            j -= 1;
        }
        false
    }

    /// ground: `std::vector<TunnelInfo> get_encapsulation_layers(const Packet* const)`
    /// (layer.cc:564-607) — collects every tunnel layer (VXLAN/GRE/GTP/TEREDO/
    /// GENEVE) between the inner IP layer and the outer edge, filling each
    /// TunnelInfo with its outer source/dest/ports. DEVIATION: ground returns a
    /// std::vector; Rust returns a Vec. The decoder (not yet ported) populates
    /// p->layers; this walks them faithfully once populated.
    pub fn get_encapsulation_layers(&self) -> Vec<TunnelInfo> {
        let mut tunnels: Vec<TunnelInfo> = Vec::new();
        // ground cc:567-568: if (!p || p->num_layers < 2) return tunnels;
        if self.layers.is_null() || self.num_layers < 2 {
            return tunnels;
        }
        // ground cc:570: const int inner_ip_idx = get_inner_ip_lyr_index(p);
        let inner_ip_idx = self.get_inner_ip_lyr_index();
        // ground cc:571-572: if (inner_ip_idx < 0) return tunnels;
        if inner_ip_idx < 0 {
            return tunnels;
        }
        // SAFETY: layers non-null (checked above).
        unsafe {
            let mut pending_udp: Option<*const crate::protocols::udp::UDPHdr> = None;
            // ground cc:576-605: for (int i = inner_ip_idx - 1; i >= 0; i--) { ... }
            let mut i: i32 = inner_ip_idx - 1;
            while i >= 0 {
                let lyr = &*self.layers.offset(i as isize);
                // ground cc:579: if (is_tunnel_protocol(lyr.prot_id))
                if crate::protocols::protocol_id::is_tunnel_protocol(
                    crate::protocols::protocol_id::ProtocolId(lyr.prot_id as u16),
                ) {
                    let mut info = TunnelInfo::default();
                    info.tunnel_type = lyr.prot_id;
                    // ground cc:584-590: if (!find_tunnel_outer_info(p, i-1, info, pending_udp)) { pending_udp=null; continue; }
                    if !self.find_tunnel_outer_info(i - 1, &mut info, &mut pending_udp) {
                        // ground cc:586-588: no outer IP found (truncated/partial decode) — skip.
                        pending_udp = None;
                        i -= 1;
                        continue;
                    }
                    // ground cc:592: info.has_ports = tunnel_has_ports(lyr.prot_id) && pending_udp;
                    info.has_ports = crate::protocols::protocol_id::tunnel_has_ports(
                        crate::protocols::protocol_id::ProtocolId(lyr.prot_id as u16),
                    ) && pending_udp.is_some();
                    // ground cc:594-598: if (info.has_ports) { src_port/dst_port from pending_udp; }
                    if info.has_ports {
                        if let Some(u) = pending_udp {
                            info.src_port = (*u).src_port();
                            info.dst_port = (*u).dst_port();
                        }
                    }
                    tunnels.push(info);
                    pending_udp = None;
                }
                i -= 1;
            }
        }
        tunnels
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::packet::Packet;

    /// Build a Packet whose layers point at a caller-owned Layer slice.
    /// The Layer data outlives the Packet within each test's scope.
    fn pkt_with_layers(layers: &mut [Layer]) -> Packet {
        let mut p = Packet::new(vec![0u8; 64], 1);
        p.layers = layers.as_mut_ptr();
        p.num_layers = layers.len() as u8;
        p
    }

    /// ground layer.cc:266-284 — get_inner_ip_lyr_index returns the innermost
    /// IP layer index, walking from num_layers-1 down.
    #[test]
    fn inner_ip_lyr_index_finds_innermost_ip() {
        // layers: [ETH, IP(outer), UDP, VXLAN, IP(inner)]
        // prot_ids: ETHERNET_802_3, ETHERTYPE_IPV4, UDP, VXLAN, ETHERTYPE_IPV4
        let mut layers = [
            Layer { start: std::ptr::null(), prot_id: 1, length: 14 },   // ETH placeholder
            Layer { start: std::ptr::null(), prot_id: 0x0800, length: 20 }, // outer IP
            Layer { start: std::ptr::null(), prot_id: 17, length: 8 },      // UDP
            Layer { start: std::ptr::null(), prot_id: 0x0102, length: 8 },  // VXLAN
            Layer { start: std::ptr::null(), prot_id: 0x0800, length: 20 }, // inner IP
        ];
        let p = pkt_with_layers(&mut layers);
        assert_eq!(p.get_inner_ip_lyr_index(), 4);
    }

    /// ground layer.cc:266-284 — no IP layer -> -1.
    #[test]
    fn inner_ip_lyr_index_none_returns_minus_one() {
        let mut layers = [
            Layer { start: std::ptr::null(), prot_id: 1, length: 14 },  // ETH
            Layer { start: std::ptr::null(), prot_id: 17, length: 8 },  // UDP
        ];
        let p = pkt_with_layers(&mut layers);
        assert_eq!(p.get_inner_ip_lyr_index(), -1);
    }

    /// ground layer.cc:266-284 — null layers -> -1.
    #[test]
    fn inner_ip_lyr_index_null_layers() {
        let p = Packet::new(vec![0u8; 16], 1);
        assert_eq!(p.get_inner_ip_lyr_index(), -1);
    }

    /// ground layer.cc:564-607 — get_encapsulation_layers returns empty when
    /// num_layers < 2 or no inner IP.
    #[test]
    fn encapsulation_layers_empty_when_no_inner_ip() {
        let mut layers = [
            Layer { start: std::ptr::null(), prot_id: 1, length: 14 },  // ETH
            Layer { start: std::ptr::null(), prot_id: 17, length: 8 },  // UDP
        ];
        let p = pkt_with_layers(&mut layers);
        assert!(p.get_encapsulation_layers().is_empty());
    }

    /// ground layer.cc:564-607 — a VXLAN tunnel between outer IP and inner IP
    /// is collected with its outer src/dst and UDP ports.
    #[test]
    fn encapsulation_layers_collects_vxlan() {
        // Build real header storage so the walk can read them.
        let outer_ip = crate::protocols::ipv4::Ipv4 {
            version: 4, ihl: 5, tos: 0, tot_len: 40, id: 0, frag_off: 0,
            ttl: 64, protocol: 17, check: 0,
            saddr: u32::from_be_bytes([10, 0, 0, 1]),
            daddr: u32::from_be_bytes([10, 0, 0, 2]),
        };
        let inner_ip = crate::protocols::ipv4::Ipv4 {
            version: 4, ihl: 5, tos: 0, tot_len: 40, id: 0, frag_off: 0,
            ttl: 64, protocol: 6, check: 0,
            saddr: u32::from_be_bytes([192, 168, 1, 1]),
            daddr: u32::from_be_bytes([192, 168, 1, 2]),
        };
        let udp = crate::protocols::udp::UDPHdr {
            uh_sport: u16::to_be(4789), uh_dport: u16::to_be(1234),
            uh_len: u16::to_be(8), uh_chk: 0,
        };
        // Layer order (outward -> inward): outer IP, UDP, VXLAN, inner IP
        let mut layers = [
            Layer { start: (&outer_ip as *const _) as *const u8, prot_id: 0x0800, length: 20 },
            Layer { start: (&udp as *const _) as *const u8, prot_id: 17, length: 8 },
            Layer { start: std::ptr::null(), prot_id: 0x0102, length: 8 }, // VXLAN
            Layer { start: (&inner_ip as *const _) as *const u8, prot_id: 0x0800, length: 20 },
        ];
        let p = pkt_with_layers(&mut layers);
        let tunnels = p.get_encapsulation_layers();
        assert_eq!(tunnels.len(), 1);
        assert_eq!(tunnels[0].tunnel_type, 0x0102); // VXLAN
        assert!(tunnels[0].has_ports);
        assert_eq!(tunnels[0].src_port, 4789);
        assert_eq!(tunnels[0].dst_port, 1234);
        // outer src/dst come from the outer IP layer
        assert_eq!(tunnels[0].src_ip.family, crate::sfip::sf_returns::AF_INET as i16);
    }

    /// ground layer.cc:107-116 — TunnelInfo defaults mirror ground member init.
    #[test]
    fn tunnel_info_defaults() {
        let ti = TunnelInfo::default();
        assert_eq!(ti.tunnel_type, 255); // PROTO_NOT_SET
        assert_eq!(ti.ip_proto, 255);
        assert_eq!(ti.src_port, 0);
        assert_eq!(ti.dst_port, 0);
        assert!(!ti.has_ports);
    }
}
