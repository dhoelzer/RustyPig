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
}
