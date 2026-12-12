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
            let lyr = &*self.layers.offset(idx as isize);
            // ground: case ProtocolId::ETHERTYPE_IPV4: case ProtocolId::IPIP:
            if lyr.prot_id == crate::framework::codec::protocol_id::ETHERTYPE_IPV4 as u32
                || lyr.prot_id == crate::framework::codec::protocol_id::IPIP as u32
            {
                let ip4h = lyr.start as *const crate::protocols::ipv4::Ipv4;
                api.set_ip4(ip4h);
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
                api.set_ip6(ip6h);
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
}
