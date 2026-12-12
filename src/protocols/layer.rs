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
}
