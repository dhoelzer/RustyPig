//! Ported from protocols/packet_manager.h (snort3 @ fe29cbe7)
//! Original: 98 lines, md5: d6774515fffd0e1a105df7e65b30ac22

use crate::protocols::packet::Packet;

/// Ground `packet.h:122` — `constexpr uint8_t DEFAULT_LAYERMAX = 40;`
/// (the static init seed for `PacketManager::max_layers`, packet_manager.cc:50).
pub const DEFAULT_LAYERMAX: u32 = 40;

/// Packet manager for handling packet allocation and reuse
pub struct PacketManager {
    packets: Vec<Packet>,
    /// ground `packet_manager.h:168` — `static uint8_t max_layers;`
    /// (inline static, seeded `DEFAULT_LAYERMAX` at packet_manager.cc:50;
    /// the layer cap the Packet layer chain allocates against).
    max_layers: u32,
}

impl PacketManager {
    /// Create a new packet manager
    pub fn new() -> Self {
        Self {
            packets: Vec::new(),
            max_layers: DEFAULT_LAYERMAX, // cc :50 static seed
        }
    }

    /// Ground `packet_manager.cc:77-78` `void PacketManager::global_init(uint8_t max)`:
    /// `max_layers = max;` — the CLI seed write (snort.cc :220 passes the
    /// parsed `-m`/num_layers; the second call re-zeros after the overlay).
    pub fn global_init(&mut self, max: u8) {
        self.max_layers = max as u32; // cc :78
    }

    /// Ground `packet_manager.h:149-151` `static uint8_t get_max_layers()
    /// { return max_layers; }`.
    pub fn get_max_layers(&self) -> u32 {
        self.max_layers // h :150
    }
    
    /// Allocate a new packet
    pub fn alloc(&mut self, data: Vec<u8>, linktype: u16) -> Packet {
        Packet::new(data, linktype)
    }

    /// Initialize the packet's context field.
    /// Ground: DetectionEngine::get_context() returns the current IpsContext.
    /// This sets p->context to point to a valid IpsContext instance.
    pub fn init_packet_context(&self, packet: &mut Packet) {
        // For now, create a simple IpsContext with null conf/pkth.
        // In a full pipeline, this would come from DetectionEngine::get_context().
        if packet.context.is_null() {
            // Allocate an IpsContext on the heap and store the pointer.
            // This is a temporary solution; a real implementation would
            // use DetectionEngine's context management.
            let ctx = Box::leak(Box::new(crate::detection::ips_context::IpsContext::default()));
            packet.context = ctx;
        }
    }
    
    /// Reuse a packet
    pub fn reuse(&mut self, packet: Packet) {
        self.packets.push(packet);
    }
    
    /// Get packet count
    pub fn packet_count(&self) -> usize {
        self.packets.len()
    }
}

impl Default for PacketManager {
    fn default() -> Self {
        Self::new()
    }
}
