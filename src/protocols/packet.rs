//! Ported from protocols/packet.h (snort3 @ fe29cbe7)
//! Original: 156 lines, md5: 1be562b2779b7b8d21cdf6122893645a

/// Packet structure
#[derive(Debug, Clone)]
pub struct Packet {
    pub data: Vec<u8>,
    pub linktype: u16,
    pub caplen: u32,
    pub len: u32,

    /// ground: Flow* flow = nullptr (packet.h:132)
    pub flow: *mut crate::flow::flow::Flow,

    /// ground: uint64_t packet_flags = 0 (packet.h:136)
    pub packet_flags: u64,

    /// ground: IpsContext* context = nullptr (packet.h:150)
    /// The context pointer for accessing SnortConfig and other detection state.
    pub context: *mut crate::detection::ips_context::IpsContext,

    /// ground: Active* active = nullptr (packet.h:151)
    /// The active action context for detection/inspection.
    pub active: *mut crate::packet_io::active::Active,

    /// ground: const DAQ_PktHdr_t* pkth = nullptr (packet.h:160)
    /// Packet metadata from DAQ (timestamp, etc.)
    pub pkth: *const crate::detection::ips_context::DAQ_PktHdr_t,

    /// ground: uint16_t dsize = 0 (packet.h:166)
    /// Packet payload size (set by PacketManager::decode())
    pub dsize: u16,

    /// ground: DecodeData ptrs (packet.h:168) — convenience pointers used throughout Snort++
    /// The decoded protocol headers and metadata.
    pub ptrs: crate::framework::decode_data::DecodeData,
}

/// Packet flags constants - ground: protocols/packet.h:48-56
pub const PKT_REBUILT_STREAM: u64 = 0x00000002;
pub const PKT_FROM_SERVER: u64 = 0x00000040;
pub const PKT_FROM_CLIENT: u64 = 0x00000080;

/// ground: #define PKT_STATELESS 0x00002000 (packet.h:65)
pub const PKT_STATELESS: u64 = 0x00002000;


impl Packet {
    /// Create a new packet from data
    pub fn new(data: Vec<u8>, linktype: u16) -> Self {
        let len = data.len() as u32;
        Self {
            data,
            linktype,
            caplen: len,
            len,
            flow: std::ptr::null_mut(),
            packet_flags: 0,
            context: std::ptr::null_mut(),
            active: std::ptr::null_mut(),
            pkth: std::ptr::null(),
            dsize: 0,
            ptrs: crate::framework::decode_data::DecodeData::new(),
        }
    }
    
    /// Get packet data as slice
    pub fn data(&self) -> &[u8] {
        &self.data
    }
    
    /// Get packet data as mutable slice
    pub fn data_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }
    
    /// Get linktype
    pub fn linktype(&self) -> u16 {
        self.linktype
    }
    
    /// Get captured length
    pub fn caplen(&self) -> u32 {
        self.caplen
    }
    
    /// Get original length
    pub fn len(&self) -> u32 {
        self.len
    }
    
    /// Check if packet is empty
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// ground: bool is_from_client() const (packet.h:305)
    pub fn is_from_client(&self) -> bool {
        (self.packet_flags & PKT_FROM_CLIENT) != 0
    }

    /// ground: bool is_from_server() const (packet.h:308)
    pub fn is_from_server(&self) -> bool {
        (self.packet_flags & PKT_FROM_SERVER) != 0
    }

    /// ground: bool is_rebuilt_stream() const (packet.h:328)
    pub fn is_rebuilt_stream(&self) -> bool {
        (self.packet_flags & PKT_REBUILT_STREAM) != 0
    }

}

/// Link-layer type constants
pub mod linktypes {
    pub const NULL: u16 = 0;
    pub const ETHERNET: u16 = 1;
    pub const TOKEN_RING: u16 = 6;
    pub const SLIP: u16 = 8;
    pub const PPP: u16 = 50;
    pub const FRELAY: u16 = 15;
    pub const LOOPBACK: u16 = 772;
    pub const LINUX_SLL: u16 = 113;
    pub const RAW: u16 = 101;
}
