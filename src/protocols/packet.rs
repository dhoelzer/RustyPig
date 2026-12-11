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

    /// ground: Active* active_inst = nullptr (packet.h:152)
    /// The active instance for this packet (injected-packet active context).
    pub active_inst: *mut crate::packet_io::active::Active,

    /// ground: ActiveAction** action = nullptr (packet.h:153)
    /// The active action array for this packet.
    pub action: *mut *mut crate::packet_io::active_action::ActiveAction,

    /// ground: ActiveAction* action_inst = nullptr (packet.h:154)
    /// The active action instance for this packet.
    pub action_inst: *mut crate::packet_io::active_action::ActiveAction,

    /// ground: DAQ_Msg_h daq_msg = nullptr (packet.h:156)
    /// DAQ message this packet came from. DAQ_Msg_h is `const struct _daq_msg*`
    /// (libdaq api/daq_common.h:54); Rust rides it as an opaque raw pointer.
    pub daq_msg: *const std::ffi::c_void,

    /// ground: SFDAQInstance* daq_instance = nullptr (packet.h:157)
    /// DAQ instance the message came from.
    pub daq_instance: *mut crate::packet_io::sfdaq_instance::SFDAQInstance,

    /// ground: const DAQ_PktHdr_t* pkth = nullptr (packet.h:160)
    /// Packet metadata from DAQ (timestamp, etc.)
    pub pkth: *const crate::detection::ips_context::DAQ_PktHdr_t,

    /// ground: uint16_t dsize = 0 (packet.h:166)
    /// Packet payload size (set by PacketManager::decode())
    pub dsize: u16,

    /// ground: uint16_t alt_dsize = 0 (packet.h:140) — size for detection (iff
    /// PKT_DETECT_LIMIT).
    pub alt_dsize: u16,

    /// ground: uint32_t proto_bits (codec.h:44 region) — protocol decode bits.
    pub proto_bits: u32,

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

/// ground: `#define PKT_STREAM_UNEST_UNI 0x00000004` (packet.h:49)
pub const PKT_STREAM_UNEST_UNI: u64 = 0x00000004;

/// ground: `#define PKT_STREAM_EST 0x00000008` (packet.h:51)
pub const PKT_STREAM_EST: u64 = 0x00000008;

/// ground: `#define PKT_TCP_PSEUDO_EST 0x80000000` (packet.h:92)
pub const PKT_TCP_PSEUDO_EST: u64 = 0x80000000;

/// ground: `#define PKT_PSEUDO 0x00020000` (packet.h:70) — is a pseudo packet.
pub const PKT_PSEUDO: u64 = 0x00020000;

/// ground: `#define PKT_DETECT_LIMIT 0x00000400` (packet.h:60) — alt_dsize is valid.
pub const PKT_DETECT_LIMIT: u64 = 0x00000400;

/// ground: `#define PROTO_BIT__ETH 0x000800` (decode_data.h:98).
pub const PROTO_BIT__ETH: u32 = 0x000800;

/// ground: `#define PROTO_BIT__UDP_TUNNELED 0x080000` (decode_data.h:106).
pub const PROTO_BIT__UDP_TUNNELED: u32 = 0x080000;

/// ground: `DECODE_FRAG = 0x00000040` (decode_data.h:141) — ip fragmented packet.
pub const DECODE_FRAG: u32 = 0x00000040;

/// ground: `#define PKT_REBUILT_FRAG 0x00000001` (packet.h:47) — rebuilt fragment.
pub const PKT_REBUILT_FRAG: u64 = 0x00000001;

/// ground: `#define PKT_PDU_HEAD 0x00000100` (packet.h:58) — start of PDU.
pub const PKT_PDU_HEAD: u64 = 0x00000100;

/// ground: `#define PKT_PDU_TAIL 0x00000200` (packet.h:59) — end of PDU.
pub const PKT_PDU_TAIL: u64 = 0x00000200;

/// ground: `#define PKT_PDU_FULL (PKT_PDU_HEAD | PKT_PDU_TAIL)` (packet.h:104).
pub const PKT_PDU_FULL: u64 = PKT_PDU_HEAD | PKT_PDU_TAIL;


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
            active_inst: std::ptr::null_mut(),
            action: std::ptr::null_mut(),
            action_inst: std::ptr::null_mut(),
            daq_msg: std::ptr::null(),
            daq_instance: std::ptr::null_mut(),
            pkth: std::ptr::null(),
            dsize: 0,
            alt_dsize: 0,
            proto_bits: 0,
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

    // ---- Boolean packet-type family (ground: packet.h:193-216) ----

    /// ground: packet.h:193-194 `bool has_ip() const { return ptrs.ip_api.is_ip(); }`
    pub fn has_ip(&self) -> bool {
        self.ptrs.ip_api.is_ip()
    }

    /// ground: packet.h:196-197 `bool is_ip4() const { return ptrs.ip_api.is_ip4(); }`
    pub fn is_ip4(&self) -> bool {
        self.ptrs.ip_api.is_ip4()
    }

    /// ground: packet.h:199-200 `bool is_ip6() const { return ptrs.ip_api.is_ip6(); }`
    pub fn is_ip6(&self) -> bool {
        self.ptrs.ip_api.is_ip6()
    }

    /// ground: packet.h:202-203 `bool is_ip() const { return ptrs.get_pkt_type() == PktType::IP; }`
    pub fn is_ip(&self) -> bool {
        self.ptrs.get_pkt_type() == crate::framework::decode_data::PktType::Ip
    }

    /// ground: packet.h:205-206 `bool is_tcp() const { return ptrs.get_pkt_type() == PktType::TCP; }`
    pub fn is_tcp(&self) -> bool {
        self.ptrs.get_pkt_type() == crate::framework::decode_data::PktType::Tcp
    }

    /// ground: packet.h:208-209 `bool is_udp() const { return ptrs.get_pkt_type() == PktType::UDP; }`
    pub fn is_udp(&self) -> bool {
        self.ptrs.get_pkt_type() == crate::framework::decode_data::PktType::Udp
    }

    /// ground: packet.h:211-212 `bool is_icmp() const { return ptrs.get_pkt_type() == PktType::ICMP; }`
    pub fn is_icmp(&self) -> bool {
        self.ptrs.get_pkt_type() == crate::framework::decode_data::PktType::Icmp
    }

    /// ground: packet.h:255-256 `PktType type() const { return ptrs.get_pkt_type(); }`
    /// (raw identifier r#type because `type` is a Rust keyword)
    pub fn r#type(&self) -> crate::framework::decode_data::PktType {
        self.ptrs.get_pkt_type()
    }

    /// ground: `bool is_eth() const` (packet.h:190-191)
    /// Body: `(proto_bits & PROTO_BIT__ETH) != 0`
    pub fn is_eth(&self) -> bool {
        (self.proto_bits & PROTO_BIT__ETH) != 0
    }

    /// ground: `bool is_data() const` (packet.h:214-216)
    /// Body: pkt_type is PDU, FILE, or USER.
    pub fn is_data(&self) -> bool {
        use crate::framework::decode_data::PktType;
        matches!(self.ptrs.get_pkt_type(), PktType::Pdu | PktType::File | PktType::User)
    }

    /// ground: `bool is_cooked() const` (packet.h:218-219)
    /// Body: `(packet_flags & PKT_PSEUDO) != 0`
    pub fn is_cooked(&self) -> bool {
        (self.packet_flags & PKT_PSEUDO) != 0
    }

    /// ground: `bool is_fragment() const` (packet.h:221-222)
    /// Body: `ptrs.decode_flags & DECODE_FRAG`
    pub fn is_fragment(&self) -> bool {
        (self.ptrs.decode_flags & DECODE_FRAG) != 0
    }

    /// ground: `void set_detect_limit(uint16_t n)` (packet.h:258-261)
    /// Body: alt_dsize = n; packet_flags |= PKT_DETECT_LIMIT;
    pub fn set_detect_limit(&mut self, n: u16) {
        self.alt_dsize = n;
        self.packet_flags |= PKT_DETECT_LIMIT;
    }

    /// ground: `uint16_t get_detect_limit()` (packet.h:264)
    /// Body: `(packet_flags & PKT_DETECT_LIMIT) ? alt_dsize : dsize`
    pub fn get_detect_limit(&self) -> u16 {
        if (self.packet_flags & PKT_DETECT_LIMIT) != 0 {
            self.alt_dsize
        } else {
            self.dsize
        }
    }

    /// ground: `bool is_from_client_originally() const` (packet.h:310-311)
    /// Body: `(!flow || flow->flags.client_initiated) ? is_from_client() : is_from_server()`
    /// DEVIATION: null flow pointer guarded (ground relies on operator-> on null).
    pub fn is_from_client_originally(&self) -> bool {
        let client_initiated = if self.flow.is_null() {
            true
        } else {
            unsafe { (*self.flow).flags.client_initiated }
        };
        if client_initiated {
            self.is_from_client()
        } else {
            self.is_from_server()
        }
    }

    /// ground: `bool is_from_server_originally() const` (packet.h:314-315)
    /// Body: `(!flow || flow->flags.client_initiated) ? is_from_server() : is_from_client()`
    pub fn is_from_server_originally(&self) -> bool {
        let client_initiated = if self.flow.is_null() {
            true
        } else {
            unsafe { (*self.flow).flags.client_initiated }
        };
        if client_initiated {
            self.is_from_server()
        } else {
            self.is_from_client()
        }
    }

    /// ground: `bool is_full_pdu() const` (packet.h:322-323)
    /// Body: `(packet_flags & PKT_PDU_FULL) == PKT_PDU_FULL`
    pub fn is_full_pdu(&self) -> bool {
        (self.packet_flags & PKT_PDU_FULL) == PKT_PDU_FULL
    }

    /// ground: `bool is_pdu_start() const` (packet.h:325-326)
    /// Body: `(packet_flags & PKT_PDU_HEAD) != 0`
    pub fn is_pdu_start(&self) -> bool {
        (self.packet_flags & PKT_PDU_HEAD) != 0
    }

    /// ground: `bool has_paf_payload() const` (packet.h:328-329)
    /// Body: `(packet_flags & PKT_REBUILT_STREAM) or is_full_pdu()`
    pub fn has_paf_payload(&self) -> bool {
        (self.packet_flags & PKT_REBUILT_STREAM) != 0 || self.is_full_pdu()
    }

    /// ground: `bool is_rebuilt() const` (packet.h:331-332)
    /// Body: `(packet_flags & (PKT_REBUILT_STREAM|PKT_REBUILT_FRAG)) != 0`
    pub fn is_rebuilt(&self) -> bool {
        (self.packet_flags & (PKT_REBUILT_STREAM | PKT_REBUILT_FRAG)) != 0
    }

    /// ground: `bool is_defrag() const` (packet.h:334-335)
    /// Body: `(packet_flags & PKT_REBUILT_FRAG) != 0`
    pub fn is_defrag(&self) -> bool {
        (self.packet_flags & PKT_REBUILT_FRAG) != 0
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
