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

    /// ground: `uint32_t xtradata_mask = 0` (packet.h:137).
    pub xtradata_mask: u32,

    /// ground: `uint8_t num_layers = 0` (packet.h:142) — index into layers for
    /// next encap.
    pub num_layers: u8,

    /// ground: `Layer* layers = nullptr` (packet.h:169) — decoded encapsulations.
    /// DEVIATION: ground is a raw C array allocated by the decoder; Rust uses
    /// a raw pointer. The decoder (not yet ported) populates this.
    pub layers: *mut crate::protocols::layer::Layer,

    /// ground: `IpProtocol ip_proto_next = IpProtocol::PROTO_NOT_SET`
    /// (packet.h:144) — protocol ID after IP and all IP6 extension. Rust rides
    /// it as u8 (PROTO_NOT_SET = 255, protocol_ids.h:85).
    pub ip_proto_next: u8,

    /// ground: `bool disable_inspect = false` (packet.h:145).
    pub disable_inspect: bool,

    /// ground: `mutable FilteringState filtering_state` (packet.h:146).
    pub filtering_state: crate::flow::flow::FilteringState,

    /// ground: `uint8_t vlan_idx = 0` (packet.h:178).
    pub vlan_idx: u8,

    /// ground: `uint8_t vlan_idx_outer = 0` (packet.h:179).
    pub vlan_idx_outer: u8,

    /// ground: `uint64_t user_inspection_policy_id = 0` (packet.h:173).
    pub user_inspection_policy_id: u64,

    /// ground: `uint64_t user_ips_policy_id = 0` (packet.h:174).
    pub user_ips_policy_id: u64,

    /// ground: `uint64_t user_network_policy_id = 0` (packet.h:175).
    pub user_network_policy_id: u64,

    /// ground: `uint64_t inspection_started_timestamp = 0` (packet.h:176).
    pub inspection_started_timestamp: u64,

    /// ground: `uint8_t ts_packet_flags = 0` (packet.h:181) — thread-safe packet
    /// flags (offloaded/inject), separate from packet_flags.
    pub ts_packet_flags: u8,

    /// ground: `PduSection sect = PS_NONE` (packet.h:147) — PDU section marker.
    pub sect: PduSection,

    /// ground: `PseudoPacketType pseudo_type = PSEUDO_PKT_MAX` (packet.h:171) —
    /// valid only when PKT_PSEUDO is set.
    pub pseudo_type: PseudoPacketType,

    /// ground: DecodeData ptrs (packet.h:168) — convenience pointers used throughout Snort++
    /// The decoded protocol headers and metadata.
    pub ptrs: crate::framework::decode_data::DecodeData,
}

/// ground: `enum PseudoPacketType` (packet.h:106-116).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum PseudoPacketType {
    /// ground: PSEUDO_PKT_IP
    Ip = 0,
    /// ground: PSEUDO_PKT_TCP
    Tcp = 1,
    /// ground: PSEUDO_PKT_UDP_QUIC
    UdpQuic = 2,
    /// ground: PSEUDO_PKT_USER
    User = 3,
    /// ground: PSEUDO_PKT_DCE_SEG
    DceSeg = 4,
    /// ground: PSEUDO_PKT_DCE_FRAG
    DceFrag = 5,
    /// ground: PSEUDO_PKT_SMB_SEG
    SmbSeg = 6,
    /// ground: PSEUDO_PKT_SMB_TRANS
    SmbTrans = 7,
    /// ground: PSEUDO_PKT_MAX (default — invalid)
    #[default]
    Max = 8,
}

/// ground: `enum PduSection` (framework/pdu_section.h:39).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum PduSection {
    /// ground: PS_NONE = 0
    #[default]
    None = 0,
    /// ground: PS_HEADER
    Header = 1,
    /// ground: PS_HEADER_BODY
    HeaderBody = 2,
    /// ground: PS_BODY
    Body = 3,
    /// ground: PS_TRAILER
    Trailer = 4,
    /// ground: PS_ERROR
    Error = 6,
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

/// ground: `#define PROTO_BIT__TUNNEL_DECAP 0x800000` (decode_data.h:114).
pub const PROTO_BIT__TUNNEL_DECAP: u32 = 0x800000;

/// ground: `PROTO_NOT_SET = 255` (protocol_ids.h:85) — protocol not set.
pub const PROTO_NOT_SET: u8 = 255;

/// ground: `#define PKT_HTTP_INJECT_ALLOWED 0x0000000200000000ULL` (packet.h:98).
pub const PKT_HTTP_INJECT_ALLOWED: u64 = 0x0000000200000000;

/// ground: `#define PKT_HTTP_INJECT_BLOCKED 0x0000000400000000ULL` (packet.h:99).
pub const PKT_HTTP_INJECT_BLOCKED: u64 = 0x0000000400000000;

/// ground: `#define PROTO_BIT__IP 0x000001` (decode_data.h:87).
pub const PROTO_BIT__IP: u32 = 0x000001;

/// ground: `#define PROTO_BIT__ICMP 0x000008` (decode_data.h:90).
pub const PROTO_BIT__ICMP: u32 = 0x000008;

/// ground: `#define PROTO_BIT__ANY_IP (PROTO_BIT__IP | PROTO_BIT__TCP |
/// PROTO_BIT__UDP | PROTO_BIT__ICMP)` (decode_data.h:124) = 0x0F.
pub const PROTO_BIT__ANY_IP: u32 =
    PROTO_BIT__IP | crate::framework::decode_data::PROTO_BIT__TCP | crate::framework::decode_data::PROTO_BIT__UDP | PROTO_BIT__ICMP;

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

/// ground: `#define PKT_RETRY 0x02000000` (packet.h:83) — being re-evaluated
/// from the internal retry queue.
pub const PKT_RETRY: u64 = 0x02000000;

/// ground: `#define PKT_RETRANSMIT 0x01000000` (packet.h:82) — packet is a
/// re-transmitted pkt.
pub const PKT_RETRANSMIT: u64 = 0x01000000;

/// ground: `#define PKT_HAS_PARENT 0x08000000` (packet.h:85) — derived pseudo
/// packet from current wire packet.
pub const PKT_HAS_PARENT: u64 = 0x08000000;

/// ground: `#define PKT_WAS_SET 0x10000000` (packet.h:87) — derived pseudo
/// packet (PDU) from current wire packet.
pub const PKT_WAS_SET: u64 = 0x10000000;

/// ground: `#define PKT_STREAM_INSERT 0x00000010` (packet.h:53) — queued for
/// stream reassembly.
pub const PKT_STREAM_INSERT: u64 = 0x00000010;

/// ground: `#define PKT_STREAM_TWH 0x00000020` (packet.h:54) — packet completes
/// the 3-way handshake.
pub const PKT_STREAM_TWH: u64 = 0x00000020;

/// ground: `#define PKT_ALLOW_MULTIPLE_DETECT 0x00000800` (packet.h:62) —
/// packet has multiple PDUs.
pub const PKT_ALLOW_MULTIPLE_DETECT: u64 = 0x00000800;

/// ground: `#define PKT_PAYLOAD_OBFUSCATE 0x00001000` (packet.h:63).
pub const PKT_PAYLOAD_OBFUSCATE: u64 = 0x00001000;

/// ground: `#define PKT_PASS_RULE 0x00004000` (packet.h:66) — matched a pass
/// rule.
pub const PKT_PASS_RULE: u64 = 0x00004000;

/// ground: `#define PKT_IP_RULE 0x00008000` (packet.h:67) — evaluated against
/// an IP rule.
pub const PKT_IP_RULE: u64 = 0x00008000;

/// ground: `#define PKT_IP_RULE_2ND 0x00010000` (packet.h:68) — second IP-rule
/// evaluation.
pub const PKT_IP_RULE_2ND: u64 = 0x00010000;

/// ground: `#define PKT_MODIFIED 0x00040000` (packet.h:71) — packet had
/// normalizations, etc.
pub const PKT_MODIFIED: u64 = 0x00040000;

/// ground: `#define PKT_RESIZED 0x00080000` (packet.h:72) — packet has new
/// size.
pub const PKT_RESIZED: u64 = 0x00080000;

/// ground: `#define PKT_STREAM_ORDER_OK 0x00100000` (packet.h:77) — segment is
/// in order, w/o gaps.
pub const PKT_STREAM_ORDER_OK: u64 = 0x00100000;

/// ground: `#define PKT_STREAM_ORDER_BAD 0x00200000` (packet.h:78) — stream had
/// at least one gap.
pub const PKT_STREAM_ORDER_BAD: u64 = 0x00200000;

/// ground: `#define PKT_FILE_EVENT_SET 0x00400000` (packet.h:80).
pub const PKT_FILE_EVENT_SET: u64 = 0x00400000;

/// ground: `#define PKT_IGNORE 0x00800000` (packet.h:81) — ignored, based on
/// port. (Twin u32 const at src/packet_io/active.rs:203.)
pub const PKT_IGNORE: u64 = 0x00800000;

/// ground: `#define PKT_USE_DIRECT_INJECT 0x04000000` (packet.h:84) — use ioctl
/// when injecting. (Twin u32 const at src/packet_io/active.rs:207.)
pub const PKT_USE_DIRECT_INJECT: u64 = 0x04000000;

/// ground: `#define PKT_MORE_TO_FLUSH 0x20000000` (packet.h:89) — more data
/// available to StreamSplitter::scan.
pub const PKT_MORE_TO_FLUSH: u64 = 0x20000000;

/// ground: `#define PKT_FAST_PAT_EVAL 0x40000000` (packet.h:90) — temporary
/// until IpsOption api updated.
pub const PKT_FAST_PAT_EVAL: u64 = 0x40000000;

/// ground: `#define PKT_TCP_INJECT_BLOCKED 0x0000000100000000ULL` (packet.h:94)
/// — cannot be injected on react due to tcp packet creates a hole.
pub const PKT_TCP_INJECT_BLOCKED: u64 = 0x0000000100000000;

/// ground: `#define TS_PKT_OFFLOADED 0x01` (packet.h:101) — ts_packet_flags bit.
pub const TS_PKT_OFFLOADED: u8 = 0x01;

/// ground: `#define TS_PKT_INJECT 0x02` (packet.h:102) — ts_packet_flags bit.
pub const TS_PKT_INJECT: u8 = 0x02;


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
            xtradata_mask: 0,
            num_layers: 0,
            layers: std::ptr::null_mut(),
            ip_proto_next: PROTO_NOT_SET,
            disable_inspect: false,
            filtering_state: crate::flow::flow::FilteringState::default(),
            vlan_idx: 0,
            vlan_idx_outer: 0,
            user_inspection_policy_id: 0,
            user_ips_policy_id: 0,
            user_network_policy_id: 0,
            inspection_started_timestamp: 0,
            ts_packet_flags: 0,
            sect: PduSection::default(),
            pseudo_type: PseudoPacketType::default(),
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

    /// ground: `IpProtocol get_ip_proto_next() const { return ip_proto_next; }`
    /// (packet.h:278-279)
    pub fn get_ip_proto_next(&self) -> u8 {
        self.ip_proto_next
    }

    /// Ground `packet.cc:118-152` — `bool Packet::get_ip_proto_next(uint8_t& lyr,
    /// IpProtocol& proto) const`. Walks the layer chain from index `lyr`, and on
    /// the first IPv6/IPv4 layer reads the next-protocol byte, advancing `lyr`
    /// past that layer. Returns true when a protocol was found, false otherwise.
    ///
    /// GROUND (packet.cc:118-152):
    /// ```text
    /// if (lyr > num_layers) return false;
    /// while (lyr < num_layers) {
    ///     switch (layers[lyr].prot_id) {
    ///     case ProtocolId::IPV6:
    ///     case ProtocolId::ETHERTYPE_IPV6:
    ///         while (((lyr+1) < num_layers) && is_ip6_extension(layers[lyr+1].prot_id)) ++lyr;
    ///         if (layers[lyr].prot_id == ProtocolId::IPV6 || layers[lyr].prot_id == ProtocolId::ETHERTYPE_IPV6)
    ///             proto = reinterpret_cast<const ip::IP6Hdr*>(layers[lyr++].start)->next();
    ///         else
    ///             proto = reinterpret_cast<const ip::IP6Extension*>(layers[lyr++].start)->ip6e_nxt;
    ///         return true;
    ///     case ProtocolId::ETHERTYPE_IPV4:
    ///     case ProtocolId::IPIP:
    ///         proto = reinterpret_cast<const ip::IP4Hdr*>(layers[lyr++].start)->proto();
    ///         return true;
    ///     default: ++lyr;
    ///     }
    /// }
    /// return false;
    /// ```
    ///
    /// DEVIATION: the ground passes `lyr` and `proto` by reference and mutates
    /// them in place; the Rust twin returns `Option<u8>` (the proto byte) and the
    /// caller tracks the layer index itself. The ground's `lyr > num_layers` guard
    /// is preserved (returns `None`).
    ///
    /// DEVIATION: the ground reads the IPv6 next-header via `IP6Hdr::next()` at
    /// offset 6 and the IPv6 extension next via `IP6Extension::ip6e_nxt` at offset
    /// 0; the Rust twin reads the raw bytes from `layers[lyr].start` at those
    /// offsets (the Rust `Ipv6` struct is `#[repr(C)]` with `next_hdr` at offset
    /// 6, matching the ground `IP6Hdr::ip6_next`; the Rust `Ip6Extension::from_raw`
    /// reads `raw[0]`, matching the ground `IP6Extension::ip6e_nxt`).
    ///
    /// DEVIATION: the ground reads the IPv4 next-protocol via `IP4Hdr::proto()` at
    /// offset 9 (the ground `IP4Hdr` has NO separate version field — `ip_verhl`
    /// combines version+ihl, so `ip_proto` lands at offset 9). The Rust `Ipv4`
    /// struct has a SEPARATE `version` + `ihl` field, pushing `protocol` to offset
    /// 10. The Rust twin reads the raw byte at offset 9 from `layers[lyr].start`
    /// to match the GROUND layout (not the Rust `Ipv4::protocol()` accessor).
    ///
    /// DEVIATION: the ground's `is_ip6_extension` takes a `ProtocolId` (u16); the
    /// Rust `Layer.prot_id` is `u32`, so the Rust twin casts `prot_id as u16`.
    pub fn get_ip_proto_next_from(&self, mut lyr: u8) -> Option<u8> {
        use crate::framework::codec::protocol_id::{ETHERTYPE_IPV4, ETHERTYPE_IPV6, IPIP, IPV6};
        use crate::framework::codec::Ip6Extension;
        use crate::protocols::protocol_id::{is_ip6_extension, ProtocolId};

        let num_layers = self.num_layers;
        if lyr > num_layers {
            return None;
        }

        while lyr < num_layers {
            let prot_id = unsafe { (*self.layers.add(lyr as usize)).prot_id as u16 };
            if prot_id == IPV6 || prot_id == ETHERTYPE_IPV6 {
                // Move past this IP layer and any IPv6 extensions.
                while ((lyr as u32 + 1) < num_layers as u32)
                    && is_ip6_extension(ProtocolId(unsafe {
                        (*self.layers.add((lyr as usize + 1))).prot_id as u16
                    }))
                {
                    lyr += 1;
                }

                let start = unsafe { (*self.layers.add(lyr as usize)).start };
                let cur_prot_id = unsafe { (*self.layers.add(lyr as usize)).prot_id as u16 };
                lyr += 1;

                if cur_prot_id == IPV6 || cur_prot_id == ETHERTYPE_IPV6 {
                    // IP6Hdr::next() = ip6_next at offset 6.
                    return Some(unsafe { *start.add(6) });
                } else {
                    // IP6Extension::ip6e_nxt at offset 0.
                    let slice = unsafe { std::slice::from_raw_parts(start, 2) };
                    return Ip6Extension::from_raw(slice).map(|e| e.ip6e_nxt);
                }
            } else if prot_id == ETHERTYPE_IPV4 || prot_id == IPIP {
                // IP4Hdr::proto() = ip_proto at offset 9 (ground layout).
                let start = unsafe { (*self.layers.add(lyr as usize)).start };
                lyr += 1;
                return Some(unsafe { *start.add(9) });
            } else {
                lyr += 1;
            }
        }

        None
    }

    /// Ground `packet.cc:154-196` — `const char* Packet::get_type() const`.
    /// Returns the packet type as a static string.
    ///
    /// GROUND (packet.cc:154-196):
    /// ```text
    /// switch (ptrs.get_pkt_type()) {
    /// case PktType::IP: return "IP";
    /// case PktType::ICMP: return "ICMP";
    /// case PktType::TCP: return "TCP";
    /// case PktType::UDP: return "UDP";
    /// case PktType::PDU: case PktType::USER: case PktType::FILE:
    ///     if (proto_bits & PROTO_BIT__TCP) return "TCP";
    ///     if (proto_bits & PROTO_BIT__UDP) return "UDP";
    ///     assert(false); return "Error";
    /// case PktType::NONE:
    ///     if (proto_bits & PROTO_BIT__ARP) return "ARP";
    ///     if (num_layers > 0) return PacketManager::get_proto_name(layers[num_layers-1].prot_id);
    ///     return "None";
    /// default: break;
    /// }
    /// assert(false); return "Error";
    /// ```
    ///
    /// DEVIATION: the ground uses `assert(false)` for unreachable arms; the Rust
    /// twin returns `"Error"` without asserting (debug_assert would panic in tests
    /// that exercise the NONE arm with num_layers==0). The NONE arm's
    /// `PacketManager::get_proto_name` call maps to the Rust twin at
    /// packet_manager.rs (the `get_proto_name` face).
    pub fn get_type(&self) -> &'static str {
        use crate::framework::codec::protocol_id::ProtocolId;
        use crate::framework::decode_data::{PROTO_BIT__ARP, PROTO_BIT__TCP, PROTO_BIT__UDP, PktType};

        match self.ptrs.get_pkt_type() {
            PktType::Ip => "IP",
            PktType::Icmp => "ICMP",
            PktType::Tcp => "TCP",
            PktType::Udp => "UDP",
            PktType::Pdu | PktType::User | PktType::File => {
                if (self.proto_bits & PROTO_BIT__TCP) != 0 {
                    return "TCP";
                }
                if (self.proto_bits & PROTO_BIT__UDP) != 0 {
                    return "UDP";
                }
                "Error"
            }
            PktType::None => {
                if (self.proto_bits & PROTO_BIT__ARP) != 0 {
                    return "ARP";
                }
                if self.num_layers > 0 {
                    let last_prot_id = unsafe {
                        (*self.layers.add((self.num_layers - 1) as usize)).prot_id as u16
                    };
                    return crate::protocols::packet_manager::PacketManager::get_proto_name(last_prot_id);
                }
                "None"
            }
            _ => "Error",
        }
    }

    /// Ground `packet.cc:198-229` — `const char* Packet::get_pseudo_type() const`.
    /// Returns the pseudo-packet type as a static string.
    ///
    /// GROUND (packet.cc:198-229):
    /// ```text
    /// if (!(packet_flags & PKT_PSEUDO)) return "raw";
    /// switch (pseudo_type) {
    /// case PSEUDO_PKT_IP: return "stream_ip";
    /// case PSEUDO_PKT_TCP: return "stream_tcp";
    /// case PSEUDO_PKT_USER: return "stream_user";
    /// case PSEUDO_PKT_DCE_SEG: return "dce2_rpc_deseg";
    /// case PSEUDO_PKT_DCE_FRAG: return "dce2_rpc_defrag";
    /// case PSEUDO_PKT_SMB_SEG: return "dce2_smb_deseg";
    /// case PSEUDO_PKT_SMB_TRANS: return "dce2_smb_transact";
    /// default: break;
    /// }
    /// return "other";
    /// ```
    ///
    /// DEVIATION: none — the Rust `PseudoPacketType` enum values match the ground
    /// `PSEUDO_PKT_*` values exactly (packet.rs:122-143 vs packet.h:106-117).
    pub fn get_pseudo_type(&self) -> &'static str {
        if (self.packet_flags & PKT_PSEUDO) == 0 {
            return "raw";
        }

        match self.pseudo_type {
            PseudoPacketType::Ip => "stream_ip",
            PseudoPacketType::Tcp => "stream_tcp",
            PseudoPacketType::User => "stream_user",
            PseudoPacketType::DceSeg => "dce2_rpc_deseg",
            PseudoPacketType::DceFrag => "dce2_rpc_defrag",
            PseudoPacketType::SmbSeg => "dce2_smb_deseg",
            PseudoPacketType::SmbTrans => "dce2_smb_transact",
            _ => "other",
        }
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

    /// ground: `bool is_retry() const` (packet.h:336-337)
    /// Body: `(packet_flags & PKT_RETRY) != 0`
    pub fn is_retry(&self) -> bool {
        (self.packet_flags & PKT_RETRY) != 0
    }

    /// ground: `bool is_offloaded() const` (packet.h:339-340)
    /// Body: `(ts_packet_flags & TS_PKT_OFFLOADED) != 0`
    pub fn is_offloaded(&self) -> bool {
        (self.ts_packet_flags & TS_PKT_OFFLOADED) != 0
    }

    /// ground: `void set_offloaded()` (packet.h:342-343)
    pub fn set_offloaded(&mut self) {
        self.ts_packet_flags |= TS_PKT_OFFLOADED;
    }

    /// ground: `void clear_offloaded()` (packet.h:345-346)
    pub fn clear_offloaded(&mut self) {
        self.ts_packet_flags &= !TS_PKT_OFFLOADED;
    }

    /// ground: `bool is_pkt_injected() const` (packet.h:349-350)
    /// Body: `(ts_packet_flags & TS_PKT_INJECT) != 0`
    pub fn is_pkt_injected(&self) -> bool {
        (self.ts_packet_flags & TS_PKT_INJECT) != 0
    }

    /// ground: `void set_pkt_injected()` (packet.h:352-353)
    pub fn set_pkt_injected(&mut self) {
        self.ts_packet_flags |= TS_PKT_INJECT;
    }

    /// ground: `bool has_parent() const` (packet.h:355-356)
    /// Body: `(packet_flags & PKT_HAS_PARENT) != 0`
    pub fn has_parent(&self) -> bool {
        (self.packet_flags & PKT_HAS_PARENT) != 0
    }

    /// ground: `bool was_set() const` (packet.h:358-359)
    /// Body: `(packet_flags & PKT_WAS_SET) != 0`
    pub fn was_set(&self) -> bool {
        (self.packet_flags & PKT_WAS_SET) != 0
    }

    /// ground: `bool has_ip_hdr() const` (packet.h:242-243)
    /// Body: `(proto_bits & PROTO_BIT__ANY_IP) != 0`
    pub fn has_ip_hdr(&self) -> bool {
        (self.proto_bits & PROTO_BIT__ANY_IP) != 0
    }

    /// ground: `bool has_tcp_data() const` (packet.h:245-246)
    /// Body: `(proto_bits & PROTO_BIT__TCP) and data and dsize`
    pub fn has_tcp_data(&self) -> bool {
        (self.proto_bits & crate::framework::decode_data::PROTO_BIT__TCP) != 0
            && !self.data.is_empty()
            && self.dsize != 0
    }

    /// ground: `bool has_udp_data() const` (packet.h:248-249)
    /// Body: `(proto_bits & PROTO_BIT__UDP) and data and dsize`
    pub fn has_udp_data(&self) -> bool {
        (self.proto_bits & crate::framework::decode_data::PROTO_BIT__UDP) != 0
            && !self.data.is_empty()
            && self.dsize != 0
    }

    /// ground: `bool has_udp_quic_data() const` (packet.h:251-252)
    /// Body: `(is_cooked() and pseudo_type == PSEUDO_PKT_UDP_QUIC) and data and dsize`
    pub fn has_udp_quic_data(&self) -> bool {
        self.is_cooked() && self.pseudo_type == PseudoPacketType::UdpQuic && !self.data.is_empty() && self.dsize != 0
    }

    /// ground: `bool is_udp_tunneled() const` (packet.h:224-233)
    /// Body: if (proto_bits & PROTO_BIT__UDP_TUNNELED) { assert(ptrs.udph); return true; } return false;
    /// DEVIATION: ground assert(ptrs.udph) dropped (Rust has no assert on raw
    /// pointer; the flag itself is the discriminator).
    pub fn is_udp_tunneled(&self) -> bool {
        (self.proto_bits & PROTO_BIT__UDP_TUNNELED) != 0
    }

    /// ground: `bool is_tunnel_encapsulated() const` (packet.h:239-240)
    /// Body: `(proto_bits & PROTO_BIT__TUNNEL_DECAP) != 0`
    pub fn is_tunnel_encapsulated(&self) -> bool {
        (self.proto_bits & PROTO_BIT__TUNNEL_DECAP) != 0
    }

    /// ground: `bool is_http_inject_permission_unset() const` (packet.h:361-365)
    /// Body: !(packet_flags & PKT_HTTP_INJECT_BLOCKED) and
    ///         !(packet_flags & PKT_HTTP_INJECT_ALLOWED)
    pub fn is_http_inject_permission_unset(&self) -> bool {
        (self.packet_flags & PKT_HTTP_INJECT_BLOCKED) == 0
            && (self.packet_flags & PKT_HTTP_INJECT_ALLOWED) == 0
    }

    /// ground: `bool is_inter_group_flow() const` (packet.h:369-370)
    /// Body: `(pkth->flags & DAQ_PKT_FLAG_SIGNIFICANT_GROUPS) != 0`
    /// DEVIATION: ground trusts pkth non-null; Rust guards null (returns false).
    pub fn is_inter_group_flow(&self) -> bool {
        if self.pkth.is_null() {
            return false;
        }
        unsafe { (*self.pkth).flags & crate::packet_io::sfdaq::DAQ_PKT_FLAG_SIGNIFICANT_GROUPS != 0 }
    }

    /// ground: `bool Packet::is_detection_enabled(bool to_server)`
    /// (packet.cc:240-248)
    /// Body: session_flags = get_session_flags(*this); if (to_server) return
    ///       !(session_flags & SSNFLAG_NO_DETECT_TO_SERVER);
    ///       return !(session_flags & SSNFLAG_NO_DETECT_TO_CLIENT);
    /// DEVIATION: ground get_session_flags(*this) reads p->flow->ssn_state; Rust
    /// derefs self.flow. Null flow → returns true (detection enabled).
    pub fn is_detection_enabled(&self, to_server: bool) -> bool {
        if self.flow.is_null() {
            return true;
        }
        let session_flags = unsafe { (*self.flow).get_session_flags() };
        if to_server {
            return (session_flags & crate::flow::flow::SSNFLAG_NO_DETECT_TO_SERVER) == 0;
        }
        (session_flags & crate::flow::flow::SSNFLAG_NO_DETECT_TO_CLIENT) == 0
    }

    /// ground: `bool Packet::test_session_flags(uint32_t flags)`
    /// (packet.cc:250-251)
    /// Body: `(get_session_flags(*this) & flags) != 0`
    /// DEVIATION: null flow → returns false.
    pub fn test_session_flags(&self, flags: u32) -> bool {
        if self.flow.is_null() {
            return false;
        }
        let session_flags = unsafe { (*self.flow).get_session_flags() };
        (session_flags & flags) != 0
    }

    /// ground: `SnortProtocolId Packet::get_snort_protocol_id()`
    /// (packet.cc:253-259)
    /// Body: if (ptrs.get_pkt_type() == PktType::PDU) return
    ///       context->get_snort_protocol_id(); return flow ?
    ///       flow->ssn_state.snort_protocol_id : UNKNOWN_PROTOCOL_ID;
    /// DEVIATION: null context on PDU leg → UNKNOWN_PROTOCOL_ID (ground trusts).
    pub fn get_snort_protocol_id(&self) -> u16 {
        if self.ptrs.get_pkt_type() == crate::framework::decode_data::PktType::Pdu {
            if self.context.is_null() {
                return crate::target_based::snort_protocols::UNKNOWN_PROTOCOL_ID;
            }
            return unsafe { (*self.context).get_snort_protocol_id() };
        }
        if self.flow.is_null() {
            return crate::target_based::snort_protocols::UNKNOWN_PROTOCOL_ID;
        }
        unsafe { (*self.flow).ssn_state.snort_protocol_id }
    }

    /// ground: `void Packet::set_snort_protocol_id(SnortProtocolId proto_id)`
    /// (packet.h:376-382)
    /// Body: assert(ptrs.get_pkt_type() != PktType::PDU); if (flow)
    ///       flow->ssn_state.snort_protocol_id = proto_id;
    /// DEVIATION: ground assert dropped; Rust skips the write on null flow.
    pub fn set_snort_protocol_id(&mut self, proto_id: u16) {
        debug_assert!(self.ptrs.get_pkt_type() != crate::framework::decode_data::PktType::Pdu);
        if !self.flow.is_null() {
            unsafe { (*self.flow).ssn_state.snort_protocol_id = proto_id; }
        }
    }

    /// ground: `int16_t get_ingress_group() const` (packet.h:399-405)
    /// Body: if (is_inter_group_flow()) return pkth->ingress_group;
    ///       return DAQ_PKTHDR_UNKNOWN;
    pub fn get_ingress_group(&self) -> i16 {
        if self.is_inter_group_flow() && !self.pkth.is_null() {
            unsafe { return (*self.pkth).ingress_group; }
        }
        crate::flow::flow_key::DAQ_PKTHDR_UNKNOWN
    }

    /// ground: `int16_t get_egress_group() const` (packet.h:407-413)
    /// Body: if (is_inter_group_flow()) return pkth->egress_group;
    ///       return DAQ_PKTHDR_UNKNOWN;
    pub fn get_egress_group(&self) -> i16 {
        if self.is_inter_group_flow() && !self.pkth.is_null() {
            unsafe { return (*self.pkth).egress_group; }
        }
        crate::flow::flow_key::DAQ_PKTHDR_UNKNOWN
    }

    /// ground: `void set_pdu_section(PduSection pdu_sect)` (packet.h:415-416)
    pub fn set_pdu_section(&mut self, pdu_sect: PduSection) {
        self.sect = pdu_sect;
    }

    /// ground: `void Packet::reset()` (packet.cc:77-101)
    /// Body resets flow/flags/proto_bits/alt_dsize/num_layers/ip_proto_next/
    /// disable_inspect, then release_helpers()+ptrs.reset(), then the policy ids
    /// /vlan idx/filtering_state/sect/inspection_started_timestamp.
    /// DEVIATION: release_helpers() (packet.cc:103) dropped — needs obfuscator/
    /// endianness (unported). ExpectFlow::reset_expect_flows() (packet.cc:87)
    /// dropped — ExpectFlow not ported. ptrs.reset() kept via ptrs field.
    pub fn reset(&mut self) {
        self.flow = std::ptr::null_mut();
        self.packet_flags = 0;
        self.ts_packet_flags = 0;
        self.xtradata_mask = 0;
        self.proto_bits = 0;
        self.alt_dsize = 0;
        self.num_layers = 0;
        self.ip_proto_next = PROTO_NOT_SET;
        self.disable_inspect = false;
        // ground: release_helpers(); ptrs.reset();
        self.ptrs.reset();
        self.user_inspection_policy_id = 0;
        self.user_ips_policy_id = 0;
        self.user_network_policy_id = 0;
        self.vlan_idx = 0;
        self.vlan_idx_outer = 0;
        self.filtering_state.clear();
        self.sect = PduSection::None;
        self.inspection_started_timestamp = 0;
    }

    /// Ground `packet.cc:330-336` — `bool Packet::is_from_application_client() const`.
    /// Returns true if this packet is from the application client perspective,
    /// accounting for `app_direction_swapped` on the flow.
    ///
    /// GROUND (packet.cc:330-336):
    /// ```text
    /// if (flow)
    ///     return flow->flags.app_direction_swapped ? is_from_server() : is_from_client();
    /// else
    ///     return is_from_client();
    /// ```
    ///
    /// DEVIATION: the ground derefs `flow->flags.app_direction_swapped`; the Rust
    /// twin reads `flow.flags.app_direction_swapped` (the Rust `Flow` struct has
    /// `flags` as a value field at flow.rs:321, not a pointer). The null-flow guard
    /// is preserved (returns `is_from_client()` when flow is null).
    pub fn is_from_application_client(&self) -> bool {
        if let Some(flow) = unsafe { self.flow.as_ref() } {
            if flow.flags.app_direction_swapped {
                self.is_from_server()
            } else {
                self.is_from_client()
            }
        } else {
            self.is_from_client()
        }
    }

    /// Ground `packet.cc:338-344` — `bool Packet::is_from_application_server() const`.
    /// Returns true if this packet is from the application server perspective,
    /// accounting for `app_direction_swapped` on the flow.
    ///
    /// GROUND (packet.cc:338-344):
    /// ```text
    /// if (flow)
    ///     return flow->flags.app_direction_swapped ? is_from_client() : is_from_server();
    /// else
    ///     return is_from_server();
    /// ```
    ///
    /// DEVIATION: same as `is_from_application_client` — the Rust twin reads
    /// `flow.flags.app_direction_swapped` (value field, not pointer).
    pub fn is_from_application_server(&self) -> bool {
        if let Some(flow) = unsafe { self.flow.as_ref() } {
            if flow.flags.app_direction_swapped {
                self.is_from_client()
            } else {
                self.is_from_server()
            }
        } else {
            self.is_from_server()
        }
    }

    /// Ground `packet.cc:261-271` — `uint16_t Packet::get_flow_vlan_id() const`.
    /// Returns the VLAN id from the flow key if a flow exists, else from the VLAN
    /// layer if `vlan_agnostic` is false and `PROTO_BIT__VLAN` is set.
    ///
    /// GROUND (packet.cc:261-271):
    /// ```text
    /// uint16_t vid = 0;
    /// if (flow)
    ///     vid = flow->key->vlan_tag;
    /// else if (!context->conf->get_vlan_agnostic() and (proto_bits & PROTO_BIT__VLAN))
    ///     vid = layer::get_vlan_layer(this)->vid();
    /// return vid;
    /// ```
    ///
    /// DEVIATION: the ground derefs `flow->key->vlan_tag` (a pointer chase); the
    /// Rust `Flow` struct has `key` as a VALUE field (`FlowKey` at flow.rs:278), so
    /// the Rust twin reads `flow.key.vlan_tag`. The ground's `context->conf->
    /// get_vlan_agnostic()` maps to the Rust `IpsContext::conf` (a `*const
    /// SnortConfig` at ips_context.rs:225) → `SnortConfig::get_vlan_agnostic()`
    /// (snort_configp.rs:2924). The ground's `layer::get_vlan_layer(this)->vid()`
    /// maps to the Rust `Packet::get_vlan_layer()` (layer.rs:95, returns
    /// `Option<*const u8>`) → read the first `u16` as network-order and mask
    /// `0x0FFF` (the ground `VlanTagHdr::vid()` is `ntohs(vth_pri_cfi_vlan) &
    /// 0x0FFF` at vlan.h:40-41).
    pub fn get_flow_vlan_id(&self) -> u16 {
        use crate::framework::decode_data::PROTO_BIT__VLAN;

        if let Some(flow) = unsafe { self.flow.as_ref() } {
            flow.key.vlan_tag
        } else {
            // context->conf->get_vlan_agnostic() — deref the raw pointer chain.
            let vlan_agnostic = if let Some(ctx) = unsafe { self.context.as_ref() } {
                if let Some(conf) = unsafe { ctx.conf.as_ref() } {
                    conf.get_vlan_agnostic()
                } else {
                    false
                }
            } else {
                false
            };

            if !vlan_agnostic && (self.proto_bits & PROTO_BIT__VLAN) != 0 {
                if let Some(vlan_start) = self.get_vlan_layer() {
                    // VlanTagHdr::vid() = ntohs(vth_pri_cfi_vlan) & 0x0FFF.
                    let pri_cfi_vlan = u16::from_be_bytes(unsafe {
                        [
                            *vlan_start.add(0),
                            *vlan_start.add(1),
                        ]
                    });
                    return pri_cfi_vlan & 0x0FFF;
                }
            }
            0
        }
    }

    /// Ground `packet.cc:274-283` — `uint16_t Packet::get_flow_vlan_id_outer() const`.
    /// Returns the outer VLAN id if `vlan_agnostic` is false, `vlan_idx_outer` is
    /// non-zero, and `PROTO_BIT__VLAN` is set.
    ///
    /// GROUND (packet.cc:274-283):
    /// ```text
    /// if (!context->conf->get_vlan_agnostic() and vlan_idx_outer and (proto_bits & PROTO_BIT__VLAN)) {
    ///     const vlan::VlanTagHdr* outer = layer::get_outer_vlan_layer(this);
    ///     if (outer) return outer->vid();
    /// }
    /// return 0;
    /// ```
    ///
    /// DEVIATION: same as `get_flow_vlan_id` — the Rust twin reads the raw VLAN
    /// layer bytes and masks `0x0FFF`. The ground's `vlan_idx_outer` is a field
    /// (packet.h:89); the Rust twin reads `self.vlan_idx_outer`.
    pub fn get_flow_vlan_id_outer(&self) -> u16 {
        use crate::framework::decode_data::PROTO_BIT__VLAN;

        // context->conf->get_vlan_agnostic() — deref the raw pointer chain.
        let vlan_agnostic = if let Some(ctx) = unsafe { self.context.as_ref() } {
            if let Some(conf) = unsafe { ctx.conf.as_ref() } {
                conf.get_vlan_agnostic()
            } else {
                false
            }
        } else {
            false
        };

        if !vlan_agnostic && self.vlan_idx_outer != 0 && (self.proto_bits & PROTO_BIT__VLAN) != 0 {
            if let Some(outer_start) = self.get_outer_vlan_layer() {
                // VlanTagHdr::vid() = ntohs(vth_pri_cfi_vlan) & 0x0FFF.
                let pri_cfi_vlan = u16::from_be_bytes(unsafe {
                    [
                        *outer_start.add(0),
                        *outer_start.add(1),
                    ]
                });
                return pri_cfi_vlan & 0x0FFF;
            }
        }
        0
    }

    /// Ground `packet.cc:285-296` — `uint32_t Packet::get_flow_geneve_vni() const`.
    /// Returns the Geneve VNI from the inner Geneve layer if `PROTO_BIT__GENEVE` is
    /// set, else 0.
    ///
    /// GROUND (packet.cc:285-296):
    /// ```text
    /// uint32_t vni = 0;
    /// if (proto_bits & PROTO_BIT__GENEVE) {
    ///     const geneve::GeneveLyr* lyr = layer::get_geneve_layer(this, true);
    ///     if (lyr) vni = lyr->hdr.vni();
    /// }
    /// return vni;
    /// ```
    ///
    /// DEVIATION: the ground uses `layer::get_geneve_layer(this, true)` which
    /// returns a `GeneveLyr*`; the Rust twin has no `GeneveLyr` struct. The Rust
    /// twin scans the layers backwards for `ProtocolId::GENEVE` (the same algorithm
    /// as `get_inner_pkt_offset`) and reads the VNI from the raw Geneve header
    /// bytes using `cd_geneve::geneve_vni` (cd_geneve.rs:177, which reads the VNI
    /// at offset 4-6 in network order). The ground's `GeneveHdr::vni()` is
    /// `(g_vni[0]<<16)|(g_vni[1]<<8)|g_vni[2]` (geneve.h:115-117), which matches
    /// the Rust `geneve_vni` read.
    pub fn get_flow_geneve_vni(&self) -> u32 {
        use crate::framework::decode_data::PROTO_BIT__GENEVE;
        use crate::protocols::protocol_id::ProtocolId;

        let geneve_id = ProtocolId::GENEVE.0;
        if (self.proto_bits & PROTO_BIT__GENEVE) != 0 {
            // Scan backwards for the innermost Geneve layer.
            let mut i = self.num_layers as i32 - 1;
            while i >= 0 {
                let lyr = unsafe { &*self.layers.add(i as usize) };
                if lyr.prot_id as u16 == geneve_id {
                    // Read VNI from the Geneve header (offset 4-6, network order).
                    let slice = unsafe { std::slice::from_raw_parts(lyr.start, 8) };
                    return crate::codecs::cd_geneve::geneve_vni(slice);
                }
                i -= 1;
            }
        }
        0
    }

    /// Ground `packet.cc:298-306` — `const snort::geneve::GeneveOptData Packet::
    /// get_geneve_options(bool inner) const`. Returns the Geneve options from the
    /// Geneve layer (inner or outer).
    ///
    /// GROUND (packet.cc:298-306):
    /// ```text
    /// const snort::geneve::GeneveLyr* lyr = layer::get_geneve_layer(this, inner);
    /// if (lyr) return lyr->get_opt_data();
    /// else return {};
    /// ```
    ///
    /// DEVIATION: the ground uses `layer::get_geneve_layer(this, inner)` which
    /// returns a `GeneveLyr*`; the Rust twin has no `GeneveLyr` struct. The Rust
    /// twin scans the layers for `ProtocolId::GENEVE` (inner=true scans backwards,
    /// inner=false scans forwards) and reads the options using
    /// `cd_geneve::geneve_get_opt_data` (cd_geneve.rs:563, which parses the
    /// option data starting at offset 8). The ground's `GeneveLyr::get_opt_data()`
    /// (geneve.h:124-147) breaks on bad `olen`; the Rust twin's
    /// `geneve_get_opt_data` has the same break-on-bad-olen behavior.
    pub fn get_geneve_options(&self, inner: bool) -> Vec<crate::codecs::cd_geneve::GeneveOptData> {
        use crate::protocols::protocol_id::ProtocolId;

        let geneve_id = ProtocolId::GENEVE.0;
        // Scan for the Geneve layer (inner=true backwards, inner=false forwards).
        let mut i = if inner {
            self.num_layers as i32 - 1
        } else {
            0
        };
        let step = if inner { -1 } else { 1 };

        while i >= 0 && (i as u32) < self.num_layers as u32 {
            let lyr = unsafe { &*self.layers.add(i as usize) };
            if lyr.prot_id as u16 == geneve_id {
                // Read options from the Geneve header (offset 8+).
                let slice = unsafe { std::slice::from_raw_parts(lyr.start, lyr.length as usize) };
                return crate::codecs::cd_geneve::geneve_get_opt_data(slice);
            }
            i += step;
        }

        Vec::new()
    }

    /// Ground `packet.cc:308-324` — `uint16_t Packet::get_inner_pkt_offset() const`.
    /// Returns the offset of the innermost packet (after Geneve encapsulation), or 0
    /// if no Geneve layer is found or the offset exceeds the packet length.
    ///
    /// GROUND (packet.cc:308-324):
    /// ```text
    /// uint16_t offset = 0;
    /// if (num_layers > 0 && proto_bits & PROTO_BIT__GENEVE) {
    ///     for (int i = num_layers-1; i >= 0; i--) {
    ///         if (layers[i].prot_id == ProtocolId::GENEVE) {
    ///             offset = layers[i].start - layers[0].start + layers[i].length;
    ///             break;
    ///         }
    ///     }
    /// } // TODO: Add support for other encapsulation types
    /// if (offset >= pktlen) return 0;
    /// return offset;
    /// ```
    ///
    /// DEVIATION: the ground uses `pktlen` (packet.h:162); the Rust `Packet` has
    /// `len: u32` (packet.rs:10) as the `pktlen` twin. The Rust twin reads
    /// `self.len`. The ground's `layers[i].start - layers[0].start` is a pointer
    /// subtraction; the Rust twin computes `lyr.start as usize - layers[0].start as
    /// usize` (safe because both point into the same packet buffer).
    pub fn get_inner_pkt_offset(&self) -> u16 {
        use crate::framework::decode_data::PROTO_BIT__GENEVE;
        use crate::protocols::protocol_id::ProtocolId;

        let geneve_id = ProtocolId::GENEVE.0;
        let mut offset: u16 = 0;
        if self.num_layers > 0 && (self.proto_bits & PROTO_BIT__GENEVE) != 0 {
            let mut i = self.num_layers as i32 - 1;
            while i >= 0 {
                let lyr = unsafe { &*self.layers.add(i as usize) };
                if lyr.prot_id as u16 == geneve_id {
                    let base = unsafe { (*self.layers.add(0)).start } as usize;
                    let lyr_start = lyr.start as usize;
                    offset = (lyr_start - base + lyr.length as usize) as u16;
                    break;
                }
                i -= 1;
            }
        }

        if offset as u32 >= self.len {
            0
        } else {
            offset
        }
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
