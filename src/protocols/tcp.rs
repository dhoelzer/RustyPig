//! Ported from protocols/tcp.h (snort3 @ fe29cbe7)
//! Original: 191 lines, md5: a7ac7b82ce15c24d57b2fb9114a52cf9

/// TCP header
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Tcp {
    pub source: u16,
    pub dest: u16,
    pub seq: u32,
    pub ack_seq: u32,
    pub doff: u8,
    pub fin: u8,
    pub syn: u8,
    pub rst: u8,
    pub psh: u8,
    pub ack: u8,
    pub urg: u8,
    pub ece: u8,
    pub cwr: u8,
    pub window: u16,
    pub check: u16,
    pub urg_ptr: u16,
}

impl Tcp {
    /// Get source port (host byte order)
    pub fn source_port(&self) -> u16 {
        u16::from_be(self.source)
    }
    
    /// Get destination port (host byte order)
    pub fn dest_port(&self) -> u16 {
        u16::from_be(self.dest)
    }
    
    /// Get sequence number (host byte order)
    pub fn sequence(&self) -> u32 {
        u32::from_be(self.seq)
    }
    
    /// Get acknowledgment number (host byte order)
    pub fn ack_number(&self) -> u32 {
        u32::from_be(self.ack_seq)
    }
    
    /// Get data offset (header length in 32-bit words)
    pub fn data_offset(&self) -> u8 {
        (self.doff >> 4) & 0xF
    }
    
    /// Get window size (host byte order)
    pub fn window_size(&self) -> u16 {
        u16::from_be(self.window)
    }
    
    /// Get checksum (host byte order)
    pub fn checksum(&self) -> u16 {
        u16::from_be(self.check)
    }
    
    /// Get urgent pointer (host byte order)
    pub fn urgent_pointer(&self) -> u16 {
        u16::from_be(self.urg_ptr)
    }
}

/// TCP flags
pub mod tcp_flags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
    pub const ECE: u8 = 0x40;
    pub const CWR: u8 = 0x80;
}

/// Ground: protocols/tcp.h:42-120 — struct TCPHdr
/// The raw TCP header as it appears on the wire.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct TCPHdr {
    pub th_sport: u16,     /* source port */
    pub th_dport: u16,     /* destination port */
    pub th_seq: u32,       /* sequence number */
    pub th_ack: u32,       /* acknowledgment number */
    pub th_offx2: u8,      /* offset and reserved */
    pub th_flags: u8,
    pub th_win: u16,       /* window */
    pub th_sum: u16,       /* checksum */
    pub th_urp: u16,       /* urgent pointer */
}

/// Ground: protocols/tcp.h:32 — TCP_MIN_HEADER_LEN
pub const TCP_MIN_HEADER_LEN: u8 = 5;

impl TCPHdr {
    /// Ground: tcp.h:52 — inline uint8_t hlen() const { return (th_offx2 & 0xf0) >> 2; }
    pub fn hlen(&self) -> u8 {
        (self.th_offx2 & 0xf0) >> 2
    }

    /// Ground: tcp.h:55 — inline uint8_t off() const { return (th_offx2 & 0xf0) >> 2; }
    pub fn off(&self) -> u8 {
        (self.th_offx2 & 0xf0) >> 2
    }

    /// Ground: tcp.h:58 — inline uint8_t options_len() const { return hlen() - TCP_MIN_HEADER_LEN; }
    pub fn options_len(&self) -> u8 {
        self.hlen().wrapping_sub(TCP_MIN_HEADER_LEN)
    }

    /// Ground: tcp.h:61 — inline uint16_t src_port() const { return ntohs(th_sport); }
    pub fn src_port(&self) -> u16 {
        u16::from_be(self.th_sport)
    }

    /// Ground: tcp.h:64 — inline uint16_t dst_port() const { return ntohs(th_dport); }
    pub fn dst_port(&self) -> u16 {
        u16::from_be(self.th_dport)
    }

    /// Ground: tcp.h:67 — inline uint16_t win() const { return ntohs(th_win); }
    pub fn win(&self) -> u16 {
        u16::from_be(self.th_win)
    }

    /// Ground: tcp.h:70 — inline uint16_t cksum() const { return ntohs(th_sum); }
    pub fn cksum(&self) -> u16 {
        u16::from_be(self.th_sum)
    }

    /// Ground: tcp.h:73 — inline uint16_t urp() const { return ntohs(th_urp); }
    pub fn urp(&self) -> u16 {
        u16::from_be(self.th_urp)
    }

    /// Ground: tcp.h:76 — inline uint32_t seq() const { return ntohl(th_seq); }
    pub fn seq(&self) -> u32 {
        u32::from_be(self.th_seq)
    }

    /// Ground: tcp.h:79 — inline uint32_t ack() const { return ntohl(th_ack); }
    pub fn ack(&self) -> u32 {
        u32::from_be(self.th_ack)
    }

    /// Ground: tcp.h:82 — inline bool has_options() const { return ((th_offx2 & 0xf0) > 0x50); }
    pub fn has_options(&self) -> bool {
        (self.th_offx2 & 0xf0) > 0x50
    }

    /// Ground: tcp.h:85 — inline bool are_flags_set(uint8_t flags) const { return (th_flags & flags) == flags; }
    pub fn are_flags_set(&self, flags: u8) -> bool {
        (self.th_flags & flags) == flags
    }

    /// Ground: tcp.h:88 — inline bool is_syn() const { return ((th_flags & TH_SYN) != 0); }
    pub fn is_syn(&self) -> bool {
        (self.th_flags & tcp_flags::SYN) != 0
    }

    /// Ground: tcp.h:91 — inline bool is_syn_only() const { return (th_flags & (TH_SYN | TH_ACK)) == TH_SYN; }
    pub fn is_syn_only(&self) -> bool {
        (self.th_flags & (tcp_flags::SYN | tcp_flags::ACK)) == tcp_flags::SYN
    }

    /// Ground: tcp.h:94 — inline bool is_syn_ack() const { return are_flags_set(TH_SYN | TH_ACK); }
    pub fn is_syn_ack(&self) -> bool {
        self.are_flags_set(tcp_flags::SYN | tcp_flags::ACK)
    }

    /// Ground: tcp.h:97 — inline bool is_ack() const { return ((th_flags & TH_ACK) != 0); }
    pub fn is_ack(&self) -> bool {
        (self.th_flags & tcp_flags::ACK) != 0
    }

    /// Ground: tcp.h:100 — inline bool is_psh() const { return ((th_flags & TH_PUSH) != 0); }
    pub fn is_psh(&self) -> bool {
        (self.th_flags & tcp_flags::PSH) != 0
    }

    /// Ground: tcp.h:103 — inline bool is_rst() const { return ((th_flags & TH_RST) != 0); }
    pub fn is_rst(&self) -> bool {
        (self.th_flags & tcp_flags::RST) != 0
    }

    /// Ground: tcp.h:106 — inline bool is_fin() const { return ((th_flags & TH_FIN) != 0); }
    pub fn is_fin(&self) -> bool {
        (self.th_flags & tcp_flags::FIN) != 0
    }

    // ---- raw data access (ground: tcp.h:150-175) ----
    // These return the RAW (network-order / on-wire) field values, NOT the
    // byte-swapped accessors above. Needed by the TcpSegmentDescriptor meta-ack
    // pseudo-packet ctor (raw_src_port / raw_dst_port / raw_ack).

    /// Ground: tcp.h:151-152 — inline uint16_t raw_src_port() const { return th_sport; }
    pub fn raw_src_port(&self) -> u16 {
        self.th_sport
    }

    /// Ground: tcp.h:154-155 — inline uint16_t raw_dst_port() const { return th_dport; }
    pub fn raw_dst_port(&self) -> u16 {
        self.th_dport
    }

    /// Ground: tcp.h:158-159 — inline uint32_t raw_seq() const { return th_seq; }
    pub fn raw_seq(&self) -> u32 {
        self.th_seq
    }

    /// Ground: tcp.h:161-162 — inline uint32_t raw_ack() const { return th_ack; }
    pub fn raw_ack(&self) -> u32 {
        self.th_ack
    }

    /// Ground: tcp.h:166-167 — inline uint8_t raw_hlen() const { return th_offx2 >> 4; }
    pub fn raw_hlen(&self) -> u8 {
        self.th_offx2 >> 4
    }

    /// Ground: tcp.h:170-171 — inline uint16_t raw_win() const { return th_win; }
    pub fn raw_win(&self) -> u16 {
        self.th_win
    }

    /// Ground: tcp.h:174-175 — inline uint16_t raw_cksum() const { return th_sum; }
    pub fn raw_cksum(&self) -> u16 {
        self.th_sum
    }
}
