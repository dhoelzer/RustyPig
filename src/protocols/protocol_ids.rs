//! Ported from protocols/protocol_ids.h (snort3 @ fe29cbe7)
//! Original: 45 lines, md5: 260ab3b669abd53e5dbced0d04af5364

/// Protocol identifier constants
pub mod protocol_ids {
    // Link-layer protocols
    pub const PROTO_ETH: u16 = 1;
    pub const PROTO_NULL: u16 = 0;
    pub const PROTO_SLIP: u16 = 8;
    pub const PROTO_PPP: u16 = 50;
    pub const PROTO_FRELAY: u16 = 15;
    pub const PROTO_C_HDLC: u16 = 104;
    pub const PROTO_LINUX_SLL: u16 = 113;
    pub const PROTO_IEEE80211: u16 = 105;
    pub const PROTO_IEEE80211_RADIO: u16 = 127;
    pub const PROTO_LINUX_LINUX_SLL2: u16 = 276;
    
    // Network-layer protocols
    pub const PROTO_IPV4: u16 = 2;
    pub const PROTO_IPV6: u16 = 3;
    pub const PROTO_ARP: u16 = 4;
    pub const PROTO_RARP: u16 = 5;
    
    // Transport-layer protocols
    pub const PROTO_TCP: u16 = 6;
    pub const PROTO_UDP: u16 = 7;
    pub const PROTO_ICMP: u16 = 8;
    pub const PROTO_ICMPV6: u16 = 9;
    pub const PROTO_GRE: u16 = 10;
    pub const PROTO_SCTP: u16 = 11;
    pub const PROTO_ESP: u16 = 12;
    pub const PROTO_AH: u16 = 13;
    
    // Application-layer protocols
    pub const PROTO_HTTP: u16 = 20;
    pub const PROTO_FTP: u16 = 21;
    pub const PROTO_TELNET: u16 = 22;
    pub const PROTO_SMTP: u16 = 23;
    pub const PROTO_DNS: u16 = 24;
    pub const PROTO_DNS_UDP: u16 = 25;
    pub const PROTO_SSL: u16 = 26;
    pub const PROTO_SSH: u16 = 27;
}
