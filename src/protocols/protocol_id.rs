//! protocol_id.rs — the ground `ProtocolId` enum class, COMPLETE table +
//! tunnel helpers.
//!
//! Ground: protocols/protocol_ids.h (snort3) — `enum class ProtocolId :
//! std::uint16_t` at protocol_ids.h:89-162. This module lands the COMPLETE
//! enumerator table (~60 values; the codec module at framework/codec.rs:126
//! carries only the subset codec.{h,cc} touches) plus the three tunnel
//! helpers `get_tunnel_type_name` / `is_tunnel_protocol` / `tunnel_has_ports`
//! (protocols/layer.cc:473-519), which exist nowhere else in the tree.
//!
//! The three pure inline helpers `is_ip_protocol` (:169-172),
//! `convert_protocolid_to_ipprotocol` (:174-179), `is_ip6_extension`
//! (:181-200) are NOT re-implemented here — they already live in
//! framework/codec.rs:126 (the active ProtocolId home used by layer.rs,
//! codec_manager.rs, cd_tcp.rs, cd_routing.rs, cd_trans_bridge.rs) and are
//! re-exported below so both faces resolve to ONE source of truth.
//!
//! NOTE: this is DISTINCT from src/protocols/protocol_ids.rs (the DAQ
//! link-type PROTO_* constants — a different namespace; that file's md5
//! cite is stale, its contents are libdaq-derived, not from the ground
//! protocol_ids.h).
//!
//! Deviation (documented): the ground face is a C++ `enum class` with
//! ALIASED enumerators (IP = ETHERTYPE_NOT_SET = HOPOPTS = 0; RESERVED =
//! PORT_SCAN = PROTO_NOT_SET = 255). Rust `enum` cannot carry duplicate
//! discriminants, so the Rust face is a `#[repr(transparent)]` newtype
//! around `u16` with associated constants — the same value-type semantics
//! as the C++ enum class, aliases preserved exactly.

#![allow(dead_code)]
#![allow(non_snake_case)]

/// `ProtocolId` (ground protocol_ids.h:89-162 `enum class ProtocolId :
/// std::uint16_t`). Modelled as a transparent newtype around u16 (the C++
/// enum class carries aliased enumerators; Rust enums cannot, so the
/// associated-constant face preserves the aliases exactly).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(transparent)]
pub struct ProtocolId(pub u16);

impl ProtocolId {
    // ---- link-layer / sentinel (h :91-93) ----
    /// ETHERTYPE_NOT_SET = 0 (h :91)
    pub const ETHERTYPE_NOT_SET: ProtocolId = ProtocolId(0);
    /// IP = 0 (h :92) — alias of ETHERTYPE_NOT_SET
    pub const IP: ProtocolId = ProtocolId(0);
    /// HOPOPTS = 0 (h :93) — alias of ETHERTYPE_NOT_SET
    pub const HOPOPTS: ProtocolId = ProtocolId(0);

    // ---- IP protocol numbers (h :94-114, IANA) ----
    /// ICMPV4 = 1 (h :94)
    pub const ICMPV4: ProtocolId = ProtocolId(1);
    /// IGMP = 2 (h :95)
    pub const IGMP: ProtocolId = ProtocolId(2);
    /// IPIP = 4 (h :96)
    pub const IPIP: ProtocolId = ProtocolId(4);
    /// TCP = 6 (h :97)
    pub const TCP: ProtocolId = ProtocolId(6);
    /// UDP = 17 (h :98)
    pub const UDP: ProtocolId = ProtocolId(17);
    /// IPV6 = 41 (h :99)
    pub const IPV6: ProtocolId = ProtocolId(41);
    /// ROUTING = 43 (h :100)
    pub const ROUTING: ProtocolId = ProtocolId(43);
    /// FRAGMENT = 44 (h :101)
    pub const FRAGMENT: ProtocolId = ProtocolId(44);
    /// GRE = 47 (h :102)
    pub const GRE: ProtocolId = ProtocolId(47);
    /// ESP = 50 (h :103)
    pub const ESP: ProtocolId = ProtocolId(50);
    /// AUTH = 51 (h :104, RFC 4302)
    pub const AUTH: ProtocolId = ProtocolId(51);
    /// SWIPE = 53 (h :105)
    pub const SWIPE: ProtocolId = ProtocolId(53);
    /// MOBILITY = 55 (h :106)
    pub const MOBILITY: ProtocolId = ProtocolId(55);
    /// ICMPV6 = 58 (h :107)
    pub const ICMPV6: ProtocolId = ProtocolId(58);
    /// NONEXT = 59 (h :108)
    pub const NONEXT: ProtocolId = ProtocolId(59);
    /// DSTOPTS = 60 (h :109)
    pub const DSTOPTS: ProtocolId = ProtocolId(60);
    /// SUN_ND = 77 (h :110)
    pub const SUN_ND: ProtocolId = ProtocolId(77);
    /// PIM = 103 (h :111)
    pub const PIM: ProtocolId = ProtocolId(103);
    /// PGM = 113 (h :112)
    pub const PGM: ProtocolId = ProtocolId(113);
    /// MOBILITY_IPV6 = 135 (h :113)
    pub const MOBILITY_IPV6: ProtocolId = ProtocolId(135);
    /// MPLS_IP = 137 (h :114)
    pub const MPLS_IP: ProtocolId = ProtocolId(137);

    /// MIN_UNASSIGNED_IP_PROTO = 143 (h :118)
    pub const MIN_UNASSIGNED_IP_PROTO: ProtocolId = ProtocolId(143);

    // ---- sentinel aliases (h :120-122) ----
    /// RESERVED = 255 (h :120, == 0xFF)
    pub const RESERVED: ProtocolId = ProtocolId(255);
    /// PORT_SCAN = 255 (h :121) — alias of RESERVED
    pub const PORT_SCAN: ProtocolId = ProtocolId(255);
    /// PROTO_NOT_SET = 255 (h :122) — alias of RESERVED
    pub const PROTO_NOT_SET: ProtocolId = ProtocolId(255);

    // ---- undefined protocols (h :127-136) ----
    /// FINISHED_DECODE = 0x0100 (h :127)
    pub const FINISHED_DECODE: ProtocolId = ProtocolId(0x0100);
    /// TEREDO = 0x0101 (h :128)
    pub const TEREDO: ProtocolId = ProtocolId(0x0101);
    /// GTP = 0x0102 (h :129)
    pub const GTP: ProtocolId = ProtocolId(0x0102);
    /// IP_EMBEDDED_IN_ICMP4 = 0x0103 (h :130)
    pub const IP_EMBEDDED_IN_ICMP4: ProtocolId = ProtocolId(0x0103);
    /// IP_EMBEDDED_IN_ICMP6 = 0x0104 (h :131)
    pub const IP_EMBEDDED_IN_ICMP6: ProtocolId = ProtocolId(0x0104);
    /// ETHERNET_802_3 = 0x0105 (h :132)
    pub const ETHERNET_802_3: ProtocolId = ProtocolId(0x0105);
    /// ETHERNET_802_11 = 0x0106 (h :133)
    pub const ETHERNET_802_11: ProtocolId = ProtocolId(0x0106);
    /// ETHERNET_LLC = 0x0107 (h :134)
    pub const ETHERNET_LLC: ProtocolId = ProtocolId(0x0107);
    /// VXLAN = 0x0108 (h :135)
    pub const VXLAN: ProtocolId = ProtocolId(0x0108);
    /// GENEVE = 0x0109 (h :136)
    pub const GENEVE: ProtocolId = ProtocolId(0x0109);

    // ---- ethertypes (h :143-161, partial list) ----
    /// ETHERTYPE_MINIMUM = 0x0600 (h :143, 1536 — lowest ethertype)
    pub const ETHERTYPE_MINIMUM: ProtocolId = ProtocolId(0x0600);
    /// ETHERTYPE_IPV4 = 0x0800 (h :144)
    pub const ETHERTYPE_IPV4: ProtocolId = ProtocolId(0x0800);
    /// ETHERTYPE_ARP = 0x0806 (h :145)
    pub const ETHERTYPE_ARP: ProtocolId = ProtocolId(0x0806);
    /// ETHERTYPE_ERSPAN_TYPE3 = 0x22EB (h :146)
    pub const ETHERTYPE_ERSPAN_TYPE3: ProtocolId = ProtocolId(0x22EB);
    /// ETHERTYPE_TRANS_ETHER_BRIDGING = 0x6558 (h :147)
    pub const ETHERTYPE_TRANS_ETHER_BRIDGING: ProtocolId = ProtocolId(0x6558);
    /// ETHERTYPE_REVARP = 0x8035 (h :148)
    pub const ETHERTYPE_REVARP: ProtocolId = ProtocolId(0x8035);
    /// ETHERTYPE_8021Q = 0x8100 (h :149)
    pub const ETHERTYPE_8021Q: ProtocolId = ProtocolId(0x8100);
    /// ETHERTYPE_IPX = 0x8137 (h :150)
    pub const ETHERTYPE_IPX: ProtocolId = ProtocolId(0x8137);
    /// ETHERTYPE_IPV6 = 0x86DD (h :151)
    pub const ETHERTYPE_IPV6: ProtocolId = ProtocolId(0x86DD);
    /// ETHERTYPE_PPP = 0x880B (h :152)
    pub const ETHERTYPE_PPP: ProtocolId = ProtocolId(0x880B);
    /// ETHERTYPE_MPLS_UNICAST = 0x8847 (h :153)
    pub const ETHERTYPE_MPLS_UNICAST: ProtocolId = ProtocolId(0x8847);
    /// ETHERTYPE_MPLS_MULTICAST = 0x8848 (h :154)
    pub const ETHERTYPE_MPLS_MULTICAST: ProtocolId = ProtocolId(0x8848);
    /// ETHERTYPE_PPPOE_DISC = 0x8863 (h :155)
    pub const ETHERTYPE_PPPOE_DISC: ProtocolId = ProtocolId(0x8863);
    /// ETHERTYPE_PPPOE_SESS = 0x8864 (h :156)
    pub const ETHERTYPE_PPPOE_SESS: ProtocolId = ProtocolId(0x8864);
    /// ETHERTYPE_EAPOL = 0x888E (h :157)
    pub const ETHERTYPE_EAPOL: ProtocolId = ProtocolId(0x888E);
    /// ETHERTYPE_8021AD = 0x88A8 (h :158)
    pub const ETHERTYPE_8021AD: ProtocolId = ProtocolId(0x88A8);
    /// ETHERTYPE_ERSPAN_TYPE2 = 0x88BE (h :159)
    pub const ETHERTYPE_ERSPAN_TYPE2: ProtocolId = ProtocolId(0x88BE);
    /// ETHERTYPE_FPATH = 0x8903 (h :160)
    pub const ETHERTYPE_FPATH: ProtocolId = ProtocolId(0x8903);
    /// ETHERTYPE_CISCO_META = 0x8909 (h :161)
    pub const ETHERTYPE_CISCO_META: ProtocolId = ProtocolId(0x8909);
}

/// `is_ip_protocol` (h :169-172) — DELEGATED to framework/codec.rs:194 (the
/// active ProtocolId home) so both faces resolve to ONE source of truth.
/// Ground: `to_utype(prot_id) <= UINT8_MAX`.
///
/// The codec module's signature takes the u16 alias; this module's ProtocolId
/// is a transparent newtype over the same u16, so the delegate converts via
/// `.0` and re-wraps the bool unchanged.

/// `IpProtocol` alias — the ground `IpProtocol` is a u8 typedef
/// (framework/codec.rs:95 `pub type IpProtocol = u8`).
pub type IpProtocol = u8;

/// `is_ip_protocol(ProtocolId)` — the ProtocolId-typed wrapper over the
/// codec module's u16 face (framework/codec.rs:194). Body: the underlying
/// u16 is compared against UINT8_MAX.
pub fn is_ip_protocol(prot_id: ProtocolId) -> bool {
    crate::framework::codec::protocol_id::is_ip_protocol(prot_id.0)
}

/// `convert_protocolid_to_ipprotocol` (h :174-179) — DELEGATED to
/// framework/codec.rs:204. The ground asserts `is_ip_protocol(prot_id)`
/// first; in Rust the assert rides as a debug_assert and the cast is the body.
pub fn convert_protocolid_to_ipprotocol(prot_id: ProtocolId) -> IpProtocol {
    debug_assert!(is_ip_protocol(prot_id));
    prot_id.0 as u8
}

/// `is_ip6_extension` (h :181-200) — DELEGATED to framework/codec.rs:213
/// (the active ProtocolId home). The ground guards `is_ip_protocol` first
/// (h :182-183), then switches over the eight IPv6 extension protocol
/// numbers (h :186-199).
pub fn is_ip6_extension(prot_id: ProtocolId) -> bool {
    crate::framework::codec::protocol_id::is_ip6_extension(prot_id.0)
}

/// `get_tunnel_type_name` (layer.cc:473-489). Pure ProtocolId -> name
/// switch; the default arm returns "unknown" (cc :487).
pub fn get_tunnel_type_name(prot_id: ProtocolId) -> &'static str {
    match prot_id {
        x if x == ProtocolId::VXLAN => "vxlan",     // cc :477
        x if x == ProtocolId::GENEVE => "geneve",   // cc :479
        x if x == ProtocolId::GRE => "gre",         // cc :481
        x if x == ProtocolId::GTP => "gtp",         // cc :483
        x if x == ProtocolId::TEREDO => "teredo",   // cc :485
        _ => "unknown",                             // cc :487
    }
}

/// `is_tunnel_protocol` (layer.cc:492-505). The five tunnel protocols.
pub fn is_tunnel_protocol(prot_id: ProtocolId) -> bool {
    matches!(
        prot_id,
        x if x == ProtocolId::VXLAN || x == ProtocolId::GENEVE
            || x == ProtocolId::GRE || x == ProtocolId::GTP
            || x == ProtocolId::TEREDO
    )
}

/// `tunnel_has_ports` (layer.cc:507-519). All tunnel protocols EXCEPT
/// GRE (cc :512-515).
pub fn tunnel_has_ports(prot_id: ProtocolId) -> bool {
    matches!(
        prot_id,
        x if x == ProtocolId::VXLAN || x == ProtocolId::GENEVE
            || x == ProtocolId::GTP || x == ProtocolId::TEREDO
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ground h :91-93 — the 0 aliases.
    #[test]
    fn ip_aliases_zero() {
        assert_eq!(ProtocolId::ETHERTYPE_NOT_SET.0, 0);
        assert_eq!(ProtocolId::IP.0, 0);
        assert_eq!(ProtocolId::HOPOPTS.0, 0);
        assert_eq!(ProtocolId::ETHERTYPE_NOT_SET, ProtocolId::IP);
        assert_eq!(ProtocolId::IP, ProtocolId::HOPOPTS);
    }

    /// ground h :120-122 — the 255 aliases.
    #[test]
    fn reserved_aliases_255() {
        assert_eq!(ProtocolId::RESERVED.0, 255);
        assert_eq!(ProtocolId::PORT_SCAN.0, 255);
        assert_eq!(ProtocolId::PROTO_NOT_SET.0, 255);
        assert_eq!(ProtocolId::RESERVED, ProtocolId::PORT_SCAN);
    }

    /// ground h :169-172 — is_ip_protocol is the <= UINT8_MAX test.
    #[test]
    fn is_ip_protocol_boundary() {
        assert!(is_ip_protocol(ProtocolId::TCP));
        assert!(is_ip_protocol(ProtocolId(255))); // UINT8_MAX inclusive
        assert!(!is_ip_protocol(ProtocolId(256)));
        assert!(!is_ip_protocol(ProtocolId::VXLAN)); // 0x0108 > 255
    }

    /// ground h :174-179 — convert is the u8 cast (guarded by is_ip_protocol).
    #[test]
    fn convert_protocolid_to_ipprotocol_cast() {
        assert_eq!(convert_protocolid_to_ipprotocol(ProtocolId::TCP), 6u8);
        assert_eq!(convert_protocolid_to_ipprotocol(ProtocolId::UDP), 17u8);
    }

    /// ground h :181-200 — the eight IPv6 extension protocols.
    #[test]
    fn is_ip6_extension_set() {
        for p in [
            ProtocolId::HOPOPTS,
            ProtocolId::DSTOPTS,
            ProtocolId::ROUTING,
            ProtocolId::FRAGMENT,
            ProtocolId::AUTH,
            ProtocolId::ESP,
            ProtocolId::MOBILITY_IPV6,
            ProtocolId::NONEXT,
        ] {
            assert!(is_ip6_extension(p), "{:?} should be an ip6 extension", p.0);
        }
        assert!(!is_ip6_extension(ProtocolId::TCP));
        // h :182-183 — a non-ip protocol is never an ip6 extension
        assert!(!is_ip6_extension(ProtocolId::VXLAN));
    }

    /// ground layer.cc:473-489 — the tunnel name table.
    #[test]
    fn tunnel_type_names() {
        assert_eq!(get_tunnel_type_name(ProtocolId::VXLAN), "vxlan");
        assert_eq!(get_tunnel_type_name(ProtocolId::GENEVE), "geneve");
        assert_eq!(get_tunnel_type_name(ProtocolId::GRE), "gre");
        assert_eq!(get_tunnel_type_name(ProtocolId::GTP), "gtp");
        assert_eq!(get_tunnel_type_name(ProtocolId::TEREDO), "teredo");
        assert_eq!(get_tunnel_type_name(ProtocolId::TCP), "unknown");
    }

    /// ground layer.cc:492-505 — the five tunnel protocols.
    #[test]
    fn is_tunnel_protocol_set() {
        for p in [
            ProtocolId::VXLAN,
            ProtocolId::GENEVE,
            ProtocolId::GRE,
            ProtocolId::GTP,
            ProtocolId::TEREDO,
        ] {
            assert!(is_tunnel_protocol(p), "{} should be a tunnel", p.0);
        }
        assert!(!is_tunnel_protocol(ProtocolId::TCP));
    }

    /// ground layer.cc:507-519 — all tunnels EXCEPT GRE have ports.
    #[test]
    fn tunnel_has_ports_excludes_gre() {
        assert!(tunnel_has_ports(ProtocolId::VXLAN));
        assert!(tunnel_has_ports(ProtocolId::GENEVE));
        assert!(tunnel_has_ports(ProtocolId::GTP));
        assert!(tunnel_has_ports(ProtocolId::TEREDO));
        assert!(!tunnel_has_ports(ProtocolId::GRE)); // cc :512-515
        assert!(!tunnel_has_ports(ProtocolId::TCP));
    }
}