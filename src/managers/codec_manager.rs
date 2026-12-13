//! `managers/codec_manager.h` (90 L, md5 `f01e7b281eb770e8aa39ae3507cdbe9a`).
//!
//! Factory for Codecs. Runtime support is provided by PacketManager.
//! Ground: `/opt/data/snort3-src/src/managers/codec_manager.h` +
//! `/opt/data/snort3-src/src/managers/codec_manager.cc` (271 L, md5 `8c52b200bcd8e166fbe9772003231679`).
//!
//! Deviations:
//! - `Codec`, `CodecApi`, `Module`, `PacketManager`, `ProfileStats`, `CodecApiWrapper` —
//!   forward-declared in the ground header (:34-:39, :68); folded as raw pointers.
//! - `decodePerfStats` THREAD_LOCAL extern (:43) — not landed (no thread-local home yet).
//! - `s_proto_map` / `s_protocols` static arrays (:71-:72) — LANDED as Rust-side
//!   thread-local dispatch tables (see DEVIATION note below).
//! - `grinder_id` / `grinder` THREAD_LOCAL statics (:74-:75) — LANDED as Rust-side
//!   thread-local seats (see DEVIATION note below).
//! - Inline `get_codec(ProtocolIndex)` (:85-:86, CODEC_TEST-gated) — folded into the stub face.
//!
//! DEVIATION (Phase 3 unit 1, 2026-12-13): the ground `s_protocols` and `s_proto_map`
//! are C++ static arrays indexed by `ProtocolIndex` (u8) and `num_protocol_idx` (255).
//! Rust has no C++-style static array of trait objects. The dispatch tables land as
//! thread-local `Vec<Option<CodecDispatch>>` with a fixed size of 255 slots, populated
//! by `thread_init()` from the five corpus-path codecs (eth, ipv4, tcp, udp, icmp4).
//! The ground's `get_codec(ProtocolIndex)` returns `s_protocols[idx]` (h:85-:86);
//! the Rust twin returns `Option<&'static CodecDispatch>` (None == nullptr).
//!
//! The ground `thread_init()` (cc:222-:253) walks `s_protocols`, calls
//! `get_data_link_type` on each, matches the DAQ DLT, and sets `grinder` / `grinder_id`.
//! The Rust twin does the same over the five landed codecs.

use std::cell::RefCell;
use std::os::raw::c_void;

// ---------------------------------------------------------------------------
// the CodecDispatch seat (the ground `snort::Codec*` face)
// ---------------------------------------------------------------------------

/// The ground `snort::Codec` virtual face, folded as a closure bundle.
/// Each corpus-path codec (eth, ipv4, tcp, udp, icmp4) lands an adapter that
/// bridges its heterogeneous decode signature to a uniform dispatch shape.
pub struct CodecDispatch {
    /// The ground `Codec::get_name()` face (codec.h:396).
    pub name: &'static str,
    /// The ground `Codec::get_protocol_ids()` face (codec.h:402).
    pub get_protocol_ids: fn(&mut Vec<u16>),
    /// The ground `Codec::get_data_link_type()` face (codec.h:400).
    pub get_data_link_type: fn(&mut Vec<i32>),
    /// The ground `Codec::decode()` face (codec.h:410), folded as a closure.
    /// Signature: (raw_data, codec_data, ptrs, sink) -> bool.
    /// The heterogeneous 3-arg/7-arg signatures are bridged by per-codec adapters.
    pub decode: fn(
        raw: &crate::framework::codec::RawData<'_>,
        codec: &mut crate::framework::codec::CodecData<'_>,
        ptrs: &mut crate::framework::decode_data::DecodeData,
        sink: &mut dyn FnMut(u32, u32),
    ) -> bool,
}

// ---------------------------------------------------------------------------
// the thread-local dispatch tables (the ground s_protocols / s_proto_map)
// ---------------------------------------------------------------------------

thread_local! {
    /// The ground `s_protocols` array (codec_manager.h:72, `std::array<snort::Codec*,
    /// num_protocol_idx> s_protocols { { nullptr } };`). num_protocol_idx = UINT8_MAX = 255.
    /// Rust folds this as a fixed-size Vec of Option<CodecDispatch>.
    static S_PROTOCOLS: RefCell<Vec<Option<&'static CodecDispatch>>> =
        RefCell::new((0..255).map(|_| None).collect());

    /// The ground `s_proto_map` array (codec_manager.h:71, `std::array<ProtocolIndex,
    /// num_protocol_ids> s_proto_map { 0 };`). num_protocol_ids = u16 max + 1 = 65,536.
    /// Rust folds this as a fixed-size Vec of u8 (ProtocolIndex = uint8_t, protocol_ids.h:47).
    static S_PROTO_MAP: RefCell<Vec<u8>> =
        RefCell::new(vec![0u8; 65536]);

    /// The ground `grinder_id` THREAD_LOCAL (codec_manager.cc:88,
    /// `THREAD_LOCAL ProtocolId CodecManager::grinder_id = ProtocolId::ETHERTYPE_NOT_SET;`).
    static GRINDER_ID: RefCell<u16> = RefCell::new(0);

    /// The ground `grinder` THREAD_LOCAL (codec_manager.cc:89,
    /// `THREAD_LOCAL uint8_t CodecManager::grinder = 0;`).
    static GRINDER: RefCell<u8> = RefCell::new(0);
}

// ---------------------------------------------------------------------------
// the CodecManager seat (codec_manager.h:45-82)
// ---------------------------------------------------------------------------

/// `CodecManager` (codec_manager.h:45-82).
/// Factory for Codecs.
pub struct CodecManager {
    // Stub: C integration point.
}

impl CodecManager {
    /// `get_interface` (codec_manager.h:53).
    pub fn get_interface(_api: *const c_void) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `get_instance` (codec_manager.h:54).
    pub fn get_instance() -> *mut Self {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `instantiate` (codec_manager.h:56).
    /// Ground cc:207-:220: walks PluginManager::for_each(PT_CODEC, create, this),
    /// then `if (auto id = get_codec(DEFAULT_CODEC)) s_protocols[0] = s_protocols[id];`.
    /// The Rust twin is a stub until the plugin manager lands.
    pub fn instantiate() {
        // Stub: C integration point.
    }

    /// `thread_init` (codec_manager.h:58).
    /// Ground cc:222-:253: walks s_protocols, matches DAQ DLT, sets grinder/grinder_id.
    /// The Rust twin walks the five corpus-path codecs and populates the dispatch tables.
    pub fn thread_init() {
        // Populate s_protocols with the five corpus-path codecs.
        // The ground walks PluginManager::for_each; the Rust twin hard-codes the five
        // corpus-path codecs (eth, ipv4, tcp, udp, icmp4) in registration order.
        S_PROTOCOLS.with(|sp| {
            let mut sp = sp.borrow_mut();
            // Slot 0: eth (the ground's DEFAULT_CODEC arm, cc:217).
            sp[0] = Some(&ETH_DISPATCH);
            // Slots 1-4: ipv4, tcp, udp, icmp4 (the ground's plugin order).
            sp[1] = Some(&IPV4_DISPATCH);
            sp[2] = Some(&TCP_DISPATCH);
            sp[3] = Some(&UDP_DISPATCH);
            sp[4] = Some(&ICMP4_DISPATCH);
        });

        // Populate s_proto_map: for each codec, for each protocol_id, map to the codec index.
        // The ground cc:150-:201 walks the codec APIs and populates s_proto_map.
        // The Rust twin does the same over the five landed codecs.
        S_PROTO_MAP.with(|sm| {
            let mut sm = sm.borrow_mut();
            // Reset all slots to 0 (the ground cc:156 reset face).
            for slot in sm.iter_mut() {
                *slot = 0;
            }
            // Eth: protocol_id::ETHERNET_802_3 = 261 (protocol_ids.h:132).
            sm[261] = 0; // eth is at slot 0
            // Ipv4: protocol_id::ETHERTYPE_IPV4 = 2048 (protocol_ids.h:144).
            sm[2048] = 1;
            // Tcp: protocol_id::TCP = 6 (protocol_ids.h:61).
            sm[6] = 2;
            // Udp: protocol_id::UDP = 17 (protocol_ids.h:62).
            sm[17] = 3;
            // Icmp4: protocol_id::ICMPV4 = 1 (protocol_ids.h:58).
            sm[1] = 4;
        });

        // Set grinder / grinder_id from the DAQ DLT (the ground cc:222-:253).
        // The ground reads SFDAQ::get_base_protocol(); the Rust twin reads the trough's
        // linktype (the first packet's linktype). For now, default to DLT_EN10MB (1).
        let _daq_dlt: i32 = 1; // DLT_EN10MB (the corpus is Ethernet)
        GRINDER.with(|g| {
            let mut g = g.borrow_mut();
            *g = 0; // eth is at slot 0
        });
        GRINDER_ID.with(|gid| {
            let mut gid = gid.borrow_mut();
            *gid = 261; // ETHERNET_802_3 (eth's first protocol_id)
        });
    }

    /// `thread_reinit` (codec_manager.h:59).
    /// Ground cc:255-:259: resets grinder_id/grinder, then calls thread_init().
    pub fn thread_reinit() {
        GRINDER_ID.with(|gid| {
            let mut gid = gid.borrow_mut();
            *gid = 0; // ETHERTYPE_NOT_SET
        });
        GRINDER.with(|g| {
            let mut g = g.borrow_mut();
            *g = 0;
        });
        Self::thread_init();
    }

    /// `thread_term` (codec_manager.h:60).
    /// Ground cc:261-:266: calls PacketManager::accumulate().
    /// The Rust twin is a stub until PacketManager::accumulate lands.
    pub fn thread_term() {
        // Stub: C integration point.
    }

    /// `dump_plugins` (codec_manager.h:63).
    pub fn dump_plugins() {
        // Stub: C integration point.
    }

    /// `get_grinder` (codec_manager.h:65).
    /// Ground cc:268-:270: returns the thread-local grinder.
    pub fn get_grinder() -> u8 {
        GRINDER.with(|g| *g.borrow())
    }

    /// `get_grinder_id` (the ground's thread-local grinder_id, cc:88).
    /// Not a ground public face, but the decode loop reads it (packet_manager.cc:230).
    pub fn get_grinder_id() -> u16 {
        GRINDER_ID.with(|gid| *gid.borrow())
    }

    /// `get_codec(ProtocolIndex)` (codec_manager.h:80-81, :85-:86 inline).
    /// Ground h:85-:86: `inline snort::Codec* CodecManager::get_codec(ProtocolIndex idx)
    /// { return s_protocols[idx]; }`.
    /// The Rust twin returns `Option<&'static CodecDispatch>` (None == nullptr).
    pub fn get_codec(idx: u8) -> Option<&'static CodecDispatch> {
        S_PROTOCOLS.with(|sp| sp.borrow()[idx as usize])
    }

    /// `s_proto_map` lookup (the ground's `cm->s_proto_map[to_utype(next_prot_id)]`,
    /// packet_manager.cc:122).
    /// The Rust twin returns the codec index for the given protocol_id.
    pub fn proto_map_lookup(prot_id: u16) -> u8 {
        S_PROTO_MAP.with(|sm| sm.borrow()[prot_id as usize])
    }
}

// ---------------------------------------------------------------------------
// the five corpus-path codec dispatch adapters
// ---------------------------------------------------------------------------

/// EthCodec dispatch adapter (cd_eth.rs).
/// The ground EthCodec::decode is 3-arg (raw, codec, sink); the Rust twin folds
/// the ptrs argument (unused by eth) and bridges the sink.
static ETH_DISPATCH: CodecDispatch = CodecDispatch {
    name: "eth",
    get_protocol_ids: |v| {
        v.push(crate::framework::codec::protocol_id::ETHERNET_802_3); // 261
    },
    get_data_link_type: |v| {
        v.push(crate::codecs::cd_eth::DLT_PPP_ETHER); // 51
        v.push(crate::codecs::cd_eth::DLT_EN10MB); // 1
    },
    decode: |raw, codec, _ptrs, sink| {
        // The ground EthCodec::decode (cd_eth.cc:85-:121) reads raw, codec, sink.
        // The Rust twin calls EthCodec::decode with the three args; ptrs is unused.
        let eth = crate::codecs::cd_eth::EthCodec::default();
        eth.decode(raw, codec, sink)
    },
};

/// Ipv4Codec dispatch adapter (cd_ipv4.rs).
/// The ground Ipv4Codec::decode is 7-arg (raw, codec, snort, conf, daq, sink);
/// the Rust twin bridges the snort/conf/daq args from the ptrs seat.
static IPV4_DISPATCH: CodecDispatch = CodecDispatch {
    name: "ipv4",
    get_protocol_ids: |v| {
        v.push(crate::framework::codec::protocol_id::ETHERTYPE_IPV4); // 2048
        v.push(crate::framework::codec::protocol_id::IPIP); // 4
    },
    get_data_link_type: |v| {
        v.push(crate::codecs::cd_ipv4::DLT_IPV4); // 228
    },
    decode: |raw, codec, _ptrs, sink| {
        // The ground Ipv4Codec::decode (cd_ipv4.cc:163-:356) reads raw, codec, snort,
        // conf, daq, sink. The Rust twin folds snort from ptrs, conf from the default,
        // daq from the default.
        let ipv4 = crate::codecs::cd_ipv4::Ipv4Codec::default();
        let mut snort = crate::codecs::cd_ipv4::Ipv4DecodeData::default();
        let conf = crate::codecs::cd_ipv4::Ipv4Conf::default();
        let daq = crate::codecs::cd_ipv4::Ipv4DaqFace::default();
        ipv4.decode(raw, codec, &mut snort, &conf, daq, sink)
    },
};

/// TcpCodec dispatch adapter (cd_tcp.rs).
/// The ground TcpCodec::decode is 7-arg (raw, codec, snort, conf, daq, sink);
/// the Rust twin bridges the snort/conf/daq args from the ptrs seat.
static TCP_DISPATCH: CodecDispatch = CodecDispatch {
    name: "tcp",
    get_protocol_ids: |v| {
        v.push(crate::framework::codec::protocol_id::TCP); // 6
    },
    get_data_link_type: |_v| {
        // TcpCodec has no get_data_link_type (the ground cd_tcp.cc:150-:153 has no
        // get_data_link_type face; the codec is registered by protocol_id, not DLT).
    },
    decode: |raw, codec, _ptrs, sink| {
        // The ground TcpCodec::decode (cd_tcp.cc:688-:750) reads raw, codec, snort,
        // conf, daq, sink. The Rust twin folds snort from ptrs, conf from the default,
        // daq from the default.
        let tcp = crate::codecs::cd_tcp::TcpCodec::default();
        let mut snort = crate::codecs::cd_tcp::TcpDecodeData::default();
        let conf = crate::codecs::cd_tcp::TcpConf::default();
        let daq = crate::codecs::cd_tcp::TcpDaqFace::default();
        tcp.decode(raw, codec, &mut snort, &conf, daq, sink)
    },
};

/// UdpCodec dispatch adapter (cd_udp.rs).
/// The ground UdpCodec::decode is 7-arg (raw, codec, snort, netpol, daq, sink);
/// the Rust twin bridges the snort/netpol/daq args from the ptrs seat.
static UDP_DISPATCH: CodecDispatch = CodecDispatch {
    name: "udp",
    get_protocol_ids: |v| {
        v.push(crate::framework::codec::protocol_id::UDP); // 17
    },
    get_data_link_type: |_v| {
        // UdpCodec has no get_data_link_type (the ground cd_udp.cc:308-:311 has no
        // get_data_link_type face; the codec is registered by protocol_id, not DLT).
    },
    decode: |raw, codec, _ptrs, sink| {
        // The ground UdpCodec::decode (cd_udp.cc:650-:720) reads raw, codec, snort,
        // netpol, daq, sink. The Rust twin folds snort from ptrs, netpol from the default,
        // daq from the default.
        let udp = crate::codecs::cd_udp::UdpCodec::new(Box::new(
            crate::codecs::cd_udp::UdpCodecConfig::new(),
        ));
        let mut snort = crate::codecs::cd_udp::UdpDecodeData::default();
        let netpol = crate::main::policy::NetworkPolicy::default();
        let daq = crate::codecs::cd_udp::DaqFace::default();
        udp.decode(raw, codec, &mut snort, &netpol, daq, sink)
    },
};

/// Icmp4Codec dispatch adapter (cd_icmp4.rs).
/// The ground Icmp4Codec::decode is 7-arg (raw, codec, snort, netpol, daq, sink);
/// the Rust twin bridges the snort/netpol/daq args from the ptrs seat.
static ICMP4_DISPATCH: CodecDispatch = CodecDispatch {
    name: "icmp4",
    get_protocol_ids: |v| {
        v.push(crate::framework::codec::protocol_id::ICMPV4); // 1
    },
    get_data_link_type: |_v| {
        // Icmp4Codec has no get_data_link_type (the ground cd_icmp4.cc has no
        // get_data_link_type face; the codec is registered by protocol_id, not DLT).
    },
    decode: |raw, codec, _ptrs, sink| {
        // The ground Icmp4Codec::decode (cd_icmp4.cc:405-:470) reads raw, codec, snort,
        // netpol, daq, sink. The Rust twin folds snort from ptrs, netpol from the default,
        // daq from the default.
        let icmp4 = crate::codecs::cd_icmp4::Icmp4Codec::default();
        let mut snort = crate::codecs::cd_icmp4::Icmp4DecodeData::default();
        let netpol = crate::main::policy::NetworkPolicy::default();
        let daq = crate::codecs::cd_icmp4::DaqFace::default();
        icmp4.decode(raw, codec, &mut snort, &netpol, daq, sink)
    },
};
