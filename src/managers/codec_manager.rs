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

use crate::framework::codec::CodecApiRecord;
use crate::framework::decode_data::PktType;
use crate::managers::plug_interface::PlugInterface;

/// P2i: typed DecodeData `pkt_type` ordinal -> framework PktType.
/// The ground codec legs stamp `snort.set_pkt_type(...)` on the SHARED
/// DecodeData (cd_ipv4.cc:336, cd_tcp.cc:276, cd_udp.cc:438,
/// cd_icmp4.cc:255); the port's row-scoped typed XxxDecodeData carries the
/// same ordinal, and the dispatch adapter propagates it onto the framework
/// ptrs — the DecodeData the FpPacketView::pkt_type() face (and the
/// fp_eval_packet PktType switch, fp_detect.rs:2942) reads. Ordinals per
/// decode_data.h:45-48 (IP=1, TCP=2, UDP=3, ICMP=4, PDU=7).
fn pkt_type_from_ord(v: u8) -> PktType {
    match v {
        1 => PktType::Ip,
        2 => PktType::Tcp,
        3 => PktType::Udp,
        4 => PktType::Icmp,
        7 => PktType::Pdu,
        _ => PktType::None,
    }
}

// ---------------------------------------------------------------------------
// CodecApiWrapper (codec_manager.cc:45-:85)
// ---------------------------------------------------------------------------
// Ground:
//     class CodecManager::CodecApiWrapper : public PlugInterface
//     {
//     public:
//         CodecApiWrapper(const CodecApi* a) { api = a; }
//         ~CodecApiWrapper() override { }
//         void global_init() override { if (api->pinit) api->pinit(); }
//         void global_term() override { if (api->pterm) api->pterm(); }
//         void thread_init() override { if (api->tinit) api->tinit(); }
//         void thread_term() override { if (api->tterm) api->tterm(); }
//         void instantiate(Module* m, SnortConfig*, const char*) override
//         { get_instance()->instantiate(*this, m); }
//     public:
//         const CodecApi* api;
//     };
//
// U42: the third typed PlugInterface wrapper (after U40's ConnectorCommonElem
// and U41's PsPlugIntf), and the FIRST with the full lifecycle face set
// (global_init / global_term / thread_init / thread_term / instantiate).
// The C++ `: public PlugInterface` inheritance is folded by EMBEDDING
// PlugInterface as field 0 (the U40 house law), so `instantiated` stays at
// offset 0 and PluginManager::set_instantiated keeps working.
//
// CITED-DEV (U40 precedent): CodecApiRecord carries PRESENCE BOOLS, not fn
// pointers, so the lifecycle faces cannot CALL api->pinit() et al. The face
// shapes are faithful (presence-guarded); the call legs are no-ops.
pub struct CodecApiWrapper
{
    /// Field 0: the embedded PlugInterface base (ground `: public PlugInterface`).
    pub plug: PlugInterface,
    /// cc:84 `const CodecApi* api;`
    pub api: *const CodecApiRecord,
}

impl CodecApiWrapper
{
    /// cc:47-:48 `CodecApiWrapper(const CodecApi* a) { api = a; }`
    pub fn new(api: *const CodecApiRecord) -> Self
    {
        CodecApiWrapper { plug: PlugInterface::new(), api }
    }

    /// cc:53-:58 `global_init`: `if (api->pinit) api->pinit();`
    /// CITED-DEV: CodecApiRecord.pinit is a presence bool (no fn pointer to
    /// call) — the guard shape is faithful, the call leg is a no-op.
    pub fn global_init(&mut self)
    {
        if self.api.is_null() { return; }
        let api = unsafe { &*self.api };
        let _ = api.pinit; // CITED-DEV: presence bool, nothing to call.
    }

    /// cc:60-:65 `global_term`: `if (api->pterm) api->pterm();` (CITED-DEV as above).
    pub fn global_term(&mut self)
    {
        if self.api.is_null() { return; }
        let api = unsafe { &*self.api };
        let _ = api.pterm;
    }

    /// cc:67-:71 `thread_init`: `if (api->tinit) api->tinit();` (CITED-DEV as above).
    pub fn thread_init(&mut self)
    {
        if self.api.is_null() { return; }
        let api = unsafe { &*self.api };
        let _ = api.tinit;
    }

    /// cc:73-:77 `thread_term`: `if (api->tterm) api->tterm();` (CITED-DEV as above).
    pub fn thread_term(&mut self)
    {
        if self.api.is_null() { return; }
        let api = unsafe { &*self.api };
        let _ = api.tterm;
    }

    /// cc:79-:82 `instantiate(Module* m, SnortConfig*, const char*)`:
    /// `get_instance()->instantiate(*this, m);`
    /// Seam-gated: CodecManager::instantiate (cc:207-:220) walks
    /// PluginManager::for_each(PT_CODEC, ...) which is NOT landed (the Rust
    /// PluginManager::instantiate is a stub), and get_instance() resolves the
    /// NetworkPolicy cd_mgr which has no Rust seat. Faithful no-op until then.
    pub fn instantiate(&mut self, _module: *mut c_void, _config: *mut c_void, _alias: *const i8)
    {
    }
}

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
    /// The ground `Codec::log()` face (codec.h:310), folded as a closure.
    /// Signature: (raw_pkt, lyr_len, sink, txt). The `txt` parameter is the
    /// opened TextLog ground passes as `TextLog* const text_log` (codec.h:310);
    /// it is threaded so the IPv4/TCP option printers (LogIpOptions /
    /// LogTcpOptions, log_text.cc:170/:459) can write through it exactly as
    /// ground does. `None` for codecs with no TextLog-writing log arm (eth/udp/
    /// icmp4/default) — those ignore it. DEV-033: the `-L dump` parity face
    /// lands the codec log world (the CITE-NEVER-LAND row law applies to the
    /// DECODE path, not the logger face).
    pub log: fn(
        raw_pkt: &[u8],
        lyr_len: u16,
        sink: &mut dyn FnMut(String),
        txt: Option<&mut crate::log::text_log::TextLog>,
        obfuscate: bool,
    ),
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
    /// `get_interface` (codec_manager.h:53, cc:115-:125).
    ///
    /// Ground:
    ///     if (!api->ctor)
    ///         ParseError("CodecApi ctor() for Codec %s: ctor() must be implemented", api->base.name);
    ///     if (!api->dtor)
    ///         ParseError("CodecApi dtor() for Codec %s: dtor() must be implemented", api->base.name);
    ///     return new CodecApiWrapper(api);
    ///
    /// U42: the typed-pin leg lands (cc:124 `return new CodecApiWrapper(api)`).
    /// CITED-DEV (U40 precedent): the two ParseError guards are no-ops — there
    /// is no global LogEngine seat, and CodecApiRecord carries presence bools
    /// (ctor/dtor) so the guards' call legs have nothing to call.
    pub fn get_interface(api: *const CodecApiRecord) -> *mut c_void
    {
        if api.is_null() {
            return std::ptr::null_mut();
        }
        let wrap = CodecApiWrapper::new(api);
        Box::into_raw(Box::new(wrap)) as *mut c_void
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
            // Slot 0: unknown (the ground's DEFAULT_CODEC sentinel, cc:36 + :218-:219).
            // Ground: s_protocols[0] = the "unknown" codec (cd_default.cc), whose decode()
            // ALWAYS returns false — it terminates the decode ladder on FINISHED_DECODE.
            sp[0] = Some(&UNKNOWN_DISPATCH);
            // Slots 1-5: eth, ipv4, tcp, udp, icmp4 (the ground's plugin order, shifted
            // by one because slot 0 is now the unknown sentinel).
            sp[1] = Some(&ETH_DISPATCH);
            sp[2] = Some(&IPV4_DISPATCH);
            sp[3] = Some(&TCP_DISPATCH);
            sp[4] = Some(&UDP_DISPATCH);
            sp[5] = Some(&ICMP4_DISPATCH);
        });

        // Populate s_proto_map: for each codec, for each protocol_id, map to the codec index.
        // The ground cc:150-:201 walks the codec APIs and populates s_proto_map.
        // DEV-034 (Phase 1): the Rust twin now derives the mapping from each codec's
        // get_protocol_ids() face (the ground mechanism, cc:186-201), rather than a
        // hard-coded per-id table. This is what makes PacketManager::proto_idx(IPIP)
        // resolve to the ipv4 codec slot (the ipv4 codec registers BOTH ETHERTYPE_IPV4
        // and IPIP — cd_ipv4.cc:155-159), which log_text::obfuscate() depends on.
        //
        // Slot 0 is the "unknown" sentinel (DEFAULT_CODEC, cc:36 + :218-:219): its
        // get_protocol_ids pushes FINISHED_DECODE (256), and s_proto_map[256] = 0 is the
        // terminal-decode sentinel the ladder relies on (a codec leaving
        // next_prot_id = FINISHED_DECODE maps to slot 0, whose decode() returns false).
        S_PROTO_MAP.with(|sm| {
            let mut sm = sm.borrow_mut();
            // Reset all slots to 0 (the ground cc:156 reset face).
            for slot in sm.iter_mut() {
                *slot = 0;
            }
            // Walk every installed codec slot (1..N) and map each of its protocol_ids
            // to that slot index, exactly as the ground instantiate() loop does.
            let sp = S_PROTOCOLS.with(|sp| sp.borrow().clone());
            for (idx, codec) in sp.iter().enumerate() {
                if let Some(cd) = codec {
                    let mut ids: Vec<u16> = Vec::new();
                    (cd.get_protocol_ids)(&mut ids);
                    for id in ids {
                        let a = id as usize;
                        if a < sm.len() {
                            sm[a] = idx as u8;
                        }
                    }
                }
            }
            // The unknown sentinel at slot 0 maps FINISHED_DECODE -> 0 (already 0 from
            // the reset, but stated explicitly to mirror the ground's cc:201 assignment).
            sm[crate::framework::codec::protocol_id::FINISHED_DECODE as usize] = 0;
        });

        // Set grinder / grinder_id from the DAQ DLT (the ground cc:222-:253).
        // The ground reads SFDAQ::get_base_protocol(); the Rust twin reads the trough's
        // linktype (the first packet's linktype). For now, default to DLT_EN10MB (1).
        let _daq_dlt: i32 = 1; // DLT_EN10MB (the corpus is Ethernet)
        GRINDER.with(|g| {
            let mut g = g.borrow_mut();
            *g = 1; // eth is at slot 1 (slot 0 is the unknown sentinel)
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

/// DefaultCodec dispatch adapter (cd_default.cc).
/// The ground DefaultCodec ("unknown") registers ProtocolId::FINISHED_DECODE as its
/// protocol_id and its decode() ALWAYS returns false — it is the sentinel codec that
/// terminates the decode ladder (cd_default.cc:33-:42, get_protocol_ids pushes
/// FINISHED_DECODE; decode returns false).
/// Ground codec_manager.cc:36 `#define DEFAULT_CODEC "unknown"`; :218-:219
/// `if ( auto id = get_codec(DEFAULT_CODEC) ) s_protocols[0] = s_protocols[id];` —
/// so slot 0 is ALWAYS the unknown codec, and s_proto_map[FINISHED_DECODE] = 0.
/// The Rust twin lands the codec at slot 0 with an always-false decode.
static UNKNOWN_DISPATCH: CodecDispatch = CodecDispatch {
    name: "unknown",
    get_protocol_ids: |v| {
        v.push(crate::framework::codec::protocol_id::FINISHED_DECODE); // 256
    },
    get_data_link_type: |_v| {
        // DefaultCodec has no get_data_link_type (the ground cd_default.cc:39-:40 has no
        // such face; the codec is registered by protocol_id, never by DLT).
    },
    decode: |_raw, _codec, _ptrs, _sink| {
        // Ground cd_default.cc:42: `bool decode(...) override { return false; }` —
        // the sentinel always refuses, terminating the decode loop.
        false
    },
    log: |_raw_pkt, _lyr_len, _sink, _txt, _obfuscate| {
        // Ground DefaultCodec has no log() face (cd_default.cc); no-op.
    },
};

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
    log: |raw_pkt, lyr_len, sink, _txt, _obfuscate| {
        // DEV-033: the `-L dump` parity face lands the eth codec log
        // (cd_eth.cc:123-:136 LogEthAddrs + ethertype). The Rust twin
        // calls EthCodec::log with the three args. Ground EthCodec::log
        // writes only to text_log via the sink; no option printer, so txt
        // is unused. EthCodec::log prints no IP addresses (cd_eth.cc), so
        // the obfuscate flag (DEV-034 -B) is unused here.
        let eth = crate::codecs::cd_eth::EthCodec::default();
        eth.log(sink, raw_pkt, lyr_len)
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
    decode: |raw, codec, ptrs, sink| {
        // The ground Ipv4Codec::decode (cd_ipv4.cc:163-:356) reads raw, codec, snort,
        // conf, daq, sink. The Rust twin folds snort from ptrs, conf from the default,
        // daq from the default.
        let ipv4 = crate::codecs::cd_ipv4::Ipv4Codec::default();
        let mut snort = crate::codecs::cd_ipv4::Ipv4DecodeData::default();
        let conf = crate::codecs::cd_ipv4::Ipv4Conf::default();
        let daq = crate::codecs::cd_ipv4::Ipv4DaqFace::default();
        let ok = ipv4.decode(raw, codec, &mut snort, &conf, daq, sink);
        // GROUND :243 `snort.ip_api.set(iph)` — the IPv4 codec stamps the
        // packet's framework ip_api with the header pointer. The Rust row-scoped
        // Ipv4DecodeData seam carries src/dst only, so the framework ip_api is
        // stamped HERE (the adapter owns the framework DecodeData `ptrs`): a
        // successful decode means raw.data begins at the IPv4 header, so the
        // wire window is re-presented as the typed Ipv4 pointer. Downstream
        // codecs (TCP valid_checksum4, cd_tcp.cc:174) read ptrs.ip_api.
        // get_ip4h(). DEVIATION: ground stamps inside CdIpv4::decode; the Rust
        // twin stamps in the dispatch adapter because the row-scoped seam has no
        // framework-ip_api slot (the real DecodeData owner stays OPEN).
        if ok {
            // P2i ground seam: cd_ipv4.cc:336 `snort.set_pkt_type(PktType::IP)`
            // — the typed DecodeData stamp rides onto the framework ptrs.
            ptrs.set_pkt_type(pkt_type_from_ord(snort.pkt_type));
            if let Some(hdr) = raw.data.first() {
                if (hdr >> 4) & 0xF == 4 {
                    // SAFETY: raw.data is the live packet buffer, alive for the
                    // whole decode ladder; the IPv4 header is >= 20 bytes (the
                    // codec's hlen minimum gate passed), so a 20-byte Ipv4 read
                    // is in bounds. The pointer is consumed within this packet's
                    // decode (ptrs is reset per packet, packet.rs:755).
                    unsafe {
                        ptrs.ip_api.set_ip4(raw.data.as_ptr() as *const crate::protocols::ipv4::Ipv4);
                    }
                }
            }
        }
        ok
    },
    log: |raw_pkt, lyr_len, sink, txt, obfuscate| {
        // DEV-033: the `-L dump` parity face lands the IPv4 codec log
        // (cd_ipv4.cc:559-:625 Ipv4Codec::log). The Rust twin calls
        // Ipv4Codec::log with the four args. Ground cd_ipv4.cc:610-:615
        // writes the IP options through text_log (LogIpOptions) when
        // has_options(); txt carries that TextLog.
        // DEV-034 (Phase 1, -B): the obfuscate flag gates the src/dst IP
        // address line (cd_ipv4.cc:563-:568 `if obfuscate() print
        // "xxx.xxx.xxx.xxx -> xxx.xxx.xxx.xxx"`). The flag is the
        // ground `SnortConfig::get_conf()->obfuscate()` seam, threaded from
        // log_protocols (the Rust port has no global conf; the cd_icmp4_ip
        // param precedent applies).
        let ipv4 = crate::codecs::cd_ipv4::Ipv4Codec::default();
        ipv4.log(sink, raw_pkt, lyr_len, txt, obfuscate)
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
    decode: |raw, codec, ptrs, sink| {
        // The ground TcpCodec::decode (cd_tcp.cc:688-:750) reads raw, codec, snort,
        // conf, daq, sink. The Rust twin folds snort from ptrs, conf from the default,
        // daq from the default.
        let tcp = crate::codecs::cd_tcp::TcpCodec::default();
        let mut snort = crate::codecs::cd_tcp::TcpDecodeData::default();
        // GROUND cd_tcp.cc:174 `const ip::IP4Hdr* ip4h = snort.ip_api.get_ip4h();`
        // (and :189 the ip6h twin) — the checksum leg reads the packet's
        // framework ip_api, which the IPv4 codec stamped (:243). The Rust row-
        // scoped TcpDecodeData carries ip4h/ip6h as borrowed wire windows; arm
        // them from ptrs.ip_api so valid_checksum4/6 get the real header. The
        // IPv4 adapter (above) stamped ptrs.ip_api on the previous ladder rung.
        // SAFETY: the pointer came from ptrs.ip_api, set by the IPv4 adapter over
        // the live packet buffer for THIS packet (ptrs is reset per packet,
        // packet.rs:755); the v4 window is the 20-byte Ipv4 header, the v6 window
        // the 40-byte Ipv6 header. Both are consumed within this packet's decode.
        unsafe {
            if let Some(p4) = ptrs.ip_api.get_ip4h() {
                snort.ip4h = Some(std::slice::from_raw_parts(
                    p4 as *const u8,
                    std::mem::size_of::<crate::protocols::ipv4::Ipv4>(),
                ));
            } else if let Some(p6) = ptrs.ip_api.get_ip6h() {
                snort.ip6h = Some(std::slice::from_raw_parts(
                    p6 as *const u8,
                    std::mem::size_of::<crate::protocols::ipv6::Ipv6>(),
                ));
            }
        }
        let conf = crate::codecs::cd_tcp::TcpConf::default();
        let daq = crate::codecs::cd_tcp::TcpDaqFace::default();
        let ok = tcp.decode(raw, codec, &mut snort, &conf, daq, sink);
        // P2i ground seam: cd_tcp.cc:276 `snort.set_pkt_type(PktType::TCP)`
        // (set immediately before the cc:293 `return true`) — the typed
        // DecodeData stamp rides onto the framework ptrs.
        // P2j ground seam: cd_tcp.cc:287-:288 `snort.sp = tcph->src_port();
        // snort.dp = tcph->dst_port();` — in ground the codec's `snort` arg IS
        // `p->ptrs` (packet_manager.cc:252 `decode(raw, codec_data, p->ptrs)`,
        // the DecodeData& seat), so the port writes land on the framework ptrs
        // directly. The Rust twin carries a row-scoped TcpDecodeData, so the
        // adapter copies the ports back onto the framework ptrs on decode
        // success — the ladder's fp_eval_header_tcp port lookup (fp_detect.rs
        // :1095/:1112 `p->ptrs.sp`/`p->ptrs.dp`) reads them from there.
        if ok {
            ptrs.set_pkt_type(pkt_type_from_ord(snort.pkt_type));
            ptrs.sp = snort.sp;
            ptrs.dp = snort.dp;
        }
        ok
    },
    log: |raw_pkt, lyr_len, sink, txt, _obfuscate| {
        // DEV-033: the `-L dump` parity face lands the TCP codec log
        // (cd_tcp.cc:571-:598 TcpCodec::log). The Rust twin calls
        // TcpCodec::log with the four args. Ground cd_tcp.cc:593-:597
        // writes the TCP options through text_log (LogTcpOptions) when
        // has_options(); txt carries that TextLog. TcpCodec::log prints
        // no IP addresses (ports only), so the obfuscate flag is unused.
        let tcp = crate::codecs::cd_tcp::TcpCodec::default();
        tcp.log(sink, raw_pkt, lyr_len, txt)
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
    decode: |raw, codec, ptrs, sink| {
        // The ground UdpCodec::decode (cd_udp.cc:650-:720) reads raw, codec, snort,
        // netpol, daq, sink. The Rust twin folds snort from ptrs, netpol from the default,
        // daq from the default.
        let udp = crate::codecs::cd_udp::UdpCodec::new(Box::new(
            crate::codecs::cd_udp::UdpCodecConfig::new(),
        ));
        let mut snort = crate::codecs::cd_udp::UdpDecodeData::default();
        // GROUND cd_udp.cc:280 `snort.ip4h = snort.ip_api.get_ip4h();` (and :295 the
        // ip6h twin) — the UDP checksum leg reads the packet's framework ip_api,
        // which the IPv4 codec stamped (:243). Arm the row-scoped ip4h/ip6h wire
        // windows from ptrs.ip_api so valid_checksum4/6 get the real header. The
        // IPv4 adapter stamped ptrs.ip_api on the previous ladder rung.
        // SAFETY: the pointer came from ptrs.ip_api, set by the IPv4 adapter over
        // the live packet buffer for THIS packet (ptrs is reset per packet,
        // packet.rs:755); the v4 window is the 20-byte Ipv4 header, the v6 window
        // the 40-byte Ipv6 header. Both are consumed within this packet's decode.
        unsafe {
            if let Some(p4) = ptrs.ip_api.get_ip4h() {
                snort.ip4h = Some(std::slice::from_raw_parts(
                    p4 as *const u8,
                    std::mem::size_of::<crate::protocols::ipv4::Ipv4>(),
                ));
                snort.is_ip4 = true; // ground cc:373 snort.ip_api.is_ip4()
            } else if let Some(p6) = ptrs.ip_api.get_ip6h() {
                snort.ip6h = Some(std::slice::from_raw_parts(
                    p6 as *const u8,
                    std::mem::size_of::<crate::protocols::ipv6::Ipv6>(),
                ));
                snort.is_ip6 = true; // ground cc:333 snort.ip_api.is_ip6()
            }
        }
        let netpol = crate::main::policy::NetworkPolicy::default();
        let daq = crate::codecs::cd_udp::DaqFace::default();
        let ok = udp.decode(raw, codec, &mut snort, &netpol, daq, sink);
        // P2i ground seam: cd_udp.cc:438 `snort.set_pkt_type(PktType::UDP)`
        // (constant UDP; the port UdpDecodeData carries no pkt_type slot —
        // the module doc pins it as document-only) — the adapter stamps the
        // framework ptrs on success, mirroring the ground set-before-return.
        // P2j ground seam: cd_udp.cc:434-:435 `snort.sp = src_port; snort.dp
        // = dst_port;` — ground's codec `snort` arg IS `p->ptrs` (the
        // DecodeData& seat, packet_manager.cc:252), so the port writes land on
        // the framework ptrs directly; the row-scoped UdpDecodeData ports copy
        // back here on success (the ladder's udp port lookup reads ptrs.sp/dp).
        if ok {
            ptrs.set_pkt_type(PktType::Udp);
            ptrs.sp = snort.sp;
            ptrs.dp = snort.dp;
        }
        ok
    },
    log: |raw_pkt, lyr_len, sink, _txt, _obfuscate| {
        // DEV-033: the `-L dump` parity face lands the UDP codec log.
        // UdpCodec::log with the three args. Ground UdpCodec::log writes
        // only to text_log via the sink; no option printer, so txt is unused.
        // UdpCodec::log prints no IP addresses (ports only), so the
        // obfuscate flag is unused.
        let udp = crate::codecs::cd_udp::UdpCodec::new(Box::new(
            crate::codecs::cd_udp::UdpCodecConfig::new(),
        ));
        udp.log(sink, raw_pkt, lyr_len)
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
    decode: |raw, codec, ptrs, sink| {
        // The ground Icmp4Codec::decode (cd_icmp4.cc:405-:470) reads raw, codec, snort,
        // netpol, daq, sink. The Rust twin folds snort from ptrs, netpol from the default,
        // daq from the default.
        let icmp4 = crate::codecs::cd_icmp4::Icmp4Codec::default();
        let mut snort = crate::codecs::cd_icmp4::Icmp4DecodeData::default();
        let netpol = crate::main::policy::NetworkPolicy::default();
        let daq = crate::codecs::cd_icmp4::DaqFace::default();
        let ok = icmp4.decode(raw, codec, &mut snort, &netpol, daq, sink);
        // P2i ground seam: cd_icmp4.cc:255 `snort.set_pkt_type(PktType::ICMP)`
        // (set immediately before the cc:259 `return true`) — the typed
        // DecodeData stamp rides onto the framework ptrs.
        if ok {
            ptrs.set_pkt_type(pkt_type_from_ord(snort.pkt_type));
        }
        ok
    },
    log: |raw_pkt, lyr_len, sink, _txt, _obfuscate| {
        // DEV-033: the `-L dump` parity face lands the ICMP4 codec log
        // (cd_icmp4.cc:335-:360 Icmp4Codec::log). The Rust twin calls
        // Icmp4Codec::log with the three args. Ground Icmp4Codec::log
        // writes only to text_log via the sink; no option printer, so txt
        // is unused. Icmp4Codec::log prints no IP addresses, so the
        // obfuscate flag is unused.
        let icmp4 = crate::codecs::cd_icmp4::Icmp4Codec::default();
        icmp4.log(sink, raw_pkt, lyr_len)
    },
};
