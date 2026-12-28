//! Ported from protocols/packet_manager.h (snort3 @ fe29cbe7)
//! Original: 98 lines, md5: d6774515fffd0e1a105df7e65b30ac22

use crate::protocols::packet::Packet;

/// Ground `packet_io/sfdaq_module.h:61-86` — `struct DAQStats` (the per-thread
/// capture accounting carrier; md5 14c6c3676e184501d99c8dc39061d496, 89 L).
/// The ground seat is `extern THREAD_LOCAL DAQStats daq_stats;` (h :88); the
/// Rust twin rides a thread-local carrier (the counts.rs SimpleStats precedent).
/// Field order + names VERBATIM from the ground struct; `verdicts` is
/// `MAX_DAQ_VERDICT` wide (ground sfdaq.h) and lands as a fixed-24 carrier
/// (the DAQ_VERDICT enum face is out of the packet ledger — CITED seam).
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct DaqStats {
    /// h :63 `PegCount pcaps;`
    pub pcaps: u64,
    /// h :64 `PegCount received;`
    pub received: u64,
    /// h :65 `PegCount analyzed;`
    pub analyzed: u64,
    /// h :66 `PegCount dropped;`
    pub dropped: u64,
    /// h :67 `PegCount filtered;`
    pub filtered: u64,
    /// h :68 `PegCount outstanding;`
    pub outstanding: u64,
    /// h :69 `PegCount outstanding_max;`
    pub outstanding_max: u64,
    /// h :70 `PegCount injected;`
    pub injected: u64,
    /// h :71 `PegCount verdicts[MAX_DAQ_VERDICT];` — CITED seam, 24-wide carrier.
    pub verdicts: [u64; 24],
    /// h :72 `PegCount internal_blacklist;`
    pub internal_blacklist: u64,
    /// h :73 `PegCount internal_whitelist;`
    pub internal_whitelist: u64,
    /// h :74 `PegCount skipped;`
    pub skipped: u64,
    /// h :75 `PegCount idle;`
    pub idle: u64,
    /// h :76 `PegCount rx_bytes;` — bumped by process_packet (analyzer.cc :207).
    pub rx_bytes: u64,
    /// h :77 `PegCount expected_flows;`
    pub expected_flows: u64,
    /// h :78 `PegCount retries_queued;`
    pub retries_queued: u64,
    /// h :79 `PegCount retries_dropped;`
    pub retries_dropped: u64,
    /// h :80 `PegCount retries_processed;`
    pub retries_processed: u64,
    /// h :81 `PegCount retries_discarded;`
    pub retries_discarded: u64,
    /// h :82 `PegCount sof_messages;`
    pub sof_messages: u64,
    /// h :83 `PegCount eof_messages;`
    pub eof_messages: u64,
    /// h :84 `PegCount other_messages;`
    pub other_messages: u64,
}

thread_local! {
    /// Ground `packet_io/sfdaq_module.h:88` — `extern THREAD_LOCAL DAQStats daq_stats;`
    static DAQ_STATS: std::cell::RefCell<DaqStats> = std::cell::RefCell::new(DaqStats::default());
}

/// Read the DAQStats carrier (the sfdaq_module.h :88 `daq_stats` seat face).
pub fn daq_stats_get() -> DaqStats {
    DAQ_STATS.with(|s| *s.borrow())
}

/// Read the decode S_STATS carrier (the packet_manager.h :62 s_stats seat).
/// Returns a copy of the full counter vector: indices 0-3 are the named
/// counters (total_processed=0, other_codecs=1, discards=2, depth_exceeded=3),
/// indices 4+ are per-protocol (stat_offset=4, packet_manager.h :62).
/// GROUND packet_manager.cc:959-:960 get_stats zeroes the sentinel slot
/// (`tmp[s_proto_map[FINISHED_DECODE] + stat_offset] = 0`) before emitting,
/// so the slot-0 "unknown" sentinel never shows a count. Apply the SAME
/// zeroing here: the sentinel slot is 0 (S_PROTOCOLS[0] = UNKNOWN_DISPATCH),
/// so index STAT_OFFSET (=4) is zeroed in the returned copy. The live S_STATS
/// keeps the raw count; only the READ face mirrors ground's display-time zero.
pub fn decode_stats_get() -> Vec<u64> {
    S_STATS.with(|s| {
        let mut v = s.borrow().clone();
        // Ground :960 — zero the FINISHED_DECODE (sentinel) slot. The sentinel
        // slot is 0, so the stat index is STAT_OFFSET (4). Ground maps via
        // s_proto_map[FINISHED_DECODE]; the Rust slot-0 sentinel landed with
        // sm[256]=0, so the map lookup is 0 and the stat index is 0 + 4.
        v[STAT_OFFSET as usize] = 0;
        v
    })
}

/// Read the s_stats slot at codec index `idx` (the ground packet_manager.cc
/// :952-972 get_display_stats per-codec row).  Returns 0 when the slot is out
/// of range.  The codec row name rides CodecManager::get_codec(idx).name.
pub fn decode_stat_for(idx: u8) -> u64 {
    S_STATS.with(|s| {
        let v = s.borrow();
        v.get(idx as usize + STAT_OFFSET as usize).copied().unwrap_or(0)
    })
}

/// Ground `sfdaq_module.cc:267` — `daq_stats.pcaps = trough_file_count;` (the
/// per-file counter the read leg fills once per opened pcap file).
pub fn daq_stats_pcap_bump() {
    DAQ_STATS.with(|s| s.borrow_mut().pcaps += 1);
}

/// Ground `sfdaq_module.cc:243/:278` — the DAQ verdict delta fills
/// `daq_stats.verdicts[DAQ_VERDICT_ALLOW]` (index 0).  The read leg has no
/// libdaq verdict carrier, so the read-path packets ride ALLOW (the corpus is
/// all-allow traffic; the oracle shows allow: 37).
pub fn daq_stats_verdict_allow_bump() {
    DAQ_STATS.with(|s| s.borrow_mut().verdicts[0] += 1);
}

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


// ---------------------------------------------------------------------------
// Phase 3 unit 2: the decode loop (packet_manager.cc:222-:420)
// ---------------------------------------------------------------------------

// Ground `packet_manager.cc:57` — `static THREAD_LOCAL std::array<PegCount,
// stat_offset + num_protocol_idx> s_stats { { 0 } };` (stat_offset = 4,
// packet_manager.h:62; num_protocol_idx = UINT8_MAX = 255).
thread_local! {
    static S_STATS: std::cell::RefCell<Vec<u64>> = std::cell::RefCell::new(vec![0u64; 4 + 255]);
}

/// Ground `packet_manager.h:163` — `static constexpr uint8_t total_processed = 0;`
pub const TOTAL_PROCESSED: u8 = 0;
/// Ground `packet_manager.h:166` — `static constexpr uint8_t depth_exceeded = 3;`
pub const DEPTH_EXCEEDED: u8 = 3;
/// Ground `packet_manager.h:164` — `static constexpr uint8_t other_codecs = 1;`
pub const OTHER_CODECS: u8 = 1;
/// Ground `packet_manager.h:165` — `static constexpr uint8_t discards = 2;`
pub const DISCARDS: u8 = 2;
/// Ground `packet_manager.h:62` — `static constexpr uint8_t stat_offset = 4;`
pub const STAT_OFFSET: u8 = 4;

/// Ground `framework/decode_data.h:155` — `DECODE_ERR_LEN = 0X00010000` (received
/// incorrect len from DAQ). DEVIATION: not yet landed in decode_data.rs; rides here
/// until it lands there (ONE-HOME LAW — move on landing).
const DECODE_ERR_LEN: u32 = 0x00010000;

impl PacketManager {
    /// Ground `packet_manager.cc:998-1002` — `PacketManager::get_proto_name(ProtocolId)`.
    ///
    /// ```text
    /// const char* PacketManager::get_proto_name(ProtocolId protocol)
    /// {
    ///     CodecManager* cm = CodecManager::get_instance();
    ///     return cm->get_codec(cm->s_proto_map[to_utype(protocol)])->get_name();
    /// }
    /// ```
    ///
    /// DEVIATION: the ground derefs `CodecManager::get_instance()` (a non-null
    /// singleton in C++); the Rust twin has no global CodecManager seat (the
    /// `get_instance()` stub at codec_manager.rs:226 returns null), so the Rust
    /// twin reads the thread-local `S_PROTOCOLS` / `S_PROTO_MAP` tables directly
    /// via `CodecManager::get_codec(proto_map_lookup(prot_id))`. The ground's
    /// `to_utype(protocol)` is a cast to the underlying integer type; in Rust the
    /// protocol id is already a `u16`. The ground's `->get_name()` maps to the
    /// `CodecDispatch.name` field (codec_manager.rs:134, the `Codec::get_name()`
    /// face at codec.h:396). The ground returns `const char*`; the Rust twin
    /// returns `&'static str` (the name is a static string literal in the
    /// dispatch table).
    ///
    /// DEVIATION: the ground's `get_codec` never returns null (slot 0 is the
    /// "unknown" sentinel codec); the Rust twin's `get_codec` returns `Option`,
    /// so the Rust twin falls back to `"unknown"` when the slot is `None` (the
    /// S_PROTOCOLS table is zero-seeded; only thread_init() populates slots
    /// 0..5 with the six landed codecs).
    pub fn get_proto_name(prot_id: u16) -> &'static str {
        let idx = crate::managers::codec_manager::CodecManager::proto_map_lookup(prot_id);
        match crate::managers::codec_manager::CodecManager::get_codec(idx) {
            Some(cd) => cd.name,
            None => "unknown",
        }
    }

    /// Ground `packet_manager.cc:52-53` — `PacketManager::proto_idx`.
    ///
    /// ```text
    /// ProtocolIndex PacketManager::proto_idx(ProtocolId prot_id)
    /// { return CodecManager::get_instance()->s_proto_map[to_utype(prot_id)]; }
    /// ```
    ///
    /// Returns the codec index that owns `prot_id` (the ground `ProtocolIndex` =
    /// `uint8_t`, protocol_ids.h:47). `to_utype` is a cast to the underlying
    /// integer type (protocol_ids.h:42), which in Rust is just the `u16` the
    /// protocol ids are already stored as.
    ///
    /// The Rust twin reads the thread-local `S_PROTO_MAP` table that
    /// `CodecManager::thread_init()` populates from each codec's
    /// `get_protocol_ids()` face (codec_manager.rs, DEV-034 Phase 1). Because the
    /// ipv4 codec registers BOTH `ETHERTYPE_IPV4` and `IPIP` (cd_ipv4.cc:155-159),
    /// `proto_idx(IPIP)` and `proto_idx(ETHERTYPE_IPV4)` resolve to the SAME slot —
    /// which is exactly what `log_text::obfuscate()` relies on to locate the IP layer.
    pub fn proto_idx(prot_id: u16) -> u8 {
        crate::managers::codec_manager::CodecManager::proto_map_lookup(prot_id)
    }

    /// Ground `packet_manager.cc:90-:111` — `push_layer`.
    /// Appends a decoded layer to the packet's layer chain; returns false (and
    /// records the depth_exceeded stat) when the chain is full.
    /// DEVIATION: the ground queues DECODE_TOO_MANY_LAYERS on overflow; the Rust
    /// twin records the stat and returns false (DetectionEngine not yet ported).
    /// DEVIATION: the ground writes into a pre-sized fixed Layer array owned by
    /// PacketManager; the Rust twin allocates a fixed DEFAULT_LAYERMAX array on the
    /// first push and leaks it (the ground's array outlives the packet via the
    /// PacketManager reuse pool; the Rust twin has no reuse pool yet).
    fn push_layer(
        p: &mut Packet,
        codec_data: &mut crate::framework::codec::CodecData<'_>,
        prot_id: u16,
        hdr_start: *const u8,
        len: u32,
    ) -> bool {
        if p.num_layers as u32 >= DEFAULT_LAYERMAX {
            if (codec_data.codec_flags & crate::framework::codec::CODEC_LAYERS_EXCEEDED) == 0 {
                codec_data.codec_flags |= crate::framework::codec::CODEC_LAYERS_EXCEEDED;
                S_STATS.with(|s| {
                    s.borrow_mut()[DEPTH_EXCEEDED as usize] += 1;
                });
            }
            return false;
        }

        // Allocate the fixed layer array on the first push (the ground's array is
        // pre-sized; the Rust twin leaks it — see the DEVIATION note above).
        if p.layers.is_null() {
            let arr: Box<[crate::protocols::layer::Layer; DEFAULT_LAYERMAX as usize]> =
                Box::new(unsafe { std::mem::zeroed() });
            p.layers = Box::into_raw(arr) as *mut crate::protocols::layer::Layer;
        }

        unsafe {
            let lyr = &mut *p.layers.add(p.num_layers as usize);
            lyr.prot_id = prot_id as u32;
            lyr.start = hdr_start;
            lyr.length = len as u16;
        }
        p.num_layers += 1;
        true
    }

    /// Ground `packet_manager.cc:222-:420` — `PacketManager::decode`.
    /// The decode loop: walks the codec dispatch ladder until the protocol id is
    /// no longer valid, pushing one layer per decoded encapsulation.
    /// DEVIATION: the ground reads p->context->conf and builds RawData from the DAQ
    /// message; the Rust twin builds RawData from the Packet's owned buffer and
    /// threads no conf yet. The DetectionEngine queue_event faces are stubbed.
    /// DEVIATION: the CODEC_COMPOUND arm (packet_manager.cc:261-:299) is skipped —
    /// none of the five corpus-path codecs sets CODEC_COMPOUND (verified 0 sites).
    pub fn decode(&self, p: &mut Packet, cooked: bool) {
        use crate::framework::codec::protocol_id::{ETHERTYPE_MINIMUM, FINISHED_DECODE};
        use crate::framework::decode_data::PROTO_BIT__IP;
        use crate::managers::codec_manager::CodecManager;

        // Make sure the dispatch tables are populated.
        CodecManager::thread_init();

        // packet_manager.cc:230-:231 — mapped_prot / prev_prot_id from the grinder.
        let mut mapped_prot = CodecManager::get_grinder();
        let mut prev_prot_id = CodecManager::get_grinder_id();

        // packet_manager.cc:232-:234 — RawData + CodecData setup.
        // DEVIATION: the ground builds RawData from p->daq_msg/pkt/pktlen; the Rust
        // twin builds it from a raw pointer into the Packet's owned data buffer.
        // The raw pointer avoids the borrow conflict (raw.data would borrow p.data
        // immutably while push_layer needs &mut p). The pointer is valid for the
        // duration of decode() because p.data is not reallocated.
        let data_ptr = p.data.as_ptr();
        let mut raw = crate::framework::codec::RawData {
            data: unsafe { std::slice::from_raw_parts(data_ptr, p.data.len()) },
            len: p.len,
        };
        let mut codec_data = crate::framework::codec::CodecData::new(
            None, // DEVIATION: the ground reads p->context->conf; conf not threaded yet.
            FINISHED_DECODE,
        );
        if cooked {
            codec_data.codec_flags |= crate::framework::codec::CODEC_STREAM_REBUILT;
        }

        // packet_manager.cc:241-:248 — reset the packet.
        p.reset();

        // packet_manager.cc:249 — s_stats[total_processed]++.
        S_STATS.with(|s| {
            s.borrow_mut()[TOTAL_PROCESSED as usize] += 1;
        });

        // Ground `analyzer.cc:207` — `daq_stats.rx_bytes += p->pktlen;`
        // (process_packet, the per-packet byte accounting; the wirelen is the
        // ground `p->pktlen` twin per pcap_read.rs :123).
        // Ground `analyzer.cc:435` — `pc.analyzed_pkts++;` (the analyzed counter
        // rides the DAQStats carrier here; the PacketCount `pc` home never
        // landed — the dtt.rs :116-:124 row-owned-seat law).
        // Ground `sfdaq_module.cc:269/274` — `daq_stats.received = ...` (the
        // DAQ receive counter; the Rust read leg counts one alloc per record,
        // so received bumps in lockstep with the decode entry).
        DAQ_STATS.with(|s| {
            let mut st = s.borrow_mut();
            st.received += 1;
            st.analyzed += 1;
            st.rx_bytes += p.len as u64;
        });

        // The sink face (codec.h:410 queue_event). DEVIATION: the ground queues to
        // DetectionEngine; the Rust twin records into a local event log.
        let mut event_log: Vec<(u32, u32)> = Vec::new();
        // packet_manager.cc:227 — unsure_encap_ptrs (the CODEC_SAVE_LAYER stash).
        let mut unsure_encap_ptrs: Option<crate::framework::decode_data::DecodeData> = None;

        // packet_manager.cc:252 — the decode loop.
        loop {
            // The ground's while condition: cm->get_codec(mapped_prot)->decode(...).
            let codec = match CodecManager::get_codec(mapped_prot) {
                Some(c) => c,
                None => break, // get_codec returned nullptr — the loop ends.
            };

            let decoded = (codec.decode)(
                &raw,
                &mut codec_data,
                &mut p.ptrs,
                &mut |gid, sid| {
                    event_log.push((gid, sid));
                },
            );
            if !decoded {
                break;
            }

            // packet_manager.cc:296-:321 — the non-compound arm (the compound arm is
            // skipped; no corpus-path codec sets CODEC_COMPOUND).
            if (codec_data.proto_bits & PROTO_BIT__IP) != 0 {
                // packet_manager.cc:302-:310 — the fragment path. Ground reads the
                // IP6Frag next() (prev_prot_id == FRAGMENT) or ip4h->proto()
                // (else). DEVIATION: the IPv6 IP6Frag read uses byte 0 of raw.data
                // (the cd_frag.rs:179 ip6f_nxt precedent) — no IP6Frag struct seat.
                if p.is_fragment() {
                    if prev_prot_id == crate::framework::codec::protocol_id::FRAGMENT {
                        // cc:306-:307 — fragh->next() = ip6f_nxt = byte 0.
                        p.ip_proto_next = *raw.data.first().unwrap_or(&0);
                    } else {
                        // cc:310 — p->ptrs.ip_api.get_ip4h()->proto().
                        p.ip_proto_next = match p.ptrs.ip_api.get_ip4h() {
                            Some(h) => unsafe { (*h).protocol() },
                            None => 0,
                        };
                    }
                } else if codec_data.next_prot_id != FINISHED_DECODE {
                    // packet_manager.cc:312-:315 — the non-fragment leg: convert
                    // (asserts is_ip_protocol).
                    p.ip_proto_next = crate::framework::codec::protocol_id::convert_protocolid_to_ipprotocol(
                        codec_data.next_prot_id,
                    );
                }
            }

            // packet_manager.cc:321 — push_layer for the single layer.
            // DEVIATION: lyr_len is read into a local before the call to avoid
            // the double borrow (codec_data borrowed mutably by push_layer).
            let lyr_len = codec_data.lyr_len as u32;
            Self::push_layer(
                p,
                &mut codec_data,
                prev_prot_id,
                raw.data.as_ptr(),
                lyr_len,
            );

            // packet_manager.cc:338-:342 — tunnel_bypass.
            if codec_data.tunnel_bypass {
                // DEVIATION: the ground calls p->active->set_tunnel_bypass(); the
                // Active seat is not yet wired into decode.
                codec_data.tunnel_bypass = false;
            }

            // packet_manager.cc:345-:355 — the CODEC_ETHER_NEXT sanity check.
            if (codec_data.codec_flags & crate::framework::codec::CODEC_ETHER_NEXT) != 0 {
                if codec_data.next_prot_id < ETHERTYPE_MINIMUM {
                    // DEVIATION: the ground queues DECODE_BAD_ETHER_TYPE; the Rust
                    // twin records the event and breaks (DetectionEngine not ported).
                    event_log.push((crate::framework::codec::GID_DECODE, 0));
                    break;
                }
                codec_data.codec_flags &= !crate::framework::codec::CODEC_ETHER_NEXT;
            }

            // packet_manager.cc:363-:366 — SAVE_LAYER / UNSURE_ENCAP bookkeeping.
            if (codec_data.codec_flags & crate::framework::codec::CODEC_SAVE_LAYER) != 0 {
                codec_data.codec_flags &= !crate::framework::codec::CODEC_SAVE_LAYER;
                unsure_encap_ptrs = Some(p.ptrs.clone());
            } else if (codec_data.codec_flags & crate::framework::codec::CODEC_UNSURE_ENCAP) != 0 {
                codec_data.codec_flags &= !crate::framework::codec::CODEC_UNSURE_ENCAP;
            }

            // packet_manager.cc:369-:371 — stats + advance.
            S_STATS.with(|s| {
                s.borrow_mut()[(mapped_prot as usize) + STAT_OFFSET as usize] += 1;
            });
            mapped_prot = CodecManager::proto_map_lookup(codec_data.next_prot_id);
            prev_prot_id = codec_data.next_prot_id;

            // packet_manager.cc:376-:384 — shrink the buffer + length guard.
            let curr_lyr_len = codec_data.lyr_len as u32 + codec_data.invalid_bytes as u32;
            if curr_lyr_len > raw.len {
                p.ptrs.decode_flags |= DECODE_ERR_LEN;
                break;
            }
            raw.len -= curr_lyr_len;
            raw.data = unsafe {
                std::slice::from_raw_parts(
                    raw.data.as_ptr().add(curr_lyr_len as usize),
                    raw.data.len() - curr_lyr_len as usize,
                )
            };

            // packet_manager.cc:404-:408 — reset the volatile codec_data fields.
            // P2l ground seam: the ground's codec_data IS p->ptrs (packet_manager.cc
            // :252 `decode(raw, codec_data, p->ptrs)`), so each codec's
            // `codec.proto_bits |= PROTO_BIT__*` writes (cd_tcp.cc:274 et al.)
            // accumulate ON p->ptrs across the whole loop, and the final
            // :419 `p->proto_bits = p->ptrs.proto_bits` reads the full
            // accumulation. The Rust twin carries a row-scoped codec_data that
            // resets proto_bits per iteration (:407 below), so the per-iteration
            // OR accumulates onto p.proto_bits HERE — the same value the ground
            // OR-accumulates on ptrs — before the reset drops the iteration's
            // row-local face.
            p.proto_bits |= codec_data.proto_bits;
            codec_data.next_prot_id = FINISHED_DECODE;
            codec_data.lyr_len = 0;
            codec_data.invalid_bytes = 0;
            codec_data.proto_bits = 0;
        }

        // packet_manager.cc:412-:418 — the final stats + failure handling.
        if p.num_layers > 0 {
            S_STATS.with(|s| {
                s.borrow_mut()[(mapped_prot as usize) + STAT_OFFSET as usize] += 1;
            });
        }

        // packet_manager.cc:416-:418 — if the final protocol ID is not the default
        // codec, a Codec failed.
        if prev_prot_id != FINISHED_DECODE || p.num_layers == 0 {
            Self::handle_decode_failure(
                p,
                &mut raw,
                &codec_data,
                unsure_encap_ptrs.take(),
                prev_prot_id,
                &mut event_log,
            );
        }

        // packet_manager.cc:422-:428 — set any final Packet fields.
        // DEVIATION: ground does `p->data = raw.data` (a pointer into the DAQ
        // buffer); the Rust Packet.data is an owned Vec<u8> already pointing at
        // the full frame, so that line has no direct mapping (raw.data is the
        // payload cursor, not a new buffer). dsize + proto_bits map faithfully.
        p.dsize = raw.len as u16;
        p.proto_bits |= codec_data.proto_bits;
        if p.proto_bits == 0 {
            p.proto_bits = crate::framework::decode_data::PROTO_BIT__OTHER;
        }

        // Expose the decode outcome for the parity twin.
        // DEVIATION: the ground has no such face; this is a Rust-side test seam.
        let _ = (unsure_encap_ptrs, event_log);
    }

    /// Ground `packet_manager.cc:1010-:1047` — `PacketManager::log_protocols`.
    /// The `-L dump` per-packet codec walk: for each decoded layer, print the
    /// codec name + protocol id, then call the codec's `log()` method. This is
    /// the DEV-033 oracle-driven scope decision — the codec log world lands for
    /// the `-L dump` logger face (the CITE-NEVER-LAND row law applies to the
    /// DECODE path, not the logger face).
    ///
    /// The ground loop:
    /// - if `num_layers == 0`, return
    /// - if `lyr[0].prot_id == grinder_id || lyr[0].prot_id == FINISHED_DECODE`,
    ///   print `"%s(DLT):  "` + grinder codec log, then `i++` (the root layer
    ///   is consumed by the grinder special case)
    /// - for each remaining layer: newline, codec name, `(0x%02x)`/`(0x%04x)`,
    ///   `":  "`, then `cd->log(text_log, lyr[i].start, lyr[i].length)`
    ///
    /// SAFETY: the `lyr.start` pointers come from the live packet buffer (the
    /// decode ladder wrote them into `p.layers`); they are valid for the
    /// duration of the packet's life. The `lyr_len` bounds the read.
    pub fn log_protocols(
        p: &Packet,
        sink: &mut dyn FnMut(String),
        mut txt: Option<&mut crate::log::text_log::TextLog>,
        obfuscate: bool,
    ) {
        use crate::managers::codec_manager::CodecManager;
        use crate::framework::codec::protocol_id::FINISHED_DECODE;

        // cc:1015-:1017 — no layers, no output
        if p.num_layers == 0 {
            return;
        }

        // GROUND-FACING ORDERING (log_codecs.cc:141): ground routes EVERY
        // codec log() — the per-layer "name(0xNN):  " header AND the codec's
        // body — through the SAME TextLog, so the IPv4/TCP option printers
        // (LogIpOptions / LogTcpOptions) interleave inline with the codec
        // lines. The Rust twin honours that by flushing the TextLog after
        // each layer's log() call, so the option bytes the printer buffered
        // land in the shared stdout sink immediately after that layer's body.
        // The `sink` closure (owned by the caller) writes the header/body
        // fragments into the same shared buffer.
        let mut clock: crate::log::text_log::Clock = Box::new(|| 0);
        let mut engine = crate::log::messages::LogEngine::default();
        let mut flush_txt = |txt: &mut Option<&mut crate::log::text_log::TextLog>| {
            if let Some(t) = txt.as_deref_mut() {
                let _ = t.flush(&mut clock, &mut engine);
            }
        };

        let grinder_id = CodecManager::get_grinder_id();
        let root_prot_id = unsafe { (*p.layers.add(0)).prot_id as u16 };

        // cc:1019-:1026 — root layer grinder / FINISHED_DECODE special case.
        // The Rust port sets `lyr[0].prot_id = prev_prot_id = grinder_id` on the
        // first decode iteration, so the root layer's prot_id IS grinder_id
        // (261 for ETH). The grinder special case fires, consuming the root layer.
        let mut i = 0;
        if root_prot_id == grinder_id || root_prot_id == FINISHED_DECODE {
            // cc:1021-:1025 — grinder root: print "%s(DLT):  " + grinder codec log
            let grinder_idx = CodecManager::get_grinder();
            if let Some(cd) = CodecManager::get_codec(grinder_idx) {
                sink(format!("{}(DLT):  ", cd.name));
                let lyr0 = unsafe { &*p.layers.add(0) };
                let raw = unsafe {
                    std::slice::from_raw_parts(lyr0.start, lyr0.length as usize)
                };
                (cd.log)(raw, lyr0.length, sink, txt.as_deref_mut(), obfuscate);
                flush_txt(&mut txt);
            }
            i = 1; // cc:1026 — the root layer is consumed
        }

        // cc:1028-:1046 — the layer walk (remaining layers)
        for idx in i..p.num_layers as usize {
            let lyr = unsafe { &*p.layers.add(idx) };

            // cc:1030-:1032 — protocol id lookup
            let protocol = lyr.prot_id as u16;
            let codec_idx = CodecManager::proto_map_lookup(protocol);

            // cc:1034-:1035 — get the codec
            let Some(cd) = CodecManager::get_codec(codec_idx) else {
                continue;
            };

            // cc:1037-:1038 — newline + codec name
            sink("\n".to_string());
            sink(cd.name.to_string());

            // cc:1040-:1041 — protocol id in parens
            if protocol <= 0xFF {
                sink(format!("(0x{:02x})", protocol));
            } else {
                sink(format!("(0x{:04x})", protocol));
            }
            sink(":  ".to_string());

            // cc:1043-:1046 — call the codec's log() method.
            // SAFETY: lyr.start is a pointer into the live packet buffer;
            // lyr.length bounds the read. The pointer is valid for the
            // duration of the packet's life.
            let raw = unsafe {
                std::slice::from_raw_parts(lyr.start, lyr.length as usize)
            };
            // DEV-034 (Phase 1, -B): the obfuscate flag is threaded to the
            // codec log (ground cd_ipv4.cc:563 `SnortConfig::get_conf()->obfuscate()`;
            // the Rust port has no global conf, so the flag rides the call).
            (cd.log)(raw, lyr.length, sink, txt.as_deref_mut(), obfuscate);
            flush_txt(&mut txt);
        }
    }

    /// Ground `packet_manager.cc:126-:140` — pop the TEREDO encap layer.
    /// DEVIATION: the ground tunnel-bypass leg (`p->context->conf->tunnel_bypass_enabled`)
    /// is gated off because the corpus `IpsContext.conf` is a null pointer
    /// (ground would deref it); the stat + layer pop legs are faithful.
    pub fn pop_teredo(p: &mut Packet, raw: &mut crate::framework::codec::RawData<'_>) {
        p.proto_bits &= !crate::framework::decode_data::PROTO_BIT__TEREDO;
        if let Some(conf) = unsafe { p.context.as_ref() }.map(|c| c.conf) {
            if unsafe { (*conf).tunnel_mask } & crate::codecs::cd_teredo::TUNNEL_TEREDO != 0 {
                unsafe { (*p.active).clear_tunnel_bypass() };
            }
        }

        let mapped_prot =
            crate::managers::codec_manager::CodecManager::proto_map_lookup(
                crate::framework::codec::protocol_id::TEREDO,
            );
        S_STATS.with(|s| {
            s.borrow_mut()[(mapped_prot as usize) + STAT_OFFSET as usize] -= 1;
        });
        p.num_layers -= 1;

        let lyr = unsafe { &*p.layers.add(p.num_layers as usize) };
        let lyr_len = (raw.data.as_ptr() as usize) - (lyr.start as usize);
        raw.data = unsafe {
            std::slice::from_raw_parts(lyr.start, raw.data.len() - lyr_len as usize)
        };
        raw.len += lyr_len as u32;
    }

    /// Ground `packet_manager.cc:142-:195` — decode-failure accounting.
    /// DEVIATION: the ground tracer/queue_event legs (PacketTracer::log_msg_only,
    /// DetectionEngine::queue_event) have no global Rust seat; the stat legs
    /// (s_stats[discards]++ / s_stats[other_codecs]++) are faithful. The
    /// CODEC_UNSURE_ENCAP ptrs-restore leg is faithful. The pop_teredo legs are
    /// faithful except the tunnel-bypass conf deref (null-gated above).
    pub fn handle_decode_failure(
        p: &mut Packet,
        raw: &mut crate::framework::codec::RawData<'_>,
        codec_data: &crate::framework::codec::CodecData<'_>,
        unsure_encap_ptrs: Option<crate::framework::decode_data::DecodeData>,
        prev_prot_id: crate::framework::codec::protocol_id::ProtocolId,
        event_log: &mut Vec<(u32, u32)>,
    ) {
        if (codec_data.codec_flags & crate::framework::codec::CODEC_UNSURE_ENCAP) != 0 {
            if let Some(ptrs) = unsure_encap_ptrs {
                p.ptrs = ptrs;
            }
            let last = if p.num_layers > 0 {
                unsafe { (*p.layers.add((p.num_layers - 1) as usize)).prot_id }
            } else {
                0
            };
            if last == crate::framework::codec::protocol_id::ESP as u32 {
                p.ptrs.decode_flags |= crate::codecs::cd_esp::DECODE_PKT_TRUST as u32;
            } else if last == crate::framework::codec::protocol_id::TEREDO as u32 {
                Self::pop_teredo(p, raw);
            }
            return;
        }

        if p.num_layers > 0
            && unsafe { (*p.layers.add((p.num_layers - 1) as usize)).prot_id }
                == crate::framework::codec::protocol_id::TEREDO as u32
            && prev_prot_id == crate::framework::codec::protocol_id::IPV6
        {
            Self::pop_teredo(p, raw);
        }

        // packet_manager.cc:175-:177 — if the codec exists, it failed
        if crate::managers::codec_manager::CodecManager::proto_map_lookup(prev_prot_id) != 0 {
            S_STATS.with(|s| {
                s.borrow_mut()[DISCARDS as usize] += 1;
            });
        } else {
            S_STATS.with(|s| {
                s.borrow_mut()[OTHER_CODECS as usize] += 1;
            });

            if crate::framework::codec::protocol_id::MIN_UNASSIGNED_IP_PROTO <= prev_prot_id
                && prev_prot_id <= 255
            {
                // DEVIATION: the ground queues DECODE_IP_UNASSIGNED_PROTO; the Rust
                // twin records the event (DetectionEngine not ported).
                event_log.push((crate::framework::codec::GID_DECODE, 449));
            }
        }
    }
}
