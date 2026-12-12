// flow_control — ported from flow/flow_control.h (134 L / 4939 B, md5 e7b7b7cd98c9da886518c86406410d22)
//                                     + flow/flow_control.cc (806 L / 24429 B, md5 a914651ae31252a23f483181e3dabb12)
//
// FACES LANDED (row 968):
//   FlowControl class (h :55-:134 `class FlowControl`)
//     FlowControl(fc) (h :57; cc :50-:52)
//     ~FlowControl() (h :58; cc :54-:58)
//     set_flow_cache_config(cfg) (h :60; cc :60-:62)
//     get_flow_cache_config() (h :61; cc :64-:66)
//     init_proto(ptype, func) (h :62; cc :68-:70)
//     init_exp(max) (h :63; cc :72-:74)
//     get_flows_allocated() (h :64; cc :76-:78)
//     process(ptype, pkt, new_flow) (h :66; cc :80-:120)
//     find_flow(key) (h :67; cc :122-:124)
//     find_flow_either_tunnel_state(key) (h :68; cc :126-:128)
//     new_flow(key) (h :69; cc :130-:132)
//     unlink_uni(flow) (h :70; cc :134-:136)
//     relink_uni(flow) (h :71; cc :138-:140)
//     release_flow(key) (h :72; cc :142-:144)
//     release_flow(flow, reason) (h :73; cc :146-:148)
//     purge_flows() (h :74; cc :150-:152)
//     delete_flows(num_to_delete) (h :75; cc :154-:156)
//     add_expected_ignore(...) (h :80-:85; cc :158-:160)
//     add_expected(...) (h :87-:90; cc :162-:164)
//     get_flow_cache() (h :92-:93 inline)
//     get_exp_cache() (h :96-:97 inline)
//     get_flows() (h :100-:101 inline)
//     get_allowlist_flow_count() (h :103; cc :166-:168)
//     get_excess_to_allowlist_count() (h :104; cc :170-:172)
//     get_total_prunes() (h :105; cc :174-:176)
//     get_prunes(reason) (h :106; cc :178-:180)
//     get_proto_prune_count(reason, type) (h :107; cc :182-:184)
//     get_total_deletes() (h :108; cc :186-:188)
//     get_deletes(state) (h :109; cc :190-:192)
//     clear_counts() (h :110; cc :194-:196)
//     get_uni_flows() (h :112; cc :198-:200)
//     get_uni_ip_flows() (h :113; cc :202-:204)
//     get_num_flows() (h :114; cc :206-:208)
//     get_released_max_flow_mem() (h :116; cc :210-:212)
//     get_released_total_flow_mem() (h :117; cc :214-:216)
//
// DEVIATIONS (row 968):
//   - FlowCacheConfig (h :57; cc :50-:52) not landed — the C face has FlowCacheConfig; the Rust
//     face uses *mut c_void placeholders.
//   - PktType (h :62; cc :68-:70) not landed — the C face has PktType; the Rust face uses u32
//     placeholders.
//   - InspectSsnFunc (h :62; cc :68-:70) not landed — the C face has InspectSsnFunc; the Rust face
//     uses *mut c_void placeholders.
//   - Flow (h :67; cc :122-:124) not landed — the C face has Flow pointers; the Rust face uses
//     *mut c_void placeholders.
//   - FlowKey (h :67; cc :122-:124) not landed — the C face has FlowKey pointers; the Rust face
//     uses *mut c_void placeholders.
//   - Packet (h :66; cc :80-:120) not landed — the C face has Packet pointers; the Rust face uses
//     *mut c_void placeholders.
//   - SfIp (h :80-:85; cc :158-:160) not landed — the C face has SfIp pointers; the Rust face uses
//     *mut c_void placeholders.
//   - FlowData (h :87-:90; cc :162-:164) not landed — the C face has FlowData pointers; the Rust
//     face uses *mut c_void placeholders.
//   - SnortProtocolId (h :87-:90; cc :162-:164) not landed — the C face has SnortProtocolId; the
//     Rust face uses u32 placeholders.
//   - PruneReason (h :106; cc :178-:180) not landed — the C face has PruneReason; the Rust face
//     uses u8 placeholders.
//   - FlowDeleteState (h :109; cc :190-:192) not landed — the C face has FlowDeleteState; the Rust
//     face uses u8 placeholders.
//   - PegCount (h :103; cc :166-:168) not landed — the C face has PegCount; the Rust face uses
//     u64 placeholders.
//   - FlowCache (h :92-:93; cc :50-:52) not landed — the C face has FlowCache pointers; the Rust
//     face uses *mut c_void placeholders.
//   - ExpectCache (h :96-:97; cc :72-:74) LANDED — the Rust face holds an
//     Option<ExpectCache> exp_cache field (None = ground nullptr), allocated
//     by init_exp(max). add_expected / add_expected_ignore / get_exp_cache
//     delegate to it (cc:770-806).


/// Flow control class (h :55-:134 `class FlowControl`)
/// cc :50-:216 — the implementation
/// Landed: set_flow_cache_config, find_flow, find_flow_either_tunnel_state, new_flow,
/// unlink_uni, relink_uni, release_flow, release_flow_with_reason, purge_flows, prune_multiple,
/// timeout_flows, get_flow_cache, get_flows, get_allowlist_flow_count,
/// get_excess_to_allowlist_count, get_total_prunes, get_prunes, get_proto_prune_count,
/// get_total_deletes, get_deletes, clear_counts, get_uni_flows, get_uni_ip_flows, get_num_flows,
/// get_released_max_flow_mem, get_released_total_flow_mem, and the expected-flow cluster
/// (init_exp / get_exp_cache / add_expected / add_expected_ignore / check_expected_flow),
/// plus init_proto (proto-session registry).
/// Still placeholders (blocked on un-landed deps): delete_flows (delete_active_flows /
/// ActiveSuspendContext), process (flow creation + three DetectionEngine::disable_all legs).
pub struct FlowControl {
    /// ground: `FlowCache* cache` (h:56, cc:50-52)
    pub cache: crate::flow::flow_cache::FlowCache,
    /// ground: `class ExpectCache* exp_cache = nullptr` (h:129, cc:54-58 dtor
    /// `delete exp_cache`). Ground leaves this null until `init_exp(max)`
    /// (cc:770-778) allocates it. Rust mirrors that with `Option<ExpectCache>`:
    /// `None` stands for the ground null pointer. The `ExpectCache` is held by
    /// value and dropped with the FlowControl (ground `delete exp_cache`).
    pub exp_cache: Option<crate::flow::expect_cache::ExpectCache>,
    /// ground: `snort::InspectSsnFunc get_proto_session[to_utype(PktType::MAX)] = {}`
    /// (h:125). `InspectSsnFunc` is `Session* (*)(Flow*)` (inspector.h:261).
    /// DEVIATION: ground's `Session` is the abstract base; Rust's
    /// `Flow::session` is already typed `*mut TcpSession` (flow.rs:239), so the
    /// registry stores the concrete session-pointer fn type. Sized by
    /// `PktType::MAX` (8) via `to_utype` (the underlying-type cast,
    /// protocol_ids.h:41-45); `None` stands for a null fn pointer.
    pub get_proto_session: [Option<crate::flow::flow_control::InspectSsnFunc>; crate::flow::flow_control::PROTO_SESSION_SLOTS],
    /// ground: `PegCount num_flows = 0` (flow_control.h:126).
    /// NOTE (fidelity): ground's only writer is `num_flows +=
    /// process(flow, p, new_ha_flow)` inside the PktType-process body
    /// (flow_control.cc:569), and the private `process(Flow*, Packet*, bool)`
    /// (flow_control.cc:635) always returns 0 in the current tree — so the
    /// counter stays 0 here too. It is read by `get_flows()` (h:100-101) and
    /// zeroed by `clear_counts()` (cc:87).
    pub num_flows: u64,
    /// ground: `PktType last_pkt_type = PktType::NONE;` (flow_control.h:130).
    /// Written by the per-flow `process` overload at flow_control.cc:649
    /// (`last_pkt_type = p->type();`) — the ICMP-reload guard (cc:646-648)
    /// compares against it. Cold seed NONE (0) per the h:130 NSDMI.
    pub last_pkt_type: crate::framework::decode_data::PktType,
}

/// ground: `typedef Session* (* InspectSsnFunc)(class Flow*)` (inspector.h:261).
/// Rust models the returned session as the concrete `*mut TcpSession` that
/// `Flow::session` already holds (flow.rs:239).
pub type InspectSsnFunc = extern "C" fn(*mut crate::flow::flow::Flow) -> *mut crate::stream::tcp::tcp_session::TcpSession;

/// ground: `to_utype(PktType::MAX)` (h:125) — the underlying-type value of
/// `PktType::Max` (decode_data.rs:22, repr(u8), Max = 8). The registry array
/// is sized by this.
pub const PROTO_SESSION_SLOTS: usize = crate::framework::decode_data::PktType::Max as usize;

// The `flow_con` seat (ground `stream_base.cc:56`
// `THREAD_LOCAL FlowControl* flow_con = nullptr;`, `flow.cc:48`
// `extern THREAD_LOCAL class FlowControl* flow_con;`).
// Production sets it in `stream_base.cc:280` (`flow_con = new FlowControl(...)`)
// and clears it at `:327` (`flow_con = nullptr`).
// DEVIATION: Rust models the C `THREAD_LOCAL FlowControl*` as a
// thread-local `Cell<*mut FlowControl>`; `None` stands for the ground
// null pointer. `with_flow_con` is the single access point used by
// `Flow::handle_allowlist` / `Flow::update_uni_candidacy`.
std::thread_local! {
    static FLOW_CON: std::cell::Cell<*mut FlowControl> =
        const { std::cell::Cell::new(std::ptr::null_mut()) };
}

impl FlowControl {
    /// ground: `flow_con` definition (stream_base.cc:56) — install the seat.
    pub fn set_flow_con(fc: *mut FlowControl) {
        FLOW_CON.with(|c| c.set(fc));
    }

    /// ground: `flow_con` read (flow.cc:48 extern decl) — borrow the seat.
    /// DEVIATION: `with_flow_con` hands a raw `*mut FlowControl` to the caller,
    /// which must keep it alive for the duration of the closure (ground relies
    /// on the THREAD_LOCAL lifetime, same as Rust here).
    /// SAFETY: the caller must not free the pointed-to FlowControl while the
    /// closure runs; ground has the identical lifetime contract.
    pub fn with_flow_con<R>(f: impl FnOnce(*mut FlowControl) -> R) -> Option<R> {
        FLOW_CON.with(|c| {
            let p = c.get();
            if p.is_null() {
                None
            } else {
                Some(f(p))
            }
        })
    }

    /// ground: `FlowControl(const FlowCacheConfig& cfg)` (cc:50-52)
    pub fn new(cfg: crate::flow::flow_config::FlowCacheConfig) -> Self {
        FlowControl {
            cache: crate::flow::flow_cache::FlowCache::new(cfg),
            // ground h:129 `ExpectCache* exp_cache = nullptr` — allocated later
            // by init_exp(max) (cc:770-778).
            exp_cache: None,
            // ground h:125 `InspectSsnFunc get_proto_session[...] = {}` — all
            // null fn pointers until init_proto(type, fn) registers them.
            get_proto_session: [None; PROTO_SESSION_SLOTS],
            // ground h:126 `PegCount num_flows = 0`
            num_flows: 0,
            // ground h:130 `PktType last_pkt_type = PktType::NONE`
            last_pkt_type: crate::framework::decode_data::PktType::None,
        }
    }

    /// Set flow cache config (h :60 `void set_flow_cache_config(const FlowCacheConfig& cfg)`)
    /// ground: cc:110-111 `cache->set_flow_cache_config(cfg);`
    pub fn set_flow_cache_config(&mut self, cfg: &crate::flow::flow_config::FlowCacheConfig) {
        self.cache.set_flow_cache_config(cfg.clone());
    }

    /// Get flow cache config (h :61 `const FlowCacheConfig& get_flow_cache_config() const`)
    pub fn get_flow_cache_config(&self) -> &crate::flow::flow_config::FlowCacheConfig {
        self.cache.get_flow_cache_config()
    }

    /// Init proto (h :62 `void init_proto(PktType, snort::InspectSsnFunc)`)
    /// ground: cc:395-400 — `assert(get_ssn); get_proto_session[to_utype(type)]
    /// = get_ssn;`. The `assert` is dropped (Rust fn pointers are never null in
    /// the `Some` arm); DEVIATION: an out-of-range `type` is ignored here where
    /// ground would write past the array (UB) — `type as usize` is bounds-checked.
    pub fn init_proto(&mut self, type_: crate::framework::decode_data::PktType, get_ssn: InspectSsnFunc) {
        let slot = type_ as usize; // to_utype(type) — underlying-type cast (protocol_ids.h:41-45)
        if slot < PROTO_SESSION_SLOTS {
            self.get_proto_session[slot] = Some(get_ssn);
        }
    }

    /// Init exp (h :63 `void init_exp(uint32_t max)`)
    /// ground: cc:770-778 `max >>= 9; if (!max) max = 2; exp_cache = new ExpectCache(max);`
    /// DEVIATION: ground stores a heap `ExpectCache*`; Rust holds the
    /// `ExpectCache` by value in `Option` and drops it with the FlowControl
    /// (ground dtor `delete exp_cache`, cc:54-58). `init_exp` can be called
    /// multiple times (ground `new`s a fresh cache each call, leaking the
    /// prior one — ground has no guard here); Rust replaces the value, which
    /// drops the prior cache. That is a SAFETY IMPROVEMENT over the ground
    /// leak, noted as a deviation.
    pub fn init_exp(&mut self, max: u32) {
        // ground cc:772: max >>= 9;
        let mut max = max >> 9;
        // ground cc:774-775: if (!max) max = 2;
        if max == 0 {
            max = 2;
        }
        self.exp_cache = Some(crate::flow::expect_cache::ExpectCache::new(max));
    }

    /// Get flows allocated (h :64 `unsigned get_flows_allocated() const`)
    /// ground: cc:64-66 `return cache->get_flows_allocated();`
    pub fn get_flows_allocated(&mut self) -> u32 {
        self.cache.get_flows_allocated()
    }

    /// ground: flow_control.h:63 `bool process(PktType, snort::Packet*, bool* new_flow = nullptr);`
    /// ground: flow_control.cc:498-577 `bool FlowControl::process(PktType type, Packet* p, bool* new_flow)`
    ///
    /// The main no-flow dispatch: find/create a flow for the packet, wire its
    /// session, and hand it to the per-flow process overload.
    ///
    /// DEVIATIONS (each pinned below):
    ///
    /// 1. HIGH-AVAILABILITY IMPORT SEAM — ground cc:535
    ///    `flow = HighAvailabilityManager::import(*p, key);` is a cold no-op:
    ///    the ground import returns nullptr when `!ha` (ha.cc:995-996), and the
    ///    Rust HA manager is not active in this posture, so the twin returns
    ///    None and falls through to the want_flow / allocate path. The full
    ///    `process_daq_import` cluster (use_daq_channel, DIOCTL_GET_FLOW_HA_STATE,
    ///    HAMessage, consume_ha_message) is a deferred multi-lever.
    ///
    /// 2. PER-FLOW PROCESS SEAM — ground cc:569
    ///    `num_flows += process(flow, p, new_ha_flow);` calls the private
    ///    `unsigned process(Flow*, Packet*, bool)` overload (cc:635-750). That
    ///    deep body (set_direction, session->precheck/setup, init_roles,
    ///    update_stats, apply_flow_state, DataBus::publish) is a deferred lever;
    ///    the twin is a no-op seam returning 0, matching the current tree where
    ///    num_flows stays 0 (the struct doc at flow_control.rs:104-110 pins this).
    ///
    /// 3. TRACER LEG — ground cc:524-525 `if (PacketTracer::is_active())
    ///    log_stale_packet(p, flow, false);` — the Rust PacketTracer leg is a
    ///    no-op (active_ctx.rs:41), so `pt` is None and log_stale_packet is only
    ///    invoked when a tracer is present (never in the cold posture).
    ///
    /// # Safety
    /// The caller guarantees `p` is non-null (ground cc:508 `set_key(&key, p)`
    /// and cc:513 `p->is_retry()` deref it unguarded). `p.context`/`conf`/`pkth`
    /// must be valid for the stale + allocate legs.
    pub unsafe fn process(
        &mut self,
        type_: crate::framework::decode_data::PktType,
        p: *mut crate::protocols::packet::Packet,
        new_flow: Option<&mut bool>,
    ) -> bool {
        // SAFETY: caller guarantees non-null p.
        let p = unsafe { &mut *p };

        // ground cc:500-505 `if ( !get_proto_session[to_utype(type)] ) { flow_log;
        //   stream_base_stats.no_flow_no_proto_handler++; return false; }`
        // to_utype (protocol_ids.h:41-45) is the underlying-type cast; PktType is
        // repr(u8) so to_utype(type) == type as usize.
        let slot = type_ as usize;
        if self.get_proto_session[slot].is_none() {
            crate::stream::stream_log_impl::flow_log(
                "Flow: packet without flow - no protocol handler registered for PktType=%u\n",
            );
            crate::stream::base::stream_module::stream_base_stats_inc(|s| s.no_flow_no_proto_handler += 1);
            return false;
        }

        // ground cc:507-508 `FlowKey key; bool reversed = set_key(&key, p);`
        let mut key = crate::flow::flow_key::FlowKey::default();
        let reversed = self.set_key(&mut key as *mut _, p);

        // ground cc:509 `Flow* flow = cache->find(&key);`
        let mut flow = self.cache.find(&key);

        // ground cc:511-530 `if ( flow ) { ... stale handling ... }`
        if !flow.is_null() {
            // ground cc:513-527 `if ( !p->is_retry() and is_packet_stale(flow, p) )`
            if !p.is_retry() {
                let flow_ref = unsafe { &mut *flow };
                if Self::is_packet_stale(flow_ref, p) {
                    // ground cc:515 `flow->session->count_stale_packet();`
                    // DEVIATION: ground derefs flow->session unguarded (UB if null);
                    // the Rust leg null-guards and degrades safely (established port pattern).
                    if !flow_ref.session.is_null() {
                        unsafe { (*flow_ref.session).count_stale_packet() };
                    }

                    // ground cc:517-526
                    // DEVIATION: ground derefs p->context->conf unguarded; the Rust leg
                    // null-guards context/conf and degrades to false (no drop).
                    // SAFETY: context is an Option<&ActiveCtx>; as_ref is unsafe only
                    // because the pointer may be dangling — the match arm guards it.
                    let drop_stale = match unsafe { p.context.as_ref() } {
                        Some(ctx) if !ctx.conf.is_null() => unsafe { (*ctx.conf).drop_stale_packets() },
                        _ => false, // SAFETY-GUARD: ground would deref null.
                    };
                    if drop_stale {
                        // ground cc:519 `drop_stale_packet(p, flow);` then cc:520 return true.
                        let active = p.active;
                        if !active.is_null() {
                            // ground cc:491 `p->active->set_drop_reason("snort")` + cc:492
                            // `drop_packet(p)` — the ctx-seat drop_stale_packet face.
                            Self::__drop_stale_packet_for_test(
                                p,
                                unsafe { &mut *active },
                                None, // tracer leg: cold no-op (DEVIATION 3)
                            );
                        }
                        return true;
                    } else {
                        // ground cc:524-525 `if (PacketTracer::is_active()) log_stale_packet(p, flow, false);`
                        // cold posture: no tracer, so this leg is a no-op.
                    }
                }
            }

            // ground cc:529 `flow = stale_flow_cleanup(cache, flow, p);`
            flow = self.stale_flow_cleanup(flow, p);
        }

        // ground cc:532-533 `bool new_ha_flow = false; if ( !flow )`
        let mut new_ha_flow = false;
        if flow.is_null() {
            // ground cc:535 `flow = HighAvailabilityManager::import(*p, key);`
            // DEVIATION 1: cold HA import seam -> None (ha.cc:995-996 returns nullptr when !ha).
            let imported = crate::flow::ha::HighAvailabilityManager::import_seam(p, &key);

            if !imported.is_null() {
                // ground cc:537-538 `if ( flow ) new_ha_flow = true;`
                flow = imported;
                new_ha_flow = true;
            } else {
                // ground cc:541-542 `if ( !want_flow(type, p) ) return true;`
                // SAFETY: want_flow derefs p->ptrs; caller guarantees p is a live packet.
                if !unsafe { Self::want_flow(type_, p, true) } {
                    return true;
                }

                // ground cc:544 `flow = cache->allocate(&key);`
                flow = self.cache.allocate(&key);

                // ground cc:546-550 `if ( !flow ) { stream_base_stats.no_flow_alloc_failure++; return true; }`
                if flow.is_null() {
                    crate::stream::base::stream_module::stream_base_stats_inc(|s| s.no_flow_alloc_failure += 1);
                    return true;
                }

                let flow_ref = unsafe { &mut *flow };
                // ground cc:552 `flow->flow_id = p->pkth->flow_id;`
                flow_ref.flow_id = unsafe { (*p.pkth).flow_id };

                // ground cc:553-556
                // `if ( p->is_tcp() and p->ptrs.tcph->is_syn_ack() ) flow->flags.key_is_reversed = !reversed;
                //  else flow->flags.key_is_reversed = reversed;`
                let is_syn_ack = match unsafe { p.ptrs.tcph.as_ref() } {
                    Some(tcph) => tcph.is_syn_ack(),
                    None => false,
                };
                if p.is_tcp() && is_syn_ack {
                    flow_ref.flags.key_is_reversed = !reversed;
                } else {
                    flow_ref.flags.key_is_reversed = reversed;
                }

                // ground cc:558-559 `if ( new_flow ) *new_flow = true;`
                if let Some(nf) = new_flow {
                    *nf = true;
                }
            }
        }

        // ground cc:563-567 `if ( !flow->session ) { flow->init(type); flow->session = get_proto_session[to_utype(type)](flow); }`
        let flow_ref = unsafe { &mut *flow };
        if flow_ref.session.is_null() {
            flow_ref.init(type_);
            // SAFETY: the registry entry was checked non-null at cc:500 for this slot.
            let ctor = self.get_proto_session[slot];
            if let Some(ctor) = ctor {
                flow_ref.session = ctor(flow);
            }
        }

        // ground cc:569 `num_flows += process(flow, p, new_ha_flow);`
        // DEVIATION 2: per-flow process seam -> process_flow (#18a).
        let added = self.process_flow_seam(flow, p, new_ha_flow);
        self.num_flows += added as u64;

        // ground cc:573-574 `if ( is_bidirectional(flow) ) cache->unlink_uni(flow);`
        if Self::is_bidirectional(unsafe { &*flow }) {
            self.cache.unlink_uni(flow);
        }

        // ground cc:576 `return true;`
        true
    }

    /// Ground `flow_control.cc:579-585`:
    /// ```text
    /// static inline void restart_inspection(Flow* flow, Packet* p)
    /// {
    ///     p->disable_inspect = false;
    ///     flow->flags.disable_inspect = false;
    ///     flow->flow_state = Flow::FlowState::SETUP;
    ///     flow->last_verdict = MAX_DAQ_VERDICT;
    /// }
    /// ```
    /// Called at ground cc:647 (inside the per-flow process overload) when an ICMP
    /// packet is disable-inspected on a flow whose reload_id no longer matches the
    /// current SnortConfig reload_id. Rust: inherent `pub` face (matching the
    /// `is_bidirectional`/`is_packet_stale`/`want_flow` siblings) so the future
    /// per-flow process overload (and a twin) can reach it. MAX_DAQ_VERDICT lives in
    /// `packet_io::sfdaq` (DAQ-FLAG ONE-HOME law).
    pub fn restart_inspection(flow: &mut crate::flow::flow::Flow, p: &mut crate::protocols::packet::Packet) {
        p.disable_inspect = false;
        flow.flags.disable_inspect = false;
        flow.flow_state = crate::flow::flow::FlowState::Setup;
        flow.last_verdict = crate::packet_io::sfdaq::MAX_DAQ_VERDICT;
    }

    /// ground: void FlowControl::update_stats(Flow* flow, Packet* p) (flow_control.cc:752-764;
    /// decl flow_control.h:122 `void update_stats(snort::Flow*, snort::Packet*);`). Bumps the
    /// per-flow packet/byte counters on the client or server side of the flow depending on the
    /// packet direction.
    ///
    /// ```text
    /// void FlowControl::update_stats(Flow* flow, Packet* p)
    /// {
    ///     if (p->is_from_client())
    ///     {
    ///         flow->flowstats.client_pkts++;
    ///         flow->flowstats.client_bytes += p->pktlen;
    ///     }
    ///     else
    ///     {
    ///         flow->flowstats.server_pkts++;
    ///         flow->flowstats.server_bytes += p->pktlen;
    ///     }
    /// }
    /// ```
    ///
    /// DEVIATION: ground reads `p->pktlen` — a DIRECT `Packet` member (`packet.h:162
    /// `uint32_t pktlen = 0;` "raw packet data length", set at packet_manager.cc:244 from the
    /// DAQ raw length). The Rust `Packet` carries no dedicated `pktlen` field; it carries
    /// `caplen`/`len` (packet.rs:9-10), both seeded from `data.len()` in `Packet::new`
    /// (packet.rs:322-326). `p.len` is the raw packet data length the Rust port tracks, so it
    /// is the faithful 1:1 seat for ground `pktlen`. Recorded on BOTH wiki pages.
    ///
    /// Called from the per-flow `process` overload (ground cc:700 + cc:727); that overload is a
    /// deferred multi-lever (see `process_flow_seam`), so this face has no production caller yet.
    /// Rust: inherent `pub` face (matching the `restart_inspection`/`is_packet_stale` siblings)
    /// so the future overload and a twin can reach it.
    pub fn update_stats(flow: &mut crate::flow::flow::Flow, p: &crate::protocols::packet::Packet) {
        // ground `p->pktlen` is uint32_t (packet.h:162); flowstats bytes are uint64_t
        // (flow.h:149-150), so ground's `+=` implicitly widens. Rust needs the cast.
        if p.is_from_client() {
            flow.flowstats.client_pkts += 1;
            flow.flowstats.client_bytes += p.len as u64;
        } else {
            flow.flowstats.server_pkts += 1;
            flow.flowstats.server_bytes += p.len as u64;
        }
    }

    /// ground: static void init_roles_ip(const Packet* p, Flow* flow) (flow_control.cc:259-264).
    /// Sets the flow direction to FROM_CLIENT and copies the packet source/dest IPs into the
    /// flow client/server seats. IP and ICMP packets share this face.
    ///
    /// ```text
    /// static void init_roles_ip(const Packet* p, Flow* flow)
    /// {
    ///     flow->ssn_state.direction = FROM_CLIENT;
    ///     flow->client_ip = *p->ptrs.ip_api.get_src();
    ///     flow->server_ip = *p->ptrs.ip_api.get_dst();
    /// }
    /// ```
    ///
    /// DEVIATION: ground dereferences `*p->ptrs.ip_api.get_src()` (a raw `const SfIp*`). The
    /// Rust `IpApi::get_src`/`get_dst` return `Option<&SfIp>` (ip_api.rs:192, :201), so the
    /// copy is guarded — a null address leaves the seat unchanged (ground would UB; the Rust
    /// port keeps the seat at its prior value). Recorded on BOTH wiki pages.
    fn init_roles_ip(p: &crate::protocols::packet::Packet, flow: &mut crate::flow::flow::Flow) {
        flow.ssn_state.direction = crate::flow::flow::FROM_CLIENT as i8;
        if let Some(src) = p.ptrs.ip_api.get_src() {
            flow.client_ip = src.clone();
        }
        if let Some(dst) = p.ptrs.ip_api.get_dst() {
            flow.server_ip = dst.clone();
        }
    }

    /// ground: static void init_roles_udp(const Packet* p, Flow* flow) (flow_control.cc:308-315).
    /// Sets direction FROM_CLIENT and copies src/dst IP + ports into the flow seats.
    ///
    /// ```text
    /// static void init_roles_udp(const Packet* p, Flow* flow)
    /// {
    ///     flow->ssn_state.direction = FROM_CLIENT;
    ///     flow->client_ip = *p->ptrs.ip_api.get_src();
    ///     flow->client_port = p->ptrs.sp;
    ///     flow->server_ip = *p->ptrs.ip_api.get_dst();
    ///     flow->server_port = p->ptrs.dp;
    /// }
    /// ```
    ///
    /// DEVIATION: same `Option<&SfIp>` guard as `init_roles_ip` for the address copies.
    fn init_roles_udp(p: &crate::protocols::packet::Packet, flow: &mut crate::flow::flow::Flow) {
        flow.ssn_state.direction = crate::flow::flow::FROM_CLIENT as i8;
        if let Some(src) = p.ptrs.ip_api.get_src() {
            flow.client_ip = src.clone();
        }
        flow.client_port = p.ptrs.sp;
        if let Some(dst) = p.ptrs.ip_api.get_dst() {
            flow.server_ip = dst.clone();
        }
        flow.server_port = p.ptrs.dp;
    }

    /// ground: static bool init_roles_tcp(const Packet* p, Flow* flow) (flow_control.cc:266-306).
    /// Direction/port assignment for TCP flows. SYN-only -> client is the SYN source; SYN-ACK ->
    /// swapped (client is the SYN-ACK dest); else the larger port is the client. Returns `true`
    /// when the client/server roles were swapped.
    ///
    /// ```text
    /// static bool init_roles_tcp(const Packet* p, Flow* flow)
    /// {
    ///     bool swapped;
    ///     if ( p->ptrs.tcph->is_syn_only() ) { FROM_CLIENT; src/dst; sp->client, dp->server; false }
    ///     else if ( p->ptrs.tcph->is_syn_ack() ) { FROM_SERVER; dst/dp client, src/sp server; true }
    ///     else if (p->ptrs.sp > p->ptrs.dp) { FROM_CLIENT; ...; false }
    ///     else { FROM_SERVER; ...; true }
    ///     return swapped;
    /// }
    /// ```
    ///
    /// DEVIATION: `p->ptrs.tcph` is a raw `*const TCPHdr` (decode_data.rs:115); ground derefs it
    /// unconditionally. The Rust port guards it (`if !tcph.is_null()`) — a null tcph falls to the
    /// port-comparison branches. Same `Option<&SfIp>` guard for the address copies. Recorded on
    /// BOTH wiki pages.
    fn init_roles_tcp(p: &crate::protocols::packet::Packet, flow: &mut crate::flow::flow::Flow) -> bool {
        let tcph = p.ptrs.tcph;
        let is_syn_only = if !tcph.is_null() {
            unsafe { (*tcph).is_syn_only() }
        } else {
            false
        };
        let is_syn_ack = if !tcph.is_null() {
            unsafe { (*tcph).is_syn_ack() }
        } else {
            false
        };
        let sp_gt_dp = p.ptrs.sp > p.ptrs.dp;

        let swapped: bool;
        if is_syn_only || (!is_syn_ack && sp_gt_dp) {
            // client = source side
            flow.ssn_state.direction = crate::flow::flow::FROM_CLIENT as i8;
            if let Some(src) = p.ptrs.ip_api.get_src() {
                flow.client_ip = src.clone();
            }
            flow.client_port = p.ptrs.sp;
            if let Some(dst) = p.ptrs.ip_api.get_dst() {
                flow.server_ip = dst.clone();
            }
            flow.server_port = p.ptrs.dp;
            swapped = false;
        } else {
            // client = dest side (SYN-ACK, or sp <= dp)
            flow.ssn_state.direction = crate::flow::flow::FROM_SERVER as i8;
            if let Some(dst) = p.ptrs.ip_api.get_dst() {
                flow.client_ip = dst.clone();
            }
            flow.client_port = p.ptrs.dp;
            if let Some(src) = p.ptrs.ip_api.get_src() {
                flow.server_ip = src.clone();
            }
            flow.server_port = p.ptrs.sp;
            swapped = true;
        }
        swapped
    }

    /// ground: static bool init_roles_user(const Packet* p, Flow* flow) (flow_control.cc:317-339).
    /// DECODE_C2S set -> client is the source side; else swapped. Returns `true` when swapped.
    /// Used for FILE and USER packet types.
    ///
    /// DEVIATION: ground `DECODE_C2S` is 0x200 (cd_user.rs:73); the Rust `decode_flags` field is
    /// `u32` (decode_data.rs:124), so the test is `decode_flags & 0x200`. Same `Option<&SfIp>`
    /// guard for the address copies.
    fn init_roles_user(p: &crate::protocols::packet::Packet, flow: &mut crate::flow::flow::Flow) -> bool {
        let swapped: bool;
        if p.ptrs.decode_flags & crate::codecs::cd_user::DECODE_C2S as u32 != 0 {
            flow.ssn_state.direction = crate::flow::flow::FROM_CLIENT as i8;
            if let Some(src) = p.ptrs.ip_api.get_src() {
                flow.client_ip = src.clone();
            }
            flow.client_port = p.ptrs.sp;
            if let Some(dst) = p.ptrs.ip_api.get_dst() {
                flow.server_ip = dst.clone();
            }
            flow.server_port = p.ptrs.dp;
            swapped = false;
        } else {
            flow.ssn_state.direction = crate::flow::flow::FROM_SERVER as i8;
            if let Some(dst) = p.ptrs.ip_api.get_dst() {
                flow.client_ip = dst.clone();
            }
            flow.client_port = p.ptrs.dp;
            if let Some(src) = p.ptrs.ip_api.get_src() {
                flow.server_ip = src.clone();
            }
            flow.server_port = p.ptrs.sp;
            swapped = true;
        }
        swapped
    }

    /// ground: static void init_roles(Packet* p, Flow* flow) (flow_control.cc:342-374).
    /// Dispatches to the protocol-specific init_roles face on `flow->pkt_type`, then — if the
    /// roles were swapped — mirrors the ingress/egress interface + group seats.
    ///
    /// ```text
    /// static void init_roles(Packet* p, Flow* flow)
    /// {
    ///     bool swapped = false;
    ///     switch ( flow->pkt_type )
    ///     {
    ///         case PktType::IP:
    ///         case PktType::ICMP:  init_roles_ip(p, flow); break;
    ///         case PktType::TCP:   swapped = init_roles_tcp(p, flow); break;
    ///         case PktType::UDP:   init_roles_udp(p, flow); break;
    ///         case PktType::FILE:
    ///         case PktType::USER:  swapped = init_roles_user(p, flow); break;
    ///         default: break;
    ///     }
    ///     if (swapped)
    ///     {
    ///         flow->client_intf = p->pkth->egress_index;
    ///         flow->server_intf = p->pkth->ingress_index;
    ///         flow->client_group = p->pkth->egress_group;
    ///         flow->server_group = p->pkth->ingress_group;
    ///     }
    /// }
    /// ```
    ///
    /// DEVIATION: the `swapped` mirror reads `p->pkth` (a raw `*const DAQ_PktHdr_t`, packet.rs:49);
    /// ground derefs it unconditionally. The Rust port guards it (`if !pkth.is_null()`) — a null
    /// header leaves the intf/group seats unchanged. Recorded on BOTH wiki pages.
    ///
    /// Called from the SETUP branch of the per-flow `process` overload (cc:724); no
    /// production caller yet. Rust: inherent private faces (matching the ground `static` linkage).
    fn init_roles(p: &crate::protocols::packet::Packet, flow: &mut crate::flow::flow::Flow) {
        use crate::framework::decode_data::PktType;
        let mut swapped = false;
        match flow.pkt_type {
            t if t == PktType::Ip as u8 || t == PktType::Icmp as u8 => {
                Self::init_roles_ip(p, flow);
            }
            t if t == PktType::Tcp as u8 => {
                swapped = Self::init_roles_tcp(p, flow);
            }
            t if t == PktType::Udp as u8 => {
                Self::init_roles_udp(p, flow);
            }
            t if t == PktType::File as u8 || t == PktType::User as u8 => {
                swapped = Self::init_roles_user(p, flow);
            }
            _ => {}
        }

        if swapped {
            let pkth = p.pkth;
            if !pkth.is_null() {
                unsafe {
                    let h = &*pkth;
                    flow.client_intf = h.egress_index;
                    flow.server_intf = h.ingress_index;
                    flow.client_group = h.egress_group;
                    flow.server_group = h.ingress_group;
                }
            }
        }
    }

    /// Test seam: ground `init_roles(Packet*, Flow*)` is file-static (flow_control.cc:342).
    #[doc(hidden)]
    pub fn __init_roles_for_test(p: &crate::protocols::packet::Packet, flow: &mut crate::flow::flow::Flow) {
        Self::init_roles(p, flow);
    }

    /// Per-flow process seam (ground flow_control.cc:569 calls the private
    /// `unsigned process(Flow*, Packet*, bool new_ha_flow)` overload; ground decl
    /// flow_control.h:121 `unsigned process(snort::Flow*, snort::Packet*, bool new_ha_flow);`,
    /// ground body flow_control.cc:635-750).
    ///
    /// DEVIATION: the full body (set_direction, session->precheck/setup, init_roles,
    /// check_expected_flow, update_stats, set_client_initiate, StreamLog::add_tunnel_info,
    /// DataBus::publish, policy IDs, apply_flow_state) is a deferred multi-lever. This seam
    /// is a no-op returning 0, which reproduces the current tree posture where `num_flows`
    /// stays 0 (the struct doc at flow_control.rs:104-110 pins this). The ground returns
    /// 0 on the early-out legs too (cc:650-651 no-3whs drop, cc:657-659 no_proto), so a 0
    /// return is consistent with the cold posture.
    /// ground: cc:635-750 `unsigned FlowControl::process(Flow* flow, Packet* p,
    /// bool new_ha_flow)` — the per-flow overload. Landed as sub-lever #18a.
    ///
    /// ```text
    /// unsigned FlowControl::process(Flow* flow, Packet* p, bool new_ha_flow)
    /// {
    ///     unsigned news = 0;
    ///     flow->previous_ssn_state = flow->ssn_state;
    ///     flow->prev_packet_time = p->pkth->ts;
    ///     p->flow = flow;
    ///     p->disable_inspect = flow->is_inspection_disabled();
    ///     ... (ICMP-reload restart, last_pkt_type, direction, SETUP/INSPECT
    ///     branches, MPLS, apply_flow_state)
    ///     return news;
    /// }
    /// ```
    ///
    /// # Safety
    ///
    /// `flow` and `p` must be non-null (ground derefs both unconditionally);
    /// the port keeps the SAFETY-GUARD null early-return (returns 0).
    fn process_flow(
        &mut self,
        flow: *mut crate::flow::flow::Flow,
        p: *mut crate::protocols::packet::Packet,
        new_ha_flow: bool,
    ) -> u32 {
        if flow.is_null() || p.is_null() {
            // SAFETY-GUARD: ground derefs both unconditionally (cc:639-643).
            return 0;
        }
        let flow = unsafe { &mut *flow };
        let p = unsafe { &mut *p };
        let mut news: u32 = 0;

        // ground cc:639-640: snapshot the pre-packet state + time.
        flow.previous_ssn_state = flow.ssn_state;
        // ground cc:640 `p->pkth->ts` — pkth is a raw pointer in Rust
        // (packet.rs:49); SAFETY-GUARD on null pkth. The Rust DAQ_PktHdr_t
        // carries ts_sec/ts_usec (ips_context.rs:107-108), not a nested ts;
        // TimeVal carries tv_sec/tv_usec (file_lib.rs:182-183).
        let pkth_ts = if p.pkth.is_null() {
            crate::file_api::file_lib::TimeVal::default()
        } else {
            crate::file_api::file_lib::TimeVal {
                tv_sec: unsafe { (*p.pkth).ts_sec },
                tv_usec: unsafe { (*p.pkth).ts_usec },
            }
        };
        flow.prev_packet_time = pkth_ts;

        // ground cc:642: p->flow = flow;
        p.flow = flow;
        // ground cc:643: p->disable_inspect = flow->is_inspection_disabled();
        p.disable_inspect = flow.is_inspection_disabled();

        // ground cc:645-647: the ICMP-reload restart guard.
        // ```text
        // if ( p->disable_inspect and p->type() == PktType::ICMP
        //      and flow->reload_id and SnortConfig::get_reload_id() != flow->reload_id )
        //     restart_inspection(flow, p);
        // ```
        if p.disable_inspect
            && p.r#type() == crate::framework::decode_data::PktType::Icmp
            && flow.reload_id != 0
            && crate::main::snort_configp::SnortConfig::get_reload_id() != flow.reload_id
        {
            Self::restart_inspection(flow, p);
        }

        // ground cc:649: last_pkt_type = p->type(); (the h:130 member)
        self.last_pkt_type = p.r#type();

        // ground cc:652-670: the non-SETUP leg (direction + precheck recheck).
        if flow.flow_state != crate::flow::flow::FlowState::Setup {
            // ground cc:655: flow->set_direction(p);
            flow.set_direction(p);

            // ground cc:658: `if ( flow->flow_state == INSPECT and
            // !flow->session->precheck(p) )`. #18b: the TcpSession::precheck
            // face is landed (tcp_session.rs); it wires the Stream::expired_flow
            // predicate. The cleanup_session_if_expired body (clear_session +
            // TcpHAManager::process_deletion) stays deferred (#18b), so a true
            // expiry only sets SSNFLAG_TIMEDOUT + the STREAM_STATE_CLOSED
            // early-return below — matching ground's observable posture for an
            // expired INSPECT flow.
            if !(*flow).session.is_null()
                && flow.flow_state == crate::flow::flow::FlowState::Inspect
            {
                // ground cc:658: `!flow->session->precheck(p)`
                if !unsafe { (*(*flow).session).precheck(flow, p) } {
                    // ground cc:660-668: the expired-flow recheck leg.
                    // ground cc:661: `if ( !want_flow(flow->pkt_type, p, false) )`
                    // Rust: Flow::pkt_type is u8 (flow.rs:242); want_flow takes
                    // PktType (repr(u8), decode_data.rs:13). Ground's enum only
                    // ever holds valid discriminants; an out-of-range u8 (impossible
                    // in ground-faithful state) maps to None, which want_flow treats
                    // identically to any non-TCP value (cc:404-405 early return true).
                    let pt = if flow.pkt_type == crate::framework::decode_data::PktType::Tcp as u8 {
                        crate::framework::decode_data::PktType::Tcp
                    } else {
                        crate::framework::decode_data::PktType::None
                    };
                    if !unsafe { Self::want_flow(pt, p, false) } {
                        // ground cc:663-664: `if ( flow->flow_state != SETUP )
                        // (void)apply_flow_state(flow, p, false);`
                        if flow.flow_state != crate::flow::flow::FlowState::Setup {
                            self.apply_flow_state(flow, p, false);
                        }
                        // ground cc:666: `flow->session_state |= STREAM_STATE_CLOSED;`
                        flow.session_state |= crate::flow::flow::STREAM_STATE_CLOSED;
                        // ground cc:667: `return 0;  // flow will be deleted`
                        return 0;
                    }
                    // ground cc:670: flow will restart using existing service
                    // (FIXIT-M reuse direction or clear service and use wizard)
                }
            }
        }

        if flow.flow_state != crate::flow::flow::FlowState::Setup {
            // ground cc:675-680: the new_ha_flow leg. DEVIATION (#18b seam):
            // DataBus::publish is not landed; the start_time seed is landed.
            if new_ha_flow {
                if flow.flowstats.start_time.tv_sec == 0 {
                    flow.flowstats.start_time = pkth_ts;
                }
            }

            // ground cc:683-695: the reload-id policy selection.
            let reload_id = crate::main::snort_configp::SnortConfig::get_reload_id();
            if flow.reload_id != reload_id {
                // DEVIATION (#18b seam): the ground derefs the policy RECORDS
                // (get_network_policy()->policy_id); the Rust slot faces
                // (policy.rs:1020-1034) carry slot indices. Cold posture: the
                // records are None -> ground policy_id NSDMI 0 (policy.h:157/225),
                // so the seed is 0. The slot-read legs are recorded as deferred.
                flow.network_policy_id = 0;
                flow.inspection_policy_id = 0;
                flow.ips_policy_id = 0;
            } else {
                // ground cc:693-694: set_inspection_policy / set_ips_policy.
                // DEVIATION (#18b seam): the ground installs the flow's policy
                // IDs; the Rust faces take Option slots. Cold posture: the
                // slots are None. Recorded as deferred.
            }

            // ground cc:697: p->filtering_state = flow->filtering_state;
            p.filtering_state = flow.filtering_state;
            // ground cc:698: StreamLog::add_tunnel_info(*p); — DEVIATION (#18b
            // seam): add_tunnel_info is a deferred no-op (stream_log cluster).
            // ground cc:699: update_stats(flow, p); — LANDED (0e280ab).
            Self::update_stats(flow, p);

            // ground cc:701-707: the retry-event leg. DEVIATION (#18b seam):
            // DataBus::publish is not landed, so the RETRY_PACKET publish is a
            // no-op; the retry_queued clear is landed (it is flow-local state).
            if p.is_retry()
                || (flow.flags.retry_queued && (!p.is_cooked() || p.is_defrag()))
            {
                // ground cc:703-704: RetryPacketEvent + publish — no-op seam.
                // ground cc:705-706: `if ( !retry_event.is_still_pending() )
                // flow->flags.retry_queued = false;` — a fresh event is never
                // still pending, so the clear lands.
                flow.flags.retry_queued = false;
            }
        } else {
            // ground cc:711-737: the SETUP (new-flow) leg.
            // DEVIATION (#18b seam): policy RECORD derefs -> 0 seed (as above).
            flow.network_policy_id = 0;
            if flow.network_policy_id != 0 {
                flow.inspection_policy_id = 0;
                flow.ips_policy_id = 0;
            }
            // ground cc:721: StreamLog::add_tunnel_info(*p); — no-op seam.
            // ground cc:722: flow_log("Session: new snort session\n"); — no-op stub.
            crate::stream::stream_log_impl::flow_log("Session: new snort session\n");
            // ground cc:724: init_roles(p, flow); — LANDED (33bd054).
            Self::init_roles(p, flow);
            // ground cc:727: check_expected_flow(flow, p); — LANDED (9b661e2).
            // NOTE: check_expected_flow takes &mut self in Rust; the ground is
            // a free static. The wrapper caller owns &mut self, so self is
            // available here.
            self.check_expected_flow(flow, p);
            // ground cc:729: update_stats(flow, p); — LANDED.
            Self::update_stats(flow, p);
            // ground cc:731: flow->set_client_initiate(p);
            flow.set_client_initiate(p);
            // ground cc:732: DataBus::publish(FLOW_STATE_SETUP) — no-op seam.

            // ground cc:734-737: the state re-check.
            // ```text
            // if ( flow->flow_state == Flow::FlowState::SETUP ||
            //      (flow->flow_state == Flow::FlowState::INSPECT &&
            //       (!flow->ssn_client || !flow->session->setup(p))) )
            //     flow->set_state(Flow::FlowState::ALLOW);
            // ```
            // DEVIATION (#18b seam): TcpSession::setup is not landed; the
            // session leg degrades to `!ssn_client || true` when a session is
            // present. Cold posture (ssn_client null) -> the SETUP leg already
            // fires via the first disjunct.
            let setup_leg = flow.flow_state == crate::flow::flow::FlowState::Setup
                || (flow.flow_state == crate::flow::flow::FlowState::Inspect
                    && ((*flow).ssn_client.is_null() || {
                        // DEVIATION (#18b): session->setup degrades to true.
                        true
                    }));
            if setup_leg {
                flow.set_state(crate::flow::flow::FlowState::Allow);
            }

            // ground cc:739: ++news;
            news += 1;
            // ground cc:740: flow->flowstats.start_time = p->pkth->ts;
            flow.flowstats.start_time = pkth_ts;
        }

        // ground cc:744-745: the MPLS per-direction leg.
        // ```text
        // if ( p->proto_bits & PROTO_BIT__MPLS )
        //     flow->set_mpls_layer_per_dir(p);
        // ```
        if p.proto_bits & crate::framework::decode_data::PROTO_BIT__MPLS != 0 {
            flow.set_mpls_layer_per_dir(p);
        }

        // ground cc:747: apply_flow_state(flow, p, news != 0); — LANDED (e8a8ed6).
        // NOTE: apply_flow_state is &mut self in Rust (it reaches the ctx seat
        // and disable_all_inlined); self is available here.
        self.apply_flow_state(flow, p, news != 0);

        // ground cc:749: return news;
        news
    }

    /// ground cc:569 seam wrapper — now a thin call into `process_flow`.
    fn process_flow_seam(
        &mut self,
        flow: *mut crate::flow::flow::Flow,
        p: *mut crate::protocols::packet::Packet,
        new_ha_flow: bool,
    ) -> u32 {
        self.process_flow(flow, p, new_ha_flow)
    }

    /// Test seam: ground `process(Flow*, Packet*, bool)` is private
    /// (flow_control.cc:635; flow_control.h:121). House pattern
    /// `__<name>_for_test`.
    #[doc(hidden)]
    pub fn __process_flow_for_test(
        &mut self,
        flow: *mut crate::flow::flow::Flow,
        p: *mut crate::protocols::packet::Packet,
        new_ha_flow: bool,
    ) -> u32 {
        self.process_flow(flow, p, new_ha_flow)
    }

    /// ground: flow_control.h:119-120 `private: bool set_key(snort::FlowKey*, snort::Packet*);`
    /// ground: flow_control.cc:211-251 `bool FlowControl::set_key(FlowKey* key, Packet* p)`
    ///
    /// Populates `key` from the packet's decoded state and returns the `reversed`
    /// flag (ground cc:250 `return reversed;`). DEVIATIONS (each pinned below):
    ///
    /// 1. NULL GUARD — ground cc:213/232-243 dereferences `key`/`p` with no check;
    ///    the Rust port refuses NULL `key`/`p`, NULL `p.context`/`conf`, NULL
    ///    `p.pkth`, and missing `get_src()`/`get_dst()` (mirrors the reference
    ///    port's guards at stream_impl.rs:1443/1422-1432/1460).
    ///
    /// 2. CONF SOURCE — ground cc:232/237/242 reads `p->context->conf`
    ///    (ips_context.h:151 `const SnortConfig* conf = nullptr;`). The Rust
    ///    `IpsContext::conf` is a raw `*const SnortConfig` (ips_context.rs:225).
    ///    This port dereferences `p.context->conf` when both are non-NULL; a
    ///    NULL `p.context` or NULL `conf` returns `false` (SAFETY-GUARD: ground
    ///    would dereference NULL; the reference port instead falls back to the
    ///    global `SnortConfig::get_conf()` seat, stream_impl.rs:1422-1432 — the
    ///    per-packet context is authoritative per the ground, so the port does
    ///    NOT fall back here).
    ///
    /// 3. PktType — ground cc:216 `PktType type = p->type()`
    ///    (packet.h:255-257 `return ptrs.get_pkt_type();`). The Rust `Packet`
    ///    has no `type()` accessor, so this reads `p.ptrs.get_pkt_type()`
    ///    directly (the reference port does the same, stream_impl.rs:1462).
    ///
    /// 4. DECODE_FRAG WIDTH — ground cc:230 tests `p->ptrs.decode_flags & DECODE_FRAG`
    ///    where both are 64-bit. The Rust `DecodeData::decode_flags` is `u32`
    ///    (decode_data.rs:124) while `DECODE_FRAG` is `u64` (cd_frag.rs:80,
    ///    value 0x0040 — matches ground decode_data.h:141). `0x0040` fits in
    ///    `u32`, so the test is `decode_flags & (DECODE_FRAG as u32) != 0` —
    ///    no semantic change.
    ///
    /// 5. ICMP LEG — ground cc:237 substitutes `p->ptrs.icmph->type` for the
    ///    client port. The Rust `DecodeData::icmph` is `*const ICMPHdr`
    ///    (decode_data.rs:121); `ICMPHdr::type_` is `u8` (icmp4.rs:61). A NULL
    ///    `icmph` falls back to `p.ptrs.sp` (the ground would crash; the Rust
    ///    port degrades safely — a declared deviation).
    ///
    /// 6. IP LEG — ground cc:242 uses `p->ptrs.sp` / `p->ptrs.dp`
    ///    (decode_data.h:139-140). The Rust `sp`/`dp` are `u16`
    ///    (decode_data.rs:122-123) — no cast needed.
    ///
    /// 7. `ip_api.id()` — ground cc:233 `ip_api.id()` returns `uint32_t`
    ///    (ip.cc:176-190). The Rust `IpApi::id()` returns `u32`
    ///    (ip_api.rs:306) — width matches.
    fn set_key(&mut self, key: *mut crate::flow::flow_key::FlowKey, p: *mut crate::protocols::packet::Packet) -> bool {
        // SAFETY: `key` and `p` are dereferenced only after the NULL guard below.
        if key.is_null() || p.is_null() {
            return false;
        }
        let p = unsafe { &mut *p };
        let key_ref = unsafe { &mut *key };

        // ground cc:216: PktType type = p->type(); (packet.h:255-257)
        // DEVIATION 3: Rust Packet has no type() accessor; read ptrs.get_pkt_type().
        let pkt_type = p.ptrs.get_pkt_type();
        // ground cc:217: IpProtocol ip_proto = p->get_ip_proto_next();
        let ip_proto = p.get_ip_proto_next();

        // ground cc:220-223: vlanId = (proto_bits & PROTO_BIT__VLAN) ? get_vlan_layer(p)->vid() : 0
        // ground vlan.h:40-41: vid() = ntohs(vth_pri_cfi_vlan) & 0x0FFF
        // DEVIATION: Rust get_vlan_layer returns raw layer bytes (Option<*const u8>).
        let vlan_id: u16 = if p.proto_bits & crate::framework::decode_data::PROTO_BIT__VLAN != 0 {
            match p.get_vlan_layer() {
                Some(lyr) => {
                    // SAFETY: `lyr` is a valid layer pointer returned by get_vlan_layer.
                    let pri_cfi_vlan = unsafe { (lyr as *const u16).read_unaligned() };
                    u16::from_be(pri_cfi_vlan) & 0x0FFF
                }
                None => 0,
            }
        } else {
            0
        };

        // ground cc:225-228: mplsId = (proto_bits & PROTO_BIT__MPLS) ? p->ptrs.mplsHdr.label : 0
        // ground mpls.h:31: uint32_t label; Rust cd_mpls.rs:216: pub label: u32
        let mpls_id: u32 = if p.proto_bits & crate::framework::decode_data::PROTO_BIT__MPLS != 0 {
            p.ptrs.mpls_hdr.label
        } else {
            0
        };

        // ground cc:213: const ip::IpApi& ip_api = p->ptrs.ip_api;
        // ground cc:232/237/242: ip_api.get_src() / ip_api.get_dst() return Option<&SfIp>
        let (src, dst) = match (p.ptrs.ip_api.get_src(), p.ptrs.ip_api.get_dst()) {
            (Some(s), Some(d)) => (s, d),
            _ => return false, // DEVIATION 1: ground has no guard; refuse invalid packet
        };

        // DEVIATION 2: conf source — p.context->conf when non-NULL, else global seat.
        // ground ips_context.h:151: const SnortConfig* conf = nullptr;
        let conf_ptr: *const std::ffi::c_void = if !p.context.is_null() {
            let ctx = unsafe { &*p.context };
            if !ctx.conf.is_null() {
                ctx.conf as *const std::ffi::c_void
            } else {
                // conf is NULL — fall back to the global seat (see reference port)
                return false;
            }
        } else {
            return false;
        };

        // ground cc:230: if ( (p->ptrs.decode_flags & DECODE_FRAG) )
        // DEVIATION 4: decode_flags is u32; DECODE_FRAG is u64 — cast the const.
        if p.ptrs.decode_flags & (crate::codecs::cd_frag::DECODE_FRAG as u32) != 0 {
            // ground cc:232-233: key->init(conf, type, ip_proto, get_src(), get_dst(), id(), vlanId, mplsId, *p->pkth)
            if p.pkth.is_null() {
                return false;
            }
            let pkt_hdr = unsafe { &*p.pkth };
            // SAFETY: `src`/`dst` are valid &SfIp from get_src()/get_dst().
            return key_ref.init_fragment_from_pkthdr(
                conf_ptr,
                pkt_type as u8,
                ip_proto,
                src as *const crate::sfip::sf_ip::SfIp,
                dst as *const crate::sfip::sf_ip::SfIp,
                // SAFETY: `ip_api` points at a live decoded IP header (the FRAG
                // leg only; `IpApi::id` is `unsafe fn` — ip_api.rs:306).
                unsafe { p.ptrs.ip_api.id() },
                vlan_id,
                mpls_id,
                pkt_hdr,
            );
        } else if pkt_type == crate::framework::decode_data::PktType::Icmp {
            // ground cc:235-238: ICMP leg substitutes icmph->type for the client port
            // ground icmp4.h: icmph->type; Rust icmp4.rs:61: pub type_: u8
            // DEVIATION 5: NULL icmph falls back to sp (ground would crash)
            let client_port: u16 = if !p.ptrs.icmph.is_null() {
                // SAFETY: `icmph` is non-NULL here.
                let hdr = unsafe { &*p.ptrs.icmph };
                hdr.type_ as u16
            } else {
                p.ptrs.sp
            };
            if p.pkth.is_null() {
                return false;
            }
            let pkt_hdr = unsafe { &*p.pkth };
            // ground cc:237-238: key->init(conf, type, ip_proto, get_src(), icmph->type, get_dst(), 0, vlanId, mplsId, *p->pkth)
            return key_ref.init_from_pkthdr(
                conf_ptr,
                pkt_type as u8,
                ip_proto,
                src as *const crate::sfip::sf_ip::SfIp,
                client_port,
                dst as *const crate::sfip::sf_ip::SfIp,
                0, // ground cc:238: the ICMP leg passes 0 for the server port
                vlan_id,
                mpls_id,
                pkt_hdr,
            );
        } else {
            // ground cc:240-243: key->init(conf, type, ip_proto, get_src(), sp, get_dst(), dp, vlanId, mplsId, *p->pkth)
            if p.pkth.is_null() {
                return false;
            }
            let pkt_hdr = unsafe { &*p.pkth };
            // SAFETY: `src`/`dst` are valid &SfIp from get_src()/get_dst().
            return key_ref.init_from_pkthdr(
                conf_ptr,
                pkt_type as u8,
                ip_proto,
                src as *const crate::sfip::sf_ip::SfIp,
                p.ptrs.sp,
                dst as *const crate::sfip::sf_ip::SfIp,
                p.ptrs.dp,
                vlan_id,
                mpls_id,
                pkt_hdr,
            );
        }
    }

    /// ground: flow_control.cc:253-257 `static bool is_bidirectional(const Flow* flow)`
    ///
    /// True when the flow has been seen in BOTH directions:
    /// `(flow->ssn_state.session_flags & (SSNFLAG_SEEN_CLIENT | SSNFLAG_SEEN_SERVER))
    ///  == (SSNFLAG_SEEN_CLIENT | SSNFLAG_SEEN_SERVER)`.
    /// Ground constants: SSNFLAG_SEEN_CLIENT 0x01 (flow.h:53), SSNFLAG_SEEN_SERVER
    /// 0x02 (flow.h:55). Rust seats: flow.rs:103/106, LwState::session_flags
    /// (flow.rs:38, ground flow.h `uint32_t session_flags`).
    ///
    /// DEVIATION: ground is a file-local `static` free function; the Rust port
    /// makes it an associated fn on FlowControl (the process body will call it as
    /// `Self::is_bidirectional`). No semantic change — it reads only the flow.
    pub fn is_bidirectional(flow: &crate::flow::flow::Flow) -> bool {
        const BIDIR: u32 =
            crate::flow::flow::SSNFLAG_SEEN_CLIENT | crate::flow::flow::SSNFLAG_SEEN_SERVER;
        (flow.ssn_state.session_flags & BIDIR) == BIDIR
    }

    /// ground: flow_control.cc:481-484 `static inline bool is_packet_stale(const
    /// Flow* flow, const Packet* p)` — `return timercmp(&flow->prev_packet_time,
    /// &p->pkth->ts, >);`. A packet is stale when its timestamp is EARLIER than
    /// the flow's last-seen packet timestamp (out-of-order / retransmit-behind).
    ///
    /// Rust seat: `timercmp_gt` (main/analyzer_command.rs:309, the sys/time
    /// `timercmp(a,b,>)` macro face, `Timeval = (i64, i64)` per analyzer.rs:127).
    /// The two operands convert to the `(tv_sec, tv_usec)` tuple:
    /// - `flow->prev_packet_time` — `file_api::file_lib::TimeVal`
    ///   (`flow.rs:363`, ground flow.h:545 `struct timeval prev_packet_time`).
    /// - `p->pkth->ts` — `DAQ_PktHdr_t { ts_sec, ts_usec }`
    ///   (`detection/ips_context.rs:107-108`, libdaq `daq_common.h:134-148`).
    ///
    /// DEVIATION: ground passes the two `struct timeval*` to the `timercmp`
    /// macro; the Rust port destructures each into its `(sec, usec)` tuple and
    /// calls `timercmp_gt`. Same comparison, no pointer dance. `p.pkth` is a
    /// raw pointer (ground `packet.h:160`); the caller guarantees non-null.
    pub fn is_packet_stale(flow: &crate::flow::flow::Flow, p: &crate::protocols::packet::Packet) -> bool {
        let prev = (flow.prev_packet_time.tv_sec, flow.prev_packet_time.tv_usec);
        let cur = unsafe {
            let pkth = &*p.pkth;
            (pkth.ts_sec, pkth.ts_usec)
        };
        crate::main::analyzer_command::timercmp_gt(prev, cur)
    }

    /// ground: flow_control.cc:467-479 `static void log_stale_packet(snort::Packet *p,
    /// snort::Flow *flow, bool drop_packet)`. Renders the packet and flow
    /// timestamps via `ts_print` into `TIMEBUF_SIZE` buffers, then emits the
    /// drop/disabled notice through `flow_log`.
    ///
    /// Rust seats:
    /// - `ts_print` (utils/util.rs:86) — `&TimeCfg`, `(tv_sec: i64, tv_usec: u32)`
    ///   -> `String`. `TimeCfg::default()` is the all-zero C-default shim
    ///   (thiszone=0, utc off, year off — util.rs:61-67).
    /// - `flow_log` (stream/stream_log_impl.rs:88) — the house's declared
    ///   no-op tracer/DAQ sink (DEVIATION row 17z); it takes one `&str`.
    ///
    /// DEVIATIONS:
    /// 1. ground `ts_print(const struct timeval*, char buf[TIMEBUF_SIZE])` writes
    ///    into a caller buffer; the Rust `ts_print` returns an owned `String`
    ///    (no buffer, no `TIMEBUF_SIZE` copy). Same formatted output.
    /// 2. ground `flow_log(fmt, ...)` is variadic; the Rust `flow_log(&str)` is
    ///    the pre-formatted single string the house already lands (flow_cache.rs:374).
    ///    The `%s` timestamp substitutions are done here with `format!`.
    /// 3. `p->pkth->ts.usec` is `i64` in the Rust `DAQ_PktHdr_t`
    ///    (`detection/ips_context.rs:108`); `ts_print` wants `u32`, so it is cast.
    ///
    /// `p.pkth` is a raw pointer (ground `packet.h:160`); the caller guarantees non-null.
    fn log_stale_packet(p: &crate::protocols::packet::Packet, flow: &crate::flow::flow::Flow, drop_packet: bool) {
        let cfg = crate::utils::util::TimeCfg::default();
        let ts_pkt = unsafe {
            let pkth = &*p.pkth;
            crate::utils::util::ts_print(&cfg, pkth.ts_sec, pkth.ts_usec as u32)
        };
        let ts_flow = crate::utils::util::ts_print(&cfg, flow.prev_packet_time.tv_sec, flow.prev_packet_time.tv_usec as u32);

        if drop_packet {
            crate::stream::stream_log_impl::flow_log(&format!(
                "Flow: Dropping stale packet. current packet ts: {ts_pkt} < previous packet ts: {ts_flow}.\n"
            ));
        } else {
            crate::stream::stream_log_impl::flow_log(&format!(
                "Flow: Detected stale packet, dropping disabled. current packet ts: {ts_pkt} < previous packet ts: {ts_flow}.\n"
            ));
        }
    }

    /// ground: flow_control.cc:185-205 `Flow* FlowControl::stale_flow_cleanup(
    /// FlowCache* cache, Flow* flow, Packet* p)`. If the packet carries the
    /// `DAQ_PKT_FLAG_NEW_FLOW` flag it was the first of a new flow that never
    /// finished init, so the half-built session is released (PruneReason::STALE)
    /// and both `flow` and `p->flow` are nulled. Returns the (possibly cleared)
    /// flow pointer.
    ///
    /// Rust seats:
    /// - `DAQ_PKT_FLAG_NEW_FLOW` (packet_io/sfdaq.rs:143, daq_common.h:126, 0x1000).
    /// - `FlowCache::release` (flow_cache.rs:427) with `PruneReason::Stale`
    ///   (prune_stats.rs:30) and the ground default `do_cleanup = true`
    ///   (flow_cache.h:77).
    ///
    /// DEVIATIONS:
    /// 1. ground wraps the release in `ActiveSuspendContext act_susp(Active::
    ///    ASP_TIMEOUT)` + `PacketTracerSuspend pt_susp`. The Rust port is a no-op
    ///    (house pattern — the RAII guards are un-landed; see flow_cache.rs:494).
    /// 2. ground calls `cache->release(flow, PruneReason::STALE)` (2-arg); the
    ///    Rust seat takes an explicit `do_cleanup`, defaulted to the ground
    ///    header's `= true` (flow_cache.h:77).
    ///
    /// `cache` is borrowed from `self`; `flow`/`p` are raw (ground pointer
    /// semantics — `flow` may be null on entry, `p` is non-null).
    pub fn stale_flow_cleanup(
        &mut self,
        flow: *mut crate::flow::flow::Flow,
        p: *mut crate::protocols::packet::Packet,
    ) -> *mut crate::flow::flow::Flow {
        // ground: if ( p->pkth->flags & DAQ_PKT_FLAG_NEW_FLOW )
        let new_flow = unsafe {
            let pkth = &*(*p).pkth;
            pkth.flags & crate::packet_io::sfdaq::DAQ_PKT_FLAG_NEW_FLOW != 0
        };
        if new_flow {
            crate::stream::stream_log_impl::flow_log(
                "Session: deleting snort session, reason: stale and not cleaned \n",
            );

            // ground: ActiveSuspendContext act_susp(Active::ASP_TIMEOUT);
            //         PacketTracerSuspend pt_susp;  // DEVIATION: RAII no-op.

            // ground: if ( cache->release(flow, PruneReason::STALE) )
            if self.cache.release(flow, crate::flow::prune_stats::PruneReason::Stale, true) {
                // ground: flow = nullptr; p->flow = nullptr;
                unsafe {
                    (*p).flow = std::ptr::null_mut();
                }
                return std::ptr::null_mut();
            }
        }
        flow
    }

    /// Find flow (h :67 `snort::Flow* find_flow(const snort::FlowKey*)`)
    /// ground: cc:119-120 `Flow* FlowControl::find_flow(const FlowKey* key) { return cache->find(key); }`
    pub fn find_flow(&mut self, key: *const crate::flow::flow_key::FlowKey) -> *mut crate::flow::flow::Flow {
        if key.is_null() {
            return std::ptr::null_mut();
        }
        self.cache.find(unsafe { &*key })
    }

    /// Test-only hook to drive the private `set_key` from the twin
    /// (ground flow_control.h:119-120 `private: bool set_key(...)`).
    #[doc(hidden)]
    pub fn __set_key_for_test(
        &mut self,
        key: *mut crate::flow::flow_key::FlowKey,
        p: *mut crate::protocols::packet::Packet,
    ) -> bool {
        self.set_key(key, p)
    }

    #[doc(hidden)]
    pub fn __log_stale_packet_for_test(
        p: *mut crate::protocols::packet::Packet,
        flow: *mut crate::flow::flow::Flow,
        drop_packet: bool,
    ) {
        // SAFETY: the twin guarantees non-null, properly-aligned packet/flow.
        Self::log_stale_packet(unsafe { &*p }, unsafe { &*flow }, drop_packet)
    }

    /// ground: flow_control.cc:486-495 `static void drop_stale_packet(
    /// snort::Packet *p, snort::Flow *flow)`. The stale-packet verdict:
    /// stamp the drop reason, drive the active drop through the ActiveCtx
    /// bundle, disable inspection, and (tracer-armed) log the drop.
    ///
    /// ```text
    /// flow_control.cc:486-495
    /// static void drop_stale_packet(snort::Packet *p, snort::Flow *flow)
    /// {
    ///     // This is a stale packet, ignore it.
    ///     p->active->set_drop_reason("snort");
    ///     p->active->drop_packet(p);
    ///     p->disable_inspect = true;
    ///     if ( PacketTracer::is_active() )
    ///         log_stale_packet(p, flow, true);
    /// }
    /// ```
    ///
    /// Rust seats:
    /// - `crate::flow::active_ctx::drop_stale_packet_active` — the ctx
    ///   assembly (the thread-local CtxSeat; the production counterpart
    ///   of the twin's `cx()` builder, tests/act_parity_test.rs :679).
    ///   The cc :490-:491 `p->active->...` legs ride the ctx world + the
    ///   caller's Active instance (active.cc:766-772 / :1050-1054).
    /// - `PacketFace` (flow/active_ctx.rs) — the production
    ///   `ActivePacketFace` over the borrowed `Packet`.
    /// - `SnortConfig` now impls `ActiveConfigReadFace`
    ///   (main/snort_configp.rs) — the cc `p->context->conf` read face
    ///   rides `p.context->conf`.
    ///
    /// DEVIATIONS:
    /// 1. GROUND'S `p->active` BACK-POINTER. Ground cc :490-:491 derefs
    ///    `p->active` (packet.h:151, null-NSDMI). The Rust port takes the
    ///    `active: &mut Active` argument EXPLICITLY — the caller (the
    ///    stale branch of `process`) supplies the packet's active
    ///    instance; a null `p.active` would crash ground, the port
    ///    refuses the null packet/active legs (SAFETY-GUARD, the
    ///    set_key deviation-1 family).
    /// 2. TRACER LEG. Ground `PacketTracer::is_active()` is a C static
    ///    (packet_tracer.h:73); the Rust tracer is a caller-owned
    ///    INSTANCE (packet_tracer.rs SINGLETON LAW :12-:32 — no
    ///    thread_local, no static mut). With no tracer seat threaded
    ///    through the flow-control path, the `pt: Option<&PacketTrace>`
    ///    argument carries it; `None` = the C no-tracer face (the
    ///    `is_active()` ternary false leg — the log never fires).
    /// 3. The `flow` argument is carried for parity + the tracer-log
    ///    leg only; the drop legs (cc :490-:491) never read it.
    ///
    /// `p` is a raw pointer (ground pointer semantics); the caller
    /// guarantees non-null `p`, `p.pkth`, `p.context` and `p.context->conf`.
    pub fn drop_stale_packet(
        p: *mut crate::protocols::packet::Packet,
        active: &mut crate::packet_io::active::Active,
        pt: Option<&crate::packet_io::packet_tracer::PacketTrace>,
    ) {
        // SAFETY: the caller guarantees `p` non-null (ground cc :490-:491
        // would crash on null); `p.pkth`/`p.context`/`p.context->conf`
        // non-null is the decode-path contract (set_key deviation-1 family).
        if p.is_null() {
            return;
        }
        let p = unsafe { &mut *p };

        // ground cc :488 `p->context->conf` — the config read face.
        let conf: &crate::main::snort_configp::SnortConfig = match unsafe { p.context.as_ref() } {
            Some(ctx) if !ctx.conf.is_null() => unsafe { &*ctx.conf },
            _ => return, // SAFETY-GUARD: ground would deref null; refuse.
        };

        // The production packet face (flow/active_ctx.rs PacketFace).
        let mut face = crate::flow::active_ctx::PacketFace::new(p);

        // ground cc :490-:491 — set_drop_reason("snort") + drop_packet(p)
        // (active.cc:1050-1054 / :766-772), through the ctx seat. The
        // caller-supplied `active` is the C `p->active` back-pointer
        // (DEVIATION 1: explicit arg, ground derefs p->active).
        crate::flow::active_ctx::drop_stale_packet_active(conf, active, &mut face);

        // ground cc :493 `p->disable_inspect = true;`
        p.disable_inspect = true;

        // ground cc :494-:495 `if ( PacketTracer::is_active() )
        // log_stale_packet(p, flow, true);` — DEVIATION 2: the tracer
        // leg rides the explicit `pt` argument (None = the C no-tracer
        // face; the log never fires). The flow arg is the caller's
        // (DEVIATION 3: parity only; the drop legs never read it).
        let tracer_active = pt.is_some_and(|t| t.is_active());
        if tracer_active {
            // SAFETY: the twin guarantees a non-null, properly-aligned
            // flow when the tracer arm is driven (the cc :495 call site).
            let flow = unsafe { &*p.flow };
            Self::log_stale_packet(p, flow, true);
        }
    }

    /// Test-only hook to drive `drop_stale_packet` from the twin
    /// (ground flow_control.cc:486 `static` — file-private, so the twin
    /// rides the seam, the __set_key_for_test precedent).
    #[doc(hidden)]
    pub fn __drop_stale_packet_for_test(
        p: *mut crate::protocols::packet::Packet,
        active: &mut crate::packet_io::active::Active,
        pt: Option<&crate::packet_io::packet_tracer::PacketTrace>,
    ) {
        // SAFETY: the twin guarantees non-null p/pkth/context/conf.
        Self::drop_stale_packet(p, active, pt)
    }

    /// ground: flow_control.cc:402-464 `static bool want_flow(PktType type,
    /// Packet* p, bool count_stats = true)`.
    ///
    /// ```text
    /// static bool want_flow(PktType type, Packet* p, bool count_stats = true)
    /// {
    ///     if ( type != PktType::TCP )
    ///         return true;
    ///     if ( p->is_retry() ) { ... return false; }
    ///     if ( p->ptrs.tcph->is_rst() ) { ... return false; }
    ///     if ( p->ptrs.tcph->is_syn_only() ) { ... return true; }
    ///     if ( p->ptrs.tcph->is_syn_ack() or p->dsize ) { ... return allowed; }
    ///     p->packet_flags |= PKT_FROM_CLIENT;
    ///     ... return false;
    /// }
    /// ```
    ///
    /// `want_flow` decides whether a packet WITHOUT a flow should start a new
    /// one (TCP only). The ground is `static` (file-private), so the twin
    /// rides the `__<name>_for_test` seam (the `__drop_stale_packet_for_test`
    /// precedent). `p` is a raw pointer (ground pointer semantics); the caller
    /// guarantees non-null `p`, `p.ptrs.tcph`, `p.context` and `p.context->conf`.
    ///
    /// # Safety
    /// `p` must be non-null with non-null `ptrs.tcph` (ground derefs it
    /// unguarded at cc:419/:431/:444), non-null `context`/`context->conf`
    /// (cc:435), and — on the retry leg — non-null `active` (cc:410).
    pub unsafe fn want_flow(
        type_: crate::framework::decode_data::PktType,
        p: *mut crate::protocols::packet::Packet,
        count_stats: bool,
    ) -> bool {
        // ground cc:404-405 `if ( type != PktType::TCP ) return true;`
        if type_ != crate::framework::decode_data::PktType::Tcp {
            return true;
        }

        // SAFETY: caller guarantees non-null p (ground derefs unguarded).
        let p = unsafe { &mut *p };

        // ground cc:407-418 `if ( p->is_retry() ) { ... }` — a retry packet
        // never starts a new flow: drop it, disable inspect, count, return false.
        if p.is_retry() {
            // ground cc:410 `p->active->drop_packet(p);` (force=false, NO set_drop_reason)
            // through the ctx seat (DEVIATION 1: explicit active arg, ground derefs p->active).
            let conf: &crate::main::snort_configp::SnortConfig = match unsafe { p.context.as_ref() } {
                Some(ctx) if !ctx.conf.is_null() => unsafe { &*ctx.conf },
                _ => return false, // SAFETY-GUARD: ground would deref null.
            };
            // Capture the active pointer BEFORE PacketFace::new(p) borrows *p.
            let active_ptr: *mut crate::packet_io::active::Active = p.active;
            let mut face = crate::flow::active_ctx::PacketFace::new(p);
            if let Some(active) = unsafe { active_ptr.as_mut() } {
                crate::flow::active_ctx::want_flow_retry_drop(conf, active, &mut face);
            }
            // ground cc:411 `p->disable_inspect = true;`
            p.disable_inspect = true;
            if count_stats {
                // ground cc:413 flow_log("Flow: packet without flow - retry packets cannot initiate new flows\n");
                crate::stream::stream_log_impl::flow_log(
                    "Flow: packet without flow - retry packets cannot initiate new flows\n",
                );
                // ground cc:414 stream_base_stats.no_flow_retry_packet++;
                crate::stream::base::stream_module::stream_base_stats_inc(|s| s.no_flow_retry_packet += 1);
            }
            // ground cc:415 return false;
            return false;
        }

        // ground cc:419-429 `if ( p->ptrs.tcph->is_rst() ) { ... return false; }`
        // SAFETY: caller guarantees non-null ptrs.tcph (ground derefs unguarded).
        // SAFETY: caller guarantees non-null ptrs.tcph (ground derefs unguarded).
        let tcph = unsafe { &*p.ptrs.tcph };
        if tcph.is_rst() {
            // ground cc:422-425: guessing direction based on ports is misleading.
            if count_stats {
                // ground cc:423 flow_log("Flow: packet without flow - TCP RST packets cannot initiate new flows\n");
                crate::stream::stream_log_impl::flow_log(
                    "Flow: packet without flow - TCP RST packets cannot initiate new flows\n",
                );
                // ground cc:424 stream_base_stats.no_flow_tcp_rst++;
                crate::stream::base::stream_module::stream_base_stats_inc(|s| s.no_flow_tcp_rst += 1);
            }
            // ground cc:426 return false;
            return false;
        }

        // ground cc:431-441 `if ( p->ptrs.tcph->is_syn_only() ) { ... }`
        if tcph.is_syn_only() {
            // ground cc:432-433 `if ( Stream::require_3whs() ) return true;`
            if crate::stream::stream::Stream::require_3whs() {
                return true;
            }
            // ground cc:435-436 `if ( p->context->conf->track_on_syn() ) return true;`
            let track_on_syn = match unsafe { p.context.as_ref() } {
                Some(ctx) if !ctx.conf.is_null() => unsafe { (*ctx.conf).track_on_syn() },
                _ => false, // SAFETY-GUARD: ground would deref null.
            };
            if track_on_syn {
                return true;
            }
            // ground cc:438-439 `if ( p->ptrs.decode_flags & (DECODE_TCP_MSS | DECODE_TCP_TS | DECODE_TCP_WS) ) return true;`
            if p.ptrs.decode_flags
                & (crate::framework::decode_data::DECODE_TCP_MSS
                    | crate::framework::decode_data::DECODE_TCP_TS
                    | crate::framework::decode_data::DECODE_TCP_WS)
                != 0
            {
                return true;
            }
        }

        // ground cc:444-455 `if ( p->ptrs.tcph->is_syn_ack() or p->dsize ) { ... }`
        if tcph.is_syn_ack() || p.dsize != 0 {
            // ground cc:445 `bool allowed = Stream::midstream_allowed(p, true);`
            // (alert=true — the midstream-reject alert leg IS reachable here).
            let allowed = unsafe {
                crate::stream::stream::Stream::midstream_allowed(
                    p as *const crate::protocols::packet::Packet,
                    true,
                )
            };
            if !allowed && count_stats {
                // ground cc:447-449 flow_log(... SYN_ACK=%d, dsize=%u ...);
                crate::stream::stream_log_impl::flow_log(
                    "Flow: packet without flow - midstream pickup rejected: SYN_ACK, dsize, require_3whs timeout exceeded\n",
                );
                // ground cc:450 stream_base_stats.no_flow_midstream_reject++;
                crate::stream::base::stream_module::stream_base_stats_inc(|s| s.no_flow_midstream_reject += 1);
            }
            // ground cc:452 return allowed;
            return allowed;
        }

        // ground cc:457 `p->packet_flags |= PKT_FROM_CLIENT;`
        p.packet_flags |= crate::protocols::packet::PKT_FROM_CLIENT;

        if count_stats {
            // ground cc:460-461 flow_log(... require_3whs=%d ...);
            crate::stream::stream_log_impl::flow_log(
                "Flow: packet without flow - TCP packet without SYN options/SYN-ACK/data, require_3whs\n",
            );
            // ground cc:462 stream_base_stats.no_flow_unwanted++;
            crate::stream::base::stream_module::stream_base_stats_inc(|s| s.no_flow_unwanted += 1);
        }

        // ground cc:464 return false;
        false
    }

    /// Find flow either tunnel state (h :68 `snort::Flow* find_flow_either_tunnel_state(const snort::FlowKey&)`)
    /// ground: cc:122-133 — assert not tunnel_encapsulated; try the bare key, then
    /// fall back to the tunneled variant of the same tuple.
    pub fn find_flow_either_tunnel_state(&mut self, key: *const crate::flow::flow_key::FlowKey) -> *mut crate::flow::flow::Flow {
        if key.is_null() {
            return std::ptr::null_mut();
        }
        let key = unsafe { &*key };
        debug_assert!(!key.flags.tunnel_encapsulated);

        let flow = self.cache.find(key);
        if !flow.is_null() {
            return flow;
        }

        // ground cc:129-132: tuple-only metadata cannot disambiguate when both
        // variants exist; keep the bare-flow preference, use the tunneled key on a miss.
        let mut tunneled_key = key.clone();
        tunneled_key.flags.tunnel_encapsulated = true;
        self.cache.find(&tunneled_key)
    }

    /// New flow (h :69 `snort::Flow* new_flow(const snort::FlowKey*)`)
    /// ground: cc:135-136 `Flow* FlowControl::new_flow(const FlowKey* key) { return cache->allocate(key); }`
    pub fn new_flow(&mut self, key: *const crate::flow::flow_key::FlowKey) -> *mut crate::flow::flow::Flow {
        if key.is_null() {
            return std::ptr::null_mut();
        }
        self.cache.allocate(unsafe { &*key })
    }

    /// Unlink uni (h :70 `void unlink_uni(snort::Flow*)`)
    /// ground: cc:138-139 `void FlowControl::unlink_uni(Flow* flow) { cache->unlink_uni(flow); }`
    pub fn unlink_uni(&mut self, flow: *mut crate::flow::flow::Flow) {
        self.cache.unlink_uni(flow);
    }

    /// Relink uni (h :71 `void relink_uni(snort::Flow*)`)
    /// ground: cc:141-142 `void FlowControl::relink_uni(Flow* flow) { cache->relink_uni(flow); }`
    pub fn relink_uni(&mut self, flow: *mut crate::flow::flow::Flow) {
        self.cache.relink_uni(flow);
    }

    /// Move a flow to the allowlist cache (h :78 `bool move_to_allowlist(snort::Flow*)`)
    /// ground: cc:150-156 — preserve only TCP/UDP flows (they carry appid info
    /// needed at the EOF event); delegate to `FlowCache::move_to_allowlist`.
    pub fn move_to_allowlist(&mut self, f: *mut crate::flow::flow::Flow) -> bool {
        let pkt_type = unsafe { (*f).key.pkt_type };
        // ground cc:153: if (f->key->pkt_type != PktType::TCP and != UDP) return false;
        if pkt_type != crate::framework::decode_data::PktType::Tcp as u8
            && pkt_type != crate::framework::decode_data::PktType::Udp as u8
        {
            return false;
        }
        self.cache.move_to_allowlist(f)
    }

    /// Release flow (h :72 `void release_flow(const snort::FlowKey*)`)
    /// ground: cc:144-148 `if (auto flow = cache->find(key)) cache->release(flow, PruneReason::HA);`
    pub fn release_flow(&mut self, key: &crate::flow::flow_key::FlowKey) {
        let flow = self.cache.find(key);
        if !flow.is_null() {
            self.cache.release(flow, crate::flow::prune_stats::PruneReason::Ha, false);
        }
    }

    /// Release flow with reason (h :73 `void release_flow(snort::Flow*, PruneReason)`)
    /// ground: cc:165-167 `cache->release(flow, reason);`
    pub fn release_flow_with_reason(&mut self, flow: *mut crate::flow::flow::Flow, reason: crate::flow::prune_stats::PruneReason) {
        self.cache.release(flow, reason, false);
    }

    /// Purge flows (h :74 `void purge_flows()`)
    /// ground: cc:168-170 `cache->purge();`
    pub fn purge_flows(&mut self) {
        self.cache.purge();
    }

    /// Prune multiple (h :77 `unsigned prune_multiple(PruneReason, bool do_cleanup)`)
    /// ground: cc:178-179 `unsigned FlowControl::prune_multiple(PruneReason reason, bool do_cleanup) { return cache->prune_multiple(reason, do_cleanup); }`
    pub fn prune_multiple(&mut self, reason: crate::flow::prune_stats::PruneReason, do_cleanup: bool) -> u32 {
        self.cache.prune_multiple(reason, do_cleanup)
    }

    /// Timeout flows (h :75 `void timeout_flows(unsigned int, time_t cur_time)`)
    /// ground: cc:181-182 `cache->timeout(max, cur_time);`
    pub fn timeout_flows(&mut self, max: u32, cur_time: i64) {
        self.cache.timeout(max, cur_time);
    }

    /// ground: cc:171-172 `unsigned FlowControl::delete_flows(unsigned num_to_delete) { return cache->delete_flows(num_to_delete); }`
    pub fn delete_flows(&mut self, num_to_delete: u32) -> u32 {
        self.cache.delete_flows(num_to_delete)
    }

    /// Add expected ignore (h :80-:85 `int add_expected_ignore(...)`)
    /// ground: cc:791-797 delegates to the same `exp_cache->add_flow` with the
    /// C++ default tail args (snort_protocol_id = UNKNOWN_PROTOCOL_ID,
    /// swap_app_direction/expect_multi/bidirectional/expect_persist = false).
    /// DEVIATION: ground returns `exp_cache->add_flow(...)` unguarded (a null
    /// `exp_cache` is UB). Rust returns -1 when `exp_cache` is None (not yet
    /// `init_exp`'d) — a SAFETY GUARD, noted as a deviation.
    pub fn add_expected_ignore(
        &mut self,
        ctrl_pkt: *const crate::protocols::packet::Packet,
        pkt_type: crate::framework::decode_data::PktType,
        ip_proto: crate::framework::codec::IpProtocol,
        src_ip: *const crate::sfip::sf_ip::SfIp,
        src_port: u16,
        dst_ip: *const crate::sfip::sf_ip::SfIp,
        dst_port: u16,
        direction: i32,
        fd: *mut crate::flow::flow_data::FlowData,
    ) -> i32 {
        match self.exp_cache.as_mut() {
            Some(ec) => ec.add_flow(
                ctrl_pkt as *mut crate::protocols::packet::Packet,
                pkt_type as u8,
                ip_proto,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                direction,
                fd,
                crate::target_based::snort_protocols::UNKNOWN_PROTOCOL_ID,
                false,
                false,
                false,
                false,
            ),
            None => -1,
        }
    }

    /// Add expected (h :87-:90 `int add_expected(...)`)
    /// ground: cc:799-806 delegates to `exp_cache->add_flow` with
    /// `SSN_DIR_BOTH` and the supplied tail args. Same null-guard deviation
    /// as add_expected_ignore above.
    pub fn add_expected(
        &mut self,
        ctrl_pkt: *const crate::protocols::packet::Packet,
        pkt_type: crate::framework::decode_data::PktType,
        ip_proto: crate::framework::codec::IpProtocol,
        src_ip: *const crate::sfip::sf_ip::SfIp,
        src_port: u16,
        dst_ip: *const crate::sfip::sf_ip::SfIp,
        dst_port: u16,
        snort_protocol_id: crate::target_based::snort_protocols::SnortProtocolId,
        fd: *mut crate::flow::flow_data::FlowData,
        swap_app_direction: bool,
        expect_multi: bool,
        bidirectional: bool,
        expect_persist: bool,
    ) -> i32 {
        match self.exp_cache.as_mut() {
            Some(ec) => ec.add_flow(
                ctrl_pkt as *mut crate::protocols::packet::Packet,
                pkt_type as u8,
                ip_proto,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                crate::flow::expect_cache::SSN_DIR_BOTH,
                fd,
                snort_protocol_id,
                swap_app_direction,
                expect_multi,
                bidirectional,
                expect_persist,
            ),
            None => -1,
        }
    }

    /// Get flow cache (h :92-93 `FlowCache* get_flow_cache() { return cache; }`)
    /// DEVIATION: ground returns the pointer stored in `FlowCache* cache`
    /// (h:56); Rust holds the cache by value, so this returns a pointer to the
    /// inline field. SAFETY: the caller must keep the owning FlowControl alive
    /// for the lifetime of the returned pointer (ground has the same contract
    /// with its THREAD_LOCAL-owned FlowControl).
    pub fn get_flow_cache(&self) -> *mut crate::flow::flow_cache::FlowCache {
        &self.cache as *const crate::flow::flow_cache::FlowCache as *mut crate::flow::flow_cache::FlowCache
    }

    /// Get exp cache (h :96-:97 `class ExpectCache* get_exp_cache() { return exp_cache; }`)
    /// DEVIATION: ground returns the stored heap `ExpectCache*`; Rust holds the
    /// cache by value in `Option`, so this returns a pointer to the inline
    /// value's `Some` payload, or null when `exp_cache` is None. SAFETY: the
    /// caller must keep the owning FlowControl alive for the lifetime of the
    /// returned pointer (same contract as get_flow_cache above).
    pub fn get_exp_cache(&self) -> *mut crate::flow::expect_cache::ExpectCache {
        match &self.exp_cache {
            Some(ec) => ec as *const crate::flow::expect_cache::ExpectCache
                as *mut crate::flow::expect_cache::ExpectCache,
            None => std::ptr::null_mut(),
        }
    }

    /// Get flows (h :100-101 `PegCount get_flows() { return num_flows; }`)
    /// ground: h:100-101 `{ return num_flows; }` — the separate processed-packet
    /// counter (h:126), not the cache's live flow count. Exact port; the counter
    /// stays 0 because ground's only writer (`num_flows += process(...)` at
    /// cc:569) adds the private process()'s return, which is 0 in the current
    /// tree (cc:635 body). See the `num_flows` field docblock.
    pub fn get_flows(&self) -> u64 {
        self.num_flows
    }

    /// Get allowlist flow count (h :102-103 `PegCount get_allowlist_flow_count() const`)
    /// ground: cc:154 `{ return cache->flows_size(allowlist_lru_index); }`
    pub fn get_allowlist_flow_count(&self) -> u64 {
        self.cache.get_lru_flow_count(crate::flow::flow_cache::ALLOWLIST_LRU_INDEX) as u64
    }

    /// Get excess to allowlist count (h :104; cc:162-163)
    /// ground: `{ return cache->get_excess_to_allowlist_count(); }`
    pub fn get_excess_to_allowlist_count(&self) -> u64 {
        self.cache.get_excess_to_allowlist_count()
    }

    /// Get total prunes (h :105; cc:69-70 `PegCount get_total_prunes() const`)
    /// ground: `{ return cache->get_total_prunes(); }`
    pub fn get_total_prunes(&self) -> u64 {
        self.cache.get_total_prunes()
    }

    /// Get prunes (h :106; cc:73-74 `PegCount get_prunes(PruneReason) const`)
    /// ground: `{ return cache->get_prunes(reason); }`
    pub fn get_prunes(&self, reason: crate::flow::prune_stats::PruneReason) -> u64 {
        self.cache.get_prunes(reason)
    }

    /// Get proto prune count (h :107; cc:77-78 `PegCount get_proto_prune_count(PruneReason, PktType) const`)
    /// ground: `{ return cache->get_proto_prune_count(reason, pkt_type); }`
    pub fn get_proto_prune_count(&self, reason: crate::flow::prune_stats::PruneReason, pkt_type: crate::flow::flow::PktType) -> u64 {
        self.cache.get_proto_prune_count(reason, pkt_type as u8)
    }

    /// Get total deletes (h :108; cc:81-82 `PegCount get_total_deletes() const`)
    /// ground: `{ return cache->get_total_deletes(); }`
    pub fn get_total_deletes(&self) -> u64 {
        self.cache.get_total_deletes()
    }

    /// Get deletes (h :109; cc:85-86 `PegCount get_deletes(FlowDeleteState state) const`)
    /// ground: `{ return cache->get_deletes(state); }`
    pub fn get_deletes(&self, state: crate::flow::prune_stats::FlowDeleteState) -> u64 {
        self.cache.get_deletes(state)
    }

    /// Clear counts (h :110; cc:89-90 `void clear_counts()`)
    /// ground: `{ cache->reset_stats(); }`
    pub fn clear_counts(&mut self) {
        self.cache.reset_stats();
        // ground cc:87 `num_flows = 0;`
        self.num_flows = 0;
    }

    /// Get uni flows (h :112; cc:145-146 `PegCount get_uni_flows() const`)
    /// ground: `{ return cache->uni_flows_size(); }`
    pub fn get_uni_flows(&self) -> u64 {
        self.cache.uni_flows_size() as u64
    }

    /// Get uni ip flows (h :113; cc:148-149 `PegCount get_uni_ip_flows() const`)
    /// ground: `{ return cache->uni_ip_flows_size(); }`
    pub fn get_uni_ip_flows(&self) -> u64 {
        self.cache.uni_ip_flows_size() as u64
    }

    /// Get num flows (h :114 `PegCount get_num_flows() const`)
    /// ground: cc:96-97 `{ return cache->flows_size(); }` — the CACHE's live
    /// flow count, deliberately distinct from get_flows()'s processed-packet
    /// counter (h:100-101 returns `num_flows`). Exact port.
    pub fn get_num_flows(&self) -> u64 {
        self.cache.flows_size() as u64
    }

    /// Get released max flow mem (h :116; cc:99-100 `PegCount get_released_max_flow_mem() const`)
    /// ground: `{ return cache->get_released_max_flow_mem(); }`
    pub fn get_released_max_flow_mem(&self) -> u64 {
        self.cache.get_released_max_flow_mem()
    }

    /// Get released total flow mem (h :117; cc:102-103 `PegCount get_released_total_flow_mem() const`)
    /// ground: `{ return cache->get_released_total_flow_mem(); }`
    pub fn get_released_total_flow_mem(&self) -> u64 {
        self.cache.get_released_total_flow_mem()
    }

    /// Check expected flow (h :76 `void check_expected_flow(snort::Flow*, snort::Packet*)`)
    /// ground: cc:780-789
    ///
    /// ```text
    /// void FlowControl::check_expected_flow(Flow* flow, Packet* p)
    /// {
    ///     bool ignore = exp_cache->check(p, flow);
    ///     if ( ignore )
    ///     {
    ///         flow->ssn_state.ignore_direction = SSN_DIR_BOTH;
    ///         DetectionEngine::disable_all(p);
    ///     }
    /// }
    /// ```
    ///
    /// Called from `process` (cc:727) after a new session is set up. On a hit,
    /// the flow's ignore direction is forced to `SSN_DIR_BOTH` and every
    /// detection rule on the packet is disabled via `DetectionEngine::disable_all`.
    ///
    /// DEVIATIONS:
    ///   - Visibility: ground's `check_expected_flow` is a member declared in
    ///     `flow_control.h:76` (private, no `public:` marker in the method list).
    ///     Rust makes it `pub` because the `process` caller is not yet landed and
    ///     the twin must drive it directly.
    ///   - `exp_cache` null guard: ground dereferences `exp_cache` unconditionally
    ///     (cc:782). Rust guards `None` (not yet `init_exp`'d) and no-ops, matching
    ///     the `add_expected_ignore` / `add_expected` guard family above.
    ///   - `Packet` / `Flow` null guards: ground dereferences both unconditionally
    ///     (a null `p` would fault inside `exp_cache->check`). Rust guards null
    ///     `flow` and null `p` and returns early, per the SAFETY-GUARD precedent.
    ///   - The `DetectionEngine::disable_all(p)` trace leg (cc:396-397
    ///     `debug_logf(detection_trace, ...)`) is COMPILED OUT in ground unless
    ///     `DEBUG_MSGS` is defined (trace_api.h:241-246), so Rust omits it — the
    ///     faithful release-behaviour port (same seam-(k) treatment as
    ///     `de_disable_all`).
    ///   - The `active_rules = NONE` write is inlined here against `p->context`
    ///     (`*mut IpsContext`, packet.rs:20). It is NOT `de_disable_all`, which
    ///     operates on the separate `FpContextSeat` (fp_detect.rs:1453) — a
    ///     different context representation — so there is no ONE-HOME overlap.
    ///     `detection_engine.rs` is md5- and line-count-pinned by the de_ng twin,
    ///     so this face cannot live there.
    pub fn check_expected_flow(&mut self, flow: *mut crate::flow::flow::Flow, p: *mut crate::protocols::packet::Packet) {
        if flow.is_null() || p.is_null() {
            // SAFETY-GUARD: ground derefs both unconditionally (cc:782, cc:785-787).
            return;
        }
        // ground cc:782: `bool ignore = exp_cache->check(p, flow);`
        let ignore = match self.exp_cache.as_mut() {
            Some(ec) => ec.check(p, flow),
            None => false,
        };
        if ignore {
            // ground cc:786: `flow->ssn_state.ignore_direction = SSN_DIR_BOTH;`
            // SSN_DIR_BOTH = 3 (stream.h:59); field is `char`/i8 (flow.h:164), so
            // the `as i8` cast matches the house precedent at flow.rs:1197.
            unsafe {
                (*flow).ssn_state.ignore_direction =
                    crate::flow::expect_cache::SSN_DIR_BOTH as i8;
            }
            // ground cc:787: `DetectionEngine::disable_all(p);` — cc:393-398 body is
            // the single write `p->context->active_rules = IpsContext::NONE;`.
            if !unsafe { (*p).context }.is_null() {
                unsafe {
                    (*(*p).context).active_rules =
                        crate::detection::ips_context::ActiveRules::None;
                }
            }
        }
    }

    /// ground: flow_control.h:79 `static bool apply_flow_state(snort::Flow*,
    /// snort::Packet*, bool new_flow);` — body flow_control.cc:587-633.
    ///
    /// ```text
    /// bool FlowControl::apply_flow_state(Flow* flow, Packet* p, bool new_flow)
    /// {
    ///     switch ( flow->flow_state )
    ///     {
    ///     case Flow::FlowState::SETUP:
    ///         flow->set_state(Flow::FlowState::ALLOW);
    ///         return false;
    ///
    ///     case Flow::FlowState::INSPECT:
    ///         assert(flow->ssn_client);
    ///         assert(flow->ssn_server);
    ///         return true;
    ///
    ///     case Flow::FlowState::ALLOW:
    ///         if ( new_flow )
    ///             Stream::stop_inspection(flow, p, SSN_DIR_BOTH, -1, 0);
    ///         else
    ///             DetectionEngine::disable_all(p);
    ///         return false;
    ///
    ///     case Flow::FlowState::BLOCK:
    ///         if ( new_flow )
    ///             Stream::drop_traffic(p, SSN_DIR_BOTH);
    ///         else
    ///             p->active->block_again();
    ///
    ///         p->active->set_drop_reason("session");
    ///         DetectionEngine::disable_all(p);
    ///         flow_log("Session: session has been blocked, drop\n");
    ///         return false;
    ///
    ///     case Flow::FlowState::RESET:
    ///         if ( new_flow )
    ///             Stream::drop_traffic(p, SSN_DIR_BOTH);
    ///         else
    ///             p->active->reset_again();
    ///
    ///         // Apply any existing block response; RESET always stops processing.
    ///         (void)Stream::blocked_flow(p);
    ///         p->active->set_drop_reason("session");
    ///         DetectionEngine::disable_all(p);
    ///         flow_log("Session: session has been reset\n");
    ///         return false;
    ///     }
    ///
    ///     return false;
    /// }
    /// ```
    ///
    /// Notes:
    /// - Ground is `static` (h:79) — no `&mut self` is read; the Rust face
    ///   still rides `&mut self` per the house FlowControl method shape.
    /// - The BLOCK/RESET `set_drop_reason("session")` legs ride the ctx seat
    ///   (`crate::flow::active_ctx::apply_flow_state_session`), which borrows
    ///   the thread-local `ActiveWorld` through `with_ctx` (active_ctx.rs:432)
    ///   — the same pattern as `drop_stale_packet_active` (active_ctx.rs:497).
    /// - `DetectionEngine::disable_all(p)` is inlined as the single guarded
    ///   write `active_rules = ActiveRules::None` (per the check_expected_flow
    ///   precedent, flow_control.rs:1673-1680).
    /// - `flow_log` is a no-op stub (stream_log_impl.rs:88) — house posture.
    /// - The INSPECT `assert(flow->ssn_client/ssn_server)` legs are debug-only
    ///   in ground; the port compiles them out (house precedent).
    pub fn apply_flow_state(
        &mut self,
        flow: *mut crate::flow::flow::Flow,
        p: *mut crate::protocols::packet::Packet,
        new_flow: bool,
    ) -> bool {
        // SAFETY-GUARD: ground derefs flow unconditionally (cc:589).
        if flow.is_null() || p.is_null() {
            return false;
        }

        let flow_state = unsafe { (*flow).flow_state };
        use crate::flow::flow::FlowState;

        match flow_state {
            FlowState::Setup => {
                // ground cc:592: `flow->set_state(Flow::FlowState::ALLOW);`
                unsafe {
                    (*flow).set_state(FlowState::Allow);
                }
                false
            }
            FlowState::Inspect => {
                // ground cc:596-598: the two asserts are debug-only; compiled
                // out per the house precedent. Return true.
                true
            }
            FlowState::Allow => {
                if new_flow {
                    // ground cc:602: `Stream::stop_inspection(flow, p,
                    // SSN_DIR_BOTH, -1, 0);` — the bytes/response params are
                    // ground-ignored (FIXIT-M, stream.cc:299).
                    crate::stream::stream_impl::stream_stop_inspection(
                        flow,
                        p,
                        crate::stream::tcp::tcp_session::SSN_DIR_BOTH,
                    );
                } else {
                    // ground cc:604: `DetectionEngine::disable_all(p);`
                    Self::disable_all_inlined(p);
                }
                false
            }
            FlowState::Block => {
                if new_flow {
                    // ground cc:609: `Stream::drop_traffic(p, SSN_DIR_BOTH);`
                    crate::stream::stream_impl::stream_drop_traffic(
                        p as *const crate::protocols::packet::Packet,
                        crate::stream::tcp::tcp_session::SSN_DIR_BOTH,
                    );
                } else if let Some(active) = unsafe { (*p).active.as_mut() } {
                    // ground cc:611: `p->active->block_again();`
                    active.block_again();
                }

                // ground cc:613: `p->active->set_drop_reason("session");`
                // rides the ctx seat (active_ctx.rs with_ctx pattern).
                Self::set_drop_reason_session(p);

                // ground cc:614: `DetectionEngine::disable_all(p);`
                Self::disable_all_inlined(p);

                // ground cc:615: `flow_log(...)` — no-op stub (house posture).
                crate::stream::stream_log_impl::flow_log(
                    "Session: session has been blocked, drop\n",
                );
                false
            }
            FlowState::Reset => {
                if new_flow {
                    // ground cc:620: `Stream::drop_traffic(p, SSN_DIR_BOTH);`
                    crate::stream::stream_impl::stream_drop_traffic(
                        p as *const crate::protocols::packet::Packet,
                        crate::stream::tcp::tcp_session::SSN_DIR_BOTH,
                    );
                } else if let Some(active) = unsafe { (*p).active.as_mut() } {
                    // ground cc:622: `p->active->reset_again();`
                    active.reset_again();
                }

                // ground cc:626: `(void)Stream::blocked_flow(p);`
                crate::stream::stream_impl::stream_blocked_flow(p);

                // ground cc:627: `p->active->set_drop_reason("session");`
                Self::set_drop_reason_session(p);

                // ground cc:628: `DetectionEngine::disable_all(p);`
                Self::disable_all_inlined(p);

                // ground cc:629: `flow_log(...)` — no-op stub.
                crate::stream::stream_log_impl::flow_log("Session: session has been reset\n");
                false
            }
            // ground cc:632: the fall-through `return false;` — the Rust enum is
            // exhaustive (5 variants, all matched above), so no trailing arm is
            // needed; ground's total-function posture is preserved by totality.
        }
    }

    /// ground: `DetectionEngine::disable_all(p);` (detection_engine.cc body:
    /// `p->context->active_rules = IpsContext::NONE;` plus a debug log).
    /// Inlined as the single guarded write, per the check_expected_flow
    /// precedent (flow_control.rs:1673-1680). Null context refuses (ground
    /// would deref unconditionally).
    fn disable_all_inlined(p: *mut crate::protocols::packet::Packet) {
        if !unsafe { (*p).context }.is_null() {
            unsafe {
                (*(*p).context).active_rules =
                    crate::detection::ips_context::ActiveRules::None;
            }
        }
    }

    /// ground cc:613/cc:627: `p->active->set_drop_reason("session");`
    /// (active.cc:1050-1054 first-wins law, gated by the static
    /// `is_suspended()`). The `ActiveWorld` rides the thread-local ctx seat
    /// through `with_ctx` (active_ctx.rs:432) — the same pattern as
    /// `drop_stale_packet_active` (active_ctx.rs:497).
    fn set_drop_reason_session(p: *mut crate::protocols::packet::Packet) {
        let active: *mut crate::packet_io::active::Active = unsafe { (*p).active };
        if active.is_null() {
            // SAFETY-GUARD: ground derefs p->active unconditionally.
            return;
        }
        // The conf face: p->context->conf (the decode-path contract).
        let conf: &crate::main::snort_configp::SnortConfig =
            match unsafe { (*p).context.as_ref() } {
                Some(ctx) if !ctx.conf.is_null() => unsafe { &*ctx.conf },
                _ => return, // SAFETY-GUARD: ground would deref null; refuse.
            };
        let active = unsafe { &mut *active };
        crate::flow::active_ctx::with_ctx(conf, |ctx| {
            // ground cc:1050-1054: `if ( !drop_reason and !is_suspended() )
            // drop_reason = reason;`
            active.set_drop_reason(&ctx.world, "session");
        });
    }
}