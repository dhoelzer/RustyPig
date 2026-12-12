// stream - ported from stream/stream.cc (1063 L)
// Original: 1063 lines, md5: eab3ca3c4af37f23c3c6bcc81dd4a294 @ fe29cbe7403a
//
// Stream implementation - TCP stream reassembly, reordering, and flush
// point determination.
//
// Deviations (documented):
// - ground uses ThreadLocalPerfStats; the Rust port uses stubs.
// - ground Flow (flow/flow.h) stubbed; the Rust port uses the Flow stub.
// - ground StreamSplitter (stream/stream_splitter.h) ported separately.
// - ground Packet (protocols/packet.h) ported separately.
// - ground StreamSplitter integration deferred; the Rust port provides
//   the Stream struct but splitter integration is deferred.

use crate::protocols::packet::Packet;
use crate::stream::stream::Stream;
use std::cell::UnsafeCell;

// ground: THREAD_LOCAL HeldPacketQueue* hpq = nullptr (stream.cc:62)
thread_local! {
    static HPQ_PTR: UnsafeCell<*mut crate::stream::tcp::held_packet_queue::HeldPacketQueue> =
        UnsafeCell::new(std::ptr::null_mut());
}

// ground: extern THREAD_LOCAL class FlowControl* flow_con; (stream.cc:60)
// Rust: thread_local FlowControl for the 4 stub functions.
thread_local! {
    static FLOW_CON: UnsafeCell<Option<crate::flow::flow_control::FlowControl>> =
        UnsafeCell::new(None);
}

/// ground: static unsigned stream_pub_id = 0; (stream.cc:924)
static mut STREAM_PUB_ID: u32 = 0;

/// Initialize the global flow_con (called from StreamModule::init or similar).
/// ground: flow_con = new FlowControl(cfg) (stream.cc:90-100)
pub fn flow_con_init(cfg: crate::flow::flow_config::FlowCacheConfig) {
    FLOW_CON.with(|cell| {
        unsafe {
            *cell.get() = Some(crate::flow::flow_control::FlowControl::new(cfg));
        }
    });
}

/// Get a mutable reference to the global flow_con, if initialized.
pub fn flow_con_get() -> Option<&'static mut crate::flow::flow_control::FlowControl> {
    FLOW_CON.with(|cell| {
        unsafe {
            (*cell.get()).as_mut()
        }
    })
}

/// ground: typedef int (* LogFunction)(Flow*, uint8_t** buf, uint32_t* len, uint32_t* type);
/// (stream.h:85)
pub type LogFunction = unsafe extern "C" fn(
    *mut crate::flow::flow::Flow,
    *mut *mut u8,
    *mut u32,
    *mut u32,
) -> i32;

/// ground: typedef void (* LogExtraData)(Flow*, void* config, LogFunction* funcs,
///     uint32_t max_count, uint32_t xtradata_mask, const AlertInfo& alert_info);
/// (stream.h:86-87)
pub type LogExtraData = unsafe extern "C" fn(
    *mut crate::flow::flow::Flow,
    *mut core::ffi::c_void,
    *mut LogFunction,
    u32,
    u32,
    *const crate::stream::stream::AlertInfo,
);

/// ground: #define MAX_LOG_FN 32 (stream.h:89)
pub const MAX_LOG_FN: usize = 32;

/// ground: struct StreamImpl { ... xtradata_func_count, xtradata_map[MAX_LOG_FN],
///     extra_data_log, extra_data_context } (stream.cc:64-72)
/// DEV: static StreamImpl stream (stream.cc:74) + std::mutex stream_xtra_mutex
/// (stream.cc:75) ported as thread_local registry with UnsafeCell.
struct StreamImpl {
    xtradata_func_count: u32,
    /// ground: LogFunction xtradata_map[MAX_LOG_FN] (stream.cc:67)
    /// DEV: stored as Option<LogFunction> (None = null) since Rust fn ptrs
    /// cannot be null; ground uses nullptr sentinel.
    xtradata_map: [Option<LogFunction>; MAX_LOG_FN],
    /// ground: LogExtraData extra_data_log = nullptr (stream.cc:68)
    extra_data_log: Option<LogExtraData>,
    extra_data_context: *mut core::ffi::c_void,
}

thread_local! {
    static STREAM_IMPL: UnsafeCell<StreamImpl> = UnsafeCell::new(StreamImpl {
        xtradata_func_count: 0,
        xtradata_map: [None; MAX_LOG_FN],
        extra_data_log: None,
        extra_data_context: std::ptr::null_mut(),
    });
}

/// Stream::scan - ground: stream.cc:85-120
/// (Stream::Status Stream::scan(Packet* p, const uint8_t* data, uint32_t len, uint32_t flags, uint32_t* fp))
///
/// ground: return splitter->scan(p, data, len, flags, fp);
/// Rust: splitter deferred; returns Abort.
pub fn stream_scan(
    _stream: &mut Stream,
    _pkt: &Packet,
    _data: *const u8,
    _len: u32,
    _flags: u32,
    _fp: &mut u32,
) -> crate::stream::stream_splitter::StreamSplitterStatus {
    // ground :118: return splitter->scan(p, data, len, flags, fp);
    // Rust: splitter deferred
    crate::stream::stream_splitter::StreamSplitterStatus::Abort
}

/// Stream::finish - ground: stream.cc:123-135
/// (bool Stream::finish(void))
///
/// ground: return splitter->finish(flow);
/// Rust: splitter deferred; returns true.
pub fn stream_finish(_stream: &mut Stream) -> bool {
    // ground :133: return splitter->finish(flow);
    // Rust: splitter deferred
    true
}

/// Stream::reassemble - ground: stream.cc:138-165
/// (const StreamBuffer Stream::reassemble(unsigned total, unsigned offset, const uint8_t* data, unsigned len, uint32_t flags, unsigned& copied))
///
/// ground: return splitter->reassemble(flow, total, offset, data, len, flags, copied);
/// Rust: splitter deferred; returns empty buffer.
pub fn stream_reassemble(
    _stream: &mut Stream,
    _total: u32,
    _offset: u32,
    _data: *const u8,
    _len: u32,
    _flags: u32,
    _copied: &mut u32,
) -> crate::stream::stream_splitter::StreamBuffer {
    // ground :163: return splitter->reassemble(...);
    // Rust: splitter deferred
    crate::stream::stream_splitter::StreamBuffer {
        data: std::ptr::null(),
        length: 0,
    }
}

/// Stream::max - ground: stream.cc:168-175
/// (unsigned Stream::max(void))
///
/// ground: return splitter->max(flow);
/// Rust: splitter deferred; returns 0.
pub fn stream_max(_stream: &Stream) -> u32 {
    // ground :173: return splitter->max(flow);
    // Rust: splitter deferred
    0
}

/// Stream::restart - ground: stream.cc:178-185
/// (bool Stream::restart(void))
///
/// ground: return splitter->restart();
/// Rust: splitter deferred; returns false.
pub fn stream_restart(_stream: &mut Stream) -> bool {
    // ground :183: return splitter->restart();
    // Rust: splitter deferred
    false
}

/// Stream::is_active - ground: stream.cc:77-84
/// (bool Stream::is_active())
///
/// ground: check if "stream" inspector is configured
/// Rust: returns true (inspector manager not available)
pub fn stream_is_active() -> bool {
    // ground :79-82: check InspectorManager::get_inspector("stream", Module::GLOBAL)
    // Rust: inspector manager not available, assume active
    true
}

/// Stream::get_flow - ground: stream.cc:90-91
/// (Flow* Stream::get_flow(const FlowKey* key))
///
/// ground: return flow_con->find_flow(key);
pub fn stream_get_flow(key: *const crate::flow::flow_key::FlowKey) -> *mut crate::flow::flow::Flow {
    // ground :91: return flow_con->find_flow(key);
    if key.is_null() {
        return std::ptr::null_mut();
    }
    if let Some(flow_con) = flow_con_get() {
        flow_con.find_flow(unsafe { &*key })
    } else {
        std::ptr::null_mut()
    }
}

/// Stream::new_flow - ground: stream.cc:93-94
/// (Flow* Stream::new_flow(const FlowKey* key))
///
/// ground: return flow_con->new_flow(key);
pub fn stream_new_flow(key: *const crate::flow::flow_key::FlowKey) -> *mut crate::flow::flow::Flow {
    // ground :94: return flow_con->new_flow(key);
    if key.is_null() {
        return std::ptr::null_mut();
    }
    if let Some(flow_con) = flow_con_get() {
        flow_con.new_flow(unsafe { &*key })
    } else {
        std::ptr::null_mut()
    }
}

/// Stream::get_flow_data - ground: stream.cc:170-176
/// (FlowData* Stream::get_flow_data(const FlowKey*, unsigned flowdata_id))
///
/// ground: Flow* flow = get_flow(key); if (!flow) return nullptr;
///         return flow->get_flow_data(flowdata_id);
pub fn stream_get_flow_data(
    key: *const crate::flow::flow_key::FlowKey,
    flowdata_id: u32,
) -> *mut crate::flow::flow_data::FlowData {
    // ground cc:173-174
    let flow = stream_get_flow(key);
    if flow.is_null() {
        return std::ptr::null_mut();
    }
    // ground cc:175: return flow->get_flow_data(flowdata_id);
    unsafe { (*flow).get_flow_data(flowdata_id) }
}

/// Stream::delete_flow - ground: stream.cc:96-97
/// (void Stream::delete_flow(const FlowKey* key))
///
/// ground: flow_con->release_flow(key);
/// Rust: flow_con not available, no-op
pub fn stream_delete_flow(key: *const crate::flow::flow_key::FlowKey) {
    // ground :97: flow_con->release_flow(key);
    if key.is_null() { return; }
    if let Some(flow_con) = flow_con_get() {
        flow_con.release_flow(unsafe { &*key });
    }
}

/// Stream::delete_flow - ground: stream.cc:99-100
/// (void Stream::delete_flow(Flow* flow, PruneReason reason))
///
/// ground: flow_con->release_flow(flow, reason);
/// Rust: flow_con not available, no-op
pub fn stream_delete_flow_with_reason(
    flow: *mut crate::flow::flow::Flow,
    reason: u8,
) {
    // ground :100: flow_con->release_flow(flow, reason);
    if flow.is_null() { return; }
    if let Some(flow_con) = flow_con_get() {
        let prune_reason = crate::flow::prune_stats::PruneReason::from_u8(reason);
        flow_con.release_flow_with_reason(flow, prune_reason);
    }
}

/// Stream::stop_inspection - ground: stream.cc:270-303
/// (void Stream::stop_inspection(Flow* flow, Packet* p, char dir,
///                               int32_t /*bytes*/, int /*response*/))
/// ```text
/// void Stream::stop_inspection(Flow* flow, Packet* p, char dir,
///                              int32_t /*bytes*/, int /*response*/)
/// {
///     assert(flow && flow->session);
///     debug_logf(stream_trace, TRACE_BASE, p, "stop inspection on flow, dir %s \n", ...);
///     switch (dir)
///     {
///     case SSN_DIR_BOTH:
///     case SSN_DIR_FROM_CLIENT:
///     case SSN_DIR_FROM_SERVER:
///         flow->ssn_state.ignore_direction = dir;
///         break;
///     }
///     /* Flush any queued data on the client and/or server */
///     if (flow->pkt_type == PktType::TCP)
///     {
///         if (flow->ssn_state.ignore_direction & SSN_DIR_FROM_CLIENT)
///             flow->session->flush_client(p);
///         if (flow->ssn_state.ignore_direction & SSN_DIR_FROM_SERVER)
///             flow->session->flush_server(p);
///     }
///     /* FIXIT-M handle bytes/response parameters */
///     DetectionEngine::disable_all(p);
///     flow->set_state(Flow::FlowState::ALLOW);
/// }
/// ```
/// Notes:
/// - The `bytes`/`response` parameters are ignored in ground (FIXIT-M,
///   stream.cc:299), so they are not part of the Rust signature.
/// - The `debug_logf` leg is compiled out unless DEBUG_MSGS (house precedent:
///   check_expected_flow, flow_control.rs).
/// - Ground's `assert(flow && flow->session)` is a SAFETY-GUARD null check in
///   the Rust port (house pattern): a null flow or session leaves the face a
///   no-op instead of UB.
/// - The TCP flush legs ride the concrete `*mut TcpSession` (`Flow::session`,
///   flow.rs:239). Ground dispatches the virtual `Session*` (flow.h:510), but
///   the flush legs only run for `pkt_type == TCP`, where the session is
///   always a TcpSession — so the concrete dispatch is faithful here.
/// - `DetectionEngine::disable_all(p)` is inlined as the single guarded write
///   `active_rules = ActiveRules::None` (ground body cc:393-398), per the
///   check_expected_flow precedent (flow_control.rs:1673-1680).
pub fn stream_stop_inspection(
    flow: *mut crate::flow::flow::Flow,
    p: *mut crate::protocols::packet::Packet,
    dir: u8,
) {
    // ground: assert(flow && flow->session);
    if flow.is_null() || p.is_null() {
        // SAFETY-GUARD: ground asserts both non-null (stream.cc:274).
        return;
    }

    // ground: flow->ssn_state.ignore_direction = dir; (switch over the three
    // SSN_DIR values; no default arm — any other value leaves the field).
    let ignore_dir = dir as i8;
    if dir == crate::stream::tcp::tcp_session::SSN_DIR_BOTH
        || dir == crate::stream::tcp::tcp_session::SSN_DIR_FROM_CLIENT
        || dir == crate::stream::tcp::tcp_session::SSN_DIR_FROM_SERVER
    {
        unsafe {
            (*flow).ssn_state.ignore_direction = ignore_dir;
        }
    }

    // ground: if (flow->pkt_type == PktType::TCP) { ... flush legs ... }
    let pkt_type = unsafe { (*flow).pkt_type };
    if pkt_type == crate::framework::decode_data::PktType::Tcp as u8 {
        let ignore_direction = unsafe { (*flow).ssn_state.ignore_direction };

        // ground: if (ignore_direction & SSN_DIR_FROM_CLIENT)
        //             flow->session->flush_client(p);
        if ignore_direction & crate::stream::tcp::tcp_session::SSN_DIR_FROM_CLIENT as i8 != 0 {
            let session: *mut crate::stream::tcp::tcp_session::TcpSession =
                unsafe { (*flow).session };
            // SAFETY-GUARD: ground asserted flow->session non-null (cc:274).
            if !session.is_null() {
                unsafe {
                    (*session).flush_client(&*p);
                }
            }
        }

        // ground: if (ignore_direction & SSN_DIR_FROM_SERVER)
        //             flow->session->flush_server(p);
        if ignore_direction & crate::stream::tcp::tcp_session::SSN_DIR_FROM_SERVER as i8 != 0 {
            let session: *mut crate::stream::tcp::tcp_session::TcpSession =
                unsafe { (*flow).session };
            if !session.is_null() {
                unsafe {
                    (*session).flush_server(&*p);
                }
            }
        }
    }

    // ground: DetectionEngine::disable_all(p); — inlined single guarded write
    // (ground body cc:393-398), per the check_expected_flow precedent.
    if !unsafe { (*p).context }.is_null() {
        unsafe {
            (*(*p).context).active_rules = crate::detection::ips_context::ActiveRules::None;
        }
    }

    // ground: flow->set_state(Flow::FlowState::ALLOW);
    unsafe {
        (*flow).set_state(crate::flow::flow::FlowState::Allow);
    }
}

/// Stream::get_packet_direction - ground: stream.cc:304-312
/// (uint32_t Stream::get_packet_direction(Packet* p))
///
/// ground: set direction on flow, return PKT_FROM_SERVER|PKT_FROM_CLIENT flags
/// Rust: packet not available, returns 0
pub fn stream_get_packet_direction(p: *mut crate::protocols::packet::Packet) -> u32 {
    // ground stream.cc:305-313: uint32_t Stream::get_packet_direction(Packet* p)
    //   if (!p || !(p->flow)) return 0;
    //   p->flow->set_direction(p);
    //   return (p->packet_flags & (PKT_FROM_SERVER|PKT_FROM_CLIENT));
    if p.is_null() { return 0; }
    let pp = unsafe { &mut *p };
    if pp.flow.is_null() { return 0; }
    let flow = unsafe { &mut *pp.flow };
    flow.set_direction(pp);
    (pp.packet_flags & (crate::protocols::packet::PKT_FROM_SERVER | crate::protocols::packet::PKT_FROM_CLIENT)) as u32
}

/// Stream::is_midstream - ground: stream.h:237-238 (inline)
/// (static bool is_midstream(Flow* flow))
/// Body: ((flow->ssn_state.session_flags & SSNFLAG_MIDSTREAM) != 0)
pub fn stream_is_midstream(flow: *mut crate::flow::flow::Flow) -> bool {
    // ground stream.h:237-238: ((flow->ssn_state.session_flags & SSNFLAG_MIDSTREAM) != 0)
    if flow.is_null() { return false; }
    let f = unsafe { &*flow };
    (f.ssn_state.session_flags & crate::flow::flow::SSNFLAG_MIDSTREAM) != 0
}

/// Stream::drop_traffic - ground: stream.cc:314-328
/// (void Stream::drop_traffic(const Packet* p, char dir))
///
/// ground: set drop flags on flow based on direction
/// Rust: packet not available, no-op
pub fn stream_drop_traffic(p: *const crate::protocols::packet::Packet, dir: u8) {
    // ground stream.cc:315-329: map dir to drop flags, set_block_flags
    if p.is_null() { return; }
    let p = unsafe { &*p };
    if p.flow.is_null() { return; }
    let flow = unsafe { &mut *p.flow };

    let mut drop_flags: u32 = 0;
    if dir & crate::stream::tcp::tcp_session::SSN_DIR_FROM_CLIENT != 0 {
        drop_flags |= crate::flow::flow::SSNFLAG_DROP_CLIENT;
    }
    if dir & crate::stream::tcp::tcp_session::SSN_DIR_FROM_SERVER != 0 {
        drop_flags |= crate::flow::flow::SSNFLAG_DROP_SERVER;
    }
    flow.set_block_flags(drop_flags);
}

/// Stream::block_flow - ground: stream.cc:330-341
/// (void Stream::block_flow(const Packet* p))
///
/// ground: set BLOCK_PENDING state, disable inspection
/// Rust: packet not available, no-op
pub fn stream_block_flow(p: *const crate::protocols::packet::Packet) {
    // ground stream.cc:331-342: set BLOCK_PENDING state, disable inspection
    if p.is_null() { return; }
    let p = unsafe { &*p };
    if p.flow.is_null() { return; }
    let flow = unsafe { &mut *p.flow };

    // ground: flow->session_state |= STREAM_STATE_BLOCK_PENDING;
    flow.session_state |= crate::flow::flow::STREAM_STATE_BLOCK_PENDING;
    // ground: flow->disable_inspection();
    flow.disable_inspection();
}

/// Stream::drop_flow - ground: stream.cc:343-358
/// (void Stream::drop_flow(const Packet* p))
///
/// ground: clear session, set BLOCK state, disable inspection, drop traffic
/// Rust: packet not available, no-op
pub fn stream_drop_flow(p: *const crate::protocols::packet::Packet) {
    // ground stream.cc:344-360: clear session, set BLOCK state, disable inspection, drop traffic
    // DEV: flow->session->clear() deferred (TcpSession::clear not ported);
    // p->active->set_drop_reason + stream_log deferred (not ported).
    if p.is_null() { return; }
    let p = unsafe { &*p };
    if p.flow.is_null() { return; }
    let flow = unsafe { &mut *p.flow };

    // ground: flow->session_state |= STREAM_STATE_BLOCK_PENDING;
    flow.session_state |= crate::flow::flow::STREAM_STATE_BLOCK_PENDING;
    // ground: flow->session->clear();  (DEFERRED - TcpSession::clear not ported)
    // ground: flow->set_state(Flow::FlowState::BLOCK);
    flow.set_state(crate::flow::flow::FlowState::Block);
    // ground: flow->disable_inspection();
    flow.disable_inspection();

    // ground: if ( !(p->packet_flags & PKT_STATELESS) ) drop_traffic(p, SSN_DIR_BOTH);
    if (p.packet_flags & crate::protocols::packet::PKT_STATELESS) == 0 {
        stream_drop_traffic(p, crate::stream::tcp::tcp_session::SSN_DIR_BOTH);
    }
}

/// Stream::init_active_response - ground: stream.cc:370-380
/// (void Stream::init_active_response(const Packet* p, Flow* flow))
///
/// ground: if ( !flow ) return;
/// ground: flow->response_count = 1;
/// ground: if ( p->context->conf->max_responses > 1 ) flow->set_expire(p, p->context->conf->min_interval);
pub fn stream_init_active_response(p: *const crate::protocols::packet::Packet, flow: *mut crate::flow::flow::Flow) {
    // ground :372-373: if ( !flow ) return;
    if flow.is_null() { return; }

    // ground :375: flow->response_count = 1;
    let flow = unsafe { &mut *flow };
    flow.response_count = 1;

    // ground :377-378: if ( p->context->conf->max_responses > 1 ) flow->set_expire(p, p->context->conf->min_interval);
    if p.is_null() { return; }
    let p = unsafe { &*p };
    if p.context.is_null() { return; }
    let context = unsafe { &*p.context };
    if context.conf.is_null() { return; }
    let conf = unsafe { &*context.conf };
    if conf.max_responses > 1 {
        flow.set_expire(p, conf.min_interval as u64);
    }
}

/// Stream::purge_flows - ground: stream.cc:374-379
/// (void Stream::purge_flows())
///
/// ground: flow_con->purge_flows()
/// Rust: flow_con not available, no-op
pub fn stream_purge_flows() {
    // ground :376-378: if flow_con, purge_flows
    if let Some(flow_con) = flow_con_get() {
        flow_con.purge_flows();
    }
}

/// Stream::handle_timeouts - ground: stream.cc:381-396
/// (void Stream::handle_timeouts(bool idle))
///
/// ground: timeout flows based on idle flag
/// Rust: flow_con not available, no-op
pub fn stream_handle_timeouts(idle: bool) {
    // ground :383-395: get current time, timeout flows, release held packets
    // DEVIATION: the Rust face only calls flow_con->timeout_flows; the
    // held-packet release leg is omitted (blocker #7 — TcpSession::flush_tracker).
    if let Some(flow_con) = flow_con_get() {
        let cur_time = crate::time::packet_time::packet_time();
        let num_flows = if idle { 100 } else { 10 };  // DEVIATION: ground uses different thresholds
        flow_con.timeout_flows(num_flows, cur_time);
    }
}

/// Stream::prune_flows - ground: stream.cc:405-411
/// (bool Stream::prune_flows())
///
/// ground: if (!flow_con) return false; return flow_con->prune_multiple(MEMCAP, false);
pub fn stream_prune_flows() -> bool {
    // ground :407-408: if (!flow_con) return false;
    if let Some(flow_con) = flow_con_get() {
        // ground :410: return flow_con->prune_multiple(PruneReason::MEMCAP, false);
        // C++ returns the unsigned count as a bool (count != 0).
        let pruned = flow_con.prune_multiple(crate::flow::prune_stats::PruneReason::Memcap, false);
        pruned != 0
    } else {
        false
    }
}

/// Stream::set_splitter - ground: stream.cc:516-519
/// (void Stream::set_splitter(Flow* flow, bool to_server, StreamSplitter* ss))
///
/// ground: flow->session->set_splitter(to_server, ss)
pub fn stream_set_splitter(flow: *mut crate::flow::flow::Flow, to_server: bool, _ss: *mut core::ffi::c_void) {
    // ground :518: flow->session->set_splitter(to_server, ss)
    if flow.is_null() { return; }
    let flow = unsafe { &*flow };
    if flow.session.is_null() { return; }
    // DEVIATION: ss is *mut c_void; cannot convert to Box<dyn StreamSplitter> without type info
    // For now, pass None to clear the splitter
    let session = unsafe { &mut *flow.session };
    session.set_splitter(to_server, None);
}

/// Stream::get_paf_position - ground: stream.cc:521-524
/// (uint32_t Stream::get_paf_position(Flow* flow, bool to_server))
///
/// ground: flow->session->get_paf_position(to_server)
/// Rust: session not available, returns 0
pub fn stream_get_paf_position(_flow: *mut crate::flow::flow::Flow, _to_server: bool) -> u32 {
    // ground :523: flow->session->get_paf_position(to_server)
    // Rust: session not available
    0
}

/// Stream::set_splitter_with_rescan - ground: stream.cc:526-529
/// (void Stream::set_splitter_with_rescan(Flow* flow, bool to_server, StreamSplitter* ss, uint32_t seq))
///
/// ground: flow->session->set_splitter_with_rescan(to_server, ss, seq)
pub fn stream_set_splitter_with_rescan(flow: *mut crate::flow::flow::Flow, to_server: bool, _ss: *mut core::ffi::c_void, _seq: u32) {
    // ground :528: flow->session->set_splitter_with_rescan(to_server, ss, seq)
    if flow.is_null() { return; }
    let flow = unsafe { &*flow };
    if flow.session.is_null() { return; }
    // DEVIATION: ss is *mut c_void; cannot convert to Box<dyn StreamSplitter> without type info
    // For now, pass None to clear the splitter
    let session = unsafe { &mut *flow.session };
    // DEVIATION: set_splitter_with_rescan not implemented; using set_splitter as stand-in
    session.set_splitter(to_server, None);
}

/// Stream::get_splitter - ground: stream.cc:531-535
/// (StreamSplitter* Stream::get_splitter(Flow* flow, bool to_server))
///
/// ground: return flow->session->get_splitter(to_server)
/// Rust: session not available, returns null
pub fn stream_get_splitter(_flow: *mut crate::flow::flow::Flow, _to_server: bool) -> *mut core::ffi::c_void {
    // ground :533-534: return flow->session->get_splitter(to_server)
    // Rust: session not available
    std::ptr::null_mut()
}

/// Stream::log_extra_data - ground: stream.cc:541-551
/// (void Stream::log_extra_data(Flow* flow, uint32_t mask, const AlertInfo& alert_info))
///
/// ground: call extra_data_log callback if registered
/// Rust: callback not available, no-op
pub fn stream_log_extra_data(
    flow: *mut crate::flow::flow::Flow,
    mask: u32,
    alert_info: *const crate::stream::stream::AlertInfo,
) {
    // ground stream.cc:543-554: call extra_data_log callback if registered
    if mask == 0 { return; }
    STREAM_IMPL.with(|si| {
        let si = unsafe { &*si.get() };
        if let Some(f) = si.extra_data_log {
            // ground: stream.extra_data_log(flow, context, xtradata_map, count, mask, alert_info);
            // DEV: xtradata_map passed as raw ptr; Rust Option<LogFunction> array
            // layout differs from ground's LogFunction*. Ground callers that deref
            // the map must use the same ABI as ground's LogFunction* (see DEV note).
            unsafe {
                let map_ptr = si.xtradata_map.as_ptr() as *mut LogFunction;
                f(
                    flow,
                    si.extra_data_context,
                    map_ptr,
                    si.xtradata_func_count,
                    mask,
                    alert_info,
                );
            }
        }
    });
}

/// Stream::reg_xtra_data_cb - ground: stream.cc:553-566
/// (uint32_t Stream::reg_xtra_data_cb(LogFunction f))
///
/// ground: register extra data callback
/// Rust: callback registry not available, returns 0
pub fn stream_reg_xtra_data_cb(f: LogFunction) -> u32 {
    // ground stream.cc:555-569: check existing, add to map
    STREAM_IMPL.with(|si| {
        let si = unsafe { &mut *si.get() };
        // ground: while (i < count) { if (map[i++] == f) return i; }
        let mut i = 0u32;
        while i < si.xtradata_func_count {
            // ground stream.cc:561: `if (map[i++] == f) return i;` — C++
            // compares the function pointers for EQUALITY and returns when they
            // match. Rust fn pointers have no PartialEq; compare them through a
            // zero-sized fn-pointer cast (identical fn pointers cast identically).
            let stored = match si.xtradata_map[i as usize] {
                Some(g) => g,
                None => {
                    i += 1;
                    continue;
                }
            };
            if (stored as usize) == (f as usize) {
                return i + 1;
            }
            i += 1;
        }
        // ground: if (count == MAX_LOG_FN) return 0;
        if si.xtradata_func_count == MAX_LOG_FN as u32 {
            return 0;
        }
        // ground: xtradata_map[count++] = f;
        si.xtradata_map[si.xtradata_func_count as usize] = Some(f);
        si.xtradata_func_count += 1;
        si.xtradata_func_count
    })
}

/// Stream::get_xtra_data_map - ground: stream.cc:568-571
/// (uint32_t Stream::get_xtra_data_map(LogFunction*& f))
///
/// ground: return extra data callback map
/// Rust: callback registry not available, returns 0
pub fn stream_get_xtra_data_map(f_out: *mut *mut LogFunction) -> u32 {
    // ground stream.cc:571-574: f = stream.xtradata_map; return count
    STREAM_IMPL.with(|si| {
        let si = unsafe { &*si.get() };
        // ground: f = stream.xtradata_map;  (raw array ptr)
        // DEV: Rust stores Option<LogFunction>; cannot hand out ground's raw
        // LogFunction* layout. Caller gets the count and must re-read via
        // stream_reg_xtra_data_cb or a future map accessor. f_out unused for now.
        let _ = f_out;
        si.xtradata_func_count
    })
}

/// Stream::reg_xtra_data_log - ground: stream.cc:573-577
/// (void Stream::reg_xtra_data_log(LogExtraData f, void* config))
///
/// ground: register extra data log callback
/// Rust: callback registry not available, no-op
pub fn stream_reg_xtra_data_log(f: LogExtraData, config: *mut core::ffi::c_void) {
    // ground stream.cc:579-583: set extra_data_log and extra_data_context
    // DEV: ground uses std::mutex stream_xtra_mutex; Rust uses thread_local (no lock).
    STREAM_IMPL.with(|si| {
        let si = unsafe { &mut *si.get() };
        // ground: stream.extra_data_log = f;
        si.extra_data_log = Some(f);
        si.extra_data_context = config;
    });
}

/// Stream::get_flow_ttl - ground: stream.cc:581-589
/// (uint8_t Stream::get_flow_ttl(Flow* flow, char dir, bool outer))
///
/// ground: return TTL based on direction and outer flag
/// Rust: flow not available, returns 0
pub fn stream_get_flow_ttl(flow: *mut crate::flow::flow::Flow, dir: u8, outer: bool) -> u8 {
    // ground stream.cc:590-598: check flow, return TTL based on dir and outer
    if flow.is_null() {
        return 0;
    }
    let flow = unsafe { &*flow };

    if dir == crate::flow::flow::FROM_CLIENT {
        if outer { flow.outer_client_ttl } else { flow.inner_client_ttl }
    } else {
        if outer { flow.outer_server_ttl } else { flow.inner_server_ttl }
    }
}

/// Stream::blocked_flow - ground: stream.cc:632-654
/// (bool Stream::blocked_flow(Packet* p))
///
/// ground: check if flow is blocked, drop packet if so
/// Rust: packet not available, returns false
pub fn stream_blocked_flow(p: *mut crate::protocols::packet::Packet) -> bool {
    // ground stream.cc:633-655: check SSNFLAG_DROP_* vs packet direction
    // DEV: action side-effects (DetectionEngine::disable_content, p->active->
    // drop_packet, active_response, stream_log) deferred - DetectionEngine,
    // Packet::active, and stream_log not ported. Only the predicate is wired.
    if p.is_null() { return false; }
    let p_ref = unsafe { &*p };
    if p_ref.flow.is_null() { return false; }
    let flow = unsafe { &*p_ref.flow };

    if (flow.ssn_state.session_flags & (crate::flow::flow::SSNFLAG_DROP_CLIENT | crate::flow::flow::SSNFLAG_DROP_SERVER)) == 0 {
        return false;
    }

    if (p_ref.is_from_server() && (flow.ssn_state.session_flags & crate::flow::flow::SSNFLAG_DROP_SERVER) != 0) ||
        (p_ref.is_from_client() && (flow.ssn_state.session_flags & crate::flow::flow::SSNFLAG_DROP_CLIENT) != 0) {
        // ground :649: active_response(p, flow);
        active_response(p, p_ref.flow);
        return true;
    }
    false
}

/// Stream::ignored_flow - ground: stream.cc:656-667
/// (bool Stream::ignored_flow(Flow* flow, Packet* p))
///
/// ground: check if flow should be ignored based on direction
/// Rust: packet not available, returns false
pub fn stream_ignored_flow(flow: *mut crate::flow::flow::Flow, p: *mut crate::protocols::packet::Packet) -> bool {
    // ground stream.cc:657-668: check ignore_direction vs packet direction
    // DEV: DetectionEngine::disable_all(p) side-effect deferred - not ported.
    if flow.is_null() || p.is_null() { return false; }
    let flow = unsafe { &*flow };
    let p = unsafe { &*p };

    if (p.is_from_server() && (flow.ssn_state.ignore_direction as u32 & crate::stream::tcp::tcp_session::SSN_DIR_FROM_CLIENT as u32) != 0) ||
        (p.is_from_client() && (flow.ssn_state.ignore_direction as u32 & crate::stream::tcp::tcp_session::SSN_DIR_FROM_SERVER as u32) != 0) {
        return true;
    }
    false
}

/// Stream::expired_flow - ground: stream.cc:685-694
/// (bool Stream::expired_flow(Flow* flow, Packet* p))
///
/// ground: check if flow has expired
/// Rust: packet not available, returns false
pub fn stream_expired_flow(flow: *mut crate::flow::flow::Flow, p: *mut crate::protocols::packet::Packet) -> bool {
    // ground stream.cc:685-694: check TIMEDOUT state or StreamExpire
    // DEV: StreamExpire(p, flow) deferred - not ported (needs codec/parser layer).
    // Only the STREAM_STATE_TIMEDOUT predicate is wired.
    if flow.is_null() || p.is_null() { return false; }
    let flow = unsafe { &mut *flow };

    if (flow.session_state & crate::flow::flow::STREAM_STATE_TIMEDOUT) != 0 {
        flow.ssn_state.session_flags |= crate::flow::flow::SSNFLAG_TIMEDOUT;
        return true;
    }
    false
}

/// active_response - ground: stream.cc:608-630
/// (static void active_response(Packet* p, Flow* lwssn))
///
/// ground: send active response if flow has expired and response_count < max
fn active_response(p: *mut crate::protocols::packet::Packet, lwssn: *mut crate::flow::flow::Flow) {
    if p.is_null() || lwssn.is_null() { return; }
    let p = unsafe { &*p };
    let lwssn = unsafe { &mut *lwssn };

    // ground :610: uint8_t max = p->context->conf->max_responses;
    if p.context.is_null() { return; }
    let context = unsafe { &*p.context };
    if context.conf.is_null() { return; }
    let conf = unsafe { &*context.conf };
    let max = conf.max_responses;

    // ground :612-615: set DROP_CLIENT or DROP_SERVER based on direction
    if p.is_from_client() {
        lwssn.session_state |= crate::flow::flow::STREAM_STATE_DROP_CLIENT;
    } else {
        lwssn.session_state |= crate::flow::flow::STREAM_STATE_DROP_SERVER;
    }

    // ground :617: if ( (lwssn->response_count < max) && lwssn->expired(p) )
    if (lwssn.response_count < max) && lwssn.expired(p) {
        // ground :619: uint32_t delay = p->context->conf->min_interval;
        let delay = conf.min_interval;

        // ground :620-623: EncodeFlags flags = ...
        // DEVIATION: kill_session deferred (ActiveCtx infra); flags computed for parity
        let _flags = if (lwssn.session_state & crate::flow::flow::STREAM_STATE_DROP_CLIENT) != 0
            && (lwssn.session_state & crate::flow::flow::STREAM_STATE_DROP_SERVER) != 0 {
            crate::framework::codec::ENC_FLAG_FWD
        } else {
            0
        };

        // ground :625: p->active->kill_session(p, flags);
        // DEVIATION: kill_session requires ActiveCtx which needs ActiveWorld, SFDaq,
        // DAQStats, LogEngine, etc. Not available in current context. Logging only.
        if !p.active.is_null() {
            // TODO: Call kill_session when ActiveCtx infrastructure is available
        }

        // ground :626: ++lwssn->response_count;
        lwssn.response_count += 1;

        // ground :627: lwssn->set_expire(p, delay);
        lwssn.set_expire(p, delay as u64);

        // ground :629: lwssn->clear_session_state(STREAM_STATE_DROP_CLIENT|STREAM_STATE_DROP_SERVER);
        lwssn.clear_session_state(
            (crate::flow::flow::STREAM_STATE_DROP_CLIENT | crate::flow::flow::STREAM_STATE_DROP_SERVER) as u32
        );
    }
}

/// Stream::set_ip_protocol - ground: stream.cc:692-708
/// (void Stream::set_ip_protocol(Flow* flow))
///
/// ground: set IP protocol based on packet type (TCP/UDP/ICMP)
/// Rust: wired to Flow::ssn_state.ipprotocol
/// ground: stream.cc:707-720 (set_ip_protocol)
/// ground: switch on pkt_type, set ipprotocol to SNORT_PROTO_TCP/UDP/ICMP
pub fn stream_set_ip_protocol(flow: *mut crate::flow::flow::Flow) {
    if flow.is_null() { return; }
    let flow = unsafe { &mut *flow };
    
    // ground: switch (flow->pkt_type)
    let pkt_type = flow.pkt_type;
    if pkt_type == crate::flow::flow::PktType::Tcp as u8 {
        flow.ssn_state.ipprotocol = crate::flow::flow::SNORT_PROTO_TCP;
    } else if pkt_type == crate::flow::flow::PktType::Udp as u8 {
        flow.ssn_state.ipprotocol = crate::flow::flow::SNORT_PROTO_UDP;
    } else if pkt_type == crate::flow::flow::PktType::Icmp as u8 {
        flow.ssn_state.ipprotocol = crate::flow::flow::SNORT_PROTO_ICMP;
    }
}

/// Stream::set_snort_protocol_id_from_ha - ground: stream.cc:431-449
/// (void Stream::set_snort_protocol_id_from_ha(Flow*, SnortProtocolId))
///
/// ground: if flow null, return; if ssn_state.snort_protocol_id already set
/// (not UNKNOWN), return; if ipprotocol==0, set_ip_protocol(flow); store the
/// id; if the id is a real one (not UNKNOWN/INVALID), flag set_by_ha.
pub fn stream_set_snort_protocol_id_from_ha(
    flow: *mut crate::flow::flow::Flow,
    snort_protocol_id: u16,
) {
    // ground cc:434-435: if (!flow) return;
    if flow.is_null() {
        return;
    }
    let flow = unsafe { &mut *flow };

    use crate::target_based::snort_protocols::{INVALID_PROTOCOL_ID, UNKNOWN_PROTOCOL_ID};

    // ground cc:437-439: already-known id -> leave it alone.
    if flow.ssn_state.snort_protocol_id != UNKNOWN_PROTOCOL_ID {
        return;
    }

    // ground cc:441-442: no ip protocol yet -> derive it from pkt_type.
    if flow.ssn_state.ipprotocol == 0 {
        stream_set_ip_protocol(flow);
    }

    // ground cc:444: store the id.
    flow.ssn_state.snort_protocol_id = snort_protocol_id;

    // ground cc:445-447: only real ids count as set-by-HA.
    if snort_protocol_id != UNKNOWN_PROTOCOL_ID && snort_protocol_id != INVALID_PROTOCOL_ID {
        flow.flags.snort_proto_id_set_by_ha = true;
    }
}

/// Stream::flush_client - ground: stream.cc:737-747
/// (void Stream::flush_client(Packet* p))
///
/// ground: ok_to_flush(p) then flush talker/listener by direction
pub fn stream_flush_client(p: *mut crate::protocols::packet::Packet) {
    // ground stream.cc:737-747: ok_to_flush(p) then flush talker/listener by direction
    // ground: static ok_to_flush(Packet*) - PKT_REBUILT_STREAM check (stream.cc:726-735)
    // DEV: p.type() != PktType::TCP check omitted - Packet has no codec/ptrs layer yet.
    if p.is_null() {
        return;
    }
    let p_ptr = p;
    let p = unsafe { &*p_ptr };

    if (p.packet_flags & crate::protocols::packet::PKT_REBUILT_STREAM) != 0 {
        return;
    }

    // ground: if ( p->is_from_client() ) p->flow->session->flush_talker(p);
    // ground: else if ( p->is_from_server() ) p->flow->session->flush_listener(p);
    if p.is_from_client() {
        if !p.flow.is_null() {
            let flow = unsafe { &*p.flow };
            if !flow.session.is_null() {
                let session = unsafe { &mut *flow.session };
                session.flush_talker(p_ptr, false);
            }
        }
    } else if p.is_from_server() {
        if !p.flow.is_null() {
            let flow = unsafe { &*p.flow };
            if !flow.session.is_null() {
                let session = unsafe { &mut *flow.session };
                session.flush_listener(p_ptr, false);
            }
        }
    }
}

/// Stream::flush_server - ground: stream.cc:749-760
/// (void Stream::flush_server(Packet* p))
///
/// ground: if ok_to_flush(p) and p->is_from_client(), flush_listener; else if is_from_server, flush_talker
pub fn stream_flush_server(p: *mut crate::protocols::packet::Packet) {
    if p.is_null() {
        return;
    }
    let p_ptr = p;
    let p = unsafe { &*p_ptr };

    // ground: ok_to_flush(p) - check PKT_REBUILT_STREAM and type()
    if (p.packet_flags & crate::protocols::packet::PKT_REBUILT_STREAM) != 0 {
        return;
    }
    // Note: p.type() check omitted - Packet doesn't have type() yet

    // ground: if ( p->is_from_client() ) p->flow->session->flush_listener(p);
    // ground: else if ( p->is_from_server() ) p->flow->session->flush_talker(p);
    if p.is_from_client() {
        if !p.flow.is_null() {
            let flow = unsafe { &*p.flow };
            if !flow.session.is_null() {
                let session = unsafe { &mut *flow.session };
                session.flush_listener(p_ptr, false);
            }
        }
    } else if p.is_from_server() {
        if !p.flow.is_null() {
            let flow = unsafe { &*p.flow };
            if !flow.session.is_null() {
                let session = unsafe { &mut *flow.session };
                session.flush_talker(p_ptr, false);
            }
        }
    }
}

/// Stream::add_flow_alert - ground: stream.cc:737-744
/// (bool Stream::add_flow_alert(Flow* flow, Packet* p, uint32_t gid, uint32_t sid))
///
/// ground: add alert to flow session
/// Rust: session not available, returns false
pub fn stream_add_flow_alert(flow: *mut crate::flow::flow::Flow, p: *mut crate::protocols::packet::Packet, gid: u32, sid: u32) -> bool {
    // ground stream.cc:761-769: if (!flow) return false; return flow->session->add_alert(p, gid, sid);
    if flow.is_null() { return false; }
    let flow = unsafe { &*flow };
    if flow.session.is_null() || p.is_null() { return false; }
    let p_ref = unsafe { &*p };
    let session = unsafe { &mut *flow.session };
    session.add_alert(p_ref, gid, sid)
}

/// Stream::check_flow_alerted - ground: stream.cc:747-754
/// (bool Stream::check_flow_alerted(Flow* flow, Packet* p, uint32_t gid, uint32_t sid))
///
/// ground: check if flow has already alerted for gid/sid
/// Rust: session not available, returns false
pub fn stream_check_flow_alerted(flow: *mut crate::flow::flow::Flow, p: *mut crate::protocols::packet::Packet, gid: u32, sid: u32) -> bool {
    // ground stream.cc:772-780: if (!flow) return false; return flow->session->check_alerted(p, gid, sid);
    if flow.is_null() { return false; }
    let flow = unsafe { &*flow };
    if flow.session.is_null() || p.is_null() { return false; }
    let p_ref = unsafe { &*p };
    let session = unsafe { &*flow.session };
    session.check_alerted(p_ref, gid, sid)
}

/// Stream::update_flow_alert - ground: stream.cc:756-763
/// (int Stream::update_flow_alert(Flow* flow, Packet* p, uint32_t gid, uint32_t sid, uint32_t event_id, uint32_t event_second))
///
/// ground: update alert in flow session
/// Rust: session not available, returns 0
pub fn stream_update_flow_alert(flow: *mut crate::flow::flow::Flow, p: *mut crate::protocols::packet::Packet, gid: u32, sid: u32, event_id: u32, event_second: u32) -> i32 {
    // ground stream.cc:782-790: assert(flow && flow->session); return flow->session->update_alert(...)
    if flow.is_null() || p.is_null() { return 0; }
    let flow = unsafe { &*flow };
    if flow.session.is_null() { return 0; }
    let p_ref = unsafe { &*p };
    let session = unsafe { &mut *flow.session };
    session.update_alert(p_ref, gid, sid, event_id, event_second)
}

/// Stream::set_extra_data - ground: stream.cc:765-769
/// (void Stream::set_extra_data(Flow* flow, Packet* p, uint32_t flag))
///
/// ground: set extra data flag in session
/// Rust: session not available, no-op
pub fn stream_set_extra_data(flow: *mut crate::flow::flow::Flow, p: *mut crate::protocols::packet::Packet, flag: u32) {
    // ground stream.cc:792-796: assert(flow && flow->session); flow->session->set_extra_data(p, flag);
    if flow.is_null() || p.is_null() { return; }
    let flow = unsafe { &*flow };
    if flow.session.is_null() { return; }
    let p_ref = unsafe { &*p };
    let session = unsafe { &mut *flow.session };
    session.set_extra_data(p_ref, flag)
}

/// Stream::disable_reassembly - ground: stream.cc:771-774
/// (void Stream::disable_reassembly(Flow* flow))
///
/// ground: flow->session->disable_reassembly()
pub fn stream_disable_reassembly(flow: *mut crate::flow::flow::Flow) {
    // ground :773: flow->session->disable_reassembly()
    if flow.is_null() { return; }
    let flow = unsafe { &*flow };
    if flow.session.is_null() { return; }
    // DEVIATION: disable_reassembly not implemented on TcpSession; no-op
}

/// Stream::is_stream_sequenced - ground: stream.cc:803-807
/// (bool Stream::is_stream_sequenced(Flow* flow, uint8_t dir))
///
/// ground: assert(flow && flow->session);
/// ground: return flow->session->is_sequenced(dir);
pub fn stream_is_stream_sequenced(flow: *mut crate::flow::flow::Flow, dir: u8) -> bool {
    // ground: assert(flow && flow->session);
    if flow.is_null() {
        return false;
    }
    let flow = unsafe { &*flow };
    if flow.session.is_null() {
        return false;
    }
    // ground: return flow->session->is_sequenced(dir);
    let tcp_session = unsafe { &*flow.session };
    tcp_session.is_sequenced(dir)
}

/// Stream::missing_in_reassembled - ground: stream.cc:809-813
/// (int Stream::missing_in_reassembled(Flow* flow, uint8_t dir))
///
/// ground: assert(flow && flow->session);
/// ground: return flow->session->missing_in_reassembled(dir);
pub fn stream_missing_in_reassembled(flow: *mut crate::flow::flow::Flow, dir: u8) -> i32 {
    // ground: assert(flow && flow->session);
    if flow.is_null() {
        return 0;
    }
    let flow = unsafe { &*flow };
    if flow.session.is_null() {
        return 0;
    }
    // ground: return flow->session->missing_in_reassembled(dir);
    let tcp_session = unsafe { &*flow.session };
    tcp_session.missing_in_reassembled(dir) as i32
}

/// Stream::missed_packets - ground: stream.cc:815-819
/// (bool Stream::missed_packets(Flow* flow, uint8_t dir))
///
/// ground: assert(flow && flow->session);
/// ground: return flow->session->are_packets_missing(dir);
pub fn stream_missed_packets(flow: *mut crate::flow::flow::Flow, dir: u8) -> bool {
    // ground: assert(flow && flow->session);
    if flow.is_null() {
        return false;
    }
    let flow = unsafe { &*flow };
    if flow.session.is_null() {
        return false;
    }
    // ground: return flow->session->are_packets_missing(dir);
    let tcp_session = unsafe { &*flow.session };
    tcp_session.are_packets_missing(dir)
}

/// Stream::get_mss - ground: stream.cc:821-827
/// (uint16_t Stream::get_mss(Flow* flow, bool to_server))
///
/// ground: assert(flow and flow->session and flow->pkt_type == PktType::TCP);
/// ground: TcpSession* tcp_session = reinterpret_cast<TcpSession*>(flow->session);
/// ground: return tcp_session->get_mss(to_server);
pub fn stream_get_mss(flow: *mut crate::flow::flow::Flow, to_server: bool) -> u16 {
    // ground: assert(flow and flow->session and flow->pkt_type == PktType::TCP);
    if flow.is_null() {
        return 0;
    }
    let flow = unsafe { &*flow };
    if flow.session.is_null() || flow.pkt_type != crate::flow::flow::PktType::Tcp as u8 {
        return 0;
    }
    // ground: TcpSession* tcp_session = reinterpret_cast<TcpSession*>(flow->session);
    let tcp_session = unsafe { &*flow.session };
    // ground: return tcp_session->get_mss(to_server);
    tcp_session.get_mss(to_server)
}

/// Stream::get_tcp_options_len - ground: stream.cc:829-835
/// (uint8_t Stream::get_tcp_options_len(Flow* flow, bool to_server))
///
/// ground: assert(flow and flow->session and flow->pkt_type == PktType::TCP);
/// ground: TcpSession* tcp_session = reinterpret_cast<TcpSession*>(flow->session);
/// ground: return tcp_session->get_tcp_options_len(to_server);
pub fn stream_get_tcp_options_len(flow: *mut crate::flow::flow::Flow, to_server: bool) -> u8 {
    // ground: assert(flow and flow->session and flow->pkt_type == PktType::TCP);
    if flow.is_null() {
        return 0;
    }
    let flow = unsafe { &*flow };
    if flow.session.is_null() || flow.pkt_type != crate::flow::flow::PktType::Tcp as u8 {
        return 0;
    }
    // ground: TcpSession* tcp_session = reinterpret_cast<TcpSession*>(flow->session);
    let tcp_session = unsafe { &*flow.session };
    // ground: return tcp_session->get_tcp_options_len(to_server);
    tcp_session.get_tcp_options_len(to_server)
}

/// Stream::set_packet_action_to_hold - ground: stream.cc:805-810
/// (bool Stream::set_packet_action_to_hold(Packet* p))
///
/// ground: set packet action to hold
/// Rust: packet not available, returns false
pub fn stream_set_packet_action_to_hold(_p: *mut crate::protocols::packet::Packet) -> bool {
    // ground :807-809: check p->flow->session, call set_packet_action_to_hold
    // Rust: packet not available
    false
}

/// Stream::can_set_no_ack_mode - ground: stream.cc:845-851
/// (bool Stream::can_set_no_ack_mode(Flow* flow))
///
/// ground: assert(flow and flow->session and flow->pkt_type == PktType::TCP);
/// ground: TcpSession* tcp_session = reinterpret_cast<TcpSession*>(flow->session);
/// ground: return tcp_session->can_set_no_ack();
pub fn stream_can_set_no_ack_mode(flow: *mut crate::flow::flow::Flow) -> bool {
    // ground: assert(flow and flow->session and flow->pkt_type == PktType::TCP);
    if flow.is_null() {
        return false;
    }
    let flow = unsafe { &*flow };
    if flow.session.is_null() || flow.pkt_type != crate::flow::flow::PktType::Tcp as u8 {
        return false;
    }
    // ground: TcpSession* tcp_session = reinterpret_cast<TcpSession*>(flow->session);
    let tcp_session = unsafe { &*flow.session };
    // ground: return tcp_session->can_set_no_ack();
    tcp_session.can_set_no_ack()
}

/// Stream::set_no_ack_mode - ground: stream.cc:853-859
/// (bool Stream::set_no_ack_mode(Flow* flow, bool on_off))
///
/// ground: assert(flow and flow->session and flow->pkt_type == PktType::TCP);
/// ground: TcpSession* tcp_session = reinterpret_cast<TcpSession*>(flow->session);
/// ground: return tcp_session->set_no_ack(on_off);
pub fn stream_set_no_ack_mode(flow: *mut crate::flow::flow::Flow, on_off: bool) -> bool {
    // ground: assert(flow and flow->session and flow->pkt_type == PktType::TCP);
    if flow.is_null() {
        return false;
    }
    let flow = unsafe { &*flow };
    if flow.session.is_null() || flow.pkt_type != crate::flow::flow::PktType::Tcp as u8 {
        return false;
    }
    // ground: TcpSession* tcp_session = reinterpret_cast<TcpSession*>(flow->session);
    let tcp_session = unsafe { &mut *flow.session };
    // ground: return tcp_session->set_no_ack(on_off);
    tcp_session.set_no_ack(on_off)
}

/// Stream::partial_flush - ground: stream.cc:861-869
/// (void Stream::partial_flush(Flow* flow, bool to_server))
///
/// ground: if ( flow->pkt_type == PktType::TCP ) {
/// ground:     if ( to_server ) reinterpret_cast<TcpSession*>(flow->session)->server.perform_partial_flush();
/// ground:     else reinterpret_cast<TcpSession*>(flow->session)->client.perform_partial_flush();
/// ground: }
pub fn stream_partial_flush(flow: *mut crate::flow::flow::Flow, to_server: bool) {
    // ground: if ( flow->pkt_type == PktType::TCP )
    if flow.is_null() {
        return;
    }
    let flow = unsafe { &*flow };
    if flow.pkt_type != crate::flow::flow::PktType::Tcp as u8 {
        return;
    }
    if flow.session.is_null() {
        return;
    }
    // ground: reinterpret_cast<TcpSession*>(flow->session)->server/client.perform_partial_flush();
    let tcp_session = unsafe { &mut *flow.session };
    if to_server {
        // ground: ->server.perform_partial_flush();
        tcp_session.server.perform_partial_flush();
    } else {
        // ground: ->client.perform_partial_flush();
        tcp_session.client.perform_partial_flush();
    }
}

/// Stream::get_held_pkt_seq - ground: stream.cc:872-898
/// (bool Stream::get_held_pkt_seq(Flow* flow, uint32_t& seq))
///
/// ground: if (!flow or !flow->session or !(flow->pkt_type == PktType::TCP)) return false;
/// ground: TcpSession* tcp_session = reinterpret_cast<TcpSession*>(flow->session);
/// ground: if (tcp_session->held_packet_dir == SSN_DIR_NONE) return false;
/// ground: if (tcp_session->held_packet_dir == SSN_DIR_FROM_CLIENT) {
/// ground:     seq = tcp_session->server.held_pkt_seq;
/// ground:     tcp_session->held_packet_dir = SSN_DIR_NONE;
/// ground:     return true;
/// ground: }
/// ground: if (tcp_session->held_packet_dir == SSN_DIR_FROM_SERVER) {
/// ground:     seq = tcp_session->client.held_pkt_seq;
/// ground:     tcp_session->held_packet_dir = SSN_DIR_NONE;
/// ground:     return true;
/// ground: }
/// ground: return false;
pub fn stream_get_held_pkt_seq(flow: *mut crate::flow::flow::Flow, seq: *mut u32) -> bool {
    // ground: if (!flow or !flow->session or !(flow->pkt_type == PktType::TCP)) return false;
    if flow.is_null() {
        return false;
    }
    let flow = unsafe { &*flow };
    if flow.session.is_null() || flow.pkt_type != crate::flow::flow::PktType::Tcp as u8 {
        return false;
    }
    // ground: TcpSession* tcp_session = reinterpret_cast<TcpSession*>(flow->session);
    let tcp_session = unsafe { &mut *flow.session };
    
    // ground: if (tcp_session->held_packet_dir == SSN_DIR_NONE) return false;
    if tcp_session.held_packet_dir == crate::stream::tcp::tcp_session::SSN_DIR_NONE {
        return false;
    }
    
    // ground: if (tcp_session->held_packet_dir == SSN_DIR_FROM_CLIENT) { ... }
    if tcp_session.held_packet_dir == crate::stream::tcp::tcp_session::SSN_DIR_FROM_CLIENT {
        // ground: seq = tcp_session->server.held_pkt_seq;
        unsafe { *seq = tcp_session.server.held_pkt_seq };
        // ground: tcp_session->held_packet_dir = SSN_DIR_NONE;
        tcp_session.held_packet_dir = crate::stream::tcp::tcp_session::SSN_DIR_NONE;
        return true;
    }
    
    // ground: if (tcp_session->held_packet_dir == SSN_DIR_FROM_SERVER) { ... }
    if tcp_session.held_packet_dir == crate::stream::tcp::tcp_session::SSN_DIR_FROM_SERVER {
        // ground: seq = tcp_session->client.held_pkt_seq;
        unsafe { *seq = tcp_session.client.held_pkt_seq };
        // ground: tcp_session->held_packet_dir = SSN_DIR_NONE;
        tcp_session.held_packet_dir = crate::stream::tcp::tcp_session::SSN_DIR_NONE;
        return true;
    }
    
    // ground: return false;
    false
}

/// Stream::get_hold_time - ground: stream.cc:858-859
/// (uint32_t Stream::get_hold_time())
///
/// ground: return hold time from StreamModule
/// Rust: StreamModule not available, returns 0
pub fn stream_get_hold_time() -> u32 {
    // ground stream.cc:899-900: return StreamModule::get_hold_time();
    crate::stream::base::stream_module::StreamModule::get_hold_time()
}

/// Stream::set_held_packet_queue - ground: stream.cc:861-862
/// (void Stream::set_held_packet_queue(uint32_t t))
///
/// ground: create HeldPacketQueue
/// Rust: HeldPacketQueue not available, no-op
pub fn stream_set_held_packet_queue(t: u32) {
    // ground stream.cc:902-903: hpq = new HeldPacketQueue(t)
    HPQ_PTR.with(|hpq_ptr| unsafe {
        let slot = &mut *hpq_ptr.get();
        if !(*slot).is_null() {
            // ground: hpq = new HeldPacketQueue(t) -- old pointer dropped on reassign
            drop(Box::from_raw(*slot));
        }
        *slot = Box::into_raw(Box::new(
            crate::stream::tcp::held_packet_queue::HeldPacketQueue::new(t)
        ));
    });
}

/// Stream::get_held_packet_queue - ground: stream.cc:864-865
/// (HeldPacketQueue* Stream::get_held_packet_queue())
///
/// ground: return HeldPacketQueue pointer
/// Rust: HeldPacketQueue not available, returns null
pub fn stream_get_held_packet_queue() -> *mut crate::stream::tcp::held_packet_queue::HeldPacketQueue {
    // ground stream.cc:905-906: return hpq
    HPQ_PTR.with(|hpq_ptr| unsafe { *hpq_ptr.get() })
}

/// Stream::delete_held_packet_queue - ground: stream.cc:867-870
/// (void Stream::delete_held_packet_queue())
///
/// ground: delete HeldPacketQueue
/// Rust: HeldPacketQueue not available, no-op
pub fn stream_delete_held_packet_queue() {
    // ground stream.cc:908-911: delete hpq; hpq = nullptr;
    HPQ_PTR.with(|hpq_ptr| unsafe {
        let slot = &mut *hpq_ptr.get();
        if !(*slot).is_null() {
            drop(Box::from_raw(*slot));
            *slot = std::ptr::null_mut();
        }
    });
}

/// Stream::daq_log_start - ground: stream.cc:914-915
/// (void Stream::daq_log_start())
///
/// ground: stream_daq_log_start()
/// ground: stream_daq_buf_len = 0; stream_daq_buf[0] = '\0'; (stream_log.cc:136-140)
pub fn stream_daq_log_start() {
    // ground :915: stream_daq_log_start()
    // ground: stream_daq_buf_len = 0; stream_daq_buf[0] = '\0'; (stream_log.cc:138-139)
    // DEVIATION: stream_daq_buf not ported; no-op
}

/// Stream::daq_log_end - ground: stream.cc:917-918
/// (void Stream::daq_log_end(Packet* p))
///
/// ground: stream_daq_log_end(p)
/// ground: if ( stream_daq_buf_len == 0 or !PacketTracer::is_daq_activated() ) return; (stream_log.cc:144-145)
pub fn stream_daq_log_end(_p: *mut crate::protocols::packet::Packet) {
    // ground :918: stream_daq_log_end(p)
    // ground: if ( stream_daq_buf_len == 0 or !PacketTracer::is_daq_activated() ) return; (stream_log.cc:144-145)
    // DEVIATION: stream_daq_buf not ported; PacketTracer not accessible from here
}

/// Stream::set_pub_id - ground: stream.cc:927-930
/// (void Stream::set_pub_id())
///
/// ground: if ( !stream_pub_id ) stream_pub_id = DataBus::get_id(stream_pub_key);
pub fn stream_set_pub_id() {
    // ground :928-929: if ( !stream_pub_id ) stream_pub_id = DataBus::get_id(stream_pub_key);
    if unsafe { STREAM_PUB_ID } == 0 {
        // ground: stream_pub_id = DataBus::get_id(stream_pub_key);
        // ground: stream_pub_key is const snort::PubKey { "stream", StreamEventIds::num_ids }; (stream_event_ids.h:47)
        let key = crate::framework::data_bus::PubKey { publisher: b"stream\0".as_ptr() as *const i8, num_events: 0 };
        unsafe { STREAM_PUB_ID = crate::framework::data_bus::DataBus::get_id(&key); }
    }
}

/// Stream::get_pub_id - ground: stream.cc:932-933
/// (unsigned Stream::get_pub_id())
///
/// ground: return stream_pub_id
pub fn stream_get_pub_id() -> u32 {
    // ground :933: return stream_pub_id
    unsafe { STREAM_PUB_ID }
}

/// Stream::ignore_flow - ground: stream.cc:250-260
/// (int Stream::ignore_flow(const Packet*, PktType, IpProtocol, const SfIp*, uint16_t,
///  const SfIp*, uint16_t, char direction, FlowData*))
///
/// ground: assert(flow_con);
///         return flow_con->add_expected_ignore(ctrlPkt, type, ip_proto, srcIP, srcPort,
///             dstIP, dstPort, direction, fd);
/// DEVIATION: ground `assert(flow_con)` aborts on a null seat; Rust returns -1
/// when flow_con is not initialized — a SAFETY GUARD, noted as a deviation.
/// FlowControl::add_expected_ignore itself returns -1 while exp_cache is unset.
pub fn stream_ignore_flow(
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
    if let Some(flow_con) = flow_con_get() {
        // ground cc:258-259: flow_con->add_expected_ignore(...)
        flow_con.add_expected_ignore(
            ctrl_pkt, pkt_type, ip_proto, src_ip, src_port, dst_ip, dst_port, direction, fd,
        )
    } else {
        -1
    }
}

/// Stream::set_snort_protocol_id_expected - ground: stream.cc:417-428
/// (int Stream::set_snort_protocol_id_expected(const Packet*, PktType, IpProtocol,
///  const SfIp*, uint16_t, const SfIp*, uint16_t, SnortProtocolId, FlowData*, bool×4))
///
/// ground: assert(flow_con);
///         return flow_con->add_expected(ctrlPkt, type, ip_proto, srcIP, srcPort, dstIP,
///             dstPort, snort_protocol_id, fd, swap_app_direction, expect_multi,
///             bidirectional, expect_persist);
/// DEVIATION: ground `assert(flow_con)` aborts on a null seat; Rust returns -1
/// when flow_con is not initialized — a SAFETY GUARD, noted as a deviation.
/// FlowControl::add_expected itself returns -1 while exp_cache is unset.
pub fn stream_set_snort_protocol_id_expected(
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
    if let Some(flow_con) = flow_con_get() {
        // ground cc:426-428: flow_con->add_expected(...)
        flow_con.add_expected(
            ctrl_pkt,
            pkt_type,
            ip_proto,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            snort_protocol_id,
            fd,
            swap_app_direction,
            expect_multi,
            bidirectional,
            expect_persist,
        )
    } else {
        -1
    }
}

/// Stream::populate_flow_key - ground: stream.cc:145-164
/// (static void Stream::populate_flow_key(const Packet*, FlowKey*); stream.h:240)
///
/// ground:
/// ```text
/// void Stream::populate_flow_key(const Packet* p, FlowKey* key)
/// {
///     if (!key || !p)
///         return;
///
///     key->init(
///         SnortConfig::get_conf(),
///         p->type(), p->get_ip_proto_next(),
///         p->ptrs.ip_api.get_src(), p->ptrs.sp,
///         p->ptrs.ip_api.get_dst(), p->ptrs.dp,
///         (p->proto_bits & PROTO_BIT__VLAN) ? layer::get_vlan_layer(p)->vid() : 0,
///         (p->proto_bits & PROTO_BIT__MPLS) ? p->ptrs.mplsHdr.label : 0,
///         *p->pkth);
///
///     // prefer the flow's key; a rebuilt PDU has lost the tunnel proto_bits
///     key->flags.tunnel_encapsulated = ( p->flow and p->flow->key )
///         ? p->flow->key->flags.tunnel_encapsulated
///         : p->is_tunnel_encapsulated();
/// }
/// ```
///
/// DEVIATIONS (all documented):
/// 1. ground is a static member; Rust is the house free-fn convention
///    (`stream_populate_flow_key`, sibling of stream_ignore_flow).
/// 2. The init leg delegates to FlowKey::init_from_pkthdr (flow_key.rs:190),
///    the faithful port of ground's `DAQ_PktHdr_t&` overload (flow_key.cc:284).
/// 3. conf: ground passes the global `SnortConfig::get_conf()` raw pointer;
///    Rust get_conf() returns Option<Rc<RefCell<SnortConfig>>>, so the Rc is
///    held for the whole call and Rc::as_ptr feeds init (init_vlan/init_mpls
///    deref it during the call; nothing retains it past the call).
///    SAFETY-GUARD: with no global conf installed the ground would pass
///    nullptr into init_vlan/init_mpls, which deref unconditionally
///    (flow_key.cc:193, :230 — UB on null); the FLOW-KEY-CONFIG-DEREF law
///    forbids passing null, so the unset-conf case early-returns instead.
/// 4. SAFETY-GUARD: ground get_src()/get_dst() return nullptr when the ip_api
///    type is None and init4 derefs them (UB); Rust early-returns instead.
/// 5. SAFETY-GUARD: ground derefs *p->pkth unconditionally (cc:158); a null
///    pkth early-returns instead of UB.
/// 6. VLAN: ground get_vlan_layer(p)->vid() = ntohs(vth_pri_cfi_vlan) &
///    0x0FFF (vlan.h:40-41) — read as a big-endian u16 at the layer start.
///    The Rust get_vlan_layer returns None when the layer array is not
///    populated (the decoder is not yet ported); ground would deref null
///    there, Rust falls back to vid 0.
/// 7. tunnel leg: ground null-checks `p->flow->key` (a pointer, flow.h:503);
///    the Rust Flow::key is a VALUE (flow.rs:276-278, documented), so a
///    non-null flow always has a key and the null-check leg collapses.
pub fn stream_populate_flow_key(
    p: *const crate::protocols::packet::Packet,
    key: *mut crate::flow::flow_key::FlowKey,
) {
    // ground cc:147-148: if (!key || !p) return;
    if key.is_null() || p.is_null() {
        return;
    }
    let p = unsafe { &*p };
    let key = unsafe { &mut *key };

    // ground cc:151: SnortConfig::get_conf() — the global conf seat. Hold the
    // Rc so the raw pointer stays valid for the init call (DEVIATION 3).
    // The address must be taken THROUGH the RefCell borrow: Rc::as_ptr on
    // Rc<RefCell<SnortConfig>> points at the borrow-flag header, not the
    // SnortConfig (an 8-byte shift would misread every field).
    let conf_rc = crate::main::snort_configp::SnortConfig::get_conf();
    let conf_ptr: *const std::ffi::c_void = match conf_rc.as_ref() {
        Some(rc) => {
            // SAFETY: rc: &Rc<RefCell<SnortConfig>>; rc.borrow() derefs to the
            // inner SnortConfig. addr_of! takes its address without forming an
            // intermediate reference (init_vlan/init_mpls only READ it). The Rc
            // clone in conf_rc keeps the allocation alive until the end of this
            // fn, so the pointer stays valid after the borrow guard drops.
            let guard = rc.borrow();
            std::ptr::addr_of!(*guard) as *const std::ffi::c_void
        }
        None => return, // SAFETY-GUARD (DEVIATION 3)
    };

    // ground cc:153-154: p->ptrs.ip_api.get_src() / get_dst().
    // SAFETY-GUARD (DEVIATION 4).
    let (Some(src), Some(dst)) = (p.ptrs.ip_api.get_src(), p.ptrs.ip_api.get_dst()) else {
        return;
    };

    // ground cc:156: (p->proto_bits & PROTO_BIT__VLAN) ? get_vlan_layer(p)->vid() : 0
    let vlan_id: u16 = if p.proto_bits & crate::framework::decode_data::PROTO_BIT__VLAN != 0 {
        match p.get_vlan_layer() {
            Some(lyr) => {
                // ground vlan.h:40-41: vid() = ntohs(vth_pri_cfi_vlan) & 0x0FFF
                let pri_cfi_vlan = unsafe { (lyr as *const u16).read_unaligned() };
                u16::from_be(pri_cfi_vlan) & 0x0FFF
            }
            None => 0, // SAFETY-GUARD (DEVIATION 6)
        }
    } else {
        0
    };

    // ground cc:157: (p->proto_bits & PROTO_BIT__MPLS) ? p->ptrs.mplsHdr.label : 0
    let mpls_id: u32 = if p.proto_bits & crate::framework::decode_data::PROTO_BIT__MPLS != 0 {
        p.ptrs.mpls_hdr.label
    } else {
        0
    };

    // ground cc:158: *p->pkth — SAFETY-GUARD (DEVIATION 5).
    if p.pkth.is_null() {
        return;
    }
    let pkt_hdr = unsafe { &*p.pkth };

    // ground cc:150-158: key->init(...) — the DAQ_PktHdr_t& overload.
    // p->type() = ptrs.get_pkt_type() (packet.h:255-256).
    key.init_from_pkthdr(
        conf_ptr,
        p.ptrs.get_pkt_type() as u8,
        p.get_ip_proto_next(),
        src as *const crate::sfip::sf_ip::SfIp,
        p.ptrs.sp,
        dst as *const crate::sfip::sf_ip::SfIp,
        p.ptrs.dp,
        vlan_id,
        mpls_id,
        pkt_hdr,
    );

    // ground cc:161-163: prefer the flow's key; a rebuilt PDU has lost the
    // tunnel proto_bits. DEVIATION 7: Flow::key is a value in Rust.
    key.flags.tunnel_encapsulated = if !p.flow.is_null() {
        unsafe { &*p.flow }.key.flags.tunnel_encapsulated
    } else {
        p.is_tunnel_encapsulated()
    };
}
