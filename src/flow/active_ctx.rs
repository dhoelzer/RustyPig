//! `src/flow/active_ctx.rs` — the ActiveCtx production assembly for the
//! `FlowControl::process` stale-packet drop path (`drop_stale_packet`,
//! ground flow_control.cc:486-495).
//!
//! THE PROBLEM. The ground `p->active->drop_packet(p)` (active.cc:766-772)
//! rides the C file-statics world (`ActiveWorld`), the per-packet config
//! (`p->context->conf`, an `ActiveConfigReadFace`), and the DAQ metadata
//! legs. The Rust `Active::drop_packet` (active.rs:1988) takes an
//! `ActiveCtx<'a>` — an 11-field bundle (active.rs:894-911) whose legs C
//! reads straight off the C statics. Before this module NO production code
//! assembled an `ActiveCtx`: only the parity twin's harness did
//! (tests/act_parity_test.rs :679-693, the `cx()` builder — the structural
//! template cited below).
//!
//! THE SEAT LAW (the DEV-006 family). The C file-statics the ctx legs
//! stand in for (`s_attempts`/`s_suspend`/`s_suspend_reason`, cc :72-:74)
//! are thread-scoped, so the Rust world + DAQ legs ride `thread_local!`
//! RefCell seats (the act_pass.rs :32 / periodic.rs :47 precedent). The
//! provider seams (`encode`/`io`/`stream`/`detection`/`dnet`) have NO
//! production provider in this port — the ground bodies behind them
//! (packet_manager encode trio, sfdaq_instance ioctls, stream statics,
//! detection statics, libdnet wall) are UNPORTED — so the seat carries
//! the cited no-op faces (the DEVIATION below). `drop_packet` ->
//! `update_status` -> `update_status_actionable` (active.rs:1862-1889)
//! reads ONLY `ctx.conf` + `ctx.daq` + `ctx.world`; the five seam legs are
//! NEVER touched on this path (the minimal-ctx inference, pinned by the
//! twin).
//!
//! THE PACKET FACE. Ground `Packet` is the C `snort::Packet`; the Rust
//! twin at protocols/packet.rs carries the public fields the face reads
//! (`pkth` :49, `dsize` :53, `packet_flags` :16, `flow` :13,
//! `disable_inspect` :80, `ptrs.tcph` :115 via DecodeData). The adapter
//! below binds those fields to `ActivePacketFace` (active.rs:825-893) —
//! the production counterpart of the twin's `PacketTwin` mock
//! (tests/act_parity_test.rs :444-496). The action-slot trio
//! (`install_action`/`take_action`/`clear_action`) lands the cited
//! deviation: the C `ActiveAction** action` slot (packet.h:151-154) has
//! no Rust owner yet, so the slot legs no-op (the `drop_stale_packet`
//! path NEVER installs an action — cited at the call site, cc:486-495).
//!
//! THE TRACER LEG. Ground `PacketTracer::is_active()` is a C static
//! (packet_tracer.h:73); the Rust tracer is a caller-owned INSTANCE
//! (packet_tracer.rs SINGLETON LAW :12-:32 — NO thread_local, NO static
//! mut, ZERO unsafe). With no tracer instance threaded through the
//! flow-control path, `pt: None` (the `Option` leg, DEV-011) — the
//! `pt_is_active()` face (active.rs:916-918) then reads false, matching
//! the C face with no tracer activated.

use crate::packet_io::active::{
    ActionPriority, Active, ActiveActionFace, ActiveConfigReadFace, ActiveCtx, ActiveEncodeFace,
    ActiveFlowFace, ActiveIoFace, ActivePacketFace, ActiveWorld, DetectionSeam, DnetFace,
    DioctlDirectInjectPayload, DioctlDirectInjectReset, EthHandleFace, IpHandleFace, StreamSeam,
    TcpResponse, UnreachResponse,
};
use crate::packet_io::sfdaq::SFDaq;
use crate::packet_io::sfdaq_instance::DAQStats;
use crate::log::messages::LogEngine;
use crate::protocols::packet::Packet;
use std::cell::RefCell;

// ---------------------------------------------------------------------------
// The five provider seams — cited no-op faces (the UNPORTED-provider
// DEVIATION). Each body carries the ground cite of the C leg it stands in
// for. NONE of these is reachable from `drop_stale_packet` (the minimal-
// ctx inference: update_status_actionable reads conf+daq+world only).
// ---------------------------------------------------------------------------

/// packet_manager.h :105-:116 — the encode trio. The C `PacketManager`
/// statics are UNPORTED (the CITE-NEVER-LAND law, active.rs :703-:720);
/// the seat face returns the C nullptr default (None = "no response").
#[derive(Default)]
pub struct CtxEncode;

impl ActiveEncodeFace for CtxEncode {
    fn encode_response(
        &mut self,
        _resp: TcpResponse,
        _flags: u64,
        _pkt: &dyn ActivePacketFace,
        _payload: &[u8],
    ) -> Option<&[u8]> {
        None // the C nullptr default face (active.rs :712, DEV-018)
    }
    fn encode_reject(
        &mut self,
        _resp: UnreachResponse,
        _flags: u64,
        _pkt: &dyn ActivePacketFace,
    ) -> Option<&[u8]> {
        None // the C nullptr default face
    }
    fn encode_get_max_payload(&self, _pkt: &dyn ActivePacketFace) -> u16 {
        0 // UNPORTED provider; the drop path never reads this
    }
}

/// sfdaq_instance.h — the per-packet DAQ io seam. The C legs run on
/// `p->daq_instance` (SFDAQInstance); with no instance threaded through
/// the flow-control path the C cc :800/:825 nullptr face lands (the
/// `pool_and_batch` None arm, active.rs :757-:761).
#[derive(Default)]
pub struct CtxIo;

impl ActiveIoFace for CtxIo {
    fn direct_inject_reset(&mut self, _req: &DioctlDirectInjectReset) -> i32 {
        0 // DAQ_SUCCESS; the C nullptr-instance face never reaches an ioctl
    }
    fn direct_inject_payload(&mut self, _req: &DioctlDirectInjectPayload<'_>) -> i32 {
        0 // DAQ_SUCCESS; the C nullptr-instance face never reaches an ioctl
    }
    fn pool_and_batch(&self, _daq_msg: u64) -> Option<(u32, u32)> {
        None // the C `!p->daq_instance` nullptr face (cc :825-:826)
    }
    fn set_packet_verdict_reason(&mut self, _msg: u64, _verdict_reason: u8) {
        // the C leg rides p->daq_instance (cc :1073); None-instance = no-op
    }
}

/// stream.h :150/:154/:192 — the Stream statics. UNPORTED (the C
/// `Stream::block_flow`/`drop_flow`/`init_active_response` statics have no
/// Rust home yet); the seat face is a cited no-op.
#[derive(Default)]
pub struct CtxStream;

impl StreamSeam for CtxStream {
    fn block_flow(&mut self, _pkt: &mut dyn ActivePacketFace) {
        // stream.h:154 UNPORTED static
    }
    fn drop_flow(&mut self, _pkt: &mut dyn ActivePacketFace) {
        // stream.h:150 UNPORTED static
    }
    fn init_active_response(&mut self, _pkt: &mut dyn ActivePacketFace) {
        // stream.h:192 UNPORTED static
    }
}

/// detection_engine.h :90/:105 — the DetectionEngine statics. UNPORTED;
/// the seat face is a cited no-op.
#[derive(Default)]
pub struct CtxDetection;

impl DetectionSeam for CtxDetection {
    fn disable_all(&mut self, _pkt: &mut dyn ActivePacketFace) {
        // de.h:105 UNPORTED static
    }
    fn clear_replacement(&mut self) {
        // de.h:90 UNPORTED static
    }
}

/// utils/dnet_header.h — the libdnet wall (cc :37). UNPORTED; the seat
/// face returns the C open-fail arm (None).
#[derive(Default)]
pub struct CtxDnet;

impl DnetFace for CtxDnet {
    fn eth_open(&mut self, _dev: &str) -> Option<Box<dyn EthHandleFace>> {
        None // the C eth_open fail arm; libdnet UNPORTED
    }
    fn ip_open(&mut self) -> Option<Box<dyn IpHandleFace>> {
        None // the C ip_open fail arm; libdnet UNPORTED
    }
}

// ---------------------------------------------------------------------------
// The production ActivePacketFace adapter over the raw Packet.
// ---------------------------------------------------------------------------

/// The production `ActivePacketFace` over a borrowed `Packet`. Ground
/// `Packet` fields (protocols/packet.rs): `pkth` :49 (`*const
/// DAQ_PktHdr_t`), `dsize` :53 (u16), `packet_flags` :16 (u64), `flow` :13
/// (`*mut Flow`), `disable_inspect` :80 (bool), `ptrs.tcph` :115 (`*const
/// TCPHdr`). The raw-ptr legs deref under the caller's non-null contract
/// (the `drop_stale_packet` call site guarantees a live packet + flow).
pub struct PacketFace<'a> {
    p: &'a mut Packet,
    /// The lazily-built `p->flow` attach face (the twin's `flow:
    /// Option<FlowTwin>` field, tests/act_parity_test.rs :437). The
    /// ground `drop_stale_packet` (cc:486-495) NEVER touches `p->flow`,
    /// but the trait face must be faithful: built on first `flow_mut()`
    /// from the raw `p.flow` pointer (the caller's non-null contract).
    flow_face: Option<FlowFace<'a>>,
}

impl<'a> PacketFace<'a> {
    /// Bind the adapter to a mutable packet borrow. The caller guarantees
    /// `pkth`/`ptrs.tcph` are non-null when the corresponding face reads.
    pub fn new(p: &'a mut Packet) -> Self {
        PacketFace { p, flow_face: None }
    }
}

impl ActivePacketFace for PacketFace<'_> {
    /// packet.h:255-:256 `PktType type() { return ptrs.get_pkt_type(); }`
    /// — the u8 ordinal face (active.rs :828).
    fn type_(&self) -> u8 {
        self.p.r#type() as u8
    }
    /// packet.h:160 `DAQ_PktHdr_t* pkth` -> `pkth->flags` (the u32 face,
    /// active.rs :835). The raw-ptr deref rides the caller's non-null
    /// contract (RAW-POINTER MUTABILITY CAST LAW: read, never write, here).
    fn pkth_flags(&self) -> u32 {
        unsafe { (*self.p.pkth).flags }
    }
    /// packet.h:157 `uint16_t dsize` widened to the u32 face (active.rs
    /// :837).
    fn dsize(&self) -> u32 {
        self.p.dsize as u32
    }
    /// packet.h:136 `uint64_t packet_flags` narrowed to the u32 face
    /// (active.rs :840) — the C uint64->uint32 implicit narrowing rides
    /// the caller, cited.
    fn packet_flags(&self) -> u32 {
        self.p.packet_flags as u32
    }
    /// the `|=` face (active.rs :841, cc :855) — the C `packet_flags |=`
    /// leg.
    fn packet_flags_bor(&mut self, mask: u32) {
        self.p.packet_flags |= mask as u64;
    }
    /// packet.h:148 `Flow* flow` non-null face (active.rs :843).
    fn flow_present(&self) -> bool {
        !self.p.flow.is_null()
    }
    /// flow.h:562 `bool use_direct_inject` via the attached flow (active.rs
    /// :847); the C nullptr-flow face reads false.
    fn flow_uses_direct_inject(&self) -> bool {
        if self.p.flow.is_null() {
            false
        } else {
            unsafe { (*self.p.flow).flags.use_direct_inject }
        }
    }
    /// the `p->flow` attach face as `&mut dyn ActiveFlowFace` (active.rs
    /// :848); the C nullptr-flow face reads None. The wrapper is built on
    /// first call and OWNED by `PacketFace` (the twin's `flow:
    /// Option<FlowTwin>` field, tests/act_parity_test.rs :437/:466-:468 —
    /// the stack-local wrapper can't outlive the call, the twin owns it).
    fn flow_mut(&mut self) -> Option<&mut dyn ActiveFlowFace> {
        if self.flow_face.is_none() && !self.p.flow.is_null() {
            // SAFETY: the caller guarantees `p.flow` non-null when the
            // flow face is driven (the drop_stale_packet call site: a
            // stale packet always carries its flow). The raw-ptr deref
            // rides the RAW-POINTER MUTABILITY CAST LAW (cast the
            // POINTER, not the dereferenced value).
            let f: &mut crate::flow::flow::Flow =
                unsafe { &mut *(self.p.flow as *mut crate::flow::flow::Flow) };
            self.flow_face = Some(FlowFace::new(f));
        }
        self.flow_face.as_mut().map(|f| f as &mut dyn ActiveFlowFace)
    }
    /// decode_data.h:166 `const TCPHdr* tcph` -> `th_flags` (active.rs
    /// :850); the C nullptr-tcph face reads None.
    fn tcph_flags(&self) -> Option<u8> {
        if self.p.ptrs.tcph.is_null() {
            None
        } else {
            Some(unsafe { (*self.p.ptrs.tcph).th_flags })
        }
    }
    /// decode_data.h:166 `const TCPHdr* tcph` -> `th_win` (active.rs
    /// :854, the `ntohs` face rides the provider); None = nullptr-tcph.
    fn tcph_win(&self) -> Option<u16> {
        if self.p.ptrs.tcph.is_null() {
            None
        } else {
            Some(unsafe { (*self.p.ptrs.tcph).th_win })
        }
    }
    /// packet.h:154 `DAQ_Msg_h daq_msg` (active.rs :857) — the C handle
    /// face; the Rust `Packet` carries no daq_msg field yet, so the C
    /// nullptr default (0) lands. (DEVIATION: the daq_msg slot is
    /// unlanded; the drop path never reads it.)
    fn daq_msg(&self) -> u64 {
        0
    }
    /// packet.h:145 `bool disable_inspect` set-true face (active.rs :859).
    fn set_disable_inspect(&mut self) {
        self.p.disable_inspect = true;
    }
    /// packet.h:151-:154 `ActiveAction** action` slot priority (active.rs
    /// :862). The C slot has no Rust owner yet — the None face (the C
    /// nullptr-action face). (DEVIATION: the action slot is unlanded.)
    fn current_action_priority(&self) -> Option<ActionPriority> {
        None
    }
    /// the C `*p->action = a` install leg (active.rs :863). The action
    /// slot is unlanded — cited no-op.
    fn install_action(&mut self, _a: Box<dyn ActiveActionFace>) {
        // packet.h:151-:154 action slot UNLANDED; cited no-op
    }
    /// the C `*p->action` take leg (active.rs :864). The action slot is
    /// unlanded — cited None.
    fn take_action(&mut self) -> Option<Box<dyn ActiveActionFace>> {
        None
    }
    /// the C `*p->action = nullptr` clear leg (active.rs :865). The
    /// action slot is unlanded — cited no-op.
    fn clear_action(&mut self) {
        // packet.h:151-:154 action slot UNLANDED; cited no-op
    }
    /// DEV-022: the `p->active->kill_session(p, ...)` back-pointer
    /// (active.rs :869). The C body calls `p->active->kill_session(...)`;
    /// with no active back-pointer threaded here the seat face is a cited
    /// no-op (the drop_stale_packet path NEVER re-drives kill_session).
    fn kill_session(&mut self, _flags: crate::framework::codec::EncodeFlags, _ctx: &mut ActiveCtx<'_>) {
        // DEV-022 kill_session re-drive; no active back-pointer on this path
    }
}

// ---------------------------------------------------------------------------
// The ActiveFlowFace adapter over the raw Flow (the flow_mut provider).
// ---------------------------------------------------------------------------

/// Ground `Flow` trust legs (flow.rs): `trust` :1213, `stop_deferring_trust`
/// :1102, `try_trust` :1095, `set_state` :1223 (FlowState arg),
/// `finalize_trust` :1656. The adapter binds them to `ActiveFlowFace`
/// (active.rs :876-:882); the C `set_state(uint8_t)` ordinal folds to the
/// `FlowState` enum (the u8 <= Inspect ordering law, flow.h:314-:320).
pub struct FlowFace<'a> {
    f: &'a mut crate::flow::flow::Flow,
}

impl<'a> FlowFace<'a> {
    pub fn new(f: &'a mut crate::flow::flow::Flow) -> Self {
        FlowFace { f }
    }
}

impl ActiveFlowFace for FlowFace<'_> {
    /// flow.cc:249-:255 `void trust()`:
    fn trust(&mut self) {
        self.f.trust();
    }
    /// flow.h:440 `deferred_trust.clear()`:
    fn stop_deferring_trust(&mut self) {
        self.f.stop_deferring_trust();
    }
    /// flow.h:437 `deferred_trust.try_trust()`:
    fn try_trust(&mut self) -> bool {
        self.f.try_trust()
    }
    /// flow.h:314-:320 `set_state(FlowState)` — the C uint8_t ordinal
    /// folds to the FlowState enum (the u8 ordering face). The C
    /// `FlowState : uint8_t` ordinals (flow.h:173-:179: SETUP 0, INSPECT
    /// 1, BLOCK 2, RESET 3, ALLOW 4) map 1:1 onto the Rust repr(u8) enum;
    /// an out-of-range ordinal keeps the current state (the C UB arm has
    /// no Rust analogue — cited).
    fn set_state(&mut self, state: u8) {
        let fs = match state {
            0 => crate::flow::flow::FlowState::Setup,
            1 => crate::flow::flow::FlowState::Inspect,
            2 => crate::flow::flow::FlowState::Block,
            3 => crate::flow::flow::FlowState::Reset,
            4 => crate::flow::flow::FlowState::Allow,
            _ => return, // out-of-range ordinal: keep current (no UB analogue)
        };
        self.f.set_state(fs);
    }
    /// flow.cc the finalize_trust leg (flow.rs:1656):
    fn finalize_trust(&mut self, active: &mut Active) {
        self.f.finalize_trust(active);
    }
}

// ---------------------------------------------------------------------------
// The thread-local ctx seat (the DEV-006 file-statics stand-in).
// ---------------------------------------------------------------------------

/// The per-thread `ActiveCtx` seat. The C file-statics world + the DAQ
/// legs ride `thread_local!` RefCell cells (the act_pass.rs :32 /
/// periodic.rs :47 precedent — the DEV-006 law). `with_ctx` borrows the
/// seat, assembles an `ActiveCtx` over the owned legs + the caller's
/// `&dyn ActiveConfigReadFace` + `&mut dyn ActivePacketFace`, and runs the
/// closure. The `pt` leg is None (no tracer instance on this path; the
/// SINGLETON LAW, packet_tracer.rs :12-:32).
///
/// The legs are `Option<T>` so `with_ctx` can `take()` them into owned
/// locals (the fp_create.rs :4273 / etr.rs :270 `take()` house pattern):
/// `RefMut`'s `DerefMut` cannot yield two simultaneous `&mut` to fields
/// of ONE seat (E0499), so the ctx legs are moved out, borrowed as
/// locals, and restored on return.
#[derive(Default)]
pub struct CtxSeat {
    world: Option<ActiveWorld>,
    daq: Option<SFDaq>,
    daq_stats: Option<DAQStats>,
    log: Option<LogEngine>,
    encode: Option<CtxEncode>,
    io: Option<CtxIo>,
    stream: Option<CtxStream>,
    detection: Option<CtxDetection>,
    dnet: Option<CtxDnet>,
}

impl CtxSeat {
    fn seed() -> Self {
        CtxSeat {
            world: Some(ActiveWorld::new()),
            daq: Some(SFDaq::default()),
            daq_stats: Some(DAQStats::default()),
            log: Some(LogEngine::default()),
            encode: Some(CtxEncode),
            io: Some(CtxIo),
            stream: Some(CtxStream),
            detection: Some(CtxDetection),
            dnet: Some(CtxDnet),
        }
    }
}

thread_local! {
    /// The per-thread ctx seat (the C file-statics, DEV-006). Lazily
    /// seeded from the NSDMI cold face (ActiveWorld::new, active.rs:484).
    static CTX_SEAT: RefCell<CtxSeat> = RefCell::new(CtxSeat::seed());
}

/// Run `f` against an `ActiveCtx` assembled over the thread-local seat.
/// The caller supplies the config read face (`p->context->conf`) and the
/// packet face (`p`). This is the production counterpart of the twin's
/// `cx()` builder (tests/act_parity_test.rs :679-693).
///
/// The seat legs are `take()`n into owned locals (the fp_create.rs :4273
/// house pattern) so the `ActiveCtx` can borrow each as a distinct local
/// `&mut` (rustc rejects two simultaneous `&mut` off one `RefMut`,
/// E0499); the legs are restored on return.
///
/// # Ground cite
/// flow_control.cc:486-495 `drop_stale_packet` — the `p->active->drop_packet(p)`
/// leg rides this ctx (active.cc:766-772).
pub fn with_ctx<R>(
    conf: &dyn ActiveConfigReadFace,
    f: impl FnOnce(&mut ActiveCtx<'_>) -> R,
) -> R {
    CTX_SEAT.with(|seat| {
        let mut s = seat.borrow_mut();
        // take() the legs into owned locals (the E0499 workaround).
        let mut world = s.world.take().expect("ctx seat leg present");
        let mut daq = s.daq.take().expect("ctx seat leg present");
        let mut daq_stats = s.daq_stats.take().expect("ctx seat leg present");
        let mut log = s.log.take().expect("ctx seat leg present");
        let mut encode = s.encode.take().expect("ctx seat leg present");
        let mut io = s.io.take().expect("ctx seat leg present");
        let mut stream = s.stream.take().expect("ctx seat leg present");
        let mut detection = s.detection.take().expect("ctx seat leg present");
        let mut dnet = s.dnet.take().expect("ctx seat leg present");
        let mut ctx = ActiveCtx {
            world: &mut world,
            daq: &mut daq,
            daq_stats: &mut daq_stats,
            log: &mut log,
            conf,
            pt: None, // the tracer leg: no instance on this path (DEV-011)
            encode: &mut encode,
            io: &mut io,
            stream: &mut stream,
            detection: &mut detection,
            dnet: &mut dnet,
        };
        let r = f(&mut ctx);
        // restore the legs (drop the borrow, put the values back).
        s.world = Some(world);
        s.daq = Some(daq);
        s.daq_stats = Some(daq_stats);
        s.log = Some(log);
        s.encode = Some(encode);
        s.io = Some(io);
        s.stream = Some(stream);
        s.detection = Some(detection);
        s.dnet = Some(dnet);
        r
    })
}

/// The `drop_stale_packet` verdict body (flow_control.cc:486-495):
/// `p->active->set_drop_reason("snort"); p->active->drop_packet(p);`
/// rides the ctx. The `disable_inspect` + tracer legs land at the
/// flow_control.rs call site (the `p->disable_inspect = true` +
/// `PacketTracer::is_active()` faces).
///
/// # Ground cite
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
pub fn drop_stale_packet_active(
    conf: &dyn ActiveConfigReadFace,
    active: &mut Active,
    p: &mut dyn ActivePacketFace,
) {
    with_ctx(conf, |ctx| {
        // cc:490 `p->active->set_drop_reason("snort")` (active.cc:1050-1054)
        active.set_drop_reason(&ctx.world, "snort");
        // cc:491 `p->active->drop_packet(p)` (active.cc:766-772, force=false)
        active.drop_packet(ctx, p, false);
    });
}

/// `want_flow` retry-leg drop (ground flow_control.cc:410).
///
/// ```text
/// p->active->drop_packet(p);
/// ```
///
/// The ground `want_flow` retry branch (flow_control.cc:407-418) calls
/// `p->active->drop_packet(p)` with the DEFAULT `force=false`
/// (active.h:106 `void drop_packet(const Packet*, bool force = false)`) and
/// — unlike `drop_stale_packet` (cc:490) — NEVER calls `set_drop_reason`.
/// This helper is the ctx-seat twin of that bare drop leg.
pub fn want_flow_retry_drop(
    conf: &dyn ActiveConfigReadFace,
    active: &mut Active,
    p: &mut dyn ActivePacketFace,
) {
    with_ctx(conf, |ctx| {
        // cc:410 `p->active->drop_packet(p)` (active.cc:766-772, force=false)
        active.drop_packet(ctx, p, false);
    });
}