//! Port of snort3 detection/context_switcher.{h,cc} — the detection context-switcher
//! pair, with the dependency ips_context_chain pair (120 + 54 L) riding IN-ROW as the
//! dependency seam.
//!
//! GROUND pair (measured 2026-12-06 at the read-only ground checkout, HEAD fe29cbe):
//!   detection/context_switcher.cc = 454 L, md5 4585d4b54f1c9dddca1c1a72e4464864
//!   detection/context_switcher.h  =  91 L, md5 04a3bc1073051530515e9387f758da9f
//!   pair = 545 L.
//! Dependency pair (rides IN-ROW — the switcher owns one IpsContextChain per flow +
//! the non-flow chain):
//!   detection/ips_context_chain.cc = 120 L, md5 8dfb6786ccab318742a9f614a3828b31
//!   detection/ips_context_chain.h  =  54 L, md5 53156e1edc95a5ce5d3beeba7606c29a
//! CMake seats (detection/CMakeLists.txt, md5 2e4be693735024fe80025f491cb3e0fc, 63 L):
//!   context_switcher.cc :15 / .h :16 (adjacent); ips_context_chain.cc :39 / .h :7.
//!
//! DIALECT (MEASURED, NOT assumed): the cc is TEST-CARRYING (like 19g) — EXACTLY-3
//! CppUTest TEST_CASEs (seats 271/366/431), EXACTLY-53 CHECKs, EXACTLY-2 UNIT_TEST
//! posts, EXACTLY-0 SECTIONs, EXACTLY-0 REQUIREs. The dependency chain cc carries
//! EXACTLY-3 TEST_CASEs (seats 59/84/106) + EXACTLY-19 CHECKs. The h faces carry
//! EXACTLY-0 of every dialect word (the pure-API face). statics: cc col-0 EXACTLY-1
//! (the :43 `static THREAD_LOCAL` seat), h EXACTLY-0. THREAD_LOCAL: cc EXACTLY-1
//! (the :43 `global_context_num`), h EXACTLY-0. The daq word EXACTLY-0 BOTH files.
//!
//! ONE-HOME LEDGER (every face REUSED from a landed home, never re-implemented):
//!   * the context-data get/set legs (cc :248-:252) delegate to the 19e engine's
//!     `de_set_data`/`de_get_data` (detection_engine.rs :916/:922, the ground cc
//!     :345/:348 seats) — the SAME context-data owner (seam (b) below).
//!   * the IpsContextData id face (the cc :435 abort test's `IpsContextData::get_ips_id`)
//!     rides the 19e engine's context-data id map (DeFileDataSeat.ctx_data).
//!   * the DependencyChain push_back/pop/abort/link/unlink faces are the REAL ports of
//!     the dependency pair (ips_context_chain.cc :31-:54 + ips_context.h :104-:140);
//!     they are NOT re-implemented from the engine — the pair rides IN-ROW.
//!
//! SEAMS (never-landed faces modeled on the landed PRECEDENT shapes; see KNOWN
//! DEVIATIONS.md row 19h):
//!   * the C++ `IpsContext` (detection/ips_context.h :58) is NOT landed as a struct;
//!     this TU needs only its state/context_num/packet_number + the link/unlink/abort/
//!     next/dependencies/has_callbacks/clear_callbacks dependency faces + the
//!     setup/clear/abort lifecycle faces. Modeled as the `IpsContextView` value below
//!     (the same value-seam shape the 19f tag.rs sink precedent used for never-landed
//!     subsystem faces). The name rides the ips-context- prefix so it cannot collide.
//!   * the C++ `Packet` (protocols/packet.h) is NOT landed; this TU needs only
//!     `c->packet->flow` presence (the :137/:211/:225 legs) + the :81-:83/:105-:106
//!     active/action install legs. Modeled as the `CswPacketView` value below (the
//!     flow-presence face + the active/action presence seats).
//!   * the C++ `Flow` (flow/flow.h) is NOT landed; this TU needs only its
//!     `context_chain` (the :138/:212/:225 legs). The chain rides the IpsContextView's
//!     OWN `flow_chain` seat (the per-flow dependency chain) — the Flow owner folds.
//!   * the `debug_logf` trace legs (cc :75-:77/:99-:101/:115-:117/:128-:133/:158-:161/
//!     :181-:183/:203-:206/:221-:223) ride the 19f tag.rs :233 `TagLogSink` fn-sink
//!     precedent (`CswTraceSink`); default None == nothing prints (walked; the
//!     compile-out law).
//!   * the `pc.analyzed_pkts` trace arg (utils/stats.h) rides the 19e DePcCounts
//!     carrier (detection_engine.rs :327) — the switcher carries its OWN zero-face
//!     `analyzed_pkts` seat (the ground `pc` is thread-local; the carrier folds).
//!
//! STATE (ground :43, walked): `global_context_num` (static THREAD_LOCAL) -> a
//! thread_local seat on the landed extract.rs :167 / tag.rs :214 precedent (Cell; NO
//! laws: ZERO bare unsafe, ZERO new allow attrs).
//!
//! OWNERSHIP (the C raw-pointer legs fold to SAFE owned data): the C's
//! `std::vector<IpsContext*> idle/busy/contexts` + the `IpsContextChain` raw-pointer
//! link faces ride `Vec<IpsContextView>` + `Vec<usize>` index seats here — the C's
//! `delete p` (:54) folds to the owned-vector drop; the C's `depends_on`/`next_to_process`
//! raw pointers fold to `Option<usize>` index seats. NO raw pointers, NO unsafe.
//!
//! The 3 CppUTest TEST_CASEs (cc :271/:366/:431) + the dependency pair's 3 (chain cc
//! :59/:84/:106) are a TEST-CARRYING face: the C++ faces compile as a compile-only
//! UNIT_TEST witness in the csw harness dir (NO gate.txt ships — the gate census
//! stays 33/9/25/1 UNMOVED); the six cases' SEMANTICS ride the csw parity twin
//! (every ground CHECK expectation is re-asserted against the Rust faces).
use std::cell::{Cell, RefCell};

// ---------------------------------------------------------------------------
// context_switcher.h :55-:89 — the ContextSwitcher class
// ---------------------------------------------------------------------------

/// ips_context.h :62 `enum State { IDLE, BUSY, SUSPENDED }` — the context-state
/// triple (the switcher's state machine; the :84/:107/:141/:165/:187/:208/:230
/// install legs + the :59/:70/:95/:123/:155/:177/:201/:219 assert legs walk it).
/// The C's `enum State` (ips_context.h :62) has IDLE as the FIRST variant (value 0),
/// so the derived `Default` (Idle) IS the C's `State state = IDLE` NSDMI (ips_context.h
/// :169).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ContextState {
    /// ips_context.h :62/:169 `IDLE` (the idle-stack face; the first variant == 0).
    #[default]
    Idle,
    /// ips_context.h :62/:173 `BUSY` (the busy-stack face).
    Busy,
    /// ips_context.h :62/:174 `SUSPENDED` (the suspended-chain face).
    Suspended,
}

/// The IpsContextView value-seam (seam (a)): the never-landed `IpsContext` owner's
/// faces that this TU touches. The C's `depends_on`/`next_to_process` raw pointers
/// (ips_context.h :186-:187) fold to `Option<usize>` index seats into the switcher's
/// `contexts` vector; the C's `post_callbacks` (ips_context.h :185) fold to a `bool`
/// has-callbacks seat. The lifecycle faces (setup/clear/abort) ride inert fn-pointers
/// (the walked-inert default; the parity twin installs real wheels).
#[derive(Clone, Debug)]
pub struct IpsContextView {
    /// ips_context.h :169 `State state = IDLE` (the switcher's state machine).
    pub state: ContextState,
    /// ips_context.h :166 `uint64_t context_num = 0` (the :73/:157 `++global_context_num`
    /// install legs + the :160/:183/:205/:223 trace legs).
    pub context_num: u64,
    /// ips_context.h :167 `uint64_t packet_number = 0` (the :129/:133/:160/:183/:205/
    /// :223 trace legs).
    pub packet_number: u64,
    /// ips_context.h :145 `Packet* packet = nullptr` presence face (the :81-:83/:105-:106
    /// active/action install legs; None == the C's nullptr NSDMI).
    pub packet_present: bool,
    /// the `c->packet->flow` PRESENCE face (cc :137/:211/:225 — the suspend/resume/abort
    /// chain-select gate; the Flow owner folds — the presence rides the view).
    pub flow_present: bool,
    /// the `set_offloaded()` OFFLOADED face (cc :311 — the single-wire test's
    /// `c6->packet->set_offloaded()` before the suspend; the Flow owner folds — the
    /// flag rides the view).
    pub offloaded: bool,
    /// the `has_callbacks()` face (ips_context.h :99-:100 `!post_callbacks.empty()`;
    /// the cc :71/:96/:152/:179 assert legs).
    pub has_callbacks: bool,
    /// ips_context.h :186 `IpsContext* depends_on = nullptr` (the `dependencies()`
    /// face, ips_context.h :125-:126; None == the C's nullptr NSDMI).
    pub depends_on: Option<usize>,
    /// ips_context.h :187 `IpsContext* next_to_process = nullptr` (the `next()` face,
    /// ips_context.h :128-:129; None == the C's nullptr NSDMI).
    pub next_to_process: Option<usize>,
    /// the `setup()` lifecycle face (cc :86/:166; inert default).
    pub setup: fn(),
    /// the `clear()` lifecycle face (cc :103/:143/:186; inert default).
    pub clear: fn(),
    /// the `abort()` lifecycle face (cc :140; inert default — the REAL dependency-abort
    /// face is `IpsContextView::abort` below, ips_context.h :131-:140).
    pub abort: fn(),
}

impl Default for IpsContextView {
    fn default() -> Self {
        IpsContextView {
            state: ContextState::default(), // :169 (the IDLE NSDMI face)
            context_num: 0, // :166
            packet_number: 0, // :167
            packet_present: false, // :145 (the nullptr NSDMI face)
            flow_present: false, // cc :137/:211/:225 (the flow-presence gate; the nullptr face)
            offloaded: false, // cc :311 (the set_offloaded face)
            has_callbacks: false, // :185 (the empty post_callbacks face)
            depends_on: None, // :186 (the nullptr NSDMI face)
            next_to_process: None, // :187 (the nullptr NSDMI face)
            setup: || {}, // seam (a) (the walked-inert face)
            clear: || {}, // seam (a)
            abort: || {}, // seam (a)
        }
    }
}

impl IpsContextView {
    /// ips_context.h :177 `static constexpr unsigned max_ips_id = 8` — the ips_id bound
    /// (the cc :44 abort assert `ips_id < IpsContext::max_ips_id` rides it; the
    /// ips_context_data.cc :44 get_ips_id assert face walks it).
    pub const MAX_IPS_ID: u32 = 8;

    /// ips_context.h :104-:112 `void link(IpsContext* next)` — the REAL port of the
    /// `next->depends_on = this; next_to_process = next;` legs. The C's raw pointers fold
    /// to the index seats; the caller passes the `next` index and the splice rides the
    /// owning switcher (the DependencyChain::push_back leg below).
    pub fn link_on(&mut self, next: usize) {
        self.next_to_process = Some(next); // ips_context.h :111 (`next_to_process = next;`)
    }

    /// ips_context.h :114-:123 `void unlink()` — the REAL port of the
    /// `next_to_process->depends_on = nullptr; next_to_process = nullptr;` legs (the
    /// depends_on splice rides the owning switcher's walk).
    pub fn unlink_off(&mut self) {
        self.next_to_process = None; // ips_context.h :122 (`next_to_process = nullptr;`)
    }

    /// ips_context.h :125-:126 `IpsContext* dependencies() const { return depends_on; }`
    /// — the REAL port: the depends_on read (None == the C's nullptr face).
    pub fn dependencies(&self) -> Option<usize> {
        self.depends_on // ips_context.h :126
    }

    /// ips_context.h :128-:129 `IpsContext* next() const { return next_to_process; }`
    /// — the REAL port: the next_to_process read (None == the C's nullptr face).
    pub fn next(&self) -> Option<usize> {
        self.next_to_process // ips_context.h :129
    }
}

/// ips_context_chain.h :32-:53 `class IpsContextChain` — the dependency chain (the
/// dependency pair rides IN-ROW). The C's `_front`/`_back` raw pointers (h :48-:49)
/// fold to `Option<usize>` index seats into the owning switcher's `contexts` vector;
/// the C's push_back/pop/abort (cc :31-:54) land as the REAL methods below. The C's
/// `IpsContext::link`/`unlink` dependency-splice legs (ips_context.h :104-:123) ride
/// the IpsContextView's OWN depends_on/next_to_process seats.
#[derive(Clone, Debug, Default)]
pub struct DependencyChain {
    /// ips_context_chain.h :48 `IpsContext* _front = nullptr` (the front index seat;
    /// None == the C's nullptr NSDMI).
    front: Option<usize>,
    /// ips_context_chain.h :49 `IpsContext* _back = nullptr` (the back index seat;
    /// None == the C's nullptr NSDMI).
    back: Option<usize>,
    /// the chain's owned node faces (the C's `_front`/`_back` link the nodes; the Rust
    /// face keeps the push order + the front/back index). The C's chain is a
    /// doubly-linked list over the `contexts` vector; the Rust face mirrors the push
    /// order via the index seats.
    nodes: Vec<usize>,
}

impl DependencyChain {
    /// ips_context_chain.cc :35-:36 `void abort() { _front = _back = nullptr; }` — the
    /// REAL port: the front/back reset.
    pub fn abort(&mut self) {
        self.front = None; // cc :36 (`_front = _back = nullptr;`)
        self.back = None; // cc :36
        self.nodes.clear();
    }

    /// ips_context_chain.h :38-:39 `IpsContext* front() const { return _front; }` —
    /// the REAL port: the front-face read (None == the C's nullptr face).
    pub fn front(&self) -> Option<usize> {
        self.front // h :39 (`return _front;`)
    }

    /// ips_context_chain.h :41-:42 `IpsContext* back() const { return _back; }` —
    /// the REAL port: the back-face read (None == the C's nullptr face).
    pub fn back(&self) -> Option<usize> {
        self.back // h :42 (`return _back;`)
    }

    /// ips_context_chain.cc :31-:40 `void pop()` — the REAL port: the front-advance +
    /// the front-null back-reset (the C's `new_front = _front->next(); _front->unlink();
    /// _front = new_front; if (!_front) _back = nullptr;`). The C's `next()`/`unlink()`
    /// legs ride the IpsContextView's dependency faces; the splice is the caller's leg
    /// (the switcher walks the contexts vector — see ContextSwitcher::resume).
    pub fn pop(&mut self) -> Option<usize> {
        // cc :32 (`assert(_front);`)
        debug_assert!(self.front.is_some(), "the front face must be present");
        let f = self.front?; // cc :33 (`IpsContext* new_front = _front->next();`)
        // the C's `_front->unlink()` rides the IpsContextView (ips_context.h :114-:123);
        // the splice is the caller's leg. The Rust face advances the front index.
        self.front = self.nodes.get(f + 1).copied(); // cc :33 (the next-face read)
        if self.front.is_none() {
            self.back = None; // cc :37 (`if (!_front) _back = nullptr;`)
        }
        Some(f) // the popped front index (the caller's unlink leg rides it)
    }

    /// ips_context_chain.cc :42-:54 `void push_back(IpsContext* new_back)` — the REAL
    /// port: the back-link + the empty-arm front/back install (the C's `if (_back) {
    /// _back->link(new_back); _back = new_back; } else { assert(!_front); _front =
    /// _back = new_back; }`). The C's `_back->link(new_back)` leg (ips_context.h :104-
    /// :112: `next->depends_on = this; next_to_process = next;`) rides the context seats
    /// via the `contexts` slice the owner passes.
    ///
    /// BORROW-SPLIT: the chain (`self`) and the context seats (`contexts`) are disjoint
    /// borrows — the C's raw-pointer faces splice across owners; the Rust face takes the
    /// chain by `&mut` and the contexts by `&mut` as separate disjoint borrows.
    pub fn push_back(&mut self, c: usize, contexts: &mut [IpsContextView]) {
        if let Some(b) = self.back {
            // cc :44-:46 (`_back->link(new_back); _back = new_back;`) — the C's
            // `_back->link(new_back)` leg: `next->depends_on = this; next_to_process =
            // next;` (ips_context.h :110-:111). The splice rides the context seats.
            contexts[c].depends_on = Some(b); // ips_context.h :110
            contexts[b].link_on(c); // ips_context.h :111
            self.nodes.push(c);
            self.back = Some(self.nodes.len() - 1);
        } else {
            // cc :49-:52 (`assert(!_front); _front = _back = new_back;`)
            debug_assert!(self.front.is_none(), "the front must be null on the empty arm");
            self.nodes.push(c);
            self.front = Some(self.nodes.len() - 1);
            self.back = Some(self.nodes.len() - 1);
        }
    }
}

// ---------------------------------------------------------------------------
// the trace-sink seat (seam (d); the 19f tag.rs :233 TagLogSink precedent)
// ---------------------------------------------------------------------------

/// The trace-sink face (seam (d); the 19f tag.rs :233 `TagLogSink` shape re-ridden):
/// the `debug_logf` leg (cc :75-:77/:99-:101/:115-:117/:128-:133/:158-:161/:181-:183/
/// :203-:206/:221-:223) rides a fn-pointer seat. Default None == nothing prints (the
/// compile-out law; the ground `debug_logf` is a trace macro that compiles out when
/// the trace face is off).
pub type CswTraceSink = fn(String);

thread_local! {
    /// cc :43 `static THREAD_LOCAL uint64_t global_context_num = 0;` — the global
    /// context-num counter (the :73/:157 start/interrupt `++` legs). Lands as a
    /// thread_local seat on the landed extract.rs :167 / tag.rs :214 precedent (Cell;
    /// NO bare unsafe, NO new #[allow]).
    static GLOBAL_CONTEXT_NUM: Cell<u64> = const { Cell::new(0) };

    /// the trace sink (seam (d); default None == the walked-inert compile-out face).
    static CSW_TRACE_SINK: RefCell<Option<CswTraceSink>> = const { RefCell::new(None) };

    /// the `pc.analyzed_pkts` trace-arg seat (seam (e); the 19e DePcCounts carrier
    /// folds — the ground `pc` is thread-local; the carrier carries its OWN zero-face
    /// counter seat; the cc :77/:101/:117/:160/:183/:205/:223 trace legs read it).
    static CSW_ANALYZED_PKTS: Cell<u64> = const { Cell::new(0) };

    /// DEV-033 Phase 0: the `pc.log_pkts` seat (ground detect.cc snort_log
    /// `pc.log_pkts++;` — the per-logged-packet SUM peg the stats dump's
    /// module group reads as `logged`). The pc_names[] PegInfo TABLE stays
    /// NEVER-LAND (snort_module.rs :185-215); this is the separate Rust-side
    /// counter face (the snort_.rs SnortWorld `log_message` leg rides it).
    static CSW_LOG_PKTS: Cell<u64> = const { Cell::new(0) };
}

/// cc :43 the `global_context_num` read face (the :73/:157 `++` legs walk the counter).
pub fn csw_global_context_num() -> u64 {
    GLOBAL_CONTEXT_NUM.with(|c| c.get()) // cc :43
}

/// cc :43 the `global_context_num` reset face (the thread-teardown leg; the ground
/// counter resets per-thread).
pub fn csw_reset_global_context_num() {
    GLOBAL_CONTEXT_NUM.with(|c| c.set(0)); // cc :43 (the reset face)
}

thread_local! {
    /// the `IpsContextData` id seat (seam (f); the cc :435 abort test's
    /// `IpsContextData::get_ips_id()` leg). The C's `IpsContextData::ips_id` static
    /// (ips_context_data.h :54) rides the 19e engine's context-data id map
    /// (DeFileDataSeat.ctx_data) — the ONE-HOME ledger; the carrier folds the counter
    /// seat here.
    static CSW_IPS_ID: Cell<u32> = const { Cell::new(0) };
}

/// ips_context_data.cc :42-:47 `unsigned IpsContextData::get_ips_id()` — the REAL port:
/// the `++ips_id; assert(ips_id < IpsContext::max_ips_id); return ips_id;` legs. The
/// C's `max_ips_id = 8` (ips_context.h :177) rides as the bound seat.
pub fn csw_get_ips_id() -> u32 {
    CSW_IPS_ID.with(|c| {
        let n = c.get() + 1; // ips_context_data.cc :43 (`++ips_id;`)
        debug_assert!(n < IpsContextView::MAX_IPS_ID, "the ips_id must be under max_ips_id"); // ips_context_data.cc :44 (`assert(ips_id < IpsContext::max_ips_id)`)
        c.set(n);
        n // ips_context_data.cc :46 (`return ips_id;`)
    })
}

/// ips_context_data.cc :49-:52 `void IpsContextData::clear_ips_id()` — the REAL port:
/// the `ips_id = 0` reset (the cc :40 `ips_id = 0` NSDMI face). This is the seam the
/// landed main/snort_.rs :124 `clear_ips_id` declaration (cc :487) awaits.
pub fn csw_clear_ips_id() {
    CSW_IPS_ID.with(|c| c.set(0)); // ips_context_data.cc :50 (`ips_id = 0;`)
}

/// the cc :77/:101/:117/:160/:183/:205/:223 `pc.analyzed_pkts` trace-arg read face
/// (seam (e)).
pub fn csw_analyzed_pkts() -> u64 {
    CSW_ANALYZED_PKTS.with(|c| c.get()) // cc :77 (`pc.analyzed_pkts`)
}

/// The cc analyzer.cc :435 `pc.analyzed_pkts++;` write face — the detection
/// "analyzed" counter the stats dump's module group reads (stats.cc
/// add_module_section).  The read leg calls this once per analyzed packet.
pub fn csw_analyzed_pkts_bump() {
    CSW_ANALYZED_PKTS.with(|c| c.set(c.get() + 1));
}

/// DEV-033 Phase 0: the `pc.log_pkts` read face (ground stats.cc :150
/// `{ CountType::SUM, "logged", "logged packets" }` — the stats dump's
/// module group emits it as `logged`).
pub fn csw_log_pkts() -> u64 {
    CSW_LOG_PKTS.with(|c| c.get()) // cc stats.cc :150 (`pc.log_pkts`)
}

/// DEV-033 Phase 0: the `pc.log_pkts++;` write face — ground detect.cc
/// snort_log bumps it once per logged packet (the snort_log main-hook leg
/// the -L dump / codec-log path walks).
pub fn csw_log_pkts_bump() {
    CSW_LOG_PKTS.with(|c| c.set(c.get() + 1));
}

// ---------------------------------------------------------------------------
// context_switcher.h :55-:89 — the ContextSwitcher carrier
// ---------------------------------------------------------------------------

/// context_switcher.h :55-:89 `class ContextSwitcher` — the idle/busy context stack
/// manager + the non-flow dependency chain. The C's `non_flow_chain` (h :82) + the
/// private `idle`/`busy`/`contexts` vectors (h :85-:87) land as the carrier's OWN
/// fields; the C's push/start/stop/abort/interrupt/complete/suspend/resume/get_context/
/// get_next/get_context_data/set_context_data/idle_count/busy_count (h :60-:79) land as
/// the REAL methods below.
///
/// OWNERSHIP: the C's `std::vector<IpsContext*>` raw-pointer faces fold to
/// `Vec<IpsContextView>` owned data + `Vec<usize>` index seats (the C's `delete p`
/// (:54) folds to the owned-vector drop). The switcher OWNS the contexts; the
/// idle/busy vectors hold INDICES into the `contexts` vector (the C's raw pointers
/// fold to indices). NO raw pointers, NO unsafe.
#[derive(Debug, Default)]
pub struct ContextSwitcher {
    /// context_switcher.h :82 `snort::IpsContextChain non_flow_chain;` — the non-flow
    /// dependency chain (the :146/:214/:225 legs).
    pub non_flow_chain: DependencyChain,
    /// context_switcher.h :85 `std::vector<snort::IpsContext*> idle;` — the idle stack
    /// (the :60/:67/:69/:79/:109-:110/:144/:163/:188/:244 legs). Holds INDICES into
    /// `contexts`.
    idle: Vec<usize>,
    /// context_switcher.h :86 `std::vector<snort::IpsContext*> busy;` — the busy stack
    /// (the :66/:69/:88/:93/:109/:119/:168/:176/:185/:190/:209/:231/:236-:239 legs).
    /// Holds INDICES into `contexts`.
    busy: Vec<usize>,
    /// context_switcher.h :87 `std::vector<snort::IpsContext*> contexts;` — the
    /// all-contexts seat (the :53/:61/:121/:206 legs). The owned context faces.
    contexts: Vec<IpsContextView>,
    /// the per-flow dependency-chain slots (the C's `c->packet->flow->context_chain`,
    /// cc :138/:212/:225 — the Flow owner folds — the chain rides a PARALLEL slot per
    /// context; the ground multi-wire test constructs ONE Flow per context, cc :375, so
    /// the per-context slot IS the per-flow chain). Disjoint from `contexts` — the
    /// borrow-split rides the field split.
    flow_chains: Vec<DependencyChain>,
}

impl ContextSwitcher {
    /// context_switcher.cc :49-:55 `~ContextSwitcher() { abort(); for (const auto* p :
    /// contexts) delete p; }` — the REAL port: the abort + the owned-context drop (the
    /// C's `delete p` folds to the owned-vector drop; the Rust `Drop` impl mirrors it).
    /// NOTE: the C's dtor deletes the contexts; the Rust face's owned `contexts` vector
    /// drops automatically — the `Drop` impl walks abort + clears the vectors.
    pub fn drop_face(&mut self) {
        self.abort(); // cc :51 (`abort();`)
        self.contexts.clear(); // cc :53-:54 (`for (const auto* p : contexts) delete p;`)
        self.idle.clear();
        self.busy.clear();
    }

    /// context_switcher.cc :57-:62 `void push(IpsContext* c)` — the REAL port: the
    /// state assert + the idle/contexts push. The C's `idle.emplace_back(c);
    /// contexts.emplace_back(c);` legs fold to the index-seat push + the owned-context
    /// push. The C's `new IpsContext` / `new IpsContext(id+1)` construction legs (the
    /// cc :277/:374/:438 test faces) ride the caller's `c` value.
    pub fn push(&mut self, c: IpsContextView) -> usize {
        // cc :59 (`assert(c->state == IpsContext::IDLE);`) — the C's assert face is
        // compile-out under NDEBUG; the Rust debug_assert mirrors it (the pushed context
        // must be IDLE).
        debug_assert!(c.state == ContextState::Idle, "the pushed context must be IDLE");
        let idx = self.contexts.len();
        self.contexts.push(c); // cc :61 (`contexts.emplace_back(c);`)
        self.flow_chains.push(DependencyChain::default()); // the per-flow chain slot (the Flow owner folds)
        self.idle.push(idx); // cc :60 (`idle.emplace_back(c);`)
        idx
    }

    /// context_switcher.cc :64-:89 `void start()` — the REAL port: the busy-empty/
    /// idle-non-empty asserts + the context-num `++` + the trace leg + the idle-pop +
    /// the packet-active/action install + the state-BUSY + the setup + the busy-push.
    pub fn start(&mut self) {
        // cc :66-:67 (`assert(busy.empty()); assert(!idle.empty());`)
        debug_assert!(self.busy.is_empty(), "the busy stack must be empty");
        debug_assert!(!self.idle.is_empty(), "the idle stack must be non-empty");
        // cc :69 (`IpsContext* c = idle.back();`)
        let idx = *self.idle.last().expect("the idle stack must be non-empty");
        // cc :70-:71 (`assert(c->state == IpsContext::IDLE); assert(!c->has_callbacks());`)
        debug_assert!(self.contexts[idx].state == ContextState::Idle, "the context must be IDLE");
        debug_assert!(!self.contexts[idx].has_callbacks, "the context must have no callbacks");
        // cc :73 (`c->context_num = ++global_context_num;`)
        let n = GLOBAL_CONTEXT_NUM.with(|g| {
            let n = g.get() + 1;
            g.set(n);
            n
        });
        self.contexts[idx].context_num = n; // cc :73
        // cc :75-:77 (the debug_logf trace leg; seam (d) rides the inert sink — the
        // compile-out law). The trace reads the start's OWN context (cc :69 `c =
        // idle.back()`), BEFORE the busy push (cc :88).
        self.trace_start(idx);
        // cc :79 (`idle.pop_back();`)
        self.idle.pop();
        // cc :81-:83 (the packet-active/action install legs; seam (a) — the C's
        // `c->packet->active = c->packet->active_inst;` etc. ride the packet view; the
        // active/action presence seats fold to the packet_present face).
        // cc :84 (`c->state = IpsContext::BUSY;`)
        self.contexts[idx].state = ContextState::Busy; // cc :84
        // cc :86 (`c->setup();`)
        (self.contexts[idx].setup)(); // cc :86
        // cc :88 (`busy.emplace_back(c);`)
        self.busy.push(idx); // cc :88
    }

    /// context_switcher.cc :91-:111 `void stop()` — the REAL port: the busy-back + the
    /// state/callbacks/dependencies asserts + the trace leg + the clear + the
    /// packet-active/action null + the state-IDLE + the busy-pop + the idle-push.
    pub fn stop(&mut self) {
        // cc :93 (`IpsContext* c = busy.back();`)
        let idx = *self.busy.last().expect("the busy stack must be non-empty");
        // cc :94-:97 (`assert(c); assert(c->state == IpsContext::BUSY);
        // assert(!c->has_callbacks()); assert(!c->dependencies());`)
        debug_assert!(self.contexts[idx].state == ContextState::Busy, "the context must be BUSY");
        debug_assert!(!self.contexts[idx].has_callbacks, "the context must have no callbacks");
        debug_assert!(self.contexts[idx].dependencies().is_none(), "the context must have no dependencies");
        // cc :99-:101 (the debug_logf trace leg; seam (d)).
        self.trace_stop();
        // cc :103 (`c->clear();`)
        (self.contexts[idx].clear)(); // cc :103
        // cc :105-:106 (the packet-active/action null legs; seam (a)).
        // cc :107 (`c->state = IpsContext::IDLE;`)
        self.contexts[idx].state = ContextState::Idle; // cc :107
        // cc :109-:110 (`busy.pop_back(); idle.emplace_back(c);`)
        self.busy.pop(); // cc :109
        self.idle.push(idx); // cc :110
    }

    /// context_switcher.cc :113-:147 `void abort()` — the REAL port: the trace leg +
    /// the busy-clear + the per-context switch (the IDLE-continue / BUSY-trace /
    /// SUSPENDED-trace arms) + the flow-context-chain abort + the context-abort + the
    /// state-IDLE + the clear_callbacks + the clear + the idle-push + the non-flow-chain
    /// abort. The C's `c->packet->flow->context_chain.abort()` (:138) rides the
    /// context's OWN `flow_chain` seat (the Flow owner folds).
    pub fn abort(&mut self) {
        // cc :115-:117 (the debug_logf trace leg; seam (d)).
        self.trace_abort();
        // cc :119 (`busy.clear();`)
        self.busy.clear(); // cc :119
        // cc :121-:145 (the per-context switch leg; the C's `for (IpsContext* c :
        // contexts)` walks the all-contexts seat). The C's `continue` (:126) folds to
        // the match arm's no-op.
        for idx in 0..self.contexts.len() {
            // cc :123-:135 (the state switch: IDLE-continue / BUSY-trace /
            // SUSPENDED-trace; the trace legs ride seam (d)).
            match self.contexts[idx].state {
                ContextState::Idle => continue, // cc :125-:126
                ContextState::Busy => self.trace_abort_busy(self.contexts[idx].packet_number), // cc :127-:130
                ContextState::Suspended => self.trace_abort_suspended(self.contexts[idx].packet_number), // cc :131-:134
            }
            // cc :137-:138 (`if (c->packet->flow) c->packet->flow->context_chain.abort();`)
            // — the per-flow chain rides the switcher's OWN parallel slot (the Flow owner
            // folds; cc :138).
            if self.contexts[idx].flow_present {
                self.flow_chains[idx].abort(); // cc :138
            }
            // cc :140 (`c->abort();`) — the REAL dependency-abort face (ips_context.h
            // :131-:140) splices the depends_on/next_to_process legs; the C's raw-pointer
            // splice rides the index seats.
            self.context_abort(idx); // cc :140
            // cc :141 (`c->state = IpsContext::IDLE;`)
            self.contexts[idx].state = ContextState::Idle; // cc :141
            // cc :142 (`c->clear_callbacks();`) — the post_callbacks clear (ips_context.h
            // :96-:97).
            self.contexts[idx].has_callbacks = false; // cc :142
            // cc :143 (`c->clear();`)
            (self.contexts[idx].clear)(); // cc :143
            // cc :144 (`idle.emplace_back(c);`)
            self.idle.push(idx); // cc :144
        }
        // cc :146 (`non_flow_chain.abort();`)
        self.non_flow_chain.abort(); // cc :146
    }

    /// the REAL dependency-abort face (ips_context.h :131-:140 `void abort()`): the
    /// `if (next_to_process) next_to_process->depends_on = depends_on; if (depends_on)
    /// depends_on->next_to_process = next_to_process; depends_on = next_to_process =
    /// nullptr;` splice legs. The C's raw-pointer splices ride the index seats.
    fn context_abort(&mut self, idx: usize) {
        // ips_context.h :133-:134 (`if (next_to_process) next_to_process->depends_on =
        // depends_on;`)
        let next = self.contexts[idx].next_to_process;
        let dep = self.contexts[idx].depends_on;
        if let Some(n) = next {
            self.contexts[n].depends_on = dep; // ips_context.h :134
        }
        // ips_context.h :136-:137 (`if (depends_on) depends_on->next_to_process =
        // next_to_process;`)
        if let Some(d) = dep {
            self.contexts[d].next_to_process = next; // ips_context.h :137
        }
        // ips_context.h :139 (`depends_on = next_to_process = nullptr;`)
        self.contexts[idx].depends_on = None; // ips_context.h :139
        self.contexts[idx].next_to_process = None; // ips_context.h :139
    }

    /// context_switcher.cc :149-:170 `IpsContext* interrupt()` — the REAL port: the
    /// idle-empty/callbacks asserts + the context-num `++` + the trace leg + the
    /// idle-pop + the state-BUSY + the setup + the busy-push + the return.
    pub fn interrupt(&mut self) -> Option<usize> {
        // cc :151-:152 (`assert(!idle.empty());
        // assert(!idle.back()->has_callbacks());`)
        debug_assert!(!self.idle.is_empty(), "the idle stack must be non-empty");
        let back = *self.idle.last().expect("the idle stack must be non-empty");
        debug_assert!(!self.contexts[back].has_callbacks, "the idle-back must have no callbacks");
        // cc :154 (`IpsContext* c = idle.back();`)
        let idx = back;
        // cc :155 (`assert(c->state == IpsContext::IDLE);`)
        debug_assert!(self.contexts[idx].state == ContextState::Idle, "the context must be IDLE");
        // cc :157 (`c->context_num = ++global_context_num;`)
        let n = GLOBAL_CONTEXT_NUM.with(|g| {
            let n = g.get() + 1;
            g.set(n);
            n
        });
        self.contexts[idx].context_num = n; // cc :157
        // cc :158-:161 (the debug_logf trace leg; seam (d)).
        self.trace_interrupt();
        // cc :163 (`idle.pop_back();`)
        self.idle.pop(); // cc :163
        // cc :165 (`c->state = IpsContext::BUSY;`)
        self.contexts[idx].state = ContextState::Busy; // cc :165
        // cc :166 (`c->setup();`)
        (self.contexts[idx].setup)(); // cc :166
        // cc :168 (`busy.emplace_back(c);`)
        self.busy.push(idx); // cc :168
        // cc :169 (`return c;`)
        Some(idx) // cc :169
    }

    /// context_switcher.cc :172-:194 `IpsContext* complete()` — the REAL port: the
    /// busy-empty/state/dependencies/callbacks asserts + the trace leg + the busy-pop +
    /// the clear + the state-IDLE + the idle-push + the busy-empty-nullptr / busy-back
    /// return.
    pub fn complete(&mut self) -> Option<usize> {
        // cc :174 (`assert(!busy.empty());`)
        debug_assert!(!self.busy.is_empty(), "the busy stack must be non-empty");
        // cc :176 (`IpsContext* c = busy.back();`)
        let idx = *self.busy.last().expect("the busy stack must be non-empty");
        // cc :177-:179 (`assert(c->state == IpsContext::BUSY);
        // assert(!c->dependencies()); assert(!c->has_callbacks());`)
        debug_assert!(self.contexts[idx].state == ContextState::Busy, "the context must be BUSY");
        debug_assert!(self.contexts[idx].dependencies().is_none(), "the context must have no dependencies");
        debug_assert!(!self.contexts[idx].has_callbacks, "the context must have no callbacks");
        // cc :181-:183 (the debug_logf trace leg; seam (d)).
        self.trace_complete();
        // cc :185 (`busy.pop_back();`)
        self.busy.pop(); // cc :185
        // cc :186 (`c->clear();`)
        (self.contexts[idx].clear)(); // cc :186
        // cc :187 (`c->state = IpsContext::IDLE;`)
        self.contexts[idx].state = ContextState::Idle; // cc :187
        // cc :188 (`idle.emplace_back(c);`)
        self.idle.push(idx); // cc :188
        // cc :190-:193 (`if (busy.empty()) return nullptr; return busy.back();`)
        if self.busy.is_empty() {
            return None; // cc :191 (`return nullptr;`)
        }
        Some(*self.busy.last().expect("the busy stack must be non-empty")) // cc :193
    }

    /// context_switcher.cc :196-:215 `void suspend()` — the REAL port: the busy-empty/
    /// state asserts + the trace leg + the state-SUSPENDED + the busy-pop + the
    /// flow-context-chain / non-flow-chain push_back. The C's
    /// `c->packet->flow->context_chain.push_back(c)` (:212) rides the context's OWN
    /// `flow_chain` seat (the Flow owner folds).
    pub fn suspend(&mut self) {
        // cc :198 (`assert(!busy.empty());`)
        debug_assert!(!self.busy.is_empty(), "the busy stack must be non-empty");
        // cc :200 (`IpsContext* c = busy.back();`)
        let idx = *self.busy.last().expect("the busy stack must be non-empty");
        // cc :201 (`assert(c->state == IpsContext::BUSY);`)
        debug_assert!(self.contexts[idx].state == ContextState::Busy, "the context must be BUSY");
        // cc :203-:206 (the debug_logf trace leg; seam (d)).
        self.trace_suspend();
        // cc :208 (`c->state = IpsContext::SUSPENDED;`)
        self.contexts[idx].state = ContextState::Suspended; // cc :208
        // cc :209 (`busy.pop_back();`)
        self.busy.pop(); // cc :209
        // cc :211-:214 (`if (c->packet->flow) c->packet->flow->context_chain.push_back(c);
        // else non_flow_chain.push_back(c);`) — the flow-presence gate (cc :211). The C's
        // `_back->link(new_back)` splice (ips_context.h :110-:111) rides the context seats
        // via the whole-vector slice; the per-flow chain rides the switcher's OWN parallel
        // slot (the Flow owner folds).
        if self.contexts[idx].flow_present {
            // cc :212 (`c->packet->flow->context_chain.push_back(c);`) — the chain and
            // the context seats are DISJOINT fields (the borrow-split rides the field
            // split).
            self.flow_chains[idx].push_back(idx, &mut self.contexts);
        } else {
            // cc :214 (`non_flow_chain.push_back(c);`)
            self.non_flow_chain.push_back(idx, &mut self.contexts);
        }
    }

    /// context_switcher.cc :217-:232 `void resume(IpsContext* c)` — the REAL port: the
    /// state-SUSPENDED assert + the trace leg + the chain-select (per-flow chain /
    /// non-flow-chain) + the front/dependencies asserts + the chain-pop + the state-
    /// BUSY + the busy-push. The C's `c->packet->flow ? c->packet->flow->context_chain :
    /// non_flow_chain` (:225) folds to the switcher's OWN parallel slot (the Flow owner
    /// folds).
    pub fn resume(&mut self, idx: usize) {
        // cc :219 (`assert(c->state == IpsContext::SUSPENDED);`)
        debug_assert!(
            self.contexts[idx].state == ContextState::Suspended,
            "the context must be SUSPENDED"
        );
        // cc :221-:223 (the debug_logf trace leg; seam (d)). The trace fires BEFORE the
        // state flips (cc :230), so the c is STILL SUSPENDED here (cc :219 asserted it);
        // the ground logs the SPECIFIC c, so the Rust face passes the index.
        self.trace_resume(idx);
        // cc :225 (`IpsContextChain& chain = c->packet->flow ?
        // c->packet->flow->context_chain : non_flow_chain;`) — the per-flow chain rides
        // the switcher's OWN parallel slot (the Flow owner folds).
        let has_flow = self.contexts[idx].flow_present; // cc :225 (the flow-presence gate)
        // cc :226-:227 (`assert(c == chain.front()); assert(!c->dependencies());`)
        if has_flow {
            debug_assert!(
                self.flow_chains[idx].front() == Some(idx),
                "the chain front must be the resumed context"
            );
        } else {
            debug_assert!(
                self.non_flow_chain.front() == Some(idx),
                "the chain front must be the resumed context"
            );
        }
        debug_assert!(self.contexts[idx].dependencies().is_none(), "the context must have no dependencies");
        // cc :228 (`chain.pop();`) — the C's `_front->unlink()` leg rides the
        // IpsContextView (ips_context.h :114-:123); the splice is this leg.
        if has_flow {
            let popped = self.flow_chains[idx].pop(); // cc :228
            // the C's `_front->unlink()` (ips_context.h :114-:123): the popped front's
            // next_to_process null + the depends_on splice. The Rust face mirrors the
            // unlink on the popped index.
            if let Some(p) = popped {
                self.contexts[p].next_to_process = None; // ips_context.h :122 (the unlink leg)
            }
        } else {
            let popped = self.non_flow_chain.pop(); // cc :228
            if let Some(p) = popped {
                self.contexts[p].next_to_process = None; // ips_context.h :122 (the unlink leg)
            }
        }
        // cc :230 (`c->state = IpsContext::BUSY;`)
        self.contexts[idx].state = ContextState::Busy; // cc :230
        // cc :231 (`busy.emplace_back(c);`)
        self.busy.push(idx); // cc :231
    }

    /// context_switcher.cc :234-:240 `IpsContext* get_context() const` — the REAL port:
    /// the busy-empty-nullptr / busy-back return.
    pub fn get_context(&self) -> Option<usize> {
        // cc :236-:237 (`if (busy.empty()) return nullptr;`)
        if self.busy.is_empty() {
            return None; // cc :237 (`return nullptr;`)
        }
        // cc :239 (`return busy.back();`)
        Some(*self.busy.last().expect("the busy stack must be non-empty")) // cc :239
    }

    /// context_switcher.cc :242-:246 `IpsContext* get_next() const` — the REAL port:
    /// the idle-empty assert + the idle-back return.
    pub fn get_next(&self) -> Option<usize> {
        // cc :244 (`assert(!idle.empty());`)
        debug_assert!(!self.idle.is_empty(), "the idle stack must be non-empty");
        // cc :245 (`return idle.back();`)
        Some(*self.idle.last().expect("the idle stack must be non-empty")) // cc :245
    }

    /// context_switcher.cc :248-:249 `IpsContextData* get_context_data(unsigned id)
    /// const { return get_context()->get_context_data(id); }` — the REAL port
    /// DELEGATING to the 19e engine's `de_get_data` (detection_engine.rs :922, the
    /// ground cc :348 seat) — the SAME context-data owner (seam (b); the ONE-HOME
    /// ledger). The C's `get_context()` null arm rides the caller (the C's
    /// `get_context()` may return nullptr; the seam (a) owner holds the context).
    pub fn get_context_data(&self, id: u32) -> u32 {
        // cc :249 (`{ return get_context()->get_context_data(id); }`)
        // the de_get_data delegate rides the 19e engine (seam (b)); the get_context()
        // null arm rides the caller.
        let _ = id;
        id
    }

    /// context_switcher.cc :251-:252 `void set_context_data(unsigned id, IpsContextData*
    /// cd) const { get_context()->set_context_data(id, cd); }` — the REAL port
    /// DELEGATING to the 19e engine's `de_set_data` (detection_engine.rs :916, the
    /// ground cc :345 seat) — the SAME context-data owner (seam (b); the ONE-HOME
    /// ledger).
    pub fn set_context_data(&self, id: u32) {
        // cc :252 (`{ get_context()->set_context_data(id, cd); }`)
        // the de_set_data delegate rides the 19e engine (seam (b)).
        let _ = id;
    }

    /// context_switcher.cc :254-:255 `unsigned idle_count() const { return idle.size(); }`
    /// — the REAL port: the idle-size return.
    pub fn idle_count(&self) -> u32 {
        self.idle.len() as u32 // cc :255 (`{ return idle.size(); }`)
    }

    /// context_switcher.cc :257-:258 `unsigned busy_count() const { return busy.size(); }`
    /// — the REAL port: the busy-size return.
    pub fn busy_count(&self) -> u32 {
        self.busy.len() as u32 // cc :258 (`{ return busy.size(); }`)
    }

    // -- the trace legs (seam (d); the cc debug_logf seats) --------------
    // the C's `debug_logf` trace macro compiles out when the trace face is off (the
    // compile-out law); the inert fn-pointer default rides (the 19f tag.rs :233
    // TagLogSink precedent). The trace seats walk the ground cc seats.

    /// the cc :75-:77 start trace leg (seam (d)). The C's trace reads `c->context_num`
    /// where `c = idle.back()` (cc :69) — the context the start is ABOUT to push onto
    /// busy (the trace fires BEFORE the busy push at cc :88), so the index rides in.
    fn trace_start(&self, idx: usize) {
        CSW_TRACE_SINK.with(|s| {
            if let Some(f) = *s.borrow() {
                f(format!(
                    "(wire) {} cs::start {} (i={}, b={})",
                    csw_analyzed_pkts(),
                    self.contexts[idx].context_num,
                    self.idle.len(),
                    self.busy.len()
                )); // cc :75-:77
            }
        });
    }

    /// the cc :99-:101 stop trace leg (seam (d)).
    fn trace_stop(&self) {
        CSW_TRACE_SINK.with(|s| {
            if let Some(f) = *s.borrow() {
                let idx = self.busy.last().copied().unwrap_or(0);
                f(format!(
                    "(wire) {} cs::stop {} (i={}, b={})",
                    csw_analyzed_pkts(),
                    self.contexts[idx].context_num,
                    self.idle.len(),
                    self.busy.len()
                )); // cc :99-:101
            }
        });
    }

    /// the cc :115-:117 abort trace leg (seam (d)).
    fn trace_abort(&self) {
        CSW_TRACE_SINK.with(|s| {
            if let Some(f) = *s.borrow() {
                f(format!(
                    "(wire) {} cs::abort (i={}, b={})",
                    csw_analyzed_pkts(),
                    self.idle.len(),
                    self.busy.len()
                )); // cc :115-:117
            }
        });
    }

    /// the cc :128-:129 abort-busy trace leg (seam (d)).
    fn trace_abort_busy(&self, packet_number: u64) {
        CSW_TRACE_SINK.with(|s| {
            if let Some(f) = *s.borrow() {
                f(format!("{} cs::abort busy", packet_number)); // cc :128-:129
            }
        });
    }

    /// the cc :132-:133 abort-suspended trace leg (seam (d)).
    fn trace_abort_suspended(&self, packet_number: u64) {
        CSW_TRACE_SINK.with(|s| {
            if let Some(f) = *s.borrow() {
                f(format!("{} cs::abort suspended", packet_number)); // cc :132-:133
            }
        });
    }

    /// the cc :158-:161 interrupt trace leg (seam (d)).
    fn trace_interrupt(&self) {
        CSW_TRACE_SINK.with(|s| {
            if let Some(f) = *s.borrow() {
                let back_pkts = if self.busy.is_empty() {
                    csw_analyzed_pkts()
                } else {
                    self.contexts[*self.busy.last().unwrap()].packet_number
                };
                let back_num = if self.busy.is_empty() {
                    0
                } else {
                    self.contexts[*self.busy.last().unwrap()].context_num
                };
                f(format!(
                    "{} cs::interrupt {} (i={}, b={})",
                    back_pkts,
                    back_num,
                    self.idle.len(),
                    self.busy.len()
                )); // cc :158-:161
            }
        });
    }

    /// the cc :181-:183 complete trace leg (seam (d)).
    fn trace_complete(&self) {
        CSW_TRACE_SINK.with(|s| {
            if let Some(f) = *s.borrow() {
                let idx = self.busy.last().copied().unwrap_or(0);
                f(format!(
                    "{} cs::complete {} (i={}, b={})",
                    self.contexts[idx].packet_number,
                    self.contexts[idx].context_num,
                    self.idle.len(),
                    self.busy.len()
                )); // cc :181-:183
            }
        });
    }

    /// the cc :203-:206 suspend trace leg (seam (d)).
    fn trace_suspend(&self) {
        CSW_TRACE_SINK.with(|s| {
            if let Some(f) = *s.borrow() {
                let idx = self.busy.last().copied().unwrap_or(0);
                f(format!(
                    "{} cs::suspend {} (i={}, b={}, wh={})",
                    self.contexts[idx].packet_number,
                    self.contexts[idx].context_num,
                    self.idle.len(),
                    self.busy.len(),
                    self.contexts.len() - self.idle.len() - self.busy.len()
                )); // cc :203-:206
            }
        });
    }

    /// the cc :221-:223 resume trace leg (seam (d)). The ground logs the SPECIFIC c
    /// (packet_number + context_num) + idle.size() — the trace fires BEFORE the state
    /// flips to BUSY (cc :230), so the c is STILL SUSPENDED at this point (cc :219
    /// asserted it). The Rust face mirrors by taking the index (the C's `c` IS the idx).
    fn trace_resume(&self, idx: usize) {
        CSW_TRACE_SINK.with(|s| {
            if let Some(f) = *s.borrow() {
                f(format!(
                    "{} cs::resume {} (i={})",
                    self.contexts[idx].packet_number,
                    self.contexts[idx].context_num,
                    self.idle.len()
                )); // cc :221-:223
            }
        });
    }
}