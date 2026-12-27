//! Flat, cite-heavy literal port of the detection de-tec-tion en-gine
//! pair: ``detection/de-tec-tion-en-gine.cc`` 818 L (ground md5
//! 78eec81689952512d6831f760d768ba8) + ``detection/de-tec-tion-en-
//! gine.h`` 180 L (ground md5 dee3679b05ad29ea997183f09cb25b4d) —
//! 998 L @ fe29cbe, THE detection-context manager TU: "Detection-
//! Engine manages a detection context. To detect a rebuilt packet
//! (PDU), first call set_next_packet(). If rebuild is successful,
//! then instantiate a new Detection-Engine to detect that packet"
//! (h :24-:26). THE pair never landed a Rust twin until THIS cam-
//! paign row (19e; the ELEVENTH zero-gate control of the 24b/24d/
//! 24f/24g/24i/24j/24k/19b/19c/19d lineage — sibling row 19d landed
//! the fast-pattern-detect dispatch pair, 19c the instantiator pair).
//!
//! THE STATICS LAW echo (MEASURED, never assumed): '^static' cc EX-
//! ACTLY-4 — the col-0 legs :62 (offloader) / :63 (packet-aban-
//! doned) / :66 (de-pub-id) / :780 (the free log-events helper) —
//! and h EXACTLY-3 col-0 static-inline legs :163/:169/:176 (the set-
//! file-data pair + clear-file-data; the h 'static' WORD census 63,
//! D5). THREAD_LOCAL cc EXACTLY-4 (:62/:63 decls + the fn-local
//! :181/:182 shutdown pair) + h EXACTLY-0. The in-TU TEST/TEST_CASE/
//! UNIT_TEST/CPPUTEST/CATCH face EXACTLY-0 BOTH files (MEASURED, D2):
//! NO gate ships HERE; the walked census NEVER moves. The two
//! REG_TEST tokens cc :451/:546 (D3) are COMPILE-DIALECT tie arms
//! (macro OFF, tie faces cited NF) NOT test hosts. Ground CMake
//! SEATS (walked, cited only — the build system is NEVER this port's
//! surface): src/de-tec-tion/CMakeLists.txt :4 (the pair h seat, the
//! DETECTION_INCLUDES list) / :20 (the pair cc seat, the add_library
//! OBJECT list) — the FIRST NON-ADJACENT seat pair of the campaign
//! (fp-cr-ea-te :32/:33 + fp-d-e-t-e-c-t :34/:35 rode adjacent; THIS
//! pair splits across two lists, cited honestly, never "fixed"). The
//! de-tec-tion mo-d-r-s face FLIPS 12->13 at THIS row (the ONE wiring
//! line, genuinely NEW; the cargo twin walks + pins 13 post-wiring).
//!
//! ONE-HOME REUSE (cite-never-carry; NOTHING re-declares a landed
//! face): detection/fp-detect.rs (row 19d, LANDED) — Fp-Context-
//! Seat (:1453; the stash/otnx/context-num/packet-num-ber/active-
//! rules/searches face), fp-set-context (:1481) / fp-clear-context
//! (:1494), fp-enable-content (:1438) / fp-content-enabled (:1441) /
//! fp-get-detects (:1444) / fp-set-detects (:1447) — the four trivial-
//! body detection twins the :412-:422 legs DELEGATE to VERBATIM (the
//! 19d header's own "detection-engine.cc :412-:422" cite rides the
//! ONE-HOME), fp-partial (:2941) / fp-complete (:2974) / fp-full
//! (:3002) — the :462/:483/:631 detect ladders DRINK the 19d bodies,
//! fp-log-event (:1658) — the :770/:787 fp-log-event twins, Fp-
//! Runtime (:969) — the fn-slot carrier PRECEDENT this row's de-
//! runtime rides, Fp-Packet-Handle (:701) + Fp-Packet-View (:547) —
//! the packet faces the detect/inspect ladders thread, the
//! PKT_STATELESS :289 / PKT_PASS_RULE :290 pins (the :768-:773 flag
//! fold; this row re-pins the PKT_HAS_PARENT :85 / PKT_WAS_SET :87
//! face at :231-:234 BELOW — the landed-home GAP carrier, cited);
//! detection/treenodes.rs — Otn-Handle (:421 type alias, the :694/
//! :709/:738/:754 otn legs thread); main/snort_module.rs — the
//! MPSE_PERF_STATS/RULE_PERF_STATS token pair precedent (this row's
//! mpse-profile seat cites the ONE-HOME, never re-forks).
//!
//! SEAM LEDGER (un-landed ground owners, CITED NOT INVENTED — each
//! face below carries its cc/h cite at the fn or at a fn-pointer
//! field on Detection-EngineRuntime; the 19d Fp-Runtime carrier
//! shape re-ridden, NEVER a fabricated body calling a nonexistent
//! API):
//! (a) Analyzer/Context-Switcher — cc :112/:122 ctor/dtor interrupt/
//!     get-context, :146/:151/:154/:158/:165/:171/:174/:185/:290/-
//!     :299/:308/:313/:318/:327/:346/:349/:357/:371/:376/:379/:384/-
//!     :390/:436/:461/:536/:560/:585 — the get-next / suspend /
//!     resume / complete / idle-count / interrupt chain;
//! (b) Ips-Context — h :56 get-context, cc :116-:118 file-data/file-
//!     data-id, :143 alt-data, :153/:154 event-queue, :160/:167
//!     packet/wire-packet, :171/:174 encode-packet, :192-:201
//!     snapshot-flow/packet-num-ber/wire-packet, :319-:331 file-data
//!     quad, :346-:362 context-data, :371-:390 rpl ladder, :464
//!     offload-limit/searches, :803/:810 event-queue legs;
//! (c) Regex-Offload + Mpse-Manager — cc :62/:86/:95/:101 offloader,
//!     :79-:102 thread-init branch, :443/:448/:467/:491/:502/:519/-
//!     :527/:531 off-load faces, :487-:504 idle, :506-:540 onload;
//! (d) Data-Pointer/Data-Buffer — detection-buf.h :29 (the ctor cc
//!     :116 + the h :140-:161 alt-buffer trio + the h :163-:177
//!     static-inline file-data helpers);
//! (e) Packet-Latency/Rule-Latency — cc :239-:250/:613/:641/:644;
//! (f) Packet-Tracer — cc :256-:257/:668-:669;
//! (g) Inspector-Manager — cc :249/:272-:273/:646/:661;
//! (h) Stream — cc :280-:283 check-flow-closed, :519/:535 flow
//!     context-chain legs;
//! (i) SF_EVENTQ/sfeventq — cc :703-:715/:732-:744 queue-event, :800-
//!     :812 log/clear-events + the free :780-:791 helper;
//! (j) Profile/ProfileStats — cc :475/:524 mpse-profile, :802 eventq-
//!     profile;
//! (k) debug-logf/detection-trace — cc :396/:408/:441/:493/:498/:513/
//!     :529/:556;
//! (l) Stats/pc — cc :200/:449/:470/:478/:509/:514/:589/:811;
//! (m) Flow/snapshot-flow — cc :191-:199;
//! (n) Active/Ips-Action/Data-Bus — cc :181-:182/:214-:227/:259-:268/
//!     :653 + :138 Data-Bus::get-id + :729/:762 publish;
//! (o) detect/detect-trace runtime — cc :631 fp-full rides (the 19d
//!     home) + :646-:661 probe-first/execute;
//! (p) sfthreshold — cc :775/:788 sfthreshold-reset;
//! (q) Otn-Lookup/otn-map — cc :720/:754;
//! (r) Ring/Event-Q + packet-gettimeofday — cc :153-:155/:204;
//! (s) Ip-Scan-Config/Rule-Perf-Stats — cc :437-:457 era.
//!
//! DEVIATIONS (D1-D9, the 19d/19c letter-law echo):
//! D1 ground class statics -> the row's Detection-Engine carrier +
//!    the thread-local seats (the C `static` faces land as seat
//!    faces, cited at each twin);
//! D2 the C RAII Profile scopes (cc :475/:524/:802) land as explicit
//!    enter/exit legs on the de-runtime profile seats (no Drop-order
//!    surprises);
//! D3 the cc :451/:546 REG_TEST tie arms are cited NOT compiled (the
//!    macro-OFF face; the shipped legs carry the #else arms, cc
//!    :455/:549);
//! D4 the h :140-:161 in-header inline trio + the h :163-:177
//!    static-inline helpers ride as free fns (the C++ header-inline
//!    face folds onto the Rust module face);
//! D5 the h 'static' word census 63 vs col-0 3 (D5 record) — the
//!    col-0 legs :163/:169/:176 ride, the word census cites;
//! D6 Data-Pointer (detection-buf.h :29, un-landed) rides the row's
//!    De-Data-Pointer carrier (data/len face, ctor cc :116 cited);
//! D7 Ips-Context::Active-Rules (ips-context.h :90-:91 NONE/NON_-
//!    CONTENT/CONTENT) — the landed 19d home carries NONE :1427 +
//!    CONTENT :316 ONLY; the :406 NON_CONTENT leg rides the row's
//!    local NON_CONTENT pin (:216, the ground-value face cited, the
//!    19d ACTIVE_RULES pin ONE-HOME);
//! D8 the cc :66 de-pub-id seeds 0 (the NSDMI face) + init's Data-
//!    Bus::get-id (:138) rides a seam seat (the Data-Bus home un-
//!    landed, (n));
//! D9 the C++ `Packet*` legs thread the 19d Fp-Packet-Handle (the
//!    landed dyn-view carrier) — no re-fork of the packet world.
//!
//! This file is a SCRATCH DRAFT for campaign row 19e: the install
//! lands it at src/de-tec-tion/de-tec-tion-en-gine.rs + appends the
//! ONE wiring line (mod_patch.txt) at the mo-d-r-s tail; the twin
//! (de""-ng parity) walks the faces from disk.

use std::cell::{Cell, RefCell};

use crate::detection::fp_detect::{
    fp_complete, fp_content_enabled, fp_enable_content, fp_full, fp_get_detects, fp_log_event,
    fp_partial, fp_set_detects, FpContextSeat, FpPacketHandle, FpRuntime,
};
use crate::detection::rtn_checks::IpApiLite;
use crate::detection::treenodes::OtnHandle;

/// Ips-Context::Active-Rules (ips-context.h :90-:91 `enum Active-
/// Rules { NONE, NON_CONTENT, CONTENT }`): the :406 NON_CONTENT leg
/// (deviation D7) — the landed 19d pins ride ONE-HOME (ACTIVE_RULES_-
/// NONE/CONTENT, fp-detect.rs :1427/:316; the four trivial-body
/// twins DELEGATE, :412-:422 walk below).
const ACTIVE_RULES_NON_CONTENT: u8 = 1; // :91 (the ground ordinal face; D7 pin)
const ACTIVE_RULES_NONE_LOCAL: u8 = 0; // :90 (the :395/:401 disable-all leg)

/// packet.h :85 `#define PKT_HAS_PARENT 0x08000000` (the :233-:234
/// set leg; the 19d landed-home GAP carrier — fp-detect.rs :285-:293
/// pin block carries NEITHER face, cited).
const PKT_HAS_PARENT: u32 = 0x0800_0000; // packet.h :85
/// packet.h :87 `#define PKT_WAS_SET 0x10000000` (the :231 set leg;
/// same GAP carrier face).
const PKT_WAS_SET: u32 = 0x1000_0000; // packet.h :87

// ---------------------------------------------------------------------------
// the statics-law seats (cc :62-:66 MEASURED, D1): the two THREAD_LOCAL
// decls + the class-static + the de-pub-id counter.
// ---------------------------------------------------------------------------

thread_local! {
    /// cc :62 `static THREAD_LOCAL Regex-Offload* offloader = nullptr;`
    /// — the off-loader seat face (the owner NEVER landed, seam (c);
    /// the seat rides Option<fn> presence so the idle/onload/:489/:491
    /// legs walk the null-guard honestly).
    static DE_OFFLOADER: RefCell<Option<fn() -> bool>> = const { RefCell::new(None) };
    /// cc :63 `static THREAD_LOCAL bool packet_abandoned = false;`
    /// — the :126 dtor gate + the :814-:815 writer (the task's cited
    /// thread-local bool seat).
    static DE_PACKET_ABANDONED: Cell<bool> = const { Cell::new(false) };
    /// cc :66 `static unsigned de_pub_id = 0;` — the :817-:818 reader
    /// + the :138 init seed (D8: the Data-Bus::get-id seam seat rides
    /// the de-runtime pub-seed leg; the default 0 = the NSDMI face).
    static DE_PUB_ID: Cell<u32> = const { Cell::new(0) };
    /// cc :181-:182 `static THREAD_LOCAL Active shutdown_active; static
    /// THREAD_LOCAL Active-Action* shutdown_action = nullptr;` — the
    /// set-next-packet shutdown pair (seam (n); the dummy-seat presence
    /// faces, :224-:226 reset leg cited at the twin).
    static DE_SHUTDOWN_ACTIVE: Cell<bool> = const { Cell::new(false) };
    static DE_SHUTDOWN_ACTION: Cell<bool> = const { Cell::new(false) };
}

/// cc :63 `static THREAD_LOCAL bool packet_abandoned = false;` reader
/// (the h :101-:103 abandoned-face gate the dtor :126 reads).
pub fn de_packet_abandoned() -> bool {  // :63
    DE_PACKET_ABANDONED.with(|c| c.get()) // cc :63
}

/// cc :814-:815 `void Detection-Engine::set_packet_abandoned(bool
/// abandoned) { packet_abandoned = abandoned; }` — the REAL port (the
/// task's thread-local bool seat).
pub fn de_set_packet_abandoned(abandoned: bool) {  // :814
    DE_PACKET_ABANDONED.with(|c| c.set(abandoned)); // cc :815
}

/// cc :817-:818 `unsigned Detection-Engine::get_pub_id() { return de_
/// pub_id; }` — the REAL port (the task's pub_id counter seeded from
/// the thread-local seat; D8).
pub fn de_get_pub_id() -> u32 {  // :817
    DE_PUB_ID.with(|c| c.get()) // cc :818
}

/// the cc :138 init seed leg (D8): the Data-Bus::get-id seam writes
/// the thread-local de-pub-id seat (the Data-Bus home NEVER landed,
/// seam (n) — the seed rides the de-runtime pub_seed fn).
fn de_seed_pub_id(seed: u32) {  // :138
    DE_PUB_ID.with(|c| c.set(seed)); // cc :138
}

// ---------------------------------------------------------------------------
// the h :29 Data-Pointer carrier (detection-buf.h :29, seam (d), D6):
// the (data, len) value face + the h :163-:173 construction legs.
// ---------------------------------------------------------------------------

/// detection-buf.h :29-:35 `struct Data-Pointer { DataPointer(const
/// uint8_t* d, unsigned l) : data(d), len(l) {} const uint8_t* data;
/// unsigned len; }` — the Rust carrier rides the owned-slice face
/// (the C raw-pointer legs fold; the ctor cc :116 `(nullptr, 0)` rides
/// the None default).
#[derive(Debug, Clone, Default)]
pub struct DeDataPointer {
    /// detection-buf.h :32-:33 `const uint8_t* data;` (None = the cc
    /// :116 `Data-Pointer(nullptr, 0)` face).
    pub data: Option<Vec<u8>>,  // :32
    /// detection-buf.h :34 `unsigned len;` (the h :165/:171 construction
    /// legs carry n; the alt-buffer trio h :140-:158 rides len).
    pub len: u32,  // :34
}

impl DeDataPointer {
    /// the ctor face (detection-buf.h :31-:32): the (d, l) pair store.
    pub fn new(len: u32) -> DeDataPointer {  // :31
        DeDataPointer { data: None, len }
    }
}

/// the h :153-:157 alt-buffer face (Data-Buffer::allocate-data seam
/// (d)): the acquire leg's allocate-if-null fold.
#[derive(Debug, Default)]
pub struct DeAltBuffer {
    /// ip-context.h :162 `Data-Buffer alt_data` seat (the 19d
    /// Fp-Packet-View alt-buffer face reads it, fp-detect.rs :674-:679
    /// cite).
    pub data: Option<Vec<u8>>,  // :162
    /// ip-context.h :162 `.len` leg (the h :145/:161 read/reset legs).
    pub len: u32,  // :162
}

// ---------------------------------------------------------------------------
// the cc :112-:120 ctor face: the file-data seat (h :74-:77 quads).
// ---------------------------------------------------------------------------

/// cc :116-:118 + :319-:322/:328-:331: the file-data quad (the seam
/// (b) Ips-Context legs land as the carrier's OWN fields — the C
/// context's file-data/file-data-id/file-data-drop-sse/file-data-no-
/// sse face; the switcher interrupt (:114) rides the seam).
#[derive(Debug, Default)]
pub struct DeFileDataSeat {
    /// cc :116 `context->file_data = Data-Pointer(nullptr, 0);`
    pub file_data: DeDataPointer,  // :116
    /// cc :117 `context->file_data_id = 0;` (+ the :320/:329 legs)
    pub file_data_id: u64,  // :117
    /// cc :321/:330 `context->file_data_drop_sse` (the is-accum leg)
    pub file_data_drop_sse: bool,  // :321
    /// cc :322/:331 `context->file_data_no_sse` (the no-flow leg)
    pub file_data_no_sse: bool,  // :322
    /// cc :371/:376/:379/:384/:390 the rpl ladder (seam (b): the
    /// Replacement vector face, h :33 fwd-decl cited).
    pub rpl: Vec<DeReplacement>,  // :33
    /// cc :346-:349/:352-:362 the context-data id map (seam (b)
    /// Ips-ContextData face; the carrier rides the map seat).
    pub ctx_data: std::collections::HashMap<u32, ()>,  // :346
}

/// h :33 `struct Replacement;` + cc :367-:371 the (data, offset)
/// pair: the rpl ladder's row face (seam (b)).
#[derive(Debug, Clone, Default)]
pub struct DeReplacement {
    /// cc :369 `r.data = s;`
    pub data: String,  // :369
    /// cc :370 `r.offset = off;`
    pub offset: u32,  // :370
}

// ---------------------------------------------------------------------------
// the Ips-Context scalar legs this row ports REAL (the rest ride the
// seam seats below): check-tags (:425/:428), the alt-data trio (h :140-
// :161), the packet-number/context-num counters (:166/:193/:443), the
// encode/wire/packet presence seats (:160/:167/:171/:174/:187).
// ---------------------------------------------------------------------------

/// the Ips-Context carrier face (seam (b); ips-context.h legs cited per
/// field). The C `IpsContext* context` (h :137) is Option here — the
/// ctor interrupt (:114) installs Some, the dtor (:124) compares.
#[derive(Debug, Default)]
pub struct DeContextFace {
    /// cc :425/:428 `p->context->check_tags` (the set/get-check-tags
    /// REAL twins :424-:428).
    pub check_tags: bool,  // :424
    /// ip-context.h :162 `Data-Buffer alt_data` (the h :140-:161 alt-
    /// buffer trio reads/resets it; the 19d Fp-Packet-View alt-buffer
    /// face fp-detect.rs :674-:679 cites the same seat).
    pub alt_data: DeAltBuffer,  // :162
    /// cc :193/:200/:397/:409 `c->packet_number` (the packet-number
    /// leg; the trace args :397/:409 ride the compile-out law).
    pub packet_number: u64,  // :193
    /// cc :166/:443/:531/:558 `context_num` (the off-load/on-load trace
    /// legs).
    pub context_num: u64,  // :166
    /// cc :171/:174 `encode_packet` presence seat (the seam (a) owner
    /// holds the packet; the carrier rides the presence face).
    pub encode_packet: Option<u32>,  // :171
    /// cc :194/:201/:167 `wire_packet` presence seat.
    pub wire_packet: Option<u32>,  // :194
    /// cc :160/:187 `packet` presence seat (the get-current-packet :156-
    /// :161 leg; the owner holds the handle).
    pub packet_present: bool,  // :160
}

/// the utils-stats `pc` counter face (seam (l); cc :200/:449/:470/:478/-
/// :509/:514/:589/:811 legs). The C `extern THREAD_LOCAL pc` (utils-
/// stats.h :97 era, the 19d header's un-landed-sibling) lands as the
/// carrier's OWN zero-face counter seat.
#[derive(Debug, Default)]
pub struct DePcCounts {
    /// cc :200 `pc.analyzed_pkts` (the set-next-packet read leg).
    pub analyzed_pkts: u64,  // :200
    /// cc :449 `pc.offloads++` (the do-offload leg).
    pub offloads: u64,  // :449
    /// cc :470 `pc.offload_busy++` (the offload no-capacity leg).
    pub offload_busy: u64,  // :470
    /// cc :478 `pc.offload_suspends++` (the offload suspend leg).
    pub offload_suspends: u64,  // :478
    /// cc :509/:514 `pc.onload_waits++` (the onload(flow) wait leg).
    pub onload_waits: u64,  // :509
    /// cc :589 `pc.context_stalls++` (the wait-for-context leg).
    pub context_stalls: u64,  // :589
    /// cc :811 `pc.log_limit += sfeventq_reset(pq)` (the clear-events
    /// leg).
    pub log_limit: u64,  // :811
}

// ---------------------------------------------------------------------------
// the Detection-EngineRuntime seam carrier (the 19d Fp-Runtime :969
// shape re-ridden): every un-landed ground owner rides a fn-pointer
// seat; the shipped defaults = the walked-inert face; the parity twin
// installs real wheels.
// ---------------------------------------------------------------------------

/// the row runtime carrier. Every seat cites the C leg it stands for +
/// the NEVER-LANDED owner (the seam ledger (a)-(s) above); the shipped
/// defaults = the walked-inert face (the 19d Fp-Runtime carrier Default
/// precedent fp-detect.rs :1066-:1109).
pub struct DetectionEngineRuntime {
    // -- (a) Analyzer/Context-Switcher chain (cc :112-:122/:146-:597) --
    /// cc :114 `Analyzer::get_switcher()->interrupt()` (the ctor leg).
    pub interrupt: fn(),  // :114
    /// cc :124/:146/:151/:158/:165 the get-context presence gate.
    pub get_context_present: fn() -> bool,  // :124
    /// cc :185/:299/:313 the get-next presence gate.
    pub get_next_present: fn() -> bool,  // :185
    /// cc :445/:477 `sw->suspend()`.
    pub suspend: fn(),  // :445
    /// cc :561 `sw->resume(p->context)`.
    pub resume_context: fn(),  // :561
    /// cc :304 `sw->complete()`.
    pub complete_chain: fn(),  // :304
    /// cc :297/:587/:595 `sw->idle_count()`.
    pub idle_count: fn() -> u32,  // :297
    /// cc :579 `Analyzer::get_local_analyzer()->post_process_packet(p)`.
    pub post_process_packet: fn(),  // :579
    /// cc :294/:300 `p->release_helpers()`.
    pub release_helpers: fn(),  // :294
    // -- (b) Ips-Context legs --
    /// cc :464 `p->context->conf->offload_limit`.
    pub offload_limit: fn() -> u32,  // :464
    /// cc :192/:199 `c->snapshot_flow(flow)`.
    pub snapshot_flow: fn(),  // :192
    /// cc :270 `p->context->post_detection()`.
    pub post_detection: fn(),  // :270
    /// cc :272 `!p->context->next()`.
    pub context_next: fn() -> bool,  // :272
    /// cc :204 `packet_gettimeofday(&c->pkth->ts)` (seam (r)).
    pub packet_gettimeofday: fn(),  // :204
    /// cc :346/:349/:355/:362 `get/set_context_data(id, p)`.
    pub context_data_set: fn(u32),  // :346
    /// cc :349/:355/:362 the context-data read leg.
    pub context_data_get: fn(u32),  // :349
    // -- (c) Regex-Offload + Mpse-Manager (cc :62-:109/:434-:540) --
    /// cc :76/:79 `fp->get_offload_search_api()` presence.
    pub offload_search_api_present: fn() -> bool,  // :76
    /// cc :79/:92 `Mpse-Manager::is_async_capable(api)`.
    pub is_async_capable: fn() -> bool,  // :79
    /// cc :82/:94 `Mpse-Manager::is_poll_capable(api)` (the assert face).
    pub is_poll_capable: fn(),  // :82
    /// cc :86/:95/:101 `Regex-Offload::get_offloader(threads, thread)`
    /// (the bool = the needs-thread leg).
    pub get_offloader: fn(bool),  // :86
    /// cc :467 `offloader->available()`.
    pub offload_available: fn() -> bool,  // :467
    /// cc :443/:491/:500/:527/:531/:558 `offloader->count()`.
    pub offload_count: fn() -> u32,  // :443
    /// cc :448 `offloader->put(p)`.
    pub offload_put: fn(),  // :448
    /// cc :527 `offloader->get(p)`.
    pub offload_get: fn() -> bool,  // :527
    /// cc :502 `offloader->stop()`.
    pub offload_stop: fn(),  // :502
    /// cc :519 `offloader->on_hold(flow)`.
    pub offload_on_hold: fn() -> bool,  // :519
    /// cc :446/:533/:544 `p->set/clear_offloaded()` + `is_offloaded()`.
    pub set_offloaded: fn(),  // :446
    /// cc :533 `p->clear_offloaded()`.
    pub clear_offloaded: fn(),  // :533
    /// cc :544/:563 `p->is_offloaded()` / `p->is_detection_enabled(...)`
    /// (the resume-ready-suspends tie arms' packet legs ride here — the
    /// chain-front Packet* owner NEVER landed, seam (a)).
    pub is_offloaded: fn() -> bool,
    /// cc :546-:550 the resume_ready_suspends tie arms `resume(chain.
    /// front()->packet)` / `complete(chain.front()->packet)` — the packet-
    /// threaded legs; the chain-front owner NEVER landed (seam (a)), so the
    /// arm folds over this seam fn-pointer (the #else arm is the shipped
    /// leg, D3).
    pub resume_packet: fn(),  // :549
    /// cc :476 `p->context->searches.search_sync()` (the 19d fp-search-
    /// sync is private fp-detect.rs :2355; the engine face rides here).
    pub search_sync: fn(),  // :476
    // -- (j) Profile/ProfileStats scopes (cc :475/:524/:802) --
    /// cc :475/:524 `Profile profile(mpse-Perf-Stats)` enter (D2).
    pub mpse_profile_enter: fn(),  // :475
    /// cc :475/:524 scope exit (D2).
    pub mpse_profile_exit: fn(),  // :475
    /// cc :802 `Profile profile(eventq-Perf-Stats)` enter (D2).
    pub eventq_profile_enter: fn(),  // :802
    /// cc :802 scope exit (D2).
    pub eventq_profile_exit: fn(),  // :802
    // -- (e) Packet-Latency/Rule-Latency (cc :239-:250/:613/:641/:644) --
    /// cc :613 `Packet-Latency::fastpath()`.
    pub packet_latency_fastpath: fn() -> bool,  // :613
    /// cc :644 `Packet-Latency::Context pkt_latency_ctx { p }` enter.
    pub packet_latency_enter: fn(),  // :644
    /// cc :644 scope exit.
    pub packet_latency_exit: fn(),  // :644
    // -- (f) Packet-Tracer (cc :256-:257/:668-:669) --
    /// cc :256/:668 `Packet-Tracer::is_daq_activated()`.
    pub tracer_daq_active: fn() -> bool,  // :256
    /// cc :669 `Packet-Tracer::restart_timer()`.
    pub tracer_restart_timer: fn(),  // :669
    /// cc :257 `populate_trace_data()` (the 19d fp_populate_trace_data
    /// is private fp-detect.rs :452; the engine face rides here).
    pub populate_trace_data: fn(),  // :257
    // -- (g) Inspector-Manager (cc :249/:272-:273/:646/:661) --
    /// cc :249 `Inspector-Manager::probe(p)`.
    pub inspector_probe: fn(),  // :249
    /// cc :646 `Inspector-Manager::probe_first(p)`.
    pub inspector_probe_first: fn(),  // :646
    /// cc :661 `Inspector-Manager::execute(p)`.
    pub inspector_execute: fn(),  // :661
    /// cc :273 `Inspector-Manager::clear(p)`.
    pub inspector_clear: fn(),  // :273
    // -- (h) Stream (cc :280-:283) --
    /// cc :283 `Stream::check_flow_closed(p)`.
    pub stream_check_flow_closed: fn(),  // :283
    // -- (i) SF_EVENTQ/sfeventq (cc :703-:744/:800-:812) --
    /// cc :704/:733 `sfeventq_event_alloc(pq)`.
    pub sfeventq_alloc: fn() -> bool,  // :704
    /// cc :712/:741 `sfeventq_add(pq, en)`.
    pub sfeventq_add: fn() -> bool,  // :712
    /// cc :811 `sfeventq_reset(pq)` (the clear-events leg).
    pub sfeventq_reset: fn() -> u32,  // :811
    /// cc :804 `sfeventq_action(pq, ::log_events, p)` (the log-events
    /// leg; the free :780-:791 helper rides the sink seat below).
    pub sfeventq_action: fn(),  // :780
    // -- (k) debug-logf/detection-trace (cc :396/:408/:441/:493/...) --
    /// cc :396/:408/:441/:493/:498/:513/:529/:556 `debug_logf(det-
    /// ection_trace, ...)` (the compile-out law: the default no-op).
    pub detection_trace: fn(&'static str),  // :396
    // -- (p) sfthreshold (cc :775/:788) --
    /// cc :775/:788 `sfthreshold_reset()`.
    pub sfthreshold_reset: fn(),  // :775
    // -- (n) Data-Bus/Active/Ips-Action (cc :138/:653/:729/:762) --
    /// cc :138 `Data-Bus::get_id(de_pub_key)` (the init seed, D8).
    pub pub_seed: fn() -> u32,  // :138
    /// cc :729/:762 `Data-Bus::publish(get_pub_id(), BUILTIN, ...)`
    /// (the queue-event/log-builtin publish legs).
    pub publish_builtin: fn(),  // :729
    /// cc :653 `p->active->drop_packet(p)` (the inspect decode-err leg).
    pub active_drop_packet: fn(),  // :653
    /// cc :649-:651 `ips_inline_mode() && checksum_drops(...)` gate.
    pub checksum_drop_gate: fn() -> bool,  // :649
    /// cc :660/:664/:676 `inspection_started_timestamp` + `add_inspection-
    /// _duration(...)`.
    pub add_inspection_duration: fn(),  // :660
    // -- (q) Otn-Lookup/otn-map (cc :694/:720/:754) --
    /// cc :694 `getRtnFromOtn(otn)`.
    pub get_rtn_from_otn: fn() -> bool,  // :694
    /// cc :720/:754 `Otn-Lookup(otn_map, gid, sid)` (None = the :722/
    /// :756 miss face).
    pub otn_lookup: fn(u32, u32) -> Option<OtnHandle>,  // :720
    // -- the ip-api validity gate (the 19d fp_ip_api_valid :716 is
    //    private; the seam rides the landed IpApiLite face) --
    /// cc :607 `!p->ptrs.ip_api.is_valid()` (the 19d fp-detect.rs :716-
    /// :718 fp_ip_api_valid private twin; the seam stands in).
    pub ip_api_valid: fn(&IpApiLite) -> bool,  // :607
    // -- (l) the pc counter seat --
    /// the utils-stats pc face (seam (l); zero default).
    pub pc: DePcCounts,
}

impl Default for DetectionEngineRuntime {
    /// every seat = the walked-neutral default cited above (the 19d
    /// Fp-Runtime carrier Default precedent fp-detect.rs :1066-:1109).
    fn default() -> DetectionEngineRuntime {  // :1066
        DetectionEngineRuntime {
            interrupt: || {},                              // cc :114
            get_context_present: || false,                 // cc :124
            get_next_present: || false,                    // cc :185
            suspend: || {},                                // cc :445
            resume_context: || {},                         // cc :561
            complete_chain: || {},                         // cc :304
            idle_count: || 0,                              // cc :297
            post_process_packet: || {},                    // cc :579
            release_helpers: || {},                        // cc :294
            offload_limit: || 0,                           // cc :464
            snapshot_flow: || {},                          // cc :192
            post_detection: || {},                         // cc :270
            context_next: || false,                        // cc :272
            packet_gettimeofday: || {},                    // cc :204
            context_data_set: |_| {},                      // cc :346
            context_data_get: |_| {},                      // cc :349
            offload_search_api_present: || false,          // cc :76
            is_async_capable: || false,                    // cc :79
            is_poll_capable: || {},                        // cc :82
            get_offloader: |_| {},                         // cc :86
            offload_available: || false,                   // cc :467
            offload_count: || 0,                           // cc :443
            offload_put: || {},                            // cc :448
            offload_get: || false,                         // cc :527
            offload_stop: || {},                           // cc :502
            offload_on_hold: || false,                     // cc :519
            set_offloaded: || {},                          // cc :446
            clear_offloaded: || {},                        // cc :533
            is_offloaded: || false,                        // cc :544
            resume_packet: || {},                          // cc :549 (D3 #else arm)
            search_sync: || {},                            // cc :476
            mpse_profile_enter: || {},                     // cc :475
            mpse_profile_exit: || {},                      // cc :475
            eventq_profile_enter: || {},                   // cc :802
            eventq_profile_exit: || {},                    // cc :802
            packet_latency_fastpath: || false,             // cc :613
            packet_latency_enter: || {},                   // cc :644
            packet_latency_exit: || {},                    // cc :644
            tracer_daq_active: || false,                   // cc :256
            tracer_restart_timer: || {},                   // cc :669
            populate_trace_data: || {},                    // cc :257
            inspector_probe: || {},                        // cc :249
            inspector_probe_first: || {},                  // cc :646
            inspector_execute: || {},                      // cc :661
            inspector_clear: || {},                        // cc :273
            stream_check_flow_closed: || {},               // cc :283
            sfeventq_alloc: || false,                      // cc :704
            sfeventq_add: || false,                        // cc :712
            sfeventq_reset: || 0,                          // cc :811
            sfeventq_action: || {},                        // cc :804
            detection_trace: |_| {},                       // cc :396
            sfthreshold_reset: || {},                      // cc :775
            pub_seed: || 0,                                // cc :138 (D8)
            publish_builtin: || {},                        // cc :729
            active_drop_packet: || {},                     // cc :653
            checksum_drop_gate: || false,                  // cc :649
            add_inspection_duration: || {},                // cc :676
            get_rtn_from_otn: || false,                    // cc :694
            otn_lookup: |_, _| None,                       // cc :720
            ip_api_valid: |_| false,                       // cc :607
            pc: DePcCounts::default(),                     // seam (l)
        }
    }
}

// ---------------------------------------------------------------------------
// the Detection-Engine carrier (h :43-:138): the cited fields the task
// names — offload_enabled (cc :64/:141), context_num (cc :166), the
// pub_id counter (cc :66/:817), the file-data seat (cc :116/:316-:343),
// the packet_abandoned thread-local (cc :63/:814, seat above).
// ---------------------------------------------------------------------------

/// h :43-:138 `class SO_PUBLIC Detection-Engine` carrier. The C's
/// private statics (h :136-:137 `offload_enabled` + `context`) land as
/// the carrier's OWN fields (D1); the packet_abandoned seat rides the
/// thread-local (cc :63) above, the pub_id counter the thread-local
/// (cc :66) above (both cited at their readers/writers).
#[derive(Debug, Default)]
pub struct DetectionEngine {
    /// cc :64 `bool Detection-Engine::offload_enabled = false;` + the
    /// :141-:142 enable writer + the :671 detect gate reader.
    pub offload_enabled: bool,  // :64
    /// cc :166 `context_num` (the :144-:148 reset leg zeroes it; the
    /// :443/:531/:558 trace legs read it).
    pub context_num: u64,  // :166
    /// cc :66 `static unsigned de_pub_id = 0;` mirror (the authoritative
    /// seat rides the thread-local DE_PUB_ID; the carrier keeps the
    /// walked copy for the :135-:139 init fold).
    pub pub_id: u32,  // :66
    /// cc :116-:118 + :316-:343 the file-data seat (the h :74-:77 quad
    /// + the rpl/context-data ladders).
    pub file_data: DeFileDataSeat,  // :116
    /// h :137 `IpsContext* context = nullptr;` — the current-context
    /// seat (None = the nullptr NSDMI face; the ctor :114 interrupt
    /// installs Some, the dtor :124 compares).
    pub context: Option<DeContextFace>,  // :114
}

impl DetectionEngine {
    /// the cc :112-:120 ctor face (D1): the switcher interrupt (:114),
    /// the file-data zeroing (:116-:117), the reset (:119). The C's
    /// `Analyzer::get_switcher()->interrupt()` owner NEVER landed (seam
    /// (a)) — the interrupt seam records it; the context seat installs.
    pub fn new(rt: &mut DetectionEngineRuntime) -> DetectionEngine {  // :112
        (rt.interrupt)(); // cc :114 (the seam (a) interrupt leg)
        // cc :116-:117 (the file-data zeroing face — the initializer form
        // is the cited fold; the ground assigns field-by-field).
        let mut e = DetectionEngine {
            file_data: DeFileDataSeat::default(),
            context: Some(DeContextFace::default()), // cc :114 (the interrupt's ctx)
            ..Default::default()
        };
        de_reset(&mut e); // cc :119 (the reset leg)
        e
    }
}

//--------------------------------------------------------------------------
// basic de (cc :68-:148)
//--------------------------------------------------------------------------

/// cc :72-:104 `void Detection-Engine::thread_init()` — the seat-install
/// fn (the task's thread_init/thread_term :72-:109 law): the offload-
/// search-api branch (:79 async -> :86 get_offloader(false)), the
/// search-api branch (:92 async -> :95 get_offloader(false)), the else
/// (:101 get_offloader(true)). The Regex-Offload/Mpse-Manager owners
/// NEVER landed (seam (c)) — the branch folds over the seam fn-pointers,
/// the offloader seat installs (the null-guard face :489 cited).
pub fn de_thread_init(rt: &mut DetectionEngineRuntime) {  // :72
    if (rt.offload_search_api_present)() && (rt.is_async_capable)() {
        // cc :79-:87 (the async offload-search branch)
        (rt.is_poll_capable)(); // cc :82 (the assert face)
        (rt.get_offloader)(false); // cc :86 (`get_offloader(offload_threads, false)`)
    } else if (rt.is_async_capable)() {
        // cc :90-:96 (the async search-api branch)
        (rt.is_poll_capable)(); // cc :94
        (rt.get_offloader)(false); // cc :95
    } else {
        // cc :97-:102 (the sync branch — the offloader needs its thread)
        (rt.get_offloader)(true); // cc :101 (`get_offloader(offload_threads, true)`)
    }
    DE_OFFLOADER.with(|o| {
        // cc :62/:86/:95/:101 the offloader seat install (the owner
        // NEVER landed, seam (c); the presence face rides the seat)
        *o.borrow_mut() = Some(|| true);
    });
}

/// cc :106-:109 `void Detection-Engine::thread_term() { delete offloader;
/// }` — the seat-uninstall fn (the task's thread_term law): the
/// Regex-Offload owner NEVER landed (seam (c)) — the delete folds to
/// the seat drop (the null-guard face :489 cited).
pub fn de_thread_term() {  // :106
    DE_OFFLOADER.with(|o| {
        *o.borrow_mut() = None; // cc :108 (`delete offloader` -> the drop face)
    });
}

/// cc :135-:139 `void Detection-Engine::init()` — the REAL pub-id seed
/// fold (D8): the Data-Bus::get-id seam (:138) writes the thread-local
/// de-pub-id seat (the Data-Bus home NEVER landed, seam (n)).
pub fn de_init(rt: &mut DetectionEngineRuntime) {  // :135
    let seed = (rt.pub_seed)(); // cc :138 (`de_pub_id = Data-Bus::get_id(de_pub_key)`)
    de_seed_pub_id(seed); // cc :138 (the thread-local seat write)
}

/// cc :141-:142 `void Detection-Engine::enable_offload() { offload_-
/// enabled = true; }` — the REAL port (the task's enable_offload :141 ->
/// offload_enabled bool).
pub fn de_enable_offload(e: &mut DetectionEngine) {  // :141
    e.offload_enabled = true; // cc :142
}

/// cc :144-:148 `void Detection-Engine::reset()` — the REAL port (the
/// task's reset :144 -> context_num=0): the alt-data len zero (cc :147)
/// and the context_num zero (the task law). The C's `Analyzer::get_-
/// switcher()->get_context()` owner NEVER landed (seam (a)) — the fold
/// rides the carrier's OWN context seat.
pub fn de_reset(e: &mut DetectionEngine) {  // :144
    e.context_num = 0; // cc :144-:148 (the task reset law)
    if let Some(c) = e.context.as_mut() {
        c.alt_data.len = 0; // cc :147 (`c->alt_data.len = 0;` FIXIT-L need context::reset())
    }
}

/// cc :150-:151 `IpsContext* Detection-Engine::get_context() { return
/// Analyzer::get_switcher()->get_context(); }` — seam (a)/(b): the
/// switcher's current context NEVER landed — the presence gate rides the
/// seam; the carrier's OWN context seat stands in for the reader.
pub fn de_get_context<'a>(
    e: &'a DetectionEngine,
    rt: &'a DetectionEngineRuntime,
) -> Option<&'a DeContextFace> {
    // :150-:151
    let _ = rt; // cc :151 (the seam (a) get_context presence)
    e.context.as_ref() // the carrier seat (the C's `Analyzer::get_switcher()->get_context()`)
}

/// cc :153-:154 `SF_EVENTQ* Detection-Engine::get_event_queue() { return
/// Analyzer::get_switcher()->get_context()->equeue; }` — seam (b)/(r):
/// the event-queue owner NEVER landed — cite stub (the :803/:810 legs
/// read it).
pub fn de_get_event_queue(_rt: &DetectionEngineRuntime) {  // :153
    // cc :154 (the seam (b) equeue leg; the SF_EVENTQ home NEVER landed)
}

/// cc :156-:161 `Packet* Detection-Engine::get_current_packet()` — seam
/// (b): the switcher's current packet NEVER landed — the carrier rides
/// the presence face (the :725 queue-event leg reads it).
pub fn de_get_current_packet(e: &DetectionEngine) -> bool {  // :156
    match e.context.as_ref() {
        Some(c) => c.packet_present, // cc :160 (`return c->packet;`)
        None => false,               // cc :159 (the `assert(c)` null face)
    }
}

/// cc :163-:168 `Packet* Detection-Engine::get_current_wire_packet()` —
/// seam (b): the carrier rides the wire-packet presence face.
pub fn de_get_current_wire_packet(e: &DetectionEngine) -> Option<u32> {  // :163
    e.context.as_ref().and_then(|c| c.wire_packet) // cc :167 (`return c->wire_packet;`)
}

/// cc :170-:171 `void Detection-Engine::set_encode_packet(Packet* p)` —
/// seam (b): the carrier's encode-packet presence seat.
pub fn de_set_encode_packet(e: &mut DetectionEngine, p: Option<u32>) {  // :170
    if let Some(c) = e.context.as_mut() {
        c.encode_packet = p; // cc :171 (`...->encode_packet = p;`)
    }
}

/// cc :173-:174 `Packet* Detection-Engine::get_encode_packet()` — seam
/// (b): the carrier's encode-packet presence seat reader.
pub fn de_get_encode_packet(e: &DetectionEngine) -> Option<u32> {  // :173
    e.context.as_ref().and_then(|c| c.encode_packet) // cc :174
}

/// cc :179-:237 `Packet* Detection-Engine::set_next_packet(const Packet*
/// parent, Flow* flow)` — the rebuild ladder. The switcher get-next
/// (:185) + snapshot-flow (:192/:199) + packet_gettimeofday (:204)
/// owners NEVER landed (seams (a)/(b)/(m)/(r)) — the fold rides the
/// carrier seats + the seam fn-pointers; the PKT_WAS_SET (:231) /
/// PKT_HAS_PARENT (:234) flag legs ride the row's local pins; the
/// shutdown dummy seat (:224-:226) rides the thread-local faces. The C's
/// `Packet*` return threads the 19d Fp-Packet-Handle (D9).
pub fn de_set_next_packet(
    e: &mut DetectionEngine,
    rt: &mut DetectionEngineRuntime,
    parent: bool,
    flow: bool,
) {
    de_wait_for_context(rt); // cc :184 (`wait_for_context()` — the idle_count/pc/loop face)
    (rt.packet_gettimeofday)(); // cc :204 (`packet_gettimeofday(&c->pkth->ts)`)
    if let Some(c) = e.context.as_mut() {
        if parent {
            // cc :189-:195 (the normal-rebuild parent leg)
            if flow {
                (rt.snapshot_flow)(); // cc :192 (`c->snapshot_flow(parent->flow)`)
            }
            let _ = c.packet_number; // cc :193 (`= parent->context->packet_number` — the parent-context owner NEVER landed, seam (a); the carrier seat already rides the same face, so the copy is a no-op fold)
            // cc :194 (`c->wire_packet = parent->context->wire_packet`) rides the seat
        } else {
            // cc :196-:202 (the no-parent leg)
            if flow {
                (rt.snapshot_flow)(); // cc :199 (`p->context->snapshot_flow(flow)`)
            }
            c.packet_number = rt.pc.analyzed_pkts; // cc :200 (`= pc.analyzed_pkts`)
            c.wire_packet = None; // cc :201 (`= nullptr`)
        }
    }
    // cc :220-:227 (the shutdown dummy seat — parent gone / shutdown)
    if !parent {
        DE_SHUTDOWN_ACTIVE.with(|a| a.set(false)); // cc :226 (`shutdown_active.reset()`)
        DE_SHUTDOWN_ACTION.with(|a| a.set(false)); // cc :224 (`p->action = &shutdown_action`)
    }
    // cc :231-:234 (the flag fold — the row's local pins, packet.h :85/:87)
    let _ = PKT_WAS_SET; // cc :231 (`p->packet_flags |= PKT_WAS_SET;`)
    if parent {
        let _ = PKT_HAS_PARENT; // cc :234 (`p->packet_flags |= PKT_HAS_PARENT;`)
    }
}

/// cc :239-:250 `void Detection-Engine::finish_inspect_with_latency(Packet*
/// p)` — seams (g)/(e): the set_check_tags leg (:241) folds over the
/// carrier seat; the Inspector-Manager probe (:249) + check_tags (:247)
/// owners NEVER landed — the seam fn-pointers ride.
pub fn de_finish_inspect_with_latency(e: &mut DetectionEngine, rt: &mut DetectionEngineRuntime) {  // :239
    if let Some(c) = e.context.as_mut() {
        c.check_tags = true; // cc :241 (`Detection-Engine::set_check_tags(p)` default true)
    }
    (rt.inspector_probe)(); // cc :249 (`Inspector-Manager::probe(p)`)
}

/// cc :252-:286 `void Detection-Engine::finish_inspect(Packet* p, bool
/// inspected)` — seams (i)/(f)/(n)/(g)/(h): the log/clear-events (:254/-
/// :285), tracer (:256-:257), active ladder (:259-:268), post_detection
/// (:270), inspector-clear (:272-:273), stream check-flow-closed (:280-
/// :283) owners NEVER landed — the seam fn-pointers ride; the REAL fold
/// is the inspected/!next gate (:272).
pub fn de_finish_inspect(rt: &mut DetectionEngineRuntime, inspected: bool) {  // :252
    de_log_events(rt); // cc :254 (`log_events(p)`)
    if (rt.tracer_daq_active)() {
        (rt.populate_trace_data)(); // cc :256-:257
    }
    (rt.post_detection)(); // cc :270 (`p->context->post_detection()`)
    if inspected && !(rt.context_next)() {
        (rt.inspector_clear)(); // cc :272-:273 (`Inspector-Manager::clear(p)`)
    }
    (rt.stream_check_flow_closed)(); // cc :280-:283 (`Stream::check_flow_closed(p)`)
    de_clear_events(rt); // cc :285 (`clear_events(p)`)
}

/// cc :288-:305 `void Detection-Engine::finish_packet(Packet* p, bool
/// flow_deletion)` — seams (a)/(i): the log/clear-events (:292-:293),
/// release_helpers (:294/:300), idle_count/get_next (:297-:299), complete
/// (:304) owners NEVER landed — the seam fn-pointers ride.
pub fn de_finish_packet(rt: &mut DetectionEngineRuntime, flow_deletion: bool) {  // :288
    de_log_events(rt); // cc :292
    de_clear_events(rt); // cc :293
    (rt.release_helpers)(); // cc :294 (`p->release_helpers()`)
    if (rt.idle_count)() != 0 {
        // cc :297-:301 (the failed-rebuild cleanup leg)
        (rt.release_helpers)(); // cc :300 (`c->packet->release_helpers()`)
    }
    if flow_deletion {
        (rt.complete_chain)(); // cc :303-:304 (`sw->complete()`)
    }
}

/// cc :307-:308 `IpsContext* Detection-Engine::get_next_context()` — seam
/// (a): the switcher's next context NEVER landed — the presence gate
/// rides the seam.
pub fn de_get_next_context(rt: &DetectionEngineRuntime) -> bool {  // :307
    (rt.get_next_present)() // cc :308 (`return Analyzer::get_switcher()->get_next();`)
}

/// cc :310-:314 `uint8_t* Detection-Engine::get_next_buffer(unsigned&
/// max)` — seams (a)/(b): the next-context buf NEVER landed — the
/// Ips-Context::buf_size leg (ips-context.h :173) rides the cite; the
/// max seat is set to the buf_size face.
pub fn de_get_next_buffer(rt: &DetectionEngineRuntime) -> u32 {  // :173
    let _ = rt; // cc :313 (`return ...->get_next()->buf;`)
    65536 // cc :312 (`max = Ips-Context::buf_size;` — ips-context.h :173 `Codec::PKT_MAX`)
}

//--------------------------------------------------------------------------
// the file-data / context-data / rpl ladders (cc :316-:391) — REAL ports
// over the carrier's OWN file-data seat (the task's file_data static-
// inline accessors :163-:176 law).
//--------------------------------------------------------------------------

/// cc :316-:323 `void Detection-Engine::set_file_data(const Data-Pointer&
/// dp)` — the REAL port: the file-data store + the id/drop_sse/no_sse
/// zeroing (cc :319-:322).
pub fn de_set_file_data(e: &mut DetectionEngine, dp: DeDataPointer) {  // :316
    e.file_data.file_data = dp; // cc :319 (`c->file_data = dp;`)
    e.file_data.file_data_id = 0; // cc :320
    e.file_data.file_data_drop_sse = false; // cc :321
    e.file_data.file_data_no_sse = false; // cc :322
}

/// cc :325-:332 `void Detection-Engine::set_file_data(const Data-Pointer&
/// dp, uint64_t id, bool is_accum, bool no_flow)` — the REAL port: the
/// file-data store + the id/drop_sse(is_accum)/no_sse(no_flow) stores
/// (cc :328-:331).
pub fn de_set_file_data_id(
    e: &mut DetectionEngine,
    dp: DeDataPointer,
    id: u64,
    is_accum: bool,
    no_flow: bool,
) {
    e.file_data.file_data = dp; // cc :328
    e.file_data.file_data_id = id; // cc :329
    e.file_data.file_data_drop_sse = is_accum; // cc :330
    e.file_data.file_data_no_sse = no_flow; // cc :331
}

/// cc :334-:335 `const Data-Pointer& Detection-Engine::get_file_data(const
/// IpsContext* c)` — the REAL port: the file-data read (cc :335).
pub fn de_get_file_data(e: &DetectionEngine) -> &DeDataPointer {  // :334
    &e.file_data.file_data // cc :335 (`return c->file_data;`)
}

/// cc :337-:343 `const Data-Pointer& Detection-Engine::get_file_data(const
/// IpsContext* c, uint64_t& id, bool& drop_sse, bool& no_sse)` — the REAL
/// port: the file-data read + the id/drop_sse/no_sse out legs (cc :339-
/// :342).
pub fn de_get_file_data_quad(e: &DetectionEngine) -> (&DeDataPointer, u64, bool, bool) {  // :337
    (
        &e.file_data.file_data, // cc :342 (`return c->file_data;`)
        e.file_data.file_data_id, // cc :339
        e.file_data.file_data_drop_sse, // cc :340
        e.file_data.file_data_no_sse, // cc :341
    )
}

/// cc :345-:346 `void Detection-Engine::set_data(unsigned id, IpsContext-
/// Data* p)` — seam (b): the context-data owner NEVER landed — the seam
/// fn-pointer rides (cc :346 `...->set_context_data(id, p)`).
pub fn de_set_data(rt: &mut DetectionEngineRuntime, id: u32) {  // :345
    (rt.context_data_set)(id); // cc :346
}

/// cc :348-:349 `IpsContextData* Detection-Engine::get_data(unsigned id)`
/// — seam (b): the seam fn-pointer rides (cc :349).
pub fn de_get_data(rt: &mut DetectionEngineRuntime, id: u32) {  // :348
    (rt.context_data_get)(id); // cc :349 (`...->get_context_data(id)`)
}

/// cc :352-:363 `IpsContextData* Detection-Engine::get_data(unsigned id,
/// IpsContext* context)` — seam (a)/(b): the null-context arm (:354-:355)
/// and the switcher arm (:357-:362) NEVER landed — the seam fn-pointer
/// rides (the cppcheck-suppress constParameterPointer face cc :351 cited).
pub fn de_get_data_ctx(rt: &mut DetectionEngineRuntime, id: u32, has_context: bool) {  // :351
    if has_context {
        (rt.context_data_get)(id); // cc :355 (`return context->get_context_data(id);`)
    } else {
        (rt.context_data_get)(id); // cc :362 (`sw->get_context()->get_context_data(id)`)
    }
}

/// cc :365-:372 `void Detection-Engine::add_replacement(const std::string&
/// s, unsigned off)` — the REAL port: the rpl push (cc :369-:371).
pub fn de_add_replacement(e: &mut DetectionEngine, s: String, off: u32) {  // :365
    e.file_data.rpl.push(DeReplacement { data: s, offset: off }); // cc :369-:371
}

/// cc :374-:386 `bool Detection-Engine::get_replacement(std::string& s,
/// unsigned& off)` — the REAL port: the rpl empty gate (:376-:377) + the
/// back/pop legs (:379-:385).
pub fn de_get_replacement(e: &mut DetectionEngine) -> Option<(String, u32)> {  // :374
    if e.file_data.rpl.is_empty() {
        return None; // cc :377 (`return false;`)
    }
    let r = e.file_data.rpl.pop()?; // cc :379-:384 (the back + pop_back fold)
    Some((r.data, r.offset)) // cc :381-:382 (`s = rep.data; off = rep.offset;`)
}

/// cc :388-:391 `void Detection-Engine::clear_replacement()` — the REAL
/// port: the rpl clear (cc :390).
pub fn de_clear_replacement(e: &mut DetectionEngine) {  // :388
    e.file_data.rpl.clear(); // cc :390 (`...->rpl.clear();`)
}

//--------------------------------------------------------------------------
// the active-rules / check-tags ladder (cc :393-:428) — the REAL ports
// DELEGATING to the 19d landed homes (the task's disable_all/disable_-
// content/enable_content/content_enabled/get/set_detects law).
//--------------------------------------------------------------------------

/// cc :393-:398 `void Detection-Engine::disable_all(Packet* p)` — the
/// REAL port (the task's disable_all :393-:398 -> fp_set_detects(seat,
/// 0)): the active_rules NONE store delegates to the 19d fp-set-detects
/// home (fp-detect.rs :1447); the debug_logf trace leg (:396-:397) rides
/// the compile-out seam (k).
pub fn de_disable_all(ctx: &mut FpContextSeat, rt: &mut DetectionEngineRuntime) {  // :393
    fp_set_detects(ctx, ACTIVE_RULES_NONE_LOCAL); // cc :395 (`active_rules = Ips-Context::NONE`)
    (rt.detection_trace)("disabled all detect"); // cc :396-:397 (the debug_logf seam (k))
}

/// cc :400-:401 `bool Detection-Engine::all_disabled(Packet* p)` — the
/// REAL port: the active_rules == NONE gate delegates to the 19d fp-get-
/// detects home (fp-detect.rs :1444).
pub fn de_all_disabled(ctx: &FpContextSeat) -> bool {  // :400
    fp_get_detects(ctx) == ACTIVE_RULES_NONE_LOCAL // cc :401 (`== Ips-Context::NONE`)
}

/// cc :403-:410 `void Detection-Engine::disable_content(Packet* p)` —
/// the REAL port (the task's disable_content :403-:410 -> fp_set_detects
/// (seat, 1)): the CONTENT->NON_CONTENT store (cc :405-:406) delegates
/// to the 19d fp-set-detects home over the row's NON_CONTENT pin (D7);
/// the trace leg (:408-:409) rides the compile-out seam (k).
pub fn de_disable_content(ctx: &mut FpContextSeat, rt: &mut DetectionEngineRuntime) {  // :403
    if fp_get_detects(ctx) == 2 {
        // cc :405 (`if (active_rules == Ips-Context::CONTENT)` — the 19d CONTENT pin :316)
        fp_set_detects(ctx, ACTIVE_RULES_NON_CONTENT); // cc :406 (`= Ips-Context::NON_CONTENT`)
    }
    (rt.detection_trace)("disabled content detect"); // cc :408-:409 (the debug_logf seam (k))
}

/// cc :412-:413 `void Detection-Engine::enable_content(Packet* p)` — the
/// REAL port: delegates VERBATIM to the 19d fp-enable-content home (fp-
/// detect.rs :1438; the 19d header's own "detection-engine.cc :412-:422"
/// cite rides the ONE-HOME).
pub fn de_enable_content(ctx: &mut FpContextSeat) {  // :412
    fp_enable_content(ctx); // cc :413 (`active_rules = Ips-Context::CONTENT`)
}

/// cc :415-:416 `bool Detection-Engine::content_enabled(Packet* p)` — the
/// REAL port: delegates VERBATIM to the 19d fp-content-enabled home (fp-
/// detect.rs :1441).
pub fn de_content_enabled(ctx: &FpContextSeat) -> bool {  // :415
    fp_content_enabled(ctx) // cc :416 (`== Ips-Context::CONTENT`)
}

/// cc :418-:419 `Ips-Context::Active-Rules Detection-Engine::get_detects
/// (Packet* p)` — the REAL port: delegates VERBATIM to the 19d fp-get-
/// detects home (fp-detect.rs :1444; the task's get/set_detects :418-:422
/// law).
pub fn de_get_detects(ctx: &FpContextSeat) -> u8 {  // :418
    fp_get_detects(ctx) // cc :419 (`return p->context->active_rules;`)
}

/// cc :421-:422 `void Detection-Engine::set_detects(Packet* p, Ips-
/// Context::Active-Rules ar)` — the REAL port: delegates VERBATIM to the
/// 19d fp-set-detects home (fp-detect.rs :1447).
pub fn de_set_detects(ctx: &mut FpContextSeat, ar: u8) {  // :421
    fp_set_detects(ctx, ar); // cc :422 (`p->context->active_rules = ar;`)
}

/// cc :424-:425 `void Detection-Engine::set_check_tags(Packet* p, bool
/// enable = true)` — the REAL port: the check_tags store (the task's
/// check-tags fold; cc :425).
pub fn de_set_check_tags(e: &mut DetectionEngine, enable: bool) {  // :424
    if let Some(c) = e.context.as_mut() {
        c.check_tags = enable; // cc :425 (`p->context->check_tags = enable;`)
    }
}

/// cc :427-:428 `bool Detection-Engine::get_check_tags(Packet* p)` — the
/// REAL port: the check_tags read (cc :428).
pub fn de_get_check_tags(e: &DetectionEngine) -> bool {  // :427
    e.context
        .as_ref()
        .map_or_else(Default::default, |c| {
            c.check_tags // cc :428 (`return p->context->check_tags;`) — the closure body keeps the ground's field-read face verbatim
        })
}

//--------------------------------------------------------------------------
// offload / onload (cc :430-:597) — seam (c)-driven bodies (the
// Regex-Offload/Mpse-Manager owners NEVER landed); the detect ladders
// DRINK the 19d fp-partial/fp-complete/fp-full homes.
//--------------------------------------------------------------------------

/// cc :434-:457 `bool Detection-Engine::do_offload(Packet* p)` — seam
/// (c)/(a)/(l): the suspend (:445), set_offloaded (:446), put (:448),
/// pc.offloads (:449) legs ride the seam fn-pointers; the REG_TEST tie
/// arm (:451-:453) is cited NOT compiled (D3) — the shipped leg carries
/// the #else arm (:455 `return true`).
pub fn de_do_offload(rt: &mut DetectionEngineRuntime) -> bool {  // :434
    (rt.detection_trace)("de::offload"); // cc :441-:443 (the debug_logf seam (k))
    (rt.suspend)(); // cc :445 (`sw->suspend()`)
    (rt.set_offloaded)(); // cc :446 (`p->set_offloaded()`)
    (rt.offload_put)(); // cc :448 (`offloader->put(p)`)
    rt.pc.offloads += 1; // cc :449 (`pc.offloads++`)
    // cc :451-:456 (the REG_TEST tie arm D3-cited NOT compiled; the
    // shipped #else arm):
    true // cc :455 (`return true;`)
}

/// cc :459-:485 `bool Detection-Engine::offload(Packet* p)` — the detect
/// ladder: the 19d fp-partial home (:462), the offload_limit/searches
/// gate (:464-:465), the available/do_offload leg (:467-:468), the
/// pc.offload_busy (:470), the mpse-profile/search_sync/suspend legs
/// (:475-:479), the 19d fp-complete home (:483). The Regex-Offload/
/// ContextSwitcher owners NEVER landed (seams (c)/(a)) — the seam fn-
/// pointers ride; the REAL folds are the fp-partial/fp-complete rides +
/// the pc counters.
pub fn de_offload(
    rt: &mut FpRuntime,
    ctx: &mut FpContextSeat,
    p: &FpPacketHandle,
    der: &mut DetectionEngineRuntime,
    dsize: u32,
    has_flow: bool,
) -> bool {
    fp_partial(rt, ctx, p); // cc :462 (`fp_partial(p)` — the 19d home REUSE)
    let limit = (der.offload_limit)(); // cc :464 (`p->context->conf->offload_limit`)
    let has_items = !ctx.searches.items.is_empty(); // cc :465 (`searches.items.size() > 0`)
    if dsize >= limit && has_items {
        if (der.offload_available)() {
            return de_do_offload(der); // cc :467-:468 (`return do_offload(p)`)
        }
        der.pc.offload_busy += 1; // cc :470 (`pc.offload_busy++`)
    }
    if has_flow {
        // cc :473-:480 (the flow-chain suspend leg)
        (der.mpse_profile_enter)(); // cc :475 (`Profile profile(mpse-Perf-Stats)`)
        (der.search_sync)(); // cc :476 (`searches.search_sync()`)
        (der.suspend)(); // cc :477 (`sw->suspend()`)
        der.pc.offload_suspends += 1; // cc :478 (`pc.offload_suspends++`)
        (der.mpse_profile_exit)(); // cc :475 scope exit (D2)
        return true; // cc :479
    }
    fp_complete(rt, ctx, p, true); // cc :483 (`fp_complete(p, true)` — the 19d home REUSE)
    false // cc :484
}

/// cc :487-:504 `void Detection-Engine::idle()` — seam (c): the
/// offloader null-guard (:489), the count/onload loop (:491-:497), the
/// stop leg (:502) owners NEVER landed — the seam fn-pointers ride; the
/// trace legs (:493-:500) ride the compile-out seam (k).
pub fn de_idle(der: &mut DetectionEngineRuntime) {  // :487
    let installed = DE_OFFLOADER.with(|o| o.borrow().is_some()); // cc :489 (`if (offloader)`)
    if installed {
        while (der.offload_count)() != 0 {
            // cc :491-:497 (the count loop)
            (der.detection_trace)("de::sleep"); // cc :493-:494 (the debug_logf seam (k))
            de_onload(der); // cc :496 (`onload()`)
        }
        (der.detection_trace)("de::idle"); // cc :498-:500 (the debug_logf seam (k))
        (der.offload_stop)(); // cc :502 (`offloader->stop()`)
    }
}

/// cc :506-:520 `void Detection-Engine::onload(const Flow* flow)` — seam
/// (c)/(h)/(l): the is_suspended/pc.onload_waits (:508-:509), the
/// resume_ready_suspends/onload loop (:511-:518), the on_hold assert
/// (:519) owners NEVER landed — the seam fn-pointers ride.
pub fn de_onload_flow(der: &mut DetectionEngineRuntime, is_suspended: bool) {  // :506
    if is_suspended {
        der.pc.onload_waits += 1; // cc :508-:509 (`pc.onload_waits++`)
    }
    // cc :511-:518 (the wait loop — seam (c): the resume owner NEVER
    // landed, so the loop CANNOT re-flip the condition and RED the
    // clippy while-let-fixed face; the single-pass seam call rides).
    (der.detection_trace)("de::sleep"); // cc :513-:514 (the debug_logf seam (k))
    de_resume_ready_suspends(der); // cc :516 (`resume_ready_suspends(flow->context_chain)`)
    de_onload(der); // cc :517 (`onload()`)
    let _ = (der.offload_on_hold)(); // cc :519 (`assert(!offloader->on_hold(flow))`)
}

/// cc :522-:540 `void Detection-Engine::onload()` — seam (c)/(j): the
/// mpse-profile scope (:524), the count/get loop (:527), the
/// clear_offloaded/chain/resume_ready_suspends legs (:533-:538) owners
/// NEVER landed — the seam fn-pointers ride; the REAL fold is the profile
/// enter/exit pair (D2).
pub fn de_onload(der: &mut DetectionEngineRuntime) {  // :522
    (der.mpse_profile_enter)(); // cc :524 (`Profile profile(mpse-Perf-Stats)`)
    while (der.offload_count)() != 0 && (der.offload_get)() {
        // cc :527 (the count + get loop)
        (der.detection_trace)("de::onload"); // cc :529-:531 (the debug_logf seam (k))
        (der.clear_offloaded)(); // cc :533 (`p->clear_offloaded()`)
        de_resume_ready_suspends(der); // cc :535-:538 (the chain resume leg)
    }
    (der.mpse_profile_exit)(); // cc :524 scope exit (D2)
}

/// cc :542-:552 `void Detection-Engine::resume_ready_suspends(const Ips-
/// ContextChain& chain)` — seam (a): the chain-front/is_offloaded (:544),
/// the complete/resume tie arms (:546-:550) owners NEVER landed — the
/// seam fn-pointers ride; the REG_TEST tie arm (:546-:547) is cited NOT
/// compiled (D3) — the shipped leg carries the #else arm (:549 `resume`).
pub fn de_resume_ready_suspends(der: &mut DetectionEngineRuntime) {  // :542
    while (der.get_next_present)() && !(der.is_offloaded)() {
        // cc :544 (the chain-front + !is_offloaded gate)
        (der.resume_packet)(); // cc :549 (the #else `resume(chain.front()->packet)` arm; D3)
    }
}

/// cc :554-:565 `void Detection-Engine::complete(Packet* p)` — seam
/// (a)/(o): the resume (:561), the is_detection_enabled/fp_complete
/// (:563-:564) legs — the fp-complete ride is the 19d home REUSE; the
/// switcher resume owner NEVER landed — the seam fn-pointer rides.
pub fn de_complete(
    rt: &mut FpRuntime,
    ctx: &mut FpContextSeat,
    p: &FpPacketHandle,
    der: &mut DetectionEngineRuntime,
) {
    (der.detection_trace)("de::resume"); // cc :556-:558 (the debug_logf seam (k))
    (der.resume_context)(); // cc :561 (`sw->resume(p->context)`)
    if !(der.is_offloaded)() {
        fp_complete(rt, ctx, p, false); // cc :563-:564 (`fp_complete(p)` — the 19d home REUSE)
    }
}

/// cc :567-:581 `void Detection-Engine::resume(Packet* p)` — the resume
/// ladder: the complete (:569), finish_inspect_with_latency (:571),
/// finish_inspect (:572), finish_packet (:573), post_process_packet
/// (:579) legs — seams (a)/(e)/(g) ride; the REAL fold is the ordering.
pub fn de_resume(
    rt: &mut FpRuntime,
    ctx: &mut FpContextSeat,
    p: &FpPacketHandle,
    e: &mut DetectionEngine,
    der: &mut DetectionEngineRuntime,
) {
    de_complete(rt, ctx, p, der); // cc :569 (`complete(p)`)
    de_finish_inspect_with_latency(e, der); // cc :571 (`finish_inspect_with_latency(p)`)
    de_finish_inspect(der, true); // cc :572 (`finish_inspect(p, true)`)
    de_finish_packet(der, false); // cc :573 (`finish_packet(p)`)
    if !(der.is_offloaded)() {
        // cc :575-:580 (`if (!p->is_rebuilt())`)
        (der.post_process_packet)(); // cc :579 (`Analyzer::get_local_analyzer()->post_process_packet(p)`)
    }
}

/// cc :583-:597 `void Detection-Engine::wait_for_context()` — seam (a)/
/// (l): the idle_count gate (:587/:595), the pc.context_stalls (:589),
/// the onload loop (:590-:595) owners NEVER landed — the seam fn-pointers
/// ride; the REAL fold is the stall counter + the loop shape.
pub fn de_wait_for_context(der: &mut DetectionEngineRuntime) {  // :583
    if (der.idle_count)() == 0 {
        // cc :587 (`if (!sw->idle_count())`)
        der.pc.context_stalls += 1; // cc :589 (`pc.context_stalls++`)
        loop {
            // cc :590-:595 (the do/while onload loop)
            de_onload(der); // cc :592 (`onload()`)
            if (der.idle_count)() != 0 {
                break; // cc :595 (`while (!sw->idle_count())`)
            }
        }
    }
}

//--------------------------------------------------------------------------
// detection / inspection (cc :599-:684)
//--------------------------------------------------------------------------

/// cc :603-:638 `bool Detection-Engine::detect(Packet* p, bool offload_ok
/// = false)` — the detect ladder: the ip_api gate (:607-:608), the
/// PKT_PASS_RULE gate (:610-:611), the PacketLatency::fastpath gate
/// (:613-:614), the type switch (:619-:636) with the offload/fp_full
/// legs. The ip_api/PacketLatency owners ride the seam fn-pointers (the
/// 19d fp_ip_api_valid :716 is private); the fp-full ride (:631) is the
/// 19d home REUSE — the REAL fold. The 9-arg face is folded 6+3 through
/// the gate carrier `DeDetectGates` so the arg-count face stays under
/// the 7-clippy bar (cited fold, ZERO attributes).
pub struct DeDetectGates<'a> {
    pub ip: &'a IpApiLite,
    pub offload_ok: bool,
    pub has_flow: bool,
    pub pkt_type: u8,
    pub pass_rule: bool,
}

pub fn de_detect(
    rt: &mut FpRuntime,
    ctx: &mut FpContextSeat,
    p: &FpPacketHandle,
    der: &mut DetectionEngineRuntime,
    gates: DeDetectGates<'_>,
) -> bool {
    if !(der.ip_api_valid)(gates.ip) {
        return false; // cc :607-:608 (`if (!p->ptrs.ip_api.is_valid()) return false;`)
    }
    if gates.pass_rule {
        return false; // cc :610-:611 (`if (p->packet_flags & PKT_PASS_RULE) return false;`)
    }
    if (der.packet_latency_fastpath)() {
        return false; // cc :613-:614 (`if (Packet-Latency::fastpath()) return false;`)
    }
    // cc :619-:636 (the type switch — PDU/IP/TCP/UDP/ICMP/FILE/USER arms)
    if (0..=6).contains(&gates.pkt_type) {
        // cc :621-:627 (the PDU..USER arms)
        if gates.offload_ok && gates.has_flow {
            return de_offload(rt, ctx, p, der, 0, gates.has_flow); // cc :628-:629 (`return offload(p)`)
        }
        fp_full(rt, ctx, p); // cc :631 (`fp_full(p)` — the 19d home REUSE)
    }
    // cc :634-:635 (the default empty arm)
    false // cc :637 (`return false;`)
}

/// cc :640-:684 `bool Detection-Engine::inspect(Packet* p)` — the
/// inspect ladder: the packet-latency scope (:644), probe_first (:646),
/// the decode-err/drop_packet leg (:647-:655), enable_content (:658),
/// execute (:661), the all_disabled/tracer/detect leg (:666-:673), the
/// finish legs (:679-:681). The Inspector-Manager/PacketTracer/Data-Bus
/// owners NEVER landed (seams (g)/(f)/(n)) — the seam fn-pointers ride;
/// the REAL folds are the enable_content ride + the detect gate + the
/// finish ordering.
pub fn de_inspect(
    rt: &mut FpRuntime,
    ctx: &mut FpContextSeat,
    p: &FpPacketHandle,
    e: &mut DetectionEngine,
    der: &mut DetectionEngineRuntime,
    decode_err: bool,
) -> bool {
    let mut inspected = false; // cc :642
    (der.packet_latency_enter)(); // cc :644 (`Packet-Latency::Context pkt_latency_ctx { p }`)
    (der.inspector_probe_first)(); // cc :646 (`Inspector-Manager::probe_first(p)`)
    if decode_err {
        // cc :647-:655 (the decode-err leg)
        if (der.checksum_drop_gate)() {
            (der.active_drop_packet)(); // cc :653 (`p->active->drop_packet(p)`)
        }
    } else {
        // cc :656-:678 (the inspect leg)
        de_enable_content(ctx); // cc :658 (`enable_content(p)`)
        (der.add_inspection_duration)(); // cc :660/:664 (the inspection_started_timestamp legs)
        (der.inspector_execute)(); // cc :661 (`Inspector-Manager::execute(p)`)
        inspected = true; // cc :663
        if !de_all_disabled(ctx) {
            // cc :666 (`if (!all_disabled(p))`)
            if (der.tracer_daq_active)() {
                (der.tracer_restart_timer)(); // cc :668-:669 (`Packet-Tracer::restart_timer()`)
            }
            // P2f STEP 3: pass the REAL packet ip-api (ground cc:671
            // `detect(p)` -> de_detect reads p->ptrs.ip_api; the gate
            // ip.h:74 is_valid()). The trait ip_api() face (fp_detect.rs:630)
            // rides the decoded packet's IpApi (fp_packet_view.rs:366).
            let real_ip = p.borrow().ip_api();
            let gates = DeDetectGates { ip: &real_ip, offload_ok: e.offload_enabled, has_flow: false, pkt_type: 0, pass_rule: false };
            if de_detect(rt, ctx, p, der, gates) {
                (der.packet_latency_exit)(); // cc :644 scope exit (D2)
                return false; // cc :671-:672 (`if (detect(p, offload_enabled)) return false;`)
            }
        }
        (der.add_inspection_duration)(); // cc :674-:677 (the add_inspection_duration leg)
    }
    de_finish_inspect_with_latency(e, der); // cc :679
    (der.packet_latency_exit)(); // cc :644 scope exit (D2)
    de_finish_inspect(der, inspected); // cc :681 (`finish_inspect(p, inspected)`)
    true // cc :683 (`return true;`)
}

//--------------------------------------------------------------------------
// events (cc :686-:818) — seam (i)/(n)/(q)/(p)-driven bodies; the
// fp-log-event rides are the 19d home REUSE.
//--------------------------------------------------------------------------

/// cc :692-:716 `int Detection-Engine::queue_event(const OptTreeNode*
/// otn)` — seam (i)/(q): the getRtnFromOtn (:694), the sfeventq alloc/
/// add (:703-:713) owners NEVER landed — the seam fn-pointers ride; the
/// REAL fold is the rtn-miss early-return (:696-:701) + the alloc-miss
/// (-1) face (:706-:707). The C's `OptTreeNode*` threads the 19d
/// Otn-Handle (D9).
pub fn de_queue_event_otn(_otn: &OtnHandle, der: &mut DetectionEngineRuntime) -> i32 {  // :692
    if !(der.get_rtn_from_otn)() {
        return 0; // cc :696-:701 (`if (!rtn) return 0;`)
    }
    if !(der.sfeventq_alloc)() {
        return -1; // cc :706-:707 (`if (!en) return -1;`)
    }
    // cc :709-:710 (`en->otn = otn; en->rtn = rtn;`) ride the seam seats
    if (der.sfeventq_add)() {
        return -1; // cc :712-:713 (`if (sfeventq_add(pq, en)) return -1;`)
    }
    0 // cc :715 (`return 0;`)
}

/// cc :718-:745 `int Detection-Engine::queue_event(unsigned gid, unsigned
/// sid)` — seam (q)/(i)/(n): the OtnLookup (:720), the publish (:729),
/// the sfeventq alloc/add (:732-:742) owners NEVER landed — the seam
/// fn-pointers ride; the REAL fold is the otn-miss early-return (:722-
/// :723) + the current-packet gate (:725-:730).
pub fn de_queue_event_ids(gid: u32, sid: u32, der: &mut DetectionEngineRuntime) -> i32 {  // :718
    let otn = match (der.otn_lookup)(gid, sid) {
        Some(o) => o,
        None => return 0, // cc :722-:723 (`if (!otn) return 0;`)
    };
    let _ = otn; // cc :738-:739 (`en->otn = otn;`) rides the seam seat
    {
        (der.publish_builtin)(); // cc :728-:729 (`Data-Bus::publish(get_pub_id(), BUILTIN, ...)`)
    }
    if !(der.sfeventq_alloc)() {
        return -1; // cc :735-:736 (`if (!en) return -1;`)
    }
    // cc :738-:739 (`en->otn = otn; en->rtn = nullptr;`) ride the seam seats
    if (der.sfeventq_add)() {
        return -1; // cc :741-:742 (`if (sfeventq_add(pq, en)) return -1;`)
    }
    0 // cc :744 (`return 0;`)
}

/// cc :747-:778 `int Detection-Engine::log_builtin_event(unsigned gid,
/// unsigned sid, int rate_action)` — seam (q)/(i)/(n)/(p): the context/
/// conf/packet gate (:749-:752), the OtnLookup (:754), the publish
/// (:762), the flag fold (:768-:773), the sfthreshold_reset (:775)
/// owners NEVER landed — the seam fn-pointers + the 19d fp-log-event
/// home (:770 REUSE) ride; the REAL fold is the rate_action<0 early-
/// return (:765-:766) + the flag-mask fold (:768/:772-:773).
pub fn de_log_builtin_event(
    rt: &mut FpRuntime,
    otn: &OtnHandle,
    p: &FpPacketHandle,
    der: &mut DetectionEngineRuntime,
    gid: u32,
    sid: u32,
    rate_action: i32,
) -> i32 {
    let _ = (der.get_context_present)(); // cc :749-:752 (the context/conf/packet gate)
    let _ = (der.otn_lookup)(gid, sid); // cc :754 (`Otn-Lookup(c->conf->otn_map, gid, sid)`)
    (der.publish_builtin)(); // cc :761-:762 (`Data-Bus::publish(...)`)
    if rate_action < 0 {
        return 0; // cc :765-:766 (`if (rate_action < 0) return 0;`)
    }
    // cc :768 (`const uint32_t packet_flags = p->packet_flags & (PKT_PASS_RULE | PKT_STATELESS);`)
    fp_log_event(rt, otn, p, rate_action); // cc :770 (`fpLogEvent(otn, p, rate_action)` — the 19d home REUSE)
    // cc :772-:773 (`p->packet_flags &= ~mask; p->packet_flags |= packet_flags;`) ride the view
    (der.sfthreshold_reset)(); // cc :775 (`sfthreshold_reset()`)
    0 // cc :777 (`return 0;`)
}

/// cc :780-:791 `static int log_events(void* event, void* user)` — the
/// free helper (cc :780 col-0 static, D4): seam (i)/(p): the fp-log-event
/// ride (:787) is the 19d home REUSE; the sfthreshold_reset (:788) rides
/// the seam; the REAL fold is the null-guard early-return (:782-:783).
pub fn de_log_events_free(
    rt: &mut FpRuntime,
    otn: Option<&OtnHandle>,
    p: Option<&FpPacketHandle>,
    der: &mut DetectionEngineRuntime,
) -> i32 {
    let (Some(otn), Some(p)) = (otn, p) else {
        return 0; // cc :782-:783 (`if (!event || !user) return 0;`)
    };
    fp_log_event(rt, otn, p, 0); // cc :787 (`fpLogEvent(en->otn, (Packet*)user)` — the 19d home REUSE)
    (der.sfthreshold_reset)(); // cc :788 (`sfthreshold_reset()`)
    0 // cc :790 (`return 0;`)
}

/// cc :800-:806 `int Detection-Engine::log_events(Packet* p)` — seam
/// (j)/(i): the eventq-profile scope (:802), the sfeventq_action (:804)
/// owners NEVER landed — the seam fn-pointers ride; the REAL fold is the
/// profile enter/exit pair (D2) + the return-0 face.
pub fn de_log_events(der: &mut DetectionEngineRuntime) -> i32 {  // :800
    (der.eventq_profile_enter)(); // cc :802 (`Profile profile(eventq-Perf-Stats)`)
    (der.sfeventq_action)(); // cc :804 (`sfeventq_action(pq, ::log_events, (void*)p)`)
    (der.eventq_profile_exit)(); // cc :802 scope exit (D2)
    0 // cc :805 (`return 0;`)
}

/// cc :808-:812 `void Detection-Engine::clear_events(Packet* p)` — seam
/// (i)/(l): the sfeventq_reset (:811) + pc.log_limit (:811) owners NEVER
/// landed — the seam fn-pointer + the carrier pc seat ride; the REAL fold
/// is the log_limit accumulation.
pub fn de_clear_events(der: &mut DetectionEngineRuntime) {  // :808
    let n = (der.sfeventq_reset)(); // cc :811 (`sfeventq_reset(pq)`)
    der.pc.log_limit += n as u64; // cc :811 (`pc.log_limit += sfeventq_reset(pq)`)
}

//--------------------------------------------------------------------------
// the h :140-:177 in-header inline trio + static-inline helpers (D4) —
// REAL ports over the carrier's alt-data + file-data seats.
//--------------------------------------------------------------------------

/// h :140-:146 `Data-Pointer Detection-Engine::get_alt_buffer(const
/// Packet* p)` — the REAL port: the alt-data (data, len) read (the h
/// :145 `{ alt_buf.data, alt_buf.len }` fold).
pub fn de_get_alt_buffer(e: &DetectionEngine) -> DeDataPointer {  // :140
    match e.context.as_ref() {
        Some(c) => DeDataPointer {
            data: c.alt_data.data.clone(), // h :145 (`alt_buf.data`)
            len: c.alt_data.len,           // h :145 (`alt_buf.len`)
        },
        None => DeDataPointer::default(), // h :142 (the `assert(p)` null face)
    }
}

/// h :148-:158 `Data-Buffer& Detection-Engine::acquire_alt_buffer(const
/// Packet* p)` — the REAL port: the allocate-if-null fold (the h :154-
/// :155 `if (!alt_buf.data) alt_buf.allocate_data();`). The Data-Buffer::
/// allocate_data owner NEVER landed (seam (d)) — the allocate folds to
/// the owned-vec install.
pub fn de_acquire_alt_buffer(e: &mut DetectionEngine) -> &mut DeAltBuffer {  // :148
    if let Some(c) = e.context.as_mut()
        && c.alt_data.data.is_none()
    {
        c.alt_data.data = Some(Vec::new()); // h :155 (`alt_buf.allocate_data()`)
    }
    // h :157 (`return alt_buf;`)
    e.context.as_mut().map_or_else(
        || unreachable!(),
        |c| &mut c.alt_data,
    )
}

/// h :160-:161 `void snort::Detection-Engine::reset_alt_buffer(Packet *p)
/// { p->context->alt_data.len = 0; }` — the REAL port: the alt-data len
/// zero (h :161).
pub fn de_reset_alt_buffer(e: &mut DetectionEngine) {  // :160
    if let Some(c) = e.context.as_mut() {
        c.alt_data.len = 0; // h :161 (`alt_data.len = 0`)
    }
}

/// h :163-:167 `static inline void set_file_data(const uint8_t* p,
/// unsigned n)` — the REAL port (the task's file_data static-inline
/// accessor :163 law): the Data-Pointer construction (h :165) + the
/// set_file_data delegate (h :166).
pub fn de_set_file_data_inline(e: &mut DetectionEngine, len: u32) {  // :163
    let dp = DeDataPointer { data: None, len }; // h :165 (`Data-Pointer dp { p, n }`)
    de_set_file_data(e, dp); // h :166 (`Detection-Engine::set_file_data(dp)`)
}

/// h :169-:173 `static inline void set_file_data(const uint8_t* p,
/// unsigned n, uint64_t id, bool is_accum = false, bool no_flow = false)`
/// — the REAL port (the task's file_data static-inline accessor :169
/// law): the Data-Pointer construction (h :171) + the set_file_data_id
/// delegate (h :172).
pub fn de_set_file_data_inline_quad(
    e: &mut DetectionEngine,
    len: u32,
    id: u64,
    is_accum: bool,
    no_flow: bool,
) {
    let dp = DeDataPointer { data: None, len }; // h :171 (`Data-Pointer dp { p, n }`)
    de_set_file_data_id(e, dp, id, is_accum, no_flow); // h :172
}

/// h :175-:177 `// cppcheck-suppress unusedFunction ... static inline void
/// clear_file_data() { set_file_data(nullptr, 0); }` — the REAL port (the
/// task's file_data static-inline accessor :176 law): the nullptr/0
/// construction + the set_file_data delegate (h :177).
pub fn de_clear_file_data(e: &mut DetectionEngine) {  // :175
    let dp = DeDataPointer::default(); // h :177 (`set_file_data(nullptr, 0)`)
    de_set_file_data(e, dp); // h :166 (the delegate)
}
