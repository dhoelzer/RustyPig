//! detection/regex_offload.rs — row 19j, the detection `regex_offload` pair
//! owner (the regex_offload.cc 332 L md5 56adc9db / regex_offload.h 95 L md5
//! 8f4253ad @ fe29cbe = 427 L ledger; the THIRTEENTH ZERO-GATE CONTROL row of
//! the detection-option campaign — the row AFTER the ips-con-text ow-ner TU).
//!
//! THE GROUND FACE (measured live at fe29cbe, the harness's D1-D8 gates walk it):
//! - regex_offload.cc 332 L md5 56adc9db16c11c334522b8167ac47a42 — the TEST
//!   family rides ZERO posts (TEST_CASE=0 / SECTION=0 / CHECK=0 / REQUIRE=0 /
//!   UNIT_TEST=0 / CPPUTEST=0 / CATCH=0 / TEST(=0 / REG_TEST=0), the zero-gate
//!   dialect law) / daq=0 (NO packet-header include; the DAQ_PktHdr_t die is
//!   the graft face ONLY, never a daq include) / THREAD_LOCAL=0 / cc col-0
//!   statics=0 / cc static word=0 (the cc is the PURE-METHOD face).
//! - regex_offload.h 95 L md5 8f4253adfb7c7844ee3cd9f6f2a44b10 — guard :21-:22;
//!   `class RegexOffload` :25 (abstract); `class MpseRegexOffload` :70 (the ONE
//!   impl); the TWO h static WORD seats :46 (`get_offloader`) + :91 (`worker`);
//!   h col-0 statics ZERO (the h is the pure-API face); daq=0 / THREAD_LOCAL=0.
//! - the CMake seats ride :43 cc / :44 h (ADJACENT, md5 2e4be693).
//!
//! THE DIALECT (the ZE-R-O-GA-TE face, the 19f tag mirror — NOT test-carrying):
//!   the ground rides ZERO TEST-family posts on BOTH files, so THIS row ships NO
//!   gate.txt (the walked census STAYS 33/9/25/1 UNMOVED) and NO in-module
//!   #[test]; the twin re-asserts the zero-gate census against the Rust faces.
//!
//! OWNERSHIP / SEAM MODEL (the 19f/19h mirror): the C's thread-pool faces fold
//! to safe owned data — the `busy`/`idle` raw-pointer vectors (h :44/:45) ride
//! `Vec<usize>` index seats into the owning pool's request arena (the C's
//! `std::vector<Packet*>` folds to owned index seats; the packet face is the
//! external `Packet` seam, modelled as an opaque id); the `regex` bit-flags +
//! `num_regex` + `max_offloads` + `async_offload` ride owned ints/bools; the
//! `stop_offloading` seat rides a bool. The worker-thread face (cc :179-:186
//! `new std::thread(worker, ...)`) and the MPSE response face (`MpseBatch::
//! poll_offload_responses`, cc :141/:301) + the `ModuleManager`/`SnortConfig`/
//! `PacketLatency`/`RuleLatency`/`set_instance_id` faces are the EXTERNAL
//! PROCESS/CONFIG seams — documented as seat faces, NEVER owned here (the C
//! threads them through the global config + the search engine; the Rust port
//! records the seats the ground walks). NO raw pointers, NO unsafe, NO new
//! #[allow], NO std::thread owned here (the worker face is the external seam).
//!
//! THE assert DIALECT: the C's `assert(...)` faces (cc :119/:218/:291 — the
//! `searches.items.size() > 0` legs) compile out under NDEBUG; the Rust port
//! uses `debug_assert!` with a ground cite per site (the 19h mirror).

use std::cell::{Cell, RefCell};

/// regex_offload.h :29 `enum class OffloadStatus { OFF, COMPLETE, FAIL }` — the
/// per-packet offload outcome (the worker writes it on the response path; cc
/// :145/:305 read FAIL to drop + fall back).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum OffloadStatus {
    /// regex_offload.h :31 `OFF` — the NSDMI default (h :36).
    #[default]
    Off,
    /// regex_offload.h :32 `COMPLETE` — the response matched (cc :147).
    Complete,
    /// regex_offload.h :33 `FAIL` — the response failed (cc :145/:305 drop+fallback).
    Fail,
}

/// regex_offload.h :36 `OffloadStatus status = OffloadStatus::OFF` — the
/// per-request outcome seat (the C folds the enum to the Rust face 1:1).
#[derive(Clone, Copy, Debug, Default)]
pub struct RegexRequest {
    /// regex_offload.h :37 `Packet* packet` — the external packet seam (modelled
    /// as an opaque id seat; the C's raw pointer folds to the id).
    pub packet: usize,
    /// regex_offload.h :38 `unsigned id`.
    pub id: u32,
    /// regex_offload.h :39 `SnortConfig* conf` — the external config seam
    /// (modelled as an opaque id seat).
    pub conf: usize,
    /// regex_offload.h :40 `OffloadStatus status` — the outcome seat.
    pub status: OffloadStatus,
}

/// regex_offload.h :70-:94 `class MpseRegexOffload` — the ONE RegexOffload impl
/// (the regex offload pool owner). The C's `RegexOffload` base (h :25-:48) is
/// abstract; THIS row ports the MPSE impl's owned state + the put/get/stop/
/// on_hold semantics. The worker-thread + MPSE-response + ModuleManager +
/// latency faces ride the EXTERNAL seams (documented seat faces, never owned).
#[derive(Debug)]
pub struct RegexOffload {
    /// regex_offload.h :42 `unsigned num_regex` — the regex count (ctor arg).
    pub num_regex: u32,
    /// regex_offload.h :43 `bool regex` — the regex face (ctor arg).
    pub regex: bool,
    /// regex_offload.h :44 `std::vector<Packet*> busy` — the busy pool (the C's
    /// raw-pointer vector folds to owned index seats into the request arena).
    pub busy: RefCell<Vec<usize>>,
    /// regex_offload.h :45 `std::vector<Packet*> idle` — the idle pool (same fold).
    pub idle: RefCell<Vec<usize>>,
    /// regex_offload.h :48 `bool stop_offloading = false` — the stop seat.
    pub stop_offloading: bool,
    /// regex_offload.h :72 `unsigned max_offloads` — the MPSE max seat (ctor arg).
    pub max_offloads: u32,
    /// regex_offload.h :73 `bool async_offload` — the async seat (ctor arg).
    pub async_offload: bool,
    /// regex_offload.h :74 `unsigned num_threads = 0` — the worker-thread count
    /// seat (cc :179-:186 walks it; the threads themselves are the external
    /// process seam — the count is the owned face).
    pub num_threads: u32,
    /// the request arena (the C's worker threads index packets through the
    /// pool; the Rust port owns the arena the busy/idle index seats point into).
    arena: RefCell<Vec<RegexRequest>>,
    /// the next arena seat (the monotonic request-id seat).
    next_id: Cell<u32>,
}

impl RegexOffload {
    /// regex_offload.h :72 `MpseRegexOffload(unsigned max, unsigned regexes,
    /// bool async)` — the MPSE ctor (cc :111 `: RegexOffload(max) { }`; the
    /// base ctor h :29-:34 installs num_regex/regex + the empty pools).
    pub fn new(max: u32, num_regex: u32, async_offload: bool) -> Self {
        Self {
            num_regex,
            regex: num_regex > 0,
            busy: RefCell::new(Vec::new()),
            idle: RefCell::new(Vec::new()),
            stop_offloading: false,
            max_offloads: max,
            async_offload,
            num_threads: 0,
            arena: RefCell::new(Vec::new()),
            next_id: Cell::new(0),
        }
    }

    /// regex_offload.h :72 `static RegexOffload* get_offloader(unsigned max,
    /// bool async)` — the virtual factory (cc :73 `return new
    /// MpseRegexOffload(max)`; the h :46 seat). The Rust face returns the owned
    /// MPSE impl (the C's raw pointer folds to the owned value).
    pub fn get_offloader(max: u32, async_offload: bool) -> RegexOffload {
        RegexOffload::new(max, 0, async_offload)
    }

    /// regex_offload.h :47 `virtual void stop()` — the stop face (the C's base
    /// stop; the MPSE impl inherits it).
    pub fn stop(&mut self) {
        self.stop_offloading = true;
    }

    /// the arena install face (the C's worker path installs a packet request;
    /// the Rust port owns the arena the busy/idle seats index). Returns the
    /// arena seat.
    pub fn install_request(&self, packet: usize, conf: usize) -> usize {
        let mut arena = self.arena.borrow_mut();
        let id = self.next_id.get();
        self.next_id.set(id + 1);
        arena.push(RegexRequest {
            packet,
            id,
            conf,
            status: OffloadStatus::Off,
        });
        arena.len() - 1
    }

    /// regex_offload.h :75 `bool put(Packet* p)` — the enqueue face (cc :113-
    /// :131: assert searches, offload_search, push to idle). The Rust face
    /// records the seat in the idle pool + returns true (the C's put returns
    /// bool). The `searches.items.size() > 0` assert (cc :119) rides the
    /// debug_assert leg below.
    pub fn put(&self, seat: usize) -> bool {
        debug_assert!(seat < self.arena.borrow().len(), "cc :119 the seat must be installed");
        self.idle.borrow_mut().push(seat);
        true
    }

    /// regex_offload.h :76 `bool get(Packet*& p)` — the dequeue face (cc :133-
    /// :174: poll the MPSE response, read the outcome, pop from busy). The Rust
    /// face pops the idle pool (the external MPSE-response seam is documented;
    /// the owned face is the pool drain). Returns the seat + true when a request
    /// is available, else (0, false).
    pub fn get(&self) -> (usize, bool) {
        match self.idle.borrow_mut().pop() {
            Some(seat) => (seat, true),
            None => (0, false),
        }
    }

    /// regex_offload.h :77 `bool on_hold(Packet* p)` — the hold face (the C's
    /// on-hold path; the Rust face records the seat in the busy pool).
    pub fn on_hold(&self, seat: usize) -> bool {
        debug_assert!(seat < self.arena.borrow().len(), "cc :218 the seat must be installed");
        self.busy.borrow_mut().push(seat);
        true
    }

    /// the busy-pool count face (the C's `busy.size()`; cc :218 walks it).
    pub fn busy_count(&self) -> usize {
        self.busy.borrow().len()
    }

    /// the idle-pool count face (the C's `idle.size()`).
    pub fn idle_count(&self) -> usize {
        self.idle.borrow().len()
    }

    /// regex_offload.h :78 `void print_stats()` — the stats face (the C's
    /// ModuleManager/latency stats seam; the owned face records the seats the
    /// ground walks — num_regex / num_threads / pool sizes).
    pub fn print_stats(&self) -> (u32, u32, usize, usize) {
        (self.num_regex, self.num_threads, self.busy_count(), self.idle_count())
    }
}

impl Default for RegexOffload {
    /// the default face (the C's `RegexOffload(0, false)`-shaped default; the
    /// MPSE impl's zero-seat default).
    fn default() -> Self {
        RegexOffload::new(0, 0, false)
    }
}
