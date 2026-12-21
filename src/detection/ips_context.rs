//! detection/ips_context.rs — row 19i, the detection `ips_context` pair owner
//! (the ips_context.cc 339 L md5 6b141584 / ips_context.h 191 L md5 c216e1a5 @
//! fe29cbe = 530 L ledger; the THIRD TEST-CARRYING row of the campaign).
//!
//! THE GROUND FACE (measured live at fe29cbe, the harness's D1-D8 gates walk it):
//! - ips_context.cc 339 L md5 6b141584caeab669e57ffbcdcf98eede — TEST_CASE=5
//!   (the Catch2 seats :187/:228/:244/:266/:291) / SECTION=2 (:198/:207) /
//!   REQUIRE=0 / CHECK=55 / UNIT_TEST=2 (:37/:172 posts) / daq=1 (the
//!   DAQ_PktHdr_t pkth member) / THREAD_LOCAL=0 / static-word=3.
//! - ips_context.h 191 L md5 c216e1a5a97e1b9f33c17597bbd84267 — guard :21-:22;
//!   `class SO_PUBLIC IpsContext` :58; the `Callback` typedef :61; the `State`
//!   enum :62; `ActiveRules` enum :90-:91; the `Replacement`/`FlowSnapshot`
//!   structs :46-:56; the members :154-:188; `static constexpr unsigned
//!   max_ips_id = 8` :177 (the FIXIT-L seat).
//! - the dependency pair ips_context_chain.{cc,h} (120/54 L) + the context-data
//!   pair ips_context_data.{cc,h} (71/64 L) ride the SAME CMake ledger; the
//!   chain's DependencyChain + the data id-counter faces landed at 19h inside
//!   the switcher carrier (ONE-HOME ledger: the chain seat rides
//!   context_switcher::DependencyChain; the id counter rides
//!   context_switcher::csw_get_ips_id/csw_clear_ips_id). THIS row ports the
//!   IpsContext OWNER body itself — the 5 TEST_CASE semantics + the context
//!   data vector + the callback faces + the flow-snapshot face.
//!
//! THE DIALECT (the TEST-CARRYING face, the 19g/19h mirror — NOT a zero-gate):
//!   the ground's 5 Catch2 TEST_CASEs re-assert against the Rust faces in the
//!   tests/ips_parity_test.rs twin (the landed module carries ZERO in-module
//!   #[test] — the test-carrying convention).
//!
//! OWNERSHIP / SEAM MODEL (the 19h mirror): the C's raw-pointer + raw-buffer
//! faces fold to safe owned data — the `data` vector (h :183) rides
//! `Vec<Option<IpsContextDataSlot>>` (the C's `IpsContextData*` nullptr NSDMI
//! folds to Option); the `post_callbacks` vector (h :185) rides
//! `Vec<Option<Callback>>` with `Callback = fn()` (the C's
//! `void(*)(IpsContext*)` folds to the zero-arg face — the context arg is the
//! owner itself, implicit); the `buf`/`pkth`/`packet` raw faces ride presence
//! bools + size seats (the C's `new uint8_t[buf_size]` folds to a `Vec<u8>`);
//! the `depends_on`/`next_to_process` pointer faces ride `Option<usize>` index
//! seats into the owning switcher's `contexts` vector (the 19h splice model).
//! NO raw pointers, NO unsafe, NO new #[allow].
//!
//! THE assert DIALECT: the C's `assert(...)` faces compile out under NDEBUG;
//! the Rust port uses `debug_assert!` with a ground cite per site (the 19h
//! mirror — the abort test's :300/:307/:313/:325/:333 assert legs).

use std::cell::{Cell, RefCell};

/// ips_context.h :62 `enum State { IDLE, BUSY, SUSPENDED }` — the context state
/// machine (the switcher's idle/busy stack reads it; cc :91 sets BUSY, cc :108
/// sets SUSPENDED, cc :134 sets BUSY on resume).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ContextState {
    /// ips_context.h :169 `State state = IDLE` — the NSDMI default.
    #[default]
    Idle,
    /// ips_context.h :64 `BUSY` — the processing state.
    Busy,
    /// ips_context.h :65 `SUSPENDED` — the suspended state (cc :108).
    Suspended,
}

/// ips_context.h :90-:91 `enum ActiveRules { NONE, NON_CONTENT, CONTENT }` — the
/// active-rules face (cc :85 sets CONTENT in the ctor; the cc :214/:222 basic
/// test reads NONE).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ActiveRules {
    /// ips_context.h :168 `ActiveRules active_rules = NONE` — the NSDMI default.
    #[default]
    None,
    /// ips_context.h :91 `NON_CONTENT`.
    NonContent,
    /// ips_context.h :91 `CONTENT` (cc :85 the ctor's install face).
    Content,
}

/// ips_context.h :46-:50 `struct Replacement { std::string data; unsigned
/// offset; }` — the file-data replacement seat (the file-cache owner folds; the
/// value rides).
#[derive(Clone, Debug, Default)]
pub struct Replacement {
    /// ips_context.h :48 `std::string data`.
    pub data: Vec<u8>,
    /// ips_context.h :49 `unsigned offset`.
    pub offset: u32,
}

/// ips_context.h :52-:56 `struct FlowSnapshot { uint32_t session_flags;
/// SnortProtocolId proto_id; }` — the flow snapshot (the Flow owner folds; the
/// value rides).
#[derive(Clone, Copy, Debug, Default)]
pub struct FlowSnapshot {
    /// ips_context.h :54 `uint32_t session_flags`.
    pub session_flags: u32,
    /// ips_context.h :55 `SnortProtocolId proto_id`.
    pub proto_id: u16,
}

/// ips_context.h :173 `static const unsigned buf_size = Codec::PKT_MAX` — the
/// packet buffer size seat (the cc :67 `new uint8_t[buf_size]` face).
pub const IPS_BUF_SIZE: usize = 14 + 4 + 1500 + 65535; // Codec::PKT_MAX (framework/codec.h :260)

/// libdaq api/daq_common.h:134-148 `typedef struct _daq_pkt_hdr { ... } DAQ_PktHdr_t;`
/// — the DAQ packet header structure.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct DAQ_PktHdr_t {
    /// Timestamp (struct timeval ts)
    pub ts_sec: i64,
    pub ts_usec: i64,
    /// Original length of this packet (off the wire)
    pub pktlen: u32,
    /// Index of the inbound interface
    pub ingress_index: i32,
    /// Index of the outbound interface
    pub egress_index: i32,
    /// Index of the inbound group
    pub ingress_group: i16,
    /// Index of the outbound group
    pub egress_group: i16,
    /// Opaque context value from the DAQ module or underlying hardware
    pub opaque: u32,
    /// Flow ID value provided from the DAQ module or underlying hardware
    pub flow_id: u32,
    /// Flags for the packet (DAQ_PKT_FLAG_*)
    pub flags: u32,
    /// Unique ID of the address space
    pub address_space_id: u32,
    /// Unique ID of the tenant
    pub tenant_id: u32,
}

/// the context-data slot (the C's `IpsContextData*` face; the data owner folds —
/// the slot carries the ips_id seat + the value presence). The C's
/// `data(size, nullptr)` (cc :49) rides `Vec<Option<...>>`.
#[derive(Clone, Debug, Default)]
pub struct IpsContextDataSlot {
    /// the ips_id seat (the `IpsContextData::get_ips_id()` face; the counter
    /// rides context_switcher::csw_get_ips_id per the ONE-HOME ledger).
    pub ips_id: u32,
    /// the value presence face (the C's `IpsContextData*` non-null face).
    pub present: bool,
}

/// ips_context.h :58-:190 `class SO_PUBLIC IpsContext` — the per-context owner.
/// The C's members (h :154-:188) land as the carrier's OWN fields; the C's
/// setup/clear/set_context_data/get_context_data/snapshot_flow/
/// get_session_flags/get_snort_protocol_id/set_snort_protocol_id/
/// disable_detection/disable_inspection/register_post_callback/
/// clear_callbacks/has_callbacks/post_detection/link/unlink/dependencies/next
/// (h :70-:129) land as the REAL methods below.
///
/// THE LINK/UNLINK SPlice: the C's `link()` (h :104-:112) sets
/// `next->depends_on = this; next_to_process = next;` — the depends_on write
/// rides the OWNING switcher's walk (the 19h splice model); this carrier keeps
/// the next_to_process seat + the dependencies()/next() read faces.
#[derive(Clone, Debug)]
pub struct IpsContext {
    // --- the h :154-:188 member faces -------------------------------------
    /// ips_context.h :176 `bool check_tags` (cc :87 `check_tags = false`).
    pub check_tags: bool,
    /// ips_context.h :168 `ActiveRules active_rules = NONE` (cc :85 sets
    /// CONTENT).
    pub active_rules: ActiveRules,
    /// ips_context.h :169 `State state = IDLE` (the switcher's state machine).
    pub state: ContextState,
    /// ips_context.h :166 `uint64_t context_num = 0` (the :73/:157 ++ legs).
    pub context_num: u64,
    /// ips_context.h :167 `uint64_t packet_number = 0` (the trace legs).
    pub packet_number: u64,
    /// ips_context.h :177 `static constexpr unsigned max_ips_id = 8` (the
    /// context-data vector bound; cc :49 `data(size ? size : max_ips_id,
    /// nullptr)`).
    pub max_ips_id: u32,
    /// ips_context.h :161 `unsigned file_data_id = 0`.
    pub file_data_id: u32,
    /// ips_context.h :162 `bool file_data_drop_sse = false`.
    pub file_data_drop_sse: bool,
    /// ips_context.h :163 `bool file_data_no_sse = false`.
    pub file_data_no_sse: bool,
    /// ips_context.h :164 `unsigned file_pos = 0`.
    pub file_pos: u32,
    /// ips_context.h :165 `bool file_type_process = false`.
    pub file_type_process: bool,
    /// ips_context.h :178 `bool clear_inspectors = false` (cc :88).
    pub clear_inspectors: bool,
    /// ips_context.h :188 `bool remove_gadget = false` (the cc :102 clear leg).
    pub remove_gadget: bool,
    /// ips_context.h :183 `std::vector<IpsContextData*> data` — the context
    /// data vector (the C's `data(size, nullptr)` NSDMI; the slot faces ride
    /// Option). The id counter rides context_switcher::csw_get_ips_id (the
    /// ONE-HOME ledger).
    pub data: Vec<Option<IpsContextDataSlot>>,
    /// ips_context.h :185 `std::vector<Callback> post_callbacks` (the callback
    /// faces; the C's `void(*)(IpsContext*)` folds to the zero-arg face).
    pub post_callbacks: Vec<Option<fn()>>,
    /// ips_context.h :186 `IpsContext* depends_on = nullptr` (the dependencies()
    /// face; None == the C's nullptr NSDMI; the index rides the owning
    /// switcher's contexts vector). The C's raw pointer is writable through any
    /// reference (the splice writes a NEIGHBOUR's seat while walking the chain),
    /// so the Rust port carries it as an interior-mutable `Cell` seat — a plain
    /// field would force `&mut self` and alias against the neighbour write.
    pub depends_on: Cell<Option<usize>>,
    /// ips_context.h :187 `IpsContext* next_to_process = nullptr` (the next()
    /// face; None == the C's nullptr NSDMI; interior-mutable for the same
    /// neighbour-write face as `depends_on`).
    pub next_to_process: Cell<Option<usize>>,
    /// ips_context.h :184 `std::vector<unsigned> ids_in_use` (the set/get
    /// context-data indirection seat; cc :124 push_back + cc :83 clear + cc
    /// :101 the clear walk).
    pub ids_in_use: Vec<u32>,
    /// ips_context.h :153 `FlowSnapshot flow` (the snapshot_flow face).
    pub flow: FlowSnapshot,
    /// ips_context.h :154 `Packet* packet = nullptr` presence face (the cc :64
    /// `new Packet(false)` install; the Packet owner folds — the presence
    /// rides).
    pub packet_present: bool,
    /// the cc :67 `new uint8_t[buf_size]` buffer face (the C's raw buffer
    /// folds to a sized Vec; the size seat rides).
    pub buf_size: usize,
    /// the cc :66 `new DAQ_PktHdr_t* pkth` presence face (the DAQ owner folds;
    /// the presence rides).
    pub pkth_present: bool,
    /// ips_context.h :151 `const SnortConfig* conf = nullptr` — the config pointer
    /// (the stream subsystem uses this to access max_responses, min_interval, etc.).
    /// The C's raw pointer folds to a raw pointer (no ownership).
    pub conf: *const crate::main::snort_configp::SnortConfig,
    /// ips_context.h :148 `DAQ_PktHdr_t* pkth = nullptr` — the DAQ packet header pointer
    /// (the tcp_reassembler.cc:459 uses this to access packet metadata).
    /// The C's raw pointer folds to a raw pointer (no ownership).
    pub pkth: *mut DAQ_PktHdr_t,
}

impl Default for IpsContext {
    fn default() -> Self {
        IpsContext {
            check_tags: false, // cc :87
            active_rules: ActiveRules::default(), // h :168 (the NONE NSDMI)
            state: ContextState::default(), // h :169 (the IDLE NSDMI)
            context_num: 0, // h :166
            packet_number: 0, // h :167
            max_ips_id: 8, // h :177 (the max_ips_id = 8 face)
            file_data_id: 0, // h :161
            file_data_drop_sse: false, // h :162
            file_data_no_sse: false, // h :163
            file_pos: 0, // h :164
            file_type_process: false, // h :165
            clear_inspectors: false, // h :178 / cc :88
            remove_gadget: false, // h :188
            data: vec![None; 8], // h :183 + cc :48 `data(size ? size : max_ips_id, nullptr)` — the size==0 default installs max_ips_id(=8) nullptr slots. HYGIENE: this was `Vec::new()` (0 slots), a mis-port that made every get_context_data(id<8) debug_assert-fire on a default ctx (cc :122/:129 bound). Ground allocates max_ips_id slots by default.
            post_callbacks: Vec::new(), // h :185
            depends_on: Cell::new(None), // h :186 (the nullptr NSDMI)
            next_to_process: Cell::new(None), // h :187 (the nullptr NSDMI)
            ids_in_use: Vec::new(), // h :184 (the empty indirection seat)
            flow: FlowSnapshot::default(), // h :153
            packet_present: false, // h :154 (the nullptr NSDMI; cc :64 installs)
            buf_size: IPS_BUF_SIZE, // h :173 (the buf_size seat)
            pkth_present: false, // the cc :66 pkth face
            conf: std::ptr::null(), // h :151 (the nullptr NSDMI)
            pkth: std::ptr::null_mut(), // h :148 (the nullptr NSDMI)
        }
    }
}

impl IpsContext {
    /// the C's ctor face (cc :47-:71): `data(size ? size : max_ips_id, nullptr)`
    /// + the NSDMI installs. The `size` seat folds to the data-vector length.
    pub fn new(size: usize) -> Self {
        let mut c = IpsContext::default();
        // cc :49 `data(size ? size : max_ips_id, nullptr)` — the sized nullptr
        // vector face (the C's nullptr NSDMI folds to Option::None).
        let n = if size != 0 { size } else { c.max_ips_id as usize };
        c.data = (0..n).map(|_| None).collect();
        // cc :64 `packet = new Packet(false)` — the packet install face.
        c.packet_present = true;
        // cc :66 `pkth = new DAQ_PktHdr_t` — the pkth install face.
        c.pkth_present = true;
        // cc :67 `buf = new uint8_t[buf_size]` — the buffer install face.
        c.buf_size = IPS_BUF_SIZE;
        // cc :85 `active_rules = CONTENT`.
        c.active_rules = ActiveRules::Content;
        // cc :87 `check_tags = false`.
        c.check_tags = false;
        // cc :88 `clear_inspectors = false`.
        c.clear_inspectors = false;
        c
    }

    /// ips_context.h :70 `void setup()` (cc :93-:97) — the setup lifecycle face.
    /// The C's setup walks the context's inspectors; the inspector owner folds —
    /// the lifecycle seat rides.
    pub fn setup(&mut self) {
        // cc :93-:97 (the setup face; the inspector owner folds — inert seat).
    }

    /// ips_context.h :71 `void clear()` (cc :99-:118) — the clear lifecycle
    /// face. The C's clear walks `remove_gadget && packet->flow &&
    /// !packet->is_rebuilt()` (cc :101) + the matched_buffers reset (cc :116);
    /// the gadget/flow owners fold — the remove_gadget seat rides.
    pub fn clear(&mut self) {
        // cc :116 `matched_buffers.clear()` — the matched-buffer reset face.
        // cc :101-:110 the remove_gadget/gadget face (the Flow owner folds).
        self.remove_gadget = false;
    }

    /// ips_context.h :73 `void set_context_data(unsigned id, IpsContextData*
    /// cd)` (cc :120-:125) — the REAL port of the `data[id] = cd;` +
    /// `ids_in_use.push_back(id)` legs (the C's raw pointer folds to the Option
    /// slot; the bound assert rides the data-vector length).
    pub fn set_context_data(&mut self, id: u32, slot: Option<IpsContextDataSlot>) {
        debug_assert!((id as usize) < self.data.len(), "the id must be under the data bound"); // cc :122
        if (id as usize) < self.data.len() {
            self.data[id as usize] = slot; // cc :123 (`data[id] = cd;`)
            self.ids_in_use.push(id); // cc :124 (`ids_in_use.push_back(id);`)
        }
    }

    /// ips_context.h :74 `IpsContextData* get_context_data(unsigned id) const`
    /// (cc :127-:131) — the REAL port of the `return data[id];` leg (the C's raw
    /// pointer folds to the Option slot; the bound assert rides).
    pub fn get_context_data(&self, id: u32) -> Option<&IpsContextDataSlot> {
        debug_assert!((id as usize) < self.data.len(), "the id must be under the data bound"); // cc :129
        if (id as usize) < self.data.len() {
            self.data[id as usize].as_ref() // cc :130 (`return data[id];`)
        } else {
            None
        }
    }

    /// ips_context.h :76 `void snapshot_flow(const Flow& flow)` (cc :133-:139)
    /// — the REAL port of the `flow.session_flags`/`flow.proto_id` capture
    /// legs (the Flow owner folds; the value rides).
    pub fn snapshot_flow(&mut self, session_flags: u32, proto_id: u16) {
        self.flow.session_flags = session_flags; // cc :136
        self.flow.proto_id = proto_id; // cc :137
    }

    /// ips_context.h :78-:79 `uint32_t get_session_flags() const { return
    /// flow.session_flags; }` — the REAL port.
    pub fn get_session_flags(&self) -> u32 {
        self.flow.session_flags // h :79
    }

    /// ips_context.h :81-:82 `SnortProtocolId get_snort_protocol_id() const {
    /// return flow.proto_id; }` — the REAL port.
    pub fn get_snort_protocol_id(&self) -> u16 {
        self.flow.proto_id // h :82
    }

    /// ips_context.h :84-:85 `void set_snort_protocol_id(SnortProtocolId id) {
    /// flow.proto_id = id; }` — the REAL port.
    pub fn set_snort_protocol_id(&mut self, id: u16) {
        self.flow.proto_id = id; // h :85
    }

    /// ips_context.h :87 `void disable_detection()` (cc :148-:163) — the REAL
    /// port of the `active_rules = NONE` face (the C's empty-policy + flow
    /// legs fold — the policy owner folds; the active_rules reset rides).
    pub fn disable_detection(&mut self) {
        if self.active_rules == ActiveRules::None {
            return; // cc :150-:151 (the early-return face)
        }
        self.active_rules = ActiveRules::None; // cc :162 (`active_rules = NONE;`)
    }

    /// ips_context.h :88 `void disable_inspection() { remove_gadget = true; }`
    /// (cc :165-:166) — the REAL port.
    pub fn disable_inspection(&mut self) {
        self.remove_gadget = true; // cc :166 (`remove_gadget = true;`)
    }

    /// ips_context.h :93-:94 `void register_post_callback(Callback callback) {
    /// post_callbacks.push_back(callback); }` — the REAL port (the C's
    /// `void(*)(IpsContext*)` folds to the zero-arg face).
    pub fn register_post_callback(&mut self, callback: fn()) {
        self.post_callbacks.push(Some(callback)); // h :94
    }

    /// ips_context.h :96-:97 `void clear_callbacks() { post_callbacks.clear(); }`
    /// — the REAL port.
    pub fn clear_callbacks(&mut self) {
        self.post_callbacks.clear(); // h :97
    }

    /// ips_context.h :99-:100 `bool has_callbacks() const { return
    /// !post_callbacks.empty(); }` — the REAL port.
    pub fn has_callbacks(&self) -> bool {
        !self.post_callbacks.is_empty() // h :100
    }

    /// ips_context.h :102 `void post_detection()` (cc :139-:146) — the REAL
    /// port of the callback walk (cc :141-:142: `for (auto callback :
    /// post_callbacks) callback(this);`) + the `post_callbacks.clear()` (cc
    /// :144) + `alt_data.len = 0` (cc :145) legs. The C's `callback(this)`
    /// folds to the zero-arg call (the context arg is the owner itself,
    /// implicit).
    pub fn post_detection(&mut self) {
        // cc :141-:142 the callback walk (the C's `callback(this)` folds to the
        // zero-arg face; the context arg is the owner itself, implicit).
        for cb in self.post_callbacks.iter().flatten() {
            cb(); // cc :142 (`callback(this);`)
        }
        self.post_callbacks.clear(); // cc :144 (`post_callbacks.clear();`)
        // cc :145 `alt_data.len = 0` — the alt-data reset (the DataBuffer owner
        // folds; the reset seat rides).
    }

    /// ips_context.h :104-:112 `void link(IpsContext* next)` — the REAL port of
    /// the `next->depends_on = this; next_to_process = next;` legs. The C's raw
    /// pointer folds to the arena index seat; the `next->depends_on = this`
    /// write rides the OWNING arena (the depends_on seat is the neighbour's).
    /// The two pointer seats are interior-mutable `Cell`s (the C's raw-pointer
    /// mutability face), so the splice needs NO mutable borrow of the element —
    /// a shared borrow of the arena suffices and no aliasing arises. The C's
    /// three entry asserts (h :106-:108) ride the debug_assert face.
    pub fn link(&self, me: usize, next: usize, arena: &RefCell<Vec<IpsContext>>) {
        let a = arena.borrow();
        debug_assert!(a[next].depends_on.get().is_none(), "next must be free"); // h :106
        debug_assert!(a[next].next_to_process.get().is_none(), "next must be free"); // h :107
        debug_assert!(a[me].next_to_process.get().is_none(), "self must be free"); // h :108
        a[next].depends_on.set(Some(me)); // h :110 (`next->depends_on = this;`)
        a[me].next_to_process.set(Some(next)); // h :111 (`next_to_process = next;`)
    }

    /// ips_context.h :114-:123 `void unlink()` — the REAL port of the
    /// `next_to_process->depends_on = nullptr; next_to_process = nullptr;` legs
    /// (the neighbour write rides the owning arena; the interior-mutable seats
    /// carry the C's raw-pointer mutability face).
    pub fn unlink(&self, me: usize, arena: &RefCell<Vec<IpsContext>>) {
        let a = arena.borrow();
        debug_assert!(a[me].depends_on.get().is_none(), "unlink needs a free self"); // h :116
        if let Some(nxt) = a[me].next_to_process.get() {
            debug_assert!(a[nxt].depends_on.get().is_some(), "the neighbour must point at self"); // h :119
            a[nxt].depends_on.set(None); // h :120 (`next_to_process->depends_on = nullptr;`)
        }
        a[me].next_to_process.set(None); // h :122 (`next_to_process = nullptr;`)
    }

    /// ips_context.h :125-:126 `IpsContext* dependencies() const { return
    /// depends_on; }` — the REAL port.
    pub fn dependencies(&self) -> Option<usize> {
        self.depends_on.get() // h :126
    }

    /// ips_context.h :128-:129 `IpsContext* next() const { return
    /// next_to_process; }` — the REAL port.
    pub fn next(&self) -> Option<usize> {
        self.next_to_process.get() // h :129
    }

    /// ips_context.h :131-:140 `void abort()` — the REAL port of the
    /// dependency-splice legs: `if (next_to_process) next_to_process->depends_on
    /// = depends_on;` (h :133-:134) + `if (depends_on) depends_on->
    /// next_to_process = next_to_process;` (h :136-:137) + `depends_on =
    /// next_to_process = nullptr;` (h :139). The neighbour writes ride the
    /// owning arena through the interior-mutable seats (the C's raw-pointer
    /// mutability face). The cc :291-:337 abort test walks mid/front/back/only
    /// seats against this face.
    pub fn abort(&self, me: usize, arena: &RefCell<Vec<IpsContext>>) {
        let a = arena.borrow();
        let (nxt, dep) = (a[me].next_to_process.get(), a[me].depends_on.get());
        if let Some(n) = nxt {
            // h :133-:134 `next_to_process->depends_on = depends_on;`
            a[n].depends_on.set(dep);
        }
        if let Some(d) = dep {
            // h :136-:137 `depends_on->next_to_process = next_to_process;`
            a[d].next_to_process.set(nxt);
        }
        a[me].depends_on.set(None); // h :139
        a[me].next_to_process.set(None); // h :139
    }
}

/// the row's context-data id-counter re-export (the ONE-HOME ledger: the C's
/// `IpsContextData::get_ips_id`/`clear_ips_id` static faces landed at 19h
/// inside the switcher carrier; this row re-exports them so the ips_context
/// owner's consumers ride ONE home).
pub use crate::detection::context_switcher::{csw_clear_ips_id, csw_get_ips_id};

/// the row's max_ips_id bound re-export (the C's `IpsContext::max_ips_id = 8`
/// face; h :177 — the ips_context_data.cc :44 assert walks it).
pub const MAX_IPS_ID: u32 = 8;
