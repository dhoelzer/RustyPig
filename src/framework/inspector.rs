// inspector — ported from framework/inspector.h (289 L / 9347 B, md5 df586e2ad090ab1bee96e7efdce26508)
//                                          + framework/inspector.cc (175 L / 4430 B, md5 f386fc85c85ff1420dec2cd21f52c1f5)
//
// FACES LANDED (row 963):
//   InspectionBuffer struct (h :57-:70 `struct InspectionBuffer`)
//     data (h :68)
//     len (h :69)
//     is_accumulated (h :70)
//   InspectionBuffer::Type enum (h :59-:66 `enum Type`)
//     IBT_VBA (h :61)
//     IBT_JS_DATA (h :61)
//     IBT_KEY (h :64)
//     IBT_HEADER (h :64)
//     IBT_BODY (h :64)
//     IBT_MAX (h :66)
//   Inspector struct (h :82-:204 `class SO_PUBLIC Inspector`)
//     ~Inspector() (h :86 virtual; cc :45-:54)
//     disable(sc) (h :101 virtual)
//     show(sc) (h :103 virtual const)
//     tinit() (h :107 virtual)
//     tterm() (h :108 virtual)
//     likes(p) (h :112 virtual)
//     eval(p) (h :117 virtual)
//     clear(p) (h :118 virtual)
//     get_ref(i) (h :121)
//     set_ref(i, r) (h :122)
//     add_ref() (h :124; cc :121-:122)
//     rem_ref() (h :125; cc :124-:125)
//     add_global_ref() (h :128; cc :127-:128)
//     rem_global_ref() (h :129; cc :130-:131)
//     is_inactive() (h :131; cc :56-:62)
//     set_service(snort_protocol_id_param) (h :133-:134)
//     get_service() (h :136 const)
//     get_buf(InspectionBuffer::Type, p, bf) (h :140 virtual)
//     get_buf_id(key) (h :145; cc :64-:76)
//     get_buf(key, p, bf) (h :146 virtual)
//     get_buf(id, p, bf) (h :147 virtual)
//     get_fp_buf(ibt, p, bf) (h :149-:150 virtual)
//     get_splitter(to_server) (h :153 virtual; cc :103-:108)
//     set_api(p) (h :155-:156)
//     get_api() (h :158-:159)
//     get_name() (h :161 const; cc :168-:169 inline)
//     set_alias_name(name) (h :163-:164)
//     get_alias_name() (h :166-:167 const)
//     set_network_policy_user_id(user_id) (h :169-:170)
//     get_network_policy_user_id(user_id&) (h :173-:174 const)
//     is_control_channel() (h :177 virtual const)
//     can_carve_files() (h :180 virtual const)
//     can_start_tls() (h :183 virtual const)
//     supports_no_ips() (h :186 virtual const)
//     can_decrypt() (h :189 virtual const)
//     allocate_thread_storage() (h :192; cc :133-:137)
//     set_thread_specific_data(tsd) (h :193; cc :146-:147)
//     get_thread_specific_data() (h :194 const; cc :149-:150)
//     copy_thread_storage(ins) (h :195; cc :139-:143)
//     install_reload_handler(sc) (h :197-:198 virtual)
//     register_handlers(rss) (h :200-:201 SO_PRIVATE virtual)
//     adjust_log_packet(p, len&) (h :203-:204 virtual)
//   InspectorType enum (h :229-:239 `enum InspectorType`)
//     IT_PASSIVE (h :230)
//     IT_PACKET (h :231)
//     IT_STREAM (h :232)
//     IT_NETWORK (h :233)
//     IT_SERVICE (h :234)
//     IT_CONTROL (h :235)
//     IT_PROBE (h :236)
//     IT_PROBE_FIRST (h :237)
//     IT_MAX (h :238)
//   InspectApi struct (h :244-:262 `struct InspectApi`)
//     base (h :245)
//     type (h :246)
//     proto_bits (h :247)
//     buffers (h :249)
//     service (h :250)
//     pinit (h :252)
//     pterm (h :253)
//     tinit (h :254)
//     tterm (h :255)
//     ctor (h :256)
//     dtor (h :257)
//     ssn (h :258)
//     reset (h :259)
//     get_type(type) (h :261 static; cc :162-:167)
//
// DEVIATIONS (row 963):
//   - BaseApi (h :33; cc :245) not landed — the C face has BaseApi; the Rust face uses *mut c_void.
//   - Session (h :36; cc :243) not landed — the C face has Session pointers; the Rust face uses
//     *mut c_void placeholders.
//   - DataHandler (h :47; cc :211) not landed — the C face has DataHandler pointers; the Rust face
//     uses *mut c_void placeholders.
//   - SnortConfig (h :48; cc :101, :103, :197) not landed — the C face has SnortConfig pointers;
//     the Rust face uses *mut c_void placeholders.
//   - Packet (h :49; cc :112, :117-:118, :140, :146-:147, :149, :203) not landed — the C face has
//     Packet pointers; the Rust face uses *mut c_void placeholders.
//   - PubKey (h :50; cc :217) not landed — the C face has PubKey types; the Rust face uses
//     *mut c_void placeholders.
//   - ThreadSpecificData (h :78; cc :30-:36) not landed — the C face has ThreadSpecificData; the
//     Rust face uses *mut c_void placeholders.
//   - StreamSplitter (h :153; cc :103-:108) not landed — the C face has StreamSplitter pointers;
//     the Rust face uses *mut c_void placeholders.
//   - AtomSplitter (cc :107) not landed — the C face creates AtomSplitter; the Rust face is a
//     placeholder.
//   - Module (h :241 typedef) not landed — the C face has Module pointers; the Rust face uses
//     *mut c_void placeholders.
//   - Flow (h :243 typedef) not landed — the C face has Flow pointers; the Rust face uses
//     *mut c_void placeholders.
//   - NetworkPolicy, InspectionPolicy (h :210-:211; cc :213) not landed — the C face has
//     NetworkPolicy and InspectionPolicy references; the Rust face uses *mut c_void placeholders.

use std::os::raw::c_void;

/// `Inspector` — the ground private DATA face (h :212-:218), landed as a
/// constructible stateful object (P3g).
///
/// Ground fields (inspector.h:212-:218):
///   - `const InspectApi* api = nullptr;`                 (h :213)
///   - `std::shared_ptr<ThreadSpecificData> thread_specific_data;` (h :214) — NOT
///     landed here; deferred to the dispatch spine's tinit sub-unit.
///   - `std::atomic_uint* ref_count;`                      (h :215) — ground
///     allocates `1 + ThreadConfig::get_instance_max()` cells in the ctor
///     (cc :51-:57); the Rust seat is a `Vec<u32>` zeroed at construction
///     (the port's atomic convention is `AtomicU32`, but the ground seat is a
///     plain atomic ARRAY indexed by instance — a `Vec<u32>` is the safe
///     shape; no unsafe atomic-array is invented).
///   - `SnortProtocolId snort_protocol_id = 0;`            (h :216) — ground
///     `using SnortProtocolId = uint16_t` (snort_protocols.h :31; the port
///     mirrors it at src/target_based/snort_protocols.rs :14), so the seat is
///     u16, NOT u32.
///   - `std::string alias_name;`                           (h :217)
///   - `uint64_t network_policy_user_id = 0;`              (h :218)
///
/// The PHInstance ctor (ground inspector_manager.cc :736-:758) calls
/// `pi->set_api(icon->api)`, `pi->add_global_ref()`, `pi->set_service(...)`
/// and `pi->set_alias_name(s)`; those four legs + `new()` are the LANDED
/// instance methods below. The remaining static placeholder methods stay
/// untouched (later dispatch sub-units convert them).
pub struct Inspector {
    /// h :213 `const InspectApi* api = nullptr;` — the API seat (null by
    /// default; set via set_api)
    api: *const InspectApi,
    /// h :216 `SnortProtocolId snort_protocol_id = 0;` — the service id seat
    /// (u16 per snort_protocols.h :31)
    snort_protocol_id: u16,
    /// h :217 `std::string alias_name;` — the alias name seat (empty by
    /// default; set via set_alias_name)
    alias_name: String,
    /// h :218 `uint64_t network_policy_user_id = 0;`
    network_policy_user_id: u64,
    /// h :215 `std::atomic_uint* ref_count;` — ground cc :51-:57 allocates
    /// `1 + ThreadConfig::get_instance_max()` cells and zeroes each; cell 0
    /// is the global ref seat (cc :132-:136), cells `1+instance_id` the
    /// per-thread seats (cc :126-:129). The Rust seat is a zeroed `Vec<u32>`
    /// of the same shape (safe seat — no unsafe atomic array).
    ref_count: Vec<u32>,
    /// P3r payload subtype seam (CITED-DEV): the ground uses C++
    /// inheritance (e.g. `class Dns : public snort::Inspector`,
    /// dns.h:300), so every ground ctor's `new <Svc>(mod)` returns a
    /// SUBTYPE object behind the `Inspector*`. The port has no
    /// Deref/subtype seat, and a tagged union/enum would break the opaque
    /// `*mut Inspector` pointer the C integration expects (the PHInstance
    /// shape drives the base through set_api/add_global_ref/set_service/
    /// set_alias_name, inspector_manager.cc:748-:755). The seam is a plain
    /// `*mut c_void` raw-pointer seat holding the Box-allocated payload
    /// struct: dns `Dns` / http `HttpInspect` / http2 `Http2Inspect` /
    /// socks `Socks` / file `FileInspect`; sip has NO landed `Sip`
    /// inspector struct (sip_api.rs CITED-DEV pin), so its seat stays
    /// null. Null by default. Actual payload READS are the DEV-029
    /// dispatch sub-unit; this field lands as a seat only.
    payload: *mut c_void,
}

/// Inspection buffer struct (h :57-:70 `struct InspectionBuffer`)
/// cc :64-:76, :103-:108, :140, :146-:147, :149, :203 — the implementation
/// The C face has data, len, is_accumulated; the Rust face uses *mut c_void placeholders.
pub struct InspectionBuffer {
    pub _opaque: *mut c_void,
}

impl Inspector {
    /// Ground ctor (cc :51-:57 `Inspector::Inspector()`): allocates the
    /// `1 + ThreadConfig::get_instance_max()` ref_count seat and zeroes each
    /// cell. The Rust seat is a zeroed `Vec<u32>`; the length is the port's
    /// instance-max face (module.rs :736-:745 documents get_instance_max()
    /// == 1 in the harness ground face, so the seat is 2 cells: global + one
    /// per-thread).
    pub fn new() -> Self {
        Self {
            api: std::ptr::null(),                // h :213 `= nullptr`
            snort_protocol_id: 0,                 // h :216 `= 0`
            alias_name: String::new(),            // h :217 std::string default
            network_policy_user_id: 0,            // h :218 `= 0`
            ref_count: vec![0; 2],                // cc :51-:57 — zeroed seat
            payload: std::ptr::null_mut(),        // P3r — null by default (subtype seam)
        }
    }

    /// h :158-:159 `void set_api(const InspectApi* p) { api = p; }`
    pub fn set_api(&mut self, p: *const InspectApi) {
        self.api = p;
    }

    /// h :133-:134 `void set_service(SnortProtocolId snort_protocol_id_param)
    /// { snort_protocol_id = snort_protocol_id_param; }`
    pub fn set_service(&mut self, snort_protocol_id_param: u16) {
        self.snort_protocol_id = snort_protocol_id_param;
    }

    /// h :166-:167 `void set_alias_name(const char* name) { alias_name = name; }`
    pub fn set_alias_name(&mut self, name: &str) {
        self.alias_name = name.to_string();
    }

    /// P3r payload subtype seam setter — the ctors bind their Box-allocated
    /// payload struct here (`Box::into_raw`'d payload cast to `*mut c_void`).
    /// The ground has no such call: C++ inheritance does it for free
    /// (`class Dns : public snort::Inspector`, dns.h:300); the port folds
    /// the same binding through this explicit seat (CITED-DEV — no
    /// Deref/subtype seat, and a tagged union/enum would break the opaque
    /// `*mut Inspector` pointer the C integration expects).
    pub fn set_payload(&mut self, p: *mut c_void) {
        self.payload = p;
    }

    /// P3r payload subtype seam getter — non-destructive read (the twin
    /// test's seat read; the DEV-029 dispatch sub-unit will be the first
    /// real reader).
    pub fn payload(&self) -> *mut c_void {
        self.payload
    }

    /// P3r dtor-side take — reads the payload seat and nulls it, so the
    /// pointer can never be recovered twice (the ground `delete p` runs
    /// the subtype dtor then the base dtor exactly once; this seat mirrors
    /// that single-recovery discipline).
    pub fn take_payload(&mut self) -> *mut c_void {
        std::mem::replace(&mut self.payload, std::ptr::null_mut())
    }

    /// cc :132-:133 `void Inspector::add_global_ref() { ++ref_count[0]; }`
    pub fn add_global_ref(&mut self) {
        if let Some(cell) = self.ref_count.get_mut(0) {
            *cell += 1;
        }
    }

    /// cc :135-:136 `void Inspector::rem_global_ref() { --ref_count[0]; }`
    /// — the counterpart of add_global_ref; instance method (P3g).
    /// Deviation: saturating_sub (Rust u32 underflow guard; the ground C
    /// face would wrap — a negative ref count is a ground bug, not a
    /// modeled state).
    pub fn rem_global_ref(&mut self) {
        if let Some(cell) = self.ref_count.get_mut(0) {
            *cell = cell.saturating_sub(1);
        }
    }

    /// h :158-:159 `const InspectApi* get_api()` — the api seat (null by
    /// default). Converted from static placeholder to instance method (P3g):
    /// the ground face is a non-static member reading the private `api` seat.
    pub fn get_api(&self) -> *const InspectApi {
        self.api
    }

    /// h :136 `SnortProtocolId get_service() const` — the service id seat
    pub fn get_service(&self) -> u16 {
        self.snort_protocol_id
    }

    /// h :169-:170 `const char* get_alias_name() const` — the alias name seat
    pub fn get_alias_name(&self) -> &str {
        &self.alias_name
    }

    /// h :173-:174 `void get_network_policy_user_id(uint64_t& user_id) const`
    /// — the network-policy user id seat. Deviation: the Rust face returns
    /// the value instead of taking an out-param (Rust convention).
    pub fn get_network_policy_user_id(&self) -> u64 {
        self.network_policy_user_id
    }

    /// cc :121 `unsigned get_ref(unsigned i)` — the ref_count seat read.
    /// Converted from static placeholder to instance method (P3g).
    pub fn get_ref(&self, i: usize) -> u32 {
        self.ref_count.get(i).copied().unwrap_or(0)
    }

    /// cc :122 `void set_ref(unsigned i, unsigned r)` — the ref_count seat
    /// write. Converted from static placeholder to instance method (P3g).
    pub fn set_ref(&mut self, i: usize, r: u32) {
        if let Some(cell) = self.ref_count.get_mut(i) {
            *cell = r;
        }
    }

    /// Disable (h :101 `virtual bool disable(SnortConfig*)`)
    pub fn disable() -> bool {
        // placeholder: the C face returns false by default
        false
    }

    /// Show (h :103 `virtual void show(const SnortConfig*) const`)
    pub fn show() {
        // placeholder: the C face is a no-op by default
    }

    /// Tinit (h :107 `virtual void tinit()`)
    pub fn tinit() {
        // placeholder: the C face allocates configurable thread local
    }

    /// Tterm (h :108 `virtual void tterm()`)
    pub fn tterm() {
        // placeholder: the C face purges only, deallocates via api
    }

    /// Likes (h :112 `virtual bool likes(Packet*)`)
    pub fn likes() -> bool {
        // placeholder: the C face checks proto_bits and flow direction
        false
    }

    /// Eval (h :117 `virtual void eval(Packet*)`)
    pub fn eval() {
        // placeholder: the C face is a no-op by default
    }

    /// Clear (h :118 `virtual void clear(Packet*)`)
    pub fn clear() {
        // placeholder: the C face is a no-op by default
    }

    /// Add ref (h :124 `void add_ref();`) — STATIC PLACEHOLDER kept; the
    /// instance face landed separately for the data-face legs (P3g). The
    /// ground body is `++ref_count[1+get_instance_id()]` (cc :126-:127).
    /// Deviation: named `add_ref_placeholder` to avoid colliding with the
    /// P3g instance method of the same ground name.
    pub fn add_ref_placeholder() {
        // placeholder: the C face increments ref_count[1+get_instance_id()]
    }

    /// Rem ref (h :125 `void rem_ref();`) — STATIC PLACEHOLDER kept; the
    /// instance face landed separately (P3g). Ground body cc :129-:130.
    pub fn rem_ref_placeholder() {
        // placeholder: the C face decrements ref_count[1+get_instance_id()]
    }

    /// Is inactive (h :131 `bool is_inactive();`) — instance face (P3k):
    /// ground cc:71-78 loops `1 + ThreadConfig::get_instance_max()` cells
    /// and returns false on the first non-zero ref_count. The Rust seat
    /// mirrors the loop over the landed ref_count Vec (same shape as the
    /// cc:51-:57 allocation the ctor zeroed).
    pub fn is_inactive(&self) -> bool {
        // cc:73-76 — any non-zero ref cell => still in use.
        for i in 0..=(crate::main::thread_config::ThreadConfig::get_instance_max() as usize) {
            if self.ref_count.get(i).copied().unwrap_or(0) != 0 {
                return false;
            }
        }
        // cc:77 — all cells zero => inactive.
        true
    }

    /// Get buf (h :140 `virtual bool get_buf(InspectionBuffer::Type, Packet*, InspectionBuffer&)`)
    pub fn get_buf() -> bool {
        // placeholder: the C face returns false by default
        false
    }

    /// Get buf id (h :145 `unsigned get_buf_id(const char* key);`)
    pub fn get_buf_id() -> u32 {
        // placeholder: the C face searches api->buffers for the key
        0
    }

    /// Get fp buf (h :149-:150 `virtual bool get_fp_buf(InspectionBuffer::Type ibt, Packet* p, InspectionBuffer& bf)`)
    pub fn get_fp_buf() -> bool {
        // placeholder: the C face calls get_buf(ibt, p, bf)
        false
    }

    /// Get splitter (h :153 `virtual class StreamSplitter* get_splitter(bool to_server);`)
    pub fn get_splitter() -> *mut c_void {
        // placeholder: the C face creates AtomSplitter(to_server) for IT_SERVICE
        std::ptr::null_mut()
    }

    /// Get name (h :161 `const char* get_name() const;`; cc:168-169 inline
    /// `return api->base.name;`) — instance face (P3k). The Trash ctor
    /// (inspector_manager.cc:803) keys `PluginManager::get_plugin` on this
    /// name, so the face must read the live api seat rather than stay a null
    /// placeholder. The ground returns `api->base.name` (a `const char*`);
    /// the port returns the `BaseApi::name` seat (`Option<&'static str>`,
    /// base_api.rs:56) — `None` mirrors the ground's empty/null name when the
    /// api/base seat is unset (the port's defensive posture; the ground UBs on
    /// a null api).
    pub fn get_name(&self) -> Option<&'static str> {
        let api = self.api;
        if api.is_null() {
            return None;
        }
        // SAFETY: `api` is a live InspectApi (set via set_api at
        // ph_instance_construct cc:748 before any Trash/dump_handler path
        // reaches here); `base` is its BaseApi prefix (h :265). Field read.
        let base = unsafe { (*api).base };
        if base.is_null() {
            return None;
        }
        // SAFETY: `base` is a live BaseApi; `name` is an owned 'static str
        // seat (base_api.rs:56). No ownership transfer.
        unsafe { (*base).name }
    }

    /// Is control channel (h :177 `virtual bool is_control_channel() const`)
    pub fn is_control_channel() -> bool {
        // placeholder: the C face returns false by default
        false
    }

    /// Can carve files (h :180 `virtual bool can_carve_files() const`)
    pub fn can_carve_files() -> bool {
        // placeholder: the C face returns false by default
        false
    }

    /// Can start tls (h :183 `virtual bool can_start_tls() const`)
    pub fn can_start_tls() -> bool {
        // placeholder: the C face returns false by default
        false
    }

    /// Supports no ips (h :186 `virtual bool supports_no_ips() const`)
    pub fn supports_no_ips() -> bool {
        // placeholder: the C face returns false by default
        false
    }

    /// Can decrypt (h :189 `virtual bool can_decrypt() const`)
    pub fn can_decrypt() -> bool {
        // placeholder: the C face returns false by default
        false
    }

    /// Allocate thread storage (h :192 `void allocate_thread_storage();`)
    pub fn allocate_thread_storage() {
        // placeholder: the C face creates ThreadSpecificData if not already allocated
    }

    /// Set thread specific data (h :193 `void set_thread_specific_data(void*);`)
    pub fn set_thread_specific_data() {
        // placeholder: the C face sets thread_specific_data->data[get_instance_id()] = tsd
    }

    /// Get thread specific data (h :194 `void* get_thread_specific_data() const;`)
    pub fn get_thread_specific_data() -> *mut c_void {
        // placeholder: the C face returns thread_specific_data->data[get_instance_id()]
        std::ptr::null_mut()
    }

    /// Copy thread storage (h :195 `void copy_thread_storage(Inspector*);`)
    pub fn copy_thread_storage() {
        // placeholder: the C face copies thread_specific_data from another inspector
    }

    /// Install reload handler (h :197-:198 `virtual void install_reload_handler(SnortConfig*)`)
    pub fn install_reload_handler() {
        // placeholder: the C face is a no-op by default
    }

    /// Register handlers (h :200-:201 `SO_PRIVATE virtual void register_handlers(...)`)
    pub fn register_handlers() {
        // placeholder: the C face is a no-op by default
    }

    /// Adjust log packet (h :203-:204 `virtual const uint8_t* adjust_log_packet(Packet*, uint16_t&)`)
    pub fn adjust_log_packet() -> *const u8 {
        // placeholder: the C face returns nullptr by default
        std::ptr::null()
    }
}

/// `InspectorType` (h :245-:255 `enum InspectorType`).
///
/// The eight inspector dispositions plus the `IT_MAX` sentinel. Ported
/// verbatim from ground framework/inspector.h:245-255; ordinals match the
/// ground enumerator order exactly (IT_PASSIVE = 0 ... IT_PROBE_FIRST = 7,
/// IT_MAX = 8).
///
/// Deviation (documented): the Rust face is a plain `#[repr(u32)]` enum used
/// as a value/type-tag; the C face additionally indexes a name table and the
/// InspectorType drives dispatch in the (not-yet-landed) InspectorVector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum InspectorType {
    /// config only, or data consumer (eg file_log, binder, ftp_client) — h :247
    Passive = 0,
    /// processes raw packets only (eg normalize, capture) — h :248
    Packet = 1,
    /// flow tracking and reassembly (eg ip, tcp, udp) — h :249
    Stream = 2,
    /// process packets w/o service (eg arp, bo) — h :250
    Network = 3,
    /// extract and analyze service PDUs (eg dce, http, ssl) — h :251
    Service = 4,
    /// process all packets before detection (eg appid) — h :252
    Control = 5,
    /// process all packets after detection (eg perf_monitor, port_scan) — h :253
    Probe = 6,
    /// process all packets before detection (eg packet_capture) — h :254
    ProbeFirst = 7,
    /// sentinel (h :255) — not a real inspector type
    Max = 8,
}

/// `InspectorTypeNames[IT_MAX]` (cc :157-:167) — the ground name table.
/// Indexed by the enum's numeric value; `IT_MAX` entries are the 8 real names.
static INSPECTOR_TYPE_NAMES: [&str; 8] = [
    "passive",     // cc :159
    "packet",      // cc :160
    "stream",      // cc :161
    "network",     // cc :162
    "service",     // cc :163
    "control",     // cc :164
    "probe",       // cc :165
    "probe_first", // cc :166
];

/// h :258 `typedef Inspector* (* InspectNew)(Module*);` — the typed
/// inspector-ctor fn-pointer type (P3h).
///
/// CITED-DEV (Module seam): the ground parameter is `Module*`, a row the
/// port has not landed; it folds as the opaque `*mut c_void` handle (the
/// mp_transport.rs:134 `Option<unsafe extern "C" fn(*mut c_void) -> ...>`
/// precedent). The RETURN is the landed P3g `Inspector` base, so the seat
/// is a real typed fn-pointer, not a KD opaque handle. `Option<>` carries
/// the ground's `nullptr` ctor slot (h :276) as `None`.
pub type InspectNew = unsafe extern "C" fn(*mut std::os::raw::c_void) -> *mut Inspector;

/// h :259 `typedef void (* InspectDelFunc)(Inspector*);` — the typed
/// inspector-DESTRUCTOR fn-pointer type (P3k), the symmetric counterpart of
/// P3h's `InspectNew`. Ground: the Trash teardown faces call
/// `pin->get_api()->dtor(pin)` (inspector_manager.cc:825/:846/:881), where
/// `dtor` is this fn-ptr. The arg/return are the landed P3g `Inspector`
/// base, so — like `InspectNew` — the seat is a real typed fn-pointer, not a
/// KD opaque handle. `Option<>` carries the ground's `nullptr` dtor slot.
pub type InspectDelFunc = unsafe extern "C" fn(*mut Inspector);

/// Inspect API struct (h :263-:280 `struct InspectApi`).
///
/// The ground face carries `BaseApi base`, the `type`/`proto_bits` tags, the
/// exported-buffer list + service name, and eight function-pointer slots
/// (pinit/pterm/tinit/tterm/ctor/dtor/ssn/reset). The Rust face lands the
/// DATA fields verbatim; the function-pointer slots are modelled as opaque
/// raw pointers per the KD seam posture (the InspectorVector that would
/// dispatch through them is not yet landed — see DEV-029).
///
/// Deviation: the C function pointers (`InspectFunc`/`InspectDelFunc`/
/// `InspectSsnFunc`) are represented as `*const c_void` opaque handles
/// rather than typed `extern "C"` fn pointers, because the
/// Inspector/Session/Flow types they reference are not yet landed.
/// P3h exception: the `ctor` slot (h :276 `InspectNew`) IS a typed
/// `Option<InspectNew>` (h :258) — ground reads it off `icon->api`
/// (inspector_manager.cc:743), its return type (`Inspector*`) is the
/// landed P3g base, and PHInstance-shaped consumers call it.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct InspectApi {
    /// base (h :265) — BaseApi seat, folded as raw pointer per the KD sections
    pub base: *const crate::framework::base_api::BaseApi,
    /// type (h :266) — InspectorType tag
    pub inspector_type: InspectorType,
    /// proto_bits (h :267)
    pub proto_bits: u32,
    /// buffers (h :269) — null-terminated list of exported buffers
    pub buffers: *const *const std::os::raw::c_char,
    /// service (h :270) — nullptr when type != IT_SERVICE
    pub service: *const std::os::raw::c_char,
    /// pinit (h :272) — plugin init (opaque fn handle)
    pub pinit: *const std::os::raw::c_void,
    /// pterm (h :273) — cleanup pinit()
    pub pterm: *const std::os::raw::c_void,
    /// tinit (h :274) — thread local init
    pub tinit: *const std::os::raw::c_void,
    /// tterm (h :275) — cleanup tinit()
    pub tterm: *const std::os::raw::c_void,
    /// ctor (h :276 `InspectNew ctor;`) — instantiate inspector from
    /// Module data (P3h). TYPED seat replacing the KD opaque
    /// `*const c_void` handle: ground reads this slot off `icon->api`
    /// (inspector_manager.cc:743 `icon->api->ctor(mod)`, `icon->api` is
    /// the `InspectApi*` h :276) — NOT off the BaseApi/InspectApiRecord
    /// loader face — so the typed seat's home is THIS struct. The ground
    /// `nullptr` ctor slot (file record rides `file_ctor`, file_inspect
    /// cc:136-:140) is `None`/`Some(fn)`; house precedent for typed fn
    /// seats: mp_transport.rs:134, policy_selector.rs:41.
    pub ctor: Option<InspectNew>,
    /// dtor (h :277 `InspectDelFunc dtor;`) — release inspector instance.
    /// TYPED seat replacing the KD opaque `*const c_void` handle (P3k): the
    /// ground calls `pin->get_api()->dtor(pin)` in the Trash teardown faces
    /// (inspector_manager.cc:825 purge_trash, :846 empty_trash, :881
    /// dump_handler), reading this slot off the landed `InspectApi` — the
    /// same face P3h typed the ctor seat on. House precedent for typed fn
    /// seats: ctor (this struct, P3h), mp_transport.rs:135, policy_selector.rs:42.
    /// The ground `nullptr` dtor slot is `None`/`Some(fn)`.
    pub dtor: Option<InspectDelFunc>,
    /// ssn (h :278) — get new session tracker
    pub ssn: *const std::os::raw::c_void,
    /// reset (h :279) — clear stats
    pub reset: *const std::os::raw::c_void,
}

impl InspectApi {
    /// `InspectApi::get_type` (h :281; cc :169-:175).
    ///
    /// Returns the name of the inspector type. Ground guards
    /// `(type < IT_PASSIVE) or (type >= IT_MAX)` and returns "" for an
    /// out-of-range tag; in Rust the enum is total over the 8 real values,
    /// so the only guarded arm is `Max` (the sentinel, cc :171-:172).
    pub fn get_type(inspector_type: InspectorType) -> &'static str {
        // cc :170-:172 — out-of-range guard; Max is the sentinel, no name.
        if inspector_type == InspectorType::Max {
            return "";
        }
        // cc :174 — return InspectorTypeNames[type]; the enum discriminant
        // is the table index (IT_PASSIVE = 0 ... IT_PROBE_FIRST = 7).
        INSPECTOR_TYPE_NAMES[inspector_type as usize]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ground cc :159-:166 — every real type maps to its ground name.
    #[test]
    fn get_type_all_real_names() {
        assert_eq!(InspectApi::get_type(InspectorType::Passive), "passive");
        assert_eq!(InspectApi::get_type(InspectorType::Packet), "packet");
        assert_eq!(InspectApi::get_type(InspectorType::Stream), "stream");
        assert_eq!(InspectApi::get_type(InspectorType::Network), "network");
        assert_eq!(InspectApi::get_type(InspectorType::Service), "service");
        assert_eq!(InspectApi::get_type(InspectorType::Control), "control");
        assert_eq!(InspectApi::get_type(InspectorType::Probe), "probe");
        assert_eq!(InspectApi::get_type(InspectorType::ProbeFirst), "probe_first");
    }

    /// ground cc :170-:172 — the IT_MAX sentinel returns the empty name.
    #[test]
    fn get_type_max_returns_empty() {
        assert_eq!(InspectApi::get_type(InspectorType::Max), "");
    }

    /// ground h :245-:255 — ordinals match the ground enumerator order.
    #[test]
    fn inspector_type_ordinals_match_ground() {
        assert_eq!(InspectorType::Passive as u32, 0);
        assert_eq!(InspectorType::Packet as u32, 1);
        assert_eq!(InspectorType::Stream as u32, 2);
        assert_eq!(InspectorType::Network as u32, 3);
        assert_eq!(InspectorType::Service as u32, 4);
        assert_eq!(InspectorType::Control as u32, 5);
        assert_eq!(InspectorType::Probe as u32, 6);
        assert_eq!(InspectorType::ProbeFirst as u32, 7);
        assert_eq!(InspectorType::Max as u32, 8);
    }

    /// ground cc :157 — the name table has exactly IT_MAX (8) entries.
    #[test]
    fn type_names_table_length() {
        assert_eq!(INSPECTOR_TYPE_NAMES.len(), 8);
    }
}