//! extractors — the ExtractorEvent DATA LAYER, ported from
//! network_inspectors/extractor/extractors.h (+ the extractors.cc
//! data faces).
//!
//! Ground truth (READ-ONLY, re-measured by the twin
//! tests/extractors_parity_test.rs):
//!   network_inspectors/extractor/extractors.h
//!     230 L / 7393 B / md5 5854ccfb291dd1accbd2488f5debfddd
//!   network_inspectors/extractor/extractors.cc
//!      85 L / 2497 B / md5 f806d9a685cc792bea72e54db9c669c2
//!
//! FACES LANDED (the data/plumbing layer ONLY):
//! - h:38-:46 `template <typename Ret, class... Context> struct
//!   DataField` -> `DataField<Ret, Ctx>`: the `name` + `get`
//!   fn-pointer pair (the C variadic `class... Context` pack rides the
//!   `Ctx` marker seat — see DEVIATIONS).
//! - h:55 `using SfIp = snort::SfIp;` -> the direct
//!   `crate::sfip::sf_ip::SfIp` import (the alias is a no-op ride).
//! - h:57-:68 the six getter-typedef pairs: BufGetFn/BufField,
//!   SipGetFn/SipField, NumGetFn/NumField, DblGetFn/DblField,
//!   NtsGetFn/NtsField, StrGetFn/StrField.
//! - h:70-:73 `static snort::FlowHashKeyOps& get_hash()` -> the
//!   thread_local seat + the reference face.
//! - h:76-:77 `static const snort::Packet* get_packet()` -> the
//!   thread_local packet seat (the DetectionEngine owner is NOT
//!   ported — see DEVIATIONS).
//! - h:99-:147 the eight static getters: get_timestamp, get_ip_src,
//!   get_ip_dst, get_ip_src_port, get_ip_dst_port, get_tenant_id,
//!   get_pkt_num, get_uid.
//! - h:88 `static void handle(DataEvent&, Flow*) {}` — the empty
//!   static face.
//! - h:203-:228 `bool ExtractorEvent::filter(Flow*)` (INLINE in the
//!   ground header) -> manual bit ops on the u64
//!   data_log_filtering_state seat.
//! - cc:28 `THREAD_LOCAL ExtractorLogger* ExtractorEvent::logger =
//!   nullptr;` -> the thread_local raw-pointer seat + the
//!   get_logger/set_logger faces (the ExtractorLogger BODY is NOT
//!   ported — the stub seat at extractor_logger.rs:3 is the only
//!   ExtractorLogger face in the port).
//! - cc:40-:63 `get_field_names()` — the nts/sip/num/buf/str/dbl push
//!   order verbatim.
//! - cc:65-:85 the three getter maps (nts_getters / sip_getters /
//!   num_getters) as const static tables with the EXACT ground entries.
//!
//! DEFERRED (NOT ported in this unit):
//! - the tinit/tterm BODIES (cc:31-:40): the h:81-:82 declaration
//!   seats ride as empty deferred fns; the logger wiring is a later
//!   unit.
//! - ExtractorLogger (stub seat only), the Extractor inspector class
//!   (h:84 `get_inspector()` + h:189 `Extractor& inspector`),
//!   ExtractorModule, every protocol extractor subclass, the
//!   detection engine, the rate-filter should_log, and the
//!   log()/append() machinery (h:149-:175) that consumes the getter
//!   maps and the logger seat.
//!
//! DEVIATIONS:
//! - RENAME: the prior stub's placeholder `Extractors` -> the ground
//!   class name `ExtractorEvent` (h:48).
//! - DataField `name`: the C `const char* name` rides `&'static str`
//!   — every ground field/map name is a string literal.
//! - DataField `Ctx`: the C variadic `class... Context` pack rides a
//!   `PhantomData<Ctx>` marker; the landed getters take exactly
//!   (&DataEvent, &Flow) — the variadic call sites live in the
//!   deferred log() machinery.
//! - SipField VALUE return: the C h:59-:60 `const SfIp&` cannot ride
//!   a stored fn-pointer return in Rust without tying lifetimes the
//!   generic DataField template cannot express (E0106/E0308 on the
//!   tied-reference forms); the port rides the `SfIp` value (SfIp is
//!   a 16+2-byte Copy seat, sf_ip.rs:288-:293) — behaviorally
//!   identical for every consumer.
//! - get_packet(): the C gates on DetectionEngine::get_context()
//!   (h:76-:77); the port has no global engine seat, so the presence
//!   gate rides the thread_local packet seat (None == the C's
//!   nullptr).
//! - get_timestamp/get_pkt_num null guards: the C trusts pkth/context
//!   to be non-null once the packet is non-null; the port's Packet
//!   inner seats (pkth/context) NSDMI to null, so a null inner seat
//!   rides the documented fallback (the C would deref null).
//! - get_tenant_id / filter(): the ground's `#ifdef
//!   DISABLE_TENANT_ID` has no port-side cfg; the `#else` branch
//!   rides. The port's Flow owns the key BY VALUE (flow.rs:278
//!   deviation note), so `flow->key->tenant_id` rides
//!   `flow.key.tenant_id` (no deref).
//! - filter() bitset: the C `std::bitset<64>` test/set faces ride
//!   manual `1 << value` bit ops on the u64 data_log_filtering_state
//!   seat (flow.rs:382-:384); the h:209 `filter.size() >=
//!   ServiceType::MAX` assert rides a debug_assert of u64::BITS vs
//!   ServiceValue::Max (extractor_enums.rs:57, Max = 11).
//! - getter maps: the C `static const std::map<std::string, GetFn>`
//!   faces ride const static `(name, fn-pointer)` tables (the house
//!   const-static precedent, e.g. memory_module.rs:128 S_PARAMS);
//!   the maps are tiny (1/2/5 entries), so a linear-scan lookup is
//!   the honest ride.
//! - Visibility: the C protected faces (h:90-:200) ride pub — the
//!   port has no protected, and the getter maps + the twin need them.

use crate::detection::ips_context::{DAQ_PktHdr_t, IpsContext};
use crate::file_api::file_lib::TimeVal;
use crate::flow::flow::Flow;
use crate::flow::flow_key::FlowHashKeyOps;
use crate::framework::connector::ConnectorId;
use crate::framework::data_bus::DataEvent;
use crate::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};
use crate::network_inspectors::extractor::extractor_logger::ExtractorLoggerFace;
use crate::protocols::packet::Packet;
use crate::sfip::sf_ip::SfIp;
use crate::time::packet_time::packet_gettimeofday;
use std::cell::Cell;
use std::ffi::c_char;
use std::marker::PhantomData;

// ---------------------------------------------------------------------
// h:38-:46 — the DataField template.
// ---------------------------------------------------------------------

/// The opaque context seat for the C `class... Context` variadic pack
/// (h:38): the landed getters take exactly (&DataEvent, &Flow); the
/// variadic call sites live in the deferred log() machinery (h:149-:175).
#[derive(Clone, Copy, Debug, Default)]
pub struct ExtractorCtx;

/// h:38-:46 `template <typename Ret, class... Context> struct
/// DataField { const char* name; Ret (*get)(Context...); };` — the
/// name + getter fn-pointer pair. The C variadic `Context` pack rides
/// the `Ctx` PhantomData marker (DEVIATIONS).
#[derive(Clone, Copy)]
pub struct DataField<Ret, Ctx> {
    /// h:44 `const char* name;` — the ground names are all string
    /// literals, so the C pointer rides `&'static str`.
    pub name: &'static str,
    /// h:45 `Ret (*get)(Context...);` — the fn-pointer seat. The C's
    /// elided `(const DataEvent*, const Flow*)` parameter faces ride
    /// `(&DataEvent, &Flow)` (higher-ranked elided inputs).
    pub get: fn(&dyn DataEvent, &Flow) -> Ret,
    /// the C `class... Context` variadic pack marker (deferred call sites).
    pub _ctx: PhantomData<Ctx>,
}

impl<Ret, Ctx> DataField<Ret, Ctx> {
    /// h:41-:42 `DataField(const char* name_in, Ret (*get_in)(Context...))
    /// : name(name_in), get(get_in) { }` — the ctor face.
    pub fn new(name: &'static str, get: fn(&dyn DataEvent, &Flow) -> Ret) -> Self {
        Self {
            name,
            get,
            _ctx: PhantomData,
        }
    }
}

// ---------------------------------------------------------------------
// h:57-:68 — the six getter-typedef pairs.
// ---------------------------------------------------------------------

/// h:57 `using BufGetFn = const char* (*) (const DataEvent*, const Flow*);`
pub type BufGetFn = fn(&dyn DataEvent, &Flow) -> *const c_char;
/// h:58 `using BufField = DataField<const char*, const DataEvent*, const Flow*>;`
pub type BufField = DataField<*const c_char, ExtractorCtx>;
/// h:59 `using SipGetFn = const SfIp& (*) (const DataEvent*, const Flow*);`
/// — DEVIATION: the C reference return rides the SfIp value (see the
/// module DEVIATIONS; a tied reference return is not expressible in
/// the generic DataField template).
pub type SipGetFn = fn(&dyn DataEvent, &Flow) -> SfIp;
/// h:60 `using SipField = DataField<const SfIp&, const DataEvent*, const Flow*>;`
pub type SipField = DataField<SfIp, ExtractorCtx>;
/// h:61 `using NumGetFn = uint64_t (*) (const DataEvent*, const Flow*);`
pub type NumGetFn = fn(&dyn DataEvent, &Flow) -> u64;
/// h:62 `using NumField = DataField<uint64_t, const DataEvent*, const Flow*>;`
pub type NumField = DataField<u64, ExtractorCtx>;
/// h:63 `using DblGetFn = double (*) (const DataEvent*, const Flow*);`
pub type DblGetFn = fn(&dyn DataEvent, &Flow) -> f64;
/// h:64 `using DblField = DataField<double, const DataEvent*, const Flow*>;`
pub type DblField = DataField<f64, ExtractorCtx>;
/// h:65 `using NtsGetFn = struct timeval (*) (const DataEvent*, const Flow*);`
/// — the C `struct timeval` rides the landed TimeVal face
/// (file_api/file_lib.rs:181, the row-17o clock_defs.h seat).
pub type NtsGetFn = fn(&dyn DataEvent, &Flow) -> TimeVal;
/// h:66 `using NtsField = DataField<struct timeval, const DataEvent*, const Flow*>;`
pub type NtsField = DataField<TimeVal, ExtractorCtx>;
/// h:67 `using StrGetFn = std::pair<const char*, uint16_t> (*) (const DataEvent*, const Flow*);`
/// — the C `std::pair` rides the `(ptr, len)` tuple.
pub type StrGetFn = fn(&dyn DataEvent, &Flow) -> (*const c_char, u16);
/// h:68 `using StrField = DataField<std::pair<const char*, uint16_t>, const DataEvent*, const Flow*>;`
pub type StrField = DataField<(*const c_char, u16), ExtractorCtx>;

// ---------------------------------------------------------------------
// the thread_local seats: the hash ops (h:70-:73), the logger (cc:28),
// the current packet (the h:76-:77 seat).
// ---------------------------------------------------------------------

thread_local! {
    /// h:72 `static thread_local snort::FlowHashKeyOps flow_key_ops(0);`
    static FLOW_KEY_OPS: FlowHashKeyOps = FlowHashKeyOps::new(0);

    /// cc:28 `THREAD_LOCAL ExtractorLogger* ExtractorEvent::logger = nullptr;`
    /// — the raw-pointer seat, WIDENED to `*mut dyn ExtractorLoggerFace` (the
    /// ground seat is a base-class pointer that dynamically dispatches; the
    /// port's unit 6 made make_logger return a wide dyn seat). DEVIATION: the
    /// C's `static THREAD_LOCAL` rides a Rust `thread_local!` Cell; the wide
    /// seat needs non-const init (thin-null widening) because `Cell<*mut dyn>`
    /// is not const-constructible (E0271).
    static LOGGER: Cell<*mut dyn ExtractorLoggerFace> = Cell::new(null_logger_seat());

    /// the h:76-:77 packet seat: the C reads the DetectionEngine's
    /// current packet (the engine owner is NOT ported); the presence
    /// gate rides this seat (None == the C's nullptr).
    static CURRENT_PACKET: Cell<Option<*const Packet>> = const { Cell::new(None) };
}

/// h:70-:73 `static snort::FlowHashKeyOps& get_hash()` — the
/// thread_local seat reference face.
///
/// SAFETY: the thread_local seat lives for the whole thread; C's
/// `static thread_local` face returns a reference to the same stable
/// object, so the pointer escape mirrors the C posture (a reference
/// held past thread exit would dangle in BOTH languages).
pub fn get_hash() -> &'static FlowHashKeyOps {
    FLOW_KEY_OPS.with(|ops| unsafe { &*(ops as *const FlowHashKeyOps) })
}

/// h:76-:77 `static const snort::Packet* get_packet()` — the packet
/// presence seat (DEVIATIONS: the DetectionEngine gate rides this seat).
pub fn get_packet() -> Option<*const Packet> {
    CURRENT_PACKET.with(|c| c.get())
}

/// the seat writer for get_packet() — the C's writer is the
/// DetectionEngine (NOT ported), so the seat exposes the write face
/// for the later units + the twin.
pub fn set_current_packet(p: Option<*const Packet>) {
    CURRENT_PACKET.with(|c| c.set(p));
}

/// the wide-seat null: a null THIN pointer of any concrete impl widened to
/// the wide dyn seat (std::ptr::null_mut() fails E0271 on a wide seat).
fn null_logger_seat() -> *mut dyn ExtractorLoggerFace {
    let thin: *const crate::network_inspectors::extractor::extractor_logger::ExtractorLogger =
        std::ptr::null();
    thin as *const dyn ExtractorLoggerFace as *mut dyn ExtractorLoggerFace
}

/// cc:28 the logger seat reader (wide dyn seat).
pub fn get_logger() -> *mut dyn ExtractorLoggerFace {
    LOGGER.with(|c| c.get())
}

/// cc:28 the logger seat writer — tinit/tterm fill this.
pub fn set_logger(l: *mut dyn ExtractorLoggerFace) {
    LOGGER.with(|c| c.set(l));
}

// ---------------------------------------------------------------------
// h:99-:147 — the static getters.
// ---------------------------------------------------------------------

/// h:99-:109 `static struct timeval get_timestamp(const DataEvent*,
/// const Flow*)` — the packet timestamp face; the null-packet path
/// rides the landed packet clock (time/packet_time.rs:44
/// packet_gettimeofday). DEVIATION: a present packet with a null pkth
/// rides the same clock fallback (the C trusts pkth non-null).
pub fn get_timestamp(_event: &dyn DataEvent, _flow: &Flow) -> TimeVal {
    // h:101  const Packet* p = ExtractorEvent::get_packet();
    if let Some(p) = get_packet() {
        // h:103-:104  if (p != nullptr) return p->pkth->ts;
        let pkth: *const DAQ_PktHdr_t = unsafe { (*p).pkth };
        if !pkth.is_null() {
            let h = unsafe { *pkth };
            return TimeVal {
                tv_sec: h.ts_sec,
                tv_usec: h.ts_usec,
            };
        }
    }

    // h:106-:108  struct timeval timestamp; packet_gettimeofday(&timestamp);
    let mut timestamp = TimeVal {
        tv_sec: 0,
        tv_usec: 0,
    };
    packet_gettimeofday(&mut timestamp);
    timestamp
}

/// h:111-:112 `static const SfIp& get_ip_src(const DataEvent*, const
/// Flow* flow) { return flow->client_ip; }` — DEVIATION: the C
/// reference return rides the SfIp value (module DEVIATIONS).
pub fn get_ip_src(_event: &dyn DataEvent, flow: &Flow) -> SfIp {
    flow.client_ip
}

/// h:114-:115 `static const SfIp& get_ip_dst(const DataEvent*, const
/// Flow* flow) { return flow->server_ip; }` — value return (DEVIATION).
pub fn get_ip_dst(_event: &dyn DataEvent, flow: &Flow) -> SfIp {
    flow.server_ip
}

/// h:117-:118 `static uint64_t get_ip_src_port(const DataEvent*,
/// const Flow* flow) { return flow->client_port; }`
pub fn get_ip_src_port(_event: &dyn DataEvent, flow: &Flow) -> u64 {
    flow.client_port as u64
}

/// h:120-:121 `static uint64_t get_ip_dst_port(const DataEvent*,
/// const Flow* flow) { return flow->server_port; }`
pub fn get_ip_dst_port(_event: &dyn DataEvent, flow: &Flow) -> u64 {
    flow.server_port as u64
}

/// h:123-:130 `static uint64_t get_tenant_id(...)` — the ground's
/// `#ifdef DISABLE_TENANT_ID return 0; #else return flow->key->tenant_id;
/// #endif`: the port rides the `#else` branch (no DISABLE_TENANT_ID
/// cfg); the key rides by value (flow.rs:278 deviation note), so the
/// C's `->` deref folds to `.`.
pub fn get_tenant_id(_event: &dyn DataEvent, flow: &Flow) -> u64 {
    flow.key.tenant_id as u64
}

/// h:132-:140 `static uint64_t get_pkt_num(const DataEvent*, const
/// Flow*)` — the packet number face. DEVIATION: a present packet with
/// a null context rides 0 (the C trusts context non-null).
pub fn get_pkt_num(_event: &dyn DataEvent, _flow: &Flow) -> u64 {
    // h:134  const Packet* p = ExtractorEvent::get_packet();
    if let Some(p) = get_packet() {
        // h:136-:137  if (p != nullptr) return p->context->packet_number;
        let ctx: *mut IpsContext = unsafe { (*p).context };
        if !ctx.is_null() {
            return unsafe { (*ctx).packet_number };
        }
    }

    // h:139  return 0;
    0
}

/// h:142-:147 `static uint64_t get_uid(const DataEvent*, const Flow*
/// flow) { return flow->connection_id ? flow->connection_id :
/// get_hash().do_hash(reinterpret_cast<const unsigned char*>(flow->key),
/// 0); }` — the connection_id-or-hash fallback rides the key byte
/// seat (the landed do_hash hashes the hardener only; the
/// flow_key.rs:37-:42 deviation note covers the layout).
pub fn get_uid(_event: &dyn DataEvent, flow: &Flow) -> u64 {
    if flow.connection_id != 0 {
        flow.connection_id
    } else {
        let key_ptr: *const u8 = std::ptr::addr_of!(flow.key).cast::<u8>();
        get_hash().do_hash(key_ptr, 0) as u64
    }
}

// ---------------------------------------------------------------------
// cc:65-:85 — the three getter maps (const static tables; DEVIATIONS).
// ---------------------------------------------------------------------

/// cc:67-:70 `const std::map<std::string, NtsGetFn> nts_getters =
/// { {"ts", get_timestamp} };`
pub static NTS_GETTERS: [(&str, NtsGetFn); 1] = [("ts", get_timestamp)];

/// cc:72-:76 `const std::map<std::string, SipGetFn> sip_getters =
/// { {"id.orig_h", get_ip_src}, {"id.resp_h", get_ip_dst} };`
pub static SIP_GETTERS: [(&str, SipGetFn); 2] = [
    ("id.orig_h", get_ip_src),
    ("id.resp_h", get_ip_dst),
];

/// cc:78-:85 `const std::map<std::string, NumGetFn> num_getters =
/// { {"id.orig_p", ...}, {"id.resp_p", ...}, {"uid", ...},
/// {"pkt_num", ...}, {"tenant_id", ...} };`
pub static NUM_GETTERS: [(&str, NumGetFn); 5] = [
    ("id.orig_p", get_ip_src_port),
    ("id.resp_p", get_ip_dst_port),
    ("uid", get_uid),
    ("pkt_num", get_pkt_num),
    ("tenant_id", get_tenant_id),
];

// ---------------------------------------------------------------------
// h:48-:201 — the ExtractorEvent class (data-layer seats only).
// ---------------------------------------------------------------------

/// h:48 `class ExtractorEvent` — the extractor event data layer.
/// DEVIATION (RENAME): the prior stub's placeholder `Extractors`
/// rides the ground class name. The C protected faces (h:90-:200)
/// ride pub (the port has no protected; the getter maps + the twin
/// need them).
pub struct ExtractorEvent {
    /// h:186 `ServiceType service_type;`
    pub service_type: ServiceType,
    /// h:187 `bool pick_by_default;` — DEVIATION: the C ctor reads
    /// `i.get_default_filter()` off the Extractor inspector (h:180),
    /// which is NOT ported; the bool rides directly into the ctor.
    pub pick_by_default: bool,
    /// h:188 `uint32_t tenant_id;`
    pub tenant_id: u32,

    // h:191-:196 — the six field vectors (the get_field_names order
    // source).
    /// h:191 `std::vector<NtsField> nts_fields;`
    pub nts_fields: Vec<NtsField>,
    /// h:192 `std::vector<SipField> sip_fields;`
    pub sip_fields: Vec<SipField>,
    /// h:193 `std::vector<NumField> num_fields;`
    pub num_fields: Vec<NumField>,
    /// h:194 `std::vector<DblField> dbl_fields;`
    pub dbl_fields: Vec<DblField>,
    /// h:195 `std::vector<BufField> buf_fields;`
    pub buf_fields: Vec<BufField>,
    /// h:196 `std::vector<StrField> str_fields;`
    pub str_fields: Vec<StrField>,
}

impl ExtractorEvent {
    /// h:179-:180 `ExtractorEvent(ServiceType st, Extractor& i,
    /// uint32_t tid) : service_type(st), pick_by_default(i.get_default_filter()),
    /// tenant_id(tid), inspector(i) { }` — DEVIATIONS: the Extractor
    /// inspector face is NOT ported (the h:84 get_inspector + the
    /// h:189 inspector reference are deferred), so pick_by_default
    /// rides as a direct bool; the ground ctor is protected, the port
    /// face is pub.
    pub fn new(service_type: ServiceType, pick_by_default: bool, tenant_id: u32) -> Self {
        Self {
            service_type,
            pick_by_default,
            tenant_id,
            nts_fields: Vec::new(),
            sip_fields: Vec::new(),
            num_fields: Vec::new(),
            dbl_fields: Vec::new(),
            buf_fields: Vec::new(),
            str_fields: Vec::new(),
        }
    }

    /// h:81 `void tinit(ExtractorLogger*, const snort::Connector::ID*);`
    /// cc:30-:35 — the logger seat assignment. The ground's 2nd line
    /// `internal_tinit(service_id)` is a PURE VIRTUAL (h:182) dispatched to the
    /// 10 per-protocol Extractor subclasses; the port has NO ExtractorEvent
    /// subclasses yet (all 10 per-protocol files are stubs), so that line is a
    /// DOCUMENTED-DEFERRED seat (no valid Rust target until the subclasses land).
    /// The C's `const snort::Connector::ID*` rides `Option<&ConnectorId>`.
    pub fn tinit(&self, logger: *mut dyn ExtractorLoggerFace, _service_id: Option<&ConnectorId>) {
        // cc:32  logger = l;
        set_logger(logger);
        // cc:33  internal_tinit(service_id); — DEFERRED (pure virtual, no port
        // subclass target yet; see the unit doc).
    }

    /// h:82 `static void tterm();` — cc:37-:40 the logger null-out.
    pub fn tterm() {
        // cc:39  logger = nullptr;
        set_logger(null_logger_seat());
    }

    /// h:88 `static void handle(DataEvent&, Flow*) {}` — the empty
    /// static face (the C's nullable `Flow*` rides Option).
    pub fn handle(_event: &mut dyn DataEvent, _flow: Option<&mut Flow>) {}

    /// h:86 `virtual std::vector<const char*> get_field_names() const;`
    /// — the body rides extractors.cc:40-:63 (the nts/sip/num/buf/str/dbl
    /// push order verbatim). DEVIATION: the C's `const char*` names
    /// ride `&'static str` (the field names are string literals).
    pub fn get_field_names(&self) -> Vec<&'static str> {
        // cc:44  vector<const char*> res;
        let mut res: Vec<&'static str> = Vec::new();

        // cc:46-:47  for (auto& f : nts_fields) res.push_back(f.name);
        for f in &self.nts_fields {
            res.push(f.name);
        }

        // cc:49-:50  for (auto& f : sip_fields) res.push_back(f.name);
        for f in &self.sip_fields {
            res.push(f.name);
        }

        // cc:52-:53  for (auto& f : num_fields) res.push_back(f.name);
        for f in &self.num_fields {
            res.push(f.name);
        }

        // cc:55-:56  for (auto& f : buf_fields) res.push_back(f.name);
        for f in &self.buf_fields {
            res.push(f.name);
        }

        // cc:58-:59  for (auto& f : str_fields) res.push_back(f.name);
        for f in &self.str_fields {
            res.push(f.name);
        }

        // cc:61-:62  for (auto& f : dbl_fields) res.push_back(f.name);
        for f in &self.dbl_fields {
            res.push(f.name);
        }

        // cc:64  return res;
        res
    }

    /// h:203-:228 `bool ExtractorEvent::filter(Flow* flow)` (INLINE in
    /// the ground header) — the data-log filtering gate. The C's
    /// `std::bitset<64>` test/set faces ride manual bit ops on the u64
    /// data_log_filtering_state seat (flow.rs:382-:384); the C's null
    /// `Flow*` rides `None`.
    pub fn filter(&self, flow: Option<&mut Flow>) -> bool {
        // h:205-:206  if (!flow) return false;
        let Some(flow) = flow else {
            return false;
        };

        // h:208  auto& filter = flow->data_log_filtering_state;
        let state = &mut flow.data_log_filtering_state;

        // h:209  assert(filter.size() >= ServiceType::MAX); — the u64
        // seat is 64 bits; ServiceValue::Max = 11 (extractor_enums.rs:57).
        debug_assert!(u64::BITS >= ServiceValue::Max as u32);

        // h:211-:215  tid: the #else branch (no DISABLE_TENANT_ID
        // cfg); the key rides by value (flow.rs:278 deviation note).
        let tid = flow.key.tenant_id;

        // h:217-:219  // computed by external filter
        //             if (filter.test(ServiceType::ANY))
        //                 return filter.test(service_type) and tenant_id == tid;
        let any_mask = 1u64 << ServiceValue::Any as u64;
        if *state & any_mask != 0 {
            let svc_mask = 1u64 << self.service_type.value() as u64;
            return *state & svc_mask != 0 && self.tenant_id == tid;
        }

        // h:221-:222  if (!pick_by_default) return false;
        if !self.pick_by_default {
            return false;
        }

        // h:224-:225  // extractor sets targeted filtering
        //              filter.set(service_type);
        let svc_mask = 1u64 << self.service_type.value() as u64;
        *state |= svc_mask;

        // h:227  return filter.test(service_type) and tenant_id == tid;
        *state & svc_mask != 0 && self.tenant_id == tid
    }

    /// h:149-154 `template<typename T, class... Context> static void log(const
    /// T& fields, Context... context) { for (const auto& f : fields)
    /// logger->add_field(f.name, f.get(context...)); }` — iterate the six
    /// field vectors, dispatch each get-fn, emit via the logger seat.
    ///
    /// DEVIATIONS (brief Task 3):
    /// - the C's `const Flow&` rides &Flow; the logger seat is the wide dyn
    ///   face (get_logger(), extractors.rs:243); the C's `add_field` overload
    ///   resolution rides the per-type `add_field_*` faces.
    /// - ground's `open_record` rides handle() (extractor_dns.cc:203); the
    ///   port bundles it here because the port's log() iterates all six
    ///   vectors in ONE call (ground's handle calls log per-vector).
    /// - `close_record` (extractor_dns.cc:208 `logger->close_record(*log_id)`)
    ///   is DOCUMENTED-DEFERRED (brief Task 3b): ground's close_record takes a
    ///   `snort::Connector::ID` (the log_id seat, extractor_dns.cc:164/190)
    ///   and the port's ExtractorEvent has NO ConnectorId seat yet.
    /// - buf/str fields: the C `const char*` rides cstr_to_str (null guard ->
    ///   ""); the StrField overload's `strict` "" branch (h:162-164) is
    ///   deferred (no strict seat on the port).
    pub fn log(&self, event: &dyn DataEvent, flow: &Flow) {
        // h:150  auto logger = ...; the ground logger is a non-null seat set
        // by tinit (cc:32); the port's default seat is the null wide seat.
        let logger = get_logger();
        if logger.is_null() {
            return;
        }
        // SAFETY: get_logger() returns the thread_local wide seat; non-null here.
        let logger = unsafe { &mut *logger };
        // extractor_dns.cc:203  logger->open_record();
        logger.open_record();

        // h:151-152  for (const auto& f : fields) logger->add_field(f.name, f.get(context...));
        // — the six vectors in the get_field_names order source (cc:44-62).
        for f in &self.nts_fields {
            let v = (f.get)(event, flow);
            logger.add_field_timeval(f.name, v);
        }
        for f in &self.sip_fields {
            let v = (f.get)(event, flow);
            logger.add_field_sfip(f.name, &v);
        }
        for f in &self.num_fields {
            let v = (f.get)(event, flow);
            logger.add_field_u64(f.name, v);
        }
        for f in &self.dbl_fields {
            let v = (f.get)(event, flow);
            logger.add_field_f64(f.name, v);
        }
        // buf_fields: the C buf getter ends in .c_str() (extractor_dns.cc:82-145);
        // the port's BufField get returns *const c_char -> cstr_to_str.
        for f in &self.buf_fields {
            let p = (f.get)(event, flow);
            // SAFETY: p is null or a NUL-terminated C string (getter contract).
            let s = unsafe { cstr_to_str(p) };
            logger.add_field_str_len(f.name, s, s.len());
        }
        // str_fields: ground h:156-167 the StrField overload — emit only when
        // len > 0 (the `strict` "" branch is deferred: no strict seat).
        for f in &self.str_fields {
            let (p, l) = (f.get)(event, flow);
            if l > 0 {
                // SAFETY: p is null or a NUL-terminated C string (getter contract).
                let s = unsafe { cstr_to_str(p) };
                logger.add_field_str_len(f.name, s, l as usize);
            }
        }
        // Task 3b: close_record DEFERRED (extractor_dns.cc:208 needs the
        // Connector::ID seat, extractor_dns.cc:164 — not landed).
    }

    /// h:168-175 `template<class T, class U, class V> static bool append(T& cont,
    /// const U& map, const V& key) { auto it = map.find(key); if (it !=
    /// map.end()) cont.emplace_back(it->first.c_str(), it->second); return it !=
    /// map.end(); }` — the ctor's field-map population helper.
    ///
    /// DEVIATIONS: the C's `std::map.find` rides a linear scan of the port's
    /// const-static ordered table (the house precedent, extractors.rs:88-93);
    /// the C's `it->first.c_str()` (const char*) rides &'static str (the field
    /// names are string literals).
    pub fn append<Ret>(
        cont: &mut Vec<DataField<Ret, ExtractorCtx>>,
        map: &[(&'static str, fn(&dyn DataEvent, &Flow) -> Ret)],
        key: &str,
    ) -> bool {
        // h:170  auto it = map.find(key);
        match map.iter().find(|(k, _)| *k == key) {
            // h:171-172  cont.emplace_back(it->first.c_str(), it->second);
            Some(&(name, get)) => {
                cont.push(DataField::new(name, get));
                true
            }
            // h:173  return it != map.end();
            None => false,
        }
    }
}

/// Task 3 helper (brief :111-114): the C `const char*` -> &str read for the
/// buf/str field emission (the port's BufField/StrField get-fns return raw C
/// pointers). Null guard -> "" (ground's buf getters end in .c_str(), never
/// null; the port's bridge may return null — documented-deferred). House
/// precedent for the CStr read: framework/pig_pen.rs:66.
///
/// SAFETY: p must be null OR a valid NUL-terminated C string that outlives
/// 'a (the buf/str getter contract); the CStr::from_ptr read is guarded by
/// the null check. The explicit 'a rides the caller's pointer validity
/// (a raw pointer carries no lifetime — rustc cannot infer it; E0106).
unsafe fn cstr_to_str<'a>(p: *const c_char) -> &'a str {
    if p.is_null() {
        return "";
    }
    // SAFETY: p is non-null and NUL-terminated per the caller contract.
    match unsafe { std::ffi::CStr::from_ptr(p) }.to_str() {
        Ok(s) => s,
        Err(_) => "",
    }
}
