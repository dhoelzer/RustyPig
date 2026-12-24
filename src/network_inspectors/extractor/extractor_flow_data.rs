//! Row 86 — port of snort3
//! `network_inspectors/extractor/extractor_flow_data.cc` (27 L /
//! 1210 B, md5 `5251f75c61b97466da38d0eb83932150`) +
//! `network_inspectors/extractor/extractor_flow_data.h` (58 L /
//! 1873 B, md5 `4f0dd0552bbaa59bfdece30b2934a75d`) — ONE module for
//! the `.cc`+`.h` pair; C names VERBATIM (the misc9 :461
//! naming-landmine law): `ExtractorFlowData`, `data_id`, `FLOW_DATA_SIZE_OF`,
//! `get<T>`, `ServiceType`, `flow`, `type`. Row 86 opens the
//! `network_inspectors/extractor/` sub-chapter (the SECOND `network_inspectors/`
//! landing after row 85's `appid/detector_plugins/`).
//!
//! Ground test: NONE dedicated (extractor/test/ carries only
//! extractor_benchmark.cc + extractor_rate_filter_benchmark.cc, NOT
//! ExtractorFlowData). The twin
//! tests/extractor_flow_data_parity_test.rs rides the ground-pair md5
//! identity + line counts + the flow-data id static + the size_of face.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 86):
//! - The h:28 C base `snort::FlowData` has NO Rust analog landed
//!   (the row-75/80/83 STANDALONE precedent); the struct rides
//!   STANDALONE with the base omitted and the deviation cited.
//! - The h:47 `const snort::Flow& flow;` reference member rides an
//!   opaque `*const std::ffi::c_void` seat (the C Flow has no Rust
//!   analog; the row-83 ssh_events `packet` seat precedent).
//! - The h:50-:51 `ServiceType type` protected field + h:54 private
//!   `const ServiceType type;` rode a LOCAL `ServiceType` seat struct
//!   at row 86 (the UNLANDED-HOME SEAT LAW); row 121 landed its
//!   canonical home extractor_enums.rs and the seat consolidated
//!   (the local shim removed).
//! - The cc:26 `const unsigned ExtractorFlowData::data_id =
//!   snort::FlowData::create_flow_data_id();` static-init rides the
//!   OnceLock first-touch pattern (the row-68 survivor_flow_data.rs:156
//!   `SFD_FLOW_DATA_ID` precedent); the C `unsigned` rides `u32` (the
//!   house create_flow_data_id width).
//! - The h:31 `FLOW_DATA_SIZE_OF(ExtractorFlowData)` macro
//!   (`size_t size_of() const override { return sizeof(C); }` at
//!   flow_data.h:85-86) rides a `pub fn size_of(&self) -> usize` face
//!   returning `std::mem::size_of::<ExtractorFlowData>()` (the C
//!   sizeof-of-subclass face).
//! - The h:34-:45 template `static T* get(snort::Flow* f)` rides a
//!   NON-generic `pub unsafe fn get(f: *const std::ffi::c_void) ->
//!   *mut ExtractorFlowData` seat face (the C template's
//!   reinterpret_cast + type_id check + free_flow_data posture; the
//!   generic T lands with the extractor subclass rows).

use std::sync::OnceLock;

use crate::flow::flow::Flow;
use crate::flow::flow_data::FlowData;

// Row 121: the C `ServiceType` class seat landed at its canonical home
// src/network_inspectors/extractor/extractor_enums.rs (row 121);
// the row-86 LOCAL placeholder shim was REMOVED and the face
// re-exported from the home (the UNLANDED-HOME SEAT LAW closure).
pub use super::extractor_enums::ServiceType;

/// C `class ExtractorFlowData : public snort::FlowData` (h:28). No C
/// base landed, so the struct rides STANDALONE (the row-75/80/83
/// precedent). The h:24-:27 comment ("extractor_flow_data.cc author
/// Cisco") rides verbatim in the module doc.
pub struct ExtractorFlowData {
    /// h:47 `const snort::Flow& flow;` — opaque seat (C Flow unlanded;
    /// the row-83 ssh_events `packet` seat precedent).
    pub flow: *const std::ffi::c_void,
    /// h:54 `const ServiceType type;` — the canonical ServiceType
    /// seat (extractor_enums.rs, row 121; the row-86 UNLANDED-HOME
    /// SEAT LAW placeholder is CLOSED).
    type_: ServiceType,
}

/// cc:26 `const unsigned ExtractorFlowData::data_id =
/// snort::FlowData::create_flow_data_id();` — the static-init rides the
/// OnceLock first-touch pattern (the row-68 survivor_flow_data.rs:156
/// `SFD_FLOW_DATA_ID` precedent); the C `unsigned` rides `u32`.
static EXTRACTOR_FLOW_DATA_ID: OnceLock<u32> = OnceLock::new();

/// cc:26 the data_id face: `*EXTRACTOR_FLOW_DATA_ID.get_or_init(...)`
/// — the C static-init order has no Rust analog -> OnceLock
/// first-touch; the OBSERVABLE face (first allocated id == 1) rides the
/// same counter-starts-at-0 law as the survivor_flow_data.rs:156 face.
pub fn get_data_id() -> u32 {
    *EXTRACTOR_FLOW_DATA_ID.get_or_init(crate::framework::survivor_flow_data::create_flow_data_id)
}

impl ExtractorFlowData {
    /// The C h:50-:51 protected ctor
    /// `ExtractorFlowData(const snort::Flow& flow, ServiceType type) :
    /// FlowData(data_id), flow(flow), type(type) {}` — the Rust face
    /// takes the opaque flow seat + the ServiceType seat.
    pub fn new(flow: *const std::ffi::c_void, type_: ServiceType) -> Self {
        ExtractorFlowData { flow, type_ }
    }

    /// h:31 `FLOW_DATA_SIZE_OF(ExtractorFlowData)` — the C macro
    /// (`size_t size_of() const override { return sizeof(C); }` at
    /// flow_data.h:85-86) rides a `pub fn size_of(&self) -> usize` face
    /// returning `std::mem::size_of::<ExtractorFlowData>()`.
    pub fn size_of(&self) -> usize {
        std::mem::size_of::<ExtractorFlowData>()
    }

    /// h:54 `const ServiceType type;` — the accessor face (the C
    /// member is read by the subclass `get` type_id check at h:39).
    pub fn get_type(&self) -> ServiceType {
        self.type_
    }

    /// h:34-:45 template `static T* get(snort::Flow* f)` — the C
    /// template's reinterpret_cast + type_id check + free_flow_data
    /// posture rides a NON-generic seat face; the generic T lands with
    /// the extractor subclass rows.
    ///
    /// # Safety
    /// The C `get` does a reinterpret_cast on the flow-data pointer;
    /// the Rust seat face mirrors the pointer cast posture. The caller
    /// must ensure the pointer is a valid ExtractorFlowData.
    pub unsafe fn get(f: *const std::ffi::c_void) -> *mut ExtractorFlowData {
        // C h:37 `auto fd = reinterpret_cast<ExtractorFlowData*>(f->get_flow_data(data_id));`
        // C h:39-:40 `if (fd and T::type_id == fd->type) return reinterpret_cast<T*>(fd);`
        // C h:42-:44 `f->free_flow_data(data_id); return nullptr;`
        // The seat face mirrors the cast posture; the type_id check +
        // free_flow_data land with the subclass rows.
        f as *mut ExtractorFlowData
    }
}

/// ground extractor_flow_data.h:34-44 `template<typename T> static T* get(Flow* f)`:
/// get_flow_data(data_id) -> cast to ExtractorFlowData* -> if present AND
/// T::type_id == fd->type, return the cast; else free_flow_data(data_id) + null.
/// Rust has no template; the type_id rides an associated const on T.
/// # Safety
/// The caller must ensure `f` is a valid Flow whose flow-data slot is either
/// empty or a valid ExtractorFlowData subclass (the C reinterpret_cast posture).
pub unsafe fn get_extractor_flow_data<T: HasServiceType>(f: &mut Flow) -> *mut T {
    let base = f.get_flow_data(get_data_id()) as *mut ExtractorFlowData;
    if !base.is_null() && T::service_type() == (*base).get_type() {
        // base-at-offset-0: T's first field is the ExtractorFlowData base
        // (the C++ inheritance layout), so the prefix cast is the C idiom.
        return base as *mut T;
    }
    // ground h:42 `f->free_flow_data(data_id);` on mismatch/absent.
    if !base.is_null() {
        f.free_flow_data_by_id(get_data_id());
    }
    std::ptr::null_mut()
}

/// The type_id face the get<T> check reads (ground `T::type_id`, a static
/// constexpr ServiceType on the subclass). NOTE: the ground constexpr rides
/// an associated fn (NOT an associated const): ServiceType's constructor
/// `from_value` is not `const` (extractor_enums.rs:68) and the field `v` is
/// private (:37), so no const-evaluable face exists on the landed seat;
/// the fn ride preserves the ground semantics exactly.
pub trait HasServiceType {
    fn service_type() -> ServiceType;
}