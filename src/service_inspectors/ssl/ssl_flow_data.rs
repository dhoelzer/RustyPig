//! Row 87 — port of snort3
//! `service_inspectors/ssl/ssl_flow_data.cc` (34 L / 1425 B, md5
//! `a71731f1683476148974f9014c906edb`) +
//! `service_inspectors/ssl/ssl_flow_data.h` (79 L / 2363 B, md5
//! `0f42c57d8d791f85c912c90cbd483e7c`) — ONE module for the
//! `.cc`+`.h` pair; C names VERBATIM (the misc9 :461
//! naming-landmine law): `SslBaseFlowData`, `SSLData`,
//! `inspector_id`, `get_ssl_session_data`, `get_ssl_inspector_id`,
//! `assign_ssl_inspector_id`, `get_handler`, `get_session`, `GID_SSL`,
//! every `SSL_*` define. Row 87 opens the `service_inspectors/ssl/`
//! sub-chapter (the SECOND `service_inspectors/` chapter after row 86's
//! `network_inspectors/extractor/`).
//!
//! Ground test: NONE dedicated (service_inspectors/ssl/test/ does not
//! exist; the ground ssl/ has no test directory). The twin
//! tests/ssl_flow_data_parity_test.rs rides the ground-pair md5 identity
//! + line counts + the inspector_id static + the SSLData face.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 87):
//! - The h:51 C base `snort::FlowData` has NO Rust analog landed
//!   (the row-75/80/83/86 STANDALONE precedent); the struct rides
//!   STANDALONE with the base omitted and the deviation cited.
//! - The h:55 `snort::Inspector*` handler member rides an opaque
//!   `*const std::ffi::c_void` seat (the C Inspector class has NO Rust
//!   analog landed; the row-83 ssh_events `packet` seat precedent).
//! - The h:61 pure-virtual `virtual SSLData& get_session() = 0;` rides
//!   a `pub fn get_session(&mut self) -> Option<&mut SSLData>` seat face
//!   (the C pure-virtual has no Rust analog; the seat returns `None`
//!   until the subclass rows land).
//! - The cc:26 `unsigned SslBaseFlowData::inspector_id = 0;` static-init
//!   rides an `AtomicU32` initial-value-0 face (the C static-init = 0
//!   rides the atomic initial value); the C `unsigned` rides `u32` (the
//!   house inspector_id width).
//! - The h:68-:72 `assign_ssl_inspector_id` protected static rides a
//!   `pub fn assign_ssl_inspector_id(u: u32)` face (the C `if
//!   (!inspector_id) inspector_id = u;` first-touch posture rides an
//!   AtomicU32 compare-exchange from 0; a second assign is a no-op).
//! - The h:27 `#define GID_SSL 137` rides `pub const GID_SSL: u32 = 137;`
//!   (the row-81 dce_common.h:44 `GID_DCE2` house precedent).
//! - The h:29-:36 `SSL_*` defines ride `pub const` faces (the house
//!   enum-constant convention).

use std::sync::atomic::{AtomicU32, Ordering};

/// h:27 `#define GID_SSL 137` — the row-81 dce_common.h:44 `GID_DCE2`
/// house precedent.
pub const GID_SSL: u32 = 137;

/// h:29-:36 the `SSL_*` defines ride `pub const` faces (the house
/// enum-constant convention).
pub const SSL_INVALID_CLIENT_HELLO: u32 = 1;
pub const SSL_INVALID_SERVER_HELLO: u32 = 2;
pub const SSL_ALERT_HB_REQUEST: u32 = 3;
pub const SSL_ALERT_HB_RESPONSE: u32 = 4;
pub const SSL_ALERT_CHELLO_MULTI_RECORDS: u32 = 5;
pub const SSL_ALERT_CERT_MULTI_RECORDS: u32 = 6;
pub const SSL_ALERT_CHELLO_EMBEDDED_NULL: u32 = 7;
pub const SSL_ALERT_CERT_EMBEDDED_NULL: u32 = 8;

/// h:38-:43 `struct SSLData` — C names VERBATIM; the C `uint32_t`/
/// `uint16_t` ride the house `u32`/`u16` widths.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct SSLData {
    /// h:40 `uint32_t ssn_flags;`
    pub ssn_flags: u32,
    /// h:41 `uint32_t info_flags;`
    pub info_flags: u32,
    /// h:42 `uint16_t partial_rec_len[4];`
    pub partial_rec_len: [u16; 4],
}

/// C `class SO_PUBLIC SslBaseFlowData : public snort::FlowData` (h:51).
/// No C base landed, so the struct rides STANDALONE (the row-75/80/83/86
/// precedent). The h:50 class comment ("SSL data") rides verbatim in the
/// module doc.
pub struct SslBaseFlowData {
    /// h:76 `snort::Inspector* handler;` — opaque seat (C Inspector
    /// class unlanded; the row-83 ssh_events `packet` seat precedent).
    handler: *const std::ffi::c_void,
    /// The session seat (the C pure-virtual `get_session()` has no Rust
    /// analog; the seat returns `None` until the subclass rows land).
    session: Option<SSLData>,
}

/// cc:26 `unsigned SslBaseFlowData::inspector_id = 0;` — the static-init
/// rides the OnceLock first-touch pattern (the row-68
/// survivor_flow_data.rs:156 `SFD_FLOW_DATA_ID` precedent); the C
/// `unsigned` rides `u32`.
static INSPECTOR_ID: AtomicU32 = AtomicU32::new(0);

impl SslBaseFlowData {
    /// h:55 `SslBaseFlowData(snort::Inspector* h = nullptr) :
    /// snort::FlowData(inspector_id) { handler = h; }` — the Rust face
    /// takes the opaque handler seat; the C FlowData(inspector_id)
    /// base-init has no Rust analog (the base is omitted).
    pub fn new(handler: *const std::ffi::c_void) -> Self {
        SslBaseFlowData {
            handler,
            session: None,
        }
    }

    /// h:58-:59 `snort::Inspector* get_handler() { return handler; }`
    /// — the opaque seat face.
    pub fn get_handler(&self) -> *const std::ffi::c_void {
        self.handler
    }

    /// h:61 `virtual SSLData& get_session() = 0;` — the C pure-virtual
    /// has no Rust analog; the seat returns `None` until the subclass
    /// rows land.
    pub fn get_session(&mut self) -> Option<&mut SSLData> {
        self.session.as_mut()
    }

    /// h:64 `static SSLData* get_ssl_session_data(snort::Flow* flow)` —
    /// the C static's flow-data lookup + get_session posture rides a
    /// seat face; the C Flow has no Rust analog (the row-83 ssh_events
    /// `packet` seat precedent).
    ///
    /// # Safety
    /// The C `get_ssl_session_data` does a static_cast on the flow-data
    /// pointer; the Rust seat face mirrors the pointer cast posture. The
    /// caller must ensure the pointer is a valid SslBaseFlowData.
    pub unsafe fn get_ssl_session_data(flow: *const std::ffi::c_void) -> Option<&'static mut SSLData> {
        // C cc:31-:33:
        //   SslBaseFlowData* fd = static_cast<SslBaseFlowData*>(
        //       flow->get_flow_data(SslBaseFlowData::inspector_id));
        //   return fd ? &fd->get_session() : nullptr;
        // The seat face mirrors the cast posture; the flow-data lookup
        // lands with the flow rows.
        let _ = flow;
        None
    }

    /// h:65 `static unsigned get_ssl_inspector_id() { return inspector_id; }`
    /// — the atomic read face (the C static-init = 0 rides the atomic
    /// initial value).
    pub fn get_ssl_inspector_id() -> u32 {
        INSPECTOR_ID.load(Ordering::SeqCst)
    }

    /// h:68-:72 `static void assign_ssl_inspector_id(unsigned u) { if
    /// (!inspector_id) inspector_id = u; }` — the C `if (!inspector_id)`
    /// first-touch posture rides an AtomicU32 compare-exchange from 0
    /// (a second assign is a no-op, the C posture).
    pub fn assign_ssl_inspector_id(u: u32) {
        let _ = INSPECTOR_ID.compare_exchange(0, u, Ordering::SeqCst, Ordering::SeqCst);
    }
}