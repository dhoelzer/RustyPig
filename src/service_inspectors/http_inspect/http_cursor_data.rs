// http_cursor_data helpers — ported from
// service_inspectors/http_inspect/http_cursor_data.h (row 899).
// Ground: http_cursor_data.h 51 L (md5 b2840d1f9c70a9ce9203b685e21a148f),
// header-only (no .cc), @ fe29cbe7403a.
//
// C HttpCursorData is the per-flow HTTP cursor side-table: it subclasses
// CursorData (framework/cursor.h:40-56, landed alongside this seat) and carries
// the query/body param counters the HTTP cursor retry loop walks. It is the
// ONLY CursorData subclass in the ground tree.
//
// Faces (http_cursor_data.h):
//   :27     HttpCursorData() : CursorData(id) — the ctor binds the static id.
//   :29-30  init() — id = CursorData::create_cursor_data_id().
//   :32-33  clone() — new HttpCursorData(*this).
//   :35-38  retry() — query_index < num_query_params || body_index < num_body_params.
//   :40-43  the static id + the four counter fields.
//
// DEVIATIONS (documented in KNOWN DEVIATIONS.md row 899):
//  - C `static unsigned id` (a class static, zero-init until init()) becomes a
//    process-global AtomicU32 in this module (same single counter semantics).
//  - C `virtual CursorData* clone()` becomes a Rust Clone impl (the ground's
//    only use is the virtual clone; HttpCursorData is Copy-friendly).
//  - The base CursorData (cursor.h:40-56) rides framework/cursor.rs.

use crate::framework::cursor::CursorData;
use std::sync::atomic::{AtomicU32, Ordering};

/// C `static unsigned id` (http_cursor_data.h:40, zero-init http_api.cc:35).
/// A module-level static shared by init() (the setter) and new() (the getter) —
/// the C class static is ONE variable; a function-local `static` would be scoped
/// to that function and NOT be shared.
static CURSOR_DATA_ID: AtomicU32 = AtomicU32::new(0);

/// The C HttpCursorData class (http_cursor_data.h:25-44).
#[derive(Clone, Debug)]
pub struct HttpCursorData {
    // C `CursorData(id)` base — the static id.
    base: CursorData,
    // C members (:40-43).
    num_query_params: u32,
    num_body_params: u32,
    query_index: u32,
    body_index: u32,
}

impl HttpCursorData {
    /// C ctor `HttpCursorData() : CursorData(id)` (http_cursor_data.h:27).
    /// The C `id` is the static above (zero until init() runs).
    pub fn new() -> Self {
        let id = Self::current_id();
        HttpCursorData {
            base: CursorData::new(id),
            num_query_params: 0,
            num_body_params: 0,
            query_index: 0,
            body_index: 0,
        }
    }

    /// C `static void init() { id = CursorData::create_cursor_data_id(); }`
    /// (http_cursor_data.h:29-30). Hands out a fresh id from the base counter.
    pub fn init() {
        let id = CursorData::create_cursor_data_id();
        CURSOR_DATA_ID.store(id, Ordering::SeqCst);
    }

    /// The current static id (C `static unsigned id`, http_cursor_data.h:40).
    fn current_id() -> u32 {
        CURSOR_DATA_ID.load(Ordering::SeqCst)
    }

    /// C `HttpCursorData* clone()` (http_cursor_data.h:32-33) — new HttpCursorData(*this).
    pub fn clone_data(&self) -> HttpCursorData {
        self.clone()
    }

    /// C `bool retry()` (http_cursor_data.h:35-38):
    /// query_index < num_query_params || body_index < num_body_params.
    pub fn retry(&self) -> bool {
        self.query_index < self.num_query_params || self.body_index < self.num_body_params
    }

    /// The base CursorData id accessor (C get_id(), inherited).
    pub fn get_id(&self) -> u32 {
        self.base.get_id()
    }

    // -- field accessors (the C members are public, :40-43) --

    pub fn num_query_params(&self) -> u32 {
        self.num_query_params
    }
    pub fn set_num_query_params(&mut self, n: u32) {
        self.num_query_params = n;
    }
    pub fn num_body_params(&self) -> u32 {
        self.num_body_params
    }
    pub fn set_num_body_params(&mut self, n: u32) {
        self.num_body_params = n;
    }
    pub fn query_index(&self) -> u32 {
        self.query_index
    }
    pub fn set_query_index(&mut self, n: u32) {
        self.query_index = n;
    }
    pub fn body_index(&self) -> u32 {
        self.body_index
    }
    pub fn set_body_index(&mut self, n: u32) {
        self.body_index = n;
    }
}

impl Default for HttpCursorData {
    fn default() -> Self {
        Self::new()
    }
}