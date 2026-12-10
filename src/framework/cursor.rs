// Port of the buffer/position core of snort3 framework/cursor.h.
//
// The C Cursor also carries Packet* wiring and a CursorData side-table
// used by the detection layer; those fields depend on subsystems not
// ported yet, so they are omitted (see KNOWN DEVIATIONS.md). The exact
// fields the BER layer and C tests touch are verbatim: name, buffer,
// buf_size (+ n), current_pos, delta, extensible, buf_id, file_pos.

#![allow(dead_code)]
// Explicit Default mirrors the C zero-initialization of every Cursor field.
// (newtype-deriving Default here would hide that intent.)
// clippy::derivable_impls suppressed deliberately.
#![allow(clippy::derivable_impls)]

#[derive(Clone)]
pub struct Cursor {
    name: String,
    buf: Vec<u8>,
    buf_size: usize,
    current_pos: usize,
    delta: usize,
    extensible: bool,
    buf_id: u64,
    file_pos: u32,
    re_eval: bool,
}

impl Default for Cursor {
    fn default() -> Self {
        Cursor {
            name: String::new(),
            buf: Vec::new(),
            buf_size: 0,
            current_pos: 0,
            delta: 0,
            extensible: false,
            buf_id: 0,
            file_pos: 0,
            re_eval: false,
        }
    }
}

// C stores raw pointers; the Rust port owns the bytes. ber needs the
// buffer address stable for a BerReader's lifetime, so callers borrow the
// Cursor itself (&Cursor) while using offsets, and BerReader::read takes
// a position (offset into the buffer), mirroring C's pointer argument.
impl Cursor {
    /// set(s, b, n, ext=false)
    pub fn set(&mut self, s: &str, b: &[u8], ext: bool) {
        let n = b.len();
        self.name = s.to_string();
        self.buf = b.to_vec();
        self.buf_size = n;
        self.current_pos = 0;
        self.delta = 0;
        self.extensible = ext && n > 0;
        self.buf_id = 0;
        self.re_eval = false;
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn is(&self, s: &str) -> bool {
        self.name == s
    }

    pub fn id(&self) -> u64 {
        self.buf_id
    }

    /// buffer() as an offset base (C: raw pointer)
    pub fn buffer(&self) -> &[u8] {
        &self.buf
    }

    pub fn size(&self) -> usize {
        self.buf_size
    }

    /// endo(): the next octet after the last (C: out-of-bounds pointer;
    /// represented as the one-past offset == buf_size)
    pub fn endo(&self) -> usize {
        self.buf_size
    }

    /// start(): current position offset
    pub fn start(&self) -> usize {
        self.current_pos
    }

    pub fn length(&self) -> usize {
        self.buf_size - self.current_pos
    }

    pub fn get_pos(&self) -> usize {
        self.current_pos
    }

    /// cc:141-:144 `bool add_pos(unsigned n) { current_pos += n;
    /// return !(current_pos > buf_size); }` — the bounds-checked advance.
    /// Landed with row 36 (ips_ber_data.cc :101 `c.add_pos(e.header_length)`);
    /// the Rust `+=` cannot overflow here because header_length is bounded by
    /// the buffer (read_uncapped only advances within end), and usize is 64-bit.
    pub fn add_pos(&mut self, n: usize) -> bool {
        self.current_pos += n;
        !(self.current_pos > self.buf_size)
    }

    pub fn get_delta(&self) -> usize {
        self.delta
    }

    pub fn set_pos(&mut self, p: usize) {
        self.current_pos = p;
        self.re_eval = false;
    }

    pub fn set_delta(&mut self, d: usize) {
        self.delta = d;
    }

    /// cursor.h :155-:158 `bool set_pos_file(unsigned n) { file_pos = n;
    /// return true; }` — the return is ignored at every ground call site;
    /// the Rust face keeps the `()` shape (deviation pinned in KNOWN
    /// DEVIATIONS.md, row 59).
    pub fn set_pos_file(&mut self, n: u32) {
        self.file_pos = n;
    }

    /// cursor.h :167-:170 `unsigned get_file_pos() const { return file_pos; }`
    pub fn get_file_pos(&self) -> u32 {
        self.file_pos
    }

    /// cursor.h :197-:198 `bool is_re_eval() const { return re_eval; }`
    pub fn is_re_eval(&self) -> bool {
        self.re_eval
    }

    /// cursor.h :200-:201 `void set_re_eval(bool val) { re_eval = val; }`
    pub fn set_re_eval(&mut self, val: bool) {
        self.re_eval = val;
    }
}

// ---------------------------------------------------------------------------
// CursorData (cursor.h:40-56) — the per-cursor side-table base. Landed with
// row 899 (http_cursor_data): HttpCursorData is the ONLY CursorData subclass
// in the ground tree.
//
// Deviations (documented in KNOWN DEVIATIONS.md row 899):
//  - C `static unsigned cursor_data_id` (cursor.cc:35, zero-init) becomes a
//    process-global AtomicU32 (the C single-threaded counter has no Rust
//    equivalent that is Send+Sync; AtomicU32 is the faithful counter).
//  - C `virtual CursorData* clone() = 0` becomes the Rust Clone bound on the
//    subclass (HttpCursorData derives Clone); the base is a plain struct.
//  - C `CursorData(unsigned u) : id(u)` becomes the inherent new().
// ---------------------------------------------------------------------------

use std::sync::atomic::{AtomicU32, Ordering};

/// The C CursorData base (cursor.h:40-56). The id is a monotonically-increasing
/// per-cursor-data-type id handed out by create_cursor_data_id().
#[derive(Clone, Debug)]
pub struct CursorData {
    id: u32,
}

impl CursorData {
    /// C ctor `CursorData(unsigned u) : id(u)` (cursor.h:43).
    pub fn new(id: u32) -> Self {
        CursorData { id }
    }

    /// C get_id() const (cursor.h:47-48).
    pub fn get_id(&self) -> u32 {
        self.id
    }

    /// C `static unsigned create_cursor_data_id() { return ++cursor_data_id; }`
    /// (cursor.h:50-51). The C static counter (cursor.cc:35, zero-init) is a
    /// process-global; the port uses an AtomicU32 (same monotonic semantics).
    pub fn create_cursor_data_id() -> u32 {
        static CURSOR_DATA_ID: AtomicU32 = AtomicU32::new(0);
        CURSOR_DATA_ID.fetch_add(1, Ordering::SeqCst) + 1
    }
}
