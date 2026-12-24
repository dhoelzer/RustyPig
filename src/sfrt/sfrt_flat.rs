//! U89-item-1 — port of snort3 `sfrt/sfrt_flat.h` (122 L / 4,840 B / md5
//! `89f6eb29a0feaf0ee6b70e0c8369ff06`) + `sfrt/sfrt_flat.cc` (464 L /
//! 14,040 B / md5 `7bd35b93a7244b2e8af4a536287960bc`).
//!
//! Ground: `/opt/data/snort3-src/src/sfrt/sfrt_flat.h` and
//! `/opt/data/snort3-src/src/sfrt/sfrt_flat.cc` (READ-ONLY).
//!
//! The flat routing table: offset-based segment memory (h:27-30 "When
//! allocating memory, it uses memory in the segment, and returns the offset")
//! abstracting the DIR-n-m method behind `table_flat_t`. The ground files
//! carry ZERO CppUTest TEST_CASEs (grep -c returns 0); the twin
//! tests/sfrt_flat_parity_test.rs MECHANICALLY RE-PARSES the ground text
//! (enum discriminants, typedefs, guards, constants, dir-header layouts)
//! and REPLAYS the cc behavior faces — never hand-computed
//! (TWIN-FROM-GROUND law).
//!
//! Cite-only seam: `sfrt/sfrt_flat_dir.{h,cc}` (DIR-n-m implementation,
//! 70 L / 597 L) is OUT OF SCOPE for this unit. The protected DIR-n-m
//! methods declared at h:94-:105 (`sfrt_dir_flat_new`,
//! `sfrt_dir_flat_lookup`, `sfrt_dir_flat_insert`, `sfrt_dir_flat_usage`)
//! ride the `DirBackend` trait seam below; the stub src/sfrt/sfrt_flat_dir.rs
//! is left as-is (cite-only). The sfrt_flat_dir.h STRUCT LAYOUTS the
//! in-scope cc:337-416 walk needs (DIR_Entry, dir_sub_table_flat_t,
//! dir_table_flat_t) ride private mirror seats here — the twin re-parses
//! them out of the ground sfrt_flat_dir.h text (cite-only: the stub module
//! is NOT extended).
//!
//! Deviations (ALL structurally forced):
//! (a) h:35-37 `typedef MEM_OFFSET INFO/FLAT_INDEX/TABLE_PTR` — C typedefs
//!     are nominal aliases; Rust `pub type` aliases are structural, so the
//!     port names each seat with its C name (`pub type INFO = MemOffset;`
//!     etc.) and the twin re-parses the three typedef lines.
//! (b) h:39-43 `enum SaveDest` — `#[repr(i32)]` Rust enum, C ordinals
//!     SAVE_TO_NEW = 0, SAVE_TO_CURRENT = 1 pinned verbatim (house
//!     enum-ordinal law). C variant names VERBATIM (naming-landmine law).
//! (c) h:45-46 `typedef int64_t (*updateEntryInfoFunc)(INFO* entryInfo,
//!     INFO newInfo, SaveDest saveDest, uint8_t* base, void* data);` —
//!     rides `pub type UpdateEntryInfoFunc` (a fn-pointer type). The C
//!     `INFO* entryInfo` seat is the data-table cell; the port passes
//!     `&mut INFO` (the cell lives in the data-mirror seat, deviation (h),
//!     so the callback's `entryInfo` and `base` parameters are disjoint
//!     borrows — the C passes BOTH as overlapping views of the segment;
//!     Rust forbids two overlapping mutable views, structurally forced).
//!     The C `uint8_t* base` seat is the segment base slice `&mut [u8]`
//!     (the segment memory is INTERNAL to RtTable — base_ptr field,
//!     h:119 — so the port passes the base slice; Miri-sound). `void* data`
//!     rides `*mut libc::c_void` verbatim (house libc posture).
//! (d) h:48-52 `struct tuple_flat_t { FLAT_INDEX index; int length; }` —
//!     `index` rides `FLAT_INDEX` (= u32) verbatim; C `int length` rides
//!     `libc::c_int` (host-true width).
//! (e) h:55-67 `struct table_flat_t` — C default member initializers
//!     (`num_ent = 0`, `max_size = 0`) ride `Default`; `ip_type` /
//!     `table_flat_type` / `mem_type` are C `char` -> `libc::c_char`
//!     (host-true; signed on x86-64 Linux, matching the ground's
//!     `char table_flat_type` parameter at cc:39 which receives the
//!     `types` enum values 0..2). `allocated` rides `u32` (cc:87 assigns
//!     `sizeof(...)` sums; cc:278 adds `static_cast<uint32_t>` values).
//! (f) h:70 `GENERIC sfrt_flat_dir8x_lookup(const snort::SfIp*,
//!     table_flat_t*)` — a FREE function. Modeled per deviation (b) of
//!     sfrt.rs: returns `Option<Generic>` (None = nullptr, the cc:415
//!     fall-through). The C reaches `base`/`data` through the table struct
//!     plus the RtTable's private segment (cc:341-344); a free function
//!     cannot reach RtTable internals, so the port passes the segment
//!     slice + the data-mirror seat explicitly (structurally forced).
//!     The DIR-n-m structs it walks (`dir_table_flat_t`,
//!     `dir_sub_table_flat_t`, `DIR_Entry` — sfrt_flat_dir.h:29-67) are
//!     OUT OF SCOPE; the port walks them over the SAME flat-segment
//!     offsets the ground uses, reading every field through safe
//!     bounds-checked byte reads (the C's reinterpret_cast legs would read
//!     garbage out of bounds; the port refuses — structurally forced).
//! (g) h:73-120 `struct RtTable` — the master table. Ground returns raw
//!     pointers (GENERIC/table_flat_t*); the port returns offsets/seats
//!     per the flat-segment design:
//!     - `sfrt_flat_lookup` (cc:154-200) returns `Option<Generic>` — the
//!       cc:197 `return &base[data[tuple.index]]` seat is the cell VALUE
//!       `data[tuple.index]` (Generic), None at cc:165/:170/:186/:192/:199.
//!     - `get_table` (h:82-83) returns a COPY of the typed table mirror
//!       (deviation (h)).
//!     - protected h:94-:105 DIR-n-m faces ride the `DirBackend` trait
//!       (cite-only seam, see above). The C variadic
//!       `sfrt_dir_flat_new(uint32_t mem_cap, int count, ...)` rides
//!       `counts: &[u32]` (the slice length IS the C `count` seat).
//!     - `segment_snort_alloc` (cc:426-437) / `segment_snort_calloc`
//!       (cc:448-464) / `segment_meminit` (h:85-90) / `segment_free`
//!       (h:108-109 no-op) / `segment_unusedmem` (h:111-112) /
//!       `segment_basePtr` (h:113-114) ride verbatim over the internal
//!       segment fields `base_ptr`/`unused_ptr`/`unused_mem` (h:116-119).
//! (h) The C `table` field is `table_flat_t*` pointing INTO the segment
//!     (cc:48 `reinterpret_cast<table_flat_t*>(&base[table_ptr])`), and
//!     `INFO* data` points into the segment too (cc:78/cc:195/cc:249).
//!     Rust cannot hold two overlapping mutable views of the segment
//!     (Stacked/Tree Borrows), so the port keeps the typed mirrors OUT of
//!     the byte segment: `table_seat: Option<table_flat_t>` mirrors the
//!     `table` pointer, `data_cells: Vec<INFO>` mirrors the `INFO* data`
//!     seat. The segment `Vec<u8>` keeps the OFFSET arithmetic (every
//!     `segment_snort_alloc`/`calloc` seat, the cc:78 data-region
//!     zero-fill, the cc:461 memset) and the dir8x walk structures; the
//!     mirrors keep the typed faces. `table.data` (the offset seat) is
//!     retained on the mirror for parity; the offset seat maps 1:1 to the
//!     data-mirror index space. All eight cc faces drive the mirrors; the
//!     twin replays cc behavior through the public faces.
//! (i) cc:31 `#define MINIMUM_TABLE_MEMORY (768 * 1024)` rides
//!     `pub const MINIMUM_TABLE_MEMORY: usize = 768 * 1024;`.
//! (j) cc:39 `void RtTable::sfrt_flat_new(char table_flat_type, char
//!     ip_type, long data_size, uint32_t mem_cap)` — C `long` rides
//!     `i64` (LP64 host-true); the cc:54-58 `SIZEOF_LONG_INT == 8` leg
//!     rides the 64-bit threshold `0x800000000000000` (the port targets
//!     LP64 only; the cc:57 `#else` leg 0x8000000 is dead on this target —
//!     cited in the twin). cc:66 `mem_cap *= 1024*1024` (MB->bytes) rides
//!     `u32` wrapping per the C `uint32_t` width (4096 MB wraps to 0 —
//!     the twin pins it). cc:69-76 the data_size_max clamp rides verbatim.
//!     cc:100-147 the DIR-n-m alloc switch: ONLY the live `case DIR_8x16`
//!     (cc:142-146) is ported, and it calls the OUT-OF-SCOPE
//!     `sfrt_dir_flat_new` — the port delegates to the `DirBackend` seam
//!     (`backend.dir_flat_new`); the `#if 0` block (cc:102-141) is disabled
//!     ground code (not ported). cc:149-150 `assert(table->rt);
//!     assert(table->rt6);` ride `assert!` on the backend-produced seats
//!     (the seam's null results trip them, matching the ground's
//!     assert-on-null semantics).
//! (k) cc:154-200 `sfrt_flat_lookup` — the cc:188 `sfrt_dir_flat_lookup`
//!     call rides the DirBackend seam (`backend.dir_flat_lookup`); every
//!     guard (cc:163-166 null ip, cc:168-171 null table, cc:185-186
//!     non-ip family, cc:190-193 index >= num_ent, cc:196-199 data[index]
//!     zero) rides verbatim. The cc:173-184 addr/numAddrDwords/rt legs use
//!     the landed SfIp faces: the C `get_ip4_ptr()[0]` u32 word is the
//!     LE-host u32 of ip8[12..16] == the port `get_ip6_ptr()[3]` (the v4
//!     address lives in the last 4 bytes, ::ffff:-mapped).
//! (l) cc:203-298 `sfrt_flat_insert` — every guard rides verbatim: cc:206-
//!     209 null cidr, cc:211-212 len == 0, cc:214-217 null table/data,
//!     cc:219-222 len > 128, cc:228-244 the ip-family legs (cc:230-232 the
//!     v4 `len < 96` -> RT_INSERT_FAILURE + `len -= 96` rebasing — NOTE
//!     the C mutates the `unsigned char len` PARAMETER, so the Rust port
//!     takes `len: u8` by value and mutates a local, verbatim), cc:246 the
//!     lookup leg rides the DirBackend seam, cc:252-267 the
//!     tuple.length != len / max_size / index allocation cascade, cc:269-
//!     276 the updateEntry call + MEM_ALLOC_FAILURE rollback, cc:278 the
//!     allocated bump, cc:282-283 the dir insert leg rides the seam,
//!     cc:287-295 the num_ent-- rollback on MEM_ALLOC_FAILURE.
//!     DEVIATION (ground quirk, reproduced VERBATIM): cc:246 looks up
//!     through `table->rt` for BOTH families (the v6 leg at cc:237-242
//!     sets `rt = table->rt6` but cc:246 passes `table->rt`); the port
//!     reproduces the quirk (lookup through table->rt, insert through the
//!     family-selected rt). The C's out-of-bounds `data[index]` legs are
//!     UB; the port refuses out-of-range cells (structurally forced).
//! (m) cc:300-314 `sfrt_flat_num_entries` and cc:316-332
//!     `sfrt_flat_usage` — ride verbatim; the cc:324/:328
//!     `sfrt_dir_flat_usage` legs ride the DirBackend seam.
//! (n) cc:337-416 `sfrt_flat_dir8x_lookup` — fully ported (self-contained
//!     walk over the flat segment; no sfrt_flat_dir.cc dependency beyond
//!     the dir header's struct layouts, re-pinned by the twin). The cc:351
//!     `ntohs(reinterpret_cast<const uint16_t*>(ip->get_ip4_ptr())[0])`
//!     leg rides the landed SfIp raw-byte view (ip8[12..14] big-endian u16
//!     == ntohs of the first network-order u16; the v4 address lives at
//!     ip8[12..16]). The C's `if (!entry[index].value || entry[index].length)`
//!     legs (cc:353 etc.) ride verbatim: value == 0 OR length != 0 is a
//!     TERMINAL node — a hit returns the data seat `data[entry.value]`
//!     when non-zero (cc:355-356), else nullptr (cc:358); value != 0 AND
//!     length == 0 DESCENDS (cc:360 etc.). NOTE the C quirk at cc:353/355:
//!     when `!entry[index].value` (value == 0) the guard passes and
//!     `data[0]` is read — the port reproduces it verbatim (the data
//!     array is zero-initialized at cc:78, so data[0] == 0 -> nullptr;
//!     the twin pins this).
//! (o) cc:426-437 `segment_snort_alloc` / cc:448-464 `segment_snort_calloc`
//!     — ride verbatim: alloc returns the CURRENT unused_ptr offset (0 on
//!     failure — NOTE offset 0 is BOTH the first valid allocation seat and
//!     the failure sentinel in the C; the port reproduces the sentinel
//!     verbatim and the twin pins the cc:430-431 `unused_mem < size`
//!     failure leg), calloc guards cc:453-454 (num/size == 0 -> 0), the
//!     cc:456-457 overflow guard (`num > SIZE_MAX / size`), and zero-fills
//!     cc:461. The C's `0 != current_ptr` guard at cc:460 means a
//!     SUCCESSFUL allocation AT OFFSET 0 skips the memset — the port
//!     reproduces the guard verbatim (the twin pins it).

#![allow(non_camel_case_types)] // ground-faithful C struct/typedef names preserved

use crate::sfip::sf_cidr::SfCidr;
use crate::sfip::sf_ip::SfIp;
use crate::sfrt::sfrt::{return_codes, types, Generic, MemOffset, Word};
use libc::c_void;

// ---------------------------------------------------------------------------
// h:35-37 typedef seats
// ---------------------------------------------------------------------------

/// h:35 `typedef MEM_OFFSET INFO; /* To be replaced with a pointer to a policy */`
/// (deviation (a)).
pub type INFO = MemOffset;
/// h:36 `typedef MEM_OFFSET FLAT_INDEX;` (deviation (a)).
pub type FLAT_INDEX = MemOffset;
/// h:37 `typedef MEM_OFFSET TABLE_PTR;` (deviation (a)).
pub type TABLE_PTR = MemOffset;

/// h:39-43 `enum SaveDest { SAVE_TO_NEW, SAVE_TO_CURRENT };` (deviation (b)).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveDest {
    SAVE_TO_NEW = 0,
    SAVE_TO_CURRENT = 1,
}

/// h:45-46 `typedef int64_t (*updateEntryInfoFunc)(INFO* entryInfo, INFO
/// newInfo, SaveDest saveDest, uint8_t* base, void* data);` (deviation (c),
/// REVISED per user-approved Path 1: the `base` seat now rides the full
/// DirSeg allocator context instead of a bare segment slice — the ground
/// callbacks call `table.segment_snort_calloc` which needs the allocator
/// bump pointer and remaining-bytes counter, not just the segment bytes).
/// The C `INFO* entryInfo` seat is the data-table cell the callback updates;
/// the port passes `&mut INFO`. The C `uint8_t* base` seat is the segment
/// base; the port passes `&mut DirSeg` (segment + allocator state).
/// `void* data` rides `*mut libc::c_void` verbatim.
pub type UpdateEntryInfoFunc = fn(
    entry_info: &mut INFO,
    new_info: INFO,
    save_dest: SaveDest,
    seg: &mut DirSeg<'_>,
    data: *mut c_void,
) -> i64;

// ---------------------------------------------------------------------------
// h:48-52 struct tuple_flat_t
// ---------------------------------------------------------------------------

/// h:48-52 `struct tuple_flat_t { FLAT_INDEX index; int length; };`
/// (deviation (d)).
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct tuple_flat_t {
    pub index: FLAT_INDEX,
    pub length: libc::c_int,
}

// ---------------------------------------------------------------------------
// h:55-67 struct table_flat_t
// ---------------------------------------------------------------------------

/// h:55-67 `struct table_flat_t` — the master table struct (deviation (e)).
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct table_flat_t {
    /// h:57 `unsigned num_ent = 0;` — Number of entries in the policy table
    pub num_ent: u32,
    /// h:58 `unsigned max_size = 0;` — Max size of policies array
    pub max_size: u32,
    /// h:59 `char ip_type;` — Only IPs of this family will be used
    pub ip_type: libc::c_char,
    /// h:60 `char table_flat_type;`
    pub table_flat_type: libc::c_char,
    /// h:61 `char mem_type;`
    pub mem_type: libc::c_char,
    /// h:62 `unsigned allocated;`
    pub allocated: u32,
    /// h:63 `INFO data;` — data table. Each IP points to an entry here
    /// (the segment OFFSET seat; the typed cells ride the data-mirror
    /// seat, deviation (h)).
    pub data: INFO,
    /// h:64 `TABLE_PTR rt;` — Actual "routing" table
    pub rt: TABLE_PTR,
    /// h:65 `TABLE_PTR rt6;` — Actual "routing" table
    pub rt6: TABLE_PTR,
    /// h:66 `TABLE_PTR list_info;` — List file information table (entry information)
    pub list_info: TABLE_PTR,
}

// ---------------------------------------------------------------------------
// U89-item-2: DIR-n-m segment context (the backend rides the RtTable
// segment; the context is a per-call borrow of the disjoint RtTable fields)
// ---------------------------------------------------------------------------

/// U89-item-2: the segment access context for DIR-n-m backend calls.
///
/// The ground DIR-n-m faces (sfrt_flat_dir.cc) are RtTable members that
/// reach the segment through `segment_basePtr()` (h:113) and allocate
/// through `segment_snort_alloc()` (h:107), which bump `unused_ptr`/
/// `unused_mem` (h:117-118). The port boxes the backend INTO RtTable, so
/// the backend cannot hold a reference to its owner; instead each backend
/// call receives a `DirSeg` — a borrowed context over the disjoint RtTable
/// fields `segment`/`unused_ptr`/`unused_mem`. This mirrors the C's direct
/// segment access without aliasing the whole RtTable (deviation (p),
/// structurally forced by the Box<dyn DirBackend> seam).
pub struct DirSeg<'a> {
    /// the segment bytes (C `base_ptr` seat, h:119; deviation (h): the
    /// port owns the segment as a `Vec<u8>`, all access rides this slice)
    pub segment: &'a mut [u8],
    /// C `unused_ptr` (h:117) — the allocator bump pointer
    pub unused_ptr: &'a mut MemOffset,
    /// C `unused_mem` (h:118) — the allocator remaining bytes
    pub unused_mem: &'a mut usize,
}

impl<'a> DirSeg<'a> {
    /// h:113-114 `void* segment_basePtr() const { return base_ptr; }` —
    /// the parity seat (deviation (h): the port NEVER dereferences a raw
    /// base pointer; observation rides the owned segment slice).
    #[allow(dead_code)]
    fn base_ptr_parity(&self) -> *mut c_void {
        // (raw-pointer cast is safe; the parity seat mirrors the C base_ptr)
        self.segment.as_ptr() as *mut c_void
    }

    /// h:107 / cc:426-437 `MEM_OFFSET segment_snort_alloc(size_t size)` —
    /// returns the CURRENT unused_ptr offset; 0 = failure (the C's dual-use
    /// sentinel: the first allocation of a fresh segment succeeds AT OFFSET
    /// 0 and returns 0, the failure sentinel — reproduced verbatim).
    pub fn segment_snort_alloc(&mut self, size: usize) -> MemOffset {
        // cc:428: MEM_OFFSET current_ptr = unused_ptr;
        let current_ptr = *self.unused_ptr;
        // cc:430-431: if (unused_mem < size) return 0;
        if *self.unused_mem < size {
            return 0;
        }
        // cc:433-434: unused_ptr += size; unused_mem -= size;
        *self.unused_ptr = current_ptr.wrapping_add(size as MemOffset);
        *self.unused_mem -= size;
        // cc:436: return current_ptr;
        current_ptr
    }

    /// h:108-109 `void segment_free(MEM_OFFSET) { }` — no-op (the C never
    /// reuses freed memory; cc:420-421 todo comment).
    pub fn segment_free(&mut self, _offset: MemOffset) {}
}

// ---------------------------------------------------------------------------
// DIR-n-m protected faces (h:94-:105) ride DirBackend
// ---------------------------------------------------------------------------

/// The seam for the protected DIR-n-m methods declared at
/// sfrt_flat.h:94-:105, implemented by the real DIR-n-m backend in
/// `sfrt/sfrt_flat_dir.rs` (ground sfrt/sfrt_flat_dir.cc, 597 L). A
/// caller-supplied backend drives the four faces the in-scope cc calls:
/// - h:94 `TABLE_PTR sfrt_dir_flat_new(uint32_t mem_cap, int count, ...)`
///   (cc:143-145 the DIR_8x16 leg; the C variadic dimension list rides
///   `counts: &[u32]` — the slice length IS the C `count` seat)
/// - h:95 `tuple_flat_t sfrt_dir_flat_lookup(const uint32_t* addr, int
///   numAddrDwords, TABLE_PTR table_ptr)` (cc:188, cc:246)
/// - h:96-97 `return_codes sfrt_dir_flat_insert(const uint32_t* addr, int
///   numAddrDwords, int len, word data_index, int behavior, TABLE_PTR,
///   updateEntryInfoFunc updateEntry, void* update_entry_info_data, INFO
///   *data)` (cc:282-283)
/// - h:98 `uint32_t sfrt_dir_flat_usage(TABLE_PTR) const` (cc:324, cc:328)
///
/// U89-item-2: the new/insert/usage faces carry a `DirSeg` segment context
/// (deviation (p)); the lookup face carries a read-only segment slice.
pub trait DirBackend {
    /// h:94 / cc:143-145: allocate the DIR-n-m table; returns the table
    /// seat (0 = failure, tripping the cc:149-150 asserts).
    fn dir_flat_new(&mut self, mem_cap: u32, counts: &[u32], seg: &mut DirSeg<'_>) -> TABLE_PTR;
    /// h:95 / cc:188, cc:246: walk the DIR-n-m table for `addr`.
    fn dir_flat_lookup(&mut self, addr: &[u32], num_addr_dwords: i32, table_ptr: TABLE_PTR, seg: &[u8]) -> tuple_flat_t;
    /// h:96-97 / cc:282-283: insert into the DIR-n-m table.
    #[allow(clippy::too_many_arguments)]
    fn dir_flat_insert(
        &mut self,
        addr: &[u32],
        num_addr_dwords: i32,
        len: libc::c_int,
        data_index: Word,
        behavior: i32,
        table_ptr: TABLE_PTR,
        update_entry: UpdateEntryInfoFunc,
        update_entry_info_data: *mut c_void,
        data: &mut [INFO],
        seg: &mut DirSeg<'_>,
    ) -> return_codes;
    /// h:98 / cc:324, cc:328: bytes used by the DIR-n-m table.
    fn dir_flat_usage(&self, table_ptr: TABLE_PTR, seg: &[u8]) -> u32;
}

// ---------------------------------------------------------------------------
// cc:337-416 dir8x walk seats (sfrt_flat_dir.h layouts, cite-only re-pin)
// ---------------------------------------------------------------------------

/// sfrt_flat_dir.h:29-33 `struct DIR_Entry { MEM_OFFSET value; uint8_t
/// length; };` — private walk seat for sfrt_flat_dir8x_lookup (the stub
/// module sfrt_flat_dir.rs is left as-is, cite-only; the cc:337-416 walk
/// needs the layout). Layout: value @ +0 (u32), length @ +4 (u8), stride
/// 8 (C alignment on x86-64) — the twin re-parses the ground field list.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct DIR_Entry {
    value: MemOffset,
    length: u8,
}

/// sfrt_flat_dir.h:39-49 `struct dir_sub_table_flat_t { int num_entries;
/// int width; int cur_num; ENTRIES_PTR entries; };` — private walk seat.
/// Layout: entries @ +12.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct dir_sub_table_flat_t {
    num_entries: libc::c_int,
    width: libc::c_int,
    cur_num: libc::c_int,
    entries: MemOffset,
}

/// sfrt_flat_dir.h:52-67 `struct dir_table_flat_t { int dimensions[20];
/// int dim_size; uint32_t mem_cap; int cur_num; uint32_t allocated;
/// SUB_TABLE_PTR sub_table; };` — private walk seat. Layout: sub_table
/// @ +96 (20*4 + 4 + 4 + 4 + 4 + 4).
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct dir_table_flat_t {
    dimensions: [libc::c_int; 20],
    dim_size: libc::c_int,
    mem_cap: u32,
    cur_num: libc::c_int,
    allocated: u32,
    sub_table: MemOffset,
}

// ---------------------------------------------------------------------------
// cc:31 constant
// ---------------------------------------------------------------------------

/// cc:31 `#define MINIMUM_TABLE_MEMORY (768 * 1024)` (deviation (i)).
pub const MINIMUM_TABLE_MEMORY: usize = 768 * 1024;

// ---------------------------------------------------------------------------
// safe segment field reads (the C reinterpret_cast legs -> bounds-checked
// byte reads; deviation (f): out-of-bounds legs refuse instead of reading
// garbage)
// ---------------------------------------------------------------------------

/// Read a u32 field at a byte offset of the segment (bounds-checked; the
/// C's `reinterpret_cast<T*>(&base[off])` legs become safe reads).
fn seg_read_u32(segment: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    if end > segment.len() {
        return None;
    }
    Some(u32::from_ne_bytes(segment[off..end].try_into().ok()?))
}

/// Read a u8 field at a byte offset of the segment (bounds-checked).
fn seg_read_u8(segment: &[u8], off: usize) -> Option<u8> {
    if off >= segment.len() {
        return None;
    }
    Some(segment[off])
}

/// sfrt_flat_dir.h:66 `SUB_TABLE_PTR sub_table` field offset of
/// dir_table_flat_t (+96).
const DIR_TABLE_SUB_TABLE_OFF: usize = std::mem::offset_of!(dir_table_flat_t, sub_table);
/// sfrt_flat_dir.h:48 `ENTRIES_PTR entries` field offset of
/// dir_sub_table_flat_t (+12).
const DIR_SUB_ENTRIES_OFF: usize = std::mem::offset_of!(dir_sub_table_flat_t, entries);
/// sfrt_flat_dir.h:31 `MEM_OFFSET value` field offset of DIR_Entry (+0).
const DIR_ENTRY_VALUE_OFF: usize = std::mem::offset_of!(DIR_Entry, value);
/// sfrt_flat_dir.h:32 `uint8_t length` field offset of DIR_Entry (+4).
const DIR_ENTRY_LENGTH_OFF: usize = std::mem::offset_of!(DIR_Entry, length);
/// DIR_Entry stride (C size with padding, 8 on x86-64).
const DIR_ENTRY_STRIDE: usize = std::mem::size_of::<DIR_Entry>();

/// The DIR-n-m terminal-node leg (cc:355-358 / cc:367-370 / cc:379-382 /
/// cc:391-394 / cc:407-410): `if (data[entry.value]) return
/// &base[data[entry.value]]; else return nullptr;` — the port returns the
/// seat `data[entry.value]` (deviation (f) of sfrt.rs: GENERIC is a
/// segment-offset seat). Out-of-range values refuse (the C reads garbage;
/// UB — structurally forced).
fn dir8x_terminal(data: &[INFO], value: MemOffset) -> Option<Generic> {
    data.get(value as usize).copied().filter(|&v| v != 0)
}

/// cc:348-349 / cc:399-400: `rt = &base[table->rt]`;
/// `subtable = &base[rt->sub_table]` — read the first sub-table's entries
/// offset through the dir table seat. Bounds-checked (deviation (f)).
fn dir8x_first_entries(segment: &[u8], table_ptr: TABLE_PTR) -> Option<MemOffset> {
    let sub_table = seg_read_u32(segment, table_ptr as usize + DIR_TABLE_SUB_TABLE_OFF)?;
    let sub_off = sub_table as usize;
    seg_read_u32(segment, sub_off + DIR_SUB_ENTRIES_OFF)
}

/// cc:352 etc.: `entry = &base[subtable->entries]` at `index` — read the
/// DIR_Entry (value @ +0, length @ +4) through the entries offset.
/// Bounds-checked (deviation (f)).
fn dir8x_entry(segment: &[u8], entries_off: MemOffset, index: usize) -> Option<(MemOffset, u8)> {
    let base = entries_off as usize;
    let value_off = base
        .checked_add(index.checked_mul(DIR_ENTRY_STRIDE)?)?
        .checked_add(DIR_ENTRY_VALUE_OFF)?;
    let length_off = base
        .checked_add(index.checked_mul(DIR_ENTRY_STRIDE)?)?
        .checked_add(DIR_ENTRY_LENGTH_OFF)?;
    let value = seg_read_u32(segment, value_off)?;
    let length = seg_read_u8(segment, length_off)?;
    Some((value, length))
}

/// cc:360 etc.: `subtable = &base[entry[index].value]` — descend: the
/// entry's value IS a dir_sub_table_flat_t offset; read its `entries`
/// field (+12). Bounds-checked (deviation (f)).
fn dir8x_descend(segment: &[u8], value: MemOffset) -> Option<MemOffset> {
    seg_read_u32(segment, value as usize + DIR_SUB_ENTRIES_OFF)
}

// ---------------------------------------------------------------------------
// h:70 / cc:337-416 sfrt_flat_dir8x_lookup (FREE function)
// ---------------------------------------------------------------------------

/// cc:337-416 `GENERIC sfrt_flat_dir8x_lookup(const SfIp* ip, table_flat_t*
/// table)` — the DIR_8x16 direct-index walk (deviation (f)). The C reaches
/// `base`/`data` through the table struct plus the RtTable's private
/// segment (cc:341-344); a free function cannot reach RtTable internals,
/// so the port passes the segment slice + the data-mirror seat explicitly
/// (structurally forced). Returns `Option<Generic>` (None = nullptr, the
/// cc:415 fall-through and the cc:358/370/382/394/410 terminal-null legs).
///
/// The C's `base = reinterpret_cast<uint8_t*>(table)` (cc:341) uses the
/// table address as the offset base; the port interprets all offsets as
/// segment-relative (the C's intent — the table is allocated within the
/// segment, cc:45-48). Every `reinterpret_cast` leg becomes a
/// bounds-checked byte read (deviation (f): out-of-bounds legs refuse
/// instead of reading garbage).
pub fn sfrt_flat_dir8x_lookup(
    ip: &SfIp,
    table: &table_flat_t,
    segment: &[u8],
    data: &[INFO],
) -> Option<Generic> {
    // cc:346-396: IPv4 leg (DIR_8x16: 16 + 8 + 4 + 4 bits)
    if ip.is_ip4() {
        // cc:348: rt = &base[table->rt]; cc:349: subtable = &base[rt->sub_table]
        let mut entries_off = match dir8x_first_entries(segment, table.rt) {
            Some(e) => e,
            None => return None,
        };

        // cc:350-351: index = ntohs(get_ip4_ptr()[0]) — first 16 bits of
        // the v4 address (network-order u16 at ip8[12..14])
        let index = u16::from_be_bytes([ip.ip8[12], ip.ip8[13]]) as usize;

        // cc:352-358: terminal or descend
        let (value, length) = match dir8x_entry(segment, entries_off, index) {
            Some(e) => e,
            None => return None,
        };
        if value == 0 || length != 0 {
            // cc:355-358: if (data[entry.value]) return &base[data[entry.value]];
            // else return nullptr;
            return dir8x_terminal(data, value);
        }
        // cc:360: subtable = &base[entry[index].value]
        entries_off = match dir8x_descend(segment, value) {
            Some(e) => e,
            None => return None,
        };

        // cc:362-371: 8 bits — index = get_ip4_ptr()[2] (3rd byte, ip8[14])
        let index = ip.ip8[14] as usize;
        let (value, length) = match dir8x_entry(segment, entries_off, index) {
            Some(e) => e,
            None => return None,
        };
        if value == 0 || length != 0 {
            return dir8x_terminal(data, value);
        }
        entries_off = match dir8x_descend(segment, value) {
            Some(e) => e,
            None => return None,
        };

        // cc:374-383: 4 bits — index = get_ip4_ptr()[3] >> 4 (high nibble)
        let index = (ip.ip8[15] >> 4) as usize;
        let (value, length) = match dir8x_entry(segment, entries_off, index) {
            Some(e) => e,
            None => return None,
        };
        if value == 0 || length != 0 {
            return dir8x_terminal(data, value);
        }
        entries_off = match dir8x_descend(segment, value) {
            Some(e) => e,
            None => return None,
        };

        // cc:386-395: 4 bits — index = get_ip4_ptr()[3] & 0xF (low nibble)
        let index = (ip.ip8[15] & 0xF) as usize;
        let (value, length) = match dir8x_entry(segment, entries_off, index) {
            Some(e) => e,
            None => return None,
        };
        if value == 0 || length != 0 {
            return dir8x_terminal(data, value);
        }
    } else if ip.is_ip6() {
        // cc:399: rt = &base[table->rt6]; cc:400: subtable = &base[rt->sub_table]
        let mut entries_off = match dir8x_first_entries(segment, table.rt6) {
            Some(e) => e,
            None => return None,
        };

        // cc:401-413: for each of 16 bytes
        for i in 0..16usize {
            // cc:403: index = get_ip6_ptr()[i] (byte i of the v6 address)
            let index = ip.ip8[i] as usize;
            // cc:404: entry = &base[subtable->entries]
            let (value, length) = match dir8x_entry(segment, entries_off, index) {
                Some(e) => e,
                None => return None,
            };
            // cc:405-410: terminal or descend
            if value == 0 || length != 0 {
                return dir8x_terminal(data, value);
            }
            // cc:412: subtable = &base[entry[index].value]
            entries_off = match dir8x_descend(segment, value) {
                Some(e) => e,
                None => return None,
            };
        }
    }
    // cc:415: return nullptr
    None
}

// ---------------------------------------------------------------------------
// h:73-120 struct RtTable + the eight cc implementations
// ---------------------------------------------------------------------------

/// h:73-120 `struct RtTable` — the master table (deviation (g)/(h)). The
/// segment memory is INTERNAL: `base_ptr`/`unused_ptr`/`unused_mem` (h:116-
/// 119). The C `table` pointer (points into the segment, cc:48) and the
/// C `INFO* data` seat (cc:78/cc:195/cc:249) ride the typed mirrors
/// `table_seat` + `data_cells` (deviation (h)); the segment `Vec<u8>`
/// keeps the offset arithmetic.
pub struct RtTable {
    /// the segment memory (C `base_ptr`, h:119 / cc:47)
    segment: Vec<u8>,
    /// the typed table mirror (C `table`, h:116; cc:48)
    table_seat: Option<table_flat_t>,
    /// the typed data-cell mirror (C `INFO* data`, cc:78/cc:195/cc:249;
    /// deviation (h))
    data_cells: Vec<INFO>,
    /// C `unused_ptr` (h:117)
    unused_ptr: MemOffset,
    /// C `unused_mem` (h:118; C `size_t`)
    unused_mem: usize,
    /// C `base_ptr` (h:119) — parity seat ONLY; the port NEVER dereferences
    /// it (all segment access rides the owned `segment` Vec; deviation (h)).
    base_ptr: *mut c_void,
    /// the DIR-n-m backend (cite-only seam, deviation (g))
    backend: Box<dyn DirBackend>,
}

impl RtTable {
    /// h:73-120 the ground constructs RtTable EMPTY (`table = nullptr`,
    /// `unused_ptr = 0`, `unused_mem = 0`, `base_ptr = nullptr`, h:116-119)
    /// and wires the segment through `segment_meminit` (h:85-90) from
    /// outside. The Rust landing mirrors that: `new` takes the cite-only
    /// DirBackend seam; the caller meminits the segment before use.
    pub fn new(backend: Box<dyn DirBackend>) -> Self {
        RtTable {
            segment: Vec::new(),
            table_seat: None,
            data_cells: Vec::new(),
            unused_ptr: 0,
            unused_mem: 0,
            base_ptr: std::ptr::null_mut(),
            backend,
        }
    }

    // -- h:75 / cc:39-151 sfrt_flat_new ----------------------------------

    /// cc:39-151 `void RtTable::sfrt_flat_new(char table_flat_type, char
    /// ip_type, long data_size, uint32_t mem_cap)` (deviation (j)).
    pub fn sfrt_flat_new(
        &mut self,
        table_flat_type: libc::c_char,
        ip_type: libc::c_char,
        data_size: i64,
        mem_cap: u32,
    ) {
        // cc:41-43: MEM_OFFSET table_ptr; uint8_t* base; long data_size_max = 1;
        let table_ptr: MemOffset;
        let mut data_size_max: i64 = 1;

        // cc:45: table_ptr = segment_snort_alloc(sizeof(table_flat_t));
        // (the C does NOT check this alloc's failure here — verbatim; the
        // data calloc guard at cc:80-85 is the checked leg)
        table_ptr = self.segment_snort_alloc(std::mem::size_of::<table_flat_t>());

        // cc:47-48: base = segment_basePtr(); table = &base[table_ptr];
        // (deviation (h): the typed mirror seat replaces the raw segment
        // pointer; the offset seat is consumed by the bump allocator)
        let _ = table_ptr;

        // cc:50-63: the data_size limit guard (SIZEOF_LONG_INT == 8 leg,
        // cc:55; the cc:57 #else leg is dead on LP64 — deviation (j)).
        if data_size >= 0x800000000000000 {
            // cc:60-62: segment_free(table_ptr); table = nullptr; return;
            self.segment_free(table_ptr);
            self.table_seat = None;
            return;
        }

        // cc:65-66: mem_cap is specified in megabytes, but internally uses
        // bytes. Convert. (C uint32_t width — wrapping per the C; 4096 MB
        // wraps to 0, the twin pins it.)
        let mem_cap: u32 = mem_cap.wrapping_mul(1024 * 1024);

        // cc:68-70: Maximum allowable number of stored entries based on
        // memcap. (C: `mem_cap` is now the wrapped u32 byte count; the
        // comparison rides the C width verbatim.)
        if (mem_cap as usize) > MINIMUM_TABLE_MEMORY {
            data_size_max = ((mem_cap as usize - MINIMUM_TABLE_MEMORY) / std::mem::size_of::<INFO>()) as i64;
        }

        // cc:72-76: Maximum allowable number of stored entries
        let max_size: u32 = if data_size < data_size_max {
            data_size as u32
        } else {
            data_size_max as u32
        };

        // cc:78: table->data = (INFO)segment_snort_calloc(sizeof(INFO) *
        // table->max_size, 1);  (deviation (h): the data region is
        // zero-filled in the segment AND mirrored by data_cells)
        let data_off = self.segment_snort_calloc(std::mem::size_of::<INFO>() * max_size as usize, 1);
        if data_off == 0 {
            // cc:80-85: if (!table->data) { segment_free(table_ptr);
            // table = nullptr; return; }
            self.segment_free(table_ptr);
            self.table_seat = None;
            return;
        }

        // cc:87-97: the table fields (the mirror; the C writes through the
        // segment pointer — deviation (h)).
        let mut t = table_flat_t::default();
        t.max_size = max_size;
        t.data = data_off;
        t.allocated = (std::mem::size_of::<table_flat_t>()
            + std::mem::size_of::<INFO>() * max_size as usize) as u32;
        t.ip_type = ip_type;
        t.table_flat_type = table_flat_type;
        // cc:92-94: This will point to the actual table lookup algorithm
        t.rt = 0;
        t.rt6 = 0;
        // cc:96-97: index 0 will be used for failed lookups, so set this to 1
        t.num_ent = 1;

        // cc:99-147: Allocate the user-specified DIR-n-m table. ONLY the
        // live case DIR_8x16 (cc:142-146) is ported; the #if 0 block
        // (cc:102-141) is disabled ground code (deviation (j)). The
        // sfrt_dir_flat_new calls ride the cite-only DirBackend seam
        // (deviation (g): the C variadic dimension list rides the slice).
        if table_flat_type as i32 == types::DIR_8x16 as i32 {
            // cc:143: table->rt = sfrt_dir_flat_new(mem_cap, 4, 16,8,4,4);
            // (U89-item-2: the real SfrtFlatDir backend rides the DirSeg
            // segment context — deviation (p))
            let mut dir_seg = DirSeg {
                segment: &mut self.segment,
                unused_ptr: &mut self.unused_ptr,
                unused_mem: &mut self.unused_mem,
            };
            t.rt = self.backend.dir_flat_new(mem_cap, &[16, 8, 4, 4], &mut dir_seg);
            // cc:144-145: table->rt6 = sfrt_dir_flat_new(mem_cap, 16,
            // 8,8,8,8,8,8,8,8,8,8,8,8,8,8,8,8);
            t.rt6 = self.backend.dir_flat_new(mem_cap, &[8; 16], &mut dir_seg);
        }

        // cc:149-150: assert(table->rt); assert(table->rt6);
        assert!(t.rt != 0, "assert(table->rt) — cc:149");
        assert!(t.rt6 != 0, "assert(table->rt6) — cc:150");

        // deviation (h): wire the data-cell mirror (the C's data region is
        // zero-filled by the cc:78 calloc; the mirror starts all-zero too)
        self.data_cells = vec![0; max_size as usize];
        self.table_seat = Some(t);
    }

    // -- h:76 / cc:154-200 sfrt_flat_lookup ------------------------------

    /// cc:154-200 `GENERIC RtTable::sfrt_flat_lookup(const SfIp* ip)`
    /// (deviation (k)). Returns `Option<Generic>` (None = nullptr).
    pub fn sfrt_flat_lookup(&mut self, ip: Option<&SfIp>) -> Option<Generic> {
        // cc:156-161 locals
        let addr: [u32; 4];
        let num_addr_dwords: i32;
        let rt: TABLE_PTR;

        // cc:163-166: if (!ip) return nullptr;
        let ip = match ip {
            Some(ip) => ip,
            None => return None,
        };

        // cc:168-171: if (!table) return nullptr;
        let (rt_v4, rt_v6, num_ent) = match self.table_seat.as_ref() {
            Some(t) => (t.rt, t.rt6, t.num_ent),
            None => return None,
        };

        // cc:173-186: the ip-family legs (deviation (k): the C
        // get_ip4_ptr()[0] u32 == the LE-host u32 of ip8[12..16] ==
        // get_ip6_ptr()[3])
        if ip.is_ip4() {
            addr = [ip.get_ip6_ptr()[3], 0, 0, 0];
            num_addr_dwords = 1;
            rt = rt_v4;
        } else if ip.is_ip6() {
            addr = ip.get_ip6_ptr();
            num_addr_dwords = 4;
            rt = rt_v6;
        } else {
            // cc:185-186: else return nullptr;
            return None;
        }

        // cc:188: tuple = sfrt_dir_flat_lookup(addr, numAddrDwords, rt);
        // (cite-only DirBackend seam)
        let tuple = self.backend.dir_flat_lookup(&addr, num_addr_dwords, rt, &self.segment);

        // cc:190-193: if (tuple.index >= table->num_ent) return nullptr;
        if tuple.index >= num_ent {
            return None;
        }

        // cc:194-199: base = segment_basePtr(); data =
        // &base[table->data]; if (data[tuple.index]) return
        // &base[data[tuple.index]]; else return nullptr;
        // (deviation (h): the data read rides the data-mirror seat)
        match self.data_cells.get(tuple.index as usize) {
            Some(&v) if v != 0 => Some(v),
            _ => None,
        }
    }

    // -- h:78-79 / cc:203-298 sfrt_flat_insert ---------------------------

    /// cc:203-298 `return_codes RtTable::sfrt_flat_insert(const SfCidr*
    /// cidr, unsigned char len, INFO ptr, int behavior, updateEntryInfoFunc
    /// updateEntry, void* update_entry_info_data)` (deviation (l)).
    #[allow(clippy::too_many_arguments)]
    pub fn sfrt_flat_insert(
        &mut self,
        cidr: Option<&SfCidr>,
        len: u8,
        ptr: INFO,
        behavior: i32,
        update_entry: UpdateEntryInfoFunc,
        update_entry_info_data: *mut c_void,
    ) -> return_codes {
        // cc:206-209: if (!cidr) return RT_INSERT_FAILURE;
        let cidr = match cidr {
            Some(c) => c,
            None => return return_codes::RT_INSERT_FAILURE,
        };

        // cc:211-212: if (len == 0) return RT_INSERT_FAILURE;
        if len == 0 {
            return return_codes::RT_INSERT_FAILURE;
        }

        // cc:214-217: if (!table || !table->data) return RT_INSERT_FAILURE;
        match self.table_seat.as_ref() {
            Some(t) if t.data != 0 => {}
            _ => return return_codes::RT_INSERT_FAILURE,
        }

        // cc:219-222: if (len > 128) return RT_INSERT_FAILURE;
        if len > 128 {
            return return_codes::RT_INSERT_FAILURE;
        }

        // cc:224: const SfIp* ip = cidr->get_addr();
        let ip = cidr.get_addr();

        // cc:225-244: the ip-family legs (the C mutates the len PARAMETER
        // at cc:232 — the port mutates the local by-value `len`, verbatim).
        let addr: [u32; 4];
        let num_addr_dwords: i32;
        let rt: TABLE_PTR;
        let mut len = len;
        if ip.is_ip4() {
            // cc:230-232: if (len < 96) return RT_INSERT_FAILURE; len -= 96;
            if (len as i32) < 96 {
                return return_codes::RT_INSERT_FAILURE;
            }
            len -= 96;
            addr = [ip.get_ip6_ptr()[3], 0, 0, 0];
            num_addr_dwords = 1;
            rt = self.table_seat.as_ref().expect("table seat").rt;
        } else if ip.is_ip6() {
            addr = ip.get_ip6_ptr();
            num_addr_dwords = 4;
            rt = self.table_seat.as_ref().expect("table seat").rt6;
        } else {
            // cc:243-244: else return RT_INSERT_FAILURE;
            return return_codes::RT_INSERT_FAILURE;
        }

        // cc:246: tuple_flat_t tuple = sfrt_dir_flat_lookup(addr,
        // numAddrDwords, table->rt);  (GROUND QUIRK reproduced verbatim:
        // table->rt for BOTH families — deviation (l))
        let tuple = self.backend.dir_flat_lookup(
            &addr,
            num_addr_dwords,
            self.table_seat.as_ref().expect("table seat").rt,
            &self.segment,
        );

        // cc:248-249: base = segment_basePtr(); data =
        // &base[table->data];  (deviation (h): the data cells ride the
        // data-mirror seat)
        let data_off = self.table_seat.as_ref().expect("table seat").data;
        let _ = data_off;

        // cc:251-267: the index allocation cascade
        let index: usize;
        if tuple.length != len as libc::c_int {
            // cc:252-263
            let (num_ent, max_size) = {
                let t = self.table_seat.as_ref().expect("table seat");
                (t.num_ent, t.max_size)
            };
            if num_ent >= max_size {
                // cc:254-257: return RT_POLICY_TABLE_EXCEEDED;
                return return_codes::RT_POLICY_TABLE_EXCEEDED;
            }
            // cc:259-262: index = num_ent; num_ent++; data[index] = 0;
            index = num_ent as usize;
            let t = self.table_seat.as_mut().expect("table seat");
            t.num_ent = num_ent.wrapping_add(1);
            match self.data_cells.get_mut(index) {
                Some(cell) => *cell = 0,
                // the C's data[index] out-of-range leg is UB; the port
                // refuses (deviation (l), structurally forced)
                None => return return_codes::RT_INSERT_FAILURE,
            }
        } else {
            // cc:264-267: index = tuple.index;
            index = tuple.index as usize;
        }

        // cc:269-276: int64_t bytesAllocated = updateEntry(&data[index],
        // ptr, SAVE_TO_CURRENT, base, update_entry_info_data);
        // if (bytesAllocated < 0) { if (tuple.length != len) num_ent--;
        // return MEM_ALLOC_FAILURE; }
        let cell = match self.data_cells.get_mut(index) {
            Some(cell) => cell,
            None => return return_codes::RT_INSERT_FAILURE,
        };
        let bytes_allocated = {
            let mut cb_seg = DirSeg {
                segment: &mut self.segment,
                unused_ptr: &mut self.unused_ptr,
                unused_mem: &mut self.unused_mem,
            };
            update_entry(
                cell,
                ptr,
                SaveDest::SAVE_TO_CURRENT,
                &mut cb_seg,
                update_entry_info_data,
            )
        };
        if bytes_allocated < 0 {
            // cc:271-276: rollback — num_ent-- only when the index was
            // newly allocated (tuple.length != len)
            if tuple.length != len as libc::c_int {
                let t = self.table_seat.as_mut().expect("table seat");
                t.num_ent = t.num_ent.wrapping_sub(1);
            }
            return return_codes::MEM_ALLOC_FAILURE;
        }

        // cc:278: table->allocated += static_cast<uint32_t>(bytesAllocated);
        {
            let t = self.table_seat.as_mut().expect("table seat");
            t.allocated = t.allocated.wrapping_add(bytes_allocated as u32);
        }

        // cc:280-283: return_codes res = sfrt_dir_flat_insert(addr,
        // numAddrDwords, len, index, behavior, rt, updateEntry,
        // update_entry_info_data, data);  (cite-only DirBackend seam;
        // deviation (g): the C INFO* data seat rides the data-mirror slice)
        // (U89-item-2: the real SfrtFlatDir backend rides the DirSeg
        // segment context — deviation (p))
        let mut dir_seg = DirSeg {
            segment: &mut self.segment,
            unused_ptr: &mut self.unused_ptr,
            unused_mem: &mut self.unused_mem,
        };
        let res = self.backend.dir_flat_insert(
            &addr,
            num_addr_dwords,
            len as libc::c_int,
            index as Word,
            behavior,
            rt,
            update_entry,
            update_entry_info_data,
            &mut self.data_cells,
            &mut dir_seg,
        );

        // cc:285-295: Check if we ran out of memory. If so, need to
        // decrement table->num_ent (the C comment at cc:289-293 explains
        // the unconditional decrement is safe).
        if res == return_codes::MEM_ALLOC_FAILURE {
            let t = self.table_seat.as_mut().expect("table seat");
            t.num_ent = t.num_ent.wrapping_sub(1);
        }

        // cc:297: return res;
        res
    }

    // -- h:81 / cc:300-314 sfrt_flat_num_entries -------------------------

    /// cc:300-314 `uint32_t RtTable::sfrt_flat_num_entries() const`
    /// (deviation (m)).
    pub fn sfrt_flat_num_entries(&self) -> u32 {
        // cc:302-305: if (!table) return 0;
        let t = match self.table_seat.as_ref() {
            Some(t) => t,
            None => return 0,
        };
        // cc:307-310: if (!table->rt || !table->allocated) return 0;
        if t.rt == 0 || t.allocated == 0 {
            return 0;
        }
        // cc:312-313: There is always a root node, so subtract 1 for it
        t.num_ent.wrapping_sub(1)
    }

    // -- h:80 / cc:316-332 sfrt_flat_usage -------------------------------

    /// cc:316-332 `uint32_t RtTable::sfrt_flat_usage() const` (deviation (m)).
    pub fn sfrt_flat_usage(&self) -> u32 {
        // cc:318-322: if (!table || !table->rt || !table->allocated) return 0;
        let (rt, rt6, allocated) = {
            let t = match self.table_seat.as_ref() {
                Some(t) => t,
            None => return 0,
            };
            if t.rt == 0 || t.allocated == 0 {
                return 0;
            }
            (t.rt, t.rt6, t.allocated)
        };

        // cc:324: usage = table->allocated + sfrt_dir_flat_usage(table->rt);
        let mut usage = allocated.wrapping_add(self.backend.dir_flat_usage(rt, &self.segment));

        // cc:326-329: if (table->rt6) usage += sfrt_dir_flat_usage(table->rt6);
        if rt6 != 0 {
            usage = usage.wrapping_add(self.backend.dir_flat_usage(rt6, &self.segment));
        }

        // cc:331: return usage;
        usage
    }

    // -- h:82-83 get_table -----------------------------------------------

    /// h:82-83 `table_flat_t* get_table() const { return table; }` — a COPY
    /// of the typed table mirror (deviation (h); the C returns the raw
    /// segment pointer, the port cannot hand out an overlapping view).
    pub fn get_table(&self) -> Option<table_flat_t> {
        self.table_seat
    }

    // -- h:85-90 segment_meminit -----------------------------------------

    /// h:85-90 `void segment_meminit(uint8_t* buff, size_t mem_cap)` —
    /// `base_ptr = buff; unused_ptr = 0; unused_mem = mem_cap;` (the C
    /// trusts mem_cap over buff's length — verbatim).
    pub fn segment_meminit(&mut self, buff: Vec<u8>, mem_cap: usize) {
        self.segment = buff;
        self.unused_ptr = 0;
        self.unused_mem = mem_cap;
        // h:87: base_ptr = buff; (parity seat; NEVER dereferenced —
        // deviation (h))
        self.base_ptr = self.segment.as_mut_ptr().cast::<c_void>();
    }

    // -- h:91 / cc:448-464 segment_snort_calloc --------------------------

    /// cc:448-464 `MEM_OFFSET RtTable::segment_snort_calloc(size_t num,
    /// size_t size)` (deviation (o)).
    pub fn segment_snort_calloc(&mut self, num: usize, size: usize) -> MemOffset {
        // cc:453-454: if ((0 == size)||(0 == num)) return 0;
        if size == 0 || num == 0 {
            return 0;
        }
        // cc:455-457: Check possible overflow: if (num > SIZE_MAX / size)
        // return 0;
        if num > usize::MAX / size {
            return 0;
        }
        // cc:458: total = num * size;
        let total = num * size;
        // cc:459: current_ptr = segment_snort_alloc(total);
        let current_ptr = self.segment_snort_alloc(total);
        // cc:460-461: if (0 != current_ptr) memset(base_ptr + current_ptr,
        // 0, total);  (GROUND QUIRK: a successful allocation AT OFFSET 0
        // skips the memset — reproduced verbatim, deviation (o))
        if current_ptr != 0 {
            let end = current_ptr as usize + total;
            if end <= self.segment.len() {
                self.segment[current_ptr as usize..end].fill(0);
            }
            // the C would memset out of the segment (UB); the port refuses
            // the out-of-bounds leg (deviation (o), structurally forced)
        }
        // cc:463: return current_ptr;
        current_ptr
    }

    // -- h:107 / cc:426-437 segment_snort_alloc --------------------------

    /// cc:426-437 `MEM_OFFSET RtTable::segment_snort_alloc(size_t size)`
    /// (deviation (o)). Returns the CURRENT unused_ptr offset; 0 = failure
    /// (the C's dual-use sentinel — NOTE the first allocation of a fresh
    /// segment succeeds AT OFFSET 0 and returns 0, the failure sentinel;
    /// the C has the same quirk, reproduced verbatim).
    pub fn segment_snort_alloc(&mut self, size: usize) -> MemOffset {
        // cc:428: MEM_OFFSET current_ptr = unused_ptr;
        let current_ptr = self.unused_ptr;
        // cc:430-431: if (unused_mem < size) return 0;
        if self.unused_mem < size {
            return 0;
        }
        // cc:433-434: unused_ptr += size; unused_mem -= size;
        self.unused_ptr = self.unused_ptr.wrapping_add(size as MemOffset);
        self.unused_mem -= size;
        // cc:436: return current_ptr;
        current_ptr
    }

    // -- h:108-109 segment_free (no-op) ----------------------------------

    /// h:108-109 `void segment_free(MEM_OFFSET) { }` — no-op (the C never
    /// reuses freed memory; cc:420-421 todo comment).
    pub fn segment_free(&mut self, _offset: MemOffset) {}

    // -- h:111-112 segment_unusedmem -------------------------------------

    /// h:111-112 `size_t segment_unusedmem() const { return unused_mem; }`
    pub fn segment_unusedmem(&self) -> usize {
        self.unused_mem
    }

    // -- h:113-114 segment_basePtr ---------------------------------------

    /// h:113-114 `void* segment_basePtr() const { return base_ptr; }` —
    /// the parity seat (deviation (h): the port NEVER dereferences it;
    /// observation rides `segment_view`).
    #[allow(non_snake_case)] // ground-faithful C method name, h:113
    pub fn segment_basePtr(&self) -> *mut c_void {
        self.base_ptr
    }

    // -- h:119 observation face (port-only) ------------------------------

    /// Port-only observation face (the C's caller owns the segment buffer
    /// and may read it; deviation (h)): the segment bytes.
    pub fn segment_view(&self) -> &[u8] {
        &self.segment
    }

    // -- port-only data-mirror readback (deviation (h)) -------------------

    /// Port-only readback face for the data-cell mirror (the C reads the
    /// data cells through the returned raw pointers; deviation (h)): the
    /// INFO cell at `index`, None when out of range.
    pub fn data_cell(&self, index: usize) -> Option<INFO> {
        self.data_cells.get(index).copied()
    }
}