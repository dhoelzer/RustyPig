//! U89-item-2: the DIR-n-m backend (ground sfrt/sfrt_flat_dir.cc, 597 L,
//! md5 78ce22edc97d26336f57422d767269a0; sfrt/sfrt_flat_dir.h, 70 L,
//! md5 12539623f8d6e479ce8802d34eacdab2).
//!
//! The eight ground implementations (RtTable members in the C; free
//! functions over the segment seat here, deviation (p)):
//!   - `_sub_table_flat_new`   cc:44-109  (cap guard cc:56-62)
//!   - `sfrt_dir_flat_new`     cc:112-159 (variadic count...; the C
//!                          variadic dimension list rides `counts: &[u32]`
//!                          — the slice length IS the C `count` seat,
//!                          deviation (g))
//!   - `_dir_update_info`      cc:264-330 (the SAVE_TO_NEW leg cc:303-312
//!                          is NESTED inside `if (entry[index].value)`;
//!                          the value/length writes cc:314-315 are
//!                          unconditional within the outer else-if)
//!   - `_dir_sub_insert`       cc:340-452 (ARCH_WIDTH 64 shift cc:368-369;
//!                          the cc:385-398 `#if 0` RT_FAVOR_TIME /
//!                          RT_FAVOR_SPECIFIC legs are disabled ground
//!                          code and NOT ported)
//!   - `sfrt_dir_flat_insert`  cc:455-505 (the ntohl cascade cc:476-500)
//!   - `_dir_sub_flat_lookup`  cc:509-551
//!   - `sfrt_dir_flat_lookup`  cc:554-584
//!   - `sfrt_dir_flat_usage`   cc:586-597
//!
//! These implement the `DirBackend` trait faces declared in
//! sfrt/sfrt_flat.rs (U89-item-2: the new/insert faces carry a `DirSeg`
//! segment context; the lookup/usage faces carry a read-only segment
//! slice — deviation (p)).
//!
//! DEVIATIONS (all structurally forced by the Box<dyn DirBackend> seam /
//! the owned-Vec segment seat; each is cited at its code site):
//!   (a) cc:31-35 `ARCH_WIDTH` — the `SIZEOF_UNSIGNED_LONG_INT == 8` leg
//!       (cc:32, 64) is live on the LP64 host; the cc:34 `#else` 32 leg
//!       is dead. The C shift `local_index >> (ARCH_WIDTH - width)` with
//!       a `uint32_t local_index` (cc:350/cc:518) and ARCH_WIDTH 64 is UB
//!       in C; on x86-64 it compiles to `shr %cl`, which masks the count
//!       by 31. The port reproduces it with `wrapping_shr` (count masked
//!       by 31 — the host-true behavior).
//!   (b) The C `reinterpret_cast<T*>(&base[off])` legs become bounds-
//!       checked byte reads/writes over the owned segment slice (the
//!       deviation (f) precedent of sfrt_flat.rs): out-of-range legs
//!       refuse (reads yield the null seat 0, writes are skipped) instead
//!       of reading/writing garbage. Structurally unreachable in
//!       well-formed use (the bump allocator only seats inside the
//!       segment), reproduced for totality.
//!   (c) The C variadic `sfrt_dir_flat_new(mem_cap, count, ...)` rides
//!       `counts: &[u32]`; the slice length IS the C `count` seat
//!       (deviation (g) of sfrt_flat.rs). Dimensions beyond index 19 are
//!       refused (the C `dimensions[20]` write would be UB).
//!   (d) `ntohl(addr[i])` (cc:476-500, cc:579) — the port's address words
//!       arrive as `u32::from_le_bytes` views of the raw network-order
//!       bytes (sfrt_flat.rs `get_ip6_ptr`), so on the LE host
//!       `ntohl(w) == w.swap_bytes()`; the backend applies `swap_bytes`
//!       to reproduce the C conversion verbatim.
//!   (e) cc:466-467 `if (!base) return DIR_INSERT_FAILURE;` — structurally
//!       unreachable in the port (the segment is a Vec seat, its pointer
//!       is never null); the leg is documented, not carried.
//!   (f) `IPLOOKUP` (cc:37-41) — the C `const uint32_t* addr` pointer
//!       becomes an owned `[u32; 4]` array (the C's `iplu.addr = h_addr`
//!       points at a local; only `bits` mutates through the recursion,
//!       cc:445/cc:549 — the port mirrors that with `&mut Iplu`).

#![allow(non_camel_case_types)]

use crate::sfrt::sfrt::{return_codes, Word, RT_FAVOR_ALL};
use crate::sfrt::sfrt_flat::{tuple_flat_t, DirBackend, DirSeg, INFO, SaveDest, UpdateEntryInfoFunc};
use libc::{c_int, c_void};

// ---------------------------------------------------------------------------
// cc:31-35 ARCH_WIDTH
// ---------------------------------------------------------------------------

/// cc:32 `#define ARCH_WIDTH 64` (the `SIZEOF_UNSIGNED_LONG_INT == 8`
/// leg — LP64 host-true; the cc:34 `#else` 32 leg is dead, deviation (a)).
const ARCH_WIDTH: u32 = 64;

// ---------------------------------------------------------------------------
// cc:37-41 IPLOOKUP (deviation (f))
// ---------------------------------------------------------------------------

/// cc:37-41 `struct IPLOOKUP { const uint32_t* addr; int bits; };` — the
/// addr pointer becomes an owned array (deviation (f)); the C's recursion
/// mutates only `bits` (cc:445/cc:549).
struct Iplu {
    addr: [u32; 4],
    bits: c_int,
}

// ---------------------------------------------------------------------------
// sfrt_flat_dir.h layout seats (local mirrors — the backend is
// self-contained; the offsets are pinned by const asserts below against
// the C x86-64 layout the twin re-parses from the ground header)
// ---------------------------------------------------------------------------

/// sfrt_flat_dir.h:29-33 `struct DIR_Entry { MEM_OFFSET value; uint8_t
/// length; };` — local seat. C layout: value @ +0 (u32), length @ +4
/// (u8), stride 8 (alignment padding on x86-64).
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct DirEntry {
    value: u32,
    length: u8,
}

/// sfrt_flat_dir.h:39-49 `struct dir_sub_table_flat_t { int num_entries;
/// int width; int cur_num; ENTRIES_PTR entries; };` — local seat.
/// C layout: num_entries @ +0, width @ +4, cur_num @ +8, entries @ +12.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct DirSubTableFlat {
    num_entries: c_int,
    width: c_int,
    cur_num: c_int,
    entries: u32,
}

/// sfrt_flat_dir.h:52-67 `struct dir_table_flat_t { int dimensions[20];
/// int dim_size; uint32_t mem_cap; int cur_num; uint32_t allocated;
/// SUB_TABLE_PTR sub_table; };` — local seat. C layout: dimensions[20]
/// @ +0..80, dim_size @ +80, mem_cap @ +84, cur_num @ +88, allocated
/// @ +92, sub_table @ +96; size 100.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct DirTableFlat {
    dimensions: [c_int; 20],
    dim_size: c_int,
    mem_cap: u32,
    cur_num: c_int,
    allocated: u32,
    sub_table: u32,
}

// The C sizeof facts the cc:56-62 cap guard / cc:104 / cc:156 arithmetic
// ride (pinned at compile time against the seat layouts above).
const _: () = assert!(std::mem::size_of::<DirEntry>() == 8);
const _: () = assert!(std::mem::size_of::<DirSubTableFlat>() == 16);
const _: () = assert!(std::mem::size_of::<DirTableFlat>() == 100);

/// cc:57 `sizeof(dir_sub_table_flat_t)` (16).
const SIZE_SUB: usize = std::mem::size_of::<DirSubTableFlat>();
/// cc:58 `sizeof(DIR_Entry)` (8).
const SIZE_ENTRY: usize = std::mem::size_of::<DirEntry>();
/// cc:120/cc:156 `sizeof(dir_table_flat_t)` (100).
const SIZE_TABLE: usize = std::mem::size_of::<DirTableFlat>();
/// cc:156 `sizeof(int)` (4).
const SIZE_INT: usize = std::mem::size_of::<c_int>();

/// sfrt_flat_dir.h:31 `MEM_OFFSET value` offset of DIR_Entry (+0).
const DIR_ENTRY_VALUE_OFF: usize = std::mem::offset_of!(DirEntry, value);
/// sfrt_flat_dir.h:32 `uint8_t length` offset of DIR_Entry (+4).
const DIR_ENTRY_LENGTH_OFF: usize = std::mem::offset_of!(DirEntry, length);
/// DIR_Entry stride (C size with padding, 8 on x86-64).
const DIR_ENTRY_STRIDE: usize = SIZE_ENTRY;

/// sfrt_flat_dir.h:41 `int num_entries` offset of dir_sub_table_flat_t (+0).
const DIR_SUB_NUM_ENTRIES_OFF: usize = std::mem::offset_of!(DirSubTableFlat, num_entries);
/// sfrt_flat_dir.h:42 `int width` offset (+4).
const DIR_SUB_WIDTH_OFF: usize = std::mem::offset_of!(DirSubTableFlat, width);
/// sfrt_flat_dir.h:46 `int cur_num` offset (+8).
const DIR_SUB_CUR_NUM_OFF: usize = std::mem::offset_of!(DirSubTableFlat, cur_num);
/// sfrt_flat_dir.h:48 `ENTRIES_PTR entries` offset (+12).
const DIR_SUB_ENTRIES_OFF: usize = std::mem::offset_of!(DirSubTableFlat, entries);

/// sfrt_flat_dir.h:54 `int dimensions[20]` offset of dir_table_flat_t (+0).
const DIR_TABLE_DIMENSIONS_OFF: usize = std::mem::offset_of!(DirTableFlat, dimensions);
/// sfrt_flat_dir.h:57 `int dim_size` offset (+80).
const DIR_TABLE_DIM_SIZE_OFF: usize = std::mem::offset_of!(DirTableFlat, dim_size);
/// sfrt_flat_dir.h:59 `uint32_t mem_cap` offset (+84).
const DIR_TABLE_MEM_CAP_OFF: usize = std::mem::offset_of!(DirTableFlat, mem_cap);
/// sfrt_flat_dir.h:62 `int cur_num` offset (+88).
const DIR_TABLE_CUR_NUM_OFF: usize = std::mem::offset_of!(DirTableFlat, cur_num);
/// sfrt_flat_dir.h:64 `uint32_t allocated` offset (+92).
const DIR_TABLE_ALLOCATED_OFF: usize = std::mem::offset_of!(DirTableFlat, allocated);
/// sfrt_flat_dir.h:66 `SUB_TABLE_PTR sub_table` offset (+96).
const DIR_TABLE_SUB_TABLE_OFF: usize = std::mem::offset_of!(DirTableFlat, sub_table);

// ---------------------------------------------------------------------------
// bounds-checked segment byte access (the C reinterpret_cast legs,
// deviation (b))
// ---------------------------------------------------------------------------

/// Read a u32 seat field at a byte offset of the segment (bounds-checked;
/// out-of-range refuses with the null seat 0 — deviation (b)).
fn rd_u32(seg: &[u8], off: usize) -> u32 {
    let end = match off.checked_add(4) {
        Some(e) => e,
        None => return 0,
    };
    if end > seg.len() {
        return 0;
    }
    u32::from_ne_bytes(seg[off..end].try_into().expect("4-byte window"))
}

/// Read an i32 seat field at a byte offset (bounds-checked, deviation (b)).
fn rd_i32(seg: &[u8], off: usize) -> c_int {
    rd_u32(seg, off) as c_int
}

/// Read a u8 seat field at a byte offset (bounds-checked, deviation (b)).
fn rd_u8(seg: &[u8], off: usize) -> u8 {
    match seg.get(off) {
        Some(&b) => b,
        None => 0,
    }
}

/// Write a u32 seat field at a byte offset (bounds-checked; out-of-range
/// legs skip the write — deviation (b)).
fn wr_u32(seg: &mut [u8], off: usize, v: u32) {
    let end = match off.checked_add(4) {
        Some(e) => e,
        None => return,
    };
    if end <= seg.len() {
        seg[off..end].copy_from_slice(&v.to_ne_bytes());
    }
}

/// Write an i32 seat field at a byte offset (bounds-checked, deviation (b)).
fn wr_i32(seg: &mut [u8], off: usize, v: c_int) {
    wr_u32(seg, off, v as u32);
}

/// Write a u8 seat field at a byte offset (bounds-checked, deviation (b)).
fn wr_u8(seg: &mut [u8], off: usize, v: u8) {
    if let Some(b) = seg.get_mut(off) {
        *b = v;
    }
}

// ---------------------------------------------------------------------------
// the backend
// ---------------------------------------------------------------------------

/// The real DIR-n-m backend: the eight ground implementations of
/// sfrt/sfrt_flat_dir.cc riding the `DirBackend` seam (the C's RtTable
/// members become backend methods over the `DirSeg` segment context —
/// deviation (p)). All DIR state rides the segment bytes; the backend
/// itself carries no state (the C's state is the segment).
#[derive(Debug, Default)]
pub struct SfrtFlatDir;

impl SfrtFlatDir {
    /// Construct the backend (stateless — all DIR state rides the segment).
    pub fn new() -> Self {
        SfrtFlatDir
    }

    // -- cc:44-109 _sub_table_flat_new ------------------------------------

    /// cc:44-109 `TABLE_PTR RtTable::_sub_table_flat_new(dir_table_flat_t*
    /// root, uint32_t dimension, uint32_t prefill, uint32_t bit_length)` —
    /// create a new sub table of 2^width entries. `root_off` is the
    /// segment offset of the C `root` seat (deviation (p)).
    fn sub_table_flat_new(
        &mut self,
        seg: &mut DirSeg<'_>,
        root_off: u32,
        dimension: u32,
        prefill: u32,
        bit_length: u32,
    ) -> u32 {
        // cc:47: int width = root->dimensions[dimension];
        // (the C reads dimensions[dimension] unguarded — dimension >= 20
        // would be UB; the port refuses the leg, deviation (b))
        if dimension >= 20 {
            return 0;
        }
        let width = rd_i32(seg.segment, (root_off + dimension * 4) as usize);

        // cc:48: int len = 1 << width;
        // (C int shift; width < 32 in well-formed use — the port rides
        // the x86-64 masked-shift behavior, deviation (a))
        let len: c_int = 1i32.wrapping_shl(width as u32);

        // cc:53-55: Check if creating this node will exceed the memory
        // cap. The symbols in the conditional (other than cap), come from
        // the allocs below.
        // cc:56-62: if ( root->mem_cap < ( root->allocated +
        //     sizeof(dir_sub_table_flat_t) + sizeof(DIR_Entry) * len ) ||
        //     bit_length > 128) return 0;
        // (the C computes the right side in size_t — `root->allocated`
        // u32 promoted; the port rides the same width)
        let mem_cap = rd_u32(seg.segment, root_off.wrapping_add(DIR_TABLE_MEM_CAP_OFF as u32) as usize);
        let allocated = rd_u32(seg.segment, root_off.wrapping_add(DIR_TABLE_ALLOCATED_OFF as u32) as usize);
        let need = SIZE_SUB + SIZE_ENTRY * (len as usize);
        if mem_cap < allocated.wrapping_add(need as u32) || bit_length > 128 {
            return 0;
        }

        // cc:64: Set up the initial prefilled "sub table"
        // cc:65: TABLE_PTR sub_ptr = segment_snort_alloc(
        //     sizeof(dir_sub_table_flat_t));
        let sub_ptr = seg.segment_snort_alloc(SIZE_SUB);

        // cc:67-70: if (!sub_ptr) return 0;
        // (the C's dual-use sentinel: offset 0 is BOTH the first valid
        // seat and the failure seat — cc:426-437 quirk, reproduced
        // verbatim; the first allocation of a fresh segment "fails" here
        // exactly as in the C)
        if sub_ptr == 0 {
            return 0;
        }

        // cc:72-73: base = segment_basePtr(); sub = &base[sub_ptr];
        // (deviation (b): the typed seat is accessed through bounds-
        // checked byte reads/writes over the owned segment slice)

        // cc:75-77: This keeps the width readily available rather than
        // recalculating it from the number of entries during an insert or
        // lookup. sub->width = width;
        wr_i32(seg.segment, sub_ptr.wrapping_add(DIR_SUB_WIDTH_OFF as u32) as usize, width);

        // cc:79-83: need 2^sub->width entries. A "length" needs to be
        // stored with each entry above... (comment; no code)
        // cc:84: sub->num_entries = len;
        wr_i32(
            seg.segment,
            sub_ptr.wrapping_add(DIR_SUB_NUM_ENTRIES_OFF as u32) as usize,
            len,
        );

        // cc:86: sub->entries = segment_snort_alloc(sizeof(DIR_Entry) *
        //     sub->num_entries);
        let entries_off = seg.segment_snort_alloc(SIZE_ENTRY * (len as usize));
        // the C assignment stores the seat offset into sub->entries (later
        // walks read it back — cc:288/cc:418/cc:539)
        wr_u32(
            seg.segment,
            sub_ptr.wrapping_add(DIR_SUB_ENTRIES_OFF as u32) as usize,
            entries_off,
        );

        // cc:88-92: if (!sub->entries) { segment_free(sub_ptr); return 0; }
        if entries_off == 0 {
            seg.segment_free(sub_ptr);
            return 0;
        }

        // cc:94: entries = &base[sub->entries];
        // cc:95: Can't use memset here since prefill is multibyte
        // cc:96-100: for (index = 0; index < sub->num_entries; index++)
        //     entries[index].value = prefill;
        //     entries[index].length = static_cast<uint8_t>(bit_length);
        let mut index: c_int = 0;
        while index < len {
            let at = entries_off.wrapping_add(index as u32 * (DIR_ENTRY_STRIDE as u32)) as usize;
            wr_u32(seg.segment, at + DIR_ENTRY_VALUE_OFF, prefill);
            wr_u32(seg.segment, at + DIR_ENTRY_LENGTH_OFF, bit_length);
            index += 1;
        }

        // cc:102: sub->cur_num = 0;
        wr_i32(seg.segment, sub_ptr.wrapping_add(DIR_SUB_CUR_NUM_OFF as u32) as usize, 0);

        // cc:104: root->allocated += sizeof(dir_sub_table_flat_t) +
        //     sizeof(DIR_Entry) * sub->num_entries;
        // cc:106: root->cur_num++;
        let root_allocated =
            rd_u32(seg.segment, root_off.wrapping_add(DIR_TABLE_ALLOCATED_OFF as u32) as usize);
        wr_u32(
            seg.segment,
            root_off.wrapping_add(DIR_TABLE_ALLOCATED_OFF as u32) as usize,
            root_allocated.wrapping_add(SIZE_SUB as u32 + SIZE_ENTRY as u32 * len as u32),
        );
        let root_cur_num = rd_i32(seg.segment, root_off.wrapping_add(DIR_TABLE_CUR_NUM_OFF as u32) as usize);
        wr_i32(
            seg.segment,
            root_off.wrapping_add(DIR_TABLE_CUR_NUM_OFF as u32) as usize,
            root_cur_num.wrapping_add(1),
        );

        // cc:108: return sub_ptr;
        sub_ptr
    }

    // -- cc:112-159 sfrt_dir_flat_new -------------------------------------

    /// cc:112-159 `TABLE_PTR RtTable::sfrt_dir_flat_new(uint32_t mem_cap,
    /// int count, ...)` — create a new DIR-n-m root table with `count`
    /// depth. The C variadic dimension list rides `counts: &[u32]`; the
    /// slice length IS the C `count` seat (deviation (g)/(c)).
    fn dir_flat_new_inner(&mut self, seg: &mut DirSeg<'_>, mem_cap: u32, counts: &[u32]) -> u32 {
        // cc:120: table_ptr = segment_snort_alloc(sizeof(dir_table_flat_t));
        let table_ptr = seg.segment_snort_alloc(SIZE_TABLE);

        // cc:122-125: if (!table_ptr) return 0;
        if table_ptr == 0 {
            return 0;
        }

        // cc:127-128: base = segment_basePtr(); tmp_table = &base[table_ptr];
        // (deviation (b): the typed seat rides bounds-checked byte access)

        // cc:130: tmp_table->allocated = 0;
        wr_u32(seg.segment, table_ptr.wrapping_add(DIR_TABLE_ALLOCATED_OFF as u32) as usize, 0);

        // cc:132: tmp_table->dim_size = count;
        wr_i32(
            seg.segment,
            table_ptr.wrapping_add(DIR_TABLE_DIM_SIZE_OFF as u32) as usize,
            counts.len() as c_int,
        );

        // cc:134-140: va_start(ap, count);
        //     for (index=0; index < count; index++) {
        //         uint32_t val = va_arg(ap, int);
        //         tmp_table->dimensions[index] = val;
        //     }
        //     va_end(ap);
        // (deviation (c): dimensions beyond index 19 are refused — the C
        // write would be UB)
        for (index, &val) in counts.iter().enumerate() {
            if index < 20 {
                wr_i32(
                    seg.segment,
                    table_ptr.wrapping_add(DIR_TABLE_DIMENSIONS_OFF as u32 + (index * 4) as u32) as usize,
                    val as c_int,
                );
            }
        }

        // cc:144: tmp_table->mem_cap = mem_cap;
        wr_u32(seg.segment, table_ptr.wrapping_add(DIR_TABLE_MEM_CAP_OFF as u32) as usize, mem_cap);

        // cc:146: tmp_table->cur_num = 0;
        wr_i32(seg.segment, table_ptr.wrapping_add(DIR_TABLE_CUR_NUM_OFF as u32) as usize, 0);

        // cc:148: tmp_table->sub_table = _sub_table_flat_new(tmp_table, 0, 0, 0);
        let sub_table = self.sub_table_flat_new(seg, table_ptr, 0, 0, 0);
        // the C assignment stores the root sub seat into tmp_table->sub_table
        // (later walks read it back — cc:470/cc:572/cc:583)
        wr_u32(
            seg.segment,
            table_ptr.wrapping_add(DIR_TABLE_SUB_TABLE_OFF as u32) as usize,
            sub_table,
        );

        // cc:150-154: if (!tmp_table->sub_table) { segment_free(table_ptr);
        //     return 0; }
        if sub_table == 0 {
            seg.segment_free(table_ptr);
            return 0;
        }

        // cc:156: tmp_table->allocated += sizeof(dir_table_flat_t) +
        //     sizeof(int)*count;
        let allocated = rd_u32(seg.segment, table_ptr.wrapping_add(DIR_TABLE_ALLOCATED_OFF as u32) as usize);
        wr_u32(
            seg.segment,
            table_ptr.wrapping_add(DIR_TABLE_ALLOCATED_OFF as u32) as usize,
            allocated.wrapping_add(SIZE_TABLE as u32 + SIZE_INT as u32 * counts.len() as u32),
        );

        // cc:158: return table_ptr;
        table_ptr
    }

    // -- cc:264-330 _dir_update_info --------------------------------------

    /// cc:264-330 `int64_t RtTable::_dir_update_info(int index, int fill,
    /// word length, uint32_t val, SUB_TABLE_PTR sub_ptr, updateEntryInfoFunc
    /// updateEntry, void* update_entry_info_data, INFO* data)` — fill the
    /// entries of one sub-table level. The C `base` seat rides the `DirSeg`
    /// segment slice (deviation (p)).
    #[allow(clippy::too_many_arguments)]
    fn dir_update_info(
        &mut self,
        seg: &mut DirSeg<'_>,
        mut index: c_int,
        fill: c_int,
        length: u64,
        val: u32,
        sub_ptr: u32,
        update_entry: UpdateEntryInfoFunc,
        update_entry_info_data: *mut c_void,
        data: &mut [INFO],
    ) -> i64 {
        // cc:267-269: dir_sub_table_flat_t* subtable; uint8_t* base;
        //     int64_t bytesAllocatedTotal = 0;
        let mut bytes_allocated_total: i64 = 0;

        // cc:271-272: base = segment_basePtr();
        //     subtable = &base[sub_ptr];
        // (deviation (b): the typed seat rides bounds-checked byte access)

        // cc:274-275: Fill entries. for (; index < fill; index++)
        while index < fill {
            // cc:277-287: If we encounter a pointer, and we're inserting at
            // this level, we automatically know that this entry refers to
            // more specific information... (comment; the 24-8 example)

            // cc:288: DIR_Entry* entry = &base[subtable->entries];
            let entries_off =
                rd_u32(seg.segment, sub_ptr.wrapping_add(DIR_SUB_ENTRIES_OFF as u32) as usize);
            let at = entries_off.wrapping_add(index as u32 * (DIR_ENTRY_STRIDE as u32)) as usize;

            // cc:289: if ( entry[index].value && !entry[index].length)
            let value = rd_u32(seg.segment, at + DIR_ENTRY_VALUE_OFF);
            let entry_length = rd_u8(seg.segment, at + DIR_ENTRY_LENGTH_OFF);

            if value != 0 && entry_length == 0 {
                // cc:291-295: int64_t bytesAllocated;
                //     const dir_sub_table_flat_t* next = &base[entry[index].value];
                //     bytesAllocated = _dir_update_info(0, 1 << next->width,
                //         length, val, entry[index].value, updateEntry,
                //         update_entry_info_data, data);
                let next_width = rd_i32(
                    seg.segment,
                    value.wrapping_add(DIR_SUB_WIDTH_OFF as u32) as usize,
                );
                // (C `1 << next->width` int shift; the port rides the
                // x86-64 masked-shift behavior, deviation (a))
                let fill_next: c_int = 1i32.wrapping_shl(next_width as u32);
                let bytes_allocated = self.dir_update_info(
                    seg,
                    0,
                    fill_next,
                    length,
                    val,
                    value,
                    update_entry,
                    update_entry_info_data,
                    data,
                );
                // cc:296-299: if (bytesAllocated < 0) return bytesAllocated;
                //     else bytesAllocatedTotal += bytesAllocated;
                if bytes_allocated < 0 {
                    return bytes_allocated;
                } else {
                    bytes_allocated_total += bytes_allocated;
                }
            // cc:301: else if (length > static_cast<unsigned>(entry[index].length))
            } else if length > entry_length as u64 {
                // cc:303-312: if (entry[index].value) {
                //     bytesAllocated = updateEntry(&data[entry[index].value],
                //         data[val], SAVE_TO_NEW, base, update_entry_info_data);
                //     if (bytesAllocated < 0) return bytesAllocated;
                //     else bytesAllocatedTotal += bytesAllocated;
                // }
                // (the callback leg is NESTED inside `if (entry[index].value)`
                // — the C structure, reproduced verbatim)
                if value != 0 {
                    let new_info = data.get(val as usize).copied().unwrap_or(0);
                    let bytes_allocated = match data.get_mut(value as usize) {
                        Some(cell) => update_entry(
                            cell,
                            new_info,
                            SaveDest::SAVE_TO_NEW,
                            seg.segment,
                            update_entry_info_data,
                        ),
                        // the C would call the callback through a garbage
                        // pointer (UB); the port refuses the leg
                        // (deviation (b), structurally unreachable in
                        // well-formed use)
                        None => 0,
                    };
                    if bytes_allocated < 0 {
                        return bytes_allocated;
                    } else {
                        bytes_allocated_total += bytes_allocated;
                    }
                }

                // cc:314-315 (UNCONDITIONAL within this else-if leg):
                //     entry[index].value = val;
                //     entry[index].length = static_cast<uint8_t>(length);
                wr_u32(seg.segment, at + DIR_ENTRY_VALUE_OFF, val);
                wr_u32(seg.segment, at + DIR_ENTRY_LENGTH_OFF, length as u32);
            // cc:317: else if (entry[index].value)
            } else if value != 0 {
                // cc:319-325: int64_t bytesAllocated;
                //     bytesAllocated = updateEntry(&data[entry[index].value],
                //         data[val], SAVE_TO_CURRENT, base, update_entry_info_data);
                //     if (bytesAllocated < 0) return bytesAllocated;
                //     else bytesAllocatedTotal += bytes_allocated;
                let new_info = data.get(val as usize).copied().unwrap_or(0);
                let bytes_allocated = match data.get_mut(value as usize) {
                    Some(cell) => update_entry(
                        cell,
                        new_info,
                        SaveDest::SAVE_TO_CURRENT,
                        seg.segment,
                        update_entry_info_data,
                    ),
                    None => 0,
                };
                if bytes_allocated < 0 {
                    return bytes_allocated;
                } else {
                    bytes_allocated_total += bytes_allocated;
                }
            }

            index += 1;
        }

        // cc:329: return bytesAllocatedTotal;
        bytes_allocated_total
    }

    // -- cc:340-452 _dir_sub_insert ---------------------------------------

    /// cc:340-452 `return_codes RtTable::_dir_sub_insert(IPLOOKUP* ip,
    /// int length, int cur_len, INFO ptr, int current_depth, int behavior,
    /// SUB_TABLE_PTR sub_ptr, dir_table_flat_t* root_table, updateEntryInfoFunc
    /// updateEntry, void* update_entry_info_data, INFO* data)` — find the
    /// sub table that should house the value `ptr` (the cc:332-339 doc).
    /// `root_off` is the segment offset of the C `root_table` seat.
    #[allow(clippy::too_many_arguments)]
    fn dir_sub_insert(
        &mut self,
        seg: &mut DirSeg<'_>,
        ip: &mut Iplu,
        length: c_int,
        cur_len: c_int,
        ptr: INFO,
        current_depth: c_int,
        behavior: c_int,
        sub_ptr: u32,
        root_off: u32,
        update_entry: UpdateEntryInfoFunc,
        update_entry_info_data: *mut c_void,
        data: &mut [INFO],
    ) -> return_codes {
        // cc:344-347: word index; uint8_t* base = segment_basePtr();
        //     dir_sub_table_flat_t* sub_table = &base[sub_ptr];
        // (deviation (b): the typed seats ride bounds-checked byte access)

        // cc:349-370: { uint32_t local_index, i;
        //     /* need to handle bits usage across multiple 32bit vals
        //      * within IPv6. */
        //     if (ip->bits < 32) { i=0; }
        //     else if (ip->bits < 64) { i=1; }
        //     else if (ip->bits < 96) { i=2; }
        //     else { i=3; }
        //     local_index = ip->addr[i] << (ip->bits % 32);
        //     index = local_index >> (ARCH_WIDTH - sub_table->width); }
        let dword: usize = if ip.bits < 32 {
            0
        } else if ip.bits < 64 {
            1
        } else if ip.bits < 96 {
            2
        } else {
            3
        };
        let width = rd_i32(seg.segment, sub_ptr.wrapping_add(DIR_SUB_WIDTH_OFF as u32) as usize);
        // cc:368 (the C spellings differ between cc:368 `% 32` and
        // cc:536 `%32` — same value):
        let local_index: u32 = ip.addr[dword].wrapping_shl((ip.bits % 32) as u32);
        // cc:369: index = local_index >> (ARCH_WIDTH - sub_table->width);
        // (deviation (a): ARCH_WIDTH 64 on a u32 local_index is UB in C,
        // x86-64 `shr %cl` masks the count by 31 — `wrapping_shr`)
        let index: Word = local_index.wrapping_shr((ARCH_WIDTH - width as u32) as u32) as Word;

        // cc:372: Check if this is the last table to traverse to
        // cc:373: if (sub_table->width >= cur_len)
        if width >= cur_len {
            // cc:375-377: Calculate how many entries need to be filled in
            // this table. If the table is 24 bits wide, and the entry is
            // 20 bytes long, 2^4 entries need to be filled.
            // cc:378: uint32_t fill = 1 << (sub_table->width - cur_len);
            let shift = (width - cur_len) as u32;
            let fill: u32 = 1u32.wrapping_shl(shift);

            // cc:380-381: index = (index >> (sub_table->width - cur_len))
            //     << (sub_table->width - cur_len);
            let index = index.wrapping_shr(shift).wrapping_shl(shift);

            // cc:383: fill += index;  (u32 fill += word index — truncating)
            let fill = fill.wrapping_add(index as u32);

            // cc:385-398: #if 0 — the RT_FAVOR_TIME / RT_FAVOR_SPECIFIC
            // legs are disabled ground code (NOT ported).
            // cc:399: assert(behavior == RT_FAVOR_ALL);
            assert!(
                behavior == RT_FAVOR_ALL,
                "assert(behavior == RT_FAVOR_ALL) — cc:399"
            );

            // cc:400-413: { int64_t bytesAllocated;
            //     bytesAllocated = _dir_update_info(index, fill, length,
            //         static_cast<word>(ptr), sub_ptr, updateEntry,
            //         update_entry_info_data, data);
            //     if (bytesAllocated < 0) return MEM_ALLOC_FAILURE;
            //     root_table->allocated += static_cast<uint32_t>(bytesAllocated);
            //     if ( root_table->mem_cap < root_table->allocated)
            //         return MEM_ALLOC_FAILURE; }
            let bytes_allocated = self.dir_update_info(
                seg,
                // (the C passes word index / u32 fill into `int index,
                // int fill` seats — truncating, verbatim)
                index as c_int,
                fill as c_int,
                // cc:403: length rides the C `int length` seat into the
                // `word length` param (sign-extending, positive values)
                length as u64,
                // cc:403: static_cast<word>(ptr) -> the `uint32_t val` seat
                ptr,
                sub_ptr,
                update_entry,
                update_entry_info_data,
                data,
            );
            if bytes_allocated < 0 {
                return return_codes::MEM_ALLOC_FAILURE;
            }
            // cc:409: root_table->allocated += static_cast<uint32_t>(bytesAllocated);
            let root_allocated =
                rd_u32(seg.segment, root_off.wrapping_add(DIR_TABLE_ALLOCATED_OFF as u32) as usize);
            let new_allocated = root_allocated.wrapping_add(bytes_allocated as u32);
            wr_u32(
                seg.segment,
                root_off.wrapping_add(DIR_TABLE_ALLOCATED_OFF as u32) as usize,
                new_allocated,
            );
            // cc:411-412: if ( root_table->mem_cap < root_table->allocated)
            //     return MEM_ALLOC_FAILURE;
            let mem_cap = rd_u32(seg.segment, root_off.wrapping_add(DIR_TABLE_MEM_CAP_OFF as u32) as usize);
            if mem_cap < new_allocated {
                return return_codes::MEM_ALLOC_FAILURE;
            }
        // cc:415: Need to traverse to a sub-table
        } else {
            // cc:418: DIR_Entry* entry = &base[sub_table->entries];
            let entries_off =
                rd_u32(seg.segment, sub_ptr.wrapping_add(DIR_SUB_ENTRIES_OFF as u32) as usize);
            let at = entries_off.wrapping_add(index as u32 * (DIR_ENTRY_STRIDE as u32)) as usize;

            // cc:420-423: Check if we need to alloc a new sub table.
            // If next_sub was 0/null, there's no entry at this index.
            // If the length is non-zero, there is an entry.
            //     if (!entry[index].value || entry[index].length)
            let value = rd_u32(seg.segment, at + DIR_ENTRY_VALUE_OFF);
            let entry_length = rd_u8(seg.segment, at + DIR_ENTRY_LENGTH_OFF);
            if value == 0 || entry_length != 0 {
                // cc:425-428: if ( root_table->dim_size <= current_depth )
                //     return RT_INSERT_FAILURE;
                let dim_size = rd_i32(seg.segment, root_off.wrapping_add(DIR_TABLE_DIM_SIZE_OFF as u32) as usize);
                if dim_size <= current_depth {
                    return return_codes::RT_INSERT_FAILURE;
                }

                // cc:430-432: entry[index].value =
                //     static_cast<word>(_sub_table_flat_new(root_table,
                //     current_depth+1, static_cast<word>(entry[index].value),
                //     entry[index].length));
                let new_sub = self.sub_table_flat_new(
                    seg,
                    root_off,
                    (current_depth + 1) as u32,
                    value,
                    entry_length as u32,
                );
                wr_u32(seg.segment, at + DIR_ENTRY_VALUE_OFF, new_sub);

                // cc:434: sub_table->cur_num++;
                let cur_num = rd_i32(seg.segment, sub_ptr.wrapping_add(DIR_SUB_CUR_NUM_OFF as u32) as usize);
                wr_i32(
                    seg.segment,
                    sub_ptr.wrapping_add(DIR_SUB_CUR_NUM_OFF as u32) as usize,
                    cur_num.wrapping_add(1),
                );

                // cc:436: entry[index].length = 0;
                wr_u8(seg.segment, at + DIR_ENTRY_LENGTH_OFF, 0);

                // cc:438-441: if (!entry[index].value) return MEM_ALLOC_FAILURE;
                if new_sub == 0 {
                    return return_codes::MEM_ALLOC_FAILURE;
                }
            }

            // cc:443-448: Recurse to next level. Rightshift off
            // appropriate number of bits and update the length accordingly.
            //     ip->bits += sub_table->width;
            //     return (_dir_sub_insert(ip, length,
            //        cur_len - sub_table->width, ptr, current_depth+1,
            //        behavior, entry[index].value, root_table, updateEntry,
            //        update_entry_info_data, data));
            ip.bits += width;
            // (the C re-reads entry[index].value AFTER the cc:430-436
            // writes — the port re-reads the seat, deviation (b))
            let next_sub = rd_u32(seg.segment, at + DIR_ENTRY_VALUE_OFF);
            return self.dir_sub_insert(
                seg,
                ip,
                length,
                cur_len.wrapping_sub(width),
                ptr,
                current_depth + 1,
                behavior,
                next_sub,
                root_off,
                update_entry,
                update_entry_info_data,
                data,
            );
        }

        // cc:451: return RT_SUCCESS;
        return_codes::RT_SUCCESS
    }

    // -- cc:455-505 sfrt_dir_flat_insert ----------------------------------

    /// cc:455-505 `return_codes RtTable::sfrt_dir_flat_insert(const
    /// uint32_t* addr, int /* numAddrDwords */, int len, word data_index,
    /// int behavior, TABLE_PTR table_ptr, updateEntryInfoFunc updateEntry,
    /// void* update_entry_info_data, INFO* data)` — insert an entry into
    /// the DIR-n-m tables. (The C's second parameter is unnamed —
    /// `numAddrDwords` is UNUSED by the implementation; the port mirrors
    /// that with `_num_addr_dwords`.)
    #[allow(clippy::too_many_arguments)]
    fn dir_flat_insert_inner(
        &mut self,
        seg: &mut DirSeg<'_>,
        addr: &[u32],
        _num_addr_dwords: c_int,
        len: c_int,
        data_index: Word,
        behavior: c_int,
        table_ptr: u32,
        update_entry: UpdateEntryInfoFunc,
        update_entry_info_data: *mut c_void,
        data: &mut [INFO],
    ) -> return_codes {
        // cc:458-463: dir_table_flat_t* root; uint8_t* base; uint32_t
        //     h_addr[4]; IPLOOKUP iplu; iplu.addr = h_addr; iplu.bits = 0;
        // (deviation (f): the C pointer alias is an owned array — the
        // cc:476-500 fill writes straight into iplu.addr)
        let mut iplu = Iplu {
            addr: [0u32; 4],
            bits: 0,
        };

        // cc:465-467: base = segment_basePtr(); if (!base)
        //     return DIR_INSERT_FAILURE;
        // (deviation (e): structurally unreachable in the port — the
        // segment is a Vec seat, its pointer is never null)

        // cc:469: root = &base[table_ptr];
        // cc:470-474: Validate arguments. if (!root->sub_table)
        //     return DIR_INSERT_FAILURE;
        let sub_table = rd_u32(seg.segment, table_ptr.wrapping_add(DIR_TABLE_SUB_TABLE_OFF as u32) as usize);
        if sub_table == 0 {
            return return_codes::DIR_INSERT_FAILURE;
        }

        // cc:476-500: h_addr[0] = ntohl(addr[0]);
        //     if (len > 96) { h_addr[1] = ntohl(addr[1]);
        //         h_addr[2] = ntohl(addr[2]); h_addr[3] = ntohl(addr[3]); }
        //     else if (len > 64) { h_addr[1] = ntohl(addr[1]);
        //         h_addr[2] = ntohl(addr[2]); h_addr[3] = 0; }
        //     else if (len > 32) { h_addr[1] = ntohl(addr[1]);
        //         h_addr[2] = 0; h_addr[3] = 0; }
        //     else { h_addr[1] = 0; h_addr[2] = 0; h_addr[3] = 0; }
        // (deviation (d): ntohl on the LE host == swap_bytes on the
        // from_le_bytes address words; the C reads addr[0..4] unguarded —
        // the port refuses short slices with the null seat, deviation (b))
        let nth = |i: usize| addr.get(i).copied().unwrap_or(0).swap_bytes();
        iplu.addr[0] = nth(0);
        if len > 96 {
            iplu.addr[1] = nth(1);
            iplu.addr[2] = nth(2);
            iplu.addr[3] = nth(3);
        } else if len > 64 {
            iplu.addr[1] = nth(1);
            iplu.addr[2] = nth(2);
            iplu.addr[3] = 0;
        } else if len > 32 {
            iplu.addr[1] = nth(1);
            iplu.addr[2] = 0;
            iplu.addr[3] = 0;
        } else {
            iplu.addr[1] = 0;
            iplu.addr[2] = 0;
            iplu.addr[3] = 0;
        }

        // cc:502-504: Find the sub table in which to insert.
        //     return _dir_sub_insert(&iplu, len, len, data_index,
        //         0, behavior, root->sub_table, root, updateEntry,
        //         update_entry_info_data, data);
        // (the C passes `word data_index` into the `INFO ptr` seat —
        // truncating to u32, verbatim)
        self.dir_sub_insert(
            seg,
            &mut iplu,
            len,
            len,
            data_index as INFO,
            0,
            behavior,
            sub_table,
            table_ptr,
            update_entry,
            update_entry_info_data,
            data,
        )
    }

    // -- cc:509-551 _dir_sub_flat_lookup ----------------------------------

    /// cc:509-551 `tuple_flat_t RtTable::_dir_sub_flat_lookup(IPLOOKUP* ip,
    /// TABLE_PTR table_ptr)` — traverse sub tables looking for a match
    /// (the cc:507-508 doc). Read-only (the C is a non-const member but
    /// mutates only the local `ip`; the port mirrors that with `&[u8]`).
    fn dir_sub_flat_lookup(&self, seg: &[u8], ip: &mut Iplu, table_ptr: u32) -> tuple_flat_t {
        // cc:511-515: word index; uint8_t* base = segment_basePtr();
        //     DIR_Entry* entry;
        //     const dir_sub_table_flat_t* tmp_table = &base[table_ptr];
        // (deviation (b): the typed seats ride bounds-checked byte reads)

        // cc:517-538: { uint32_t local_index, i; ...same dword select...
        //     local_index = ip->addr[i] << (ip->bits %32);
        //     index = local_index >> (ARCH_WIDTH - tmp_table->width); }
        let dword: usize = if ip.bits < 32 {
            0
        } else if ip.bits < 64 {
            1
        } else if ip.bits < 96 {
            2
        } else {
            3
        };
        let width = rd_i32(seg, table_ptr.wrapping_add(DIR_SUB_WIDTH_OFF as u32) as usize);
        let local_index: u32 = ip.addr[dword].wrapping_shl((ip.bits % 32) as u32);
        // (deviation (a): ARCH_WIDTH 64 shift masking, cc:537)
        let index: Word = local_index.wrapping_shr((ARCH_WIDTH - width as u32) as u32) as Word;

        // cc:539: entry = &base[tmp_table->entries];
        let entries_off = rd_u32(seg, table_ptr.wrapping_add(DIR_SUB_ENTRIES_OFF as u32) as usize);
        let at = entries_off.wrapping_add(index as u32 * (DIR_ENTRY_STRIDE as u32)) as usize;

        // cc:541-547: if ( !entry[index].value || entry[index].length )
        //     tuple_flat_t ret;
        //     ret.index = entry[index].value;
        //     ret.length = static_cast<word>(entry[index].length);
        //     return ret;
        let value = rd_u32(seg, at + DIR_ENTRY_VALUE_OFF);
        let entry_length = rd_u8(seg, at + DIR_ENTRY_LENGTH_OFF);
        if value == 0 || entry_length != 0 {
            return tuple_flat_t {
                index: value,
                // (the C casts to `word`; the port seat is c_int — the
                // u8 value is exact in both widths)
                length: entry_length as c_int,
            };
        }

        // cc:549-550: ip->bits += tmp_table->width;
        //     return _dir_sub_flat_lookup(ip, entry[index].value);
        ip.bits += width;
        self.dir_sub_flat_lookup(seg, ip, value)
    }

    // -- cc:554-584 sfrt_dir_flat_lookup ----------------------------------

    /// cc:554-584 `tuple_flat_t RtTable::sfrt_dir_flat_lookup(const
    /// uint32_t* addr, int numAddrDwords, TABLE_PTR table_ptr)` — lookup
    /// the information associated with the value `ip`.
    fn dir_flat_lookup_inner(
        &mut self,
        seg: &[u8],
        addr: &[u32],
        num_addr_dwords: c_int,
        table_ptr: u32,
    ) -> tuple_flat_t {
        // cc:556-562: const dir_table_flat_t* root; uint8_t* base =
        //     segment_basePtr(); uint32_t h_addr[4]; int i; IPLOOKUP iplu;
        //     iplu.addr = h_addr; iplu.bits = 0;
        // (deviation (f): the C pointer alias is an owned array — the
        // cc:578-581 fill writes straight into iplu.addr)
        let mut iplu = Iplu {
            addr: [0u32; 4],
            bits: 0,
        };

        // cc:564-568: if (!table_ptr) { tuple_flat_t ret = { 0, 0 };
        //     return ret; }
        if table_ptr == 0 {
            return tuple_flat_t { index: 0, length: 0 };
        }

        // cc:570: root = &base[table_ptr];
        // cc:572-576: if (!root->sub_table) { tuple_flat_t ret = { 0, 0 };
        //     return ret; }
        let sub_table = rd_u32(seg, table_ptr.wrapping_add(DIR_TABLE_SUB_TABLE_OFF as u32) as usize);
        if sub_table == 0 {
            return tuple_flat_t { index: 0, length: 0 };
        }

        // cc:578-581: for (i = 0; i < numAddrDwords; i++)
        //     h_addr[i] = ntohl(addr[i]);
        //     while (i < 4) h_addr[i++] = 0;
        // (deviation (d): ntohl == swap_bytes on the LE host; the C writes
        // h_addr[i] for i < numAddrDwords unguarded — the port refuses
        // dwords beyond the 4-seat and short slices, deviation (b); the
        // zero-fill leg rides the h_addr initializer)
        for (i, seat) in iplu.addr.iter_mut().enumerate() {
            if (i as c_int) < num_addr_dwords {
                *seat = addr.get(i).copied().unwrap_or(0).swap_bytes();
            }
        }

        // cc:583: return _dir_sub_flat_lookup(&iplu, root->sub_table);
        self.dir_sub_flat_lookup(seg, &mut iplu, sub_table)
    }

    // -- cc:586-597 sfrt_dir_flat_usage -----------------------------------

    /// cc:586-597 `uint32_t RtTable::sfrt_dir_flat_usage(TABLE_PTR
    /// table_ptr) const` — bytes used by the DIR-n-m table.
    fn dir_flat_usage_inner(&self, seg: &[u8], table_ptr: u32) -> u32 {
        // cc:590-593: if (!table_ptr) return 0;
        if table_ptr == 0 {
            return 0;
        }
        // cc:594-596: base = segment_basePtr();
        //     tmp_table = &base[table_ptr]; return tmp_table->allocated;
        rd_u32(seg, table_ptr.wrapping_add(DIR_TABLE_ALLOCATED_OFF as u32) as usize)
    }
}

// ---------------------------------------------------------------------------
// the DirBackend seam faces (sfrt/sfrt_flat.rs h:94-:105)
// ---------------------------------------------------------------------------

impl DirBackend for SfrtFlatDir {
    /// h:94 / cc:112-159 (the cc:143-145 DIR_8x16 leg of sfrt_flat_new
    /// rides this face).
    fn dir_flat_new(&mut self, mem_cap: u32, counts: &[u32], seg: &mut DirSeg<'_>) -> u32 {
        self.dir_flat_new_inner(seg, mem_cap, counts)
    }

    /// h:95 / cc:554-584 (the cc:188 / cc:246 lookups ride this face).
    fn dir_flat_lookup(
        &mut self,
        addr: &[u32],
        num_addr_dwords: c_int,
        table_ptr: u32,
        seg: &[u8],
    ) -> tuple_flat_t {
        self.dir_flat_lookup_inner(seg, addr, num_addr_dwords, table_ptr)
    }

    /// h:96-97 / cc:455-505 (the cc:282-283 insert rides this face).
    #[allow(clippy::too_many_arguments)]
    fn dir_flat_insert(
        &mut self,
        addr: &[u32],
        num_addr_dwords: c_int,
        len: c_int,
        data_index: Word,
        behavior: c_int,
        table_ptr: u32,
        update_entry: UpdateEntryInfoFunc,
        update_entry_info_data: *mut c_void,
        data: &mut [INFO],
        seg: &mut DirSeg<'_>,
    ) -> return_codes {
        self.dir_flat_insert_inner(
            seg,
            addr,
            num_addr_dwords,
            len,
            data_index,
            behavior,
            table_ptr,
            update_entry,
            update_entry_info_data,
            data,
        )
    }

    /// h:98 / cc:586-597 (the cc:324 / cc:328 usage legs ride this face).
    fn dir_flat_usage(&self, table_ptr: u32, seg: &[u8]) -> u32 {
        self.dir_flat_usage_inner(seg, table_ptr)
    }
}

// End of U89-item-2 DIR-n-m backend (sfrt_flat_dir.cc all 8 implementations).