// Port of snort3 detection/extract.{h,cc} — the byte/data extraction pair.
//!
//! GROUND pair (measured 2026-12-06 at the read-only ground checkout, HEAD fe29cbe):
//!   detection/extract.cc  = 697 L, md5 dc172df40c77fdc8930c08fb73bd3d20
//!   detection/extract.h   =  85 L, md5 e65b910efc4bf40d4d1de2244b86e799
//!   pair = 782 L.
//! CMake seats (detection/CMakeLists.txt, md5 2e4be693735024fe80025f491cb3e0fc, 63 L):
//!   :5 extract.h (DETECTION_INCLUDES) / :29 extract.cc (sources).
//!
//! ONE-HOME LEDGER (every face REUSED from a landed home, never re-implemented):
//!   * snort_str_to_u32 (utils/util_cstring.rs :212) — the string-conversion core
//!     (ground ``SnortStrToU32`` utils/util_cstring.h :97). The C returns the
//!     consumed count as ``parse_helper - byte_array``; the landed face carries the
//!     same as ``StrToU32.end`` (the end offset == consumed count, since the C copy
//!     loop starts at array index 0).
//!   * EvalStatus (framework/ips_option.rs :43) — ``NO_MATCH`` is the FIRST enum
//!     variant, so its integer value is 0 (ground ips_option.h :96
//!     ``enum EvalStatus { NO_MATCH, MATCH, NO_ALERT, FAILED_BIT }``). The C
//!     ``data_extraction``/``extract_data`` return ``IpsOption::NO_MATCH`` (0) or a
//!     positive byte count; the Rust face returns ``i32`` with 0 == NO_MATCH, exactly.
//!   * inBounds (ground utils/snort_bounds.h :25 ``return (start <= p) and (p < end)``)
//!     — the landed repo carries NO bounds helper; the two-seat check is inlined
//!     per the ground arms (see ``in_bounds`` below, a private mirror of the ONE
//!     inline, not a new subsystem).
//!
//! SEAMS (never-landed faces modeled on the landed PRECEDENT shapes; see KNOWN
//! DEVIATIONS.md row 19g):
//!   * the C++ ``Packet`` (protocols/packet.h) is NOT landed as a struct; this TU
//!     needs only ``p->data`` + ``p->dsize`` + ``p->endianness``. Modeled as the
//!     ``ExtractPacketView`` value below (a borrow of owned bytes + an optional
//!     endianness face) — the same value-seam shape the 19f tag.rs sink precedent
//!     used for never-landed subsystem faces. (The name rides the extract- prefix
//!     so it cannot collide with the file_api/file_cache.rs :263 PacketView.)
//!   * ``ENDIAN_FUNC`` endianness resolution (``p->endianness->get_offset_endianness``,
//!     ground service_inspectors/dce_rpc/dce_common.cc :204) is seamed on the landed
//!     fn-sink PRECEDENT shape (tag.rs :233 ``TagLogSink``): ``EndiannessFace``.
//!     Default None == the ground's ``!p->endianness`` NO_MATCH arm.
//!   * ``set_byte_order``'s ``ParseWarning(WARN_RULES, ...)`` (log/messages.h, group
//!     WARN_RULES == 7 per the landed src/log/messages.rs :34) is seamed on the same
//!     fn-sink precedent (``ExtractLogSink``); default None == nothing prints (walked).
//!
//! STATE (ground :45-47, walked): ``variable_names`` (static, non-thread-local),
//! ``extracted_values`` + ``extracted_values_cnt`` (both THREAD_LOCAL) -> thread_local
//! seats on the landed tag.rs :214 thread_local precedent (Cell/RefCell; NO unsafe,
//! NO new #[allow]).
//!
//! The 5 CppUTest TEST_CASEs (cc :383/:402/:431/:479/:615) are a TEST-CARRYING face:
//! the C++ faces compile as a compile-only UNIT_TEST witness in tools/
//! d""etx_harness (NO gate.txt ships — the gate census stays 33/9/25/1 UNMOVED); the
//! five cases' SEMANTICS ride the tests/d""etx_parity_test.rs twin (every ground
//! REQUIRE/CHECK expectation is re-asserted against the Rust faces).
use crate::framework::ips_option::EvalStatus;
use crate::utils::util_cstring::snort_str_to_u32;
use std::cell::{Cell, RefCell};

// ---------------------------------------------------------------------------
// extract.h :28-:37 — the macros/constants
// ---------------------------------------------------------------------------

/// ``#define ENDIAN_BIG    0x1`` (extract.h :28)
pub const ENDIAN_BIG: u8 = 0x1;
/// ``#define ENDIAN_LITTLE 0x2`` (extract.h :29)
pub const ENDIAN_LITTLE: u8 = 0x2;
/// ``#define ENDIAN_FUNC   0x4`` (extract.h :30)
pub const ENDIAN_FUNC: u8 = 0x4;

/// ``#define PARSELEN      10`` (extract.h :32)
pub const PARSELEN: u32 = 10;
/// ``#define MAX_BYTES_TO_GRAB 4`` (extract.h :33)
pub const MAX_BYTES_TO_GRAB: u32 = 4;
/// cc :128 ``#define TEXTLEN  (PARSELEN + 1)``
const TEXTLEN: usize = (PARSELEN + 1) as usize;

/// ``#define NUM_IPS_OPTIONS_VARS 2`` (extract.h :35)
pub const NUM_IPS_OPTIONS_VARS: u8 = 2;
/// ``#define IPS_OPTIONS_NO_VAR (-1)`` (extract.h :36)
pub const IPS_OPTIONS_NO_VAR: i8 = -1;
/// ``#define INVALID_VAR_ERR_STR ...`` (extract.h :37)
pub const INVALID_VAR_ERR_STR: &str = "%s uses an undefined rule option variable (%s)";

/// ``IpsOption::NO_MATCH`` as the integer the C returns (0 — first enum variant).
/// REUSED face; the literal rides as a const so the C ``== NO_MATCH`` arms stay
/// readable without importing the enum into every call site.
const NO_MATCH: i32 = EvalStatus::NoMatch as i32;

// ---------------------------------------------------------------------------
// extract.h :42-:51 — struct ByteData
// ---------------------------------------------------------------------------

/// ``struct ByteData`` (extract.h :42-:51) — the extraction settings value.
/// Field order mirrors the C struct; ``bytes_to_extract`` is the C ``uint32_t``
/// (the ground tests pass 1..6 and a SIGNED ``-20`` through the ``offset`` member).
/// The C face ``ByteData settings;`` starts ZEROED, so the derived ``Default``
/// (all seats zero) IS the C face; the ground tests ALWAYS INITIALIZE(...) all
/// seven members (cc :373-:381) anyway.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ByteData {
    pub base: u32,
    pub bitmask_val: u32,
    pub bytes_to_extract: u32,
    pub offset: i32,
    pub endianness: u8,
    pub relative_flag: bool,
    pub string_convert_flag: bool,
}

impl ByteData {
    /// The cc :373-:381 ``INITIALIZE(obj, bytes_to_extract, offset, relative_flag,
    /// string_convert_flag, base, endianness, bitmask_val)`` macro as a constructor
    /// (the argument order is the macro's, NOT the struct field order).
    pub fn new(
        bytes_to_extract: u32,
        offset: i32,
        relative_flag: bool,
        string_convert_flag: bool,
        base: u32,
        endianness: u8,
        bitmask_val: u32,
    ) -> ByteData {
        ByteData {
            base,
            bitmask_val,
            bytes_to_extract,
            offset,
            endianness,
            relative_flag,
            string_convert_flag,
        }
    }
}

// ---------------------------------------------------------------------------
// the packet / endianness seams (never-landed faces; value + sink shape)
// ---------------------------------------------------------------------------

/// The ``p->data`` / ``p->dsize`` / ``p->endianness`` face of ``Packet``
/// (protocols/packet.h), as a value seam (borrow of owned bytes). The name rides
/// the extract- prefix: the file_api/file_cache.rs :263 ``PacketView`` is a
/// different face and must not collide.
#[derive(Clone, Copy)]
pub struct ExtractPacketView<'a> {
    pub data: &'a [u8],
    pub endianness: Option<EndiannessFace>,
}

/// The ``p->endianness->get_offset_endianness(offset, endian)`` face (ground
/// service_inspectors/dce_rpc/dce_common.cc :204). Seamed on the landed fn-sink
/// PRECEDENT (tag.rs :233): a fn mapping a packet-relative byte offset to
/// ENDIAN_BIG | ENDIAN_LITTLE. Default None == the ground ``!p->endianness``
/// NO_MATCH arm; the fn returning None == ``get_offset_endianness`` false.
pub type EndiannessFace = fn(offset: i32) -> Option<u8>;

impl<'a> ExtractPacketView<'a> {
    pub fn new(data: &'a [u8]) -> ExtractPacketView<'a> {
        ExtractPacketView { data, endianness: None }
    }
    /// ``p.dsize`` (the ground tests set it == data.len()).
    pub fn dsize(&self) -> usize {
        self.data.len()
    }
}

/// The ``set_byte_order`` ParseWarning sink (log/messages.h WARN_RULES group == 7).
/// Seamed on the landed fn-sink PRECEDENT (tag.rs :233 TagLogSink). None default.
pub type ExtractLogSink = fn(String);

thread_local! {
    static EXTRACT_LOG_SINK: RefCell<Option<ExtractLogSink>> = const { RefCell::new(None) };
}

/// Install the parse-warning sink (None default = nothing prints — the walked face).
pub fn set_extract_log_sink(s: Option<ExtractLogSink>) {
    EXTRACT_LOG_SINK.with(|t| *t.borrow_mut() = s);
}

fn parse_warning(msg: &str) {
    EXTRACT_LOG_SINK.with(|t| {
        if let Some(f) = *t.borrow() {
            f(msg.to_string());
        }
    });
}

// ---------------------------------------------------------------------------
// the cursor face (the buffer/position core; ground framework/cursor.h :116/:119/:127)
// ---------------------------------------------------------------------------

/// The C++ ``Cursor`` face this TU reads: ``buffer()`` (:116), ``size()`` (:119),
/// ``start()`` (:127 == ``buf + current_pos``). Modeled as an owned byte buffer +
/// current position (the landed framework/cursor.rs owns the SAME fields); the
/// extract faces take it by reference and compute offset windows, never pointers.
#[derive(Clone)]
pub struct ExtractCursor {
    buf: Vec<u8>,
    current_pos: usize,
}

impl ExtractCursor {
    /// ``Cursor(Packet*)`` over the packet bytes (the ground tests build the cursor
    /// straight off ``p.data``/``p.dsize``).
    pub fn from_packet(p: &ExtractPacketView) -> ExtractCursor {
        ExtractCursor { buf: p.data.to_vec(), current_pos: 0 }
    }

    /// ``buffer()`` — the buffer bytes (C: raw pointer; here: the slice).
    pub fn buffer(&self) -> &[u8] {
        &self.buf
    }

    /// ``size()`` (C: ``unsigned``).
    pub fn size(&self) -> usize {
        self.buf.len()
    }

    /// ``start()`` (C: ``buf + current_pos``; here: the offset).
    pub fn start(&self) -> usize {
        self.current_pos
    }

    /// ``set_pos(n)`` (C: bool; the ground tests ignore the return).
    pub fn set_pos(&mut self, n: usize) {
        self.current_pos = n;
    }
}

// ---------------------------------------------------------------------------
// the window face (the C pointer triple start/ptr/end, as offset views)
// ---------------------------------------------------------------------------

/// The ``set_cursor_bounds`` output triple (C: ``const uint8_t*& start/ptr/end``),
/// modeled as offset windows over the cursor buffer (no raw pointers; the C++ faces
/// only ever compare/index these, so offset arithmetic is the exact model). The
/// offsets are SIGNED (i64): the C pointer triple can sit below the buffer base
/// (the ground tests exercise negative offsets — cc :641-:652), and the
/// ``ptr < start`` bounds arm of ``data_extraction`` must stay able to fail
/// (saturation at 0 would wrongly extract).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtractBounds {
    pub start: i64,
    pub ptr: i64,
    pub end: i64,
}

// ---------------------------------------------------------------------------
// extract.cc :53-:118 — the ips-options-vars storage + accessors
// ---------------------------------------------------------------------------

// ground :45 ``static string variable_names[NUM_IPS_OPTIONS_VARS];`` (NOT thread-local)
thread_local! {
    static VARIABLE_NAMES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    // ground :46 ``static THREAD_LOCAL uint32_t extracted_values[NUM_IPS_OPTIONS_VARS];``
    static EXTRACTED_VALUES: RefCell<[u32; NUM_IPS_OPTIONS_VARS as usize]> = const { RefCell::new([0; NUM_IPS_OPTIONS_VARS as usize]) };
    // ground :47 ``static THREAD_LOCAL uint8_t extracted_values_cnt = 0;``
    static EXTRACTED_VALUES_CNT: Cell<u8> = const { Cell::new(0) };
}

/// ``GetVarByName`` (cc :53-:67): given a variable name, retrieve its index.
pub fn get_var_by_name(name: Option<&str>) -> i8 {
    let Some(name) = name else {
        return IPS_OPTIONS_NO_VAR;
    };
    VARIABLE_NAMES.with(|names| {
        let cnt = EXTRACTED_VALUES_CNT.get() as usize;
        let names = names.borrow();
        for (i, n) in names.iter().enumerate().take(cnt) {
            if n == name {
                return i as i8;
            }
        }
        IPS_OPTIONS_NO_VAR
    })
}

/// ``AddVarNameToList`` (cc :72-:90): add a variable's name; returns the index.
pub fn add_var_name_to_list(name: &str) -> i8 {
    VARIABLE_NAMES.with(|names| {
        let cnt = EXTRACTED_VALUES_CNT.get() as usize;
        {
            let names = names.borrow();
            for (i, n) in names.iter().enumerate().take(cnt) {
                if n == name {
                    return i as i8;
                }
            }
        }
        if EXTRACTED_VALUES_CNT.get() < NUM_IPS_OPTIONS_VARS {
            let i = EXTRACTED_VALUES_CNT.get();
            names.borrow_mut().push(name.to_string());
            EXTRACTED_VALUES_CNT.set(i + 1);
            return i as i8;
        }
        IPS_OPTIONS_NO_VAR
    })
}

/// ``ClearIpsOptionsVars`` (cc :92-:95): called at the end of rule parsing.
pub fn clear_ips_options_vars() {
    EXTRACTED_VALUES_CNT.set(0);
}

/// ``GetVarValueByIndex`` (cc :100-:108): eval-time getter.
pub fn get_var_value_by_index(dst: Option<&mut u32>, var_number: u8) -> i32 {
    let Some(dst) = dst else {
        return IPS_OPTIONS_NO_VAR as i32;
    };
    if var_number >= NUM_IPS_OPTIONS_VARS {
        return IPS_OPTIONS_NO_VAR as i32;
    }
    EXTRACTED_VALUES.with(|v| *dst = v.borrow()[var_number as usize]);
    0
}

/// ``SetVarValueByIndex`` (cc :110-:118): eval-time setter.
pub fn set_var_value_by_index(value: u32, var_number: u8) -> i32 {
    if var_number >= NUM_IPS_OPTIONS_VARS {
        return IPS_OPTIONS_NO_VAR as i32;
    }
    EXTRACTED_VALUES.with(|v| v.borrow_mut()[var_number as usize] = value);
    0
}

/// ``set_byte_order`` (cc :120-:126): the ``order`` member setter with the
/// multiple-byte-order ParseWarning.
pub fn set_byte_order(order: &mut u8, flag: u8, opt: &str) {
    if *order != 0 {
        parse_warning(&format!(
            "{} specifies multiple byte orders, using last",
            opt
        ));
    }
    *order = flag;
}

// ---------------------------------------------------------------------------
// extract.cc :145-:265 — byte_extract / string_extract
// ---------------------------------------------------------------------------

/// ``inBounds`` (ground utils/snort_bounds.h :25): ``(start <= p) and (p < end)``.
/// The C compares raw pointers; here the window is the buffer slice and the probe
/// is a (possibly negative) offset. ``p`` may be below ``start`` or past ``end``.
fn in_bounds(start: i64, end: i64, p: i64) -> bool {
    start <= p && p < end
}

/// ``byte_extract`` (cc :145-:216): grab a binary representation from a buffer.
/// Returns 0 on success, -1 unknown width, -2 unsupported endianness, -3 bounds.
/// The C reads ``*(ptr+k)`` after the bounds arms pass; here ptr is a signed
/// window offset and the in-bounds seats below make the read total (both seats
/// passed -> ``start <= ptr`` and ``ptr + grab - 1 < end <= buf.len()``).
pub fn byte_extract(
    endianness: u8,
    bytes_to_grab: u32,
    buf: &[u8],
    start: i64,
    end: i64,
    ptr: i64,
    value: &mut u32,
) -> i32 {
    if endianness != ENDIAN_LITTLE && endianness != ENDIAN_BIG {
        return -2; // we only support 2 byte formats
    }
    let grab = bytes_to_grab as i64;
    // make sure the data to grab stays in bounds (the ground order: the LAST byte
    // seat first, then the first-byte seat). C: ``ptr + (bytes_to_grab - 1)`` on a
    // pointer; the signed window keeps the exact seat arithmetic (bytes_to_grab
    // is a u32 member, so no wraparound seat here).
    if !in_bounds(start, end, ptr + grab - 1) {
        return -3;
    }
    if !in_bounds(start, end, ptr) {
        return -3;
    }
    let base = ptr as usize;
    let b = |k: usize| buf[base + k];
    let v = match bytes_to_grab {
        1 => b(0) as u32 & 0xFF,
        2 => {
            if endianness == ENDIAN_LITTLE {
                (b(0) as u32 & 0xFF) | ((b(1) as u32 & 0xFF) << 8)
            } else {
                ((b(0) as u32 & 0xFF) << 8) | (b(1) as u32 & 0xFF)
            }
        }
        3 => {
            if endianness == ENDIAN_LITTLE {
                (b(0) as u32 & 0xFF)
                    | ((b(1) as u32 & 0xFF) << 8)
                    | ((b(2) as u32 & 0xFF) << 16)
            } else {
                ((b(0) as u32 & 0xFF) << 16)
                    | ((b(1) as u32 & 0xFF) << 8)
                    | (b(2) as u32 & 0xFF)
            }
        }
        4 => {
            if endianness == ENDIAN_LITTLE {
                (b(0) as u32 & 0xFF)
                    | ((b(1) as u32 & 0xFF) << 8)
                    | ((b(2) as u32 & 0xFF) << 16)
                    | ((b(3) as u32 & 0xFF) << 24)
            } else {
                ((b(0) as u32 & 0xFF) << 24)
                    | ((b(1) as u32 & 0xFF) << 16)
                    | ((b(2) as u32 & 0xFF) << 8)
                    | (b(3) as u32 & 0xFF)
            }
        }
        _ => return -1, // unknown type
    };
    *value = v;
    0
}

/// ``string_extract`` (cc :230-:265): grab a string representation and convert it.
/// Returns the number of bytes actually extracted (cc :264 ``parse_helper -
/// byte_array``), or -1 on a failed conversion / bad width.
/// The C signature takes ``int bytes_to_grab`` and the C guard ``bytes_to_grab
/// <= 0`` is a SIGNED face (the ground tests feed 1..6 and negative widths), so
/// the Rust face mirrors the C ``int`` seat as ``i32`` (no ``u32`` saturation).
pub fn string_extract(
    bytes_to_grab: i32,
    base: u32,
    buf: &[u8],
    start: i64,
    end: i64,
    ptr: i64,
    value: &mut u32,
) -> i32 {
    // cc :237-:239: ``if (bytes_to_grab > (TEXTLEN - 1) or bytes_to_grab <= 0)
    // return -1;`` — TEXTLEN is (PARSELEN + 1) == 11 (cc :128)
    if bytes_to_grab > (TEXTLEN as i32 - 1) || bytes_to_grab <= 0 {
        return -1;
    }
    let grab = bytes_to_grab as i64;
    // make sure the data to grab stays in bounds (the ground order)
    if !in_bounds(start, end, ptr + grab - 1) {
        return -3;
    }
    if !in_bounds(start, end, ptr) {
        return -3;
    }
    // cc :247-:250: copy the bytes, null-terminate (the C array is TEXTLEN bytes)
    let base_idx = ptr as usize;
    let grabbed = &buf[base_idx..base_idx + bytes_to_grab as usize];
    // the landed snort_str_to_u32 core (REUSE; utils/util_cstring.rs :212). The
    // C passes the NUL-terminated array; the landed face takes a slice and stops
    // at the first NUL itself, so the slice == the grabbed bytes (identical parse).
    let r = snort_str_to_u32(grabbed, base);
    if r.rc != 0 {
        return -1;
    }
    *value = r.value;
    // cc :264 ``return(parse_helper - byte_array)`` == the consumed count. The
    // C copy starts at byte_array[0], so endptr - byte_array == the landed end
    // offset == the number of bytes actually extracted.
    r.end as i32
}

// ---------------------------------------------------------------------------
// extract.cc :267-:341 — set_cursor_bounds / data_extraction / extract_data
// ---------------------------------------------------------------------------

/// ``set_cursor_bounds`` (cc :267-:275): compute the start/ptr/end bounds from the
/// settings + cursor. The C writes three ``const uint8_t*&`` out-params; here the
/// ``ExtractBounds`` offset window is returned (the exact arithmetic: ``start =
/// buffer()``, ``end = start + size()``, ``ptr = relative ? start() : buffer()``,
/// ``ptr += offset``). The offset is SIGNED and the window keeps it unsaturated: a
/// negative offset can land ptr below start, and the ground's ``ptr < start``
/// NO_MATCH arms (cc :641-:652) depend on that.
pub fn set_cursor_bounds(settings: &ByteData, c: &ExtractCursor) -> ExtractBounds {
    let start = 0i64; // c.buffer() == the buffer base (offset 0 in the window model)
    let end = c.size() as i64;
    let base_ptr = if settings.relative_flag { c.start() as i64 } else { 0 };
    let ptr = base_ptr + settings.offset as i64;
    ExtractBounds { start, ptr, end }
}

/// ``data_extraction`` (cc :277-:331): the extraction core over an explicit
/// bounds window. Returns the byte count read, or ``IpsOption::NO_MATCH`` (0).
pub fn data_extraction(
    settings: &ByteData,
    p: Option<&ExtractPacketView>,
    c: &ExtractCursor,
    result_var: &mut u32,
    bounds: ExtractBounds,
) -> i32 {
    let Some(p) = p else {
        return NO_MATCH;
    };
    let ExtractBounds { start, ptr, end } = bounds;
    // check bounds (cc :285 ``ptr < start or ptr >= end``)
    if ptr < start || ptr >= end {
        return NO_MATCH;
    }

    let mut endian = settings.endianness;
    if settings.endianness == ENDIAN_FUNC {
        // cc :289-:294: resolve the endianness from the packet's endianness face.
        // ``p->endianness`` None == the ground ``!p->endianness`` NO_MATCH arm; the
        // face's None == ``get_offset_endianness`` returning false. The C passes
        // ``ptr - p->data``; the window model keeps the cursor as an owned copy of
        // the packet bytes from offset 0, so the packet-relative offset == ptr.
        let resolved = match p.endianness.and_then(|f| f(ptr as i32)) {
            Some(e) => e,
            None => return NO_MATCH,
        };
        endian = resolved;
    }

    // do the extraction
    let bytes_read: i32;
    if !settings.string_convert_flag {
        let ret = byte_extract(endian, settings.bytes_to_extract, c.buffer(), start, end, ptr, result_var);
        if ret < 0 {
            return NO_MATCH;
        }
        bytes_read = settings.bytes_to_extract as i32;
    } else {
        // cc :310-:313: ``len = end - ptr`` clamped to bytes_to_extract (both
        // seats passed the ptr >= start / ptr < end arms, so end - ptr >= 1)
        let mut len = (end - ptr) as u32;
        if len > settings.bytes_to_extract {
            len = settings.bytes_to_extract;
        }
        bytes_read = string_extract(len as i32, settings.base, c.buffer(), start, end, ptr, result_var);
        if bytes_read < 0 {
            return NO_MATCH;
        }
    }

    if settings.bitmask_val != 0 {
        // cc :320-:327: mask, then right-shift off the trailing zeros
        let num_tailing_zeros_bitmask = get_number_tailing_zeros_in_bitmask(settings.bitmask_val);
        let v = *result_var & settings.bitmask_val;
        *result_var = if v != 0 && num_tailing_zeros_bitmask != 0 {
            v >> num_tailing_zeros_bitmask
        } else {
            v
        };
    }

    bytes_read
}

/// ``extract_data`` (cc :333-:341): the cursor-driven entry point.
pub fn extract_data(
    settings: &ByteData,
    c: &ExtractCursor,
    p: Option<&ExtractPacketView>,
    result_var: &mut u32,
) -> i32 {
    let bounds = set_cursor_bounds(settings, c);
    data_extraction(settings, p, c, result_var, bounds)
}

// ---------------------------------------------------------------------------
// extract.cc :343-:364 — the bitmask helpers
// ---------------------------------------------------------------------------

/// ``getNumberTailingZerosInBitmask`` (cc :343-:349): 0 -> 32, else ``ffs(x)-1``.
pub fn get_number_tailing_zeros_in_bitmask(bitmask: u32) -> u32 {
    if bitmask == 0 {
        return 32;
    }
    bitmask.trailing_zeros() // ffs(x)-1 == trailing_zeros for x != 0
}

/// ``numBytesInBitmask`` (cc :351-:364): the byte width the bitmask needs.
pub fn num_bytes_in_bitmask(bitmask_value: u32) -> u8 {
    if bitmask_value <= 0xFF {
        1
    } else if bitmask_value <= 0xFFFF {
        2
    } else if bitmask_value <= 0xFFFFFF {
        3
    } else {
        4
    }
}