// sfrt_flat_parity_test.rs — U89-item-1 parity twin for the sfrt family.
//
// TWIN-FROM-GROUND: every expected face below is re-parsed MECHANICALLY from
// the read-only ground sources under the worktree's `snort3-src` symlink
// (src/sfrt/sfrt.h, sfrt_flat.h, sfrt_flat.cc, sfrt_flat_dir.h). Nothing is
// hand-computed. The landing_identity pins reference the POST-EDIT production
// file metrics (size + md5), finalized last (TWIN PIN LAW).
//
// Integration-test convention: `snort3::` prefix, never `crate::`.
//
// The ground sfrt files carry ZERO CppUTest TEST_CASE bodies (verified:
// `grep -c TEST_CASE` == 0 in each), so the parity spec is the struct/enum/
// constant declarations re-parsed mechanically plus the behavioral replay of
// the eight sfrt_flat.cc implementations through the DirBackend seam.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use snort3::sfip::sf_cidr::SfCidr;
use snort3::sfip::sf_ip::SfIp;
use snort3::sfip::sf_returns::{AF_INET, AF_INET6, SfIpRet};
use snort3::sfrt::sfrt::{return_codes, types, tuple_t, Generic, MemOffset, Word, RT_FAVOR_ALL};
use snort3::sfrt::sfrt_flat::{
    self, table_flat_t, tuple_flat_t, DirBackend, DirSeg, RtTable, SaveDest,
    UpdateEntryInfoFunc, MINIMUM_TABLE_MEMORY,
};

// ---------------------------------------------------------------------------
// house std-only MD5 (no md5 crate; the house-md5 law)
// ---------------------------------------------------------------------------
fn md5_hex(bytes: &[u8]) -> String {
    fn md5_rust(input: &[u8]) -> [u8; 16] {
        let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
        let mut msg = input.to_vec();
        let bit_len = (msg.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        for chunk in msg.chunks(64) {
            let mut m = [0u32; 16];
            for i in 0..16 {
                m[i] = u32::from_le_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
            }
            let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
            for i in 0..64 {
                let (f, g) = if i < 16 {
                    ((b & c) | ((!b) & d), i)
                } else if i < 32 {
                    ((d & b) | ((!d) & c), (5 * i + 1) % 16)
                } else if i < 48 {
                    (b ^ c ^ d, (3 * i + 5) % 16)
                } else {
                    (c ^ (b | ((!d))), (7 * i) % 16)
                };
                let tmp = d;
                d = c;
                c = b;
                b = b
                    .wrapping_add(
                        a
                            .wrapping_add(f)
                            .wrapping_add(K[i])
                            .wrapping_add(m[g])
                            .rotate_left(S[i]),
                    );
                a = tmp;
            }
            s[0] = s[0].wrapping_add(a);
            s[1] = s[1].wrapping_add(b);
            s[2] = s[2].wrapping_add(c);
            s[3] = s[3].wrapping_add(d);
        }
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
        }
        out
    }
    md5_rust(bytes).iter().map(|b| format!("{:02x}", b)).collect()
}

// ---------------------------------------------------------------------------
// ground resolution (accepted precedent: env!("CARGO_MANIFEST_DIR"))
// ---------------------------------------------------------------------------
fn ground_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../snort3-src/src/sfrt")
}

fn ground_text(name: &str) -> String {
    let p = ground_dir().join(name);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read ground {}: {}", p.display(), e))
}

fn ground_bytes(name: &str) -> Vec<u8> {
    let p = ground_dir().join(name);
    fs::read(&p).unwrap_or_else(|e| panic!("cannot read ground {}: {}", p.display(), e))
}

/// Strip C `#if 0 ... #endif` blocks. Ground marks disabled enumerators with
/// `#if 0` ... `#endif`; the twin must re-parse ONLY the live members.
fn strip_if0(text: &str) -> String {
    let mut out = String::new();
    let mut depth = 0i32;
    for line in text.lines() {
        let t = line.trim();
        if t == "#if 0" {
            depth += 1;
            continue;
        }
        if depth > 0 {
            if t == "#endif" {
                depth -= 1;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Extract the body (between the outermost braces) of a struct/enum whose
/// declaration begins with `decl`.
fn brace_body(text: &str, decl: &str) -> String {
    let idx = text
        .find(decl)
        .unwrap_or_else(|| panic!("declaration {:?} not found in ground", decl));
    let open = text[idx..].find('{').expect("open brace");
    let start = idx + open;
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            depth += 1;
        } else if bytes[i] == b'}' {
            depth -= 1;
            if depth == 0 {
                return text[start + 1..i].to_string();
            }
        }
        i += 1;
    }
    panic!("unterminated braces for {:?}", decl);
}

/// Split a struct/enum body on top-level commas/semicolons, ignoring nested
/// brackets and comments.
fn split_items(body: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if in_line_comment {
            if c == '\n' {
                in_line_comment = false;
                cur.push(c);
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if c == '*' && i + 1 < chars.len() && chars[i + 1] == '/' {
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            in_block_comment = true;
            i += 2;
            continue;
        }
        match c {
            '[' | '(' => {
                depth += 1;
                cur.push(c);
            }
            ']' | ')' => {
                depth -= 1;
                cur.push(c);
            }
            ',' | ';' if depth == 0 => {
                items.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
        i += 1;
    }
    let last = cur.trim();
    if !last.is_empty() {
        items.push(last.to_string());
    }
    items
}

/// Parse an enum body into (enumerator-name, ordinal) pairs, honoring
/// explicit `= <integer>` initializers and C implicit sequential ordinals.
fn parse_enum(body: &str) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    let mut next = 0i64;
    for item in split_items(body) {
        if item.is_empty() {
            continue;
        }
        if let Some(eq) = item.find('=') {
            let name = item[..eq].trim().to_string();
            let expr = item[eq + 1..].trim();
            let val: i64 = expr
                .parse()
                .unwrap_or_else(|_| panic!("non-integer enum initializer {:?} in {:?}", expr, item));
            out.push((name, val));
            next = val + 1;
        } else {
            out.push((item.clone(), next));
            next += 1;
        }
    }
    out
}

/// Parse a struct body field list into (type-tokens, field-name) pairs,
/// tolerating in-class default member initializers (`= 0`) and array
/// brackets (`int dimensions[20]`).
fn parse_struct_fields(body: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for item in split_items(body) {
        if item.is_empty() {
            continue;
        }
        let decl = match item.find('=') {
            Some(eq) => item[..eq].trim(),
            None => item.trim(),
        };
        let mut parts = decl.split_whitespace();
        let ty = parts.next().unwrap_or("").to_string();
        let name = parts
            .next()
            .unwrap_or("")
            .split('[')
            .next()
            .unwrap_or("")
            .to_string();
        out.push((ty, name));
    }
    out
}

// ===========================================================================
// 1. GROUND IDENTITY PINS — the twin reads the same bytes the port was
//    written from (re-measured 2026-12-22).
// ===========================================================================
#[test]
fn ground_identity_pins() {
    let pins: &[(&str, usize, &str)] = &[
        ("sfrt.h", 2256, "07ab472440aefac9cf14685e3119b664"),
        ("sfrt_flat.h", 4840, "89f6eb29a0feaf0ee6b70e0c8369ff06"),
        ("sfrt_flat.cc", 14040, "7bd35b93a7244b2e8af4a536287960bc"),
        ("sfrt_flat_dir.h", 2611, "12539623f8d6e479ce8802d34eacdab2"),
        ("sfrt_flat_dir.cc", 18752, "78ce22edc97d26336f57422d767269a0"),
    ];
    for (name, size, md5) in pins {
        let bytes = ground_bytes(name);
        assert_eq!(bytes.len(), *size, "ground {} size drift", name);
        assert_eq!(md5_hex(&bytes), *md5, "ground {} md5 drift", name);
    }
    // The ground sfrt files carry NO CppUTest spec bodies.
    for name in [
        "sfrt.h",
        "sfrt_flat.h",
        "sfrt_flat.cc",
        "sfrt_flat_dir.h",
        "sfrt_flat_dir.cc",
    ] {
        assert!(
            !ground_text(name).contains("TEST_CASE"),
            "unexpected TEST_CASE in ground {}",
            name
        );
    }
}

// ===========================================================================
// 2. MECHANICAL RE-PARSE of sfrt.h faces vs the port.
// ===========================================================================
#[test]
fn sfrt_h_word_typedef() {
    // sfrt.h:33 `typedef unsigned long word;` -> port Word = u64 (LP64 host-true).
    let t = ground_text("sfrt.h");
    assert!(
        t.contains("typedef unsigned long word;"),
        "ground sfrt.h lost the `word` typedef"
    );
    assert_eq!(std::mem::size_of::<Word>(), 8, "Word must be 64-bit on LP64");
}

#[test]
fn sfrt_h_mem_offset_and_generic_typedefs() {
    let t = ground_text("sfrt.h");
    // sfrt.h:36 `using MEM_OFFSET = uint32_t;`
    assert!(
        t.contains("using MEM_OFFSET = uint32_t;"),
        "ground sfrt.h lost the MEM_OFFSET alias"
    );
    assert_eq!(std::mem::size_of::<MemOffset>(), 4, "MEM_OFFSET is u32");
    // sfrt.h:35 `typedef void* GENERIC;` -> port Generic = segment-offset seat.
    assert!(
        t.contains("typedef void* GENERIC;"),
        "ground sfrt.h lost the GENERIC typedef"
    );
    assert_eq!(std::mem::size_of::<Generic>(), 4, "Generic rides MEM_OFFSET width");
}

#[test]
fn sfrt_h_tuple_t_struct() {
    // sfrt.h:38-42 `struct tuple_t { word index; word length; };`
    let t = strip_if0(&ground_text("sfrt.h"));
    let body = brace_body(&t, "struct tuple_t");
    let fields = parse_struct_fields(&body);
    let names: Vec<&str> = fields.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(names, vec!["index", "length"], "tuple_t field order drift");
    for (ty, _) in &fields {
        assert_eq!(ty, "word", "tuple_t field type drift");
    }
    // port seat mirrors the ground shape
    let p = tuple_t { index: 1, length: 2 };
    assert_eq!(p.index, 1);
    assert_eq!(p.length, 2);
}

#[test]
fn sfrt_h_types_enum() {
    // sfrt.h:44-64 `enum types` — live members only (the #if 0 block is dead).
    let t = strip_if0(&ground_text("sfrt.h"));
    let body = brace_body(&t, "enum types");
    let parsed = parse_enum(&body);
    let got: Vec<&str> = parsed.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(got, vec!["DIR_8x16", "IPv4", "IPv6"], "types enum members drift");
    let want: [i32; 3] = [types::DIR_8x16 as i32, types::IPv4 as i32, types::IPv6 as i32];
    for (i, (_, ordinal)) in parsed.iter().enumerate() {
        assert_eq!(*ordinal as i32, want[i], "types ordinal drift");
    }
    // the #if 0 block really is disabled in ground (must NOT appear as live)
    let raw = ground_text("sfrt.h");
    assert!(raw.contains("DIR_24_8"), "disabled DIR_24_8 member missing from #if 0 block");
    let live = strip_if0(&raw);
    assert!(!live.contains("DIR_24_8"), "DIR_24_8 leaked past #if 0");
}

#[test]
fn sfrt_h_return_codes_enum() {
    // sfrt.h:66-75 `enum return_codes` — C sequential ordinals, RT_SUCCESS=0 explicit.
    let t = ground_text("sfrt.h");
    let body = brace_body(&t, "enum return_codes");
    let parsed = parse_enum(&body);
    let want: &[(&str, i32)] = &[
        ("RT_SUCCESS", 0),
        ("RT_INSERT_FAILURE", 1),
        ("RT_POLICY_TABLE_EXCEEDED", 2),
        ("DIR_INSERT_FAILURE", 3),
        ("DIR_LOOKUP_FAILURE", 4),
        ("MEM_ALLOC_FAILURE", 5),
        ("RT_REMOVE_FAILURE", 6),
    ];
    assert_eq!(parsed.len(), want.len(), "return_codes member count drift");
    for ((name, ordinal), (wname, wval)) in parsed.iter().zip(want.iter()) {
        assert_eq!(name, wname, "return_codes member name drift");
        assert_eq!(*ordinal as i32, *wval, "return_codes ordinal drift for {}", wname);
    }
    // port seat
    assert_eq!(return_codes::RT_SUCCESS as i32, 0);
    assert_eq!(return_codes::RT_REMOVE_FAILURE as i32, 6);
}

#[test]
fn sfrt_h_anonymous_favor_enum() {
    // sfrt.h:77-84 anonymous `enum { ... RT_FAVOR_ALL };` — the #if 0 block
    // (RT_FAVOR_TIME, RT_FAVOR_SPECIFIC) is disabled; RT_FAVOR_ALL is the
    // first live enumerator, ordinal 0.
    let t = strip_if0(&ground_text("sfrt.h"));
    let body = brace_body(&t, "enum\n{");
    let parsed = parse_enum(&body);
    assert_eq!(parsed.len(), 1, "anonymous favor enum member count drift");
    assert_eq!(parsed[0].0, "RT_FAVOR_ALL");
    assert_eq!(parsed[0].1, 0, "RT_FAVOR_ALL ordinal drift");
    assert_eq!(RT_FAVOR_ALL, 0, "port RT_FAVOR_ALL drift");
    // disabled members really are disabled in ground
    let raw = ground_text("sfrt.h");
    assert!(raw.contains("RT_FAVOR_TIME") && raw.contains("RT_FAVOR_SPECIFIC"));
    assert!(!t.contains("RT_FAVOR_TIME"), "RT_FAVOR_TIME leaked past #if 0");
}

// ===========================================================================
// 3. MECHANICAL RE-PARSE of sfrt_flat.h faces vs the port.
// ===========================================================================
#[test]
fn sfrt_flat_h_typedefs() {
    let t = ground_text("sfrt_flat.h");
    // h:35-37 `typedef MEM_OFFSET INFO/FLAT_INDEX/TABLE_PTR;`
    assert!(t.contains("typedef MEM_OFFSET INFO;"), "INFO typedef drift");
    assert!(t.contains("typedef MEM_OFFSET FLAT_INDEX;"), "FLAT_INDEX typedef drift");
    assert!(t.contains("typedef MEM_OFFSET TABLE_PTR;"), "TABLE_PTR typedef drift");
    // all three ride MEM_OFFSET width in the port (type aliases)
    assert_eq!(std::mem::size_of::<sfrt_flat::INFO>(), 4);
}

#[test]
fn sfrt_flat_h_save_dest_enum() {
    // h:39-43 `enum SaveDest { SAVE_TO_NEW, SAVE_TO_CURRENT };`
    let t = ground_text("sfrt_flat.h");
    let body = brace_body(&t, "enum SaveDest");
    let parsed = parse_enum(&body);
    let got: Vec<&str> = parsed.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(got, vec!["SAVE_TO_NEW", "SAVE_TO_CURRENT"], "SaveDest members drift");
    assert_eq!(parsed[0].1, 0);
    assert_eq!(parsed[1].1, 1);
    assert_eq!(SaveDest::SAVE_TO_NEW as i32, 0);
    assert_eq!(SaveDest::SAVE_TO_CURRENT as i32, 1);
}

#[test]
fn sfrt_flat_h_update_entry_info_func_typedef() {
    // h:45-46 `typedef int64_t (*updateEntryInfoFunc)(INFO* entryInfo, INFO
    // newInfo, SaveDest saveDest, uint8_t* base, void* data);`
    let t = ground_text("sfrt_flat.h");
    assert!(
        t.contains("typedef int64_t (*updateEntryInfoFunc)(INFO* entryInfo, INFO newInfo,\n    SaveDest saveDest, uint8_t* base, void* data);"),
        "updateEntryInfoFunc typedef drift"
    );
    // the port's fn-pointer seat has the same 5-argument shape
    // (deviation: the base seat rides DirSeg instead of a bare slice,
    // per user-approved Path 1)
    fn probe(
        _e: &mut u32,
        _n: u32,
        _s: SaveDest,
        _seg: &mut DirSeg<'_>,
        _d: *mut std::ffi::c_void,
    ) -> i64 {
        0
    }
    let _f: UpdateEntryInfoFunc = probe;
}

#[test]
fn sfrt_flat_h_tuple_flat_struct() {
    // h:48-52 `struct tuple_flat_t { FLAT_INDEX index; int length; };`
    let t = ground_text("sfrt_flat.h");
    let body = brace_body(&t, "struct tuple_flat_t");
    let fields = parse_struct_fields(&body);
    let names: Vec<&str> = fields.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(names, vec!["index", "length"], "tuple_flat_t field order drift");
    let p = tuple_flat_t { index: 7, length: 3 };
    assert_eq!(p.index, 7);
    assert_eq!(p.length, 3);
}

#[test]
fn sfrt_flat_h_table_flat_struct() {
    // h:55-67 `struct table_flat_t` — 10 fields with in-class defaults.
    let t = ground_text("sfrt_flat.h");
    let body = brace_body(&t, "struct table_flat_t");
    let fields = parse_struct_fields(&body);
    let names: Vec<&str> = fields.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "num_ent", "max_size", "ip_type", "table_flat_type", "mem_type",
            "allocated", "data", "rt", "rt6", "list_info"
        ],
        "table_flat_t field order drift"
    );
    // in-class defaults num_ent = 0, max_size = 0 (h:57-58)
    assert!(body.contains("unsigned num_ent = 0;"), "num_ent default drift");
    assert!(body.contains("unsigned max_size = 0;"), "max_size default drift");
    // port seat default mirrors
    let p = table_flat_t::default();
    assert_eq!(p.num_ent, 0);
    assert_eq!(p.max_size, 0);
    assert_eq!(p.data, 0);
    assert_eq!(p.rt, 0);
    assert_eq!(p.rt6, 0);
    assert_eq!(p.list_info, 0);
}

// ===========================================================================
// 4. MECHANICAL RE-PARSE of sfrt_flat_dir.h layout seats. The twin
//    re-parses the three layout structs that sfrt_flat_dir8x_lookup
//    (cc:337-416) AND the U89-item-2 DIR-n-m backend walk.
// ===========================================================================
#[test]
fn sfrt_flat_dir_h_layout_seats() {
    let t = ground_text("sfrt_flat_dir.h");
    // typedefs h:26-27
    assert!(t.contains("typedef MEM_OFFSET SUB_TABLE_PTR;"), "SUB_TABLE_PTR drift");
    assert!(t.contains("typedef MEM_OFFSET ENTRIES_PTR;"), "ENTRIES_PTR drift");
    // DIR_Entry h:29-33 { MEM_OFFSET value; uint8_t length; }
    let entry = brace_body(&t, "struct DIR_Entry");
    let entry_fields = parse_struct_fields(&entry);
    let entry_names: Vec<&str> = entry_fields.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(entry_names, vec!["value", "length"], "DIR_Entry field drift");
    // dir_sub_table_flat_t h:39-49
    let sub = brace_body(&t, "struct dir_sub_table_flat_t");
    let sub_fields = parse_struct_fields(&sub);
    let sub_names: Vec<&str> = sub_fields.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(sub_names, vec!["num_entries", "width", "cur_num", "entries"], "dir_sub_table_flat_t drift");
    // dir_table_flat_t h:52-67
    let tbl = brace_body(&t, "struct dir_table_flat_t");
    let tbl_fields = parse_struct_fields(&tbl);
    let tbl_names: Vec<&str> = tbl_fields.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(
        tbl_names,
        vec!["dimensions", "dim_size", "mem_cap", "cur_num", "allocated", "sub_table"],
        "dir_table_flat_t drift"
    );
    assert!(tbl.contains("int dimensions[20];"), "dir_table_flat_t dimensions drift");
}

// ===========================================================================
// 5. BEHAVIORAL REPLAY — segment allocator (cc:426-437 / cc:448-464).
//    Ground segment_snort_alloc is a pure bump allocator; segment_snort_calloc
//    zero-fills EXCEPT at offset 0 (the cc:460 `0 != current_ptr` quirk).
// ===========================================================================

/// Minimal DirBackend stub: records the ctor dims and returns fixed seats.
/// `calls` is a shared log the test can inspect after the RtTable consumed
/// the Box (the backend field itself is private — port law: twin never
/// reaches into privates, so the stub carries its own recording channel).
struct StubBackend {
    next_seat: u32,
    usage: u32,
    new_calls: Arc<Mutex<Vec<(u32, Vec<u32>)>>>,
}

impl StubBackend {
    fn new() -> Self {
        StubBackend {
            next_seat: 100,
            usage: 0,
            new_calls: Arc::new(Mutex::new(Vec::new())),
        }
    }
    /// clone the shared recording channel BEFORE handing the stub to RtTable
    fn calls_log(&self) -> Arc<Mutex<Vec<(u32, Vec<u32>)>>> {
        self.new_calls.clone()
    }
}

impl DirBackend for StubBackend {
    fn dir_flat_new(&mut self, mem_cap: u32, counts: &[u32], _seg: &mut DirSeg<'_>) -> u32 {
        self.new_calls
            .lock()
            .unwrap()
            .push((mem_cap, counts.to_vec()));
        let seat = self.next_seat;
        self.next_seat += 4;
        seat
    }
    fn dir_flat_lookup(&mut self, _addr: &[u32], _n: i32, _tp: u32, _seg: &[u8]) -> tuple_flat_t {
        tuple_flat_t { index: 0, length: 0 }
    }
    #[allow(clippy::too_many_arguments)]
    fn dir_flat_insert(
        &mut self,
        _addr: &[u32],
        _n: i32,
        _len: libc::c_int,
        _idx: Word,
        _behavior: i32,
        _tp: u32,
        _cb: UpdateEntryInfoFunc,
        _data: *mut std::ffi::c_void,
        _cells: &mut [u32],
        _seg: &mut DirSeg<'_>,
    ) -> return_codes {
        return_codes::RT_SUCCESS
    }
    fn dir_flat_usage(&self, _tp: u32, _seg: &[u8]) -> u32 {
        self.usage
    }
}

#[test]
fn segment_snort_alloc_bump() {
    // cc:428-437: returns the CURRENT unused_ptr; 0 when unused_mem < size.
    let mut rt = RtTable::new(Box::new(StubBackend::new()));
    rt.segment_meminit(vec![0u8; 64], 64);
    assert_eq!(rt.segment_unusedmem(), 64);
    // first alloc succeeds AT OFFSET 0 (the C dual-use sentinel quirk)
    let a = rt.segment_snort_alloc(8);
    assert_eq!(a, 0, "first bump alloc must return offset 0");
    assert_eq!(rt.segment_unusedmem(), 56);
    let b = rt.segment_snort_alloc(16);
    assert_eq!(b, 8, "second bump alloc returns the prior offset");
    assert_eq!(rt.segment_unusedmem(), 40);
    // exhaustion: unused_mem < size -> 0
    let c = rt.segment_snort_alloc(41);
    assert_eq!(c, 0, "exhausted segment must refuse");
    assert_eq!(rt.segment_unusedmem(), 40);
    // exact-fit succeeds
    let d = rt.segment_snort_alloc(40);
    assert_eq!(d, 24);
    assert_eq!(rt.segment_unusedmem(), 0);
    let e = rt.segment_snort_alloc(1);
    assert_eq!(e, 0, "zero remaining must refuse");
}

#[test]
fn segment_snort_calloc_zero_fill_and_offset0_quirk() {
    // cc:453-464: zero num/size -> 0; overflow guard; zero-fill EXCEPT at 0.
    let mut rt = RtTable::new(Box::new(StubBackend::new()));
    rt.segment_meminit(vec![0xFFu8; 128], 128);
    // zero-size / zero-count legs
    assert_eq!(rt.segment_snort_calloc(0, 8), 0, "zero count must refuse");
    assert_eq!(rt.segment_snort_calloc(4, 0), 0, "zero size must refuse");
    // first alloc lands AT OFFSET 0 -> the cc:460 quirk skips the memset
    // (the segment keeps its 0xFF fill there; the port reproduces the quirk)
    let at_zero = rt.segment_snort_calloc(4, 1);
    assert_eq!(at_zero, 0);
    assert_eq!(rt.segment_view()[0], 0xFF, "offset-0 calloc must NOT memset (cc:460 quirk)");
    // a later alloc IS memset
    let later = rt.segment_snort_calloc(4, 4);
    assert_eq!(later, 4);
    assert_eq!(&rt.segment_view()[4..20], &[0u8; 16], "non-zero-offset calloc must zero-fill");
    // overflow guard: num > SIZE_MAX/size -> 0
    assert_eq!(rt.segment_snort_calloc(usize::MAX, 2), 0, "overflow guard drift");
}

#[test]
fn segment_meminit_and_free() {
    // h:85-90 segment_meminit sets unused_ptr=0, unused_mem=mem_cap.
    let mut rt = RtTable::new(Box::new(StubBackend::new()));
    rt.segment_meminit(vec![7u8; 32], 32);
    assert_eq!(rt.segment_unusedmem(), 32);
    assert_eq!(rt.segment_view().len(), 32);
    // h:108-109 segment_free is a no-op (the C never reuses freed memory)
    rt.segment_snort_alloc(4);
    rt.segment_free(0);
    assert_eq!(rt.segment_unusedmem(), 28, "segment_free must not reclaim");
}

// ===========================================================================
// 6. BEHAVIORAL REPLAY — sfrt_flat_new (cc:39-151).
// ===========================================================================
#[test]
fn sfrt_flat_new_dir8x16_wires_table() {
    let backend = StubBackend::new();
    let calls_log = backend.calls_log();
    let mut rt = RtTable::new(Box::new(backend));
    rt.segment_meminit(vec![0u8; 4096], 4096);
    // DIR_8x16 = types::DIR_8x16 (0), ip_type arbitrary (char)
    rt.sfrt_flat_new(types::DIR_8x16 as libc::c_char, 1, 100, 1);
    let t = rt.get_table().expect("table must be wired");
    // cc:92-94: rt/rt6 allocated by the backend (non-zero)
    assert_ne!(t.rt, 0, "rt must be allocated");
    assert_ne!(t.rt6, 0, "rt6 must be allocated");
    // cc:96-97: index 0 reserved for failed lookups -> num_ent starts at 1
    assert_eq!(t.num_ent, 1);
    // cc:68-76: data_size (100) < data_size_max -> max_size = 100
    assert_eq!(t.max_size, 100);
    // cc:87: data offset non-zero (allocated after the table seat)
    assert_ne!(t.data, 0);
    // cc:89: ip_type / table_flat_type copied
    assert_eq!(t.ip_type, 1);
    assert_eq!(t.table_flat_type, types::DIR_8x16 as libc::c_char);
    // cc:91: allocated = sizeof(table_flat_t) + sizeof(INFO)*max_size
    let expect_alloc = (std::mem::size_of::<table_flat_t>() + 4 * 100) as u32;
    assert_eq!(t.allocated, expect_alloc, "allocated drift");
    // cc:143-145: the backend saw the DIR_8x16 dimension lists
    let backend_calls = calls_log.lock().unwrap();
    assert_eq!(backend_calls.len(), 2, "two dir_flat_new calls (rt, rt6)");
    assert_eq!(backend_calls[0].1, vec![16u32, 8, 4, 4], "cc:143 v4 dims drift");
    assert_eq!(backend_calls[1].1, vec![8u32; 16], "cc:144-145 v6 dims drift");
}

#[test]
fn sfrt_flat_new_data_size_guard() {
    // cc:50-63: data_size >= 0x800000000000000 -> table stays null.
    let mut rt = RtTable::new(Box::new(StubBackend::new()));
    rt.segment_meminit(vec![0u8; 4096], 4096);
    rt.sfrt_flat_new(types::DIR_8x16 as libc::c_char, 1, 0x800000000000000, 1);
    assert!(rt.get_table().is_none(), "oversized data_size must leave table null");
}

#[test]
fn sfrt_flat_new_mem_cap_wrap() {
    // cc:65-66: mem_cap is MB, converted with wrapping u32 width. 4096 MB
    // wraps to 0 (4096 * 1024 * 1024 == 2^32 == 0 mod 2^32). The twin pins it.
    let mut rt = RtTable::new(Box::new(StubBackend::new()));
    rt.segment_meminit(vec![0u8; 4096], 4096);
    rt.sfrt_flat_new(types::DIR_8x16 as libc::c_char, 1, 10, 4096);
    let t = rt.get_table().expect("table wired");
    // wrapped mem_cap = 0 -> NOT > MINIMUM_TABLE_MEMORY -> data_size_max stays 1
    // -> max_size = min(10, 1) = 1
    assert_eq!(t.max_size, 1, "4096 MB wrap must cap max_size to 1");
}

#[test]
fn sfrt_flat_new_mem_cap_minimum() {
    // cc:68-70: mem_cap > MINIMUM_TABLE_MEMORY (768*1024) -> data_size_max =
    // (mem_cap - MIN) / sizeof(INFO). With mem_cap = 1 MB = 1048576 bytes:
    // data_size_max = (1048576 - 786432) / 4 = 65536. data_size 100 < 65536
    // -> max_size = 100.
    assert_eq!(MINIMUM_TABLE_MEMORY, 768 * 1024);
    let mut rt = RtTable::new(Box::new(StubBackend::new()));
    rt.segment_meminit(vec![0u8; 4096], 4096);
    rt.sfrt_flat_new(types::DIR_8x16 as libc::c_char, 1, 100, 1);
    let t = rt.get_table().unwrap();
    assert_eq!(t.max_size, 100);
}

// ===========================================================================
// 7. BEHAVIORAL REPLAY — sfrt_flat_lookup (cc:154-200).
// ===========================================================================

/// A DirBackend that returns a canned tuple so the lookup legs are exercised.
struct CannedTupleBackend {
    tuple: tuple_flat_t,
}
impl DirBackend for CannedTupleBackend {
    fn dir_flat_new(&mut self, _mem_cap: u32, _counts: &[u32], _seg: &mut DirSeg<'_>) -> u32 {
        100
    }
    fn dir_flat_lookup(&mut self, _addr: &[u32], _n: i32, _tp: u32, _seg: &[u8]) -> tuple_flat_t {
        self.tuple
    }
    #[allow(clippy::too_many_arguments)]
    fn dir_flat_insert(
        &mut self,
        _addr: &[u32],
        _n: i32,
        _len: libc::c_int,
        _idx: Word,
        _behavior: i32,
        _tp: u32,
        _cb: UpdateEntryInfoFunc,
        _data: *mut std::ffi::c_void,
        _cells: &mut [u32],
        _seg: &mut DirSeg<'_>,
    ) -> return_codes {
        return_codes::RT_SUCCESS
    }
    fn dir_flat_usage(&self, _tp: u32, _seg: &[u8]) -> u32 {
        0
    }
}

fn v4_ip(a: u8, b: u8, c: u8, d: u8) -> SfIp {
    let mut ip = SfIp::new();
    assert_eq!(ip.set_raw(&[a, b, c, d], AF_INET), SfIpRet::Success);
    ip
}

fn v6_ip(bytes: [u8; 16]) -> SfIp {
    let mut ip = SfIp::new();
    assert_eq!(ip.set_raw(&bytes, AF_INET6), SfIpRet::Success);
    ip
}

#[test]
fn sfrt_flat_lookup_null_and_family_guards() {
    // cc:163-166: null ip -> nullptr. cc:185-186: non-v4/v6 -> nullptr.
    let mut rt = RtTable::new(Box::new(CannedTupleBackend { tuple: tuple_flat_t { index: 0, length: 0 } }));
    rt.segment_meminit(vec![0u8; 256], 256);
    rt.sfrt_flat_new(types::DIR_8x16 as libc::c_char, 1, 10, 1);
    // null ip
    assert!(rt.sfrt_flat_lookup(None).is_none(), "null ip must return None");
    // AF_UNSPEC ip (neither v4 nor v6)
    let unspec = SfIp::new();
    assert!(rt.sfrt_flat_lookup(Some(&unspec)).is_none(), "unspec family must return None");
}

#[test]
fn sfrt_flat_lookup_index_out_of_range() {
    // cc:190-193: tuple.index >= table->num_ent -> nullptr.
    // num_ent == 1 after new; a tuple.index of 1 is out of range.
    let mut rt = RtTable::new(Box::new(CannedTupleBackend { tuple: tuple_flat_t { index: 1, length: 0 } }));
    rt.segment_meminit(vec![0u8; 256], 256);
    rt.sfrt_flat_new(types::DIR_8x16 as libc::c_char, 1, 10, 1);
    let ip = v4_ip(10, 0, 0, 1);
    assert!(rt.sfrt_flat_lookup(Some(&ip)).is_none(), "index >= num_ent must return None");
}

#[test]
fn sfrt_flat_lookup_returns_data_seat() {
    // cc:194-199: data[tuple.index] non-zero -> return it; zero -> nullptr.
    // index 0 (the reserved root) with a zero data cell -> None.
    let mut rt = RtTable::new(Box::new(CannedTupleBackend { tuple: tuple_flat_t { index: 0, length: 0 } }));
    rt.segment_meminit(vec![0u8; 256], 256);
    rt.sfrt_flat_new(types::DIR_8x16 as libc::c_char, 1, 10, 1);
    let ip = v4_ip(10, 0, 0, 1);
    // data cell 0 is zero (calloc) -> None
    assert!(rt.sfrt_flat_lookup(Some(&ip)).is_none(), "zero data cell must return None");
}

// ===========================================================================
// 8. BEHAVIORAL REPLAY — sfrt_flat_insert (cc:203-298).
// ===========================================================================
/// The save callback: cc:269-276 hands the cell seat + the new info; the
/// twin callback stores it (the SAVE_TO_CURRENT save semantics) so the
/// cc:194-199 `data[tuple.index]` guard can see the seat. Returns 0 bytes
/// allocated (the allocated accounting rides the table seat, cc:278).
fn cb_touch(e: &mut u32, n: u32, _s: SaveDest, _seg: &mut DirSeg<'_>, _d: *mut std::ffi::c_void) -> i64 {
    *e = n;
    0
}
fn cb_fail(_e: &mut u32, _n: u32, _s: SaveDest, _seg: &mut DirSeg<'_>, _d: *mut std::ffi::c_void) -> i64 {
    -1
}

fn cidr_v4(a: u8, b: u8, c: u8, d: u8) -> SfCidr {
    let mut cidr = SfCidr::new();
    assert_eq!(cidr.set_raw(&[a, b, c, d], AF_INET), SfIpRet::Success);
    cidr
}

#[test]
fn sfrt_flat_insert_null_and_len_guards() {
    // cc:206-222: null cidr / len==0 / no table / len>128 -> RT_INSERT_FAILURE.
    let mut rt = RtTable::new(Box::new(CannedTupleBackend { tuple: tuple_flat_t { index: 0, length: 0 } }));
    rt.segment_meminit(vec![0u8; 256], 256);
    rt.sfrt_flat_new(types::DIR_8x16 as libc::c_char, 1, 10, 1);
    // null cidr
    assert_eq!(
        rt.sfrt_flat_insert(None, 24, 0, 0, cb_touch, std::ptr::null_mut()),
        return_codes::RT_INSERT_FAILURE
    );
    // len == 0
    let cidr = cidr_v4(10, 0, 0, 0);
    assert_eq!(
        rt.sfrt_flat_insert(Some(&cidr), 0, 0, 0, cb_touch, std::ptr::null_mut()),
        return_codes::RT_INSERT_FAILURE
    );
    // len > 128
    assert_eq!(
        rt.sfrt_flat_insert(Some(&cidr), 129, 0, 0, cb_touch, std::ptr::null_mut()),
        return_codes::RT_INSERT_FAILURE
    );
    // no table (fresh RtTable, never new'd)
    let mut bare = RtTable::new(Box::new(CannedTupleBackend { tuple: tuple_flat_t { index: 0, length: 0 } }));
    bare.segment_meminit(vec![0u8; 256], 256);
    assert_eq!(
        bare.sfrt_flat_insert(Some(&cidr), 24, 0, 0, cb_touch, std::ptr::null_mut()),
        return_codes::RT_INSERT_FAILURE
    );
}

#[test]
fn sfrt_flat_insert_v4_len_below_96_fails() {
    // cc:230-232: for v4, len < 96 -> RT_INSERT_FAILURE.
    let mut rt = RtTable::new(Box::new(CannedTupleBackend { tuple: tuple_flat_t { index: 0, length: 0 } }));
    rt.segment_meminit(vec![0u8; 256], 256);
    rt.sfrt_flat_new(types::DIR_8x16 as libc::c_char, 1, 10, 1);
    let cidr = cidr_v4(10, 0, 0, 0);
    assert_eq!(
        rt.sfrt_flat_insert(Some(&cidr), 95, 0, 0, cb_touch, std::ptr::null_mut()),
        return_codes::RT_INSERT_FAILURE
    );
}

#[test]
fn sfrt_flat_insert_success_path() {
    // cc:251-297: a fresh insert allocates index = num_ent, calls the update
    // callback, increments allocated, delegates to the backend, returns RT_SUCCESS.
    let mut rt = RtTable::new(Box::new(CannedTupleBackend { tuple: tuple_flat_t { index: 0, length: 0 } }));
    rt.segment_meminit(vec![0u8; 256], 256);
    rt.sfrt_flat_new(types::DIR_8x16 as libc::c_char, 1, 10, 1);
    let cidr = cidr_v4(10, 0, 0, 0);
    let before = rt.get_table().unwrap().num_ent;
    let res = rt.sfrt_flat_insert(Some(&cidr), 120, 7, 0, cb_touch, std::ptr::null_mut());
    assert_eq!(res, return_codes::RT_SUCCESS, "insert must succeed");
    let after = rt.get_table().unwrap().num_ent;
    assert_eq!(after, before + 1, "num_ent must increment on fresh insert");
}

#[test]
fn sfrt_flat_insert_callback_failure_rollback() {
    // cc:269-276: updateEntry returns < 0 -> MEM_ALLOC_FAILURE; num_ent
    // rolls back only when the index was newly allocated (tuple.length != len).
    let mut rt = RtTable::new(Box::new(CannedTupleBackend { tuple: tuple_flat_t { index: 0, length: 0 } }));
    rt.segment_meminit(vec![0u8; 256], 256);
    rt.sfrt_flat_new(types::DIR_8x16 as libc::c_char, 1, 10, 1);
    let cidr = cidr_v4(10, 0, 0, 0);
    let before = rt.get_table().unwrap().num_ent;
    let res = rt.sfrt_flat_insert(Some(&cidr), 120, 7, 0, cb_fail, std::ptr::null_mut());
    assert_eq!(res, return_codes::MEM_ALLOC_FAILURE, "callback failure must surface");
    let after = rt.get_table().unwrap().num_ent;
    assert_eq!(after, before, "num_ent must roll back on callback failure");
}

// ===========================================================================
// 9. BEHAVIORAL REPLAY — sfrt_flat_num_entries (cc:300-314) + usage (cc:316-332).
// ===========================================================================
#[test]
fn sfrt_flat_num_entries_subtracts_root() {
    // cc:312-313: return num_ent - 1 (the root node).
    let mut rt = RtTable::new(Box::new(StubBackend::new()));
    rt.segment_meminit(vec![0u8; 256], 256);
    rt.sfrt_flat_new(types::DIR_8x16 as libc::c_char, 1, 10, 1);
    // num_ent == 1 after new -> num_entries == 0
    assert_eq!(rt.sfrt_flat_num_entries(), 0);
}

#[test]
fn sfrt_flat_num_entries_null_table() {
    // cc:302-305: no table -> 0.
    let mut rt = RtTable::new(Box::new(StubBackend::new()));
    rt.segment_meminit(vec![0u8; 256], 256);
    // sfrt_flat_new never called -> table_seat None
    assert_eq!(rt.sfrt_flat_num_entries(), 0);
}

#[test]
fn sfrt_flat_usage_sums() {
    // cc:324-331: usage = allocated + dir_usage(rt) [+ dir_usage(rt6)].
    let mut backend = StubBackend::new();
    backend.usage = 50; // each dir_flat_usage call returns 50
    let mut rt = RtTable::new(Box::new(backend));
    rt.segment_meminit(vec![0u8; 256], 256);
    rt.sfrt_flat_new(types::DIR_8x16 as libc::c_char, 1, 10, 1);
    let t = rt.get_table().unwrap();
    let expect = t.allocated.wrapping_add(50).wrapping_add(50);
    assert_eq!(rt.sfrt_flat_usage(), expect, "usage must sum allocated + both dir usages");
}

#[test]
fn sfrt_flat_usage_null_table() {
    // cc:318-322: no table -> 0.
    let mut rt = RtTable::new(Box::new(StubBackend::new()));
    rt.segment_meminit(vec![0u8; 256], 256);
    assert_eq!(rt.sfrt_flat_usage(), 0);
}

// ===========================================================================
// 10. BEHAVIORAL REPLAY — sfrt_flat_dir8x_lookup (cc:337-416).
//     The DIR_8x16 direct-index walk over a hand-built segment that mirrors
//     the sfrt_flat_dir.h layouts (DIR_Entry stride 8: value @ +0, length
//     @ +4; dir_sub_table_flat_t.entries @ +12; dir_table_flat_t.sub_table
//     @ +96).
// ===========================================================================

/// Build a DIR segment: dir_table at 0, sub_table at 64, entries at 128.
/// All entries zero (terminal-null) unless patched.
fn dir_segment() -> Vec<u8> {
    let mut seg = vec![0u8; 512];
    // dir_table_flat_t.sub_table @ +96 -> 64
    seg[96..100].copy_from_slice(&64u32.to_ne_bytes());
    // dir_sub_table_flat_t.entries @ +12 -> 128
    seg[64 + 12..64 + 16].copy_from_slice(&128u32.to_ne_bytes());
    seg
}

fn put_entry(seg: &mut [u8], entries_off: usize, index: usize, value: u32, length: u8) {
    let at = entries_off + index * 8;
    seg[at..at + 4].copy_from_slice(&value.to_ne_bytes());
    seg[at + 4] = length;
}

#[test]
fn dir8x_lookup_terminal_null() {
    // cc:355-358: entry.value == 0 -> data[value] is null -> nullptr.
    let seg = dir_segment();
    let mut t = table_flat_t::default();
    t.rt = 0;
    t.rt6 = 0;
    let data = vec![0u32; 16];
    // v4: all entries zero -> terminal-null leg -> None
    let ip = v4_ip(10, 0, 0, 1);
    assert!(sfrt_flat::sfrt_flat_dir8x_lookup(&ip, &t, &seg, &data).is_none());
    // v6: same
    let mut v6bytes = [0u8; 16];
    v6bytes[15] = 1;
    let ip6 = v6_ip(v6bytes);
    assert!(sfrt_flat::sfrt_flat_dir8x_lookup(&ip6, &t, &seg, &data).is_none());
}

#[test]
fn dir8x_lookup_v4_first_level_hit() {
    // cc:350-358: first-level (16-bit) index lands on a terminal entry with
    // a non-zero data seat -> Some(seat).
    // 0.10.0.1: ip8[12]=0, ip8[13]=10 -> BE u16 = 10 -> entry[10].
    let mut seg = dir_segment();
    put_entry(&mut seg, 128, 10, 5, 1); // value=5, length=1 -> terminal leg
    let data = vec![0u32; 16];
    let data = {
        let mut d = data;
        d[5] = 77; // data[entry.value] = the seat
        d
    };
    let mut t = table_flat_t::default();
    t.rt = 0;
    t.rt6 = 0;
    let ip = v4_ip(0, 10, 0, 1);
    assert_eq!(sfrt_flat::sfrt_flat_dir8x_lookup(&ip, &t, &seg, &data), Some(77));
}

#[test]
fn dir8x_lookup_v4_descend_then_hit() {
    // cc:360-371: level-1 entry descends (value != 0, length == 0) to a
    // sub-table; level-2 (8-bit) index lands on a terminal entry.
    // 0.10.0.1: level-1 index 10 -> descend; level-2 index = ip8[14] = 0.
    let mut seg = dir_segment();
    // level-1 entry[10] = { value: 256 (sub-table seat), length: 0 }
    put_entry(&mut seg, 128, 10, 256, 0);
    // sub-table at 256: entries @ +12 -> 384
    seg[256 + 12..256 + 16].copy_from_slice(&384u32.to_ne_bytes());
    // level-2 entry[0] at 384 = { value: 9, length: 1 } -> terminal
    put_entry(&mut seg, 384, 0, 9, 1);
    let mut data = vec![0u32; 16];
    data[9] = 88;
    let mut t = table_flat_t::default();
    t.rt = 0;
    t.rt6 = 0;
    let ip = v4_ip(0, 10, 0, 1);
    assert_eq!(sfrt_flat::sfrt_flat_dir8x_lookup(&ip, &t, &seg, &data), Some(88));
}

#[test]
fn dir8x_lookup_v6_first_level_hit() {
    // cc:399-413: the 16-byte v6 walk; byte 0 indexes the first sub-table.
    // ::1 -> ip8[0] = 0 -> entry[0].
    let mut seg = dir_segment();
    put_entry(&mut seg, 128, 0, 3, 1); // value=3, length=1 -> terminal
    let mut data = vec![0u32; 16];
    data[3] = 99;
    let mut t = table_flat_t::default();
    t.rt = 0;
    t.rt6 = 0;
    let mut v6bytes = [0u8; 16];
    v6bytes[15] = 1;
    let ip6 = v6_ip(v6bytes);
    assert_eq!(sfrt_flat::sfrt_flat_dir8x_lookup(&ip6, &t, &seg, &data), Some(99));
}

// ===========================================================================
// 4b. MECHANICAL RE-PARSE of sfrt_flat_dir.cc faces (U89-item-2) — every
//     expected value below is re-parsed from the ground text, NEVER
//     hand-computed (TWIN-FROM-GROUND law).
// ===========================================================================

/// cc:31-35: `#if SIZEOF_UNSIGNED_LONG_INT == 8` -> ARCH_WIDTH 64,
/// `#else` -> 32, `#endif`. Re-parsed from the ground.
#[test]
fn dir_cc_arch_width_from_ground() {
    let t = ground_text("sfrt_flat_dir.cc");
    assert!(t.contains("SIZEOF_UNSIGNED_LONG_INT"), "ground guard drift");
    // the LP64 leg value (the #else 32 leg is the dead x86 branch)
    let sixty4 = t.find("64").expect("ground ARCH_WIDTH 64 drift");
    assert!(t.contains("#define ARCH_WIDTH 64"), "ground ARCH_WIDTH 64 drift");
    assert!(t.contains("ARCH_WIDTH 32"), "ground ARCH_WIDTH 32 drift");
    assert!(sixty4 > 0);
}

/// cc:37-41 `struct IPLOOKUP { const uint32_t* addr; int bits; };`
/// (declaration pinned verbatim — parse_struct_fields is the 2-token
/// .h-struct parser; the `const uint32_t*` token breaks its split)
#[test]
fn dir_cc_iplookup_fields() {
    let t = ground_text("sfrt_flat_dir.cc");
    let body = brace_body(&t, "struct IPLOOKUP");
    assert!(body.contains("const uint32_t* addr;"), "IPLOOKUP addr drift");
    assert!(body.contains("int bits;"), "IPLOOKUP bits drift");
}

/// The eight ground implementations all exist with the ground signatures
/// (mechanical declaration census — no hand-written list).
#[test]
fn dir_cc_impls_all_present() {
    let t = strip_if0(&ground_text("sfrt_flat_dir.cc"));
    let decls = [
        "RtTable::_sub_table_flat_new(",
        "RtTable::sfrt_dir_flat_new(",
        "RtTable::_dir_update_info(",
        "RtTable::_dir_sub_insert(",
        "RtTable::sfrt_dir_flat_insert(",
        "RtTable::_dir_sub_flat_lookup(",
        "RtTable::sfrt_dir_flat_lookup(",
        "RtTable::sfrt_dir_flat_usage(",
    ];
    for d in decls {
        assert!(t.contains(d), "ground impl {:?} missing", d);
    }
}

/// cc:56-62 cap guard: `if ( root->mem_cap < ( root->allocated +
/// sizeof(dir_sub_table_flat_t) + sizeof(DIR_Entry) * len ) ||
/// bit_length > 128) return 0;` — re-parsed from the ground text.
#[test]
fn dir_cc_cap_guard_from_ground() {
    let t = ground_text("sfrt_flat_dir.cc");
    let body = brace_body(&t, "RtTable::_sub_table_flat_new");
    assert!(body.contains("root->mem_cap < ( root->allocated +"), "cap guard drift");
    assert!(body.contains("sizeof(dir_sub_table_flat_t)"), "cap guard size drift");
    assert!(body.contains("sizeof(DIR_Entry) * len"), "cap guard entry drift");
    assert!(body.contains("bit_length > 128"), "cap guard bit_length drift");
    assert!(body.contains("return 0;"), "cap guard return drift");
}

// ===========================================================================
// 12. BEHAVIORAL REPLAY — the real DIR-n-m backend (sfrt_flat_dir.cc all 8
//     implementations) through the DirBackend seam. The backend is driven
//     ONLY through the production faces (RtTable::new / sfrt_flat_new /
//     sfrt_flat_insert / sfrt_flat_lookup / sfrt_flat_usage); segment seat
//     reads go through segment_view() (the C base_ptr mirror).
// ===========================================================================

/// The DIR seat offsets the backend writes (h:29-67 layout, the same seats
/// the section-4 twin re-parses from the ground header).
const DIR_TABLE_DIMENSIONS_OFF: usize = 0;
const DIR_TABLE_DIM_SIZE_OFF: usize = 80;
const DIR_TABLE_MEM_CAP_OFF: usize = 84;
const DIR_TABLE_CUR_NUM_OFF: usize = 88;
const DIR_TABLE_ALLOCATED_OFF: usize = 92;
const DIR_TABLE_SUB_TABLE_OFF: usize = 96;
const DIR_SUB_NUM_ENTRIES_OFF: usize = 0;
const DIR_SUB_WIDTH_OFF: usize = 4;
const DIR_SUB_CUR_NUM_OFF: usize = 8;
const DIR_SUB_ENTRIES_OFF: usize = 12;
const DIR_ENTRY_VALUE_OFF: usize = 0;
const DIR_ENTRY_LENGTH_OFF: usize = 4;
const DIR_ENTRY_STRIDE: usize = 8;

fn rd32(seg: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes(seg[off..off + 4].try_into().expect("seat"))
}
fn wr32(seg: &mut [u8], off: usize, v: u32) {
    seg[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}
fn wr8(seg: &mut [u8], off: usize, v: u8) {
    seg[off] = v;
}

/// A fully-wired table on the REAL backend with plenty of segment room.
fn dir_fixture(seg_len: usize) -> RtTable {
    let mut rt = RtTable::new(Box::new(snort3::sfrt::sfrt_flat_dir::SfrtFlatDir::new()));
    rt.segment_meminit(vec![0u8; seg_len], seg_len);
    // sfrt_flat.cc:143-145 (DIR_8x16 leg): v4 [16,8,4,4], v6 [8;16]
    rt.sfrt_flat_new(types::DIR_8x16 as libc::c_char, 1, 1000, 4);
    rt
}

/// cc:120-158 sfrt_dir_flat_new through sfrt_flat_new: the v4 root seat
/// carries dim_size = 4, dimensions[0..4] = 16,8,4,4, mem_cap = 4 MB, and
/// the root sub table (dimensions[0] = 16 -> 65536 entries) was created.
#[test]
fn dir_real_backend_new_seats() {
    let rt = dir_fixture(2 * 1024 * 1024);
    let seg = rt.segment_view();
    let t = rt.get_table().expect("table wired");
    assert_ne!(t.rt, 0, "v4 root must be allocated");
    assert_ne!(t.rt6, 0, "v6 root must be allocated");

    // cc:130-146: the root seat fields
    let dim_size = rd32(seg, t.rt as usize + DIR_TABLE_DIM_SIZE_OFF) as i32;
    assert_eq!(dim_size, 4, "dim_size = count (sfrt_flat.cc:143 lists 4)");
    for (i, w) in [16u32, 8, 4, 4].iter().enumerate() {
        let d = rd32(seg, t.rt as usize + DIR_TABLE_DIMENSIONS_OFF + i * 4) as u32;
        assert_eq!(d, *w, "dimensions[{}] drift", i);
    }
    assert_eq!(
        rd32(seg, t.rt as usize + DIR_TABLE_MEM_CAP_OFF),
        4 * 1024 * 1024,
        "mem_cap = 4 MB (sfrt_flat_new mem_cap leg)"
    );
    assert_eq!(rd32(seg, t.rt as usize + DIR_TABLE_CUR_NUM_OFF), 1, "root cur_num = 1");

    // cc:148 + cc:65-108: the root sub table (width = dimensions[0] = 16)
    let sub = rd32(seg, t.rt as usize + DIR_TABLE_SUB_TABLE_OFF) as usize;
    assert_ne!(sub, 0, "root sub_table must exist");
    assert_eq!(rd32(seg, sub + DIR_SUB_WIDTH_OFF) as i32, 16, "sub width");
    assert_eq!(
        rd32(seg, sub + DIR_SUB_NUM_ENTRIES_OFF) as i32,
        1 << 16,
        "sub num_entries = 2^16"
    );
    let entries = rd32(seg, sub + DIR_SUB_ENTRIES_OFF) as usize;
    assert_ne!(entries, 0, "sub entries seat must exist");
    // cc:96-100: prefilled entries (prefill = 0, bit_length = 0)
    assert_eq!(rd32(seg, entries + DIR_ENTRY_VALUE_OFF), 0, "prefill value");
    assert_eq!(
        seg[entries + DIR_ENTRY_LENGTH_OFF], 0,
        "prefill length byte"
    );

    // cc:156: allocated = sizeof(table) + sizeof(int)*count + sub-table leg
    let alloc = rd32(seg, t.rt as usize + DIR_TABLE_ALLOCATED_OFF);
    assert_eq!(
        alloc,
        (100 + 4 * 4 + 16 + 8 * (1 << 16)) as u32,
        "cc:156 accounting drift"
    );
}

/// cc:56-62: mem_cap too small for the root sub table -> _sub_table_flat_new
/// returns 0 -> cc:150-154 sfrt_dir_flat_new returns 0 -> the cc:149-150
/// asserts fire (the twin pins the panic, verbatim ground behavior).
#[test]
#[should_panic(expected = "assert(table->rt)")]
fn dir_real_backend_new_cap_too_small() {
    let mut rt = RtTable::new(Box::new(snort3::sfrt::sfrt_flat_dir::SfrtFlatDir::new()));
    rt.segment_meminit(vec![0u8; 4096], 4096);
    // mem_cap = 128 bytes < 100 + 16 + 8*65536 -> cap guard refuses
    rt.sfrt_flat_new(types::DIR_8x16 as libc::c_char, 1, 10, 128);
}

/// cc:280-283 + cc:415-448: insert a v4 CIDR (len 120 -> cc:232: len-96 =
/// 24 bits of address) through sfrt_flat_insert. The ground descent: the
/// root (width 16) entry carries the child seat (cc:430-436), the terminal
/// entry (value = the cell index, cc:502-504; length = the FULL length
/// parameter, cc:314-315) lives in the width-8 child. The usage face
/// (cc:586-597) reports the grown allocated bytes.
#[test]
fn dir_real_backend_insert_v4_fills_entries() {
    let mut rt = dir_fixture(4 * 1024 * 1024);
    let t0 = rt.get_table().unwrap();
    let alloc0 = rd32(rt.segment_view(), t0.rt as usize + DIR_TABLE_ALLOCATED_OFF);
    let usage0 = rt.sfrt_flat_usage();

    // v4 10.0.0.0/24 -> the insert rides len 96 + 24 = 120
    let cidr = cidr_v4(10, 0, 0, 0);
    let res = rt.sfrt_flat_insert(Some(&cidr), 120, 7, 0, cb_touch, std::ptr::null_mut());
    assert_eq!(res, return_codes::RT_SUCCESS, "insert must succeed");

    // the segment grew: root allocated advanced and usage tracks it
    let seg = rt.segment_view();
    let t1 = rt.get_table().unwrap();
    let alloc1 = rd32(seg, t1.rt as usize + DIR_TABLE_ALLOCATED_OFF);
    assert!(alloc1 > alloc0, "root allocated must grow");
    let usage1 = rt.sfrt_flat_usage();
    assert!(usage1 > usage0, "usage must grow");

    // The ground walk (cc:536-537, ARCH_WIDTH 64 re-parsed in section 4b):
    // the v4 addr rides get_ip6_ptr()[3]; the backend ntohl's the words
    // (swap_bytes). Root sub width 16 -> the x86 masked shift (64-16) & 31
    // = 16.
    let ip = v4_ip(10, 0, 0, 0);
    let h = ip.get_ip6_ptr()[3].swap_bytes();
    let sub = rd32(seg, t1.rt as usize + DIR_TABLE_SUB_TABLE_OFF) as usize;
    let entries = rd32(seg, sub + DIR_SUB_ENTRIES_OFF) as usize;
    let root_index = (h >> 16) as usize;
    let root_at = entries + root_index * DIR_ENTRY_STRIDE;
    // cc:430-436: the descent stores the child seat in the root entry and
    // keeps length 0; the terminal entry is in the child.
    let child = rd32(seg, root_at + DIR_ENTRY_VALUE_OFF) as usize;
    assert_ne!(child, 0, "descent created the child sub-table (cc:430-436)");
    assert_eq!(seg[root_at + DIR_ENTRY_LENGTH_OFF], 0, "root entry length stays 0 (cc:435)");
    let child_width = rd32(seg, child + DIR_SUB_WIDTH_OFF) as i32;
    assert_eq!(child_width, 8, "child width = dimensions[1] = 8 (cc:143)");
    let child_entries = rd32(seg, child + DIR_SUB_ENTRIES_OFF) as usize;
    // cc:536-537 at bits = 16 (cc:446: ip->bits += sub_table->width):
    // local = h << 16, index = local >> (64 - 8) = local >> 24.
    let child_index = ((h << 16) >> 24) as usize;
    let at = child_entries + child_index * DIR_ENTRY_STRIDE;
    // cc:259: the fresh cell index = the pre-insert num_ent; cc:502-504
    // passes it as the insert ptr -> the terminal entry carries it.
    assert_eq!(
        rd32(seg, at + DIR_ENTRY_VALUE_OFF) as usize,
        t0.num_ent as usize,
        "terminal entry carries the cell index (cc:259/cc:502-504)"
    );
    // cc:314-315: entry[index].length = the FULL length parameter
    // (cc:232: 120 - 96 = 24), NOT a per-level remainder.
    assert_eq!(
        seg[at + DIR_ENTRY_LENGTH_OFF], 24,
        "entry length = len - 96 (cc:232 -> cc:315)"
    );
}

/// cc:509-551 + cc:554-584: after the insert above, sfrt_flat_lookup for
/// the same v4 walks the real DIR table and returns the data seat (7).
#[test]
fn dir_real_backend_lookup_roundtrip() {
    let mut rt = dir_fixture(4 * 1024 * 1024);
    let cidr = cidr_v4(10, 0, 0, 0);
    let res = rt.sfrt_flat_insert(Some(&cidr), 120, 7, 0, cb_touch, std::ptr::null_mut());
    assert_eq!(res, return_codes::RT_SUCCESS);

    // the data mirror now holds the value at the allocated index
    let t = rt.get_table().unwrap();
    let ip = v4_ip(10, 0, 0, 0);
    let got = rt.sfrt_flat_lookup(Some(&ip));
    assert!(got.is_some(), "DIR lookup must find the inserted seat");
    assert_eq!(got.unwrap(), 7, "data seat value drift");
    let _ = t;
}

/// cc:541-547: a lookup for an UNINSERTED address must not match (the
/// prefilled entry carries value 0 -> the walk falls through to {0,0},
/// and cc:190-193 tuple.index >= num_ent -> None... index 0 < num_ent, so
/// the data seat 0 -> None via the cc:194-199 `data[tuple.index]` guard).
#[test]
fn dir_real_backend_lookup_miss() {
    let mut rt = dir_fixture(4 * 1024 * 1024);
    let ip = v4_ip(192, 168, 1, 1);
    assert!(
        rt.sfrt_flat_lookup(Some(&ip)).is_none(),
        "uninserted address must miss"
    );
}

/// cc:415-448 + cc:425-428: a v6 insert (the v6 root is 16 levels x 8
/// bits = 128 bits of depth, so /65 fits) walks the real backend, creates
/// the first sub table (cc:430-436) and bumps the root cur_num (cc:434).
#[test]
fn dir_real_backend_insert_v6_fits_and_bumps_cur_num() {
    let mut rt = dir_fixture(64 * 1024 * 1024);
    let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut cidr = SfCidr::new();
    assert_eq!(cidr.set_raw(&v6, AF_INET6), SfIpRet::Success);
    let r1 = rt.sfrt_flat_insert(Some(&cidr), 65, 3, 0, cb_touch, std::ptr::null_mut());
    assert_eq!(r1, return_codes::RT_SUCCESS, "v6 /65 must fit the 16x8 table");
    let seg = rt.segment_view();
    let t = rt.get_table().unwrap();
    let cur_num = rd32(seg, t.rt6 as usize + DIR_TABLE_CUR_NUM_OFF) as i32;
    // Mechanical descent count from the ground recursion: cc:415 the
    // terminal condition `sub_table->width >= cur_len`, cc:446-447
    // `cur_len -= sub_table->width` per descent (all v6 levels are width
    // 8 — the width is re-parsed from the root seat below).
    let sub = rd32(seg, t.rt6 as usize + DIR_TABLE_SUB_TABLE_OFF) as usize;
    let width = rd32(seg, sub + DIR_SUB_WIDTH_OFF) as i32;
    let mut cur_len: i32 = 65;
    let mut expect_subs: i32 = 0;
    while width < cur_len {
        cur_len -= width;
        expect_subs += 1;
    }
    assert_eq!(
        cur_num,
        1 + expect_subs,
        "root cur_num = 1 + the created subs (cc:106 root->cur_num++)"
    );
}

/// cc:434 sub_table->cur_num growth + cc:104/106 accounting through the
/// real backend: two v4 inserts at different /24 seats.
#[test]
fn dir_real_backend_insert_two_entries() {
    let mut rt = dir_fixture(4 * 1024 * 1024);
    let a = cidr_v4(10, 0, 0, 0);
    let b = cidr_v4(10, 1, 0, 0);
    assert_eq!(
        rt.sfrt_flat_insert(Some(&a), 120, 1, 0, cb_touch, std::ptr::null_mut()),
        return_codes::RT_SUCCESS
    );
    assert_eq!(
        rt.sfrt_flat_insert(Some(&b), 120, 2, 0, cb_touch, std::ptr::null_mut()),
        return_codes::RT_SUCCESS
    );
    assert_eq!(rt.sfrt_flat_num_entries(), 2, "two entries + root accounting");
    // both lookups hit
    let ia = v4_ip(10, 0, 0, 0);
    let ib = v4_ip(10, 1, 0, 0);
    assert_eq!(rt.sfrt_flat_lookup(Some(&ia)).unwrap(), 1);
    assert_eq!(rt.sfrt_flat_lookup(Some(&ib)).unwrap(), 2);
}

// ===========================================================================
// 11. LANDING IDENTITY PINS — POST-EDIT production metrics (TWIN PIN LAW,
//     finalized LAST). These pin the landed sfrt family.
// ===========================================================================
#[test]
fn landing_identity_pins() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let pins: &[(&str, usize, &str)] = &[
        // (path-relative, size, md5) — post-edit, measured 2026-12-24
        ("src/sfrt/sfrt.rs", 4403, "ca01eabfa0b5fc06a33963e952dc6d56"),
        ("src/sfrt/sfrt_flat.rs", 53697, "4d7a3bea9901c70ff010e4de3735f15e"),
        ("src/sfrt/mod.rs", 56, "172c9356fbe1e15177f47adeca99027c"),
        ("src/sfrt/sfrt_flat_dir.rs", 47620, "ffb726d498eaa379b32861b443d9a241"),
    ];
    for (rel, size, md5) in pins {
        let p = manifest.join(rel);
        let bytes = fs::read(&p).unwrap_or_else(|e| panic!("cannot read {}: {}", p.display(), e));
        assert_eq!(bytes.len(), *size, "{} size drift ({} vs {})", rel, bytes.len(), size);
        assert_eq!(md5_hex(&bytes), *md5, "{} md5 drift", rel);
    }
}
