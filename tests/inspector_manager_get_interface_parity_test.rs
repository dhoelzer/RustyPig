// Phase 2 unit 52 twin — InspectorManager::get_interface -> PlugInspect wrapper.
// Ground: src/managers/inspector_manager.cc (1943 L) + inspector_manager.h (139 L).
// get_interface (inspector_manager.cc:1114-1117) is UNCONDITIONAL:
//   PlugInterface* InspectorManager::get_interface(const InspectApi* api)
//   { return new PlugInspect(api); }
// PlugInspect (cc:89-127): base PlugInterface + const InspectApi* api (:126);
//   ctor :92 stores api; lifecycle faces global_init :94-98, global_term :100-104,
//   thread_init :106-110, thread_term :112-116 each guard a real fn-ptr call.
// CITED-DEV (U52): InspectApiRecord carries presence BOOLS for pinit/pterm/
//   tinit/tterm (file_inspect.rs:502-505), so the faces mirror the null-check
//   SHAPE (presence read), not a raw call (U49 precedent). get_context
//   (:123-124 -> new InspectorContext) and instantiate (:118-121 -> ::instantiate
//   free fn :1300) are NOT landed (no Rust InspectorContext; Module/SnortConfig WALLED).

#![allow(dead_code)]

use std::fs;
use std::path::Path;
use std::os::raw::c_void;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
}

fn md5_hex(bytes: &[u8]) -> String {
    // house std-only MD5 (no md5 crate; the house-md5 law)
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
                m[i] = u32::from_le_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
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
    md5_rust(bytes)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

#[expect(non_snake_case)]
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/managers", ground_base())).as_str()
}

fn ground(path: &str) -> String {
    let p = Path::new(GROUND_DIR()).join(path);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read ground {}: {}", p.display(), e))
}

use snort3::managers::inspector_manager::{InspectorManager, PlugInspect};
use snort3::file_api::file_inspect::InspectApiRecord;

// ---- ground identity pins ----

#[test]
fn ground_inspector_manager_cc_identity() {
    let s = ground("inspector_manager.cc");
    let lines = s.lines().count();
    let h = md5_hex(s.as_bytes());
    assert_eq!(lines, 1943, "inspector_manager.cc line count");
    assert_eq!(h, "ddef41063b89d8488d1e34cee453343e", "inspector_manager.cc md5");
}

#[test]
fn ground_get_interface_is_unconditional_plug_inspect() {
    // get_interface (cc:1114-1117) returns new PlugInspect(api) with no guard.
    let s = ground("inspector_manager.cc");
    let body: String = s.lines().skip(1113).take(4).collect();
    assert!(body.contains("InspectorManager::get_interface"), "get_interface decl present");
    assert!(body.contains("return new PlugInspect(api)"), "unconditional new PlugInspect(api)");
    assert!(!body.contains("if"), "no null guard in ground get_interface");
}

#[test]
fn ground_plug_inspect_class_shape() {
    // PlugInspect (cc:89-127): base + api seat + the four lifecycle faces.
    let s = ground("inspector_manager.cc");
    let body: String = s.lines().skip(88).take(39).collect();
    assert!(body.contains("class PlugInspect : public PlugInterface"), "class decl");
    assert!(body.contains("PlugInspect(const InspectApi* api)"), "ctor takes InspectApi*");
    assert!(body.contains("const InspectApi* api;"), "api seat :126");
    // The four faces guard real fn-ptrs.
    assert!(body.contains("if ( api->pinit )"), "global_init guards pinit");
    assert!(body.contains("if ( api->pterm )"), "global_term guards pterm");
    assert!(body.contains("if ( api->tinit )"), "thread_init guards tinit");
    assert!(body.contains("if ( api->tterm )"), "thread_term guards tterm");
}

// ---- Rust wrapper shape ----

#[test]
fn plug_inspect_new_stores_api() {
    let api = Box::new(InspectApiRecord {
        ptype: 5, // PT_INSPECTOR
        size: 152,
        api_version: 0x1D0005,
        version: 0,
        features: 0,
        options: 0,
        name: "u52_test",
        help: "",
        itype: 0,
        proto_bits: 0,
        buffers: None,
        service: "",
        pinit: true,
        pterm: false,
        tinit: true,
        tterm: false,
        ctor: true,
        dtor: true,
        ssn: false,
        reset: false,
    });
    let p = PlugInspect::new(&*api);
    assert!(!std::ptr::eq(p.api, std::ptr::null()), "api seat stored");
    let api_ptr = &*api as *const InspectApiRecord;
    assert!(std::ptr::eq(p.api, api_ptr), "api seat round-trips the pointer");
}

#[test]
fn get_interface_boxes_plug_inspect_unconditionally() {
    // Even a null api must produce a non-null pin (ground has no guard).
    let p = InspectorManager::get_interface(std::ptr::null());
    assert!(!p.is_null(), "get_interface boxes unconditionally (no null guard)");
    // The pin is a PlugInspect.
    let iface = unsafe { &*(p as *const PlugInspect) };
    assert!(std::ptr::eq(iface.api, std::ptr::null()), "null api stored as-is");
    // Free it (no leak).
    unsafe { drop(Box::from_raw(p as *mut PlugInspect)); }
}

#[test]
fn lifecycle_faces_are_presence_reads() {
    // The four faces must not panic and must be callable (presence-bool shape).
    let api = Box::new(InspectApiRecord {
        ptype: 5,
        size: 152,
        api_version: 0x1D0005,
        version: 0,
        features: 0,
        options: 0,
        name: "u52_faces",
        help: "",
        itype: 0,
        proto_bits: 0,
        buffers: None,
        service: "",
        pinit: true,
        pterm: true,
        tinit: true,
        tterm: true,
        ctor: true,
        dtor: true,
        ssn: false,
        reset: false,
    });
    let mut p = PlugInspect::new(&*api);
    p.global_init();
    p.global_term();
    p.thread_init();
    p.thread_term();
    // Reached here => faces are sound presence reads.
}

#[test]
fn pin_deleter_frees_plug_inspect() {
    // The PtInspector deleter must Box::from_raw as PlugInspect (U52 wiring).
    let p = InspectorManager::get_interface(std::ptr::null());
    assert!(!p.is_null(), "pin boxed");
    // Simulate the deleter path: drop as PlugInspect, no abort.
    unsafe { drop(Box::from_raw(p as *mut PlugInspect)); }
}
