//! Parity twin for `src/memory/memory_module.rs` (row 76) — ground
//! `memory/memory_module.cc` 208 L + `memory/memory_module.h` 51 L +
//! `memory/memory_config.h` 38 L. The twin pins the GROUND-TRIPLE identity
//! by md5 (read at runtime from the live ground tree, the row-61 law —
//! NEVER include_str! the ground) and mirrors the module's faces: the
//! `s_params[]` table, the `mem_pegs[]` 20-row peg table, the
//! `is_process_heap_peg` eight-index gate, the `set()`/`end()` config
//! legs over the landed `MemoryConfigFace`, and the `get_trace_options()`
//! non-null face. Row 76 has NO module-specific ground test
//! (`memory/test/memory_cap_test.cc` 664 L covers the NEVER-landed
//! `MemoryCap` wall, not `MemoryModule`), so the twin rides the triple
//! identity + face mirrors (the zero-ground-test row posture).

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn md5_hex(bytes: &[u8]) -> String {
    // the era twin's std-only m-d-5 (the h-l-p/a-c-m-d pre-c-e-d-e-n-t face)
    md5_rust(bytes)
}

fn md5_rust(input: &[u8]) -> String {
    // minimal std-only MD5 (the 24-era twins' sh-ape re-r-idd-en)
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let kk: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * (2u64.pow(32) as f64)) as u32)
        .collect();
    let mut msg = input.to_vec();
    let bitlen = (input.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    let mut a0 = 0x67452301u32;
    let mut b0 = 0xefcdab89u32;
    let mut c0 = 0x98badcfeu32;
    let mut d0 = 0x10325476u32;
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | ((!b) & d), i),
                1 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f2 = f
                .wrapping_add(a)
                .wrapping_add(kk[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::new();
    for v in [a0, b0, c0, d0] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn ground(rel: &str) -> String {
    read(&format!("{}/src/{rel}", ground_base()))
}

// p01: the GROUND-TRIPLE IDENTITY (md5 pinned against the live ground tree).
#[test]
fn ground_triple_identity()
{
    // .cc 208 L / 7070 B, md5 509df9f4c1d7e4fb7b3cfbf07883de6c
    let cc = ground("memory/memory_module.cc");
    assert_eq!(md5_hex(cc.as_bytes()), "509df9f4c1d7e4fb7b3cfbf07883de6c");
    assert_eq!(cc.lines().count(), 208);
    // .h 51 L / 1892 B, md5 6e8fd78d935d13c00c219b1276f96c46
    let h = ground("memory/memory_module.h");
    assert_eq!(md5_hex(h.as_bytes()), "6e8fd78d935d13c00c219b1276f96c46");
    assert_eq!(h.lines().count(), 51);
    // memory_config.h 38 L / 1349 B, md5 87b02cee65906174d05b7c0cf3bc5e5d
    let cfg = ground("memory/memory_config.h");
    assert_eq!(md5_hex(cfg.as_bytes()), "87b02cee65906174d05b7c0cf3bc5e5d");
    assert_eq!(cfg.lines().count(), 38);
}

// p02: the s_params[] table — FOUR named rows + the PT_MAX terminator
// (cc:45-:60). Names/defaults VERBATIM; the terminator rides name=None +
// PtMax.
#[test]
fn s_params_table()
{
    use snort3::framework::parameter::Type as PtType;
    use snort3::memory::memory_module::S_PARAMS;
    assert_eq!(S_PARAMS.len(), 5); // 4 named + 1 terminator (cc:59)
    assert_eq!(S_PARAMS[0].name, Some("cap"));          // :47
    assert_eq!(S_PARAMS[0].ptype, PtType::PtInt);
    assert_eq!(S_PARAMS[0].deflt, Some("0"));
    assert_eq!(S_PARAMS[1].name, Some("interval"));     // :50
    assert_eq!(S_PARAMS[1].deflt, Some("50"));
    assert_eq!(S_PARAMS[2].name, Some("prune_target")); // :53
    assert_eq!(S_PARAMS[2].deflt, Some("1048576"));
    assert_eq!(S_PARAMS[3].name, Some("threshold"));    // :56
    assert_eq!(S_PARAMS[3].deflt, Some("100"));
    // the terminator (cc:59): name=None + PT_MAX
    assert_eq!(S_PARAMS[4].name, None);
    assert_eq!(S_PARAMS[4].ptype, PtType::PtMax);
}

// p03: the mem_pegs[] 20-row peg table (cc:92-:115) — names + help strings
// VERBATIM in the load-bearing peg order; the C { CountType::END, nullptr,
// nullptr } terminator (cc:114) rides the Rust slice length (20 rows, no
// sentinel slot — the landed PegInfo face has no END variant).
#[test]
fn mem_pegs_table()
{
    use snort3::framework::counts::CountType;
    use snort3::memory::memory_module::MEM_PEGS;
    assert_eq!(MEM_PEGS.len(), 20); // cc:94-:113 (the 20 counter rows)
    // the peg-name order is load-bearing (the reinterpret_cast walks it)
    let names: Vec<&str> = MEM_PEGS.iter().map(|p| p.name).collect();
    assert_eq!(
        names,
        vec![
            "start_up_use", "cur_in_use", "max_in_use", "epochs", "allocated",
            "deallocated", "reap_cycles", "reap_attempts", "reap_failures",
            "reap_aborts", "reap_decrease", "reap_increase", "app_all",
            "active", "resident", "retained", "dpf_n_added", "dpf_n_freed",
            "dpf_n_overwrites", "dpf_n_bytes_buffered",
        ]
    );
    // the CountType mix rides VERBATIM (cc:94-:113): NOW/MAX/SUM per the C
    assert_eq!(MEM_PEGS[0].peg_type, CountType::Now);   // start_up_use :94
    assert_eq!(MEM_PEGS[2].peg_type, CountType::Max);   // max_in_use :96
    assert_eq!(MEM_PEGS[3].peg_type, CountType::Sum);   // epochs :97
    assert_eq!(MEM_PEGS[9].peg_type, CountType::Sum);   // reap_aborts :103
    // the help strings ride VERBATIM (spot pins)
    assert_eq!(MEM_PEGS[0].help, "memory used before packet processing");
    assert_eq!(MEM_PEGS[19].help, "current bytes in dpf buffer");
}

// p04: is_process_heap_peg — the eight process-heap indices return true,
// everything else false (cc:73-:89).
#[test]
fn is_process_heap_peg_gate()
{
    use snort3::memory::memory_module::is_process_heap_peg;
    // the eight TRUE indices (cc:64-:71 constexprs)
    for idx in [0, 1, 2, 3, 12, 13, 14, 15] {
        assert!(is_process_heap_peg(idx), "idx {idx} must be a process-heap peg");
    }
    // the per-thread pegs (4..=11) and out-of-range are FALSE
    for idx in [4, 5, 6, 7, 8, 9, 10, 11, 16, 99] {
        assert!(!is_process_heap_peg(idx), "idx {idx} must NOT be a process-heap peg");
    }
}

// p05: the set() config legs over the landed MemoryConfigFace (cc:125-:140)
// — each named leg writes its field; the ALL-true fall-through (:139).
#[test]
fn set_config_legs()
{
    use snort3::framework::value::Value;
    use snort3::main::snort_configp::MemoryConfigFace;
    use snort3::memory::memory_module::{MemoryModule, S_PARAMS};

    let mut sc: Option<Box<MemoryConfigFace>> = Some(Box::new(MemoryConfigFace::default()));
    // the Default face (memory_config.h :28-:32): cap 0, threshold 0,
    // interval 1000, prune_target 1048576, enabled false
    let m = sc.as_ref().unwrap();
    assert_eq!(m.cap, 0);
    assert_eq!(m.interval, 1000);
    assert_eq!(m.prune_target, 1048576);
    assert_eq!(m.threshold, 0);
    assert!(!m.enabled);

    // "cap" leg (cc:127-:128)
    let mut v = Value::from_u64(4096);
    v.set_param(&S_PARAMS[0]);
    assert!(MemoryModule::set(&mut sc, &mut v)); // :139 ALL legs -> true
    assert_eq!(sc.as_ref().unwrap().cap, 4096);

    // "interval" leg (cc:130-:131)
    let mut v = Value::from_u64(75);
    v.set_param(&S_PARAMS[1]);
    assert!(MemoryModule::set(&mut sc, &mut v));
    assert_eq!(sc.as_ref().unwrap().interval, 75);

    // "prune_target" leg (cc:133-:134)
    let mut v = Value::from_u64(2097152);
    v.set_param(&S_PARAMS[2]);
    assert!(MemoryModule::set(&mut sc, &mut v));
    assert_eq!(sc.as_ref().unwrap().prune_target, 2097152);

    // "threshold" leg (cc:136-:137, u8 -> unsigned widening)
    let mut v = Value::from_u64(90);
    v.set_param(&S_PARAMS[3]);
    assert!(MemoryModule::set(&mut sc, &mut v));
    assert_eq!(sc.as_ref().unwrap().threshold, 90);
}

// p06: the end() leg (cc:142-:146) — sc->memory->enabled = true + true.
#[test]
fn end_sets_enabled()
{
    use snort3::main::snort_configp::MemoryConfigFace;
    use snort3::memory::memory_module::MemoryModule;
    let mut sc: Option<Box<MemoryConfigFace>> = Some(Box::new(MemoryConfigFace::default()));
    assert!(!sc.as_ref().unwrap().enabled);
    assert!(MemoryModule::end(&mut sc)); // :145 -> true
    assert!(sc.as_ref().unwrap().enabled); // :144
}

// p07: get_trace_options() — the NON-null function-local
// static TraceOption(nullptr, 0, nullptr) face (cc:203-:208). The Rust
// face returns Some(TraceOptionFace { name: None, id: 0, help: None }), a
// deliberate DIFFERENCE from codec_module.rs:399 which pins None (the
// #ifndef DEBUG_MSGS nullptr arm).
#[test]
fn get_trace_options_non_null()
{
    use snort3::memory::memory_module::MemoryModule;
    let opt = MemoryModule::get_trace_options();
    assert_eq!(opt.name, None);   // :205 nullptr
    assert_eq!(opt.id, 0);        // :205 0
    assert_eq!(opt.help, None);   // :205 nullptr
}

// p08: get_usage() -> GLOBAL (h:42-:43) and counts_need_prep() -> true
// (h:36).
#[test]
fn usage_and_counts_need_prep()
{
    use snort3::memory::memory_module::MemoryModule;
    assert_eq!(MemoryModule::get_usage(), 0); // GLOBAL ordinal (C_USAGE_GLOBAL)
    assert!(MemoryModule::counts_need_prep()); // h:36 return true
}