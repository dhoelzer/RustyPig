//! Parity twin for `src/helpers/scratch_allocator.rs` (row 74) — ground
//! `helpers/scratch_allocator.cc` 37 L + `.h` 91 L. Zero-harness row (no
//! ground test file exists for this pair); the twin pins the ground-pair
//! identity by md5 and the registration lifecycle: ctor id from
//! `request_scratch` (cc:31), dtor `release_scratch` (cc:34), the three
//! override legs h:71-:81 (setup/cleanup/update incl the h:79 null guard).
//!
//! CONCURRENCY NOTE: `SCRATCH_HANDLERS` is a process-wide static and
//! `cargo test` runs `#[test]` fns in parallel threads, so the id pins are
//! ORDER-INDEPENDENT: `request_scratch` only ever PUSHES and returns
//! size()-1 (snort_configp.rs:2479-:2483), so every new() gets a strictly
//! increasing fresh-tail id regardless of interleaving or releases — the
//! pins ride strict `>` monotonicity, never an absolute `== 0`.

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



use snort3::helpers::scratch_allocator::SimpleScratchAllocator;
use snort3::main::analyzer_command::ScratchUpdateFace;
use snort3::main::snort_configp::{ScratchAllocatorFace, SnortConfig};

// ==========================================================================
// p01: the GROUND-PAIR IDENTITY (md5 pinned against the live ground tree).
// ==========================================================================
#[test]
fn ground_pair_identity()
{
    // .cc 37 L / 1359 B, md5 fb110dd931d85654601151ad91af646c
    let cc = ground("helpers/scratch_allocator.cc");
    assert_eq!(md5_hex(cc.as_bytes()), "fb110dd931d85654601151ad91af646c");
    assert_eq!(cc.lines().count(), 37);
    // .h 91 L / 2999 B, md5 a95d0e834fc273dc598dd1ea3ee46940
    let h = ground("helpers/scratch_allocator.h");
    assert_eq!(md5_hex(h.as_bytes()), "a95d0e834fc273dc598dd1ea3ee46940");
    assert_eq!(h.lines().count(), 91);
}

// ==========================================================================
// p02: ctor registration + dtor release lifecycle (cc:30-:31, cc:33-:34).
// Order-independent: every new() pushes a fresh-tail id, so consecutive
// ids strictly increase even if other tests interleave allocations.
// ==========================================================================
#[test]
fn ctor_dtor_lifecycle()
{
    // the ground's fn-pointer typedefs are extern "C" faces, so the test
    // legs ride extern "C" fn ITEMS (closures cannot coerce).
    extern "C" fn setup_idle(_sc: &mut SnortConfig) -> bool { true }
    extern "C" fn cleanup_idle(_sc: &mut SnortConfig) {}

    // ctor: id = request_scratch(this) (cc:31) — a real, non-negative id.
    let a = SimpleScratchAllocator::new(setup_idle, cleanup_idle, None);
    let id_a = a.lock().unwrap().get_id();
    assert!(id_a >= 0, "ctor must register a real id via request_scratch");

    // a second registration strictly increases the fresh-tail id.
    let b = SimpleScratchAllocator::new(setup_idle, cleanup_idle, None);
    let id_b = b.lock().unwrap().get_id();
    assert!(id_b > id_a, "request_scratch pushes — ids strictly increase");

    // dtor: ~ScratchAllocator() { release_scratch(id); } (cc:33-:34) —
    // dropping both must not panic (the base-seat Drop fires release).
    drop(a);
    drop(b);

    // a third registration after the releases still yields a fresh-tail
    // id strictly above the last one (release nulls the slot, never reuses).
    let c = SimpleScratchAllocator::new(setup_idle, cleanup_idle, None);
    let id_c = c.lock().unwrap().get_id();
    assert!(id_c > id_b, "release nulls the slot; the next push is a new tail");
    drop(c);
}

// ==========================================================================
// p03: the three override legs (h:71-:81) via the landed faces + the
// h:79 null guard (update with fu = nullptr must NOT call).
// ==========================================================================
#[test]
fn override_legs_and_null_guard()
{
    static SETUP_CALLS: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    static CLEANUP_CALLS: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    static UPDATE_CALLS: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    use std::sync::atomic::Ordering::SeqCst;

    extern "C" fn setup_leg(_sc: &mut SnortConfig) -> bool {
        SETUP_CALLS.fetch_add(1, SeqCst); true
    }
    extern "C" fn cleanup_leg(_sc: &mut SnortConfig) {
        CLEANUP_CALLS.fetch_add(1, SeqCst);
    }
    extern "C" fn update_leg(_sc: &mut SnortConfig) {
        UPDATE_CALLS.fetch_add(1, SeqCst);
    }

    let mut sc = SnortConfig::default();

    // setup leg (h:71-:72): fsetup returns true -> keep.
    let a = SimpleScratchAllocator::new(setup_leg, cleanup_leg, Some(update_leg));
    {
        let mut s = a.lock().unwrap();
        assert!(ScratchAllocatorFace::setup_scratch(&mut *s, &mut sc));
        assert_eq!(SETUP_CALLS.load(SeqCst), 1);
    }

    // update leg WITH Some(fupdate) (h:77-:81): the guard passes.
    {
        let mut s = a.lock().unwrap();
        ScratchUpdateFace::update_scratch(&mut *s, &mut sc);
        assert_eq!(UPDATE_CALLS.load(SeqCst), 1);
    }

    // update leg with fu = nullptr (h:68 default arg): the h:79 guard
    // SKIPS the call — UPDATE_CALLS must NOT move.
    let b = SimpleScratchAllocator::new(setup_leg, cleanup_leg, None);
    {
        let mut s = b.lock().unwrap();
        ScratchUpdateFace::update_scratch(&mut *s, &mut sc);
        assert_eq!(UPDATE_CALLS.load(SeqCst), 1);
    }

    // cleanup leg (h:74-:75).
    {
        let mut s = a.lock().unwrap();
        ScratchAllocatorFace::cleanup_scratch(&mut *s, &mut sc);
        assert_eq!(CLEANUP_CALLS.load(SeqCst), 1);
    }

    drop(a);
    drop(b);
}
