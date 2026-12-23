//! tests/mitigator_context_processor_parity_test.rs — row 107 parity twin.
//! House std-only MD5 block spliced from tests/rpc_module_parity_test.rs:9-93.

use std::fs;
use std::path::Path;


fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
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

fn ground(rel: &str) -> Vec<u8> {
    let p = Path::new(ground_lit_1()).join(rel);
    read(&p)
}

#[test]
fn landing_identity()
{
    let rel = "mitigator/mitigator_context_processor.rs";
    let b = read(Path::new(&format!("/opt/data/snort3-rust/src/{rel}")));
    assert_eq!(md5_hex(&b), "f084cbeb35d59b61e0dc2d8ab4c0bd52");
}

#[test]
fn ground_pair_identity()
{
    let cc = ground("mitigator/mitigator_context_processor.cc");
    assert_eq!(md5_hex(&cc), "8de0b805df1ae1bd82e97e3343b35603");
    let h = ground("mitigator/mitigator_context_processor.h");
    assert_eq!(md5_hex(&h), "543dcf99b44b912c60566466d8554728");
    let t = ground("mitigator/mitigator_types.h");
    assert_eq!(md5_hex(&t), "301c95256002521be059719f5be0eaf1");
    // wc -l faces (trailing newline True on all three)
    assert_eq!(cc.iter().filter(|&&c| c == b'\n').count(), 90);
    assert_eq!(h.iter().filter(|&&c| c == b'\n').count(), 51);
    assert_eq!(t.iter().filter(|&&c| c == b'\n').count(), 87);
}

#[test]
fn mod_rs_wiring()
{
    let p = Path::new("/opt/data/snort3-rust/src/mitigator/mod.rs");
    let s = fs::read_to_string(p).unwrap();
    assert!(s.contains("pub mod mitigator_context_processor;"));
    assert_eq!(s.matches("pub mod").count(), 6);
    // lib.rs 28th arm
    let lib = fs::read_to_string("/opt/data/snort3-rust/src/lib.rs").unwrap();
    assert!(lib.contains("pub mod mitigator;"));
    let arm_count = lib.matches("\npub mod ").count() + if lib.starts_with("pub mod ") { 1 } else { 0 };
    assert_eq!(arm_count, 48); // events/ arm added since row 225 (e6ec994); control/ arm added for lua_bindings
}

#[test]
fn static_seats()
{
    use snort3::mitigator::mitigator_context_processor::MitigationContextProcessor;
    // cc:47-:50 global_context() — the &'static seat, no lock in C
    let g = MitigationContextProcessor::global_context();
    g.signals_handled.store(7, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(g.signals_handled.load(std::sync::atomic::Ordering::Relaxed), 7);
    // cc:68-:75 emplace_context
    MitigationContextProcessor::emplace_context("mod_a".to_string(), true);
    MitigationContextProcessor::emplace_context("mod_b".to_string(), false);
    // cc:52-:58 get_module_context
    let a = MitigationContextProcessor::get_module_context("mod_a").unwrap();
    assert_eq!(a.module, "mod_a");
    assert!(a.enabled);
    assert!(MitigationContextProcessor::get_module_context("mod_missing").is_none());
    // cc:60-:66 take_module_context — byte-identical body, same result
    let b = MitigationContextProcessor::take_module_context("mod_b").unwrap();
    assert_eq!(b.module, "mod_b");
    assert!(!b.enabled);
    // cc:77-:88 get_supported_modules — key set
    let mut mods = MitigationContextProcessor::get_supported_modules();
    mods.sort();
    assert!(mods.contains(&"mod_a".to_string()));
    assert!(mods.contains(&"mod_b".to_string()));
}

#[test]
fn action_enum_faces()
{
    use snort3::mitigator::mitigator_context_processor::MitigationAction;
    // mitigator_types.h:36-:40 bit values
    assert_eq!(MitigationAction::Undefined as u32, 1 << 0);
    assert_eq!(MitigationAction::Ignore as u32, 1 << 1);
    assert_eq!(MitigationAction::Drop as u32, 1 << 2);
    assert_eq!(MitigationAction::Block as u32, 1 << 3);
    assert_eq!(MitigationAction::Abort as u32, 1 << 4);
}
