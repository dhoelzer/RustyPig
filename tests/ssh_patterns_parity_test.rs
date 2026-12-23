//! Row 85 twin — network_inspectors/appid/detector_plugins/ssh_patterns.cc
//! (50 L) + .h (51 L) parity. Ground pair identity + the matcher faces.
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


const CC_REL: &str = "network_inspectors/appid/detector_plugins/ssh_patterns.cc";
const H_REL: &str = "network_inspectors/appid/detector_plugins/ssh_patterns.h";

#[test]
fn ground_pair_identity() {
    // ground pair re-measured 2026-12-08 @ fe29cbe7403a:
    //   cc 50 L / 1670 B md5 e36d40b94b295a5fd2c0b935877c5614
    //   h  51 L / 1843 B md5 bf5b0e2f1f54a45bceca3489bea24741
    // (both files end WITH a trailing newline — wc -l authoritative)
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    assert_eq!(cc.lines().count(), 50);
    assert_eq!(cc.len(), 1670);
    assert!(cc.ends_with('\n'));
    assert_eq!(md5_hex(cc.as_bytes()), "e36d40b94b295a5fd2c0b935877c5614");
    assert_eq!(h.lines().count(), 51);
    assert_eq!(h.len(), 1843);
    assert!(h.ends_with('\n'));
    assert_eq!(md5_hex(h.as_bytes()), "bf5b0e2f1f54a45bceca3489bea24741");
    // the ground faces ride verbatim
    assert!(cc.contains("void SshPatternMatchers::add_ssh_pattern(const std::string& pattern, AppId id)"));
    assert!(cc.contains("AppId SshPatternMatchers::get_appid(const std::string& pattern) const"));
    assert!(h.contains("class SshPatternMatchers"));
    assert!(h.contains("typedef std::unordered_map<std::string, AppId> SshPatternTable;"));
    assert!(h.contains("unsigned get_pattern_count();"));
}

#[test]
fn matcher_faces_verbatim() {
    use snort3::network_inspectors::appid::detector_plugins::ssh_patterns::SshPatternMatchers;
    let mut m = SshPatternMatchers::default();
    // cc:16-:19 empty() on a fresh table
    assert!(m.empty());
    // cc:6-:9 add_ssh_pattern insert-or-overwrite
    m.add_ssh_pattern("libssh", 101);
    m.add_ssh_pattern("openssh", 102);
    assert_eq!(m.get_pattern_count(), 2);
    // cc:6-:9 overwrite posture: re-adding the same pattern replaces
    m.add_ssh_pattern("libssh", 201);
    assert_eq!(m.get_pattern_count(), 2);
    // cc:21-:24 get_appid returns the stored id
    assert_eq!(m.get_appid("libssh"), 201);
    assert_eq!(m.get_appid("openssh"), 102);
    // cc:11-:14 has_pattern
    assert!(m.has_pattern("libssh"));
    assert!(!m.has_pattern("putty"));
    assert!(!m.empty());
}

#[test]
fn get_appid_missing_panics_face() {
    use snort3::network_inspectors::appid::detector_plugins::ssh_patterns::SshPatternMatchers;
    let m = SshPatternMatchers::default();
    // cc:21-:24 the C std::map::at throw-on-missing rides the Rust
    // index panic-on-missing (the same observable posture)
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        m.get_appid("nope");
    }));
    assert!(r.is_err());
}
