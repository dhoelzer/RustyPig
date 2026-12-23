//! Row 80 twin — pub_sub/cip_events.cc (36 L) + .h (57 L) parity.
//! Ground pair identity + struct shape + event ids/pub key faces.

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

// row 82 twin: service_inspectors/dce_rpc/dce_http_proxy_module.cc (46 L)
// + .h (60 L) -> src/service_inspectors/dce_rpc/dce_http_proxy_module.rs
const CC_REL: &str = "service_inspectors/dce_rpc/dce_http_proxy_module.cc";
const H_REL: &str = "service_inspectors/dce_rpc/dce_http_proxy_module.h";

#[test]
fn ground_pair_identity() {
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    // md5: .cc 46 L / 1718 B adb070b0..., .h 60 L / 1900 B 7efbbd42...
    assert_eq!(cc.lines().count(), 46);
    assert_eq!(h.lines().count(), 60);
    assert_eq!(cc.len(), 1718);
    assert_eq!(h.len(), 1900);
    assert_eq!(md5_hex(cc.as_bytes()), "adb070b097ad357ce307a71d90bf852c");
    assert_eq!(md5_hex(h.as_bytes()), "7efbbd424da0514186d467e3f6530df1");
}

#[test]
fn ctor_gid_usage_bindable_faces() {
    use snort3::service_inspectors::dce_rpc::dce_http_proxy_module::*;
    let m = DceHttpProxyModule::new();
    // h:30-:33 GID_DCE2 (133, dce_common.h:44) -- the row-81 server
    // module's GID_DCE2 const, REUSED (one-home law).
    assert_eq!(DceHttpProxyModule::get_gid(), 133);
    // h:40 INSPECT = codecs/codec_module.rs:276 (ZERO re-author).
    assert_eq!(DceHttpProxyModule::get_usage(), snort3::codecs::codec_module::C_USAGE_INSPECT);
    // h:43 is_bindable -> true.
    assert!(DceHttpProxyModule::is_bindable());
    // cc:34-:36 Module(DCE_HTTP_PROXY_NAME, DCE_HTTP_PROXY_HELP).
    assert_eq!(DCE_HTTP_PROXY_NAME, "dce_http_proxy");
    assert_eq!(DCE_HTTP_PROXY_HELP, "dce over http inspection - client to/from proxy");
    // the base seat is constructed (Module has no name() face; the ctor
    // face is Module::new at module.rs:309).
    let _ = &m.base;
}

#[test]
fn pegs_and_counts_flatten_faces() {
    use snort3::service_inspectors::dce_rpc::dce_http_proxy_module::*;
    // cc:27-:32 -- 2 peg rows + terminator, names verbatim.
    assert_eq!(DceHttpProxyModule::get_pegs().len(), 2);
    assert_eq!(DceHttpProxyModule::get_pegs()[0].name, "http_proxy_sessions");
    assert_eq!(DceHttpProxyModule::get_pegs()[1].name, "http_proxy_session_failures");
    // cc:43-:46 -- flatten face (the reinterpret_cast leg cited).
    let stats = DceHttpProxyStats::default();
    let flat = DceHttpProxyModule::get_counts(&stats);
    assert_eq!(flat.len(), 2);
    assert_eq!(flat, [0u64, 0u64]);
    let s2 = DceHttpProxyStats { http_proxy_sessions: 11, http_proxy_session_failures: 2 };
    assert_eq!(DceHttpProxyModule::get_counts(&s2), [11u64, 2u64]);
}
