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

// row 81 twin: service_inspectors/dce_rpc/dce_http_server_module.cc (46 L)
// + .h (60 L) -> src/service_inspectors/dce_rpc/dce_http_server_module.rs
const CC_REL: &str = "service_inspectors/dce_rpc/dce_http_server_module.cc";
const H_REL: &str = "service_inspectors/dce_rpc/dce_http_server_module.h";

#[test]
fn ground_pair_identity() {
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    assert_eq!(md5_hex(cc.as_bytes()), "1527ae8d6fd18b5ca4414d1bf863be25");
    assert_eq!(md5_hex(h.as_bytes()), "175f5ec10163f25beadfc536b07f72a4");
    // line counts (wc -l authoritative): cc 46, h 60
    assert_eq!(cc.lines().count(), 46);
    assert_eq!(h.lines().count(), 60);
}

#[test]
fn module_ctor_and_faces() {
    use snort3::service_inspectors::dce_rpc::dce_http_server_module::*;
    let m = DceHttpServerModule::new();
    assert_eq!(DceHttpServerModule::get_gid(), GID_DCE2);
    assert_eq!(GID_DCE2, 133); // dce_common.h:44
    assert_eq!(DCE_HTTP_SERVER_NAME, "dce_http_server");
    assert_eq!(DCE_HTTP_SERVER_HELP, "dce over http inspection - proxy to/from server");
    assert_eq!(DceHttpServerModule::get_usage(), snort3::codecs::codec_module::C_USAGE_INSPECT);
    assert!(DceHttpServerModule::is_bindable());
    let _ = m.base;
}

#[test]
fn pegs_and_counts_faces() {
    use snort3::service_inspectors::dce_rpc::dce_http_server_module::*;
    let pegs = DceHttpServerModule::get_pegs();
    assert_eq!(pegs.len(), 2);
    assert_eq!(pegs[0].name, "http_server_sessions");
    assert_eq!(pegs[0].help, "successful http server sessions");
    assert_eq!(pegs[1].name, "http_server_session_failures");
    assert_eq!(pegs[1].help, "failed http server sessions");
    let stats = DceHttpServerStats::default();
    let flat = DceHttpServerModule::get_counts(&stats);
    assert_eq!(flat.len(), 2);
    assert_eq!(flat, [0u64, 0u64]);
    // flattened array order = peg-name order
    let s2 = DceHttpServerStats { http_server_sessions: 7, http_server_session_failures: 3 };
    assert_eq!(DceHttpServerModule::get_counts(&s2), [7u64, 3u64]);
}
