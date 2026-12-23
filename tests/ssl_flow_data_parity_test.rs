//! Row 87 twin — service_inspectors/ssl/ssl_flow_data.cc (34 L) + .h (79 L) parity.
//! Ground pair identity + the inspector_id static + the SSLData face.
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


const CC_REL: &str = "service_inspectors/ssl/ssl_flow_data.cc";
const H_REL: &str = "service_inspectors/ssl/ssl_flow_data.h";

#[test]
fn ground_pair_identity() {
    // ground pair re-measured 2026-12-08 @ fe29cbe7403a:
    //   cc 34 L / 1425 B md5 a71731f1683476148974f9014c906edb
    //   h  79 L / 2363 B md5 0f42c57d8d791f85c912c90cbd483e7c
    // (both files end WITH a trailing newline — wc -l authoritative)
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    assert_eq!(cc.lines().count(), 34);
    assert_eq!(cc.len(), 1425);
    assert!(cc.ends_with('\n'));
    assert_eq!(md5_hex(cc.as_bytes()), "a71731f1683476148974f9014c906edb");
    assert_eq!(h.lines().count(), 79);
    assert_eq!(h.len(), 2363);
    assert!(h.ends_with('\n'));
    assert_eq!(md5_hex(h.as_bytes()), "0f42c57d8d791f85c912c90cbd483e7c");
    // the ground faces ride verbatim
    assert!(cc.contains("unsigned SslBaseFlowData::inspector_id = 0;"));
    assert!(h.contains("class SO_PUBLIC SslBaseFlowData : public snort::FlowData"));
    assert!(h.contains("#define GID_SSL 137"));
    assert!(h.contains("struct SSLData"));
    assert!(h.contains("virtual SSLData& get_session() = 0;"));
}

#[test]
fn inspector_id_static_face() {
    use snort3::service_inspectors::ssl::ssl_flow_data::SslBaseFlowData;
    // cc:26 the inspector_id static: first-touch allocates 0 (the C static-init = 0)
    let id = SslBaseFlowData::get_ssl_inspector_id();
    assert_eq!(id, 0);
    // the OnceLock face is idempotent
    assert_eq!(SslBaseFlowData::get_ssl_inspector_id(), 0);
    // assign first-touch: the C if(!inspector_id) posture
    SslBaseFlowData::assign_ssl_inspector_id(137);
    assert_eq!(SslBaseFlowData::get_ssl_inspector_id(), 137);
    // second assign is a no-op (C if(!inspector_id) posture)
    SslBaseFlowData::assign_ssl_inspector_id(999);
    assert_eq!(SslBaseFlowData::get_ssl_inspector_id(), 137);
}

#[test]
fn ssldata_and_consts_faces() {
    use snort3::service_inspectors::ssl::ssl_flow_data::{
        SSLData, SslBaseFlowData, GID_SSL, SSL_INVALID_CLIENT_HELLO, SSL_ALERT_CERT_EMBEDDED_NULL,
    };
    // h:27 GID_SSL = 137
    assert_eq!(GID_SSL, 137);
    // h:29-:36 the SSL_* defines
    assert_eq!(SSL_INVALID_CLIENT_HELLO, 1);
    assert_eq!(SSL_ALERT_CERT_EMBEDDED_NULL, 8);
    // h:38-:43 SSLData face
    let d = SSLData { ssn_flags: 1, info_flags: 2, partial_rec_len: [3, 4, 5, 6] };
    assert_eq!(d.ssn_flags, 1);
    assert_eq!(d.partial_rec_len, [3, 4, 5, 6]);
    // h:55 ctor + h:58 get_handler face
    let f = SslBaseFlowData::new(std::ptr::null());
    assert!(f.get_handler().is_null());
    // h:61 get_session seat returns None (pure-virtual, no subclass yet)
    let mut f = f;
    assert!(f.get_session().is_none());
}
