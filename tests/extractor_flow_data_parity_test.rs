//! Row 86 twin — network_inspectors/extractor/extractor_flow_data.cc
//! (27 L) + .h (58 L) parity. Ground pair identity + the flow-data id
//! static + the size_of/get_type faces.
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


const CC_REL: &str = "network_inspectors/extractor/extractor_flow_data.cc";
const H_REL: &str = "network_inspectors/extractor/extractor_flow_data.h";

#[test]
fn ground_pair_identity() {
    // ground pair re-measured 2026-12-08 @ fe29cbe7403a:
    //   cc 27 L / 1210 B md5 5251f75c61b97466da38d0eb83932150
    //   h  58 L / 1873 B md5 4f0dd0552bbaa59bfdece30b2934a75d
    // (both files end WITH a trailing newline — wc -l authoritative)
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    assert_eq!(cc.lines().count(), 27);
    assert_eq!(cc.len(), 1210);
    assert!(cc.ends_with('\n'));
    assert_eq!(md5_hex(cc.as_bytes()), "5251f75c61b97466da38d0eb83932150");
    assert_eq!(h.lines().count(), 58);
    assert_eq!(h.len(), 1873);
    assert!(h.ends_with('\n'));
    assert_eq!(md5_hex(h.as_bytes()), "4f0dd0552bbaa59bfdece30b2934a75d");
    // the ground faces ride verbatim
    assert!(cc.contains("const unsigned ExtractorFlowData::data_id = snort::FlowData::create_flow_data_id();"));
    assert!(h.contains("class ExtractorFlowData : public snort::FlowData"));
    assert!(h.contains("FLOW_DATA_SIZE_OF(ExtractorFlowData)"));
    assert!(h.contains("const snort::Flow& flow;"));
    assert!(h.contains("const ServiceType type;"));
}

#[test]
fn flow_data_id_static_face() {
    use snort3::network_inspectors::extractor::extractor_flow_data::get_data_id;
    // cc:26 the data_id static: first-touch allocates id 1 (the
    // counter-starts-at-0 law, the survivor_flow_data.rs:156 precedent)
    let id = get_data_id();
    assert_eq!(id, 1);
    // the OnceLock face is idempotent: a second read returns the same id
    assert_eq!(get_data_id(), 1);
}

#[test]
fn size_of_and_get_type_faces() {
    use snort3::network_inspectors::extractor::extractor_enums::ServiceType;
    use snort3::network_inspectors::extractor::extractor_flow_data::ExtractorFlowData;
    // h:31 FLOW_DATA_SIZE_OF -> size_of rides sizeof::<ExtractorFlowData>
    let e = ExtractorFlowData::new(std::ptr::null(), ServiceType::from_value(
        snort3::network_inspectors::extractor::extractor_enums::ServiceValue::Dns));
    assert_eq!(e.size_of(), std::mem::size_of::<ExtractorFlowData>());
    // h:54 the type accessor face
    assert_eq!(e.get_type().value(), snort3::network_inspectors::extractor::extractor_enums::ServiceValue::Dns);
}
