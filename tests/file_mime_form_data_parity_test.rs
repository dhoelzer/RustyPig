//! Row 84 twin — mime/file_mime_form_data.cc (48 L) + .h (90 L) parity.
//! Ground pair identity + collector faces + the finalize_field budget leg.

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


// row 84 twin:

const CC_REL: &str = "mime/file_mime_form_data.cc";
const H_REL: &str = "mime/file_mime_form_data.h";

#[test]
fn ground_pair_identity() {
    // ground pair re-measured 2026-12-08 @ fe29cbe7403a:
    //   cc 48 L / 1827 B md5 8665c9f3d4e49cb7284677bbb9111a18
    //   h  90 L / 2756 B md5 048b4e48a6156f47e334472202a2122a
    // (both files end WITH a trailing newline — wc -l authoritative)
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    assert_eq!(cc.lines().count(), 48);
    assert_eq!(cc.len(), 1827);
    assert!(cc.ends_with('\n'));
    assert_eq!(md5_hex(cc.as_bytes()), "8665c9f3d4e49cb7284677bbb9111a18");
    assert_eq!(h.lines().count(), 90);
    assert_eq!(h.len(), 2756);
    assert!(h.ends_with('\n'));
    assert_eq!(md5_hex(h.as_bytes()), "048b4e48a6156f47e334472202a2122a");
    // the ground faces ride verbatim
    assert!(cc.contains("MimeFormDataCollector::finalize_field(const std::string& filename)"));
    assert!(h.contains("#define MAX_FORM_DATA_SIZE 4096"));
    assert!(h.contains("class MimeFormDataCollector"));
    assert!(h.contains("FieldVector&& take_fields()"));
    assert!(h.contains("void reset_part()"));
}

#[test]
fn collector_setter_getter_faces() {
    use snort3::mime::file_mime_form_data::{MAX_FORM_DATA_SIZE, MimeFormDataCollector};
    assert_eq!(MAX_FORM_DATA_SIZE, 4096);
    let mut c = MimeFormDataCollector::new();
    assert!(!c.get_is_form_data());
    assert!(!c.get_is_file_upload());
    c.set_is_form_data(true);
    c.set_is_file_upload(true);
    assert!(c.get_is_form_data());
    assert!(c.get_is_file_upload());
    // h:62-:67 reset_part clears name/value/flags but NOT form_fields
    c.reset_part();
    assert!(!c.get_is_form_data());
    assert!(!c.get_is_file_upload());
}

#[test]
fn finalize_field_and_take_faces() {
    use snort3::mime::file_mime_form_data::{FieldPair, MimeFormDataCollector};
    let mut c = MimeFormDataCollector::new();
    // cc:30-:31 guard: not form-data -> no field collected
    c.finalize_field("f.txt");
    assert!(c.take_fields().is_empty());
    c.set_is_form_data(true);
    // cc:30-:31 guard: empty name -> no field collected
    c.finalize_field("f.txt");
    assert!(c.take_fields().is_empty());
    c.set_field_name("user");
    c.set_field_value("alice");
    c.finalize_field("");
    let fields: FieldPair = c.take_fields().remove(0);
    // take_fields moved the vector out (h:47); a second take is empty
    assert!(c.take_fields().is_empty());
    // h:33-:34 non-upload path: value = current_field_value
    assert_eq!(fields, ("user".to_string(), "alice".to_string()));
    // h:33-:34 upload path with a filename: value = filename
    let mut c2 = MimeFormDataCollector::new();
    c2.set_is_form_data(true);
    c2.set_is_file_upload(true);
    c2.set_field_name("doc");
    c2.set_field_value("content");
    c2.finalize_field("report.pdf");
    let (name, val) = c2.take_fields().remove(0);
    assert_eq!(name, "doc");
    assert_eq!(val, "report.pdf");
}

#[test]
fn budget_exceeded_latch_face() {
    use snort3::mime::file_mime_form_data::{MAX_FORM_DATA_SIZE, MimeFormDataCollector};
    let mut c = MimeFormDataCollector::new();
    c.set_is_form_data(true);
    c.set_field_name("k");
    // one oversized value: name(1) + 1 + value + 0 > 4096 -> latch
    let big = "x".repeat(MAX_FORM_DATA_SIZE);
    c.set_field_value(&big);
    c.finalize_field("");
    // cc:39-:43: field NOT pushed, is_size_exceeded latched
    assert!(c.take_fields().is_empty());
    // cc:30-:31: subsequent finalize is a no-op (latch)
    c.set_field_name("k2");
    c.set_field_value("tiny");
    c.finalize_field("");
    assert!(c.take_fields().is_empty());
}
