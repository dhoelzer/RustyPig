//! Row 83 twin — pub_sub/ssh_events.cc (73 L) + .h (113 L) parity.
//! Ground pair identity + struct shape + enum/pub key faces.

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

// row 83 twin: pub_sub/ssh_events.cc (73 L / 2713 B) +
// pub_sub/ssh_events.h (113 L / 4045 B). NO module-specific ground test
// exists (no ssh_events unit test; the SSH inspector test
// service_inspectors/ssh/test/ssh_kexinit_test.cc consumes SshAlgoEvent
// at :116 via static_cast but is a full inspector KEXINIT replay — the
// row-80 cip_paf_test.cc precedent); zero-harness row.
const CC_REL: &str = "pub_sub/ssh_events.cc";
const H_REL: &str = "pub_sub/ssh_events.h";

#[test]
fn ground_pair_identity() {
    // wc -l authoritative: BOTH files end WITH a trailing newline.
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    assert_eq!(cc.lines().count(), 73, "cc line count");
    assert_eq!(cc.len(), 2713, "cc byte count");
    assert_eq!(
        md5_hex(cc.as_bytes()),
        "7765f7eaf973dd9abf17f2e6b70a1def",
        "cc md5"
    );
    assert_eq!(h.lines().count(), 113, "h line count");
    assert_eq!(h.len(), 4045, "h byte count");
    assert_eq!(
        md5_hex(h.as_bytes()),
        "3346dbaafd42ab47bf222159c6778ccd",
        "h md5"
    );
}

#[test]
fn event_ids_and_pub_key_faces() {
    use snort3::pub_sub::ssh_events::{SshEventIds, SSH_PUB_KEY};
    assert_eq!(SshEventIds::STATE_CHANGE, 0);
    assert_eq!(SshEventIds::ALGORITHM, 1);
    assert_eq!(SshEventIds::SSH_EVENT_IDS_NUM_IDS, 2);
    // h:31 `const snort::PubKey ssh_pub_key { "ssh", num_ids };`
    assert_eq!(SSH_PUB_KEY, ("ssh", 2u32));
}

#[test]
fn ssh_event_ctor_getter_faces() {
    use snort3::pub_sub::ssh_events::{SshEvent, SshEventType, SshValidationResult};
    let vstr = b"SSH-2.0-OpenSSH_8.0\r\n";
    let e = SshEvent::new(
        SshEventType::SshVersionString,
        SshValidationResult::SshNotFinished,
        String::from_utf8_lossy(vstr).into_owned(),
        1,
        std::ptr::null(),
        c"inbound".as_ptr() as *const u8,
        2,
    );
    assert_eq!(e.get_event_type(), SshEventType::SshVersionString);
    assert_eq!(e.get_validation_result(), SshValidationResult::SshNotFinished);
    assert_eq!(e.get_version_str(), &String::from_utf8_lossy(vstr).into_owned());
    assert_eq!(e.get_direction(), 1);
    assert!(e.get_packet().is_null());
    assert!(!e.get_login_direction().is_null());
    assert_eq!(e.get_ssh_version(), 2);
}

#[test]
fn ssh_algo_event_union_getter_faces() {
    use std::ptr;
    use snort3::pub_sub::ssh_events::{Algorithms, AlgorithmsNamed, SshAlgoEvent};
    let named = AlgorithmsNamed {
        kex_algorithms: c"kex".as_ptr() as *const u8,
        server_host_key_algorithms: ptr::null(),
        encryption_algorithms_client_to_server: ptr::null(),
        encryption_algorithms_server_to_client: ptr::null(),
        mac_algorithms_client_to_server: ptr::null(),
        mac_algorithms_server_to_client: ptr::null(),
        compression_algorithms_client_to_server: ptr::null(),
        compression_algorithms_server_to_client: ptr::null(),
    };
    let algos = Algorithms { named };
    let ev = SshAlgoEvent::new(algos, 2);
    assert!(!ev.get_kex_algorithms().is_null());
    assert!(ev.get_server_host_key_algorithms().is_null());
    assert_eq!(ev.get_direction(), 2);
    // the unnamed arm type-puns the same memory (the C union leg, h:92):
    // the first unnamed slot reads the first named pointer.
    let punned = unsafe { Algorithms { named }.unnamed };
    assert_eq!(punned[0], named.kex_algorithms);
}

#[test]
fn ssh_algo_event_kind() {
    use snort3::framework::data_bus::DataEvent;
    use snort3::pub_sub::ssh_events::{SSH_ALGO_EVENT_KIND, SshAlgoEvent, SshEventIds};
    
    // Build a minimal Algorithms union for the ctor
    use std::ptr;
    use snort3::pub_sub::ssh_events::{Algorithms, AlgorithmsNamed};
    let named = AlgorithmsNamed {
        kex_algorithms: ptr::null(),
        server_host_key_algorithms: ptr::null(),
        encryption_algorithms_client_to_server: ptr::null(),
        encryption_algorithms_server_to_client: ptr::null(),
        mac_algorithms_client_to_server: ptr::null(),
        mac_algorithms_server_to_client: ptr::null(),
        compression_algorithms_client_to_server: ptr::null(),
        compression_algorithms_server_to_client: ptr::null(),
    };
    let algos = Algorithms { named };
    let ev = SshAlgoEvent::new(algos, 1);
    
    // A3.3b: event_kind discriminant
    assert_eq!(DataEvent::event_kind(&ev), SSH_ALGO_EVENT_KIND);
    assert_eq!(SSH_ALGO_EVENT_KIND, SshEventIds::ALGORITHM);
    assert_eq!(SSH_ALGO_EVENT_KIND, 1u32);
}

#[test]
fn ssh_algo_event_base_faces_default() {
    use snort3::framework::data_bus::DataEvent;
    use snort3::pub_sub::ssh_events::{Algorithms, AlgorithmsNamed, SshAlgoEvent};
    use std::ptr;
    
    let named = AlgorithmsNamed {
        kex_algorithms: ptr::null(),
        server_host_key_algorithms: ptr::null(),
        encryption_algorithms_client_to_server: ptr::null(),
        encryption_algorithms_server_to_client: ptr::null(),
        mac_algorithms_client_to_server: ptr::null(),
        mac_algorithms_server_to_client: ptr::null(),
        compression_algorithms_client_to_server: ptr::null(),
        compression_algorithms_server_to_client: ptr::null(),
    };
    let algos = Algorithms { named };
    let ev = SshAlgoEvent::new(algos, 0);
    
    // A3.3b: base faces stay at A1 trait defaults (ground h:76-:111 overrides none)
    assert!(ev.get_data().is_null());
    assert!(ev.get_packet().is_null());
    
    let mut len = 999u32;
    let ptr = ev.get_data_with_len(&mut len);
    assert!(ptr.is_null());
    assert_eq!(len, 0);
}

#[test]
fn ssh_algo_event_usable_as_dyn() {
    use snort3::framework::data_bus::DataEvent;
    use snort3::pub_sub::ssh_events::{SSH_ALGO_EVENT_KIND, SshAlgoEvent};
    use std::ptr;
    use snort3::pub_sub::ssh_events::{Algorithms, AlgorithmsNamed};
    
    let named = AlgorithmsNamed {
        kex_algorithms: ptr::null(),
        server_host_key_algorithms: ptr::null(),
        encryption_algorithms_client_to_server: ptr::null(),
        encryption_algorithms_server_to_client: ptr::null(),
        mac_algorithms_client_to_server: ptr::null(),
        mac_algorithms_server_to_client: ptr::null(),
        compression_algorithms_client_to_server: ptr::null(),
        compression_algorithms_server_to_client: ptr::null(),
    };
    let algos = Algorithms { named };
    let ev = SshAlgoEvent::new(algos, 2);
    
    // A3.3b: the trait object rides — proving A3.3c can pass it as &dyn DataEvent
    let dyn_ref = &ev as &dyn DataEvent;
    assert_eq!(dyn_ref.event_kind(), SSH_ALGO_EVENT_KIND);
}

#[test]
fn ssh_event_kind() {
    use snort3::framework::data_bus::DataEvent;
    use snort3::pub_sub::ssh_events::{SSH_STATE_EVENT_KIND, SshEvent, SshEventIds};
    use snort3::pub_sub::ssh_events::{SshEventType, SshValidationResult};
    use std::ptr;

    let ev = SshEvent::new(
        SshEventType::SshVersionString,
        SshValidationResult::SshNotFinished,
        String::from("SSH-2.0-OpenSSH_8.9"),
        1,
        ptr::null(),
        ptr::null(),
        2,
    );

    // A3.3c-ii.a: event_kind discriminant
    assert_eq!(DataEvent::event_kind(&ev), SSH_STATE_EVENT_KIND);
    assert_eq!(SSH_STATE_EVENT_KIND, SshEventIds::STATE_CHANGE);
    assert_eq!(SSH_STATE_EVENT_KIND, 0u32);
}

#[test]
fn ssh_event_base_faces_default() {
    use snort3::framework::data_bus::DataEvent;
    use snort3::pub_sub::ssh_events::{SshEvent, SshEventType, SshValidationResult};
    use std::ptr;

    let dummy = [0u8; 4];
    let ev = SshEvent::new(
        SshEventType::SshVersionString,
        SshValidationResult::SshNotFinished,
        String::new(),
        0,
        dummy.as_ptr(),
        ptr::null(),
        0,
    );

    // The inherent face returns the opaque seat unchanged.
    assert_eq!(ev.get_packet(), dummy.as_ptr() as *const u8);

    // A3.3c-ii.a: the TRAIT face stays at the A1 default — the opaque
    // seat does NOT cross the trait wall.
    let dyn_ref = &ev as &dyn DataEvent;
    assert!(dyn_ref.get_packet().is_null());
    assert!(dyn_ref.get_data().is_null());

    let mut len = 999u32;
    let p = dyn_ref.get_data_with_len(&mut len);
    assert!(p.is_null());
    assert_eq!(len, 0);
}

#[test]
fn ssh_event_usable_as_dyn() {
    use snort3::framework::data_bus::DataEvent;
    use snort3::pub_sub::ssh_events::{
        SSH_STATE_EVENT_KIND, SshEvent, SshEventType, SshValidationResult,
    };
    use std::ptr;

    let ev = SshEvent::new(
        SshEventType::SshVersionString,
        SshValidationResult::SshNotFinished,
        String::from("SSH-2.0-libssh"),
        2,
        ptr::null(),
        ptr::null(),
        1,
    );

    // A3.3c-ii.a: the trait object rides — proving the bridge can pass a
    // state-change event as &dyn DataEvent (ground extractor_ssh.cc:426
    // casts &event to SshEvent after the STATE_CHANGE pairing).
    let dyn_ref = &ev as &dyn DataEvent;
    assert_eq!(dyn_ref.event_kind(), SSH_STATE_EVENT_KIND);
}
