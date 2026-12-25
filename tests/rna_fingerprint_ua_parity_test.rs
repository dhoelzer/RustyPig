// rna_fingerprint_ua_parity_test.rs — rna_fingerprint_ua twin (C53).
// Ground: network_inspectors/rna/rna_fingerprint_ua.h  89 L /
//         md5 0482ec1228182422d5dd972a4482c869
//         network_inspectors/rna/rna_fingerprint_ua.cc 215 L /
//         md5 66d040e72b0fec2e23505b86379cc82b
//
// Token-scan law: NO unwrap/expect/panic/todo/unimplemented calls in
// this file — assertions ride assert_eq!/assert!/matches! and the ground
// reads ride unwrap_or_default. The seat test's single `unsafe` deref
// rides the C48/C49/C52 seat-test precedent (SAFETY-commented, borrowed
// local alive for the whole body); `unsafe` is NOT in the token-scan set
// and the task scopes "No unsafe" to the LANDED faces (src), not the twin.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/rna_fingerprint_udp_parity_test.rs, C49)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_fingerprint_ua.h",
            ground_base()
        )
    })
    .as_str()
}

fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_fingerprint_ua.cc",
            ground_base()
        )
    })
    .as_str()
}

fn read(p: &Path) -> Vec<u8> {
    // Read the ground file; an unreadable ground yields empty bytes and
    // the identity test then fails loudly on the md5/line asserts.
    fs::read(p).unwrap_or_default()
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
                b = b.wrapping_add(
                    a.wrapping_add(f)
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

// ---------------------------------------------------------------------------
// Ground identity pins (house twin style)
// ---------------------------------------------------------------------------
#[test]
fn rna_fingerprint_ua_ground_identity() {
    let h_bytes = read(Path::new(ground_lit_1()));
    assert_eq!(
        md5_hex(&h_bytes),
        "0482ec1228182422d5dd972a4482c869",
        "rna_fingerprint_ua.h md5"
    );
    assert_eq!(
        h_bytes.iter().filter(|&&b| b == b'\n').count(),
        89,
        "rna_fingerprint_ua.h line count"
    );

    let cc_bytes = read(Path::new(ground_lit_2()));
    assert_eq!(
        md5_hex(&cc_bytes),
        "66d040e72b0fec2e23505b86379cc82b",
        "rna_fingerprint_ua.cc md5"
    );
    assert_eq!(
        cc_bytes.iter().filter(|&&b| b == b'\n').count(),
        215,
        "rna_fingerprint_ua.cc line count"
    );
}

// ---------------------------------------------------------------------------
// (a) UaFingerprint defaults + the 3-field operator== quirk (cc:46-49)
// ---------------------------------------------------------------------------
#[test]
fn ua_fingerprint_eq_three_field_quirk() {
    use snort3::network_inspectors::rna::rna_fingerprint_ua::UaFingerprint;

    // h:34-41 defaults: strings "", part_num/total_parts 0 (NSDMI).
    let a = UaFingerprint::new();
    assert_eq!(a.fpid, 0, "default fpid (base NSDMI, rna_fingerprint.h:65)");
    assert_eq!(a.fp_type, 0, "default fp_type (base NSDMI, rna_fingerprint.h:66)");
    assert_eq!(a.fpuuid, "", "default fpuuid (base NSDMI, rna_fingerprint.h:67)");
    assert_eq!(a.user_agent, "", "default user_agent (h:37)");
    assert_eq!(a.host_name, "", "default host_name (h:38)");
    assert_eq!(a.device, "", "default device (h:39)");
    assert_eq!(a.part_num, 0, "default part_num (h:40 NSDMI)");
    assert_eq!(a.total_parts, 0, "default total_parts (h:41 NSDMI)");

    // THE QUIRK (cc:46-49): only fpid, part_num, total_parts are
    // compared. Differing ONLY in user_agent -> == (the twin proof the
    // task demands).
    let mut b = UaFingerprint::new();
    b.user_agent = "different-ua".to_string();
    assert_eq!(a, b, "differ only in user_agent -> == (cc:46-49 quirk)");

    // Differing in host_name / device / fp_type / fpuuid -> == too
    // (never compared at cc:46-49).
    let mut c = UaFingerprint::new();
    c.host_name = "host".to_string();
    c.device = "device".to_string();
    c.fp_type = 13;
    c.fpuuid = "uuid".to_string();
    assert_eq!(a, c, "differ only in host_name/device/fp_type/fpuuid -> == (quirk)");

    // Differing in fpid -> != (compared at cc:48).
    let mut d = UaFingerprint::new();
    d.fpid = 1;
    assert_ne!(a, d, "differ in fpid -> != (cc:48)");

    // Differing in part_num -> != (compared at cc:48).
    let mut e = UaFingerprint::new();
    e.part_num = 1;
    assert_ne!(a, e, "differ in part_num -> != (cc:48)");

    // Differing in total_parts -> != (compared at cc:48).
    let mut f = UaFingerprint::new();
    f.total_parts = 2;
    assert_ne!(a, f, "differ in total_parts -> != (cc:48)");
}

// ---------------------------------------------------------------------------
// (b) push OS_INFO path (cc:84-88): os_fps, one entry per user_agent
//     string, part_num=i / total_parts=len / fp_type=13
// ---------------------------------------------------------------------------
#[test]
fn ua_push_os_info_path() {
    use snort3::network_inspectors::rna::rna_fingerprint::{RawFingerprint, UserAgentInfoType};
    use snort3::network_inspectors::rna::rna_fingerprint_ua::{
        UaFpProcessor, FP_TYPE_USERAGENT,
    };

    let mut proc = UaFpProcessor::default();
    let mut rfp = RawFingerprint::default();
    rfp.fpid = 42;
    rfp.fpuuid = "os-uuid".to_string();
    rfp.ua_type = UserAgentInfoType::OS_INFO;
    rfp.user_agent = vec!["Mozilla".to_string(), "Firefox".to_string(), "Chrome".to_string()];
    proc.push(&rfp);

    let os = proc.get_os_fps();
    assert_eq!(os.len(), 3, "one os_fps entry per user_agent (cc:76-88)");
    assert!(proc.get_device_fps().is_empty(), "OS_INFO does not touch device_fps");
    assert!(proc.get_jb_fps().is_empty(), "OS_INFO does not touch jb_fps");
    assert!(
        proc.get_jb_host_fps().is_empty(),
        "OS_INFO does not touch jb_host_fps"
    );
    for (i, fp) in os.iter().enumerate() {
        assert_eq!(fp.fpid, 42, "os_fps fpid (cc:79)");
        assert_eq!(fp.fpuuid, "os-uuid", "os_fps fpuuid (cc:80)");
        assert_eq!(fp.user_agent, rfp.user_agent[i], "os_fps user_agent[i] (cc:81)");
        assert_eq!(fp.part_num, i as u32, "os_fps part_num=i (cc:82)");
        assert_eq!(fp.total_parts, 3, "os_fps total_parts=len (cc:83)");
        assert_eq!(fp.fp_type, 13, "os_fps fp_type=13 (cc:86)");
        assert_eq!(fp.fp_type, FP_TYPE_USERAGENT, "FP_TYPE_USERAGENT const == 13 (h:59)");
        assert!(fp.host_name.is_empty(), "OS_INFO leg leaves host_name empty");
        assert!(fp.device.is_empty(), "OS_INFO leg leaves device empty");
    }

    // Empty user_agent -> no entries at all (the cc:76 loop never runs).
    let mut proc2 = UaFpProcessor::default();
    let mut rfp2 = RawFingerprint::default();
    rfp2.ua_type = UserAgentInfoType::OS_INFO;
    proc2.push(&rfp2);
    assert!(proc2.get_os_fps().is_empty(), "empty user_agent -> no pushes (cc:76)");
}

// ---------------------------------------------------------------------------
// (c) push DEVICE_INFO path (cc:89-94): device_fps + device copied +
//     fp_type=9
// ---------------------------------------------------------------------------
#[test]
fn ua_push_device_info_path() {
    use snort3::network_inspectors::rna::rna_fingerprint::{RawFingerprint, UserAgentInfoType};
    use snort3::network_inspectors::rna::rna_fingerprint_ua::{UaFpProcessor, FP_TYPE_MOBILE};

    let mut proc = UaFpProcessor::default();
    let mut rfp = RawFingerprint::default();
    rfp.fpid = 7;
    rfp.fpuuid = "dev-uuid".to_string();
    rfp.ua_type = UserAgentInfoType::DEVICE_INFO;
    rfp.device = "SM-G991U".to_string();
    rfp.user_agent = vec!["UA1".to_string(), "UA2".to_string()];
    proc.push(&rfp);

    let devs = proc.get_device_fps();
    assert_eq!(devs.len(), 2, "one device_fps entry per user_agent (cc:76-93)");
    assert!(proc.get_os_fps().is_empty(), "DEVICE_INFO does not touch os_fps");
    assert!(proc.get_jb_fps().is_empty(), "DEVICE_INFO does not touch jb_fps");
    for (i, fp) in devs.iter().enumerate() {
        assert_eq!(fp.fpid, 7, "device_fps fpid (cc:79)");
        assert_eq!(fp.fpuuid, "dev-uuid", "device_fps fpuuid (cc:80)");
        assert_eq!(fp.user_agent, rfp.user_agent[i], "device_fps user_agent[i] (cc:81)");
        assert_eq!(fp.device, "SM-G991U", "device_fps device copied (cc:91)");
        assert_eq!(fp.part_num, i as u32, "device_fps part_num=i (cc:82)");
        assert_eq!(fp.total_parts, 2, "device_fps total_parts=len (cc:83)");
        assert_eq!(fp.fp_type, 9, "device_fps fp_type=9 (cc:92)");
        assert_eq!(fp.fp_type, FP_TYPE_MOBILE, "FP_TYPE_MOBILE const == 9 (h:55)");
        assert!(fp.host_name.is_empty(), "DEVICE_INFO leg leaves host_name empty");
    }
}

// ---------------------------------------------------------------------------
// (d) push JAIL_BROKEN_INFO path (cc:95-99, the else branch): jb_fps +
//     fp_type=9
// ---------------------------------------------------------------------------
#[test]
fn ua_push_jail_broken_info_path() {
    use snort3::network_inspectors::rna::rna_fingerprint::{RawFingerprint, UserAgentInfoType};
    use snort3::network_inspectors::rna::rna_fingerprint_ua::UaFpProcessor;

    let mut proc = UaFpProcessor::default();
    let mut rfp = RawFingerprint::default();
    rfp.fpid = 3;
    rfp.fpuuid = "jb-uuid".to_string();
    rfp.ua_type = UserAgentInfoType::JAIL_BROKEN_INFO;
    rfp.user_agent = vec!["jail-ua".to_string()];
    proc.push(&rfp);

    let jbs = proc.get_jb_fps();
    assert_eq!(jbs.len(), 1, "JAIL_BROKEN_INFO -> jb_fps (cc:95-98)");
    let fp = &jbs[0];
    assert_eq!(fp.fpid, 3, "jb_fps fpid (cc:79)");
    assert_eq!(fp.fpuuid, "jb-uuid", "jb_fps fpuuid (cc:80)");
    assert_eq!(fp.user_agent, "jail-ua", "jb_fps user_agent (cc:81)");
    assert_eq!(fp.part_num, 0, "jb_fps part_num=0 (cc:82)");
    assert_eq!(fp.total_parts, 1, "jb_fps total_parts=1 (cc:83)");
    assert_eq!(fp.fp_type, 9, "jb_fps fp_type=9 (cc:97)");
    assert!(fp.device.is_empty(), "jb leg leaves device empty (cc:91 not run)");
    assert!(proc.get_os_fps().is_empty(), "JB_INFO does not touch os_fps");
    assert!(proc.get_device_fps().is_empty(), "JB_INFO does not touch device_fps");
    assert!(
        proc.get_jb_host_fps().is_empty(),
        "JB_INFO does not touch jb_host_fps (host leg is cc:61-73 only)"
    );
}

// ---------------------------------------------------------------------------
// (e) push JAIL_BROKEN_HOST path (cc:61-73): empty host_name -> NO push;
//     with host -> jb_host_fps entry (part_num=0/total_parts=1/fp_type=9)
// ---------------------------------------------------------------------------
#[test]
fn ua_push_jail_broken_host_path() {
    use snort3::network_inspectors::rna::rna_fingerprint::{RawFingerprint, UserAgentInfoType};
    use snort3::network_inspectors::rna::rna_fingerprint_ua::UaFpProcessor;

    // cc:63-64: empty host_name -> return, NO push — even though
    // user_agent is NON-empty (the host leg never walks user_agent).
    let mut proc = UaFpProcessor::default();
    let mut rfp = RawFingerprint::default();
    rfp.fpid = 9;
    rfp.ua_type = UserAgentInfoType::JAIL_BROKEN_HOST;
    rfp.host_name = String::new();
    rfp.user_agent = vec!["ignored-ua".to_string()];
    proc.push(&rfp);
    assert!(
        proc.get_jb_host_fps().is_empty(),
        "empty host_name -> no push (cc:63-64)"
    );
    assert!(proc.get_jb_fps().is_empty(), "host leg never pushes jb_fps");

    // cc:65-72: with host -> jb_host_fps entry.
    rfp.host_name = "broken-host".to_string();
    rfp.fpuuid = "host-uuid".to_string();
    proc.push(&rfp);
    let hosts = proc.get_jb_host_fps();
    assert_eq!(hosts.len(), 1, "host_name set -> one jb_host_fps push (cc:65-72)");
    let fp = &hosts[0];
    assert_eq!(fp.fpid, 9, "jb_host_fps fpid (cc:66)");
    assert_eq!(fp.fpuuid, "host-uuid", "jb_host_fps fpuuid (cc:67)");
    assert_eq!(fp.fp_type, 9, "jb_host_fps fp_type=9 (cc:68)");
    assert_eq!(fp.host_name, "broken-host", "jb_host_fps host_name copied (cc:69)");
    assert_eq!(fp.part_num, 0, "jb_host_fps part_num=0 (cc:70)");
    assert_eq!(fp.total_parts, 1, "jb_host_fps total_parts=1 (cc:71)");
    assert!(fp.user_agent.is_empty(), "host leg leaves user_agent empty (cc:81 not run)");
    assert!(proc.get_os_fps().is_empty(), "host leg does not touch os_fps");
}

// ---------------------------------------------------------------------------
// (f) the four direct emplace legs (h:60-70)
// ---------------------------------------------------------------------------
#[test]
fn ua_processor_direct_push_legs() {
    use snort3::network_inspectors::rna::rna_fingerprint_ua::{UaFingerprint, UaFpProcessor};

    let mut proc = UaFpProcessor::default();
    let mk = |fpid: u32, ua: &str| UaFingerprint {
        fpid,
        user_agent: ua.to_string(),
        ..Default::default()
    };

    // h:60-61 push_agent -> os_fps.
    proc.push_agent(mk(1, "a"));
    assert_eq!(proc.get_os_fps().len(), 1, "push_agent -> os_fps (h:60-61)");
    assert_eq!(proc.get_os_fps()[0].fpid, 1, "push_agent entry (h:61)");

    // h:63-64 push_device -> device_fps.
    proc.push_device(mk(2, "b"));
    assert_eq!(proc.get_device_fps().len(), 1, "push_device -> device_fps (h:63-64)");
    assert_eq!(proc.get_device_fps()[0].fpid, 2, "push_device entry (h:64)");

    // h:66-67 push_jb -> jb_fps.
    proc.push_jb(mk(3, "c"));
    assert_eq!(proc.get_jb_fps().len(), 1, "push_jb -> jb_fps (h:66-67)");
    assert_eq!(proc.get_jb_fps()[0].fpid, 3, "push_jb entry (h:67)");

    // h:69-70 push_jb_host -> jb_host_fps.
    proc.push_jb_host(mk(4, "d"));
    assert_eq!(proc.get_jb_host_fps().len(), 1, "push_jb_host -> jb_host_fps (h:69-70)");
    assert_eq!(proc.get_jb_host_fps()[0].fpid, 4, "push_jb_host entry (h:70)");

    // Append order preserved (emplace_back law): second append lands at
    // the tail.
    proc.push_agent(mk(5, "e"));
    assert_eq!(proc.get_os_fps().len(), 2, "push_agent appends (emplace_back law)");
    assert_eq!(proc.get_os_fps()[1].fpid, 5, "append order preserved");
}

// ---------------------------------------------------------------------------
// (g) the thread-local processor seat (cc:34-44) — round-trip + the
//     per-thread law. Mirrors the C52 seat test
//     (rna_fingerprint_tcp_parity_test.rs:567-603).
// ---------------------------------------------------------------------------
#[test]
fn ua_fp_processor_seat_round_trip() {
    use snort3::network_inspectors::rna::rna_fingerprint_ua::{
        get_ua_fp_processor, set_ua_fp_processor, UaFpProcessor,
    };

    // Fresh-thread default: the seat reads null (cc:34 nullptr init).
    let p0 = get_ua_fp_processor();
    assert!(p0.is_null(), "seat starts null (cc:34)");

    let mut ua_processor = UaFpProcessor::default();
    proc_seed(&mut ua_processor);
    set_ua_fp_processor(&mut ua_processor as *mut UaFpProcessor);

    // cc:36-39: get returns the seated processor.
    let processor = get_ua_fp_processor();
    assert!(!processor.is_null());
    // The seat holds the SAME object (pointer identity).
    assert_eq!(processor, &mut ua_processor as *mut UaFpProcessor);

    // Read THROUGH the seat (mirrors the ground cc:36-39 read).
    // SAFETY: the seat was just written with &mut ua_processor which is
    // alive for the whole test body; the same-thread borrow is exclusive.
    let proc: &UaFpProcessor = unsafe { &*processor };
    assert_eq!(proc.get_os_fps().len(), 1, "get through the seat sees the seeded fp");

    // Per-thread law (cc:34 THREAD_LOCAL == thread_local,
    // main/snort_types.h:70-71): a fresh thread starts with a null seat.
    let joined = std::thread::spawn(|| get_ua_fp_processor().is_null()).join();
    assert!(matches!(joined, Ok(true)), "fresh thread seat is null");

    // set(null) clears the seat (the ground's set accepts any pointer).
    set_ua_fp_processor(std::ptr::null_mut());
    assert!(get_ua_fp_processor().is_null(), "seat cleared");
}

fn proc_seed(proc: &mut snort3::network_inspectors::rna::rna_fingerprint_ua::UaFpProcessor) {
    use snort3::network_inspectors::rna::rna_fingerprint_ua::UaFingerprint;
    proc.push_agent(UaFingerprint {
        fpid: 77,
        user_agent: "seated".to_string(),
        ..Default::default()
    });
}

// ---------------------------------------------------------------------------
// (h) has_pattern: DOCUMENT-DEFERRED-FALSE (h:51-52 — `return os_mpse !=
//     nullptr;`; the SearchTool legs cc:104-215 are deferred, so the
//     ground can never have returned true here).
// ---------------------------------------------------------------------------
#[test]
fn ua_has_pattern_deferred_false() {
    use snort3::network_inspectors::rna::rna_fingerprint_ua::UaFpProcessor;

    let proc = UaFpProcessor::default();
    assert!(
        !proc.has_pattern(),
        "has_pattern false while MPSE legs deferred (h:51-52, cc:104-215)"
    );
}